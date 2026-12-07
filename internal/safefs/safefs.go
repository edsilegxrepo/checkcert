// Package safefs provides traversal-confined, non-blocking, size-bounded file access
// for scanning X.509 certificate files safely across Windows and Unix/Linux platforms.
//
// OBJECTIVES:
// Prevent directory traversal, symlink escapes, FIFO/device open(2) deadlocks, and unbounded
// OOM reads while maximizing directory-scan throughput with a bounded GOMAXPROCS worker pool.
//
// CORE COMPONENTS & DATA FLOW:
//   - NormalizeExt / HasMatchingExt: Case-insensitive, boundary-safe extension filtering.
//   - ReadFileLimited / ReadRegularFile: Regular-file checks + LimitReader(maxBytes+1) + pooled buffers.
//   - WalkDir: os.OpenRoot + fs.WalkDir producer -> bounded worker pool -> readWalkJob.
package safefs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// --- 1. Worker Sizing, Pool & Extension Helpers ---

// DefaultWorkers returns a bounded I/O+CPU worker count derived from container-aware GOMAXPROCS.
func DefaultWorkers() int {
	n := runtime.GOMAXPROCS(0) * 2
	if n < 4 {
		return 4
	}
	if n > 32 {
		return 32
	}
	return n
}

// DefaultMaxFileSize is the default upper bound (10 MiB) on individual certificate files.
const DefaultMaxFileSize int64 = 10 * 1024 * 1024

const readChunkSize = 32 * 1024

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, readChunkSize)
		return &b
	},
}

// Entry represents a discovered filesystem candidate and its bounded contents or error.
type Entry struct {
	Path string
	Ext  string
	Data []byte
	Err  error
}

// NormalizeExt validates and normalizes a file extension filter (e.g., "crt" -> ".crt").
func NormalizeExt(ext string) (string, error) {
	trimmed := strings.TrimSpace(ext)
	if trimmed == "" {
		return "", errors.New("extension filter cannot be empty")
	}
	if strings.ContainsAny(trimmed, "/\\*?\"\x00") {
		return "", fmt.Errorf("invalid extension filter %q", ext)
	}
	if !strings.HasPrefix(trimmed, ".") {
		trimmed = "." + trimmed
	}
	if trimmed == "." || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("invalid extension filter %q", ext)
	}
	return trimmed, nil
}

// HasMatchingExt reports whether filename matches normalizedExt case-insensitively.
func HasMatchingExt(filename, normalizedExt string) bool {
	if normalizedExt == "" {
		return false
	}
	return strings.EqualFold(filepath.Ext(filename), normalizedExt)
}

// ReadFileLimited verifies that f refers to a regular file and reads at most maxBytes.
// Oversized files are rejected with an explicit error rather than silently truncated.
//
// --- 2. Bounded Regular-File Readers ---
func ReadFileLimited(f *os.File, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("max file size must be positive, got %d", maxBytes)
	}

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", fi.Mode().Type())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum allowed %d bytes", fi.Size(), maxBytes)
	}

	var out []byte
	if fi.Size() > 0 {
		out = make([]byte, 0, fi.Size())
	}

	bufPtr := bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		clear(buf)
		bufPool.Put(bufPtr)
	}()

	lr := io.LimitReader(f, maxBytes+1)
	for {
		n, readErr := lr.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			if int64(len(out)) > maxBytes {
				clear(out)
				return nil, fmt.Errorf("file exceeds maximum allowed %d bytes", maxBytes)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			clear(out)
			return nil, fmt.Errorf("read file: %w", readErr)
		}
	}

	return out, nil
}

// ReadRegularFile safely reads a single user-specified file without blocking on FIFOs/devices,
// scoping the final open inside os.OpenRoot to harden against symlink/TOCTOU swaps.
func ReadRegularFile(path string, maxBytes int64, followSymlinks bool) ([]byte, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return nil, errors.New("file path cannot be empty")
	}

	linfo, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}

	targetPath := cleanPath
	if linfo.Mode()&os.ModeSymlink != 0 {
		if !followSymlinks {
			return nil, errors.New("refusing to follow symbolic link")
		}
		resolved, evalErr := filepath.EvalSymlinks(cleanPath)
		if evalErr != nil {
			return nil, evalErr
		}
		sinfo, statErr := os.Lstat(resolved)
		if statErr != nil {
			return nil, statErr
		}
		if !sinfo.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular file (mode %s)", sinfo.Mode().Type())
		}
		targetPath = resolved
	} else if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", linfo.Mode().Type())
	}

	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	f, err := openRootNonBlocking(root, filepath.Base(absPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return ReadFileLimited(f, maxBytes)
}

// walkJob represents a single regular-file or intra-root symlink candidate queued for workers.
//
// --- 3. Confined Concurrent Directory Traversal ---
type walkJob struct {
	rel         string
	displayPath string
	ext         string
	isSymlink   bool
}

// WalkDir traverses dir confined inside an os.Root using a bounded worker pool and invokes visit
// for each matching certificate candidate or directory-access error. Unreadable subdirectories are
// recorded and skipped. Callers must expect visit to be invoked concurrently by worker goroutines.
func WalkDir(
	ctx context.Context,
	dir string,
	normalizedExt string,
	maxBytes int64,
	workers int,
	followSymlinks bool,
	visit func(Entry),
) error {
	if visit == nil {
		return errors.New("visit callback cannot be nil")
	}

	trimmedDir := strings.TrimSpace(dir)
	if trimmedDir == "" {
		return errors.New("directory path cannot be empty")
	}
	cleanDir := filepath.Clean(trimmedDir)
	if workers <= 0 {
		workers = DefaultWorkers()
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return fmt.Errorf("open directory root: %w", err)
	}
	defer func() { _ = root.Close() }()

	var (
		seenMu sync.Mutex
		seen   map[fileID]struct{}
	)
	if followSymlinks {
		seen = make(map[fileID]struct{})
	}

	jobs := make(chan walkJob, workers*2)
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					continue
				}
				entry, ok := readWalkJob(root, job, maxBytes, followSymlinks, &seenMu, seen)
				if ok {
					visit(entry)
				}
			}
		}()
	}

	walkErr := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		displayPath := cleanDir
		if rel != "." {
			displayPath = filepath.Join(cleanDir, filepath.FromSlash(rel))
		}

		if err != nil {
			visit(Entry{
				Path: displayPath,
				Err:  fmt.Errorf("inaccessible path: %w", err),
			})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			return nil
		}

		isSymlink := d.Type()&fs.ModeSymlink != 0
		if isSymlink && !followSymlinks {
			return nil
		}

		if !HasMatchingExt(d.Name(), normalizedExt) {
			return nil
		}

		if !isSymlink && !d.Type().IsRegular() {
			visit(Entry{
				Path: displayPath,
				Ext:  filepath.Ext(d.Name()),
				Err:  fmt.Errorf("not a regular file (mode %s)", d.Type()),
			})
			return nil
		}

		job := walkJob{
			rel:         rel,
			displayPath: displayPath,
			ext:         filepath.Ext(d.Name()),
			isSymlink:   isSymlink,
		}
		select {
		case jobs <- job:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	close(jobs)
	wg.Wait()
	return walkErr
}

// readWalkJob enforces symlink/regular-file guards inside os.Root, deduplicates file IDs
// when followSymlinks is enabled, and returns bounded contents.
func readWalkJob(
	root *os.Root,
	job walkJob,
	maxBytes int64,
	followSymlinks bool,
	seenMu *sync.Mutex,
	seen map[fileID]struct{},
) (Entry, bool) {
	if !followSymlinks {
		linfo, lerr := root.Lstat(job.rel)
		if lerr != nil {
			return Entry{Path: job.displayPath, Ext: job.ext, Err: lerr}, true
		}
		if !linfo.Mode().IsRegular() {
			return Entry{
				Path: job.displayPath,
				Ext:  job.ext,
				Err:  fmt.Errorf("not a regular file (mode %s)", linfo.Mode().Type()),
			}, true
		}
	} else if job.isSymlink {
		sinfo, serr := root.Stat(job.rel)
		if serr != nil {
			return Entry{Path: job.displayPath, Ext: job.ext, Err: serr}, true
		}
		if !sinfo.Mode().IsRegular() {
			return Entry{
				Path: job.displayPath,
				Ext:  job.ext,
				Err:  fmt.Errorf("not a regular file (mode %s)", sinfo.Mode().Type()),
			}, true
		}
	}

	f, openErr := openRootNonBlocking(root, job.rel)
	if openErr != nil {
		return Entry{Path: job.displayPath, Ext: job.ext, Err: openErr}, true
	}
	defer func() { _ = f.Close() }()

	if followSymlinks {
		if id, idErr := getFileID(f); idErr == nil {
			seenMu.Lock()
			_, exists := seen[id]
			if !exists {
				seen[id] = struct{}{}
			}
			seenMu.Unlock()
			if exists {
				return Entry{}, false
			}
		}
	}

	data, readErr := ReadFileLimited(f, maxBytes)
	return Entry{
		Path: job.displayPath,
		Ext:  job.ext,
		Data: data,
		Err:  readErr,
	}, true
}
