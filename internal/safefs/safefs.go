// Package safefs provides traversal-confined, non-blocking, size-bounded file access
// for scanning X.509 certificate files safely across Windows and Unix/Linux platforms.
package safefs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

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

// ReadRegularFile safely reads a single user-specified file without blocking on FIFOs/devices.
func ReadRegularFile(path string, maxBytes int64, followSymlinks bool) ([]byte, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return nil, errors.New("file path cannot be empty")
	}

	linfo, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		if !followSymlinks {
			return nil, errors.New("refusing to follow symbolic link")
		}
		sinfo, statErr := os.Stat(cleanPath)
		if statErr != nil {
			return nil, statErr
		}
		if !sinfo.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular file (mode %s)", sinfo.Mode().Type())
		}
	} else if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", linfo.Mode().Type())
	}

	f, err := openNonBlocking(cleanPath, followSymlinks)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return ReadFileLimited(f, maxBytes)
}

// WalkDir traverses dir confined inside an os.Root, invoking visit for each matching certificate
// candidate or directory-access error. Unreadable subdirectories are recorded and skipped.
func WalkDir(
	ctx context.Context,
	dir string,
	normalizedExt string,
	maxBytes int64,
	followSymlinks bool,
	visit func(Entry),
) error {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" {
		return errors.New("directory path cannot be empty")
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return fmt.Errorf("open directory root: %w", err)
	}
	defer root.Close()

	var seen map[fileID]struct{}
	if followSymlinks {
		seen = make(map[fileID]struct{})
	}

	return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		displayPath := cleanDir
		if rel != "." {
			displayPath = filepath.Join(cleanDir, filepath.FromSlash(rel))
		}

		if walkErr != nil {
			visit(Entry{
				Path: displayPath,
				Err:  fmt.Errorf("inaccessible path: %w", walkErr),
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

		if !followSymlinks {
			linfo, lerr := root.Lstat(rel)
			if lerr != nil {
				visit(Entry{Path: displayPath, Ext: filepath.Ext(d.Name()), Err: lerr})
				return nil
			}
			if !linfo.Mode().IsRegular() {
				visit(Entry{
					Path: displayPath,
					Ext:  filepath.Ext(d.Name()),
					Err:  fmt.Errorf("not a regular file (mode %s)", linfo.Mode().Type()),
				})
				return nil
			}
		} else if isSymlink {
			sinfo, serr := root.Stat(rel)
			if serr != nil {
				visit(Entry{Path: displayPath, Ext: filepath.Ext(d.Name()), Err: serr})
				return nil
			}
			if !sinfo.Mode().IsRegular() {
				visit(Entry{
					Path: displayPath,
					Ext:  filepath.Ext(d.Name()),
					Err:  fmt.Errorf("not a regular file (mode %s)", sinfo.Mode().Type()),
				})
				return nil
			}
		}

		f, openErr := openRootNonBlocking(root, rel)
		if openErr != nil {
			visit(Entry{Path: displayPath, Ext: filepath.Ext(d.Name()), Err: openErr})
			return nil
		}
		defer f.Close()

		if followSymlinks {
			id, idErr := getFileID(f)
			if idErr == nil {
				if _, exists := seen[id]; exists {
					return nil
				}
				seen[id] = struct{}{}
			}
		}

		data, readErr := ReadFileLimited(f, maxBytes)
		visit(Entry{
			Path: displayPath,
			Ext:  filepath.Ext(d.Name()),
			Data: data,
			Err:  readErr,
		})
		return nil
	})
}
