//go:build unix

// open_unix.go provides non-blocking POSIX file opening (O_NONBLOCK via os.Root)
// and device/inode identification for cross-symlink deduplication.
package safefs

import (
	"os"
	"syscall"
)

// fileID uniquely identifies a Unix filesystem object across symlinks and hard links.
type fileID struct {
	dev uint64
	ino uint64
}

// openRootNonBlocking opens rel confined inside root with O_NONBLOCK.
func openRootNonBlocking(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// getFileID extracts (dev, ino) from an open Unix file handle via fstat.
func getFileID(f *os.File) (fileID, error) {
	fi, err := f.Stat()
	if err != nil {
		return fileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, os.ErrInvalid
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}
