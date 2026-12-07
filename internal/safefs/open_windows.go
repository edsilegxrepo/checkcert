//go:build windows

// open_windows.go provides Windows file opening and GetFileInformationByHandle
// volume/file-index identification for cross-symlink deduplication.
package safefs

import (
	"os"
	"syscall"
)

// fileID uniquely identifies a Windows NTFS/ReFS file by volume serial and 64-bit file index.
type fileID struct {
	vol   uint32
	idxHi uint32
	idxLo uint32
}

// openRootNonBlocking opens rel confined inside an os.Root on Windows.
func openRootNonBlocking(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}

// getFileID extracts the Windows volume serial number and file index from an open handle.
func getFileID(f *os.File) (fileID, error) {
	var bhfi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &bhfi); err != nil {
		return fileID{}, err
	}
	return fileID{
		vol:   bhfi.VolumeSerialNumber,
		idxHi: bhfi.FileIndexHigh,
		idxLo: bhfi.FileIndexLow,
	}, nil
}
