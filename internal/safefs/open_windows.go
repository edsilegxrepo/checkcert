//go:build windows

package safefs

import (
	"os"
	"syscall"
)

type fileID struct {
	vol   uint32
	idxHi uint32
	idxLo uint32
}

func openNonBlocking(path string, _ bool) (*os.File, error) {
	return os.Open(path)
}

func openRootNonBlocking(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}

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
