package e2e

import (
	"io"

	"github.com/cachy/link/internal/xfer"
)

// xferPush and getFile keep the test bodies readable by naming the package
// operations they exercise.
func xferPush(stream io.ReadWriteCloser, path, dest string) error {
	return xfer.Push(stream, path, dest, nil, nil)
}

func getFile(stream io.ReadWriteCloser, remotePath, destDir string) (string, error) {
	return xfer.Pull(stream, remotePath, destDir, nil, nil)
}
