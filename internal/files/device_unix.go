//go:build unix

package files

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
)

// deviceID returns the filesystem (device) id of fi.
func deviceID(fi fs.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true // #nosec G115 -- Dev is a device number; the cast is lossless or a no-op
}

// statID is the part of a file's identity every Unix tells: device and inode.
// It is not the whole of one where more can be had (see fileID): a filesystem
// gives the inode number of a deleted file to a later one, which by these two
// alone would pass for the file a share or a link was made for.
func statID(fi fs.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x:%x", st.Dev, st.Ino)
}

// errCrossDevice is what a rename across filesystems fails with (for tests).
var errCrossDevice error = syscall.EXDEV

// isCrossDevice reports a rename that failed because it crossed filesystems.
func isCrossDevice(err error) bool { return errors.Is(err, syscall.EXDEV) }
