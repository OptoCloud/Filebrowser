package files

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// fsIocGetVersion is FS_IOC_GETVERSION, which x/sys does not name: the
// request of FS_IOC_GETFLAGS (_IOR(type, 1, long)) with type 'v' for 'f'.
const fsIocGetVersion = unix.FS_IOC_GETFLAGS + ('v'-'f')<<8

// fileID identifies the file at p (real path) by device and inode and, so
// that a later file given the same inode number is not taken for it, by what
// the filesystem tells of this use of the inode: when it was made (b, from
// statx) and its generation (g). Neither changes when the file is renamed,
// moved within the filesystem or written to. ext4, XFS, btrfs and ZFS tell
// at least the first; a filesystem that tells neither (NFS, some FUSE) is
// left with device and inode. The birth time is only as fine as the kernel's
// clock tick, so where there is no generation beside it (overlayfs), a file
// deleted and another made in its place within a few milliseconds can still
// be told the same.
//
// The parts are in the order they came to be recorded, each after idSep, so
// an identity stored with fewer of them is a prefix of this one (see
// SameFileID).
func (f *FS) fileID(p string) (string, error) {
	file, err := f.open(p)
	if errors.Is(err, ErrForbidden) {
		// Not something to open (a device or pipe, or no permission): only
		// what a stat tells, as before the other parts were added. Any other
		// failure is the caller's to see, so that a file which could not be
		// opened for a moment is not stored, or compared, with less than its
		// whole identity.
		fi, err := f.Stat(p)
		if err != nil {
			return "", err
		}
		return statID(fi), nil
	} else if err != nil {
		return "", err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return "", mapErr(err)
	}
	id := statID(fi)
	if id == "" {
		return "", nil
	}
	// All three are asked of the one open file, so they describe one inode.
	fd := int(file.Fd()) // #nosec G115 -- file descriptors fit in int
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx); err == nil && stx.Mask&unix.STATX_BTIME != 0 {
		id += fmt.Sprintf(idSep+"b%x.%x", stx.Btime.Sec, stx.Btime.Nsec)
	}
	if gen, err := unix.IoctlGetInt(fd, fsIocGetVersion); err == nil {
		id += fmt.Sprintf(idSep+"g%x", uint32(gen)) // #nosec G115 -- the kernel's 32 bits, as a pattern
	}
	runtime.KeepAlive(file)
	return id, nil
}
