//go:build unix && !linux

package files

// fileID identifies the file at p (real path) by device and inode. Unlike
// Linux (see device_linux.go), nothing is added that tells a reused inode
// number from the file that had it before: the generation is shown to root
// alone, and the birth time is not the file's for life, since setting an
// earlier modification time moves it back (as keeping the time of an uploaded
// file does). The deployments are Linux and Windows.
func (f *FS) fileID(p string) (string, error) {
	fi, err := f.Stat(p)
	if err != nil {
		return "", err
	}
	return statID(fi), nil
}
