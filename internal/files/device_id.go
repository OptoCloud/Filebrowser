package files

import "strings"

// SameFileID reports whether current, the identity (see FS.FileID) of what is
// at a path now, is that of the file stored was taken from.
//
// Identities have come to say more over time: none at first, then device and
// inode, then also when the inode was made, where the platform tells. A
// stored identity that says less than current does and agrees with it as far
// as it goes is still the same file, by the rule it was stored under; fuller
// then asks the caller to store current in its place, so that from then on
// the whole of it has to match.
func SameFileID(stored, current string) (same, fuller bool) {
	switch {
	case stored == current:
		return true, false
	case stored == "", strings.HasPrefix(current, stored+idSep):
		return true, true
	}
	return false, false
}

// idSep separates the parts of a file identity.
const idSep = ":"
