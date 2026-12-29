//go:build !linux

package media

import "os"

func seccompFile() (*os.File, error) { return nil, errNoSeccomp }
