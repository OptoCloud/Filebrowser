//go:build !windows

package sandbox

import (
	"fmt"
	"os"
)

// ResetACL does nothing here: only Windows files carry an access list that
// the sandbox adds to.
func ResetACL(string) error { return nil }

func launch([]string) int {
	fmt.Fprintln(os.Stderr, "sandbox: the AppContainer launcher is Windows-only")
	return 125
}
