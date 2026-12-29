package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// dacl is the access list of path in SDDL form.
func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestContainerPerRun(t *testing.T) {
	a, err := newContainerSID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newContainerSID()
	if err != nil {
		t.Fatal(err)
	}
	if a.String() == b.String() {
		t.Fatalf("two runs share the container %s", a)
	}
	for _, sid := range []*windows.SID{a, b} {
		if !strings.HasPrefix(sid.String(), "S-1-15-2-") {
			t.Fatalf("%s is not an AppContainer SID", sid)
		}
	}
}

// A job output moved into the cache keeps neither the entry it inherited from
// the job directory nor one added to the file itself.
func TestResetACL(t *testing.T) {
	job, cache := filepath.Join(t.TempDir(), "job"), filepath.Join(t.TempDir(), "cache")
	for _, d := range []string{job, cache} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// As installed, the service may modify the cache but has no full control
	// of it: it resets the list of a job output as the file's owner.
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	modify, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: writeAccess,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(self.User.Sid),
		},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(cache, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, modify, nil); err != nil {
		t.Fatal(err)
	}

	run, err := newContainerSID()
	if err != nil {
		t.Fatal(err)
	}
	other, err := newContainerSID()
	if err != nil {
		t.Fatal(err)
	}
	if err := grant(job, run, writeAccess, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT); err != nil {
		t.Fatal(err)
	}
	tmp, out := filepath.Join(job, "out.mp4"), filepath.Join(cache, "out.mp4")
	if err := os.WriteFile(tmp, []byte("output"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An entry of the file's own, as a process able to change the list (or
	// anything else that got to the file before it was published) could add.
	if err := grant(tmp, other, windows.GENERIC_ALL, windows.NO_INHERITANCE); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, out); err != nil {
		t.Fatal(err)
	}
	moved := dacl(t, out)
	if !strings.Contains(moved, run.String()) || !strings.Contains(moved, other.String()) {
		t.Fatalf("a moved file is expected to keep its entries, got %s", moved)
	}
	if err := ResetACL(out); err != nil {
		t.Fatal(err)
	}
	if got := dacl(t, out); strings.Contains(got, "S-1-15-2-") {
		t.Fatalf("an AppContainer still has access: %s", got)
	}
	// It is now what a file made in the cache directory has.
	made := filepath.Join(cache, "made.mp4")
	if err := os.WriteFile(made, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := dacl(t, out), dacl(t, made); got != want {
		t.Fatalf("access list %s, want that of a file made there: %s", got, want)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "output" {
		t.Fatalf("the server lost access: %q, %v", b, err)
	}
}
