package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ContainerName starts the name of every AppContainer. Each run gets a
// container of its own (see newContainerSID).
const ContainerName = "filebrowser.media"

var (
	userenv                 = windows.NewLazySystemDLL("userenv.dll")
	procDeriveContainerSid  = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	ntdll                   = windows.NewLazySystemDLL("ntdll.dll")
	procNtCreateLowBoxToken = ntdll.NewProc("NtCreateLowBoxToken")
	procNtResumeProcess     = ntdll.NewProc("NtResumeProcess")
)

const processSuspendResume = 0x0800

// writeAccess is what a run gets on its job directory and the files in it.
const writeAccess = windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_EXECUTE | windows.DELETE

func launch(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sandbox: no command")
		return 125
	}
	code, err := run(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox:", err)
		return 125
	}
	return code
}

func run(args []string) (int, error) {
	sid, err := newContainerSID()
	if err != nil {
		return 0, err
	}
	writeDir := os.Getenv(EnvWrite)
	if writeDir != "" {
		// To read, write and delete there, but not full control: that would
		// let the process rewrite the access lists of what it leaves behind.
		if err := grant(writeDir, sid, writeAccess, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT); err != nil {
			return 0, fmt.Errorf("grant %s: %w", writeDir, err)
		}
	}
	// The executable must be readable by the container. Binaries under
	// Program Files already are, through the entry for all AppContainers that
	// they carry; elsewhere add that entry (best effort: this fails when the
	// service account does not own the file). Not one for this run's
	// container: such entries would pile up on the file.
	if all, err := windows.CreateWellKnownSid(windows.WinBuiltinAnyPackageSid); err == nil {
		_ = grant(args[0], all, windows.GENERIC_READ|windows.GENERIC_EXECUTE, windows.NO_INHERITANCE)
	}

	token, err := lowBoxToken(sid)
	if err != nil {
		return 0, err
	}
	defer token.Close()
	job, err := newJob()
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(job) // KILL_ON_JOB_CLOSE: the child dies with us

	cmd := exec.Command(args[0], args[1:]...) // #nosec G204 G702 -- argv comes from the media runner in the parent process; whoever can start the launcher can already run programs
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	if writeDir != "" {
		cmd.Env = append(cmd.Env, "TEMP="+writeDir, "TMP="+writeDir)
	}
	// Start suspended so the process runs no code before it is in the job.
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token), CreationFlags: windows.CREATE_SUSPENDED}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start %s: %w (the AppContainer needs read access to it: icacls %q /grant \"*S-1-15-2-1:RX\")", args[0], err, args[0])
	}
	pid := uint32(cmd.Process.Pid) // #nosec G115 -- process IDs are positive 32-bit values
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|processSuspendResume, false, pid)
	if err != nil {
		_ = cmd.Process.Kill()
		return 0, err
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		_ = windows.TerminateProcess(h, 1)
		return 0, fmt.Errorf("assign job: %w", err)
	}
	if st, _, _ := procNtResumeProcess.Call(uintptr(h)); st != 0 {
		_ = windows.TerminateProcess(h, 1)
		return 0, fmt.Errorf("NtResumeProcess: NTSTATUS 0x%x", st)
	}
	err = cmd.Wait()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return ee.ExitCode(), nil
	}
	return 0, err
}

// newContainerSID returns the SID of a new AppContainer, for one run. Were
// every run in the same container, each could open what any other was granted
// or left behind: another job's scratch directory while that job runs, and
// its outputs afterwards. A SID follows from a container's name, so a random
// name gives one that no other process has had or will have.
func newContainerSID() (*windows.SID, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	return containerSID(ContainerName + "." + hex.EncodeToString(id[:]))
}

// containerSID returns the SID of the AppContainer called name. No profile
// has to exist for it.
func containerSID(containerName string) (*windows.SID, error) {
	name, err := windows.UTF16PtrFromString(containerName)
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	// #nosec G103 -- Win32 call with pointers to live Go values
	if hr, _, _ := procDeriveContainerSid.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid))); hr != 0 {
		return nil, fmt.Errorf("DeriveAppContainerSidFromAppContainerName: HRESULT 0x%x", hr)
	}
	return sid, nil
}

// lowBoxToken derives an AppContainer token without capabilities (so without
// network access) from this process's token, as Chromium's sandbox does.
func lowBoxToken(sid *windows.SID) (windows.Token, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer self.Close()
	var lb windows.Token
	st, _, _ := procNtCreateLowBoxToken.Call(uintptr(unsafe.Pointer(&lb)), uintptr(self), uintptr(windows.TOKEN_ALL_ACCESS), // #nosec G103 -- Win32 call
		0, uintptr(unsafe.Pointer(sid)), 0, 0, 0, 0) // #nosec G103 -- Win32 call
	if st != 0 {
		return 0, fmt.Errorf("NtCreateLowBoxToken: NTSTATUS 0x%x", st)
	}
	return lb, nil
}

func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	info.BasicLimitInformation.ActiveProcessLimit = 1
	if n, _ := strconv.ParseUint(os.Getenv(EnvMem), 10, 64); n > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		info.JobMemoryLimit = uintptr(n)
	}
	if n, _ := strconv.ParseInt(os.Getenv(EnvCPU), 10, 64); n > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_TIME
		info.BasicLimitInformation.PerJobUserTimeLimit = n * 10_000_000 // 100 ns units
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { // #nosec G103 -- Win32 call
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("job limits: %w", err)
	}
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: windows.JOB_OBJECT_UILIMIT_DESKTOP |
		windows.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | windows.JOB_OBJECT_UILIMIT_EXITWINDOWS |
		windows.JOB_OBJECT_UILIMIT_GLOBALATOMS | windows.JOB_OBJECT_UILIMIT_HANDLES |
		windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
		windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions,
		uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui))); err != nil { // #nosec G103 -- Win32 call
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("job UI limits: %w", err)
	}
	return job, nil
}

// ResetACL replaces the access list of the file at path with the one it
// inherits from the directory it is in now. A file moved within a volume
// keeps the list it had: for a job output that is the sandbox's full control
// (inherited from the job directory) and whatever the sandboxed process,
// which could change the list, put there for later.
func ResetACL(path string) error {
	// An ACL without entries is its header alone (struct ACL in winnt.h):
	// ACL_REVISION, and its own size.
	empty := struct {
		revision, sbz1      byte
		size, entries, sbz2 uint16
	}{revision: 2, size: 8}
	// No entries of its own and not protected: only inherited ones remain.
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil,
		(*windows.ACL)(unsafe.Pointer(&empty)), nil) // #nosec G103 -- Win32 call with a pointer to a live Go value
}

// grant adds an allow ACE for sid to path's DACL.
func grant(path string, sid *windows.SID, mask windows.ACCESS_MASK, inherit uint32) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inherit,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
