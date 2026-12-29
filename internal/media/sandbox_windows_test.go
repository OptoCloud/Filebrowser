package media

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"filebrowser/internal/config"
)

// A run in the sandbox can reach neither another run's job directory nor an
// output that an earlier run left in the cache: each has a container of its
// own, and a published file loses the access the job directory gave. cmd.exe
// stands in for a media tool that does as it pleases.
func TestAppContainerRunsAreApart(t *testing.T) {
	cfg := config.Default().Media
	cfg.Sandbox = "appcontainer"
	cfg.FFmpeg = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	s := &Service{cfg: cfg, cacheDir: t.TempDir(), runner: NewRunner(cfg)}
	if err := os.Mkdir(filepath.Join(s.cacheDir, ".jobs"), 0o750); err != nil {
		t.Fatal(err)
	}
	job := func() string {
		dir, done, err := s.jobDir()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(done)
		return dir
	}
	sh := func(dir, script string) (string, error) {
		out, err := run(s.runner.Command(context.Background(), "ffmpeg", nil, dir, func(string) []string {
			return []string{"/d", "/v:on", "/c", script}
		}))
		return string(out), err
	}
	// read prints the first line of a file, opened by its path alone (type
	// would also want to list the directory).
	read := func(dir, path string) string {
		out, _ := sh(dir, "set /p LINE=<"+path+"&echo !LINE!")
		return out
	}
	dacl := func(path string) string {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}

	first, second := job(), job()
	tmp := filepath.Join(first, "out.vtt")
	if _, err := sh(first, "echo WEBVTT>"+tmp); err != nil {
		t.Fatal("a run cannot write to its own job directory:", err)
	}
	if got := read(first, tmp); !strings.Contains(got, "WEBVTT") {
		t.Fatalf("a later run of the same job cannot read the job directory: %q", got)
	}
	if !strings.Contains(dacl(tmp), "S-1-15-2-") {
		t.Fatalf("expected the job output to carry the sandbox's entry: %s", dacl(tmp))
	}
	// Another job, while this one is under way.
	if got := read(second, tmp); strings.Contains(got, "WEBVTT") {
		t.Errorf("read another job's directory: %q", got)
	}
	planted := filepath.Join(first, "planted.vtt")
	if _, err := sh(second, "echo CHANGED>"+planted); err == nil {
		t.Error("wrote to another job's directory")
	}
	if _, err := os.Stat(planted); err == nil {
		t.Error("a file was planted in another job's directory")
	}

	out, err := s.cachePath("subs", strings.Repeat("ab", 16), ".vtt")
	if err != nil {
		t.Fatal(err)
	}
	if err := publish(tmp, out, nil); err != nil {
		t.Fatal(err)
	}
	if got := dacl(out); strings.Contains(got, "S-1-15-2-") {
		t.Errorf("the published file is open to an AppContainer: %s", got)
	}
	// Any later job, knowing where the cache file is.
	if got := read(second, out); strings.Contains(got, "WEBVTT") {
		t.Errorf("read a published cache file: %q", got)
	}
	if _, err := sh(second, "echo CHANGED>"+out); err == nil {
		t.Error("overwrote a published cache file")
	}
	if b, err := os.ReadFile(out); err != nil || !strings.HasPrefix(string(b), "WEBVTT") {
		t.Errorf("cache file is now %q, %v", b, err)
	}
}

func TestAppContainerSandbox(t *testing.T) {
	s, root := newService(t, "appcontainer")
	ctx := context.Background()
	if err := s.SelfTest(ctx); err != nil {
		t.Fatal(err)
	}
	ffmpeg(t, "-f", "lavfi", "-i", "testsrc=duration=2:size=160x120:rate=10", "-c:v", "libx264", "-preset", "ultrafast",
		filepath.Join(root, "v.mp4"))
	if _, err := s.Probe(ctx, "v.mp4"); err != nil {
		t.Fatal(err)
	}
	thumb, err := s.Thumbnail(ctx, "v.mp4")
	if err != nil {
		t.Fatal(err)
	}
	checkJPEG(t, thumb, 160, 120)

	// A conversion gets by on what its job directory grants (ffmpeg reopens
	// and rewrites its output for faststart), and what it leaves in the cache
	// is closed to every container.
	job, err := s.Prepare(ctx, 1, "v.mp4", "remux-an")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); job.State != "done"; {
		if job.State == "failed" || time.Now().After(deadline) {
			t.Fatalf("job = %+v", job)
		}
		time.Sleep(100 * time.Millisecond)
		if job, err = s.JobStatus(ctx, "v.mp4", "remux-an"); err != nil {
			t.Fatal(err)
		}
	}
	variant, err := s.OpenVariant(ctx, "v.mp4", "remux-an")
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(variant.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	variant.Close()
	if err != nil || strings.Contains(sd.String(), "S-1-15-2-") {
		t.Errorf("the published variant is open to an AppContainer: %v, %v", sd, err)
	}

	// The container can neither read files it was not handed nor write
	// outside its job directory.
	secret := filepath.Join(t.TempDir(), "secret.srt")
	if err := os.WriteFile(secret, []byte("1\n00:00:00,000 --> 00:00:01,000\nCANARY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jobDir, done, err := s.jobDir()
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	out := filepath.Join(t.TempDir(), "escaped.wav")
	cmd := s.runner.Command(ctx, "ffmpeg", nil, jobDir, func(string) []string {
		return []string{"-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i", secret, filepath.Join(jobDir, "x.vtt")}
	})
	b, err := run(cmd)
	if err == nil || strings.Contains(string(b), "CANARY") || !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("read a file outside the sandbox: %v", err)
	}
	cmd = s.runner.Command(ctx, "ffmpeg", nil, jobDir, func(string) []string {
		return []string{"-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "sine=duration=0.1", out}
	})
	if _, err := run(cmd); err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("wrote outside the job directory: %v", err)
	}
	// No network capability.
	cmd = s.runner.Command(ctx, "ffmpeg", nil, jobDir, func(string) []string {
		return []string{"-nostdin", "-hide_banner", "-loglevel", "error", "-rw_timeout", "5000000", "-i", "http://1.1.1.1/", "-f", "null", "-"}
	})
	if _, err := run(cmd); err == nil {
		t.Error("network reachable from the sandbox")
	} else {
		t.Log("network:", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("escaped file exists")
	}
}
