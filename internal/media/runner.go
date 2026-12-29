// Package media runs ffmpeg/ffprobe in a sandbox to probe, thumbnail, remux
// and transcode media.
package media

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"

	"filebrowser/internal/config"
	"filebrowser/internal/httpx"
	"filebrowser/internal/sandbox"
)

var ErrBusy = errors.New("too many media jobs")

const (
	// lightSlots is the number of short tasks (probe, thumbnails, subtitles)
	// that run at once.
	lightSlots = 4
	// lightPerRequester is how many of them one requester may hold. A task
	// can keep its slot for minutes (a slow probe, the subtitles of a large
	// file), so without this one user could hold them all and stall everyone
	// else's.
	lightPerRequester = 2
)

// Runner executes media tools with resource limits and concurrency caps.
type Runner struct {
	cfg    config.Media
	self   string // this executable, for the AppContainer launcher
	global chan struct{}
	// light bounds short tasks, which do not count against the per-user job
	// limit; lightBy holds each requester's own share of it.
	light   chan struct{}
	lightBy map[string]*lightShare
	// seccomp makes the sandbox's system call filter (seccompFile).
	seccomp func() (*os.File, error)

	mu      sync.Mutex
	perUser map[int64]int
}

// lightShare is one requester's part of the light pool. Guarded by Runner.mu,
// except for the channel operations.
type lightShare struct {
	slots chan struct{}
	users int // tasks holding or waiting for a slot
}

func NewRunner(cfg config.Media) *Runner {
	self, _ := os.Executable()
	return &Runner{cfg: cfg, self: self, global: make(chan struct{}, max(cfg.MaxJobs, 1)),
		light: make(chan struct{}, lightSlots), lightBy: map[string]*lightShare{}, seccomp: seccompFile,
		perUser: map[int64]int{}}
}

type behalfKey struct{}

// OnBehalfOf marks the media work of ctx as done for the user userID, who is
// not the one asking: a share link's visitors are served on its owner's
// account. Counted by their own address instead, the owner could hold a
// second share of the light pool through a link to their own files.
func OnBehalfOf(ctx context.Context, userID int64) context.Context {
	return context.WithValue(ctx, behalfKey{}, userID)
}

// requester names who a request's light tasks are counted against: the user
// it is served on behalf of (OnBehalfOf), else the signed-in user (or the
// user an API token belongs to), else the client's address. Work with none
// of these shares one name.
func requester(ctx context.Context) string {
	if id, ok := ctx.Value(behalfKey{}).(int64); ok {
		return "user:" + strconv.FormatInt(id, 10)
	}
	if id := httpx.IdentityFrom(ctx); id != nil && id.User != nil {
		return "user:" + strconv.FormatInt(id.User.ID, 10)
	}
	if addr := httpx.LimitKey(ctx); addr != "" {
		return "addr:" + addr
	}
	return ""
}

// Requester is who the light tasks of ctx are counted against (see
// requester). It is for the tests of what hands requests to this package:
// that a share link's are handed on as its owner's.
func Requester(ctx context.Context) string { return requester(ctx) }

// AcquireLight reserves a slot for a short task on behalf of ctx's requester.
// It waits first for one of the requester's own slots, then for one of the
// pool's, so that a requester's further tasks queue behind its own and never
// take more than lightPerRequester of the pool from everyone else.
func (r *Runner) AcquireLight(ctx context.Context) (func(), error) {
	who := requester(ctx)
	r.mu.Lock()
	share := r.lightBy[who]
	if share == nil {
		share = &lightShare{slots: make(chan struct{}, lightPerRequester)}
		r.lightBy[who] = share
	}
	share.users++
	r.mu.Unlock()
	leave := func() {
		r.mu.Lock()
		if share.users--; share.users == 0 {
			delete(r.lightBy, who)
		}
		r.mu.Unlock()
	}
	select {
	case share.slots <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	select {
	case r.light <- struct{}{}:
		return func() { <-r.light; <-share.slots; leave() }, nil
	case <-ctx.Done():
		<-share.slots
		leave()
		return nil, ctx.Err()
	}
}

// turns is a semaphore whose slots go to the waiting requesters in turn, not
// in order of arrival. It is for tasks that are over in seconds: a requester
// with nobody else waiting gets every slot, and one with a long queue of its
// own delays another's next task by one of its tasks, not by all of them.
type turns struct {
	mu   sync.Mutex
	free int
	// waiting holds each requester's waiting tasks, oldest first; ring the
	// requesters that have any, the next to be served first. Nobody waits
	// while a slot is free.
	waiting map[string][]chan struct{}
	ring    []string
}

func newTurns(slots int) *turns {
	return &turns{free: slots, waiting: map[string][]chan struct{}{}}
}

// acquire reserves a slot on behalf of ctx's requester.
func (t *turns) acquire(ctx context.Context) (func(), error) {
	who := requester(ctx)
	t.mu.Lock()
	if t.free > 0 {
		t.free--
		t.mu.Unlock()
		return t.release, nil
	}
	granted := make(chan struct{})
	if len(t.waiting[who]) == 0 {
		t.ring = append(t.ring, who)
	}
	t.waiting[who] = append(t.waiting[who], granted)
	t.mu.Unlock()
	select {
	case <-granted:
		return t.release, nil
	case <-ctx.Done():
	}
	t.mu.Lock()
	queue := t.waiting[who]
	i := slices.Index(queue, granted)
	if i < 0 {
		// Granted just now: the slot goes on to the next in line.
		t.mu.Unlock()
		t.release()
		return nil, ctx.Err()
	}
	if queue = slices.Delete(queue, i, i+1); len(queue) == 0 {
		delete(t.waiting, who)
		t.ring = slices.DeleteFunc(t.ring, func(name string) bool { return name == who })
	} else {
		t.waiting[who] = queue
	}
	t.mu.Unlock()
	return nil, ctx.Err()
}

func (t *turns) release() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.ring) == 0 {
		t.free++
		return
	}
	who := t.ring[0]
	queue := t.waiting[who]
	close(queue[0])
	if t.ring = t.ring[1:]; len(queue) == 1 {
		delete(t.waiting, who)
	} else {
		t.waiting[who] = queue[1:]
		t.ring = append(t.ring, who) // to the back: the others come first
	}
}

// Acquire reserves a job slot for userID, waiting for the global slot. It
// fails immediately if the user already has too many jobs.
func (r *Runner) Acquire(ctx context.Context, userID int64) (func(), error) {
	r.mu.Lock()
	if r.perUser[userID] >= max(r.cfg.MaxJobsPerUser, 1) {
		r.mu.Unlock()
		return nil, ErrBusy
	}
	r.perUser[userID]++
	r.mu.Unlock()
	release := func() {
		r.mu.Lock()
		if r.perUser[userID]--; r.perUser[userID] <= 0 {
			delete(r.perUser, userID)
		}
		r.mu.Unlock()
	}
	select {
	case r.global <- struct{}{}:
		return func() { <-r.global; release() }, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// Input is a media file opened through os.Root. On Linux it is handed to
// the tool as an inherited file descriptor so the subprocess cannot be
// pointed at anything outside files_root.
type Input struct {
	File *os.File
	Path string // absolute path, used where fd passing is unavailable
}

// Command builds a sandboxed command. writeDir (may be "") is the only
// writable directory besides a private /tmp. A command whose sandbox cannot
// be set up as configured is returned with Err set, so it fails when started.
func (r *Runner) Command(ctx context.Context, tool string, in *Input, writeDir string, args func(input string) []string) *exec.Cmd {
	bin := r.cfg.FFmpeg
	if tool == "ffprobe" {
		bin = r.cfg.FFprobe
	}
	inputArg := ""
	var extra []*os.File
	var stdin *os.File
	if in != nil {
		inputArg, extra, stdin = inputSpec(in)
	}
	var argv []string
	argv = append(argv, r.cfg.Wrapper...)
	var refused error
	switch r.cfg.Sandbox {
	case "bwrap":
		seccomp := -1
		if r.cfg.Seccomp {
			// The filter is part of the sandbox: where it cannot be had (no
			// filter for this architecture, no descriptor left for its pipe)
			// the tool is not run, instead of run with one layer missing.
			if f, err := r.seccomp(); err != nil {
				refused = fmt.Errorf("media sandbox: %w", err)
			} else {
				// Inherited files are numbered from 3, in order.
				seccomp = 3 + len(extra)
				extra = append(extra, f)
			}
		}
		argv = append(argv, bwrapArgs(bin, writeDir, seccomp)...)
	case "appcontainer":
		// This executable in launcher mode (see internal/sandbox). The launcher
		// runs with a minimal PATH, so resolve the tool here.
		if p, err := exec.LookPath(bin); err == nil {
			bin = p
		}
		argv = append(argv, r.self)
	}
	if runtime.GOOS == "linux" && (r.cfg.MemoryLimitMB > 0 || r.cfg.CPUSeconds > 0) {
		argv = append(argv, "prlimit")
		if r.cfg.MemoryLimitMB > 0 {
			argv = append(argv, "--as="+strconv.FormatInt(int64(r.cfg.MemoryLimitMB)<<20, 10))
		}
		if r.cfg.CPUSeconds > 0 {
			argv = append(argv, "--cpu="+strconv.Itoa(r.cfg.CPUSeconds))
		}
		argv = append(argv, "--")
	}
	argv = append(argv, bin)
	argv = append(argv, args(inputArg)...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- binaries come from config; user files are passed as fds/clean paths
	if refused != nil {
		cmd.Err = refused // Start, Run and Output return it without starting anything
	}
	cmd.ExtraFiles = extra
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C"}
	if v, ok := os.LookupEnv("SYSTEMROOT"); ok { // required on Windows
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+v)
	}
	if r.cfg.Sandbox == "appcontainer" {
		cmd.Env = append(cmd.Env, sandbox.EnvExec+"=1", sandbox.EnvWrite+"="+writeDir,
			sandbox.EnvMem+"="+strconv.FormatInt(int64(r.cfg.MemoryLimitMB)<<20, 10),
			sandbox.EnvCPU+"="+strconv.Itoa(r.cfg.CPUSeconds))
	}
	setProcAttrs(cmd)
	return cmd
}

// errNoSeccomp reports that there is no system call filter for this platform.
var errNoSeccomp = fmt.Errorf("no seccomp filter for %s/%s (media.seccomp = false runs bubblewrap without one)", runtime.GOOS, runtime.GOARCH)

// bwrapArgs is the bubblewrap command line up to the tool's own. seccomp is
// the descriptor of the system call filter to load (see seccompFilter), or
// negative for none.
func bwrapArgs(bin, writeDir string, seccomp int) []string {
	a := []string{"bwrap",
		"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/lib", "/lib",
		"--symlink", "usr/lib64", "/lib64",
		"--symlink", "usr/bin", "/bin",
		"--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
		"--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
		"--ro-bind-try", "/usr/lib/jellyfin-ffmpeg", "/usr/lib/jellyfin-ffmpeg",
		"--dev", "/dev", "--tmpfs", "/tmp",
	}
	if bin != "" && bin[0] == '/' {
		a = append(a, "--ro-bind", bin, bin)
	}
	if writeDir != "" {
		a = append(a, "--bind", writeDir, writeDir)
	}
	if seccomp >= 0 {
		a = append(a, "--seccomp", strconv.Itoa(seccomp))
	}
	return append(a, "--")
}

// run executes cmd, returning stdout and a trimmed stderr in errors.
func run(cmd *exec.Cmd) ([]byte, error) {
	var stdout stdoutBuffer
	var stderr stderrBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", cmd.Args[0], err, bytes.TrimSpace(stderr.buf.Bytes()))
	}
	if stdout.overflow {
		return nil, errors.New("media tool output exceeds 2 MiB")
	}
	return stdout.buf.Bytes(), nil
}

// Drain excess output without retaining it. Never parse a truncated JSON result.
const maxStdout = 2 << 20

type stdoutBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *stdoutBuffer) Write(p []byte) (int, error) {
	room := maxStdout - b.buf.Len()
	if len(p) > room {
		b.overflow = true
	}
	b.buf.Write(p[:min(len(p), room)])
	return len(p), nil
}

type stderrBuffer struct {
	buf bytes.Buffer
}

func (l *stderrBuffer) Write(p []byte) (int, error) {
	if room := (8 << 10) - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// demuxers are the input formats ffmpeg/ffprobe may use. Playlist and
// concatenation demuxers (hls, concat, ...) are excluded because they open
// further files or URLs named inside the input.
// Image formats the Go decoders handle (JPEG, PNG, GIF, WebP, BMP) are left
// out so ffmpeg never parses them.
const demuxers = "matroska,webm,mov,mp4,m4a,3gp,3g2,mj2,avi,mpegts,mpeg,mpegvideo,flv,ogg,flac,mp3,wav,aac," +
	"asf,aiff,w64,wv,ape,dsf,amr,h264,hevc,ivf,obu,tiff_pipe,srt,ass,webvtt,subviewer,microdvd,sami"

// decoders are the codecs ffmpeg/ffprobe may decode: the mainstream audio,
// video and text-subtitle codecs. Everything else (exotic and legacy codecs,
// image subtitles, PNG cover art) is where most decoder memory-safety bugs
// are found, and is reported by ffprobe but never decoded.
const decoders = "h264,hevc,av1,libdav1d,vp8,vp9,libvpx,libvpx-vp9,mpeg1video,mpeg2video,mpeg4,msmpeg4v2,msmpeg4v3," +
	"h263,wmv1,wmv2,wmv3,vc1,theora,mjpeg,tiff," +
	"aac,aac_fixed,aac_latm,mp1,mp1float,mp2,mp2float,mp3,mp3float,opus,libopus,flac,vorbis,libvorbis," +
	"ac3,ac3_fixed,eac3,dca,truehd,mlp,alac,wavpack,ape,amrnb,amrwb,wmav1,wmav2,wmapro," +
	"pcm_s8,pcm_u8,pcm_s16le,pcm_s16be,pcm_s24le,pcm_s24be,pcm_s32le,pcm_s32be,pcm_f32le,pcm_f32be,pcm_f64le," +
	"pcm_alaw,pcm_mulaw,pcm_bluray,pcm_dvd,dsd_lsbf,dsd_msbf,dsd_lsbf_planar,dsd_msbf_planar," +
	"subrip,srt,ass,ssa,webvtt,mov_text,subviewer,microdvd,sami,text"

// fdInput is the input URL for a file passed as a descriptor (inputFD).
const fdInput = "fd:"

// inputOpts restricts how the single input may be read: only the passed fd
// (or local file in development), known demuxers only.
func inputOpts(input string) []string {
	if input == fdInput {
		return []string{"-fd", inputFD, "-protocol_whitelist", "fd", "-format_whitelist", demuxers}
	}
	return []string{"-protocol_whitelist", "file", "-format_whitelist", demuxers}
}

// ffmpegArgs starts an ffmpeg command line: quiet, non-interactive, allowed
// to overwrite its (private) output, with pre (e.g. a seek) before the input.
func ffmpegArgs(input string, pre ...string) []string {
	args := append([]string{"-nostdin", "-hide_banner", "-loglevel", "error", "-y"}, pre...)
	return append(args, inputArgs(input)...)
}

// inputArgs is inputOpts plus the decoder whitelist, for ffmpeg.
func inputArgs(input string) []string {
	return append(inputOpts(input), "-codec_whitelist", decoders, "-i", input)
}

// probeInputArgs is inputArgs for ffprobe, which takes the input positionally.
func probeInputArgs(input string) []string {
	return append(inputOpts(input), "-codec_whitelist", decoders, input)
}

// headerProbeArgs reads only container headers, so it needs no decoder
// whitelist (ffprobe aborts if a stream's decoder is not whitelisted).
func headerProbeArgs(input string) []string {
	return append(inputOpts(input), "-nofind_stream_info", input)
}
