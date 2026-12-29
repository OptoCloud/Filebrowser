// Package config loads the filebrowser TOML configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Duration is a time.Duration that unmarshals from strings like "720h".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

type Config struct {
	Listen string `toml:"listen"`
	// AppOrigin is the authenticated UI/API origin, e.g. https://files.example.com.
	AppOrigin string `toml:"app_origin"`
	// ShareOrigin serves public share links and user content, e.g. https://share.example.com.
	ShareOrigin string `toml:"share_origin"`
	// DatabaseURL is a PostgreSQL connection string. FB_DATABASE_URL overrides it
	// (likewise FB_APP_ORIGIN and FB_SHARE_ORIGIN for the origins).
	DatabaseURL string `toml:"database_url"`
	// DataDir holds the secret key file.
	DataDir string `toml:"data_dir"`
	// CacheDir holds thumbnails and the media cache.
	CacheDir string `toml:"cache_dir"`
	// FilesRoot is the directory that is browsed. Grants are paths relative to it.
	FilesRoot string `toml:"files_root"`
	// TrustedIPHeader names a header carrying the client IP set by a trusted proxy
	// (e.g. "CF-Connecting-IP" behind Cloudflare Tunnel). Empty uses RemoteAddr.
	TrustedIPHeader string `toml:"trusted_ip_header"`
	// TrustedProxies are the peers (CIDRs) whose TrustedIPHeader is believed.
	// "cloudflare" stands for Cloudflare's published ranges, refreshed daily.
	TrustedProxies []string `toml:"trusted_proxies"`
	// Dev relaxes cookie and HSTS settings for http://localhost development.
	Dev bool `toml:"dev"`
	// SiteName and ThemeColor ("#rrggbb") are what the site calls itself in
	// the pages and in the previews chat apps show for its links.
	SiteName   string `toml:"site_name"`
	ThemeColor string `toml:"theme_color"`
	// SnapshotsDir is where read-only snapshots of files_root are found,
	// one directory per snapshot, each mirroring files_root: relative to
	// files_root, ".zfs/snapshot" when files_root is a ZFS dataset. Files in
	// them are offered as earlier versions. Where the directory does not
	// exist there are none. Its first component becomes a reserved name:
	// nothing of that name, at any depth, is listed or served as a file.
	SnapshotsDir string `toml:"snapshots_dir"`
	// MetricsListen is an address (e.g. "127.0.0.1:9101") on which the
	// server's counters are served at /metrics in the Prometheus format,
	// without authentication: keep it off the internet. Unset, they are not
	// served.
	MetricsListen string `toml:"metrics_listen"`
	// CheckPwnedPasswords asks the Pwned Passwords service whether a new
	// password is in a known breach; five hex digits of its SHA-1 are sent.
	CheckPwnedPasswords bool `toml:"check_pwned_passwords"`
	// SecurityContact is where to report a vulnerability: a mailto: or
	// https: address, published as /.well-known/security.txt. Unset, there
	// is no such file.
	SecurityContact string `toml:"security_contact"`

	Session Session `toml:"session"`
	Trash   Trash   `toml:"trash"`
	Shares  Shares  `toml:"shares"`
	Uploads Uploads `toml:"uploads"`
	Media   Media   `toml:"media"`
	R2      R2      `toml:"r2"`
	OIDC    []OIDC  `toml:"oidc"`
}

type Session struct {
	IdleTimeout     Duration `toml:"idle_timeout"`
	AbsoluteTimeout Duration `toml:"absolute_timeout"`
	// Binding ends a session used from another browser or network than it
	// was started from (users can turn it off for themselves). Set it to
	// false to turn it off for everyone.
	Binding bool `toml:"binding"`
}

type Trash struct {
	RetentionDays int `toml:"retention_days"`
}

type Shares struct {
	DefaultExpiry Duration `toml:"default_expiry"`
	MaxExpiry     Duration `toml:"max_expiry"`
	// DropMaxBytes and DropMaxFiles cap what one drop (upload) link accepts
	// in total when the link sets no limit of its own; 0 means no cap.
	DropMaxBytes int64 `toml:"drop_max_bytes"`
	DropMaxFiles int   `toml:"drop_max_files"`
}

type Uploads struct {
	MaxSize int64 `toml:"max_size"`
}

type Media struct {
	FFmpeg  string `toml:"ffmpeg"`
	FFprobe string `toml:"ffprobe"`
	// Sandbox is "bwrap" (default on Linux), "appcontainer" (default on
	// Windows) or "none".
	Sandbox string `toml:"sandbox"`
	// Seccomp requires the system call filter in the bwrap sandbox (default
	// true): where the filter cannot be installed, media tools are not run.
	// false runs bubblewrap without it.
	Seccomp bool `toml:"seccomp"`
	// Wrapper is an extra command prefix, e.g. ["sudo", "-n", "-u", "fbmedia"].
	Wrapper        []string `toml:"wrapper"`
	MaxJobs        int      `toml:"max_jobs"`
	MaxJobsPerUser int      `toml:"max_jobs_per_user"`
	JobTimeout     Duration `toml:"job_timeout"`
	ProbeTimeout   Duration `toml:"probe_timeout"`
	CacheMaxBytes  int64    `toml:"cache_max_bytes"`
	// MemoryLimitMB and CPUSeconds bound each media tool process when > 0:
	// prlimit on Linux (address space, CPU time), the Job Object on Windows.
	MemoryLimitMB int `toml:"memory_limit_mb"`
	CPUSeconds    int `toml:"cpu_seconds"`
	// ExternalURLTTL is the lifetime of signed "Open in VLC" URLs.
	ExternalURLTTL Duration `toml:"external_url_ttl"`
}

// R2 configures a Cloudflare R2 (or other S3-compatible) bucket as a buffer
// for large uploads: the browser sends the file to the bucket, and the
// server pulls it from there and deletes it. With a tunnel in front, large
// uploads then do not pass through it. Unset (no endpoint), all uploads come
// to the server directly.
type R2 struct {
	// Endpoint is the S3 API address, e.g. https://<account id>.r2.cloudflarestorage.com.
	Endpoint string `toml:"endpoint"`
	Bucket   string `toml:"bucket"`
	// AccessKeyID and SecretAccessKey belong to an API token limited to
	// object read and write on that one bucket. FB_R2_SECRET_ACCESS_KEY
	// overrides the secret.
	AccessKeyID     string `toml:"access_key_id"`
	SecretAccessKey string `toml:"secret_access_key"`
	// Region is "auto" for R2.
	Region string `toml:"region"`
	// Threshold is the file size from which an upload goes through the bucket.
	Threshold int64 `toml:"threshold"`
	// PartSize is the size of the parts a file is sent in (5 MiB to 5 GiB).
	PartSize int64 `toml:"part_size"`
	// MaxPendingBytes bounds what uploads in progress may together hold in
	// the bucket, and so what the bucket can cost.
	MaxPendingBytes int64 `toml:"max_pending_bytes"`
	// MaxPendingBytesPerUser bounds how much of that the uploads of one
	// user, and those through that user's drop links, may hold together, so
	// that no one of them can take the whole (0: half of it). The drop links
	// of one user hold at most half of it between them. Only what an
	// administrator uploads signed in is not held to it; an administrator's
	// API tokens are, like any user. It is also the largest file that goes
	// through the bucket: a larger one, or one that finds no room there, is
	// sent to the server itself.
	MaxPendingBytesPerUser int64 `toml:"max_pending_bytes_per_user"`
	// VerifyMD5 checks each part pulled from the bucket against the MD5 the
	// bucket reported for it. Turn it off for a store whose part ETags are
	// not MD5 sums.
	VerifyMD5 bool `toml:"verify_md5"`
}

// Enabled reports whether a bucket is configured.
func (r R2) Enabled() bool { return r.Endpoint != "" }

type OIDC struct {
	ID           string   `toml:"id"`
	Name         string   `toml:"name"`
	Issuer       string   `toml:"issuer"`
	ClientID     string   `toml:"client_id"`
	ClientSecret string   `toml:"client_secret"`
	Scopes       []string `toml:"scopes"`
	// AllowedSubjects / AllowedGroups restrict who may log in. Empty means any
	// identity already linked to a user.
	AllowedSubjects []string `toml:"allowed_subjects"`
	AllowedGroups   []string `toml:"allowed_groups"`
	GroupsClaim     string   `toml:"groups_claim"`
	// TrustMFA treats OIDC logins as satisfying the TOTP requirement.
	TrustMFA bool `toml:"trust_mfa"`
	// MFAAmr and MFAAcr narrow TrustMFA to logins the provider says used a
	// second factor: one whose ID token has any of these values in its "amr"
	// claim (e.g. "mfa", "otp", "hwk") or this "acr". Without either, every
	// login through the provider is trusted, whatever it took.
	MFAAmr []string `toml:"mfa_amr"`
	MFAAcr []string `toml:"mfa_acr"`
}

func Default() Config {
	return Config{
		Listen:              "127.0.0.1:8080",
		SiteName:            "filebrowser",
		SnapshotsDir:        ".zfs/snapshot",
		CheckPwnedPasswords: true,
		ThemeColor:          "#2563eb",
		AppOrigin:           "http://files.localhost:8080",
		ShareOrigin:         "http://share.localhost:8080",
		DataDir:             "data",
		CacheDir:            "cache",
		FilesRoot:           "files",
		TrustedProxies:      []string{"127.0.0.1/32", "::1/128"},
		Session: Session{
			IdleTimeout:     Duration{7 * 24 * time.Hour},
			AbsoluteTimeout: Duration{30 * 24 * time.Hour},
			Binding:         true,
		},
		Trash: Trash{RetentionDays: 30},
		Shares: Shares{DefaultExpiry: Duration{7 * 24 * time.Hour}, MaxExpiry: Duration{90 * 24 * time.Hour},
			DropMaxBytes: 50 << 30, DropMaxFiles: 2000},
		Uploads: Uploads{MaxSize: 100 << 30},
		R2:      R2{Region: "auto", Threshold: 1 << 30, PartSize: 64 << 20, MaxPendingBytes: 200 << 30, VerifyMD5: true},
		Media: Media{
			FFmpeg:         "ffmpeg",
			FFprobe:        "ffprobe",
			Sandbox:        defaultSandbox(),
			Seccomp:        true,
			MaxJobs:        2,
			MaxJobsPerUser: 1,
			JobTimeout:     Duration{2 * time.Hour},
			ProbeTimeout:   Duration{30 * time.Second},
			CacheMaxBytes:  200 << 30,
			// A config that leaves the limit out must not mean "no limit": the
			// tools would share all of the server's memory.
			MemoryLimitMB:  4096,
			CPUSeconds:     3600,
			ExternalURLTTL: Duration{6 * time.Hour},
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		md, err := toml.DecodeFile(path, &cfg)
		if err != nil {
			return cfg, err
		}
		if und := md.Undecoded(); len(und) > 0 {
			return cfg, fmt.Errorf("unknown config keys: %v", und)
		}
		base := filepath.Dir(path)
		for _, p := range []*string{&cfg.DataDir, &cfg.CacheDir, &cfg.FilesRoot} {
			if *p != "" && !filepath.IsAbs(*p) {
				*p = filepath.Join(base, *p)
			}
		}
	}
	// Environment overrides, convenient for containers.
	for name, p := range map[string]*string{
		"FB_DATABASE_URL": &cfg.DatabaseURL, "FB_APP_ORIGIN": &cfg.AppOrigin, "FB_SHARE_ORIGIN": &cfg.ShareOrigin,
		"FB_R2_SECRET_ACCESS_KEY": &cfg.R2.SecretAccessKey,
	} {
		if v := os.Getenv(name); v != "" {
			*p = v
		}
	}
	for i := range cfg.OIDC {
		if v := os.Getenv("FB_OIDC_" + strings.ToUpper(cfg.OIDC[i].ID) + "_CLIENT_SECRET"); v != "" {
			cfg.OIDC[i].ClientSecret = v
		}
		if len(cfg.OIDC[i].Scopes) == 0 {
			cfg.OIDC[i].Scopes = []string{"openid", "profile", "email"}
		}
		if cfg.OIDC[i].GroupsClaim == "" {
			cfg.OIDC[i].GroupsClaim = "groups"
		}
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("database_url (or FB_DATABASE_URL) is required"))
	}
	app, err := url.Parse(c.AppOrigin)
	if err != nil || app.Host == "" {
		errs = append(errs, errors.New("app_origin must be an absolute URL"))
	}
	share, err := url.Parse(c.ShareOrigin)
	if err != nil || share.Host == "" {
		errs = append(errs, errors.New("share_origin must be an absolute URL"))
	}
	if app != nil && share != nil && app.Host == share.Host {
		errs = append(errs, errors.New("app_origin and share_origin must use different hosts"))
	}
	if !c.Dev && (app != nil && app.Scheme != "https" || share != nil && share.Scheme != "https") {
		errs = append(errs, errors.New("origins must use https unless dev = true"))
	}
	if _, err := c.ProxyPrefixes(); err != nil {
		errs = append(errs, err)
	}
	if strings.TrimSpace(c.SiteName) == "" || len(c.SiteName) > 60 {
		errs = append(errs, errors.New("site_name must be 1 to 60 characters"))
	}
	if !themeColor.MatchString(c.ThemeColor) {
		errs = append(errs, errors.New(`theme_color must be a colour like "#2563eb"`))
	}
	if c.R2.Enabled() {
		if u, err := url.Parse(c.R2.Endpoint); err != nil || u.Host == "" || (u.Scheme != "https" && !c.Dev) {
			errs = append(errs, errors.New("r2.endpoint must be an https URL"))
		}
		if c.R2.Bucket == "" || c.R2.AccessKeyID == "" || c.R2.SecretAccessKey == "" {
			errs = append(errs, errors.New("r2 needs bucket, access_key_id and secret_access_key (or FB_R2_SECRET_ACCESS_KEY)"))
		}
		if c.R2.PartSize < 5<<20 || c.R2.PartSize > 5<<30 || c.R2.Threshold < 0 || c.R2.MaxPendingBytes <= 0 {
			errs = append(errs, errors.New("r2.part_size must be 5 MiB to 5 GiB, threshold not negative and max_pending_bytes positive"))
		}
		if c.R2.MaxPendingBytesPerUser < 0 {
			errs = append(errs, errors.New("r2.max_pending_bytes_per_user cannot be negative"))
		}
	}
	if c.SecurityContact != "" && !strings.HasPrefix(c.SecurityContact, "mailto:") && !strings.HasPrefix(c.SecurityContact, "https://") {
		errs = append(errs, errors.New("security_contact must start with mailto: or https://"))
	}
	if c.FilesRoot == "" {
		errs = append(errs, errors.New("files_root is required"))
	}
	if c.Shares.DropMaxBytes < 0 || c.Shares.DropMaxFiles < 0 {
		errs = append(errs, errors.New("shares.drop_max_bytes and shares.drop_max_files cannot be negative"))
	}
	if c.Shares.MaxExpiry.Duration <= 0 {
		errs = append(errs, errors.New("shares.max_expiry must be positive"))
	}
	switch c.Media.Sandbox {
	case "none":
	case "bwrap":
		if runtime.GOOS != "linux" {
			errs = append(errs, errors.New(`media.sandbox = "bwrap" requires Linux`))
		}
	case "appcontainer":
		if runtime.GOOS != "windows" {
			errs = append(errs, errors.New(`media.sandbox = "appcontainer" requires Windows`))
		}
	default:
		errs = append(errs, errors.New(`media.sandbox must be "bwrap", "appcontainer" or "none"`))
	}
	if c.Media.MemoryLimitMB < 0 || c.Media.CPUSeconds < 0 {
		errs = append(errs, errors.New("media.memory_limit_mb and media.cpu_seconds cannot be negative (0 turns a limit off)"))
	}
	if c.Media.Sandbox == "none" && !c.Dev {
		errs = append(errs, errors.New(`media.sandbox = "none" runs ffmpeg on untrusted files without isolation; use "bwrap" (Linux) or "appcontainer" (Windows)`))
	}
	seen := map[string]bool{}
	for _, o := range c.OIDC {
		if o.ID == "" || o.Issuer == "" || o.ClientID == "" {
			errs = append(errs, errors.New("oidc providers need id, issuer and client_id"))
		}
		if seen[o.ID] {
			errs = append(errs, fmt.Errorf("duplicate oidc provider id %q", o.ID))
		}
		seen[o.ID] = true
	}
	return errors.Join(errs...)
}

var themeColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// AppHost and ShareHost return the host[:port] of each origin.
func (c Config) AppHost() string   { u, _ := url.Parse(c.AppOrigin); return u.Host }
func (c Config) ShareHost() string { u, _ := url.Parse(c.ShareOrigin); return u.Host }

// defaultSandbox is bwrap on Linux and an AppContainer on Windows; elsewhere
// (development only) there is none.
func defaultSandbox() string {
	switch runtime.GOOS {
	case "linux":
		return "bwrap"
	case "windows":
		return "appcontainer"
	}
	return "none"
}

// CloudflareProxies in TrustedProxies stands for the address ranges
// Cloudflare publishes for its edge, which the server keeps current.
const CloudflareProxies = "cloudflare"

// ProxyPrefixes parses TrustedProxies (without CloudflareProxies).
func (c Config) ProxyPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range c.TrustedProxies {
		if p == CloudflareProxies {
			continue
		}
		pre, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %w", err)
		}
		out = append(out, pre.Masked())
	}
	return out, nil
}

// TrustsCloudflare reports whether TrustedProxies names CloudflareProxies.
func (c Config) TrustsCloudflare() bool {
	return slices.Contains(c.TrustedProxies, CloudflareProxies)
}
