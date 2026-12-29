// Package server wires HTTP routes for the app and share origins.
package server

import (
	"io/fs"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/media"
	"filebrowser/internal/metrics"
	"filebrowser/internal/r2"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
	"filebrowser/internal/uploads"
	"filebrowser/internal/webhooks"
)

// Deps are the services the server needs.
type Deps struct {
	Config config.Config
	Store  *store.Store
	Keys   *auth.Keys
	Files  *files.Service
	Media  *media.Service
	Web    fs.FS
	Now    func() time.Time
}

type Server struct {
	cfg      config.Config
	store    *store.Store
	keys     *auth.Keys
	sessions *auth.Sessions
	oidc     *auth.OIDC
	webauthn *auth.WebAuthn
	files    *files.Service
	media    *media.Service
	shares   *shares.Service
	uploads  *uploads.Uploads
	audit    *audit.Logger
	static   *static

	loginBackoff *auth.Backoff
	// accountBackoff slows distributed guessing against one account without
	// allowing a lockout: many free attempts and a short cap.
	accountBackoff *auth.Backoff
	totpBackoff    *auth.Backoff
	// shareBackoff limits password guesses per share across all clients.
	shareBackoff *auth.Backoff
	shareLimiter *auth.RateLimiter
	// nameLimiter bounds the link names one account can ask for.
	nameLimiter  *auth.RateLimiter
	dropLimiter  *auth.RateLimiter
	tokenLimiter *auth.RateLimiter
	// reportLimiter bounds the policy violation reports logged per client.
	reportLimiter *auth.RateLimiter
	// oidcDenyLimit bounds the refused provider logins recorded per client.
	oidcDenyLimit *auth.RateLimiter
	// hookTestLimit bounds the test pings a user can have sent.
	hookTestLimit *auth.RateLimiter
	hooks         *webhooks.Dispatcher
	passwords     *auth.PasswordPolicy
	sizes         sizeCache
	// Metrics counts what the server does (see MetricsListen).
	Metrics *metrics.Registry
	// r2 is the upload bucket, or nil when none is configured.
	r2           *uploads.R2
	inviteLimit  *auth.RateLimiter
	passkeyLimit *auth.RateLimiter
	// ceremonyLimit caps the security-key ceremonies one user can start: they
	// share a bounded pool, which one account must not be able to fill.
	ceremonyLimit *auth.RateLimiter
	pending       *pendingLogins
	// zipRecheck is how often a zip download is checked against what
	// authorized it, and zipStall how long its reader may take nothing (see
	// serveZip); bodyStall is how long an upload's body may stand still (see
	// stallReader). Fields so that tests need not wait for them.
	zipRecheck, zipStall, bodyStall time.Duration

	// proxies are the trusted proxies: staticProxies from the configuration
	// and, if it names them, Cloudflare's ranges as of cloudflareAt.
	proxies       atomic.Pointer[[]netip.Prefix]
	staticProxies []netip.Prefix
	cloudflareAt  time.Time
	proxyWarning  sync.Once

	appMux   *http.ServeMux
	shareMux *http.ServeMux
	// Routes records every registered app route for tests (deny-by-default checks).
	Routes []RouteInfo
}

func New(d Deps) (*Server, error) {
	cfg := d.Config
	secure := !cfg.Dev
	s := &Server{
		cfg:   cfg,
		store: d.Store,
		keys:  d.Keys,
		sessions: &auth.Sessions{
			Store: d.Store, Keys: d.Keys, Secure: secure, Now: d.Now,
			Idle: cfg.Session.IdleTimeout.Duration, Absolute: cfg.Session.AbsoluteTimeout.Duration,
		},
		oidc:  auth.NewOIDC(cfg.OIDC, cfg.AppOrigin, d.Keys, secure),
		files: d.Files,
		media: d.Media,
		audit: &audit.Logger{Store: d.Store},
		shares: &shares.Service{
			Store: d.Store, Keys: d.Keys, Files: d.Files, Secure: secure, ShareOrigin: cfg.ShareOrigin,
			DefaultExpiry: cfg.Shares.DefaultExpiry.Duration, MaxExpiry: cfg.Shares.MaxExpiry.Duration,
			DropMaxBytes: cfg.Shares.DropMaxBytes, DropMaxFiles: cfg.Shares.DropMaxFiles, UploadMaxSize: cfg.Uploads.MaxSize,
		},
		loginBackoff:   loginFailures.new(),
		accountBackoff: accountFailures.new(),
		totpBackoff:    totpFailures.new(),
		shareBackoff:   sharePasswordFailures.new(),
		shareLimiter:   shareLookups.limiter(),
		nameLimiter:    shareNames.limiter(),
		dropLimiter:    dropUploads.limiter(),
		tokenLimiter:   badTokens.limiter(),
		reportLimiter:  policyReports.limiter(),
		oidcDenyLimit:  oidcDenials.limiter(),
		hookTestLimit:  hookTests.limiter(),
		inviteLimit:    inviteLookups.limiter(),
		passkeyLimit:   passkeyLogins.limiter(),
		ceremonyLimit:  ceremonies.limiter(),
		pending:        newPendingLogins(),
		zipRecheck:     zipRecheck,
		zipStall:       zipStallTimeout,
		bodyStall:      bodyStallTimeout,
		appMux:         http.NewServeMux(),
		shareMux:       http.NewServeMux(),
	}
	// Snapshots are read by the versions handlers only, never browsed.
	files.ReserveSnapshots(cfg.SnapshotsDir)
	if s.shares.DefaultExpiry <= 0 || s.shares.DefaultExpiry > s.shares.MaxExpiry {
		s.shares.DefaultExpiry = s.shares.MaxExpiry
	}
	up, err := uploads.New(d.Files, s.shares, s.audit, cfg.AppOrigin, cfg.ShareOrigin, cfg.Uploads.MaxSize,
		func(ip string) bool { return s.shareLimiter.Allow(ip, time.Now()) },
		func(ip string) bool { return s.dropLimiter.Allow(ip, time.Now()) })
	if err != nil {
		return nil, err
	}
	s.uploads = up
	if cfg.R2.Enabled() {
		client, err := r2.New(cfg.R2.Endpoint, cfg.R2.Bucket, r2.Credentials{
			AccessKeyID: cfg.R2.AccessKeyID, SecretAccessKey: cfg.R2.SecretAccessKey, Region: cfg.R2.Region})
		if err != nil {
			return nil, err
		}
		s.r2 = up.EnableR2(client, cfg.R2)
	}
	if s.webauthn, err = auth.NewWebAuthn(cfg.AppOrigin); err != nil {
		return nil, err
	}
	if s.staticProxies, err = cfg.ProxyPrefixes(); err != nil {
		return nil, err
	}
	s.setProxies(nil)
	if cfg.TrustsCloudflare() {
		s.loadCloudflareRanges()
	}
	if s.static, err = newStatic(d.Web, cfg); err != nil {
		return nil, err
	}
	s.static.shareCard = s.shareCard
	s.passwords = &auth.PasswordPolicy{Pwned: cfg.CheckPwnedPasswords}
	s.Metrics = &metrics.Registry{}
	s.Metrics.Describe("filebrowser_http_requests_total", "Requests answered, by origin and status class.")
	s.Metrics.Describe("filebrowser_http_response_bytes_total", "Bytes sent in responses.")
	s.Metrics.Describe("filebrowser_uploads_total", "Files received, by the app (also API tokens) or through drop links.")
	s.Metrics.Describe("filebrowser_upload_bytes_total", "Bytes of the files received.")
	s.Metrics.Describe("filebrowser_logins_total", "Logins and failed login attempts (any factor).")
	s.Metrics.Describe("filebrowser_share_downloads_total", "Downloads counted through share links.")
	s.Metrics.Describe("filebrowser_shares_created_total", "Share links made.")
	s.hooks = webhooks.New(d.Store, d.Keys)
	s.audit.Notify = s.notifyHooks
	s.routes()
	return s, nil
}

// Handler returns the root handler, dispatching on Host.
func (s *Server) Handler() http.Handler {
	appHost, shareHost := s.cfg.AppHost(), s.cfg.ShareHost()
	app := s.csrf(s.cfg.AppOrigin, s.appMux)
	share := s.csrf(s.cfg.ShareOrigin, s.shareMux)
	return s.withIP(s.recoverer(s.logRequests(s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.ToLower(r.Host) {
		case appHost:
			app.ServeHTTP(w, r)
		case shareHost:
			share.ServeHTTP(w, r)
		default:
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
		}
	})))))
}

// HTTPServer is the server that answers on addr with Handler.
//
// ReadTimeout is how long any request has to arrive, body and all. Uploads
// move that deadline along as their data comes in (see stallReader); nothing
// else is given longer by default, so no handler can be held open on a body
// that is dripped or never sent. It ends with the body: the server clears it
// before it waits for the response to be written, so it does not cut
// downloads and media streams short, which is also why there is no
// WriteTimeout (a zip sets its own, see serveZip).
func (s *Server) HTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       bodyReadTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
