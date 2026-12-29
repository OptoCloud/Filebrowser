package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
)

type shareView struct {
	*store.Share
	Name   string `json:"name"`
	Active bool   `json:"active"`
	// Ended says why a share that is neither revoked, expired nor used up
	// does not work (see shares.ResolveStored): endedToken or endedAccess.
	Ended string `json:"ended,omitempty"`
	HasPW bool   `json:"has_password"`
	Owner string `json:"owner,omitempty"`
}

const (
	endedToken  = "token"  // the API token it was made with was revoked or has expired
	endedAccess = "access" // its owner no longer has write access to what it shares
)

func viewShare(sh *store.Share) shareView {
	name := files.Base(sh.Path)
	if name == "" {
		name = "/"
	}
	now := time.Now()
	v := shareView{Share: sh, Name: name, HasPW: sh.PasswordHash != "",
		Active: sh.RevokedAt == nil && now.Before(sh.ExpiresAt) &&
			(sh.MaxDownloads == 0 || sh.DownloadCount < sh.MaxDownloads)}
	if v.Active && sh.TokenEnded(now) {
		v.Active, v.Ended = false, endedToken
	}
	return v
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	id := httpx.IdentityFrom(r.Context())
	owner := id.User.ID
	all := r.URL.Query().Get("all") == "1" && id.User.IsAdmin() && id.Token == nil
	if all {
		owner = 0
	}
	list, err := s.store.Shares(r.Context(), owner)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	names, owners := map[int64]string{}, map[int64]*store.User{}
	if all {
		users, err := s.store.ListUsers(r.Context())
		if err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		for _, u := range users {
			names[u.ID], owners[u.ID] = u.Username, u
		}
	}
	// A share works while its owner has write access to what it shares, so
	// the list is told by each owner's access as it is now: a link that
	// stopped with a grant is not shown as active.
	access := map[int64]*files.Access{id.User.ID: id.Access}
	out := make([]shareView, 0, len(list))
	for _, sh := range list {
		// An API token sees the shares of what it may write to, not all of
		// its user's.
		if id.Token != nil && id.Access.Perm(sh.Path) < files.PermWrite {
			continue
		}
		a, ok := access[sh.OwnerID]
		if !ok {
			if u := owners[sh.OwnerID]; u != nil && !u.Disabled {
				if a, err = files.AccessFor(r.Context(), s.store, u); err != nil {
					httpx.InternalError(w, r, err)
					return
				}
			}
			access[sh.OwnerID] = a
		}
		v := viewShare(sh)
		if v.Active && (a == nil || a.Perm(sh.Path) < files.PermWrite) {
			v.Active, v.Ended = false, endedAccess
		}
		v.Owner = names[sh.OwnerID]
		out = append(out, v)
	}
	httpx.JSON(w, http.StatusOK, out)
}

// Audit events of link names. A refused name is recorded because the
// refusal says that someone has the name: asking for many shows as much in
// the log, whatever else the requests come to.
const (
	auditShareNameRefused  = "share.name_refused"
	auditShareNameReleased = "admin.share_name_release"
)

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	var req shares.CreateRequest
	if !httpx.Decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	id := httpx.IdentityFrom(ctx)
	// Whether a link name can be had says whether someone has used it, so
	// asking for names is limited as guessing them on the share origin is:
	// here per account, which is harder to come by than an address.
	if strings.TrimSpace(req.Slug) != "" && !s.nameLimiter.Allow(userKey("name", id.User.ID), time.Now()) {
		retryAfter(w, time.Minute)
		return
	}
	sh, token, err := s.shares.Create(ctx, id, req)
	if ie, ok := errors.AsType[shares.InputError](err); ok {
		if ie == shares.ErrNameTaken {
			s.audit.Log(ctx, auditShareNameRefused, strings.ToLower(strings.TrimSpace(req.Slug)), nil)
		}
		httpx.Error(w, http.StatusBadRequest, ie.Error())
		return
	} else if errors.Is(err, shares.ErrTokenUpload) {
		httpx.ErrorCode(w, http.StatusForbidden, "token_scope", "this API token is not allowed to "+capUpload)
		return
	} else if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	s.audit.Log(ctx, audit.ShareCreated, sh.Path, map[string]any{"share_id": sh.ID, "kind": sh.Kind,
		"expires_at": sh.ExpiresAt, "password": sh.PasswordHash != "", "max_downloads": sh.MaxDownloads,
		"max_bytes": sh.MaxBytes, "max_files": sh.MaxFiles, "max_file_bytes": sh.MaxFileBytes,
		"allowed_types": sh.AllowedTypes, "single_session": sh.SingleSession, "slug": sh.Slug, "ask_name": sh.AskName})
	httpx.JSON(w, http.StatusOK, map[string]any{"share": viewShare(sh), "url": s.shares.URL(token)})
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := httpx.IdentityFrom(ctx)
	sid, ok := parseID(w, r)
	if !ok {
		return
	}
	sh, err := s.store.ShareByID(ctx, sid)
	if err != nil || (sh.OwnerID != id.User.ID && !id.User.IsAdmin()) ||
		(id.Token != nil && (sh.OwnerID != id.User.ID || id.Access.Perm(sh.Path) < files.PermWrite)) {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.store.RevokeShare(ctx, sid, time.Now()); err != nil && !errors.Is(err, store.ErrNotFound) {
		httpx.InternalError(w, r, err)
		return
	}
	s.audit.Log(ctx, audit.ShareRevoked, sh.Path, map[string]any{"share_id": sid})
	httpx.OK(w)
}

// handleAdminReleaseShareName lets go of a link name that is kept for the
// user who last used it, or for nobody since that user was deleted (see
// store.ShareNameQuarantine), so that it can be put on a new link. Links with
// the name that are still in circulation will lead to that new link, which
// is why it takes an administrator, and a recent login like the other things
// an administrator's session can leave behind.
func (s *Server) handleAdminReleaseShareName(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !requireFreshLoginTo(w, httpx.IdentityFrom(ctx), freshToRelease) {
		return
	}
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	name, err := s.store.ReleaseShareName(ctx, slug, time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "nobody holds that link name")
		return
	case errors.Is(err, store.ErrConflict):
		httpx.ErrorCode(w, http.StatusConflict, "name_in_use", "a share link is using that name: revoke the link first")
		return
	case err != nil:
		httpx.InternalError(w, r, err)
		return
	}
	s.audit.Log(ctx, auditShareNameReleased, name.Slug, map[string]any{"owner_id": name.OwnerID, "owner": name.Owner,
		"held_until": name.HeldUntil})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "name": name})
}

// Share origin (public)

// shareCard is what the preview of a share link says. Unless its owner gave
// the share a title or a note, that is the same for every link, valid or
// not: nothing of the files (names, sizes, thumbnails), and of a share with
// a password nothing at all.
func (s *Server) shareCard(r *http.Request) card {
	c := card{"Shared files", "A link shared through " + s.cfg.SiteName + "."}
	token, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/s/"), "/")
	if !s.shareLimiter.Allow(httpx.LimitKey(r.Context()), time.Now()) {
		return c
	}
	res, err := s.shares.Resolve(r.Context(), token)
	if err != nil {
		return c
	}
	if res.Share.PasswordHash != "" {
		return card{"Protected link", "A password is needed to open this link."}
	}
	if res.Share.Title != "" {
		c.title = res.Share.Title
	}
	if res.Share.Note != "" {
		c.description = res.Share.Note
	}
	return c
}

// resolveShare validates the token with per-IP rate limiting on lookups.
// requireUnlocked also enforces the password.
func (s *Server) resolveShare(w http.ResponseWriter, r *http.Request, requireUnlocked bool) *shares.Resolved {
	ctx := r.Context()
	if !s.shareLimiter.Allow(httpx.LimitKey(ctx), time.Now()) {
		retryAfter(w, time.Minute)
		return nil
	}
	res, err := s.shares.Resolve(ctx, r.PathValue("token"))
	if errors.Is(err, shares.ErrInvalid) {
		httpx.Error(w, http.StatusNotFound, "this link is invalid or has expired")
		return nil
	} else if err != nil {
		httpx.InternalError(w, r, err)
		return nil
	}
	if requireUnlocked && !s.shares.Unlocked(r, res.Share) {
		httpx.ErrorCode(w, http.StatusUnauthorized, "password_required", "password required")
		return nil
	}
	return res
}

// downloadShare resolves an unlocked download share and the share-relative
// path in ?path= (real path, confined to the share).
func (s *Server) downloadShare(w http.ResponseWriter, r *http.Request) (*shares.Resolved, string, bool) {
	res := s.resolveShare(w, r, true)
	if res == nil {
		return nil, "", false
	}
	if res.Share.Kind != "download" {
		httpx.Error(w, http.StatusNotFound, "not found")
		return nil, "", false
	}
	// A used-up link shows a new browser nothing more of the files (names,
	// thumbnails); browsers that used a download keep access, so seeking in a
	// video or listing again still works. Info still answers, so the page can
	// say why.
	if sh := res.Share; sh.MaxDownloads > 0 && sh.DownloadCount >= sh.MaxDownloads && !s.shares.Counted(r, sh) {
		httpx.ErrorCode(w, http.StatusGone, "downloads_used_up", "this link has no downloads left")
		return nil, "", false
	}
	p, err := res.Sub(r.URL.Query().Get("path"))
	if err != nil {
		httpx.FileError(w, r, err)
		return nil, "", false
	}
	return res, p, true
}

func (s *Server) handleShareInfo(w http.ResponseWriter, r *http.Request) {
	res := s.resolveShare(w, r, false)
	if res == nil {
		return
	}
	sh := res.Share
	if !s.shares.Unlocked(r, sh) {
		// Nothing about a locked share, not even its name, before the password.
		httpx.JSON(w, http.StatusOK, map[string]any{"needs_password": true, "unlocked": false})
		return
	}
	if sh.Kind == "upload" {
		if ok, err := s.shares.Session(r.Context(), w, r, sh); err != nil {
			httpx.InternalError(w, r, err)
			return
		} else if !ok {
			httpx.ErrorCode(w, http.StatusForbidden, "in_use", "this link is in use in another browser")
			return
		}
	}
	info := map[string]any{
		"name":           files.Base(sh.Path),
		"kind":           sh.Kind,
		"is_dir":         sh.IsDir,
		"expires_at":     sh.ExpiresAt,
		"needs_password": sh.PasswordHash != "",
		"unlocked":       true,
		"title":          sh.Title,
		"note":           sh.Note,
	}
	if !sh.IsDir {
		if fi, err := s.files.FS.Stat(res.Root); err == nil {
			info["size"] = fi.Size()
			info["mime"] = files.MimeType(fi.Name())
		}
	}
	if sh.MaxDownloads > 0 {
		info["downloads_left"] = max(sh.MaxDownloads-sh.DownloadCount, 0)
	}
	if sh.Kind == "upload" {
		// What the link still accepts, so the page can say so before a
		// file is sent; -1 is no limit.
		lim := s.shares.Limits(sh)
		info["ask_name"] = sh.AskName
		if s.r2 != nil {
			info["r2_threshold"], info["r2_max_bytes"] = s.cfg.R2.Threshold, s.r2.LinkMaxBytes()
		}
		info["max_file_bytes"], info["allowed_types"] = lim.FileBytes, lim.Types
		info["bytes_left"], info["files_left"] = int64(-1), -1
		if lim.Bytes > 0 {
			info["bytes_left"] = max(lim.Bytes-sh.UploadBytes, 0)
		}
		if lim.Files > 0 {
			info["files_left"] = max(lim.Files-sh.UploadFiles, 0)
		}
	}
	httpx.JSON(w, http.StatusOK, info)
}

func (s *Server) handleShareUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	res := s.resolveShare(w, r, false)
	if res == nil {
		return
	}
	ctx := r.Context()
	// Per client and per share: the share limit stops guessing spread over
	// many addresses, with a short cap so it cannot lock the link out for long.
	client := s.loginBackoff.Slot("share:" + httpx.LimitKey(ctx))
	share := s.shareBackoff.Slot(userKey("share", res.Share.ID))
	if d := auth.Reserve(time.Now(), client, share); d > 0 {
		retryAfter(w, d)
		return
	}
	if !s.shares.Unlock(w, res.Share, req.Password) {
		s.audit.LogUser(ctx, nil, audit.ShareUnlockFail, res.Share.Path, map[string]any{"share_id": res.Share.ID})
		httpx.Error(w, http.StatusUnauthorized, "wrong password")
		return
	}
	client.Refund()
	share.Refund()
	httpx.OK(w)
}

func (s *Server) handleShareList(w http.ResponseWriter, r *http.Request) {
	res, p, ok := s.downloadShare(w, r)
	if !ok {
		return
	}
	if !res.Share.IsDir {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	entries, _, err := s.files.FS.List(res.Access, p)
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	visible := entries[:0]
	for _, e := range entries {
		// Hide symlinks that lead outside the share.
		if real, err := s.files.FS.Resolve(e.Path); err == nil && res.Allow(real) {
			e.Path = res.Rel(e.Path)
			visible = append(visible, e)
		}
	}
	entries = visible
	httpx.JSON(w, http.StatusOK, map[string]any{"path": res.Rel(p), "entries": entries})
}

// countDownload counts a download against the share limit. Each browser is
// counted once per share (tracked with a signed cookie), so previewing and then
// downloading, seeking in a video or resuming uses one download. Any other
// request, whatever its Range header, is a new download.
func (s *Server) countDownload(w http.ResponseWriter, r *http.Request, res *shares.Resolved, target string) bool {
	if s.shares.Counted(r, res.Share) {
		return true
	}
	ok, err := s.store.CountShareDownload(r.Context(), res.Share.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return false
	}
	if !ok {
		httpx.Error(w, http.StatusGone, "download limit reached")
		return false
	}
	s.shares.MarkCounted(w, res.Share)
	s.audit.LogUser(r.Context(), &res.Owner.ID, audit.ShareAccess, target, map[string]any{"share_id": res.Share.ID})
	return true
}

func (s *Server) handleShareFile(w http.ResponseWriter, r *http.Request) {
	res, p, ok := s.downloadShare(w, r)
	if !ok {
		return
	}
	if fi, err := s.files.FS.Stat(p); err != nil {
		httpx.FileError(w, r, err)
		return
	} else if fi.IsDir() {
		httpx.FileError(w, r, files.ErrIsDir)
		return
	}
	if r.Method == http.MethodGet && !s.countDownload(w, r, res, p) {
		return
	}
	// The share page itself may frame the PDF preview.
	serveFile(w, r, s.files.FS, p, fileOpts{inline: r.URL.Query().Get("inline") == "1", allowPDF: true, frameAncestors: "'self'"})
}

func (s *Server) handleShareZip(w http.ResponseWriter, r *http.Request) {
	res := s.resolveShare(w, r, true)
	if res == nil {
		return
	}
	if res.Share.Kind != "download" {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	var paths []string
	raw := r.URL.Query()["paths"]
	if len(raw) == 0 {
		raw = []string{""}
	}
	for _, rp := range raw {
		p, err := res.Sub(rp)
		if err != nil {
			httpx.FileError(w, r, err)
			return
		}
		if _, err := s.files.FS.Stat(p); err != nil {
			httpx.FileError(w, r, err)
			return
		}
		paths = append(paths, p)
	}
	if !s.countDownload(w, r, res, res.Share.Path) {
		return
	}
	// While the zip is made: the link is not revoked or expired, its owner
	// can still read what it shares, and that is still what is being sent.
	valid := func() error {
		now, err := s.shares.Refresh(r.Context(), res)
		if err != nil {
			return err
		}
		for _, p := range paths {
			if !now.Allow(p) {
				return files.ErrForbidden
			}
		}
		res = now
		return nil
	}
	s.serveZip(w, r, paths, func(real string) bool { return res.Allow(real) }, valid)
}

func (s *Server) handleShareThumb(w http.ResponseWriter, r *http.Request) {
	if res, p, ok := s.downloadShare(w, r); ok {
		// Making the thumbnail counts against the link's owner, not the visitor.
		s.serveThumb(w, mediaOnBehalfOf(r, res.Share.OwnerID), p)
	}
}

// handleSignedLink serves a file via a short-lived HMAC-signed URL (external
// players, PDF previews). The user's access is re-checked on every request.
func (s *Server) handleSignedLink(w http.ResponseWriter, r *http.Request) {
	// Bearer-token URLs must never be stored by browsers or intermediaries.
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	if !s.shareLimiter.Allow(httpx.LimitKey(ctx), time.Now()) {
		retryAfter(w, time.Minute)
		return
	}
	link, err := s.shares.VerifyLink(r.PathValue("token"))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "link expired")
		return
	}
	sess, err := s.store.SessionByHash(ctx, link.Session)
	if err != nil || sess.UserID != link.UserID || !s.sessions.Live(sess) {
		httpx.Error(w, http.StatusNotFound, "link expired")
		return
	}
	user, err := s.store.UserByID(ctx, link.UserID)
	if err != nil || user.Disabled {
		httpx.Error(w, http.StatusNotFound, "link expired")
		return
	}
	a, err := files.AccessFor(ctx, s.store, user)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	p, err := files.Clean(link.Path)
	if err == nil {
		p, err = s.files.FS.Authorize(a, p, files.PermRead)
	}
	// The link is for the file it was made for: one since uploaded, moved or
	// restored to the same path is not served.
	if err != nil || !s.shares.SameFile(link, p) {
		httpx.Error(w, http.StatusNotFound, "link expired")
		return
	}
	if link.Variant != "" {
		if s.media == nil {
			http.NotFound(w, r)
			return
		}
		f, err := s.media.OpenVariant(ctx, p, link.Variant)
		if err != nil {
			httpx.FileError(w, r, err)
			return
		}
		httpx.UserContentHeaders(w, "video/mp4", true, files.Base(p)+".mp4")
		serveOpened(w, r, f)
		return
	}
	// The app's preview iframe may frame a PDF.
	serveFile(w, r, s.files.FS, p, fileOpts{inline: link.Inline, allowPDF: true, frameAncestors: s.cfg.AppOrigin})
}
