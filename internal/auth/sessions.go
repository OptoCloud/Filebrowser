package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"filebrowser/internal/store"
)

var ErrNoSession = errors.New("no valid session")

// ErrLoginExpired reports a login that cannot end in a session any more:
// access to the account was taken back (a new password, a reset, "log out
// everywhere") while it was under way.
var ErrLoginExpired = errors.New("login expired")

type Sessions struct {
	Store    *store.Store
	Keys     *Keys
	Idle     time.Duration
	Absolute time.Duration
	// Secure enables the __Host- prefix and the Secure attribute (off only in dev).
	Secure bool
	Now    func() time.Time
}

func (m *Sessions) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Sessions) CookieName() string { return CookieName(m.Secure, "session", "fb_session") }

// Create starts a new session for a user who has just logged in, replacing
// (rotating) any session presented in r. epoch is the user's AuthEpoch as it
// was when the login began; if it has changed since, the answer is
// ErrLoginExpired (see store.StartSession).
func (m *Sessions) Create(ctx context.Context, w http.ResponseWriter, r *http.Request, userID, epoch int64, method string, mfa bool, ip string) (*store.Session, error) {
	now := m.now()
	return m.start(ctx, w, r, &store.Session{UserID: userID, AuthMethod: method, MFA: mfa, IP: ip,
		AuthAt: now, ExpiresAt: now.Add(m.Absolute)}, epoch)
}

// Renew starts the session that takes the place of old after a change to the
// account (a new password, a second factor enrolled). It is the same login
// under a new identifier: it keeps the time and the method of that login and
// its absolute timeout, so replacing a session never makes it count as
// recently authenticated or live longer. epoch is the user's AuthEpoch that
// the new session stands on, as for Create.
func (m *Sessions) Renew(ctx context.Context, w http.ResponseWriter, r *http.Request, old *store.Session, epoch int64, mfa bool, ip string) (*store.Session, error) {
	return m.start(ctx, w, r, &store.Session{UserID: old.UserID, AuthMethod: old.AuthMethod, MFA: mfa, IP: ip,
		AuthAt: old.AuthAt, ExpiresAt: old.ExpiresAt}, epoch)
}

// start stores sess under a new identifier and sets its cookie, ending any
// session presented in r.
func (m *Sessions) start(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *store.Session, epoch int64) (*store.Session, error) {
	if c, err := r.Cookie(m.CookieName()); err == nil {
		_ = m.Store.DeleteSession(ctx, m.Keys.HashToken(c.Value))
	}
	token := NewToken(32)
	now := m.now()
	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	sess.IDHash = m.Keys.HashToken(token)
	sess.CreatedAt, sess.LastSeenAt, sess.UserAgent = now, now, ua
	if err := m.Store.StartSession(ctx, sess, epoch); errors.Is(err, store.ErrNotFound) {
		m.ClearCookie(w) // the session presented, if any, has ended
		return nil, ErrLoginExpired
	} else if err != nil {
		return nil, err
	}
	SetCookie(w, Cookie{Name: m.CookieName(), Value: token, Expires: sess.ExpiresAt, SameSite: http.SameSiteStrictMode}, m.Secure)
	return sess, nil
}

// Lookup validates the session cookie and returns the session and its user.
func (m *Sessions) Lookup(ctx context.Context, r *http.Request) (*store.Session, *store.User, error) {
	c, err := r.Cookie(m.CookieName())
	if err != nil || len(c.Value) < 40 || len(c.Value) > 64 {
		return nil, nil, ErrNoSession
	}
	hash := m.Keys.HashToken(c.Value)
	sess, err := m.Store.SessionByHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNoSession
	} else if err != nil {
		return nil, nil, err
	}
	if !m.Live(sess) {
		_ = m.Store.DeleteSession(ctx, hash)
		return nil, nil, ErrNoSession
	}
	user, err := m.Store.UserByID(ctx, sess.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNoSession
	} else if err != nil {
		return nil, nil, err
	}
	if user.Disabled {
		_ = m.Store.DeleteSession(ctx, hash)
		return nil, nil, ErrNoSession
	}
	if now := m.now(); now.Sub(sess.LastSeenAt) > time.Minute {
		_ = m.Store.TouchSession(ctx, hash, now)
		sess.LastSeenAt = now
	}
	return sess, user, nil
}

// Live reports whether sess is within its absolute and idle timeouts. Rows
// past them stay in the database until looked up or swept, so whatever
// stands on a session other than its cookie (a signed link, an account link
// in progress) asks here.
func (m *Sessions) Live(sess *store.Session) bool {
	now := m.now()
	return !now.After(sess.ExpiresAt) && now.Sub(sess.LastSeenAt) <= m.Idle
}

// Destroy deletes the session in r and clears the cookie.
func (m *Sessions) Destroy(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(m.CookieName()); err == nil {
		_ = m.Store.DeleteSession(ctx, m.Keys.HashToken(c.Value))
	}
	m.ClearCookie(w)
}

func (m *Sessions) ClearCookie(w http.ResponseWriter) {
	ClearCookie(w, m.CookieName(), m.Secure, http.SameSiteStrictMode)
}

// PublicID is the identifier shown to users for a session (hex of the hash).
func PublicID(hash []byte) string { return hex.EncodeToString(hash) }

func ParsePublicID(id string) ([]byte, error) {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid session id")
	}
	return b, nil
}
