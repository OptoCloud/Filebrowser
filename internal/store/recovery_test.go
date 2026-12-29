package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

func random(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newUser(t *testing.T, st *store.Store, name, role string) *store.User {
	t.Helper()
	u, err := st.CreateUser(context.Background(), name, "hash", role, 0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// newSession starts a session of the user and returns what names it.
func newSession(t *testing.T, st *store.Store, u *store.User) []byte {
	t.Helper()
	now := time.Now()
	sess := &store.Session{IDHash: random(t), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
		IP: "192.0.2.1", AuthMethod: "password", AuthAt: now}
	if err := st.CreateSession(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	return sess.IDHash
}

// A sessionWrite is something a session of a user leaves on the account that
// outlives it, stored the way the server stores it.
type sessionWrite struct {
	name string
	// prepare is what has to be there before the write.
	prepare func(t *testing.T, st *store.Store, u *store.User)
	// write stores it as asked for by session.
	write func(st *store.Store, u *store.User, session []byte) error
	// left reports how many of them work on the account now.
	left func(t *testing.T, st *store.Store, u *store.User) int
}

var totpSecret = []byte("an encrypted secret that is pending")

func sessionWrites(t *testing.T) []sessionWrite {
	ctx := context.Background()
	return []sessionWrite{
		{
			name: "API token",
			write: func(st *store.Store, u *store.User, session []byte) error {
				return st.CreateAPITokenBy(ctx, session, &store.APIToken{UserID: u.ID, Name: "script", TokenHash: random(t),
					Hint: "fbt_abcd", Paths: []string{""}, Caps: []string{"read"}})
			},
			left: func(t *testing.T, st *store.Store, u *store.User) int {
				t.Helper()
				toks, err := st.APITokens(ctx, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				for _, tok := range toks {
					if tok.RevokedAt == nil {
						n++
					}
				}
				return n
			},
		},
		{
			name: "linked identity",
			write: func(st *store.Store, u *store.User, session []byte) error {
				return st.LinkOIDCBy(ctx, u.ID, session, "https://idp", "intruder")
			},
			left: func(t *testing.T, st *store.Store, u *store.User) int {
				t.Helper()
				ids, err := st.OIDCIdentities(ctx, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				return len(ids)
			},
		},
		{
			name: "security key",
			write: func(st *store.Store, u *store.User, session []byte) error {
				return st.AddWebAuthnCredentialBy(ctx, session, &store.WebAuthnCredential{ID: random(t), UserID: u.ID,
					Name: "key", Credential: json.RawMessage(`{}`)})
			},
			left: func(t *testing.T, st *store.Store, u *store.User) int {
				t.Helper()
				keys, err := st.WebAuthnCredentials(ctx, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				return len(keys)
			},
		},
		{
			name: "invite",
			write: func(st *store.Store, u *store.User, session []byte) error {
				return st.CreateInviteBy(ctx, u.ID, session, &store.Invite{TokenHash: random(t), Role: "admin",
					ExpiresAt: time.Now().Add(time.Hour)})
			},
			left: func(t *testing.T, st *store.Store, u *store.User) int {
				t.Helper()
				all, err := st.Invites(ctx)
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				for _, inv := range all {
					if inv.CreatedBy != nil && *inv.CreatedBy == u.ID {
						n++
					}
				}
				return n
			},
		},
		{
			name: "authenticator app",
			prepare: func(t *testing.T, st *store.Store, u *store.User) {
				t.Helper()
				if err := st.SetTOTPPending(ctx, u.ID, totpSecret); err != nil {
					t.Fatal(err)
				}
			},
			write: func(st *store.Store, u *store.User, session []byte) error {
				return st.EnableTOTPBy(ctx, u.ID, session, totpSecret, 1)
			},
			left: func(t *testing.T, st *store.Store, u *store.User) int {
				t.Helper()
				got, err := st.UserByID(ctx, u.ID)
				if err != nil {
					t.Fatal(err)
				}
				if got.TOTPEnabled() {
					return 1
				}
				return 0
			},
		},
	}
}

// takeBack is a recovery that takes everything a sessionWrite can leave.
func takeBack(st *store.Store, u *store.User) error {
	rv := store.RevokeAccess
	rv.OIDC, rv.SecondFactors = true, true
	_, err := st.Recover(context.Background(), u.ID, store.Recovery{Revoke: rv}, time.Now())
	return err
}

// What a session asks to be stored is stored for a session that stands, and
// refused once access to the account was taken back, the user was disabled,
// or for a session that is not the user's.
func TestSessionWritesNeedTheirSession(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	for i, w := range sessionWrites(t) {
		t.Run(w.name, func(t *testing.T) {
			u := newUser(t, st, "user"+string(rune('a'+i)), "admin")
			other := newUser(t, st, "other"+string(rune('a'+i)), "admin")
			prepare := func() {
				if w.prepare != nil {
					w.prepare(t, st, u)
				}
			}
			prepare()
			session := newSession(t, st, u)
			if err := w.write(st, u, session); err != nil {
				t.Fatalf("with a session that stands: %v", err)
			}
			if n := w.left(t, st, u); n != 1 {
				t.Fatalf("%d stored for a session that stands", n)
			}
			if err := takeBack(st, u); err != nil {
				t.Fatal(err)
			}
			if n := w.left(t, st, u); n != 0 {
				t.Fatalf("%d left by the recovery", n)
			}

			// The session the recovery ended, one of another user, and none.
			prepare()
			for name, hash := range map[string][]byte{"ended": session, "another user's": newSession(t, st, other), "no": nil} {
				if err := w.write(st, u, hash); !errors.Is(err, store.ErrSessionEnded) {
					t.Fatalf("with %s session: %v", name, err)
				}
			}
			// A user who was disabled without their sessions being ended.
			session = newSession(t, st, u)
			disabled := true
			if err := st.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: &disabled}); err != nil {
				t.Fatal(err)
			}
			if err := w.write(st, u, session); !errors.Is(err, store.ErrSessionEnded) {
				t.Fatalf("for a disabled user: %v", err)
			}
			if n := w.left(t, st, u); n != 0 {
				t.Fatalf("%d stored without a session that stands", n)
			}
		})
	}
}

// lockWaiters counts the statements that are waiting for a lock.
func lockWaiters(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A write that arrives while a recovery is under way waits for it (the row it
// adds refers to the user, whose row the recovery has locked) and so would be
// stored after everything was revoked. It is refused when its turn comes.
func TestSessionWriteBehindRecoveryIsRefused(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	for i, w := range sessionWrites(t) {
		t.Run(w.name, func(t *testing.T) {
			u := newUser(t, st, "user"+string(rune('a'+i)), "admin")
			if w.prepare != nil {
				w.prepare(t, st, u)
			}
			session := newSession(t, st, u)

			// The recovery as far as it matters here: it holds the user's row
			// and has ended the sessions, and has not committed.
			tx, err := st.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			var one int
			if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, u.ID).Scan(&one); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, u.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- w.write(st, u, session) }()
			for deadline := time.Now().Add(10 * time.Second); lockWaiters(t, st) == 0; {
				select {
				case err := <-done:
					t.Fatalf("the write did not wait for the recovery: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("the write never came to wait")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, store.ErrSessionEnded) {
				t.Fatalf("the write behind the recovery: %v", err)
			}
			if n := w.left(t, st, u); n != 0 {
				t.Fatalf("%d stored after the recovery", n)
			}
		})
	}
}

// Whichever of a recovery and a write gets to the account first, nothing of
// the write is left when both are done.
func TestRecoveryRacingSessionWrite(t *testing.T) {
	st := storetest.New(t)
	rounds := 30
	if testing.Short() {
		rounds = 5
	}
	for i, w := range sessionWrites(t) {
		t.Run(w.name, func(t *testing.T) {
			u := newUser(t, st, "user"+string(rune('a'+i)), "admin")
			stored, refused := 0, 0
			for range rounds {
				if w.prepare != nil {
					w.prepare(t, st, u)
				}
				session := newSession(t, st, u)
				var wg sync.WaitGroup
				var werr, rerr error
				start := make(chan struct{})
				wg.Go(func() { <-start; werr = w.write(st, u, session) })
				wg.Go(func() { <-start; rerr = takeBack(st, u) })
				close(start)
				wg.Wait()
				switch {
				case rerr != nil:
					t.Fatalf("recovery: %v", rerr)
				case werr == nil:
					stored++
				case errors.Is(werr, store.ErrSessionEnded):
					refused++
				default:
					t.Fatalf("write: %v", werr)
				}
				if n := w.left(t, st, u); n != 0 {
					t.Fatalf("%d left after a recovery and a write at once (write: %v)", n, werr)
				}
			}
			t.Logf("stored and then revoked %d times, refused %d times", stored, refused)
		})
	}
}

// A pending TOTP secret is enabled only while it is the one that is pending.
func TestEnableTOTPNeedsThePendingSecret(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u := newUser(t, st, "user", "user")
	session := newSession(t, st, u)
	enabled := func() bool {
		t.Helper()
		got, err := st.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.TOTPEnabled()
	}
	// None is pending, and then another one is.
	if err := st.EnableTOTPBy(ctx, u.ID, session, totpSecret, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("with no secret pending: %v", err)
	}
	if err := st.SetTOTPPending(ctx, u.ID, []byte("a later secret")); err != nil {
		t.Fatal(err)
	}
	if err := st.EnableTOTPBy(ctx, u.ID, session, totpSecret, 1); !errors.Is(err, store.ErrNotFound) || enabled() {
		t.Fatalf("with another secret pending: %v, enabled %v", err, enabled())
	}
	if err := st.EnableTOTPBy(ctx, u.ID, session, []byte("a later secret"), 1); err != nil || !enabled() {
		t.Fatalf("with the pending secret: %v, enabled %v", err, enabled())
	}
}

// A recovery that a session of the user asks for (a new password, "log out
// everywhere") is carried out for a session that stands, and changes nothing
// for one that another recovery has ended.
func TestRecoveryBySessionNeedsTheSession(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u := newUser(t, st, "user", "user")
	other := newUser(t, st, "other", "user")
	intruder, owner := newSession(t, st, u), newSession(t, st, u)
	password := func() string {
		t.Helper()
		got, err := st.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.PasswordHash
	}
	change := func(session []byte, hash string) error {
		_, err := st.Recover(ctx, u.ID, store.Recovery{Password: &hash, Revoke: store.RevokeAccess, BySession: session}, time.Now())
		return err
	}
	// The owner's change ends the other session; what that one asks for
	// afterwards is refused, as is what a session of another user asks for.
	if err := change(owner, "the owner's"); err != nil {
		t.Fatal(err)
	}
	newSession(t, st, u) // the one the change is answered with
	for name, session := range map[string][]byte{"ended": intruder, "another user's": newSession(t, st, other), "no": {}} {
		if err := change(session, "the intruder's"); !errors.Is(err, store.ErrSessionEnded) {
			t.Fatalf("a new password by %s session: %v", name, err)
		}
	}
	if got := password(); got != "the owner's" {
		t.Fatalf("password hash = %q", got)
	}
	if list, err := st.UserSessions(ctx, u.ID); err != nil || len(list) != 1 {
		t.Fatalf("the refused recovery ended sessions: %d left, %v", len(list), err)
	}
	// Not asked for by a session (the command line, an administrator).
	if _, err := st.Recover(ctx, u.ID, store.Recovery{Revoke: store.RevokeAccess}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A disabled user's session asks for nothing.
	owner = newSession(t, st, u)
	disabled := true
	if err := st.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if err := change(owner, "anything"); !errors.Is(err, store.ErrSessionEnded) || password() != "the owner's" {
		t.Fatalf("a new password for a disabled user: %v", err)
	}
}

// Two password changes that were both let in: the second to get to the
// account finds its session ended by the first, whichever that is.
func TestPasswordChangesRacing(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u := newUser(t, st, "user", "user")
	rounds := 30
	if testing.Short() {
		rounds = 5
	}
	for range rounds {
		sessions := [2][]byte{newSession(t, st, u), newSession(t, st, u)}
		hashes := [2]string{"the owner's", "the intruder's"}
		var errs [2]error
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 2 {
			wg.Go(func() {
				<-start
				_, errs[i] = st.Recover(ctx, u.ID, store.Recovery{Password: &hashes[i], Revoke: store.RevokeAccess,
					BySession: sessions[i]}, time.Now())
			})
		}
		close(start)
		wg.Wait()
		won := -1
		for i, err := range errs {
			switch {
			case err == nil && won < 0:
				won = i
			case err == nil:
				t.Fatal("both password changes were carried out")
			case !errors.Is(err, store.ErrSessionEnded):
				t.Fatal(err)
			}
		}
		if won < 0 {
			t.Fatal("neither password change was carried out")
		}
		if got, err := st.UserByID(ctx, u.ID); err != nil || got.PasswordHash != hashes[won] {
			t.Fatalf("the password is not the one of the change that was carried out: %v", err)
		}
	}
}
