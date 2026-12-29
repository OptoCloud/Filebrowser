package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// newShare is a download link of the user's that expires in a week.
func newShare(t *testing.T, u *store.User, slug string) *store.Share {
	t.Helper()
	return &store.Share{TokenHash: random(t), OwnerID: u.ID, Path: u.Username + "/a.txt", Kind: "download",
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour), Slug: slug}
}

func mustShare(t *testing.T, st *store.Store, sh *store.Share) *store.Share {
	t.Helper()
	if err := st.CreateShare(context.Background(), sh); err != nil {
		t.Fatal(err)
	}
	return sh
}

func shareCount(t *testing.T, st *store.Store, u *store.User) int {
	t.Helper()
	list, err := st.Shares(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// heldUntil reads a link name as it is kept: whose it is and until when.
func heldUntil(t *testing.T, st *store.Store, slug string) (owner *int64, until time.Time, ok bool) {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(), `SELECT owner_id, held_until FROM share_names WHERE slug = $1`, slug)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, time.Time{}, false
	}
	if err := rows.Scan(&owner, &until); err != nil {
		t.Fatal(err)
	}
	return owner, until, true
}

// A name that cannot be had leaves no share behind, and a share that cannot
// be stored fails in the same way whether its name could be had or not: the
// failure does not tell a name someone has from one that is free.
func TestCreateShareNameIsAskedForLast(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	a, b := newUser(t, st, "ann", "user"), newUser(t, st, "bob", "user")

	// In use by its owner, and then kept for them after the link is revoked.
	live := mustShare(t, st, newShare(t, a, "press-kit"))
	for _, state := range []string{"in use", "kept"} {
		if err := st.CreateShare(ctx, newShare(t, b, "press-kit")); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("a name that is %s: %v", state, err)
		}
		if n := shareCount(t, st, b); n != 0 {
			t.Fatalf("asking for a name that is %s left %d shares", state, n)
		}
		if err := st.RevokeShare(ctx, live.ID, time.Now()); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
	if owner, _, ok := heldUntil(t, st, "press-kit"); !ok || owner == nil || *owner != a.ID {
		t.Fatalf("the name is no longer its user's: %v %v", owner, ok)
	}

	// A count the column cannot hold.
	unstorable := func(slug string) error {
		sh := newShare(t, b, slug)
		sh.MaxDownloads = 3_000_000_000
		return st.CreateShare(ctx, sh)
	}
	taken, free := unstorable("press-kit"), unstorable("nobody-has-this")
	if taken == nil || free == nil || errors.Is(taken, store.ErrConflict) || errors.Is(free, store.ErrConflict) {
		t.Fatalf("a share that cannot be stored: %v with a name that is taken, %v with one that is free", taken, free)
	}
	if n := shareCount(t, st, b); n != 0 {
		t.Fatalf("%d shares left by what could not be stored", n)
	}
	if _, _, ok := heldUntil(t, st, "nobody-has-this"); ok {
		t.Fatal("a share that was not stored took its name")
	}

	// The owner puts the name on a new link; a second one of their own waits
	// for that to be revoked.
	mustShare(t, st, newShare(t, a, "press-kit"))
	if err := st.CreateShare(ctx, newShare(t, a, "press-kit")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a name on a link of the owner's own: %v", err)
	}
	if n := shareCount(t, st, a); n != 2 {
		t.Fatalf("the owner has %d shares, want the revoked one and the new one", n)
	}
}

// An administrator can let a kept name go, but not one that a link is using.
func TestReleaseShareName(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	a, b := newUser(t, st, "ann", "user"), newUser(t, st, "bob", "user")
	now := time.Now()

	if _, err := st.ReleaseShareName(ctx, "nobody-has-this", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a name nobody holds: %v", err)
	}
	live := mustShare(t, st, newShare(t, a, "team-uploads"))
	if _, err := st.ReleaseShareName(ctx, "team-uploads", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a name on a link that works: %v", err)
	}
	if _, _, ok := heldUntil(t, st, "team-uploads"); !ok {
		t.Fatal("the name of a link that works was let go")
	}
	if err := st.RevokeShare(ctx, live.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateShare(ctx, newShare(t, b, "team-uploads")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a kept name, before it is released: %v", err)
	}
	name, err := st.ReleaseShareName(ctx, "team-uploads", now)
	if err != nil {
		t.Fatal(err)
	}
	if name.Slug != "team-uploads" || name.OwnerID == nil || *name.OwnerID != a.ID || name.Owner == nil || *name.Owner != "ann" ||
		!name.HeldUntil.After(now.Add(store.ShareNameQuarantine)) {
		t.Fatalf("released = %+v", name)
	}
	mustShare(t, st, newShare(t, b, "team-uploads"))
	if owner, _, ok := heldUntil(t, st, "team-uploads"); !ok || owner == nil || *owner != b.ID {
		t.Fatalf("the released name did not go to who took it: %v %v", owner, ok)
	}

	// A link that has expired without being revoked keeps the name to itself
	// (the index is on what is not revoked): releasing the name revokes it.
	old := newShare(t, a, "old-report")
	old.ExpiresAt = now.Add(-time.Hour)
	mustShare(t, st, old)
	if _, err := st.ReleaseShareName(ctx, "old-report", now); err != nil {
		t.Fatalf("the name of an expired link: %v", err)
	}
	if got, err := st.ShareByID(ctx, old.ID); err != nil || got.RevokedAt == nil {
		t.Fatalf("the expired link was not revoked with its name: %+v, %v", got, err)
	}
	mustShare(t, st, newShare(t, b, "old-report"))
}

// Deleting a user does not hand their link names out at once, and does not
// keep them from everyone for the year they would have stayed with the user.
func TestDeletedUsersShareNames(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	a, b := newUser(t, st, "ann", "user"), newUser(t, st, "bob", "user")
	mustShare(t, st, newShare(t, a, "team-uploads"))
	mustShare(t, st, newShare(t, a, "holiday-photos"))
	mustShare(t, st, newShare(t, a, "nearly-over"))
	// One whose time is nearly over anyway keeps that time.
	soon := time.Now().Add(24 * time.Hour)
	if _, err := st.Pool().Exec(ctx, `UPDATE share_names SET held_until = $1 WHERE slug = 'nearly-over'`, soon); err != nil {
		t.Fatal(err)
	}
	if _, until, _ := heldUntil(t, st, "team-uploads"); !until.After(time.Now().Add(store.ShareNameQuarantine)) {
		t.Fatalf("a name in use is kept until %v", until)
	}

	before := time.Now()
	if _, err := st.DeleteUser(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	owner, until, ok := heldUntil(t, st, "team-uploads")
	if !ok || owner != nil {
		t.Fatalf("the name of a deleted user: owner %v, kept %v", owner, ok)
	}
	if until.Before(before.Add(store.ShareNameDeletedHold-time.Minute)) || until.After(time.Now().Add(store.ShareNameDeletedHold+time.Minute)) {
		t.Fatalf("the name of a deleted user is kept until %v, want %v from now", until, store.ShareNameDeletedHold)
	}
	if _, until, _ := heldUntil(t, st, "nearly-over"); until.Sub(soon).Abs() > time.Second {
		t.Fatalf("a name whose time was nearly over is now kept until %v, not %v", until, soon)
	}
	// Nobody else's names are touched.
	mustShare(t, st, newShare(t, b, "bobs-own"))
	if _, until, _ := heldUntil(t, st, "bobs-own"); !until.After(time.Now().Add(store.ShareNameQuarantine)) {
		t.Fatalf("another user's name is kept until %v", until)
	}

	// Meanwhile the names are taken, unless an administrator lets one go.
	for _, slug := range []string{"team-uploads", "holiday-photos"} {
		if err := st.CreateShare(ctx, newShare(t, b, slug)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("%s, just after its user was deleted: %v", slug, err)
		}
	}
	name, err := st.ReleaseShareName(ctx, "team-uploads", time.Now())
	if err != nil || name.OwnerID != nil || name.Owner != nil {
		t.Fatalf("releasing the name of a deleted user: %+v, %v", name, err)
	}
	mustShare(t, st, newShare(t, b, "team-uploads"))
	// And once the time is over, anyone can take one.
	if _, err := st.Pool().Exec(ctx, `UPDATE share_names SET held_until = now() - interval '1 second' WHERE slug = 'holiday-photos'`); err != nil {
		t.Fatal(err)
	}
	mustShare(t, st, newShare(t, b, "holiday-photos"))
}

// The links made with an API token are revoked with the tokens, whether the
// recovery was asked to revoke share links or not, and are counted as revoked
// and not as left in place. Their names can be used again.
func TestRecoveryRevokesTokenShares(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u, other := newUser(t, st, "ann", "user"), newUser(t, st, "bob", "user")
	token := func(of *store.User) *int64 {
		t.Helper()
		tok := &store.APIToken{UserID: of.ID, Name: "script", TokenHash: random(t), Hint: "fbt_abcd",
			Paths: []string{""}, Caps: []string{"share"}}
		if err := st.CreateAPIToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
		return &tok.ID
	}
	with := func(sh *store.Share, tok *int64) *store.Share {
		sh.TokenID = tok
		return mustShare(t, st, sh)
	}
	tok := token(u)
	named := with(newShare(t, u, "press-kit"), tok)
	plain := with(newShare(t, u, ""), tok)
	expired := newShare(t, u, "last-year")
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	with(expired, tok)
	own := mustShare(t, st, newShare(t, u, "by-hand")) // made in a session
	others := with(newShare(t, other, "bobs-kit"), token(other))

	revokedAt := func(sh *store.Share) *time.Time {
		t.Helper()
		got, err := st.ShareByID(ctx, sh.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.RevokedAt
	}
	at := time.Now()
	rev, err := st.Recover(ctx, u.ID, store.Recovery{Revoke: store.RevokeAccess}, at)
	if err != nil {
		t.Fatal(err)
	}
	// The two that worked until now are counted; the expired one is only marked.
	if rev.Tokens != 1 || rev.Shares != 2 || rev.SharesLeft != 1 {
		t.Fatalf("revoked %d tokens and %d share links, %d left; want 1, 2 and 1", rev.Tokens, rev.Shares, rev.SharesLeft)
	}
	for name, sh := range map[string]*store.Share{"named": named, "plain": plain, "expired": expired} {
		if revokedAt(sh) == nil {
			t.Errorf("the %s link of the revoked token is not revoked", name)
		}
	}
	if revokedAt(own) != nil || revokedAt(others) != nil {
		t.Fatal("a link that was not made with one of the user's tokens was revoked")
	}
	// The names are the user's to use again, at once.
	mustShare(t, st, newShare(t, u, "press-kit"))
	mustShare(t, st, newShare(t, u, "last-year"))

	// Asked to revoke the share links as well, the rest go and are added.
	fresh := token(u)
	with(newShare(t, u, ""), fresh)
	rv := store.RevokeAccess
	rv.Shares = true
	if rev, err = st.Recover(ctx, u.ID, store.Recovery{Revoke: rv}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// One made with the new token, and by-hand, press-kit and last-year.
	if rev.Tokens != 1 || rev.Shares != 4 || rev.SharesLeft != 0 {
		t.Fatalf("revoked %d tokens and %d share links, %d left; want 1, 4 and 0", rev.Tokens, rev.Shares, rev.SharesLeft)
	}
	if revokedAt(others) != nil {
		t.Fatal("another user's link was revoked")
	}
}
