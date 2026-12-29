package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/config"
	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// run runs a user subcommand with stdin as its input and returns what it printed.
func run(t *testing.T, st *store.Store, stdin string, args ...string) (string, error) {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	defer func() { os.Stdin, os.Stdout = oldIn, oldOut }()
	go func() {
		_, _ = io.WriteString(inW, stdin)
		inW.Close()
	}()
	printed := make(chan string)
	go func() {
		b, _ := io.ReadAll(outR)
		printed <- string(b)
	}()
	cfg := config.Default()
	cfg.CheckPwnedPasswords = false // no calls out of the tests
	err = userCmd(context.Background(), cfg, st, args)
	outW.Close()
	inR.Close()
	return <-printed, err
}

// compromised makes an administrator with everything an intruder could have
// left on the account: a session, an API token, a linked identity, an
// invite, a security key, a share link and a webhook.
func compromised(t *testing.T, st *store.Store, name string) *store.User {
	t.Helper()
	ctx := context.Background()
	hash, err := auth.HashPassword("the old password")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, name, hash, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	steps := []error{
		st.CreateSession(ctx, &store.Session{IDHash: []byte("session-" + name), UserID: u.ID, CreatedAt: now, LastSeenAt: now,
			ExpiresAt: now.Add(time.Hour), AuthMethod: "password"}),
		st.CreateAPIToken(ctx, &store.APIToken{UserID: u.ID, Name: "script", TokenHash: []byte("token-" + name), Hint: "fbt_xxxx",
			Paths: []string{""}, Caps: []string{"read"}}),
		st.LinkOIDC(ctx, u.ID, "https://idp", "intruder-"+name),
		st.CreateInvite(ctx, &store.Invite{TokenHash: []byte("invite-" + name), Role: "admin", CreatedBy: &u.ID, ExpiresAt: now.Add(time.Hour)}),
		st.AddWebAuthnCredential(ctx, &store.WebAuthnCredential{ID: []byte("key-" + name), UserID: u.ID, Name: "key", Credential: []byte(`{}`)}),
		st.EnableTOTP(ctx, u.ID, []byte("enc"), 0),
		st.CreateShare(ctx, &store.Share{TokenHash: []byte("share-" + name), OwnerID: u.ID, Path: "docs", IsDir: true, Kind: "download",
			ExpiresAt: now.Add(time.Hour)}),
		st.CreateWebhook(ctx, &store.Webhook{UserID: u.ID, Name: "hook", URL: "https://example.test/h", Secret: []byte("s"),
			Events: []string{"file.uploaded"}}),
	}
	for i, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	return u
}

// left counts what is still on the account.
type left struct{ sessions, tokens, identities, invites, keys int }

func remaining(t *testing.T, st *store.Store, u *store.User) left {
	t.Helper()
	ctx := context.Background()
	var l left
	sessions, err := st.UserSessions(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	l.sessions = len(sessions)
	tokens, _ := st.APITokens(ctx, u.ID)
	for _, tok := range tokens {
		if tok.RevokedAt == nil {
			l.tokens++
		}
	}
	ids, _ := st.OIDCIdentities(ctx, u.ID)
	l.identities = len(ids)
	invites, _ := st.Invites(ctx)
	for _, inv := range invites {
		if inv.CreatedBy != nil && *inv.CreatedBy == u.ID {
			l.invites++
		}
	}
	keys, _ := st.WebAuthnCredentials(ctx, u.ID)
	l.keys = len(keys)
	return l
}

// lastCLIAudit is the details of the newest command-line audit entry.
func lastCLIAudit(t *testing.T, st *store.Store) map[string]any {
	t.Helper()
	list, err := st.Audit(context.Background(), store.AuditQuery{Action: audit.CLI, Limit: 1})
	if err != nil || len(list) == 0 {
		t.Fatalf("no audit entry: %v", err)
	}
	var d map[string]any
	if err := json.Unmarshal(list[0].Details, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// The resets from the command line take away every way in to the account,
// not only its sessions, and say how many of each.
func TestUserResetsRevokeAccess(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()

	u := compromised(t, st, "ann")
	out, err := run(t, st, "a brand new password\n", "reset-password", "ann", "-password-stdin", "-must-change")
	if err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, st, u); got != (left{keys: 1}) {
		t.Fatalf("after reset-password: %+v", got)
	}
	for _, want := range []string{"password reset for ann", "1 session,", "1 API token,", "1 unredeemed invite,", "1 linked sign-in identity",
		"still in place: 1 share link (-revoke-shares), 1 webhook (-disable-webhooks)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	got, _ := st.UserByID(ctx, u.ID)
	if !auth.VerifyPassword(got.PasswordHash, "a brand new password") || !got.MustChangePassword || !got.TOTPEnabled() || got.AuthEpoch != u.AuthEpoch+1 {
		t.Fatalf("user after reset-password: must change %v, totp %v, epoch %d", got.MustChangePassword, got.TOTPEnabled(), got.AuthEpoch)
	}
	d := lastCLIAudit(t, st)
	if rev := d["details"].(map[string]any)["revoked"].(map[string]any); d["command"] != "user reset-password" ||
		rev["tokens"] != float64(1) || rev["oidc_identities"] != float64(1) || rev["sessions"] != float64(1) || rev["invites"] != float64(1) {
		t.Fatalf("audit = %v", d)
	}

	u = compromised(t, st, "bob")
	if out, err = run(t, st, "", "reset-totp", "bob", "-revoke-shares", "-disable-webhooks"); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, st, u); got != (left{}) {
		t.Fatalf("after reset-totp: %+v", got)
	}
	for _, want := range []string{"two-factor reset for bob", "1 API token,", "1 linked sign-in identity,", "the authenticator app, 1 security key,",
		"1 share link, 1 webhook"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "still in place") {
		t.Errorf("nothing was left:\n%s", out)
	}
	if got, _ := st.UserByID(ctx, u.ID); got.TOTPEnabled() {
		t.Fatal("TOTP survived reset-totp")
	}

	// Disabling ends what would work again on enabling; the sign-in methods stay.
	u = compromised(t, st, "cat")
	if out, err = run(t, st, "", "disable", "cat"); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, st, u); got != (left{identities: 1, keys: 1}) {
		t.Fatalf("after disable: %+v", got)
	}
	if !strings.Contains(out, "disabled cat") || !strings.Contains(out, "1 API token, 1 unredeemed invite") ||
		!strings.Contains(out, "still in place: 1 linked sign-in identity (see: user oidc-list cat)") {
		t.Errorf("disable output:\n%s", out)
	}
	if out, err = run(t, st, "", "enable", "cat"); err != nil || !strings.Contains(out, "enabled cat") {
		t.Fatalf("enable: %v\n%s", err, out)
	}
	if got, _ := st.UserByID(ctx, u.ID); got.Disabled {
		t.Fatal("still disabled")
	}
}

// The linked sign-in identities of a user can be seen and removed from the
// command line.
func TestUserOIDCCommands(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "dee", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"a", "b", "c"} {
		if err := st.LinkOIDC(ctx, u.ID, "https://idp", sub); err != nil {
			t.Fatal(err)
		}
	}
	out, err := run(t, st, "", "oidc-list", "dee")
	if err != nil || strings.Count(out, "issuer=https://idp subject=") != 3 {
		t.Fatalf("oidc-list: %v\n%s", err, out)
	}
	if out, err = run(t, st, "", "list"); err != nil || !strings.Contains(out, "oidc=3") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	for _, bad := range [][]string{
		{"oidc-unlink", "dee"},
		{"oidc-unlink", "dee", "-issuer", "https://idp"},
		{"oidc-unlink", "dee", "-all", "-subject", "a"},
		{"oidc-unlink", "dee", "-issuer", "https://idp", "-subject", "nobody"},
	} {
		if _, err := run(t, st, "", bad...); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	if out, err = run(t, st, "", "oidc-unlink", "dee", "-issuer", "https://idp", "-subject", "a"); err != nil ||
		!strings.Contains(out, "unlinked 1 sign-in identity of dee") || !strings.Contains(out, "2 linked sign-in identities left") {
		t.Fatalf("oidc-unlink: %v\n%s", err, out)
	}
	if d := lastCLIAudit(t, st); d["command"] != "user oidc-unlink" || d["details"].(map[string]any)["oidc_identities_left"] != float64(2) {
		t.Fatalf("audit = %v", d)
	}
	// The account has no password: the output says nobody can log in to it now.
	if out, err = run(t, st, "", "oidc-unlink", "dee", "-all"); err != nil ||
		!strings.Contains(out, "unlinked 2 sign-in identities of dee") || !strings.Contains(out, "no password and no linked sign-in identity left") {
		t.Fatalf("oidc-unlink -all: %v\n%s", err, out)
	}
	if ids, _ := st.OIDCIdentities(ctx, u.ID); len(ids) != 0 {
		t.Fatalf("identities left: %v", ids)
	}
	if out, err = run(t, st, "", "oidc-list", "dee"); err != nil || !strings.Contains(out, "no linked sign-in identities") {
		t.Fatalf("oidc-list: %v\n%s", err, out)
	}
}

func TestPlural(t *testing.T) {
	for n, want := range map[int64]string{0: "0 linked sign-in identities", 1: "1 linked sign-in identity", 2: "2 linked sign-in identities"} {
		if got := plural(n, "linked sign-in identity"); got != want {
			t.Errorf("plural(%d) = %q, want %q", n, got, want)
		}
	}
	if got := plural(3, "API token"); got != "3 API tokens" {
		t.Errorf("plural = %q", got)
	}
}
