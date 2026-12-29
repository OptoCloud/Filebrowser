package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/server"
	"filebrowser/internal/store"
)

// The "user" command: managing accounts from the server's own shell, which
// is how the first administrator is made and how a locked-out one gets back in.

// userCLI is what every user subcommand works with.
type userCLI struct {
	ctx context.Context
	cfg config.Config
	st  *store.Store
	al  *audit.Logger
}

func userCmd(ctx context.Context, cfg config.Config, st *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("missing user subcommand")
	}
	c := &userCLI{ctx: ctx, cfg: cfg, st: st, al: &audit.Logger{Store: st}}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return c.list()
	case "add":
		return c.add(rest)
	case "reset-password":
		return c.resetPassword(rest)
	case "reset-totp":
		return c.resetTOTP(rest)
	case "grant":
		return c.grant(rest)
	case "mfa":
		return c.mfa(rest)
	case "disable", "enable":
		return c.setDisabled(sub, rest)
	case "oidc-list":
		return c.oidcList(rest)
	case "oidc-unlink":
		return c.oidcUnlink(rest)
	case "release-link-name":
		return c.releaseLinkName(rest)
	}
	return fmt.Errorf("unknown user subcommand %q", sub)
}

// log records what was done from the command line in the audit log.
func (c *userCLI) log(action, target string, details any) {
	c.al.LogUser(c.ctx, nil, audit.CLI, target, map[string]any{"command": action, "details": details})
}

// named parses the flags of a subcommand that takes one user name and
// looks that user up.
func (c *userCLI) named(fs *flag.FlagSet, args []string) (*store.User, error) {
	name, err := positional(fs, args)
	if err != nil {
		return nil, err
	}
	return c.st.UserByName(c.ctx, name)
}

// newPasswordHash reads a password for the account name, holds it to the
// password policy and hashes it.
func (c *userCLI) newPasswordHash(fromStdin bool, name string) (string, error) {
	pw, err := readPassword(fromStdin)
	if err != nil {
		return "", err
	}
	if err := (&auth.PasswordPolicy{Pwned: c.cfg.CheckPwnedPasswords}).Check(c.ctx, pw, name); err != nil {
		return "", err
	}
	return auth.HashPassword(pw)
}

// recoveryFlags are the flags of the commands that take an account back:
// share links and webhooks do not give access to the account, so they stay
// unless asked.
type recoveryFlags struct {
	shares, webhooks *bool
}

func addRecoveryFlags(fs *flag.FlagSet) recoveryFlags {
	return recoveryFlags{
		shares:   fs.Bool("revoke-shares", false, "also revoke the user's share links"),
		webhooks: fs.Bool("disable-webhooks", false, "also disable the user's webhooks"),
	}
}

// reset is what "reset-password" and "reset-totp" revoke: every way in to
// the account that the new password or second factor would not close.
func (f recoveryFlags) reset() store.Revoke {
	rv := store.RevokeAccess
	rv.OIDC, rv.Shares, rv.Webhooks = true, *f.shares, *f.webhooks
	return rv
}

// printRevoked says what a recovery took away and what it left to look at.
// flags says the command takes the recovery flags, which are then named.
func printRevoked(u *store.User, rv store.Revoke, r *store.Revoked, flags bool) {
	hint := func(flag string) string {
		if !flags {
			return ""
		}
		return " (" + flag + ")"
	}
	parts := []string{plural(r.Sessions, "session"), plural(r.Tokens, "API token"), plural(r.Invites, "unredeemed invite")}
	if rv.OIDC {
		parts = append(parts, plural(r.OIDC, "linked sign-in identity"))
	}
	if rv.SecondFactors {
		totp := "no authenticator app"
		if r.TOTP {
			totp = "the authenticator app"
		}
		parts = append(parts, totp, plural(r.Keys, "security key"))
	}
	if rv.Shares {
		parts = append(parts, plural(r.Shares, "share link"))
	} else if r.Shares > 0 {
		// Not asked for: the links made with the API tokens end with them.
		parts = append(parts, plural(r.Shares, "share link")+" made with an API token")
	}
	if rv.Webhooks {
		parts = append(parts, plural(r.Webhooks, "webhook"))
	}
	fmt.Printf("revoked: %s\n", strings.Join(parts, ", "))
	var left []string
	if !rv.OIDC && r.OIDCLeft > 0 {
		left = append(left, plural(r.OIDCLeft, "linked sign-in identity")+" (see: user oidc-list "+u.Username+")")
	}
	if r.SharesLeft > 0 {
		left = append(left, plural(r.SharesLeft, "share link")+hint("-revoke-shares"))
	}
	if r.WebhooksLeft > 0 {
		left = append(left, plural(r.WebhooksLeft, "webhook")+hint("-disable-webhooks"))
	}
	if len(left) > 0 {
		fmt.Printf("still in place: %s\n", strings.Join(left, ", "))
	}
	if r.NoLogin {
		fmt.Printf("note: %s has no password and no linked sign-in identity left; set one with: user reset-password %s\n",
			u.Username, u.Username)
	}
}

// plural is "1 session", "2 sessions", "2 linked sign-in identities".
func plural(n int64, what string) string {
	if n != 1 {
		if strings.HasSuffix(what, "y") {
			what = strings.TrimSuffix(what, "y") + "ie"
		}
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

const (
	permRead  = "read"
	permWrite = "write"
	// permNone, for "user grant", takes a grant away.
	permNone = "none"
)

// parseGrant reads a grant written as path:read or path:write.
func parseGrant(g string) (store.Grant, error) {
	i := strings.LastIndex(g, ":")
	if i < 0 {
		return store.Grant{}, fmt.Errorf("invalid grant %q (want path:read or path:write)", g)
	}
	p, perm := g[:i], g[i+1:]
	cp, err := files.Clean(p)
	if err != nil || (perm != permRead && perm != permWrite) {
		return store.Grant{}, fmt.Errorf("invalid grant %q (want path:read or path:write)", g)
	}
	return store.Grant{Path: cp, Permission: perm}, nil
}

func (c *userCLI) list() error {
	users, err := c.st.ListUsers(c.ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		g, _ := c.st.Grants(c.ctx, u.ID)
		flags := ""
		if u.Disabled {
			flags += " disabled"
		}
		if u.TOTPEnabled() {
			flags += " totp"
		}
		if u.MFAExempt {
			flags += " mfa-exempt"
		}
		if ids, _ := c.st.OIDCIdentities(c.ctx, u.ID); len(ids) > 0 {
			flags += fmt.Sprintf(" oidc=%d", len(ids))
		}
		fmt.Printf("%-20s %-6s%s grants=%v\n", u.Username, u.Role, flags, g)
	}
	return nil
}

func (c *userCLI) add(args []string) error {
	fs := flag.NewFlagSet("user add", flag.ExitOnError)
	admin := fs.Bool("admin", false, "make the user an admin")
	stdin := fs.Bool("password-stdin", false, "read the password from stdin")
	exempt := fs.Bool("mfa-exempt", false, "do not require two-factor authentication (not for admins)")
	var grants multiFlag
	fs.Var(&grants, "grant", "grant path:read|write (repeatable)")
	name, err := positional(fs, args)
	if err != nil {
		return err
	}
	if *exempt && *admin {
		return errors.New("admins always need two-factor authentication; -mfa-exempt is for other users")
	}
	if !server.ValidUsername(name) {
		return errors.New("invalid username")
	}
	var gs []store.Grant
	for _, g := range grants {
		grant, err := parseGrant(g)
		if err != nil {
			return err
		}
		gs = append(gs, grant)
	}
	hash, err := c.newPasswordHash(*stdin, name)
	if err != nil {
		return err
	}
	role := "user"
	if *admin {
		role = "admin"
	}
	u, err := c.st.CreateUser(c.ctx, name, hash, role, 0)
	if err != nil {
		return err
	}
	if err := c.st.SetGrants(c.ctx, u.ID, gs); err != nil {
		return err
	}
	if *exempt {
		if err := c.st.UpdateUser(c.ctx, u.ID, store.UserUpdate{MFAExempt: exempt}); err != nil {
			return err
		}
	}
	c.log("user add", name, map[string]any{"role": role, "grants": gs, "mfa_exempt": *exempt})
	fmt.Printf("created %s (%s)\n", name, role)
	writes := slices.ContainsFunc(gs, func(g store.Grant) bool { return g.Permission == permWrite })
	if *admin || !*exempt && writes {
		fmt.Println("note: two-factor authentication will be required at first login")
	}
	return nil
}

// resetPassword gives the account a new password and takes away every other
// way in to it: whoever knew the old password may have left a session, an
// API token, a linked sign-in identity or an invite behind.
func (c *userCLI) resetPassword(args []string) error {
	fs := flag.NewFlagSet("user reset-password", flag.ExitOnError)
	stdin := fs.Bool("password-stdin", false, "read the password from stdin")
	mustChange := fs.Bool("must-change", false, "make the user choose a new password at the next login")
	also := addRecoveryFlags(fs)
	u, err := c.named(fs, args)
	if err != nil {
		return err
	}
	hash, err := c.newPasswordHash(*stdin, u.Username)
	if err != nil {
		return err
	}
	rv := also.reset()
	r, err := c.st.Recover(c.ctx, u.ID, store.Recovery{Password: &hash, MustChange: *mustChange, Revoke: rv}, time.Now())
	if err != nil {
		return err
	}
	c.log("user reset-password", u.Username, map[string]any{"must_change": *mustChange, "revoked": r})
	fmt.Printf("password reset for %s\n", u.Username)
	printRevoked(u, rv, r, true)
	return nil
}

// resetTOTP removes the second factors and, as resetPassword does, every
// other way in: a linked sign-in identity would otherwise log straight in to
// the account that now has no second factor.
func (c *userCLI) resetTOTP(args []string) error {
	fs := flag.NewFlagSet("user reset-totp", flag.ExitOnError)
	also := addRecoveryFlags(fs)
	u, err := c.named(fs, args)
	if err != nil {
		return err
	}
	rv := also.reset()
	rv.SecondFactors = true
	r, err := c.st.Recover(c.ctx, u.ID, store.Recovery{Revoke: rv}, time.Now())
	if err != nil {
		return err
	}
	c.log("user reset-totp", u.Username, map[string]any{"revoked": r})
	fmt.Printf("two-factor reset for %s\n", u.Username)
	printRevoked(u, rv, r, true)
	return nil
}

// grant sets, changes or (with "none") removes one grant of a user.
func (c *userCLI) grant(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: user grant <name> <path> read|write|none")
	}
	name, perm := args[0], args[2]
	if perm != permRead && perm != permWrite && perm != permNone {
		return errors.New("permission must be read, write or none")
	}
	u, err := c.st.UserByName(c.ctx, name)
	if err != nil {
		return err
	}
	p, err := files.Clean(args[1])
	if err != nil {
		return err
	}
	gs, err := c.st.Grants(c.ctx, u.ID)
	if err != nil {
		return err
	}
	out := slices.DeleteFunc(gs, func(g store.Grant) bool { return g.Path == p })
	if perm != permNone {
		out = append(out, store.Grant{Path: p, Permission: perm})
	}
	if err := c.st.SetGrants(c.ctx, u.ID, out); err != nil {
		return err
	}
	c.log("user grant", name, map[string]any{"path": p, "permission": perm})
	fmt.Printf("grants for %s: %v\n", name, out)
	return nil
}

func (c *userCLI) mfa(args []string) error {
	if len(args) != 2 || (args[1] != "required" && args[1] != "exempt") {
		return errors.New("usage: user mfa <name> required|exempt")
	}
	u, err := c.st.UserByName(c.ctx, args[0])
	if err != nil {
		return err
	}
	exempt := args[1] == "exempt"
	if exempt && u.IsAdmin() {
		return errors.New("admins always need two-factor authentication")
	}
	if err := c.st.UpdateUser(c.ctx, u.ID, store.UserUpdate{MFAExempt: &exempt}); err != nil {
		return err
	}
	c.log("user mfa", args[0], map[string]any{"mfa_exempt": exempt})
	fmt.Printf("two-factor authentication for %s: %s\n", args[0], args[1])
	return nil
}

// setDisabled is "user disable" and "user enable". A disabled user is logged
// out and loses their API tokens and unredeemed invites, which would
// otherwise work again when the account is enabled. The password, second
// factors and linked sign-in identities stay: they cannot be used meanwhile.
func (c *userCLI) setDisabled(sub string, args []string) error {
	u, err := c.named(flag.NewFlagSet("user "+sub, flag.ExitOnError), args)
	if err != nil {
		return err
	}
	disabled := sub == "disable"
	rec := store.Recovery{Update: &store.UserUpdate{Disabled: &disabled}}
	if disabled {
		rec.Revoke = store.RevokeAccess
	}
	r, err := c.st.Recover(c.ctx, u.ID, rec, time.Now())
	if err != nil {
		return err
	}
	if !disabled {
		c.log("user "+sub, u.Username, nil)
		fmt.Printf("%sd %s\n", sub, u.Username)
		return nil
	}
	c.log("user "+sub, u.Username, map[string]any{"revoked": r})
	fmt.Printf("%sd %s\n", sub, u.Username)
	printRevoked(u, rec.Revoke, r, false)
	return nil
}

// oidcList shows the sign-in identities linked to a user. Only the user sees
// them in the web interface, and one that someone else linked is a way in to
// the account.
func (c *userCLI) oidcList(args []string) error {
	u, err := c.named(flag.NewFlagSet("user oidc-list", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	ids, err := c.st.OIDCIdentities(c.ctx, u.ID)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		fmt.Printf("%s has no linked sign-in identities\n", u.Username)
		return nil
	}
	for _, id := range ids {
		fmt.Printf("%s  issuer=%s subject=%s\n", id.CreatedAt.UTC().Format(time.RFC3339), id.Issuer, id.Subject)
	}
	return nil
}

// oidcUnlink unlinks one sign-in identity of a user, or all of them, and
// ends the sessions that were started through one.
func (c *userCLI) oidcUnlink(args []string) error {
	fs := flag.NewFlagSet("user oidc-unlink", flag.ExitOnError)
	issuer := fs.String("issuer", "", "issuer of the identity to unlink")
	subject := fs.String("subject", "", "subject of the identity to unlink")
	all := fs.Bool("all", false, "unlink every identity of the user")
	u, err := c.named(fs, args)
	if err != nil {
		return err
	}
	if *all == (*issuer != "" || *subject != "") || !*all && (*issuer == "" || *subject == "") {
		return errors.New("usage: user oidc-unlink <name> -issuer <issuer> -subject <subject> | -all")
	}
	var unlinked, sessions int64
	if *all {
		r, err := c.st.Recover(c.ctx, u.ID, store.Recovery{Revoke: store.Revoke{Sessions: true, OIDC: true}}, time.Now())
		if err != nil {
			return err
		}
		unlinked, sessions = r.OIDC, r.Sessions
	} else {
		if sessions, err = c.st.UnlinkOIDC(c.ctx, u.ID, *issuer, *subject, false, nil); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%s has no such identity (see: user oidc-list %s)", u.Username, u.Username)
		} else if err != nil {
			return err
		}
		unlinked = 1
	}
	left, err := c.st.OIDCIdentities(c.ctx, u.ID)
	if err != nil {
		return err
	}
	c.log("user oidc-unlink", u.Username, map[string]any{"issuer": *issuer, "subject": *subject, "all": *all,
		"oidc_identities": unlinked, "sessions": sessions, "oidc_identities_left": len(left)})
	fmt.Printf("unlinked %s of %s; %s ended, %s left\n", plural(unlinked, "sign-in identity"), u.Username,
		plural(sessions, "session"), plural(int64(len(left)), "linked sign-in identity"))
	if len(left) == 0 && u.PasswordHash == "" {
		fmt.Printf("note: %s has no password and no linked sign-in identity left; set one with: user reset-password %s\n",
			u.Username, u.Username)
	}
	return nil
}

// releaseLinkName lets go of a share link name that is kept for the user who
// last used it, or for nobody since that user was deleted, so that it can be
// put on a new link. Links with the name that are still in circulation will
// lead to that new link.
func (c *userCLI) releaseLinkName(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: user release-link-name <link-name>")
	}
	slug := strings.ToLower(strings.TrimSpace(args[0]))
	name, err := c.st.ReleaseShareName(c.ctx, slug, time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("nobody holds the link name %q", slug)
	case errors.Is(err, store.ErrConflict):
		return fmt.Errorf("a share link is using the name %q: revoke the link first", slug)
	case err != nil:
		return err
	}
	c.log("user release-link-name", name.Slug, map[string]any{"owner_id": name.OwnerID, "owner": name.Owner,
		"held_until": name.HeldUntil})
	who := "a user who was deleted"
	if name.Owner != nil {
		who = *name.Owner
	}
	fmt.Printf("released the link name %s (it was kept for %s until %s)\n", name.Slug, who,
		name.HeldUntil.UTC().Format(time.RFC3339))
	return nil
}

// positional parses flags that may appear before or after one positional arg.
func positional(fs *flag.FlagSet, args []string) (string, error) {
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	if len(pos) != 1 {
		return "", errors.New("expected exactly one user name")
	}
	return pos[0], nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func readPassword(fromStdin bool) (string, error) {
	if fromStdin || !term.IsTerminal(int(os.Stdin.Fd())) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	a, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("passwords do not match")
	}
	return string(a), nil
}
