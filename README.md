# filebrowser

A self-hosted file browser and sharer: Go backend, SvelteKit SPA embedded in a
single binary, PostgreSQL for metadata. See [PLAN.md](PLAN.md) for the design
and [deploy/README.md](deploy/README.md) for deployment.

Supported platforms:

| Target | Base | ffmpeg sandbox | Updates |
|---|---|---|---|
| **Proxmox LXC** (primary) | Debian 13 "trixie" | bubblewrap | `filebrowser-update` (backup, health check, rollback) + unattended-upgrades |
| Docker | `debian:13-slim` | bubblewrap (shipped seccomp profile) | attested image pinned by version and digest, `docker compose pull && docker compose up -d` |
| Windows | Windows 10/11, Server 2019+ | AppContainer + Job Object | `update.ps1` (backup, health check, rollback) |

Releases are signed: the updaters verify signed checksums that name their
version and install nothing older than what is installed, and each Docker image
digest carries a build provenance attestation. See
[deploy/README.md](deploy/README.md#releases).

Licensed under the [GNU AGPL v3](LICENSE).

## Features

- Password (argon2id) + TOTP login, OIDC (PKCE, state, nonce; accounts linked by
  issuer + subject), invite links, no public sign-up.
- Large uploads can go from the browser straight to an R2 bucket and be pulled
  from there, so they do not pass through a tunnel (see deploy/README.md).
- Browse, search, upload (resumable tus), download with ranges, zip folders,
  rename/move/delete, trash with auto-purge.
- Share links on a separate origin: expiry, password, download limits, revocation,
  upload-only "drop" links.
- Thumbnails, image/audio/video/PDF/text previews, media pipeline (direct play,
  live HLS for video the browser cannot play as is (repackaged, audio converted
  to AAC if needed), WebVTT subtitles, "Open in VLC" signed URLs).
- Folder sizes on request, and earlier versions of a file from snapshots of
  `files_root` (ZFS's `.zfs/snapshot`, or any `snapshots_dir`).
- Prometheus metrics on an internal listener (`metrics_listen`).
- API tokens scoped to folders and capabilities, and one-request uploads for
  curl, ShareX and the like; signed webhooks on uploads and share use.
- Admin page: users, grants, quotas, sessions, invites, tokens, audit log.

## Access model

Paths are relative to `files_root`. Each user has **grants** (`path` → `read` or
`write`); admins can access everything. A user sees the folders leading to their
grants and everything inside them. Per-user spaces (`users/alice:write`) and a
shared library (`media:read`) are both just grants.

Three names are reserved and never listed, read or written through the UI, the
API or a share link, by anyone, at any depth: `.filebrowser` (trash and
in-progress uploads), `.zfs` (a ZFS dataset's snapshot directory) and the first
folder of `snapshots_dir`. Spellings a filesystem may take for the same entry
(other case, other Unicode forms, trailing dots or spaces) are refused too.
Snapshots are reached only as the earlier versions of a file the user may read.
With `snapshots_dir = "snaps/daily"`, everything named `snaps` below
`files_root` is hidden, so give it a name that ordinary folders do not use.

TOTP is mandatory for admins and for anyone with a write grant (they can upload
and create shares). Such users get a restricted session until they enroll.

Access that ends (a logout, a disabled account, a removed grant, a revoked token
or share link) ends for requests already under way too: an upload still being
sent is not stored, and a zip being downloaded stops within seconds. Only a
single file or stream that is already being sent runs to its end.

## Recent login and account recovery

A session remembers when its user logged in, and keeps that time when it is
replaced (after a password change, or when a second factor is enrolled).
Whatever would outlive the session or weaken the account needs a login from the
last 15 minutes: adding or removing a passkey, security key or single sign-on
account, setting up the authenticator app, making an API token or a webhook,
turning session binding off and, for admins, creating an invite, an account with
a password or an admin, promoting a user, enabling a disabled account, exempting
an account from two-factor authentication, giving an account more access (a
folder it could not reach, or `write` where it had `read`), releasing a share
link name, and resetting or unlinking another user's sign-in methods. Taking
away needs no recent login: disabling, demoting, narrowing access, ending an
exemption, and "Log out everywhere", unless that is asked to unlink the single
sign-on accounts as well. On an account with a second factor, changing the
password takes that factor too (at a recent login, or as a code).

Taking an account back ends what an intruder may have left on it, in one step,
and says how many of each (in the answer, the audit log and the command's
output):

| Action | Sessions, logins in progress | API tokens | Invites the user made | Single sign-on accounts | Second factors |
|---|---|---|---|---|---|
| Change password, "Log out everywhere" | ended | revoked | deleted | unlinked if asked | kept |
| `user reset-password`, admin or `user reset-totp` | ended | revoked | deleted | unlinked | `reset-totp`: removed |
| Disable (admin or `user disable`) | ended | revoked | deleted | kept | kept |
| Demote from admin | ended | kept | deleted | kept | kept |
| Delete | ended | deleted | deleted | deleted | deleted |

Share links and webhooks are counted and stay, unless the reset is run with
`-revoke-shares` / `-disable-webhooks` (`revoke_shares` / `disable_webhooks` for
the admin's reset). The share links that were made with an API token are the
exception: they are revoked with the token, counted with what ended, and their
link names can be used again by their owner at once. A request that was still
being served when the account was taken back leaves nothing behind either: an
API token, passkey, security key, authenticator app, single sign-on account or
invite is stored only if the session that asked for it still stands at that
moment, and the request is answered as logged out otherwise. API tokens are
refused while the account's password has to be replaced
(`reset-password -must-change`). An invite works only while the admin who made
it exists, is enabled and is still an admin. After a reset of the
second factors the first new one is set up after a login with the password, not
through a login provider; an account that has no password is left with no way in
until it gets one from `user reset-password`.

`filebrowser user oidc-list <name>` shows the single sign-on accounts linked to
a user and `user oidc-unlink <name> -issuer <i> -subject <s> | -all` removes
them, as do `GET /api/admin/users/{id}/oidc` and
`POST /api/admin/users/{id}/oidc/unlink` for an admin.

The upgrade that brings this in applies it to what is already there: existing
sessions do not count as recently logged in, unused invites whose creator is not
an enabled admin are deleted, and the API tokens of disabled accounts are
revoked.

## Share links

A share is made with write access to what it shares, and works for as long as
its owner still has that: the owner's access is looked at on every use of the
link, so a user who is disabled, loses the grant or is reduced from `write` to
`read` loses their links of both kinds (download links and drop links) at that
moment, and gets them back with the grant.

A link is for the file or folder it was made for, not for whatever is at its
path later. It stays with a file that is written to in place and comes back
when the file is moved away and back or restored from the trash; a file
uploaded over it, or anything else put at the path, is not served. The file is
recognised by its volume and file ID on Windows, and on Linux by device and
inode together with the inode's creation time and generation where the
filesystem tells them (ext4, XFS, btrfs and ZFS do), so that a new file which
is given the inode number of a deleted one is not mistaken for it. On
filesystems that tell neither (NFS, some FUSE mounts) device and inode are all
there is. Links made by an earlier version are given the fuller identity the
first time they are used or the cleanup job runs, whichever comes first.

Instead of the random token a link can carry a name of the owner's choosing
(`/s/holiday-photos`). A name is as secret as it is hard to guess, and it stays
with the user who used it: they can put it on a new link once the old one is
revoked, while nobody else can take it until a year after the last link that
carried it was due to expire. When that user is deleted, their names stay taken
for 30 days more at most. A name that cannot be had is refused in the same words
whatever the reason, each refusal is written to the audit log
(`share.name_refused`), and an account can ask for 12 names in a row, then 6 a
minute.

An admin can release a kept name sooner, so that anyone can put it on a new
link: `filebrowser user release-link-name <name>` on the server, "Release a link
name" on the Shares page, or `DELETE /api/admin/share-names/{name}` (with a
recent login; recorded as `admin.share_name_release`). Links with that name that
are still in circulation then lead to whatever link takes the name next, so a
name is not released while a link that works is using it: revoke that link
first.

## API tokens

For scripts and other software, a user makes API tokens under Settings. A token
works in the folders chosen for it and for what it was allowed (`read`,
`upload`, `modify`, `share`), optionally only from given addresses and until an
expiry. It is never more than its user's own access, follows that access as it
changes, and cannot sign in, reach the admin pages or change the account. A
token that may `share` can make download links in its folders, which show the
files to whoever has the link (its holder too, with or without `read`); for a
drop link it must also be allowed to `upload`. The links a token makes are the
token's: they stop working when it is revoked or expires (and are made to
expire no later than it does), and revoking it revokes them. A token is
revoked when the account is taken back (see above), and it is
sent as `Authorization: Bearer fbt_...` to the same `/api` the web UI uses
(listing, download, zip, search, resumable tus uploads, rename, move, delete,
shares), and to two endpoints for clients that cannot speak tus:

```sh
# One file per request. An existing file is never overwritten: the answer names what was stored.
curl -T report.pdf -H "Authorization: Bearer $TOKEN" https://files.example.com/api/v1/files/inbox/report.pdf

# A multipart form (ShareX, iOS Shortcuts, HTML forms). With share=1 the answer
# has a "url" to the upload, for a token that may share.
curl -F file=@shot.png -H "Authorization: Bearer $TOKEN" "https://files.example.com/api/v1/upload?dir=shots&share=1"
```

A request body is as large as the proxy in front allows (100 MB behind
Cloudflare); larger files go through tus (`/api/uploads/`).

If the final access check is temporarily unavailable, the server retries it
before returning a 5xx. A nonempty file waiting for this check stays in
staging and counts against quota until resumed, cancelled or expired. For
PUT and multipart uploads, the `Upload-Location` response header gives the
tus URL for that file. Resume with the same account and write access. A
tus HEAD reports one byte outstanding so that resending the last byte runs
the access check and finishes placement. This resumes only the file, without
creating a share or continuing the rest of a multipart form.

## Webhooks

Under Settings a user can register addresses the server calls when something
happens to their files: `file.uploaded`, `drop.received` (through one of their
drop links), `share.created`, `share.accessed`, optionally only below a folder.
A call is a POST of JSON:

```json
{ "id": "…", "event": "drop.received", "time": "2026-11-26T12:00:00Z", "path": "inbox/scan.pdf", "data": { "size": 48213, "share_id": 7 } }
```

with `X-Fb-Event`, `X-Fb-Delivery`, `X-Fb-Timestamp` and `X-Fb-Signature:
sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<body>` under the hook's secret
(shown once, when it is made). Check the signature, and that the timestamp is
recent, before acting on a call. Hooks must use https and a public address,
except an administrator's, which may also call into the local network. Redirects
are not followed.

A receiver should answer within 5 seconds: a later answer counts as a failure,
and a call is given up after 10. A call that failed is tried three times in all
(not one that was answered too late, and not a test). After three failures in a
row a hook is left alone for 30 seconds, doubling with every further failure up
to 15 minutes: events for it are dropped meanwhile, and afterwards one call at a
time finds out whether it works again. A hook whose deliveries fail twenty times
in a row is disabled; delete it and add it again when the receiver works.

Deliveries wait and are sent per user (up to 500 waiting, 4 calls at once and 2
of them to one hook), so a receiver that is slow or down delays only its owner's
events; what does not fit is dropped, and so is what waits for a hook that is
deleted. A test can be sent six times a minute.
When a delivery fails the hook shows the kind of failure (address not found or
not allowed, no answer in time, no secure connection, could not connect, or the
status the receiver answered). The error itself, which names the addresses the
server resolved, is in the server's log, and with an administrator's own hooks.

## Development

Requirements: Go 1.27.4+, Node 24 or 26 LTS with pnpm (version pinned in
`web/package.json`), Docker (for PostgreSQL), ffmpeg 6.0+. Development works on
Linux, Windows and macOS; on Windows the ffmpeg sandbox is the same
AppContainer as in production.

```sh
make dev-db                      # PostgreSQL 17 on 127.0.0.1:55432
cd web && pnpm install && pnpm run build && cd ..
cat > filebrowser.toml <<'EOF'
dev = true
app_origin = "http://files.localhost:8080"
share_origin = "http://share.localhost:8080"
database_url = "postgres://filebrowser:devpass@127.0.0.1:55432/filebrowser?sslmode=disable"
files_root = "files"
EOF
mkdir -p files
go run ./cmd/filebrowser user add admin -admin
go run ./cmd/filebrowser serve   # open http://files.localhost:8080
```

`*.localhost` resolves to loopback in modern browsers, which gives the two
origins without editing hosts files. For frontend work, `pnpm run dev` in `web/`
proxies `/api` and `/_upload` to the Go server (share pages need the real share origin).

Tests need a PostgreSQL server where the user may create databases (each test
gets a fresh database):

```sh
export FB_TEST_DATABASE_URL="postgres://filebrowser:devpass@127.0.0.1:55432/filebrowser?sslmode=disable"
go test ./...
```

Without `FB_TEST_DATABASE_URL` the database-backed tests are skipped.

### Fuzz testing

`go test ./internal/files` runs the seed cases without PostgreSQL. Run
`make fuzz` to generate inputs for path normalization and API token permissions
for 10 seconds each, as in CI. Use `make fuzz FUZZTIME=5m` for longer runs.
To run one target directly without Make:

```sh
go test ./internal/files -run '^$' -fuzz '^FuzzAccessNarrow$' -fuzztime 30s -parallel 2
```

If Go saves a failing input under `internal/files/testdata/fuzz/`, keep it
with the fix so ordinary test runs replay it.

## Layout

```
cmd/filebrowser/     CLI: serve, migrate, user ..., health, version, service (Windows)
internal/auth/       passwords, TOTP, keys, sessions, rate limiting, OIDC
internal/server/     routes (deny by default), middleware, handlers, static SPA
internal/files/      os.Root confinement, access checks, ops, trash, zip, search
internal/uploads/    tus integration (app uploads and drop links)
internal/shares/     share tokens, unlock cookies, signed links
internal/media/      sandboxed ffmpeg runner, probe, plans, jobs, thumbnails, subtitles
internal/sandbox/    Windows AppContainer launcher for ffmpeg
internal/store/      PostgreSQL (pgx) and embedded migrations
internal/audit/      audit log
web/                 SvelteKit 3 SPA (adapter-static, pnpm), embedded from web/build
deploy/              LXC (install/update), Docker (compose, seccomp), Windows (service, update)
```
