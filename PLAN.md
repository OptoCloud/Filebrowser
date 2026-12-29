# Filebrowser: Project Plan

A self-hosted, publicly exposed file browser and sharer for pve01. Go backend, SvelteKit frontend, single binary.

## Goals

- Browse, upload, download and manage files on the NAS from anywhere.
- Share files and folders via links (with expiry, password, upload-only option).
- Stream audio and video in the browser, including FLAC and MKV.
- Thumbnails and gallery view for images and video.
- Login with username + password or OIDC, built into the app and publicly reachable.
- Secure enough to expose to the internet.

## Non-goals (v1)

- WebDAV, SFTP, FTP, SMB or any protocol other than HTTP(S).
- Sync clients, file versioning (ZFS snapshots cover this), collaborative editing.
- In-browser rendering of HTML, SVG or other active content.
- Live on-the-fly video transcoding (see Media pipeline, phase 2).
- Public self-registration.

## Architecture

```
internet -> Cloudflare Tunnel -> Go binary (unprivileged LXC on pve01)
                                   |- files.<domain>  embedded SvelteKit SPA + /api (session required)
                                   |- share.<domain>  /s/<token> (public, download/upload-only)
                                 PostgreSQL: users, sessions, credentials, shares, media cache index, audit log
                                 ffmpeg / ffprobe: sandboxed subprocesses
```

- **Backend:** Go (1.24+ for `os.Root`).
- **Frontend:** SvelteKit with `adapter-static` (SPA), embedded into the binary via `//go:embed`. No Node server in production.
- **Database:** PostgreSQL (`jackc/pgx/v5` with `pgxpool`, pure Go, no cgo). Schema migrations embedded in the binary.
- **Two origins:** the app origin holds the session cookie; the share origin serves user content. Uploaded HTML/SVG can never run with an authenticated session.
- **Filesystem is the source of truth.** The file tree is not mirrored in the DB, so files added via SMB or directly on the NAS appear immediately. The DB stores only metadata caches keyed by `path + size + mtime`.
- **Ingress:** Cloudflare Tunnel (no open router ports, IP hidden, TLS, DDoS protection, coarse WAF/rate limits). Auth is still fully in-app.

## Features

### v1 (MVP)

- Login: username + password (argon2id), TOTP 2FA, OIDC.
- Browse folders, list/grid views, sort, filename search.
- Upload: resumable chunked uploads via tus (`tusd` + Uppy or `tus-js-client`). Required because Cloudflare caps request bodies at 100 MB.
- Download: single files with range support (`http.ServeContent`), folders as streamed zip.
- File operations: create folder, rename, move, delete to trash, multi-select.
- Trash with auto-purge after N days. An item that cannot be purged (it holds a filesystem mounted below `files_root`, whose own reserved directory is never removed) stays listed and does not hold up the purge of the others.
- Share links: file or folder, expiry, optional password, revocable, optional download limit, upload-only "drop" links.
- Users: admin/user roles, per-user root folder and/or folder grants (read / read-write).
- Quotas: ZFS dataset quota; optional per-user quota in the app.
- Previews: images, audio, video, PDF (sandboxed iframe on the share origin).
- Thumbnails: lazy generation, cached on disk.
- Media streaming: direct play, live HLS remux / audio transcode (see Media pipeline).
- "Open in VLC/mpv" fallback via short-lived signed URL.
- Admin page: manage users, revoke sessions, view audit log.
- Mobile-friendly UI.

### v2 (later, if needed)

- Passkeys / WebAuthn.
- Live on-the-fly transcoding with hardware acceleration and seek handling.
- Subtitle burn-in for image-based subtitles (PGS/VobSub).
- Indexed search, inotify-based change detection.
- Per-share download statistics.

## Security requirements

### Request handling

- **Deny by default:** one middleware requires a valid session on every route. Explicit allowlist only: `/login`, OIDC callback, static assets, share origin routes.
- **Path confinement:** all file access goes through `os.Root` scoped to the user's allowed root. No string-based path checks. Symlinks cannot escape.
- **Reserved names:** `.filebrowser` (trash, staged uploads), `.zfs` and the first folder of `snapshots_dir` are refused in every client path, for reads and writes, at any depth and in any spelling a filesystem may fold to them (case, Unicode form, trailing dots and spaces, 8.3 short names by identity). Snapshots are read only by the versions handlers, for a live path the caller may read.
- Response headers: strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, HSTS, `Referrer-Policy: no-referrer`.
- User files served with `Content-Disposition: attachment` unless a known-safe preview type (image, audio, video, PDF on the share origin).
- Request body limits on all non-upload endpoints.

### Authentication

- argon2id password hashing with standard library parameters.
- Rate limiting per IP and per account, exponential backoff, alerts on bursts. No hard lockout.
- No user enumeration: identical errors and similar timing for unknown users (hash a dummy password).
- TOTP 2FA, mandatory for admins and for anyone who can upload or create shares.
- No email password reset in v1. Admins reset via CLI on the server.
- Recovery evicts: a password change, "log out everywhere", `reset-password`, `reset-totp` and disabling end the sessions and logins in progress, revoke the API tokens and delete the unredeemed invites of the user in one transaction; the resets also unlink OIDC identities (the user's own actions on request). Counts go to the audit log and the CLI output. API tokens are refused while `must_change_password` is set.
- A session records when its user authenticated and keeps that time when rotated. Adding or removing a sign-in method, minting a token, and admin actions that create credentials or admins need an authentication from the last 15 minutes.
- Invites are valid only while their creator exists, is enabled and is an admin.
- No public signup. Users are created by an admin or via expiring invite links.

### OIDC

- `coreos/go-oidc` + `golang.org/x/oauth2`, with PKCE, `state` and `nonce`.
- Accounts linked by `iss + sub`, never auto-linked by email.
- A login through a provider alone cannot enroll the first second factor of an account that has a password. Admins can list and unlink a user's identities (API and CLI).
- Allowed issuers and (optionally) allowed users/groups configured explicitly.

### Sessions and CSRF

- Random 256-bit session IDs stored server-side (hashed).
- Cookie: `__Host-session; HttpOnly; Secure; SameSite=Strict; Path=/`.
- Rotate the session ID on login and privilege change. Idle and absolute timeouts. "Log out all sessions."
- CSRF: SameSite=Strict plus `Origin` check (or CSRF token) on every state-changing request.
- Revocation takes effect on requests already under way, not only on new ones. Who a request acts as (session or API token, account, grants) is looked up again once its body has arrived and before it has any effect: a small body is read first (30 s to arrive), an upload is checked again before the file is put in place. A zip download rechecks access every 5 s and stops on refusal or on the third consecutive lookup failure. A single-file download or media stream that is already being sent runs to its end.
- No request is held open on data that does not come: 10 s for the headers, 30 s for a body, and an upload's body may not stand still for more than 60 s. A paused zip download holds its connection for up to 15 minutes because an interrupted zip must restart from the beginning.

### Share links

- 128+ bit random tokens, stored hashed. Mandatory expiry (configurable max).
- Scoped to exactly one file or folder via `os.Root`.
- Rate-limited per IP to prevent token brute force.
- Valid only while the owner has write access to the shared path (checked on every use), and only for the file it was made for (device, inode, creation time and generation; volume and file ID on Windows).
- Made with an API token: needs `share`, and `upload` too for a drop link; ends with the token.
- Link names stay with the user who used them for a year past the link's expiry; asking for names is rate-limited per account and refused in one way.
- Media on share links: direct play only, no transcoding.

### Untrusted media processing

- ffmpeg/ffprobe always run as subprocesses, never linked in-process.
- Sandbox: read-only access to the input only (passed as a file descriptor/handle), no network, CPU/memory/time limits: bubblewrap + prlimit on Linux, AppContainer + Job Object on Windows. Only whitelisted demuxers and decoders are used.
- The limits apply unless the config turns them off: a config without `memory_limit_mb` gets 4096 MB per run, not "no limit".
- bubblewrap also loads a seccomp filter (no new namespaces, no sockets, no kernel keyring, tracing or BPF). The filter is part of the sandbox: where it cannot be installed (an architecture other than amd64 and arm64, no descriptor left for it) the tool is not run, and outside dev mode the server does not start. Only `media.seccomp = false` runs bubblewrap without it.
- Each run on Windows has an AppContainer of its own, so one run cannot open what another was granted. A job's output loses the access list it had in the job directory when it is moved into the cache.
- Cache files are found by their cache key and opened through an `os.Root` on `cache_dir`. A path stored in PostgreSQL (`thumbnails.thumb_path`, `media_cache.cache_path`) is never opened, and deletes only a cache file of its kind.
- Pure-Go decoders for JPEG/PNG/GIF thumbnails; ffmpeg only for video frames and formats like HEIC.
- Concurrency caps for media jobs, per user and globally. Short tasks (probe, thumbnails, subtitles) share four slots, of which one user holds at most two; a share link's thumbnails count against its owner. Each user waits in a queue of their own, also for a file someone else is already waiting for: work is shared between the requests of one user, never joined behind another user's queue.
- Archive indexes are read from the file without extracting, a few at once in all and fewer per user; a user past their share is refused at once instead of queueing in front of others.

### Webhooks

- Signed (HMAC-SHA256 with timestamp), https and public addresses only except for administrators, checked on the address connected to; redirects are not followed.
- Deliveries are queued and sent per user, with bounded calls in flight per user and per hook, a deadline per attempt, retries that wait in the queue, and a circuit breaker per hook: a slow or dead receiver delays only its owner. Only final failures count toward the three consecutive failures that open the breaker. A burst of first attempts can still be retried.
- A queued delivery is sent only if its hook and its owner still stand when its turn comes: both are read again before every call, so a hook that was deleted or disabled, or whose owner was (also from the command line, which is another process), gets nothing that was still waiting.
- A hook's owner is shown the kind of failure only; the error, which names what the server resolved and connected to, goes to the server log and to administrators' own hooks.

### Audit and assurance

- Audit log: logins, failures, OIDC links, share creation/revocation, share access, admin actions.
- Logs hold no bearer tokens: share, signed-link and invite tokens are masked wherever an address is logged, also in browsers' policy violation reports, of which only scheme, host and path are kept.
- A refused OIDC callback is recorded as a fixed reason, never the text of the request or the provider: a few per IP, and not at all when the request carries no login that was started here.
- Tests: every route without a session returns 401; traversal attempts (`..`, `%2e%2e`, symlinks, absolute paths) fail.
- CI: `go vet`, `gosec`, `govulncheck`, `semgrep`, `npm audit`; Renovate/Dependabot.
- OWASP ZAP scan against a staging instance before public exposure.

## Media pipeline

Uses the distribution's ffmpeg (Debian 13: 7.1, security-supported; jellyfin-ffmpeg optional) as a sandboxed subprocess; ffmpeg 6.0+ is required for the fd: input protocol.

1. **Probe:** `ffprobe` each media file once; cache codecs, tracks and duration in PostgreSQL.
2. **Client capabilities:** the frontend reports what it can play (`MediaSource.isTypeSupported`, `canPlayType`).
3. **Choose the cheapest path:**
   | Case | Action |
   |---|---|
   | Browser supports container and codecs (FLAC, MP4, WebM, some MKV) | Direct play with range requests |
   | MKV with supported video and audio codecs (or a non-first audio track) | Live HLS: fragmented MP4, video and audio copied (audio-only files: cached remux) |
   | Unsupported audio (AC3, DTS, TrueHD) | Live HLS: copy video, transcode audio to stereo AAC while playing (audio-only files: cached AAC transcode) |
   | Text subtitles (SRT, ASS) | Convert to WebVTT, cached |
   | Unsupported video (HEVC on non-Safari, old codecs) | v1: "Open in VLC" fallback. v2: live transcode |
4. **Live HLS:** segments are planned from the video keyframes (Matroska cues, else an ffprobe packet scan) and made on request by one ffmpeg run per stream, which writes fragmented MP4 with source timestamps to a pipe; a seek restarts the run there. Segments are kept for the session (the hourly cleanup deletes them once unused for 30 minutes), and a run stops 2 minutes ahead of playback. The cue index is the uploader's, so it is read within fixed sizes and used only if it fits the probed duration and lists no more keyframes than a day of video has (345,600); otherwise the packet scan, which stops at the same number, takes its place. A stream has at most 28,800 segments (a file beyond either limit is not played as HLS), the playlist is streamed instead of built in memory, to four requests per user at a time, and the index is read holding a short-task slot. Two requests of a user plan streams at a time, and the plans kept for one user are bounded, the least recently used going first.
5. **Cache:** remuxed/transcoded files stored in a cache dataset with LRU eviction and a size cap. Generated on first play (with progress UI) or by a background job. After that, playback is plain direct play with free seeking.
6. **External player:** short-lived HMAC-signed URL for VLC/mpv, scoped to one file.

## Data model (PostgreSQL)

- `users`: id, username, password_hash, role, quota_bytes, totp_secret (encrypted), created_at, disabled (a per-user root folder is a `write` grant on e.g. `users/alice`)
- `oidc_identities`: user_id, issuer, subject, created_at
- `sessions`: id_hash, user_id, created_at, auth_at, last_seen_at, expires_at, ip, user_agent
- `grants`: user_id, path, permission (read / read-write)
- `shares`: id, token_hash, owner_id, path, kind (download / upload-only), password_hash, expires_at, max_downloads, download_count, revoked_at
- `invites`: token_hash, role, root_path, expires_at, used_at
- `trash`: id, user_id, original_path, trash_path, is_dir, size, trashed_at
- `media_probe`: path, size, mtime, probe_json
- `media_cache`: source_path, source_size, source_mtime, variant, cache_path, bytes, last_used_at
- `thumbnails`: path, size, mtime, thumb_path
- `audit_log`: id, ts, user_id, ip, action, target, details_json

## API sketch

App origin (session required unless noted):

- `POST /api/auth/login` (public), `POST /api/auth/logout`, `GET /api/auth/oidc/start` (public), `GET /api/auth/oidc/callback` (public), `POST /api/auth/totp/*`
- `GET /api/me`
- `GET /api/files?path=` list, `GET /api/files/download?path=`, `GET /api/files/zip?paths=`
- `POST /api/files/mkdir`, `POST /api/files/rename`, `POST /api/files/move`, `POST /api/files/delete`
- `/api/uploads/*` tus endpoint
- `GET /api/search?q=`
- `GET /api/thumb?path=`
- `GET /api/media/info?path=`, `POST /api/media/prepare`, `GET /api/media/stream?path=&variant=`, `POST /api/media/external-url`
- `GET/POST/DELETE /api/shares`
- `GET /api/trash`, `POST /api/trash/restore`, `POST /api/trash/purge`
- `/api/admin/*`: users, sessions, invites, audit log

Share origin (public):

- `GET /s/{token}`: share page, `GET /s/{token}/file?path=`, `POST /s/{token}/unlock` (password), `/s/{token}/upload` (tus, upload-only shares)

## Project layout

```
cmd/filebrowser/        main, CLI (serve, user add, user reset-password, migrate)
internal/auth/          passwords, totp, oidc, sessions, rate limiting
internal/http/          router, middleware (auth, csrf, headers, logging)
internal/files/         os.Root wrappers, listing, ops, zip, trash
internal/uploads/       tus integration
internal/shares/        tokens, share handlers
internal/media/         probe, thumbnails, remux/transcode jobs, sandbox runner
internal/store/         PostgreSQL access (pgx), migrations
internal/audit/
web/                    SvelteKit app (adapter-static), built into web/build and embedded
deploy/                 LXC install/update scripts, systemd units, Docker compose, Windows service scripts
```

## Deployment (pve01)

Targets: Proxmox LXC (primary), Docker and Windows; see deploy/README.md. All three run the same binary, sandbox ffmpeg (bubblewrap on Linux, AppContainer + Job Object on Windows) and update with verification, a database backup, a health check and automatic rollback.

A release's version is signed with its files, and is the version reviewed into the tree (`.github/VERSION`), not only the name of the tag: the release workflow refuses a tag that names another version, so an old commit cannot be published again as a newer release.

- Unprivileged LXC, Debian 13 "trixie" (current stable, supported to 2030), running the binary as a dedicated user via systemd (hardened unit: `ProtectSystem=strict`, `NoNewPrivileges`, etc.). Updates via `filebrowser-update` and unattended-upgrades.
- Bind-mount only the share dataset(s), read-only where possible. Separate datasets for app data, thumbnail cache and media cache.
- ZFS quotas on upload and cache datasets. Regular snapshots of data datasets.
- `cloudflared` in its own LXC or the same one, routing `files.<domain>` and `share.<domain>`.
- GPU passthrough to the LXC only if v2 live transcoding is needed.
- PostgreSQL in its own LXC (or the same one), listening only on localhost / the internal bridge, dedicated role with least privilege.
- Backups: PostgreSQL via `pg_dump` (or WAL archiving with pgBackRest) and config.

## Milestones

1. **Skeleton:** Go module, router, PostgreSQL + migrations, SvelteKit with adapter-static embedded, CI with linters.
2. **Auth:** password login, sessions, CSRF, rate limiting, CLI user management, deny-by-default middleware, auth tests.
3. **Files:** `os.Root` listing, download with ranges, file ops, trash, traversal tests.
4. **Uploads:** tus, quotas.
5. **Shares:** share origin, tokens, expiry/password, upload-only links.
6. **TOTP and OIDC.**
7. **Thumbnails and previews:** sandbox runner, pure-Go images, ffmpeg video frames.
8. **Media v1:** probe, direct play, cached remux/audio transcode, WebVTT, VLC fallback.
9. **Admin and audit log.**
10. **Hardening and launch:** ZAP scan, review, deploy behind Cloudflare Tunnel.

## Open questions

1. User model: separate spaces per user, a shared library with per-folder permissions, or both?
2. OIDC provider: Google/Microsoft directly, or self-hosted (Authentik, Pocket ID)?
3. pve01 hardware: CPU model and any GPU (determines whether v2 live transcoding is realistic)?
4. Library profile: run an ffprobe scan to count files per media bucket (direct / remux / audio transcode / full transcode).
5. Domain names for the app and share origins.
6. Are upload-only "drop" links wanted in v1?

## Deferred

- **Mandatory release signatures** (deferred 2026-10-11). Releases are unsigned today: the `RELEASE_SSH_KEY` secret is not set and v0.1.0 has no `SHA256SUMS.sig`, so the updaters (`deploy/lxc/filebrowser-update`, `deploy/windows/update.ps1`) verify checksums from the same release, which proves integrity but not authenticity. To do: create a dedicated ed25519 release key, store it as `RELEASE_SSH_KEY`, commit the public key as `deploy/release_signers`, make `release.yml` fail without the secret, have `install.sh`/`install.ps1` install the signers file, and make the updaters refuse releases without a valid signature.
