# Deploying filebrowser

Three supported targets. The LXC container is the primary one; Docker and
Windows run the same binary with the same security model (ffmpeg always runs
in a sandbox; the server refuses to start if the sandbox does not work).

| | Proxmox LXC | Docker | Windows |
|---|---|---|---|
| OS | Debian 13 "trixie" | `debian:13-slim` image | Windows 10/11, Server 2019+ |
| PostgreSQL | 17 (Debian), peer auth over the local socket | `postgres:17-trixie` | 17 (EDB installer) |
| ffmpeg sandbox | bubblewrap | bubblewrap (seccomp profile in `docker/`) | AppContainer + Job Object |
| Process manager | systemd (hardened unit) | Docker (built-in init reaps sandbox processes) | Windows service, virtual account |
| App updates | `filebrowser-update` | verified, pinned image + `docker compose pull` | `update.ps1` |
| OS updates | unattended-upgrades | rebuild/pull the image | Windows Update |

Version policy: Debian 13 is the current Debian stable, supported until mid-2030
(Debian LTS included). PostgreSQL 17 is Debian 13's version. The frontend is
built with Node 26 LTS (build time only; Node is not needed at runtime).

## Releases

To cut a release, set `.github/VERSION` to `vX.Y.Z` in the last reviewed commit
on master before the release, then tag that commit `vX.Y.Z`. CI checks the
version format. The release workflow checks that the tag matches the file.

Pushing the tag runs `.github/workflows/release.yml`, which publishes:

- `filebrowser-linux-amd64`, `filebrowser-linux-arm64`, `filebrowser-windows-amd64.exe`
- `deploy.tar.gz` (this directory, with `release_signers` and `VERSION` added)
  and `SHA256SUMS`
- `SHA256SUMS.sig` (required, signed with the `RELEASE_SSH_KEY` secret)
- `ghcr.io/optocloud/filebrowser:vX.Y.Z` and `:latest` (amd64 and arm64), with
  a build provenance attestation for the image digest (see [Docker](#2-docker))

The workflow is split by what each job is trusted with:

- `build` runs the third-party build code (npm packages, Go modules) with a
  read-only token and no secret, and hands its files on with their SHA-256.
- `publish` is the only job with the signing key and with write access. It
  checks out nothing and runs no build tool: it checks the files against the
  build's digests, adds `release_signers` (the public half of the key) and
  `VERSION` to `deploy.tar.gz`, signs `SHA256SUMS`, attests and publishes.
- `image` builds and pushes the image; `image-attest` signs the pushed digest
  with the workflow's identity and only then moves `latest` to it.

Before pushing the first tag, configure these required repository settings.
The workflow cannot set them itself.

- A tag ruleset (Settings > Rules > Rulesets, target tags `v*`) that restricts
  creating, updating and deleting those tags to the people who release.
- A `release` environment (Settings > Environments) limited to tags `v*.*.*`
  with required reviewers. Before approving, check that the tag points to the
  reviewed release commit and that its workflow checks the version.
- Store `RELEASE_SSH_KEY` only as a secret of that environment. Remove any
  repository-level copy so access to the key requires environment approval.

Both updaters require signed checksums and an installed trust file. Configure
an unencrypted SSH signing key in the release secret before tagging. Verify
the initial archive independently before running either installer, for example
with `gh attestation verify deploy.tar.gz --repo OptoCloud/Filebrowser`.
The installers copy the bundled public key only on first install. Windows
requires OpenSSH Client. **Before upgrading an existing installation**, install
the independently verified `deploy/release_signers` next to the config
(`/etc/filebrowser/release_signers` or `C:\ProgramData\filebrowser\release_signers`):

```
filebrowser-release namespaces="filebrowser-release" ssh-ed25519 AAAA...
```

For key rotation, add the new public key as a second line on all hosts before
switching the release secret. Remove the old line after rollout. Keep this file
writable only by administrators. Offline installs also need `SHA256SUMS.sig`.
Remove the obsolete `media.allow_unsandboxed` setting before upgrading.
Production requires the platform sandbox. Only dev mode permits `sandbox = "none"`.

A config that leaves out `media.memory_limit_mb` now gets 4096 MB per ffmpeg run
(it used to mean no limit); `0` still turns the limit off, and the server says
so in its log at startup. With `sandbox = "bwrap"` the sandbox's seccomp filter
is required: the release binaries (amd64, arm64) have it, a binary built for
another architecture does not start until `media.seccomp = false` is set.

### Versions and rollback

A signed release stays validly signed for ever, so the signature alone would let
anyone who can edit the repository's releases, without the key, move hosts back
to an old release: by marking it "latest", or by uploading its files under a new
tag. Therefore:

- `SHA256SUMS` ends with the line `# filebrowser-release vX.Y.Z`, so the
  signature covers the version. The updaters require the signed version, the
  release tag and the binary's own `version` to be the same.
- A commit is released only under the version reviewed into it
  (`.github/VERSION`, checked against the tag before anything is built). The
  version that gets signed comes from the tag's name, and a tag can be put on
  any commit: without this check a new, higher tag on an old master commit
  would have that old code built, signed and published as an update. With it,
  an old commit can only be released as the version it always was, which no
  host that runs something newer installs. Tags and releases are not what this
  rests on, because whoever can create a tag can also delete one.
- The updaters install nothing older than the installed version. A "latest"
  that is older is reported and ignored.
- A first install takes nothing older than its own `deploy.tar.gz`
  (`deploy/VERSION`, passed on as `--min-version` / `-MinVersion`).

Going back on purpose stays possible:

| | LXC | Windows |
|---|---|---|
| to the version installed before | `filebrowser-update --rollback` | `update.ps1 -Rollback` |
| to a named older release | `filebrowser-update --version vX.Y.Z --allow-downgrade` | `update.ps1 -Version vX.Y.Z -AllowDowngrade` |
| to downloaded files | `filebrowser-update --from DIR --allow-downgrade` | `update.ps1 -From DIR -AllowDowngrade` |

`--allow-downgrade` is never the default and the timer never uses it. It is also
needed for the releases up to v0.8.4, whose `SHA256SUMS` names no version; their
binary's `version` is then what is compared. On LXC a downgrade keeps the newer
`filebrowser-update` in place, so the next update is checked again. An older
binary does not know a schema that a newer one migrated: restore the database
backup taken before that update if the older release does not start.

What these checks cannot see is a release being withheld: someone who can edit
the repository's releases can still keep "latest" at a release that is newer
than the installed one but not the newest. `filebrowser-update --check` shows
which release a host would take. And every commit between two changes of
`.github/VERSION` can be released under the same version: someone who can push
tags and delete a release could publish version X again from another commit
that names X, earlier or later than the one that was released. A host that has
X takes that for no update; one that is still below X gets reviewed code that
is newer than what it runs. The tag ruleset and the environment's reviewers
(see [Releases](#releases)) are what stops this.

Upgrading from v0.8.4 or older: the old updaters install a newer release as
before (to them the version line is a comment). On LXC the new updater arrives
with that release. On Windows copy `update.ps1` and `trust.ps1` from the new
`deploy.tar.gz` yourself, as below; until then that host has no version check.

While the repository is private, the updaters need a read-only GitHub token
(fine-grained, *Contents: read* on this repository). Docker hosts need
`docker login ghcr.io` with a token that has `read:packages`.

## 1. Proxmox LXC (primary)

Unprivileged Debian 13 container, binary under systemd, PostgreSQL in the same
container on its local socket (no database password), Cloudflare Tunnel in front.

### Create the container (on the Proxmox host)

```sh
tar -xzf deploy.tar.gz
bash deploy/lxc/create-ct.sh <ctid> /tank/share /tank/fb-data /tank/fb-cache [storage] [bridge]
```

The script downloads the newest `debian-13-standard` template and creates an
unprivileged container with `nesting=1` (bubblewrap and the systemd sandboxing
need unprivileged user namespaces). The three host directories are mounted at
`/srv/share`, `/var/lib/filebrowser` and `/var/cache/filebrowser`. Inside the
container the service user is uid/gid 990, which the host sees as 100990, so
those directories must be owned by (or ACL-writable for) 100990. PostgreSQL
lives on the container's root disk, which vzdump backups and snapshots cover.

### Install (inside the container)

```sh
pct push <ctid> deploy.tar.gz /root/deploy.tar.gz && pct enter <ctid>
tar -xzf deploy.tar.gz
GITHUB_TOKEN=<read-only token> \
FB_APP_ORIGIN=https://files.example.com FB_SHARE_ORIGIN=https://share.example.com \
  bash deploy/lxc/install.sh
```

`install.sh` is idempotent. It:

- installs PostgreSQL, bubblewrap, ffmpeg (Debian's; `FFMPEG=jellyfin` uses the
  Jellyfin repository instead) and unattended-upgrades;
- creates the `filebrowser` user, the database (peer authentication) and
  `/etc/filebrowser/{filebrowser.toml,env,update.env}`;
- installs the latest release with `filebrowser-update` (never one older than
  the `deploy.tar.gz` it was run from), the hardened systemd unit and a daily
  update timer, then starts the service and checks its health.

Offline: download the release files into a directory and pass `--from DIR`.

Create the first admin (TOTP enrollment is forced at first login):

```sh
runuser -u filebrowser -- env $(cat /etc/filebrowser/env) \
  filebrowser -config /etc/filebrowser/filebrowser.toml user add admin -admin
```

### Updating

- **filebrowser:** `filebrowser-update`. It downloads and verifies the release
  (signature, checksums, signed version; nothing older than what is installed,
  see [Versions and rollback](#versions-and-rollback)),
  backs up the database (`/var/backups/filebrowser`, last 5 kept), installs the
  new version next to the old one (`/usr/local/lib/filebrowser/<version>`),
  restarts, waits for `filebrowser health` and **rolls back automatically** if
  the new version is unhealthy. `filebrowser-update --rollback` switches back by
  hand; `--check` only reports. The daily `filebrowser-update.timer` reports new
  releases in the journal, or installs them when `AUTO_UPDATE=yes` is set in
  `/etc/filebrowser/update.env`. Migrations run at startup and only add to the
  schema; a backup is taken before each update in case one has to be restored.
- **Debian packages** (ffmpeg, bubblewrap, PostgreSQL minor releases, OpenSSL,
  ...): unattended-upgrades installs security and point-release updates daily.
  ffmpeg and bubblewrap are started per job, so no restart is needed.
- **Snapshots:** for extra safety take `pct snapshot <ctid> pre-update` on the
  host before larger updates.
- **Next Debian release:** Debian 14 is expected in 2027. Upgrade in place
  (`apt full-upgrade` after switching the sources to the new codename) or
  create a new container and move the data mounts and a `pg_dump`.

### Cloudflare Tunnel

Install `cloudflared` (in this container or its own) and use `cloudflared.yml`.
Set `trusted_ip_header = "CF-Connecting-IP"` and keep `listen =
"127.0.0.1:8080"`, so the app is only reachable through the tunnel and rate
limits see real client IPs (`trusted_proxies` defaults to localhost). The Docker
image ships with both set for a tunnel running beside the container.

If Cloudflare instead connects to the server directly (an open port, no
tunnel), add `"cloudflare"` to `trusted_proxies`: it stands for the address
ranges Cloudflare publishes for its edge, fetched once a day from
`api.cloudflare.com` and kept in `data_dir` (the last good list stays in use
when a fetch fails). Behind a tunnel it has no effect, since the peer is
`cloudflared`.

Recommended Cloudflare settings: a WAF rate-limit rule on `/api/auth/login`,
`/s/*/api/unlock` and `/api/auth/invite*`; a Cache Rule that bypasses caching
for both hostnames.

### Large uploads through R2 (optional)

Cloudflare limits a request to 100 MB, so behind the tunnel a large upload is
many requests, all of which pass through it. With an R2 bucket configured, a
file from `threshold` up (1 GiB by default) instead goes from the browser
straight to the bucket, and the server fetches it from there and deletes it:
the bucket only ever holds uploads in transit. It applies to signed-in users,
API tokens and drop links alike; without the `[r2]` section nothing changes.

1. Create a bucket (say `filebrowser-ingest`), used for nothing else.
2. Give it a CORS policy that lets the two origins PUT:

   ```json
   [{ "AllowedOrigins": ["https://files.example.com", "https://share.example.com"],
      "AllowedMethods": ["PUT"], "AllowedHeaders": ["*"], "MaxAgeSeconds": 3600 }]
   ```

3. Add two lifecycle rules as a backstop for what the server could not clean up
   itself: delete objects after 7 days, and abort incomplete multipart uploads
   after 7 days.
4. Create an R2 API token with **Object Read & Write** on **that bucket only**,
   and put its S3 credentials in the configuration:

   ```toml
   [r2]
   endpoint = "https://<account id>.r2.cloudflarestorage.com"
   bucket = "filebrowser-ingest"
   access_key_id = "..."
   # secret_access_key, or FB_R2_SECRET_ACCESS_KEY in /etc/filebrowser/env
   # threshold = 1073741824          # files from this size go through the bucket
   # part_size = 67108864            # 64 MiB
   # max_pending_bytes = 214748364800 # what uploads in progress may hold there
   # max_pending_bytes_per_user = 0   # how much of that one user may hold (0: half)
   ```

The browser is never given those credentials: for each part of a file the
server signs an address good for that upload, that part and that exact size,
for 15 minutes. What a user or a drop link may upload is decided before
anything is sent, as for other uploads. Each part fetched from the bucket is
checked against the checksum the bucket holds for it, and a file whose parts
have none is not fetched at all: if the store's part ETags are not MD5 sums,
uploads are refused when they are completed, the server log says why, and
`verify_md5 = false` turns that check off (sizes are always checked). The
server asks only the configured endpoint: it does not follow a redirect from
there.

An upload holds its room in the bucket, and its quota, from the moment it is
begun, so that room is not to be had for nothing:

- The uploads of one user, together with those through that user's drop
  links, hold at most `max_pending_bytes_per_user` (half of
  `max_pending_bytes` if unset; a configuration from before the key existed
  gets that half). The drop links of one user hold at most half of that share
  between them, and at most 8 uploads are being sent through one link at a
  time (64 of a user's own): whoever holds a link is a stranger, and cannot
  take the bucket from the link's owner. Only what an administrator uploads
  signed in is held to `max_pending_bytes` alone. An administrator's API
  tokens are held to the share like any user.
- The bucket is a way around the tunnel, not the only way in. A file that is
  larger than the bucket takes from its sender (the share above; half of it
  through a drop link), or that finds no room there at the moment, is not
  refused: the web interface sends it to the server itself, in requests of
  50 MB as it would without a bucket. (`begin` answers such a file with 413
  and the code `r2_too_large`, or 503 and `r2_busy`; a client of the API can
  do the same.) Where `uploads.max_size` is larger than the share and files
  of that size should not pass the tunnel, raise
  `max_pending_bytes_per_user`.
- An upload of which the bucket has not received one whole part within an hour
  (per 64 MiB of `part_size`) is dropped. After that it may stand still for a
  day (two hours on a drop link) since the bucket last received more of it.
- A file that cannot be fetched from the bucket, or not stored once it is
  fetched, is tried again: after 30 seconds, then at growing intervals up to
  an hour, for as long as the trouble may pass (a full disk, bucket
  credentials that were replaced, a database that is away). After at least
  three days and eight attempts, another failure ends the upload. The server
  deletes its object, releases the space and logs the file name
  (`r2 pull given up`). So a
  full disk or unusable bucket credentials lose the uploads that wait for
  them only if they last longer than that. An object that is not what was
  uploaded (its size or a part's checksum differs) is given up after three
  attempts, and an upload that can never be stored (its link was revoked, its
  owner may no longer write there) at once. At an upgrade, the fetches that
  are waiting start afresh: attempts counted by an earlier version are not
  held against them.

Any S3-compatible store works the same way (set `region` if it needs one).

## 2. Docker

```sh
cd deploy/docker
cat > .env <<'EOF'
FB_VERSION=v1.2.3@sha256:<verified digest, see below>
POSTGRES_PASSWORD=<random>
FB_APP_ORIGIN=https://files.example.com
FB_SHARE_ORIGIN=https://share.example.com
FILES_DIR=/path/to/files
EOF
docker compose up -d
docker compose exec filebrowser filebrowser user add admin -admin
```

- The image is Debian 13 slim with Debian's ffmpeg and bubblewrap, runs as
  uid 990 (make `FILES_DIR` writable for it), with a read-only root filesystem
  and no capabilities.
- The ffmpeg sandbox needs unprivileged user namespaces. `seccomp-bwrap.json` is
  Docker's default seccomp profile plus `clone`/`unshare`/`mount`/`umount2`/
  `pivot_root`/`setns`; Docker's AppArmor profile forbids `mount`, hence
  `apparmor=unconfined`. Do not grant capabilities or `privileged` instead.
- Each ffmpeg run is limited to `media.memory_limit_mb` (4096) of memory, so a
  runaway one is stopped before the container reaches `mem_limit` (`FB_MEMORY`,
  8g) and takes the server with it. Lower it together with `FB_MEMORY`.
- On hosts that restrict unprivileged user namespaces (Ubuntu 23.10+), set
  `sysctl kernel.apparmor_restrict_unprivileged_userns=0`, or the server
  refuses to start with a media self-test error.
- filebrowser runs as PID 1 and reaps the sandbox's helper processes itself; no
  `--init` needed.
- Update: verify the new release's image as below, put it in `FB_VERSION`, then
  `docker compose pull && docker compose up -d` (back up first with
  `docker compose exec postgres pg_dump -U filebrowser -Fc filebrowser > backup.dump`).

### Verifying and pinning the image

A registry tag can be moved by anyone who can write to the package, so the
compose file has no default image: `FB_VERSION` must name a release, and should
carry the digest you verified. The release workflow attests each image digest
(a Sigstore signature under the workflow's identity, no long-lived key):

```sh
# The digest the registry currently gives for the release ("Digest: sha256:...").
docker buildx imagetools inspect ghcr.io/optocloud/filebrowser:v1.2.3
# Was exactly that digest built by this repository's release workflow, from tag v1.2.3?
gh attestation verify oci://ghcr.io/optocloud/filebrowser@sha256:<digest> \
  --repo OptoCloud/Filebrowser \
  --signer-workflow OptoCloud/Filebrowser/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3
```

Only when that succeeds, set `FB_VERSION=v1.2.3@sha256:<digest>` in `.env`.
Docker then runs that image and no other, whatever the tag points at later.
`--source-ref` is what stops an older release's image from passing as a newer
one. A bare `FB_VERSION=v1.2.3` still works, but trusts the registry at every
pull; `latest` is only moved to attested digests, and is checked by nobody.
Write the repository in `--signer-workflow` with the capitalisation GitHub shows
for it. While the repository is private, `gh` needs `gh auth login` with read
access to it. Images of releases up to v0.8.4 have no attestation.

## 3. Windows

Prerequisites: PostgreSQL 17 (`winget install PostgreSQL.PostgreSQL.17`; then
run `postgres.sql` with psql), and ffmpeg 6.0+ placed under Program Files, for
example `C:\Program Files\ffmpeg\bin`.

Starting with v0.8.3, keep `trust.ps1` beside `update.ps1`. For an existing
installation, verify the deployment archive as described above and copy both
scripts from `deploy/windows` to `C:\Program Files\filebrowser` before updating.
The binary updater does not replace these scripts, so copy them again from the
first release after v0.8.4 to get its version checks
([Versions and rollback](#versions-and-rollback)).

The installer and updater reject reparse points, untrusted owners and unexpected
access grants on the settings directory, update settings, signing keys and backup
directory. If validation fails, stop and investigate the directory and its
contents. Do not take ownership of unknown files just to pass the check.
Restore trusted settings and the independently verified signer from a known
good source.

From an elevated PowerShell 7 prompt, in the extracted `deploy\windows`:

```powershell
.\install.ps1 -AppOrigin https://files.example.com -ShareOrigin https://share.example.com `
  -FilesRoot D:\Share -DatabaseUrl 'postgres://filebrowser:<password>@localhost/filebrowser' `
  -FFmpegDir 'C:\Program Files\ffmpeg\bin' -GitHubToken <read-only token>
& 'C:\Program Files\filebrowser\filebrowser.exe' -config C:\ProgramData\filebrowser\filebrowser.toml user add admin -admin
```

- The service runs as the virtual account `NT SERVICE\filebrowser`, with access
  only to `C:\ProgramData\filebrowser\{data,cache}`, the config (read) and
  `FilesRoot`. It starts automatically and restarts on failure; logs go to the
  Event Log (Application, source "filebrowser").
- ffmpeg runs in an AppContainer without capabilities: no network, no access
  to files except the input (passed as a handle) and a per-job scratch folder,
  and inside a Job Object (memory and CPU limits, no child processes, killed
  together with the server). Every run has a container of its own, and what it
  leaves in the cache keeps no access for any container.
- Update: `& 'C:\Program Files\filebrowser\update.ps1'` (same verification,
  version checks, database backup via pg_dump, health check and automatic
  rollback as on Linux; `-Check`, `-Rollback`, `-Version vX.Y.Z`, `-From DIR`,
  `-AllowDowngrade`). Schedule it with Task Scheduler if you want automatic
  updates.
- Put a TLS-terminating proxy or Cloudflare Tunnel in front, as on Linux.

## Before going public

- CI is green: Go tests on Debian 13 and Windows, gosec, staticcheck,
  govulncheck, semgrep, pnpm audit.
- OWASP ZAP baseline/full scan against a staging instance, authenticated with a
  test account.
- The two origins are different hosts and HSTS is served.
