#!/bin/bash
# Exercises deploy/lxc/filebrowser-update against release files made here and signed with a
# throwaway key, served by a stand-in for the GitHub API: a release is installed only when it
# is signed for its own version and is not older than the installed one.
#
# The updater writes to fixed system paths, so this runs as root in a disposable container:
#
#   docker run --rm -v "$PWD:/src:ro" debian:13 bash /src/.github/ci/update-test.sh
set -euo pipefail
if [ ! -f /.dockerenv ] || [ "$(id -u)" != 0 ]; then
	echo "run this as root in a disposable container" >&2
	exit 1
fi
UPDATER=${1:-$(cd "$(dirname "$0")/../.." && pwd)/deploy/lxc/filebrowser-update}

if ! command -v jq >/dev/null || ! command -v ssh-keygen >/dev/null; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq --no-install-recommends jq openssh-client >/dev/null
fi

ETC=/etc/filebrowser
LIB=/usr/local/lib/filebrowser
INSTALLED_UPDATER=/usr/local/sbin/filebrowser-update
BIN=filebrowser-linux-$(dpkg --print-architecture)
T=$(mktemp -d)
mkdir -p "$T/bin" "$T/rel" "$T/api/releases/tags" "$T/api/releases/assets" "$ETC"
export PATH=$T/bin:$PATH

# No service manager and no database in the container: nothing is restarted or health-checked.
cat >"$T/bin/systemctl" <<'EOF'
#!/bin/sh
[ "$1" != is-enabled ]
EOF
cat >"$T/bin/runuser" <<'EOF'
#!/bin/sh
echo dump
EOF
# Serves $T/api as https://api.github.com/repos/optocloud/filebrowser/.
cat >"$T/bin/curl" <<EOF
#!/bin/bash
out= url=
while [ \$# -gt 0 ]; do
	case "\$1" in
		-o) out=\$2; shift ;;
		-H | --proto) shift ;;
		https://*) url=\$1 ;;
	esac
	shift
done
file=$T/api/\${url#https://api.github.com/repos/optocloud/filebrowser/}
[ -f "\$file" ] || exit 22
if [ -n "\$out" ]; then cp "\$file" "\$out"; else cat "\$file"; fi
EOF
chmod +x "$T/bin/"*

ssh-keygen -q -t ed25519 -N '' -C '' -f "$T/key"
printf 'filebrowser-release namespaces="filebrowser-release" %s\n' "$(cat "$T/key.pub")" >"$ETC/release_signers"

# release NAME REPORTS [SIGNED...]: release files in $T/rel/NAME. The binary reports version
# REPORTS, and SHA256SUMS carries one version line per SIGNED, as release.yml writes it.
release() {
	local name=$1 reports=$2 d=$T/rel/$1 v
	shift 2
	mkdir -p "$d/deploy/lxc"
	printf '#!/bin/sh\necho %s\n' "$reports" >"$d/$BIN"
	{ cat "$UPDATER"; echo "# shipped with $name"; } >"$d/deploy/lxc/filebrowser-update"
	tar --owner=1234 --group=1234 -czf "$d/deploy.tar.gz" -C "$d" deploy
	rm -r "$d/deploy"
	(cd "$d" && sha256sum "$BIN" deploy.tar.gz >SHA256SUMS)
	for v in "$@"; do echo "# filebrowser-release $v" >>"$d/SHA256SUMS"; done
	ssh-keygen -q -Y sign -f "$T/key" -n filebrowser-release "$d/SHA256SUMS"
}

# publish NAME TAG: the repository offers the files of NAME as release TAG.
asset=0
publish() {
	local name=$1 tag=$2 f assets=
	for f in "$BIN" deploy.tar.gz SHA256SUMS SHA256SUMS.sig; do
		asset=$((asset + 1))
		cp "$T/rel/$name/$f" "$T/api/releases/assets/$asset"
		assets+="${assets:+,}{\"name\":\"$f\",\"id\":$asset}"
	done
	echo "{\"tag_name\":\"$tag\",\"assets\":[$assets]}" >"$T/api/releases/tags/$tag"
}
latest() { cp "$T/api/releases/tags/$1" "$T/api/releases/latest"; }

installed() {
	if [ -x "$LIB/current/filebrowser" ]; then "$LIB/current/filebrowser" version; else echo none; fi
}

# check STATUS INSTALLED MESSAGE ARGS...: the updater exits with STATUS, says MESSAGE and
# leaves version INSTALLED in place.
check() {
	local status=$1 version=$2 message=$3 got=0 out
	shift 3
	out=$(bash "$UPDATER" "$@" 2>&1) || got=$?
	if [ "$got" != "$status" ] || [[ "$out" != *"$message"* ]] || [ "$(installed)" != "$version" ]; then
		echo "FAIL: filebrowser-update $*" >&2
		echo "  want: exit $status, \"$message\", $version installed" >&2
		echo "  got:  exit $got, $(installed) installed, output:" >&2
		echo "$out" >&2
		exit 1
	fi
	echo "ok: filebrowser-update $* ($message)"
}

# updater_from NAME: the installed updater is the one release NAME shipped.
updater_from() {
	grep -qx "# shipped with $1" "$INSTALLED_UPDATER" || {
		echo "FAIL: the installed updater is not the one from $1" >&2
		exit 1
	}
	echo "ok: the installed updater is the one from $1"
}

release v1.0.0 v1.0.0 v1.0.0
release v1.1.0 v1.1.0 v1.1.0
release v2.0.0 v2.0.0 v2.0.0
release legacy v1.5.0                # as published before SHA256SUMS named its version
release relabelled v1.0.0 v3.0.0     # signed for a version its binary is not
release twice v2.1.0 v2.1.0 v2.2.0   # two version lines
release malformed v2.1.0 v2.1        # not vMAJOR.MINOR.PATCH
cp -r "$T/rel/v2.0.0" "$T/rel/edited" # the version line changed after signing
sed -i 's/^# filebrowser-release v2.0.0$/# filebrowser-release v9.0.0/' "$T/rel/edited/SHA256SUMS"

echo "== offline (--from)"
check 1 none "v1.1.0 is older than v2.0.0, the oldest release accepted" --min-version v2.0.0 --from "$T/rel/v1.1.0"
check 0 v1.1.0 "installed v1.1.0" --min-version v1.1.0 --from "$T/rel/v1.1.0"
updater_from v1.1.0
# The archive was packed as uid 1234: root unpacks nothing for that uid to own.
owner=$(stat -c %u "$LIB/v1.1.0/deploy/lxc/filebrowser-update")
[ "$owner" = 0 ] || { echo "FAIL: the unpacked release belongs to uid $owner" >&2; exit 1; }
echo "ok: the unpacked release belongs to root"
check 1 v1.1.0 "v1.0.0 is older than the installed v1.1.0" --from "$T/rel/v1.0.0"
check 1 v1.1.0 "does not name the version it is signed for" --from "$T/rel/legacy"
check 1 v1.1.0 "the binary reports v1.0.0 but is signed as v3.0.0" --from "$T/rel/relabelled"
check 1 v1.1.0 "signed for an invalid version" --from "$T/rel/twice"
check 1 v1.1.0 "signed for an invalid version" --from "$T/rel/malformed"
check 1 v1.1.0 "SHA256SUMS signature is invalid" --from "$T/rel/edited"
check 0 v1.1.0 "v1.1.0 is already installed" --from "$T/rel/v1.1.0"

echo "== a deliberate rollback (--allow-downgrade)"
check 1 v1.1.0 "--allow-downgrade needs --version or --from" --allow-downgrade
check 1 v1.1.0 "--allow-downgrade needs --version or --from" --auto --allow-downgrade
check 1 v1.1.0 "v1.0.0 is older than v1.1.0, the oldest release accepted" \
	--min-version v1.1.0 --from "$T/rel/v1.0.0" --allow-downgrade
check 0 v1.0.0 "installed v1.0.0" --from "$T/rel/v1.0.0" --allow-downgrade
updater_from v1.1.0
check 0 v1.5.0 "installed v1.5.0" --from "$T/rel/legacy" --allow-downgrade
updater_from v1.1.0

echo "== online"
publish v1.0.0 v1.0.0
publish v1.1.0 v1.1.0
publish v2.0.0 v2.0.0
latest v2.0.0
check 10 v1.5.0 "update available: v1.5.0 -> v2.0.0" --check
check 10 v1.5.0 "update available: v1.5.0 -> v2.0.0" --auto
check 0 v2.0.0 "installed v2.0.0"
updater_from v2.0.0
check 0 v2.0.0 "up to date (v2.0.0)"

# Whoever can edit releases, but cannot sign one, points "latest" back at an older release.
latest v1.1.0
check 0 v2.0.0 "the latest release, v1.1.0, is older and is ignored"
check 0 v2.0.0 "the latest release, v1.1.0, is older and is ignored" --check
echo AUTO_UPDATE=yes >"$ETC/update.env"
check 0 v2.0.0 "the latest release, v1.1.0, is older and is ignored" --auto

# The same person publishes an older release's complete, validly signed files under a new tag.
publish v1.1.0 v3.0.0
latest v3.0.0
check 1 v2.0.0 "release v3.0.0 holds the files of v1.1.0"
check 1 v2.0.0 "release v3.0.0 holds the files of v1.1.0" --auto
publish legacy v3.1.0
latest v3.1.0
check 1 v2.0.0 "does not name the version it is signed for" --auto
check 1 v2.0.0 "does not name the version it is signed for" --version v3.1.0

check 1 v2.0.0 "v1.1.0 is older than the installed v2.0.0" --version v1.1.0
check 1 v2.0.0 "--version needs vMAJOR.MINOR.PATCH" --version latest
check 1 v2.0.0 "--version and --check cannot be combined" --version v1.1.0 --check
check 0 v1.1.0 "installed v1.1.0" --version v1.1.0 --allow-downgrade
updater_from v2.0.0
latest v2.0.0
check 0 v2.0.0 "installed v2.0.0" --auto

# An installed binary that is no release cannot be compared: nothing replaces it unasked.
printf '#!/bin/sh\necho dev\n' >"$LIB/current/filebrowser"
check 1 dev "the installed version 'dev' is not a release" --auto
check 10 dev "update available: dev -> v2.0.0" --check

echo "all updater checks passed"
