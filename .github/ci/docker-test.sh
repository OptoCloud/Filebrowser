#!/bin/bash
# Use the shipped Compose service, isolated from any existing deployment.
set -euo pipefail
cd "$(dirname "$0")/../../deploy/docker"
export FB_VERSION="smoke-$$"
export FB_APP_ORIGIN=https://files.example.org FB_SHARE_ORIGIN=https://share.example.org
POSTGRES_PASSWORD=$(openssl rand -hex 16)
export POSTGRES_PASSWORD
export COMPOSE_PROJECT_NAME="fb-$FB_VERSION"
export COMPOSE_FILE="compose.yml:../../.github/ci/smoke.compose.yml"
image=ghcr.io/optocloud/filebrowser:$FB_VERSION
cleanup() {
    docker compose down -v
    docker image rm "$image" >/dev/null || true
}
trap cleanup EXIT
docker build -t "$image" ../..
docker compose up -d --wait --wait-timeout 120 || { docker compose logs filebrowser; exit 1; }
docker compose exec -T filebrowser filebrowser health
docker compose stop filebrowser
# Make bubblewrap unavailable. A timeout or unrelated startup error also fails CI.
status=0
output=$(timeout 45s docker compose run --rm --no-deps -T \
    -v /dev/null:/usr/bin/bwrap:ro filebrowser serve 2>&1) || status=$?
if [[ $status != 1 || $output != *"media self-test"* ]]; then
    echo "Expected sandbox startup refusal, got $status: $output" >&2
    exit 1
fi
