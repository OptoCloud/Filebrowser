# Multi-arch image on Debian 13 (trixie) slim. Build stages run natively and
# cross-compile; only the runtime stage runs for the target platform.
# Base images are pinned by digest; Dependabot moves the pins. There is no
# syntax directive on purpose: it would fetch an unpinned Dockerfile frontend
# for every build, and BuildKit's built-in one covers everything used here.

FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml web/.npmrc ./
COPY .github/ci/install-pnpm.sh /usr/local/bin/install-pnpm
RUN install-pnpm package.json && pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS go
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/build web/build
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -X main.version=$VERSION" -o /out/filebrowser ./cmd/filebrowser

FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg bubblewrap util-linux ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 990 filebrowser \
 && useradd -u 990 -g 990 -d /var/lib/filebrowser -s /usr/sbin/nologin filebrowser \
 && mkdir -p /srv/files /var/lib/filebrowser /var/cache/filebrowser /etc/filebrowser \
 && chown filebrowser:filebrowser /var/lib/filebrowser /var/cache/filebrowser
COPY --from=go /out/filebrowser /usr/local/bin/filebrowser
COPY deploy/docker/filebrowser.toml /etc/filebrowser/filebrowser.toml
USER filebrowser
ENV FB_CONFIG=/etc/filebrowser/filebrowser.toml
EXPOSE 8080
VOLUME ["/var/lib/filebrowser", "/var/cache/filebrowser"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["filebrowser", "health"]
# filebrowser reaps orphaned sandbox processes itself when it runs as PID 1.
ENTRYPOINT ["filebrowser"]
CMD ["serve"]
