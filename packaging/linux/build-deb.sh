#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?Usage: build-deb.sh VERSION ARCH}"
ARCH="${2:?Usage: build-deb.sh VERSION ARCH}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
STAGING="$(mktemp -d)"

trap "rm -rf $STAGING" EXIT

# Stage binaries
install -Dm755 "$AGENT_DIR/dist/bellator-agent-linux-${ARCH}" "$STAGING/usr/local/bin/bellator-agent"
install -Dm755 "$AGENT_DIR/dist/bellator-hook-linux-${ARCH}" "$STAGING/usr/local/bin/bellator-hook"

# Stage systemd unit
install -Dm644 "$SCRIPT_DIR/bellator-agent.service" "$STAGING/lib/systemd/system/bellator-agent.service"

# Create config and working directories
install -dm755 "$STAGING/etc/bellator"
install -dm755 "$STAGING/var/lib/bellator"

# Build .deb package
fpm \
  -s dir \
  -t deb \
  -n bellator-agent \
  -v "$VERSION" \
  -a "$ARCH" \
  --description "Bellator Security Agent" \
  --url "https://bellator.io" \
  --maintainer "Bellator.io <support@bellator.io>" \
  --after-install <(cat <<'POSTINST'
#!/bin/bash
systemctl daemon-reload
systemctl enable bellator-agent
POSTINST
) \
  -C "$STAGING" \
  -p "$AGENT_DIR/dist/bellator-agent_${VERSION}_${ARCH}.deb" \
  .
