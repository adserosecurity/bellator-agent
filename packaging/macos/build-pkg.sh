#!/bin/bash
set -euo pipefail

VERSION="${1:?Usage: build-pkg.sh VERSION [ARCH]}"
ARCH="${2:-arm64}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
STAGING="$(mktemp -d)"

trap "rm -rf $STAGING" EXIT

# Create staging directory structure
mkdir -p "$STAGING/root/usr/local/bin"
mkdir -p "$STAGING/root/etc/bellator"
mkdir -p "$STAGING/root/var/log/bellator"
mkdir -p "$STAGING/scripts"
mkdir -p "$STAGING/resources"

# Copy binaries
cp "$AGENT_DIR/dist/bellator-agent-darwin-${ARCH}" "$STAGING/root/usr/local/bin/bellator-agent"
cp "$AGENT_DIR/dist/bellator-hook-darwin-${ARCH}" "$STAGING/root/usr/local/bin/bellator-hook"
chmod 755 "$STAGING/root/usr/local/bin/bellator-agent"
chmod 755 "$STAGING/root/usr/local/bin/bellator-hook"

# Copy plist to resources (postinstall will move it)
cp "$SCRIPT_DIR/io.bellator.agent.plist" "$STAGING/resources/"

# Copy postinstall script
cp "$SCRIPT_DIR/scripts/postinstall" "$STAGING/scripts/postinstall"
chmod 755 "$STAGING/scripts/postinstall"

# Build component package
pkgbuild \
    --root "$STAGING/root" \
    --scripts "$STAGING/scripts" \
    --identifier io.bellator.agent \
    --version "$VERSION" \
    --install-location / \
    "$STAGING/bellator-agent-component.pkg"

# Build final installer package
mkdir -p "$AGENT_DIR/dist"
productbuild \
    --package "$STAGING/bellator-agent-component.pkg" \
    --resources "$STAGING/resources" \
    "$AGENT_DIR/dist/bellator-agent-${VERSION}-darwin-${ARCH}.pkg"

echo "Package built: dist/bellator-agent-${VERSION}-darwin-${ARCH}.pkg"
