#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# Bellator Agent installer for macOS and Linux
# Usage:
#   BELLATOR_TOKEN=<token> BELLATOR_SERVER=<url> bash install.sh
#   BELLATOR_VERSION=0.3.1 BELLATOR_TOKEN=... BELLATOR_SERVER=... bash install.sh
# ---------------------------------------------------------------------------

# -- Colors -----------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

info()    { printf "${CYAN}[INFO]${NC}  %s\n" "$*"; }
success() { printf "${GREEN}[OK]${NC}    %s\n" "$*"; }
warn()    { printf "${YELLOW}[WARN]${NC}  %s\n" "$*"; }
error()   { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; }
fatal()   { error "$@"; exit 1; }

# -- Preflight checks -------------------------------------------------------
command -v curl  >/dev/null 2>&1 || fatal "curl is required but not installed."

[[ -z "${BELLATOR_TOKEN:-}" ]]  && fatal "BELLATOR_TOKEN environment variable is required."
[[ -z "${BELLATOR_SERVER:-}" ]] && fatal "BELLATOR_SERVER environment variable is required."

API_BASE="${BELLATOR_SERVER%/}/api/v1"

# -- Detect OS & arch -------------------------------------------------------
detect_platform() {
    local raw_os raw_arch
    raw_os="$(uname -s)"
    raw_arch="$(uname -m)"

    case "${raw_os}" in
        Darwin) OS="darwin" ;;
        Linux)  OS="linux"  ;;
        *)      fatal "Unsupported operating system: ${raw_os}" ;;
    esac

    case "${raw_arch}" in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        arm64)   ARCH="arm64" ;;
        *)       fatal "Unsupported architecture: ${raw_arch}" ;;
    esac

    info "Detected platform: ${OS}/${ARCH}"
}

# -- Resolve version via Bellator API ---------------------------------------
resolve_version() {
    info "Resolving latest agent version..."
    local response
    response="$(curl -fsSL "${API_BASE}/agent/releases/")" \
        || fatal "Failed to query Bellator API for releases."

    local has_release
    has_release="$(echo "${response}" | grep -o '"has_release":\s*[a-z]*' | head -1 | grep -o 'true\|false')"
    [[ "${has_release}" != "true" ]] && fatal "No agent release available. Contact your administrator."

    VERSION="$(echo "${response}" | grep -o '"version":\s*"[^"]*"' | head -1 | sed -E 's/.*"version":\s*"([^"]+)".*/\1/')"
    [[ -z "${VERSION}" ]] && fatal "Failed to parse version from API response."

    success "Resolved version: ${VERSION}"
}

# -- Download & verify -------------------------------------------------------
TMPDIR_INSTALL="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_INSTALL}"' EXIT

download_binaries() {
    local agent_bin="bellator-agent-${OS}-${ARCH}"
    local hook_bin="bellator-hook-${OS}-${ARCH}"

    info "Downloading ${agent_bin}..."
    curl -fSL -o "${TMPDIR_INSTALL}/${agent_bin}" "${API_BASE}/agent/download/${agent_bin}"

    info "Downloading ${hook_bin}..."
    curl -fSL -o "${TMPDIR_INSTALL}/${hook_bin}" "${API_BASE}/agent/download/${hook_bin}"

    success "Downloads complete."
}


# -- Install binaries -------------------------------------------------------
install_binaries() {
    local agent_bin="bellator-agent-${OS}-${ARCH}"
    local hook_bin="bellator-hook-${OS}-${ARCH}"

    if [[ "$(id -u)" -eq 0 ]]; then
        INSTALL_DIR="/usr/local/bin"
        info "Installing as root to ${INSTALL_DIR}..."
    else
        INSTALL_DIR="${HOME}/.bellator/bin"
        mkdir -p "${INSTALL_DIR}"
        info "Installing as user to ${INSTALL_DIR}..."
    fi

    cp "${TMPDIR_INSTALL}/${agent_bin}" "${INSTALL_DIR}/bellator-agent"
    cp "${TMPDIR_INSTALL}/${hook_bin}"  "${INSTALL_DIR}/bellator-hook"
    chmod 755 "${INSTALL_DIR}/bellator-agent"
    chmod 755 "${INSTALL_DIR}/bellator-hook"

    AGENT_PATH="${INSTALL_DIR}/bellator-agent"

    success "Binaries installed to ${INSTALL_DIR}."

    if [[ "$(id -u)" -ne 0 ]]; then
        if ! echo "${PATH}" | tr ':' '\n' | grep -qx "${INSTALL_DIR}"; then
            warn "Add the following to your shell profile to put bellator-agent on PATH:"
            printf "  ${BOLD}export PATH=\"%s:\$PATH\"${NC}\n" "${INSTALL_DIR}"
        fi
    fi
}

# -- Enroll ------------------------------------------------------------------
enroll_agent() {
    info "Enrolling agent with server ${BELLATOR_SERVER}..."
    "${AGENT_PATH}" enroll --token "${BELLATOR_TOKEN}" --server "${BELLATOR_SERVER}"
    success "Agent enrolled."
}

# -- Service setup -----------------------------------------------------------
setup_service_macos() {
    local plist_label="io.bellator.agent"

    if [[ "$(id -u)" -eq 0 ]]; then
        local plist_path="/Library/LaunchDaemons/${plist_label}.plist"
    else
        local plist_path="${HOME}/Library/LaunchAgents/${plist_label}.plist"
        mkdir -p "${HOME}/Library/LaunchAgents"
    fi

    info "Creating LaunchDaemon plist at ${plist_path}..."

    cat > "${plist_path}" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${plist_label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${AGENT_PATH}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/bellator-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/bellator-agent.log</string>
</dict>
</plist>
PLIST

    launchctl load "${plist_path}"
    success "LaunchDaemon loaded."
}

setup_service_linux() {
    if [[ "$(id -u)" -eq 0 ]]; then
        local unit_path="/etc/systemd/system/bellator-agent.service"
        info "Creating systemd unit at ${unit_path}..."

        cat > "${unit_path}" <<UNIT
[Unit]
Description=Bellator Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${AGENT_PATH} run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

        systemctl daemon-reload
        systemctl enable --now bellator-agent.service
        success "systemd service enabled and started."
    else
        local unit_dir="${HOME}/.config/systemd/user"
        local unit_path="${unit_dir}/bellator-agent.service"
        mkdir -p "${unit_dir}"
        info "Creating user systemd unit at ${unit_path}..."

        cat > "${unit_path}" <<UNIT
[Unit]
Description=Bellator Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${AGENT_PATH} run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
UNIT

        systemctl --user daemon-reload
        systemctl --user enable --now bellator-agent.service
        success "User systemd service enabled and started."
    fi
}

setup_service() {
    case "${OS}" in
        darwin) setup_service_macos ;;
        linux)  setup_service_linux ;;
    esac
}

# -- Main --------------------------------------------------------------------
main() {
    printf "\n${BOLD}Bellator Agent Installer${NC}\n\n"
    detect_platform
    resolve_version
    download_binaries
    install_binaries
    enroll_agent
    setup_service
    printf "\n${GREEN}${BOLD}Bellator Agent v${VERSION} installed and running.${NC}\n\n"
}

main
