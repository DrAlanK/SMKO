#!/usr/bin/env bash
# ==============================================================================
#  SMKO Server Installer & Manager
#  Repository: https://github.com/DrAlanK/SMKO
#
#  One-line install:
#    curl -fsSL https://raw.githubusercontent.com/DrAlanK/SMKO/main/install.sh | sudo bash
#
#  SECURITY: Zero hardcoded IPs, usernames, passwords, or tokens.
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

# ------------------------------------------------------------------------------
# SMKO Paths & Defaults
# ------------------------------------------------------------------------------
SMKO_REPO="${SMKO_REPO:-DrAlanK/SMKO}"
SMKO_REPO_URL="${SMKO_REPO_URL:-https://github.com/${SMKO_REPO}.git}"
SMKO_BIN_DIR="/usr/local/bin"
SMKO_BIN="${SMKO_BIN_DIR}/smko-server"
SMKO_CLI_LINK="${SMKO_BIN_DIR}/smko"
SMKO_SELF_PATH="/usr/local/lib/smko/install.sh"
SMKO_CFG_DIR="/etc/smko"
SMKO_CFG_FILE="${SMKO_CFG_DIR}/server_config.toml"
SMKO_KEY_FILE="${SMKO_CFG_DIR}/encrypt_key.txt"
SMKO_USERS_FILE="${SMKO_CFG_DIR}/users.json"
SMKO_STATE_FILE="${SMKO_CFG_DIR}/state.env"
SMKO_LOG_DIR="/var/log/smko"
SMKO_USER="smko"
SMKO_SVC="smko-server"
SMKO_UNIT_FILE="/etc/systemd/system/${SMKO_SVC}.service"
SMKO_RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/smko-no-stub.conf"
SMKO_SYSCTL_FILE="/etc/sysctl.d/99-smko-udp.conf"
SMKO_IPTABLES_RULES="/etc/iptables/smko-rules.v4"
SMKO_IPTABLES_UNIT="/etc/systemd/system/smko-iptables.service"

# Runtime options (overridable via env or CLI flags)
DOMAIN="${SMKO_DOMAIN:-}"
UDP_PORT="${SMKO_PORT:-53}"
ENC_METHOD="${SMKO_METHOD:-5}" # 5 = AES-256-GCM
MTU_HINT="${SMKO_MTU:-1232}"
BUILD_FROM_SOURCE=0
LOCAL_SRC_DIR=""
PREBUILT_BIN=""
AUTO_YES=0
ACTION=""
RELEASE_TAG="${SMKO_RELEASE_TAG:-}"
_SMKO_TMP_DIR=""

# ------------------------------------------------------------------------------
# Palette & SMKO Badges (Cyan / Emerald / Amber)
# ------------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_CYAN='\033[38;5;45m'
    C_EMERALD='\033[38;5;42m'
    C_AMBER='\033[38;5;214m'
    C_ROSE='\033[38;5;203m'
    C_SLATE='\033[38;5;245m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_CYAN=''; C_EMERALD=''; C_AMBER=''; C_ROSE=''; C_SLATE=''; C_BOLD=''; C_RESET=''
fi

ok()   { printf "  ${C_EMERALD}[OK]${C_RESET}   %s\n" "$*"; }
info() { printf "  ${C_CYAN}[INFO]${C_RESET} %s\n" "$*"; }
warn() { printf "  ${C_AMBER}[WARN]${C_RESET} %s\n" "$*" >&2; }
err()  { printf "  ${C_ROSE}[ERR]${C_RESET}  %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

_cleanup_tmp() {
    if [[ -n "${_SMKO_TMP_DIR:-}" && -d "${_SMKO_TMP_DIR}" ]]; then
        rm -rf "${_SMKO_TMP_DIR}"
    fi
    _SMKO_TMP_DIR=""
}
trap _cleanup_tmp EXIT

banner() {
    echo -e "${C_CYAN}${C_BOLD}"
    cat <<'EOF'
  ╭──────────────────────────────────────────────────────╮
  │                                                      │
  │    ███████╗███╗   ███╗██╗  ██╗ ██████╗               │
  │    ██╔════╝████╗ ████║██║ ██╔╝██╔═══██╗              │
  │    ███████╗██╔████╔██║█████╔╝ ██║   ██║              │
  │    ╚════██║██║╚██╔╝██║██╔═██╗ ██║   ██║              │
  │    ███████║██║ ╚═╝ ██║██║  ██╗╚██████╔╝              │
  │    ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝               │
  │          DNS Tunnel Server  ·  Release Manager       │
  │                                                      │
  ╰──────────────────────────────────────────────────────╯
EOF
    echo -e "${C_RESET}"
}

step() {
    echo -e "\n  ${C_CYAN}${C_BOLD}▸ $*${C_RESET}"
    echo -e "  ${C_SLATE}────────────────────────────────────────────────────${C_RESET}"
}

require_root() {
    [[ "${EUID}" -eq 0 ]] || die "Run as root (e.g. sudo bash install.sh or sudo smko)."
}

detect_platform() {
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    [[ "${OS}" == "linux" ]] || die "SMKO server supports Linux only (detected: ${OS})."
    case "$(uname -m)" in
        x86_64|amd64)  ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) die "Unsupported architecture: $(uname -m) (supported: amd64, arm64)." ;;
    esac
    if command -v apt-get >/dev/null 2>&1; then PKG_MGR="apt"
    elif command -v dnf >/dev/null 2>&1; then PKG_MGR="dnf"
    elif command -v yum >/dev/null 2>&1; then PKG_MGR="yum"
    elif command -v pacman >/dev/null 2>&1; then PKG_MGR="pacman"
    else PKG_MGR="none"; fi
}

prompt_val() {
    local label="$1" default="${2:-}" reply=""
    if [[ -t 0 ]]; then
        if [[ -n "${default}" ]]; then
            read -r -p "  ${label} [${default}]: " reply || true
        else
            read -r -p "  ${label}: " reply || true
        fi
    elif [[ -r /dev/tty ]]; then
        if [[ -n "${default}" ]]; then
            read -r -p "  ${label} [${default}]: " reply </dev/tty || true
        else
            read -r -p "  ${label}: " reply </dev/tty || true
        fi
    fi
    echo "${reply:-${default}}"
}

confirm() {
    local msg="$1" def="${2:-n}"
    [[ "${AUTO_YES}" -eq 1 ]] && return 0
    local hint="[y/N]"
    [[ "${def}" =~ ^[Yy]$ ]] && hint="[Y/n]"
    local reply
    reply="$(prompt_val "${msg} ${hint}" "${def}")"
    [[ "${reply}" =~ ^[Yy]$ ]]
}

gen_hex_key_32() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 16
    else
        od -An -tx1 -N16 /dev/urandom | tr -d ' \n'
    fi
}

method_name() {
    case "${1:-5}" in
        0) echo "None" ;;
        1) echo "XOR" ;;
        2) echo "ChaCha20" ;;
        3) echo "AES-128-GCM" ;;
        4) echo "AES-192-GCM" ;;
        5) echo "AES-256-GCM" ;;
        *) echo "Unknown($1)" ;;
    esac
}

validate_domain() {
    [[ -n "$1" && "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$1" == *.* ]]
}

validate_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 ))
}

validate_method() {
    [[ "$1" =~ ^[0-5]$ ]]
}

read_toml_str() {
    local key="$1" file="${2:-${SMKO_CFG_FILE}}"
    [[ -f "${file}" ]] || return 0
    awk -F'=' -v k="${key}" '
        $1 ~ "^[[:space:]]*" k "[[:space:]]*$" {
            v = substr($0, index($0, "=") + 1)
            gsub(/^[[:space:]"]+|[[:space:]"]+$/, "", v)
            print v; exit
        }
    ' "${file}"
}

read_toml_domain() {
    [[ -f "${SMKO_CFG_FILE}" ]] || return 0
    grep -E '^[[:space:]]*DOMAIN[[:space:]]*=' "${SMKO_CFG_FILE}" \
        | head -n1 | sed -E 's/.*\["([^"]+)".*/\1/'
}

save_state() {
    mkdir -p "${SMKO_CFG_DIR}"
    touch "${SMKO_STATE_FILE}"
    chmod 600 "${SMKO_STATE_FILE}"
    local tmp
    tmp="$(mktemp)"
    grep -v "^$1=" "${SMKO_STATE_FILE}" > "${tmp}" 2>/dev/null || true
    printf '%s=%q\n' "$1" "$2" >> "${tmp}"
    mv "${tmp}" "${SMKO_STATE_FILE}"
}

# ------------------------------------------------------------------------------
# Dependencies & self-install symlink (/usr/local/bin/smko)
# ------------------------------------------------------------------------------
install_deps() {
    local need_go="${1:-0}"
    info "Checking system packages (${PKG_MGR})..."
    case "${PKG_MGR}" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq >/dev/null
            local pkgs=(curl ca-certificates openssl jq iproute2)
            [[ "${need_go}" -eq 1 ]] && pkgs+=(git golang-go)
            apt-get install -y -qq "${pkgs[@]}" >/dev/null
            ;;
        dnf|yum)
            local pkgs=(curl ca-certificates openssl jq iproute)
            [[ "${need_go}" -eq 1 ]] && pkgs+=(git golang)
            "${PKG_MGR}" install -y -q "${pkgs[@]}" >/dev/null
            ;;
        pacman)
            local pkgs=(curl ca-certificates openssl jq iproute2)
            [[ "${need_go}" -eq 1 ]] && pkgs+=(git go)
            pacman -Sy --noconfirm --needed "${pkgs[@]}" >/dev/null
            ;;
        *)
            warn "Unknown package manager; ensure curl, openssl, jq, iproute2 are available."
            ;;
    esac
    ok "Base dependencies ready."
}

install_cli_wrapper() {
    mkdir -p "$(dirname "${SMKO_SELF_PATH}")"
    if [[ -f "${BASH_SOURCE[0]:-}" && "${BASH_SOURCE[0]}" != "/dev/stdin" ]]; then
        if [[ "$(realpath "${BASH_SOURCE[0]}")" != "$(realpath "${SMKO_SELF_PATH}" 2>/dev/null || true)" ]]; then
            cp -f "${BASH_SOURCE[0]}" "${SMKO_SELF_PATH}"
            chmod 755 "${SMKO_SELF_PATH}"
        fi
    else
        curl -fsSL "https://raw.githubusercontent.com/${SMKO_REPO}/main/install.sh" -o "${SMKO_SELF_PATH}" 2>/dev/null || true
        [[ -f "${SMKO_SELF_PATH}" ]] && chmod 755 "${SMKO_SELF_PATH}"
    fi
    if [[ -f "${SMKO_SELF_PATH}" ]]; then
        ln -sf "${SMKO_SELF_PATH}" "${SMKO_CLI_LINK}"
        ok "Manager command installed: sudo smko"
    fi
}

# ------------------------------------------------------------------------------
# Binary acquisition: GitHub Release + SHA-256 verification, with Go fallback
# ------------------------------------------------------------------------------
download_release_binary() {
    local asset="smko-server-${OS}-${ARCH}"
    local base_url
    if [[ -n "${RELEASE_TAG}" ]]; then
        base_url="https://github.com/${SMKO_REPO}/releases/download/${RELEASE_TAG}"
    else
        base_url="https://github.com/${SMKO_REPO}/releases/latest/download"
    fi

    _SMKO_TMP_DIR="$(mktemp -d)"
    local bin_tmp="${_SMKO_TMP_DIR}/${asset}"
    local sum_tmp="${_SMKO_TMP_DIR}/SHA256SUMS.txt"

    info "Downloading ${asset} from GitHub Releases..."
    if ! curl -fsSL "${base_url}/${asset}" -o "${bin_tmp}"; then
        warn "Prebuilt release asset not found at ${base_url}/${asset}."
        _cleanup_tmp
        return 1
    fi

    if curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${sum_tmp}"; then
        local expected actual
        expected="$(awk -v f="${asset}" '$2 == f || $2 == ("./" f) || $2 == ("*" f) {print $1; exit}' "${sum_tmp}")"
        if [[ -n "${expected}" ]]; then
            actual="$(sha256sum "${bin_tmp}" | awk '{print $1}')"
            if [[ "${expected}" != "${actual}" ]]; then
                err "SHA-256 checksum mismatch for ${asset}!"
                err "  expected: ${expected}"
                err "  got     : ${actual}"
                _cleanup_tmp
                return 1
            fi
            ok "SHA-256 verified (${actual:0:16}...)."
        else
            warn "No entry for ${asset} in SHA256SUMS.txt; continuing."
        fi
    else
        warn "SHA256SUMS.txt not published; skipping checksum verification."
    fi

    install -m 755 "${bin_tmp}" "${SMKO_BIN}"
    _cleanup_tmp
    ok "Installed ${SMKO_BIN} from GitHub Release."
    return 0
}

check_and_install_go() {
    local go_mod="$1"
    local req_ver=""
    [[ -f "${go_mod}" ]] && req_ver="$(awk '/^go[[:space:]]+[0-9]+\.[0-9]+/ {print $2; exit}' "${go_mod}")"

    local need_install=0
    if ! command -v go >/dev/null 2>&1; then
        need_install=1
    elif [[ -n "${req_ver}" ]]; then
        local inst_ver req_cmp inst_cmp
        inst_ver="$(go version | awk '{for (i=1;i<=NF;i++) if ($i ~ /^go[0-9]+\.[0-9]+/) {sub(/^go/, "", $i); print $i; exit}}')"
        req_cmp="$(printf '%s.0.0' "${req_ver}" | awk -F. '{printf "%03d%03d%03d", $1, $2, $3}')"
        inst_cmp="$(printf '%s.0.0' "${inst_ver}" | awk -F. '{printf "%03d%03d%03d", $1, $2, $3}')"
        if [[ "${inst_cmp}" < "${req_cmp}" ]]; then
            warn "Installed Go ${inst_ver} is older than required Go ${req_ver}."
            need_install=1
        fi
    fi

    if [[ "${need_install}" -eq 1 && -n "${req_ver}" ]]; then
        info "Installing Go ${req_ver} (${OS}/${ARCH}) to /usr/local/go..."
        local tar_tmp
        tar_tmp="$(mktemp)"
        if curl -fsSL "https://go.dev/dl/go${req_ver}.linux-${ARCH}.tar.gz" -o "${tar_tmp}"; then
            rm -rf /usr/local/go
            tar -C /usr/local -xzf "${tar_tmp}"
            rm -f "${tar_tmp}"
            export PATH="/usr/local/go/bin:${PATH}"
            ok "Go ready: $(go version)"
        else
            rm -f "${tar_tmp}"
            err "Failed to download Go ${req_ver} from go.dev."
            return 1
        fi
    fi
    return 0
}

build_from_source() {
    local src_dir="${1:-}"
    install_deps 1

    if [[ -z "${src_dir}" ]]; then
        _SMKO_TMP_DIR="$(mktemp -d)"
        src_dir="${_SMKO_TMP_DIR}/SMKO"
        info "Cloning ${SMKO_REPO_URL}..."
        git clone --depth 1 "${SMKO_REPO_URL}" "${src_dir}" || die "Failed to clone ${SMKO_REPO_URL}."
    fi

    [[ -f "${src_dir}/go.mod" ]] || die "No go.mod found in ${src_dir}."
    check_and_install_go "${src_dir}/go.mod" || die "Go toolchain setup failed."

    local target="./cmd/server"
    [[ -d "${src_dir}/cmd/server" ]] || target="."
    info "Compiling smko-server from ${src_dir} (${target})..."
    local tmp_bin
    tmp_bin="$(mktemp)"
    if ! (
        cd "${src_dir}"
        CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
            go build -trimpath -ldflags="-s -w" -o "${tmp_bin}" "${target}"
    ); then
        rm -f "${tmp_bin}"
        die "go build failed — aborting without touching ${SMKO_BIN}."
    fi
    [[ -s "${tmp_bin}" ]] || { rm -f "${tmp_bin}"; die "go build produced empty binary."; }
    install -m 755 "${tmp_bin}" "${SMKO_BIN}"
    rm -f "${tmp_bin}"
    _cleanup_tmp
    ok "Built & installed ${SMKO_BIN} (${OS}/${ARCH})."
}

acquire_binary() {
    if [[ -n "${PREBUILT_BIN}" ]]; then
        [[ -f "${PREBUILT_BIN}" && -s "${PREBUILT_BIN}" ]] || die "Binary missing or empty: ${PREBUILT_BIN}"
        install -m 755 "${PREBUILT_BIN}" "${SMKO_BIN}"
        ok "Installed prebuilt binary: ${SMKO_BIN}"
        return 0
    fi
    if [[ -n "${LOCAL_SRC_DIR}" ]]; then
        build_from_source "${LOCAL_SRC_DIR}"
        return 0
    fi
    if [[ "${BUILD_FROM_SOURCE}" -eq 1 ]]; then
        build_from_source ""
        return 0
    fi
    if ! download_release_binary; then
        info "Falling back to building from source..."
        build_from_source ""
    fi
}

# ------------------------------------------------------------------------------
# System tuning: systemd-resolved (reversible), sysctl UDP, firewall
# ------------------------------------------------------------------------------
disable_resolved_stub() {
    [[ "${UDP_PORT}" -eq 53 ]] || return 0
    command -v systemctl >/dev/null 2>&1 || return 0
    systemctl is-active --quiet systemd-resolved 2>/dev/null || return 0
    ss -lunp 2>/dev/null | grep -qE ':53[[:space:]].*systemd-resolve' || return 0

    info "Releasing port 53 from systemd-resolved (reversible drop-in)..."
    mkdir -p "${SMKO_CFG_DIR}" /etc/systemd/resolved.conf.d
    if [[ ! -f "${SMKO_CFG_DIR}/resolved_backup.state" ]]; then
        {
            echo "DROPIN=1"
            if [[ -L /etc/resolv.conf ]]; then
                echo "WAS_SYMLINK=1"
                echo "TARGET=$(readlink /etc/resolv.conf)"
            else
                echo "WAS_SYMLINK=0"
            fi
        } > "${SMKO_CFG_DIR}/resolved_backup.state"
        chmod 600 "${SMKO_CFG_DIR}/resolved_backup.state"
    fi
    cat > "${SMKO_RESOLVED_DROPIN}" <<'EOF'
[Resolve]
DNSStubListener=no
EOF
    systemctl restart systemd-resolved
    sleep 1
    if [[ -f /etc/resolv.conf ]] && grep -qE '^\s*nameserver\s+127\.0\.0\.53' /etc/resolv.conf && [[ -f /run/systemd/resolve/resolv.conf ]]; then
        ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
    fi
    ok "systemd-resolved stub disabled cleanly."
}

restore_resolved_stub() {
    [[ -f "${SMKO_RESOLVED_DROPIN}" ]] || return 0
    rm -f "${SMKO_RESOLVED_DROPIN}"
    if [[ -f "${SMKO_CFG_DIR}/resolved_backup.state" ]]; then
        # shellcheck source=/dev/null
        . "${SMKO_CFG_DIR}/resolved_backup.state"
        if [[ "${WAS_SYMLINK:-0}" -eq 1 && -n "${TARGET:-}" ]]; then
            ln -sf "${TARGET}" /etc/resolv.conf
        fi
        rm -f "${SMKO_CFG_DIR}/resolved_backup.state"
    fi
    command -v systemctl >/dev/null 2>&1 && systemctl restart systemd-resolved || true
    ok "systemd-resolved stub restored."
}

apply_sysctl() {
    cat > "${SMKO_SYSCTL_FILE}" <<'EOF'
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2621440
net.core.wmem_default = 2621440
EOF
    sysctl -p "${SMKO_SYSCTL_FILE}" >/dev/null 2>&1 || warn "Could not apply sysctl (restricted kernel/container)."
    ok "Kernel UDP buffers tuned (16 MB max)."
}

fw_allow() {
    local port="$1"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${port}/udp" comment "smko-server" >/dev/null
        ok "Firewall (ufw): allowed ${port}/udp."
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --permanent --add-port="${port}/udp" >/dev/null
        firewall-cmd --reload >/dev/null
        ok "Firewall (firewalld): allowed ${port}/udp."
    elif command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -p udp --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
            iptables -A INPUT -p udp --dport "${port}" -j ACCEPT
        fi
        if command -v iptables-save >/dev/null 2>&1 && command -v iptables-restore >/dev/null 2>&1; then
            mkdir -p "$(dirname "${SMKO_IPTABLES_RULES}")"
            iptables-save > "${SMKO_IPTABLES_RULES}"
            cat > "${SMKO_IPTABLES_UNIT}" <<EOF
[Unit]
Description=Restore SMKO iptables rules
DefaultDependencies=no
Before=network-pre.target

[Service]
Type=oneshot
ExecStart=$(command -v iptables-restore) ${SMKO_IPTABLES_RULES}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
            systemctl daemon-reload
            systemctl enable smko-iptables.service >/dev/null 2>&1 || true
        fi
        ok "Firewall (iptables): allowed ${port}/udp (persistent)."
    else
        warn "No active host firewall detected — open ${port}/udp in your cloud/VPS security group."
    fi
}

fw_remove() {
    local port="$1"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw delete allow "${port}/udp" >/dev/null 2>&1 || true
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --permanent --remove-port="${port}/udp" >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    elif command -v iptables >/dev/null 2>&1; then
        iptables -D INPUT -p udp --dport "${port}" -j ACCEPT >/dev/null 2>&1 || true
        if [[ -f "${SMKO_IPTABLES_UNIT}" ]]; then
            systemctl disable smko-iptables.service >/dev/null 2>&1 || true
            rm -f "${SMKO_IPTABLES_UNIT}" "${SMKO_IPTABLES_RULES}"
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
    fi
}

# ------------------------------------------------------------------------------
# Exact uppercase SMKO TOML config (CONFIG_VERSION = "12")
# ------------------------------------------------------------------------------
ensure_user_and_dirs() {
    if ! id "${SMKO_USER}" >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "${SMKO_USER}"
    fi
    mkdir -p "${SMKO_CFG_DIR}" "${SMKO_LOG_DIR}"
    chown "${SMKO_USER}:${SMKO_USER}" "${SMKO_CFG_DIR}" "${SMKO_LOG_DIR}"
    chmod 750 "${SMKO_CFG_DIR}" "${SMKO_LOG_DIR}"
}

write_server_config() {
    local dom="$1" port="$2" method="$3"
    if [[ ! -s "${SMKO_KEY_FILE}" ]]; then
        gen_hex_key_32 > "${SMKO_KEY_FILE}"
        ok "Generated 32-char hex encryption key -> ${SMKO_KEY_FILE}"
    fi
    chown "${SMKO_USER}:${SMKO_USER}" "${SMKO_KEY_FILE}"
    chmod 600 "${SMKO_KEY_FILE}"

    cat > "${SMKO_CFG_FILE}" <<EOF
# SMKO Server Configuration (uppercase schema — CONFIG_VERSION = "12")
DOMAIN = ["${dom}"]
PROTOCOL_TYPE = "SOCKS5"

SUPPORTED_UPLOAD_COMPRESSION_TYPES = [0, 1, 2, 3]
SUPPORTED_DOWNLOAD_COMPRESSION_TYPES = [0, 1, 2, 3]

UDP_HOST = "0.0.0.0"
UDP_PORT = ${port}
UDP_READERS = 6
DNS_REQUEST_WORKERS = 10
MAX_CONCURRENT_REQUESTS = 32768
SOCKET_BUFFER_SIZE = 8388608
MAX_PACKET_SIZE = 65535
DROP_LOG_INTERVAL_SECONDS = 2.0

DNS_UPSTREAM_SERVERS = ["1.1.1.1:53", "1.0.0.1:53"]
DNS_UPSTREAM_TIMEOUT = 4.0
DNS_CACHE_MAX_RECORDS = 50000
DNS_CACHE_TTL_SECONDS = 300.0

DATA_ENCRYPTION_METHOD = ${method}
ENCRYPTION_KEY_FILE = "${SMKO_KEY_FILE}"

LOG_LEVEL = "INFO"
CONFIG_VERSION = "12"
EOF
    chown "${SMKO_USER}:${SMKO_USER}" "${SMKO_CFG_FILE}"
    chmod 600 "${SMKO_CFG_FILE}"
    ok "Wrote ${SMKO_CFG_FILE} (domain=${dom}, port=${port}, method=${method}/$(method_name "${method}"))."
}

ensure_users_file() {
    if [[ ! -f "${SMKO_USERS_FILE}" ]]; then
        printf '{}\n' > "${SMKO_USERS_FILE}"
        chown "${SMKO_USER}:${SMKO_USER}" "${SMKO_USERS_FILE}"
        chmod 600 "${SMKO_USERS_FILE}"
    fi
}

install_systemd_unit() {
    [[ -x "${SMKO_BIN}" && -s "${SMKO_BIN}" ]] || die "Binary missing at ${SMKO_BIN}."
    cat > "${SMKO_UNIT_FILE}" <<EOF
[Unit]
Description=SMKO DNS Tunnel Server
After=network-online.target
Wants=network-online.target
StartLimitBurst=0
StartLimitIntervalSec=0

[Service]
Type=simple
User=${SMKO_USER}
Group=${SMKO_USER}
WorkingDirectory=${SMKO_CFG_DIR}
ExecStart=${SMKO_BIN} -config ${SMKO_CFG_FILE} -users ${SMKO_USERS_FILE} -nowait
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SMKO_SVC}
LogRateLimitIntervalSec=30
LogRateLimitBurst=100

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${SMKO_CFG_DIR} ${SMKO_LOG_DIR}
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "${SMKO_SVC}.service" >/dev/null
    systemctl restart "${SMKO_SVC}.service"
    sleep 2
    if systemctl is-active --quiet "${SMKO_SVC}.service"; then
        ok "Service ${SMKO_SVC} is active and enabled at boot."
    else
        err "Service ${SMKO_SVC} failed to start! Recent logs:"
        journalctl -u "${SMKO_SVC}.service" -n 25 --no-pager >&2 || true
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# Actions
# ------------------------------------------------------------------------------
action_install() {
    require_root
    detect_platform
    banner
    step "Installing / Reconfiguring SMKO Server (${OS}/${ARCH})"

    install_deps 0
    ensure_user_and_dirs

    if [[ -z "${DOMAIN}" ]]; then
        DOMAIN="$(prompt_val "Delegated tunnel NS domain (e.g. t.example.com)" "$(read_toml_domain)")"
    fi
    validate_domain "${DOMAIN}" || die "Invalid domain: '${DOMAIN}'"

    if [[ "${AUTO_YES}" -eq 0 && -z "${SMKO_PORT:-}" ]]; then
        UDP_PORT="$(prompt_val "UDP listen port" "${UDP_PORT}")"
    fi
    validate_port "${UDP_PORT}" || die "Invalid port: '${UDP_PORT}'"

    if [[ "${AUTO_YES}" -eq 0 && -z "${SMKO_METHOD:-}" ]]; then
        echo ""
        echo "    Encryption methods:"
        echo "      0) None   1) XOR   2) ChaCha20   3) AES-128-GCM   4) AES-192-GCM   5) AES-256-GCM"
        ENC_METHOD="$(prompt_val "Select encryption method [0-5]" "${ENC_METHOD}")"
    fi
    validate_method "${ENC_METHOD}" || die "Invalid encryption method: '${ENC_METHOD}' (use 0-5)"

    acquire_binary
    disable_resolved_stub
    apply_sysctl
    write_server_config "${DOMAIN}" "${UDP_PORT}" "${ENC_METHOD}"
    ensure_users_file
    fw_allow "${UDP_PORT}"
    save_state "PORT" "${UDP_PORT}"
    save_state "DOMAIN" "${DOMAIN}"
    install_systemd_unit
    install_cli_wrapper

    step "Ready!"
    ok "Manager menu  : sudo smko"
    ok "Client config : sudo smko --client-config"
    ok "Live logs     : sudo smko --logs"
}

action_status() {
    detect_platform
    step "SMKO Health Check"
    local active="missing" enabled="no"
    if [[ -f "${SMKO_UNIT_FILE}" ]]; then
        active="$(systemctl is-active "${SMKO_SVC}.service" 2>/dev/null || echo "inactive")"
        enabled="$(systemctl is-enabled "${SMKO_SVC}.service" 2>/dev/null || echo "no")"
    fi
    [[ "${active}" == "active" ]] && ok "Service status  : ${active}" || err "Service status  : ${active}"
    [[ "${enabled}" == "enabled" ]] && ok "Boot persistence: ${enabled}" || warn "Boot persistence: ${enabled}"
    [[ -x "${SMKO_BIN}" ]] && ok "Binary          : ${SMKO_BIN}" || err "Binary          : missing"
    [[ -f "${SMKO_CFG_FILE}" ]] && ok "Config          : ${SMKO_CFG_FILE}" || err "Config          : missing"
    [[ -s "${SMKO_KEY_FILE}" ]] && ok "Encryption key  : present ($(wc -c < "${SMKO_KEY_FILE}" | tr -d ' ') bytes)" || warn "Encryption key  : missing"

    local p
    p="$(read_toml_str "UDP_PORT")"
    p="${p:-53}"
    if ss -lunp 2>/dev/null | grep -q ":${p}"; then
        ok "UDP listener    : port ${p} listening"
    else
        err "UDP listener    : port ${p} NOT listening"
    fi

    local rmem
    rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
    (( rmem >= 4194304 )) && ok "sysctl rmem_max : ${rmem}" || warn "sysctl rmem_max : ${rmem} (low)"
}

action_logs() {
    step "Live Logs (${SMKO_SVC}) — Ctrl-C to exit"
    journalctl -u "${SMKO_SVC}.service" -n 50 -f
}

action_client_config() {
    [[ -f "${SMKO_CFG_FILE}" ]] || die "Config not found: ${SMKO_CFG_FILE}"
    local dom method key
    dom="$(read_toml_domain)"
    method="$(read_toml_str "DATA_ENCRYPTION_METHOD")"
    method="${method:-5}"
    key="$(tr -d ' \r\n' < "${SMKO_KEY_FILE}" 2>/dev/null || echo "")"

    step "Copy-Ready client_config.toml"
    cat <<EOF
# Save as client_config.toml (paired with client_resolvers.txt)
DOMAINS = ["${dom}"]
DATA_ENCRYPTION_METHOD = ${method}
ENCRYPTION_KEY = "${key}"

PROTOCOL_TYPE = "SOCKS5"
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = 18000
SOCKS5_AUTH = false

RESOLVER_BALANCING_STRATEGY = 3
CONFIG_VERSION = "12"
EOF
    echo ""
    info "Encryption: ${method} ($(method_name "${method}"))"
    info "Run client: ./smko-client -config client_config.toml -resolvers client_resolvers.txt"
}

action_settings() {
    require_root
    [[ -f "${SMKO_CFG_FILE}" ]] || die "Config not found."
    step "Manage Domain / Port / Encryption"
    local cur_dom cur_port cur_method
    cur_dom="$(read_toml_domain)"
    cur_port="$(read_toml_str "UDP_PORT")"
    cur_method="$(read_toml_str "DATA_ENCRYPTION_METHOD")"

    local new_dom new_port new_method
    new_dom="$(prompt_val "Tunnel domain" "${cur_dom}")"
    validate_domain "${new_dom}" || die "Invalid domain."
    new_port="$(prompt_val "UDP port" "${cur_port:-53}")"
    validate_port "${new_port}" || die "Invalid port."
    new_method="$(prompt_val "Encryption method [0-5]" "${cur_method:-5}")"
    validate_method "${new_method}" || die "Invalid method."

    if [[ "${new_port}" != "${cur_port}" ]]; then
        fw_remove "${cur_port}"
        UDP_PORT="${new_port}"
        disable_resolved_stub
        fw_allow "${new_port}"
    fi
    write_server_config "${new_dom}" "${new_port}" "${new_method}"
    save_state "PORT" "${new_port}"
    save_state "DOMAIN" "${new_dom}"
    systemctl restart "${SMKO_SVC}.service"
    ok "Settings updated & service restarted."
}

action_update() {
    require_root
    detect_platform
    step "Updating SMKO Server Binary"
    acquire_binary
    [[ -f "${SMKO_UNIT_FILE}" ]] && systemctl restart "${SMKO_SVC}.service" && ok "Service restarted."
}

action_uninstall() {
    require_root
    step "Uninstall SMKO Server"
    confirm "Remove ${SMKO_SVC}, binary, firewall rule, and restore system settings?" "n" || { info "Cancelled."; return 0; }
    local port
    port="$(read_toml_str "UDP_PORT")"
    port="${port:-53}"

    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${SMKO_SVC}.service" >/dev/null 2>&1 || true
        systemctl disable "${SMKO_SVC}.service" >/dev/null 2>&1 || true
        rm -f "${SMKO_UNIT_FILE}"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    fw_remove "${port}"
    restore_resolved_stub
    rm -f "${SMKO_SYSCTL_FILE}" "${SMKO_BIN}" "${SMKO_CLI_LINK}" "${SMKO_SELF_PATH}"
    if confirm "Delete configs & encryption key in ${SMKO_CFG_DIR}?" "n"; then
        rm -rf "${SMKO_CFG_DIR}" "${SMKO_LOG_DIR}"
        ok "Deleted ${SMKO_CFG_DIR}."
    fi
    id "${SMKO_USER}" >/dev/null 2>&1 && userdel "${SMKO_USER}" >/dev/null 2>&1 || true
    ok "SMKO uninstalled cleanly."
}

menu_loop() {
    require_root
    detect_platform
    while true; do
        clear 2>/dev/null || true
        banner
        local st="not installed"
        [[ -f "${SMKO_UNIT_FILE}" ]] && st="$(systemctl is-active "${SMKO_SVC}.service" 2>/dev/null || echo "inactive")"
        printf "  Status: ${C_BOLD}%s${C_RESET}   ·   Host: ${C_SLATE}%s/%s${C_RESET}\n\n" "${st}" "${OS}" "${ARCH}"
        echo "   1) Install / Reinstall"
        echo "   2) Status & Health Check"
        echo "   3) Live Logs"
        echo "   4) Show Client Config"
        echo "   5) Manage Domain / Port / Encryption"
        echo "   6) Restart Service"
        echo "   7) Stop Service"
        echo "   8) Update Binary"
        echo "   9) Uninstall (clean restore)"
        echo "   0) Exit"
        echo ""
        local ch
        ch="$(prompt_val "Choice [0-9]" "0")"
        case "${ch}" in
            1) ( action_install ) || true; prompt_val "Press Enter" "" >/dev/null ;;
            2) ( action_status ) || true; prompt_val "Press Enter" "" >/dev/null ;;
            3) ( action_logs ) || true ;;
            4) ( action_client_config ) || true; prompt_val "Press Enter" "" >/dev/null ;;
            5) ( action_settings ) || true; prompt_val "Press Enter" "" >/dev/null ;;
            6) systemctl restart "${SMKO_SVC}.service" && ok "Restarted."; sleep 1 ;;
            7) systemctl stop "${SMKO_SVC}.service" && ok "Stopped."; sleep 1 ;;
            8) ( action_update ) || true; prompt_val "Press Enter" "" >/dev/null ;;
            9) ( action_uninstall ) || true; exit 0 ;;
            0|q|Q) exit 0 ;;
            *) warn "Invalid choice." ; sleep 1 ;;
        esac
    done
}

usage() {
    cat <<EOF
Usage: sudo bash install.sh [ACTION] [OPTIONS]

Actions:
  --install            Install or reconfigure (default when piped via curl)
  --menu               Open interactive SMKO manager menu
  --status             Health check
  --logs               Follow live journald logs
  --client-config      Print copy-ready client_config.toml
  --settings           Change domain, port, or encryption method
  --update             Update smko-server binary
  --uninstall          Remove SMKO and restore system settings

Options:
  --domain DOMAIN      Delegated NS tunnel domain (env: SMKO_DOMAIN)
  --port PORT          UDP port (default: 53, env: SMKO_PORT)
  --method [0-5]       Encryption method (default: 5 = AES-256-GCM)
  --build-from-source  Force building from GitHub source with Go
  --src-dir PATH       Build from local source directory
  --binary PATH        Install a prebuilt local smko-server binary
  --tag TAG            Specific GitHub release tag (default: latest)
  -y, --yes            Non-interactive mode
  -h, --help           Show help
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --install)           ACTION="install"; shift ;;
            --menu)              ACTION="menu"; shift ;;
            --status)            ACTION="status"; shift ;;
            --logs)              ACTION="logs"; shift ;;
            --client-config)     ACTION="client-config"; shift ;;
            --settings)          ACTION="settings"; shift ;;
            --update)            ACTION="update"; shift ;;
            --uninstall)         ACTION="uninstall"; shift ;;
            --domain)            DOMAIN="${2:-}"; shift 2 ;;
            --port)              UDP_PORT="${2:-}"; shift 2 ;;
            --method)            ENC_METHOD="${2:-}"; shift 2 ;;
            --build-from-source) BUILD_FROM_SOURCE=1; shift ;;
            --src-dir)           LOCAL_SRC_DIR="${2:-}"; shift 2 ;;
            --binary)            PREBUILT_BIN="${2:-}"; shift 2 ;;
            --tag)               RELEASE_TAG="${2:-}"; shift 2 ;;
            -y|--yes)            AUTO_YES=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            *) die "Unknown option: $1 (use --help)" ;;
        esac
    done
}

main() {
    parse_args "$@"
    # When invoked via `curl ... | sudo bash` (no TTY on stdin & no args), run install
    if [[ -z "${ACTION}" ]]; then
        if [[ -t 0 && -f "${SMKO_UNIT_FILE}" ]]; then
            ACTION="menu"
        else
            ACTION="install"
        fi
    fi
    case "${ACTION}" in
        install)       action_install ;;
        menu)          menu_loop ;;
        status)        action_status ;;
        logs)          action_logs ;;
        client-config) action_client_config ;;
        settings)      action_settings ;;
        update)        action_update ;;
        uninstall)     action_uninstall ;;
    esac
}

main "$@"
