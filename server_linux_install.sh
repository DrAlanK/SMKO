#!/usr/bin/env bash
set -euo pipefail

# ══════════════════════════════════════════
#  PhantomDNS Server Setup & Manager
# ══════════════════════════════════════════

# رفع مشکل خواندن ورودی در صورت اجرای اسکریپت با curl
exec < /dev/tty

INSTALL_DIR="/opt/PhantomDNS"
CONF_DIR="/etc/phantomdns"
USERS_FILE="$CONF_DIR/users.json"
SERVER_CFG="$CONF_DIR/server_config.toml"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[1;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[-]${NC} $1"; exit 1; }

check_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        error "This script must be run as root (sudo)."
    fi
}

wait_for_enter() {
    echo ""
    read -rp "  Press Enter to continue..." _
}

# ─── System Tuning & Network (MasterDnsVPN Tactics) ───

free_port_53() {
    info "Freeing Port 53..."
    if systemctl is-active --quiet systemd-resolved; then
        if [[ -f /etc/systemd/resolved.conf ]]; then
            sed -i 's/^#\?DNSStubListener=.*/DNSStubListener=no/' /etc/systemd/resolved.conf || true
            systemctl restart systemd-resolved || true
        fi
    fi
    fuser -k 53/udp 2>/dev/null || true
    fuser -k 53/tcp 2>/dev/null || true
}

configure_firewall() {
    info "Configuring Firewall..."
    if command -v ufw >/dev/null 2>&1 && ufw status | grep -qw active; then
        ufw allow 53/udp >/dev/null 2>&1 || true
        ufw allow 53/tcp >/dev/null 2>&1 || true
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
        firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port=53/tcp >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    elif command -v iptables >/dev/null 2>&1; then
        iptables -C INPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport 53 -j ACCEPT
        iptables -C INPUT -p tcp --dport 53 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 53 -j ACCEPT
        command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
    fi
}

tune_kernel() {
    info "Applying Kernel & Limits tuning..."
    cat > /etc/sysctl.d/99-phantomdns.conf <<'EOF'
fs.file-max = 2097152
net.core.somaxconn = 65535
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
EOF
    sysctl -p /etc/sysctl.d/99-phantomdns.conf >/dev/null 2>&1 || true
}

# ─── Core Operations ──────────────────────────────

do_install() {
    clear
    echo -e "${CYAN}Installing PhantomDNS...${NC}\n"
    
    info "Installing dependencies..."
    apt-get update -qq -y >/dev/null 2>&1 || yum update -qq -y >/dev/null 2>&1 || true
    apt-get install -y -qq jq curl wget lsof iptables net-tools unzip openssl >/dev/null 2>&1 || yum install -y -qq jq curl wget lsof iptables net-tools unzip openssl >/dev/null 2>&1
    
    free_port_53
    configure_firewall
    tune_kernel

    mkdir -p "$CONF_DIR"
    mkdir -p "$INSTALL_DIR"

    # ساخت فایل users.json خالی در صورت عدم وجود
    if [[ ! -f "$USERS_FILE" ]]; then
        echo '{"routes": {}}' > "$USERS_FILE"
    fi

    if [[ ! -f "$SERVER_CFG" ]]; then
        cat <<EOF > "$SERVER_CFG"
PROTOCOL_TYPE = "SOCKS5"
UDP_HOST = "0.0.0.0"
UDP_PORT = 53
USE_EXTERNAL_SOCKS5 = false
FORWARD_IP = "127.0.0.1"
FORWARD_PORT = 1080
LOG_LEVEL = "INFO"
MIN_VPN_LABEL_LENGTH = 1
EOF
    fi

# ایجاد میانبر دسترسی سریع (alias) برای اجرای اسکریپت
    cat <<EOF > /usr/local/bin/phantom
#!/usr/bin/env bash
bash $INSTALL_DIR/server_linux_install.sh "\$@"
EOF
    chmod +x /usr/local/bin/phantom

    # ------------- این بخش اضافه شد -------------
    info "Downloading PhantomDNS Source Code..."
    rm -rf /tmp/phantomdns_src
    git clone https://github.com/DrAlanK/PhantomDNS.git /tmp/phantomdns_src >/dev/null 2>&1
    cp -r /tmp/phantomdns_src/* "$INSTALL_DIR"/
    rm -rf /tmp/phantomdns_src
    # --------------------------------------------

    info "Installing Go & Compiling Source..."
    if ! command -v go >/dev/null 2>&1; then
        wget -q https://go.dev/dl/go1.22.1.linux-amd64.tar.gz
        rm -rf /usr/local/go && tar -C /usr/local -xzf go1.22.1.linux-amd64.tar.gz
        rm -f go1.22.1.linux-amd64.tar.gz
        export PATH=$PATH:/usr/local/go/bin
    fi

    cd "$INSTALL_DIR" || exit 1
    go build -o phantomdns-server cmd/server/main.go
    chmod +x phantomdns-server

    cat <<EOF > /etc/systemd/system/phantomdns.service
[Unit]
Description=PhantomDNS Multi-User Core
After=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/phantomdns-server -users $USERS_FILE -config $SERVER_CFG
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now phantomdns.service >/dev/null 2>&1

    info "Installation Complete! Type 'phantom' to manage users."
}

do_uninstall() {
    clear
    read -rp "Are you sure you want to uninstall PhantomDNS? [y/N]: " confirm
    if [[ "${confirm,,}" != "y" ]]; then
        return
    fi
    
    info "Stopping services..."
    systemctl stop phantomdns.service 2>/dev/null || true
    systemctl disable phantomdns.service 2>/dev/null || true
    rm -f /etc/systemd/system/phantomdns.service
    systemctl daemon-reload

    info "Removing files..."
    rm -rf "$CONF_DIR"
    rm -f /usr/local/bin/phantom
    info "Uninstall complete."
}

# ─── User Management (SlipGate Style) ───────────

generate_key() {
    local method="$1"
    # AES-128 (16 bytes), AES-192 (24 bytes), AES-256/ChaCha20 (32 bytes)
    if [[ "$method" == "3" ]]; then
        openssl rand -hex 16
    elif [[ "$method" == "4" ]]; then
        openssl rand -hex 24
    else
        openssl rand -hex 32
    fi
}

add_user() {
    echo -e "\n  ── Add New User ──"
    read -rp "  1. Enter Subdomain (e.g. user1.example.com): " domain
    domain=$(echo "$domain" | tr -d ' ')
    if [[ -z "$domain" ]]; then warn "Domain cannot be empty!"; return; fi

    echo ""
    echo "  Encryption Methods:"
    echo "  0) None"
    echo "  1) XOR (Fastest, Low Security)"
    echo "  2) ChaCha20 (Recommended)"
    echo "  3) AES-128-GCM"
    echo "  4) AES-192-GCM"
    echo "  5) AES-256-GCM"
    read -rp "  2. Select Encryption Mode [0-5]: " enc_mod
    if ! [[ "$enc_mod" =~ ^[0-5]$ ]]; then enc_mod="2"; fi

    local key
    if [[ "$enc_mod" == "0" || "$enc_mod" == "1" ]]; then
        key="phantom-fast-key" # برای 0 و 1 طول کلید مهم نیست
    else
        key=$(generate_key "$enc_mod")
    fi

    # استفاده از jq برای تزریق دیتای کاربر به فایل
    jq ".routes[\"$domain\"] = {\"password\": \"$key\", \"method_id\": $enc_mod, \"tag\": \"Client\"}" "$USERS_FILE" > "${USERS_FILE}.tmp" && mv "${USERS_FILE}.tmp" "$USERS_FILE"

    systemctl restart phantomdns.service

    echo -e "\n${GREEN}  User successfully created!${NC}"
    echo -e "  ────────────────────────────────────────"
    echo -e "  ${CYAN}Domain:${NC}          $domain"
    echo -e "  ${CYAN}Encryption Mod:${NC}  $enc_mod"
    echo -e "  ${CYAN}Encryption Key:${NC}  $key"
    echo -e "  ────────────────────────────────────────\n"
}

list_users() {
    echo -e "\n  ── Active Users ──"
    if [[ ! -f "$USERS_FILE" ]]; then warn "users.json not found!"; return; fi
    
    local count
    count=$(jq '.routes | length' "$USERS_FILE")
    if [[ "$count" -eq 0 ]]; then
        echo "  (No users configured yet)"
        return
    fi

    jq -r '.routes | to_entries[] | "  Domain: \(.key) \n  Mode: \(.value.method_id) | Key: \(.value.password)\n"' "$USERS_FILE"
}

delete_user() {
    echo -e "\n  ── Remove User ──"
    read -rp "  Enter Domain to remove: " domain
    domain=$(echo "$domain" | tr -d ' ')
    
    if jq -e ".routes[\"$domain\"]" "$USERS_FILE" >/dev/null; then
        jq "del(.routes[\"$domain\"])" "$USERS_FILE" > "${USERS_FILE}.tmp" && mv "${USERS_FILE}.tmp" "$USERS_FILE"
        systemctl restart phantomdns.service
        info "User '$domain' removed successfully."
    else
        warn "Domain '$domain' not found."
    fi
}

do_manage_users() {
    while true; do
        clear
        echo "══════════════════════════════════════════"
        echo "  User Management"
        echo "══════════════════════════════════════════"
        echo "  1) Add user"
        echo "  2) Delete user"
        echo "  3) List users"
        echo "  0) Back to main menu"
        echo ""
        read -rp "  Choose [0-3]: " uchoice

        case "${uchoice}" in
            1) add_user; wait_for_enter ;;
            2) delete_user; wait_for_enter ;;
            3) list_users; wait_for_enter ;;
            0) break ;;
            *) echo "  Invalid choice." ;;
        esac
    done
}

# ─── Main Menu ──────────────────────────────────

show_menu() {
    while true; do
        clear
        echo -e "${CYAN}"
        echo "  _____  _                 _                  _____  _   _  _____ "
        echo " |  __ \| |               | |                |  __ \| \ | |/ ____|"
        echo " | |__) | |__   __ _ _ __ | |_ ___  _ __ ___ | |  | |  \| | (___  "
        echo " |  ___/| '_ \ / _\` | '_ \| __/ _ \| '_ \` _ \| |  | | . \` |\___ \ "
        echo " | |    | | | | (_| | | | | || (_) | | | | | | |__| | |\  |____) |"
        echo " |_|    |_| |_|\__,_|_| |_|\__\___/|_| |_| |_|_____/|_| \_|_____/ "
        echo -e "${NC}"
        
        local status="not installed"
        if systemctl is-active --quiet phantomdns.service 2>/dev/null; then
            status="${GREEN}running${NC}"
        elif [[ -f /etc/systemd/system/phantomdns.service ]]; then
            status="${RED}stopped${NC}"
        fi
        
        echo -e "  Status: $status"
        echo "  ────────────────────────────────────────"
        
        if [[ "$status" == "not installed" ]]; then
            echo "  1) Install PhantomDNS"
            echo "  0) Exit"
            echo ""
            read -rp "  Choose [0-1]: " choice
            case "${choice}" in
                1) do_install; wait_for_enter ;;
                0) exit 0 ;;
            esac
        else
            echo "  1) Manage Users (Add/List/Remove)"
            echo "  2) Restart Service"
            echo "  3) View Logs"
            echo "  4) Uninstall"
            echo "  0) Exit"
            echo ""
            read -rp "  Choose [0-4]: " choice
            case "${choice}" in
                1) do_manage_users ;;
                2) systemctl restart phantomdns.service; info "Restarted!"; wait_for_enter ;;
                3) journalctl -u phantomdns.service -n 50 --no-pager; wait_for_enter ;;
                4) do_uninstall; wait_for_enter ;;
                0) exit 0 ;;
            esac
        fi
    done
}

check_root
show_menu