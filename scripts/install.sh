#!/usr/bin/env bash
set -euo pipefail

REPO="Jk-z-Box/warp-chain-linux"
USQUE_VER="v4.2.1"
SINGBOX_VER="v1.14.6"
WARPSCOUT_VER="v0.17.0"

CONFIG_DIR="/etc/warp-chain"
DATA_DIR="/var/lib/warp-chain"
BIN_DIR="/usr/local/bin"
SERVICE_FILE="/etc/systemd/system/warp-chain.service"
SCRIPT_SRC="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT_SRC" && -f "$SCRIPT_SRC" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SRC")" && pwd)"
  ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
else
  SCRIPT_DIR=""
  ROOT_DIR=""
fi

# Defaults (override via flags or interactive wizard)
NON_INTERACTIVE=0
WEB_ADDR="0.0.0.0:8790"
WEB_ADDR_SET=0
WEB_USER="admin"
WEB_PASS=""
CLI_PASS=""
IP_MODE="auto"
IP_MODE_SET=0
TRANS_PREF="auto"
GITHUB_MIRROR=""
BOOTSTRAP_PROXY=""
EXTERNAL_HOST=""
ENABLE_BBR="y"
CREATE_VMESS="y"
VMESS_PORT="20443"
HAS_V4=0
HAS_V6=0
INBOUND_LISTEN="0.0.0.0"

log()  { printf "\033[1;34m[INFO]\033[0m %s\n" "$*"; }
ok()   { printf "\033[1;32m[ OK ]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[WARN]\033[0m %s\n" "$*"; }
err()  { printf "\033[1;31m[ERR ]\033[0m %s\n" "$*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --web-addr) WEB_ADDR="$2"; WEB_ADDR_SET=1; shift 2 ;;
    --web-user) WEB_USER="$2"; shift 2 ;;
    --web-pass) WEB_PASS="$2"; shift 2 ;;
    --cli-pass) CLI_PASS="$2"; shift 2 ;;
    --ip-mode) IP_MODE="$2"; IP_MODE_SET=1; shift 2 ;;
    --transport) TRANS_PREF="$2"; shift 2 ;;
    --mirror) GITHUB_MIRROR="$2"; shift 2 ;;
    --proxy) BOOTSTRAP_PROXY="$2"; shift 2 ;;
    --external-host) EXTERNAL_HOST="$2"; shift 2 ;;
    --vmess-port) VMESS_PORT="$2"; shift 2 ;;
    *) warn "Unknown argument: $1"; shift ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  err "请使用 root 权限运行安装脚本 (sudo bash scripts/install.sh)"
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) err "不支持的 CPU 架构: $ARCH_RAW (仅支持 amd64 / arm64)"; exit 1 ;;
esac

if ! command -v systemctl >/dev/null 2>&1; then
  err "未检测到 systemd，当前一键脚本面向 Debian/Ubuntu/CentOS 等 systemd Linux"
  exit 1
fi

install_deps() {
  local missing=()
  for cmd in curl tar unzip jq openssl sha256sum python3; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    return
  fi
  log "安装基础依赖: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y || warn "apt-get update 部分源更新失败，尝试继续安装依赖..."
    apt-get install -y curl tar unzip jq openssl ca-certificates python3
    apt-get install -y --no-install-recommends wireguard-tools >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl tar unzip jq openssl ca-certificates python3
    dnf install -y wireguard-tools >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y curl tar unzip jq openssl ca-certificates python3
    yum install -y wireguard-tools >/dev/null 2>&1 || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm curl tar unzip jq openssl ca-certificates python
    pacman -S --noconfirm wireguard-tools >/dev/null 2>&1 || true
  else
    err "无法自动安装依赖，请手动安装: ${missing[*]}"
    exit 1
  fi
}

gh_url() {
  local raw="$1"
  if [[ -n "$GITHUB_MIRROR" ]]; then
    local m="${GITHUB_MIRROR%/}"
    echo "${m}/${raw}"
  else
    echo "$raw"
  fi
}

fetch_file() {
  local raw_url="$1"
  local dest="$2"
  local url
  url="$(gh_url "$raw_url")"
  local curl_args=(-fsSL --connect-timeout 15 --max-time 180 --retry 3)
  if [[ -n "$BOOTSTRAP_PROXY" ]]; then
    curl_args+=(-x "$BOOTSTRAP_PROXY")
  fi
  curl "${curl_args[@]}" "$url" -o "$dest"
}

test_github_mirror() {
  local mirror="${1:-}"
  local prefix=""
  if [[ -n "$mirror" ]]; then
    prefix="${mirror%/}/"
  fi
  local test_url="${prefix}https://github.com/${REPO}/releases/latest/download/checksums.txt"
  local curl_args=(-fsSL --connect-timeout 5 --max-time 10)
  if [[ -n "$BOOTSTRAP_PROXY" ]]; then
    curl_args+=(-x "$BOOTSTRAP_PROXY")
  fi
  curl "${curl_args[@]}" "$test_url" 2>/dev/null | grep -q "warp-chain-linux-"
}

detect_network() {
  log "正在检测 VPS 网络环境与 GitHub 连通性..."
  HAS_V4=0
  HAS_V6=0
  if curl -4 -fsSL --connect-timeout 3 --max-time 5 https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1 || \
     curl -4 -fsSL --connect-timeout 3 --max-time 5 https://223.5.5.5 >/dev/null 2>&1 || \
     ping -4 -c1 -W2 1.1.1.1 >/dev/null 2>&1 || \
     ping -c1 -W2 223.5.5.5 >/dev/null 2>&1; then
    HAS_V4=1
  fi
  if curl -6 -fsSL --connect-timeout 3 --max-time 5 https://api-ipv6.ip.sb/ip >/dev/null 2>&1 || \
     curl -6 -fsSL --connect-timeout 3 --max-time 5 https://ipv6.icanhazip.com >/dev/null 2>&1 || \
     curl -6 -fsSL --connect-timeout 3 --max-time 5 https://www.cloudflare.com/cdn-cgi/trace >/dev/null 2>&1 || \
     ping -6 -c1 -W2 2606:4700:4700::1111 >/dev/null 2>&1 || \
     ping6 -c1 -W2 2400:3200::1 >/dev/null 2>&1; then
    HAS_V6=1
  fi
  log "网络栈检测: IPv4=${HAS_V4}, IPv6=${HAS_V6}, 架构=${ARCH}"

  if [[ "$HAS_V4" -eq 0 && "$HAS_V6" -eq 1 ]]; then
    ok "检测到纯 IPv6 环境，已自动启用纯 IPv6 默认监听与出站配置"
    if [[ "$WEB_ADDR_SET" -eq 0 ]]; then
      WEB_ADDR="[::]:8790"
    fi
    if [[ "$IP_MODE_SET" -eq 0 ]]; then
      IP_MODE="ipv6"
    fi
    INBOUND_LISTEN="::"
  fi

  if [[ -z "$GITHUB_MIRROR" && -z "$BOOTSTRAP_PROXY" ]]; then
    if test_github_mirror ""; then
      ok "GitHub Release 直连正常"
    else
      warn "GitHub Release 直连不可达（纯 IPv6 或受限网络），正在自动探测可用加速镜像..."
      local candidates=()
      if [[ "$HAS_V4" -eq 0 && "$HAS_V6" -eq 1 ]]; then
        candidates=(
          "https://v6.gh-proxy.org"
          "https://v6.gh-proxy.com"
          "https://ghproxy.cfd"
          "https://gh.catmak.name"
          "https://gh.dpik.top"
          "https://gh.llkk.cc"
          "https://gh.ddlc.top"
        )
      else
        candidates=(
          "https://ghfast.top"
          "https://v6.gh-proxy.org"
          "https://gh-proxy.com"
          "https://v6.gh-proxy.com"
          "https://ghproxy.cfd"
        )
      fi
      for m in "${candidates[@]}"; do
        if test_github_mirror "$m"; then
          GITHUB_MIRROR="$m"
          ok "自动选用 GitHub 加速镜像: ${GITHUB_MIRROR}"
          break
        fi
      done
      if [[ -z "$GITHUB_MIRROR" ]]; then
        warn "未自动探测到可用 GitHub 镜像；请尝试通过 --mirror <URL>、--proxy <URL> 指定代理/镜像，或临时配置 NAT64 DNS（例如 nameserver 2a00:1098:2b::1）"
      fi
    fi
  fi
}

valid_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln | awk '{print $5}' | grep -Eq "[:.]${p}$"
  else
    return 1
  fi
}

wizard() {
  if [[ "$NON_INTERACTIVE" -eq 0 && ! -t 0 ]]; then
    if [[ -r /dev/tty ]]; then
      exec </dev/tty
    else
      warn "未检测到交互终端 (/dev/tty)，自动切换为非交互默认模式"
      NON_INTERACTIVE=1
    fi
  fi

  if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
    if [[ -z "$WEB_PASS" ]]; then
      WEB_PASS="$(openssl rand -hex 8)"
    fi
    return
  fi

  echo ""
  echo "======================================================="
  echo "   WARP Chain Linux 一键部署向导 (${ARCH})"
  echo "======================================================="

  # 1. GitHub mirror / bootstrap proxy
  while true; do
    read -r -p "GitHub 加速镜像 (直连留空，当前 [${GITHUB_MIRROR:-直连}]): " inp || true
    if [[ -n "$inp" ]]; then
      GITHUB_MIRROR="${inp%/}"
    fi
    break
  done

  # 2. Web Panel Listen Address
  while true; do
    read -r -p "Web 控制台监听地址 [${WEB_ADDR}]: " inp || true
    inp="${inp:-$WEB_ADDR}"
    if [[ "$inp" =~ ^.*:[0-9]+$ ]]; then
      local wp="${inp##*:}"
      if valid_port "$wp"; then
        if port_in_use "$wp"; then
          warn "端口 ${wp} 似乎已被占用，请更换端口"
          continue
        fi
        WEB_ADDR="$inp"
        break
      fi
    fi
    warn "格式无效，请使用 0.0.0.0:8790 或 [::]:8790"
  done

  # 3. Web Username & Password
  read -r -p "Web 管理用户名 [${WEB_USER}]: " inp || true
  WEB_USER="${inp:-$WEB_USER}"

  while true; do
    read -r -s -p "Web 管理密码 (至少6位，留空自动随机生成): " p1 || true
    echo ""
    if [[ -z "$p1" ]]; then
      WEB_PASS="$(openssl rand -hex 8)"
      ok "已自动生成 Web 密码: ${WEB_PASS}"
      break
    fi
    if (( ${#p1} < 6 )); then
      warn "密码长度至少 6 位"
      continue
    fi
    read -r -s -p "再次确认 Web 管理密码: " p2 || true
    echo ""
    if [[ "$p1" != "$p2" ]]; then
      warn "两次输入不一致，请重试"
      continue
    fi
    WEB_PASS="$p1"
    break
  done

  # 4. CLI password
  read -r -s -p "CLI (warpctl) 保护密码 (留空=不设密码，输入 'same'=同Web密码): " cp || true
  echo ""
  if [[ "$cp" == "same" ]]; then
    CLI_PASS="$WEB_PASS"
  else
    CLI_PASS="$cp"
  fi

  # 5. IP mode & Transport preference
  while true; do
    read -r -p "IP 协议栈模式 (auto/ipv4/ipv6/dual) [${IP_MODE}]: " inp || true
    inp="${inp:-$IP_MODE}"
    case "$inp" in
      auto|ipv4|ipv6|dual) IP_MODE="$inp"; break ;;
      *) warn "请输入 auto、ipv4、ipv6 或 dual" ;;
    esac
  done

  while true; do
    read -r -p "WARP 传输偏好 (auto/wg/masque/h3/h2) [${TRANS_PREF}]: " inp || true
    inp="${inp:-$TRANS_PREF}"
    case "$inp" in
      auto|wg|masque|h3|h2) TRANS_PREF="$inp"; break ;;
      *) warn "请输入 auto、wg、masque、h3 或 h2" ;;
    esac
  done

  # 6. External host (for NAT VPS)
  read -r -p "NAT VPS 外部连接域名/IP (独立公网IP可留空自动检测): " inp || true
  EXTERNAL_HOST="${inp}"

  # 7. Default VMess inbound
  read -r -p "是否立即创建默认 VMess 入站节点? (y/n) [${CREATE_VMESS}]: " inp || true
  CREATE_VMESS="${inp:-$CREATE_VMESS}"
  if [[ "$CREATE_VMESS" =~ ^[Yy]$ ]]; then
    while true; do
      read -r -p "VMess 入站监听端口 [${VMESS_PORT}]: " inp || true
      inp="${inp:-$VMESS_PORT}"
      if valid_port "$inp"; then
        VMESS_PORT="$inp"
        break
      fi
      warn "端口必须在 1-65535 之间"
    done
  fi

  # 8. BBR optimization
  read -r -p "是否优化 Linux BBR 与 UDP 缓冲区 (强烈推荐)? (y/n) [${ENABLE_BBR}]: " inp || true
  ENABLE_BBR="${inp:-$ENABLE_BBR}"
}

apply_sysctl() {
  if [[ ! "$ENABLE_BBR" =~ ^[Yy]$ ]]; then
    return
  fi
  log "配置 BBR 与 QUIC/UDP 缓冲区..."
  cat > /etc/sysctl.d/99-warp-chain.conf <<EOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
  sysctl --system >/dev/null 2>&1 || true
}

install_binaries() {
  mkdir -p "$BIN_DIR" "$CONFIG_DIR" "$DATA_DIR/runtime" "$DATA_DIR/certs"
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN

  # 1. warp-chain-d
  local local_bin=""
  if [[ -n "$ROOT_DIR" && -x "${ROOT_DIR}/warp-chain-d-linux-${ARCH}" ]]; then
    local_bin="${ROOT_DIR}/warp-chain-d-linux-${ARCH}"
  elif [[ -n "$ROOT_DIR" && -x "${ROOT_DIR}/warp-chain-d" ]]; then
    local_bin="${ROOT_DIR}/warp-chain-d"
  fi
  if [[ -n "$local_bin" ]]; then
    install -m 0755 "$local_bin" "${BIN_DIR}/warp-chain-d"
    ok "已安装本地包内的 warp-chain-d"
  else
    log "下载 warp-chain-d (linux-${ARCH})..."
    fetch_file "https://github.com/${REPO}/releases/latest/download/warp-chain-linux-${ARCH}.tar.gz" "${tmp}/wc.tar.gz"
    tar -xzf "${tmp}/wc.tar.gz" -C "${tmp}"
    install -m 0755 "${tmp}/warp-chain-d" "${BIN_DIR}/warp-chain-d"
    ok "warp-chain-d 安装完成"
  fi

  # 2. usque
  log "安装 Diniboy1123/usque ${USQUE_VER}..."
  local uver="${USQUE_VER#v}"
  fetch_file "https://github.com/Diniboy1123/usque/releases/download/${USQUE_VER}/usque_${uver}_linux_${ARCH}.zip" "${tmp}/usque.zip"
  unzip -qo "${tmp}/usque.zip" -d "${tmp}/usque_out"
  install -m 0755 "${tmp}/usque_out/usque" "${BIN_DIR}/usque"
  ok "usque ${USQUE_VER} 安装完成"

  # 3. sing-box
  log "安装 SagerNet/sing-box ${SINGBOX_VER}..."
  local sver="${SINGBOX_VER#v}"
  fetch_file "https://github.com/SagerNet/sing-box/releases/download/${SINGBOX_VER}/sing-box-${sver}-linux-${ARCH}.tar.gz" "${tmp}/sb.tar.gz"
  tar -xzf "${tmp}/sb.tar.gz" -C "${tmp}"
  install -m 0755 "${tmp}/sing-box-${sver}-linux-${ARCH}/sing-box" "${BIN_DIR}/sing-box"
  ok "sing-box ${SINGBOX_VER} 安装完成"

  # 4. warpscout
  log "安装 vernette/warpscout ${WARPSCOUT_VER}..."
  local wver="${WARPSCOUT_VER#v}"
  fetch_file "https://github.com/vernette/warpscout/releases/download/${WARPSCOUT_VER}/warpscout_${wver}_linux_${ARCH}.tar.gz" "${tmp}/ws.tar.gz"
  tar -xzf "${tmp}/ws.tar.gz" -C "${tmp}"
  install -m 0755 "${tmp}/warpscout" "${BIN_DIR}/warpscout"
  ok "warpscout ${WARPSCOUT_VER} 安装完成"

  # 5. warpctl
  if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/warpctl" ]]; then
    install -m 0755 "${SCRIPT_DIR}/warpctl" "${BIN_DIR}/warpctl"
  else
    if ! fetch_file "https://raw.githubusercontent.com/${REPO}/main/scripts/warpctl" "${BIN_DIR}/warpctl"; then
      curl -fsSL --connect-timeout 10 --max-time 30 "https://raw.githubusercontent.com/${REPO}/main/scripts/warpctl" -o "${BIN_DIR}/warpctl"
    fi
    chmod 0755 "${BIN_DIR}/warpctl"
  fi
  ok "warpctl 管理命令已安装至 ${BIN_DIR}/warpctl"
}

install_deps
detect_network
wizard
apply_sysctl
install_binaries

log "写入配置并初始化密码..."
"${BIN_DIR}/warp-chain-d" --version >/dev/null 2>&1 || true

# Write JSON config; use Python to generate secure tokens and let warp-chain-d hash Web password via --set-web-password?
# Let's make sure warp-chain-d supports --set-password or read config; we will add --init-only to warp-chain-d!
python3 - "$CONFIG_DIR/config.json" "$WEB_ADDR" "$WEB_USER" "$CLI_PASS" "$IP_MODE" "$TRANS_PREF" "$GITHUB_MIRROR" "$BOOTSTRAP_PROXY" "$EXTERNAL_HOST" <<'PYEOF'
import hashlib, json, os, secrets, sys

cfg_path, web_addr, web_user, cli_pass, ip_mode, trans_pref, mirror, proxy, ext_host = sys.argv[1:10]
cli_hash = hashlib.sha256(cli_pass.encode()).hexdigest() if cli_pass else ""

cfg = {
    "web": {
        "listen_addr": web_addr,
        "username": web_user,
        "password_hash": "",
        "jwt_secret": secrets.token_hex(32),
        "base_path": "/",
        "sub_token": secrets.token_hex(16),
    },
    "cli": {
        "password_hash": cli_hash,
    },
    "paths": {
        "usque_bin": "/usr/local/bin/usque",
        "singbox_bin": "/usr/local/bin/sing-box",
        "warpscout_bin": "/usr/local/bin/warpscout",
        "data_dir": "/var/lib/warp-chain",
        "usque_account": "/etc/warp-chain/usque-account.json",
        "wg_account": "/etc/warp-chain/wg-account.json",
        "wg_host_account": "/etc/warp-chain/wg-host-account.json",
    },
    "warp": {
        "ip_mode": ip_mode,
        "egress_ip_mode": "dual",
        "auto_repair_kernel": True,
        "transport_pref": trans_pref,
        "default_sni": "consumer-masque.cloudflareclient.com",
        "mtu": 1280,
        "udp_timeout_sec": 120,
        "active_slots": 5,
        "base_slot_port": 10801,
        "clash_api_port": 9090,
        "clash_api_secret": secrets.token_hex(16),
        "tunnel_mode": "socks",
    },
    "scanner": {
        "schema_version": 6,
        "enabled": True,
        "selection_mode": "latency",
        "scan_interval_min": 30,
        "max_concurrency": 16,
        "rate_limit_pps": 25,
        "max_rtt_ms": 250,
        "max_loss_pct": 10,
        "min_speed_mbps": 5,
        "speed_test_top_k": 8,
        "preferred_colos": [],
        "switch_score_delta_pct": 20,
        "switch_cooldown_min": 10,
        "fail_threshold": 3,
        "health_full_sec": 30,
        "health_medium_sec": 90,
        "health_light_sec": 180,
        "e2e_test_url": "https://www.cloudflare.com/cdn-cgi/trace",
        "speed_test_url": "https://speed.cloudflare.com/__down?bytes=2097152",
        "unlock_monitor": {
            "enabled": True,
            "interval_min": 30,
            "timeout_sec": 8,
            "auto_refresh": True,
            "auto_reregister": False,
            "auto_rescan": True,
            "required_services": ["chatgpt", "netflix"],
            "trigger_mode": "any",
            "fail_threshold": 2,
            "refresh_cooldown_min": 15,
            "rescan_cooldown_min": 10,
            "max_refresh_attempts": 6,
        },
    },
    "network": {
        "github_mirror": mirror,
        "bootstrap_proxy": proxy,
        "external_host": ext_host,
    },
}

os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
with open(cfg_path, "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod(cfg_path, 0o600)
PYEOF

"${BIN_DIR}/warp-chain-d" --config "${CONFIG_DIR}/config.json" --set-web-password "${WEB_PASS}"

log "写入 systemd 服务 ${SERVICE_FILE}..."
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=WARP Chain Linux Daemon (WARP MASQUE Optimizer + sing-box Hub)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/warp-chain-d --config ${CONFIG_DIR}/config.json
Restart=always
RestartSec=3
TimeoutStopSec=10
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable warp-chain >/dev/null 2>&1
systemctl restart warp-chain

# Wait for Web API readiness (supports both 127.0.0.1 and [::1])
WEB_PORT="${WEB_ADDR##*:}"
API_BASE="http://127.0.0.1:${WEB_PORT}"
for _ in $(seq 1 20); do
  if curl -gfsS "http://127.0.0.1:${WEB_PORT}/api/healthz" >/dev/null 2>&1; then
    API_BASE="http://127.0.0.1:${WEB_PORT}"
    break
  elif curl -gfsS "http://[::1]:${WEB_PORT}/api/healthz" >/dev/null 2>&1; then
    API_BASE="http://[::1]:${WEB_PORT}"
    break
  fi
  sleep 0.5
done

# Authenticate via local API to optionally register WARP and create default VMess inbound
TOKEN="$(curl -gfsS -X POST "${API_BASE}/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${WEB_USER}\",\"password\":\"${WEB_PASS}\"}" | jq -r '.token // empty' || true)"

if [[ -n "$TOKEN" ]]; then
  log "尝试自动注册 Cloudflare WARP MASQUE 与 WireGuard 设备..."
  curl -gfsS -X POST "${API_BASE}/api/warp/register" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{}' >/dev/null 2>&1 && ok "WARP MASQUE 设备注册成功" || warn "自动注册 WARP MASQUE 暂未成功，可稍后在 Web 面板一键注册"
  curl -gfsS -X POST "${API_BASE}/api/warp/wg-register" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{}' >/dev/null 2>&1 && ok "WARP WireGuard 设备注册成功" || true

  if [[ "$CREATE_VMESS" =~ ^[Yy]$ ]]; then
    UUID="$(curl -gfsS -X POST "${API_BASE}/api/tools/gen-uuid" -H "Authorization: Bearer ${TOKEN}" | jq -r '.uuid')"
    curl -gfsS -X POST "${API_BASE}/api/inbounds" \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Content-Type: application/json" \
      -d "{\"name\":\"VMess-WARP-${VMESS_PORT}\",\"protocol\":\"vmess\",\"listen\":\"${INBOUND_LISTEN}\",\"port\":${VMESS_PORT},\"external_host\":\"${EXTERNAL_HOST}\",\"enabled\":true,\"target_outbound_tag\":\"warp-transport\",\"config_json\":\"{}\",\"users_json\":\"[{\\\"uuid\\\":\\\"${UUID}\\\"}]\"}" >/dev/null 2>&1 \
      && ok "已创建默认 VMess 入站节点 (监听 ${INBOUND_LISTEN}:${VMESS_PORT}, UUID ${UUID})" \
      || warn "创建默认 VMess 入站失败，请在 Web 界面手动创建"
  fi
fi

PUB_IP="${EXTERNAL_HOST}"
if [[ -z "$PUB_IP" ]]; then
  if [[ "$HAS_V4" -eq 1 ]]; then
    PUB_IP="$(curl -4 -fsSL --connect-timeout 3 https://api-ipv4.ip.sb/ip 2>/dev/null || curl -4 -fsSL --connect-timeout 3 https://4.ipw.cn 2>/dev/null || curl -4 -fsSL --connect-timeout 3 https://ipv4.icanhazip.com 2>/dev/null || true)"
  fi
  if [[ -z "$PUB_IP" && "$HAS_V6" -eq 1 ]]; then
    PUB_IP="$(curl -6 -fsSL --connect-timeout 3 https://api-ipv6.ip.sb/ip 2>/dev/null || curl -6 -fsSL --connect-timeout 3 https://ipv6.icanhazip.com 2>/dev/null || curl -6 -fsSL --connect-timeout 3 https://v6.ident.me 2>/dev/null || true)"
  fi
  PUB_IP="${PUB_IP:-你的VPS_IP}"
fi

PANEL_HOST="$PUB_IP"
if [[ "$PANEL_HOST" == *:* && "$PANEL_HOST" != \[* ]]; then
  PANEL_HOST="[${PANEL_HOST}]"
fi

echo ""
echo "======================================================="
echo "   WARP Chain Linux 部署完成！"
echo "======================================================="
echo "  Web 面板地址 : http://${PANEL_HOST}:${WEB_PORT}"
echo "  登录用户名   : ${WEB_USER}"
echo "  登录密码     : ${WEB_PASS}"
echo "  命令行菜单   : warpctl"
echo "  快捷指令     : warpctl status | logs | scan | update | uninstall"
if [[ "$CREATE_VMESS" =~ ^[Yy]$ ]]; then
  echo "  默认 VMess   : 端口 ${VMESS_PORT} (可在 Web 面板复制链接/二维码及绑定链式出口)"
fi
echo "======================================================="
