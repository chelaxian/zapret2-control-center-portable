#!/bin/bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage: sudo bash linux/install.sh [--upgrade] [--wan INTERFACE] [--host IP]

Clean install:
  sudo bash linux/install.sh

Upgrade panel code while preserving runtime data:
  sudo bash linux/install.sh --upgrade
EOF
}

UPGRADE=0
WAN_INTERFACE=''
HOST_ADDRESS=''
while (( $# )); do
  case "$1" in
    --upgrade) UPGRADE=1 ;;
    --wan) shift; [[ $# -gt 0 ]] || { echo '--wan requires an interface' >&2; exit 2; }; WAN_INTERFACE="$1" ;;
    --host) shift; [[ $# -gt 0 ]] || { echo '--host requires an IPv4 address' >&2; exit 2; }; HOST_ADDRESS="$1" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo 'Run as root (sudo).' >&2; exit 1; }
SOURCE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=/opt/zapret2
PANEL=$ROOT/panel-linux

if [[ -z "$WAN_INTERFACE" ]]; then
  WAN_INTERFACE=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
fi
[[ -n "$WAN_INTERFACE" ]] || { echo 'Could not detect the default IPv4 interface; pass --wan INTERFACE.' >&2; exit 1; }
if [[ -z "$HOST_ADDRESS" ]]; then
  HOST_ADDRESS=$(ip -4 -o addr show dev "$WAN_INTERFACE" scope global | awk '{split($4,a,"/"); print a[1]; exit}')
fi
[[ -n "$HOST_ADDRESS" ]] || { echo "No global IPv4 address on $WAN_INTERFACE; pass --host IP." >&2; exit 1; }

echo "Installing zapret2 Control Center"
echo "Source:        $SOURCE"
echo "WAN interface: $WAN_INTERFACE"
echo "LAN address:   $HOST_ADDRESS"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  python3 python3-dnspython python3-cryptography python3-pip git curl ca-certificates \
  iproute2 iptables dnsmasq stubby dante-server musl

if (( UPGRADE )); then
  [[ -d "$PANEL" ]] || { echo "Upgrade requested but $PANEL does not exist." >&2; exit 1; }
  backup=/root/zapret2-panel-backups/pre-upgrade-$(date +%Y%m%d-%H%M%S).tar.gz
  mkdir -p "$(dirname "$backup")"
  tar -czf "$backup" -C "$ROOT" panel-linux
  echo "Panel backup: $backup"
else
  if [[ -e "$ROOT" ]]; then
    echo "$ROOT already exists. Move it or use --upgrade." >&2
    exit 1
  fi
  mkdir -p /opt
  git clone --depth 1 https://github.com/bol-van/zapret2.git "$ROOT"
fi

mkdir -p "$PANEL" "$ROOT/netns" "$ROOT/lists" "$ROOT/binaries/my" "$PANEL/data"
cp -a "$SOURCE/panel/." "$PANEL/"
cp -a "$SOURCE/linux/"*.py "$PANEL/"
install -d -m 0755 "$ROOT/netns"
install -m 0755 "$SOURCE/linux/network/up.sh" "$ROOT/netns/up.sh"
install -m 0755 "$SOURCE/linux/network/down.sh" "$ROOT/netns/down.sh"
install -m 0755 "$SOURCE/linux/network/nfqws2-watchdog.sh" "$ROOT/netns/nfqws2-watchdog.sh"
install -m 0644 "$SOURCE/linux/etc/danted-zapret.conf" /etc/danted-zapret.conf
install -m 0644 "$SOURCE/linux/etc/dnsmasq-zapret.conf" /etc/dnsmasq-zapret.conf
install -m 0644 "$SOURCE/linux/etc/stubby-zapret-bootstrap.yml" /etc/stubby/zapret-bootstrap.yml
for unit in "$SOURCE"/linux/systemd/*.service; do
  install -m 0644 "$unit" "/etc/systemd/system/$(basename "$unit")"
done

cat > /etc/default/zapret2 <<SETTINGS
ZAPRET_WAN_INTERFACE=$WAN_INTERFACE
ZAPRET_HOST_ADDRESS=$HOST_ADDRESS
ZAPRET_PROXY_PUBLIC_HOST=$HOST_ADDRESS
ZAPRET_PROXY_PORT=8765
ZAPRET_BACKEND_PORT=8788
ZAPRET_SOCKS_PORT=1082
ZAPRET_DNS_SERVER=10.250.250.2
ZAPRET_DNS_PORT=5454
# Optional: comma-separated IPv4 prefixes of your Smart-DNS provider pool
# ZAPRET_SMARTDNS_IP_PREFIXES=203.0.113.
ZAPRET_IPLIST_PROXY=127.0.0.1:1082
ZAPRET_EXPOSE_PANEL=1
# Keep disabled: this SOCKS transport has no client authentication.
ZAPRET_EXPOSE_SOCKS=0
SETTINGS
chmod 0600 /etc/default/zapret2

if [[ ! -e "$ROOT/lists/list-bypass.txt" ]]; then
  cat > "$ROOT/lists/list-bypass.txt" <<'EOF'
EOF
fi
if [[ ! -e "$PANEL/data/linux-catchall.json" ]]; then
  cat > "$PANEL/data/linux-catchall.json" <<'EOF'
[
  "--filter-tcp=443",
  "--filter-l7=tls",
  "--hostlist-exclude=/opt/zapret2/lists/list-bypass.txt",
  "--payload=tls_client_hello",
  "--lua-desync=multidisorder:pos=1,midsld"
]
EOF
fi
if [[ ! -e "$ROOT/netns/nfqws2.args" ]]; then
  cat > "$ROOT/netns/nfqws2.args" <<'EOF'
--qnum=200
--lua-init=@/opt/zapret2/lua/zapret-lib.lua
--lua-init=@/opt/zapret2/lua/zapret-antidpi.lua
--filter-tcp=443
--filter-l7=tls
--hostlist-exclude=/opt/zapret2/lists/list-bypass.txt
--payload=tls_client_hello
--lua-desync=multidisorder:pos=1,midsld
EOF
fi
chmod 0600 "$PANEL/data/linux-catchall.json" "$ROOT/netns/nfqws2.args"

cd "$PANEL"
python3 -m compileall -q .
python3 linux_engine_tests.py
python3 linux_dns_tests.py
python3 fetch_smartdns.py

if [[ ! -x "$ROOT/binaries/my/nfqws2" ]]; then
  python3 - <<'PY'
import json
import shutil
import tempfile
from pathlib import Path
import linux_updater

root = linux_updater.ROOT
release = linux_updater.check()
with tempfile.TemporaryDirectory(prefix='zapret-initial-engine-') as stage:
    items = linux_updater.prepare(release, stage)
    linux_updater.validate(items, stage)
    for relative, source in items.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        target.chmod(0o755 if relative.endswith('nfqws2') else 0o644)
marker = Path('data/linux-engine-release.json')
marker.parent.mkdir(parents=True, exist_ok=True)
marker.write_text(json.dumps({'version': release['latest'], 'initial': True}) + '\n', encoding='utf-8')
print('Installed official engine', release['latest'])
PY
fi

systemctl daemon-reload
systemctl enable zapret-netns.service zapret-bootstrap-dns.service \
  zapret-panel-smartdns.service dnsmasq-zapret.service \
  zapret2-nfqws-ns.service danted-zapret.service \
  zapret-panel-backend.service zapret-panel.service >/dev/null
systemctl restart zapret-netns.service
systemctl restart zapret-bootstrap-dns.service
systemctl restart zapret-panel-smartdns.service
systemctl restart dnsmasq-zapret.service
systemctl restart zapret2-nfqws-ns.service
systemctl restart danted-zapret.service
systemctl restart zapret-panel-backend.service
systemctl restart zapret-panel.service

sleep 3
failed=0
for service in zapret-netns zapret-bootstrap-dns zapret-panel-smartdns dnsmasq-zapret zapret2-nfqws-ns danted-zapret zapret-panel-backend zapret-panel; do
  if ! systemctl is-active --quiet "$service"; then
    echo "FAILED: $service" >&2
    journalctl -u "$service" -n 80 --no-pager >&2 || true
    failed=1
  fi
done
(( failed == 0 )) || exit 1

echo
echo 'Installation complete.'
echo "Panel URL:      http://$HOST_ADDRESS:8765/"
echo 'Gateway credentials are stored with mode 0600 in:'
echo "$PANEL/data/linux-access.json"
echo 'Keep that file private. The repository intentionally has no default password.'
