#!/bin/bash
set -euo pipefail

NETNS=${ZAPRET_NETNS:-zapretns}
VETH_ROOT=${ZAPRET_VETH_ROOT:-veth-zr}
VETH_NS=${ZAPRET_VETH_NS:-veth-zn}
NS_IP=${ZAPRET_NS_IP:-10.250.250.2}
ROOT_IP=${ZAPRET_ROOT_IP:-10.250.250.1}
CIDR=${ZAPRET_VETH_CIDR:-30}
WAN=${ZAPRET_WAN_INTERFACE:-eth0}
PANEL_PORT=${ZAPRET_PROXY_PORT:-8765}
SOCKS_PORT=${ZAPRET_SOCKS_PORT:-1082}
EXPOSE_PANEL=${ZAPRET_EXPOSE_PANEL:-1}
EXPOSE_SOCKS=${ZAPRET_EXPOSE_SOCKS:-0}

ip netns add "$NETNS" 2>/dev/null || true
if ! ip link show "$VETH_ROOT" >/dev/null 2>&1; then
  ip link add "$VETH_ROOT" type veth peer name "$VETH_NS"
  ip link set "$VETH_NS" netns "$NETNS"
fi

ip addr add "$ROOT_IP/$CIDR" dev "$VETH_ROOT" 2>/dev/null || true
ip link set "$VETH_ROOT" up
ip -n "$NETNS" addr add "$NS_IP/$CIDR" dev "$VETH_NS" 2>/dev/null || true
ip -n "$NETNS" link set "$VETH_NS" up
ip -n "$NETNS" link set lo up
ip -n "$NETNS" route replace default via "$ROOT_IP"

sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.forwarding=1 >/dev/null

iptables -t nat -C POSTROUTING -s "$NS_IP/32" -o "$WAN" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "$NS_IP/32" -o "$WAN" -j MASQUERADE
iptables -C FORWARD -i "$VETH_ROOT" -o "$WAN" -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i "$VETH_ROOT" -o "$WAN" -j ACCEPT
iptables -C FORWARD -i "$WAN" -o "$VETH_ROOT" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i "$WAN" -o "$VETH_ROOT" -m state --state RELATED,ESTABLISHED -j ACCEPT

HOST_ADDRESS=${ZAPRET_HOST_ADDRESS:-}
if [[ -z "$HOST_ADDRESS" ]]; then
  HOST_ADDRESS=$(ip -4 -o addr show dev "$WAN" scope global | awk '{split($4,a,"/"); print a[1]; exit}')
fi

publish_port() {
  local port="$1"
  iptables -t nat -C PREROUTING -p tcp -d "$HOST_ADDRESS" --dport "$port" -j DNAT --to-destination "$NS_IP:$port" 2>/dev/null ||
    iptables -t nat -A PREROUTING -p tcp -d "$HOST_ADDRESS" --dport "$port" -j DNAT --to-destination "$NS_IP:$port"
  iptables -t nat -C OUTPUT -p tcp -d "$HOST_ADDRESS" --dport "$port" -j DNAT --to-destination "$NS_IP:$port" 2>/dev/null ||
    iptables -t nat -A OUTPUT -p tcp -d "$HOST_ADDRESS" --dport "$port" -j DNAT --to-destination "$NS_IP:$port"
}

if [[ -n "$HOST_ADDRESS" && "$EXPOSE_PANEL" == 1 ]]; then
  publish_port "$PANEL_PORT"
fi
# The clean Dante configuration accepts only loopback and the private veth link.
# LAN publication is opt-in because this transport is not authenticated.
if [[ -n "$HOST_ADDRESS" && "$EXPOSE_SOCKS" == 1 ]]; then
  publish_port "$SOCKS_PORT"
fi

# Keep generated engine packets and local/private replies out of NFQUEUE.
for spec in "-m mark --mark 0x40000000/0x40000000" "-d 10.0.0.0/8" "-d 127.0.0.0/8" "-d 192.168.0.0/16" "-d 172.16.0.0/12"; do
  ip netns exec "$NETNS" iptables -t mangle -C OUTPUT $spec -j RETURN 2>/dev/null ||
    ip netns exec "$NETNS" iptables -t mangle -I OUTPUT 1 $spec -j RETURN
done

ip netns exec "$NETNS" iptables -t mangle -C OUTPUT -p tcp -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null ||
  ip netns exec "$NETNS" iptables -t mangle -A OUTPUT -p tcp -j NFQUEUE --queue-num 200 --queue-bypass
ip netns exec "$NETNS" iptables -t mangle -C OUTPUT -p udp -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null ||
  ip netns exec "$NETNS" iptables -t mangle -A OUTPUT -p udp -j NFQUEUE --queue-num 200 --queue-bypass

# Break DNS bootstrap loops: port 53 inside the namespace goes to dnsmasq on 5454.
for protocol in udp tcp; do
  ip netns exec "$NETNS" iptables -t nat -C OUTPUT -p "$protocol" -d "$ROOT_IP" --dport 53 -j DNAT --to-destination "$NS_IP:5454" 2>/dev/null ||
    ip netns exec "$NETNS" iptables -t nat -A OUTPUT -p "$protocol" -d "$ROOT_IP" --dport 53 -j DNAT --to-destination "$NS_IP:5454"
done

ip netns exec "$NETNS" sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null
ip netns exec "$NETNS" sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null
ip netns exec "$NETNS" sysctl -w net.ipv6.conf.lo.disable_ipv6=1 >/dev/null

echo "$NETNS setup complete"
