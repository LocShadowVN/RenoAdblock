#!/usr/bin/env bash
# Optional Linux transparent TCP interception (nftables REDIRECT + QUIC UDP/443 block)
# Captures traffic even from applications that ignore OS System Proxy settings.
#
# Usage:
#   1. In ~/.config/renoadblock/config.toml set `transparent_port = 8889` under `[proxy]`
#      and run RenoAdblock under a dedicated user (or pass RENO_UID).
#   2. sudo ./packaging/linux/transparent-redirect.sh start 8889
#   3. sudo ./packaging/linux/transparent-redirect.sh stop
set -euo pipefail

ACTION="${1:-status}"
TPORT="${2:-8889}"
RENO_UID="${RENO_UID:-$(id -u renoadblock 2>/dev/null || echo 0)}"
TABLE="renoadblock_transparent"

case "$ACTION" in
  start)
    nft delete table inet "$TABLE" 2>/dev/null || true
    nft -f - <<EOF
table inet ${TABLE} {
  chain output_nat {
    type nat hook output priority -100; policy accept;
    meta skuid ${RENO_UID} return
    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return
    tcp dport { 80, 443 } redirect to :${TPORT}
  }
  chain output_quic {
    type filter hook output priority 0; policy accept;
    meta skuid ${RENO_UID} return
    udp dport 443 reject
  }
}
EOF
    echo "Enabled RenoAdblock transparent nftables redirect -> :${TPORT} (exempt UID=${RENO_UID}) + QUIC UDP/443 reject."
    ;;
  stop)
    nft delete table inet "$TABLE" 2>/dev/null || true
    echo "Removed RenoAdblock transparent nftables rules."
    ;;
  status)
    nft list table inet "$TABLE" 2>/dev/null || echo "RenoAdblock transparent nftables table is not active."
    ;;
  *)
    echo "Usage: $0 {start [port]|stop|status}" >&2
    exit 1
    ;;
esac
