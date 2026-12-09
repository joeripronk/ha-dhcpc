#!/usr/bin/env bash
set -uo pipefail

# OSPF Graceful Restart (RFC 3623): a restarting node must not delete routes
# it already has installed while rebuilding its LSDB. With the cluster
# graceful window armed, kill a node, verify its kernel OSPF routes (and its
# own pre-existing entries) survive the restart + reconverge window.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$ROOT_DIR/ha-dhcpc}"
STATE="${STATE:-/tmp/ha-dhcpc-ospf-grace-fwd-$$}"
NS1=hadc-ogf1
NS2=hadc-ogf2
PASS=0
FAIL=0
PIDS=()

pass() { PASS=$((PASS+1)); printf 'PASS: %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL: %s\n' "$*" >&2; }

cleanup() {
  set +e
  if [[ -n "${KEEP:-}" ]]; then printf 'KEPT: %s\n' "$STATE"; return; fi
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  ip netns del "$NS1" 2>/dev/null
  ip netns del "$NS2" 2>/dev/null
  rm -rf "$STATE"
}
trap cleanup EXIT

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  exec sudo env "BIN=$BIN" "STATE=$STATE" "KEEP=${KEEP:-}" "$0" "$@"
fi

mkdir -p "$STATE/n1" "$STATE/n2"
ip netns add "$NS1"; ip netns add "$NS2"
ip link add gfab1 type veth peer name gfab2
ip link set gfab1 netns "$NS1"; ip link set gfab2 netns "$NS2"
for ns in "$NS1" "$NS2"; do ip netns exec "$ns" ip link set lo up; done
for ns in "$NS1" "$NS2"; do
  ip netns exec "$ns" ip link add vip type dummy 2>/dev/null || true
  ip netns exec "$ns" ip link set vip up
done
ip netns exec "$NS1" ip addr add 10.0.0.1/24 dev gfab1
ip netns exec "$NS2" ip addr add 10.0.0.2/24 dev gfab2
ip netns exec "$NS1" ip addr add 192.168.101.1/24 dev vip
ip netns exec "$NS2" ip addr add 192.168.102.1/24 dev vip
ip netns exec "$NS1" ip link set gfab1 up multicast on
ip netns exec "$NS2" ip link set gfab2 up multicast on

write_conf() {
  local d=$1 id=$2 fab=$3 master=$4
  cat >"$d/ha-dhcpc.conf" <<EOF
designated_master: $master
master_mac: "02:00:00:00:00:0${id#node}"
members:
  - { id: node1, sync_address: 10.0.0.1 }
  - { id: node2, sync_address: 10.0.0.2 }
interface: vip
cluster:
  port: 4227
  heartbeat_ms: 1000
  election_deadline_ms: 3000
  quorum: none
  cluster_timeout_ms: 0
  addresses:
    vip: [192.168.10${id#node}.1/24]
default_role: master
dhcp: { retention: "off" }
apply: { routes: true, disable_ipv6: true }
routing:
  enabled: true
  advertise: { public_ip32: false, vip_subnets: true, default_route: false }
ospf: { interfaces: [$fab] }
ctl_socket: $d/ctl.sock
lease_file: none
loglevel: debug
EOF
  printf 'self: %s\n' "$id" >"$d/ha-dhcpc-local.conf"
}
write_conf "$STATE/n1" node1 gfab1 node1
write_conf "$STATE/n2" node2 gfab2 node1

start() {
  local ns=$1 d=$2 logf=$3
  ip netns exec "$ns" "$BIN" --conf "$d/ha-dhcpc.conf" \
      --local-conf "$d/ha-dhcpc-local.conf" --persist "$d/state.json" \
      >"$logf" 2>&1 &
  PIDS+=("$!")
}
status() {
  ip netns exec "$1" "$BIN" --conf "$2/ha-dhcpc.conf" \
      --local-conf "$2/ha-dhcpc-local.conf" ctl status 2>&1 || true
}
kernel_routes() { ip netns exec "$1" ip route show proto ospf 2>/dev/null; }

start "$NS1" "$STATE/n1" "$STATE/n1.log"
start "$NS2" "$STATE/n2" "$STATE/n2.log"
sleep 18

S1=$(status "$NS1" "$STATE/n1")
if printf %s "$S1" | grep -q '"neighbors_2way":[1-9]'; then
  pass "adjacency before restart"
else
  fail "no adjacency before restart"
fi
# A pre-existing OSPF route that OSPF itself doesn't re-originate; the restart
# hold must leave anything already installed in place during reconverge.
ip netns exec "$NS1" ip route add 203.0.113.0/24 via 10.0.0.2 proto ospf
BEFORE=$(kernel_routes "$NS1")
if printf %s "$BEFORE" | grep -q '203.0.113.0'; then
  pass "pre-existing OSPF route installed before restart"
else
  fail "pre-existing OSPF route missing before restart"
fi

PID1=${PIDS[0]}
PIDS=( "${PIDS[@]:1}" )

# Arm the cluster graceful window, then a planned stop + start.
ip netns exec "$NS1" "$BIN" --conf "$STATE/n1/ha-dhcpc.conf" \
    --local-conf "$STATE/n1/ha-dhcpc-local.conf" ctl graceful-restart enable >/dev/null 2>&1
kill -TERM "$PID1"
for _ in $(seq 1 12); do kill -0 "$PID1" 2>/dev/null || break; sleep 1; done

# Kernel routes persist while the daemon is down (we never remove on shutdown).
AFTER_STOP=$(kernel_routes "$NS1")
if printf %s "$AFTER_STOP" | grep -q '203.0.113.0'; then
  pass "routes still in kernel while daemon is down"
else
  fail "routes removed at shutdown"
fi

start "$NS1" "$STATE/n1" "$STATE/n1-restart.log"
sleep 8   # reconverge window, longer than dead_interval (3s)

AFTER_RESTART=$(kernel_routes "$NS1")
if printf %s "$AFTER_RESTART" | grep -q '203.0.113.0'; then
  pass "pre-existing OSPF route untouched after restart reconverge"
else
  fail "pre-existing OSPF route removed after restart"
fi
if printf %s "$(status "$NS1" "$STATE/n1")" | grep -q '"neighbors_2way":[1-9]'; then
  pass "adjacency restored after restart"
else
  fail "adjacency not restored after restart"
fi

printf 'result: %s passed, %s failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
