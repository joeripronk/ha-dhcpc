#!/usr/bin/env bash
set -uo pipefail

# OSPF Graceful Restart (RFC 3623) helper-mode test in network namespaces.
# node2 (master) is restarted after enabling the graceful window, so on
# shutdown it emits a Grace-LSA. node1 must enter helper mode and keep
# node2's learned route instead of flushing it at the 3s dead timer.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$ROOT_DIR/ha-dhcpc}"
STATE="${STATE:-/tmp/ha-dhcpc-ospf-grace-ns-$$}"
NS1=hadc-ogr1
NS2=hadc-ogr2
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
write_conf "$STATE/n1" node1 gfab1 node2
write_conf "$STATE/n2" node2 gfab2 node2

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

start "$NS1" "$STATE/n1" "$STATE/n1.log"
start "$NS2" "$STATE/n2" "$STATE/n2.log"
sleep 18

S1=$(status "$NS1" "$STATE/n1")
if printf %s "$S1" | grep -q '"neighbors_2way":[1-9]'; then
  pass "adjacency before restart"
else
  fail "no adjacency before restart"
fi
if printf %s "$S1" | grep -q '192.168.102.0'; then
  pass "node1 learned node2's VIP route before restart"
else
  fail "node1 has not learned node2's VIP route"
fi

# Planned restart of node2 (the master): enable the graceful window, then stop.
ip netns exec "$NS2" "$BIN" --conf "$STATE/n2/ha-dhcpc.conf" \
    --local-conf "$STATE/n2/ha-dhcpc-local.conf" ctl graceful-restart enable >/dev/null 2>&1
kill -TERM "${PIDS[1]}"
sleep 7   # > dead_interval (3s): without helper mode the LSAs would be flushed

S1b=$(status "$NS1" "$STATE/n1")
if grep -q 'helper mode for restarting neighbor' "$STATE/n1.log"; then
  pass "node1 entered helper mode on the Grace-LSA"
else
  fail "node1 did not enter helper mode"
fi
if grep -q 'neighbor 10.0.0.2 (10.0.0.2) dead -> Down' "$STATE/n1.log"; then
  fail "node1 declared the restarting neighbor dead and flushed its LSAs"
else
  pass "node1 did not flush the restarting neighbor during grace"
fi
if printf %s "$S1b" | grep -q '192.168.102.0'; then
  pass "node2's VIP route survived the restart on node1"
else
  fail "node2's VIP route was withdrawn during the restart"
fi

# Round 4: restart node2, recover, then close the cluster graceful window.
PIDS=( "${PIDS[@]:0:1}" )   # drop node2's exited pid; keep node1
start "$NS2" "$STATE/n2" "$STATE/n2-restart.log"
sleep 12
ip netns exec "$NS2" "$BIN" --conf "$STATE/n2/ha-dhcpc.conf" \
    --local-conf "$STATE/n2/ha-dhcpc-local.conf" ctl graceful-restart disable >/dev/null 2>&1
sleep 4

S1c=$(status "$NS1" "$STATE/n1")
if grep -q 'helper mode for 10.0.0.2 ended' "$STATE/n1.log"; then
  pass "helper mode ended once node2 restarted and re-originated"
else
  fail "helper mode did not end after node2 restarted"
fi
if printf %s "$S1c" | grep -q '192.168.102.0'; then
  pass "node2's VIP route intact after restart + reconverge"
else
  fail "node2's VIP route lost after restart + reconverge"
fi
if printf %s "$S1c" | grep -q '"neighbors_2way":[1-9]'; then
  pass "adjacency restored after node2 restarted"
else
  fail "adjacency not restored after node2 restarted"
fi

printf 'result: %s passed, %s failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
