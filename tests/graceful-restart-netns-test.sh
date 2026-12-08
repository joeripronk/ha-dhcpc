#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$ROOT_DIR/ha-dhcpc}"
STATE="${STATE:-/tmp/ha-dhcpc-graceful-ns-test-$$}"
NS1=hadc-grace1
NS2=hadc-grace2
PASS=0
FAIL=0
PIDS=()

pass() { PASS=$((PASS+1)); printf 'PASS: %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL: %s\n' "$*" >&2; }

cleanup() {
  set +e
  if [[ -n "${KEEP:-}" ]]; then printf 'KEPT: %s\n' "$STATE"; return; fi
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  ip link del gfab1 2>/dev/null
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
for n in 1 2; do
  ip netns exec "$NS1" ip link add dhcp$n type dummy 2>/dev/null || true
  ip netns exec "$NS1" ip link add vip$n type dummy 2>/dev/null || true
done
for n in 1 2; do
  ip netns exec "$NS2" ip link add dhcp$n type dummy 2>/dev/null || true
  ip netns exec "$NS2" ip link add vip$n type dummy 2>/dev/null || true
done
ip netns exec "$NS1" ip link set dhcp1 up; ip netns exec "$NS1" ip link set vip1 up
ip netns exec "$NS2" ip link set dhcp2 up; ip netns exec "$NS2" ip link set vip2 up
ip netns exec "$NS1" ip addr add 10.0.0.1/24 dev gfab1
ip netns exec "$NS2" ip addr add 10.0.0.2/24 dev gfab2
ip netns exec "$NS1" ip addr add 192.168.101.1/24 dev vip1
ip netns exec "$NS2" ip addr add 192.168.102.1/24 dev vip2
ip netns exec "$NS1" ip link set gfab1 up multicast on
ip netns exec "$NS2" ip link set gfab2 up multicast on

write_conf() {
  local d=$1 id=$2 fab=$3 vip=$4
  cat >"$d/ha-dhcpc.conf" <<EOF
designated_master: node1
master_mac: "02:00:00:00:00:01"
members:
  - { id: node1, sync_address: 10.0.0.1 }
  - { id: node2, sync_address: 10.0.0.2 }
interface: dhcp${id#node}
cluster:
  port: 4227
  heartbeat_ms: 1000
  election_deadline_ms: 3000
  quorum: none
  cluster_timeout_ms: 0
  addresses:
    $vip: [192.168.10${id#node}.1/24]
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
write_conf "$STATE/n1" node1 gfab1 vip1
write_conf "$STATE/n2" node2 gfab2 vip2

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
NBR1=$(printf %s "$S1" | grep -oP '"neighbors_2way":\d+' | head -1)
if [[ "$NBR1" == *:[1-9]* ]]; then
  pass "adjacency before restart ($NBR1)"
else
  fail "no adjacency before restart ($NBR1)"
fi
if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("ospf_self_lsas") else 1)' \
    "$STATE/n1/state.json"; then
  pass "self LSAs persisted at origination"
else
  fail "self LSAs not persisted at origination"
fi

# A master SIGTERM does not arm a graceful-restart window by itself (on a host
# reboot the dataplane dies with the machine): it hands the role to a live peer
# before exiting.
kill -TERM "${PIDS[0]}"
for _ in $(seq 1 12); do kill -0 "${PIDS[0]}" 2>/dev/null || break; sleep 1; done
if kill -0 "${PIDS[0]}" 2>/dev/null; then fail "node1 did not exit on SIGTERM"; else pass "node1 exited on SIGTERM"; fi
if grep -q 'handing the master role to node2 before shutdown' "$STATE/n1.log"; then
  pass "node1 handed the role to node2 on SIGTERM"
else
  fail "node1 did not hand off on SIGTERM"
fi
if grep -q 'enabling graceful restart before shutdown' "$STATE/n1.log"; then
  fail "node1 armed graceful on SIGTERM"
else
  pass "node1 did not arm graceful on SIGTERM"
fi

# The departing node cannot ack the takeover handshake, so node2 finalizes at
# the ack budget and becomes master.
sleep 8
S2b=$(status "$NS2" "$STATE/n2")
if printf %s "$S2b" | grep -q '"role":"master"'; then
  pass "peer took over after the handoff"
else
  fail "peer did not take over"
fi
if printf %s "$S2b" | grep -q '"graceful_restart":{"active":false'; then
  pass "peer did not enter graceful"
else
  fail "peer entered graceful"
fi

start "$NS1" "$STATE/n1" "$STATE/n1-restart.log"
sleep 14
S1b=$(status "$NS1" "$STATE/n1")
if printf %s "$S1b" | grep -q '"neighbors_2way":1'; then
  pass "adjacency restored after restart"
else
  fail "adjacency not restored"
fi
if printf %s "$S1b" | grep -q '"role":"slave"'; then
  pass "restarted node rejoined as slave"
else
  fail "restarted node did not rejoin as slave"
fi
if printf %s "$S1b" | grep -q '"lsdb_self":[1-9]'; then
  pass "self LSAs restored"
else
  fail "self LSAs missing"
fi

# The other master SIGTERM hands the role back.
kill -TERM "${PIDS[1]}"
for _ in $(seq 1 12); do kill -0 "${PIDS[1]}" 2>/dev/null || break; sleep 1; done
sleep 8
S1c=$(status "$NS1" "$STATE/n1")
if printf %s "$S1c" | grep -q '"role":"master"'; then
  pass "handoff returned the role to node1"
else
  fail "handoff did not return the role"
fi

printf 'result: %s passed, %s failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
