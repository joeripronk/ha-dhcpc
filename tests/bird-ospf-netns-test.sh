#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$ROOT_DIR/ha-dhcpc}"
BIRD="${BIRD:-/usr/sbin/bird}"
BIRDC="${BIRDC:-/usr/sbin/birdc}"
STATE_BASE="${STATE_BASE:-/tmp/ha-dhcpc-bird-ns-test-$$}"

NS_HADC="${NS_HADC:-hadc-bird-hadc}"
NS_BIRD="${NS_BIRD:-hadc-bird-bird}"
VH="${VH:-hfab}"
VB="${VB:-bfab}"
HADC_IP="${HADC_IP:-10.0.0.1}"
BIRD_IP="${BIRD_IP:-10.0.0.2}"
FAB_CIDR_H="${HADC_IP}/24"
FAB_CIDR_B="${BIRD_IP}/24"
VIP_IF="${VIP_IF:-birdvip}"
VIP_CIDR="${VIP_CIDR:-192.168.101.1/24}"
VIP_NET="${VIP_NET:-192.168.101.0/24}"
BIRD_STUB_NET="${BIRD_STUB_NET:-172.16.9.0/24}"
WAIT_SEC="${WAIT_SEC:-40}"
PASS=0
FAIL=0
PIDS=()

log()  { printf '[bird-interop] %s\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS: %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL: %s\n' "$*" >&2; }

cleanup() {
    set +e
    if [[ -n "${KEEP_STATE:-}" ]]; then
        log "KEEP_STATE set: leaving processes and state at $STATE_BASE"
        return
    fi
    log "cleanup"
    for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
    sleep 0.3
    for pid in "${PIDS[@]:-}"; do kill -9 "$pid" 2>/dev/null || true; done
    ip link del "$VH" 2>/dev/null || true
    ip netns del "$NS_HADC" 2>/dev/null || true
    ip netns del "$NS_BIRD" 2>/dev/null || true
    rm -rf "$STATE_BASE"
}
trap cleanup EXIT

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "[bird-interop] re-executing with sudo..." >&2
    exec sudo env "BIN=$BIN" "BIRD=$BIRD" "BIRDC=$BIRDC" \
        "WAIT_SEC=${WAIT_SEC:-40}" "KEEP_STATE=${KEEP_STATE:-}" "CAPTURE=${CAPTURE:-}" \
        "$0" "$@"
fi

for tool in "$BIN" "$BIRD" "$BIRDC"; do
    if [[ ! -x "$tool" ]]; then
        echo "missing executable: $tool (install bird2 with: sudo apt-get install bird2)" >&2
        exit 2
    fi
done

mkdir -p "$STATE_BASE/hadc" "$STATE_BASE/bird"

log "setup namespaces and veth fabric"
ip netns add "$NS_HADC"
ip netns add "$NS_BIRD"
ip link add "$VH" type veth peer name "$VB"
ip link set "$VH" netns "$NS_HADC"
ip link set "$VB" netns "$NS_BIRD"
for ns in "$NS_HADC" "$NS_BIRD"; do
    ip netns exec "$ns" ip link set lo up
done
ip netns exec "$NS_HADC" ip link add "$VIP_IF" type dummy
ip netns exec "$NS_HADC" ip link add dhcp1 type dummy
ip netns exec "$NS_HADC" ip addr add "$VIP_CIDR" dev "$VIP_IF"
ip netns exec "$NS_HADC" ip link set "$VIP_IF" up
ip netns exec "$NS_HADC" ip link set dhcp1 up
ip netns exec "$NS_HADC" ip addr add "$FAB_CIDR_H" dev "$VH"
ip netns exec "$NS_BIRD" ip addr add "$FAB_CIDR_B" dev "$VB"
ip netns exec "$NS_HADC" ip link set "$VH" up multicast on
ip netns exec "$NS_BIRD" ip link set "$VB" up multicast on

log "write configs"
cat >"$STATE_BASE/hadc/ha-dhcpc.conf" <<EOF
designated_master: node1
master_mac: "02:00:00:00:00:01"
members:
  - { id: node1, sync_address: $HADC_IP }
  - { id: node2, sync_address: $BIRD_IP }
interface: dhcp1
cluster:
  port: 4227
  heartbeat_ms: 1000
  election_deadline_ms: 3000
  quorum: none
  cluster_timeout_ms: 0
  addresses:
    $VIP_IF: [$VIP_CIDR]
default_role: master
dhcp:
  retention: "off"
  rediscover_in_retention: false
apply:
  routes: true
  announce_gratuitous: false
  disable_ipv6: true
routing:
  enabled: true
  advertise:
    public_ip32: false
    vip_subnets: true
    default_route: false
  accept:
    default_route: false
ospf:
  interfaces:
    - $VH
  hello_interval_s: 1
  dead_interval_s: 3
ctl_socket: $STATE_BASE/hadc/ctl.sock
lease_file: none
loglevel: debug
EOF
cat >"$STATE_BASE/hadc/ha-dhcpc-local.conf" <<EOF
self: node1
EOF

cat >"$STATE_BASE/bird/bird.conf" <<EOF
router id $BIRD_IP;

protocol device {}

protocol kernel {
  ipv4 { export all; };
  persist off;
}

protocol ospf v2 birdospf {
  ipv4 { import all; export all; };
  area 0 {
    stubnet $BIRD_STUB_NET { cost 1; };
    interface "$VB" {
      type ptp;
      ptp netmask on;
      cost 1;
      hello 1;
      dead 3;
    };
  };
}
EOF

if [[ -n "${CAPTURE:-}" ]] && command -v tcpdump >/dev/null; then
    ip netns exec "$NS_HADC" tcpdump -i "$VH" -w "$STATE_BASE/hadc.pcap" proto 89 &
    PIDS+=("$!")
    ip netns exec "$NS_BIRD" tcpdump -i "$VB" -w "$STATE_BASE/bird.pcap" proto 89 &
    PIDS+=("$!")
    sleep 1
fi

log "start BIRD and ha-dhcpc"
ip netns exec "$NS_BIRD" "$BIRD" -c "$STATE_BASE/bird/bird.conf" \
    -s "$STATE_BASE/bird/bird.sock" -d >"$STATE_BASE/bird.log" 2>&1 &
PIDS+=("$!")
ip netns exec "$NS_HADC" "$BIN" \
    --conf "$STATE_BASE/hadc/ha-dhcpc.conf" \
    --local-conf "$STATE_BASE/hadc/ha-dhcpc-local.conf" \
    --persist "$STATE_BASE/hadc/state.json" \
    >"$STATE_BASE/hadc.log" 2>&1 &
PIDS+=("$!")

birdc() { ip netns exec "$NS_BIRD" "$BIRDC" -s "$STATE_BASE/bird/bird.sock" "$@" 2>&1 || true; }
ctl_json() {
    ip netns exec "$NS_HADC" "$BIN" \
        --conf "$STATE_BASE/hadc/ha-dhcpc.conf" \
        --local-conf "$STATE_BASE/hadc/ha-dhcpc-local.conf" ctl status 2>&1 || true
}

log "waiting ${WAIT_SEC}s for OSPF convergence"
sleep "$WAIT_SEC"

HADC_STATUS="$(ctl_json)"
BIRD_NBR="$(birdc show ospf neighbor)"
BIRD_ROUTES="$(birdc show route)"
HADC_ROUTES="$(ip netns exec "$NS_HADC" ip route 2>&1 || true)"

log "--- ha-dhcpc status ---"; printf '%s\n' "$HADC_STATUS"
log "--- bird neighbors ---"; printf '%s\n' "$BIRD_NBR"
log "--- bird routes ---"; printf '%s\n' "$BIRD_ROUTES"
log "--- ha-dhcpc kernel routes ---"; printf '%s\n' "$HADC_ROUTES"

if printf '%s' "$BIRD_NBR" | grep -Fq "$HADC_IP" &&
   printf '%s' "$BIRD_NBR" | grep -Eq 'Full/|Full$'; then
    pass "BIRD sees ha-dhcpc neighbor $HADC_IP in Full state"
else
    fail "BIRD did not reach Full adjacency with ha-dhcpc (neighbors: $BIRD_NBR)"
fi

# The daemon logs to syslog unless stderr is a tty, so read the neighbor state
# from ctl status JSON instead of the (empty) hadc.log.
HADC_NBR_STATE="$(printf '%s\n' "$HADC_STATUS" | sed -n '/^{/,$p' | \
    jq -r --arg ip "$BIRD_IP" '.routing.ospf.neighbor_list[]? | select(.ip == $ip) | .state' \
    2>/dev/null | tail -1)"
if [[ "$HADC_NBR_STATE" == "full" ]]; then
    pass "ha-dhcpc sees BIRD neighbor $BIRD_IP in Full state"
else
    fail "ha-dhcpc did not reach/stay in Full adjacency with BIRD (neighbor state: ${HADC_NBR_STATE:-none})"
fi

if printf '%s' "$HADC_ROUTES" | grep -Fq "$BIRD_STUB_NET"; then
    pass "ha-dhcpc learned+installed BIRD stub $BIRD_STUB_NET via $BIRD_IP"
else
    fail "ha-dhcpc missing route to BIRD stub $BIRD_STUB_NET"
fi

if printf '%s' "$BIRD_ROUTES" | grep -Fq "$VIP_NET"; then
    pass "BIRD learned ha-dhcpc VIP subnet $VIP_NET"
else
    fail "BIRD missing route to ha-dhcpc VIP subnet $VIP_NET"
fi

log "--- ha-dhcpc log tail ---"; tail -n 60 "$STATE_BASE/hadc.log" 2>&1 || true
log "--- bird log tail ---"; tail -n 40 "$STATE_BASE/bird.log" 2>&1 || true

log "result: $PASS passed, $FAIL failed"
log "state/logs (cleaned after run): $STATE_BASE"
[[ "$FAIL" -eq 0 ]]
