#!/bin/sh
# Reboot the current master in the OpenWrt ha-dhcpc cluster and validate that
# the role hands off to a new master and that established TCP connections on a
# given port keep working (conntrack flows survive on the new master).
#
# Usage: ./reboot-openwrt.sh <port> [--timeout N] [--recheck N] [--boot-timeout N] [--dry-run]
#   port          TCP port number to monitor/validate (e.g. 3724)
#   --timeout     seconds to wait for role convergence after the reboot (default 60)
#   --recheck     seconds to keep re-checking every baseline tuple once per second
#                 after convergence; a tuple leaving ESTABLISHED fails the run (default 10)
#   --boot-timeout seconds to wait for the rebooted node to come back (default 180)
#   --dry-run     show what would be done without rebooting anything
#
# Uses ssh root@<host> and `ha-dhcpc ctl status`. The new master is discovered
# from the cluster, not chosen by this script. Conntrack flows are matched by
# original or reply sport/dport (NAT-aware).
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/openwrt-cluster-lib.sh"

: "${CLUSTER_HOSTS:=studeerkamer woonkamer meterkast}"
ALL_HOSTS="$CLUSTER_HOSTS"
# br-lan.11 is the cluster/OSPF fabric (heartbeats, OSPF, conntrack sync); br-lan.5/.300 are the data paths.
CAP_IFACES="br-lan.5 br-lan.11 br-lan.300"
PORT=""
TIMEOUT=60
RECHECK=${RECHECK:-10}
BOOT_TIMEOUT=180
DRY_RUN=0

usage() {
	echo "usage: $0 <port> [--timeout N] [--recheck N] [--boot-timeout N] [--dry-run]" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--timeout) [ $# -ge 2 ] || usage; TIMEOUT=$2; shift 2 ;;
	--recheck) [ $# -ge 2 ] || usage; RECHECK=$2; shift 2 ;;
	--boot-timeout) [ $# -ge 2 ] || usage; BOOT_TIMEOUT=$2; shift 2 ;;
	--dry-run) DRY_RUN=1; shift ;;
	--help|-h) usage ;;
	-*) echo "unknown option: $1" >&2; usage ;;
	*)
		if [ -z "$PORT" ]; then PORT=$1; else echo "unexpected argument: $1" >&2; usage; fi
		shift ;;
	esac
done

[ -n "$PORT" ] || usage
case "$PORT" in *[!0-9]*|"") echo "port must be a number: $PORT" >&2; exit 2 ;; esac
case "$TIMEOUT" in *[!0-9]*|"") echo "--timeout must be a number" >&2; exit 2 ;; esac
case "$RECHECK" in *[!0-9]*|"") echo "--recheck must be a number" >&2; exit 2 ;; esac
case "$BOOT_TIMEOUT" in *[!0-9]*|"") echo "--boot-timeout must be a number" >&2; exit 2 ;; esac

json_str() { cluster_json_field "$1"; }
host_status() { cluster_host_status "$1"; }
role_of() { host_status "$1" | json_str role; }
master_of_view() { host_status "$1" | json_str master; }

# Match original/reply sport/dport so NATed forwarded flows are included.
ct_flows() {
	host=$1
	ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
		"conntrack -L -p tcp 2>/dev/null | grep -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' || true" \
		2>/dev/null | sed '/^$/d' | sort
}
ct_established() {
	host=$1
	min_life=${2:-0}
	ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
		"conntrack -L -p tcp 2>/dev/null | grep ESTABLISHED | grep -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' || true" \
		2>/dev/null | sed '/^$/d' | awk -v min="$min_life" '$3 >= min' | sort
}
ct_tuples() {
	sed -n 's/.*src=\([^ ]*\) dst=\([^ ]*\) sport=\([^ ]*\) dport=\([^ ]*\).*src=\([^ ]*\) dst=\([^ ]*\) sport=\([^ ]*\) dport=\([^ ]*\).*/orig \1:\3->\2:\4 reply \5:\7->\6:\8/p' | sort -u
}

# Auto-discover current master
echo "discovering master from hosts: $ALL_HOSTS"
CURRENT_MASTER=$(cluster_find_master "$ALL_HOSTS" 2>/dev/null || true)
if [ -z "$CURRENT_MASTER" ]; then
	echo "error: could not auto-discover a single master (check cluster status/reachability)" >&2
	exit 1
fi

echo "cluster: current master=$CURRENT_MASTER port=$PORT timeout=${TIMEOUT}s recheck=${RECHECK}s boot-timeout=${BOOT_TIMEOUT}s"
for h in $ALL_HOSTS; do
	echo "  $h: role=$(role_of "$h" 2>/dev/null || echo '?') master=$(master_of_view "$h" 2>/dev/null || echo '?')"
done

if [ "$DRY_RUN" -eq 1 ]; then
	echo "dry-run: would reboot $CURRENT_MASTER, wait for it to return, and verify"
	echo "  convergence to a different master plus survival of all port-$PORT baseline flows"
	echo "dry-run complete; rerun without --dry-run"
	exit 0
fi

CAP_HOSTS="$ALL_HOSTS"
tmpdir=${TMPDIR:-/tmp}/reboot-openwrt.$$.$PORT
ts=$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)
CAP_DIR="$PWD/reboot-captures/${ts}-port${PORT}-${CURRENT_MASTER}"
mkdir -p "$tmpdir" "$CAP_DIR/analysis"
cleanup() { rm -rf "$tmpdir"; }
on_signal() {
	echo "interrupted; cleaning up remote monitors and temporary files" >&2
	for h in $CAP_HOSTS $ALL_HOSTS; do
		ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
			"killall tcpdump 2>/dev/null || true; killall conntrack 2>/dev/null || true; rm -f /tmp/ha-reboot-${ts}-${PORT}-${h}-*" \
			>/dev/null 2>&1 || true
	done
	cleanup
	exit 130
}
trap cleanup EXIT
trap on_signal INT TERM

FETCH_OK=1

fetch_remote_file() {
	_rh=$1 _rf=$2 _lf=$3 _label=$4 _optional=${5:-0}
	_err="$tmpdir/scp.err.$$"
	if scp -o BatchMode=yes -o ConnectTimeout=5 "root@${_rh}:${_rf}" "$_lf" </dev/null >"$_err" 2>&1; then
		echo "  saved: $_lf"
		return 0
	fi
	echo "  warning: could not fetch ${_label}: $(tr '\n' ' ' <"$_err" 2>/dev/null)" >&2
	if [ "$_optional" -ne 1 ]; then
		FETCH_OK=0
	fi
	return 1
}

capture_start() {
	echo "== tcpdump captures =="
	echo "capture dir: $CAP_DIR (snaplen ${CAP_SNAPLEN:-100}B, ${CAP_SIZE_MB:-100}MB/file)"
	for h in $CAP_HOSTS; do
		for iface in $CAP_IFACES; do
			rfile="/tmp/ha-reboot-${ts}-${PORT}-${h}-${iface}.pcap"
			pfile="/tmp/ha-reboot-${ts}-${PORT}-${h}-${iface}.pid"
			logfile="/tmp/ha-reboot-${ts}-${PORT}-${h}-${iface}.log"
			printf '%s\n' "$h $iface $rfile $pfile $logfile" >>"$tmpdir/captures.list"
			if ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
				"rm -f '$rfile' '$pfile' '$logfile'; tcpdump -i '$iface' -nn -s ${CAP_SNAPLEN:-100} -C ${CAP_SIZE_MB:-100} -W 1 -U -w '$rfile' >'$logfile' 2>&1 & echo \$! >'$pfile'" \
				>"$tmpdir/start.err" 2>&1; then
				echo "  started: $h $iface"
			else
				echo "  warning: failed to start tcpdump on $h $iface: $(tr '\n' ' ' <"$tmpdir/start.err" 2>/dev/null)" >&2
				FETCH_OK=0
			fi
		done
	done
	sleep 1
}

capture_stop() {
	echo "== stopping tcpdump captures =="
	if [ -f "$tmpdir/captures.list" ]; then
		while IFS=' ' read -r h iface rfile pfile logfile; do
			[ -n "$h" ] || continue
			ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
				"if [ -f '$pfile' ]; then kill \"\$(cat '$pfile')\" 2>/dev/null || true; sleep 1; kill -9 \"\$(cat '$pfile')\" 2>/dev/null || true; fi" \
				</dev/null >/dev/null 2>&1 || true
			ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$h" "ls ${rfile}* 2>/dev/null" </dev/null >"$tmpdir/rfiles" 2>/dev/null || true
			if [ ! -s "$tmpdir/rfiles" ]; then
				# The rebooted node loses its capture process and often its file.
				case "$h" in
				"$CURRENT_MASTER") echo "  note: no pcap from rebooted node $h $iface (expected)" ;;
				*) echo "  warning: no pcap files on $h $iface" >&2; FETCH_OK=0 ;;
				esac
			else
				while IFS= read -r rf; do
					[ -n "$rf" ] || continue
					base=$(basename "$rf")
					fetch_remote_file "$h" "$rf" "$CAP_DIR/$base" "$h:$rf" || true
				done <"$tmpdir/rfiles"
			fi
			fetch_remote_file "$h" "$logfile" "$CAP_DIR/${h}-${iface}.tcpdump.log" "$h:$logfile" 1 || true
		done <"$tmpdir/captures.list"
	fi
	for h in $CAP_HOSTS $ALL_HOSTS; do
		ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" "killall tcpdump 2>/dev/null || true; killall conntrack 2>/dev/null || true" >/dev/null 2>&1 || true
	done
}

ct_dump_remote() {
	host=$1 label=$2
	rbase="/tmp/ha-reboot-${ts}-${PORT}-${host}-${label}"
	ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$host" "
		conntrack -L -p tcp -o extended 2>/dev/null | grep -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' >'${rbase}.extended' || true
		conntrack -L -p tcp -o save 2>/dev/null | grep -E '(^|[[:space:]])(sport[[:space:]]+${PORT}|dport[[:space:]]+${PORT})([[:space:]]|$)' >'${rbase}.save' || true
		conntrack -L -p tcp 2>/dev/null | grep -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' >'${rbase}.plain' || true
		ip route show default >'${rbase}.ip_default' 2>&1 || true
		ha-dhcpc ctl status 2>'${rbase}.status.err' >'${rbase}.status.json' || true
	" >"$tmpdir/ctdump.err" 2>&1 || { echo "  warning: ct dump ($label) failed on $host: $(tr '\n' ' ' <"$tmpdir/ctdump.err" 2>/dev/null)" >&2; FETCH_OK=0; }
	printf '%s\n' "$host $label $rbase" >>"$tmpdir/analysis.files"
}

analysis_start() {
	echo "== analysis capture =="
	for h in $ALL_HOSTS; do
		ct_dump_remote "$h" pre
	done
	# Monitors run on every node. The rebooted node's monitors die with it; that
	# is expected and its artifacts are fetched as optional.
	for h in $ALL_HOSTS; do
		emon="/tmp/ha-reboot-${ts}-${PORT}-${h}-events.log"
		epid="/tmp/ha-reboot-${ts}-${PORT}-${h}-events.pid"
		smon="/tmp/ha-reboot-${ts}-${PORT}-${h}-samples.log"
		spid="/tmp/ha-reboot-${ts}-${PORT}-${h}-samples.pid"
		printf '%s\n' "$h bg $emon $epid" >>"$tmpdir/analysis.files"
		printf '%s\n' "$h bg $smon $spid" >>"$tmpdir/analysis.files"
		if ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" "
			rm -f '$emon' '$epid' '$smon' '$spid'
			(conntrack -E -o extended -p tcp 2>/dev/null | grep --line-buffered -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' >'$emon') & echo \$! >'$epid'
			(i=0; while [ \$i -lt 120 ]; do echo \"--- sample \$i \$(date +%s 2>/dev/null || echo now) ---\"; conntrack -L -p tcp -o save 2>/dev/null | grep -E '(^|[[:space:]])(sport[[:space:]]+${PORT}|dport[[:space:]]+${PORT})([[:space:]]|$)' || conntrack -L -p tcp -o extended 2>/dev/null | grep -E '(^|[[:space:]])(sport=${PORT}|dport=${PORT})([[:space:]]|$)' || true; i=\$((i+1)); sleep 1; done >'$smon') & echo \$! >'$spid'
		" >"$tmpdir/amon.err" 2>&1; then
			echo "  started: $h conntrack events+samples"
		else
			echo "  warning: failed to start analysis monitors on $h: $(tr '\n' ' ' <"$tmpdir/amon.err" 2>/dev/null)" >&2
			FETCH_OK=0
		fi
	done
}

analysis_stop_fetch() {
	echo "== collecting analysis =="
	for h in $ALL_HOSTS; do
		ct_dump_remote "$h" post
		ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
			"logread 2>/dev/null | grep ha-dhcpc | tail -n 300 >/tmp/ha-reboot-${ts}-${PORT}-${h}-logread.log || true" \
			>"$tmpdir/logdump.err" 2>&1 || true
		printf '%s\n' "$h log /tmp/ha-reboot-${ts}-${PORT}-${h}-logread.log" >>"$tmpdir/analysis.files"
	done
	for h in $ALL_HOSTS; do
		for kind in events samples; do
			pfile="/tmp/ha-reboot-${ts}-${PORT}-${h}-${kind}.pid"
			ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
				"if [ -f '$pfile' ]; then kill \"\$(cat '$pfile')\" 2>/dev/null || true; sleep 1; kill -9 \"\$(cat '$pfile')\" 2>/dev/null || true; fi" \
				</dev/null >/dev/null 2>&1 || true
		done
	done
	if [ -f "$tmpdir/analysis.files" ]; then
		while IFS=' ' read -r h kind a _unused; do
			[ -n "$h" ] || continue
			optional=0
			[ "$h" = "$CURRENT_MASTER" ] && optional=1
			case "$kind" in
			pre|post)
				for ext in extended save plain ip_default status.json status.err; do
					[ "$ext" = status.err ] && opt=1 || opt=$optional
					fetch_remote_file "$h" "${a}.${ext}" "$CAP_DIR/analysis/${h}-${kind}.${ext}" "$h:${a}.${ext}" "$opt" || true
				done
				;;
			bg)
				base=$(basename "$a")
				fetch_remote_file "$h" "$a" "$CAP_DIR/analysis/$base" "$h:$a" "$optional" || true
				;;
			log)
				base=$(basename "$a")
				fetch_remote_file "$h" "$a" "$CAP_DIR/analysis/${h}-${base}" "$h:$a" "$optional" || true
				;;
			esac
		done <"$tmpdir/analysis.files"
	fi
	for h in $CAP_HOSTS $ALL_HOSTS; do
		ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$h" "killall tcpdump 2>/dev/null || true; killall conntrack 2>/dev/null || true" >/dev/null 2>&1 || true
	done
	if [ "$FETCH_OK" -eq 1 ]; then
		for h in $ALL_HOSTS; do
			ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$h" \
				"rm -f /tmp/ha-reboot-${ts}-${PORT}-${h}-*" </dev/null >/dev/null 2>&1 || true
		done
		echo "  saved: $CAP_DIR (remote artifacts cleaned)"
	else
		echo "  remote /tmp/ha-reboot-${ts}-${PORT}-* preserved for diagnosis" >&2
	fi
}

capture_start
analysis_start

echo "== pre-reboot =="
for h in $ALL_HOSTS; do
	ct_established "$h" 90 >"$tmpdir/pre.$h.raw"
	ct_flows "$h" >"$tmpdir/pre.all.$h.raw"
	ct_tuples <"$tmpdir/pre.$h.raw" >"$tmpdir/pre.$h.tuples"
	est=$(wc -l <"$tmpdir/pre.$h.tuples" | tr -d ' ')
	all=$(wc -l <"$tmpdir/pre.all.$h.raw" | tr -d ' ')
	echo "  $h: established=$est total_tcp_port=$all"
done

BASELINE_TUPLES="$tmpdir/baseline.tuples"
# Only the current master owns the served (NAT'd) flows. Slaves can hold local
# no-NAT variants of the same tuples from steered/mirrored packets; those are
# not connections to preserve.
if [ -s "$tmpdir/pre.$CURRENT_MASTER.tuples" ]; then
	cp "$tmpdir/pre.$CURRENT_MASTER.tuples" "$BASELINE_TUPLES"
else
	: >"$BASELINE_TUPLES"
fi
sort -u -o "$BASELINE_TUPLES" "$BASELINE_TUPLES"
BASELINE_COUNT=$(wc -l <"$BASELINE_TUPLES" | tr -d ' ')
echo "baseline: $BASELINE_COUNT established conntrack tuple(s) for port $PORT on $CURRENT_MASTER"
if [ "$BASELINE_COUNT" -eq 0 ]; then
	echo "note: no established port-$PORT flows found; validating role handoff only"
fi

echo "== reboot $CURRENT_MASTER =="
BOOT_ID_BEFORE=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$CURRENT_MASTER" \
	'cat /proc/sys/kernel/random/boot_id 2>/dev/null' 2>/dev/null || true)
if [ -z "$BOOT_ID_BEFORE" ]; then
	echo "error: cannot read boot id on $CURRENT_MASTER; unable to verify a real reboot" >&2
	capture_stop
	analysis_stop_fetch
	exit 1
fi
# `reboot` closes the ssh session; ignore the resulting ssh error.
timeout 15 ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$CURRENT_MASTER" "reboot" >/dev/null 2>&1 || true
echo "reboot command sent"

# Confirm the node actually went away before waiting for it to return. Without
# this, the still-running old daemon answers ctl status and is mistaken for a
# successful reboot.
echo "waiting for $CURRENT_MASTER to go down..."
down=0
strikes=0
down_deadline=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -le "$down_deadline" ]; do
	# Two consecutive failures: a single ssh hiccup must not be mistaken for
	# a reboot (the boot-id check below is the authoritative confirmation).
	if ssh -o BatchMode=yes -o ConnectTimeout=3 "root@$CURRENT_MASTER" true >/dev/null 2>&1; then
		strikes=0
	else
		strikes=$((strikes + 1))
		if [ "$strikes" -ge 2 ]; then
			down=1
			echo "$CURRENT_MASTER is down"
			break
		fi
	fi
	sleep 1
done
if [ "$down" -ne 1 ]; then
	echo "error: $CURRENT_MASTER stayed reachable after the reboot command" >&2
	capture_stop
	analysis_stop_fetch
	exit 1
fi

echo "waiting for $CURRENT_MASTER to come back (up to ${BOOT_TIMEOUT}s)..."
deadline=$(( $(date +%s) + BOOT_TIMEOUT ))
back=0
while [ "$(date +%s)" -le "$deadline" ]; do
	if ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$CURRENT_MASTER" \
		'ha-dhcpc ctl status >/dev/null 2>&1' >/dev/null 2>&1; then
		back=1
		echo "$CURRENT_MASTER is back (ha-dhcpc responding)"
		break
	fi
	sleep 2
done
if [ "$back" -ne 1 ]; then
	echo "error: $CURRENT_MASTER did not come back within ${BOOT_TIMEOUT}s" >&2
	capture_stop
	analysis_stop_fetch
	exit 1
fi
BOOT_ID_AFTER=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$CURRENT_MASTER" \
	'cat /proc/sys/kernel/random/boot_id 2>/dev/null' 2>/dev/null || true)
if [ -z "$BOOT_ID_AFTER" ] || [ "$BOOT_ID_BEFORE" = "$BOOT_ID_AFTER" ]; then
	echo "error: $CURRENT_MASTER boot id missing or unchanged; it did not actually reboot" >&2
	capture_stop
	analysis_stop_fetch
	exit 1
fi

echo "waiting for role handoff to a new master (up to ${TIMEOUT}s)..."
deadline=$(( $(date +%s) + TIMEOUT ))
NEW_MASTER=""
converged=0
while [ "$(date +%s)" -le "$deadline" ]; do
	m=$(cluster_find_master "$ALL_HOSTS" 2>/dev/null || true)
	if [ -n "$m" ] && [ "$m" != "$CURRENT_MASTER" ]; then
		r_old=$(role_of "$CURRENT_MASTER" 2>/dev/null || true)
		if [ "$r_old" = "slave" ]; then
			consistent=1
			for h in $ALL_HOSTS; do
				[ "$(master_of_view "$h" 2>/dev/null || true)" = "$m" ] || consistent=0
			done
			if [ "$consistent" -eq 1 ]; then
				NEW_MASTER=$m
				converged=1
				break
			fi
		fi
	fi
	sleep 1
done

if [ "$converged" -ne 1 ]; then
	echo "error: no clean handoff to a new master within ${TIMEOUT}s" >&2
	for h in $ALL_HOSTS; do
		echo "  $h: role=$(role_of "$h" 2>/dev/null || echo '?') master=$(master_of_view "$h" 2>/dev/null || echo '?')" >&2
	done
	capture_stop
	analysis_stop_fetch
	exit 1
fi
echo "converged: new master=$NEW_MASTER, rebooted $CURRENT_MASTER is slave"

sleep 15

echo "== post-reboot =="
for h in $ALL_HOSTS; do
	ct_established "$h" >"$tmpdir/post.$h.raw"
	ct_flows "$h" >"$tmpdir/post.all.$h.raw"
	ct_tuples <"$tmpdir/post.$h.raw" >"$tmpdir/post.$h.tuples"
	est=$(wc -l <"$tmpdir/post.$h.tuples" | tr -d ' ')
	all=$(wc -l <"$tmpdir/post.all.$h.raw" | tr -d ' ')
	echo "  $h: established=$est total_tcp_port=$all"
done

RECHECK_DROPS="$tmpdir/recheck.dropped"
: >"$RECHECK_DROPS"
if [ "$BASELINE_COUNT" -gt 0 ] && [ "$RECHECK" -gt 0 ]; then
	echo "== recheck window (${RECHECK} checks, ~1/s) =="
	i=0
	while [ "$i" -lt "$RECHECK" ]; do
		i=$((i+1))
		wnow=$(date '+%H:%M:%S' 2>/dev/null || echo now)
		# The new master owns the served (NAT'd) flows after the handoff. A
		# lingering replica on a slave is not a preserved connection.
		all_tuples="$tmpdir/recheck.$i.tuples"
		ct_established "$NEW_MASTER" | sed '/^$/d' | ct_tuples >"$all_tuples"
		sort -u -o "$all_tuples" "$all_tuples"
		while IFS= read -r t; do
			[ -n "$t" ] || continue
			if ! grep -Fqx "$t" "$all_tuples"; then
				printf '%s\tcheck=%s at=%s\n' "$t" "$i" "$wnow" >>"$RECHECK_DROPS"
			fi
		done <"$BASELINE_TUPLES"
		[ "$i" -lt "$RECHECK" ] && sleep 1
	done
fi

capture_stop
analysis_stop_fetch

# Close/delete events for baseline tuples count as disconnects. Skip the
# rebooted node: its conntrack table is destroyed by the reboot itself, and
# its event log was lost with the old kernel.
EVENT_HITS="$tmpdir/event.disconnects"
: >"$EVENT_HITS"
if [ "$BASELINE_COUNT" -gt 0 ]; then
	while IFS=' ' read -r _tag1 opair _tag2 rpair; do
		[ -n "$opair" ] || continue
		# Match the whole tuple (addresses and ports), not just the port pair:
		# an unrelated connection reusing the same ports must not fail the run.
		o_src=${opair%%:*}
		o_rest=${opair#*:}; o_sp=${o_rest%%->*}
		o_after=${opair#*->}; o_dst=${o_after%%:*}; o_dp=${o_after#*:}
		r_src=${rpair%%:*}
		r_rest=${rpair#*:}; r_sp=${r_rest%%->*}
		r_after=${rpair#*->}; r_dst=${r_after%%:*}; r_dp=${r_after#*:}
		o_src_re=$(printf '%s' "$o_src" | sed 's/\./\\./g')
		o_dst_re=$(printf '%s' "$o_dst" | sed 's/\./\\./g')
		r_src_re=$(printf '%s' "$r_src" | sed 's/\./\\./g')
		r_dst_re=$(printf '%s' "$r_dst" | sed 's/\./\\./g')
		pat="src=${o_src_re}[[:space:]]+dst=${o_dst_re}[[:space:]]+sport=${o_sp}[[:space:]]+dport=${o_dp}|src=${r_src_re}[[:space:]]+dst=${r_dst_re}[[:space:]]+sport=${r_sp}[[:space:]]+dport=${r_dp}"
		for ef in "$CAP_DIR"/analysis/*-events.log; do
			[ -f "$ef" ] || continue
			case "$(basename "$ef")" in
			*"-${CURRENT_MASTER}-events.log") continue ;;
			esac
			line=$(grep -E "$pat" "$ef" 2>/dev/null | grep -E 'CLOSE_WAIT|LAST_ACK|TIME_WAIT|CLOSE|FIN_WAIT|DELETE|DESTROY|REPLACED' |
				grep -v '\[DESTROY\].*progname=ha-dhcpc' |
				awk '!/packets=0 bytes=0/ || /packets=[1-9]/' | head -n 1 || true)
			[ -n "$line" ] || continue
			printf '%s\t%s\t%s\n' "$opair $rpair" "$(basename "$ef")" "$line" >>"$EVENT_HITS"
		done
	done <"$BASELINE_TUPLES"
fi

echo "captures: $CAP_DIR"
DIAGNOSTICS_OK=$FETCH_OK
if [ "$DIAGNOSTICS_OK" -ne 1 ]; then
	echo "warning: some captures/analysis artifacts could not be fetched (see warnings above)" >&2
fi

ok=1
# Missing diagnostics are not a benign warning: a missing new-master status or
# event log would silently weaken the checks below. The rebooted node's own
# artifacts are optional and do not clear FETCH_OK.
[ "$DIAGNOSTICS_OK" -eq 1 ] || ok=0
if [ -f "$CAP_DIR/analysis/${NEW_MASTER}-post.status.json" ]; then
	origin_state=$(python3 -c 'import json,sys
try:
 v=json.load(sys.stdin).get("conntrack_sync",{}).get("originating","")
 print("true" if v is True else ("false" if v is False else str(v).lower()))
except Exception:
 print("")' <"$CAP_DIR/analysis/${NEW_MASTER}-post.status.json" 2>/dev/null || true)
	echo "post status ($NEW_MASTER): conntrack_sync originating=${origin_state:-unknown}"
	case "$origin_state" in
	false) echo "error: new master $NEW_MASTER reports originating=false" >&2; ok=0 ;;
	esac
fi

if [ "$BASELINE_COUNT" -gt 0 ]; then
	still_missing="$tmpdir/still_missing.tuples"; : >"$still_missing"
	# Require the flows on the new master, not just anywhere in the cluster:
	# a slave-only survivor would be a false pass.
	comm -23 "$BASELINE_TUPLES" "$tmpdir/post.$NEW_MASTER.tuples" >"$still_missing" || true
	miss_count=$(wc -l <"$still_missing" | tr -d ' ')
	if [ "$miss_count" -eq 0 ]; then
		echo "validation: all $BASELINE_COUNT baseline established port-$PORT tuple(s) still present after reboot"
	else
		echo "validation: FAIL - $miss_count baseline tuple(s) missing after reboot:" >&2
		sed 's/^/  missing: /' "$still_missing" >&2
		ok=0
	fi
else
	echo "validation: no baseline port-$PORT flows to compare; role handoff convergence succeeded"
fi

NEW_MASTER_TUPLES=$(wc -l <"$tmpdir/post.$NEW_MASTER.tuples" | tr -d ' ')
echo "new master $NEW_MASTER has $NEW_MASTER_TUPLES established port-$PORT tuple(s)"

if [ -s "$RECHECK_DROPS" ]; then
	echo "validation: FAIL - baseline tuple(s) left established state during the ${RECHECK}s recheck window:" >&2
	sed 's/^/  dropped: /' "$RECHECK_DROPS" >&2
	ok=0
fi
if [ -s "$EVENT_HITS" ]; then
	echo "validation: FAIL - close/delete conntrack event(s) seen for baseline tuple(s):" >&2
	sed 's/^/  event: /' "$EVENT_HITS" >&2
	ok=0
fi

if [ "$ok" -eq 1 ]; then
	echo "RESULT: PASS (reboot $CURRENT_MASTER -> new master $NEW_MASTER, port $PORT)"
else
	echo "RESULT: FAIL (reboot $CURRENT_MASTER -> new master $NEW_MASTER, port $PORT)" >&2
fi
[ "$ok" -eq 1 ]
