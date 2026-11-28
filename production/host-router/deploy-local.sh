#!/bin/sh
# Deploy ha-dhcpc to this host (the router): native build + tests, install
# binary, production config and systemd unit when they differ from what is
# installed, then restart the service. Deploys by default; pass --dry-run to
# preview actions without applying changes.
#
# Rollback: install the previous binary/config and restart, or
# systemctl stop ha-dhcpc.service && systemctl start dhclient-internet
set -eu

CONF_DIR=/etc/ha-dhcpc
UNIT=ha-dhcpc.service
SRC_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$SRC_DIR/../.." && pwd)
APPLY=1

[ "${1:-}" = "--dry-run" ] && APPLY=0

run() {
	if [ "$APPLY" = 1 ]; then sh -c "$1"; else echo "DRY-RUN: $1"; fi
}

for f in ha-dhcpc.conf "$UNIT"; do
	[ -f "$SRC_DIR/$f" ] || { echo "missing $SRC_DIR/$f" >&2; exit 1; }
done

# Build as the invoking user so tree artifacts stay user-owned (the OpenWrt
# SDK build copies this tree and cannot read root-only files).
make -C "$REPO_DIR" -s
make -C "$REPO_DIR" -s test

if [ "$(id -u)" -ne 0 ]; then
	exec sudo -- "$0" "$@"
fi

changed=0
if [ ! -f "$CONF_DIR/ha-dhcpc.conf" ] || ! cmp -s "$SRC_DIR/ha-dhcpc.conf" "$CONF_DIR/ha-dhcpc.conf"; then
	changed=1
	run "install -m 640 $SRC_DIR/ha-dhcpc.conf $CONF_DIR/ha-dhcpc.conf"
fi
# the local overlay is optional now (self defaults to the hostname and
# priority comes from the members list); this node has nothing per-node to say.
if [ -f "$CONF_DIR/ha-dhcpc-local.conf" ]; then
	changed=1
	run "rm -f $CONF_DIR/ha-dhcpc-local.conf"
fi
# old three-file layout (plan §6): the daemon no longer reads these, so they
# are removed to keep one source of truth on the node.
retired=0
for f in ha-dhcpc.yaml master.conf slave.conf; do
	[ -f "$CONF_DIR/$f" ] || continue
	retired=1
	run "rm -f $CONF_DIR/$f"
done
[ "$retired" = 1 ] && changed=1
# state file: the default moved next to the config (plan §3/§6); move a legacy
# one over when the node has not written its new one yet.
if [ ! -f "$CONF_DIR/state.json" ] && [ -f /var/lib/ha-dhcpc/state.json ]; then
	changed=1
	run "mv /var/lib/ha-dhcpc/state.json $CONF_DIR/state.json"
fi
if ! cmp -s "$SRC_DIR/$UNIT" "/etc/systemd/system/$UNIT"; then
	changed=1
	run "install -m 644 $SRC_DIR/$UNIT /etc/systemd/system/$UNIT"
	run "systemctl daemon-reload"
fi
if ! cmp -s "$REPO_DIR/ha-dhcpc" /usr/local/bin/ha-dhcpc; then
	changed=1
	run "install -m 755 $REPO_DIR/ha-dhcpc /usr/local/bin/ha-dhcpc"
fi

if [ "$changed" = 0 ]; then
	echo "up to date; nothing to deploy"
	exit 0
fi

run "systemctl restart $UNIT"

if [ "$APPLY" = 1 ]; then
	sleep 5
	if /usr/local/bin/ha-dhcpc ctl status; then
		echo "deploy complete"
	else
		echo "ha-dhcpc did not answer; last journal lines:" >&2
		journalctl -u "$UNIT" -n 20 --no-pager >&2 || true
		exit 1
	fi
else
	echo "dry-run complete; rerun without --dry-run"
fi
