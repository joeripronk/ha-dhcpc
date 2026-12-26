#!/bin/sh
# Build ha-dhcpc for OpenWrt 25.12.x and snapshot, publish both packages into
# the owc package repository (../openwrt-controller/config/repo, mirrored to
# the served copy at /opt/owc/config/repo), then upgrade the cluster from it.
#
# Usage: ./deploy-openwrt.sh [options]
#   --dry-run              print the plan; build/publish/install nothing
#   --no-build             publish the newest existing SDK packages
#   --no-nodes             only publish to the repository; do not touch nodes
#   --release-apk PATH     use this 25.12.x package (implies no release build)
#   --snapshot-apk PATH    use this snapshot package (implies no snapshot build)
#   --release-sdk DIR      override the 25.12.x SDK
#   --snapshot-sdk DIR     override the snapshot SDK
#
# Environment overrides: OWC_DIR (../openwrt-controller), OWC_REPO_URL
# (https://owc.joeri.nu/repo), OWC_REPO_LIVE (/opt/owc/config/repo),
# OWC_REPO_SRC, OWC_REPO_KEY, OWC_REPO_PUB and CLUSTER_HOSTS.
set -eu

HOSTS=${CLUSTER_HOSTS:-"studeerkamer woonkamer meterkast meterkast2"}   # cluster nodes; deploy order is derived from the detected master
DRY_RUN=0
BUILD=1
NODES=1
RELEASE_APK=
SNAPSHOT_APK=
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/openwrt-cluster-lib.sh"

OWC_DIR=${OWC_DIR:-$SCRIPT_DIR/../openwrt-controller}
# shellcheck source=../openwrt-controller/deploy/package-lib.sh
. "$OWC_DIR/deploy/package-lib.sh"

SDK_RELEASE=${RELEASE_SDK:-$OWC_SDK_RELEASE}
SDK_SNAPSHOT=${SNAPSHOT_SDK:-$OWC_SDK_SNAPSHOT}

OWC_REPO_PUB=${OWC_REPO_PUB:-$OWC_DIR/keys/repo.pub}
OWC_REPO_URL=${OWC_REPO_URL:-https://owc.joeri.nu/repo}

while [ $# -gt 0 ]; do
	case "$1" in
	--dry-run) DRY_RUN=1 ;;
	--no-build) BUILD=0 ;;
	--no-nodes) NODES=0 ;;
	--release-apk)
		[ $# -gt 1 ] || { echo "--release-apk needs a file" >&2; exit 1; }
		RELEASE_APK=$2
		shift
		;;
	--snapshot-apk)
		[ $# -gt 1 ] || { echo "--snapshot-apk needs a file" >&2; exit 1; }
		SNAPSHOT_APK=$2
		shift
		;;
	--release-sdk)
		[ $# -gt 1 ] || { echo "--release-sdk needs a directory" >&2; exit 1; }
		SDK_RELEASE=$2
		shift
		;;
	--snapshot-sdk)
		[ $# -gt 1 ] || { echo "--snapshot-sdk needs a directory" >&2; exit 1; }
		SDK_SNAPSHOT=$2
		shift
		;;
	-*)
		echo "unknown option: $1" >&2
		exit 1
		;;
	*)
		echo "unexpected argument: $1" >&2
		exit 1
		;;
	esac
	shift
done

# A dry run must not build (documented as no build/install/restart side
# effects); it exits before the build/publish section below.

# The repository signing key decides whether nodes need --allow-untrusted.
SIGN_KEY=
[ -f "$OWC_REPO_KEY" ] && SIGN_KEY=$OWC_REPO_KEY
if [ -n "$SIGN_KEY" ] && [ -f "$OWC_REPO_PUB" ]; then
	TRUST_OPT=
else
	TRUST_OPT=--allow-untrusted
fi

newest_apk() {
	sdk=$1
	[ -d "$sdk/bin/packages" ] || return 0
	find "$sdk/bin/packages" -type f -name 'ha-dhcpc*.apk' \
		-printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2-
}

# An interrupted or concurrent build can produce an apk whose daemon payload is
# empty; publishing that would break every device that later updates from the
# repository. Extract with the SDK's host apk and require a real binary.
verify_apk() {
	tree=$1
	apkfile=$2
	sdk=$3
	tool=$sdk/staging_dir/host/bin/apk
	if [ ! -x "$tool" ]; then
		echo "warning: $tree: no host apk in $sdk; cannot verify $(basename "$apkfile")" >&2
		return 0
	fi
	tmp=$(mktemp -d) || return 1
	"$tool" --allow-untrusted extract --destination "$tmp" --no-chown "$apkfile" >/dev/null 2>&1 || true
	size=$(stat -c %s "$tmp/usr/bin/ha-dhcpc" 2>/dev/null || echo 0)
	rm -rf "$tmp"
	if [ "${size:-0}" -lt 100000 ]; then
		echo "$tree: $(basename "$apkfile") has no usable ha-dhcpc binary ($size bytes); refusing to publish" >&2
		return 1
	fi
	echo "$tree: verified $(basename "$apkfile") (binary $size bytes)"
}

build_sdk() {
	sdk=$1
	[ -d "$sdk" ] || { echo "SDK not found: $sdk" >&2; return 1; }
	echo "building OpenWrt package with $sdk..."
	"$SCRIPT_DIR/build-openwrt.sh" "$sdk"
}

# Publish one package into a repository tree (release or the nested snapshot).
publish_apk() {
	tree=$1
	apk=$2
	if [ "$DRY_RUN" -eq 1 ]; then
		if [ "$tree" = snapshot ]; then
			echo "dry-run: would add $(basename "$apk") to $OWC_REPO_SRC/snapshot (prefix /snapshot)"
		else
			echo "dry-run: would add $(basename "$apk") to $OWC_REPO_SRC"
		fi
		return 0
	fi
	owc_publish "$tree" "$apk"
}

sync_live_repo() {
	[ "$OWC_REPO_SRC" = "$OWC_REPO_LIVE" ] && return 0
	if [ "$DRY_RUN" -eq 1 ]; then
		echo "dry-run: would rsync -a --delete $OWC_REPO_SRC/ $OWC_REPO_LIVE/"
		return 0
	fi
	owc_sync_repo
}

# apk feed URL for a node, chosen from its OpenWrt release (25.12.x or snapshot).
node_feed() {
	host=$1
	facts=$(ssh -o BatchMode=yes -o ConnectTimeout=5 -q "root@$host" 'arch=$(cat /etc/apk/arch 2>/dev/null); release=$(. /etc/openwrt_release 2>/dev/null; printf %s "$DISTRIB_RELEASE"); printf "%s %s\n" "$arch" "$release"' 2>/dev/null) || return 1
	[ -n "$facts" ] || return 1
	# shellcheck disable=SC2086
	set -- $facts
	arch=${1:-aarch64_cortex-a53}
	release=${2:-}
	case $release in
	*[Ss][Nn][Aa][Pp][Ss][Hh][Oo][Tt]*) tree=/snapshot ;;
	*) tree= ;;
	esac
	printf '%s\n' "$OWC_REPO_URL$tree/$arch/base/packages.adb"
}

# Point the node at the owc feed, trust its key and upgrade ha-dhcpc from it.
upgrade_node() {
	host=$1
	feed=$2
	if [ -f "$OWC_REPO_PUB" ]; then
		if ! ssh -o BatchMode=yes -o ConnectTimeout=5 -q "root@$host" 'test -f /etc/apk/keys/owc-repo.pub'; then
			# Some nodes ship without sftp-server, so scp fails there; pipe the key over ssh instead.
			ssh -o BatchMode=yes -o ConnectTimeout=5 -q "root@$host" 'mkdir -p /etc/apk/keys && cat > /etc/apk/keys/owc-repo.pub && chmod 0644 /etc/apk/keys/owc-repo.pub' < "$OWC_REPO_PUB" || return 1
		fi
	fi
	# apk v3 resolves an already-installed version to the installed record, so
	# `apk add -u --force-reinstall ha-dhcpc` reports "APK unavailable" and
	# skips a rebuild of the same PKG_VERSION. Fetch the repository artifact
	# and install that file instead. Unrelated feeds may be unreachable, so a
	# partial `apk update` must not abort the upgrade. The install does not
	# restart the running service, so restart right after.
	ssh -o BatchMode=yes -o ConnectTimeout=5 -q "root@$host" "mkdir -p /etc/apk/repositories.d && printf '%s\n' '$feed' > /etc/apk/repositories.d/owc.list && (apk update || true) && rm -f /tmp/ha-dhcpc-*.apk && apk fetch -o /tmp ha-dhcpc && apk add $TRUST_OPT --force-reinstall /tmp/ha-dhcpc-*.apk && rm -f /etc/ha-dhcpc/valgrind.enabled && /etc/init.d/ha-dhcpc restart"
}

MASTER=
ORDERED_HOSTS=$HOSTS
# Restart slaves first and the master last. Re-run right before the graceful
# window: the master can change during a multi-minute SDK build.
refresh_cluster_order() {
	MASTER=$(cluster_find_master "$HOSTS" || true)
	ORDERED_HOSTS=$HOSTS
	if [ -n "$MASTER" ]; then
		SLAVES=
		for h in $HOSTS; do
			[ "$h" = "$MASTER" ] && continue
			SLAVES="${SLAVES}${SLAVES:+ }$h"
		done
		ORDERED_HOSTS="${SLAVES}${SLAVES:+ }$MASTER"
	fi
}
[ "$NODES" -eq 1 ] && refresh_cluster_order

if [ "$DRY_RUN" -eq 1 ]; then
	if [ "$BUILD" -eq 1 ]; then
		echo "dry-run: would build with $SDK_RELEASE${SDK_SNAPSHOT:+ and $SDK_SNAPSHOT}"
	else
		echo "dry-run: would use the newest existing SDK packages"
	fi
	publish_apk release "${RELEASE_APK:-<newest 25.12.x apk>}"
	publish_apk snapshot "${SNAPSHOT_APK:-<newest snapshot apk>}"
	sync_live_repo
	if [ "$NODES" -eq 1 ] && [ -n "$MASTER" ]; then
		echo "dry-run: would enable graceful-restart on $MASTER, upgrade from the owc repo on: $ORDERED_HOSTS, then disable graceful-restart"
		for h in $ORDERED_HOSTS; do
			echo "dry-run: would run on $h: 'apk update; apk fetch ha-dhcpc && apk add $TRUST_OPT --force-reinstall /tmp/ha-dhcpc-*.apk && rm -f /etc/ha-dhcpc/valgrind.enabled && /etc/init.d/ha-dhcpc restart' (feed chosen from its OpenWrt release)"
		done
		exit 0
	fi
	[ "$NODES" -eq 0 ] && exit 0
	echo "graceful-restart: cannot identify a single master; would abort deploy (cannot guarantee no VIP loss)." >&2
	exit 1
fi

# Build or select one package per repository tree.
if [ -z "$RELEASE_APK" ]; then
	[ "$BUILD" -eq 1 ] && build_sdk "$SDK_RELEASE"
	RELEASE_APK=$(newest_apk "$SDK_RELEASE")
fi
[ -n "$RELEASE_APK" ] && [ -f "$RELEASE_APK" ] || { echo "no 25.12.x ha-dhcpc apk found" >&2; exit 1; }

if [ -z "$SNAPSHOT_APK" ]; then
	[ -n "$SDK_SNAPSHOT" ] || { echo "no snapshot SDK found (use --snapshot-sdk or --snapshot-apk)" >&2; exit 1; }
	[ "$BUILD" -eq 1 ] && build_sdk "$SDK_SNAPSHOT"
	SNAPSHOT_APK=$(newest_apk "$SDK_SNAPSHOT")
fi
[ -n "$SNAPSHOT_APK" ] && [ -f "$SNAPSHOT_APK" ] || { echo "no snapshot ha-dhcpc apk found" >&2; exit 1; }

echo "25.12.x: $(basename "$RELEASE_APK")"
echo "snapshot: $(basename "$SNAPSHOT_APK")"
verify_apk release "$RELEASE_APK" "$SDK_RELEASE"
verify_apk snapshot "$SNAPSHOT_APK" "$SDK_SNAPSHOT"
publish_apk release "$RELEASE_APK"
publish_apk snapshot "$SNAPSHOT_APK"
sync_live_repo

[ "$NODES" -eq 1 ] || exit 0

# The build above can take minutes: re-detect the master so the graceful window
# and the restart order match the live cluster.
refresh_cluster_order
GRACEFUL=0
if [ -n "$MASTER" ]; then
	echo "master: $MASTER"
	if cluster_graceful_ctl "$MASTER" enable "$DRY_RUN"; then
		GRACEFUL=1
		# allow broadcasts/heartbeats to reach and persist on all peers before restarts
		sleep 3
	else
		echo "graceful-restart: enable failed; aborting to avoid downtime. Upgrade master daemon to a version with graceful-restart support, or deploy nodes manually." >&2
		exit 1
	fi
else
	echo "graceful-restart: cannot identify a single master; aborting deploy (cannot guarantee no VIP loss). Fix cluster state or deploy manually." >&2
	exit 1
fi

FAILED_HOSTS=""
for h in $ORDERED_HOSTS; do
	if ! feed=$(node_feed "$h"); then
		echo "$h: cannot read OpenWrt release/arch" >&2
		FAILED_HOSTS="$FAILED_HOSTS $h"
		continue
	fi
	echo "$h: upgrading from $feed"
	if upgrade_node "$h" "$feed"; then
		echo "$h: ok"
	else
		echo "$h: FAILED" >&2
		FAILED_HOSTS="$FAILED_HOSTS $h"
	fi
done

# Disable on the master (identity preserved during graceful window); rediscover after restarts.
if [ "$GRACEFUL" -eq 1 ]; then
	MASTER2=""
	tries=0
	max_tries=60
	while [ -z "${MASTER2:-}" ]; do
		if [ "$tries" -ge "$max_tries" ]; then
			echo
			echo "graceful-restart: timed out waiting for a single master after deploy; attempting disable on any host (window will expire automatically if that fails)" >&2
			cluster_graceful_disable_any "$DRY_RUN" "$HOSTS" || true
			exit 1
		fi
		sleep 3
		tries=$((tries + 1))
		MASTER2=$(cluster_find_master "$HOSTS" 2>&1 | tail -n 1 || true)
		case "$MASTER2" in
		""|*" "*|*"graceful-restart:"*|*"status:"*)
			MASTER2=""
			printf '.'
			;;
		esac
	done
	echo
	if cluster_graceful_ctl "$MASTER2" disable "$DRY_RUN"; then
		:
	elif cluster_graceful_disable_any "$DRY_RUN" "$HOSTS"; then
		echo "graceful-restart: disabled via fallback host" >&2
		FAILED_HOSTS="$FAILED_HOSTS graceful-disable"
	else
		echo "graceful-restart: FAILED to disable; window will expire automatically" >&2
		FAILED_HOSTS="$FAILED_HOSTS graceful-disable"
	fi
fi

if [ -n "$FAILED_HOSTS" ]; then
	echo "deploy FAILED for:$FAILED_HOSTS" >&2
	exit 1
fi
