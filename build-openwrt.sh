#!/bin/sh
# Build the ha-dhcpc OpenWrt package from this source tree with an OpenWrt SDK.
#
# Usage: ./build-openwrt.sh [--release|--snapshot|--all] [sdk-dir]
#        OPENWRT_SDK=/path/sdk ./build-openwrt.sh
#
# With no arguments the 25.12.x release SDK is used. --snapshot builds the
# snapshot SDK and --all builds both, matching the two repository trees.
# openwrt/Makefile is linked into the SDK as the ha-dhcpc package, so every
# build uses the current working tree. deploy/package-lib.sh in the
# openwrt-controller checkout resolves the SDKs (OWC_DIR selects it).
set -eu

REPO=$(cd "$(dirname "$0")" && pwd)
PKG=ha-dhcpc
OWC_DIR=${OWC_DIR:-$REPO/../openwrt-controller}
# shellcheck source=../openwrt-controller/deploy/package-lib.sh
. "$OWC_DIR/deploy/package-lib.sh"

TREES=
SDK=
while [ $# -gt 0 ]; do
	case $1 in
	--release) TREES="$TREES release" ;;
	--snapshot) TREES="$TREES snapshot" ;;
	--all) TREES="release snapshot" ;;
	-h|--help)
		awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
		exit 0
		;;
	-*) echo "unknown option: $1" >&2; exit 1 ;;
	*) SDK=$1 ;;
	esac
	shift
done

build_sdk() {
	sdk=$1

	# u-boot is only needed to build firmware images, not packages, but the SDK
	# probes it for every mediatek board (~90 prereq checks, minutes per build).
	# Hide the feed dir while this package-only build runs; restore afterwards.
	UBOOT=feeds/base_root/package/boot/uboot-mediatek
	UBOOT_OFF=.uboot-mediatek.off

	# recover from an interrupted earlier run
	if [ -d "$sdk/$UBOOT_OFF" ] && [ ! -d "$sdk/$UBOOT" ]; then
		mv "$sdk/$UBOOT_OFF" "$sdk/$UBOOT"
	fi

	restore() {
		if [ -d "$sdk/$UBOOT_OFF" ]; then
			mv "$sdk/$UBOOT_OFF" "$sdk/$UBOOT"
		fi
	}
	if [ -d "$sdk/$UBOOT" ]; then
		mv "$sdk/$UBOOT" "$sdk/$UBOOT_OFF"
		trap restore EXIT
	fi

	owc_build_package "$PKG" "$sdk" "$REPO/openwrt" SRC_DIR="$REPO"
	status=$?

	restore
	trap - EXIT
	return $status
}

if [ -n "$SDK" ]; then
	build_sdk "$SDK"
else
	[ -n "$TREES" ] || TREES=release
	for tree in $TREES; do
		build_sdk "$(owc_sdk "$tree")"
	done
fi
