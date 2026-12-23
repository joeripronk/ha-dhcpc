# ha-dhcpc agent notes

## Project setup

- `ha-dhcpc` is a C daemon for HA DHCP client/cluster behavior (routing, conntrack sync, OSPF integration, etc.) targeting Linux routers/hosts and OpenWrt.
- Native build/test: `make` and `make test` from repo root (see `Makefile`). Build artifacts and test binaries live in the tree.
- Key areas: `src/` (daemon, `src/dhcp/` embedded DHCP client), `include/ha-dhcpc/`, `tests/`, `production/` (node configs/units), design/docs in `HA-DHCPC*.md`.
- `production/host-router/` contains the local router deployment (systemd unit + shared/local config). `production/routers/` contains OpenWrt router config.

## Build and test

```sh
make                 # native binary ./ha-dhcpc
make test            # build and run every host test suite
make tests_cluster && ./tests_cluster   # one suite
make clean
```

The package for OpenWrt lives in `openwrt/Makefile` and is built with the shared SDK
setup from `../openwrt-controller/deploy/package-lib.sh`:

```sh
./build-openwrt.sh                 # 25.12.x release SDK
./build-openwrt.sh --all           # release and snapshot SDKs
./build-openwrt.sh <sdk-dir>       # explicit SDK
```

Defaults are `~/src/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64`
(release) and `~/src/openwrt-sdk-mediatek-filogic_gcc-15.3.0_musl.Linux-x86_64` (snapshot);
override with `OWC_SDK_RELEASE`/`OWC_SDK_SNAPSHOT` (or `OPENWRT_SDK`/`OPENWRT_SDK_SNAPSHOT`).
Publish a built package into the matching tree with `../openwrt-controller/repo-update.sh
--tree release|snapshot --sign-key ../openwrt-controller/keys/repo.pem <apk>`, or use
`./deploy-openwrt.sh --no-nodes` to build, publish both trees and sync the served copy.

## Deployment (use local scripts)

Passwordless sudo is available on this machine. Use the provided deploy scripts instead of ad-hoc install/restart commands.

### Local router (this host, systemd)

- Script: `./deploy-local.sh` (wrapper for `production/host-router/deploy-local.sh`).
- Builds and runs tests, installs binary/config/unit only when changed, and restarts `ha-dhcpc.service`.
- Deploys by default. Preview with:
  - `./deploy-local.sh --dry-run`
- Re-execs with sudo as needed. After apply it checks status via `ha-dhcpc ctl status` and prints journal hints on failure.

### OpenWrt router cluster

- Script: `./deploy-openwrt.sh` builds the package for both OpenWrt 25.12.x and snapshot with `./build-openwrt.sh`/the matching SDK, publishes both into the owc package repository (`../openwrt-controller/config/repo`, signed with `keys/repo.pem`, then mirrored to the served `/opt/owc/config/repo`), and upgrades the cluster nodes from that repository via `ssh` (`apk update`, `apk fetch ha-dhcpc`, then `apk add --force-reinstall` on the fetched apk, since apk 3 cannot reinstall an already-installed version from a repository), restarting the service.
- **Graceful deploy flow**: identifies master, enables graceful-restart window, upgrades hosts (slaves then master), then disables; aborts if a single master cannot be identified/enabled to avoid VIP loss.
- Dry-run (no build/publish/install/restart side effects): `./deploy-openwrt.sh --dry-run`
- Useful options: `--no-build` (publish the newest existing SDK packages), `--no-nodes` (publish to the repository only), `--release-apk PATH`/`--snapshot-apk PATH` (use explicit packages), `--release-sdk DIR`/`--snapshot-sdk DIR` (override SDKs). Valgrind is toggled per node via `/etc/ha-dhcpc/valgrind.enabled` (the init script honors it).
- Requires OpenWrt SDK/toolchain access as configured by `build-openwrt.sh` (`OWC_SDK_RELEASE`/`OWC_SDK_SNAPSHOT`, or `--release-sdk`/`--snapshot-sdk`), the `../openwrt-controller` repository checkout, and SSH reachability to the configured hosts.

## Guidelines

- Prefer `make test` after code changes; for local deployment use `./deploy-local.sh` (`--dry-run` to preview); for OpenWrt routers use `./deploy-openwrt.sh` (`--dry-run` to preview).
- Do not commit secrets or environment-specific credentials; configs in `production/` are deployment-specific.
- Be cautious with cluster deploys: they affect live routers and failover behavior. Review status/output and avoid manual partial deploys when the script aborts for safety.

## Finding memory leaks

- **Symptoms/rate:** watch `grep -E 'VmRSS|RssAnon|VmData' /proc/<pid>/status` and map/fd counts (`wc -l /proc/<pid>/maps`, `ls /proc/<pid>/fd | wc -l`). Steady `RssAnon`/`VmData` growth with stable maps/fds is heap retention. Master-only growth is often tied to periodic work (`periodic_ready`/`hadc_executor_audit_tick`, `hadc_gwping_tick`, `hadc_routing_reconcile`, OSPF tick) or heartbeat-rate work (`hadc_cluster_heartbeat`) — e.g. fast `cluster.heartbeat_ms` (100ms vs 2000ms) multiplies per-tick leaks.
- **Attribute quickly:** compare master vs slave, single-master with `conntrack_sync`/routing/OSPF/gateway-probe toggled, and idle vs renew/event periods to isolate the path before profiling.
- **Heap profile (preferred):** build/run with debug symbols and profile the exact reproducing config.
  - From start: `heaptrack -o /tmp/ha-ht ./ha-dhcpc --conf ... --local-conf ... --persist ...` (or profile the service binary/args), reproduce growth, stop with Ctrl-C, then `heaptrack_print --print-leaks 1 /tmp/ha-ht*.zst | head -200`.
  - Attach (if `kernel.yama.ptrace_scope` allows): `sudo heaptrack -p <pid>` for a few minutes, stop with `pkill -INT -f 'heaptrack -p <pid>'`, then `heaptrack_print --print-leaks 1 <trace>.zst`. Attach can fail to capture on some setups; prefer profiling from start if the trace is empty.
  - Alternatives: `valgrind --tool=massif --massif-out-file=/tmp/ha.massif ./ha-dhcpc ...` + `ms_print`, or ASan/LSan builds for definitive leak stacks.
- **Common leak patterns here:** libnl `rtnl_*_get_by_name` / `rtnl_neigh_get` return refs that must be released (`rtnl_link_put`/`rtnl_neigh_put`) — objects from `nl_cache_foreach` callbacks are cache-owned; jansson `json_*`/`json_dumps` results must be decref’d/freed on all paths; per-tick netlink cache dumps/allocations in executor/cluster must all be freed. Re-profile after fixes to confirm `print-leaks` and RssAnon slope are flat.
