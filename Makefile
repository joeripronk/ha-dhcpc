# Native build: make
# Cross build (OpenWrt ARM):
#   make CROSS_COMPILE=$(ls .../staging_dir/toolchain-*/bin/*-linux-*- | grep gcc-$ | head -1 | sed 's/-gcc$//') \
#        SYSROOT=.../staging_dir/target-arm_*/rootfs-arm_*
# i.e. the SDK toolchain prefix and the target rootfs; deps libnl/jansson/libyaml
# must be installed into the target rootfs (all are OpenWrt packages).
PKG := libnl-3.0 libnl-route-3.0 yaml-0.1 jansson
CROSS_COMPILE ?=
SYSROOT ?=
ifneq ($(CROSS_COMPILE),)
CC := $(CROSS_COMPILE)gcc
endif
SYSROOT_FLAGS := $(if $(SYSROOT),--sysroot=$(SYSROOT))
PKGENV := $(if $(SYSROOT),PKG_CONFIG_SYSROOT_DIR=$(SYSROOT) PKG_CONFIG_PATH=$(SYSROOT)/usr/lib/pkgconfig)
PKG_CONFIG ?= pkg-config
HADC_VERSION ?= $(shell git describe --tags --dirty --always 2>/dev/null || echo dev)
HADC_BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
override CFLAGS += -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -O2 -g -flto -pthread -Iinclude -Isrc -Isrc/dhcp -MMD -MP $(SYSROOT_FLAGS) $(shell $(PKGENV) $(PKG_CONFIG) --cflags $(PKG)) -DHADC_VERSION=\"$(HADC_VERSION)\" -DHADC_BUILD_TIME=\"$(HADC_BUILD_TIME)\"
override LDLIBS += $(shell $(PKGENV) $(PKG_CONFIG) --libs $(PKG)) $(LDFLAGS)

SRCS := $(wildcard src/*.c) $(wildcard src/dhcp/*.c)
OBJS := $(patsubst src/%.c,build/%.o,$(SRCS))

ha-dhcpc: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

build/%.o: src/%.c | build
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

build:
	mkdir -p build

test: tests_sha256 tests_persist tests_config tests_lease tests_executor tests_dhcp tests_bpf_filter tests_filesync tests_conntrack tests_cluster
	./tests_sha256
	./tests_persist
	./tests_config
	./tests_lease
	./tests_executor
	./tests_dhcp
	./tests_bpf_filter
	./tests_filesync
	./tests_conntrack
	./tests_cluster

tests_sha256: tests/sha256_test.c src/sha256.c
	$(CC) $(CFLAGS) -o $@ tests/sha256_test.c src/sha256.c $(LDLIBS)

tests_persist: tests/persist_test.c tests/stubs_routing.c tests/stubs_maintenance.c src/persist.c src/log.c src/lease.c
	$(CC) $(CFLAGS) -o $@ tests/persist_test.c tests/stubs_routing.c tests/stubs_maintenance.c src/persist.c src/log.c src/lease.c $(LDLIBS)

tests_config: tests/config_test.c src/config.c src/sha256.c src/log.c
	$(CC) $(CFLAGS) -o $@ tests/config_test.c src/config.c src/sha256.c src/log.c $(LDLIBS)

tests_lease: tests/lease_test.c src/lease.c
	$(CC) $(CFLAGS) -o $@ tests/lease_test.c src/lease.c $(LDLIBS)

tests_executor: tests/executor_test.c tests/stubs_routing.c tests/stubs_maintenance.c src/executor.c src/sha256.c src/log.c src/lease.c
	$(CC) $(CFLAGS) -o $@ tests/executor_test.c tests/stubs_routing.c tests/stubs_maintenance.c src/executor.c src/sha256.c src/log.c src/lease.c $(LDLIBS)

tests_dhcp: tests/dhcp_test.c tests/stubs_dhcp.c $(wildcard src/dhcp/*.c) src/log.c src/sha256.c
	$(CC) $(CFLAGS) -o $@ tests/dhcp_test.c tests/stubs_dhcp.c $(wildcard src/dhcp/*.c) src/log.c src/sha256.c $(LDLIBS)

tests_cluster: tests/cluster_test.c tests/stubs_cluster.c src/cluster.c src/lease.c src/log.c src/sha256.c
	$(CC) $(CFLAGS) -o $@ tests/cluster_test.c tests/stubs_cluster.c src/cluster.c src/lease.c src/log.c src/sha256.c $(LDLIBS)

tests_bpf_filter: tests/bpf_filter_test.c tests/stubs_dhcp.c $(wildcard src/dhcp/*.c) src/log.c src/sha256.c
	$(CC) $(CFLAGS) -o $@ tests/bpf_filter_test.c tests/stubs_dhcp.c $(wildcard src/dhcp/*.c) src/log.c src/sha256.c $(LDLIBS)

tests_filesync: tests/filesync_test.c src/filesync.c include/ha-dhcpc/config.h
	$(CC) $(CFLAGS) -o $@ tests/filesync_test.c $(LDLIBS)

tests_conntrack: tests/conntrack_test.c src/conntrack.c include/ha-dhcpc/conntrack.h
	$(CC) $(CFLAGS) -o $@ tests/conntrack_test.c $(LDLIBS)

clean:
	rm -rf build tests_sha256 tests_persist tests_config tests_lease tests_executor tests_dhcp tests_bpf_filter tests_filesync tests_conntrack tests_cluster ha-dhcpc

-include $(OBJS:.o=.d)

.PHONY: clean test
