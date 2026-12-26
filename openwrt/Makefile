include $(TOPDIR)/rules.mk

PKG_NAME:=ha-dhcpc
PKG_VERSION:=0.1.0
PKG_RELEASE:=20
PKG_LICENSE:=BSD-3-Clause

# The ha-dhcpc source tree. build-openwrt.sh passes the checkout it runs from
# on the make command line; this default suits the usual location.
SRC_DIR?=/home/joeri/src/ha-dhcpc

include $(INCLUDE_DIR)/package.mk

PKG_BUILD_DIR:=$(BUILD_DIR)/ha-dhcpc-$(PKG_VERSION)

define Package/ha-dhcpc
  SECTION:=net
  CATEGORY:=Network
  TITLE:=HA DHCP client for keepalived clusters
  DEPENDS:=+libnl +libyaml +jansson
endef

define Package/ha-dhcpc/description
  ha-dhcpc daemon: FreeBSD-dhclient-derived DHCP core integrated with
  cluster sync, retention mode and an idempotent executor.
endef

define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(SRC_DIR)/. $(PKG_BUILD_DIR)/
	rm -rf $(PKG_BUILD_DIR)/.git $(PKG_BUILD_DIR)/.cache \
	       $(PKG_BUILD_DIR)/.scannerwork $(PKG_BUILD_DIR)/build \
	       $(PKG_BUILD_DIR)/ha-dhcpc $(PKG_BUILD_DIR)/tests_*
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) CC="$(TARGET_CC)" CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS)" LDFLAGS="$(TARGET_LDFLAGS)" SYSROOT="$(STAGING_DIR)"
endef

define Package/ha-dhcpc/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ha-dhcpc $(1)/usr/bin/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/etc/init.d/ha-dhcpc $(1)/etc/init.d/
	$(INSTALL_DIR) $(1)/etc/ha-dhcpc
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/etc/ha-dhcpc/ha-dhcpc.conf.example $(1)/etc/ha-dhcpc/
endef

$(eval $(call BuildPackage,ha-dhcpc))
