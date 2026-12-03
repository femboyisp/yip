# OpenWrt package for yip, built in the OpenWrt SDK from the prebuilt static
# musl release binaries (Rust is not cross-compiled inside the SDK).
#
#   make package/yip/compile YIP_VERSION=0.2.1 YIP_BIN_DIR=/path/to/binaries
#
# YIP_BIN_DIR holds yipd, yip-ca, yip-rendezvous and example.config for the
# SDK's target architecture. packaging/openwrt/build-openwrt.sh drives this.

include $(TOPDIR)/rules.mk

PKG_NAME:=yip
PKG_VERSION:=$(YIP_VERSION)
PKG_RELEASE:=1

PKG_LICENSE:=AGPL-3.0-or-later
PKG_MAINTAINER:=FEMBOY CYBER NETWORKS LLC <security@femboy.zip>

include $(INCLUDE_DIR)/package.mk

define Package/yip/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  URL:=https://github.com/femboyisp/yip
endef

define Package/yip
  $(call Package/yip/Default)
  TITLE:=yip obfuscated, loss-tolerant mesh VPN (yipd, yip-ca)
  DEPENDS:=+kmod-tun
endef

define Package/yip/description
  yipd, the yip mesh VPN daemon, and yip-ca, its certificate tool.
  Write /etc/yip/yipd.conf, then set enabled to 1 in /etc/config/yip.
endef

define Package/yip/conffiles
/etc/config/yip
/etc/yip/
endef

define Package/yip-rendezvous
  $(call Package/yip/Default)
  TITLE:=yip rendezvous and relay server
endef

define Package/yip-rendezvous/description
  yip-rendezvous, the rendezvous and relay server for yip meshes.
  Set enabled to 1 in /etc/config/yip-rendezvous.
endef

define Package/yip-rendezvous/conffiles
/etc/config/yip-rendezvous
endef

# Nothing to fetch or compile: the binaries come from YIP_BIN_DIR.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	test -n "$(YIP_VERSION)" || { echo "YIP_VERSION is not set" >&2; exit 1; }
	test -x "$(YIP_BIN_DIR)/yipd" || { echo "YIP_BIN_DIR has no yipd" >&2; exit 1; }
endef

define Package/yip/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/config $(1)/etc/yip
	$(INSTALL_BIN) $(YIP_BIN_DIR)/yipd $(1)/usr/bin/yipd
	$(INSTALL_BIN) $(YIP_BIN_DIR)/yip-ca $(1)/usr/bin/yip-ca
	$(INSTALL_BIN) ./files/yipd.init $(1)/etc/init.d/yipd
	$(INSTALL_CONF) ./files/yip.config $(1)/etc/config/yip
	$(INSTALL_DATA) $(YIP_BIN_DIR)/example.config $(1)/etc/yip/example.config
endef

define Package/yip-rendezvous/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(YIP_BIN_DIR)/yip-rendezvous $(1)/usr/bin/yip-rendezvous
	$(INSTALL_BIN) ./files/yip-rendezvous.init $(1)/etc/init.d/yip-rendezvous
	$(INSTALL_CONF) ./files/yip-rendezvous.config $(1)/etc/config/yip-rendezvous
endef

$(eval $(call BuildPackage,yip))
$(eval $(call BuildPackage,yip-rendezvous))
