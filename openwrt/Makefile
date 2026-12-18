# SPDX-License-Identifier: MIT
# OpenWrt-пакет wilyscout (демон wilyscoutd). Собирать через OpenWrt SDK:
#   make package/wilyscout/compile V=s
include $(TOPDIR)/rules.mk

PKG_NAME:=wilyscout
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=WilyScout

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/wilyscout
  SECTION:=net
  CATEGORY:=Network
  TITLE:=WilyScout — подбор точек входа и туннель Cloudflare WARP
  # luci-lua-runtime: без него LuCI ≥23.05 (ucode-диспетчер) молча
  # пропускает Lua-контроллеры — пункт «Сервисы → WilyScout» не появляется.
  DEPENDS:=+kmod-wireguard +wireguard-tools +curl +ip +ca-bundle +luci-lua-runtime
endef

define Package/wilyscout/description
  Демон wilyscoutd: разведка точек входа настоящим WireGuard-handshake,
  подъём ядревого туннеля с маршрутизацией, проверки связи и веб-панель.
endef

define Package/wilyscout/conffiles
/etc/config/wilyscout
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src $(PKG_BUILD_DIR)/
	$(CP) ./third_party $(PKG_BUILD_DIR)/
	$(CP) ./tools $(PKG_BUILD_DIR)/
	$(CP) ./www $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR)/src \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -D_GNU_SOURCE" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		wilyscoutd
endef

define Package/wilyscout/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/src/wilyscoutd $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/wilyscout.init $(1)/etc/init.d/wilyscout
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/wilyscout.config $(1)/etc/config/wilyscout
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DATA) ./files/luci/wilyscout.lua $(1)/usr/lib/lua/luci/controller/wilyscout.lua
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/wilyscout
	$(INSTALL_DATA) ./files/luci/view/wilyscout/index.htm $(1)/usr/lib/lua/luci/view/wilyscout/index.htm
endef

$(eval $(call BuildPackage,wilyscout))
