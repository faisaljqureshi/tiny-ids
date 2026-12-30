include $(TOPDIR)/rules.mk

PKG_NAME:=tinyids
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/tinyids
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Tiny-IDS pure-integer C99 edge intrusion detector
  DEPENDS:=+libpcap
endef

define Package/tinyids/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/tinyids $(1)/usr/sbin/tinyids
endef

$(eval $(call BuildPackage,tinyids))
