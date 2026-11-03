# SPDX-License-Identifier: GPL-2.0-or-later

include $(TOPDIR)/rules.mk

PKG_NAME:=b43-firmware-bcm63268
PKG_RELEASE:=1

PKG_MAINTAINER:=MrArtemSid <artem.sid.key@gmail.com>
PKG_LICENSE:=Proprietary

include $(INCLUDE_DIR)/package.mk

define Package/b43-firmware-bcm63268
  SECTION:=firmware
  CATEGORY:=Firmware
  TITLE:=b43 firmware for the D11 core rev 22 (BCM6362/BCM63167/BCM63268)
  DEPENDS:=+kmod-b43
  PKGARCH:=all
endef

define Build/Compile
	true
endef

# The 784.2 firmware that firmware-b43 cuts out of broadcom-wl carries only
# 8-byte placeholders for core rev 22 (the ucode blob is not in 6.30.163.46
# at all), so the real images have to come from elsewhere.  Keep them in a
# separate package instead of dropping them into firmware-b43: B43_FW_SQUASH
# owns /lib/firmware/b43 in kmod-b43 and would delete anything it does not
# know about, and these files must not be added to B43_FW_SQUASH_COREREVS
# either, or the placeholders would clash with them.
define Package/b43-firmware-bcm63268/install
	$(INSTALL_DIR) $(1)/lib/firmware/b43
	$(INSTALL_DATA) \
		./files/ucode22_mimo.fw \
		./files/n0initvals22.fw \
		./files/n0bsinitvals22.fw \
		$(1)/lib/firmware/b43/
endef

$(eval $(call BuildPackage,b43-firmware-bcm63268))
