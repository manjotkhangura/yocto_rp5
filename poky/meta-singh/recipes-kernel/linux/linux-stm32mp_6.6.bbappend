FILESEXTRAPATHS:prepend := "${THISDIR}/linux-stm32mp/files:"

SRC_URI += "file://bluetooth-usb.cfg;subdir=fragments/singh"

KERNEL_CONFIG_FRAGMENTS:append = " ${WORKDIR}/fragments/singh/bluetooth-usb.cfg"
