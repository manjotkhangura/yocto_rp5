SUMMARY = "NFC + BLE two-factor authentication daemon (RPMsg bridge to M4)"
LICENSE = "CLOSED"

SRC_URI = " \
    file://nfc-ble-authd.c \
    file://nfc-ble-authd.init \
    file://nfc-ble-authd.conf \
"

S = "${WORKDIR}"

DEPENDS = "glib-2.0 pkgconfig-native"
RDEPENDS:${PN} = "bluez5 rpmsg-tools"

inherit update-rc.d

INITSCRIPT_NAME = "nfc-ble-authd"
INITSCRIPT_PARAMS = "start 99 5 3 2 . stop 20 0 1 6 ."

TARGET_CC_ARCH += "${LDFLAGS}"

do_compile () {
    ${CC} ${CFLAGS} $(pkg-config --cflags glib-2.0 gio-2.0) \
        ${S}/nfc-ble-authd.c -o ${B}/nfc-ble-authd \
        $(pkg-config --libs glib-2.0 gio-2.0)
}

do_install() {
    install -d ${D}${bindir}
    install -m 0755 ${B}/nfc-ble-authd ${D}${bindir}/nfc-ble-authd

    install -d ${D}${sysconfdir}/init.d
    install -m 0755 ${S}/nfc-ble-authd.init ${D}${sysconfdir}/init.d/nfc-ble-authd

    install -d ${D}${sysconfdir}
    install -m 0644 ${S}/nfc-ble-authd.conf ${D}${sysconfdir}/nfc-ble-authd.conf
}

FILES:${PN} += " ${sysconfdir}/nfc-ble-authd.conf "
