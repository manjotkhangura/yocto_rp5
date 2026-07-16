SUMMARY = "Unblocks the Bluetooth rfkill switch at boot, before bluetoothd starts"
DESCRIPTION = "The BLE dongle comes up rfkill soft-blocked on every boot; without \
unblocking it before bluetoothd starts, BlueZ's AutoEnable can't power the \
adapter on, and anything that scans over D-Bus (nfc-ble-authd) fails with \
org.bluez.Error.NotReady."
LICENSE = "CLOSED"

SRC_URI = "file://ble-rfkill-unblock.init"

S = "${WORKDIR}"

inherit update-rc.d

RDEPENDS:${PN} = "util-linux-rfkill"

INITSCRIPT_NAME = "ble-rfkill-unblock"
# bluez5's own init script uses the generic "defaults" preset (priority 20
# start). This must run before that, so bluetoothd's AutoEnable actually
# succeeds on its first attempt instead of racing against a still-blocked
# radio.
INITSCRIPT_PARAMS = "start 10 5 3 2 . stop 90 0 1 6 ."

do_install() {
    install -d ${D}${sysconfdir}/init.d
    install -m 0755 ${S}/ble-rfkill-unblock.init ${D}${sysconfdir}/init.d/ble-rfkill-unblock
}

FILES:${PN} += " ${sysconfdir}/init.d/ble-rfkill-unblock "
