SUMMARY = "Boot-time loader for the Alcatraz M4 firmware, sequenced before nfc-ble-authd"
DESCRIPTION = "Loads /lib/firmware/STM32MP157_M4_Alcatraz.elf into remoteproc0 at \
boot and blocks until it reports running, so RPMsg (/dev/rpmsg_ctrl0) is already \
available by the time nfc-ble-authd starts. The .elf itself is not packaged by \
this recipe - it's built externally and placed on the target by hand (or copied \
onto the userfs partition so it survives a rootfs reflash, see project notes)."
LICENSE = "CLOSED"

SRC_URI = "file://m4-alcatraz-load.init"

S = "${WORKDIR}"

inherit update-rc.d

INITSCRIPT_NAME = "m4-alcatraz-load"
# Start well before nfc-ble-authd's priority 99 so the M4 is confirmed
# running before that daemon tries to create its RPMsg endpoint. Stop
# after nfc-ble-authd's priority 20 so the M4 stays up until the daemon
# has already been stopped.
INITSCRIPT_PARAMS = "start 50 5 3 2 . stop 30 0 1 6 ."

do_install() {
    install -d ${D}${sysconfdir}/init.d
    install -m 0755 ${S}/m4-alcatraz-load.init ${D}${sysconfdir}/init.d/m4-alcatraz-load
}

FILES:${PN} += " ${sysconfdir}/init.d/m4-alcatraz-load "
