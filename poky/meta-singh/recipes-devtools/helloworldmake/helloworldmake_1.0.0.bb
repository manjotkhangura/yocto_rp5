SUMMARY = "Recipe for software package that uses GNU make"
LICENSE = "CLOSED"
SRC_URI = "git://github.com/mozcelikors/makefile-example.git;protocol=https;branch=master"
SRCREV = "${AUTOREV}"

RDEPENDS:${PN}:append = " bash "

DEPENDS:append = " "

S = "${WORKDIR}/git"

TARGET_CC_ARCH += "${LDFLAGS}"

do_compile () {
    export OECORE_TARGET_SYSROOT=${STAGING_DIR_TARGET} 
    oe_runmake -C .
}

do_install() {
    install -d ${D}${bindir}
    install -m 0755 ${S}/app ${D}${bindir}/app
    install -m 0755 ${S}/app ${D}${bindir}/app2
}   

PACKAGES = "${PN}-dbg \
            ${PN} \
            ${PN}.app \
            ${PN}.app2 \
"

FILES:${PN}:append-app.append = "${bindir}/app "

FILES:${PN}:append-app2.append = "${bindir}/app2 "