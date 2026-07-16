# A single BLE scan cycle alternates between a "scan interval" (how often
# the radio starts listening) and a shorter "scan window" within it (how
# long it actually listens each time) - if the window is much shorter than
# the interval, the radio is deaf for large stretches of time and simply
# misses advertisements outright, no matter what nfc-ble-authd does with
# whatever RSSI it does catch. Setting ScanWindowDiscovery equal to
# ScanIntervalDiscovery makes the radio listen continuously during
# discovery instead of only part of the time.
#
# This build's own do_install doesn't actually install main.conf at all
# (confirmed: do_install completes with no /etc/bluetooth/main.conf
# present), so - unlike a normal override - we have to copy it from
# bluez5's own source template ourselves before we can set anything in it.
do_install:append() {
    conf="${D}${sysconfdir}/bluetooth/main.conf"
    if [ ! -f "$conf" ] && [ -f "${S}/src/main.conf" ]; then
        install -d "$(dirname "$conf")"
        install -m 0644 "${S}/src/main.conf" "$conf"
    fi

    if [ -f "$conf" ]; then
        if grep -q '^\[LE\]' "$conf"; then
            sed -i '/^\[LE\]/a ScanIntervalDiscovery=96\nScanWindowDiscovery=96' "$conf"
        else
            printf '\n[LE]\nScanIntervalDiscovery=96\nScanWindowDiscovery=96\n' >> "$conf"
        fi
    else
        bbwarn "bluez5 main.conf still not found at $conf after trying to install it from source - scan parameters were not set"
    fi
}
