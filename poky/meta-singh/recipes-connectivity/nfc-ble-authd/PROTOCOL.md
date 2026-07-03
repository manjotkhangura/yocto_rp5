# NFC + BLE 2FA: A7 <-> M4 RPMsg protocol

This is the contract the M4 firmware (built separately, on a Mac) must
implement to talk to the `nfc-ble-authd` daemon running on A7 Linux.

## Endpoint addressing

The A7 daemon creates its RPMsg endpoint using ST's `rpmsg_create_ept`
helper:

```
rpmsg_create_ept /dev/rpmsg_ctrl0 rpmsg-nfc-ble 30
```

That tool's ioctl sets **both the src and dst address to the same value**
(30 by default, configurable via `RPMSG_ADDR` in `/etc/nfc-ble-authd.conf`)
— see `rpmsg_create_ept.c` in `meta-st-stm32mp/recipes-bsp/rpmsg/rpmsg-tools/`.

**This means the M4 firmware must bind its own RPMsg endpoint to that same
address (30) — it is not a local/remote address pair.** Both sides use one
shared address for this channel.

The endpoint name (`rpmsg-nfc-ble`) is a cosmetic label used only in the
A7-side logs; it does not need to be programmatically matched by the M4
code, though using the same string in M4-side logs is recommended for
debugging clarity.

## Message format

Newline-terminated ASCII, one message per RPMsg read/write (the rpmsg char
device already delimits messages; the newline is a defense-in-depth
convention on top of that).

- **M4 -> A7**: `NFC:<uid>\n`
  `<uid>` is whatever hex/ASCII the M4 firmware reads off the NFC tag —
  no format constraint beyond "no embedded newline".
- **A7 -> M4**: `AUTH_OK\n` or `AUTH_FAIL\n`
  Exactly these two literal strings, nothing else defined.

## Timing

The A7 daemon spends up to `BLE_SCAN_TIMEOUT_S` (default 10s, configurable)
performing the BLE proximity scan before replying. The M4 firmware should
apply its own timeout waiting for `AUTH_OK`/`AUTH_FAIL` — recommend a
timeout with margin over the A7 side (e.g. 15s) — and fail-closed (no LED,
or an error indication) if it expires. What happens on the M4 side for
fail-closed handling is an M4-firmware decision, out of scope here.

## Future firmware swap

`DEFAULT_COPRO_FIRMWARE` (currently `"OpenAMP_TTY_echo"`, set in
`meta-st-stm32mp/conf/machine/include/st-machine-common-stm32mp.inc`) is
what gets auto-loaded into remoteproc at boot by the existing
`st-m4firmware-load-default.sh` init script. Once real NFC+LED M4 firmware
exists, this variable (or a machine-level override) needs to point at it,
and the firmware file needs to be deployed to the path
`m4projects.inc`/`M4_OUTPUT_4USERFS` expects. That swap is not part of this
change — noted here as the known touchpoint.
