#!/usr/bin/env python3
"""
goodix-probe.py - READ-ONLY check of the Goodix 27c6:5110 fingerprint sensor.

Uses goodix-fp-dump's own USB code to start the sensor the way goodix-fp-dump
does (USB set-configuration, drain old replies, 5 s reply timeout), then asks
it a few questions. It sends ONLY these commands:

    nop, enable_chip, firmware_version, preset_psk_read

It never erases, writes or flashes anything, and never touches the PSK.

Usage, on CachyOS, from inside your goodix-fp-dump folder:

    sudo systemctl stop fprintd
    cd ~/goodix-fp-dump
    sudo ~/gfp-venv/bin/python "/path/to/goodix-5110-psk-dualboot/scripts/goodix-probe.py"
"""

import os
import sys

# goodix-fp-dump's modules (goodix.py, protocol.py) live in the current folder.
sys.path.insert(0, os.getcwd())

try:
    import usb.core
    import goodix
    import protocol
except ImportError as error:
    sys.exit("Run this from inside your goodix-fp-dump folder, with the python "
             "from its virtualenv, which needs goodix-fp-dump's requirements.txt "
             f"installed (import failed: {error}).")

PRODUCT = 0x5110
DRIVER_EXPECTS_FIRMWARE = "GF_ST411SEC_APP_12117"   # what the Linux driver wants
IAP_FIRMWARE_PREFIX = "MILAN_ST411SEC_IAP"         # bootloader mode
PSK_SLOT_FLAGS = 0xbb020003
# Value goodix-fp-dump expects in that slot when the sensor uses the all-zeros key.
ZERO_KEY_SLOT_VALUE = bytes.fromhex(
    "ba1a86037c1d3c71c3af344955bd69a9a9861d9e911fa24985b677e8dbd72d43")

results = {}


def step(name, fn):
    print(f"\n== {name}")
    try:
        value = fn()
    except usb.core.USBTimeoutError:
        print("   -> NO REPLY (timed out)")
        results[name] = "no reply"
        return False, None
    except Exception as error:  # report anything else plainly and carry on
        print(f"   -> FAILED: {type(error).__name__}: {error}")
        results[name] = f"failed: {error}"
        return False, None
    print("   -> OK")
    results[name] = "ok"
    return True, value


def main():
    ok, dev = step("connect (set configuration, drain old replies)",
                   lambda: goodix.Device(PRODUCT, protocol.USBProtocol))
    if not ok:
        print("\nCould not open the sensor. Is fprintd stopped "
              "(sudo systemctl stop fprintd) and are you running with sudo?")
        return 1

    step("nop", dev.nop)
    chip_ok, _ = step("enable_chip", lambda: dev.enable_chip(True))
    step("nop (again)", dev.nop)
    fw_ok, firmware = step("firmware_version", dev.firmware_version)
    psk_ok, psk = step("preset_psk_read (key slot)",
                       lambda: dev.preset_psk_read(PSK_SLOT_FLAGS))

    print("\n================ SUMMARY ================")
    print(f"enable_chip answered:  {'yes' if chip_ok else 'NO'}")
    if fw_ok:
        print(f"Firmware:              {firmware}")
        if firmware == DRIVER_EXPECTS_FIRMWARE:
            print("                       (matches what the Linux driver expects)")
        elif firmware.startswith(IAP_FIRMWARE_PREFIX):
            print("                       (BOOTLOADER mode, not normal firmware)")
        else:
            print(f"                       (the Linux driver expects {DRIVER_EXPECTS_FIRMWARE})")
    else:
        print("Firmware:              not read")
    if psk_ok and psk[0]:
        _, flags, value = psk
        print(f"Key slot (0x{flags:08x}): {value.hex()}")
        if value == ZERO_KEY_SLOT_VALUE:
            print("                       (= the all-zeros key)")
        else:
            print("                       (not the all-zeros key: a key set by Windows)")
    elif psk_ok:
        print("Key slot:              sensor said it could not read it")
    else:
        print("Key slot:              not read")
    print("=========================================")
    print("Nothing was written to the sensor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
