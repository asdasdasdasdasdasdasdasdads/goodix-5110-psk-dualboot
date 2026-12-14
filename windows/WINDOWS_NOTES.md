# Goodix 27c6:5110 PSK extraction - Windows side findings (2026-12-13)

> **Update 2026-12-14:** these are notes from the day of the search and are kept as written. One
> conclusion below is wrong: the sensor's slot value **can** be used to verify a key. Use
> `scripts/check-psk.sh` instead of test handshakes.

## Goal
Get the raw 32-byte TLS-PSK the sensor uses, to reuse on Linux (libfprint goodixtls
fork). The Linux driver is DONE: patched to read /etc/goodix.psk, builds/installs,
reaches the TLS handshake. Only the correct 32-byte key is missing.

## Confirmed facts
- There is **no mbedtls.dll** loaded anywhere (verified with a SYSTEM-wide module
  scan during enroll + verify). The TLS stack is **statically linked inside gfspi.dll**.
  (An earlier "mbedtls.dll!memcpy" reading was a script bug - a global-export fallback
  mislabeling a generic memcpy. Ignore it.)
- gfspi.dll runs in a WUDFHost.exe (PID varies per boot/enable). Find it with:
  `tasklist /m gfspi.dll`
- The internal memcpy hook point from prior work: gfspi.dll+0x5b7d0 (caller +0x675a1).
  The 32-byte constant it yields is NOT the session PSK:
    * Placed at /etc/goodix.psk -> GnuTLS (libfprint) handshake fails "Decryption has failed".
    * Same key -> openssl s_server PSK handshake fails "bad record mac" at client Finished.
    * All-zeros PSK also rejected.
  => The sensor derives its keys from a different PSK than that captured constant.
- Normal verifies REUSE a cached TLS session (no re-handshake, so the PSK setter is not
  re-called). The PSK-setting handshake happens ONCE at sensor init (boot/enable),
  before user-session tools can attach - likely in a SYSTEM-context process.
- Live 32-byte copies seen through gfspi memcpy during ops are image/capture data
  (e.g. a UTF-16 "CaptureFrame..." string) and pointer structs, not key material.

## DPAPI blob
- Goodix_Cache.bin (332 bytes) is DPAPI-protected. Offline CryptUnprotectData failed
  for entropy = none / 'Goodix' (ascii) / 'Goodix' (utf16): "data is invalid".
- Runtime hook of crypt32!CryptUnprotectData / CryptProtectData never fired (the cache
  is read at init, before attach; driver does not DPAPI-unseal per handshake).
- Chip-reported slot hash (flags 0xbb020003): <redacted — per-device slot hash; read yours with goodix-probe.py>
  (this is a hash of an internal quantity, NOT the PSK; cannot be used to verify a key).

## Two viable paths (focused work, not blind hooking)
1. DPAPI done right: capture the exact entropy gfspi passes to CryptUnprotectData when
   it reads Goodix_Cache.bin at init (hook as SYSTEM at boot/enable), OR use community
   Goodix PSK extraction tooling that knows these cache formats. Decrypt -> key material.
2. Static RE of gfspi.dll in IDA/Ghidra around +0x675a1: find the PSK-handling routine
   and trace what the real session PSK is derived from / where it is loaded.

## Validating a candidate key (Linux, one reboot per test)
    printf 'YOUR64HEX\n' > ~/cand.txt
    sudo ~/gfp-venv/bin/python /path/to/goodix-5110-psk-dualboot/scripts/goodix-key-hunt.py ~/cand.txt
The sensor wedges after each failed handshake and only a Windows session un-wedges it,
so expect ~one candidate test per Windows reboot until the key is right.

## Separate Linux-side issue to revisit once the key works
Cold Linux boots (not via Windows) leave the sensor ignoring the first command (0x96);
it only responds after a Windows session. Likely a missing power-on init in the driver -
to be reversed from a USB capture of what Windows sends at init.
