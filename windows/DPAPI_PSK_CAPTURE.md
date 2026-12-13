# Goodix PSK capture — the real plan (forget Ghidra, we already cracked the structure)

I reverse-engineered `gfspi.dll` statically and found exactly how the PSK is stored.
You don't need Ghidra anymore. Here's the whole picture and the turnkey capture.

## What the binary told us

- The 32-byte TLS-PSK lives in **`Goodix_Cache.bin`** as a **DPAPI blob** (machine scope).
- `gfspi.dll` seals/unseals it with `CryptProtectData`/`CryptUnprotectData`, passing a
  **128-byte "optional entropy"** that it derives at runtime in `gfspi.dll+0x26fe0`
  (from an 8-byte seed that is zeroed — so the entropy is effectively fixed, not random).
- Confirmed the sealed payload is **0x20 = 32 bytes** → that IS the PSK.

So the earlier DPAPI unseal attempts failed only because they used the wrong entropy
(none / "123GOODIX" / "Goodix"). The correct entropy is those 128 derived bytes.

## The move: read the decrypted PSK straight out of CryptUnprotectData

`CryptUnprotectData` is an **exported** crypt32 function, so hooking it is bulletproof
(no static-link / no-export problem that killed the mbedtls hooks). We read its **output
buffer** = the PSK in the clear. We also grab the 128-byte entropy as a bonus.

The only trick is **timing**: the driver unseals the cache **once, when WUDFHost starts**.
Previous hooks attached too late. `grab_dpapi.py` fixes this by hooking the current
WUDFHost *and* any new one the instant it appears, and you force a fresh unseal.

## Run it

1. Install Frida (admin terminal):
   ```
   pip install frida frida-tools
   ```
2. Put `grab_dpapi.py` and `grab_dpapi.js` in the same folder (they're in this folder).
3. Start the watcher in an **admin** terminal and leave it running:
   ```
   python grab_dpapi.py
   ```
4. **Force a fresh unseal** (no reboot needed) — restart the fingerprint driver so it
   re-reads the cache. Easiest: an **admin PowerShell**:
   ```
   $d = Get-PnpDevice -Class Biometric | Where-Object FriendlyName -match 'Goodix|Fingerprint'
   $d | Disable-PnpDevice -Confirm:$false
   Start-Sleep 2
   $d | Enable-PnpDevice  -Confirm:$false
   ```
   (Or Device Manager → Biometric devices → the Goodix device → Disable, then Enable.)
   If disable/enable doesn't trigger it, **reboot with `grab_dpapi.py` already running** —
   it will hook the new WUDFHost within ~20 ms of it starting.

5. Watch the watcher window. On success you'll see:
   ```
   ==================== DPAPI UNSEAL ====================
     DECRYPTED (32 bytes): <64 hex chars>
     >>> 32-byte PSK saved to psk.bin  <<<
   ```
   Files written next to the script: **`psk.bin`** (the PSK), `entropy.bin`,
   and `psk_unsealed.bin`.

## If the UNSEAL output isn't captured but entropy.bin is

You can decrypt the cache offline (still on this machine — DPAPI is machine-scoped).
Copy `Goodix_Cache.bin` next to the scripts and run:
```
.\unseal_with_entropy.ps1
```

## If the decrypted blob is NOT exactly 32 bytes

Then there's a thin AES layer on top (I saw a `GoodixDataAesEncrypt` routine and the
literal `123GOODIX` zero-padded to 16 bytes near the mbedtls cipher setup). In that case
tell me the length + hex of `psk_unsealed.bin` and I'll give you the one-line AES-unwrap
(most likely AES-128-CBC, key = `123GOODIX` padded to 16 bytes with zeros).

## Then on Linux (one reboot per test, because of the cold-boot wedge)

```
cp psk.bin  →  copy its 32 bytes to the laptop as /etc/goodix.psk
# verify after a fresh Windows→Linux boot:
python goodix-key-hunt.py ~/path/to/psk.bin
# or just:  sudo cp psk.bin /etc/goodix.psk && fprintd-enroll
```
