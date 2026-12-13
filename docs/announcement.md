# Community posts

Ready-to-paste announcements for this project. Copy the block you need. When the GitHub
Discussion is live, point the Discord teaser's link at that thread.

## GitHub Discussion

Post under goodix-fp-dump → Discussions → "Show and tell" (or an issue if Discussions is off).

```markdown
## Dual-booting a Goodix 27c6:5110 — reuse the Windows TLS-PSK instead of reflashing

Sharing a working setup and a couple of findings in case they're useful to others.

**TL;DR:** on a Windows/Linux dual-boot you can get the 511 working under libfprint
*without* re-provisioning the sensor — extract the 32-byte TLS-PSK the Windows driver
already uses and point a patched goodixtls at it. Windows Hello keeps working; the sensor
is never flashed.
Repo: https://github.com/asdasdasdasdasdasdasdasdads/goodix-5110-psk-dualboot

**Context.** The 511 captures over TLS-PSK. The sensor ships with the all-zero factory PSK,
but Windows provisions a random per-device PSK on first use. Writing the zero white-box PSK
with goodix-fp-dump works, but it overwrites what Windows set, so Hello breaks until Windows
re-provisions. Reusing the existing Windows PSK leaves both OSes undisturbed.

**Approach.**
- One-line patch to `tls_psk_server_cb()` so the driver reads `/etc/goodix.psk` (32 raw
  bytes) instead of the built-in zero key.
- Recover the PSK on Windows by hooking `crypt32!CryptUnprotectData` in the Goodix WUDFHost
  (Frida) and reading the 32-byte plaintext as the driver unseals `Goodix_Cache.bin` at init.
  Admin, on your own machine. Scripts + notes are in the repo (`windows/`).

**Findings that might be useful here:**
- `preset_psk_read` (flags `0xbb020003`) returns **`sha256(PSK_WHITE_BOX)`** — verifiable
  against the public zero-key constant: `sha256(PSK_WHITE_BOX)` == the `PMK_HASH`
  (`ba1a8603…`) in `driver_51x0.py`. So the slot value is a per-device fingerprint of the
  provisioned key, not the key, and not reversible to it.
- Handshake signatures: a wrong PSK fails fast at the client Finished
  (`decryption failed / bad record mac`); the right one completes and capture proceeds.
- The "cold-boot wedge" (MCU ignoring `enable_chip` until a Windows boot) turned out to be an
  artifact of a *failed/interrupted* handshake, not cold boot itself — after a clean enrol it
  initialises fine from a full cold boot, Hello still working.
- Tested on firmware `GF_ST411SEC_APP_12118` (driver targets `12117`, prefix-accepted).

**Caveats.** Admin-only, on your own box; the PSK is per-device and a *channel* key (not a
login credential — it can't forge a match); the `gfspi.dll` entropy-KDF offset in the Frida
script is build-specific, though the exported `CryptUnprotectData` hook isn't.

**Questions for the group:**
1. Is the `sha256(white_box)` slot relationship already documented somewhere?
2. Would an optional "read PSK from a file" path be welcome upstream in the goodixtls driver,
   for dual-boot users who'd rather not reflash?

Builds entirely on goodix-fp-dump and the goodixtls libfprint driver — thanks to everyone
whose RE made this a one-evening job.
```

## Discord teaser

Drop in the dev/general channel of the Goodix Fingerprint Linux Development server.

```text
Got a 27c6:5110 working on Linux on a Windows dual-boot **without reflashing** — reuse the TLS-PSK Windows already provisioned instead of writing the zero key, so Hello stays intact. One-line goodixtls patch to read `/etc/goodix.psk` + a Frida `CryptUnprotectData` hook to grab the PSK on the Windows side.
Two things that might be known already: `preset_psk_read` returns `sha256(white_box)`, and the "cold-boot wedge" was just a failed-handshake artifact (cold-boots fine after a clean enrol).
Repo + full writeup → https://github.com/asdasdasdasdasdasdasdasdads/goodix-5110-psk-dualboot (details in Discussions). Anyone know if the sha256(white_box) bit is documented?
```
