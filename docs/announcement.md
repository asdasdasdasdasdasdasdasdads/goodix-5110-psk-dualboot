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
- A small patch so the driver reads `/etc/goodix.psk` (32 raw bytes) instead of the built-in
  zero key.
- Recover the PSK on Windows by hooking `crypt32!CryptUnprotectData` in the Goodix WUDFHost
  (Frida) and reading the 32-byte plaintext as the driver unseals `Goodix_Cache.bin` at init.
  Admin, on your own machine. Scripts + notes are in the repo (`windows/`).
- A second patch: "finger or password" works, fewer hangs, and a wrong key is refused before
  connecting.

**Findings that might be useful here:**
- `preset_psk_read` (flags `0xbb020003`) returns **`sha256(PSK_WHITE_BOX)`**, and the white box
  can be rebuilt for any key, so a key can be checked **without a handshake**
  (`scripts/check-psk.sh`, only needs `openssl`).
- A handshake that starts and fails wedges the sensor until a restart from Windows. A clean
  cold boot is fine.
- Tested on firmware `GF_ST411SEC_APP_12118` (driver targets `12117`, prefix-accepted).

**Caveats.** Admin-only, on your own box; the PSK is per-device and a *channel* key (not a
login credential — it can't forge a match); the `gfspi.dll` entropy-KDF offset in the Frida
script is build-specific, though the exported `CryptUnprotectData` hook isn't.

Builds entirely on goodix-fp-dump and the goodixtls libfprint driver — thanks to everyone
whose RE made this a one-evening job.
```

## Discord teaser

Drop in the dev/general channel of the Goodix Fingerprint Linux Development server.

```text
Got a 27c6:5110 working on Linux on a Windows dual-boot **without reflashing** — reuse the TLS-PSK Windows already provisioned instead of writing the zero key, so Hello stays intact. goodixtls patches to read `/etc/goodix.psk` and fix "finger or password", + a Frida hook to grab the PSK on the Windows side.
Also: you can check a PSK against the sensor's stored value without a handshake (a failed one wedges the sensor), using only `openssl`.
Repo + full writeup → https://github.com/asdasdasdasdasdasdasdasdads/goodix-5110-psk-dualboot (details in Discussions).
```
