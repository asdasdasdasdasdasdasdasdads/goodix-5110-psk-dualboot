# goodix-5110-psk-dualboot

Use a **Goodix `27c6:5110`** ("GF_ST411SEC" / Goodix 511) fingerprint reader on Linux
**without reflashing the sensor**, on a machine that dual-boots Windows — by reusing the
same TLS pre-shared key (PSK) that the Windows driver already provisioned. Windows Hello
keeps working; the sensor is never erased or re-provisioned.

> **Status: working.** Enrolment and verification succeed under `fprintd`/`libfprint`,
> Windows Hello is undisturbed, and the sensor initialises cleanly on Linux **even after a
> full cold boot** (see [Cold-boot behaviour](#cold-boot-behaviour)).
>
> **Update 2026-12-14:** a second patch fixes "finger or password" prompts and several hangs,
> and a key can now be [checked without connecting](#check-a-key-before-you-use-it).

## Why this is needed

The Goodix 511 does fingerprint capture over a **TLS 1.2 PSK** channel: the sensor is the
TLS *client*, the host driver is the TLS *server*, and they authenticate with a 32-byte
pre-shared key. The sensor ships with an all-zero "factory" PSK, but Windows, on first use,
provisions a **random per-device PSK** and keeps it (sealed) on the Windows side.

The community Linux driver defaults to the all-zero PSK. On a machine where Windows has
already provisioned a random PSK, that mismatch makes the TLS handshake fail
(`decryption failed / bad record mac`). The common workaround is to **re-provision the
sensor with the zero key** using [goodix-fp-dump] — but that changes the sensor's state and
breaks Windows Hello until Windows re-provisions.

This project takes the other route: **recover the PSK your Windows install already uses, and
hand it to a patched driver.** Nothing on the sensor is written or flashed, so both
operating systems stay happy.

## How provisioning works (what we learned)

- `preset_psk_write` stores a **white-box-encoded** form of the PSK (a 96-byte blob), not the
  raw 32-byte key.
- `preset_psk_read` returns **`sha256(white_box)`** — a fingerprint of the provisioned key.
  It is *not* the key and cannot be turned back into it.
- The blob is built like this, with an IV and key that are **the same on every machine**:

  ```
  IV (16) | AES-128-CBC(PSK + PKCS#7 padding) (48) | HMAC-SHA256 of the encrypted part (32)
  ```

  So for any candidate PSK you can work out what the sensor *should* report and compare,
  **without a handshake**. (An earlier version of this README said this was not possible.)

For the factory all-zero key this gives the known `PSK_WHITE_BOX` constant shipped in
`goodix-fp-dump`, and `sha256` of it is the `PMK_HASH` constant there:

```
ba1a86037c1d3c71c3af344955bd69a9a9861d9e911fa24985b677e8dbd72d43
```

## Check a key before you use it

```
./scripts/check-psk.sh                      # /etc/goodix.psk against the value in fprintd's log
./scripts/check-psk.sh psk.bin <64 hex>     # any key file against a value from goodix-probe.py
```

It prints `SAME` or `DIFFERENT` and never prints the key. Nothing is sent to the sensor, so a
wrong key cannot wedge it. It needs only `openssl`. The first form needs fprintd debug logging
(see [Diagnostics](#diagnostics-scripts)).

The IV, key and layout come from a decompiled copy of Goodix's Windows driver (published in
[buxel/libfprint-27c6-5110](https://github.com/buxel/libfprint-27c6-5110), `analysis/`). Tested
against the public all-zero example and one Windows-provisioned sensor.

## What you need

- A Goodix `27c6:5110` sensor, firmware `GF_ST411SEC_APP_121xx` (tested on `12118`; the driver
  targets `12117` and accepts others by prefix).
- A Windows install on the same machine whose Goodix driver has already provisioned the PSK.
- `libfprint` with the goodixtls 511 driver — on Arch the AUR package
  `libfprint-goodixtls511-git` (built from the `buxel/libfprint` fork, branch
  `goodixtls-upstream-mr`) — plus the two patches in `patches/`.
- A checkout of [goodix-fp-dump] in a virtualenv (the diagnostic scripts import its modules).

## Steps

### 1. Build the patched driver

Two patches, applied in this order:

**`patches/goodix-psk-file.patch`** — the driver reads **32 raw bytes from `/etc/goodix.psk`**
instead of using the built-in all-zero key. It also defaults to plain PSK (no DHE) and adds
opt-in GnuTLS logging (`GOODIX_GNUTLS_DEBUG`) and a `GOODIX_TLS_PRIORITY` override.

**`patches/goodix-driver-fixes.patch`** —

- A waiting scan can be cancelled, so "finger **or** password" prompts (for example with
  `pam-fprint-grosshack`) work: typing the password releases the reader.
- A sensor that goes quiet, or a failed handshake, is reported as an error instead of hanging.
  The handshake-failure handling is adapted from
  [buxel/libfprint PR #3](https://github.com/buxel/libfprint/pull/3) by dant4ick.
- Data left over from an earlier, broken connection is ignored.
- A missing, short or **wrong** key is refused *before* a handshake is asked for, so it cannot
  wedge the sensor.

On real hardware (one machine) the cancel fix works and the key check accepts the right key.
The refusal and error cases are tested only in a simulator built on the driver's recorded test
session. If the check ever refuses a key you know is right, leave out the second patch and
please open an issue.

`rebuild-goodixtls511-psk.sh` automates the whole thing on Arch-likes: fetch the AUR PKGBUILD,
apply both patches, build, install, restart `fprintd`, and verify the running daemon actually
has the patched library mapped. Run it as your normal user, **from a clone of this repository**.

### 2. Recover your PSK (the one manual part)

You need the **32-byte TLS PSK your own Windows install provisioned**. On Windows it lives in a
DPAPI-sealed blob and is unsealed at runtime by the Goodix user-mode driver (`gfspi.dll`) with
a runtime-derived entropy, so it isn't sitting in a file you can copy.

The device-owner approach is to observe it at the moment the driver unseals it: attach to the
Goodix WUDF host process and hook `crypt32!CryptUnprotectData`, then read the 32-byte plaintext
it returns (e.g. with Frida, from an elevated prompt). This needs **local administrator rights
on your own machine**, and the value is **specific to your sensor**.

The Windows-side capture tooling is in [`windows/`](windows/): a Frida hook on the Goodix
driver's `CryptUnprotectData` call that reads the 32-byte PSK in the clear the moment the
driver unseals it (`grab_dpapi.py` + `grab_dpapi.js`), an offline DPAPI unseal helper
(`unseal_with_entropy.ps1`), and notes (`DPAPI_PSK_CAPTURE.md`, `WINDOWS_NOTES.md`).

> It needs **local administrator rights on your own machine**; the `gfspi.dll+0x26fe0`
> entropy offset is **specific to one driver build** (the exported `CryptUnprotectData`
> hook is version-independent); and it ships **no key material** — the recovered PSK is
> yours and per-device, so treat it like any other local secret and don't share it.

If Linux can read your Windows partition,
[`recover-psk.py`](https://github.com/iHat3Microsoft/libfprint-27c6-5110/tree/main/tools/scripts)
in iHat3Microsoft's repository is designed to recover the key offline, without Frida. It was
written for Goodix driver 1.1.124.115 and has not been tried here. Whatever method you use,
[check the result](#check-a-key-before-you-use-it).

### 3. Install the key

```
printf '%s' '<your-64-hex-char-psk>' | xxd -r -p | sudo tee /etc/goodix.psk >/dev/null
sudo chmod 600 /etc/goodix.psk      # root-only; the fprintd daemon reads it as root
```

`/etc/goodix.psk` must be **exactly 32 bytes**.

### 4. Enrol

```
sudo systemctl restart fprintd
fprintd-enroll        # press the finger on the sensor when prompted
```

## Diagnostics (`scripts/`)

`check-psk.sh` is described [above](#check-a-key-before-you-use-it) and does not touch the
sensor. The three Python scripts never erase, write, or flash it: they use goodix-fp-dump's
`init_device` + activation path. Run them from inside your goodix-fp-dump checkout, as root,
with `fprintd` stopped (`sudo systemctl stop fprintd`).

> **The two handshake scripts can wedge the sensor.** `goodix-tls-openssl-test.py` and
> `goodix-key-hunt.py` start real handshakes, and a failed one leaves the sensor stuck until
> you have been through Windows. Run `check-psk.sh` on a key first.

- **`goodix-probe.py`** — reads the firmware version and the PSK slot (`sha256(white_box)`) and
  tells you whether the sensor holds the factory zero key or a Windows-provisioned one.
- **`goodix-tls-openssl-test.py`** — bridges the sensor's TLS handshake to `openssl s_server`
  with the key from `/etc/goodix.psk` and reports success/failure **before** any image
  transfer. The cleanest way to confirm a key, isolated from the libfprint driver.
- **`goodix-key-hunt.py`** — if a key is *almost* right, tries a set of transforms (or a file of
  candidate hex keys) and installs the first that completes a handshake.

To read a driver/handshake debug log, set the env on the **fprintd daemon** (not the
`fprintd-enroll` client — the driver runs in the daemon, which the bus starts with its own
environment). A systemd drop-in works:

```
sudo mkdir -p /etc/systemd/system/fprintd.service.d
printf '[Service]\nEnvironment=G_MESSAGES_DEBUG=all\nEnvironment=GOODIX_GNUTLS_DEBUG=3\n' \
  | sudo tee /etc/systemd/system/fprintd.service.d/debug.conf
sudo systemctl daemon-reload
```

Then in `journalctl -u fprintd -b`:
- `GnuTLS handshake complete` → your key is correct.
- `gnutls_handshake error: Decryption has failed` → wrong key.

## Cold-boot behaviour

After a successful enrolment the sensor initialises cleanly on Linux from a full cold boot,
and Windows Hello continues to work.

**A handshake that starts and then fails still wedges it** (wrong key, unreadable key file, or an
interrupted one). The sensor then stops answering until you boot Windows and
**restart** (not shut down) into Linux. The second patch avoids starting a handshake with a
key that is missing or wrong.

## Security notes

- `/etc/goodix.psk` holds your sensor's TLS channel key **in plaintext** — a mild downgrade
  from Windows' DPAPI-sealed storage. Keep it `root:root 0600`.
- The PSK is a **channel key** for the sensor↔host link, **not** a login credential. Knowing it
  does not let anyone forge a fingerprint match; at most it would let someone who can already
  capture your USB traffic (i.e. who already has local privilege) decrypt sensor images.
- Recovering the key needs local admin on *your* Windows install and yields a *per-device*
  secret. It is not a remote or cross-device attack.
- Goodix's encryption of the stored key is obfuscation only, since its IV and key are fixed.
  Someone who records the USB traffic while Windows writes a new key can recover that key.
  Recording it needs administrator access or physical tampering.

## Related work

- [iHat3Microsoft/libfprint](https://github.com/iHat3Microsoft/libfprint) — a fork of the
  driver that also has a cancel fix, hang fixes, a fix for a busy loop on USB errors and a
  key-from-file option (`/etc/goodix-fp/psk.bin`).
- [hkoeck/libfprint-27c6-5110](https://github.com/hkoeck/libfprint-27c6-5110) — Fedora
  packaging of the driver.

The patches here are for `buxel/libfprint`'s `goodixtls-upstream-mr` branch.

## Credits & license

This is a thin layer on top of the reverse-engineering done by the **[goodix-fp-linux-dev]**
community — [goodix-fp-dump] and the goodixtls libfprint driver (Matthieu Charette,
Thomas Lambertz, Alexander Meiler, Natasha England-Elbro, and others), on buxel's driver and
decompilation work, and on dant4ick's handshake fix. This repo adds two driver patches, a key
check, a few diagnostics, and notes. The second patch and `check-psk.sh` were written with AI
assistance (Claude).

- The scripts and docs here are **MIT**-licensed (see `LICENSE`), matching `goodix-fp-dump`.
- The patches in `patches/` apply to `libfprint`, which is **LGPL-2.1-or-later**; the patched
  result is covered by that license.

[goodix-fp-linux-dev]: https://github.com/goodix-fp-linux-dev
[goodix-fp-dump]: https://github.com/goodix-fp-linux-dev/goodix-fp-dump

## Disclaimer

Reverse-engineering for interoperability with hardware you own. No warranty; use at your own
risk.
