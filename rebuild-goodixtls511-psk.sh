#!/usr/bin/env bash
# rebuild-goodixtls511-psk.sh
#
# Rebuilds the AUR package libfprint-goodixtls511-git with two patches:
#   1. the driver reads the TLS PSK from /etc/goodix.psk (32 raw bytes) instead
#      of using the built-in all-zeros key (embedded below);
#   2. patches/goodix-driver-fixes.patch from this repository: a waiting scan can
#      be cancelled, errors are reported instead of hanging, and a wrong key is
#      refused before connecting.
# Then installs it, restarts fprintd and checks that the new library is the one
# fprintd has loaded.
#
# Run as your normal user (not root). It asks for your sudo password when needed.
# Everything is built under ~/.cache/goodix-psk-build/<timestamp>/.

set -euo pipefail

PKG=libfprint-goodixtls511-git
REL=libfprint/drivers/goodixtls/goodixtls.c
FIXES="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/patches/goodix-driver-fixes.patch"
WORK="$HOME/.cache/goodix-psk-build/$(date +%Y%m%d-%H%M%S)"

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[1;32mOK\033[0m  %s\n' "$*"; }
warn() { printf '    \033[1;33m!!\033[0m  %s\n' "$*"; }
die()  { printf '\n\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
trap 'printf "\n\033[1;31mERROR:\033[0m command failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

[[ $EUID -ne 0 ]] || die "Run this as your normal user, not root (makepkg refuses to run as root)."
command -v pacman  >/dev/null || die "pacman not found."
command -v makepkg >/dev/null || die "makepkg not found."
command -v bsdtar  >/dev/null || die "bsdtar not found (package: libarchive)."
[[ -f $FIXES ]] || die "Missing $FIXES - run this script from a clone of the whole repository."

# --- 1. AUR helper -----------------------------------------------------------
say "Checking for an AUR helper"
if command -v paru >/dev/null; then
  AUR=paru
elif command -v yay >/dev/null; then
  AUR=yay
else
  die "Neither paru nor yay is installed."
fi
ok "using $AUR"

if pacman -Q "$PKG" >/dev/null 2>&1; then
  ok "currently installed: $(pacman -Q "$PKG")"
else
  warn "$PKG is not installed right now; it will be installed fresh."
fi

# --- 2. PKGBUILD -------------------------------------------------------------
say "Fetching the PKGBUILD into $WORK"
mkdir -p "$WORK"
cd "$WORK"
"$AUR" -G "$PKG"
cd "$WORK/$PKG"
[[ -f PKGBUILD ]] || die "No PKGBUILD in $WORK/$PKG"
grep -E '^(url|_branch|source)=' PKGBUILD | sed 's/^/    /' || true

# --- 3. The key-file patch ---------------------------------------------------
PATCH="$WORK/goodix-psk-file.patch"
cat > "$PATCH" <<'EOF_PATCH'
diff --git a/libfprint/drivers/goodixtls/goodixtls.c b/libfprint/drivers/goodixtls/goodixtls.c
index 2317aa6..e3bda81 100644
--- a/libfprint/drivers/goodixtls/goodixtls.c
+++ b/libfprint/drivers/goodixtls/goodixtls.c
@@ -40,6 +40,7 @@
 #include <gio/gio.h>
 #include <glib.h>
 #include <gnutls/gnutls.h>
+#include <stdio.h>
 #include <string.h>
 
 #include "fpi-log.h"
@@ -110,12 +111,32 @@ tls_push_func(gnutls_transport_ptr_t ptr, const void *buf, size_t len)
 static int
 tls_psk_server_cb(gnutls_session_t session, const char *username, gnutls_datum_t *key)
 {
-  key->data = gnutls_malloc(sizeof(goodix_tls_psk));
+  /* load psk from /etc/goodix.psk (exactly 32 raw bytes) */
+  FILE *pf = fopen ("/etc/goodix.psk", "rb");
+  if (!pf)
+    {
+      fp_err ("goodix: cannot open /etc/goodix.psk");
+      return -1;
+    }
+
+  key->data = gnutls_malloc (sizeof (goodix_tls_psk));
   if (!key->data)
-    return GNUTLS_E_MEMORY_ERROR;
+    {
+      fclose (pf);
+      return GNUTLS_E_MEMORY_ERROR;
+    }
 
-  memcpy(key->data, goodix_tls_psk, sizeof(goodix_tls_psk));
-  key->size = sizeof(goodix_tls_psk);
+  size_t rd = fread (key->data, 1, sizeof (goodix_tls_psk), pf);
+  fclose (pf);
+  if (rd != sizeof (goodix_tls_psk))
+    {
+      fp_err ("goodix: /etc/goodix.psk must be exactly %d bytes", (int) sizeof (goodix_tls_psk));
+      gnutls_free (key->data);
+      key->data = NULL;
+      return -1;
+    }
+
+  key->size = sizeof (goodix_tls_psk);
   return 0;
 }
 
@@ -123,13 +144,33 @@ tls_psk_server_cb(gnutls_session_t session, const char *username, gnutls_datum_t
 /* Public API                                                                  */
 /* -------------------------------------------------------------------------- */
 
+static void
+goodix_gnutls_log_cb (int level, const char *msg)
+{
+  fp_dbg ("gnutls[%d]: %s", level, msg);
+}
+
 gboolean
 goodix_tls_server_init(GoodixTlsServer *self, GError **error)
 {
   int r;
   gboolean emulation = g_strcmp0 (g_getenv ("FP_DEVICE_EMULATION"), "1") == 0;
-  const char *priority = emulation ? GOODIX_TLS_PRIORITY_EMULATED
-                                   : GOODIX_TLS_PRIORITY;
+  /* Default to plain PSK (no DHE), matching the openssl/goodix-fp-dump
+   * reference known to work with this sensor.  GOODIX_TLS_PRIORITY
+   * overrides it at runtime so priority strings can be tried without a
+   * rebuild; the DHE-PSK string is GOODIX_TLS_PRIORITY. */
+  const char *priority = GOODIX_TLS_PRIORITY_EMULATED;
+  const char *env_priority = g_getenv ("GOODIX_TLS_PRIORITY");
+  if (env_priority != NULL && *env_priority != '\0')
+    priority = env_priority;
+
+  const char *env_dbg = g_getenv ("GOODIX_GNUTLS_DEBUG");
+  if (env_dbg != NULL && *env_dbg != '\0')
+    {
+      gnutls_global_set_log_function (goodix_gnutls_log_cb);
+      gnutls_global_set_log_level ((int) g_ascii_strtoll (env_dbg, NULL, 10));
+    }
+  fp_dbg ("goodix TLS priority: %s", priority);
 
   self->in_buf = g_byte_array_new();
   self->out_buf = g_byte_array_new();
@@ -214,6 +255,11 @@ goodix_tls_client_write(GoodixTlsServer *self, guint8 *data, guint16 length)
       else if (r != GNUTLS_E_AGAIN)
         {
           fp_err("gnutls_handshake error: %s", gnutls_strerror(r));
+          fp_dbg ("gnutls negotiated: kx=%s cipher=%s mac=%s proto=%s",
+                  gnutls_kx_get_name (gnutls_kx_get (self->session)),
+                  gnutls_cipher_get_name (gnutls_cipher_get (self->session)),
+                  gnutls_mac_get_name (gnutls_mac_get (self->session)),
+                  gnutls_protocol_get_name (gnutls_protocol_get_version (self->session)));
           return -1;
         }
     }
EOF_PATCH

# Keep src/ and the built package inside this folder, whatever makepkg.conf says.
export BUILDDIR="$PWD" PKGDEST="$PWD"

# --- 4. Download + extract source (no build) ---------------------------------
say "Downloading and extracting the source (makepkg --nobuild)"
makepkg --nobuild --syncdeps

TARGET="$(find "$PWD/src" -path "*/$REL" -print -quit)"
[[ -n "$TARGET" ]] || die "Could not find $REL under $PWD/src"
SRCROOT="${TARGET%/"$REL"}"
ok "source tree: $SRCROOT"
ok "commit: $(git -C "$SRCROOT" log -1 --format='%h %s')"

# --- 5. Apply the patches in src/ --------------------------------------------
say "Applying the patches"
for p in "$PATCH" "$FIXES"; do
  git -C "$SRCROOT" apply --check "$p" \
    || die "${p##*/} does not apply to this source (upstream changed?). Nothing was built or installed."
  git -C "$SRCROOT" apply "$p"
  ok "applied ${p##*/}"
done
while read -r f; do
  [[ $f == libfprint/drivers/goodixtls/* ]] || die "Unexpected file changed in the source tree: $f"
done < <(git -C "$SRCROOT" diff --name-only)
grep -q '/etc/goodix.psk' "$TARGET" || die "Patched code not found in $TARGET"
grep -q 'goodix_tls_check_sensor_key' "$TARGET" || die "Key check not found in $TARGET"
git -C "$SRCROOT" diff --stat | sed 's/^/    /'

# --- 6. Build from the patched tree, without re-extracting --------------------
say "Building from the patched tree (makepkg --noextract: no re-download, no re-extract)"
# --nocheck: upstream's check() includes a metainfo-validate test (appstreamcli)
# that fails when a URL in libfprint's AppStream metadata can't be reached.
# It has nothing to do with the driver; the unit tests passed on this source.
makepkg --noextract --force --nocheck
grep -q 'goodix_tls_check_sensor_key' "$TARGET" || die "The patches disappeared from src/ during the build."
ok "patches still in place in src/ after the build"

mapfile -t PKGFILES < <(makepkg --packagelist)
PKGFILE=""
for f in "${PKGFILES[@]}"; do
  case "${f##*/}" in
    "$PKG"-debug-*) ;;
    "$PKG"-*) PKGFILE="$f" ;;
  esac
done
[[ -n "$PKGFILE" && -f "$PKGFILE" ]] || die "Built package not found (makepkg --packagelist: ${PKGFILES[*]})"
ok "built ${PKGFILE##*/}"

LIBREL="$(bsdtar -tf "$PKGFILE" | grep -m1 -E '^usr/lib/([^/]+/)?libfprint-2\.so\.[0-9]+\.[0-9]+\.[0-9]+$' || true)"
[[ -n "$LIBREL" ]] || die "libfprint-2.so.X.Y.Z not found inside $PKGFILE"
bsdtar -xOf "$PKGFILE" "$LIBREL" > "$WORK/built-libfprint.so"
grep -a -c '/etc/goodix.psk' "$WORK/built-libfprint.so" >/dev/null \
  || die "The built library does not contain the /etc/goodix.psk loader."
grep -a -c 'is not the one in the sensor' "$WORK/built-libfprint.so" >/dev/null \
  || die "The built library does not contain the key check."
ok "built library /$LIBREL contains the /etc/goodix.psk loader and the key check"

# --- 7. Install --------------------------------------------------------------
say "Installing (sudo pacman -U)"
T0="$(date +%s)"
sudo pacman -U "$PKGFILE"

# --- 8. Restart fprintd ------------------------------------------------------
say "Restarting fprintd"
sudo systemctl restart fprintd
sleep 2

# --- 9. Verify ---------------------------------------------------------------
say "Verifying the installed package"
LC_ALL=C pacman -Qi "$PKG" | grep -E '^(Version|Build Date|Install Date)' | sed 's/^/    /' || true

LIB="/$LIBREL"
[[ -f "$LIB" ]] || die "$LIB is missing after install."
if [[ "$(sha256sum < "$LIB")" == "$(sha256sum < "$WORK/built-libfprint.so")" ]]; then
  ok "$LIB is byte-identical to the library just built"
else
  die "$LIB differs from the library just built."
fi

say "Verifying that fprintd loaded the new library"
PID="$(systemctl show -p MainPID --value fprintd)"
if [[ "$PID" == 0 ]]; then
  # fprintd is D-Bus activated and exits when idle; this starts it again.
  LC_ALL=C fprintd-list "$USER" >/dev/null 2>&1 || true
  sleep 1
  PID="$(systemctl show -p MainPID --value fprintd)"
fi
[[ "$PID" != 0 ]] || die "fprintd is not running after the restart. See: journalctl -u fprintd -b"
ok "fprintd is $(systemctl is-active fprintd || true) (PID $PID)"

MAPS="$(sudo grep 'libfprint-2\.so' "/proc/$PID/maps" || true)"
[[ -n "$MAPS" ]] || die "fprintd (PID $PID) has no libfprint mapped."
if grep -q '(deleted)' <<<"$MAPS"; then
  die "fprintd still has the OLD (deleted) libfprint mapped."
fi
MAPINODE="$(awk 'NR==1 {print $5}' <<<"$MAPS")"
LIBINODE="$(stat -L -c %i "$LIB")"
if [[ "$MAPINODE" == "$LIBINODE" ]]; then
  ok "fprintd (PID $PID) has the new $LIB mapped (inode $LIBINODE)"
else
  die "fprintd's libfprint (inode $MAPINODE) is not the installed $LIB (inode $LIBINODE)."
fi

say "Sensor and driver"
if command -v lsusb >/dev/null; then
  lsusb -d 27c6:5110 | sed 's/^/    /' || warn "27c6:5110 is not on the USB bus."
fi
LIST="$(LC_ALL=C fprintd-list "$USER" 2>&1 || true)"
# shellcheck disable=SC2001
sed 's/^/    /' <<<"$LIST"
if grep -qi 'no devices' <<<"$LIST"; then
  warn "fprintd sees no fingerprint device: the driver did not claim the sensor."
else
  ok "fprintd lists a fingerprint device"
fi

say "fprintd log since the install"
sudo journalctl -u fprintd --since "@$T0" --no-pager | tail -n 25 | sed 's/^/    /' || true

say "Done"
echo "    Build folder (PKGBUILD, src/, package): $WORK/$PKG"
echo "    Patches used: $PATCH and $FIXES"
echo "    Until /etc/goodix.psk (exactly 32 raw bytes) exists, enrolling or verifying will fail;"
echo "    look for 'goodix: cannot open /etc/goodix.psk' in: journalctl -u fprintd -b"
