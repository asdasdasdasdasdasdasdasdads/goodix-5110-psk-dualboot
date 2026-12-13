#!/usr/bin/env python3
"""
goodix-tls-openssl-test.py  --  does the sensor's TLS-PSK handshake succeed with
YOUR key when the TLS server is openssl (not libfprint's GnuTLS)?

It reuses goodix-fp-dump's NON-DESTRUCTIVE path only (init_device + run_driver's
activation), bridges the TLS handshake to a local `openssl s_server` started with
the 32-byte key from /etc/goodix.psk, and then STOPS right after the handshake —
before any image transfer — and reports openssl's own verdict (captured from
`openssl s_server -state`). It never calls main()/erase/flash, so nothing on the
sensor is written or flashed.

SUCCEEDED  -> your key is correct and accepted; the libfprint failure is
              GnuTLS-specific.
FAILED     -> openssl rejected the handshake too; the key/firmware is the issue.

Run as root, fprintd stopped, from inside your goodix-fp-dump folder:
    sudo systemctl stop fprintd
    cd ~/goodix-fp-dump
    sudo ~/gfp-venv/bin/python "/path/to/goodix-5110-psk-dualboot/scripts/goodix-tls-openssl-test.py"
"""

import os
import signal
import subprocess as _sp
import sys
import tempfile
import time

sys.path.insert(0, os.getcwd())

try:
    import goodix          # noqa: F401
    import protocol        # noqa: F401
    import tool
    import driver_51x0
except ImportError as e:
    sys.exit("Run this from inside your goodix-fp-dump folder with its venv "
             f"python (import failed: {e}).")

PSK_PATH = "/etc/goodix.psk"
PRODUCT = 0x5110
TIMEOUT_S = 30

_LOG_PATH = os.path.join(tempfile.gettempdir(), "goodix_openssl_state.log")
_log_fh = []             # keep the file object alive for the openssl child
_real_popen = _sp.Popen


def _wrap_popen(args, *a, **kw):
    """Launch openssl with -state, redirecting its output to a file we can read."""
    if isinstance(args, list) and args and args[0] == "openssl":
        args = ["stdbuf", "-oL", "-eL"] + [x for x in args if x != "-quiet"] + ["-state"]
        fh = open(_LOG_PATH, "w+b")
        _log_fh.append(fh)
        kw["stdout"] = fh
        kw["stderr"] = _sp.STDOUT
    return _real_popen(args, *a, **kw)


class _Bridged(Exception):
    def __init__(self, log, err):
        self.log = log
        self.err = err


_real_connect = tool.connect_device


def _connect(device, tls_client):
    err = None
    try:
        _real_connect(device, tls_client)             # relay the handshake
    except Exception as e:                            # bridge may trip; capture anyway
        err = e
    time.sleep(0.3)                                   # let openssl flush its state
    try:
        log = open(_LOG_PATH, "rb").read()
    except Exception:
        log = b""
    raise _Bridged(log, err)                          # stop before image transfer


def main():
    try:
        key = open(PSK_PATH, "rb").read()
    except OSError as e:
        sys.exit(f"Cannot read {PSK_PATH}: {e}")
    if len(key) != 32:
        sys.exit(f"{PSK_PATH} must be exactly 32 bytes (is {len(key)}).")

    driver_51x0.PSK = key
    driver_51x0.subprocess.Popen = _wrap_popen
    tool.connect_device = _connect

    def on_alarm(signum, frame):
        raise TimeoutError(f"no result within {TIMEOUT_S}s")
    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(TIMEOUT_S)

    print(f"Using key from {PSK_PATH} (32 bytes). Opening sensor + handshake via openssl...")
    try:
        device = driver_51x0.init_device(PRODUCT)
        driver_51x0.run_driver(device)
        print("RESULT: handshake bridge did not trigger (unexpected).")
    except _Bridged as b:
        text = b.log.decode("latin1", "replace").strip()
        low = text.lower()
        ok = ("write finished" in low) or ("negotiation finished successfully" in low) \
            or ("cipher is" in low and "cipher is (none)" not in low)
        bad = any(s in low for s in (
            "no shared cipher", "alert", "decryption failed", "bad record mac",
            "sslv3 alert", "ssl routines", "error:", "handshake failure"))
        print("\n---- openssl handshake log ----")
        print(text or "(openssl produced no state output)")
        print("-------------------------------")
        if b.err is not None:
            print(f"(bridge note: {type(b.err).__name__}: {b.err})")
        if ok and not bad:
            print("RESULT: TLS HANDSHAKE SUCCEEDED with your key (openssl accepted it).")
            print("        => key is correct; the libfprint failure is GnuTLS-specific.")
        elif bad:
            print("RESULT: TLS HANDSHAKE FAILED — openssl rejected it (see log).")
            print("        => same key fails with a second TLS stack; points back at")
            print("           the key value or the 12118 firmware, not GnuTLS.")
        else:
            print("RESULT: INCONCLUSIVE — openssl state not captured; see log above.")
    except TimeoutError as e:
        print(f"\nRESULT: TIMEOUT ({e}). If 'enable_chip' never answered this is the")
        print("        startup wedge — re-wake the sensor (fresh from Windows) and retry.")
    except Exception as e:
        print(f"\nRESULT: ERROR: {type(e).__name__}: {e}")
    finally:
        signal.alarm(0)
        for fh in _log_fh:            # openssl itself is terminated by run_driver
            try:
                fh.close()
            except Exception:
                pass
    print("\nNothing was written or flashed to the sensor.")


if __name__ == "__main__":
    main()
