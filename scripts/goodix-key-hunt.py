#!/usr/bin/env python3
"""
goodix-key-hunt.py  --  find the TLS-PSK the 27c6:5110 sensor actually uses, by
testing candidate 32-byte keys against it with openssl as the TLS server, and
installing the winner to /etc/goodix.psk automatically.

Two modes:
  (default)  derive candidates from the current /etc/goodix.psk and try them.
  FILE arg   read candidates from FILE: one 64-char hex key per line
             (lines starting with # ignored). Use this for keys you work out
             on the Windows side.

It reuses goodix-fp-dump's NON-DESTRUCTIVE path only (init_device + run_driver's
activation + TLS bridge). It never calls main()/erase/flash, so nothing on the
sensor is written or flashed. The ONLY thing it writes anywhere is /etc/goodix.psk
-- and only when a candidate's handshake succeeds.

Each failed TLS handshake can leave the sensor wedged (it stops answering 0x96).
If that happens mid-run the tool saves its place; re-wake the sensor (fresh from a
Windows session) and run it again -- it resumes at the next untested candidate.

Candidate KEY BYTES are never printed; only transform names / line numbers are.

Run as root, fprintd stopped, from inside your goodix-fp-dump folder:
    sudo systemctl stop fprintd
    cd ~/goodix-fp-dump
    sudo ~/gfp-venv/bin/python "/path/to/goodix-5110-psk-dualboot/scripts/goodix-key-hunt.py"
    # or, with your own candidates:
    sudo ~/gfp-venv/bin/python "/path/to/goodix-5110-psk-dualboot/scripts/goodix-key-hunt.py" mykeys.txt
"""

import hashlib
import hmac
import os
import signal
import struct
import subprocess as _sp
import sys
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
RESUME_FILE = "/tmp/goodix_keyhunt_resume"
LOG_PATH = "/tmp/goodix_openssl_state.log"
PER_CANDIDATE_TIMEOUT = 20

_log_fh = []
_real_popen = _sp.Popen


def _wrap_popen(args, *a, **kw):
    if isinstance(args, list) and args and args[0] == "openssl":
        args = ["stdbuf", "-oL", "-eL"] + [x for x in args if x != "-quiet"] + ["-state"]
        fh = open(LOG_PATH, "w+b")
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
        _real_connect(device, tls_client)
    except Exception as e:
        err = e
    time.sleep(0.3)
    try:
        log = open(LOG_PATH, "rb").read()
    except Exception:
        log = b""
    raise _Bridged(log, err)


def _handshake_ok(log_bytes):
    low = log_bytes.decode("latin1", "replace").lower()
    ok = ("write finished" in low) or ("negotiation finished successfully" in low) \
        or ("cipher is" in low and "cipher is (none)" not in low)
    bad = any(s in low for s in (
        "no shared cipher", "alert", "decryption failed", "bad record mac",
        "sslv3 alert", "ssl routines", "error:", "handshake failure"))
    return ok and not bad


def _sha(b):
    return hashlib.sha256(b).digest()


def derived_candidates(k):
    """Plausible transforms of the stored key -> 32 bytes each. Guesses only."""
    lp = struct.pack(">H", len(k)) + k
    cands = [
        ("all-zeros (command-channel PSK?)", bytes(32)),
        ("raw", k),
        ("sha256(k)", _sha(k)),
        ("sha256(k) reversed", _sha(k)[::-1]),
        ("k reversed", k[::-1]),
        ("sha256(k reversed)", _sha(k[::-1])),
        ("sha256(len16||k)", _sha(lp)),
        ("sha256((len16||k)*2)", _sha(lp * 2)),
        ("sha256(k||k)", _sha(k + k)),
        ("hmac_sha256(k, empty)", hmac.new(k, b"", hashlib.sha256).digest()),
        ("hmac_sha256(zero32, k)", hmac.new(b"\x00" * 32, k, hashlib.sha256).digest()),
        ("sha256(k||zero32)", _sha(k + b"\x00" * 32)),
    ]
    # keep only 32-byte, de-duplicated
    seen, out = set(), []
    for name, c in cands:
        if len(c) == 32 and c not in seen:
            seen.add(c)
            out.append((name, c))
    return out


def file_candidates(path):
    out = []
    for n, line in enumerate(open(path), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            b = bytes.fromhex(line)
        except ValueError:
            print(f"  (skipping line {n}: not hex)")
            continue
        if len(b) != 32:
            print(f"  (skipping line {n}: {len(b)} bytes, need 32)")
            continue
        out.append((f"line {n}", b))
    return out


def load_resume():
    try:
        return int(open(RESUME_FILE).read().strip())
    except Exception:
        return 0


def save_resume(i):
    try:
        open(RESUME_FILE, "w").write(str(i))
    except Exception:
        pass


def main():
    try:
        base = open(PSK_PATH, "rb").read()
    except OSError as e:
        sys.exit(f"Cannot read {PSK_PATH}: {e}")

    if len(sys.argv) > 1:
        cands = file_candidates(sys.argv[1])
        src = f"file {sys.argv[1]}"
    else:
        if len(base) != 32:
            sys.exit(f"{PSK_PATH} must be 32 bytes to derive candidates (is {len(base)}).")
        cands = derived_candidates(base)
        src = "derived from current key"
    if not cands:
        sys.exit("No usable candidates.")

    start = load_resume()
    if start >= len(cands):
        start = 0
        save_resume(0)
    print(f"{len(cands)} candidate(s) ({src}); starting at #{start + 1}.")

    driver_51x0.subprocess.Popen = _wrap_popen
    tool.connect_device = _connect

    def on_alarm(signum, frame):
        raise TimeoutError("per-candidate timeout")
    signal.signal(signal.SIGALRM, on_alarm)

    print("Opening sensor...")
    try:
        device = driver_51x0.init_device(PRODUCT)
    except Exception as e:
        save_resume(start)
        print(f"\nSensor did not open ({type(e).__name__}: {e}).")
        print("That's the startup wedge. Re-wake from a Windows session and re-run; "
              f"it will resume at candidate #{start + 1}.")
        return

    for i in range(start, len(cands)):
        name, cand = cands[i]
        print(f"[{i + 1}/{len(cands)}] {name} ...", flush=True)
        driver_51x0.PSK = cand
        _log_fh.clear()
        signal.alarm(PER_CANDIDATE_TIMEOUT)
        try:
            driver_51x0.run_driver(device)
            signal.alarm(0)
            print("   (no handshake result -- unexpected)")
            save_resume(i + 1)
        except _Bridged as b:
            signal.alarm(0)
            if _handshake_ok(b.log):
                with open(PSK_PATH, "wb") as f:
                    f.write(cand)
                save_resume(0)
                print(f"\n*** MATCH: '{name}' completed the TLS handshake. ***")
                print(f"*** Written to {PSK_PATH}. Now: sudo systemctl restart fprintd "
                      "&& fprintd-enroll ***")
                return
            print("   no match")
            save_resume(i + 1)
            time.sleep(0.5)          # let the port + sensor settle before next try
            continue
        except Exception as e:
            signal.alarm(0)
            save_resume(i)           # this candidate wasn't actually tested
            print(f"\nSensor stopped responding at candidate #{i + 1} "
                  f"({type(e).__name__}: {e}).")
            print("That's the startup wedge, not a verdict on this key. Re-wake from a "
                  f"Windows session and re-run; it resumes at candidate #{i + 1}.")
            return
        finally:
            for fh in _log_fh:
                try:
                    fh.close()
                except Exception:
                    pass

    save_resume(0)
    print("\nNo candidate matched. "
          + ("Try a file of candidates from the Windows-side analysis."
             if len(sys.argv) == 1 else "None of the supplied keys worked."))
    print("Nothing was flashed to the sensor.")


if __name__ == "__main__":
    main()
