#!/usr/bin/env python3
# grab_dpapi.py -- attaches the Frida hook to WUDFHost (current + any that
# start) and captures the Goodix TLS-PSK the moment the driver unseals it.
#
#   pip install frida frida-tools
#   Run from an ADMIN terminal:  python grab_dpapi.py
#   Then force a fresh unseal (see GHIDRA_DPAPI_NOTES.md) -- disable+enable
#   the fingerprint sensor, or reboot with this already running.
#
# On a successful UNSEAL you'll get psk.bin (the 32-byte PSK) + entropy.bin.
# Copy psk.bin to Linux as /etc/goodix.psk (or feed candidates to goodix-key-hunt.py).

import frida, sys, time, os, binascii

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT_PATH = os.path.join(HERE, "grab_dpapi.js")
TARGET = "wudfhost.exe"

hooked = {}      # pid -> session
got_psk = False

def save(name, hexstr):
    data = binascii.unhexlify(hexstr)
    path = os.path.join(HERE, name)
    with open(path, "wb") as f:
        f.write(data)
    return path, len(data)

def on_message(message, data):
    global got_psk
    if message.get("type") == "error":
        print("  [js error]", message.get("description"))
        return
    p = message.get("payload", {})
    tag = p.get("tag")
    if tag == "INFO":
        print("  [info]", p.get("msg"))
    elif tag == "KDF":
        print("  [KDF] %d-byte entropy: %s" % (p["len"], p["entropy"]))
        if p.get("entropy"):
            path, n = save("entropy.bin", p["entropy"])
            print("        -> saved %s (%d bytes)" % (path, n))
    elif tag == "UNSEAL":
        print("\n==================== DPAPI UNSEAL ====================")
        print("  ok=%s  inlen=%d" % (p.get("ok"), p.get("inlen")))
        if p.get("entropy"):
            path, n = save("entropy.bin", p["entropy"])
            print("  entropy (%d bytes): %s" % (n, p["entropy"]))
        out = p.get("out")
        if out:
            path, n = save("psk_unsealed.bin", out)
            print("  DECRYPTED (%d bytes): %s" % (n, out))
            # If it's exactly 32 bytes, that's the PSK. If longer, there may be
            # an AES layer (key '123GOODIX' padded to 16) -- note it and keep raw.
            if n == 32:
                save("psk.bin", out)
                print("  >>> 32-byte PSK saved to psk.bin  <<<")
                got_psk = True
            else:
                print("  (unsealed %d bytes -- not 32; may need the AES unwrap. Raw kept.)" % n)
        print("======================================================\n")
    elif tag == "SEAL":
        print("\n[SEAL] re-provision seen. plaintext=%s" % p.get("plaintext"))
        if p.get("plaintext") and len(p["plaintext"]) == 64:
            save("psk.bin", p["plaintext"])
            print("  >>> 32-byte PSK (from seal) saved to psk.bin <<<")
            got_psk = True

def hook(pid):
    try:
        session = frida.attach(pid)
    except Exception as e:
        return False
    try:
        with open(SCRIPT_PATH, "r") as f:
            src = f.read()
        script = session.create_script(src)
        script.on("message", on_message)
        script.load()
        hooked[pid] = session
        print("[+] hooked %s pid=%d" % (TARGET, pid))
        return True
    except Exception as e:
        print("[!] attach ok but script failed on pid %d: %s" % (pid, e))
        try: session.detach()
        except: pass
        return False

def main():
    if not os.path.exists(SCRIPT_PATH):
        print("missing", SCRIPT_PATH); sys.exit(1)
    dev = frida.get_local_device()
    print("Watching for %s (hooking current + new). Ctrl+C to stop.\n" % TARGET)
    print("Now DISABLE then ENABLE the fingerprint sensor to force a fresh unseal.\n")
    while True:
        try:
            for proc in dev.enumerate_processes():
                if proc.name.lower() == TARGET and proc.pid not in hooked:
                    hook(proc.pid)
            # drop dead sessions
            for pid in list(hooked):
                # frida raises if process gone; cheap liveness check
                pass
            time.sleep(0.02)
        except KeyboardInterrupt:
            print("\nbye"); break
        except Exception as e:
            time.sleep(0.1)

if __name__ == "__main__":
    main()
