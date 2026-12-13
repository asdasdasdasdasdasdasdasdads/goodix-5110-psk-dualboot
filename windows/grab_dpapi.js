// grab_dpapi.js  -- Frida hook for Goodix gfspi.dll DPAPI PSK capture
// Hooks the EXPORTED crypt32!CryptUnprotectData / CryptProtectData and reads
// their input/output/entropy buffers directly. Also hooks the internal
// entropy-derivation routine gfspi.dll+0x26fe0 to dump the entropy.
// NOTE: 0x26fe0 is specific to THIS gfspi.dll build; on another driver version you
// must find your own offset. The exported CryptUnprotectData hook below is
// version-independent and is what actually recovers the PSK.
//
// Why this works: the 32-byte TLS-PSK is stored in Goodix_Cache.bin as a DPAPI
// blob sealed with a 128-byte "optional entropy" that gfspi derives at runtime.
// When the driver starts it calls CryptUnprotectData(blob, entropy) -> PSK.
// We read the DECRYPTED output buffer = the PSK, in the clear. No offline step.

'use strict';

function toHex(ab) {
  if (!ab) return null;
  var u = new Uint8Array(ab);
  var s = '';
  for (var i = 0; i < u.length; i++) {
    var h = u[i].toString(16);
    s += (h.length < 2 ? '0' + h : h);
  }
  return s;
}

// DATA_BLOB { DWORD cbData; /*pad*/ BYTE* pbData; }  (x64: pbData at +8)
function readBlob(p) {
  if (!p || p.isNull()) return null;
  try {
    var n = p.readU32();
    var d = p.add(Process.pointerSize).readPointer();
    if (d.isNull() || n === 0 || n > 0x100000) return null;
    return d.readByteArray(n);
  } catch (e) { return null; }
}

function hookDPAPI() {
  var crypt32;
  try { crypt32 = Module.load('crypt32.dll'); }
  catch (e) { send({ tag: 'INFO', msg: 'could not load crypt32: ' + e }); return; }

  var pUn = crypt32.getExportByName('CryptUnprotectData');
  var pPr = crypt32.getExportByName('CryptProtectData');

  // BOOL CryptUnprotectData(pDataIn, ppszDescr, pOptionalEntropy, pvReserved,
  //                         pPrompt, dwFlags, pDataOut)
  // x64 args: [0]=rcx pDataIn [1]=rdx [2]=r8 entropy [3]=r9 [4..6]=stack; pDataOut=args[6]
  Interceptor.attach(pUn, {
    onEnter: function (args) {
      this.entropy = readBlob(args[2]);
      this.din = readBlob(args[0]);
      this.pout = args[6];
    },
    onLeave: function (ret) {
      var out = null;
      if (ret.toInt32() !== 0 && this.pout && !this.pout.isNull()) out = readBlob(this.pout);
      send({
        tag: 'UNSEAL',
        ok: ret.toInt32() !== 0,
        inlen: this.din ? this.din.byteLength : 0,
        entropy: toHex(this.entropy),
        out: toHex(out)
      });
    }
  });

  Interceptor.attach(pPr, {
    onEnter: function (args) {
      this.entropy = readBlob(args[2]);
      this.din = readBlob(args[0]);
    },
    onLeave: function (ret) {
      send({
        tag: 'SEAL',
        ok: ret.toInt32() !== 0,
        plaintext: toHex(this.din),   // the 32-byte PSK being sealed (if re-provisioning)
        entropy: toHex(this.entropy)
      });
    }
  });

  send({ tag: 'INFO', msg: 'crypt32 DPAPI hooks installed' });
}

// Internal 128-byte entropy KDF: gfspi.dll + 0x26fe0
// signature(outbuf=rcx, pLen=rdx, seed=r8, seedLen=r9d) ; *pLen==0x80 on return
function hookKDF() {
  var m = Process.findModuleByName('gfspi.dll');
  if (!m) return false;
  try {
    Interceptor.attach(m.base.add(0x26fe0), {
      onEnter: function (args) { this.out = args[0]; this.lenp = args[1]; },
      onLeave: function () {
        try {
          var n = this.lenp.readU32();
          if (n > 0 && n <= 0x200) send({ tag: 'KDF', len: n, entropy: toHex(this.out.readByteArray(n)) });
        } catch (e) { send({ tag: 'INFO', msg: 'kdf read err ' + e }); }
      }
    });
    send({ tag: 'INFO', msg: 'gfspi KDF hook installed @ base+0x26fe0 (' + m.base + ')' });
    return true;
  } catch (e) { send({ tag: 'INFO', msg: 'kdf hook err ' + e }); return false; }
}

hookDPAPI();
if (!hookKDF()) {
  // gfspi not loaded yet (fresh WUDFHost) -- retry briefly
  var tries = 0;
  var t = setInterval(function () {
    tries++;
    if (hookKDF() || tries > 100) clearInterval(t);
  }, 100);
}
