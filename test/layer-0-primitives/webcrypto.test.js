// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.webcrypto (W3C SubtleCrypto engine).
 * Oracle: SHA known-answer vectors; sign/verify round-trips across the
 * classical AND post-quantum algorithm set; cross-verification with
 * Node's native crypto (an independent implementation path).
 */

var cryptoTap = require("../helpers/crypto-tap");
var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var nodeCrypto = require("node:crypto");
function code(fn) { return fn().then(function () { return "NO-THROW"; }, function (e) { return e.code; }); }
function hex(ab) { return Buffer.from(ab).toString("hex"); }

var subtle = pki.webcrypto.subtle;

async function testRandom() {
  var a = new Uint8Array(16);
  var r = pki.webcrypto.getRandomValues(a);
  check("getRandomValues returns the same array", r === a);
  check("getRandomValues filled (not all-zero)", a.some(function (x) { return x !== 0; }));
  check("randomUUID shape", /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(pki.webcrypto.randomUUID()));
  check("getRandomValues rejects >64KiB", (await code(async function () { pki.webcrypto.getRandomValues(new Uint8Array(65537)); })) === "webcrypto/data");
  check("getRandomValues rejects Float64Array", (await code(async function () { pki.webcrypto.getRandomValues(new Float64Array(4)); })) === "webcrypto/data");
  // A detached-backed view must fail closed as a typed error, not a raw TypeError.
  //
  // This is a deliberate divergence from the platform, recorded here so it is not "fixed" toward
  // it later. A detached store measures zero bytes, so `node:crypto`'s getRandomValues treats the
  // call as a no-op and hands the array back: the caller asked for randomness, received none, and
  // is told nothing. Refusing says which argument was unusable. Handing back an unfilled buffer
  // from a randomness call is the shape a caller then uses as a key.
  check("getRandomValues rejects a detached-backed view", (await code(async function () {
    var u = new Uint8Array(8); structuredClone(u.buffer, { transfer: [u.buffer] });
    pki.webcrypto.getRandomValues(u);
  })) === "webcrypto/data");
  // ...and a genuinely empty array is not that case: it holds a live store, asks for no bytes, and
  // comes back as itself, which is what the platform does too.
  var empty = new Uint8Array(0);
  check("while a zero-length view is returned unchanged",
        pki.webcrypto.getRandomValues(empty) === empty);
  // The ceiling is measured on the array's own bytes. `byteLength` is an accessor on the shared
  // typed-array prototype, so a caller's subclass answers it: one reporting 0 passed the ceiling
  // while the fill wrote the array's real length, which bypasses the bound rather than meeting it.
  check("getRandomValues measures the ceiling past a lying byteLength", (await code(async function () {
    var Lying = class extends Uint8Array { get byteLength() { return 0; } };
    pki.webcrypto.getRandomValues(new Lying(65537));
  })) === "webcrypto/data");
  // ...and a subclass within the ceiling is still filled, so the fix refuses no legitimate array.
  var Sub = class extends Uint8Array { get byteLength() { return 0; } };
  var subject = new Sub(16);
  pki.webcrypto.getRandomValues(subject);
  check("while a subclass within the ceiling is still filled",
        Array.prototype.some.call(subject, function (x) { return x !== 0; }));
  // A view over shared memory is a write TARGET here, and the caller chose that memory. The
  // input-side refusal answers a different question -- bytes another thread can rewrite after they
  // have been checked cannot be checked -- and applying it here made a supported W3C call an error
  // for worker and shared-memory callers, where the platform fills the same view.
  var sharedBytes = new Uint8Array(new SharedArrayBuffer(16));
  pki.webcrypto.getRandomValues(sharedBytes);
  check("getRandomValues fills a view over shared memory",
        Array.prototype.some.call(sharedBytes, function (x) { return x !== 0; }));
  var sharedWords = new Int32Array(new SharedArrayBuffer(16));
  pki.webcrypto.getRandomValues(sharedWords);
  check("...whatever integer width it is",
        Array.prototype.some.call(sharedWords, function (x) { return x !== 0; }));
}

async function testDigest() {
  var abc = Buffer.from("abc");
  check("SHA-256(abc)", hex(await subtle.digest("SHA-256", abc)) === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("SHA-1(abc) [legacy compat]", hex(await subtle.digest("SHA-1", abc)) === "a9993e364706816aba3e25717850c26c9cd0d89d");
  check("SHA-512(abc) length", (await subtle.digest("SHA-512", abc)).byteLength === 64);
  check("SHA3-256(abc)", hex(await subtle.digest("SHA3-256", abc)) === "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

  // FIPS 202 extendable-output functions, as message digests. The output length is fixed
  // by the NAME (RFC 8702 sec. 4: SHAKE128 32 bytes, SHAKE256 64) rather than chosen by the
  // caller, so the length assertions are load-bearing -- a SHAKE256 squeezed to 32 bytes is
  // a different digest, and the composite Ed448 arm signs over exactly these bytes.
  check("SHAKE128(abc) [RFC 8702 32-byte output]",
    hex(await subtle.digest("SHAKE128", abc)) === "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
  check("SHAKE256(abc) [RFC 8702 64-byte output]",
    hex(await subtle.digest("SHAKE256", abc)) === "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4");
  check("SHAKE128 output is 32 bytes", (await subtle.digest("SHAKE128", abc)).byteLength === 32);
  check("SHAKE256 output is 64 bytes", (await subtle.digest("SHAKE256", abc)).byteLength === 64);
  // _toBuf must surface a detached-backed BufferSource as a typed webcrypto/data
  // error, not a raw TypeError from Buffer.from -- for both a view and a raw
  // ArrayBuffer whose backing store was transferred away.
  check("digest rejects a detached-backed view", (await code(async function () {
    var u = new Uint8Array(8); structuredClone(u.buffer, { transfer: [u.buffer] });
    await subtle.digest("SHA-256", u);
  })) === "webcrypto/data");
  check("digest rejects a detached ArrayBuffer", (await code(async function () {
    var ab = new ArrayBuffer(8); structuredClone(ab, { transfer: [ab] });
    await subtle.digest("SHA-256", ab);
  })) === "webcrypto/data");
  // A detached-backed BUFFER reads as zero-length: without the guard, digest
  // would silently hash EMPTY (a fail-OPEN, not a throw). It must fail closed.
  check("digest rejects a detached Buffer (fail-open guard)", (await code(async function () {
    var ab = new ArrayBuffer(8); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    await subtle.digest("SHA-256", b);
  })) === "webcrypto/data");
}

async function _signVerify(genAlg, signAlg, usages) {
  var kp = await subtle.generateKey(genAlg, true, usages || ["sign", "verify"]);
  var data = Buffer.from("the bytes that were signed");
  var sig = await subtle.sign(signAlg || genAlg, kp.privateKey, data);
  var ok = await subtle.verify(signAlg || genAlg, kp.publicKey, sig, data);
  var tampered = await subtle.verify(signAlg || genAlg, kp.publicKey, sig, Buffer.from("different bytes entirely!!"));
  return { kp: kp, sig: sig, ok: ok, tampered: tampered, data: data };
}

async function testClassicalSign() {
  var ec = await _signVerify({ name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", hash: "SHA-256" });
  check("ECDSA P-256 verifies", ec.ok === true);
  check("ECDSA P-256 rejects tamper", ec.tampered === false);
  // Cross-verify with Node native (independent path): export SPKI, verify P1363 sig.
  var spki = await subtle.exportKey("spki", ec.kp.publicKey);
  var nativeKey = nodeCrypto.createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  check("ECDSA sig cross-verifies with node native", nodeCrypto.verify("sha256", ec.data, { key: nativeKey, dsaEncoding: "ieee-p1363" }, Buffer.from(ec.sig)));

  var ed = await _signVerify({ name: "Ed25519" });
  check("Ed25519 verifies + rejects tamper", ed.ok === true && ed.tampered === false);

  var pss = await _signVerify({ name: "RSA-PSS", modulusLength: 2048, hash: "SHA-256" }, { name: "RSA-PSS", saltLength: 32 });
  check("RSA-PSS verifies + rejects tamper", pss.ok === true && pss.tampered === false);

  var pkcs1 = await _signVerify({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, hash: "SHA-256" });
  check("RSASSA-PKCS1-v1_5 verifies + rejects tamper", pkcs1.ok === true && pkcs1.tampered === false);

  // issue #120: a CryptoKey emits the WebCrypto-REGISTERED casing on algorithm.name (lowercase v, mixed-case
  // Ed), not the internal upper-cased matching form -- so a consumer comparing it to a certificate key
  // algorithm (e.g. the x509 signer) matches. Regressed if _stdName is not applied on emit.
  check("#120 RSASSA-PKCS1-v1_5 emits the standard-cased algorithm.name", pkcs1.kp.privateKey.algorithm.name === "RSASSA-PKCS1-v1_5" && pkcs1.kp.publicKey.algorithm.name === "RSASSA-PKCS1-v1_5");
  check("#120 Ed25519 keeps its standard mixed-case algorithm.name", ed.kp.privateKey.algorithm.name === "Ed25519");
  var pkcs1Spki = Buffer.from(await subtle.exportKey("spki", pkcs1.kp.publicKey));
  var imp120 = await subtle.importKey("spki", pkcs1Spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
  check("#120 importKey RSASSA-PKCS1-v1_5 emits the standard-cased algorithm.name", imp120.algorithm.name === "RSASSA-PKCS1-v1_5");

  // #61 key-attribute-reread: a CryptoKey's algorithm is FROZEN, so a caller cannot change the hash a
  // signature is computed under after the key is minted. This engine reads key.algorithm.hash live when
  // it signs, so a mutable one would let the hash validated against a header algorithm differ from the
  // hash the signature is then computed under -- a validate-then-act mismatch. A W3C CryptoKey's
  // [[algorithm]] is immutable for this reason; a COPY is frozen so the caller's params object is not.
  var frozenKey = pkcs1.kp.privateKey;
  var hashName = function (a) { return typeof a.hash === "string" ? a.hash : (a.hash && a.hash.name); };
  check("#61 key.algorithm is frozen", Object.isFrozen(frozenKey.algorithm));
  var hashBefore = hashName(frozenKey.algorithm);
  check("#61 the RSASSA key's bound hash is SHA-256", hashBefore === "SHA-256");
  try { frozenKey.algorithm.hash = "SHA-512"; } catch (_e) { /* frozen algorithm: TypeError under strict mode */ }
  try { if (frozenKey.algorithm.hash && typeof frozenKey.algorithm.hash === "object") frozenKey.algorithm.hash.name = "SHA-512"; } catch (_e) { /* frozen hash */ }
  check("#61 mutating key.algorithm.hash is inert (the bound hash is unchanged)", hashName(frozenKey.algorithm) === "SHA-256");
  // The PROPERTY must be non-writable too: freezing only the object still lets a caller SWAP it whole
  // (key.algorithm = {...}) from a microtask during a signing await, recreating the mismatch. Defined
  // non-writable, the assignment is inert (silent in sloppy mode, a TypeError under strict), so the
  // bound hash still holds -- and the property cannot be redefined either (non-configurable).
  try { frozenKey.algorithm = { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-512" } }; } catch (_e) { /* non-writable */ }
  check("#61 replacing key.algorithm wholesale is inert (the property is non-writable)", hashName(frozenKey.algorithm) === "SHA-256");
  check("#61 key.algorithm cannot be redefined (non-configurable)",
        !Object.getOwnPropertyDescriptor(frozenKey, "algorithm").configurable);
  check("#61 an imported key's algorithm is frozen too", Object.isFrozen(imp120.algorithm));
}

async function testPqcSign() {
  for (var lvl of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128F", "SLH-DSA-SHAKE-256F"]) {
    var r = await _signVerify({ name: lvl });
    check(lvl + " verifies + rejects tamper (PQC)", r.ok === true && r.tampered === false);
  }
  // A PQC private key exports as a JWK and must come back as one. These are `kty: "AKP"` and
  // carry the private half in `priv` (RFC 9794 / the AKP registration), not the `d` an EC or OKP
  // JWK uses -- so a private-half test written for `d` reads every PQC private JWK as public.
  // The re-import then yields a PUBLIC key that still announces `usages: ["sign"]`, which cannot
  // sign, and forces `extractable` true even where the caller asked for false: a key the caller
  // asked to be unextractable, holding no private half, that reports it can sign.
  for (var pqcAlg of ["ML-DSA-65", "SLH-DSA-SHA2-128F"]) {
    var pqcKp = await subtle.generateKey({ name: pqcAlg }, true, ["sign", "verify"]);
    var privJwk = await subtle.exportKey("jwk", pqcKp.privateKey);
    check(pqcAlg + " private JWK carries the private half in `priv` (kty AKP)",
      privJwk.kty === "AKP" && typeof privJwk.priv === "string" && privJwk.priv.length > 0);
    var back = await subtle.importKey("jwk", privJwk, { name: pqcAlg }, false, ["sign"]);
    check(pqcAlg + " a private JWK re-imports AS a private key",
      back.type === "private");
    check(pqcAlg + " ...honoring the extractable the caller asked for",
      back.extractable === false);
    // The round-tripped key must actually SIGN -- the point of keeping the private half.
    var pqcData = Buffer.from("pqc jwk round-trip");
    var pqcSig = await subtle.sign({ name: pqcAlg }, back, pqcData);
    check(pqcAlg + " ...and the re-imported key produces a signature the public half verifies",
      await subtle.verify({ name: pqcAlg }, pqcKp.publicKey, pqcSig, pqcData));
    // The PUBLIC JWK still imports as public -- this narrows the private case only.
    var pubJwk = await subtle.exportKey("jwk", pqcKp.publicKey);
    check(pqcAlg + " a public JWK still re-imports as a public key",
      (await subtle.importKey("jwk", pubJwk, { name: pqcAlg }, true, ["verify"])).type === "public");
  }

  // ML-KEM: key generation + SPKI export.
  var kem = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["decapsulateBits"]);
  check("ML-KEM-768 key generation + SPKI export", (await subtle.exportKey("spki", kem.publicKey)).byteLength > 0);

  // ML-KEM encapsulateBits / decapsulateBits (FIPS 203, over Node's KEM primitive).
  for (var kemSet of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) {
    var kkp = await subtle.generateKey({ name: kemSet }, true, ["encapsulateBits", "decapsulateBits"]);
    var enc = await subtle.encapsulateBits({ name: kemSet }, kkp.publicKey);
    var ss2 = await subtle.decapsulateBits({ name: kemSet }, kkp.privateKey, enc.ciphertext);
    check(kemSet + " encapsulateBits/decapsulateBits round-trip to the same shared key",
      enc.sharedKey.byteLength === 32 && Buffer.from(ss2).equals(Buffer.from(enc.sharedKey)));
  }
  var kp768 = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var e768 = await subtle.encapsulateBits({ name: "ML-KEM-768" }, kp768.publicKey);
  check("encapsulateBits rejects a private (decapsulation) key -> invalid-access",
    (await code(function () { return subtle.encapsulateBits({ name: "ML-KEM-768" }, kp768.privateKey); })) === "webcrypto/invalid-access");
  check("decapsulateBits rejects a public key -> invalid-access",
    (await code(function () { return subtle.decapsulateBits({ name: "ML-KEM-768" }, kp768.publicKey, e768.ciphertext); })) === "webcrypto/invalid-access");
  // FIPS 203 sec. 7.3: the ciphertext-length check is the one per-execution input check the
  // decapsulating party owes, so the engine performs it and names it -- a direct caller gets the
  // real reason rather than a generic operation failure, and a future composite-KEM or HPKE
  // consumer inherits the check instead of having to remember it.
  check("decapsulateBits rejects a wrong-length ciphertext, naming the reason",
    (await code(function () { return subtle.decapsulateBits({ name: "ML-KEM-768" }, kp768.privateKey, Buffer.alloc(100)); })) === "webcrypto/bad-kem-ciphertext");
  // The cross-parameter-set case: 1568 octets is a VALID ML-KEM-1024 ciphertext, and wrong here.
  // A check written as "too short" rather than "not this parameter set's length" would miss it.
  check("decapsulateBits rejects an ML-KEM-1024-length ciphertext under an ML-KEM-768 key",
    (await code(function () { return subtle.decapsulateBits({ name: "ML-KEM-768" }, kp768.privateKey, Buffer.alloc(1568)); })) === "webcrypto/bad-kem-ciphertext");
  check("encapsulateBits/decapsulateBits reject a non-ML-KEM algorithm -> not-supported",
    (await code(function () { return subtle.encapsulateBits({ name: "AES-GCM" }, kp768.publicKey); })) === "webcrypto/not-supported");
  check("generateKey rejects an inherited-property algorithm name (toString) -> not-supported",
    (await code(function () { return subtle.generateKey({ name: "toString" }, true, ["sign", "verify"]); })) === "webcrypto/not-supported");
  check("generateKey rejects an inherited-property namedCurve (constructor) -> not-supported",
    (await code(function () { return subtle.generateKey({ name: "ECDSA", namedCurve: "constructor" }, true, ["sign", "verify"]); })) === "webcrypto/not-supported");
  // FO implicit rejection: a right-length tampered ciphertext decapsulates to a DIFFERENT
  // (pseudo-random) shared key, never a throw -- the property the CMS uniform verdict relies on.
  var ssGarbage = await subtle.decapsulateBits({ name: "ML-KEM-768" }, kp768.privateKey, Buffer.alloc(1088, 0xAB));
  check("decapsulateBits implicit-rejects a tampered ciphertext (pseudo-random SS, no throw)",
    ssGarbage.byteLength === 32 && !Buffer.from(ssGarbage).equals(Buffer.from(e768.sharedKey)));

  // X9.63 single-step KDF (ANSI-X9.63 / SEC1 sec. 3.6.1) -- the RFC 5753 kari KEK derivation.
  // NIST CAVP ANS-X9.63-2001 SHA-256 known-answer vectors, driven through the deriveBits surface.
  var x9Z = Buffer.from("96c05619d56c328ab95fe84b18264b08725b85e33fd34f08", "hex");
  var x9Key = await subtle.importKey("raw", x9Z, { name: "X963KDF" }, false, ["deriveBits"]);
  check("X963KDF SHA-256 (no SharedInfo, 128-bit) matches the NIST CAVP vector",
    Buffer.from(await subtle.deriveBits({ name: "X963KDF", hash: "SHA-256", info: Buffer.alloc(0) }, x9Key, 128)).toString("hex") === "443024c3dae66b95e6f5670601558f71");
  var x9Z2 = Buffer.from("22518b10e70f2a3f243810ae3254139efbee04aa57c7af7d", "hex");
  var x9Key2 = await subtle.importKey("raw", x9Z2, { name: "X963KDF" }, false, ["deriveBits"]);
  check("X963KDF SHA-256 (with SharedInfo, 256-bit) matches the NIST CAVP vector",
    Buffer.from(await subtle.deriveBits({ name: "X963KDF", hash: "SHA-256", info: Buffer.from("75eef81aa3041e33b80971203d2c0c52", "hex") }, x9Key2, 256)).toString("hex") === "c498af77161cc59f2962b9a713e2b215152d139766ce34a776df11866a69bf2e");
}

async function testImportExport() {
  var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  var spki = await subtle.exportKey("spki", kp.publicKey);
  var pub2 = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"]);
  var data = Buffer.from("round-trip");
  var sig = await subtle.sign({ name: "ECDSA", hash: "SHA-384" }, kp.privateKey, data);
  check("SPKI export/import round-trips (verify)", await subtle.verify({ name: "ECDSA", hash: "SHA-384" }, pub2, sig, data));

  var pkcs8 = await subtle.exportKey("pkcs8", kp.privateKey);
  var priv2 = await subtle.importKey("pkcs8", pkcs8, { name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
  check("PKCS8 export/import round-trips (sign)", (await subtle.sign({ name: "ECDSA", hash: "SHA-384" }, priv2, data)).byteLength > 0);

  var jwk = await subtle.exportKey("jwk", kp.publicKey);
  check("JWK export has EC coords", jwk.kty === "EC" && !!jwk.x && !!jwk.y);
  var pub3 = await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"]);
  check("JWK export/import round-trips (verify)", await subtle.verify({ name: "ECDSA", hash: "SHA-384" }, pub3, sig, data));

  // RFC 7517 sec. 4: an unrecognized JWK member is ignored. `priv` carries private material only
  // for an AKP key, the type that defines it -- reading it on an EC or OKP JWK would turn a valid
  // public-key import into a failure over a member this implementation has no meaning for.
  var extended = Object.assign({}, jwk, { priv: "not-a-member-of-this-key-type" });
  check("a public EC JWK carrying an unrelated `priv` member still imports as public",
    (await subtle.importKey("jwk", extended, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"])).type === "public");

  var raw = await subtle.exportKey("raw", kp.publicKey);
  check("raw EC point is uncompressed", new Uint8Array(raw)[0] === 0x04);
  var pub4 = await subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"]);
  check("raw export/import round-trips (verify)", await subtle.verify({ name: "ECDSA", hash: "SHA-384" }, pub4, sig, data));

  check("non-extractable export throws", (await code(async function () {
    var k = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    await subtle.exportKey("pkcs8", k.privateKey);
  })) === "webcrypto/invalid-access");

  // W3C WebCrypto defines "raw" for PUBLIC and secret keys only -- there is no raw private-key
  // serialization for EC or OKP. Exporting a private key under it must be refused, not answered
  // with the public half: an operator asking for the private key and receiving the public one
  // gets no error to notice, and `wrapKey` forwards the caller's format straight to `exportKey`,
  // so a private key wrapped as "raw" escrows the PUBLIC key. Unwrapping that returns a handle
  // announcing usages ["sign"] that cannot sign, and the original private key is gone. Node's own
  // WebCrypto refuses this with NotSupportedError; agreeing with it is the interoperable answer.
  check("raw export of an EC PRIVATE key is refused, not answered with the public key",
    (await code(async function () { await subtle.exportKey("raw", kp.privateKey); })) === "webcrypto/not-supported");
  var okp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("raw export of an OKP PRIVATE key is refused too",
    (await code(async function () { await subtle.exportKey("raw", okp.privateKey); })) === "webcrypto/not-supported");
  check("...and wrapping a private key as raw is refused rather than escrowing the public half",
    (await code(async function () {
      var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
      await subtle.wrapKey("raw", kp.privateKey, kek, { name: "AES-KW" });
    })) === "webcrypto/not-supported");
  // The public half still exports under raw -- this narrows the private case only.
  check("raw export of the PUBLIC key still works", (await subtle.exportKey("raw", kp.publicKey)).byteLength > 0);
}

// W3C WebCrypto §ECDSA/ECDH "import key" — the imported EC key's curve is taken
// from the KEY material; it MUST equal the requested namedCurve (else DataError)
// and MUST be a supported curve (else NotSupportedError), across spki, pkcs8 and
// jwk. generateKey already enforces this (webcrypto.js:194); importKey must not
// be more lenient — a mismatch mislabels the CryptoKey (algorithm confusion) and
// an unsupported curve smuggles a non-approved curve past the P-256/384/521 set.
async function testEcImportCurveValidation() {
  function ecDer(nodeCurve) {
    var kp = nodeCrypto.generateKeyPairSync("ec", { namedCurve: nodeCurve });
    return {
      spki:   kp.publicKey.export({ format: "der", type: "spki" }),
      pkcs8:  kp.privateKey.export({ format: "der", type: "pkcs8" }),
      pubJwk: kp.publicKey.export({ format: "jwk" }),
    };
  }
  var p256 = ecDer("prime256v1");
  var p384 = ecDer("secp384r1");
  var k256 = ecDer("secp256k1"); // not in the framework's CURVE_NODE set

  /* A curve with no JWK name: node refuses the JWK export the curve lookup reads (brainpoolP256r1 and
     secp224r1 throw ERR_CRYPTO_JWK_UNSUPPORTED_CURVE), and the import still refuses the key as an
     unsupported curve rather than surfacing node's error. */
  function ecSpki(nodeCurve) {
    return nodeCrypto.generateKeyPairSync("ec", { namedCurve: nodeCurve }).publicKey.export({ format: "der", type: "spki" });
  }
  var brainpool = { spki: ecSpki("brainpoolP256r1") };
  var p224 = { spki: ecSpki("secp224r1") };
  check("an EC key on a curve with no JWK name is refused as unsupported (brainpoolP256r1)",
    (await code(async function () { await subtle.importKey("spki", brainpool.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/not-supported");
  check("an EC key on a curve with no JWK name is refused as unsupported (secp224r1, ECDH)",
    (await code(async function () { await subtle.importKey("spki", p224.spki, { name: "ECDH", namedCurve: "P-256" }, true, []); })) === "webcrypto/not-supported");

  // RFC 5480 sec. 2.1.1: an EC SubjectPublicKeyInfo names its curve as a namedCurve OID.
  // node:crypto accepts the specifiedCurve SEQUENCE and derives the curve from it, so
  // without this check an explicit-parameters key imports and verifies normally -- the
  // CVE-2020-0601 class, where the curve a relying party verifies against stops being the
  // one the issuer vouched for. The private-key path already pre-validates; this is the
  // public-key path catching up.
  var explicitEc = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1", paramEncoding: "explicit" });
  var explicitSpki = explicitEc.publicKey.export({ format: "der", type: "spki" });
  check("CONTROL: the same curve with named parameters imports",
    (await code(async function () { await subtle.importKey("spki", p256.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "NO-THROW");
  check("CVE-2020-0601 / CVE-2022-0778 spki import of explicit EC domain parameters rejects (data)",
    (await code(async function () { await subtle.importKey("spki", explicitSpki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");
  check("CVE-2020-0601 ECDH is held to the same rule as ECDSA",
    (await code(async function () { await subtle.importKey("spki", explicitSpki, { name: "ECDH", namedCurve: "P-256" }, true, []); })) === "webcrypto/data");
  // A non-EC algorithm is untouched: Ed25519 omits parameters by RFC 8410 sec. 3.
  var ed = nodeCrypto.generateKeyPairSync("ed25519");
  check("CONTROL: an Ed25519 spki still imports with parameters absent",
    (await code(async function () { await subtle.importKey("spki", ed.publicKey.export({ format: "der", type: "spki" }), { name: "Ed25519" }, true, ["verify"]); })) === "NO-THROW");

  // Unsupported curve → NotSupportedError, on every parse-based format.
  check("spki import of an unsupported curve (secp256k1) rejects (not-supported)",
    (await code(async function () { await subtle.importKey("spki", k256.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/not-supported");
  check("pkcs8 import of an unsupported curve rejects (not-supported)",
    (await code(async function () { await subtle.importKey("pkcs8", k256.pkcs8, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]); })) === "webcrypto/not-supported");
  check("jwk import of an unsupported curve rejects (not-supported)",
    (await code(async function () { await subtle.importKey("jwk", k256.pubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/not-supported");

  // Curve mismatch: a real P-384 key claimed as P-256 → DataError.
  check("spki import with namedCurve != key curve rejects (data)",
    (await code(async function () { await subtle.importKey("spki", p384.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");
  check("pkcs8 import with namedCurve != key curve rejects (data)",
    (await code(async function () { await subtle.importKey("pkcs8", p384.pkcs8, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]); })) === "webcrypto/data");
  check("jwk import with jwk.crv != namedCurve rejects (data)",
    (await code(async function () { await subtle.importKey("jwk", p384.pubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");

  // ECDH routes through the same path.
  check("ECDH import with namedCurve != key curve rejects (data)",
    (await code(async function () { await subtle.importKey("spki", p384.spki, { name: "ECDH", namedCurve: "P-256" }, true, []); })) === "webcrypto/data");

  // Matching + supported succeeds, and algorithm.namedCurve is taken from the key.
  check("spki import with matching P-256 succeeds, namedCurve from key",
    (await (async function () { var k = await subtle.importKey("spki", p256.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); return k.algorithm.namedCurve; })()) === "P-256");
  check("pkcs8 import with matching P-384 succeeds, namedCurve from key",
    (await (async function () { var k = await subtle.importKey("pkcs8", p384.pkcs8, { name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]); return k.algorithm.namedCurve; })()) === "P-384");
}

async function testEncrypt() {
  // AES-GCM round-trip with AAD.
  var key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(12));
  var pt = Buffer.from("secret payload");
  var ct = await subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: Buffer.from("hdr") }, key, pt);
  var back = await subtle.decrypt({ name: "AES-GCM", iv: iv, additionalData: Buffer.from("hdr") }, key, ct);
  check("AES-GCM round-trips", Buffer.from(back).toString() === "secret payload");
  check("AES-GCM rejects wrong AAD", (await code(async function () {
    await subtle.decrypt({ name: "AES-GCM", iv: iv, additionalData: Buffer.from("WRONG") }, key, ct);
  })) !== "NO-THROW");

  // RSA-OAEP round-trip.
  var rkp = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt", "decrypt"]);
  var enc = await subtle.encrypt({ name: "RSA-OAEP" }, rkp.publicKey, Buffer.from("key material"));
  var dec = await subtle.decrypt({ name: "RSA-OAEP" }, rkp.privateKey, enc);
  check("RSA-OAEP round-trips", Buffer.from(dec).toString() === "key material");
  // RSA-OAEP takes at most k - 2*hLen - 2 octets (RFC 8017 sec. 7.1.1), 190 for RSA-2048 with
  // SHA-256, and a ciphertext must decode (sec. 7.1.2). Either failure is a WebCryptoError.
  async function oaepCode(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e instanceof pki.webcrypto.WebCryptoError ? e.code : (e && (e.code || e.name)); } }
  check("RSA-OAEP CONTROL encrypts the largest message RSA-2048 with SHA-256 takes (190 octets)",
    (await oaepCode(function () { return subtle.encrypt({ name: "RSA-OAEP" }, rkp.publicKey, new Uint8Array(190)); })) === "NO-THROW");
  var tooLong = await oaepCode(function () { return subtle.encrypt({ name: "RSA-OAEP" }, rkp.publicKey, new Uint8Array(191)); });
  check("RSA-OAEP encrypt of a message too long for the key is webcrypto/operation (" + tooLong + ")", tooLong === "webcrypto/operation");
  var badCt = Buffer.from(enc); badCt[badCt.length - 1] ^= 1;
  var badDec = await oaepCode(function () { return subtle.decrypt({ name: "RSA-OAEP" }, rkp.privateKey, badCt); });
  check("RSA-OAEP decrypt of a ciphertext that does not decode is webcrypto/operation (" + badDec + ")", badDec === "webcrypto/operation");
  // RSASSA-PSS takes at most emLen - hLen - 2 salt octets (RFC 8017 sec. 9.1.1), 222 for RSA-2048
  // with SHA-256; a larger salt is a WebCryptoError.
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  check("RSA-PSS CONTROL signs with the largest salt RSA-2048 with SHA-256 takes (222 octets)",
    (await oaepCode(function () { return subtle.sign({ name: "RSA-PSS", saltLength: 222 }, pss.privateKey, Buffer.from("m")); })) === "NO-THROW");
  var bigSalt = await oaepCode(function () { return subtle.sign({ name: "RSA-PSS", saltLength: 223 }, pss.privateKey, Buffer.from("m")); });
  check("RSA-PSS sign with a salt longer than the key takes is webcrypto/operation (" + bigSalt + ")", bigSalt === "webcrypto/operation");
  // Under RSA-OAEP a wrapped key is the length of the modulus whatever the plaintext format, so a
  // longer one is webcrypto/data before decryption, a raw HMAC or KDF key included.
  var oaepWrap = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["wrapKey", "unwrapKey"]);
  var longWrapped = new Uint8Array(257);
  var hmacLong = await oaepCode(function () { return subtle.unwrapKey("raw", longWrapped, oaepWrap.privateKey, { name: "RSA-OAEP" }, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); });
  var hkdfLong = await oaepCode(function () { return subtle.unwrapKey("raw", longWrapped, oaepWrap.privateKey, { name: "RSA-OAEP" }, { name: "HKDF" }, false, ["deriveBits"]); });
  var aesLong = await oaepCode(function () { return subtle.unwrapKey("raw", longWrapped, oaepWrap.privateKey, { name: "RSA-OAEP" }, { name: "AES-GCM" }, true, ["encrypt"]); });
  check("RSA-OAEP unwrapKey refuses a 257-octet wrapped key under a 2048-bit key with webcrypto/data for raw HMAC, HKDF and AES-GCM (" +
    hmacLong + ", " + hkdfLong + ", " + aesLong + ")",
    hmacLong === "webcrypto/data" && hkdfLong === "webcrypto/data" && aesLong === "webcrypto/data");
  var shortCt = await oaepCode(function () { return subtle.decrypt({ name: "RSA-OAEP" }, rkp.privateKey, new Uint8Array(10)); });
  check("RSA-OAEP decrypt of a ciphertext shorter than the modulus is webcrypto/operation (" + shortCt + ")", shortCt === "webcrypto/operation");
}

async function testDerive() {
  // ECDH agreement: two parties derive the same secret.
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var sa = await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 256);
  var sb = await subtle.deriveBits({ name: "ECDH", public: a.publicKey }, b.privateKey, 256);
  check("ECDH derives a shared secret", hex(sa) === hex(sb) && hex(sa).length === 64);

  // HKDF + PBKDF2 determinism.
  var ikm = await subtle.importKey("raw", Buffer.from("input key material"), { name: "HKDF" }, false, ["deriveBits"]);
  var h1 = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.from("salt"), info: Buffer.from("ctx") }, ikm, 256);
  var h2 = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.from("salt"), info: Buffer.from("ctx") }, ikm, 256);
  check("HKDF is deterministic + 32 bytes", hex(h1) === hex(h2) && h1.byteLength === 32);

  var pw = await subtle.importKey("raw", Buffer.from("password"), { name: "PBKDF2" }, false, ["deriveBits"]);
  var p1 = await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("NaCl"), iterations: 1000 }, pw, 256);
  check("PBKDF2 derives 32 bytes deterministically", p1.byteLength === 32);
  // PBKDF2 runs OFF the event-loop thread (crypto.pbkdf2 on the libuv threadpool), so an attacker-controlled
  // iteration count cannot block Node (CWE-400). A concurrent setImmediate loop keeps ticking DURING a large
  // derivation; a synchronous pbkdf2Sync would block the loop so no tick fires before the derivation resolves.
  var ticks = 0, derDone = false;
  function _tick() { if (derDone) return; ticks++; setImmediate(_tick); }
  setImmediate(_tick);
  await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("NaCl"), iterations: 2000000 }, pw, 256);
  derDone = true;
  check("PBKDF2 runs off the event loop (concurrent ticks fired during a 2M-iteration derivation)", ticks > 100);
  // Concurrent PBKDF2 derivations are CAPPED so many jobs cannot monopolize the libuv worker pool (CWE-400):
  // wrap crypto.pbkdf2 to track the peak concurrent derivations while 8 jobs run, and assert the peak never
  // exceeds the cap (UV_THREADPOOL_SIZE - 2, floored at 1) -- unlimited, all 8 would be in flight at once.
  var inFlight = 0, peak = 0;
  var restorePbkdf2 = cryptoTap.on("pbkdf2", function (realFn, args) {
    inFlight++; if (inFlight > peak) peak = inFlight;
    var cb = args[5];
    return realFn(args[0], args[1], args[2], args[3], args[4], function (e, k) { inFlight--; cb(e, k); });
  });
  try {
    var jobs = [];
    for (var j = 0; j < 8; j++) jobs.push(subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("NaCl"), iterations: 300000 }, pw, 256));
    await Promise.all(jobs);
  } finally { restorePbkdf2(); }
  var cap = Math.max(1, (parseInt(process.env.UV_THREADPOOL_SIZE, 10) || 4) - 2);
  check("PBKDF2 concurrency is capped so the libuv worker pool is not monopolized", peak >= 1 && peak <= cap);
  // A SYNCHRONOUS PBKDF2 argument fault (iterations 0 -> crypto.pbkdf2 throws before the callback) must RELEASE
  // its concurrency slot: after `cap` such faults a later valid derivation must still complete, not queue forever
  // behind leaked slots.
  for (var lf = 0; lf < cap; lf++) {
    try { await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("s"), iterations: 0 }, pw, 256); } catch (_e0) { /* expected argument fault */ }
  }
  var recovered = false;
  subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("s"), iterations: 1000 }, pw, 256).then(function () { recovered = true; }).catch(function () {});
  try { await helpers.waitUntil(function () { return recovered; }, { timeoutMs: 4000, label: "PBKDF2 slot recovery after a synchronous fault" }); } catch (_e1) { /* leaked slot -> never resolves */ }
  check("a synchronous PBKDF2 fault releases its concurrency slot (a later derivation still completes)", recovered === true);
}

async function testWrap() {
  var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var target = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  var wrapped = await subtle.wrapKey("raw", target, kek, { name: "AES-KW" });
  var unwrapped = await subtle.unwrapKey("raw", wrapped, kek, { name: "AES-KW" }, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  var origRaw = await subtle.exportKey("raw", target);
  var unwrappedRaw = await subtle.exportKey("raw", unwrapped);
  check("AES-KW wrap/unwrap round-trips the key", hex(origRaw) === hex(unwrappedRaw));
}

async function testUnwrapKeyUsage() {
  // unwrapKey must enforce the "unwrapKey" usage on BOTH the AES-KW path and
  // the delegated (RSA-OAEP) path — the latter previously fell open because
  // it only ever checked "decrypt" on an internally-cloned key.
  var rkp = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
  var target = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  var wrapped = await subtle.wrapKey("raw", target, rkp.publicKey, { name: "RSA-OAEP" });
  // A private key holding "decrypt" but NOT "unwrapKey" must be refused.
  var pkcs8 = await subtle.exportKey("pkcs8", rkp.privateKey);
  var privNoUnwrap = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]);
  check("unwrapKey (RSA-OAEP) enforces 'unwrapKey' usage", (await code(async function () {
    await subtle.unwrapKey("raw", wrapped, privNoUnwrap, { name: "RSA-OAEP" }, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  })) === "webcrypto/invalid-access");
  // With the usage present it round-trips.
  var privUnwrap = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt", "unwrapKey"]);
  var unwrapped = await subtle.unwrapKey("raw", wrapped, privUnwrap, { name: "RSA-OAEP" }, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  check("unwrapKey (RSA-OAEP) round-trips with the usage present",
    hex(await subtle.exportKey("raw", target)) === hex(await subtle.exportKey("raw", unwrapped)));
}

async function testDeriveKeyUsage() {
  // deriveKey requires the "deriveKey" usage — not "deriveBits".
  var pubB = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  var withDeriveKey = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  var derived = await subtle.deriveKey({ name: "ECDH", public: pubB.publicKey }, withDeriveKey.privateKey, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  check("deriveKey accepts a ['deriveKey'] base key", derived.type === "secret" && derived.algorithm.length === 256);
  // A ['deriveBits']-only key must NOT be usable for deriveKey (fail closed).
  var deriveBitsOnly = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  check("deriveKey rejects a ['deriveBits']-only base key", (await code(async function () {
    await subtle.deriveKey({ name: "ECDH", public: pubB.publicKey }, deriveBitsOnly.privateKey, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  })) === "webcrypto/invalid-access");
  // deriveBits still enforces its own "deriveBits" usage.
  check("deriveBits still rejects a ['deriveKey']-only base key", (await code(async function () {
    await subtle.deriveBits({ name: "ECDH", public: pubB.publicKey }, withDeriveKey.privateKey, 256);
  })) === "webcrypto/invalid-access");
}

async function testHmacVerifyLength() {
  var hkey = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]);
  var data = Buffer.from("authenticated message");
  var goodSig = await subtle.sign({ name: "HMAC" }, hkey, data);
  check("HMAC valid signature verifies", (await subtle.verify({ name: "HMAC" }, hkey, goodSig, data)) === true);
  // A wrong-length signature must RESOLVE false, not throw RangeError.
  var threw = false, result;
  try { result = await subtle.verify({ name: "HMAC" }, hkey, new Uint8Array(5), data); } catch (_e) { threw = true; }
  check("HMAC verify resolves false for a wrong-length signature", threw === false && result === false);
}

async function testAesCtrLength() {
  var ctrKey = await subtle.generateKey({ name: "AES-CTR", length: 256 }, true, ["encrypt", "decrypt"]);
  var counter = pki.webcrypto.getRandomValues(new Uint8Array(16));
  // node cannot honor a counter width < 128, so any non-128 length is refused.
  check("AES-CTR encrypt rejects length != 128", (await code(async function () {
    await subtle.encrypt({ name: "AES-CTR", counter: counter, length: 64 }, ctrKey, Buffer.from("x"));
  })) === "webcrypto/not-supported");
  check("AES-CTR decrypt rejects length != 128", (await code(async function () {
    await subtle.decrypt({ name: "AES-CTR", counter: counter, length: 64 }, ctrKey, Buffer.from("x"));
  })) === "webcrypto/not-supported");
  // length:128 round-trips.
  var ct = await subtle.encrypt({ name: "AES-CTR", counter: counter, length: 128 }, ctrKey, Buffer.from("ctr payload"));
  var back = await subtle.decrypt({ name: "AES-CTR", counter: counter, length: 128 }, ctrKey, ct);
  check("AES-CTR length:128 round-trips", Buffer.from(back).toString() === "ctr payload");
}

// W3C WebCrypto sign/verify/encrypt/decrypt/deriveBits/deriveKey/wrapKey/
// unwrapKey: when the requested algorithm's name differs from the key's own
// algorithm name the operation MUST throw an InvalidAccessError. The binding
// is load-bearing for the one-shot families (EdDSA / ML-DSA / SLH-DSA), where
// node derives the algorithm from the KEY handle and the requested name would
// otherwise be silently ignored -- verify({name:"Ed25519"}, mlDsaKey, ...)
// must not report an ML-DSA verification as an Ed25519 one.
async function testAlgorithmKeyBinding() {
  var data = Buffer.from("bound to the key's own algorithm");
  var ml = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var mlSig = await subtle.sign({ name: "ML-DSA-44" }, ml.privateKey, data);
  check("verify binds the name to the key (Ed25519 name on an ML-DSA key)",
    (await code(async function () { await subtle.verify({ name: "Ed25519" }, ml.publicKey, mlSig, data); })) === "webcrypto/invalid-access");
  check("verify binds the name across PQC families (SLH-DSA name on an ML-DSA key)",
    (await code(async function () { await subtle.verify({ name: "SLH-DSA-SHA2-128S" }, ml.publicKey, mlSig, data); })) === "webcrypto/invalid-access");
  check("sign binds the name to the key (Ed448 name on an ML-DSA key)",
    (await code(async function () { await subtle.sign({ name: "Ed448" }, ml.privateKey, data); })) === "webcrypto/invalid-access");

  // RSA: PKCS#1 v1.5 and PSS are distinct algorithms; a key labeled for one
  // must not sign or verify under the other.
  var pkcs1 = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, hash: "SHA-256" }, true, ["sign", "verify"]);
  var pkcs1Sig = await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pkcs1.privateKey, data);
  check("an RSASSA-PKCS1-v1_5 key cannot sign under RSA-PSS",
    (await code(async function () { await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pkcs1.privateKey, data); })) === "webcrypto/invalid-access");
  check("an RSASSA-PKCS1-v1_5 key cannot verify under RSA-PSS",
    (await code(async function () { await subtle.verify({ name: "RSA-PSS", saltLength: 32 }, pkcs1.publicKey, pkcs1Sig, data); })) === "webcrypto/invalid-access");

  var gcm = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(16));
  check("an AES-GCM key cannot encrypt under AES-CBC",
    (await code(async function () { await subtle.encrypt({ name: "AES-CBC", iv: iv }, gcm, data); })) === "webcrypto/invalid-access");
  check("an AES-GCM key cannot decrypt under AES-CBC",
    (await code(async function () { await subtle.decrypt({ name: "AES-CBC", iv: iv }, gcm, Buffer.alloc(16)); })) === "webcrypto/invalid-access");

  var ec = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits", "deriveKey"]);
  var xk = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  check("deriveBits binds the name to the base key",
    (await code(async function () { await subtle.deriveBits({ name: "X25519", public: xk.publicKey }, ec.privateKey, 256); })) === "webcrypto/invalid-access");
  check("deriveBits binds the name to the peer public key",
    (await code(async function () { await subtle.deriveBits({ name: "ECDH", public: xk.publicKey }, ec.privateKey, 256); })) === "webcrypto/invalid-access");
  check("deriveKey binds the name to the base key",
    (await code(async function () { await subtle.deriveKey({ name: "X25519", public: xk.publicKey }, ec.privateKey, { name: "AES-GCM", length: 256 }, true, ["encrypt"]); })) === "webcrypto/invalid-access");

  var kw = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var target = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  check("wrapKey binds the name to the wrapping key",
    (await code(async function () { await subtle.wrapKey("raw", target, kw, { name: "AES-GCM", iv: iv }); })) === "webcrypto/invalid-access");
  check("unwrapKey binds the name to the unwrapping key",
    (await code(async function () { await subtle.unwrapKey("raw", Buffer.alloc(24), kw, { name: "AES-GCM", iv: iv }, { name: "AES-GCM", length: 128 }, true, ["encrypt"]); })) === "webcrypto/invalid-access");

  // An unrecognized name still reports not-supported: algorithm recognition
  // precedes the name/key binding in the W3C error ordering.
  check("an unrecognized name still reports not-supported, not invalid-access",
    (await code(async function () { await subtle.verify({ name: "NOPE" }, ml.publicKey, mlSig, data); })) === "webcrypto/not-supported");
}

// exportKey("raw") / importKey("raw") for the OKP families: an EdDSA public
// key round-trips through the raw point form, keeps its canonical algorithm
// label, and still verifies.
async function testRawOkpImportExport() {
  var data = Buffer.from("okp raw round-trip");
  var kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var sig = await subtle.sign({ name: "Ed25519" }, kp.privateKey, data);
  var raw = await subtle.exportKey("raw", kp.publicKey);
  check("raw Ed25519 public export is the 32-byte point", raw.byteLength === 32);
  var pub2 = await subtle.importKey("raw", raw, { name: "Ed25519" }, true, ["verify"]);
  check("raw Ed25519 import is labeled Ed25519", pub2.algorithm.name === "Ed25519");
  check("raw Ed25519 import verifies the original signature", (await subtle.verify({ name: "Ed25519" }, pub2, sig, data)) === true);

  var kp8 = await subtle.generateKey({ name: "Ed448" }, true, ["sign", "verify"]);
  var sig8 = await subtle.sign({ name: "Ed448" }, kp8.privateKey, data);
  var raw8 = await subtle.exportKey("raw", kp8.publicKey);
  var pub8 = await subtle.importKey("raw", raw8, { name: "Ed448" }, true, ["verify"]);
  check("raw Ed448 import is labeled Ed448 and verifies",
    pub8.algorithm.name === "Ed448" && (await subtle.verify({ name: "Ed448" }, pub8, sig8, data)) === true);
}

// W3C deriveBits: a request the derivation cannot satisfy MUST throw an
// OperationError. Buffer.subarray clamps at the end of the secret, so an
// unchecked over-request would silently hand back fewer bytes of key material
// than the caller believes it received; a non-multiple-of-8 length would
// silently truncate to a byte boundary.
async function testDeriveBitsLength() {
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  check("deriveBits rejects a request beyond the ECDH shared-secret size",
    (await code(async function () { await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 4096); })) === "webcrypto/operation");
  check("deriveBits rejects a non-multiple-of-8 length",
    (await code(async function () { await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 250); })) === "webcrypto/operation");
  check("deriveBits rejects a zero length",
    (await code(async function () { await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 0); })) === "webcrypto/operation");
  var full = await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, null);
  check("deriveBits with a null length returns the full shared secret", full.byteLength === 32);

  var ikm = await subtle.importKey("raw", Buffer.from("input key material"), { name: "HKDF" }, false, ["deriveBits"]);
  check("HKDF deriveBits rejects a non-multiple-of-8 length",
    (await code(async function () { await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.from("s"), info: Buffer.from("i") }, ikm, 129); })) === "webcrypto/operation");
  var pw = await subtle.importKey("raw", Buffer.from("password"), { name: "PBKDF2" }, false, ["deriveBits"]);
  check("PBKDF2 deriveBits rejects a non-multiple-of-8 length",
    (await code(async function () { await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from("NaCl"), iterations: 1000 }, pw, 129); })) === "webcrypto/operation");
}

// W3C get-key-length for AES: an AES derivedKeyType carries a REQUIRED length
// of 128/192/256. Deriving without one must fail as a syntax error rather
// than silently sizing the key from the raw agreement secret (a curve-sized
// "AES" key is unusable and wrong).
async function testDeriveKeyAesLength() {
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, ["deriveKey"]);
  var b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, ["deriveKey"]);
  check("deriveKey rejects an AES derivedKeyType with no length",
    (await code(async function () { await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]); })) === "webcrypto/syntax");
  check("deriveKey rejects an AES derivedKeyType with an off-size length",
    (await code(async function () { await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "AES-GCM", length: 384 }, true, ["encrypt", "decrypt"]); })) === "webcrypto/syntax");
  // An explicit 128 over a P-384 secret derives a working 128-bit key.
  var k = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(12));
  var ct = await subtle.encrypt({ name: "AES-GCM", iv: iv }, k, Buffer.from("derived"));
  check("deriveKey with an explicit AES length yields a working key",
    Buffer.from(await subtle.decrypt({ name: "AES-GCM", iv: iv }, k, ct)).toString() === "derived" && k.algorithm.length === 128);
}

// W3C HMAC get-key-length: an omitted length defaults to the BLOCK size of
// the hash (the HMAC key-pad width -- 512 bits for SHA-256, 1024 for
// SHA-384), NOT the digest size. A digest-size default would mint key
// material no conforming WebCrypto engine agrees with for identical inputs,
// so MACs keyed through this engine would fail to verify elsewhere.
async function testHmacDefaultLength() {
  var g = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]);
  check("generateKey HMAC defaults to the SHA-256 block size (512 bits)", g.algorithm.length === 512);
  var g384 = await subtle.generateKey({ name: "HMAC", hash: "SHA-384" }, true, ["sign"]);
  check("generateKey HMAC defaults to the SHA-384 block size (1024 bits)", g384.algorithm.length === 1024);
  // A length that is not a whole number of octets is the first `length` bits of the generated
  // octets, as in the platform WebCrypto: 100 bits is 13 octets whose last 4 bits are zero.
  var g100;
  try { g100 = await subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 100 }, true, ["sign"]); } catch (_e) { g100 = null; }
  var g100Raw = g100 === null ? Buffer.alloc(0) : Buffer.from(await subtle.exportKey("raw", g100));
  check("generateKey HMAC with length 100 makes 13 octets whose last 4 bits are clear",
    g100 !== null && g100.algorithm.length === 100 && g100Raw.length === 13 && (g100Raw[12] & 0x0f) === 0);

  // deriveKey inherits the same default: the defaulted derivation must equal
  // an explicit block-size derivation of the same agreement secret.
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-521" }, true, ["deriveKey", "deriveBits"]);
  var b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-521" }, true, ["deriveKey", "deriveBits"]);
  var hk = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  var hkExplicit = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "HMAC", hash: "SHA-256", length: 512 }, true, ["sign"]);
  var r1 = Buffer.from(await subtle.exportKey("raw", hk));
  var r2 = Buffer.from(await subtle.exportKey("raw", hkExplicit));
  check("deriveKey HMAC without length derives the block-size key",
    hk.algorithm.length === 512 && r1.length === 64 && r1.equals(r2));

  // An HKDF derivedKeyType has no intrinsic size (W3C get-key-length is
  // null): the FULL agreement secret becomes the input keying material --
  // not a silently truncated 256-bit prefix of it.
  var ikm = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "HKDF" }, false, ["deriveBits"]);
  var fullSecret = await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 528);
  var ikmFull = await subtle.importKey("raw", fullSecret, "HKDF", false, ["deriveBits"]);
  var hkdfParams = { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: Buffer.alloc(0) };
  var outDerived = Buffer.from(await subtle.deriveBits(hkdfParams, ikm, 256));
  var outFull = Buffer.from(await subtle.deriveBits(hkdfParams, ikmFull, 256));
  check("deriveKey to an HKDF base key carries the full agreement secret", outDerived.equals(outFull));

  // A KDF base has no implicit output size: deriving a length-less KDF type
  // from it must fail closed with the module's typed code, never feed an
  // undefined length into the KDF.
  var kdfBase = await subtle.importKey("raw", Buffer.from("input key material"), { name: "HKDF" }, false, ["deriveKey"]);
  check("deriveKey to a length-less KDF type over a KDF base fails closed",
    (await code(async function () { await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: Buffer.from("s"), info: Buffer.from("i") }, kdfBase, { name: "HKDF" }, false, ["deriveBits"]); })) === "webcrypto/operation");
}

// W3C RsaKeyGenParams.publicExponent is a BigInteger octet string that the
// engine narrows through Number() for node:crypto. An empty buffer has no
// integer value (BigInt("0x") is a raw SyntaxError), and a value above
// 2^32-1 is outside the interoperable WebCrypto exponent range and heads
// toward Number's exact-integer limit, where the narrowing would silently
// hand node a DIFFERENT exponent than requested. Both must reject typed at
// the entry point, before any narrowing.
async function testRsaPublicExponentValidation() {
  check("generateKey RSA: empty publicExponent rejects typed",
    (await code(async function () {
      await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256", publicExponent: new Uint8Array(0) }, true, ["encrypt", "decrypt"]);
    })) === "webcrypto/syntax");
  check("generateKey RSA: publicExponent above 2^32-1 rejects typed",
    (await code(async function () {
      // 2^56 + 1 -- odd on the wire, but Number(BigInt(2^56+1)) rounds to the
      // even 2^56, so without the bound node would be handed a changed value.
      await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256", publicExponent: new Uint8Array([1, 0, 0, 0, 0, 0, 0, 1]) }, true, ["encrypt", "decrypt"]);
    })) === "webcrypto/syntax");
  check("generateKey RSA: explicit 65537 publicExponent still accepted",
    (await code(async function () {
      await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256", publicExponent: new Uint8Array([1, 0, 1]) }, true, ["encrypt", "decrypt"]);
    })) === "NO-THROW");
}

// unwrapKey (jwk) under a NON-authenticating algorithm (AES-CBC / AES-CTR)
// "successfully" decrypts tampered bytes; the JSON.parse of that plaintext
// is the first point that can notice, and its failure must surface as the
// module's typed error (W3C: DataError) -- never a raw SyntaxError escaping
// the public API.
async function testUnwrapJwkNotJson() {
  var kek = await subtle.generateKey({ name: "AES-CBC", length: 256 }, true, ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(16));
  var notJwk = await subtle.encrypt({ name: "AES-CBC", iv: iv }, kek, Buffer.from("not a jwk"));
  var err = null;
  try { await subtle.unwrapKey("jwk", notJwk, kek, { name: "AES-CBC", iv: iv }, { name: "AES-GCM", length: 128 }, true, ["encrypt"]); }
  catch (e) { err = e; }
  check("unwrapKey (jwk) surfaces non-JSON plaintext as typed webcrypto/data",
    err instanceof pki.errors.PkiError && err.code === "webcrypto/data");
}

async function testUnwrapJwkDuplicateMember() {
  // The unwrapped JWK must be parsed STRICTLY: a smuggled duplicate member (which
  // bare JSON.parse resolves last-wins) must reject, not import a JWK that differs
  // from what a producer/verifier saw (the JSON parser-differential class).
  var kek = await subtle.generateKey({ name: "AES-CBC", length: 256 }, true, ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(16));
  var validK = Buffer.alloc(16, 3).toString("base64url");
  var dupJwk = '{"kty":"oct","k":"' + validK + '","k":"' + Buffer.alloc(16, 9).toString("base64url") + '"}';
  var wrapped = await subtle.encrypt({ name: "AES-CBC", iv: iv }, kek, Buffer.from(dupJwk));
  var err = null;
  try { await subtle.unwrapKey("jwk", wrapped, kek, { name: "AES-CBC", iv: iv }, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); }
  catch (e) { err = e; }
  check("unwrapKey (jwk) rejects a smuggled duplicate member", err instanceof pki.errors.PkiError && err.code === "webcrypto/data");
}

async function testSurface() {
  check("pki.webcrypto is a Crypto instance", pki.webcrypto instanceof pki.webcrypto.Crypto);
  check("pki.webcrypto.subtle is a SubtleCrypto", pki.webcrypto.subtle instanceof pki.webcrypto.SubtleCrypto);
  check("WebCryptoError is a PkiError", new pki.webcrypto.WebCryptoError("webcrypto/syntax", "y") instanceof pki.errors.PkiError);
  check("the WebCrypto classes are reachable under pki.webcrypto", typeof pki.webcrypto.CryptoKey === "function" && pki.WebCrypto === undefined);
  var k = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("unsupported algorithm throws not-supported", (await code(async function () { await subtle.sign({ name: "NOPE" }, k.privateKey, Buffer.from("x")); })) === "webcrypto/not-supported");
}

async function testJwkOctStrict() {
  // JWK oct key material must decode STRICTLY: a missing / non-canonical / non-
  // alphabet `k` must reject, never silently import WRONG key material (the lenient
  // Buffer.from(String(undefined),"base64url") imported a bogus 6-byte key).
  var hmacAlg = { name: "HMAC", hash: "SHA-256" };
  var validK = Buffer.alloc(32, 7).toString("base64url");   // canonical unpadded base64url
  check("jwk oct: canonical k imports", (await code(function () { return subtle.importKey("jwk", { kty: "oct", k: validK }, hmacAlg, false, ["sign"]); })) === "NO-THROW");
  check("jwk oct: missing k rejects", (await code(function () { return subtle.importKey("jwk", { kty: "oct" }, hmacAlg, false, ["sign"]); })) === "webcrypto/data");
  check("jwk oct: non-canonical k rejects", (await code(function () { return subtle.importKey("jwk", { kty: "oct", k: "QR" }, hmacAlg, false, ["sign"]); })) === "webcrypto/data");
  check("jwk oct: padded/non-alphabet k rejects", (await code(function () { return subtle.importKey("jwk", { kty: "oct", k: "AAAA=" }, hmacAlg, false, ["sign"]); })) === "webcrypto/data");
}

// A JWK whose private members are inherited is read as public by importKey, and node would answer
// with the public half the private structure states. The import is refused instead.
async function testJwkInheritedPrivateMembers() {
  var rj = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" });
  var alg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  var inherited = Object.create({ d: rj.d, p: rj.p, q: rj.q, dp: rj.dp, dq: rj.dq, qi: rj.qi });
  inherited.kty = "RSA"; inherited.n = rj.n; inherited.e = "Aw";
  check("jwk: an RSA key whose d is inherited is refused",
    (await code(function () { return subtle.importKey("jwk", inherited, alg, true, ["verify"]); })) === "webcrypto/data");
  check("CONTROL jwk: the public members alone import",
    (await code(function () { return subtle.importKey("jwk", { kty: "RSA", n: rj.n, e: rj.e }, alg, true, ["verify"]); })) === "NO-THROW");
}

// generateKey edge + malformed descriptors: an omitted keyUsages leaves the private key
// with no usage, which is refused; a bad AES length / unsupported HMAC hash / unsupported
// curve / unrecognized algorithm each fail closed with the module's typed code; an object
// hash is accepted; an omitted RSA modulusLength defaults to 2048.
async function testGenerateKeyEdges() {
  check("generateKey with no keyUsages is refused with webcrypto/syntax",
    (await code(function () { return subtle.generateKey({ name: "Ed25519" }, true); })) === "webcrypto/syntax");
  var k = await subtle.generateKey({ name: "Ed25519" }, true, ["sign"]);
  check("generateKey with only a private usage yields a public key with no usage", k.privateKey.usages.join() === "sign" && k.publicKey.usages.length === 0);
  check("generateKey AES with an off-size length rejects (syntax)",
    (await code(function () { return subtle.generateKey({ name: "AES-GCM", length: 200 }, true, ["encrypt"]); })) === "webcrypto/syntax");
  check("generateKey HMAC with an unsupported hash rejects (not-supported)",
    (await code(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-999" }, true, ["sign"]); })) === "webcrypto/not-supported");
  var hk = await subtle.generateKey({ name: "HMAC", hash: { name: "SHA-384" } }, true, ["sign", "verify"]);
  check("generateKey HMAC accepts an object hash and defaults to its block size", hk.algorithm.length === 1024 && hk.algorithm.hash.name === "SHA-384");
  var rk = await subtle.generateKey({ name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt", "decrypt"]);
  check("generateKey RSA with no modulusLength defaults to 2048", rk.publicKey.algorithm.modulusLength === 2048);
  check("generateKey ECDSA with an unsupported curve rejects (not-supported)",
    (await code(function () { return subtle.generateKey({ name: "ECDSA", namedCurve: "P-999" }, true, ["sign"]); })) === "webcrypto/not-supported");
  check("generateKey with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.generateKey({ name: "FOO" }, true, ["sign"]); })) === "webcrypto/not-supported");
}

// _normalizeAlg entry-point validation + digest hash resolution: a null / no-name
// algorithm descriptor is a syntax error; an unsupported digest name is
// not-supported.
async function testNormalizeAndDigestEdges() {
  check("digest with a null algorithm rejects (syntax)",
    (await code(function () { return subtle.digest(null, Buffer.from("x")); })) === "webcrypto/syntax");
  check("digest with a nameless algorithm object rejects (syntax)",
    (await code(function () { return subtle.digest({ foo: 1 }, Buffer.from("x")); })) === "webcrypto/syntax");
  check("digest with an unsupported hash rejects (not-supported)",
    (await code(function () { return subtle.digest("SHA-999", Buffer.from("x")); })) === "webcrypto/not-supported");
  check("digest rejects a SHAKE name that is not a FIPS 202 function (not-supported)",
    (await code(function () { return subtle.digest("SHAKE512", Buffer.from("x")); })) === "webcrypto/not-supported");

  // An extendable-output function is a digest ONLY. It is deliberately absent from the hash
  // table the signature / MAC / derivation operations resolve through, so those keep rejecting
  // it with this engine's typed error instead of surfacing a raw error from the crypto library.
  check("HKDF rejects a SHAKE hash (not-supported)", (await code(async function () {
    var k = await subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveBits"]);
    return subtle.deriveBits({ name: "HKDF", hash: "SHAKE256", salt: new Uint8Array(0), info: new Uint8Array(0) }, k, 256);
  })) === "webcrypto/not-supported");
  check("PBKDF2 rejects a SHAKE hash (not-supported)", (await code(async function () {
    var k = await subtle.importKey("raw", new Uint8Array(8), "PBKDF2", false, ["deriveBits"]);
    return subtle.deriveBits({ name: "PBKDF2", hash: "SHAKE256", salt: new Uint8Array(8), iterations: 10 }, k, 256);
  })) === "webcrypto/not-supported");
  check("ECDSA sign rejects a SHAKE hash (not-supported)", (await code(async function () {
    var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    return subtle.sign({ name: "ECDSA", hash: "SHAKE256" }, kp.privateKey, new Uint8Array(4));
  })) === "webcrypto/not-supported");

  // A CryptoKey is never minted carrying a hash the engine cannot use: the entry point
  // refuses it, rather than returning a key whose first sign / verify / wrap fails after
  // the caller has already paid for the key generation.
  check("importKey raw HMAC refuses an unusable hash at the entry point",
    (await code(function () { return subtle.importKey("raw", new Uint8Array(32), { name: "HMAC", hash: "SHAKE256" }, false, ["sign"]); })) === "webcrypto/not-supported");
  check("importKey jwk HMAC refuses an unusable hash at the entry point",
    (await code(function () { return subtle.importKey("jwk", { kty: "oct", k: "AAAAAAAAAAAAAAAAAAAAAA" }, { name: "HMAC", hash: "SHAKE256" }, false, ["sign"]); })) === "webcrypto/not-supported");
  check("generateKey RSA refuses an unusable hash before generating the key",
    (await code(function () { return subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHAKE256" }, false, ["sign", "verify"]); })) === "webcrypto/not-supported");
}

// digestStream hashes an async iterable of chunks in one pass under several algorithms; each result
// MUST equal the one-shot digest of the concatenated chunks (chunk boundaries never matter), and a
// bad algorithm list / non-iterable source / non-byte chunk MUST fail closed before any hash runs.
async function testDigestStream() {
  var payload = Buffer.from("digestStream single-pass byte-identity across chunk boundaries and algorithms");
  function chunks(buf, n) { return (async function* () { for (var i = 0; i < buf.length; i += n) yield buf.subarray(i, i + n); })(); }
  var algs = ["SHA-256", "SHA-384", "SHA-512", "SHAKE128", "SHAKE256"];
  for (var a = 0; a < algs.length; a++) {
    var oneShot = Buffer.from(await subtle.digest(algs[a], payload));
    for (var n = 1; n < 30; n += 11) {
      var streamed = Buffer.from((await subtle.digestStream([algs[a]], chunks(payload, n)))[0]);
      check("digestStream " + algs[a] + " chunk=" + n + " equals the one-shot digest", Buffer.compare(streamed, oneShot) === 0);
    }
  }
  // one single-use stream, two algorithms, one pass: each output matches its own one-shot digest.
  var multi = await subtle.digestStream(["SHA-256", "SHA-512"], chunks(payload, 5));
  check("digestStream multi-hash[0] is the SHA-256 one-shot", Buffer.compare(Buffer.from(multi[0]), Buffer.from(await subtle.digest("SHA-256", payload))) === 0);
  check("digestStream multi-hash[1] is the SHA-512 one-shot", Buffer.compare(Buffer.from(multi[1]), Buffer.from(await subtle.digest("SHA-512", payload))) === 0);
  // an empty stream digests the empty message.
  check("digestStream over an empty stream is the digest of the empty message",
    Buffer.compare(Buffer.from((await subtle.digestStream(["SHA-256"], chunks(Buffer.alloc(0), 4)))[0]), Buffer.from(await subtle.digest("SHA-256", Buffer.alloc(0)))) === 0);
  // fail-closed doors.
  check("digestStream refuses a non-array algorithm list",
    (await code(function () { return subtle.digestStream("SHA-256", chunks(payload, 4)); })) === "webcrypto/syntax");
  check("digestStream refuses an empty algorithm list",
    (await code(function () { return subtle.digestStream([], chunks(payload, 4)); })) === "webcrypto/syntax");
  check("digestStream refuses a source that is not an async iterable",
    (await code(function () { return subtle.digestStream(["SHA-256"], [payload]); })) === "webcrypto/syntax");
  check("digestStream refuses a chunk that is not a byte source",
    (await code(function () { return subtle.digestStream(["SHA-256"], (async function* () { yield "not bytes"; })()); })) === "webcrypto/data");
  // digestStream detects an async iterable through the async-iterator symbol captured at load, not a
  // live global Symbol lookup, so a co-resident that replaces Symbol cannot make a real stream look
  // non-iterable and be refused. Restore Symbol immediately in a finally.
  var payload2 = Buffer.from("captured async-iterator symbol survives a replaced global Symbol");
  var realSymbol = global.Symbol;
  var streamedUnderReplacedSymbol;
  try {
    global.Symbol = function () { return realSymbol.apply(this, arguments); };
    streamedUnderReplacedSymbol = await subtle.digestStream(["SHA-256"], chunks(payload2, 6));
  } finally { global.Symbol = realSymbol; }
  check("digestStream uses the captured async-iterator symbol, not the live global Symbol",
    Buffer.compare(Buffer.from(streamedUnderReplacedSymbol[0]), Buffer.from(await subtle.digest("SHA-256", payload2))) === 0);
  // The digest stays bound to the bytes the stream yielded even if a hostile iterator replaces
  // Hash.prototype.update during the await between chunks: the captured update/digest cannot be
  // steered by the swap. Without the capture, dropping the second chunk would make digest("ab")
  // equal digest("a") -- a forged digest the streamed CMS sign/verify would then trust.
  var realHashUpdate = nodeCrypto.Hash.prototype.update;
  var hostile = (async function* () {
    yield Buffer.from("a");
    nodeCrypto.Hash.prototype.update = function () { return this; };
    yield Buffer.from("b");
  })();
  var underSwap;
  try { underSwap = await subtle.digestStream(["SHA-256"], hostile); }
  finally { nodeCrypto.Hash.prototype.update = realHashUpdate; }
  check("digestStream binds the digest to the streamed bytes despite a mid-stream Hash.update swap",
    Buffer.compare(Buffer.from(underSwap[0]), Buffer.from(await subtle.digest("SHA-256", Buffer.from("ab")))) === 0);
  // digestStream reads Symbol.asyncIterator exactly once: a source exposing it through a one-shot
  // accessor (the method on the first read, undefined after) is consumed, as a bare `for await` would,
  // not refused by a second lookup that a preflight-plus-loop would make.
  var oneShotServed = false;
  var oneShotSource = {};
  Object.defineProperty(oneShotSource, Symbol.asyncIterator, { configurable: true, get: function () {
    if (oneShotServed) return undefined;
    oneShotServed = true;
    return async function* () { yield Buffer.from("a"); yield Buffer.from("b"); };
  } });
  var oneShotDigest = await subtle.digestStream(["SHA-256"], oneShotSource);
  check("digestStream reads Symbol.asyncIterator once (a one-shot-accessor source is consumed)",
    Buffer.compare(Buffer.from(oneShotDigest[0]), Buffer.from(await subtle.digest("SHA-256", Buffer.from("ab")))) === 0);
  // digestStream reads the iterator's `next` exactly once (captured), as native for-await does: an
  // iterator whose `next` is a one-shot accessor is driven, not refused by a second lookup.
  var nextServed = false;
  var backingGen = (async function* () { yield Buffer.from("a"); yield Buffer.from("b"); })();
  var oneShotNextIter = {};
  Object.defineProperty(oneShotNextIter, "next", { get: function () { if (nextServed) return undefined; nextServed = true; return backingGen.next.bind(backingGen); } });
  oneShotNextIter[Symbol.asyncIterator] = function () { return oneShotNextIter; };
  var oneShotNextDigest = await subtle.digestStream(["SHA-256"], oneShotNextIter);
  check("digestStream reads the iterator's next once (a one-shot-next iterator is consumed)",
    Buffer.compare(Buffer.from(oneShotNextDigest[0]), Buffer.from(await subtle.digest("SHA-256", Buffer.from("ab")))) === 0);
  // When a chunk is bad AND the iterator's `return` cleanup throws (even as a throwing accessor read
  // during completion), the ORIGINAL chunk error is what surfaces, not the cleanup fault: the
  // best-effort completion runs fully inside the guard, so it cannot mask the malformed-chunk verdict.
  var badChunkThrowingReturn = {};
  badChunkThrowingReturn[Symbol.asyncIterator] = function () {
    var yielded = false;
    var it = { next: function () { if (yielded) return Promise.resolve({ done: true }); yielded = true; return Promise.resolve({ value: "not a byte source", done: false }); } };
    Object.defineProperty(it, "return", { get: function () { throw new Error("hostile return getter"); } });
    return it;
  };
  var cleanupCode = await subtle.digestStream(["SHA-256"], badChunkThrowingReturn).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("digestStream surfaces the chunk error even when the iterator's return cleanup throws", cleanupCode === "webcrypto/data");
  // digestStream follows the async-iteration protocol: it acquires via Symbol.asyncIterator, never the
  // source's own `next`. A source with a DECOY `next` (different bytes) whose Symbol.asyncIterator
  // returns the real iterator must hash the iterator's bytes, exactly what `for await` consumes.
  var decoyCalled = 0;
  var protoSrc = {};
  protoSrc.next = function () { return Promise.resolve(decoyCalled++ === 0 ? { value: Buffer.from("WRONG"), done: false } : { done: true }); };
  protoSrc[Symbol.asyncIterator] = function () { return (async function* () { yield Buffer.from("a"); yield Buffer.from("b"); })(); };
  var protoDigest = await subtle.digestStream(["SHA-256"], protoSrc);
  check("digestStream acquires via Symbol.asyncIterator, not the source's own next",
    Buffer.compare(Buffer.from(protoDigest[0]), Buffer.from(await subtle.digest("SHA-256", Buffer.from("ab")))) === 0);
  // An unsupported algorithm rejects BEFORE the iterator is acquired, so a factory that opens a
  // resource is never invoked on a pre-hash rejection (the lazy-stream guarantee CMS relies on).
  var acquiredOnBadAlg = false, badAlgSrc = {};
  badAlgSrc[Symbol.asyncIterator] = function () { acquiredOnBadAlg = true; return (async function* () { yield Buffer.from("x"); })(); };
  var badAlgCode = await subtle.digestStream(["NOT-A-REAL-ALGORITHM"], badAlgSrc).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("digestStream rejects an unsupported algorithm without acquiring the iterator",
    badAlgCode === "webcrypto/not-supported" && acquiredOnBadAlg === false);
  // A sparse algorithm list (a hole) is rejected with a typed webcrypto/syntax before any chunk is
  // read, not left as a hole that later updates `undefined` with a raw TypeError or yields sparse output.
  var sparse = []; sparse[1] = "SHA-256";
  var sparseCode = await subtle.digestStream(sparse, chunks(Buffer.from("x"), 4)).then(function () { return "NO-THROW"; }, function (e) { return e && e.code; });
  check("digestStream rejects a sparse algorithm list with a typed error", sparseCode === "webcrypto/syntax");
  // A factory that acquires a resource but returns an iterator with a non-callable `next` is rejected
  // with webcrypto/syntax AND the iterator's return() is still invoked, so the resource is released:
  // the validation of `next` is inside the cleanup boundary, not before it.
  var badNextReturned = false, badNextSrc = {};
  badNextSrc[Symbol.asyncIterator] = function () { return { next: 1, return: function () { badNextReturned = true; return Promise.resolve({ done: true }); } }; };
  var badNextCode = await subtle.digestStream(["SHA-256"], badNextSrc).then(function () { return "NO-THROW"; }, function (e) { return e && e.code; });
  check("digestStream rejects an iterator with a non-callable next", badNextCode === "webcrypto/syntax");
  check("digestStream closes the acquired iterator when next is invalid (return called)", badNextReturned === true);
}

// RSA-PSS with no explicit saltLength signs + verifies via the digest-length
// default (RSA_PSS_SALTLEN_DIGEST) on both the sign and verify branches.
async function testRsaPssDefaultSalt() {
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, hash: "SHA-256" }, true, ["sign", "verify"]);
  var data = Buffer.from("pss default salt");
  var sig = await subtle.sign({ name: "RSA-PSS" }, pss.privateKey, data);
  check("RSA-PSS with no saltLength signs + verifies (digest-length default)",
    (await subtle.verify({ name: "RSA-PSS" }, pss.publicKey, sig, data)) === true);
}

// RSA-OAEP with an explicit label round-trips through the label-present branch of
// both encrypt and decrypt; the same label must be supplied to decrypt.
async function testRsaOaepLabel() {
  var oaep = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt", "decrypt"]);
  var label = Buffer.from("oaep-label");
  var ct = await subtle.encrypt({ name: "RSA-OAEP", label: label }, oaep.publicKey, Buffer.from("secret"));
  var pt = await subtle.decrypt({ name: "RSA-OAEP", label: label }, oaep.privateKey, ct);
  check("RSA-OAEP with an explicit label round-trips", Buffer.from(pt).toString() === "secret");
}

// encrypt / decrypt with an algorithm the key is permitted for (usage present)
// but that is not a recognized encrypt/decrypt algorithm fails not-supported.
async function testEncryptDecryptUnsupported() {
  var aes = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  check("encrypt with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.encrypt({ name: "HMAC" }, aes, Buffer.from("x")); })) === "webcrypto/not-supported");
  check("decrypt with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.decrypt({ name: "HMAC" }, aes, Buffer.from("x")); })) === "webcrypto/not-supported");
}

// deriveBits / deriveKey with the correct usage but an unrecognized derivation
// algorithm fails not-supported (the name check follows the usage check).
async function testDeriveUnsupportedAlg() {
  var ecdh = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits", "deriveKey"]);
  check("deriveBits with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.deriveBits({ name: "FOO" }, ecdh.privateKey, 128); })) === "webcrypto/not-supported");
  check("deriveKey with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.deriveKey({ name: "FOO" }, ecdh.privateKey, { name: "AES-GCM", length: 128 }, true, ["encrypt"]); })) === "webcrypto/not-supported");
}

// wrapKey / unwrapKey: an unrecognized wrap algorithm fails not-supported; the
// "jwk" wrap format serializes the exported JWK before content encryption and
// round-trips through a content-encryption (AES-GCM) wrapping key.
async function testWrapUnsupportedAndJwk() {
  var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var target = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  check("wrapKey with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.wrapKey("raw", target, kek, { name: "HMAC" }); })) === "webcrypto/not-supported");
  check("unwrapKey with an unrecognized algorithm rejects (not-supported)",
    (await code(function () { return subtle.unwrapKey("raw", Buffer.alloc(24), kek, { name: "HMAC" }, { name: "AES-GCM", length: 128 }, true, ["encrypt"]); })) === "webcrypto/not-supported");

  var gcmKek = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(12));
  var wrapped = await subtle.wrapKey("jwk", target, gcmKek, { name: "AES-GCM", iv: iv });
  var unwrapped = await subtle.unwrapKey("jwk", wrapped, gcmKek, { name: "AES-GCM", iv: iv }, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  check("wrapKey/unwrapKey with the 'jwk' format round-trips the key",
    hex(await subtle.exportKey("raw", target)) === hex(await subtle.exportKey("raw", unwrapped)) && unwrapped.type === "secret");
}

// importKey format + descriptor edges: an omitted keyUsages defaults to []; a
// non-HMAC oct JWK, a private JWK, a raw OKP (X25519) public key, and an spki
// EdDSA public key each import with the right shape; a bogus format, a malformed
// raw EC point, and a raw RSA request each fail closed; an RSA import with no
// hash carries an undefined algorithm.hash.
/* The import's job is to bind the algorithm a caller NAMED to the key they supplied, and it settles
   that by asking the key which family it belongs to. That answer comes from a getter on a node
   prototype, so reading it at call time let a replacement answer for a key it is not: one returning
   "rsa" made an Ed25519 SPKI import as RSA-PSS, and every later operation then ran under an algorithm
   the key does not belong to. The accessor is captured when the engine loads, so this drives the
   shipped verb with the getter replaced and asserts the refusal still stands. */
async function testAReplacedKeyTypeAccessorCannotRebindAnImport() {
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var edSpki = await subtle.exportKey("spki", ed.publicKey);
  var cleanCode = await code(function () {
    return subtle.importKey("spki", edSpki, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]);
  });
  check("CONTROL an Ed25519 SPKI is refused as RSA-PSS with nothing replaced (" + cleanCode + ")",
    cleanCode === "webcrypto/data");

  // The accessor sits on the shared asymmetric parent, between KeyObject.prototype and the two key
  // prototypes, which is where the engine captured it from.
  var keyProto = Object.getPrototypeOf(nodeCrypto.generateKeyPairSync("ed25519").publicKey);
  var holder = null, descriptor = null;
  for (var cur = keyProto; cur !== null && cur !== Object.prototype; cur = Object.getPrototypeOf(cur)) {
    var d = Object.getOwnPropertyDescriptor(cur, "asymmetricKeyType");
    if (d && typeof d.get === "function") { holder = cur; descriptor = d; break; }
  }
  check("CONTROL the asymmetricKeyType accessor was located to replace", holder !== null);

  var underCode, liveAnswer;
  try {
    Object.defineProperty(holder, "asymmetricKeyType", { get: function () { return "rsa"; }, configurable: true });
    liveAnswer = nodeCrypto.generateKeyPairSync("ed25519").publicKey.asymmetricKeyType;
    underCode = await code(function () {
      return subtle.importKey("spki", edSpki, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]);
    });
  } finally {
    Object.defineProperty(holder, "asymmetricKeyType", descriptor);
  }
  check("CONTROL the replaced accessor answers \"rsa\" for an Ed25519 key through the live read (" +
    liveAnswer + ")", liveAnswer === "rsa");
  check("a replaced asymmetricKeyType accessor cannot make importKey accept an Ed25519 key as " +
    "RSA-PSS (" + underCode + ")", underCode === "webcrypto/data");

  // The same question asked of a forged plain object: the duck-typed form this check used was
  // satisfied by any object carrying the field, so one could pass as a key and be used as one.
  var forgedCode = await code(function () {
    return subtle.importKey("node.keyObject", { asymmetricKeyType: "rsa", type: "public" },
      { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]);
  });
  check("a plain object carrying an asymmetricKeyType field is not accepted as a key (" + forgedCode + ")",
    forgedCode !== "NO-THROW");
}

async function testImportKeyEdges() {
  var ecdh = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var spki = await subtle.exportKey("spki", ecdh.publicKey);
  var noUsages = await subtle.importKey("spki", spki, { name: "ECDH", namedCurve: "P-256" }, true);
  check("importKey with no keyUsages defaults to an empty usage set", noUsages.usages.length === 0);

  var kbuf = Buffer.alloc(16, 5);
  var aesImp = await subtle.importKey("jwk", { kty: "oct", k: kbuf.toString("base64url") }, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
  check("importKey jwk oct (non-HMAC) imports an AES key of the raw length",
    aesImp.algorithm.name === "AES-GCM" && aesImp.algorithm.length === 128 && hex(await subtle.exportKey("raw", aesImp)) === hex(kbuf));

  var edkp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var privJwk = await subtle.exportKey("jwk", edkp.privateKey);
  var privImp = await subtle.importKey("jwk", privJwk, { name: "Ed25519" }, true, ["sign"]);
  var edData = Buffer.from("jwk private import");
  var edSig = await subtle.sign({ name: "Ed25519" }, privImp, edData);
  check("importKey jwk with a 'd' member imports a private key that signs",
    privImp.type === "private" && (await subtle.verify({ name: "Ed25519" }, edkp.publicKey, edSig, edData)) === true);

  var x2 = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  var xraw = await subtle.exportKey("raw", x2.publicKey);
  var xpub = await subtle.importKey("raw", xraw, { name: "X25519" }, true, []);
  var x1 = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  check("importKey raw X25519 public derives the same secret as the original peer key",
    xpub.algorithm.name === "X25519" &&
    hex(await subtle.deriveBits({ name: "X25519", public: xpub }, x1.privateKey, 256)) ===
    hex(await subtle.deriveBits({ name: "X25519", public: x2.publicKey }, x1.privateKey, 256)));

  var edspki = await subtle.exportKey("spki", edkp.publicKey);
  var edPub = await subtle.importKey("spki", edspki, { name: "Ed25519" }, true, ["verify"]);
  check("importKey spki Ed25519 keeps the canonical label and verifies",
    edPub.algorithm.name === "Ed25519" && (await subtle.verify({ name: "Ed25519" }, edPub, edSig, edData)) === true);
  var ed448 = await subtle.generateKey({ name: "Ed448" }, true, ["sign", "verify"]);
  var ed448spki = await subtle.exportKey("spki", ed448.publicKey);
  var ed448Pub = await subtle.importKey("spki", ed448spki, { name: "Ed448" }, true, ["verify"]);
  check("importKey spki Ed448 keeps the canonical label", ed448Pub.algorithm.name === "Ed448");

  var rsa = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, hash: "SHA-256" }, true, ["sign", "verify"]);
  var rsaSpki = await subtle.exportKey("spki", rsa.publicKey);
  check("importKey spki RSA with no hash is refused, hash being required in RsaHashedImportParams",
    (await code(function () { return subtle.importKey("spki", rsaSpki, { name: "RSA-PSS" }, true, ["verify"]); })) === "webcrypto/syntax");

  check("importKey with an unsupported format rejects (not-supported)",
    (await code(function () { return subtle.importKey("bogus", Buffer.alloc(4), { name: "AES-GCM" }, true, ["encrypt"]); })) === "webcrypto/not-supported");
  check("importKey raw EC with a malformed point rejects (data)",
    (await code(function () { return subtle.importKey("raw", Buffer.from([1, 2, 3]), { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");
  check("importKey raw for a public-key algorithm with no raw form rejects (not-supported)",
    (await code(function () { return subtle.importKey("raw", Buffer.alloc(10), { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]); })) === "webcrypto/not-supported");
}

// exportKey edges: a secret key rejects the asymmetric 'spki' format; an
// unsupported format is not-supported; a public-key algorithm with no raw point
// form (RSA) rejects raw export.
async function testExportKeyEdges() {
  var hmacKey = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("exportKey of a secret key to 'spki' rejects (not-supported)",
    (await code(function () { return subtle.exportKey("spki", hmacKey); })) === "webcrypto/not-supported");
  var ecdh = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  check("exportKey with an unsupported format rejects (not-supported)",
    (await code(function () { return subtle.exportKey("bogus", ecdh.publicKey); })) === "webcrypto/not-supported");
  var rsa = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt", "decrypt"]);
  check("exportKey raw of an RSA public key rejects (not-supported)",
    (await code(function () { return subtle.exportKey("raw", rsa.publicKey); })) === "webcrypto/not-supported");
}

// HKDF deriveBits with no info uses an empty-info default. An HKDF, PBKDF2 or
// X963KDF derivedKeyType has no length member: W3C WebCrypto sec. 33.4.3 and
// 34.4.3 ("Get key length": "Return null.") give deriveKey (sec. 14.3.7) a
// null length, so an ECDH or X25519 base derives the whole shared secret (sec.
// 24.4.2 and 26.3.1, "If length is null: Return secret.") and an HKDF or PBKDF2
// base refuses (sec. 33.4.1 and 34.4.1, "If length is null or is not a
// multiple of 8, then throw an OperationError."). A `length` written on the
// derivedKeyType is not read. Node.js 26.15.0's globalThis.crypto.subtle
// answers the same for every ECDH, X25519, HKDF and PBKDF2 pair below.
async function testHkdfInfoAndDeriveKeyKdfLength() {
  var ikm = await subtle.importKey("raw", Buffer.from("input key material"), { name: "HKDF" }, false, ["deriveBits"]);
  check("HKDF deriveBits with no info is refused, info being required in HkdfParams",
    (await code(function () { return subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.from("salt") }, ikm, 256); })) === "webcrypto/syntax");

  var hkdf = { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: Buffer.alloc(0) };
  async function expand(key) { return Buffer.from(await subtle.deriveBits(hkdf, key, 128)); }
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  var b = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  var full = Buffer.from(await subtle.deriveBits({ name: "ECDH", public: b.publicKey }, a.privateKey, 256));
  var fromFull = await expand(await subtle.importKey("raw", full, "HKDF", false, ["deriveBits"]));
  var fromHalf = await expand(await subtle.importKey("raw", full.subarray(0, 16), "HKDF", false, ["deriveBits"]));
  var stated = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "HKDF", length: 128 }, false, ["deriveBits"]);
  var bare = await subtle.deriveKey({ name: "ECDH", public: b.publicKey }, a.privateKey, { name: "HKDF" }, false, ["deriveBits"]);
  check("deriveKey ECDH P-256 to HKDF with length 128 keys the HKDF with the whole 256-bit secret, as with no length",
    stated.type === "secret" && stated.algorithm.name === "HKDF" &&
    (await expand(stated)).equals(fromFull) && (await expand(bare)).equals(fromFull) && !fromFull.equals(fromHalf));

  var x = await subtle.generateKey({ name: "X25519" }, true, ["deriveKey", "deriveBits"]);
  var y = await subtle.generateKey({ name: "X25519" }, true, ["deriveKey", "deriveBits"]);
  var xFull = Buffer.from(await subtle.deriveBits({ name: "X25519", public: y.publicKey }, x.privateKey, 256));
  var xStated = await subtle.deriveKey({ name: "X25519", public: y.publicKey }, x.privateKey, { name: "HKDF", length: 64 }, false, ["deriveBits"]);
  check("deriveKey X25519 to HKDF with length 64 keys the HKDF with the whole 256-bit secret",
    (await expand(xStated)).equals(await expand(await subtle.importKey("raw", xFull, "HKDF", false, ["deriveBits"]))));

  var hBase = await subtle.importKey("raw", Buffer.alloc(32, 3), "HKDF", false, ["deriveKey"]);
  var pBase = await subtle.importKey("raw", Buffer.from("password"), "PBKDF2", false, ["deriveKey"]);
  var pbkdf2 = { name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(8), iterations: 1000 };
  var targets = [{ name: "HKDF" }, { name: "HKDF", length: 128 }, { name: "PBKDF2", length: 128 }, { name: "X963KDF", length: 128 }];
  for (var i = 0; i < targets.length; i++) {
    var t = targets[i];
    check("deriveKey HKDF to " + JSON.stringify(t) + " is refused (the derived length is null)",
      (await code(function () { return subtle.deriveKey(hkdf, hBase, t, false, ["deriveBits"]); })) === "webcrypto/operation");
    check("deriveKey PBKDF2 to " + JSON.stringify(t) + " is refused (the derived length is null)",
      (await code(function () { return subtle.deriveKey(pbkdf2, pBase, t, false, ["deriveBits"]); })) === "webcrypto/operation");
  }
}

// A node:crypto fault crossing the public webcrypto surface MUST be a typed WebCryptoError,
// never a raw node Error; and an imported key whose TYPE disagrees with the requested
// algorithm is a DataError, not a mislabeled CryptoKey (algorithm confusion).
async function testNodeErrorTyping() {
  // Import key-type vs algorithm-name mismatch -> DataError (fail-open otherwise: an RSA key
  // labeled Ed25519 would then "sign" under the wrong scheme).
  var rsaPkcs8 = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "der", type: "pkcs8" });
  check("importKey: RSA pkcs8 under {name:Ed25519} rejected (webcrypto/data)",
    (await code(async function () { await subtle.importKey("pkcs8", rsaPkcs8, { name: "Ed25519" }, true, ["sign"]); })) === "webcrypto/data");
  var rsaSpki = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" });
  check("importKey: RSA spki under {name:ECDSA,P-256} rejected (webcrypto/data)",
    (await code(async function () { await subtle.importKey("spki", rsaSpki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");
  var edPkcs8 = nodeCrypto.generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" });
  check("importKey: an Ed25519 pkcs8 under {name:RSA-PSS} rejected (webcrypto/data)",
    (await code(async function () { await subtle.importKey("pkcs8", edPkcs8, { name: "RSA-PSS", hash: "SHA-256" }, true, ["sign"]); })) === "webcrypto/data");
  // The PQC families import the same key-is-authority rule: an RSA key under a PQC name
  // (ML-DSA / SLH-DSA) is a DataError, not a mislabeled PQC key that would then run RSA.
  check("importKey: an RSA pkcs8 under {name:ML-DSA-44} rejected (webcrypto/data)",
    (await code(async function () { await subtle.importKey("pkcs8", rsaPkcs8, { name: "ML-DSA-44" }, true, ["sign"]); })) === "webcrypto/data");
  check("importKey: an RSA spki under {name:SLH-DSA-SHA2-128s} rejected (webcrypto/data)",
    (await code(async function () { await subtle.importKey("spki", rsaSpki, { name: "SLH-DSA-SHA2-128s" }, true, ["verify"]); })) === "webcrypto/data");

  // AES-KW wrap/unwrap of a non-8-multiple length -> typed OperationError, not a raw throw.
  var kwKey = await subtle.importKey("raw", new Uint8Array(16), { name: "AES-KW" }, false, ["wrapKey", "unwrapKey"]);
  var gcmKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  check("wrapKey: AES-KW over a jwk pads the JSON to a multiple of 8 and wraps it",
    (await code(async function () { await subtle.wrapKey("jwk", gcmKey, kwKey, { name: "AES-KW" }); })) === "NO-THROW");
  var hmacShort = await subtle.importKey("raw", new Uint8Array(1), { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("wrapKey: AES-KW over a raw key of a non-8-multiple length -> webcrypto/operation, not a raw throw",
    (await code(async function () { await subtle.wrapKey("raw", hmacShort, kwKey, { name: "AES-KW" }); })) === "webcrypto/operation");
  check("unwrapKey: AES-KW wrapped input of a non-8-multiple length -> webcrypto/operation",
    (await code(async function () { await subtle.unwrapKey("raw", new Uint8Array(20), kwKey, { name: "AES-KW" }, { name: "AES-GCM", length: 256 }, true, ["encrypt"]); })) === "webcrypto/operation");

  // A tampered AES-GCM ciphertext (bad auth tag) -> typed OperationError, never a raw fault.
  var iv = nodeCrypto.randomBytes(12);
  var ctBuf = Buffer.from(await subtle.encrypt({ name: "AES-GCM", iv: iv }, gcmKey, Buffer.from("secret")));
  ctBuf[ctBuf.length - 1] = ctBuf[ctBuf.length - 1] ^ 0xff;
  check("decrypt: a tampered AES-GCM ciphertext (bad tag) -> webcrypto/operation, not a raw throw",
    (await code(async function () { await subtle.decrypt({ name: "AES-GCM", iv: iv }, gcmKey, ctBuf); })) === "webcrypto/operation");
}

// AES-GCM decrypt: a ciphertext shorter than the authentication tag it must carry
// is an OperationError, caught BEFORE the subarray split (a negative-length split
// would otherwise clamp and hand node a malformed tag). Covers the length gate for
// both the default 128-bit tag and an explicit shorter tagLength.
async function testAesGcmShortCiphertext() {
  var key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  var iv = pki.webcrypto.getRandomValues(new Uint8Array(12));
  check("AES-GCM decrypt rejects a ciphertext shorter than the 128-bit tag",
    (await code(async function () { await subtle.decrypt({ name: "AES-GCM", iv: iv }, key, new Uint8Array(4)); })) === "webcrypto/operation");
  // With an explicit 96-bit tagLength the gate moves to 12 bytes; a 10-byte input is still short.
  check("AES-GCM decrypt rejects a ciphertext shorter than an explicit 96-bit tag",
    (await code(async function () { await subtle.decrypt({ name: "AES-GCM", iv: iv, tagLength: 96 }, key, new Uint8Array(10)); })) === "webcrypto/operation");
  // A ciphertext of exactly the tag length (empty plaintext + full tag) is NOT short --
  // it must reach the cipher and fail on the (unauthenticatable) tag, not the length gate.
  check("AES-GCM decrypt of a tag-length-only ciphertext reaches the cipher (bad tag)",
    (await code(async function () { await subtle.decrypt({ name: "AES-GCM", iv: iv }, key, new Uint8Array(16)); })) === "webcrypto/operation");
}

// AES-KW wrap: when the node cipher construction itself faults (a wrapping key whose
// exported length is not a valid AES size, so "aes<len>-wrap" is not a cipher), the
// failure is a typed OperationError, never a raw node throw crossing the public API.
// A 160-bit raw AES-KW key reaches the wrap cipher (its serialized target passes the
// RFC 3394 length gate) and faults at createCipheriv.
async function testAesImportLength() {
  // A raw or JWK-oct AES key whose length is not 128/192/256 bits is a DataError AT IMPORT
  // (W3C WebCrypto), never a CryptoKey that would only fault at first use -- where node
  // builds an invalid "aes-160-*" cipher name. Every AES algorithm + the JWK oct path.
  var bad = new Uint8Array(20); // 160 bits
  check("importKey raw: a 160-bit AES-GCM key rejected at import (webcrypto/data)",
    (await code(async function () { await subtle.importKey("raw", bad, { name: "AES-GCM" }, true, ["encrypt"]); })) === "webcrypto/data");
  check("importKey raw: a 160-bit AES-CBC key rejected at import (webcrypto/data)",
    (await code(async function () { await subtle.importKey("raw", bad, { name: "AES-CBC" }, true, ["encrypt"]); })) === "webcrypto/data");
  check("importKey raw: a 160-bit AES-CTR key rejected at import (webcrypto/data)",
    (await code(async function () { await subtle.importKey("raw", bad, { name: "AES-CTR" }, true, ["encrypt"]); })) === "webcrypto/data");
  check("importKey raw: a 160-bit AES-KW key rejected at import (webcrypto/data)",
    (await code(async function () { await subtle.importKey("raw", bad, { name: "AES-KW" }, true, ["wrapKey"]); })) === "webcrypto/data");
  // The JWK oct path enforces the same length gate.
  check("importKey jwk-oct: a 160-bit AES-GCM key rejected at import (webcrypto/data)",
    (await code(async function () {
      await subtle.importKey("jwk", { kty: "oct", k: Buffer.from(bad).toString("base64url") }, { name: "AES-GCM" }, true, ["encrypt"]);
    })) === "webcrypto/data");
  // An HMAC raw key carries no length restriction (a 160-bit HMAC key is legal).
  check("importKey raw: a 160-bit HMAC key still imports (no AES length gate)",
    (await code(async function () { await subtle.importKey("raw", bad, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); })) === "NO-THROW");
  // A conforming 128-bit AES key still imports.
  check("importKey raw: a 128-bit AES-GCM key still imports",
    (await code(async function () { await subtle.importKey("raw", new Uint8Array(16), { name: "AES-GCM" }, true, ["encrypt"]); })) === "NO-THROW");
}

// AES-KW unwrap: a wrapped input of VALID length (multiple of 8, >= 24) whose RFC 3394
// integrity block fails inside final() is a typed OperationError -- the first point a
// tampered wrapped key can be noticed. The length gate at the top cannot catch this
// (the length is legal); only the integrity check inside the cipher does.
async function testAesKwUnwrapIntegrity() {
  var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var target = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
  var wrapped = Buffer.from(await subtle.wrapKey("raw", target, kek, { name: "AES-KW" }));
  check("AES-KW wrapped length is legal (24 bytes for a 16-byte key)", wrapped.length === 24 && wrapped.length % 8 === 0);
  // Flip the last byte: length stays legal, the integrity check must fail.
  var tampered = Buffer.from(wrapped); tampered[tampered.length - 1] = tampered[tampered.length - 1] ^ 0xff;
  check("AES-KW unwrap of a tampered (valid-length) wrapped key -> webcrypto/operation",
    (await code(async function () { await subtle.unwrapKey("raw", tampered, kek, { name: "AES-KW" }, { name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]); })) === "webcrypto/operation");
}

// raw import/export for the X448 OKP family: a raw X448 public point keeps its X448
// label (the last arm of the OKP curve dispatch) and agrees on the same shared secret
// as the original peer key -- the X25519 arm is exercised elsewhere; this pins X448.
async function testX448RawImportExport() {
  var x2 = await subtle.generateKey({ name: "X448" }, true, ["deriveBits"]);
  var raw = await subtle.exportKey("raw", x2.publicKey);
  check("raw X448 public export is the 56-byte point", raw.byteLength === 56);
  var xpub = await subtle.importKey("raw", raw, { name: "X448" }, true, []);
  check("raw X448 import is labeled X448", xpub.algorithm.name === "X448");
  var x1 = await subtle.generateKey({ name: "X448" }, true, ["deriveBits"]);
  check("raw X448 import derives the same secret as the original peer key",
    hex(await subtle.deriveBits({ name: "X448", public: xpub }, x1.privateKey, 448)) ===
    hex(await subtle.deriveBits({ name: "X448", public: x2.publicKey }, x1.privateKey, 448)));
}

// spki import of an algorithm with no EC/RSA/EdDSA-specific label rule (X25519 / X448 /
// the ML-DSA PQC family) carries the algorithm name straight through _algFromImport's
// final return, after the key-type-is-authority check passes.
async function testAsymImportCarriesLabel() {
  var x = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  var xspki = await subtle.exportKey("spki", x.publicKey);
  var ximp = await subtle.importKey("spki", xspki, { name: "X25519" }, true, []);
  check("spki import of X25519 carries the X25519 label", ximp.algorithm.name === "X25519" && ximp.type === "public");

  var ml = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var mlspki = await subtle.exportKey("spki", ml.publicKey);
  var mlimp = await subtle.importKey("spki", mlspki, { name: "ML-DSA-44" }, true, ["verify"]);
  var data = Buffer.from("ml-dsa spki import verifies");
  var sig = await subtle.sign({ name: "ML-DSA-44" }, ml.privateKey, data);
  check("spki import of ML-DSA-44 carries the label and verifies",
    mlimp.algorithm.name === "ML-DSA-44" && (await subtle.verify({ name: "ML-DSA-44" }, mlimp, sig, data)) === true);
}

// An RSA key descriptor whose hash is given as an OBJECT (`{ name: "SHA-256" }`) rather
// than a string flows through _hashObj's object arm: the stored algorithm.hash must be
// the normalized `{ name }` form, and the key must sign + verify under the resolved hash.
async function testRsaObjectHash() {
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, hash: { name: "SHA-256" } }, true, ["sign", "verify"]);
  check("generateKey RSA-PSS accepts an object hash and stores { name }",
    pss.publicKey.algorithm.hash && pss.publicKey.algorithm.hash.name === "SHA-256");
  var data = Buffer.from("rsa object-hash sign/verify");
  var sig = await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pss.privateKey, data);
  check("RSA-PSS key minted from an object hash verifies",
    (await subtle.verify({ name: "RSA-PSS", saltLength: 32 }, pss.publicKey, sig, data)) === true);
  // The same object-hash arm on the import path (spki, RSA -> _algFromImport).
  var spki = await subtle.exportKey("spki", pss.publicKey);
  var imp = await subtle.importKey("spki", spki, { name: "RSA-PSS", hash: { name: "SHA-256" } }, true, ["verify"]);
  check("importKey spki RSA with an object hash stores { name }",
    imp.algorithm.hash && imp.algorithm.hash.name === "SHA-256");
}

// The public pki.webcrypto.CryptoKey constructor: an omitted usages argument yields an
// empty (own, non-shared) usage array, and the handle is stored non-enumerably.
async function testCryptoKeyConstructor() {
  var ck = new pki.webcrypto.CryptoKey("public", true, { name: "Ed25519" }, undefined, null);
  check("CryptoKey with no usages defaults to an empty usage array",
    Array.isArray(ck.usages) && ck.usages.length === 0);
  check("CryptoKey stores type / extractable / algorithm as given",
    ck.type === "public" && ck.extractable === true && ck.algorithm.name === "Ed25519");
  check("CryptoKey._handle is non-enumerable",
    Object.keys(ck).indexOf("_handle") === -1 && Object.prototype.hasOwnProperty.call(ck, "_handle"));
  // A provided usages array is COPIED (slice), not aliased -- mutating the source
  // must not change the key's own set.
  var src = ["sign"];
  var ck2 = new pki.webcrypto.CryptoKey("private", false, { name: "Ed25519" }, src, null);
  src.push("verify");
  check("CryptoKey copies the usages array (no alias to the caller's)",
    ck2.usages.length === 1 && ck2.usages[0] === "sign");
}

// This engine reads key material through its own CryptoKey handle. A key minted by a different
// WebCrypto implementation carries no such handle, so every operation that would reach for it
// refuses with a typed verdict naming which implementation the key came from, rather than letting
// a bare type error escape from inside the crypto library.
async function testForeignKeyRefusal() {
  var nodeWc = require("crypto").webcrypto;
  var f = await nodeWc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ecdhF = await nodeWc.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var ecdhOwn = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  var cases = [
    ["sign", function () { return subtle.sign({ name: "ECDSA", hash: "SHA-256" }, f.privateKey, Buffer.from("m")); }],
    ["verify", function () { return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, f.publicKey, Buffer.alloc(64), Buffer.from("m")); }],
    ["exportKey", function () { return subtle.exportKey("pkcs8", f.privateKey); }],
    // The ECDH counterpart key rides in the algorithm, so it reaches no usage check of its own.
    ["deriveBits public key", function () { return subtle.deriveBits({ name: "ECDH", public: ecdhF.publicKey }, ecdhOwn.privateKey, 256); }],
  ];
  for (var i = 0; i < cases.length; i++) {
    check(cases[i][0] + " refuses a key from another WebCrypto implementation",
      (await code(cases[i][1])) === "webcrypto/invalid-access");
  }
  // An object that is no key at all is told that, rather than told it came from elsewhere.
  check("sign refuses a non-key object as one", await (async function () {
    try { await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, { usages: ["sign"] }, Buffer.from("m")); return false; }
    catch (e) { return e.code === "webcrypto/invalid-access" && /a CryptoKey is required/.test(e.message); }
  })());
  check("a foreign key is named as foreign, not as a non-key", await (async function () {
    try { await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, f.privateKey, Buffer.from("m")); return false; }
    catch (e) { return /different WebCrypto implementation/.test(e.message); }
  })());
}

// An object made from CryptoKey.prototype, or from a genuine key, with a `_handle` getter that
// answers a different KeyObject on each read. Every export door refuses it with a typed verdict and
// reads the getter at most once, and none returns key material.
async function testForgedKeyHandle() {
  var nodeCrypto2 = require("crypto");
  var ed = nodeCrypto2.generateKeyPairSync("ed25519");
  var secret = nodeCrypto2.createSecretKey(Buffer.alloc(32, 7));
  var x = nodeCrypto2.generateKeyPairSync("x25519").privateKey;
  function forge(seq, proto) {
    var n = { reads: 0 };
    var f = Object.create(proto || pki.webcrypto.CryptoKey.prototype);
    Object.defineProperty(f, "type", { value: "private" });
    Object.defineProperty(f, "extractable", { value: true });
    Object.defineProperty(f, "algorithm", { value: { name: "Ed25519" } });
    Object.defineProperty(f, "usages", { value: ["sign"] });
    Object.defineProperty(f, "_handle", { get: function () { return seq[Math.min(n.reads++, seq.length - 1)]; } });
    return { key: f, n: n };
  }
  function outcome(p) {
    return Promise.resolve().then(p).then(function (r) { return { ok: true, r: r }; },
      function (e) { return { ok: false, code: e && e.code, typed: !!(e && e.isPkiError) }; });
  }
  var orders = [["public then private", [ed.publicKey, ed.privateKey]], ["private then public", [ed.privateKey, ed.publicKey]],
    ["secret then private", [secret, x]]];
  for (var o = 0; o < orders.length; o++) {
    var fmts = ["pem", "der", "jwk", "raw-public", "raw-private"];
    for (var i = 0; i < fmts.length; i++) {
      var fk = forge(orders[o][1]);
      var res = await outcome(function () { return pki.key.export(fk.key, { format: fmts[i] }); });
      check("pki.key.export " + fmts[i] + " refuses a prototype-forged key whose _handle answers " + orders[o][0] +
        " with a typed error (" + JSON.stringify(res.ok ? "returned" : res.code) + ", " + fk.n.reads + " read(s))",
        !res.ok && res.typed && res.code === "key/bad-input" && fk.n.reads <= 1);
    }
    var fe = forge(orders[o][1]);
    var enc = await outcome(function () { return pki.key.encrypt(fe.key, "pw"); });
    check("pki.key.encrypt refuses a prototype-forged key whose _handle answers " + orders[o][0] +
      " (" + JSON.stringify(enc.ok ? "returned" : enc.code) + ")", !enc.ok && enc.typed && enc.code === "key/bad-input" && fe.n.reads <= 1);
    var raws = ["raw", "pkcs8", "spki", "jwk"];
    for (var r = 0; r < raws.length; r++) {
      var fs2 = forge(orders[o][1]);
      var sx = await outcome(function () { return subtle.exportKey(raws[r], fs2.key); });
      check("subtle.exportKey " + raws[r] + " refuses a prototype-forged key whose _handle answers " + orders[o][0] +
        " (" + JSON.stringify(sx.ok ? "returned" : sx.code) + ", " + fs2.n.reads + " read(s))",
        !sx.ok && sx.code === "webcrypto/invalid-access" && fs2.n.reads === 0);
    }
  }
  // An object whose prototype is a genuine key inherits its non-writable _handle, and can shadow every
  // field with its own.
  var real = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  var derived = Object.create(real);
  Object.defineProperty(derived, "extractable", { value: true });
  var dx = await outcome(function () { return subtle.exportKey("raw", derived); });
  check("subtle.exportKey refuses an object whose prototype is a non-extractable genuine key (" +
    JSON.stringify(dx.ok ? "returned" : dx.code) + ")", !dx.ok && dx.code === "webcrypto/invalid-access");
  var signed = await outcome(function () { return subtle.sign({ name: "HMAC" }, derived, Buffer.from("m")); });
  check("subtle.sign refuses the same derived object", !signed.ok && signed.code === "webcrypto/invalid-access");
  // A genuine key's `extractable` and `usages` are read-only, as the W3C attributes are: an
  // assignment, a redefinition or a push leaves the key's permissions as they were made.
  var locked = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  try { locked.extractable = true; } catch (_e) { /* a strict-mode assignment to a read-only property throws */ }
  try { Object.defineProperty(locked, "extractable", { value: true }); } catch (_e) { /* non-configurable */ }
  check("a genuine key's extractable cannot be changed (" + locked.extractable + ")", locked.extractable === false);
  var lx = await outcome(function () { return subtle.exportKey("raw", locked); });
  check("subtle.exportKey still refuses a non-extractable key after an assignment to extractable (" +
    JSON.stringify(lx.ok ? "returned" : lx.code) + ")", !lx.ok && lx.code === "webcrypto/invalid-access");
  try { locked.usages.push("sign"); } catch (_e) { /* a frozen list refuses the push */ }
  try { locked.usages = ["sign"]; } catch (_e) { /* read-only */ }
  check("a genuine key's usages cannot be extended (" + locked.usages.join(",") + ")",
    locked.usages.length === 1 && locked.usages[0] === "verify");
  var ls = await outcome(function () { return subtle.sign({ name: "HMAC" }, locked, Buffer.from("m")); });
  check("subtle.sign still refuses a verify-only key after a push to its usages (" +
    JSON.stringify(ls.ok ? "returned" : ls.code) + ")", !ls.ok && ls.code === "webcrypto/invalid-access");
  // CryptoKey called on an existing object whose _handle is writable leaves it non-writable.
  var target = {};
  Object.defineProperty(target, "_handle", { value: null, writable: true, configurable: true });
  pki.webcrypto.CryptoKey.call(target, "secret", true, { name: "HMAC", hash: { name: "SHA-256" }, length: 256 }, ["sign"], secret);
  var d = Object.getOwnPropertyDescriptor(target, "_handle");
  check("CryptoKey defines _handle non-writable and non-configurable on any receiver",
    d.writable === false && d.configurable === false && d.value === secret);
  // CONTROL: a genuine key, and one made with the public constructor, still export.
  var genuine = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("CONTROL pki.key.export still exports a genuine key",
    (await pki.key.export(genuine.privateKey, { format: "pem" })).indexOf("PRIVATE KEY") !== -1);
  var made = new pki.webcrypto.CryptoKey("public", true, { name: "Ed25519" }, ["verify"], ed.publicKey);
  check("CONTROL subtle.exportKey exports a key made with the public constructor",
    Buffer.from(await subtle.exportKey("raw", made)).equals(Buffer.from(ed.publicKey.export({ format: "jwk" }).x, "base64url")));
}

// CVE-2006-4340: NSS accepted trailing data after the DigestInfo inside a PKCS#1 v1.5 signature
// block. With a small public exponent that is enough to forge, because a forger can pick the
// garbage tail so the whole block is a perfect cube and take its integer cube root without ever
// holding the private key. The vector below builds exactly that block and that root, so what is
// under test is a real forgery rather than a mutated signature.
//
// Every verifier in the toolkit reaches RSA through this door, so the check belongs here.
function _bigFromBuf(buf) { return BigInt("0x" + buf.toString("hex")); }
function _bufFromBig(v, len) {
  var h = v.toString(16); if (h.length % 2) h = "0" + h;
  var raw = Buffer.from(h, "hex");
  if (raw.length >= len) return raw.subarray(raw.length - len);
  return Buffer.concat([Buffer.alloc(len - raw.length), raw]);
}
function _icbrt(n) {
  if (n < 2n) return n;
  var lo = 1n, hi = 2n;
  while (hi * hi * hi <= n) { lo = hi; hi *= 2n; }
  while (lo + 1n < hi) { var mid = (lo + hi) / 2n; if (mid * mid * mid <= n) lo = mid; else hi = mid; }
  return lo;
}

async function testPkcs1v15TrailingData() {
  var kp = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 3 });
  var k = 256;
  var msg = Buffer.from("the bytes a forged signature would claim to cover");
  var digest = nodeCrypto.createHash("sha256").update(msg).digest();
  // DigestInfo for SHA-256, the prefix a v1.5 block carries before the hash.
  var digestInfo = Buffer.concat([Buffer.from("3031300d060960864801650304020105000420", "hex"), digest]);
  // The NSS-accepted shape: the padding is cut short and the remainder of the block is garbage.
  var left = Buffer.concat([Buffer.from([0x00, 0x01]), Buffer.alloc(8, 0xff), Buffer.from([0x00]), digestInfo]);
  var block = Buffer.concat([left, Buffer.alloc(k - left.length, 0x00)]);
  var root = _icbrt(_bigFromBuf(block)) + 1n;
  var forged = _bufFromBig(root, k);

  // The forgery is only a forgery if cubing it really does reproduce the block, so that is
  // asserted before anything is concluded from the refusal.
  var n = _bigFromBuf(Buffer.from(kp.publicKey.export({ format: "jwk" }).n, "base64url"));
  var cubed = _bufFromBig((root * root * root) % n, k);
  check("CVE-2006-4340 the forged value cubes to a v1.5 block carrying the right DigestInfo",
    cubed.subarray(0, left.length).equals(left));
  check("CVE-2006-4340 and that block carries trailing data after the DigestInfo", k - left.length > 0);

  var spki = kp.publicKey.export({ format: "der", type: "spki" });
  var key = await subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
  check("CVE-2006-4340 a PKCS#1 v1.5 block with trailing data after the DigestInfo does not verify",
    (await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, forged, msg)) === false);
  // CONTROL: a real signature over the same bytes under the same key does verify, so the refusal
  // above is the padding and not the key, the hash, or the message.
  var signKey = await subtle.importKey("pkcs8", kp.privateKey.export({ format: "der", type: "pkcs8" }),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["sign"]);
  var real = await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, signKey, msg);
  check("CONTROL: a genuine signature under the same e=3 key verifies",
    (await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, real, msg)) === true);
}

// node:crypto's `Hash` and `Hmac` exports are deprecated (DEP0179, DEP0181). The engine takes the
// hash operations from an instance, so it loads and digests in a process where those exports are
// gone. Run in a child so the removal does not reach this process.
function testLoadsWithoutDeprecatedHashExports() {
  var cp = require("child_process");
  var path = require("path");
  var lib = path.join(__dirname, "..", "..", "lib", "webcrypto.js");
  var script = "var c = require('node:crypto'); c.Hash = undefined; c.Hmac = undefined;" +
    "var w = require(" + JSON.stringify(lib) + ");" +
    "w.webcrypto.subtle.digest('SHA-256', new Uint8Array([97, 98, 99])).then(function (d) {" +
    "  process.stdout.write(Buffer.from(d).toString('hex'));" +
    "}, function (e) { process.stderr.write(String(e && e.stack || e)); process.exit(2); });";
  var r = cp.spawnSync(process.execPath, ["-e", script], { encoding: "utf8" });
  check("the WebCrypto engine loads and digests with node:crypto's Hash and Hmac exports removed",
    r.status === 0 && r.stdout === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

async function run() {
  testLoadsWithoutDeprecatedHashExports();
  await testPkcs1v15TrailingData();
  await testSurface();
  await testNodeErrorTyping();
  await testRandom();
  await testDigest();
  await testClassicalSign();
  await testPqcSign();
  await testImportExport();
  await testEcImportCurveValidation();
  await testEncrypt();
  await testDerive();
  await testWrap();
  await testUnwrapKeyUsage();
  await testDeriveKeyUsage();
  await testHmacVerifyLength();
  await testAesCtrLength();
  await testAlgorithmKeyBinding();
  await testRawOkpImportExport();
  await testDeriveBitsLength();
  await testDeriveKeyAesLength();
  await testHmacDefaultLength();
  await testRsaPublicExponentValidation();
  await testUnwrapJwkNotJson();
  await testUnwrapJwkDuplicateMember();
  await testJwkOctStrict();
  await testJwkInheritedPrivateMembers();
  await testGenerateKeyEdges();
  await testNormalizeAndDigestEdges();
  await testDigestStream();
  await testRsaPssDefaultSalt();
  await testRsaOaepLabel();
  await testEncryptDecryptUnsupported();
  await testDeriveUnsupportedAlg();
  await testWrapUnsupportedAndJwk();
  await testAReplacedKeyTypeAccessorCannotRebindAnImport();
  await testImportKeyEdges();
  await testExportKeyEdges();
  await testHkdfInfoAndDeriveKeyKdfLength();
  await testAesGcmShortCiphertext();
  await testAesImportLength();
  await testAesKwUnwrapIntegrity();
  await testX448RawImportExport();
  await testAsymImportCarriesLabel();
  await testRsaObjectHash();
  await testCryptoKeyConstructor();
  await testForeignKeyRefusal();
  await testForgedKeyHandle();
  await testMldsaContext();
  await testMlKemImport();
  await testEndlessPrototypeChain();
  await testKeyKindComesFromKeyMaterial();
  await testHmacPartialOctetGenerateAndDerive();
  await testJwkUseKeyOpsExt();
  await testUsageListsCappedBeforeCopy();
  await testPublicSpkiOfNonExtractableKey();
  await testJwkSecretAlgAndExportMembers();
  await testUsagesDedupedInPlatformOrder();
  await testDecodedJwkSecretClearedOnRefusal();
  testSecretCopiesCleared();
  await testAsymmetricJwkAlg();
  await testAsymmetricJwkAlgAgainstResolvedAlgorithm();
  await testDerKeyCapBeforeCopy();
  await testHmacLengthCeiling();
  await testUsageTable();
  await testDeriveKeyTargetCheckedBeforeDerivation();
  await testMlKemEncapsulateKey();
  await testAesKwJwkWrapInterop();
  await testRawUnwrapCeiling();
  await testWrapKeyRefusesBeforeExport();
  testPkcs8ExportCleared();
  await testWrapAlgorithmReadOnce();
  await testFormatReadOnce();
}

/* The format argument is a WebIDL enum: it is converted to a string once, and every later check reads
   that string, so a boxed "raw-public" imports a public key as node's WebCrypto does. */
async function testFormatReadOnce() {
  var subtle = pki.webcrypto.subtle;
  var ed = nodeCrypto.generateKeyPairSync("ed25519");
  var raw = ed.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  function settle(p) { return p.then(function (v) { return v; }, function (e) { return e.code + ": " + e.message; }); }
  var boxed = Object("raw-public");
  var mine = await settle(subtle.importKey(boxed, raw, { name: "Ed25519" }, true, ["verify"]));
  check("importKey takes a boxed \"raw-public\" as raw-public and imports a public key (" + (mine && mine.type || mine) + ")",
    mine !== null && mine.type === "public");
  var reads = 0;
  var flip = { toString: function () { reads++; return reads === 1 ? "raw-public" : "raw-private"; } };
  var flipped = await settle(subtle.importKey(flip, raw, { name: "Ed25519" }, true, ["verify"]));
  check("importKey converts the format once (" + reads + " conversions, " + (flipped && flipped.type || flipped) + ")",
    reads === 1 && flipped !== null && flipped.type === "public");
  if (mine && mine.type === "public") {
    var out = await settle(subtle.exportKey(Object("raw-public"), mine));
    check("exportKey takes a boxed \"raw-public\"", typeof out !== "string" && Buffer.from(out).equals(raw));
  }
  var aes = await subtle.generateKey({ name: "AES-KW", length: 128 }, true, ["wrapKey", "unwrapKey"]);
  var inner = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]);
  var wrapped = await settle(subtle.wrapKey(Object("raw"), inner, aes, { name: "AES-KW" }));
  var unwrapped = await settle(subtle.unwrapKey(Object("raw"), wrapped, aes, { name: "AES-KW" }, { name: "AES-GCM" }, true, ["encrypt"]));
  check("wrapKey and unwrapKey take a boxed \"raw\" (" + (unwrapped && unwrapped.type || unwrapped) + ")",
    unwrapped !== null && unwrapped.type === "secret");
}

/* wrapKey and unwrapKey check the wrap algorithm against the wrapping key and then encrypt or decrypt
   under the algorithm they checked; the caller's object is read once. */
async function testWrapAlgorithmReadOnce() {
  var subtle = pki.webcrypto.subtle;
  var wk = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var inner = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]);
  var iv = new Uint8Array(12);
  function counted() {
    var reads = { name: 0 };
    var o = { iv: iv };
    Object.defineProperty(o, "name", { enumerable: true, get: function () { reads.name++; return "AES-GCM"; } });
    return { alg: o, reads: reads };
  }
  var w = counted();
  var wrapped = await subtle.wrapKey("raw", inner, wk, w.alg);
  check("wrapKey reads the wrap algorithm's name once (" + w.reads.name + " reads)", w.reads.name === 1);
  var u = counted();
  var back = await subtle.unwrapKey("raw", wrapped, wk, u.alg, { name: "AES-GCM" }, true, ["encrypt"]);
  check("unwrapKey reads the unwrap algorithm's name once (" + u.reads.name + " reads)", u.reads.name === 1);
  check("wrapKey and unwrapKey CONTROL round-trip the key",
    Buffer.from(await subtle.exportKey("raw", back)).equals(Buffer.from(await subtle.exportKey("raw", inner))));
  // WebIDL reads a dictionary member through the prototype chain, as node's WebCrypto does: an
  // algorithm whose name is inherited is the algorithm it names, and its name is read once.
  var nameReads = 0;
  var proto = {};
  Object.defineProperty(proto, "name", { get: function () { nameReads++; return "AES-GCM"; } });
  var inheritedAlg = Object.create(proto); inheritedAlg.length = 128;
  var gen = await subtle.generateKey(inheritedAlg, true, ["encrypt"]);
  check("generateKey takes an algorithm whose name is inherited, and reads it once (" + nameReads + " reads)",
    gen.algorithm.name === "AES-GCM" && gen.algorithm.length === 128 && nameReads === 1);
  var nodeGen = await globalThis.crypto.subtle.generateKey(Object.assign(Object.create({ name: "AES-GCM" }), { length: 128 }), true, ["encrypt"]);
  check("generateKey CONTROL node's WebCrypto takes the same inherited name", nodeGen.algorithm.name === "AES-GCM");
}

/* exportKey("pkcs8") returns an ArrayBuffer copy of node's DER export, and wrapKey("pkcs8") wraps that
   copy. node's export is the engine's own copy of the private key, so it is all zero once the call has
   settled: on an export, an accepted wrap, a wrap refused after the export (an AES-GCM iv of length 0)
   and a wrap refused by the AES-KW length rule. Each algorithm class is driven. Observed from a child
   process that records every buffer node's private-key export returns, for the reason
   test/helpers/observe-secret-wipe.js states. */
function testPkcs8ExportCleared() {
  var helperPath = require("node:path").join(__dirname, "../helpers/observe-secret-wipe.js");
  var keys = [
    ["ECDSA", nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey],
    ["X25519", nodeCrypto.generateKeyPairSync("x25519").privateKey],
    ["ML-DSA-87", nodeCrypto.generateKeyPairSync("ml-dsa-87").privateKey],
  ];
  var verbs = [["export-pkcs8", "NO-THROW"], ["wrap-pkcs8", "NO-THROW"],
    ["wrap-pkcs8-refused-iv", "webcrypto/operation"], ["wrap-pkcs8-refused-kw", "webcrypto/operation"]];
  for (var k = 0; k < keys.length; k++) {
    var der = keys[k][1].export({ format: "der", type: "pkcs8" });
    /* AES-KW wraps a key whose PKCS#8 is a multiple of 8 octets (an X25519 key is 48), and refuses one
       that is not (P-256 is 138). */
    verbs[3][1] = der.length % 8 === 0 ? "NO-THROW" : "webcrypto/operation";
    for (var v = 0; v < verbs.length; v++) {
      var run = require("node:child_process").spawnSync(process.execPath, [helperPath], { encoding: "utf8",
        input: JSON.stringify({ op: "private-export-leftover", verb: verbs[v][0], algorithm: keys[k][0],
          key: der.toString("base64") }) });
      var rep = null;
      if (!run.error && run.status === 0) {
        try { rep = JSON.parse(String(run.stdout).trim().split("\n").pop()); } catch (_e) { rep = null; }
      }
      check(verbs[v][0] + " of a " + keys[k][0] + " private key leaves node's PKCS#8 export cleared (" +
        (rep ? rep.code + ", " + rep.live + " of " + rep.exports + " live" : "no report: " + String(run.stderr).slice(0, 300)) + ")",
      rep !== null && rep.code === verbs[v][1] && rep.exports >= 1 && rep.live === 0);
    }
  }
}

/* wrapKey normalizes the wrap algorithm and checks the wrapping key's usage and algorithm before it
   exports the key it wraps (W3C Web Cryptography API, wrapKey steps 2 to 9). A refused call leaves no
   exported key bytes behind: the export either never ran or was zeroed. */
async function testWrapKeyRefusesBeforeExport() {
  var target = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var kekNoWrap = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["unwrapKey"]);
  var gcm = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var cases = [
    ["an unknown wrap algorithm", kek, { name: "NOT-AN-ALGORITHM" }],
    ["a wrap algorithm that is not an object", kek, 7],
    ["a wrap algorithm that does not wrap", kek, { name: "HMAC", hash: "SHA-256" }],
    ["a wrapping key without the wrapKey usage", kekNoWrap, { name: "AES-KW" }],
    ["a wrap algorithm the wrapping key does not hold", gcm, { name: "AES-KW" }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var exported = [];
    var spy = Object.create(subtle);
    spy.exportKey = async function (format, key) {
      var out = await subtle.exportKey(format, key);
      exported.push(out);
      return out;
    };
    var err = await code(function () { return subtle.wrapKey.call(spy, "raw", target, cases[i][1], cases[i][2]); });
    var leftover = exported.some(function (ab) { return new Uint8Array(ab).some(function (b) { return b !== 0; }); });
    check("wrapKey refuses " + cases[i][0] + " (" + err + ") and leaves no exported key bytes (" +
      exported.length + " export(s), leftover " + leftover + ")", err !== "NO-THROW" && !leftover);
  }
  var good = Object.create(subtle);
  var goodExports = 0;
  good.exportKey = async function (format, key) { goodExports++; return subtle.exportKey(format, key); };
  var wrapped = await subtle.wrapKey.call(good, "raw", target, kek, { name: "AES-KW" });
  check("CONTROL wrapKey exports and wraps the key once when every argument is valid",
    goodExports === 1 && new Uint8Array(wrapped).length === 40);
}

/* wrapKey with AES-KW and format "jwk" pads the serialized JWK with trailing spaces to a multiple of 8
   octets (W3C Web Cryptography API, wrapKey, the note on AES-KW), as node's WebCrypto does, and unwrapKey
   reads the padded JSON. Each key type is wrapped by one engine and unwrapped by the other. */
async function testAesKwJwkWrapInterop() {
  var nodeSubtle = globalThis.crypto.subtle;
  var kekBytes = nodeCrypto.randomBytes(32);
  var kek = await subtle.importKey("raw", kekBytes, { name: "AES-KW" }, true, ["wrapKey", "unwrapKey"]);
  var nodeKek = await nodeSubtle.importKey("raw", kekBytes, { name: "AES-KW" }, true, ["wrapKey", "unwrapKey"]);
  var hmac3 = await subtle.importKey("raw", new Uint8Array([1, 2, 3]), { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  var cases = [
    ["HMAC SHA-256, 3 octets", hmac3, { name: "HMAC", hash: "SHA-256" }, ["sign"], "k"],
    ["AES-GCM 256", await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]), { name: "AES-GCM" }, ["encrypt"], "k"],
    ["ECDSA P-256 private", (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])).privateKey,
      { name: "ECDSA", namedCurve: "P-256" }, ["sign"], "d"],
    ["Ed25519 private", (await subtle.generateKey({ name: "Ed25519" }, true, ["sign"])).privateKey, { name: "Ed25519" }, ["sign"], "d"],
    ["RSA-PSS 2048 private", (await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true, ["sign"])).privateKey, { name: "RSA-PSS", hash: "SHA-256" }, ["sign"], "d"],
    ["ML-DSA-44 private", (await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign"])).privateKey, { name: "ML-DSA-44" }, ["sign"], "priv"],
  ];
  for (var c of cases) {
    var label = c[0], key = c[1], alg = c[2], usages = c[3], member = c[4];
    var want = (await subtle.exportKey("jwk", key))[member];
    var json = JSON.stringify(await subtle.exportKey("jwk", key));
    var oursWrapped = null, wrapCode = "NO-THROW";
    try { oursWrapped = Buffer.from(await subtle.wrapKey("jwk", key, kek, { name: "AES-KW" })); }
    catch (e) { wrapCode = e.code; }
    check("wrapKey jwk under AES-KW wraps a " + label + " key whose JSON is " + json.length + " octets (" + wrapCode + ")",
      wrapCode === "NO-THROW" && oursWrapped.length === Math.ceil(json.length / 8) * 8 + 8);
    if (oursWrapped === null) continue;
    var back = await subtle.unwrapKey("jwk", oursWrapped, kek, { name: "AES-KW" }, alg, true, usages);
    check("unwrapKey jwk under AES-KW reads the padded JSON back as the " + label + " key",
      (await subtle.exportKey("jwk", back))[member] === want);
    var nodeBack = await nodeSubtle.unwrapKey("jwk", oursWrapped, nodeKek, { name: "AES-KW" }, alg, true, usages);
    check("node's WebCrypto unwraps the " + label + " key this engine wrapped",
      (await nodeSubtle.exportKey("jwk", nodeBack))[member] === want);
    var nodeWrapped = Buffer.from(await nodeSubtle.wrapKey("jwk", nodeBack, nodeKek, { name: "AES-KW" }));
    check("node's wrap of the " + label + " key is the same length as this engine's (" + nodeWrapped.length + ")",
      nodeWrapped.length === oursWrapped.length);
    var fromNode = await subtle.unwrapKey("jwk", nodeWrapped, kek, { name: "AES-KW" }, alg, true, usages);
    check("this engine unwraps the " + label + " key node's WebCrypto wrapped",
      (await subtle.exportKey("jwk", fromNode))[member] === want);
  }
}

/* unwrapKey refuses a wrapped key whose plaintext is longer than the format can hold, before it
   decrypts. The raw formats have a fixed length per algorithm: the ceiling is that length plus what the
   wrapping algorithm adds (8 octets for AES-KW, the AES-GCM tag, a block of AES-CBC padding, none for
   AES-CTR), or the modulus length for RSA-OAEP. MEASURED by `process.memoryUsage().arrayBuffers`. */
async function testRawUnwrapCeiling() {
  var oversize = 64 * 1024 * 1024;
  var big = Buffer.alloc(oversize, 0x5a);
  async function grew(run) {
    if (global.gc) global.gc();
    var before = process.memoryUsage().arrayBuffers;
    var t0 = helpers.monotonicNow();
    var c = await code(run);
    return { code: c, mib: (process.memoryUsage().arrayBuffers - before) / (1024 * 1024), ms: helpers.monotonicNow() - t0 };
  }
  var iv12 = Buffer.alloc(12, 1), iv16 = Buffer.alloc(16, 2);
  var gcm = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "wrapKey", "unwrapKey"]);
  var cbc = await subtle.generateKey({ name: "AES-CBC", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var ctr = await subtle.generateKey({ name: "AES-CTR", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var kw = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  var oaep = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["wrapKey", "unwrapKey"]);
  var gcmBig = Buffer.from(await subtle.encrypt({ name: "AES-GCM", iv: iv12 }, gcm, big));
  var wrappers = [
    ["AES-GCM", gcm, { name: "AES-GCM", iv: iv12 }, gcmBig],
    ["AES-CBC", cbc, { name: "AES-CBC", iv: iv16 }, big],
    ["AES-CTR", ctr, { name: "AES-CTR", counter: iv16, length: 128 }, big],
    ["AES-KW", kw, { name: "AES-KW" }, Buffer.alloc(oversize + 8, 0xa6)],
    ["RSA-OAEP", oaep.privateKey, { name: "RSA-OAEP" }, big],
  ];
  var targets = [
    ["raw-public", { name: "Ed25519" }, ["verify"]],
    ["raw", { name: "ECDSA", namedCurve: "P-256" }, ["verify"]],
    ["raw-seed", { name: "ML-KEM-768" }, ["decapsulateKey"]],
    ["raw-seed", { name: "ML-DSA-65" }, ["sign"]],
    ["raw-private", { name: "SLH-DSA-SHA2-128f" }, ["sign"]],
    ["raw", { name: "AES-GCM" }, ["encrypt"]],
    ["raw-secret", { name: "AES-CTR" }, ["encrypt"]],
    ["raw", { name: "RSA-PSS", hash: "SHA-256" }, ["verify"], "webcrypto/not-supported"],
    ["raw-private", { name: "Ed25519" }, ["sign"], "webcrypto/not-supported"],
  ];
  for (var w of wrappers) {
    for (var t of targets) {
      var want = t[3] || "webcrypto/data";
      var r = await grew((function (ww, tt) {
        return function () { return subtle.unwrapKey(tt[0], ww[3], ww[1], ww[2], tt[1], true, tt[2]); };
      })(w, t));
      check("unwrapKey " + t[0] + " " + t[1].name + " under " + w[0] + " refuses a 64 MiB wrapped key with " + want +
        " and allocates under 1 MiB (" + r.code + ", " + r.mib.toFixed(1) + " MiB, " + r.ms + " ms)", r.code === want && r.mib < 1);
    }
  }
  /* CONTROL: a wrapped raw key exactly at each ceiling still unwraps, and one octet over it is refused. */
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var edRaw = Buffer.from(await subtle.exportKey("raw-public", ed.publicKey));
  var mlkem = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["decapsulateKey", "encapsulateKey"]);
  var seed = Buffer.from(await subtle.exportKey("raw-seed", mlkem.privateKey));
  var wraps = [
    ["AES-GCM", gcm, { name: "AES-GCM", iv: iv12 }],
    ["AES-CBC", cbc, { name: "AES-CBC", iv: iv16 }],
    ["AES-CTR", ctr, { name: "AES-CTR", counter: iv16, length: 128 }],
    ["AES-KW", kw, { name: "AES-KW" }],
    ["RSA-OAEP", oaep.publicKey, { name: "RSA-OAEP" }],
  ];
  for (var x of wraps) {
    var unwrapper = x[0] === "RSA-OAEP" ? oaep.privateKey : x[1];
    var wrappedPub = Buffer.from(await subtle.wrapKey("raw-public", ed.publicKey, x[1], x[2]));
    var pubBack = await subtle.unwrapKey("raw-public", wrappedPub, unwrapper, x[2], { name: "Ed25519" }, true, ["verify"]);
    check("unwrapKey raw-public Ed25519 under " + x[0] + " round-trips the key",
      Buffer.from(await subtle.exportKey("raw-public", pubBack)).equals(edRaw));
    var wrappedSeed = Buffer.from(await subtle.wrapKey("raw-seed", mlkem.privateKey, x[1], x[2]));
    var seedBack = await subtle.unwrapKey("raw-seed", wrappedSeed, unwrapper, x[2], { name: "ML-KEM-768" }, true, ["decapsulateKey"]);
    check("unwrapKey raw-seed ML-KEM-768 under " + x[0] + " round-trips the key",
      Buffer.from(await subtle.exportKey("raw-seed", seedBack)).equals(seed));
    var ceiling = x[0] === "RSA-OAEP" ? 256 : 32 + (x[0] === "AES-KW" ? 8 : (x[0] === "AES-CTR" ? 0 : 16));
    var over = Buffer.alloc(ceiling + (x[0] === "AES-KW" ? 8 : 1));
    check("unwrapKey raw-public Ed25519 under " + x[0] + " refuses a wrapped key over the " + ceiling + "-octet ceiling with webcrypto/data",
      (await code(function () { return subtle.unwrapKey("raw-public", over, unwrapper, x[2], { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/data");
  }
  /* A format that the unwrapped-key algorithm does not import at any length is refused before the
     wrapped key is decrypted, with the code importKey gives for the same format and algorithm, under
     every wrapping algorithm: webcrypto/not-supported, or webcrypto/data for an EC key that names no
     curve. The wrapped key is the 32-octet Ed25519 public key, a length within every ceiling. */
  var unsupported = [
    ["raw-private", { name: "Ed25519" }, ["sign"]],
    ["raw-private", { name: "ML-DSA-44" }, ["sign"]],
    ["raw-private", { name: "ML-KEM-768" }, ["decapsulateKey"]],
    ["raw", { name: "RSA-PSS", hash: "SHA-256" }, ["verify"]],
    ["raw-public", { name: "RSA-PSS", hash: "SHA-256" }, ["verify"]],
    ["raw", { name: "ML-DSA-44" }, ["verify"]],
    ["raw-seed", { name: "SLH-DSA-SHA2-128s" }, ["sign"]],
    ["raw-seed", { name: "Ed25519" }, ["sign"]],
    ["raw-seed", { name: "ECDSA", namedCurve: "P-256" }, ["sign"]],
    ["raw-seed", { name: "ECDSA" }, ["sign"]],
    ["raw-public", { name: "ECDH" }, []],
    ["raw-public", { name: "AES-GCM" }, ["encrypt"]],
    ["raw-seed", { name: "HMAC", hash: "SHA-256" }, ["sign"]],
    ["raw-secret", { name: "Ed25519" }, ["verify"]],
    ["raw-secret", { name: "ECDSA", namedCurve: "P-256" }, ["verify"]],
  ];
  for (var u of unsupported) {
    var direct = await code((function (uu) {
      return function () { return subtle.importKey(uu[0], edRaw, uu[1], true, uu[2]); };
    })(u));
    for (var y of wraps) {
      var yUnwrapper = y[0] === "RSA-OAEP" ? oaep.privateKey : y[1];
      var yWrapped = Buffer.from(await subtle.wrapKey("raw-public", ed.publicKey, y[1], y[2]));
      var viaUnwrap = await code((function (uu, yy, wk, uk) {
        return function () { return subtle.unwrapKey(uu[0], wk, uk, yy[2], uu[1], true, uu[2]); };
      })(u, y, yWrapped, yUnwrapper));
      check("unwrapKey " + u[0] + " " + u[1].name + (u[1].namedCurve ? " " + u[1].namedCurve : "") + " under " + y[0] +
        " answers the importKey code (" + viaUnwrap + ", importKey " + direct + ")",
        viaUnwrap === direct && (direct === "webcrypto/not-supported" || direct === "webcrypto/data"));
    }
  }
  /* The unwrapped-key algorithm is normalized once, and the ceiling and the import read that one copy. A
     name that answers AES-GCM to the first read and HMAC afterwards had the ceiling computed for an
     AES-GCM key and the 20 octets imported as an HMAC signing key; read once, the import is an AES-GCM
     import, which refuses the `sign` usage with webcrypto/syntax. */
  var nameReads = 0;
  var shifting = { hash: "SHA-256" };
  Object.defineProperty(shifting, "name", { enumerable: true, get: function () { nameReads += 1; return nameReads === 1 ? "AES-GCM" : "HMAC"; } });
  var wrapped20 = Buffer.from(await subtle.encrypt({ name: "AES-GCM", iv: iv12 }, gcm, Buffer.alloc(20, 7)));
  var shiftedCode = await code(function () { return subtle.unwrapKey("raw", wrapped20, gcm, { name: "AES-GCM", iv: iv12 }, shifting, true, ["sign"]); });
  check("unwrapKey imports under the algorithm its ceiling was computed for, read once (" + shiftedCode + ")",
    shiftedCode === "webcrypto/syntax");
  check("unwrapKey refuses an unknown format with webcrypto/not-supported before it decrypts",
    (await code(function () { return subtle.unwrapKey("raw-everything", big, gcm, { name: "AES-GCM", iv: iv12 }, { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/not-supported");
}

/* Every algorithm admits a fixed set of usages per key type (W3C Web Cryptography API, each
   algorithm's generate key and import key steps; WICG "Modern Algorithms" for ML-KEM, ML-DSA, SLH-DSA
   and KMAC). A usage outside the set is webcrypto/syntax at generateKey and at every import format,
   as node's WebCrypto answers SyntaxError for the same call. */
async function testUsageTable() {
  var nodeSubtle = globalThis.crypto.subtle;
  async function nodeName(fn) { try { await fn(nodeSubtle); return "NO-THROW"; } catch (e) { return e.name; } }
  async function both(label, fn, nodeToo) {
    var ours = await code(function () { return fn(subtle); });
    check(label + " is webcrypto/syntax (" + ours + ")", ours === "webcrypto/syntax");
    if (nodeToo) {
      var theirs = await nodeName(fn);
      check(label + ": node's WebCrypto answers SyntaxError (" + theirs + ")", theirs === "SyntaxError");
    }
  }
  var e65537 = new Uint8Array([1, 0, 1]);
  var gens = [
    ["KMAC128", { name: "KMAC128" }, ["encrypt"], false],
    ["KMAC256", { name: "KMAC256" }, ["sign", "deriveBits"], false],
    ["HMAC", { name: "HMAC", hash: "SHA-256" }, ["encrypt"], true],
    ["AES-GCM", { name: "AES-GCM", length: 128 }, ["sign"], true],
    ["AES-CBC", { name: "AES-CBC", length: 128 }, ["deriveBits"], true],
    ["AES-CTR", { name: "AES-CTR", length: 128 }, ["verify"], true],
    ["AES-KW", { name: "AES-KW", length: 128 }, ["encrypt"], true],
    ["ECDSA", { name: "ECDSA", namedCurve: "P-256" }, ["sign", "encrypt"], true],
    ["Ed25519", { name: "Ed25519" }, ["sign", "deriveBits"], true],
    ["Ed448", { name: "Ed448" }, ["sign", "decrypt"], true],
    ["ECDH", { name: "ECDH", namedCurve: "P-256" }, ["deriveBits", "sign"], true],
    ["X25519", { name: "X25519" }, ["deriveKey", "verify"], true],
    ["X448", { name: "X448" }, ["deriveKey", "encrypt"], true],
    ["RSA-OAEP", { name: "RSA-OAEP", modulusLength: 2048, publicExponent: e65537, hash: "SHA-256" }, ["decrypt", "sign"], true],
    ["RSA-PSS", { name: "RSA-PSS", modulusLength: 2048, publicExponent: e65537, hash: "SHA-256" }, ["sign", "encrypt"], true],
    ["RSASSA-PKCS1-v1_5", { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: e65537, hash: "SHA-256" }, ["sign", "deriveKey"], true],
    ["ML-DSA-44", { name: "ML-DSA-44" }, ["sign", "encrypt"], true],
    ["ML-KEM-768", { name: "ML-KEM-768" }, ["decapsulateBits", "sign"], true],
    ["SLH-DSA-SHA2-128F", { name: "SLH-DSA-SHA2-128F" }, ["sign", "decrypt"], false],
  ];
  for (var g = 0; g < gens.length; g++) {
    await both("UT-gen. generateKey " + gens[g][0] + " for " + JSON.stringify(gens[g][2]),
      (function (r) { return function (s) { return s.generateKey(r[1], true, r[2]); }; })(gens[g]), gens[g][3]);
  }
  check("UT-gen. CONTROL generateKey KMAC128 for sign and verify", (await code(function () {
    return subtle.generateKey({ name: "KMAC128" }, true, ["sign", "verify"]); })) === "NO-THROW");
  check("UT-gen. CONTROL generateKey ML-KEM-768 for all four KEM usages", (await code(function () {
    return subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateKey", "decapsulateKey", "encapsulateBits", "decapsulateBits"]); })) === "NO-THROW");

  var k16 = new Uint8Array(16).fill(7);
  var raws = [
    ["raw", "KMAC128", { name: "KMAC128" }, ["encrypt"], false],
    ["raw-secret", "KMAC256", { name: "KMAC256" }, ["wrapKey"], false],
    ["raw", "HMAC", { name: "HMAC", hash: "SHA-256" }, ["encrypt"], true],
    ["raw", "AES-GCM", { name: "AES-GCM" }, ["sign"], true],
    ["raw", "AES-KW", { name: "AES-KW" }, ["encrypt"], true],
    ["raw", "HKDF", { name: "HKDF" }, ["encrypt"], true],
    ["raw", "PBKDF2", { name: "PBKDF2" }, ["sign"], true],
  ];
  for (var r = 0; r < raws.length; r++) {
    await both("UT-imp. importKey " + raws[r][0] + " " + raws[r][1] + " for " + JSON.stringify(raws[r][3]),
      (function (x) { return function (s) { return s.importKey(x[0], k16, x[2], false, x[3]); }; })(raws[r]), raws[r][4]);
  }
  var octK = Buffer.from(k16).toString("base64url");
  await both("UT-imp. importKey jwk KMAC128 for [\"encrypt\"]", function (s) {
    return s.importKey("jwk", { kty: "oct", k: octK }, { name: "KMAC128" }, false, ["encrypt"]); }, false);
  await both("UT-imp. importKey jwk HMAC for [\"decrypt\"]", function (s) {
    return s.importKey("jwk", { kty: "oct", k: octK }, { name: "HMAC", hash: "SHA-256" }, false, ["decrypt"]); }, true);

  var ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var ecSpki = ec.publicKey.export({ format: "der", type: "spki" });
  var ecP8 = ec.privateKey.export({ format: "der", type: "pkcs8" });
  var ecJwk = ec.privateKey.export({ format: "jwk" });
  var ecPubJwk = ec.publicKey.export({ format: "jwk" });
  var ecdsa = { name: "ECDSA", namedCurve: "P-256" }, ecdh = { name: "ECDH", namedCurve: "P-256" };
  await both("UT-imp. importKey spki ECDSA for [\"sign\"]", function (s) { return s.importKey("spki", ecSpki, ecdsa, true, ["sign"]); }, true);
  await both("UT-imp. importKey spki ECDH for [\"deriveBits\"]", function (s) { return s.importKey("spki", ecSpki, ecdh, true, ["deriveBits"]); }, true);
  await both("UT-imp. importKey pkcs8 ECDSA for [\"verify\"]", function (s) { return s.importKey("pkcs8", ecP8, ecdsa, true, ["verify"]); }, true);
  await both("UT-imp. importKey jwk public ECDSA for [\"sign\"]", function (s) { return s.importKey("jwk", ecPubJwk, ecdsa, true, ["sign"]); }, true);
  await both("UT-imp. importKey jwk private ECDSA for [\"verify\"]", function (s) { return s.importKey("jwk", ecJwk, ecdsa, true, ["verify"]); }, true);
  var ecRaw = ec.publicKey.export({ format: "raw-public" });
  await both("UT-imp. importKey raw ECDSA for [\"sign\"]", function (s) { return s.importKey("raw", ecRaw, ecdsa, true, ["sign"]); }, true);
  var xk = nodeCrypto.generateKeyPairSync("x25519");
  var xRaw = xk.publicKey.export({ format: "raw-public" });
  await both("UT-imp. importKey raw X25519 for [\"deriveBits\"]", function (s) { return s.importKey("raw", xRaw, "X25519", true, ["deriveBits"]); }, true);
  var ed = nodeCrypto.generateKeyPairSync("ed25519");
  await both("UT-imp. importKey pkcs8 Ed25519 for [\"verify\"]", function (s) {
    return s.importKey("pkcs8", ed.privateKey.export({ format: "der", type: "pkcs8" }), "Ed25519", true, ["verify"]); }, true);
  var rsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  await both("UT-imp. importKey spki RSA-OAEP for [\"decrypt\"]", function (s) {
    return s.importKey("spki", rsa.publicKey.export({ format: "der", type: "spki" }), { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]); }, true);
  await both("UT-imp. importKey pkcs8 RSA-PSS for [\"encrypt\"]", function (s) {
    return s.importKey("pkcs8", rsa.privateKey.export({ format: "der", type: "pkcs8" }), { name: "RSA-PSS", hash: "SHA-256" }, true, ["encrypt"]); }, true);
  // A usage the algorithm does not allow is SyntaxError before key_ops, use or ext is examined.
  await both("UT-jwk. importKey jwk HMAC with key_ops [\"sign\"] for [\"encrypt\"]", function (s) {
    return s.importKey("jwk", { kty: "oct", k: octK, key_ops: ["sign"] }, { name: "HMAC", hash: "SHA-256" }, false, ["encrypt"]); }, true);
  await both("UT-jwk. importKey jwk AES-GCM with key_ops [\"encrypt\"] for [\"sign\"]", function (s) {
    return s.importKey("jwk", { kty: "oct", k: octK, key_ops: ["encrypt"] }, "AES-GCM", false, ["sign"]); }, true);
  await both("UT-jwk. importKey jwk KMAC128 with use \"enc\" for [\"encrypt\"]", function (s) {
    return s.importKey("jwk", { kty: "oct", k: octK, use: "enc" }, { name: "KMAC128" }, false, ["encrypt"]); }, false);
  await both("UT-jwk. importKey jwk public ECDSA with key_ops [\"verify\"] for [\"sign\"]", function (s) {
    return s.importKey("jwk", Object.assign({ key_ops: ["verify"] }, ecPubJwk), ecdsa, true, ["sign"]); }, true);
  await both("UT-jwk. importKey jwk public ECDH with use \"sig\" for [\"deriveBits\"]", function (s) {
    return s.importKey("jwk", Object.assign({ use: "sig" }, ecPubJwk), ecdh, true, ["deriveBits"]); }, true);
  await both("UT-jwk. importKey jwk private Ed25519 with ext false, extractable, for [\"verify\"]", function (s) {
    return s.importKey("jwk", Object.assign({ ext: false }, ed.privateKey.export({ format: "jwk" })), "Ed25519", true, ["verify"]); }, true);
  // A usage the algorithm does not allow is SyntaxError before the raw key's length is examined.
  var badRaws = [
    ["raw", "AES-GCM 15 octets", "AES-GCM", new Uint8Array(15), ["sign"], true],
    ["raw", "AES-KW 15 octets", "AES-KW", new Uint8Array(15), ["encrypt"], true],
    ["raw", "HMAC 16 octets with length 64", { name: "HMAC", hash: "SHA-256", length: 64 }, k16, ["encrypt"], true],
    ["raw", "HMAC 0 octets", { name: "HMAC", hash: "SHA-256" }, new Uint8Array(0), ["encrypt"], true],
    ["raw-secret", "KMAC128 0 octets", { name: "KMAC128" }, new Uint8Array(0), ["encrypt"], false],
  ];
  for (var br = 0; br < badRaws.length; br++) {
    await both("UT-raw. importKey " + badRaws[br][0] + " " + badRaws[br][1] + " for " + JSON.stringify(badRaws[br][4]),
      (function (x) { return function (s) { return s.importKey(x[0], x[3], x[2], false, x[4]); }; })(badRaws[br]), badRaws[br][5]);
  }
  check("UT-raw. CONTROL importKey raw AES-GCM 15 octets for encrypt is webcrypto/data", (await code(function () {
    return subtle.importKey("raw", new Uint8Array(15), "AES-GCM", false, ["encrypt"]); })) === "webcrypto/data");
  check("UT-jwk. CONTROL importKey jwk HMAC with key_ops [\"sign\"] for [\"verify\"] is webcrypto/data", (await code(function () {
    return subtle.importKey("jwk", { kty: "oct", k: octK, key_ops: ["sign"] }, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]); })) === "webcrypto/data");

  check("UT-imp. CONTROL importKey spki ECDH with no usage", (await code(function () {
    return subtle.importKey("spki", ecSpki, ecdh, true, []); })) === "NO-THROW");
  check("UT-imp. CONTROL importKey raw-secret KMAC128 for verify", (await code(function () {
    return subtle.importKey("raw-secret", k16, { name: "KMAC128" }, false, ["verify"]); })) === "NO-THROW");
  check("UT-imp. CONTROL importKey spki RSA-OAEP for encrypt and wrapKey", (await code(function () {
    return subtle.importKey("spki", rsa.publicKey.export({ format: "der", type: "spki" }), { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt", "wrapKey"]); })) === "NO-THROW");
}

/* deriveKey checks the derived key's algorithm, length and usages before it runs the key-derivation
   function. A PBKDF2 base key with an unsupported hash makes the KDF itself fail with
   webcrypto/not-supported, so any other answer shows the target was refused first. */
async function testDeriveKeyTargetCheckedBeforeDerivation() {
  var pw = await subtle.importKey("raw", Buffer.from("pw"), "PBKDF2", false, ["deriveKey"]);
  var badKdf = { name: "PBKDF2", hash: "MD5", salt: Buffer.alloc(16), iterations: 1 };
  var goodKdf = { name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(16), iterations: 1 };
  function dk(kdf, target, usages) { return code(function () { return subtle.deriveKey(kdf, pw, target, true, usages); }); }
  var c;
  c = await dk(badKdf, { name: "KMAC128", length: 8192 }, ["sign"]);
  check("DK1. a KMAC128 target of 8192 bits is refused before derivation with webcrypto/operation (" + c + ")", c === "webcrypto/operation");
  c = await dk(goodKdf, { name: "KMAC256", length: 4104 }, ["sign"]);
  check("DK2. a KMAC256 target of 4104 bits is webcrypto/operation (" + c + ")", c === "webcrypto/operation");
  c = await dk(badKdf, { name: "KMAC256", length: 129 }, ["sign"]);
  check("DK3. a KMAC256 target of 129 bits is refused before derivation (" + c + ")", c === "webcrypto/operation");
  c = await dk(badKdf, { name: "KMAC256", length: 16 }, ["sign"]);
  check("DK4. a KMAC256 target of 16 bits is refused before derivation (" + c + ")", c === "webcrypto/operation");
  c = await dk(badKdf, { name: "KMAC128" }, ["encrypt"]);
  check("DK5. a KMAC128 target for encrypt is refused before derivation with webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  c = await dk(badKdf, { name: "AES-GCM", length: 256 }, ["sign"]);
  check("DK6. an AES-GCM target for sign is refused before derivation with webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  c = await dk(badKdf, { name: "AES-GCM", length: 256 }, []);
  check("DK7. an AES-GCM target with no usage is refused before derivation with webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  c = await dk(badKdf, { name: "AES-GCM", length: 100 }, ["encrypt"]);
  check("DK8. an AES-GCM target of 100 bits is refused before derivation with webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  c = await dk(badKdf, { name: "HMAC", hash: "SHA-256", length: Math.pow(2, 45) }, ["sign"]);
  check("DK9. an HMAC target above the ceiling is refused before derivation (" + c + ")", c === "webcrypto/operation");
  c = await dk(goodKdf, { name: "ECDSA", namedCurve: "P-256" }, ["sign"]);
  check("DK10. an ECDSA target is webcrypto/not-supported (" + c + ")", c === "webcrypto/not-supported");
  c = await dk(goodKdf, { name: "HMAC", hash: "SHA-256" }, ["encrypt"]);
  check("DK11. an HMAC target for encrypt is webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  c = await dk(goodKdf, { name: "KMAC256", length: 4096 }, ["sign"]);
  check("DK12. CONTROL a KMAC256 target of 4096 bits derives", c === "NO-THROW");
  c = await dk(goodKdf, { name: "KMAC128" }, ["sign", "verify"]);
  check("DK13. CONTROL a KMAC128 target at the default length derives", c === "NO-THROW");
  var a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  var bk = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  var hk = await code(function () {
    return subtle.deriveKey({ name: "ECDH", public: bk.publicKey }, a.privateKey, "HKDF", false, ["deriveBits"]); });
  check("DK14. CONTROL ECDH derives an HKDF key from the whole shared secret", hk === "NO-THROW");
}

/* subtle.encapsulateKey and subtle.decapsulateKey (WICG "Modern Algorithms in the Web Cryptography
   API"): the ML-KEM shared secret is imported as a raw-secret key of sharedKeyAlgorithm. The result
   agrees with node's WebCrypto in both directions. */
async function testMlKemEncapsulateKey() {
  check("EK1. subtle.encapsulateKey is a function", typeof subtle.encapsulateKey === "function");
  check("EK2. subtle.decapsulateKey is a function", typeof subtle.decapsulateKey === "function");
  if (typeof subtle.encapsulateKey !== "function" || typeof subtle.decapsulateKey !== "function") return;
  var nodeSubtle = globalThis.crypto.subtle;
  var kem = { name: "ML-KEM-768" };
  var aes = { name: "AES-GCM", length: 256 };
  var nk = await nodeSubtle.generateKey(kem, true, ["encapsulateKey", "decapsulateKey"]);
  var pub = await subtle.importKey("spki", await nodeSubtle.exportKey("spki", nk.publicKey), kem, true, ["encapsulateKey"]);
  var priv = await subtle.importKey("pkcs8", await nodeSubtle.exportKey("pkcs8", nk.privateKey), kem, true, ["decapsulateKey"]);
  var ours = await subtle.encapsulateKey(kem, pub, aes, true, ["encrypt", "decrypt"]);
  check("EK3. encapsulateKey returns a 1088-octet ciphertext for ML-KEM-768", ours.ciphertext.byteLength === 1088);
  check("EK4. the shared key is an AES-GCM 256 secret key with the requested usages",
    ours.sharedKey.type === "secret" && ours.sharedKey.algorithm.name === "AES-GCM" && ours.sharedKey.algorithm.length === 256 &&
    ours.sharedKey.usages.join(",") === "encrypt,decrypt" && ours.sharedKey.extractable === true);
  var theirs = await nodeSubtle.decapsulateKey(kem, nk.privateKey, ours.ciphertext, aes, true, ["decrypt"]);
  check("EK5. node's decapsulateKey recovers the key encapsulateKey produced",
    hex(await subtle.exportKey("raw", ours.sharedKey)) === hex(await nodeSubtle.exportKey("raw", theirs)));
  var nEnc = await nodeSubtle.encapsulateKey(kem, nk.publicKey, aes, true, ["encrypt"]);
  var ourDec = await subtle.decapsulateKey(kem, priv, nEnc.ciphertext, aes, true, ["decrypt"]);
  check("EK6. decapsulateKey recovers the key node's encapsulateKey produced",
    hex(await subtle.exportKey("raw", ourDec)) === hex(await nodeSubtle.exportKey("raw", nEnc.sharedKey)) &&
    ourDec.usages.join(",") === "decrypt");
  var hm = await subtle.encapsulateKey(kem, pub, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  check("EK7. an HMAC shared key reports the hash and a 256-bit length and is not extractable",
    hm.sharedKey.algorithm.name === "HMAC" && hm.sharedKey.algorithm.hash.name === "SHA-256" &&
    hm.sharedKey.algorithm.length === 256 && hm.sharedKey.extractable === false);
  var bitsOnly = await subtle.generateKey(kem, true, ["encapsulateBits", "decapsulateBits"]);
  check("EK8. encapsulateKey with a key that lacks encapsulateKey is webcrypto/invalid-access",
    (await code(function () { return subtle.encapsulateKey(kem, bitsOnly.publicKey, aes, true, ["encrypt"]); })) === "webcrypto/invalid-access");
  check("EK9. decapsulateKey with a key that lacks decapsulateKey is webcrypto/invalid-access",
    (await code(function () { return subtle.decapsulateKey(kem, bitsOnly.privateKey, ours.ciphertext, aes, true, ["encrypt"]); })) === "webcrypto/invalid-access");
  check("EK10. encapsulateKey with a shared-key usage outside the algorithm's is webcrypto/syntax",
    (await code(function () { return subtle.encapsulateKey(kem, pub, aes, true, ["sign"]); })) === "webcrypto/syntax");
  check("EK11. encapsulateKey to an ECDSA shared key is webcrypto/not-supported",
    (await code(function () { return subtle.encapsulateKey(kem, pub, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]); })) === "webcrypto/not-supported");
  check("EK12. encapsulateKey under another ML-KEM parameter set is webcrypto/invalid-access",
    (await code(function () { return subtle.encapsulateKey({ name: "ML-KEM-512" }, pub, aes, true, ["encrypt"]); })) === "webcrypto/invalid-access");
  check("EK13. decapsulateKey of a ciphertext of the wrong length is webcrypto/bad-kem-ciphertext",
    (await code(function () { return subtle.decapsulateKey(kem, priv, new Uint8Array(1087), aes, true, ["encrypt"]); })) === "webcrypto/bad-kem-ciphertext");
  check("EK14. encapsulateKey with a private key is webcrypto/invalid-access",
    (await code(function () { return subtle.encapsulateKey(kem, priv, aes, true, ["encrypt"]); })) === "webcrypto/invalid-access");
}

/* An HMAC length above 2^31 - 1 bits, the most the platform's key generation takes, is refused before
   any octet is drawn or derived, as a typed webcrypto/operation. */
async function testHmacLengthCeiling() {
  var ceiling = 2147483647;
  var gen = function (len) { return code(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: len }, true, ["sign"]); }); };
  check("generateKey HMAC with length 2^45 is webcrypto/operation (" + (await gen(Math.pow(2, 45))) + ")", (await gen(Math.pow(2, 45))) === "webcrypto/operation");
  check("generateKey HMAC with length 2^32 is webcrypto/operation (" + (await gen(Math.pow(2, 32))) + ")", (await gen(Math.pow(2, 32))) === "webcrypto/operation");
  check("generateKey HMAC with length 2^31 is webcrypto/operation", (await gen(ceiling + 1)) === "webcrypto/operation");
  var pw = await subtle.importKey("raw", Buffer.from("pw"), "PBKDF2", false, ["deriveKey"]);
  var der = await code(function () {
    return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(16), iterations: 1 }, pw,
      { name: "HMAC", hash: "SHA-256", length: Math.pow(2, 45) }, true, ["sign"]);
  });
  check("deriveKey PBKDF2 to an HMAC key of 2^45 bits is webcrypto/operation (" + der + ")", der === "webcrypto/operation");
  check("CONTROL generateKey HMAC with length 1024 succeeds", (await gen(1024)) === "NO-THROW");
}

/* An HMAC length that ends inside an octet: generateKey keeps the first `length` bits of the octets it
   draws, deriveKey hands the length to the KDF (which refuses one that is not a whole number of octets,
   as the platform's does), and a zero length is refused at both. */
async function testHmacPartialOctetGenerateAndDerive() {
  var platform = globalThis.crypto.subtle;
  var msg = Buffer.from("partial-octet HMAC");
  var allClear = true, allSame = true;
  for (var i = 0; i < 16; i++) {
    var g;
    try { g = await subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 121 }, true, ["sign"]); }
    catch (_e) { allClear = false; allSame = false; break; }
    var raw = Buffer.from(await subtle.exportKey("raw", g));
    if (raw.length !== 16 || (raw[15] & 0x7f) !== 0 || g.algorithm.length !== 121) allClear = false;
    var nk = await platform.importKey("raw", raw, { name: "HMAC", hash: "SHA-256", length: 121 }, true, ["sign"]);
    if (!Buffer.from(await subtle.sign("HMAC", g, msg)).equals(Buffer.from(await platform.sign("HMAC", nk, msg)))) allSame = false;
  }
  check("generateKey HMAC length 121 draws 16 octets and clears the last 7 bits", allClear);
  check("and each generated key signs as the platform's import of its exported bytes", allSame);
  var genZero = await code(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 0 }, true, ["sign"]); });
  check("generateKey HMAC length 0 is webcrypto/operation (" + genZero + ")", genZero === "webcrypto/operation");
  var ikm = Buffer.alloc(32, 7);
  var hkdf = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  var pbkdf2 = await subtle.importKey("raw", ikm, "PBKDF2", false, ["deriveKey"]);
  var hkdfAlg = { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: Buffer.alloc(0) };
  var pbkdf2Alg = { name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(8), iterations: 1000 };
  var d127h = await code(function () { return subtle.deriveKey(hkdfAlg, hkdf, { name: "HMAC", hash: "SHA-256", length: 127 }, true, ["sign"]); });
  var d127p = await code(function () { return subtle.deriveKey(pbkdf2Alg, pbkdf2, { name: "HMAC", hash: "SHA-256", length: 127 }, true, ["sign"]); });
  check("deriveKey HKDF / PBKDF2 to a 127-bit HMAC key is webcrypto/operation from the KDF (" + d127h + ", " + d127p + ")",
    d127h === "webcrypto/operation" && d127p === "webcrypto/operation");
  var d0 = await code(function () { return subtle.deriveKey(hkdfAlg, hkdf, { name: "HMAC", hash: "SHA-256", length: 0 }, true, ["sign"]); });
  check("deriveKey to a 0-bit HMAC key is webcrypto/syntax (" + d0 + ")", d0 === "webcrypto/syntax");
  var d120 = await subtle.deriveKey(hkdfAlg, hkdf, { name: "HMAC", hash: "SHA-256", length: 120 }, true, ["sign"]);
  var hkdfN = await platform.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  var d120N = await platform.deriveKey(hkdfAlg, hkdfN, { name: "HMAC", hash: "SHA-256", length: 120 }, true, ["sign"]);
  check("deriveKey HKDF to a 120-bit HMAC key matches the platform",
    Buffer.from(await subtle.exportKey("raw", d120)).equals(Buffer.from(await platform.exportKey("raw", d120N))));
}

/* W3C importKey jwk steps for every algorithm: a `use` other than the algorithm's ("sig" or "enc"), a
   `key_ops` that is malformed or does not hold every requested usage, and `ext: false` with
   `extractable` true are each webcrypto/data. */
async function testJwkUseKeyOpsExt() {
  var k16 = Buffer.alloc(16, 1).toString("base64url");
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var x = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var oaep = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt", "decrypt"]);
  var mldsa = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var mlkem = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  function strip(j) { var o = Object.assign({}, j); delete o.key_ops; delete o.ext; delete o.use; return o; }
  var cases = [
    { alg: { name: "HMAC", hash: "SHA-256" }, jwk: { kty: "oct", k: k16 }, usages: ["sign"], use: "sig" },
    { alg: { name: "KMAC128" }, jwk: { kty: "oct", k: k16 }, usages: ["sign"], use: "sig" },
    { alg: { name: "KMAC256" }, jwk: { kty: "oct", k: k16 }, usages: ["verify"], use: "sig" },
    { alg: { name: "AES-GCM" }, jwk: { kty: "oct", k: k16 }, usages: ["encrypt"], use: "enc" },
    { alg: { name: "AES-CBC" }, jwk: { kty: "oct", k: k16 }, usages: ["decrypt"], use: "enc" },
    { alg: { name: "AES-CTR" }, jwk: { kty: "oct", k: k16 }, usages: ["encrypt"], use: "enc" },
    { alg: { name: "AES-KW" }, jwk: { kty: "oct", k: k16 }, usages: ["wrapKey"], use: "enc" },
    { alg: { name: "Ed25519" }, jwk: strip(await subtle.exportKey("jwk", ed.privateKey)), usages: ["sign"], use: "sig" },
    { alg: { name: "X25519" }, jwk: strip(await subtle.exportKey("jwk", x.privateKey)), usages: ["deriveBits"], use: "enc" },
    { alg: { name: "ECDSA", namedCurve: "P-256" }, jwk: strip(await subtle.exportKey("jwk", ec.publicKey)), usages: ["verify"], use: "sig" },
    { alg: { name: "RSA-OAEP", hash: "SHA-256" }, jwk: strip(await subtle.exportKey("jwk", oaep.publicKey)), usages: ["encrypt"], use: "enc" },
    { alg: { name: "ML-DSA-44" }, jwk: strip(await subtle.exportKey("jwk", mldsa.privateKey)), usages: ["sign"], use: "sig" },
    { alg: { name: "ML-KEM-768" }, jwk: strip(await subtle.exportKey("jwk", mlkem.publicKey)), usages: ["encapsulateBits"], use: "enc" },
  ];
  function importer(c) {
    return function imp(extra, extractable) {
      var j = Object.assign({}, c.jwk, extra);
      return function () { return subtle.importKey("jwk", j, c.alg, extractable === undefined ? true : extractable, c.usages); };
    };
  }
  for (var c of cases) {
    var label = "importKey jwk " + c.alg.name + ": ";
    var imp = importer(c);
    var other = c.use === "sig" ? "enc" : "sig";
    var verdicts = {
      wrongUse: await code(imp({ use: other })),
      nonStringUse: await code(imp({ use: 1 })),
      missingOp: await code(imp({ key_ops: [c.usages[0] === "verify" ? "sign" : "verify"] })),
      dupOp: await code(imp({ key_ops: [c.usages[0], c.usages[0]] })),
      notArrayOps: await code(imp({ key_ops: c.usages[0] })),
      nonStringOp: await code(imp({ key_ops: [c.usages[0], 5] })),
      extFalse: await code(imp({ ext: false })),
      extNotBool: await code(imp({ ext: "true" })),
    };
    for (var v in verdicts) {
      check(label + v + " is webcrypto/data (" + verdicts[v] + ")", verdicts[v] === "webcrypto/data");
    }
    var ok = {
      rightUse: await code(imp({ use: c.use })),
      superset: await code(imp({ key_ops: c.usages.concat(["unknownOp"]) })),
      extFalseNotExtractable: await code(imp({ ext: false }, false)),
      extTrue: await code(imp({ ext: true })),
    };
    for (var o in ok) check(label + o + " imports (" + ok[o] + ")", ok[o] === "NO-THROW");
  }
  // W3C checks `use` only when usages is non-empty, so a public key imported with no usage keeps a `use`
  // naming the other class, as the platform's WebCrypto does.
  var pubCases = [
    [{ name: "ECDSA", namedCurve: "P-256" }, ec.publicKey, "enc"],
    [{ name: "Ed25519" }, ed.publicKey, "enc"],
    [{ name: "X25519" }, x.publicKey, "sig"],
    [{ name: "RSA-OAEP", hash: "SHA-256" }, oaep.publicKey, "sig"],
    [{ name: "ML-DSA-44" }, mldsa.publicKey, "enc"],
    [{ name: "ML-KEM-768" }, mlkem.publicKey, "sig"],
  ];
  for (var pc of pubCases) {
    var wj = Object.assign(strip(await subtle.exportKey("jwk", pc[1])), { use: pc[2] });
    var noUsage = await code(function () { return subtle.importKey("jwk", wj, pc[0], true, []); });
    check("importKey jwk " + pc[0].name + ": a public key with use " + pc[2] + " and no usage imports (" + noUsage + ")", noUsage === "NO-THROW");
  }
  // The platform's WebCrypto refuses the same three for the algorithms it shares.
  var platform = globalThis.crypto.subtle;
  var pj = { kty: "oct", k: k16 };
  var nUse = await code(function () { return platform.importKey("jwk", Object.assign({}, pj, { use: "enc" }), { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); });
  var pUse = await code(function () { return subtle.importKey("jwk", Object.assign({}, pj, { use: "enc" }), { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); });
  check("an HMAC JWK with use enc is refused here and by the platform (" + pUse + ")", nUse !== "NO-THROW" && pUse === "webcrypto/data");
}

/* A caller's `key_ops` or usage list longer than the cap is refused on its length, before any member is
   read or copied. Two measurements: a Proxy over an array counts the member reads, and a sparse array
   of length 2^32-1 times the refusal (a copy that walks it runs four billion own-property reads). */
function _countingList(target) {
  var reads = { n: 0 };
  function isIndex(k) { return typeof k === "string" && k !== "" && String(Number(k)) === k; }
  var list = new Proxy(target, {
    get: function (t, k, r) { if (isIndex(k)) reads.n++; return Reflect.get(t, k, r); },
    getOwnPropertyDescriptor: function (t, k) { if (isIndex(k)) reads.n++; return Reflect.getOwnPropertyDescriptor(t, k); },
  });
  return { list: list, reads: reads };
}
function _hugeSparse() { var a = []; a.length = 4294967295; return a; }
async function _timed(fn) {
  var t0 = process.hrtime.bigint();
  var c = await code(fn);
  return { code: c, ms: Number(process.hrtime.bigint() - t0) / 1e6 };
}

async function testUsageListsCappedBeforeCopy() {
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var pubJwk = await subtle.exportKey("jwk", ec.publicKey);
  delete pubJwk.key_ops; delete pubJwk.ext;
  var ecdsa = { name: "ECDSA", namedCurve: "P-256" };
  var k16 = Buffer.alloc(16, 1).toString("base64url");

  var ops33 = ["verify"];
  for (var i = 1; i < 33; i++) ops33.push("op" + i);
  var keyOpsProxy = _countingList(ops33.slice());
  var c1 = await code(function () { return subtle.importKey("jwk", Object.assign({}, pubJwk, { key_ops: keyOpsProxy.list }), ecdsa, true, ["verify"]); });
  check("importKey jwk: a 33-member key_ops is webcrypto/data (" + c1 + ")", c1 === "webcrypto/data");
  check("importKey jwk: a 33-member key_ops is refused before any member is read (" + keyOpsProxy.reads.n + " reads)", keyOpsProxy.reads.n === 0);
  var t1 = await _timed(function () { return subtle.importKey("jwk", Object.assign({}, pubJwk, { key_ops: _hugeSparse() }), ecdsa, true, ["verify"]); });
  check("importKey jwk: a key_ops of length 2^32-1 is webcrypto/data in under a second (" + t1.code + ", " + t1.ms + " ms)",
    t1.code === "webcrypto/data" && t1.ms < 1000);
  var ops32 = ops33.slice(0, 32);
  check("CONTROL importKey jwk: a 32-member key_ops holding the usage imports",
    (await code(function () { return subtle.importKey("jwk", Object.assign({}, pubJwk, { key_ops: ops32 }), ecdsa, true, ["verify"]); })) === "NO-THROW");

  var use33 = [];
  for (var u = 0; u < 33; u++) use33.push("verify");
  var useProxy = _countingList(use33.slice());
  var c2 = await code(function () { return subtle.importKey("jwk", pubJwk, ecdsa, true, useProxy.list); });
  check("importKey: a 33-member keyUsages is webcrypto/syntax (" + c2 + ")", c2 === "webcrypto/syntax");
  check("importKey: a 33-member keyUsages is refused before any member is read (" + useProxy.reads.n + " reads)", useProxy.reads.n === 0);
  var t2 = await _timed(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, _hugeSparse()); });
  check("generateKey: a keyUsages of length 2^32-1 is webcrypto/syntax in under a second (" + t2.code + ", " + t2.ms + " ms)",
    t2.code === "webcrypto/syntax" && t2.ms < 1000);
  var t3 = await _timed(function () { return subtle.importKey("raw", Buffer.from(k16, "base64url"), "AES-GCM", true, _hugeSparse()); });
  check("importKey raw: a keyUsages of length 2^32-1 is webcrypto/syntax in under a second (" + t3.code + ", " + t3.ms + " ms)",
    t3.code === "webcrypto/syntax" && t3.ms < 1000);
  var t4 = await _timed(async function () {
    return pki.webcrypto.subtle.importKey("raw-public", Buffer.from(await subtle.exportKey("raw", ec.publicKey)), ecdsa, true, _hugeSparse());
  });
  check("importKey raw-public: a keyUsages of length 2^32-1 is webcrypto/syntax in under a second (" + t4.code + ", " + t4.ms + " ms)",
    t4.code === "webcrypto/syntax" && t4.ms < 1000);
  var ctorProxy = _countingList(use33.slice());
  var c5 = await code(async function () { return new pki.webcrypto.CryptoKey("public", true, ecdsa, ctorProxy.list, undefined); });
  check("new CryptoKey: a 33-member usages is webcrypto/syntax before any member is read (" + c5 + ", " + ctorProxy.reads.n + " reads)",
    c5 === "webcrypto/syntax" && ctorProxy.reads.n === 0);
  var use32 = use33.slice(0, 32);
  check("CONTROL importKey: a 32-member keyUsages imports",
    (await code(function () { return subtle.importKey("jwk", pubJwk, ecdsa, true, use32); })) === "NO-THROW");
  // wrapKey and unwrapKey run with a wrapping key that already holds the most usages a list may hold.
  var kw32 = [];
  for (var w = 0; w < 16; w++) { kw32.push("wrapKey"); kw32.push("unwrapKey"); }
  var gcmWrap = await subtle.importKey("raw", Buffer.alloc(32, 4), "AES-GCM", false, kw32);
  var hmacInner = await subtle.importKey("raw", Buffer.alloc(32, 5), { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  var wrapIv = Buffer.alloc(12, 6);
  var wrapped = await subtle.wrapKey("raw", hmacInner, gcmWrap, { name: "AES-GCM", iv: wrapIv });
  var unwrapped = await subtle.unwrapKey("raw", wrapped, gcmWrap, { name: "AES-GCM", iv: wrapIv }, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("wrapKey and unwrapKey run under a wrapping key holding 32 usages",
    Buffer.from(await subtle.exportKey("raw", unwrapped)).equals(Buffer.alloc(32, 5)));
  // A list whose length is not a non-negative integer, or whose length read throws, is a typed refusal.
  function lying(len) {
    return new Proxy(["verify"], { get: function (t, k, r) {
      if (k === "length") { if (len === "throw") throw new Error("length read"); return len; }
      return Reflect.get(t, k, r);
    } });
  }
  var lies = [-1, "3", 1.5, Math.pow(2, 53), "throw"];
  for (var li = 0; li < lies.length; li++) {
    var lj = await code(function () { return subtle.importKey("jwk", Object.assign({}, pubJwk, { key_ops: lying(lies[li]) }), ecdsa, true, ["verify"]); });
    check("importKey jwk: a key_ops whose length is " + String(lies[li]) + " is webcrypto/data (" + lj + ")", lj === "webcrypto/data");
    var lu = await code(function () { return subtle.importKey("jwk", pubJwk, ecdsa, true, lying(lies[li])); });
    check("importKey: a keyUsages whose length is " + String(lies[li]) + " is webcrypto/syntax (" + lu + ")", lu === "webcrypto/syntax");
    var lg = await code(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, lying(lies[li])); });
    check("generateKey: a keyUsages whose length is " + String(lies[li]) + " is webcrypto/syntax (" + lg + ")", lg === "webcrypto/syntax");
    var lc = await code(async function () { return new pki.webcrypto.CryptoKey("public", true, ecdsa, lying(lies[li]), undefined); });
    check("new CryptoKey: a usages whose length is " + String(lies[li]) + " is webcrypto/syntax (" + lc + ")", lc === "webcrypto/syntax");
  }
}

/* The engine reads the SubjectPublicKeyInfo of a public key it made whether or not that key is
   extractable, and refuses a private key and a key it did not make. */
async function testPublicSpkiOfNonExtractableKey() {
  var engine = require("../../lib/webcrypto");
  var kinds = [
    [{ name: "ECDSA", namedCurve: "P-256" }, ["sign", "verify"]],
    [{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, ["sign", "verify"]],
    [{ name: "Ed25519" }, ["sign", "verify"]],
    [{ name: "ML-DSA-65" }, ["sign", "verify"]],
  ];
  for (var k of kinds) {
    var kp = await subtle.generateKey(k[0], true, k[1]);
    var spki = Buffer.from(await subtle.exportKey("spki", kp.publicKey));
    var jwk = await subtle.exportKey("jwk", kp.publicKey);
    jwk.ext = false;
    var locked = await subtle.importKey("jwk", jwk, k[0], false, []);
    check("publicSpki of a non-extractable " + k[0].name + " public key equals its SubjectPublicKeyInfo",
      locked.extractable === false && Buffer.from(engine.publicSpki(locked)).equals(spki));
    check("publicSpki refuses a " + k[0].name + " private key",
      (await code(async function () { return engine.publicSpki(kp.privateKey); })) === "webcrypto/invalid-access");
  }
  check("publicSpki refuses an object this engine did not make",
    (await code(async function () { return engine.publicSpki({ type: "public", extractable: true, algorithm: { name: "Ed25519" }, usages: [] }); })) === "webcrypto/invalid-access");
}

/* The jwk export carries key_ops (the key's usages) and ext, and an HMAC or AES key carries the JWA alg
   its import checks, member for member with the platform's WebCrypto. */
async function testJwkSecretAlgAndExportMembers() {
  var platform = globalThis.crypto.subtle;
  var k16 = Buffer.alloc(16, 1).toString("base64url");
  var k32 = Buffer.alloc(32, 2).toString("base64url");
  var rows = [
    [{ name: "HMAC", hash: "SHA-1" }, k16, ["sign", "verify"], "HS1"],
    [{ name: "HMAC", hash: "SHA-256" }, k16, ["sign"], "HS256"],
    [{ name: "HMAC", hash: "SHA-384" }, k16, ["verify"], "HS384"],
    [{ name: "HMAC", hash: "SHA-512" }, k32, ["sign"], "HS512"],
    [{ name: "HMAC", hash: "SHA3-256" }, k16, ["sign"], undefined],
    [{ name: "AES-GCM" }, k16, ["encrypt", "decrypt"], "A128GCM"],
    [{ name: "AES-GCM" }, k32, ["encrypt"], "A256GCM"],
    [{ name: "AES-CBC" }, k16, ["decrypt"], "A128CBC"],
    [{ name: "AES-CTR" }, k32, ["encrypt"], "A256CTR"],
    [{ name: "AES-KW" }, k16, ["wrapKey", "unwrapKey"], "A128KW"],
    [{ name: "KMAC128" }, k16, ["sign"], "K128"],
    [{ name: "KMAC256" }, k32, ["verify"], "K256"],
  ];
  for (var r of rows) {
    var label = r[0].name + (r[0].hash ? "/" + r[0].hash : "") + " " + (Buffer.from(r[1], "base64url").length * 8);
    var pk = await subtle.importKey("jwk", { kty: "oct", k: r[1] }, r[0], true, r[2]);
    var pj = await subtle.exportKey("jwk", pk);
    check("exportKey jwk " + label + " carries alg " + r[3] + ", key_ops and ext (" + JSON.stringify(pj) + ")",
      pj.alg === r[3] && JSON.stringify(pj.key_ops) === JSON.stringify(r[2]) && pj.ext === true && pj.kty === "oct" && pj.k === r[1]);
    // KMAC and SHA-3 are left out of the platform comparison: Node prints an experimental-feature
    // warning for each.
    var nj = null;
    if (r[0].name.indexOf("KMAC") !== 0 && !(r[0].hash && r[0].hash.indexOf("SHA3") === 0)) try { nj = await platform.exportKey("jwk", await platform.importKey("jwk", { kty: "oct", k: r[1] }, r[0], true, r[2])); } catch (_e) { nj = null; }
    if (nj !== null) {
      check("and the same members as the platform's export",
        JSON.stringify(Object.keys(pj).sort()) === JSON.stringify(Object.keys(nj).sort()) && pj.alg === nj.alg &&
        JSON.stringify(pj.key_ops) === JSON.stringify(nj.key_ops) && pj.ext === nj.ext);
    }
    var back = await code(function () { return subtle.importKey("jwk", pj, r[0], true, r[2]); });
    check("and imports back (" + back + ")", back === "NO-THROW");
    if (r[3] !== undefined) {
      var wrongAlg = r[3] === "HS256" ? "HS384" : r[3] === "A128GCM" ? "A256GCM" : r[3] === "K128" ? "K256" : "HS256";
      var bad = await code(function () { return subtle.importKey("jwk", { kty: "oct", k: r[1], alg: wrongAlg }, r[0], true, r[2]); });
      check("importKey jwk " + label + " with alg " + wrongAlg + " is webcrypto/data (" + bad + ")", bad === "webcrypto/data");
    }
  }
  // An asymmetric export carries the key's own usages and ext as well.
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var edPriv = await subtle.exportKey("jwk", ed.privateKey);
  var edPub = await subtle.exportKey("jwk", ed.publicKey);
  check("exportKey jwk Ed25519 carries key_ops and ext on both halves",
    JSON.stringify(edPriv.key_ops) === "[\"sign\"]" && edPriv.ext === true &&
    JSON.stringify(edPub.key_ops) === "[\"verify\"]" && edPub.ext === true);
  // The exported key_ops is a copy: changing it leaves the key's usages as they were.
  edPriv.key_ops.push("verify");
  check("and the exported key_ops is not the key's usage list", ed.privateKey.usages.length === 1);
}

/* A key holds each usage once, in the order the platform's WebCrypto lists them, whatever order and
   repetition the caller's list had. A repeated usage copied into the JWK key_ops is refused when the
   JWK is imported again (RFC 7517 sec. 4.3). */
async function testUsagesDedupedInPlatformOrder() {
  var platform = globalThis.crypto.subtle;
  var raw16 = Buffer.alloc(16, 9);
  var rows = [
    ["generateKey AES-GCM", function (s) { return s.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "encrypt"]); }],
    ["generateKey AES-CBC", function (s) { return s.generateKey({ name: "AES-CBC", length: 128 }, true, ["unwrapKey", "decrypt", "wrapKey", "encrypt", "decrypt"]); }],
    ["importKey raw AES-KW", function (s) { return s.importKey("raw", raw16, { name: "AES-KW" }, true, ["unwrapKey", "wrapKey", "unwrapKey"]); }],
    ["importKey raw HMAC", function (s) { return s.importKey("raw", raw16, { name: "HMAC", hash: "SHA-256" }, true, ["verify", "sign", "verify"]); }],
    ["importKey jwk AES-GCM", function (s) { return s.importKey("jwk", { kty: "oct", k: raw16.toString("base64url") }, { name: "AES-GCM" }, true, ["decrypt", "encrypt", "decrypt"]); }],
    ["generateKey RSA-OAEP", function (s) { return s.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["unwrapKey", "wrapKey", "decrypt", "wrapKey"]); }],
    ["generateKey ECDH", function (s) { return s.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits", "deriveKey", "deriveBits"]); }],
    ["generateKey Ed25519", function (s) { return s.generateKey({ name: "Ed25519" }, true, ["verify", "sign", "verify", "sign"]); }],
    ["generateKey ML-KEM-768", function (s) { return s.generateKey({ name: "ML-KEM-768" }, true, ["decapsulateBits", "encapsulateKey", "decapsulateKey", "encapsulateBits", "encapsulateKey"]); }],
  ];
  function halves(k) { return k.privateKey ? [k.privateKey, k.publicKey] : [k]; }
  for (var r of rows) {
    var ours = halves(await r[1](subtle)), theirs = halves(await r[1](platform));
    for (var h = 0; h < ours.length; h++) {
      check(r[0] + " " + ours[h].type + " holds the usages the platform's key holds, in its order (" +
        JSON.stringify(ours[h].usages) + " vs " + JSON.stringify(theirs[h].usages) + ")",
        JSON.stringify(ours[h].usages) === JSON.stringify(theirs[h].usages));
      if (ours[h].type === "public" && ours[h].usages.length === 0) continue;
      var j = await subtle.exportKey("jwk", ours[h]);
      check(r[0] + " " + ours[h].type + " exports a key_ops naming each usage once (" + JSON.stringify(j.key_ops) + ")",
        JSON.stringify(j.key_ops) === JSON.stringify(theirs[h].usages));
      var back = await code(function () { return subtle.importKey("jwk", j, ours[h].algorithm, true, ours[h].usages); });
      check("and that JWK imports again (" + back + ")", back === "NO-THROW");
    }
  }
  var direct = new pki.webcrypto.CryptoKey("secret", true, { name: "AES-GCM" }, ["decrypt", "encrypt", "decrypt"], null);
  check("the CryptoKey constructor holds each usage once, in the platform's order (" + JSON.stringify(direct.usages) + ")",
    JSON.stringify(direct.usages) === "[\"encrypt\",\"decrypt\"]");
}

// An asymmetric JWK carries the alg the W3C export steps write for its algorithm and hash (RSA-OAEP,
// RSA-PSS, RSASSA-PKCS1-v1_5, Ed25519, Ed448; WICG for ML-DSA and ML-KEM), and none for ECDSA, ECDH or
// X25519. An import refuses a JWK whose alg names another algorithm, hash or curve with webcrypto/data.
// Each verdict is compared against node's WebCrypto for the same call.
async function testAsymmetricJwkAlg() {
  var nodeSubtle = globalThis.crypto.subtle;
  var e65537 = new Uint8Array([1, 0, 1]);
  var gens = [
    [{ name: "RSA-OAEP", modulusLength: 2048, publicExponent: e65537, hash: "SHA-1" }, ["encrypt", "decrypt"], "RSA-OAEP"],
    [{ name: "RSA-OAEP", modulusLength: 2048, publicExponent: e65537, hash: "SHA-256" }, ["encrypt", "decrypt"], "RSA-OAEP-256"],
    [{ name: "RSA-OAEP", modulusLength: 2048, publicExponent: e65537, hash: "SHA-512" }, ["encrypt", "decrypt"], "RSA-OAEP-512"],
    [{ name: "RSA-PSS", modulusLength: 2048, publicExponent: e65537, hash: "SHA-384" }, ["sign", "verify"], "PS384"],
    [{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: e65537, hash: "SHA-256" }, ["sign", "verify"], "RS256"],
    [{ name: "Ed25519" }, ["sign", "verify"], "Ed25519"],
    [{ name: "ECDSA", namedCurve: "P-384" }, ["sign", "verify"], undefined],
    [{ name: "ECDH", namedCurve: "P-256" }, ["deriveBits"], undefined],
    [{ name: "X25519" }, ["deriveBits"], undefined],
    [{ name: "ML-DSA-65" }, ["sign", "verify"], "ML-DSA-65"],
    [{ name: "ML-KEM-768" }, ["encapsulateBits", "decapsulateBits"], "ML-KEM-768"],
  ];
  for (var g = 0; g < gens.length; g++) {
    var kp = await subtle.generateKey(gens[g][0], true, gens[g][1]);
    var pub = await subtle.exportKey("jwk", kp.publicKey);
    var priv = await subtle.exportKey("jwk", kp.privateKey);
    var theirs = (await nodeSubtle.exportKey("jwk", (await nodeSubtle.generateKey(gens[g][0], true, gens[g][1])).publicKey)).alg;
    var label = gens[g][0].name + (gens[g][0].hash ? " " + gens[g][0].hash : "");
    check("AJ-exp. a " + label + " JWK carries alg " + gens[g][2] + " on both halves, as node's does (" +
      pub.alg + ", " + priv.alg + ", node " + theirs + ")", pub.alg === gens[g][2] && priv.alg === gens[g][2] && theirs === gens[g][2]);
  }
  async function both(label, jwk, alg, usages, want) {
    var ours = await code(function () { return subtle.importKey("jwk", jwk, alg, true, usages); });
    var node = await nodeSubtle.importKey("jwk", jwk, alg, true, usages).then(function () { return "NO-THROW"; }, function (e) { return e.name; });
    check("AJ-imp. " + label + " (" + ours + ", node " + node + ")", ours === want && node === (want === "NO-THROW" ? "NO-THROW" : "DataError"));
  }
  var oaep = await nodeSubtle.generateKey(gens[1][0], true, ["encrypt", "decrypt"]);
  var oj = await nodeSubtle.exportKey("jwk", oaep.publicKey);
  var oaepAlg = { name: "RSA-OAEP", hash: "SHA-256" };
  await both("an RSA-OAEP SHA-256 JWK labeled PS256 is refused", Object.assign({}, oj, { alg: "PS256" }), oaepAlg, ["encrypt"], "webcrypto/data");
  await both("an RSA-OAEP SHA-256 JWK labeled RSA-OAEP (SHA-1) is refused", Object.assign({}, oj, { alg: "RSA-OAEP" }), oaepAlg, ["encrypt"], "webcrypto/data");
  await both("an RSA-OAEP SHA-256 JWK labeled RSA-OAEP-256 is accepted", Object.assign({}, oj, { alg: "RSA-OAEP-256" }), oaepAlg, ["encrypt"], "NO-THROW");
  var pss = await nodeSubtle.generateKey(gens[3][0], true, ["sign", "verify"]);
  var pj = await nodeSubtle.exportKey("jwk", pss.publicKey);
  await both("an RSA-PSS SHA-384 JWK labeled PS256 is refused", Object.assign({}, pj, { alg: "PS256" }), { name: "RSA-PSS", hash: "SHA-384" }, ["verify"], "webcrypto/data");
  await both("an RSA-PSS SHA-384 JWK labeled PS384 is refused under RSASSA-PKCS1-v1_5 SHA-384", Object.assign({}, pj, { alg: "PS384" }),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, ["verify"], "webcrypto/data");
  var ed = await nodeSubtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var ej = await nodeSubtle.exportKey("jwk", ed.publicKey);
  await both("an Ed25519 JWK labeled ES256 is refused", Object.assign({}, ej, { alg: "ES256" }), { name: "Ed25519" }, ["verify"], "webcrypto/data");
  await both("an Ed25519 JWK labeled EdDSA is accepted", Object.assign({}, ej, { alg: "EdDSA" }), { name: "Ed25519" }, ["verify"], "NO-THROW");
  var ec = await nodeSubtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var cj = await nodeSubtle.exportKey("jwk", ec.publicKey);
  var p256 = { name: "ECDSA", namedCurve: "P-256" };
  await both("a P-256 ECDSA JWK labeled ES384 is refused", Object.assign({}, cj, { alg: "ES384" }), p256, ["verify"], "webcrypto/data");
  await both("a P-256 ECDSA JWK labeled RS256 is refused", Object.assign({}, cj, { alg: "RS256" }), p256, ["verify"], "webcrypto/data");
  await both("a P-256 ECDSA JWK labeled ES256 is accepted", Object.assign({}, cj, { alg: "ES256" }), p256, ["verify"], "NO-THROW");
  var kem = await nodeSubtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var kj = await nodeSubtle.exportKey("jwk", kem.publicKey);
  await both("an ML-KEM-768 JWK labeled ML-KEM-512 is refused", Object.assign({}, kj, { alg: "ML-KEM-512" }), { name: "ML-KEM-768" }, ["encapsulateBits"], "webcrypto/data");
}

// A JWK alg is held to the algorithm the import resolves: for ECDSA named without a namedCurve that is
// the curve the JWK crv carries, and for RSA the hash the import records, read once. Node's WebCrypto
// takes the hash and name spellings below, and requires namedCurve for ECDSA.
async function testAsymmetricJwkAlgAgainstResolvedAlgorithm() {
  var nodeSubtle = globalThis.crypto.subtle;
  var curves = [["P-256", "ES256"], ["P-384", "ES384"], ["P-521", "ES512"]];
  var p256Jwk;
  for (var c = 0; c < curves.length; c++) {
    var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: curves[c][0] }, true, ["sign", "verify"]);
    var pubJ = Object.assign({}, await subtle.exportKey("jwk", kp.publicKey), { alg: curves[c][1] });
    var privJ = Object.assign({}, await subtle.exportKey("jwk", kp.privateKey), { alg: curves[c][1] });
    if (c === 0) p256Jwk = pubJ;
    var shapes = [["{ name: \"ECDSA\" }", { name: "ECDSA" }], ["\"ECDSA\"", "ECDSA"], ["{ name: \"ecdsa\" }", { name: "ecdsa" }]];
    for (var s = 0; s < shapes.length; s++) {
      var gotPub = null, gotPriv = null;
      var cp = await code(function () { return subtle.importKey("jwk", pubJ, shapes[s][1], true, ["verify"]).then(function (k) { gotPub = k; }); });
      var cv = await code(function () { return subtle.importKey("jwk", privJ, shapes[s][1], true, ["sign"]).then(function (k) { gotPriv = k; }); });
      check("AJR-ec. a " + curves[c][0] + " JWK labeled " + curves[c][1] + " imports under " + shapes[s][0] + " on the curve its crv names (" +
        cp + ", " + cv + ")", cp === "NO-THROW" && cv === "NO-THROW" &&
        gotPub.algorithm.namedCurve === curves[c][0] && gotPriv.algorithm.namedCurve === curves[c][0]);
    }
    var withCurve = await code(function () { return subtle.importKey("jwk", pubJ, { name: "ECDSA", namedCurve: curves[c][0] }, true, ["verify"]); });
    var nodeWithCurve = await nodeSubtle.importKey("jwk", pubJ, { name: "ECDSA", namedCurve: curves[c][0] }, true, ["verify"])
      .then(function () { return "NO-THROW"; }, function (e) { return e.name; });
    check("CONTROL AJR-ec. and under its namedCurve, as node's does (" + withCurve + ", node " + nodeWithCurve + ")",
      withCurve === "NO-THROW" && nodeWithCurve === "NO-THROW");
  }
  var wrongLabel = Object.assign({}, p256Jwk, { alg: "ES384" });
  check("AJR-ec. a P-256 JWK labeled ES384 is refused under { name: \"ECDSA\" }",
    (await code(function () { return subtle.importKey("jwk", wrongLabel, { name: "ECDSA" }, true, ["verify"]); })) === "webcrypto/data");
  check("AJR-ec. a P-256 JWK labeled RS256 is refused under \"ECDSA\"",
    (await code(function () { return subtle.importKey("jwk", Object.assign({}, p256Jwk, { alg: "RS256" }), "ECDSA", true, ["verify"]); })) === "webcrypto/data");
  check("AJR-ec. a P-256 JWK labeled ES256 is refused under namedCurve P-384",
    (await code(function () { return subtle.importKey("jwk", p256Jwk, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"]); })) === "webcrypto/data");
  check("AJR-ec. a P-256 JWK labeled ES384 is refused under namedCurve P-384",
    (await code(function () { return subtle.importKey("jwk", wrongLabel, { name: "ECDSA", namedCurve: "P-384" }, true, ["verify"]); })) === "webcrypto/data");

  var e65537 = new Uint8Array([1, 0, 1]);
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: e65537, hash: "SHA-384" }, true, ["sign", "verify"]);
  var pj = await subtle.exportKey("jwk", pss.publicKey);
  var hashShapes = [["\"SHA-384\"", "SHA-384"], ["\"sha-384\"", "sha-384"], ["{ name: \"SHA-384\" }", { name: "SHA-384" }]];
  for (var h = 0; h < hashShapes.length; h++) {
    var alg = { name: "RSA-PSS", hash: hashShapes[h][1] };
    var ours = await code(function () { return subtle.importKey("jwk", pj, alg, true, ["verify"]); });
    var node = await nodeSubtle.importKey("jwk", pj, alg, true, ["verify"]).then(function () { return "NO-THROW"; }, function (e) { return e.name; });
    check("AJR-rsa. a PS384 JWK imports under RSA-PSS hash " + hashShapes[h][0] + ", as node's does (" + ours + ", node " + node + ")",
      ours === "NO-THROW" && node === "NO-THROW");
  }
  var reads = 0;
  var shifting = { get name() { reads++; return reads === 1 ? "SHA-384" : "SHA-1"; } };
  var gotShift = null;
  var shift = await code(function () {
    return subtle.importKey("jwk", pj, { name: "RSA-PSS", hash: shifting }, true, ["verify"]).then(function (k) { gotShift = k; });
  });
  check("AJR-rsa. a PS384 JWK is not recorded under a hash other than SHA-384 when the hash name answers differently " +
    "on a later read (" + shift + (gotShift ? ", recorded " + gotShift.algorithm.hash.name : "") + ")",
    shift === "webcrypto/data" || (gotShift !== null && gotShift.algorithm.hash.name === "SHA-384"));

  var hmacJwk = { kty: "oct", k: Buffer.alloc(48, 7).toString("base64url"), alg: "HS384" };
  var hmacReads = 0;
  var hmacShifting = { get name() { hmacReads++; return hmacReads === 1 ? "SHA-384" : "SHA-1"; } };
  var gotHmac = null;
  var hmacShift = await code(function () {
    return subtle.importKey("jwk", hmacJwk, { name: "HMAC", hash: hmacShifting }, true, ["sign"]).then(function (k) { gotHmac = k; });
  });
  check("AJR-hmac. an HS384 oct JWK is not recorded under a hash other than SHA-384 when the hash name answers " +
    "differently on a later read (" + hmacShift + (gotHmac ? ", recorded " + gotHmac.algorithm.hash.name : "") + ")",
    hmacShift === "webcrypto/data" || (gotHmac !== null && gotHmac.algorithm.hash.name === "SHA-384"));
  var hmacOk = await code(function () { return subtle.importKey("jwk", hmacJwk, { name: "HMAC", hash: "SHA-384" }, true, ["sign"]); });
  var hmacNode = await nodeSubtle.importKey("jwk", hmacJwk, { name: "HMAC", hash: "SHA-384" }, true, ["sign"])
    .then(function () { return "NO-THROW"; }, function (e) { return e.name; });
  check("CONTROL AJR-hmac. an HS384 oct JWK imports under HMAC SHA-384, as node's does (" + hmacOk + ", node " + hmacNode + ")",
    hmacOk === "NO-THROW" && hmacNode === "NO-THROW");
  check("AJR-hmac. an HS384 oct JWK is refused under HMAC SHA-256",
    (await code(function () { return subtle.importKey("jwk", hmacJwk, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]); })) === "webcrypto/data");

  var genReads = 0;
  var genShifting = { get name() { genReads++; return genReads === 1 ? "SHA-256" : "BOGUS"; } };
  var gotGen = null;
  var genShift = await code(function () {
    return subtle.generateKey({ name: "HMAC", hash: genShifting }, true, ["sign"]).then(function (k) { gotGen = k; });
  });
  check("AJR-hmac. generateKey HMAC records the hash it sized the key by when the hash name answers differently " +
    "on a later read (" + genShift + (gotGen ? ", recorded " + gotGen.algorithm.hash.name + " " + gotGen.algorithm.length : "") + ")",
    genReads === 1 && gotGen !== null && gotGen.algorithm.hash.name === "SHA-256" && gotGen.algorithm.length === 512);
  var drvReads = 0;
  var drvShifting = { get name() { drvReads++; return drvReads === 1 ? "SHA-512" : "SHA-1"; } };
  var hkdfBase = await subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveKey"]);
  var gotDrv = null;
  var drvShift = await code(function () {
    return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new Uint8Array(0) }, hkdfBase,
      { name: "HMAC", hash: drvShifting }, true, ["sign"]).then(function (k) { gotDrv = k; });
  });
  check("AJR-hmac. deriveKey HMAC records the hash it sized the key by when the hash name answers differently " +
    "on a later read (" + drvShift + (gotDrv ? ", recorded " + gotDrv.algorithm.hash.name + " " + gotDrv.algorithm.length : "") + ")",
    drvReads === 1 && gotDrv !== null && gotDrv.algorithm.hash.name === "SHA-512" && gotDrv.algorithm.length === 1024);

  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var ej = await subtle.exportKey("jwk", ed.publicKey);
  var edShapes = [["\"ed25519\" labeled EdDSA", "ed25519", "EdDSA"], ["{ name: \"ED25519\" } labeled Ed25519", { name: "ED25519" }, "Ed25519"]];
  for (var d = 0; d < edShapes.length; d++) {
    var edJ = Object.assign({}, ej, { alg: edShapes[d][2] });
    var edOurs = await code(function () { return subtle.importKey("jwk", edJ, edShapes[d][1], true, ["verify"]); });
    var edNode = await nodeSubtle.importKey("jwk", edJ, edShapes[d][1], true, ["verify"]).then(function () { return "NO-THROW"; }, function (e) { return e.name; });
    check("AJR-ed. an Ed25519 JWK imports under " + edShapes[d][0] + ", as node's does (" + edOurs + ", node " + edNode + ")",
      edOurs === "NO-THROW" && edNode === "NO-THROW");
  }
  check("AJR-ed. an Ed25519 JWK labeled Ed448 is refused under \"ed25519\"",
    (await code(function () { return subtle.importKey("jwk", Object.assign({}, ej, { alg: "Ed448" }), "ed25519", true, ["verify"]); })) === "webcrypto/data");

  var dsa = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var dj = await subtle.exportKey("jwk", dsa.publicKey);
  var dOurs = await code(function () { return subtle.importKey("jwk", dj, "ml-dsa-65", true, ["verify"]); });
  var dNode = await nodeSubtle.importKey("jwk", dj, "ml-dsa-65", true, ["verify"]).then(function () { return "NO-THROW"; }, function (e) { return e.name; });
  check("AJR-pq. an ML-DSA-65 JWK imports under \"ml-dsa-65\", as node's does (" + dOurs + ", node " + dNode + ")",
    dOurs === "NO-THROW" && dNode === "NO-THROW");
  check("AJR-pq. an ML-DSA-65 JWK labeled ML-DSA-44 is refused under \"ml-dsa-65\"",
    (await code(function () { return subtle.importKey("jwk", Object.assign({}, dj, { alg: "ML-DSA-44" }), "ml-dsa-65", true, ["verify"]); })) === "webcrypto/data");
}

/* A decoded oct JWK secret is cleared on every way out of the import, a refusal included. A short
   base64url value decodes into node's shared Buffer pool, which any code in the process can read
   through another pooled Buffer, so the probe scans the pool slab after each refusal. */
async function testDecodedJwkSecretClearedOnRefusal() {
  var secret = Buffer.alloc(16);
  for (var i = 0; i < 16; i++) secret[i] = (i * 37 + 11) & 0xff;
  var k = secret.toString("base64url");
  // The last of 22 characters carries 2 bits of the key and 4 zero bits; setting one of those 4 spells
  // the same 16 octets non-canonically.
  var b64u = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  var nonCanonical = k.slice(0, -1) + b64u[b64u.indexOf(k[k.length - 1]) | 1];
  function inPool() { var slab = Buffer.from("p"); return Buffer.from(slab.buffer).indexOf(secret) !== -1; }
  var probe = Buffer.from(k, "base64url");
  check("CONTROL the pool probe sees a decoded value left in the pool", inPool() === true);
  probe.fill(0);
  check("CONTROL and no longer sees it once cleared", inPool() === false);
  var refusals = [
    ["an alg that does not match", function () { return subtle.importKey("jwk", { kty: "oct", k: k, alg: "A256GCM" }, { name: "AES-GCM" }, true, ["encrypt"]); }],
    ["an HMAC length that does not match", function () { return subtle.importKey("jwk", { kty: "oct", k: k }, { name: "HMAC", hash: "SHA-256", length: 512 }, true, ["sign"]); }],
    ["an empty usage list", function () { return subtle.importKey("jwk", { kty: "oct", k: k }, { name: "AES-GCM" }, true, []); }],
    ["a KMAC length that does not match", function () { return subtle.importKey("jwk", { kty: "oct", k: k }, { name: "KMAC128", length: 256 }, true, ["sign"]); }],
    ["a non-canonical spelling of k", function () { return subtle.importKey("jwk", { kty: "oct", k: nonCanonical }, { name: "AES-GCM" }, true, ["encrypt"]); }],
  ];
  for (var r of refusals) {
    var c = await code(r[1]);
    check("importKey jwk oct refused for " + r[0] + " (" + c + ") leaves no copy of the secret in the Buffer pool",
      c !== "NO-THROW" && inPool() === false);
  }
  var ok = await code(function () { return subtle.importKey("jwk", { kty: "oct", k: k }, { name: "AES-GCM" }, true, ["encrypt"]); });
  check("CONTROL a successful import leaves no copy either (" + ok + ")", ok === "NO-THROW" && inPool() === false);
}

/* Runs in a child process, so the recorders are installed before the toolkit loads and the toolkit
   captures the recording operations. Every buffer the random-octet draw, `Buffer.alloc`,
   `Buffer.allocUnsafe` and `ArrayBuffer.prototype.slice` return while a verb runs is kept, and once the
   verb has returned each one still holding the secret is counted, the value handed to the caller
   excepted. */
function secretCopyProbe() {
  var c = require("node:crypto");
  var recorded = [], on = false;
  function rec(x) { if (on) recorded.push(x instanceof ArrayBuffer ? new Uint8Array(x) : x); return x; }
  var rb = c.randomBytes;
  c.randomBytes = function () { return rec(rb.apply(this, arguments)); };
  var hk = c.hkdfSync, pb = c.pbkdf2;
  c.hkdfSync = function () { return rec(hk.apply(this, arguments)); };
  c.pbkdf2 = function (pw, salt, iter, len, digest, cb) {
    return pb.call(this, pw, salt, iter, len, digest, function (err, out) { cb(err, out === undefined ? out : rec(out)); });
  };
  var al = Buffer.alloc, au = Buffer.allocUnsafe;
  Buffer.alloc = function () { return rec(al.apply(this, arguments)); };
  Buffer.allocUnsafe = function () { return rec(au.apply(this, arguments)); };
  var sl = ArrayBuffer.prototype.slice;
  Object.defineProperty(ArrayBuffer.prototype, "slice", { value: function () { return rec(sl.apply(this, arguments)); }, writable: true, configurable: true });
  var pki = require(process.argv[1]);
  var subtle = pki.webcrypto.subtle;
  async function during(fn) { recorded.length = 0; on = true; try { return await fn(); } finally { on = false; } }
  function leftovers(secret, kept) {
    var n = 0;
    for (var i = 0; i < recorded.length; i++) {
      var v = recorded[i];
      if (kept !== undefined && v.buffer === kept) continue;
      if (Buffer.from(v.buffer, v.byteOffset, v.byteLength).indexOf(secret) !== -1) n++;
    }
    return n;
  }
  function errCode(e) { return (e && e.code) || String(e); }
  return (async function () {
    var out = {};
    var gens = [["AES-GCM", { name: "AES-GCM", length: 256 }, ["encrypt"]], ["AES-KW", { name: "AES-KW", length: 128 }, ["wrapKey"]],
      ["HMAC", { name: "HMAC", hash: "SHA-256" }, ["sign"]], ["KMAC128", { name: "KMAC128" }, ["sign"]],
      ["KMAC256", { name: "KMAC256", length: 512 }, ["sign"]]];
    for (var g of gens) {
      var gk = await during(function () { return subtle.generateKey(g[1], true, g[2]); });
      var draws = recorded.length;
      var graw = Buffer.from(await subtle.exportKey("raw", gk));
      out["generateKey " + g[0]] = { left: leftovers(graw), recorded: draws };
    }
    var plain = Buffer.alloc(48);
    for (var i = 0; i < plain.length; i++) plain[i] = (i * 53 + 7) & 0xff;
    var iv = Buffer.alloc(16, 1);
    var modes = [["AES-GCM", { name: "AES-GCM", iv: iv.subarray(0, 12) }], ["AES-CBC", { name: "AES-CBC", iv: iv }],
      ["AES-CTR", { name: "AES-CTR", counter: iv, length: 128 }]];
    for (var m of modes) {
      var key = await subtle.generateKey({ name: m[0], length: 256 }, true, ["encrypt", "decrypt"]);
      var ct = await subtle.encrypt(m[1], key, plain);
      var back = await during(function () { return subtle.decrypt(m[1], key, ct); });
      out["decrypt " + m[0]] = { left: leftovers(plain, back), same: Buffer.from(back).equals(plain), recorded: recorded.length };
    }
    var notJson = Buffer.alloc(56, 0x20);
    notJson.write("{\"kty\":\"oct\",\"k\":\"AAAAAAAAAAAAAAAAAAAAAA\" not JSON");
    var kek = await subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey", "unwrapKey"]);
    var kwCipher = c.createCipheriv("aes256-wrap", Buffer.from(await subtle.exportKey("raw", kek)), Buffer.from("A6A6A6A6A6A6A6A6", "hex"));
    var kwWrapped = Buffer.concat([kwCipher.update(notJson), kwCipher.final()]);
    var gcm = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "unwrapKey"]);
    var gcmWrapped = await subtle.encrypt({ name: "AES-GCM", iv: iv.subarray(0, 12) }, gcm, notJson);
    var unwraps = [["AES-KW", kwWrapped, kek, { name: "AES-KW" }], ["AES-GCM", gcmWrapped, gcm, { name: "AES-GCM", iv: iv.subarray(0, 12) }]];
    for (var u of unwraps) {
      var verdict = await during(function () {
        return subtle.unwrapKey("jwk", u[1], u[2], u[3], { name: "HMAC", hash: "SHA-256" }, true, ["sign"]).then(function () { return "NO-THROW"; }, errCode);
      });
      out["unwrapKey jwk " + u[0] + " of a plaintext that is not JSON"] = { left: leftovers(notJson), verdict: verdict, recorded: recorded.length };
    }
    var ikm = await subtle.importKey("raw", Buffer.alloc(32, 9), "HKDF", false, ["deriveKey"]);
    var pbk = await subtle.importKey("raw", Buffer.from("password"), "PBKDF2", false, ["deriveKey"]);
    var derives = [
      ["HKDF to AES-GCM", { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(16), info: Buffer.alloc(0) }, ikm, { name: "AES-GCM", length: 256 }, ["encrypt"]],
      ["HKDF to KMAC128", { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(16), info: Buffer.alloc(0) }, ikm, { name: "KMAC128" }, ["sign"]],
      ["PBKDF2 to HMAC", { name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(16), iterations: 1000 }, pbk, { name: "HMAC", hash: "SHA-256" }, ["sign"]],
    ];
    for (var d of derives) {
      var dk = await during(function () { return subtle.deriveKey(d[1], d[2], d[3], true, d[4]); });
      out["deriveKey " + d[0]] = { left: leftovers(Buffer.from(await subtle.exportKey("raw", dk))), recorded: recorded.length };
    }
    return out;
  })();
}

function testSecretCopiesCleared() {
  var script = "(" + secretCopyProbe.toString() + ")().then(function (o) { process.stdout.write(JSON.stringify(o)); }," +
    " function (e) { process.stdout.write(JSON.stringify({ error: String(e && e.stack || e) })); });";
  var r = require("node:child_process").spawnSync(process.execPath, ["-e", script, require("node:path").join(__dirname, "..", "..", "index.js")],
    { encoding: "utf8" });
  var out;
  try { out = JSON.parse(r.stdout); } catch (_e) { out = { error: r.stdout + r.stderr }; }
  check("the secret-copy probe ran (" + (out.error || "ok") + ")", out.error === undefined);
  var names = Object.keys(out);
  check("the secret-copy probe covered every verb (" + names.length + ")", names.length === 13);
  for (var name of names) {
    var o = out[name];
    var ok = o.left === 0 && o.recorded > 0;
    if (name.indexOf("decrypt") === 0) ok = ok && o.same === true;
    if (name.indexOf("unwrapKey") === 0) ok = ok && o.verdict === "webcrypto/data";
    check(name + " leaves no copy of the secret it handled outside the value it returns (" + JSON.stringify(o) + ")", ok);
  }
}

/* DER key material over the decoder's 16 MiB cap is refused before it is copied. MEASURED by
   `process.memoryUsage().arrayBuffers`. */
async function testDerKeyCapBeforeCopy() {
  var oversize = 64 * 1024 * 1024;
  var big = Buffer.alloc(oversize, 0x30);
  async function grew(run) {
    if (global.gc) global.gc();
    var before = process.memoryUsage().arrayBuffers;
    var c = await code(run);
    return { code: c, mib: (process.memoryUsage().arrayBuffers - before) / (1024 * 1024) };
  }
  var cases = [
    ["importKey spki Ed25519", function () { return subtle.importKey("spki", big, { name: "Ed25519" }, true, ["verify"]); }],
    ["importKey pkcs8 Ed25519", function () { return subtle.importKey("pkcs8", big, { name: "Ed25519" }, true, ["sign"]); }],
    ["importKey spki RSA-PSS", function () { return subtle.importKey("spki", big, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]); }],
    ["importKey pkcs8 ML-DSA-65", function () { return subtle.importKey("pkcs8", big, { name: "ML-DSA-65" }, true, ["sign"]); }],
  ];
  // unwrapKey refuses a wrapped key whose plaintext cannot fit the format's cap before it decrypts.
  var kek = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "unwrapKey"]);
  var kw = await subtle.generateKey({ name: "AES-KW", length: 256 }, false, ["unwrapKey"]);
  var iv = Buffer.alloc(12, 1);
  var wrappedBig = Buffer.from(await subtle.encrypt({ name: "AES-GCM", iv: iv }, kek, big));
  var kwBig = Buffer.alloc(oversize + 8, 0xa6);
  cases.push(
    ["unwrapKey pkcs8 under AES-GCM", function () { return subtle.unwrapKey("pkcs8", wrappedBig, kek, { name: "AES-GCM", iv: iv }, { name: "Ed25519" }, true, ["sign"]); }],
    ["unwrapKey spki under AES-GCM", function () { return subtle.unwrapKey("spki", wrappedBig, kek, { name: "AES-GCM", iv: iv }, { name: "Ed25519" }, true, ["verify"]); }],
    ["unwrapKey jwk under AES-GCM", function () { return subtle.unwrapKey("jwk", wrappedBig, kek, { name: "AES-GCM", iv: iv }, { name: "Ed25519" }, true, ["sign"]); }],
    ["unwrapKey pkcs8 under AES-KW", function () { return subtle.unwrapKey("pkcs8", kwBig, kw, { name: "AES-KW" }, { name: "Ed25519" }, true, ["sign"]); }]
  );
  for (var i = 0; i < cases.length; i++) {
    var r = await grew(cases[i][1]);
    check(cases[i][0] + " refuses a 64 MiB value with webcrypto/data and allocates under 1 MiB (" + r.code + ", " +
      r.mib.toFixed(1) + " MiB)", r.code === "webcrypto/data" && r.mib < 1);
  }
}

async function testKeyKindComesFromKeyMaterial() {
  // A key's kind decides which operations it may perform, so it is taken from the KeyObject the key
  // holds and never from a `type` property its holder can answer. Each vector hands over a genuine
  // key whose own `type` getter names a different kind; the operation runs as the real kind would.
  function posing(key, kind, counter) {
    Object.defineProperty(key, "type", { get: function () { if (counter) counter.n++; return kind; }, configurable: true });
    return key;
  }
  // encapsulateBits needs the encapsulation (public) key. A decapsulation key that answers "public"
  // and carries the usage is refused as the private key it is.
  // A key's usages are frozen, so each vector builds a key holding the real KeyObject with both usages.
  function bothUsages(key) {
    return new pki.webcrypto.CryptoKey(key.type, true, key.algorithm, ["encapsulateBits", "decapsulateBits"], key._handle);
  }
  var kem = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var encReads = { n: 0 };
  var privAsPub = posing(bothUsages(kem.privateKey), "public", encReads);
  var encCode = await code(function () { return subtle.encapsulateBits({ name: "ML-KEM-768" }, privAsPub); });
  check("encapsulateBits refuses a private key whose own type getter answers 'public' (" + encCode + ")",
    encCode === "webcrypto/invalid-access");
  check("and the key's own type getter is not consulted (" + encReads.n + " read(s))", encReads.n === 0);
  // decapsulateBits needs the private key. A public key answering "private" is refused as public
  // before decapsulation is attempted.
  var kem2 = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var pubAsPriv = posing(bothUsages(kem2.publicKey), "private");
  check("decapsulateBits refuses a public key whose own type getter answers 'private'",
    (await code(function () { return subtle.decapsulateBits({ name: "ML-KEM-768" }, pubAsPriv, Buffer.alloc(1088)); })) === "webcrypto/invalid-access");
  // The CryptoKey's `type` is a writable data property, so an assignment is the same lie.
  var kem3 = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var kem3Priv = bothUsages(kem3.privateKey);
  kem3Priv.type = "public";
  check("encapsulateBits refuses a private key whose type was assigned 'public'",
    (await code(function () { return subtle.encapsulateBits({ name: "ML-KEM-768" }, kem3Priv); })) === "webcrypto/invalid-access");

  // exportKey: a private Ed25519 key answering "public" has no raw form, and one answering "secret"
  // is not exported as a secret key's bytes. Both are refused with the typed private-key verdict.
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("exportKey raw refuses a private key whose own type getter answers 'public'",
    (await code(function () { return subtle.exportKey("raw", posing(ed.privateKey, "public")); })) === "webcrypto/not-supported");
  var ed2 = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("exportKey raw refuses a private key whose own type getter answers 'secret'",
    (await code(function () { return subtle.exportKey("raw", posing(ed2.privateKey, "secret")); })) === "webcrypto/not-supported");
  var ed3 = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("exportKey raw-private refuses a public key whose own type getter answers 'private'",
    (await code(function () { return subtle.exportKey("raw-private", posing(ed3.publicKey, "private")); })) === "webcrypto/invalid-access");
  // And a key whose getter lies in the other direction still exports as what it is.
  var ed4 = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var spkiTruth = Buffer.from(await subtle.exportKey("spki", ed4.publicKey));
  var rawOfPosing = Buffer.from(await subtle.exportKey("raw", posing(ed4.publicKey, "private")));
  check("exportKey raw of a public key answering 'private' is its 32-octet point",
    rawOfPosing.length === 32 && spkiTruth.subarray(spkiTruth.length - 32).equals(rawOfPosing));

  // wrapKey clones the wrapping key with the usage it needs; the clone carries the real kind.
  var wrapper = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["wrapKey", "unwrapKey"]);
  var aes = await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]);
  var wrapped = await subtle.wrapKey("raw", aes, posing(wrapper.publicKey, "secret"), { name: "RSA-OAEP" });
  var unwrapped = await subtle.unwrapKey("raw", wrapped, wrapper.privateKey, { name: "RSA-OAEP" }, { name: "AES-GCM" }, true, ["encrypt"]);
  check("wrapKey with a public wrapping key answering 'secret' wraps under that public key",
    Buffer.from(await subtle.exportKey("raw", unwrapped)).equals(Buffer.from(await subtle.exportKey("raw", aes))));
}

// ML-DSA (FIPS 204) context: sign and verify honor an optional context octet string
// symmetrically (the composite-signature construction passes the composite domain as the
// ML-DSA context). A signature made with a context verifies ONLY under the same context.
async function testMldsaContext() {
  var kp = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var msg = new Uint8Array([1, 2, 3, 4]);
  var ctx = new Uint8Array([9, 8, 7]);
  var sig = await subtle.sign({ name: "ML-DSA-65", context: ctx }, kp.privateKey, msg);
  check("ML-DSA sign+verify round-trips under the same context",
    (await subtle.verify({ name: "ML-DSA-65", context: ctx }, kp.publicKey, sig, msg)) === true);
  check("ML-DSA a context signature does NOT verify without the context",
    (await subtle.verify({ name: "ML-DSA-65" }, kp.publicKey, sig, msg)) === false);
  check("ML-DSA a context signature does NOT verify under a different context",
    (await subtle.verify({ name: "ML-DSA-65", context: new Uint8Array([1]) }, kp.publicKey, sig, msg)) === false);
  var sig0 = await subtle.sign({ name: "ML-DSA-65" }, kp.privateKey, msg);
  check("ML-DSA a no-context signature round-trips without a context",
    (await subtle.verify({ name: "ML-DSA-65" }, kp.publicKey, sig0, msg)) === true);
  // FIPS 204 bounds the context to 0..255 bytes: a longer one is an OperationError at the API
  // boundary, not a raw node ERR_OUT_OF_RANGE.
  check("ML-DSA sign rejects a 256-byte context (webcrypto/operation)",
    (await code(function () { return subtle.sign({ name: "ML-DSA-65", context: new Uint8Array(256) }, kp.privateKey, msg); })) === "webcrypto/operation");
  check("ML-DSA verify rejects a 256-byte context (webcrypto/operation)",
    (await code(function () { return subtle.verify({ name: "ML-DSA-65", context: new Uint8Array(256) }, kp.publicKey, sig, msg); })) === "webcrypto/operation");
  check("ML-DSA accepts a 255-byte context (the boundary)",
    (await code(function () { return subtle.sign({ name: "ML-DSA-65", context: new Uint8Array(255) }, kp.privateKey, msg); })) === "NO-THROW");
}

// An algorithm whose prototype chain never ends is refused. The trap gives up after 1000 steps, so an
// unbounded walk fails these checks instead of hanging the run.
async function testEndlessPrototypeChain() {
  function endless(kind, base) {
    var steps = 0;
    function make(b) {
      var p = new Proxy(b, { getPrototypeOf: function () {
        if (++steps > 1000) throw new Error("the prototype walk did not stop");
        return kind === "cycle" ? p : make({});
      } });
      return p;
    }
    return make(base);
  }
  var data = Buffer.alloc(32);
  for (var kind of ["cycle", "fresh"]) {
    var k = kind;
    check("digest refuses an algorithm with an endless prototype chain, " + k,
      (await code(async function () { return subtle.digest(endless(k, {}), data); })) === "webcrypto/syntax");
    check("generateKey refuses an endless chain where a member is absent, " + k,
      (await code(async function () { return subtle.generateKey(endless(k, { name: "AES-GCM" }), true, ["encrypt"]); })) === "webcrypto/syntax");
    check("a nested hash with an endless chain is refused, " + k,
      (await code(async function () { return subtle.generateKey({ name: "HMAC", hash: endless(k, {}) }, true, ["sign"]); })) === "webcrypto/syntax");
    check("pki.key.generate refuses an endless chain, " + k,
      (await code(async function () { return pki.key.generate(endless(k, {})); })) === "key/bad-input");
    check("pki.key.import refuses an endless chain, " + k,
      (await code(async function () { return pki.key.import(data, { format: "raw-public", algorithm: endless(k, { name: "ECDSA" }) }); })) === "key/bad-input");
  }
  var inherited = { name: "AES-GCM", length: 256 };
  for (var d = 0; d < 20; d++) inherited = Object.create(inherited);
  check("an algorithm inherited through 20 prototypes is still read",
    (await subtle.generateKey(inherited, true, ["encrypt"])).algorithm.length === 256);
}

// ML-KEM (RFC 9935 / FIPS 203) SPKI + PKCS#8 import: the three parameter sets accept in
// every RFC 9935 sec. 6 CHOICE arm (seed / expandedKey / both -- the published App C.1
// material), the forbidden legacy layouts and the App C.4 inconsistent keys reject as a
// TYPED webcrypto/* verdict (never a raw engine error), and the one shape the engine
// accepts but RFC 9935 forbids -- a bare seed with no CHOICE tag -- is pre-rejected.
async function testMlKemImport() {
  var fs = require("fs");
  var path = require("path");
  var FIX = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "mlkem", "rfc9935-appc.json"), "utf8")).vectors;
  function fx(n) { return Buffer.from(FIX[n].derHex, "hex"); }
  var b = pki.asn1.build;
  function O(n) { return pki.oid.byName(n); }
  var seed64 = Buffer.alloc(64); for (var i = 0; i < 64; i++) seed64[i] = i;
  function kemPkcs8(set, inner) {
    return b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-kem-" + set))]), b.octetString(inner)]);
  }
  function seedArm(bytes) { return Buffer.concat([Buffer.from([0x80, bytes.length]), bytes]); }
  var DK_LEN = { 512: 1632, 768: 2400, 1024: 3168 };

  // accept: all three sets x all three published C.1 arms + the published C.2 SPKIs.
  for (var set of [512, 768, 1024]) {
    for (var arm of ["seed", "expanded", "both"]) {
      check("ML-KEM-" + set + " pkcs8 " + arm + " arm (RFC 9935 C.1) imports",
        (await code((function (s, a) { return function () { return subtle.importKey("pkcs8", fx("mlkem" + s + "-" + a), { name: "ML-KEM-" + s }, true, ["decapsulateBits"]); }; })(set, arm))) === "NO-THROW");
    }
    check("ML-KEM-" + set + " published SPKI (RFC 9935 C.2) imports",
      (await code((function (s) { return function () { return subtle.importKey("spki", fx("pub-" + s), { name: "ML-KEM-" + s }, true, []); }; })(set))) === "NO-THROW");
  }

  // Whatever RFC 9935 sec. 6 CHOICE arm the engine exports (the emitted arm is engine-version
  // dependent -- seed-only [0], expandedKey, or both -- so this asserts BEHAVIOR, not the exact
  // shape): the inner is a valid CHOICE arm and the emitted pkcs8 re-imports.
  var kemKp = nodeCrypto.generateKeyPairSync("ml-kem-768");
  var outP8 = kemKp.privateKey.export({ format: "der", type: "pkcs8" });
  var innerBytes = pki.asn1.read.octetString(pki.asn1.decode(outP8).children[2]);
  check("ML-KEM pkcs8 export emits a valid RFC 9935 sec. 6 CHOICE arm (seed [0] / expandedKey / both)",
    [0x80, 0x04, 0x30].indexOf(innerBytes[0]) !== -1);
  check("ML-KEM pkcs8 export re-imports (engine round-trip)",
    (await code(function () { return subtle.importKey("pkcs8", outP8, { name: "ML-KEM-768" }, true, ["decapsulateBits"]); })) === "NO-THROW");
  var goodSpki = kemKp.publicKey.export({ format: "der", type: "spki" });
  check("ML-KEM spki import + export round-trips byte-identically", (await (async function () {
    var k = await subtle.importKey("spki", goodSpki, { name: "ML-KEM-768" }, true, []);
    return Buffer.from(await subtle.exportKey("spki", k)).equals(goodSpki);
  })()));

  // RFC 9935 sec. 8 / FIPS 203 sec. 7.3: the four published App C.4 inconsistent
  // ML-KEM-512 keys reject as a TYPED verdict -- the engine detects the inconsistency;
  // the toolkit surfaces it as webcrypto/data, never a raw engine error.
  for (var bad of ["bad512-both-mismatch", "bad512-mutated-s0", "bad512-mutated-hek", "bad512-z-mismatch"]) {
    check("ML-KEM inconsistent key " + bad + " (RFC 9935 C.4) -> typed webcrypto/data",
      (await code((function (n) { return function () { return subtle.importKey("pkcs8", fx(n), { name: "ML-KEM-512" }, true, []); }; })(bad))) === "webcrypto/data");
  }

  // RFC 9935 sec. 6: the privateKey OCTET STRING carries the DER CHOICE -- NEVER a bare
  // seed. The engine ACCEPTS this legacy layout, so the toolkit pre-rejects it.
  check("ML-KEM bare-seed inner (no CHOICE tag) -> webcrypto/data",
    (await code(function () { return subtle.importKey("pkcs8", kemPkcs8(768, seed64), { name: "ML-KEM-768" }, true, []); })) === "webcrypto/data");

  // Engine-rejected malformations surface TYPED (the import-boundary raw-error-leak
  // class): every reject through importKey is a webcrypto/* PkiError.
  var mal = [
    ["constructed [0] seed (explicit-tagging mistake)", kemPkcs8(768, Buffer.concat([Buffer.from([0xa0, 0x42, 0x04, 0x40]), seed64]))],
    ["63-byte seed", kemPkcs8(768, seedArm(seed64.subarray(0, 63)))],
    ["65-byte seed", kemPkcs8(768, seedArm(Buffer.concat([seed64, Buffer.from([0xff])])))],
    ["universal OCTET STRING(64) inner (not guessed as a seed)", kemPkcs8(768, b.octetString(seed64))],
    ["bare raw dk inner", kemPkcs8(768, Buffer.alloc(DK_LEN[768], 7))],
    ["expandedKey off-by-one", kemPkcs8(768, b.octetString(Buffer.alloc(DK_LEN[768] + 1, 7)))],
    ["oqskeypair dk||ek concatenation", kemPkcs8(768, Buffer.alloc(DK_LEN[768] + 1184, 7))],
    ["both-arm with a wrong-size expandedKey", kemPkcs8(768, b.sequence([b.octetString(seed64), b.octetString(Buffer.alloc(DK_LEN[768] + 5, 7))]))],
    ["both-arm with a wrong-size seed", kemPkcs8(768, b.sequence([b.octetString(seed64.subarray(0, 63)), b.octetString(Buffer.alloc(DK_LEN[768], 7))]))],
    ["both-arm with only one element", kemPkcs8(768, b.sequence([b.octetString(seed64)]))],
  ];
  for (var m of mal) {
    check("ML-KEM " + m[0] + " -> typed webcrypto/data",
      (await code((function (d) { return function () { return subtle.importKey("pkcs8", d, { name: "ML-KEM-768" }, true, []); }; })(m[1]))) === "webcrypto/data");
  }
  // The OID is the sole authority for the parameter set: a 768-set expandedKey under the
  // id-ml-kem-512 OID rejects (RFC 9935 sec. 6 -- never a length heuristic).
  var inner768 = pki.asn1.read.octetString(pki.asn1.decode(fx("mlkem768-expanded")).children[2]);
  check("ML-KEM cross-set expandedKey (768-set inner under the 512 OID) -> typed webcrypto/data",
    (await code(function () { return subtle.importKey("pkcs8", kemPkcs8(512, inner768), { name: "ML-KEM-512" }, true, []); })) === "webcrypto/data");

  // A malformed ML-KEM PKCS#8 ENVELOPE (missing the privateKey OCTET STRING) fails the
  // pre-validation decode before the engine, typed.
  var noOctet = b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-kem-768"))])]);
  check("ML-KEM pkcs8 missing the privateKey OCTET STRING -> typed webcrypto/data",
    (await code(function () { return subtle.importKey("pkcs8", noOctet, { name: "ML-KEM-768" }, true, []); })) === "webcrypto/data");
  // A PKCS#8 whose privateKeyAlgorithm OID is NOT an ML-KEM OID, imported under an ML-KEM name:
  // the OID (the authority) does not match, so pre-validation rejects it.
  var wrongOidP8 = b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-dsa-65"))]), b.octetString(Buffer.concat([Buffer.from([0x80, 0x40]), seed64]))]);
  check("ML-KEM name over a non-ML-KEM (id-ml-dsa-65) pkcs8 OID -> typed webcrypto/data",
    (await code(function () { return subtle.importKey("pkcs8", wrongOidP8, { name: "ML-KEM-768" }, true, []); })) === "webcrypto/data");
  // A truncated SPKI rejects typed through the same choke point (the generic
  // import-boundary class, not ML-KEM-specific).
  check("truncated SPKI -> typed webcrypto/data (not a raw engine error)",
    (await code(function () { return subtle.importKey("spki", goodSpki.subarray(0, goodSpki.length - 10), { name: "ML-KEM-768" }, true, []); })) === "webcrypto/data");
  // The jwk arm wraps the same way: a structurally-plausible EC JWK whose coordinates are
  // garbage rejects typed.
  check("malformed EC JWK -> typed webcrypto/data (not a raw engine error)",
    (await code(function () { return subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: "AQ", y: "AQ" }, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]); })) === "webcrypto/data");

  // A non-object jwk keyData -- null / undefined / array / primitive (incl. the JSON token
  // `null` an unwrapKey over non-authenticating ciphertext can yield) -- fails closed as a typed
  // DataError, never a raw property-access TypeError.
  for (var badJwk of [null, undefined, [], 42, "x", true]) {
    check("jwk keyData " + JSON.stringify(badJwk) + " -> typed webcrypto/data (no raw TypeError)",
      (await code((function (j) { return function () { return subtle.importKey("jwk", j, { name: "ML-KEM-768" }, true, []); }; })(badJwk))) === "webcrypto/data");
  }

  // spki / pkcs8 import under a SECRET-KEY / KDF name is unsupported (W3C NotSupportedError):
  // it must neither mint a mislabeled CryptoKey nor dodge the ML-KEM pkcs8 pre-validation.
  var rsaP8 = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "der", type: "pkcs8" });
  var rsaSpki = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" });
  // HMAC carries the hash its import dictionary requires, so the refusal is the format's.
  function symAlg(n) { return n === "HMAC" ? { name: n, hash: "SHA-256" } : { name: n }; }
  for (var symName of ["AES-GCM", "HMAC", "HKDF", "PBKDF2"]) {
    check("pkcs8 import under " + symName + " -> webcrypto/not-supported",
      (await code((function (n) { return function () { return subtle.importKey("pkcs8", rsaP8, symAlg(n), true, []); }; })(symName))) === "webcrypto/not-supported");
    check("spki import under " + symName + " -> webcrypto/not-supported",
      (await code((function (n) { return function () { return subtle.importKey("spki", rsaSpki, symAlg(n), true, []); }; })(symName))) === "webcrypto/not-supported");
  }
  // the name-dodge: an ML-KEM bare-seed pkcs8 (RFC 9935 sec. 6-forbidden) cannot be smuggled
  // in under a symmetric name to bypass _preValidatePkcs8.
  var bareSeedP8 = b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-kem-768"))]), b.octetString(seed64)]);
  check("ML-KEM bare-seed pkcs8 under AES-GCM (guard dodge) -> webcrypto/not-supported",
    (await code(function () { return subtle.importKey("pkcs8", bareSeedP8, { name: "AES-GCM" }, true, []); })) === "webcrypto/not-supported");

  // The permission checks decide with intrinsics captured at load, so a caller who receives control
  // afterwards cannot change what they conclude. Replaced live, `Array.prototype.indexOf` reports
  // every usage present and the engine's own refusal is never raised: a key minted to verify reaches
  // the signing call, which then fails only in the platform's crypto with an untyped fault.
  var verifyOnly = await subtle.importKey("jwk", await subtle.exportKey("jwk", (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).publicKey),
    { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  async function signCode() { return code(function () { return subtle.sign({ name: "ECDSA", hash: "SHA-256" }, verifyOnly, Buffer.from("x")); }); }
  var plainVerdict = await signCode();
  check("a verify-only key is refused for signing", plainVerdict === "webcrypto/invalid-access");
  var realIndexOf = Array.prototype.indexOf;
  Array.prototype.indexOf = function () { return 0; };
  var swappedVerdict;
  try { swappedVerdict = await signCode(); } finally { Array.prototype.indexOf = realIndexOf; }
  check("...and still refused with Array.prototype.indexOf replaced after load", swappedVerdict === plainVerdict);

  // The same question one level up: the usage list a key carries is a copy this engine took, so a
  // replaced `slice` cannot leave the caller holding the list the key is later checked against.
  var realSlice = Array.prototype.slice;
  var leaked = null;
  Array.prototype.slice = function () { leaked = this; return this; };
  var minted;
  try { minted = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]); }
  finally { Array.prototype.slice = realSlice; }
  check("a key's usage list is not the caller's array", leaked === null || minted.privateKey.usages !== leaked);

  // The case fold is what picks the hash registry row. Dispatched live, a replaced `toUpperCase`
  // answering "SHA-1" gave a caller who asked for SHA-256 a 20-byte digest, with nothing between
  // the request and the hash saying the algorithm had changed.
  var realUpper = String.prototype.toUpperCase;
  String.prototype.toUpperCase = function () { return "SHA-1"; };
  var digestLen;
  try { digestLen = Buffer.from(await subtle.digest("SHA-256", Buffer.from("abc"))).length; }
  finally { String.prototype.toUpperCase = realUpper; }
  check("SHA-256 stays SHA-256 with String.prototype.toUpperCase replaced", digestLen === 32);

  // The kinds getRandomValues refuses are settled from the value's internal slot, so replacing the
  // global constructor cannot make a real Float32Array pass a check written to reject it.
  var realF32 = global.Float32Array;
  var f32 = new realF32(4);
  global.Float32Array = function Fake() {};
  var f32Verdict;
  try { pki.webcrypto.getRandomValues(f32); f32Verdict = "ACCEPTED"; }
  catch (e) { f32Verdict = e.code || e.constructor.name; }
  finally { global.Float32Array = realF32; }
  check("a Float32Array is refused with the global constructor replaced", f32Verdict === "webcrypto/data");

  // A non-list `keyUsages` is named at the door rather than becoming an empty permission set. The
  // asymmetric branch partitions the usages before either half is constructed, and `filter` treats a
  // non-list as array-like and yields `[]`, so both halves arrived valid and the call minted an
  // unusable PAIR. The symmetric branches hand the value straight to the constructor, whose own door
  // catches those -- so the two paths are checked separately here.
  for (var bu = 0; bu < 3; bu++) {
    var badUsages = [42, "sign", {}][bu];
    check("generateKey (asymmetric) with a non-array keyUsages " + JSON.stringify(badUsages) + " -> webcrypto/syntax",
      (await code((function (u) { return function () { return subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, u); }; })(badUsages))) === "webcrypto/syntax");
    check("generateKey (symmetric) with the same -> webcrypto/syntax",
      (await code((function (u) { return function () { return subtle.generateKey({ name: "AES-GCM", length: 256 }, true, u); }; })(badUsages))) === "webcrypto/syntax");
  }
  check("a real usages array still generates a pair",
    (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).privateKey.usages.length === 1);

  // decryptStream slices its ciphertext lazily as the caller iterates, so it must snapshot that input at
  // the call: a caller reusing the buffer afterward must not change the recovered plaintext or its padding
  // verdict (the guard-bytes detached-BufferSource class, applied across the lazy boundary).
  var dsKey = Buffer.alloc(32, 7), dsIv = Buffer.alloc(16, 3);
  var dsMsg = Buffer.from("decryptStream snapshots its ciphertext argument across the lazy boundary; a buffer reuse cannot steer it");
  var dsCipher = nodeCrypto.createCipheriv("aes-256-cbc", dsKey, dsIv);
  var dsCt = Buffer.concat([dsCipher.update(dsMsg), dsCipher.final()]);
  var dsIter = subtle.decryptStream({ algNode: "aes-256-cbc", key: dsKey, iv: dsIv }, dsCt);
  dsCt.fill(0);   // the caller reuses/clears the pooled buffer after the call returns, before iterating
  var dsParts = [];
  for await (var dsChunk of dsIter) dsParts.push(Buffer.from(dsChunk));
  check("decryptStream snapshots its ciphertext: mutating the caller's buffer after the call cannot change the recovered plaintext",
    Buffer.compare(Buffer.concat(dsParts), dsMsg) === 0);
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
