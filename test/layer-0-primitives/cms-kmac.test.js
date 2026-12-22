// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// Layer 0 -- KMAC128 / KMAC256 (NIST SP 800-185 sec. 4) in CMS AuthenticatedData (RFC 8702 sec. 3.4),
// the SHAKE128 / SHAKE256 AuthenticatedData digest (RFC 8702 sec. 3.1), and the KMAC128 / KMAC256
// algorithms of pki.webcrypto.subtle.
//
// RFC 8702 has three verified errata (2025-04-03). Errata 6188 replaces "the variable N is
// 0xD2B282C2" with "N is "KMAC" as defined in NIST SP800-185": D2B282C2 is the LSB-first bit
// string of the ASCII bytes 4B 4D 41 43, and an implementation that feeds those four bytes as N
// disagrees with the six NIST samples below. Errata 7276 and 7288 correct the identifier spelling
// and the SHAKE name in the absent-parameters sentence.
//
// The forgery this file exists to close: kMACOutputLength sits in macAlgorithm, outside the MAC
// input (RFC 5652 sec. 9.2), so the sender chooses it. A KMAC at L = 0 is the empty string under
// every key, so without a floor a message declaring L = 0 with an empty mac authenticates under a key
// its author never held.

var crypto = require("node:crypto");
var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var guardCrypto = require("../../lib/guard-all").crypto;
var b = pki.asn1.build;
var subtle = pki.webcrypto.subtle;
function O(n) { return pki.oid.byName(n); }
function H(s) { return Buffer.from(s, "hex"); }
async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || (e && e.constructor && e.constructor.name) || String(e); } }
function syncCodeOf(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || (e && e.constructor && e.constructor.name) || String(e); } }

// ---- NIST SP 800-185 KMAC samples (KMAC_samples.pdf) -------------------------------------------
var K_SAMPLE = H("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
var X_SHORT = H("00010203");
var X_LONG = Buffer.alloc(200); for (var xi = 0; xi < 200; xi++) X_LONG[xi] = xi;
var S_TAGGED = Buffer.from("My Tagged Application", "ascii");
var KAT = [
  { n: 1, alg: "KMAC128", x: X_SHORT, s: null, bits: 256, out: "E5780B0D3EA6F7D3A429C5706AA43A00FADBD7D49628839E3187243F456EE14E" },
  { n: 2, alg: "KMAC128", x: X_SHORT, s: S_TAGGED, bits: 256, out: "3B1FBA963CD8B0B59E8C1A6D71888B7143651AF8BA0A7070C0979E2811324AA5" },
  { n: 3, alg: "KMAC128", x: X_LONG, s: S_TAGGED, bits: 256, out: "1F5B4E6CCA02209E0DCB5CA635B89A15E271ECC760071DFD805FAA38F9729230" },
  { n: 4, alg: "KMAC256", x: X_SHORT, s: S_TAGGED, bits: 512, out: "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD" },
  { n: 5, alg: "KMAC256", x: X_LONG, s: null, bits: 512, out: "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69" },
  { n: 6, alg: "KMAC256", x: X_LONG, s: S_TAGGED, bits: 512, out: "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965" },
];

// The independent oracle: node's own createMac, called directly by the test.
function oracleKmac(nodeName, key, bytes, outBytes, custom) {
  var o = { outputLength: outBytes };
  if (custom && custom.length) o.customization = custom;
  return crypto.createMac(nodeName, key, o).update(bytes).final();
}

// ---- Minting AuthenticatedData independently of pki.cms.authenticate ----------------------------
var KEK = Buffer.alloc(32, 9);
var KEK_ID = Buffer.from("kmac-kek");
var AES_KW_IV = H("A6A6A6A6A6A6A6A6");
function kekriSet(macKey, kek) {
  var c = crypto.createCipheriv("id-aes256-wrap", kek || KEK, AES_KW_IV);
  var wrapped = Buffer.concat([c.update(macKey), c.final()]);
  var ri = b.contextConstructed(2, Buffer.concat([b.integer(4n), b.sequence([b.octetString(KEK_ID)]),
    b.sequence([b.oid(O("aes256-wrap"))]), b.octetString(wrapped)]));
  return b.setOf([ri]);
}
function kmacAlgId(name, params) { return params ? b.sequence([b.oid(O(name)), params]) : b.sequence([b.oid(O(name))]); }
function xofLen(name) { return name === "shake128" ? 32 : 64; }
function digestOf(name, content) {
  return name.indexOf("shake") === 0
    ? crypto.createHash(name, { outputLength: xofLen(name) }).update(content).digest()
    : crypto.createHash(name).update(content).digest();
}
// o: { alg, params, outBytes, custom, digest, digestParams, md, content, contentType, macKey,
//      mac, withAttrs, extraAttrs, kek }
function mint(o) {
  var content = o.content || Buffer.from("kmac authenticated content");
  var contentType = o.contentType || "data";
  var macKey = o.macKey || Buffer.alloc(32, 0x42);
  var algId = o.algId || kmacAlgId(o.alg || "kmacWithSHAKE128", o.params);
  var nodeName = (o.alg || "kmacWithSHAKE128") === "kmacWithSHAKE128" ? "kmac128" : "kmac256";
  var withAttrs = o.withAttrs !== false;
  var kids = [b.integer(0n), kekriSet(macKey, o.kek), algId];
  var preimage, authAttrs = null;
  if (withAttrs) {
    var dName = o.digest || "sha256";
    var md = o.md || digestOf(dName, content);
    var attrs = [b.sequence([b.oid(O("contentType")), b.setOf([b.oid(O(contentType))])]),
      b.sequence([b.oid(O("messageDigest")), b.setOf([b.octetString(md)])])].concat(o.extraAttrs || []);
    var setOf = b.setOf(attrs);
    preimage = setOf;
    var hdr = setOf[1] < 0x80 ? 2 : 2 + (setOf[1] & 0x7f);
    authAttrs = b.contextConstructed(2, setOf.subarray(hdr));
    kids.push(b.contextConstructed(1, Buffer.concat([b.oid(O(dName))].concat(o.digestParams ? [o.digestParams] : []))));
  } else {
    preimage = content;
  }
  var mac = o.mac !== undefined ? o.mac : oracleKmac(nodeName, macKey, preimage, o.outBytes || (nodeName === "kmac128" ? 32 : 64), o.custom);
  kids.push(b.sequence([b.oid(O(contentType)), b.explicit(0, b.octetString(content))]));
  if (authAttrs) kids.push(authAttrs);
  kids.push(b.octetString(mac));
  return b.sequence([b.oid(O("authData")), b.explicit(0, b.sequence(kids))]);
}
var KM = { kek: KEK, kekId: KEK_ID };
function kmacParams(L, S) {
  var k = [];
  if (L !== undefined) k.push(b.integer(BigInt(L)));
  if (S !== undefined) k.push(b.octetString(S));
  return b.sequence(k);
}
// The [2] authAttrs of a parsed AuthenticatedData re-tagged as the EXPLICIT SET OF (RFC 5652 sec. 9.2).
function preimageOf(parsed) {
  if (parsed.authAttrsBytes) { var r = Buffer.from(parsed.authAttrsBytes); r[0] = 0x31; return r; }
  return Buffer.from(parsed.encapContentInfo.eContent);
}
function unwrapKekri(parsed, kek) {
  var d = crypto.createDecipheriv("id-aes256-wrap", kek, AES_KW_IV);
  return Buffer.concat([d.update(parsed.recipientInfos[0].encryptedKey), d.final()]);
}
function macAlgIdBytes(der) {
  // ContentInfo -> [0] -> AuthenticatedData -> child 2 is macAlgorithm.
  return pki.asn1.decode(der).children[1].children[0].children[2].bytes;
}

// =================================================================================================
// Group A: the engine
// =================================================================================================

async function testKatThroughSubtle() {
  for (var i = 0; i < KAT.length; i++) {
    var v = KAT[i];
    var key = await subtle.importKey("raw-secret", K_SAMPLE, { name: v.alg }, false, ["sign", "verify"]);
    var params = { name: v.alg, outputLength: v.bits };
    if (v.s) params.customization = v.s;
    var tag = Buffer.from(await subtle.sign(params, key, v.x));
    check("A" + v.n + ". SP 800-185 sample #" + v.n + " (" + v.alg + ") matches the published output byte for byte",
      tag.equals(H(v.out)));
    check("A" + v.n + "v. and verify accepts it", (await subtle.verify(params, key, tag, v.x)) === true);
    var flipped = Buffer.from(tag); flipped[flipped.length - 1] ^= 0x01;
    check("A" + v.n + "f. and refuses it with one bit flipped", (await subtle.verify(params, key, flipped, v.x)) === false);
  }
}

async function testNoTruncation() {
  var key = await subtle.importKey("raw-secret", K_SAMPLE, { name: "KMAC256" }, false, ["sign", "verify"]);
  var long = Buffer.from(await subtle.sign({ name: "KMAC256", outputLength: 512 }, key, X_SHORT));
  var short = Buffer.from(await subtle.sign({ name: "KMAC256", outputLength: 256 }, key, X_SHORT));
  check("A7. the L = 256 output is not a prefix of the L = 512 output (SP 800-185 sec. 4.1)",
    !short.equals(long.subarray(0, 32)));
  check("A7b. so verify at L = 256 refuses the first 32 bytes of the L = 512 output",
    (await subtle.verify({ name: "KMAC256", outputLength: 256 }, key, long.subarray(0, 32), X_SHORT)) === false);
}

async function testOutputLengthFloor() {
  // The forgery, shown on node directly: at L = 0 every key gives the same (empty) tag.
  var k1 = crypto.randomBytes(32), k2 = crypto.randomBytes(32);
  var e1 = crypto.createMac("kmac128", k1, { outputLength: 0 }).update(X_SHORT).final();
  var e2 = crypto.createMac("kmac128", k2, { outputLength: 0 }).update(X_SHORT).final();
  check("A8. (premise) two unrelated keys give the same zero-length KMAC", e1.length === 0 && e1.equals(e2));
  var key = await subtle.importKey("raw-secret", k1, { name: "KMAC128" }, false, ["sign", "verify"]);
  var bad = [0, 16, 24, 31];
  for (var i = 0; i < bad.length; i++) {
    check("A8." + bad[i] + "s. sign refuses outputLength " + bad[i] + " (SP 800-185 sec. 8.4.2: at least 32 bits)",
      (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: bad[i] }, key, X_SHORT); })) === "webcrypto/operation");
    check("A8." + bad[i] + "v. verify refuses outputLength " + bad[i] + " rather than answering true for an empty tag",
      (await codeOf(function () { return subtle.verify({ name: "KMAC128", outputLength: bad[i] }, key, Buffer.alloc(0), X_SHORT); })) === "webcrypto/operation");
  }
  check("A8m. an absent outputLength is refused (KmacParams requires it)",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128" }, key, X_SHORT); })) === "webcrypto/syntax");
  check("A8n. a non-integer outputLength is refused",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: 256.5 }, key, X_SHORT); })) === "webcrypto/syntax");
  check("A8x. an outputLength above the 2097151-octet KMAC limit is a typed refusal",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: 2097152 * 8 }, key, X_SHORT); })) === "webcrypto/operation");
  check("A8o. a 32-bit output is the smallest accepted",
    Buffer.from(await subtle.sign({ name: "KMAC128", outputLength: 32 }, key, X_SHORT)).length === 4);
}

async function testOpenSslLimitsAreTyped() {
  var key = await subtle.importKey("raw-secret", K_SAMPLE, { name: "KMAC128" }, false, ["sign", "verify"]);
  check("A9a. an outputLength that is not a multiple of 8 is refused",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: 260 }, key, X_SHORT); })) === "webcrypto/operation");
  check("A9b. a 513-byte customization is a typed refusal, not an OpenSSL Error",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: 256, customization: Buffer.alloc(513) }, key, X_SHORT); })) === "webcrypto/operation");
  check("A9c. a 512-byte customization is accepted",
    Buffer.from(await subtle.sign({ name: "KMAC128", outputLength: 256, customization: Buffer.alloc(512) }, key, X_SHORT)).length === 32);
  check("A9d. a customization that is not a BufferSource is refused",
    (await codeOf(function () { return subtle.sign({ name: "KMAC128", outputLength: 256, customization: "cms" }, key, X_SHORT); })) === "webcrypto/data");
  check("A9e. a 3-byte KMAC key is refused at import",
    (await codeOf(function () { return subtle.importKey("raw-secret", Buffer.alloc(3), { name: "KMAC128" }, false, ["sign"]); })) === "webcrypto/data");
  check("A9f. a 513-byte KMAC key is refused at import",
    (await codeOf(function () { return subtle.importKey("raw-secret", Buffer.alloc(513), { name: "KMAC256" }, false, ["sign"]); })) === "webcrypto/data");
  var k4 = await subtle.importKey("raw-secret", Buffer.alloc(4, 1), { name: "KMAC128" }, false, ["sign"]);
  var k512 = await subtle.importKey("raw-secret", Buffer.alloc(512, 1), { name: "KMAC256" }, false, ["sign"]);
  check("A9g. 4-byte and 512-byte keys are the bounds that import and sign",
    Buffer.from(await subtle.sign({ name: "KMAC128", outputLength: 256 }, k4, X_SHORT)).length === 32 &&
    Buffer.from(await subtle.sign({ name: "KMAC256", outputLength: 512 }, k512, X_SHORT)).length === 64);
  check("A9h. an import length that disagrees with the key is refused",
    (await codeOf(function () { return subtle.importKey("raw-secret", K_SAMPLE, { name: "KMAC128", length: 128 }, false, ["sign"]); })) === "webcrypto/data");
  check("A9i. KMAC has no spki form",
    (await codeOf(function () { return subtle.importKey("spki", K_SAMPLE, { name: "KMAC128" }, false, ["verify"]); })) === "webcrypto/not-supported");
}

async function testImportExportForms() {
  // Q3: `raw` is accepted as `raw-secret`, as for the toolkit's other secret-key algorithms.
  var kRaw = await subtle.importKey("raw", K_SAMPLE, { name: "KMAC128" }, true, ["sign", "verify"]);
  check("A10a. importKey raw reports the key length in bits", kRaw.algorithm.name === "KMAC128" && kRaw.algorithm.length === 256);
  check("A10b. and signs the sample", Buffer.from(await subtle.sign({ name: "KMAC128", outputLength: 256 }, kRaw, X_SHORT)).equals(H(KAT[0].out)));
  var jwk = await subtle.exportKey("jwk", kRaw);
  check("A10c. a KMAC128 key exports as an oct JWK with alg K128", jwk.kty === "oct" && jwk.alg === "K128");
  var kJwk = await subtle.importKey("jwk", jwk, { name: "KMAC128" }, true, ["sign"]);
  check("A10d. and imports back to the same key",
    Buffer.from(await subtle.exportKey("raw-secret", kJwk)).equals(K_SAMPLE));
  check("A10e. a JWK whose alg names the other variant is refused",
    (await codeOf(function () { return subtle.importKey("jwk", jwk, { name: "KMAC256" }, false, ["sign"]); })) === "webcrypto/data");
  var gen128 = await subtle.generateKey({ name: "KMAC128" }, true, ["sign", "verify"]);
  var gen256 = await subtle.generateKey({ name: "KMAC256" }, true, ["sign", "verify"]);
  check("A10f. generateKey defaults to a 128-bit KMAC128 key and a 256-bit KMAC256 key",
    gen128.algorithm.length === 128 && Buffer.from(await subtle.exportKey("raw", gen128)).length === 16 &&
    gen256.algorithm.length === 256 && Buffer.from(await subtle.exportKey("raw", gen256)).length === 32);
  var gen384 = await subtle.generateKey({ name: "KMAC256", length: 384 }, true, ["sign"]);
  check("A10g. generateKey takes a length in bits", Buffer.from(await subtle.exportKey("raw", gen384)).length === 48);
  check("A10h. generateKey refuses a length outside 32..4096 bits or not a multiple of 8",
    (await codeOf(function () { return subtle.generateKey({ name: "KMAC128", length: 24 }, true, ["sign"]); })) === "webcrypto/operation" &&
    (await codeOf(function () { return subtle.generateKey({ name: "KMAC128", length: 4104 }, true, ["sign"]); })) === "webcrypto/operation" &&
    (await codeOf(function () { return subtle.generateKey({ name: "KMAC128", length: 129 }, true, ["sign"]); })) === "webcrypto/operation");
  check("A10i. a KMAC128 key refuses a KMAC256 operation",
    (await codeOf(function () { return subtle.sign({ name: "KMAC256", outputLength: 512 }, gen128, X_SHORT); })) === "webcrypto/invalid-access");
  var hmacKey = await subtle.importKey("raw", K_SAMPLE, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("A10j. an HMAC JWK export carries its JWA alg, not a KMAC one", (await subtle.exportKey("jwk", hmacKey)).alg === "HS256");
  var bareKey = new pki.webcrypto.CryptoKey("secret", true, undefined, ["sign"], crypto.createSecretKey(K_SAMPLE));
  check("A10k. a key with no algorithm record exports a JWK with no alg", (await subtle.exportKey("jwk", bareKey)).alg === undefined);
  check("A10l. a JWK with no alg imports for either variant",
    (await subtle.importKey("jwk", { kty: "oct", k: K_SAMPLE.toString("base64url") }, { name: "KMAC256" }, false, ["sign"])).algorithm.length === 256);
  // A secret-key algorithm takes only an oct JWK, and an oct JWK names only a secret-key algorithm.
  var okpJwk = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  var ecJwk = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" });
  var secretAlgs = [{ name: "KMAC128" }, { name: "KMAC256" }, { name: "HMAC", hash: "SHA-256" }, { name: "AES-GCM" }, { name: "AES-KW" }];
  var secretUsage = { KMAC128: "sign", KMAC256: "sign", HMAC: "sign", "AES-GCM": "encrypt", "AES-KW": "wrapKey" };
  for (var si = 0; si < secretAlgs.length; si++) {
    var sa = secretAlgs[si];
    var cOkp = await codeOf(function () { return subtle.importKey("jwk", okpJwk, sa, true, [secretUsage[sa.name]]); });
    var cEc = await codeOf(function () { return subtle.importKey("jwk", ecJwk, sa, true, [secretUsage[sa.name]]); });
    check("A10n. an OKP public JWK and an EC private JWK imported as " + sa.name + " are refused (" + cOkp + ", " + cEc + ")",
      cOkp === "webcrypto/data" && cEc === "webcrypto/data");
  }
  check("A10o. an oct JWK imported as Ed25519 is refused",
    (await codeOf(function () { return subtle.importKey("jwk", { kty: "oct", k: K_SAMPLE.toString("base64url") }, { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/data");
  check("A10m. a generateKey length that is not a number is refused",
    (await codeOf(function () { return subtle.generateKey({ name: "KMAC128", length: "128" }, true, ["sign"]); })) === "webcrypto/operation");
}

async function testNoExperimentalWarning() {
  var seen = [];
  function onWarn(w) { seen.push(String(w && w.message)); }
  process.on("warning", onWarn);
  try {
    var key = await subtle.importKey("raw-secret", K_SAMPLE, { name: "KMAC256" }, false, ["sign", "verify"]);
    var tag = await subtle.sign({ name: "KMAC256", outputLength: 512 }, key, X_SHORT);
    await subtle.verify({ name: "KMAC256", outputLength: 512 }, key, tag, X_SHORT);
    await new Promise(function (r) { setImmediate(r); });
  } finally { process.removeListener("warning", onWarn); }
  check("A12. KMAC through pki.webcrypto prints no process warning (no Node WebCrypto KMAC)",
    seen.filter(function (m) { return m.indexOf("KMAC") !== -1 || m.indexOf("experimental") !== -1; }).length === 0);
}

function testGuardContract() {
  function E(code, msg) { var e = new Error(msg); e.code = code; return e; }
  var tag = guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, S_TAGGED, E, "x/kmac", "a test MAC");
  check("G1. guard.crypto.kmac computes sample #2", tag.equals(H(KAT[1].out)));
  check("G2. it takes a secret KeyObject as well as bytes",
    guardCrypto.kmac("KMAC128", crypto.createSecretKey(K_SAMPLE), X_SHORT, 32, null, E, "x/kmac", "m").equals(H(KAT[0].out)));
  check("G3. an unknown variant is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC512", K_SAMPLE, X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G4. a 3-byte key is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", Buffer.alloc(3), X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G4b. a 513-byte KeyObject is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", crypto.createSecretKey(Buffer.alloc(513)), X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G5. a zero-length output is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 0, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G6. a fractional output length is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 4.5, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G7. a string customization is the caller's typed error (createMac reads bytes)",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, "cms", E, "x/kmac", "m"); }) === "x/kmac");
  check("G8. a 513-byte customization is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, Buffer.alloc(513), E, "x/kmac", "m"); }) === "x/kmac");
  check("G9. a key that is neither bytes nor a secret KeyObject is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", "not-a-key", X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G9b. a null key is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", null, X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G9c. a variant that is not a string is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac(128, K_SAMPLE, X_SHORT, 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  check("G9d. an input that is not a byte view is the caller's typed error",
    syncCodeOf(function () { guardCrypto.kmac("KMAC128", K_SAMPLE, "abc", 32, null, E, "x/kmac", "m"); }) === "x/kmac");
  var unlabeled;
  try { guardCrypto.kmac("KMAC128", Buffer.alloc(3), X_SHORT, 32, null, E, "x/kmac"); } catch (e) { unlabeled = e.message; }
  check("G9e. with no label the message names a KMAC", typeof unlabeled === "string" && unlabeled.indexOf("a KMAC:") === 0);
  check("G9f. an empty customization is the empty string S",
    guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, Buffer.alloc(0), E, "x/kmac", "m").equals(H(KAT[0].out)));
  check("G10. the limits are published for the consumers that pre-check them",
    guardCrypto.kmacLimits.keyMinOctets === 4 && guardCrypto.kmacLimits.keyMaxOctets === 512 &&
    guardCrypto.kmacLimits.customizationMaxOctets === 512 && guardCrypto.kmacLimits.outputMinOctets === 4 &&
    guardCrypto.kmacLimits.outputMaxOctets === 2097151);
}

function testGuardCapturesMacPrototype() {
  function E(code, msg) { var e = new Error(msg); e.code = code; return e; }
  var proto = Object.getPrototypeOf(crypto.createMac("kmac128", K_SAMPLE));
  var realUpdate = proto.update, realFinal = proto.final;
  var tagUnderUpdate, tagUnderFinal;
  proto.update = function () { return realUpdate.call(this, Buffer.from("other bytes")); };
  try { tagUnderUpdate = guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, null, E, "x/kmac", "m"); }
  finally { proto.update = realUpdate; }
  proto.final = function () { return Buffer.alloc(32); };
  try { tagUnderFinal = guardCrypto.kmac("KMAC128", K_SAMPLE, X_SHORT, 32, null, E, "x/kmac", "m"); }
  finally { proto.final = realFinal; }
  check("A11. a replaced Mac.prototype.update does not choose what guard.crypto.kmac covers",
    tagUnderUpdate.equals(H(KAT[0].out)));
  check("A11b. a replaced Mac.prototype.final does not choose the tag", tagUnderFinal.equals(H(KAT[0].out)));
}

// =================================================================================================
// Group B: build (pki.cms.authenticate)
// =================================================================================================

var MSG = Buffer.from("KMAC AuthenticatedData round-trip payload");

async function testBuildDefaults() {
  var variants = [["kmac128", "kmacWithSHAKE128", "kmac128", 32, "shake128"], ["kmac256", "kmacWithSHAKE256", "kmac256", 64, "shake256"]];
  for (var i = 0; i < variants.length; i++) {
    var v = variants[i];
    var out = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: v[0] });
    var parsed = pki.schema.cms.parse(out);
    check("B" + (i + 1) + "a. " + v[0] + " emits macAlgorithm as the bare SEQUENCE { OID } (absent parameters)",
      macAlgIdBytes(out).equals(b.sequence([b.oid(O(v[1]))])));
    check("B" + (i + 1) + "b. the mac is " + v[3] + " bytes", parsed.mac.length === v[3]);
    var macKey = unwrapKekri(parsed, KEK);
    check("B" + (i + 1) + "c. the mac equals an independent createMac over the EXPLICIT SET OF authAttrs",
      parsed.mac.equals(oracleKmac(v[2], macKey, preimageOf(parsed), v[3])));
    check("B" + (i + 1) + "d. the parse record surfaces the resolved KMAC parameters",
      parsed.macParameters && parsed.macParameters.outputLength === v[3] * 8 && parsed.macParameters.customization.length === 0);
    check("B5" + (i === 0 ? "a" : "b") + ". the default digest with " + v[0] + " is " + v[4] + " with absent parameters",
      parsed.digestAlgorithm.name === v[4] && parsed.digestAlgorithm.parameters == null);
    var md = parsed.authAttrs.filter(function (a) { return a.type === O("messageDigest"); })[0];
    var mdValue = pki.asn1.read.octetString(pki.asn1.decode(md.values[0]));
    check("B5" + (i === 0 ? "c" : "d") + ". the " + v[4] + " messageDigest is " + xofLen(v[4]) + " bytes (RFC 8702 sec. 3.1)",
      mdValue.length === xofLen(v[4]) && mdValue.equals(digestOf(v[4], MSG)));
    var r = await pki.cms.decrypt(out, KM);
    check("B" + (i + 1) + "e. decrypt authenticates it and reports the algorithm and parameters",
      r.authenticated === true && r.content.equals(MSG) && r.macAlgorithm === v[1] && r.digestAlgorithm === v[4] &&
      r.macParameters.outputLength === v[3] * 8 && r.macParameters.customization.length === 0);
  }
}

// RFC 8702 sec. 3.4 (and errata 6188): "S is an empty string, and L ... is 256 or 512 for
// KmacWithSHAKE128 or KmacWithSHAKE256, respectively, in this specification." The producer writes
// those values only, and refuses an option that names another.
async function testBuildParameters() {
  function a(opts) { return codeOf(function () { return pki.cms.authenticate(MSG, [KM], opts); }); }
  check("B3a. kmacOutputLength 384 with kmac128 is refused (RFC 8702 sec. 3.4 fixes L at 256)",
    (await a({ macAlgorithm: "kmac128", kmacOutputLength: 384 })) === "cms/bad-input");
  check("B3b. kmacOutputLength 512 with kmac128 is refused",
    (await a({ macAlgorithm: "kmac128", kmacOutputLength: 512 })) === "cms/bad-input");
  check("B3c. kmacCustomization \"cms\" is refused (RFC 8702 sec. 3.4 fixes S as the empty string)",
    (await a({ macAlgorithm: "kmac128", kmacCustomization: "cms" })) === "cms/bad-input");
  var defL = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac128", kmacOutputLength: 256, kmacCustomization: "" });
  check("B3d. kmacOutputLength 256 with kmac128 and an empty customization emit absent parameters, never an explicit default",
    macAlgIdBytes(defL).equals(b.sequence([b.oid(O("kmacWithSHAKE128"))])));
  check("B3e. kmacOutputLength 256 with kmac256 is refused (RFC 8702 sec. 3.4 fixes L at 512)",
    (await a({ macAlgorithm: "kmac256", kmacOutputLength: 256 })) === "cms/bad-input");
  check("B3f. a byte kmacCustomization is refused",
    (await a({ macAlgorithm: "kmac256", kmacCustomization: new Uint8Array([1, 2, 3]) })) === "cms/bad-input");
  var def256 = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac256", kmacOutputLength: 512, kmacCustomization: new Uint8Array(0) });
  check("B3g. kmacOutputLength 512 with kmac256 and an empty byte customization emit absent parameters",
    macAlgIdBytes(def256).equals(b.sequence([b.oid(O("kmacWithSHAKE256"))])) && pki.schema.cms.parse(def256).mac.length === 64 &&
    (await pki.cms.decrypt(def256, KM)).authenticated === true);
}

async function testBuildBare() {
  var out = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac256", authenticatedAttributes: false });
  var parsed = pki.schema.cms.parse(out);
  check("B4a. with authenticatedAttributes: false the KMAC covers the eContent value octets directly",
    parsed.authAttrsBytes == null && parsed.mac.equals(oracleKmac("kmac256", unwrapKekri(parsed, KEK), MSG, 64)));
  check("B4b. and decrypt verifies it", (await pki.cms.decrypt(out, KM)).authenticated === true);
}

async function testBuildDigestOverride() {
  var out = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac128", digestAlgorithm: "sha384" });
  check("B5e. digestAlgorithm still overrides the KMAC default", pki.schema.cms.parse(out).digestAlgorithm.name === "sha384" &&
    (await pki.cms.decrypt(out, KM)).authenticated === true);
  var hs = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "hmac-sha256", digestAlgorithm: "shake256" });
  var p = pki.schema.cms.parse(hs);
  var md = p.authAttrs.filter(function (a) { return a.type === O("messageDigest"); })[0];
  check("B5f. a SHAKE digest pairs with HMAC too, at 64 bytes for shake256",
    pki.asn1.read.octetString(pki.asn1.decode(md.values[0])).length === 64 && (await pki.cms.decrypt(hs, KM)).authenticated === true);
}

async function testBuildRefusals() {
  function a(opts) { return codeOf(function () { return pki.cms.authenticate(MSG, [KM], opts); }); }
  check("B6a. kmacOutputLength with an HMAC macAlgorithm is refused",
    (await a({ macAlgorithm: "hmac-sha256", kmacOutputLength: 256 })) === "cms/bad-input");
  check("B6b. kmacCustomization with the default HMAC macAlgorithm is refused",
    (await a({ kmacCustomization: "x" })) === "cms/bad-input");
  var badL = [0, 128, 248, 257, 384, 384.5, "256", -256, 512, 2097152 * 8];
  for (var i = 0; i < badL.length; i++) {
    check("B6c. kmacOutputLength " + JSON.stringify(badL[i]) + " is refused",
      (await a({ macAlgorithm: "kmac128", kmacOutputLength: badL[i] })) === "cms/bad-input");
  }
  check("B6d. a 513-byte kmacCustomization is refused",
    (await a({ macAlgorithm: "kmac256", kmacCustomization: Buffer.alloc(513) })) === "cms/bad-input");
  // A non-empty customization is refused before it is encoded or copied: a 64 MiB string or byte
  // source is refused without a buffer its size being allocated.
  var bigText = "x".repeat(64 * 1024 * 1024);
  var before = process.memoryUsage().arrayBuffers;
  var bigTextCode = await a({ macAlgorithm: "kmac256", kmacCustomization: bigText });
  var textGrowth = process.memoryUsage().arrayBuffers - before;
  check("B6h. a 64 MiB kmacCustomization string is refused without being encoded (" + bigTextCode + ", " +
    textGrowth + " bytes allocated)", bigTextCode === "cms/bad-input" && textGrowth < 16 * 1024 * 1024);
  var bigBytes = Buffer.alloc(64 * 1024 * 1024);
  before = process.memoryUsage().arrayBuffers;
  var bigBytesCode = await a({ macAlgorithm: "kmac256", kmacCustomization: bigBytes });
  var bytesGrowth = process.memoryUsage().arrayBuffers - before;
  check("B6i. a 64 MiB kmacCustomization byte source is refused without being copied (" + bigBytesCode + ", " +
    bytesGrowth + " bytes allocated)", bigBytesCode === "cms/bad-input" && bytesGrowth < 16 * 1024 * 1024);
  // The options copy reads an inherited option as well, so the refusal applies to the value the copy
  // would read, wherever on the prototype chain it is held.
  var inheritedOpts = Object.create(Object.create({ kmacCustomization: bigBytes }));
  inheritedOpts.macAlgorithm = "kmac256";
  before = process.memoryUsage().arrayBuffers;
  var inheritedCode = await a(inheritedOpts);
  var inheritedGrowth = process.memoryUsage().arrayBuffers - before;
  check("B6l. an inherited 64 MiB kmacCustomization is refused without being copied (" + inheritedCode + ", " +
    inheritedGrowth + " bytes allocated)", inheritedCode === "cms/bad-input" && inheritedGrowth < 16 * 1024 * 1024);
  var inheritedText = Object.create({ kmacCustomization: bigText });
  inheritedText.macAlgorithm = "kmac256";
  before = process.memoryUsage().arrayBuffers;
  var inheritedTextCode = await a(inheritedText);
  var inheritedTextGrowth = process.memoryUsage().arrayBuffers - before;
  check("B6m. an inherited 64 MiB kmacCustomization string is refused without being encoded (" + inheritedTextCode +
    ", " + inheritedTextGrowth + " bytes allocated)", inheritedTextCode === "cms/bad-input" && inheritedTextGrowth < 16 * 1024 * 1024);
  var smallInherited = Object.create({ kmacCustomization: Buffer.from("abc") });
  smallInherited.macAlgorithm = "kmac256";
  check("B6n. an inherited 3-octet kmacCustomization is refused", (await a(smallInherited)) === "cms/bad-input");
  var emptyInherited = Object.create({ kmacCustomization: Buffer.alloc(0) });
  emptyInherited.macAlgorithm = "kmac256";
  check("B6o. CONTROL: an inherited empty kmacCustomization is accepted", (await a(emptyInherited)) === "NO-THROW");
  var twoOctet = String.fromCharCode(0xe9);
  check("B6j. a one-character kmacCustomization string is refused",
    (await a({ macAlgorithm: "kmac256", kmacCustomization: twoOctet })) === "cms/bad-input");
  check("B6k. CONTROL: an empty kmacCustomization string is accepted",
    (await a({ macAlgorithm: "kmac256", kmacCustomization: "" })) === "NO-THROW");
  check("B6e. a kmacCustomization that is neither bytes nor a string is refused",
    (await a({ macAlgorithm: "kmac256", kmacCustomization: 7 })) === "cms/bad-input");
  check("B6f. kmacOutputLength in bare mode is accepted (it is a MAC option, not an attribute option)",
    (await a({ macAlgorithm: "kmac256", authenticatedAttributes: false, kmacOutputLength: 512 })) === "NO-THROW");
  check("B6g. an unsupported digestAlgorithm still names the SHAKE pair",
    (await a({ macAlgorithm: "kmac128", digestAlgorithm: "md5" })) === "cms/bad-input");
}

async function testBuildProtection() {
  var out = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac128", algorithmProtection: true });
  var parsed = pki.schema.cms.parse(out);
  var ap = parsed.authAttrs.filter(function (a) { return a.type === O("cmsAlgorithmProtection"); })[0];
  var apv = pki.asn1.decode(ap.values[0]);
  var macCopy = apv.children[1];
  var outer = macAlgIdBytes(out);
  var asSeq = Buffer.from(macCopy.bytes); asSeq[0] = 0x30;
  check("B7a. the protection attribute's macAlgorithm [2] copy equals the outer KMAC identifier",
    asSeq.equals(outer) && outer.equals(kmacAlgId("kmacWithSHAKE128")));
  var r = await pki.cms.decrypt(out, KM, { requireAlgorithmProtection: true });
  check("B7b. decrypt compares both arms", r.authenticated === true &&
    r.algorithmProtection.compared.indexOf("macAlgorithm") !== -1 && r.algorithmProtection.compared.indexOf("digestAlgorithm") !== -1);
}

// =================================================================================================
// Group C: parse and verify
// =================================================================================================

async function testForgeryRefusedAtParse() {
  var cases = [[0, 0], [32, 4], [64, 8], [248, 31]];
  for (var i = 0; i < cases.length; i++) {
    var L = cases[i][0], n = cases[i][1];
    // A random MAC key the attacker never learns: the recipient unwraps its own, and the empty or short
    // tag is what the attacker writes.
    var forged = mint({ params: kmacParams(L), mac: n === 0 ? Buffer.alloc(0) : crypto.randomBytes(n), macKey: crypto.randomBytes(32) });
    check("C1." + L + "p. kMACOutputLength " + L + " is refused at parse, before any key is unwrapped",
      syncCodeOf(function () { pki.schema.cms.parse(forged); }) === "cms/bad-kmac-params");
    check("C1." + L + "d. and decrypt refuses it with the same code",
      (await codeOf(function () { return pki.cms.decrypt(forged, KM); })) === "cms/bad-kmac-params");
  }
  check("C1k. the floor holds for KMAC256 too",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ alg: "kmacWithSHAKE256", params: kmacParams(128), mac: Buffer.alloc(16) })); }) === "cms/bad-kmac-params");
}

async function testVerifyMinted() {
  var a128 = mint({});
  var a256 = mint({ alg: "kmacWithSHAKE256" });
  check("C2a. KMAC128 with absent parameters and a 32-byte mac verifies", (await pki.cms.decrypt(a128, KM)).authenticated === true);
  check("C2b. KMAC256 with absent parameters and a 64-byte mac verifies", (await pki.cms.decrypt(a256, KM)).authenticated === true);
  var empty = mint({ params: b.sequence([]) });
  var re = await pki.cms.decrypt(empty, KM);
  check("C3. an empty parameters SEQUENCE verifies as the defaults",
    re.authenticated === true && re.macParameters.outputLength === 256 && re.macParameters.customization.length === 0);
  var bare = mint({ withAttrs: false, alg: "kmacWithSHAKE256" });
  check("C2c. a KMAC over the content octets directly verifies", (await pki.cms.decrypt(bare, KM)).authenticated === true);
  var tampered = mint({ alg: "kmacWithSHAKE256" });
  var tp = Buffer.from(tampered); tp[tp.length - 1] ^= 1;
  check("C2d. one flipped mac bit fails uniformly", (await codeOf(function () { return pki.cms.decrypt(tp, KM); })) === "cms/decrypt-failed");
}

function testNonCanonicalDefaults() {
  check("C5a. an explicit INTEGER 256 under KMAC128 is non-canonical",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ params: kmacParams(256) })); }) === "cms/non-canonical-default");
  check("C5b. an explicit INTEGER 512 under KMAC256 is non-canonical",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ alg: "kmacWithSHAKE256", params: kmacParams(512) })); }) === "cms/non-canonical-default");
  check("C5c. an explicit empty customizationString is non-canonical",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ params: kmacParams(undefined, Buffer.alloc(0)) })); }) === "cms/non-canonical-default");
}

// RFC 8702 sec. 3.4 fixes S as the empty string and L at 256 (KMAC128) or 512 (KMAC256) in CMS. Its
// ASN.1 module lets present parameters name other values, so a reader that honored them would accept
// what the body text excludes; the reader refuses every value the two readings disagree on, at parse
// and before any key is unwrapped, and on the RFC 6211 copy as well.
async function testProfileOnRead() {
  var rows = [
    ["INTEGER 512 under KMAC128 with a 64-byte mac", mint({ params: kmacParams(512), outBytes: 64 })],
    ["INTEGER 384 and OCTET STRING \"cms\" under KMAC128 with the matching mac",
      mint({ params: kmacParams(384, Buffer.from("cms")), outBytes: 48, custom: Buffer.from("cms") })],
    ["OCTET STRING \"cms\" alone under KMAC128 with the matching mac",
      mint({ params: kmacParams(undefined, Buffer.from("cms")), custom: Buffer.from("cms") })],
    ["INTEGER 256 under KMAC256 with a 32-byte mac", mint({ alg: "kmacWithSHAKE256", params: kmacParams(256), outBytes: 32 })],
    ["INTEGER 1024 under KMAC256 with a 128-byte mac", mint({ alg: "kmacWithSHAKE256", params: kmacParams(1024), outBytes: 128 })],
    ["a one-octet customizationString under KMAC256", mint({ alg: "kmacWithSHAKE256", params: kmacParams(undefined, Buffer.from([0])), custom: Buffer.from([0]) })],
  ];
  for (var i = 0; i < rows.length; i++) {
    var der = rows[i][1];
    check("C4." + i + "p. " + rows[i][0] + " is refused at parse (RFC 8702 sec. 3.4)",
      syncCodeOf(function () { pki.schema.cms.parse(der); }) === "cms/bad-kmac-params");
    check("C4." + i + "d. and decrypt refuses it with the same code",
      (await codeOf(function () { return pki.cms.decrypt(der, KM); })) === "cms/bad-kmac-params");
  }
  var sha = b.sequence([b.oid(O("sha256"))]);
  var copy384 = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", kmacParams(384)))] });
  check("C4c. an RFC 6211 copy naming L = 384 is refused at parse as the outer identifier is",
    syncCodeOf(function () { pki.schema.cms.parse(copy384); }) === "cms/bad-kmac-params");
}

function testMacLengthMismatch() {
  check("C6a. a 32-byte mac under absent KMAC256 parameters is a length mismatch",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ alg: "kmacWithSHAKE256", outBytes: 32 })); }) === "cms/mac-length-mismatch");
  check("C6b. a 64-byte mac under absent KMAC128 parameters is a length mismatch",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ outBytes: 64 })); }) === "cms/mac-length-mismatch");
  check("C6c. a 64-byte mac under an empty KMAC128 parameters SEQUENCE is a length mismatch",
    syncCodeOf(function () { pki.schema.cms.parse(mint({ params: b.sequence([]), outBytes: 64 })); }) === "cms/mac-length-mismatch");
}

async function testMalformedParameters() {
  var shapes = [
    ["DER NULL", b.nullValue()],
    ["a bare INTEGER", b.integer(384n)],
    ["fields in the wrong order", b.sequence([b.octetString(Buffer.from("cms")), b.integer(384n)])],
    ["a third member", b.sequence([b.integer(384n), b.octetString(Buffer.from("cms")), b.nullValue()])],
    ["a negative INTEGER", kmacParams(-256)],
    ["a 513-byte customizationString", kmacParams(undefined, Buffer.alloc(513, 0x41))],
    ["an output length that is not a multiple of 8", kmacParams(260)],
    ["an output length above the KMAC limit", kmacParams(2097152 * 8)],
    ["an INTEGER too large for any length", kmacParams(1n << 80n)],
    ["a BOOLEAN member", b.sequence([b.boolean(true)])],
    // Parameters that are not DER are refused by the AlgorithmIdentifier reader, before the KMAC rules.
    ["a non-minimal INTEGER encoding", Buffer.from([0x30, 0x04, 0x02, 0x02, 0x00, 0x01]), "cms/bad-algorithm-parameters"],
  ];
  for (var i = 0; i < shapes.length; i++) {
    var der = mint({ params: shapes[i][1], mac: Buffer.alloc(32) });
    var want = shapes[i][2] || "cms/bad-kmac-params";
    check("C7." + i + ". " + shapes[i][0] + " in the KMAC parameters is refused at parse",
      syncCodeOf(function () { pki.schema.cms.parse(der); }) === want);
    var dc = await codeOf(function () { return pki.cms.decrypt(der, KM); });
    check("C7." + i + "d. and decrypt refuses it with the same typed code", dc === want);
  }
}

async function testKeyLengthsUniform() {
  var otherKek = Buffer.alloc(32, 0x77);
  var wrongKek = mint({ kek: otherKek });
  check("C8a. a different KEK fails uniformly", (await codeOf(function () { return pki.cms.decrypt(wrongKek, KM); })) === "cms/decrypt-failed");
  var bigKey = mint({ macKey: Buffer.alloc(520, 7), outBytes: 32, mac: Buffer.alloc(32) });
  check("C8b. an unwrapped 520-byte MAC key (above the KMAC limit) fails uniformly, not with an OpenSSL error",
    (await codeOf(function () { return pki.cms.decrypt(bigKey, KM); })) === "cms/decrypt-failed");
  var bigKey2 = mint({ alg: "kmacWithSHAKE256", macKey: Buffer.alloc(1024, 7), mac: Buffer.alloc(64) });
  check("C8c. so does a 1024-byte one under KMAC256",
    (await codeOf(function () { return pki.cms.decrypt(bigKey2, KM); })) === "cms/decrypt-failed");
  var maxKey = mint({ macKey: Buffer.alloc(512, 7) });
  check("C8d. a 512-byte MAC key is inside the limit and verifies", (await pki.cms.decrypt(maxKey, KM)).authenticated === true);
}

async function testShakeDigestVerify() {
  var s128 = mint({ digest: "shake128" });
  check("C9a. a shake128 digestAlgorithm with a 32-byte messageDigest verifies",
    (await pki.cms.decrypt(s128, KM)).digestAlgorithm === "shake128");
  var s256 = mint({ alg: "kmacWithSHAKE256", digest: "shake256" });
  check("C9b. a shake256 digestAlgorithm with a 64-byte messageDigest verifies",
    (await pki.cms.decrypt(s256, KM)).digestAlgorithm === "shake256");
  var short = mint({ digest: "shake128", md: crypto.createHash("shake128", { outputLength: 16 }).update(Buffer.from("kmac authenticated content")).digest() });
  check("C9c. a 16-byte shake128 messageDigest fails uniformly",
    (await codeOf(function () { return pki.cms.decrypt(short, KM); })) === "cms/decrypt-failed");
  var withNull = mint({ alg: "kmacWithSHAKE256", digest: "shake256", digestParams: b.nullValue() });
  check("C9d. shake256 with NULL parameters is refused",
    (await codeOf(function () { return pki.cms.decrypt(withNull, KM); })) === "cms/bad-algorithm-parameters");
}

function protAttr(digestAlgId, macAlgIdSeq) {
  var macInner = pki.asn1.decode(macAlgIdSeq);
  var contents = Buffer.concat(macInner.children.map(function (c) { return c.bytes; }));
  return b.sequence([b.oid(O("cmsAlgorithmProtection")),
    b.setOf([b.sequence([digestAlgId, b.contextConstructed(2, contents)])])]);
}

async function testProtectionEquivalence() {
  var sha = b.sequence([b.oid(O("sha256"))]);
  var outerEmpty = mint({ params: b.sequence([]), extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128"))] });
  var r = await pki.cms.decrypt(outerEmpty, KM, { requireAlgorithmProtection: true });
  check("C10a. an absent-parameters copy and a 30 00 outer identifier compare identical (RFC 6211 sec. 3)",
    r.authenticated === true && r.algorithmProtection.compared.indexOf("macAlgorithm") !== -1);
  // The authenticated attributes are DER (RFC 5652 sec. 9.2), so the protected copy is read with the
  // same KMAC parameters reader as the outer macAlgorithm, which refuses a field written at its
  // DEFAULT (X.690 sec. 11.5).
  var copyDefault = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", kmacParams(256)))] });
  check("C10b. a copy that writes the KMAC128 default length out is refused at parse",
    syncCodeOf(function () { pki.schema.cms.parse(copyDefault); }) === "cms/non-canonical-default");
  check("C10b2. and decrypt refuses it with the same code",
    (await codeOf(function () { return pki.cms.decrypt(copyDefault, KM, { requireAlgorithmProtection: true }); })) === "cms/non-canonical-default");
  var copyDefault256 = mint({ alg: "kmacWithSHAKE256",
    extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE256", kmacParams(512)))] });
  check("C10b3. a copy that writes the KMAC256 default length out is refused",
    (await codeOf(function () { return pki.cms.decrypt(copyDefault256, KM); })) === "cms/non-canonical-default");
  var copyDefaultS = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", kmacParams(undefined, Buffer.alloc(0))))] });
  check("C10b4. a copy that writes the empty customization string out is refused",
    (await codeOf(function () { return pki.cms.decrypt(copyDefaultS, KM); })) === "cms/non-canonical-default");
  var copy384 = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", kmacParams(384)))] });
  check("C10c. a copy at L = 384 against an absent outer identifier is refused before the comparison",
    (await codeOf(function () { return pki.cms.decrypt(copy384, KM); })) === "cms/bad-kmac-params");
  var copyS = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", kmacParams(undefined, Buffer.from("b"))))] });
  check("C10d. a copy that names a customization string is refused before the comparison",
    (await codeOf(function () { return pki.cms.decrypt(copyS, KM); })) === "cms/bad-kmac-params");
  var copyOther = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE256"))] });
  check("C10g. a copy naming the other KMAC variant is a mismatch",
    (await codeOf(function () { return pki.cms.decrypt(copyOther, KM); })) === "cms/algorithm-protection-mismatch");
  var copyBroken = mint({ extraAttrs: [protAttr(sha, kmacAlgId("kmacWithSHAKE128", b.nullValue()))] });
  check("C10e. a copy whose parameters are not KMAC parameters is refused as the outer one is",
    (await codeOf(function () { return pki.cms.decrypt(copyBroken, KM); })) === "cms/bad-kmac-params");
  var none = mint({});
  check("C10f. requireAlgorithmProtection refuses a KMAC message without the attribute",
    (await codeOf(function () { return pki.cms.decrypt(none, KM, { requireAlgorithmProtection: true }); })) === "cms/missing-algorithm-protection");
}

async function testCmcRoute() {
  // Q5: the CMC AuthenticatedData carrier is verified through pki.cms.decrypt, so it admits KMAC with
  // the same parse-time floor.
  var SECRET = "a-shared-secret-at-least-16-chars";
  var respBody = b.sequence([b.sequence([]), b.sequence([]), b.sequence([])]);
  var resp = await pki.cms.authenticate(respBody, [{ password: SECRET }],
    { contentType: "id-cct-PKIResponse", macAlgorithm: "kmac256" });
  var v = await pki.cmc.verify(resp, { recipient: { password: SECRET }, allowUnbound: true });
  check("C11a. a KMAC256 AuthenticatedData CMC response authenticates through pki.cmc.verify", v.signatureVerified === true);
  var forged = mint({ contentType: "id-cct-PKIResponse", content: respBody, params: kmacParams(0), mac: Buffer.alloc(0) });
  async function causeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code + "<-" + (e.cause && e.cause.code); } }
  var fc = await causeOf(function () { return pki.cmc.verify(forged, { recipient: KM, allowUnbound: true }); });
  check("C11b. a CMC response declaring a zero-length KMAC is refused at parse, before any MAC is computed (got " + fc + ")",
    fc === "cmc/bad-der<-cms/bad-kmac-params");
  var fcUnverified = await causeOf(function () { return pki.cmc.verify(forged, { allowUnverified: true, allowUnbound: true }); });
  check("C11c. and on the unverified route too, since the parse refuses it (got " + fcUnverified + ")",
    fcUnverified === "cmc/bad-der<-cms/bad-kmac-params");
}

async function testHmacUnchanged() {
  var out = await pki.cms.authenticate(MSG, [KM], {});
  var r = await pki.cms.decrypt(out, KM);
  check("C12a. HMAC-SHA-256 still verifies, and reports no KMAC parameters",
    r.authenticated === true && r.macAlgorithm === "hmacWithSHA256" && r.macParameters === null &&
    pki.schema.cms.parse(out).macParameters === null);
  var unknown = mint({ algId: b.sequence([b.oid("1.3.6.1.4.1.55555.1.2")]) });
  check("C12b. an unregistered MAC identifier parses with no KMAC parameters",
    pki.schema.cms.parse(unknown).macParameters === null);
  check("C12c. and decrypt refuses it as an unsupported algorithm",
    (await codeOf(function () { return pki.cms.decrypt(unknown, KM); })) === "cms/unsupported-algorithm");
  var hmacNull = mint({ algId: b.sequence([b.oid(O("hmacWithSHA256")), b.nullValue()]), mac: Buffer.alloc(32) });
  check("C12d. HMAC parameters of DER NULL are still admitted up to the MAC check",
    (await codeOf(function () { return pki.cms.decrypt(hmacNull, KM); })) === "cms/decrypt-failed");
  var hmacParams = mint({ algId: b.sequence([b.oid(O("hmacWithSHA256")), b.integer(1n)]), mac: Buffer.alloc(32) });
  check("C12e. and HMAC parameters other than absent or NULL are still refused",
    (await codeOf(function () { return pki.cms.decrypt(hmacParams, KM); })) === "cms/unsupported-algorithm");
}

async function testInspect() {
  var out = await pki.cms.authenticate(MSG, [KM], { macAlgorithm: "kmac256" });
  var rep = pki.inspect.cms(out);
  check("C13. inspect prints the KMAC algorithm and its parameters",
    rep.indexOf("MAC Algorithm: kmacWithSHAKE256") !== -1 && rep.indexOf("KMAC Output Length: 512 bits") !== -1 &&
    rep.indexOf("KMAC Customization: 0 byte(s)") !== -1);
}

/* deriveKey to a KMAC key with no length derives the draft's default key length (KMAC128 128 bits,
   KMAC256 256 bits), through every KDF and agreement base key. The expected keys are the ones Node
   26.15.0's own WebCrypto derives from the same inputs; they are fixed here because a platform KMAC
   call prints an experimental-feature warning that testNoExperimentalWarning would see. */
var DERIVED_KMAC = {
  "HKDF KMAC128": "6b105c889c7a0115123afe7bf4160019",
  "PBKDF2 KMAC128": "10adf6296febaf1e1fdf40fd04c56d3e",
  "HKDF KMAC256": "6b105c889c7a0115123afe7bf41600195df6b9c37198694a3649cb8e3a6dcd21",
  "PBKDF2 KMAC256": "10adf6296febaf1e1fdf40fd04c56d3e7c0aa0ace5b8d93f2648c5150915acad",
};
async function testDeriveKeyDefaultLength() {
  var ikm = Buffer.alloc(32, 7);
  var hkdfAlg = { name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: Buffer.alloc(0) };
  var pbkdf2Alg = { name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(8), iterations: 1000 };
  for (var name of ["KMAC128", "KMAC256"]) {
    var want = name === "KMAC128" ? 128 : 256;
    for (var kdf of [["HKDF", hkdfAlg], ["PBKDF2", pbkdf2Alg]]) {
      var base = await subtle.importKey("raw", ikm, kdf[0], false, ["deriveKey", "deriveBits"]);
      var dk = await subtle.deriveKey(kdf[1], base, { name: name }, true, ["sign"]);
      var raw = Buffer.from(await subtle.exportKey("raw-secret", dk));
      var bits = Buffer.from(await subtle.deriveBits(kdf[1], base, want));
      check("A12. deriveKey " + kdf[0] + " to " + name + " with no length derives " + want + " bits (" + dk.algorithm.length + ")",
        dk.algorithm.length === want && raw.length === want / 8 && raw.equals(bits));
      check("A12. and it is the key the platform's WebCrypto derives", raw.equals(H(DERIVED_KMAC[kdf[0] + " " + name])));
    }
    var x = await subtle.generateKey({ name: "X25519" }, true, ["deriveKey"]);
    var y = await subtle.generateKey({ name: "X25519" }, true, ["deriveKey"]);
    var ag = await subtle.deriveKey({ name: "X25519", public: y.publicKey }, x.privateKey, { name: name }, true, ["sign"]);
    check("A12. deriveKey X25519 to " + name + " with no length derives " + want + " bits (" + ag.algorithm.length + ")",
      ag.algorithm.length === want && Buffer.from(await subtle.exportKey("raw-secret", ag)).length === want / 8);
    var base2 = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
    var stated = await subtle.deriveKey(hkdfAlg, base2, { name: name, length: 384 }, true, ["sign"]);
    check("A12. a stated length is the derived key's length", stated.algorithm.length === 384);
  }
}

/* KMAC JWK import and export (WICG draft sec. 16.7.4 / 16.7.5): `use` other than "sig", a `key_ops`
   that misses a requested usage or repeats one, and `ext: false` with extractable true are refused;
   the export carries key_ops and ext. */
async function testJwkMembers() {
  var jwk = { kty: "oct", k: K_SAMPLE.toString("base64url"), alg: "K128" };
  function imp(extra, extractable, usages) {
    return function () { return subtle.importKey("jwk", Object.assign({}, jwk, extra), { name: "KMAC128" }, extractable, usages || ["sign"]); };
  }
  check("A13a. a KMAC JWK with use enc is refused", (await codeOf(imp({ use: "enc" }, false))) === "webcrypto/data");
  check("A13b. a KMAC JWK whose key_ops lacks sign is refused", (await codeOf(imp({ key_ops: ["verify"] }, false))) === "webcrypto/data");
  check("A13c. a KMAC JWK whose key_ops repeats a usage is refused", (await codeOf(imp({ key_ops: ["sign", "sign"] }, false))) === "webcrypto/data");
  check("A13d. a KMAC JWK with ext false imported extractable is refused", (await codeOf(imp({ ext: false }, true))) === "webcrypto/data");
  check("A13e. use sig, key_ops naming every usage, and ext false with extractable false import",
    (await codeOf(imp({ use: "sig", key_ops: ["sign", "verify"], ext: false }, false, ["sign", "verify"]))) === "NO-THROW");
  var k = await subtle.importKey("jwk", jwk, { name: "KMAC128" }, true, ["verify", "sign"]);
  var out = await subtle.exportKey("jwk", k);
  check("A13f. the export carries key_ops, in the order node's WebCrypto lists usages, and ext",
    JSON.stringify(out.key_ops) === "[\"sign\",\"verify\"]" && out.ext === true && out.alg === "K128");
}

var TESTS = [
  testKatThroughSubtle, testNoTruncation, testOutputLengthFloor, testOpenSslLimitsAreTyped, testImportExportForms,
  testNoExperimentalWarning, testGuardContract, testGuardCapturesMacPrototype,
  testBuildDefaults, testBuildParameters, testBuildBare, testBuildDigestOverride, testBuildRefusals, testBuildProtection,
  testForgeryRefusedAtParse, testVerifyMinted, testNonCanonicalDefaults, testProfileOnRead, testMacLengthMismatch, testMalformedParameters,
  testKeyLengthsUniform, testShakeDigestVerify, testProtectionEquivalence, testCmcRoute, testHmacUnchanged, testInspect,
  testDeriveKeyDefaultLength, testJwkMembers,
];

// A recipient list longer than C.LIMITS.CALLER_LIST_MAX_ENTRIES is refused before any entry is read:
// the deep copy taken at the door counts it against the cap ahead of its first element.
async function testRecipientCapBeforeRead() {
  var cap = pki.C.LIMITS.CALLER_LIST_MAX_ENTRIES;
  var routes = [
    ["authenticate", function (list) { return pki.cms.authenticate(MSG, list, { macAlgorithm: "hmac-sha256" }); }],
    ["encrypt", function (list) { return pki.cms.encrypt(MSG, list); }],
  ];
  for (var i = 0; i < routes.length; i++) {
    var reads = 0;
    var list = [];
    list.length = cap + 1;
    Object.defineProperty(list, 0, { enumerable: true, configurable: true, value: { get cert() { reads++; return null; }, get kek() { reads++; return null; } } });
    var got = await codeOf(function () { return routes[i][1](list); });
    check("RC1: " + routes[i][0] + " refuses " + (cap + 1) + " recipients with cms/bad-input before reading one (" + got + ", " + reads + " reads)",
      got === "cms/bad-input" && reads === 0);
  }
}
TESTS.push(testRecipientCapBeforeRead);

// The KmacParams of a sign are read as WebIDL reads a dictionary, through the prototype chain: an
// outputLength and a customization inherited from a prototype give the same tag as the same members
// owned, and a customization is never dropped.
async function testInheritedKmacParams() {
  var v = KAT.filter(function (k) { return k.s; })[0];
  var key = await subtle.importKey("raw-secret", K_SAMPLE, { name: v.alg }, false, ["sign", "verify"]);
  var own = Buffer.from(await subtle.sign({ name: v.alg, outputLength: v.bits, customization: v.s }, key, v.x));
  var inherited = Object.create({ outputLength: v.bits, customization: v.s });
  inherited.name = v.alg;
  var viaProto;
  try { viaProto = Buffer.from(await subtle.sign(inherited, key, v.x)); } catch (e) { viaProto = e.code; }
  check("IK1: KmacParams inherited from a prototype give the same tag as the same members owned (" +
    (Buffer.isBuffer(viaProto) ? viaProto.toString("hex").slice(0, 16) : viaProto) + ")",
    Buffer.isBuffer(viaProto) && viaProto.equals(own) && own.equals(H(v.out)));
}
TESTS.push(testInheritedKmacParams);

// Only the members of the dictionary an operation selects are read: an inherited getter for a member
// the operation does not use, here a throwing `iv`, is never called.
async function testOnlyOperationMembersRead() {
  function withThrowingIv(own, member) {
    var proto = {};
    Object.defineProperty(proto, member || "iv", { get: function () { throw new Error((member || "iv") + " was read"); } });
    var o = Object.create(proto);
    Object.keys(own).forEach(function (k) { o[k] = own[k]; });
    return o;
  }
  var digest = await codeOf(function () { return subtle.digest(withThrowingIv({ name: "SHA-256" }), Buffer.from("x")); });
  check("OM1: digest does not read an inherited iv getter (" + digest + ")", digest === "NO-THROW");
  var lazyHash = {};
  Object.defineProperty(lazyHash, "name", { get: function () { throw new Error("hash.name was read"); } });
  var digestWithHash = await codeOf(function () { return subtle.digest({ name: "SHA-256", hash: lazyHash }, Buffer.from("x")); });
  check("OM1: digest does not read the name of a hash member it has no use for (" + digestWithHash + ")", digestWithHash === "NO-THROW");
  // The same holds for an OWN member the operation's dictionary lacks: its getter is not called.
  function ownThrowing(obj, member) {
    Object.defineProperty(obj, member, { enumerable: true, get: function () { throw new Error(member + " was read"); } });
    return obj;
  }
  var edPair = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  var edSign = await codeOf(function () { return subtle.sign(ownThrowing({ name: "Ed25519" }, "iv"), edPair.privateKey, Buffer.from("x")); });
  check("OM2: sign does not read an own iv getter Ed25519 has no use for (" + edSign + ")", edSign === "NO-THROW");
  var aesGen = await codeOf(function () { return subtle.generateKey(ownThrowing({ name: "AES-GCM", length: 128 }, "iv"), false, ["encrypt"]); });
  check("OM2: generateKey does not read an own iv getter (" + aesGen + ")", aesGen === "NO-THROW");
  var xa = await subtle.generateKey({ name: "X25519" }, false, ["deriveKey", "deriveBits"]);
  var xb = await subtle.generateKey({ name: "X25519" }, false, ["deriveKey", "deriveBits"]);
  var kdfTarget = await codeOf(function () {
    return subtle.deriveKey({ name: "X25519", public: xb.publicKey }, xa.privateKey, ownThrowing({ name: "HKDF" }, "length"), false, ["deriveBits"]);
  });
  check("OM2: deriveKey does not read an own length getter on an HKDF target, whose key length is null (" + kdfTarget + ")",
    kdfTarget === "NO-THROW");
  var kpOwn = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" });
  var ownImport = await codeOf(function () {
    return pki.key.import(kpOwn.publicKey.export({ type: "spki", format: "der" }), { algorithm: ownThrowing({ name: "ECDSA", namedCurve: "P-256" }, "modulusLength") });
  });
  check("OM2: pki.key.import does not read an own modulusLength getter an ECDSA import has no use for (" + ownImport + ")",
    ownImport === "NO-THROW");
  var kp = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" });
  var spki = kp.publicKey.export({ type: "spki", format: "der" });
  var imported = await codeOf(function () {
    return pki.key.import(spki, { algorithm: withThrowingIv({ name: "ECDSA", namedCurve: "P-256" }, "modulusLength") });
  });
  check("OM1: pki.key.import of an ECDSA key does not read an inherited modulusLength getter (" + imported + ")", imported === "NO-THROW");
  var generated = await codeOf(function () { return pki.key.generate(withThrowingIv({ name: "ECDSA", namedCurve: "P-256" }, "modulusLength")); });
  check("OM1: pki.key.generate of an ECDSA key does not read an inherited modulusLength getter (" + generated + ")", generated === "NO-THROW");
}
TESTS.push(testOnlyOperationMembersRead);

// Ed448 (RFC 8032 Ed448ctx) and SLH-DSA (FIPS 205) sign under the caller's context, as ML-DSA does: a
// signature made under one context does not verify under another.
async function testSignatureContext() {
  var rows = [["Ed448", { name: "Ed448" }], ["SLH-DSA-SHA2-128F", { name: "SLH-DSA-SHA2-128F" }]];
  for (var i = 0; i < rows.length; i++) {
    var pair = await subtle.generateKey(rows[i][1], false, ["sign", "verify"]);
    var msg = Buffer.from("context message");
    var sigA = await subtle.sign({ name: rows[i][0], context: Buffer.from("ctx-A") }, pair.privateKey, msg);
    var underB = await subtle.verify({ name: rows[i][0], context: Buffer.from("ctx-B") }, pair.publicKey, sigA, msg);
    var underA = await subtle.verify({ name: rows[i][0], context: Buffer.from("ctx-A") }, pair.publicKey, sigA, msg);
    check("SC1: a " + rows[i][0] + " signature made under one context does not verify under another, and verifies under its own (" +
      underB + ", " + underA + ")", underB === false && underA === true);
  }
}
TESTS.push(testSignatureContext);

// WebIDL converts a dictionary's inherited members first, then its own in lexicographic order, so the
// algorithm's getters run in that order (W3C WebCrypto sec. 18.4).
async function testMemberReadOrder() {
  function logged(obj, log) {
    return new Proxy(obj, { get: function (t, k) { if (typeof k === "string") log.push(k); return t[k]; } });
  }
  var aesKey = await subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt"]);
  var gcmLog = [];
  await subtle.encrypt(logged({ name: "AES-GCM", iv: Buffer.alloc(12), additionalData: Buffer.alloc(1), tagLength: 128 }, gcmLog), aesKey, Buffer.from("x"));
  var rsaLog = [];
  await subtle.generateKey(logged({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, rsaLog), false, ["sign"]);
  var hk = await subtle.importKey("raw", Buffer.alloc(16), "HKDF", false, ["deriveBits"]);
  var hkdfLog = [];
  await subtle.deriveBits(logged({ name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(1), info: Buffer.alloc(1) }, hkdfLog), hk, 128);
  var pk = await subtle.importKey("raw", Buffer.from("pw"), "PBKDF2", false, ["deriveBits"]);
  var pbLog = [];
  await subtle.deriveBits(logged({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(8), iterations: 1 }, pbLog), pk, 128);
  var orders = [gcmLog.join(","), rsaLog.join(","), hkdfLog.join(","), pbLog.join(",")];
  check("MO1: algorithm members are read in WebIDL order (" + orders.join(" | ") + ")",
    orders[0] === "name,additionalData,iv,tagLength" && orders[1] === "name,modulusLength,publicExponent,hash" &&
    orders[2] === "name,hash,info,salt" && orders[3] === "name,hash,iterations,salt");
}
TESTS.push(testMemberReadOrder);

// An algorithm named by a string carries only its name: a member installed on Object.prototype is not
// read into it, so `sign("ECDSA", ...)` stays refused for want of a hash rather than signing with
// SHA-1, and `pki.key.import` with a string algorithm gains no parameter either.
async function testStringAlgorithmCarriesOnlyName() {
  var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  var hmacKey = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  var signCode, importCode;
  Object.prototype.hash = "SHA-1";
  try {
    signCode = await codeOf(function () { return subtle.sign("ECDSA", kp.privateKey, Buffer.from("hello")); });
    var raw = await subtle.exportKey("raw", hmacKey);
    importCode = await codeOf(function () { return subtle.importKey("raw", raw, "HMAC", false, ["sign"]); });
  } finally {
    delete Object.prototype.hash;
  }
  check("SP1: a string ECDSA algorithm does not take a hash from Object.prototype, and is refused for want of one (" + signCode + ")",
    signCode === "webcrypto/syntax");
  check("SP1: a string HMAC import does not take a hash from Object.prototype, and is refused for want of one (" + importCode + ")",
    importCode === "webcrypto/syntax");
  var cleanHmac = await codeOf(function () { return subtle.importKey("raw", Buffer.alloc(32), "HMAC", false, ["sign"]); });
  var genHmac = await codeOf(function () { return subtle.generateKey({ name: "HMAC", length: 256 }, false, ["sign"]); });
  var xa = await subtle.generateKey({ name: "X25519" }, false, ["deriveKey"]);
  var xb = await subtle.generateKey({ name: "X25519" }, false, ["deriveKey"]);
  var deriveHmac = await codeOf(function () {
    return subtle.deriveKey({ name: "X25519", public: xb.publicKey }, xa.privateKey, { name: "HMAC", length: 256 }, false, ["sign"]);
  });
  check("SP2: an HMAC algorithm with no hash is refused alike at importKey, generateKey and a deriveKey target, hash being " +
    "required in HmacImportParams and HmacKeyGenParams (" + cleanHmac + ", " + genHmac + ", " + deriveHmac + ")",
    cleanHmac === "webcrypto/syntax" && genHmac === "webcrypto/syntax" && deriveHmac === "webcrypto/syntax");
}
TESTS.push(testStringAlgorithmCarriesOnlyName);

// A member found only on Object.prototype is not the caller's: it does not fill an AES-GCM iv, an
// RSA-PSS saltLength or an RSA modulusLength the caller's algorithm object omits.
async function testObjectPrototypeMembersNotRead() {
  function planted(name, value, fn) {
    Object.defineProperty(Object.prototype, name, { value: value, configurable: true, writable: true });
    return Promise.resolve().then(fn).then(
      function (r) { delete Object.prototype[name]; return r; },
      function (e) { delete Object.prototype[name]; throw e; });
  }
  var aes = await subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt"]);
  var gcm = await planted("iv", new Uint8Array(12), function () {
    return codeOf(function () { return subtle.encrypt({ name: "AES-GCM" }, aes, Buffer.from("secret")); });
  });
  check("OP1: AES-GCM encrypt does not take an iv from Object.prototype (" + gcm + ")", gcm === "webcrypto/syntax");
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["sign"]);
  var pssSigs = await planted("saltLength", 0, async function () {
    var s1 = Buffer.from(await subtle.sign({ name: "RSA-PSS" }, pss.privateKey, Buffer.from("m")));
    var s2 = Buffer.from(await subtle.sign({ name: "RSA-PSS" }, pss.privateKey, Buffer.from("m")));
    return [s1, s2];
  });
  check("OP1: RSA-PSS sign does not take a saltLength of 0 from Object.prototype, so its salted signatures differ",
    !pssSigs[0].equals(pssSigs[1]));
  var modKey = await planted("modulusLength", 1024, function () {
    return subtle.generateKey({ name: "RSA-PSS", publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["sign"]);
  });
  check("OP1: RSA generateKey does not take a modulusLength from Object.prototype, and makes its 2048-bit default (" +
    modKey.publicKey.algorithm.modulusLength + ")", modKey.publicKey.algorithm.modulusLength === 2048);
  var ecSpki = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" });
  var plantedCurve = await planted("namedCurve", "P-384", function () {
    return subtle.importKey("spki", ecSpki, { name: "ECDSA" }, false, ["verify"]);
  });
  check("OP1: importKey does not take a namedCurve from Object.prototype; the curve comes from the key (" +
    plantedCurve.algorithm.namedCurve + ")", plantedCurve.algorithm.namedCurve === "P-256");
  var keyDoor = await planted("namedCurve", "P-384", function () {
    return codeOf(function () { return pki.key.import(ecSpki, { algorithm: { name: "ECDSA" } }); });
  });
  check("OP1: pki.key.import refuses a namedCurve installed on Object.prototype as an unknown option (" + keyDoor + ")",
    keyDoor === "key/bad-input");
  // A member the caller's own prototype supplies is still read.
  var base = { iv: new Uint8Array(12) };
  var own = Object.create(base);
  own.name = "AES-GCM";
  var inherited = await codeOf(function () { return subtle.encrypt(own, aes, Buffer.from("secret")); });
  check("OP1: a member inherited from the caller's own prototype is still read (" + inherited + ")", inherited === "NO-THROW");
}
TESTS.push(testObjectPrototypeMembersNotRead);

// A member WebIDL marks required is refused when the algorithm is normalized, with webcrypto/syntax,
// rather than producing a key that fails later or deriving with a default.
async function testRequiredMembers() {
  var e = Buffer.from([1, 0, 1]);
  var rsaGen = await codeOf(function () { return subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: e }, false, ["sign"]); });
  var rsaSpki = require("node:crypto").generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" });
  var rsaImp = await codeOf(function () { return subtle.importKey("spki", rsaSpki, { name: "RSA-PSS" }, false, ["verify"]); });
  var hk = await subtle.importKey("raw", Buffer.alloc(32, 1), "HKDF", false, ["deriveBits"]);
  var hkdfNoInfo = await codeOf(function () { return subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0) }, hk, 256); });
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  var ecdsaNoHash = await codeOf(function () { return subtle.sign({ name: "ECDSA" }, ec.privateKey, Buffer.from("m")); });
  check("RQ1: a missing required member is refused with webcrypto/syntax: RSA generate hash, RSA import hash, HKDF info, ECDSA hash (" +
    [rsaGen, rsaImp, hkdfNoInfo, ecdsaNoHash].join(", ") + ")",
    rsaGen === "webcrypto/syntax" && rsaImp === "webcrypto/syntax" && hkdfNoInfo === "webcrypto/syntax" && ecdsaNoHash === "webcrypto/syntax");
  // HKDF and PBKDF2 keys report the plain KeyAlgorithm, their name alone.
  var pb = await subtle.importKey("raw", Buffer.from("pw"), "PBKDF2", false, ["deriveBits"]);
  check("RQ2: HKDF and PBKDF2 keys report only their name (" + JSON.stringify(hk.algorithm) + ", " + JSON.stringify(pb.algorithm) + ")",
    JSON.stringify(hk.algorithm) === "{\"name\":\"HKDF\"}" && JSON.stringify(pb.algorithm) === "{\"name\":\"PBKDF2\"}");
}
TESTS.push(testRequiredMembers);

// Only `undefined` leaves a dictionary member absent. A null, 0, "" or false is a value, so it is
// refused as one of the wrong type or range rather than read as an omitted member and defaulted.
async function testFalsyMembersAreValues() {
  var e = new Uint8Array([1, 0, 1]);
  var data = Buffer.from("m");
  var rsaSpki = require("node:crypto").generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" });
  var ecSpki = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" });
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: e, hash: "SHA-256" }, false, ["sign", "verify"]);
  var oaep = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: e, hash: "SHA-256" }, false, ["encrypt", "decrypt"]);
  var gcm = await subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt", "decrypt"]);
  var hk = await subtle.importKey("raw", Buffer.alloc(32, 1), "HKDF", false, ["deriveBits"]);
  var kmac = await subtle.generateKey({ name: "KMAC128" }, false, ["sign", "verify"]);
  var ed448 = await subtle.generateKey("Ed448", false, ["sign", "verify"]);
  var mldsa = await subtle.generateKey("ML-DSA-44", false, ["sign", "verify"]);
  var iv = Buffer.alloc(12, 1);
  var pssSig = await subtle.sign({ name: "RSA-PSS", saltLength: 20 }, pss.privateKey, data);
  function withMember(base, member, value) { var a = Object.assign({}, base); a[member] = value; return a; }
  var FALSY = [null, 0, "", false];
  var NOT_ZERO = [null, "", false];
  var rows = [
    ["HMAC import hash", FALSY, function (v) { return subtle.importKey("raw", Buffer.alloc(32), { name: "HMAC", hash: v }, false, ["sign"]); }],
    ["RSA import hash", FALSY, function (v) { return subtle.importKey("spki", rsaSpki, { name: "RSA-PSS", hash: v }, false, ["verify"]); }],
    ["RSA generate hash", FALSY, function (v) { return subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: e, hash: v }, false, ["sign"]); }],
    ["RSA generate modulusLength", FALSY, function (v) { return subtle.generateKey({ name: "RSA-PSS", modulusLength: v, publicExponent: e, hash: "SHA-256" }, false, ["sign"]); }],
    ["RSA generate publicExponent", FALSY, function (v) { return subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: v, hash: "SHA-256" }, false, ["sign"]); }],
    ["HMAC generate length", FALSY, function (v) { return subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: v }, false, ["sign"]); }],
    ["EC import namedCurve", FALSY, function (v) { return subtle.importKey("spki", ecSpki, { name: "ECDSA", namedCurve: v }, false, ["verify"]); }],
    ["RSA-PSS sign saltLength", NOT_ZERO.concat(["20", -1, -2, 1.5, NaN]), function (v) { return subtle.sign({ name: "RSA-PSS", saltLength: v }, pss.privateKey, data); }],
    ["RSA-PSS verify saltLength", NOT_ZERO.concat(["20", -1, -2, 1.5, NaN]), function (v) { return subtle.verify({ name: "RSA-PSS", saltLength: v }, pss.publicKey, pssSig, data); }],
    ["RSA-OAEP label", FALSY, function (v) { return subtle.encrypt({ name: "RSA-OAEP", label: v }, oaep.publicKey, data); }],
    ["AES-GCM additionalData", FALSY, function (v) { return subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: v }, gcm, data); }],
    ["AES-GCM encrypt tagLength", FALSY.concat([33, "128"]), function (v) { return subtle.encrypt({ name: "AES-GCM", iv: iv, tagLength: v }, gcm, data); }],
    ["AES-GCM decrypt tagLength", FALSY.concat([33, "128"]), function (v) { return subtle.decrypt({ name: "AES-GCM", iv: iv, tagLength: v }, gcm, Buffer.alloc(40)); }],
    ["HKDF info", FALSY, function (v) { return subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: v }, hk, 256); }],
    ["KMAC customization", FALSY, function (v) { return subtle.sign({ name: "KMAC128", outputLength: 256, customization: v }, kmac, data); }],
    ["Ed448 context", FALSY, function (v) { return subtle.sign(withMember({ name: "Ed448" }, "context", v), ed448.privateKey, data); }],
    ["ML-DSA context", FALSY, function (v) { return subtle.sign(withMember({ name: "ML-DSA-44" }, "context", v), mldsa.privateKey, data); }],
  ];
  var accepted = [];
  for (var i = 0; i < rows.length; i++) {
    for (var j = 0; j < rows[i][1].length; j++) {
      var v = rows[i][1][j];
      var got = await codeOf(rows[i][2].bind(null, v));
      if (typeof got !== "string" || got.indexOf("webcrypto/") !== 0) accepted.push(rows[i][0] + "=" + (typeof v === "string" ? JSON.stringify(v) : String(v)) + ":" + got);
    }
  }
  check("FM1: a falsy or out-of-range member is refused with a webcrypto code rather than read as absent (" + accepted.join(", ") + ")",
    accepted.length === 0);
  // An omitted member, and one that is `undefined`, still take their defaults.
  var omitted = [
    await codeOf(function () { return subtle.sign({ name: "RSA-PSS", saltLength: undefined }, pss.privateKey, data); }),
    await codeOf(function () { return subtle.sign({ name: "RSA-PSS", saltLength: 0 }, pss.privateKey, data); }),
    await codeOf(function () { return subtle.encrypt({ name: "RSA-OAEP", label: undefined }, oaep.publicKey, data); }),
    await codeOf(function () { return subtle.encrypt({ name: "RSA-OAEP", label: Buffer.alloc(0) }, oaep.publicKey, data); }),
    await codeOf(function () { return subtle.encrypt({ name: "AES-GCM", iv: iv, tagLength: undefined, additionalData: undefined }, gcm, data); }),
    await codeOf(function () { return subtle.sign({ name: "Ed448", context: undefined }, ed448.privateKey, data); }),
    await codeOf(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: undefined }, false, ["sign"]); }),
  ];
  check("FM2: an undefined member takes its default, and a saltLength of 0 is a salt length (" + omitted.join(", ") + ")",
    omitted.every(function (c) { return c === "NO-THROW"; }));
  var long = [];
  for (var pair of [["Ed448", ed448], ["ML-DSA-44", mldsa]]) {
    long.push(await codeOf(function () { return subtle.sign({ name: pair[0], context: Buffer.alloc(256) }, pair[1].privateKey, data); }));
  }
  check("FM3: a signature context over 255 octets is webcrypto/operation (" + long.join(", ") + ")",
    long.every(function (c) { return c === "webcrypto/operation"; }));
}
TESTS.push(testFalsyMembersAreValues);

// A key's `algorithm` states what the key was made with: the registered hash name whatever letter
// case the caller wrote, and the publicExponent generateKey used when none was given.
async function testKeyAlgorithmReportsWhatWasUsed() {
  var spki = require("node:crypto").generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" });
  var pss = await subtle.generateKey({ name: "RSA-PSS", hash: "sha-256" }, true, ["sign", "verify"]);
  var hmac = await subtle.generateKey({ name: "HMAC", hash: { name: "sha-384" } }, true, ["sign"]);
  var hmacIn = await subtle.importKey("raw", Buffer.alloc(32, 1), { name: "HMAC", hash: "Sha-512" }, true, ["sign"]);
  var rsaIn = await subtle.importKey("spki", spki, { name: "RSA-PSS", hash: "sha3-256" }, true, ["verify"]);
  var names = [pss.publicKey, pss.privateKey, hmac, hmacIn, rsaIn].map(function (k) { return k.algorithm.hash.name; });
  check("KA1: a key reports its hash under the registered name (" + names.join(", ") + ")",
    names.join() === "SHA-256,SHA-256,SHA-384,SHA-512,SHA3-256");
  var exp = pss.publicKey.algorithm.publicExponent;
  check("KA2: an RSA key generated with no publicExponent reports 65537 (" + (exp && Buffer.from(exp).toString("hex")) + ")",
    exp instanceof Uint8Array && Buffer.from(exp).toString("hex") === "010001");
  // The exponent is the key's, so writing to the array the caller passed does not change the report.
  var three = new Uint8Array([3]);
  var small = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 1024, publicExponent: three, hash: "SHA-256" }, true, ["sign", "verify"]);
  three[0] = 7;
  var a = rsaIn.algorithm;
  check("KA3: a generated or imported RSA key reports its own modulus length and exponent (" + a.modulusLength + ")",
    Buffer.from(small.publicKey.algorithm.publicExponent).toString("hex") === "03" && small.privateKey.algorithm.modulusLength === 1024 &&
    a.modulusLength === 2048 && a.publicExponent instanceof Uint8Array && Buffer.from(a.publicExponent).toString("hex") === "010001");
}
TESTS.push(testKeyAlgorithmReportsWhatWasUsed);

// W3C RSA generateKey: a generation that fails is an OperationError.
async function testRsaGenerationFailureIsTyped() {
  var got = [];
  for (var e of [[0], [1], [4]]) {
    got.push(await codeOf((function (x) {
      return function () { return subtle.generateKey({ name: "RSA-PSS", hash: "SHA-256", modulusLength: 1024, publicExponent: new Uint8Array(x) }, true, ["sign"]); };
    })(e)));
  }
  check("RG1: an RSA publicExponent no key can use is webcrypto/operation (" + got.join(", ") + ")",
    got.every(function (c) { return c === "webcrypto/operation"; }));
}
TESTS.push(testRsaGenerationFailureIsTyped);

// A hash is a string or an object with a name, as an algorithm is: a function is neither, and its
// name is not read.
async function testFunctionHashIsRefused() {
  var reads = 0;
  function h() {}
  Object.defineProperty(h, "name", { get: function () { return reads++ ? "SHA-512" : "SHA-1"; } });
  var base = await subtle.importKey("raw", Buffer.alloc(16, 1), "PBKDF2", false, ["deriveKey"]);
  var got = [
    await codeOf(function () { return subtle.generateKey({ name: "HMAC", hash: h }, true, ["sign"]); }),
    await codeOf(function () { return subtle.importKey("raw", Buffer.alloc(16, 1), { name: "HMAC", hash: h }, true, ["sign"]); }),
    await codeOf(function () {
      return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.alloc(8), iterations: 1 }, base, { name: "HMAC", hash: h }, true, ["sign"]);
    }),
  ];
  check("FH1: a function given as a hash is webcrypto/syntax and its name is not read (" + got.join(", ") + "; " + reads + " reads)",
    got.every(function (c) { return c === "webcrypto/syntax"; }) && reads === 0);
}
TESTS.push(testFunctionHashIsRefused);

async function run() {
  for (var i = 0; i < TESTS.length; i++) await TESTS[i]();
}

module.exports = { run: run, TESTS: TESTS, mint: mint, kmacParams: kmacParams };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); process.exit(0); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack) || e); process.exit(1); }
  );
}
