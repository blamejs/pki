// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- keys as bare bytes, with no ASN.1 wrapper.
 *
 * `pki.key.import` / `pki.key.export` read and write `raw-public`, `raw-private` and `raw-seed`
 * (RFC 9881 sec. 4 and 6, RFC 9935 sec. 4 and 6, RFC 9909 sec. 7, RFC 8410 sec. 7, RFC 5480
 * sec. 2.2, RFC 5915 sec. 3), and `pki.webcrypto.subtle` reads and writes the formats the WICG
 * "Modern Algorithms in the Web Cryptography API" draft names. The bytes carry no parameter set,
 * so every import names its algorithm.
 *
 * The D group pins the import doors every format shares: an elliptic-curve scalar outside
 * [1, n - 1] (SEC 1 v2 sec. 3.2), a hybrid 0x06 / 0x07 point (RFC 5480 sec. 2.2), and an ML-DSA
 * PKCS#8 whose privateKey is not the RFC 9881 sec. 6 CHOICE.
 */

var fs = require("node:fs");
var path = require("node:path");
var crypto = require("node:crypto");
var helpers = require("../helpers");
var detached = require("../helpers/detached-bytes");
var pki = helpers.pki;
var keyLib = require("../../lib/key.js");
var check = helpers.check;
var subtle = pki.webcrypto.subtle;
var b = pki.asn1.build;
function O(n) { return pki.oid.byName(n); }

async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.name; } }
async function errOf(fn) { try { await fn(); return null; } catch (e) { return e; } }

var MSG = Buffer.from("raw key formats");

var P256_N = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
var P384_N = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
var P521_N = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
function hexPlus(hex, k) {
  var v = BigInt("0x" + hex) + BigInt(k);
  var h = v.toString(16);
  while (h.length < hex.length) h = "0" + h;
  return Buffer.from(h, "hex");
}

/* ---- the families, each with the private format it carries ---------------------------------- */
var FAMILIES = [
  { label: "ML-DSA-44", alg: { name: "ML-DSA-44" }, node: "ml-dsa-44", priv: "raw-seed", use: "sign" },
  { label: "ML-DSA-65", alg: { name: "ML-DSA-65" }, node: "ml-dsa-65", priv: "raw-seed", use: "sign" },
  { label: "ML-DSA-87", alg: { name: "ML-DSA-87" }, node: "ml-dsa-87", priv: "raw-seed", use: "sign" },
  { label: "ML-KEM-512", alg: { name: "ML-KEM-512" }, node: "ml-kem-512", priv: "raw-seed", use: "kem" },
  { label: "ML-KEM-768", alg: { name: "ML-KEM-768" }, node: "ml-kem-768", priv: "raw-seed", use: "kem" },
  { label: "ML-KEM-1024", alg: { name: "ML-KEM-1024" }, node: "ml-kem-1024", priv: "raw-seed", use: "kem" },
  { label: "SLH-DSA-SHA2-128S", alg: { name: "SLH-DSA-SHA2-128S" }, node: "slh-dsa-sha2-128s", priv: "raw-private", use: "sign" },
  { label: "SLH-DSA-SHAKE-256F", alg: { name: "SLH-DSA-SHAKE-256F" }, node: "slh-dsa-shake-256f", priv: "raw-private", use: "sign" },
  { label: "Ed25519", alg: { name: "Ed25519" }, node: "ed25519", priv: "raw-private", use: "sign" },
  { label: "Ed448", alg: { name: "Ed448" }, node: "ed448", priv: "raw-private", use: "sign" },
  { label: "X25519", alg: { name: "X25519" }, node: "x25519", priv: "raw-private", use: "derive", bits: 256 },
  { label: "X448", alg: { name: "X448" }, node: "x448", priv: "raw-private", use: "derive", bits: 448 },
  { label: "P-256", alg: { name: "ECDSA", namedCurve: "P-256" }, node: "ec", curve: "P-256", priv: "raw-private", use: "ecdsa", hash: "SHA-256" },
  { label: "P-384", alg: { name: "ECDSA", namedCurve: "P-384" }, node: "ec", curve: "P-384", priv: "raw-private", use: "ecdsa", hash: "SHA-384" },
  { label: "P-521", alg: { name: "ECDSA", namedCurve: "P-521" }, node: "ec", curve: "P-521", priv: "raw-private", use: "ecdsa", hash: "SHA-512" },
];
function nodePair(f) {
  return f.node === "ec" ? crypto.generateKeyPairSync("ec", { namedCurve: f.curve }) : crypto.generateKeyPairSync(f.node);
}

/* ---- Group A: pki.key raw import ------------------------------------------------------------ */
async function testRoundTripEveryFamily() {
  for (var i = 0; i < FAMILIES.length; i++) {
    var f = FAMILIES[i];
    var kp = nodePair(f);
    var pubRaw = kp.publicKey.export({ format: "raw-public" });
    var privRaw = kp.privateKey.export({ format: f.priv });
    var pub = await pki.key.import(pubRaw, { format: "raw-public", algorithm: f.alg, extractable: true });
    var priv = await pki.key.import(privRaw, { format: f.priv, algorithm: f.alg, extractable: true });
    check("A1. " + f.label + " raw-public imports as a public key and exports to the same bytes",
      pub.type === "public" && (await pki.key.export(pub, { format: "raw-public" })).equals(pubRaw));
    check("A1. " + f.label + " " + f.priv + " imports as a private key and exports to the same bytes",
      priv.type === "private" && (await pki.key.export(priv, { format: f.priv })).equals(privRaw));
    var works;
    if (f.use === "sign" || f.use === "ecdsa") {
      var alg = f.use === "ecdsa" ? { name: "ECDSA", hash: f.hash } : f.alg;
      var sig = Buffer.from(await subtle.sign(alg, priv, MSG));
      var nodeOk = f.use === "ecdsa"
        ? crypto.verify(f.hash.replace("-", "").toLowerCase(), MSG, { key: kp.publicKey, dsaEncoding: "ieee-p1363" }, sig)
        : crypto.verify(null, MSG, kp.publicKey, sig);
      works = nodeOk && (await subtle.verify(alg, pub, sig, MSG)) === true;
    } else if (f.use === "kem") {
      var enc = await subtle.encapsulateBits(f.alg, pub);
      var ss = Buffer.from(await subtle.decapsulateBits(f.alg, priv, enc.ciphertext));
      works = ss.equals(Buffer.from(enc.sharedKey)) &&
        crypto.decapsulate(kp.privateKey, Buffer.from(enc.ciphertext)).equals(ss);
    } else {
      var bits = Buffer.from(await subtle.deriveBits({ name: f.alg.name, public: pub }, priv, f.bits));
      works = bits.equals(crypto.diffieHellman({ privateKey: kp.privateKey, publicKey: kp.publicKey }));
    }
    check("A1. " + f.label + " the imported pair does the work the original pair does", works === true);
  }
}

async function testAlgorithmIsRequired() {
  var kp = crypto.generateKeyPairSync("ed25519");
  var raw = kp.publicKey.export({ format: "raw-public" });
  check("A2. a raw import without opts.algorithm is refused",
    (await codeOf(function () { return pki.key.import(raw, { format: "raw-public" }); })) === "key/bad-input");
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  check("A2. an elliptic-curve raw import without a namedCurve is refused",
    (await codeOf(function () {
      return pki.key.import(ec.publicKey.export({ format: "raw-public" }), { format: "raw-public", algorithm: { name: "ECDSA" } });
    })) === "key/bad-input");

  // A seed names no parameter set (FIPS 203 sec. 5.1, RFC 9881 sec. 6): the same 32 bytes are two
  // different keys under two parameter sets.
  var seed = crypto.randomBytes(32);
  var k44 = await pki.key.import(seed, { format: "raw-seed", algorithm: { name: "ML-DSA-44" }, extractable: true });
  var k65 = await pki.key.import(seed, { format: "raw-seed", algorithm: { name: "ML-DSA-65" }, extractable: true });
  var p44 = await pki.key.export(await pki.key.import(await pki.key.publicFromPrivate(k44), { extractable: true }), { format: "raw-public" });
  var p65 = await pki.key.export(await pki.key.import(await pki.key.publicFromPrivate(k65), { extractable: true }), { format: "raw-public" });
  check("A3. one seed imported under two ML-DSA parameter sets is two different keys",
    p44.length === 1312 && p65.length === 1952);
}

async function testLengthIsCheckedFirst() {
  var cases = [
    ["raw-public", { name: "ML-DSA-65" }, 1952], ["raw-seed", { name: "ML-DSA-65" }, 32],
    ["raw-public", { name: "ML-KEM-768" }, 1184], ["raw-seed", { name: "ML-KEM-768" }, 64],
    ["raw-public", { name: "SLH-DSA-SHA2-128S" }, 32], ["raw-private", { name: "SLH-DSA-SHA2-128S" }, 64],
    ["raw-public", { name: "Ed25519" }, 32], ["raw-private", { name: "Ed448" }, 57],
    ["raw-public", { name: "X448" }, 56], ["raw-private", { name: "X25519" }, 32],
    ["raw-private", { name: "ECDSA", namedCurve: "P-384" }, 48],
  ];
  for (var i = 0; i < cases.length; i++) {
    var c = cases[i];
    for (var delta of [-1, 1]) {
      var e = await errOf((function (cc, d) {
        return function () { return pki.key.import(Buffer.alloc(cc[2] + d, 1), { format: cc[0], algorithm: cc[1] }); };
      })(c, delta));
      check("A4. " + c[1].name + " " + c[0] + " of " + (c[2] + delta) + " bytes is refused naming " + c[2],
        e !== null && e.code === "key/bad-input" && e.message.indexOf(String(c[2])) !== -1);
    }
  }
}

async function testEcScalarRange() {
  var cases = [
    ["P-256", Buffer.alloc(32)], ["P-256", hexPlus(P256_N, 0)], ["P-256", hexPlus(P256_N, 1)],
    ["P-256", Buffer.alloc(32, 0xff)], ["P-384", hexPlus(P384_N, 0)], ["P-521", hexPlus(P521_N, 0)],
  ];
  for (var i = 0; i < cases.length; i++) {
    var c = cases[i];
    check("A5. " + c[0] + " raw-private scalar " + c[1].toString("hex").slice(0, 8) + "... outside [1, n - 1] is refused",
      (await codeOf((function (cc) {
        return function () { return pki.key.import(cc[1], { format: "raw-private", algorithm: { name: "ECDSA", namedCurve: cc[0] } }); };
      })(c))) === "key/bad-input");
  }
  check("A5. CONTROL n - 1 on P-256 imports",
    (await codeOf(function () {
      return pki.key.import(hexPlus(P256_N, -1), { format: "raw-private", algorithm: { name: "ECDSA", namedCurve: "P-256" } });
    })) === "NO-THROW");
}

function hybridPoints(curve) {
  var out = {};
  while (!out[6] || !out[7]) {
    var pt = crypto.generateKeyPairSync("ec", { namedCurve: curve }).publicKey.export({ format: "raw-public" });
    var h = crypto.ECDH.convertKey(pt, curve, undefined, undefined, "hybrid");
    out[h[0]] = { hybrid: h, plain: pt };
  }
  return out;
}

async function testEcPointForm() {
  var hy = hybridPoints("prime256v1");
  var alg = { name: "ECDSA", namedCurve: "P-256" };
  for (var form of [6, 7]) {
    check("A6. a raw-public P-256 point in the hybrid form 0x0" + form + " is refused",
      (await codeOf((function (p) { return function () { return pki.key.import(p, { format: "raw-public", algorithm: alg }); }; })(hy[form].hybrid))) === "key/bad-input");
  }
  for (var lead of [0x00, 0x05]) {
    var bad = Buffer.from(hy[6].plain); bad[0] = lead;
    check("A6. a raw-public P-256 point whose first octet is 0x0" + lead + " is refused",
      (await codeOf((function (p) { return function () { return pki.key.import(p, { format: "raw-public", algorithm: alg }); }; })(bad))) === "key/bad-input");
  }
  var compressed = crypto.ECDH.convertKey(hy[6].plain, "prime256v1", undefined, undefined, "compressed");
  var fromCompressed = await pki.key.import(compressed, { format: "raw-public", algorithm: alg, extractable: true });
  check("A6. a compressed point imports (RFC 5480 sec. 2.2 MAY) and exports uncompressed",
    (await pki.key.export(fromCompressed, { format: "raw-public" })).equals(hy[6].plain));
}

async function testFormatFamilyMatrix() {
  var seed = crypto.randomBytes(32);
  var pairs = [
    ["raw-seed", { name: "Ed25519" }, 32], ["raw-seed", { name: "ECDSA", namedCurve: "P-256" }, 32],
    ["raw-seed", { name: "SLH-DSA-SHA2-128S" }, 32], ["raw-private", { name: "ML-DSA-44" }, 32],
    ["raw-private", { name: "ML-KEM-512" }, 64],
  ];
  for (var i = 0; i < pairs.length; i++) {
    var p = pairs[i];
    check("A7. " + p[0] + " is not a format of " + p[1].name,
      (await codeOf((function (pp) { return function () { return pki.key.import(Buffer.alloc(pp[2], 7), { format: pp[0], algorithm: pp[1] }); }; })(p))) === "key/bad-input");
  }
  check("A7. any raw format with RSA is an unsupported key",
    (await codeOf(function () { return pki.key.import(seed, { format: "raw-public", algorithm: { name: "RSA-PSS", hash: "SHA-256" } }); })) === "key/unsupported-key");
  // The algorithm has no raw form with or without its other members, so no member is asked for.
  var noForm = [];
  for (var a of ["RSA-PSS", "RSA-OAEP", "RSASSA-PKCS1-v1_5", "HMAC", { name: "RSA-PSS" }]) {
    for (var f of ["raw-public", "raw-private"]) {
      noForm.push(await codeOf((function (al, fm) { return function () { return pki.key.import(seed, { format: fm, algorithm: al }); }; })(a, f)));
    }
  }
  check("A7b. a raw format with an algorithm that has none is key/unsupported-key without a hash (" + noForm.join(", ") + ")",
    noForm.every(function (c) { return c === "key/unsupported-key"; }));
}

async function testCheckAndUseIsOneRead() {
  var kp = crypto.generateKeyPairSync("ed25519");
  var raw = kp.publicKey.export({ format: "raw-public" });
  var alg = { name: "Ed25519" };
  async function rawOf(input) {
    return pki.key.export(await pki.key.import(input, { format: "raw-public", algorithm: alg, extractable: true }), { format: "raw-public" });
  }
  var ab = new ArrayBuffer(32); new Uint8Array(ab).set(raw);
  check("A9. an ArrayBuffer imports", (await rawOf(ab)).equals(raw));
  check("A9. a DataView imports", (await rawOf(new DataView(ab))).equals(raw));
  var other = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "raw-public" });
  var steered = new Uint8Array(raw);
  steered.subarray = function () { return other; };
  steered.slice = function () { return other; };
  check("A9. a view whose own subarray / slice answer other bytes imports the bytes it holds",
    (await rawOf(steered)).equals(raw));
  var shared = new Uint8Array(new SharedArrayBuffer(32)); shared.set(raw);
  check("A9. a view over shared memory is refused",
    (await codeOf(function () { return pki.key.import(shared, { format: "raw-public", algorithm: alg }); })) === "key/bad-input");
  check("A9. a detached buffer is refused",
    (await codeOf(function () { return pki.key.import(detached.detachedUint8(raw), { format: "raw-public", algorithm: alg }); })) === "key/bad-input");
  check("A9. a string is refused",
    (await codeOf(function () { return pki.key.import(raw.toString("hex"), { format: "raw-public", algorithm: alg }); })) === "key/bad-input");
}

/* ---- Group B: pki.key raw export ------------------------------------------------------------ */
var KEM_FIX = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "mlkem", "rfc9935-appc.json"), "utf8")).vectors;
function kemFx(n) { return Buffer.from(KEM_FIX[n].derHex, "hex"); }
var DSA_FIX = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "mldsa", "rfc9881-appc.json"), "utf8")).vectors;
var DSA44_BOTH = Buffer.from(DSA_FIX["mldsa44-both"].pem.slice(1, -1).join(""), "base64");
var DSA44_SEED = Buffer.alloc(32); for (var si = 0; si < 32; si++) DSA44_SEED[si] = si;
var DSA44_EXPANDED = pki.asn1.read.octetString(pki.asn1.decode(pki.asn1.read.octetString(pki.asn1.decode(DSA44_BOTH).children[2])).children[1]);
function mlDsaP8(set, inner) {
  return b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-dsa-" + set))]), b.octetString(inner)]);
}

async function testRawExport() {
  var kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("B1. raw-public of a private key is refused",
    (await codeOf(function () { return pki.key.export(kp.privateKey, { format: "raw-public" }); })) === "key/bad-input");
  check("B1. raw-private of a public key is refused",
    (await codeOf(function () { return pki.key.export(kp.publicKey, { format: "raw-private" }); })) === "key/bad-input");
  check("B1. raw-seed of a public key is refused",
    (await codeOf(function () { return pki.key.export(kp.publicKey, { format: "raw-seed" }); })) === "key/bad-input");

  var kemExpanded = await pki.key.import(kemFx("mlkem512-expanded"), { extractable: true });
  check("B2. raw-seed of an ML-KEM key imported from the expandedKey form is an unsupported key",
    (await codeOf(function () { return pki.key.export(kemExpanded, { format: "raw-seed" }); })) === "key/unsupported-key");
  var dsaExpanded = await pki.key.import(mlDsaP8(44, b.octetString(DSA44_EXPANDED)), { extractable: true });
  check("B2. raw-seed of an ML-DSA key imported from the expandedKey form is an unsupported key",
    (await codeOf(function () { return pki.key.export(dsaExpanded, { format: "raw-seed" }); })) === "key/unsupported-key");

  var dsaBoth = await pki.key.import(DSA44_BOTH, { extractable: true });
  check("B3. raw-seed of the RFC 9881 C.1.1.3 both-format key is its seed",
    (await pki.key.export(dsaBoth, { format: "raw-seed" })).equals(DSA44_SEED));
  var kemBothNode = pki.asn1.decode(pki.asn1.read.octetString(pki.asn1.decode(kemFx("mlkem512-both")).children[2]));
  var kemBoth = await pki.key.import(kemFx("mlkem512-both"), { extractable: true });
  check("B3. raw-seed of the RFC 9935 C.1 both-format key is the seed field",
    (await pki.key.export(kemBoth, { format: "raw-seed" })).equals(pki.asn1.read.octetString(kemBothNode.children[0])));
  var kemSeedInner = pki.asn1.read.octetString(pki.asn1.decode(kemFx("mlkem512-seed")).children[2]);
  var kemSeed = await pki.key.import(kemFx("mlkem512-seed"), { extractable: true });
  check("B3. raw-seed of the RFC 9935 C.1 seed-format key is the [0] content",
    (await pki.key.export(kemSeed, { format: "raw-seed" })).equals(kemSeedInner.subarray(2)));

  var sealed = await pki.key.import(crypto.generateKeyPairSync("ed25519").privateKey.export({ format: "raw-private" }),
    { format: "raw-private", algorithm: { name: "Ed25519" } });
  var sealedDer = await codeOf(function () { return pki.key.export(sealed); });
  check("B4. a non-extractable key is refused the way the DER export refuses it",
    sealedDer !== "NO-THROW" && (await codeOf(function () { return pki.key.export(sealed, { format: "raw-private" }); })) === sealedDer);

  var foreign = await crypto.webcrypto.subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var fPub = await pki.key.export(foreign.publicKey, { format: "raw-public" });
  var fSeed = await pki.key.export(foreign.privateKey, { format: "raw-seed" });
  check("B5. a key from node's own WebCrypto exports raw-public and raw-seed",
    fPub.equals(Buffer.from(await crypto.webcrypto.subtle.exportKey("raw-public", foreign.publicKey))) &&
    fSeed.equals(Buffer.from(await crypto.webcrypto.subtle.exportKey("raw-seed", foreign.privateKey))));

  for (var curve of [["P-256", 65], ["P-384", 97], ["P-521", 133]]) {
    var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: curve[0] }, true, ["sign", "verify"]);
    var pt = await pki.key.export(ec.publicKey, { format: "raw-public" });
    check("B6. " + curve[0] + " raw-public exports the uncompressed point", pt.length === curve[1] && pt[0] === 0x04);
  }
  var rsa = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  check("B7. raw-public of an RSA key is an unsupported key",
    (await codeOf(function () { return pki.key.export(rsa.publicKey, { format: "raw-public" }); })) === "key/unsupported-key");
  check("B7. raw-seed of an Ed25519 key is refused, as its import is",
    (await codeOf(function () { return pki.key.export(kp.privateKey, { format: "raw-seed" }); })) === "key/bad-input");
  var mldsa = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var e = await errOf(function () { return pki.key.export(mldsa.privateKey, { format: "raw-private" }); });
  check("B7. raw-private of an ML-DSA key is refused naming raw-seed",
    e !== null && e.code === "key/bad-input" && e.message.indexOf("raw-seed") !== -1);
  var x448 = await subtle.generateKey({ name: "X448" }, true, ["deriveBits"]);
  check("B7. raw-private of an X448 key exports the 56-octet key",
    (await pki.key.export(x448.privateKey, { format: "raw-private" })).length === 56);
}

/* ---- Group C: pki.webcrypto.subtle ---------------------------------------------------------- */
async function testSubtleFormats() {
  var seed = crypto.randomBytes(64);
  var k = await subtle.importKey("raw-seed", seed, { name: "ML-KEM-768" }, true, ["decapsulateBits"]);
  check("C1. raw-seed imports an ML-KEM-768 private key", k.type === "private" &&
    Buffer.from(await subtle.exportKey("raw-seed", k)).equals(seed));
  check("C1. raw-seed with an encapsulate usage is a syntax error",
    (await codeOf(function () { return subtle.importKey("raw-seed", seed, { name: "ML-KEM-768" }, true, ["encapsulateBits"]); })) === "webcrypto/syntax");
  check("C1. a 63-byte ML-KEM seed is a data error",
    (await codeOf(function () { return subtle.importKey("raw-seed", seed.subarray(1), { name: "ML-KEM-768" }, true, ["decapsulateBits"]); })) === "webcrypto/data");

  var pair = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  check("C2. raw-seed of a public key is an invalid access",
    (await codeOf(function () { return subtle.exportKey("raw-seed", pair.publicKey); })) === "webcrypto/invalid-access");
  check("C2. raw-public of a private key is an invalid access",
    (await codeOf(function () { return subtle.exportKey("raw-public", pair.privateKey); })) === "webcrypto/invalid-access");
  check("C3. raw-public of an ML-KEM-768 public key is the 1184-byte encapsulation key",
    (await subtle.exportKey("raw-public", pair.publicKey)).byteLength === 1184);
  check("C3. raw on an ML-KEM key stays unsupported, since the alias covers the algorithms WebCrypto already had",
    (await codeOf(function () { return subtle.exportKey("raw", pair.publicKey); })) === "webcrypto/not-supported");

  var slh = crypto.generateKeyPairSync("slh-dsa-shake-128f");
  var slhPriv = slh.privateKey.export({ format: "raw-private" });
  var sk = await subtle.importKey("raw-private", slhPriv, { name: "SLH-DSA-SHAKE-128F" }, false, ["sign"]);
  var sig = Buffer.from(await subtle.sign({ name: "SLH-DSA-SHAKE-128F" }, sk, MSG));
  check("C4. SLH-DSA raw-private imports a key that signs", crypto.verify(null, MSG, slh.publicKey, sig) === true);
  check("C4. an SLH-DSA raw-private of 4n - 1 bytes is a data error",
    (await codeOf(function () { return subtle.importKey("raw-private", slhPriv.subarray(1), { name: "SLH-DSA-SHAKE-128F" }, false, ["sign"]); })) === "webcrypto/data");
  check("C4. SLH-DSA raw-private with a verify usage is a syntax error",
    (await codeOf(function () { return subtle.importKey("raw-private", slhPriv, { name: "SLH-DSA-SHAKE-128F" }, false, ["verify"]); })) === "webcrypto/syntax");

  var aes = crypto.randomBytes(32);
  var a1 = await subtle.importKey("raw-secret", aes, { name: "AES-GCM" }, true, ["encrypt"]);
  var h1 = await subtle.importKey("raw-secret", aes, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("C5. raw-secret imports and exports an AES and an HMAC key as raw does",
    Buffer.from(await subtle.exportKey("raw-secret", a1)).equals(aes) && Buffer.from(await subtle.exportKey("raw", h1)).equals(aes) &&
    a1.algorithm.length === 256 && h1.algorithm.hash.name === "SHA-256");
  check("C5. raw-secret of an asymmetric algorithm is unsupported",
    (await codeOf(function () { return subtle.importKey("raw-secret", aes, { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/not-supported");

  var ed = crypto.generateKeyPairSync("ed25519");
  check("C6. raw-private for Ed25519 is not a WebCrypto format",
    (await codeOf(function () { return subtle.importKey("raw-private", ed.privateKey.export({ format: "raw-private" }), { name: "Ed25519" }, true, ["sign"]); })) === "webcrypto/not-supported");
  var edPub = ed.publicKey.export({ format: "raw-public" });
  var viaAlias = await subtle.importKey("raw-public", edPub, { name: "Ed25519" }, true, ["verify"]);
  check("C7. raw-public is raw for Ed25519, both ways",
    Buffer.from(await subtle.exportKey("raw", viaAlias)).equals(edPub) &&
    Buffer.from(await subtle.exportKey("raw-public", viaAlias)).equals(edPub));
  var ecPt = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey.export({ format: "raw-public" });
  var ecViaAlias = await subtle.importKey("raw-public", ecPt, { name: "ECDH", namedCurve: "P-384" }, true, []);
  check("C7. raw-public is raw for an ECDH key",
    Buffer.from(await subtle.exportKey("raw", ecViaAlias)).equals(ecPt) && ecViaAlias.algorithm.namedCurve === "P-384");
}

/* ---- Group C2: the remaining refusals of the raw doors ------------------------------------- */
async function testRawRefusalsReachEveryArm() {
  // FIPS 203 sec. 7.2 modulus check: 1184 octets of 0xff is the right length and not an
  // encapsulation key, and node refuses it.
  var notEk = Buffer.alloc(1184, 0xff);
  check("C8. an ML-KEM-768 raw-public that fails the modulus check is key/bad-input at pki.key",
    (await codeOf(function () { return pki.key.import(notEk, { format: "raw-public", algorithm: "ML-KEM-768" }); })) === "key/bad-input");
  check("C8. and webcrypto/data at subtle",
    (await codeOf(function () { return subtle.importKey("raw-public", notEk, { name: "ML-KEM-768" }, true, ["encapsulateBits"]); })) === "webcrypto/data");
  check("C8. raw-public of a secret-key algorithm is unsupported",
    (await codeOf(function () { return subtle.importKey("raw-public", Buffer.alloc(32), { name: "AES-GCM" }, true, ["encrypt"]); })) === "webcrypto/not-supported");
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  check("C8. raw-secret of a public key is unsupported",
    (await codeOf(function () { return subtle.exportKey("raw-secret", ed.publicKey); })) === "webcrypto/not-supported");
  check("C8. raw-private of an Ed25519 key is not a WebCrypto export",
    (await codeOf(function () { return subtle.exportKey("raw-private", ed.privateKey); })) === "webcrypto/not-supported");
  check("C8. raw of an RSA public key stays unsupported",
    (await codeOf(async function () {
      var rsa = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
      return subtle.exportKey("raw", rsa.publicKey);
    })) === "webcrypto/not-supported");
  check("C8. a raw import whose usages are not an array is refused",
    (await codeOf(function () { return pki.key.import(crypto.randomBytes(32), { format: "raw-seed", algorithm: "ML-DSA-44", usages: "sign" }); })) === "key/bad-input");
  check("C8. an algorithm that is not a WebCrypto algorithm name is refused at pki.key",
    (await codeOf(function () { return pki.key.import(crypto.randomBytes(32), { format: "raw-seed", algorithm: { nope: 1 } }); })) === "key/bad-input");
  check("C8. a subtle raw import whose usages are not an array is a syntax error",
    (await codeOf(function () { return subtle.importKey("raw-seed", crypto.randomBytes(32), { name: "ML-DSA-44" }, true, "sign"); })) === "webcrypto/syntax");
  var shortPt = await errOf(function () { return pki.key.import(Buffer.alloc(40, 4), { format: "raw-public", algorithm: { name: "ECDH", namedCurve: "P-256" } }); });
  check("C8. a P-256 raw-public of the wrong length names both point lengths at pki.key",
    shortPt !== null && shortPt.code === "key/bad-input" && shortPt.message.indexOf("65") !== -1 && shortPt.message.indexOf("33") !== -1);
  for (var slh of [["SLH-DSA-SHA2-192F", 48, 96], ["SLH-DSA-SHAKE-256S", 64, 128]]) {
    check("C8. " + slh[0] + " takes a " + slh[1] + "-octet public key and a " + slh[2] + "-octet private key",
      (await codeOf((function (s) { return function () { return pki.key.import(Buffer.alloc(s[1] + 1), { format: "raw-public", algorithm: s[0] }); }; })(slh))) === "key/bad-input" &&
      (await codeOf((function (s) { return function () { return pki.key.import(Buffer.alloc(s[2] - 1), { format: "raw-private", algorithm: s[0] }); }; })(slh))) === "key/bad-input");
  }
  var slh192 = crypto.generateKeyPairSync("slh-dsa-sha2-192f");
  var pub192 = slh192.publicKey.export({ format: "raw-public" });
  check("C8. an SLH-DSA-SHA2-192F raw-public of 48 octets imports",
    (await pki.key.export(await pki.key.import(pub192, { format: "raw-public", algorithm: "SLH-DSA-SHA2-192F", extractable: true }), { format: "raw-public" })).equals(pub192));
}

/* ---- Group C3: the usages a raw public key may carry ---------------------------------------- */
async function testRawPublicUsages() {
  var dsaPub = crypto.generateKeyPairSync("ml-dsa-44").publicKey.export({ format: "raw-public" });
  var kemPub = crypto.generateKeyPairSync("ml-kem-768").publicKey.export({ format: "raw-public" });
  var slhPub = crypto.generateKeyPairSync("slh-dsa-shake-128f").publicKey.export({ format: "raw-public" });
  var refused = [
    ["ML-DSA-44", dsaPub, "sign"], ["ML-KEM-768", kemPub, "decapsulateBits"],
    ["ML-KEM-768", kemPub, "verify"], ["SLH-DSA-SHAKE-128F", slhPub, "sign"],
  ];
  for (var r of refused) {
    check("C9. a " + r[0] + " raw-public with a " + r[2] + " usage is a syntax error at subtle",
      (await codeOf((function (x) { return function () { return subtle.importKey("raw-public", x[1], { name: x[0] }, true, [x[2]]); }; })(r))) === "webcrypto/syntax");
    check("C9. and key/bad-input at pki.key",
      (await codeOf((function (x) { return function () { return pki.key.import(x[1], { format: "raw-public", algorithm: x[0], usages: [x[2]] }); }; })(r))) === "key/bad-input");
  }
  var kemK = await subtle.importKey("raw-public", kemPub, { name: "ML-KEM-768" }, true, ["encapsulateKey", "encapsulateBits"]);
  var dsaK = await subtle.importKey("raw-public", dsaPub, { name: "ML-DSA-44" }, true, ["verify"]);
  var slhK = await pki.key.import(slhPub, { format: "raw-public", algorithm: "SLH-DSA-SHAKE-128F" });
  check("C9. the public usages of each family import",
    kemK.usages.length === 2 && dsaK.usages[0] === "verify" && slhK.usages[0] === "verify");
  // The classical families take the same per-algorithm usage table at every raw door: an Edwards or
  // NIST-curve point verifies, a Montgomery or ECDH public key carries no usage, and a private key
  // carries only the private usages.
  var edPair = crypto.generateKeyPairSync("ed25519");
  var ecPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var xPair = crypto.generateKeyPairSync("x25519");
  var classical = [
    ["raw-public", { name: "Ed25519" }, edPair.publicKey.export({ format: "raw-public" }), "sign"],
    ["raw-public", { name: "ECDSA", namedCurve: "P-256" }, ecPair.publicKey.export({ format: "raw-public" }), "sign"],
    ["raw-public", { name: "ECDH", namedCurve: "P-256" }, ecPair.publicKey.export({ format: "raw-public" }), "deriveBits"],
    ["raw-public", { name: "X25519" }, xPair.publicKey.export({ format: "raw-public" }), "deriveKey"],
    ["raw-private", { name: "Ed25519" }, edPair.privateKey.export({ format: "raw-private" }), "verify"],
    ["raw-private", { name: "X25519" }, xPair.privateKey.export({ format: "raw-private" }), "encrypt"],
  ];
  for (var cl of classical) {
    check("C9b. pki.key.import " + cl[0] + " " + cl[1].name + " for " + cl[3] + " is key/bad-input",
      (await codeOf((function (x) { return function () { return pki.key.import(x[2], { format: x[0], algorithm: x[1], usages: [x[3]] }); }; })(cl))) === "key/bad-input");
  }
  check("C9b. subtle.importKey raw-public ECDSA for sign is webcrypto/syntax",
    (await codeOf(function () { return subtle.importKey("raw-public", classical[1][2], classical[1][1], true, ["sign"]); })) === "webcrypto/syntax");
  check("C9b. CONTROL pki.key.import raw-public X25519 with the default usages imports with none",
    (await pki.key.import(classical[3][2], { format: "raw-public", algorithm: { name: "X25519" } })).usages.length === 0);
}

/* ---- Group C4: an HMAC key's length at the secret-key doors -------------------------------- */
async function testHmacImportLength() {
  var k16 = crypto.randomBytes(16);
  function hmac(len) { return len === undefined ? { name: "HMAC", hash: "SHA-256" } : { name: "HMAC", hash: "SHA-256", length: len }; }
  function jwk(bytes) { return { kty: "oct", k: Buffer.from(bytes).toString("base64url") }; }
  for (var fmt of ["raw", "raw-secret"]) {
    check("C10. an empty HMAC " + fmt + " key is a data error",
      (await codeOf((function (f) { return function () { return subtle.importKey(f, Buffer.alloc(0), hmac(), true, ["sign"]); }; })(fmt))) === "webcrypto/data");
    for (var bad of [129, 120, 0, 8]) {
      check("C10. a 16-octet HMAC " + fmt + " key with length " + bad + " is a data error",
        (await codeOf((function (f, l) { return function () { return subtle.importKey(f, k16, hmac(l), true, ["sign"]); }; })(fmt, bad))) === "webcrypto/data");
    }
  }
  check("C10. an empty HMAC jwk key is a data error",
    (await codeOf(function () { return subtle.importKey("jwk", jwk(Buffer.alloc(0)), hmac(), true, ["sign"]); })) === "webcrypto/data");
  check("C10. a 16-octet HMAC jwk key with length 129 is a data error",
    (await codeOf(function () { return subtle.importKey("jwk", jwk(k16), hmac(129), true, ["sign"]); })) === "webcrypto/data");
  for (var notLen of ["128", 127.5, -8, Infinity]) {
    check("C10. an HMAC length of " + String(notLen) + " is a syntax error",
      (await codeOf((function (l) { return function () { return subtle.importKey("raw-secret", k16, hmac(l), true, ["sign"]); }; })(notLen))) === "webcrypto/syntax");
  }
  var exact = await subtle.importKey("raw-secret", k16, hmac(128), true, ["sign"]);
  var short = await subtle.importKey("raw", k16, hmac(125), true, ["sign"]);
  var viaJwk = await subtle.importKey("jwk", jwk(k16), hmac(121), true, ["sign"]);
  var dflt = await subtle.importKey("raw", k16, hmac(), true, ["sign"]);
  check("C10. a length within the last octet is the key's length, and no length is the octet count",
    exact.algorithm.length === 128 && short.algorithm.length === 125 && viaJwk.algorithm.length === 121 && dflt.algorithm.length === 128);
  // W3C HMAC import: the key is the first `length` bits of the data, so the unused low bits of the
  // last octet are cleared. Every format and length is compared against the platform's WebCrypto.
  var masked = Buffer.from(k16); masked[15] &= 0xf8;
  var ours = Buffer.from(await subtle.sign("HMAC", short, MSG));
  check("C10. a 125-bit key signs with its first 125 bits",
    ours.equals(crypto.createHmac("sha256", masked).update(MSG).digest()) &&
    Buffer.from(await subtle.exportKey("raw", short)).equals(masked));
  var ones = Buffer.alloc(16, 0xff);
  var one1 = Buffer.alloc(1, 0xff);
  var platform = globalThis.crypto.subtle;
  for (var pf of ["raw", "raw-secret", "jwk"]) {
    for (var pc of [[ones, 121], [ones, 122], [ones, 125], [ones, 127], [ones, 128], [one1, 1], [one1, 7]]) {
      var src = Buffer.from(pc[0]);
      var kd = pf === "jwk" ? jwk(src) : src;
      var nk = await platform.importKey(pf, kd, hmac(pc[1]), true, ["sign"]);
      var pk = await subtle.importKey(pf, kd, hmac(pc[1]), true, ["sign"]);
      var nTag = Buffer.from(await platform.sign("HMAC", nk, MSG));
      var pTag = Buffer.from(await subtle.sign("HMAC", pk, MSG));
      var nRaw = Buffer.from(await platform.exportKey("raw", nk));
      var pRaw = Buffer.from(await subtle.exportKey("raw", pk));
      check("C10. a " + pc[0].length + "-octet " + pf + " HMAC key of length " + pc[1] + " signs and exports as the platform's does",
        nTag.equals(pTag) && nRaw.equals(pRaw) && pk.algorithm.length === pc[1]);
      check("C10. and the caller's key bytes are left as they were", src.equals(pc[0]));
    }
  }
}

/* ---- Group D: the import doors every format shares ------------------------------------------ */
function ecP8(scalar, curveName) {
  var sec1 = pki.schema.sec1.encode({ version: 1, privateKey: scalar, curveOid: O(curveName), publicKey: null });
  return { sec1: sec1, p8: b.sequence([b.integer(0n), b.sequence([b.oid(O("ecPublicKey")), b.oid(O(curveName))]), b.octetString(sec1)]) };
}

async function testEcScalarAtEveryDoor() {
  var alg = { name: "ECDSA", namedCurve: "P-256" };
  var big = ecP8(Buffer.alloc(32, 0xff), "prime256v1");
  check("D1-a. a P-256 PKCS#8 whose scalar is 0xff..ff is refused",
    (await codeOf(function () { return pki.key.import(big.p8, { algorithm: alg }); })) === "webcrypto/data");
  check("D1-b. the same scalar through the SEC1 door is refused",
    (await codeOf(function () { return pki.key.import(big.sec1, { format: "sec1", algorithm: alg }); })) === "webcrypto/data");
  for (var c of [["0", Buffer.alloc(32)], ["n", hexPlus(P256_N, 0)]]) {
    var e = await errOf((function (s) { return function () { return pki.key.import(ecP8(s, "prime256v1").p8, { algorithm: alg }); }; })(c[1]));
    check("D1-c. a P-256 PKCS#8 whose scalar is " + c[0] + " is refused as out of range",
      e !== null && e.code === "webcrypto/data" && e.message.indexOf("[1, n - 1]") !== -1);
  }
  for (var d of [Buffer.alloc(32), hexPlus(P256_N, 0), Buffer.alloc(32, 0xff)]) {
    check("D1-d. subtle.importKey pkcs8 refuses a P-256 scalar outside [1, n - 1]",
      (await codeOf((function (s) { return function () { return subtle.importKey("pkcs8", ecP8(s, "prime256v1").p8, alg, false, ["sign"]); }; })(d))) === "webcrypto/data");
  }
  check("D1. CONTROL a P-256 PKCS#8 whose scalar is n - 1 imports",
    (await codeOf(function () { return pki.key.import(ecP8(hexPlus(P256_N, -1), "prime256v1").p8, { algorithm: alg }); })) === "NO-THROW");

  // The stored public point of an ECPrivateKey is held to the RFC 5480 sec. 2.2 forms as well.
  var kp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var scalar = kp.privateKey.export({ format: "raw-private" });
  var hybrid = crypto.ECDH.convertKey(kp.publicKey.export({ format: "raw-public" }), "prime256v1", undefined, undefined, "hybrid");
  var sec1 = pki.schema.sec1.encode({ version: 1, privateKey: scalar, curveOid: O("prime256v1"), publicKey: null });
  var withHybrid = b.sequence([b.integer(0n), b.sequence([b.oid(O("ecPublicKey")), b.oid(O("prime256v1"))]),
    b.octetString(b.sequence([b.integer(1n), b.octetString(scalar), b.explicit(1, b.bitString(hybrid, 0))]))]);
  var storedErr = await errOf(function () { return subtle.importKey("pkcs8", withHybrid, alg, false, ["sign"]); });
  check("D1-e. a P-256 PKCS#8 whose stored public point is hybrid is refused naming the form",
    storedErr !== null && storedErr.code === "webcrypto/data" && storedErr.message.indexOf("hybrid") !== -1);
  check("D1-e. CONTROL the same key with no stored point imports",
    (await codeOf(function () { return pki.key.import(sec1, { format: "sec1", algorithm: alg }); })) === "NO-THROW");
  check("D1-f. a PKCS#8 the strict reader cannot decode is left to the engine, which refuses it",
    (await codeOf(function () { return subtle.importKey("pkcs8", Buffer.from([0x30, 0x80, 0x00, 0x00]), alg, false, ["sign"]); })) === "webcrypto/data");
  var notSec1 = b.sequence([b.integer(0n), b.sequence([b.oid(O("ecPublicKey")), b.oid(O("prime256v1"))]), b.octetString(Buffer.from([0x05, 0x00]))]);
  check("D1-f. an EC PKCS#8 whose privateKey is not an ECPrivateKey is refused",
    (await codeOf(function () { return subtle.importKey("pkcs8", notSec1, alg, false, ["sign"]); })) === "webcrypto/data");
  var k224 = crypto.generateKeyPairSync("ec", { namedCurve: "secp224r1" }).privateKey.export({ format: "der", type: "pkcs8" });
  check("D1-g. an EC key on a curve with no order in the table reaches the curve check, which refuses it",
    (await codeOf(function () { return subtle.importKey("pkcs8", k224, alg, false, ["sign"]); })) === "webcrypto/not-supported");
}

async function testHybridPointAtEveryDoor() {
  var hy = hybridPoints("prime256v1");
  var alg = { name: "ECDSA", namedCurve: "P-256" };
  for (var form of [6, 7]) {
    var spki = b.sequence([b.sequence([b.oid(O("ecPublicKey")), b.oid(O("prime256v1"))]), b.bitString(hy[form].hybrid, 0)]);
    check("D2-a. pki.key.import refuses an SPKI whose point is in the hybrid form 0x0" + form,
      (await codeOf((function (s) { return function () { return pki.key.import(s, { algorithm: alg }); }; })(spki))) === "webcrypto/data");
    check("D2-b. subtle.importKey spki refuses the same SPKI",
      (await codeOf((function (s) { return function () { return subtle.importKey("spki", s, alg, true, ["verify"]); }; })(spki))) === "webcrypto/data");
  }
  var plain = b.sequence([b.sequence([b.oid(O("ecPublicKey")), b.oid(O("prime256v1"))]), b.bitString(hy[6].plain, 0)]);
  check("D2. CONTROL the uncompressed form of the same point imports",
    (await codeOf(function () { return pki.key.import(plain, { algorithm: alg }); })) === "NO-THROW");
}

/* An EC private key states its public point twice over: in the ECPrivateKey `[1] publicKey` (RFC 5915
   sec. 3) and, in a OneAsymmetricKey, in the outer `[1] publicKey` (RFC 5958 sec. 2). node imports a
   key whose ECPrivateKey point is in the hybrid form when the form byte matches the parity of y, and
   derives the public key from that point, and it never reads the outer field. Both are held to RFC 5480
   sec. 2.2 at every door a private key enters through. */
function storedPointKey() {
  var kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var j = kp.publicKey.export({ format: "jwk" });
  var pub = Buffer.concat([Buffer.from([4]), Buffer.from(j.x, "base64url"), Buffer.from(j.y, "base64url")]);
  var consistent = (pub[64] & 1) ? 7 : 6;
  return { pk8: kp.privateKey.export({ format: "der", type: "pkcs8" }), sec1: kp.privateKey.export({ format: "der", type: "sec1" }),
    spki: kp.publicKey.export({ format: "der", type: "spki" }), pub: pub, consistent: consistent, inconsistent: 13 - consistent };
}
function withStoredForm(der, pub, form) {
  var at = der.indexOf(pub);
  var out = Buffer.from(der); out[at] = form; return out;
}
function withOuterPublic(pk8, pub, form) {
  var root = pki.asn1.decode(pk8);
  var p = Buffer.from(pub); p[0] = form;
  var bs = Buffer.from(b.bitString(p, 0)); bs[0] = 0x81;
  return b.sequence([b.integer(1n), root.children[1].bytes, root.children[2].bytes, bs]);
}

async function testStoredPointFormAtEveryDoor() {
  var k = storedPointKey();
  var alg = { name: "ECDSA", namedCurve: "P-256" };
  var forms = [["consistent", k.consistent], ["inconsistent", k.inconsistent]];
  for (var f = 0; f < forms.length; f++) {
    var label = forms[f][0] + " 0x0" + forms[f][1];
    var inner = withStoredForm(k.pk8, k.pub, forms[f][1]);
    var innerSec1 = withStoredForm(k.sec1, k.pub, forms[f][1]);
    var outer = withOuterPublic(k.pk8, k.pub, forms[f][1]);
    check("D4-a. pki.key.import refuses a PKCS#8 whose ECPrivateKey publicKey is hybrid, " + label,
      (await codeOf(function () { return pki.key.import(inner, { algorithm: alg }); })) === "webcrypto/data");
    check("D4-b. pki.key.import refuses a SEC1 key whose publicKey is hybrid, " + label,
      (await codeOf(function () { return pki.key.import(innerSec1, { format: "sec1", algorithm: alg }); })) === "sec1/bad-public-key");
    check("D4-c. pki.key.publicFromPrivate refuses the same PKCS#8, " + label,
      (await codeOf(function () { return pki.key.publicFromPrivate(inner); })) === "key/bad-input");
    check("D4-d. subtle.importKey pkcs8 refuses the same PKCS#8, " + label,
      (await codeOf(function () { return subtle.importKey("pkcs8", inner, alg, true, ["sign"]); })) === "webcrypto/data");
    check("D4-e. subtle.importKey pkcs8 refuses a OneAsymmetricKey whose outer publicKey is hybrid, " + label,
      (await codeOf(function () { return subtle.importKey("pkcs8", outer, alg, true, ["sign"]); })) === "webcrypto/data");
    check("D4-f. pki.key.import refuses the same OneAsymmetricKey, " + label,
      (await codeOf(function () { return pki.key.import(outer, { algorithm: alg }); })) === "webcrypto/data");
    check("D4-g. pki.key.publicFromPrivate refuses the same OneAsymmetricKey, " + label,
      (await codeOf(function () { return pki.key.publicFromPrivate(outer); })) === "key/bad-input");
    check("D4-h. key.correspondsTo (the pair check pki.cmp, pki.est, pki.crmf and pki.pkcs12 run) refuses a private key whose stored point is hybrid, " + label,
      (await codeOf(function () { return keyLib.correspondsTo(inner, k.spki); })) === "key/bad-input" &&
      (await codeOf(function () { return keyLib.correspondsTo(outer, k.spki); })) === "key/bad-input");
  }
  var outerPlain = withOuterPublic(k.pk8, k.pub, 4);
  check("D4. CONTROL a OneAsymmetricKey whose outer publicKey is uncompressed imports at every door",
    (await codeOf(function () { return subtle.importKey("pkcs8", outerPlain, alg, true, ["sign"]); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.import(k.pk8, { algorithm: alg }); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.publicFromPrivate(outerPlain); })) === "NO-THROW" &&
    (await keyLib.correspondsTo(k.pk8, k.spki)) === true);
}

/* node imports a DER key followed by trailing bytes, and a SubjectPublicKeyInfo or PKCS#8 with a
   non-minimal length. A key structure is one DER value, so each is refused at every import door. */
async function testKeyDerIsOneValue() {
  var ed = crypto.generateKeyPairSync("ed25519");
  var spki = ed.publicKey.export({ format: "der", type: "spki" });
  var pk8 = ed.privateKey.export({ format: "der", type: "pkcs8" });
  var tail = Buffer.from([0, 0]);
  check("D5-a. subtle.importKey spki refuses an Ed25519 SPKI followed by trailing bytes",
    (await codeOf(function () { return subtle.importKey("spki", Buffer.concat([spki, tail]), { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/data");
  check("D5-b. subtle.importKey pkcs8 refuses an Ed25519 PKCS#8 followed by trailing bytes",
    (await codeOf(function () { return subtle.importKey("pkcs8", Buffer.concat([pk8, tail]), { name: "Ed25519" }, true, ["sign"]); })) === "webcrypto/data");
  var longSpki = Buffer.concat([Buffer.from([0x30, 0x81, spki[1]]), spki.subarray(2)]);
  check("D5-c. subtle.importKey spki refuses an SPKI whose outer length is not minimally encoded",
    (await codeOf(function () { return subtle.importKey("spki", longSpki, { name: "Ed25519" }, true, ["verify"]); })) === "webcrypto/data");
  check("D5. CONTROL the same SPKI and PKCS#8 import",
    (await codeOf(function () { return subtle.importKey("spki", spki, { name: "Ed25519" }, true, ["verify"]); })) === "NO-THROW" &&
    (await codeOf(function () { return subtle.importKey("pkcs8", pk8, { name: "Ed25519" }, true, ["sign"]); })) === "NO-THROW");
}

/* `pki.key.export` as raw-private or raw-seed hands the caller the engine's own export rather than a
   copy of it, so no second copy of the private key is left behind uncleared. Observed from outside
   the toolkit, in a child that records every buffer node's private-key export returns. */
async function testRawPrivateExportLeavesOneCopy() {
  var helperPath = path.join(__dirname, "..", "helpers", "observe-secret-wipe.js");
  var cases = [
    ["Ed25519", "raw-private", crypto.generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" })],
    ["ML-DSA-44", "raw-seed", crypto.generateKeyPairSync("ml-dsa-44").privateKey.export({ format: "der", type: "pkcs8" })],
  ];
  for (var i = 0; i < cases.length; i++) {
    var run = require("node:child_process").spawnSync(process.execPath, [helperPath], { encoding: "utf8",
      input: JSON.stringify({ op: "key-export-raw", algorithm: cases[i][0], format: cases[i][1], key: cases[i][2].toString("base64") }) });
    var rep = null;
    if (!run.error && run.status === 0) {
      try { rep = JSON.parse(String(run.stdout).trim().split("\n").pop()); } catch (_e) { rep = null; }
    }
    check("D6. pki.key.export " + cases[i][1] + " of an " + cases[i][0] + " key leaves no other copy of the private key (" +
      JSON.stringify(rep) + ")",
      rep !== null && rep.code === "NO-THROW" && rep.exports >= 1 && rep.leftover === 0 && rep.returnedIsEngineCopy === true);
  }
}

async function testMlDsaChoiceAtEveryDoor() {
  var bareSeed44 = mlDsaP8(44, DSA44_SEED);
  var bareSeed65 = mlDsaP8(65, crypto.randomBytes(32));
  var barePriv44 = mlDsaP8(44, DSA44_EXPANDED);
  check("D3-a. an ML-DSA-44 PKCS#8 carrying a bare seed (no CHOICE tag) is refused by pki.key.import",
    (await codeOf(function () { return pki.key.import(bareSeed44); })) === "webcrypto/data");
  check("D3-a. an ML-DSA-65 PKCS#8 carrying a bare seed is refused by subtle.importKey",
    (await codeOf(function () { return subtle.importKey("pkcs8", bareSeed65, { name: "ML-DSA-65" }, false, ["sign"]); })) === "webcrypto/data");
  check("D3-a. an ML-DSA-44 PKCS#8 carrying a bare expanded key (no OCTET STRING tag) is refused",
    (await codeOf(function () { return pki.key.import(barePriv44); })) === "webcrypto/data");

  var seed32 = crypto.randomBytes(32);
  var shapes = [
    ["a constructed [0] seed", Buffer.concat([Buffer.from([0xa0, 0x22, 0x04, 0x20]), seed32])],
    ["a non-minimal seed length", Buffer.concat([Buffer.from([0x80, 0x81, 0x20]), seed32])],
    ["a 31-byte seed", Buffer.concat([Buffer.from([0x80, 0x1f]), seed32.subarray(1)])],
    ["a 2559-byte expandedKey", b.octetString(DSA44_EXPANDED.subarray(1))],
    ["a both arm with a short seed", b.sequence([b.octetString(seed32.subarray(1)), b.octetString(DSA44_EXPANDED)])],
  ];
  for (var i = 0; i < shapes.length; i++) {
    var e = await errOf((function (s) { return function () { return subtle.importKey("pkcs8", mlDsaP8(44, s), { name: "ML-DSA-44" }, false, ["sign"]); }; })(shapes[i][1]));
    check("D3-b. an ML-DSA-44 PKCS#8 with " + shapes[i][0] + " is refused naming ML-DSA",
      e !== null && e.code === "webcrypto/data" && e.message.indexOf("ML-DSA") !== -1 && e.message.indexOf("RFC 9881") !== -1);
  }
  check("D3-b. an ML-DSA-44 PKCS#8 imported as ML-DSA-65 is refused",
    (await codeOf(function () { return subtle.importKey("pkcs8", DSA44_BOTH, { name: "ML-DSA-65" }, false, ["sign"]); })) === "webcrypto/data");
  check("D3-b. an ML-DSA PKCS#8 envelope with no privateKey is refused",
    (await codeOf(function () { return subtle.importKey("pkcs8", b.sequence([b.integer(0n), b.sequence([b.oid(O("id-ml-dsa-44"))])]), { name: "ML-DSA-44" }, false, ["sign"]); })) === "webcrypto/data");
  var flipped = Buffer.from(DSA44_SEED); flipped[0] ^= 1;
  check("D3-c. a both arm whose seed and expandedKey disagree is refused",
    (await codeOf(function () { return pki.key.import(mlDsaP8(44, b.sequence([b.octetString(flipped), b.octetString(DSA44_EXPANDED)]))); })) === "webcrypto/data");
  check("D3-d. the RFC 9881 C.1.1 seed, expanded and both forms import",
    (await codeOf(function () { return pki.key.import(mlDsaP8(44, Buffer.concat([Buffer.from([0x80, 0x20]), DSA44_SEED]))); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.import(mlDsaP8(44, b.octetString(DSA44_EXPANDED))); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.import(DSA44_BOTH); })) === "NO-THROW");
}

/* ---- Group F: the raw doors, every route ---------------------------------------------------- */

/* A key generated by node's own WebCrypto exports to the same raw form a key this toolkit made does,
   for every family node can generate. Node's WebCrypto has no `raw-private` for the curves, so the
   export cannot be handed to it. */
var NATIVE_FAMILIES = [
  { label: "Ed25519", alg: { name: "Ed25519" }, use: ["sign", "verify"], node: "ed25519", priv: "raw-private" },
  { label: "Ed448", alg: { name: "Ed448" }, use: ["sign", "verify"], node: "ed448", priv: "raw-private" },
  { label: "X25519", alg: { name: "X25519" }, use: ["deriveBits"], node: "x25519", priv: "raw-private" },
  { label: "X448", alg: { name: "X448" }, use: ["deriveBits"], node: "x448", priv: "raw-private" },
  { label: "ECDSA P-256", alg: { name: "ECDSA", namedCurve: "P-256" }, use: ["sign", "verify"], priv: "raw-private" },
  { label: "ECDSA P-384", alg: { name: "ECDSA", namedCurve: "P-384" }, use: ["sign", "verify"], priv: "raw-private" },
  { label: "ECDH P-521", alg: { name: "ECDH", namedCurve: "P-521" }, use: ["deriveBits"], priv: "raw-private" },
  { label: "ML-DSA-44", alg: { name: "ML-DSA-44" }, use: ["sign", "verify"], priv: "raw-seed" },
  { label: "ML-DSA-87", alg: { name: "ML-DSA-87" }, use: ["sign", "verify"], priv: "raw-seed" },
  { label: "ML-KEM-512", alg: { name: "ML-KEM-512" }, use: ["encapsulateBits", "decapsulateBits"], priv: "raw-seed" },
  { label: "ML-KEM-1024", alg: { name: "ML-KEM-1024" }, use: ["encapsulateBits", "decapsulateBits"], priv: "raw-seed" },
];

async function testNativeKeyRawExport() {
  var nsubtle = globalThis.crypto.subtle;
  for (var i = 0; i < NATIVE_FAMILIES.length; i++) {
    var f = NATIVE_FAMILIES[i];
    var kp = await nsubtle.generateKey(f.alg, true, f.use);
    var p8 = Buffer.from(await nsubtle.exportKey("pkcs8", kp.privateKey));
    var spki = Buffer.from(await nsubtle.exportKey("spki", kp.publicKey));
    var wantPriv = crypto.createPrivateKey({ key: p8, format: "der", type: "pkcs8" }).export({ format: f.priv });
    var wantPub = crypto.createPublicKey({ key: spki, format: "der", type: "spki" }).export({ format: "raw-public" });
    var privBytes = null, pubBytes, privErr = null;
    try { privBytes = await pki.key.export(kp.privateKey, { format: f.priv }); } catch (e) { privErr = e; }
    try { pubBytes = await pki.key.export(kp.publicKey, { format: "raw-public" }); } catch (_e) { pubBytes = null; }
    check("F1. pki.key.export " + f.priv + " of a node-generated extractable " + f.label + " key returns its " +
      wantPriv.length + " private octets (" + (privErr ? privErr.code + " " + privErr.message : "ok") + ")",
      privBytes !== null && Buffer.from(privBytes).equals(wantPriv));
    check("F1. pki.key.export raw-public of the node-generated " + f.label + " public key returns its " + wantPub.length + " octets",
      pubBytes !== null && Buffer.from(pubBytes).equals(wantPub));
    var other = f.priv === "raw-seed" ? "raw-private" : "raw-seed";
    check("F1. the node-generated " + f.label + " key is refused as " + other + " the way a toolkit key is",
      (await codeOf(function () { return pki.key.export(kp.privateKey, { format: other }); })) === "key/bad-input");
    var locked = await nsubtle.generateKey(f.alg, false, f.use);
    check("F1. a non-extractable node-generated " + f.label + " private key is refused as " + f.priv,
      (await codeOf(function () { return pki.key.export(locked.privateKey, { format: f.priv }); })) !== "NO-THROW");
  }
}

/* importKey sets the key's [[extractable]] slot from the caller's `extractable` (W3C Web
   Cryptography API, importKey step 11), for a public key as for a private one; the WICG draft's
   raw-public and raw-seed steps leave the slot to that step. */
async function testImportHonorsExtractable() {
  var ed = crypto.generateKeyPairSync("ed25519");
  var edRaw = ed.publicKey.export({ format: "raw-public" });
  var mlDsa = crypto.generateKeyPairSync("ml-dsa-44");
  var mlRaw = mlDsa.publicKey.export({ format: "raw-public" });
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var doors = [
    ["subtle raw-public ML-DSA-44", function (x) { return subtle.importKey("raw-public", mlRaw, { name: "ML-DSA-44" }, x, ["verify"]); }],
    ["subtle raw-public Ed25519", function (x) { return subtle.importKey("raw-public", edRaw, { name: "Ed25519" }, x, ["verify"]); }],
    ["subtle raw Ed25519", function (x) { return subtle.importKey("raw", edRaw, { name: "Ed25519" }, x, ["verify"]); }],
    ["subtle raw ECDSA P-256", function (x) { return subtle.importKey("raw", ec.publicKey.export({ format: "raw-public" }), { name: "ECDSA", namedCurve: "P-256" }, x, ["verify"]); }],
    ["subtle spki Ed25519", function (x) { return subtle.importKey("spki", ed.publicKey.export({ format: "der", type: "spki" }), { name: "Ed25519" }, x, ["verify"]); }],
    ["subtle jwk Ed25519", function (x) { return subtle.importKey("jwk", ed.publicKey.export({ format: "jwk" }), { name: "Ed25519" }, x, ["verify"]); }],
    ["pki.key.import raw-public ML-DSA-44", function (x) { return pki.key.import(mlRaw, { format: "raw-public", algorithm: { name: "ML-DSA-44" }, extractable: x }); }],
    ["pki.key.import spki", function (x) { return pki.key.import(ed.publicKey.export({ format: "der", type: "spki" }), { extractable: x }); }],
  ];
  for (var i = 0; i < doors.length; i++) {
    var locked = await doors[i][1](false);
    var open = await doors[i][1](true);
    check("F2. " + doors[i][0] + " with extractable false makes a key that is not extractable (" + locked.extractable + ")",
      locked.extractable === false);
    check("F2. and its export is refused",
      (await codeOf(function () { return subtle.exportKey("spki", locked); })) === "webcrypto/invalid-access" &&
      (await codeOf(function () { return pki.key.export(locked, { format: "raw-public" }); })) !== "NO-THROW");
    check("F2. CONTROL " + doors[i][0] + " with extractable true exports", open.extractable === true &&
      (await codeOf(function () { return subtle.exportKey("spki", open); })) === "NO-THROW");
  }
  // pki.key.import leaves a public key extractable when the caller does not say.
  var dflt = await pki.key.import(mlRaw, { format: "raw-public", algorithm: { name: "ML-DSA-44" } });
  var dfltSpki = await pki.key.import(ed.publicKey.export({ format: "der", type: "spki" }));
  check("F2. pki.key.import of a public key with no extractable option exports",
    dflt.extractable === true && dfltSpki.extractable === true &&
    Buffer.from(await pki.key.export(dflt, { format: "raw-public" })).equals(mlRaw));
}

/* `extractable` is the switch that decides whether a private key's material can leave the key. The
   pki.key verbs read it as the boolean they document: true, false, or absent for the default. Every
   other value is `key/bad-input` at every import format and at generate, so `"false"` out of a
   config file cannot make an extractable private key. pki.webcrypto.subtle converts the argument
   as WebIDL does (W3C Web Cryptography API), which the controls at the end pin. */
async function testExtractableIsABoolean() {
  var ed = crypto.generateKeyPairSync("ed25519");
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var edP8 = ed.privateKey.export({ format: "der", type: "pkcs8" });
  var encP8 = await pki.key.encrypt(edP8, "s3cr3t");
  var edJwk = ed.privateKey.export({ format: "jwk" });
  var octJwk = { kty: "oct", k: Buffer.alloc(32, 7).toString("base64url") };
  var hmac = { name: "HMAC", hash: "SHA-256" };
  var doors = [
    ["pkcs8", function (x) { return pki.key.import(edP8, { extractable: x }); }],
    ["encrypted pkcs8", function (x) { return pki.key.import(encP8, { password: "s3cr3t", extractable: x }); }],
    ["pkcs1", function (x) {
      return pki.key.import(rsa.privateKey.export({ format: "der", type: "pkcs1" }),
        { format: "pkcs1", algorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, extractable: x });
    }],
    ["sec1", function (x) {
      return pki.key.import(ec.privateKey.export({ format: "der", type: "sec1" }),
        { format: "sec1", algorithm: { name: "ECDSA", namedCurve: "P-256" }, extractable: x });
    }],
    ["jwk private", function (x) { return pki.key.import(edJwk, { format: "jwk", algorithm: "Ed25519", extractable: x }); }],
    ["jwk oct", function (x) { return pki.key.import(octJwk, { format: "jwk", algorithm: hmac, extractable: x }); }],
    ["raw-private", function (x) {
      return pki.key.import(ed.privateKey.export({ format: "raw-private" }), { format: "raw-private", algorithm: "Ed25519", extractable: x });
    }],
    ["raw-seed", function (x) { return pki.key.import(Buffer.alloc(32, 9), { format: "raw-seed", algorithm: "ML-DSA-44", extractable: x }); }],
    ["raw-public", function (x) {
      return pki.key.import(ed.publicKey.export({ format: "raw-public" }), { format: "raw-public", algorithm: "Ed25519", extractable: x });
    }],
    ["spki", function (x) { return pki.key.import(ed.publicKey.export({ format: "der", type: "spki" }), { extractable: x }); }],
    ["generate", function (x) { return pki.key.generate("Ed25519", { extractable: x }); }],
  ];
  var bad = ["false", "true", "", 0, 1, {}, [], new Boolean(false)];
  for (var i = 0; i < doors.length; i++) {
    var refused = [];
    for (var j = 0; j < bad.length; j++) {
      var e = await errOf(doors[i][1].bind(null, bad[j]));
      if (!(e && e.code === "key/bad-input" && String(e.message).indexOf("extractable") !== -1)) {
        refused.push(JSON.stringify(bad[j]) + " -> " + (e ? e.code : "NO-THROW"));
      }
    }
    check("G1. pki.key " + doors[i][0] + " refuses every non-boolean extractable with key/bad-input naming the option" +
      (refused.length ? " (" + refused.join("; ") + ")" : ""), refused.length === 0);
    var locked = await doors[i][1](false);
    var open = await doors[i][1](true);
    var lockedKey = locked.privateKey || locked;
    var openKey = open.privateKey || open;
    check("G1. CONTROL pki.key " + doors[i][0] + " with false and true sets the slot to each",
      lockedKey.extractable === false && openKey.extractable === true);
    var absent = await doors[i][1](undefined);
    var nul = await doors[i][1](null);
    var absentKey = absent.privateKey || absent, nulKey = nul.privateKey || nul;
    check("G1. CONTROL pki.key " + doors[i][0] + " reads an absent and a null extractable as the documented default",
      absentKey.extractable === nulKey.extractable && typeof absentKey.extractable === "boolean");
  }
  // A JWK whose ext is false stays non-extractable when the caller names no extractable.
  var extFalse = Object.assign({}, octJwk, { ext: false });
  check("G1. CONTROL an oct JWK with ext false and no extractable option is not extractable",
    (await pki.key.import(extFalse, { format: "jwk", algorithm: hmac })).extractable === false);
  // pki.webcrypto.subtle keeps the WebIDL boolean conversion.
  var viaSubtle = await subtle.importKey("pkcs8", edP8, { name: "Ed25519" }, "false", ["sign"]);
  check("G1. CONTROL subtle.importKey converts the extractable argument the way WebIDL does (\"false\" is true)",
    viaSubtle.extractable === true);
}

/* The length a raw import requires is checked before the caller's bytes are copied, so an oversize
   value is refused without a copy of its size. MEASURED by `process.memoryUsage().arrayBuffers`,
   which counts the store a copy lands in. */
async function testRawLengthPrecedesCopy() {
  var oversize = 64 * 1024 * 1024;
  var big = Buffer.alloc(oversize, 0x5a);
  async function grew(run) {
    if (global.gc) global.gc();
    var before = process.memoryUsage().arrayBuffers;
    var code = await codeOf(run);
    return { code: code, mib: (process.memoryUsage().arrayBuffers - before) / (1024 * 1024) };
  }
  var cases = [
    ["subtle raw-seed ML-DSA-65", "webcrypto/data", function () { return subtle.importKey("raw-seed", big, { name: "ML-DSA-65" }, false, ["sign"]); }],
    ["subtle raw-public ML-KEM-768", "webcrypto/data", function () { return subtle.importKey("raw-public", big, { name: "ML-KEM-768" }, false, ["encapsulateBits"]); }],
    ["subtle raw Ed25519", "webcrypto/data", function () { return subtle.importKey("raw", big, { name: "Ed25519" }, false, ["verify"]); }],
    ["pki.key.import raw-private Ed25519", "key/bad-input", function () { return pki.key.import(big, { format: "raw-private", algorithm: { name: "Ed25519" } }); }],
    ["pki.key.import raw-public P-256", "key/bad-input", function () { return pki.key.import(big, { format: "raw-public", algorithm: { name: "ECDSA", namedCurve: "P-256" } }); }],
    ["subtle jwk oct KMAC256", "webcrypto/data", function () { return subtle.importKey("jwk", { kty: "oct", k: big.toString("base64url") }, { name: "KMAC256" }, false, ["sign"]); }],
    ["subtle jwk oct AES-GCM", "webcrypto/data", function () { return subtle.importKey("jwk", { kty: "oct", k: big.toString("base64url") }, { name: "AES-GCM" }, false, ["encrypt"]); }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var r = await grew(cases[i][2]);
    check("F3. " + cases[i][0] + " refuses a " + (oversize >> 20) + " MiB value with " + cases[i][1] +
      " and allocates under 1 MiB doing so (" + r.code + ", " + r.mib.toFixed(1) + " MiB)",
      r.code === cases[i][1] && r.mib < 1);
  }
}

/* A private or secret key imported with no usages is refused (W3C Web Cryptography API, importKey
   step 10): `webcrypto/syntax` at subtle and `key/bad-input` at pki.key.import. A public key may
   carry none. */
async function testPrivateImportNeedsAUsage() {
  var ed = crypto.generateKeyPairSync("ed25519");
  var dsa = crypto.generateKeyPairSync("ml-dsa-44");
  var slh = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
  var empties = [
    ["subtle raw-seed ML-DSA-44", "webcrypto/syntax", function () { return subtle.importKey("raw-seed", dsa.privateKey.export({ format: "raw-seed" }), { name: "ML-DSA-44" }, false, []); }],
    ["subtle raw-private SLH-DSA", "webcrypto/syntax", function () { return subtle.importKey("raw-private", slh.privateKey.export({ format: "raw-private" }), { name: "SLH-DSA-SHA2-128S" }, false, []); }],
    ["subtle pkcs8 Ed25519", "webcrypto/syntax", function () { return subtle.importKey("pkcs8", ed.privateKey.export({ format: "der", type: "pkcs8" }), { name: "Ed25519" }, false, []); }],
    ["subtle jwk private Ed25519", "webcrypto/syntax", function () { return subtle.importKey("jwk", ed.privateKey.export({ format: "jwk" }), { name: "Ed25519" }, false, []); }],
    ["subtle raw HMAC", "webcrypto/syntax", function () { return subtle.importKey("raw", Buffer.alloc(32, 1), { name: "HMAC", hash: "SHA-256" }, false, []); }],
    ["subtle raw-secret AES-GCM", "webcrypto/syntax", function () { return subtle.importKey("raw-secret", Buffer.alloc(16, 1), { name: "AES-GCM" }, false, []); }],
    ["subtle jwk oct KMAC128", "webcrypto/syntax", function () { return subtle.importKey("jwk", { kty: "oct", k: Buffer.alloc(32, 1).toString("base64url") }, { name: "KMAC128" }, false, []); }],
    ["pki.key.import raw-seed ML-DSA-44", "key/bad-input", function () { return pki.key.import(dsa.privateKey.export({ format: "raw-seed" }), { format: "raw-seed", algorithm: { name: "ML-DSA-44" }, usages: [] }); }],
    ["pki.key.import pkcs8", "key/bad-input", function () { return pki.key.import(ed.privateKey.export({ format: "der", type: "pkcs8" }), { usages: [] }); }],
    ["pki.key.import jwk private", "key/bad-input", function () { return pki.key.import(ed.privateKey.export({ format: "jwk" }), { format: "jwk", algorithm: "Ed25519", usages: [] }); }],
  ];
  for (var i = 0; i < empties.length; i++) {
    var c = await codeOf(empties[i][2]);
    check("F4. " + empties[i][0] + " with no usages is refused with " + empties[i][1] + " (" + c + ")", c === empties[i][1]);
  }
  check("F4. CONTROL a public key imports with no usages at every public door",
    (await codeOf(function () { return subtle.importKey("raw-public", ed.publicKey.export({ format: "raw-public" }), { name: "Ed25519" }, false, []); })) === "NO-THROW" &&
    (await codeOf(function () { return subtle.importKey("spki", ed.publicKey.export({ format: "der", type: "spki" }), { name: "Ed25519" }, false, []); })) === "NO-THROW" &&
    (await codeOf(function () { return subtle.importKey("jwk", ed.publicKey.export({ format: "jwk" }), { name: "Ed25519" }, false, []); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.import(ed.publicKey.export({ format: "raw-public" }), { format: "raw-public", algorithm: { name: "Ed25519" }, usages: [] }); })) === "NO-THROW");
}

/* An oct JWK is a secret key. pki.key.import leaves it non-extractable when the caller does not
   say, and refuses it with no usages (W3C Web Cryptography API, importKey step 10). */
async function testSecretJwkIsNotPublic() {
  var octJwk = { kty: "oct", k: Buffer.alloc(32, 7).toString("base64url") };
  var hmac = { name: "HMAC", hash: "SHA-256" };
  var dflt = await pki.key.import(octJwk, { format: "jwk", algorithm: hmac });
  check("F5. pki.key.import of an oct JWK with no extractable option makes a key that is not extractable (" +
    dflt.extractable + ")", dflt.type === "secret" && dflt.extractable === false);
  check("F5. and its raw export is refused",
    (await codeOf(function () { return subtle.exportKey("raw", dflt); })) === "webcrypto/invalid-access");
  var kmacDflt = await pki.key.import(octJwk, { format: "jwk", algorithm: { name: "KMAC256" } });
  check("F5. a KMAC256 oct JWK with no extractable option is not extractable", kmacDflt.extractable === false);
  var aesOct = { kty: "oct", k: Buffer.alloc(16, 7).toString("base64url") };
  var aes = await pki.key.import(aesOct, { format: "jwk", algorithm: { name: "AES-GCM" } });
  var kw = await pki.key.import(aesOct, { format: "jwk", algorithm: { name: "AES-KW" } });
  check("F5. an oct JWK takes its algorithm's secret-key usages by default (" + dflt.usages + " / " +
    kmacDflt.usages + " / " + aes.usages + " / " + kw.usages + ")",
    dflt.usages.join() === "sign,verify" && kmacDflt.usages.join() === "sign,verify" &&
    aes.usages.join() === "encrypt,decrypt" && kw.usages.join() === "wrapKey,unwrapKey");
  var c = await codeOf(function () { return pki.key.import(octJwk, { format: "jwk", algorithm: hmac, usages: [] }); });
  check("F5. pki.key.import of an oct JWK with no usages is refused with key/bad-input (" + c + ")", c === "key/bad-input");
  var open = await pki.key.import(octJwk, { format: "jwk", algorithm: hmac, extractable: true });
  check("F5. CONTROL an oct JWK imported with extractable true exports its bytes",
    open.extractable === true && Buffer.from(await subtle.exportKey("raw", open)).equals(Buffer.alloc(32, 7)));
}

/* generateKey refuses a secret key with no usages, and a key pair whose private key would carry no
   usage (W3C Web Cryptography API, generateKey step 9). */
async function testGenerateNeedsAPrivateUsage() {
  var empties = [
    ["subtle HMAC []", function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, []); }],
    ["subtle AES-GCM []", function () { return subtle.generateKey({ name: "AES-GCM", length: 128 }, false, []); }],
    ["subtle KMAC128 []", function () { return subtle.generateKey({ name: "KMAC128" }, false, []); }],
    ["subtle Ed25519 []", function () { return subtle.generateKey({ name: "Ed25519" }, false, []); }],
    ["subtle Ed25519 [verify]", function () { return subtle.generateKey({ name: "Ed25519" }, false, ["verify"]); }],
    ["subtle ECDH P-256 []", function () { return subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, []); }],
    ["subtle ML-KEM-768 [encapsulateBits]", function () { return subtle.generateKey({ name: "ML-KEM-768" }, false, ["encapsulateBits"]); }],
    ["subtle ML-DSA-44 []", function () { return subtle.generateKey({ name: "ML-DSA-44" }, false, []); }],
    ["subtle RSA-OAEP [encrypt]", function () { return subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["encrypt"]); }],
    ["subtle omitted usages", function () { return subtle.generateKey({ name: "Ed25519" }, false); }],
    ["pki.key.generate Ed25519 usages []", function () { return pki.key.generate("Ed25519", { usages: [] }); }],
  ];
  for (var i = 0; i < empties.length; i++) {
    var c = await codeOf(empties[i][1]);
    check("F6. " + empties[i][0] + " is refused with webcrypto/syntax (" + c + ")", c === "webcrypto/syntax");
  }
  check("F6. CONTROL a key pair whose private key carries a usage generates",
    (await codeOf(function () { return subtle.generateKey({ name: "Ed25519" }, false, ["sign"]); })) === "NO-THROW" &&
    (await codeOf(function () { return subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["verify"]); })) === "NO-THROW" &&
    (await codeOf(function () { return pki.key.generate("ML-KEM-768"); })) === "NO-THROW");
}

/* HKDF, PBKDF2 and X963KDF keys import from `raw` only (W3C Web Cryptography API secs. 30.8 and
   31.8): `jwk` is `webcrypto/not-supported` for import and for export. */
async function testKdfKeysHaveNoJwk() {
  var oct = { kty: "oct", k: Buffer.alloc(32, 3).toString("base64url") };
  var names = ["HKDF", "PBKDF2", "X963KDF"];
  for (var i = 0; i < names.length; i++) {
    var n = names[i];
    var c = await codeOf(function () { return subtle.importKey("jwk", oct, { name: n }, false, ["deriveBits"]); });
    check("F7. importKey jwk " + n + " is refused with webcrypto/not-supported (" + c + ")", c === "webcrypto/not-supported");
    var okp = await codeOf(function () { return subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: Buffer.alloc(32).toString("base64url") }, { name: n }, false, ["deriveBits"]); });
    check("F7. importKey jwk " + n + " with a non-oct JWK is refused with webcrypto/not-supported (" + okp + ")", okp === "webcrypto/not-supported");
    // W3C HKDF and PBKDF2 import: "If extractable is not false, then throw a SyntaxError."
    var ext = await codeOf(function () { return subtle.importKey("raw", Buffer.alloc(32, 3), { name: n }, true, ["deriveBits"]); });
    check("F7. importKey raw " + n + " with extractable true is refused with webcrypto/syntax (" + ext + ")", ext === "webcrypto/syntax");
    var rawKey = await subtle.importKey("raw", Buffer.alloc(32, 3), { name: n }, false, ["deriveBits"]);
    check("F7. CONTROL an " + n + " key imports from raw as non-extractable", rawKey.type === "secret" && rawKey.extractable === false);
    var rawOut = await codeOf(function () { return subtle.exportKey("raw", rawKey); });
    check("F7. exportKey raw of an " + n + " key is refused (" + rawOut + ")", rawOut === "webcrypto/invalid-access");
    var made = new pki.webcrypto.CryptoKey("secret", true, { name: n }, ["deriveBits"], rawKey._handle);
    var e = await codeOf(function () { return subtle.exportKey("jwk", made); });
    check("F7. exportKey jwk of an extractable " + n + " key made by the constructor is refused with webcrypto/not-supported (" + e + ")",
      e === "webcrypto/not-supported");
  }
  check("F7. CONTROL an HMAC key still imports from an oct JWK",
    (await codeOf(function () { return subtle.importKey("jwk", oct, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); })) === "NO-THROW");
}

/* ---- Group E: internal consumers of the raw route ------------------------------------------ */
async function testHpkeRefusesTheHybridForm() {
  var hy = hybridPoints("prime256v1");
  check("E1. hpke refuses a 65-byte P-256 public key in the hybrid form",
    (await codeOf(function () { return pki.hpke.encap(pki.hpke.suites.KEM.DHKEM_P256_HKDF_SHA256, hy[6].hybrid); })) === "hpke/bad-key");
  check("E1. CONTROL hpke takes the uncompressed form of the same point",
    (await codeOf(function () { return pki.hpke.encap(pki.hpke.suites.KEM.DHKEM_P256_HKDF_SHA256, hy[6].plain); })) === "NO-THROW");

  // RFC 9180 sec. 7.1.3: a P-521 private key is a scalar in [1, n - 1], 66 octets wide.
  var kem = pki.hpke.suites.KEM.DHKEM_P521_HKDF_SHA512;
  var pair = pki.hpke.generateKeyPair(kem);
  var enc = pki.hpke.encap(kem, pair.publicKey).enc;
  for (var c of [["n", hexPlus(P521_N, 0)], ["n + 1", hexPlus(P521_N, 1)], ["0", Buffer.alloc(66)]]) {
    check("E2. hpke refuses a P-521 private key of " + c[0],
      (await codeOf((function (sk) { return function () { return pki.hpke.decap(kem, enc, { skm: sk }); }; })(c[1]))) === "hpke/bad-key");
  }
  check("E2. CONTROL hpke takes a P-521 private key of n - 1",
    (await codeOf(function () { return pki.hpke.decap(kem, enc, { skm: hexPlus(P521_N, -1) }); })) === "NO-THROW");
}

async function run() {
  await testRoundTripEveryFamily();
  await testAlgorithmIsRequired();
  await testLengthIsCheckedFirst();
  await testEcScalarRange();
  await testEcPointForm();
  await testFormatFamilyMatrix();
  await testCheckAndUseIsOneRead();
  await testRawExport();
  await testSubtleFormats();
  await testRawRefusalsReachEveryArm();
  await testRawPublicUsages();
  await testHmacImportLength();
  await testEcScalarAtEveryDoor();
  await testHybridPointAtEveryDoor();
  await testStoredPointFormAtEveryDoor();
  await testKeyDerIsOneValue();
  await testRawPrivateExportLeavesOneCopy();
  await testMlDsaChoiceAtEveryDoor();
  await testHpkeRefusesTheHybridForm();
  await testNativeKeyRawExport();
  await testImportHonorsExtractable();
  await testExtractableIsABoolean();
  await testRawLengthPrecedesCopy();
  await testPrivateImportNeedsAUsage();
  await testSecretJwkIsNotPublic();
  await testGenerateNeedsAPrivateUsage();
  await testKdfKeysHaveNoJwk();
  await testAlgorithmReadOnce();
}

// opts.algorithm is read once, so the name the default usages are chosen for is the name the key is
// imported or generated under. A getter answering ECDH first and ECDSA afterwards gives one answer.
async function testAlgorithmReadOnce() {
  function flipping(extra) {
    var reads = 0, o = extra || {};
    Object.defineProperty(o, "name", { enumerable: true, get: function () { reads++; return reads === 1 ? "ECDH" : "ECDSA"; } });
    return o;
  }
  function consistent(key) {
    var name = key.algorithm.name, u = key.usages.slice().sort().join(",");
    if (name === "ECDH") return u === "" || u.indexOf("deriveBits") !== -1 || u.indexOf("deriveKey") !== -1;
    if (name === "ECDSA") return u === "verify" || u === "sign";
    return false;
  }
  var kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var spki = kp.publicKey.export({ type: "spki", format: "der" });
  var raw = Buffer.from(spki.subarray(spki.length - 65));
  var routes = [
    ["raw-public", function () { return pki.key.import(raw, { format: "raw-public", algorithm: flipping({ namedCurve: "P-256" }) }); }],
    ["spki", function () { return pki.key.import(spki, { algorithm: flipping({ namedCurve: "P-256" }) }); }],
  ];
  for (var i = 0; i < routes.length; i++) {
    var got = null, err = null;
    try { got = await routes[i][1](); } catch (e) { err = e; }
    check("AR1: " + routes[i][0] + " import reads opts.algorithm once, so its usages fit its algorithm (" +
      (got ? got.algorithm.name + " [" + got.usages.join(",") + "]" : err && err.code) + ")",
      got !== null && consistent(got));
  }
  // An algorithm member inherited through the prototype is read, as WebIDL reads a dictionary member,
  // and read once into the same record: a SEC1 P-256 key imported under an algorithm whose namedCurve
  // P-384 is inherited is refused as a curve mismatch.
  var sec1Der = kp.privateKey.export({ type: "sec1", format: "der" });
  var inheritsP384 = Object.create({ namedCurve: "P-384" });
  inheritsP384.name = "ECDSA";
  var mismatch;
  try { await pki.key.import(sec1Der, { format: "sec1", algorithm: inheritsP384 }); mismatch = "NO-THROW"; } catch (e) { mismatch = e.code; }
  check("AR2: a SEC1 P-256 key under an algorithm whose inherited namedCurve is P-384 is key/bad-input (" + mismatch + ")",
    mismatch === "key/bad-input");
  var inheritsP256 = Object.create({ name: "ECDSA", namedCurve: "P-256" });
  var matched;
  try { matched = await pki.key.import(sec1Der, { format: "sec1", algorithm: inheritsP256 }); } catch (e) { matched = e.code; }
  check("AR2: CONTROL an inherited name and namedCurve that match the key import it",
    matched !== null && typeof matched === "object" && matched.algorithm.namedCurve === "P-256");
  var pair = null, gerr = null;
  try { pair = await pki.key.generate(flipping({ namedCurve: "P-256" })); } catch (e) { gerr = e; }
  check("AR1: generate reads the algorithm once, so the pair's usages fit its algorithm (" +
    (pair ? pair.privateKey.algorithm.name + " [" + pair.privateKey.usages.join(",") + "]" : gerr && gerr.code) + ")",
    pair !== null && consistent(pair.privateKey) && consistent(pair.publicKey));
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
