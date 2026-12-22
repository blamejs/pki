// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- guard.crypto: the comparison and the digest a security decision rests on, taken through
 * operations captured at load. Pins the guard's own contract: constantTimeEqual answers false for
 * operands of different lengths rather than throwing out of the platform primitive, and digest()
 * computes the platform's own value while a replaced hash prototype cannot change what it covers or
 * what it returns.
 */

var crypto = require("node:crypto");
var helpers = require("../helpers");
var check = helpers.check;
var guard = require("../../lib/guard-all").crypto;

function threw(fn) { try { fn(); return null; } catch (e) { return (e && (e.code || e.name)) || "throw"; } }

function run() {
  // ---- constantTimeEqual ----
  check("equal bytes compare equal",
    guard.constantTimeEqual(Buffer.from("abc"), Buffer.from("abc")) === true);
  check("different bytes of the same length compare unequal",
    guard.constantTimeEqual(Buffer.from("abc"), Buffer.from("abd")) === false);
  /* The platform primitive THROWS on a length mismatch, which is the common case for a comparison
     against untrusted bytes, so the length is answered before it is reached. A caller comparing a
     decoded value against an expected one gets a verdict rather than an untyped error. */
  check("a length mismatch is false rather than a throw out of the platform primitive",
    guard.constantTimeEqual(Buffer.from("abc"), Buffer.from("abcd")) === false &&
    guard.constantTimeEqual(Buffer.from(""), Buffer.from("a")) === false);
  check("CONTROL the platform primitive does throw on that pair, which is what the guard absorbs",
    threw(function () { crypto.timingSafeEqual(Buffer.from("abc"), Buffer.from("abcd")); }) !== null);

  /* The comparison is the operation a MAC verdict rests on, and `crypto.timingSafeEqual` is an ordinary
     writable property of the module object, so a replacement answering `true` accepted any
     equal-length wrong MAC. It is captured at load. */
  var realEqual = crypto.timingSafeEqual;
  var underReplacedEqual, equalLive;
  try {
    crypto.timingSafeEqual = function () { return true; };
    equalLive = crypto.timingSafeEqual(Buffer.from("abc"), Buffer.from("abd")) === true;
    underReplacedEqual = guard.constantTimeEqual(Buffer.from("abc"), Buffer.from("abd"));
  } finally { crypto.timingSafeEqual = realEqual; }
  check("CONTROL the replaced comparison is live, so the next check exercises it", equalLive === true);
  check("a replaced crypto.timingSafeEqual cannot turn unequal bytes into a match",
    underReplacedEqual === false);

  // ---- digest ----
  var MSG = Buffer.from("the message");
  check("a digest is the platform's own value for the same name and bytes",
    guard.digest("sha256", MSG).equals(crypto.createHash("sha256").update(MSG).digest()) &&
    guard.digest("sha512", MSG).equals(crypto.createHash("sha512").update(MSG).digest()));

  /* `update` and `digest` are ordinary writable properties of the hash prototype, so a chained
     `createHash(name).update(b).digest()` lets a replacement decide what the digest is OVER. A digest
     in this toolkit names a key, binds a certificate, or is the value a signature covers, so the
     operations are captured at load and a later replacement reaches nothing. */
  var expected = crypto.createHash("sha256").update(MSG).digest();
  var hashProto = Object.getPrototypeOf(crypto.createHash("sha256"));
  var realUpdate = hashProto.update, realDigest = hashProto.digest;
  var underReplacedUpdate, underReplacedDigest, updateLive, digestLive;
  try {
    Object.defineProperty(hashProto, "update", {
      value: function () { return realUpdate.call(this, Buffer.from("other bytes entirely")); },
      writable: true, configurable: true,
    });
    // CONTROL, inside the window: the replacement is installed, so the check below exercises it.
    updateLive = !crypto.createHash("sha256").update(MSG).digest().equals(expected);
    underReplacedUpdate = guard.digest("sha256", MSG).equals(expected);
  } finally {
    Object.defineProperty(hashProto, "update", { value: realUpdate, writable: true, configurable: true });
  }
  check("CONTROL the replaced update is live, so the next check exercises it", updateLive === true);
  check("a replaced hash update cannot change what a digest covers", underReplacedUpdate === true);

  try {
    Object.defineProperty(hashProto, "digest", {
      value: function () { return Buffer.alloc(32, 0x7a); },
      writable: true, configurable: true,
    });
    digestLive = crypto.createHash("sha256").update(MSG).digest()[0] === 0x7a;
    underReplacedDigest = guard.digest("sha256", MSG).equals(expected);
  } finally {
    Object.defineProperty(hashProto, "digest", { value: realDigest, writable: true, configurable: true });
  }
  check("CONTROL the replaced digest is live too", digestLive === true);
  check("and a replaced digest cannot change the value returned", underReplacedDigest === true);

  /* An algorithm this platform does not have is the caller's error at the point of the call, not a
     value: nothing is returned in its place. */
  check("an unknown algorithm name throws rather than answering",
    threw(function () { guard.digest("sha-not-a-real-one", MSG); }) !== null);

  // ---- xof ----
  /* A single-stage KDF squeezes an extendable-output function for key material, so a replaced `update`
     chooses what the derivation covers and a replaced `digest` chooses the key bytes. */
  var xofExpected = crypto.createHash("shake128", { outputLength: 32 }).update(MSG).digest();
  check("an XOF is the platform's own value for the same name, bytes and length",
    guard.xof("shake128", MSG, 32).equals(xofExpected) &&
    guard.xof("shake256", MSG, 64).length === 64);
  var underReplacedXof, xofLive;
  try {
    Object.defineProperty(hashProto, "update", {
      value: function () { return this; }, writable: true, configurable: true,
    });
    xofLive = crypto.createHash("shake128", { outputLength: 32 }).update(MSG).digest()
      .equals(crypto.createHash("shake128", { outputLength: 32 }).update(Buffer.from("other")).digest());
    underReplacedXof = guard.xof("shake128", MSG, 32).equals(xofExpected);
  } finally {
    Object.defineProperty(hashProto, "update", { value: realUpdate, writable: true, configurable: true });
  }
  check("CONTROL under the replacement the chained XOF form derives the same bytes from different input",
    xofLive === true);
  check("a replaced hash update cannot change what an XOF covers", underReplacedXof === true);

  // ---- hmac ----
  /* HKDF-Extract and every HKDF-Expand round are MACs, so a replacement here decides the pseudo-random
     key a whole key schedule hangs off. The Hmac prototype is its own object, not the Hash one. */
  var MAC_KEY = Buffer.alloc(32, 0x5c);
  var macExpected = crypto.createHmac("sha256", MAC_KEY).update(MSG).digest();
  check("a MAC is the platform's own value for the same name, key and bytes",
    guard.hmac("sha256", MAC_KEY, MSG).equals(macExpected));
  var macProto = Object.getPrototypeOf(crypto.createHmac("sha256", MAC_KEY));
  var realMacUpdate = macProto.update, realMacDigest = macProto.digest;
  var underReplacedMac, macLive, underReplacedMacDigest, macDigestLive;
  try {
    Object.defineProperty(macProto, "update", {
      value: function () { return this; }, writable: true, configurable: true,
    });
    macLive = crypto.createHmac("sha256", MAC_KEY).update(MSG).digest()
      .equals(crypto.createHmac("sha256", MAC_KEY).update(Buffer.from("other")).digest());
    underReplacedMac = guard.hmac("sha256", MAC_KEY, MSG).equals(macExpected);
  } finally {
    Object.defineProperty(macProto, "update", { value: realMacUpdate, writable: true, configurable: true });
  }
  check("CONTROL under the replacement the chained MAC form answers the same for different input",
    macLive === true);
  check("a replaced MAC update cannot change what a MAC covers", underReplacedMac === true);

  try {
    Object.defineProperty(macProto, "digest", {
      value: function () { return Buffer.alloc(32, 0x7a); }, writable: true, configurable: true,
    });
    macDigestLive = crypto.createHmac("sha256", MAC_KEY).update(MSG).digest()[0] === 0x7a;
    underReplacedMacDigest = guard.hmac("sha256", MAC_KEY, MSG).equals(macExpected);
  } finally {
    Object.defineProperty(macProto, "digest", { value: realMacDigest, writable: true, configurable: true });
  }
  check("CONTROL the replaced MAC digest is live too", macDigestLive === true);
  check("and a replaced MAC digest cannot change the value returned", underReplacedMacDigest === true);

  // ---- verify and sign ----
  /* `crypto.verify` and `crypto.sign` are ordinary writable properties of the module object, and they
     were read once per signature at every call site in `lib/`, so a replacement installed after the
     package loaded decided the verdict. Captured at load, a later replacement reaches nothing. */
  var pair = crypto.generateKeyPairSync("ed25519");
  var msg = Buffer.from("the signed bytes", "utf8");
  var good = guard.sign(null, msg, pair.privateKey);
  check("a signature made through the guard verifies through it",
    guard.verify(null, msg, pair.publicKey, good) === true);
  check("and a signature over other bytes does not",
    guard.verify(null, Buffer.from("other", "utf8"), pair.publicKey, good) === false);

  var realVerify = crypto.verify, realSign = crypto.sign;
  var zero = Buffer.alloc(64, 0);
  var underReplacedVerify, verifyLive, underReplacedSign, signLive;
  try {
    crypto.verify = function () { return true; };
    verifyLive = crypto.verify(null, msg, pair.publicKey, zero) === true;
    underReplacedVerify = guard.verify(null, msg, pair.publicKey, zero);
  } finally { crypto.verify = realVerify; }
  check("CONTROL the replaced verifier is live, so the next check exercises it", verifyLive === true);
  check("a replaced crypto.verify cannot turn an all-zero signature into a verdict",
    underReplacedVerify === false);

  try {
    crypto.sign = function () { return Buffer.alloc(64, 0x7a); };
    signLive = crypto.sign(null, msg, pair.privateKey)[0] === 0x7a;
    underReplacedSign = guard.sign(null, msg, pair.privateKey);
  } finally { crypto.sign = realSign; }
  check("CONTROL the replaced signer is live too", signLive === true);
  check("and a replaced crypto.sign cannot decide the signature bytes",
    Buffer.compare(underReplacedSign, good) === 0 &&
    guard.verify(null, msg, pair.publicKey, underReplacedSign) === true);

  // ---- octet alignment ----
  check("a BIT STRING with no unused bits is octet-aligned",
    guard.isOctetAligned({ unusedBits: 0 }) === true &&
    guard.isOctetAligned({ unusedBits: 3 }) === false &&
    guard.isOctetAligned(null) === false);
  function E(code, message) { var e = new Error(message); e.code = code; return e; }
  check("asserting alignment returns the value and refuses an unaligned one through the caller's factory",
    guard.assertOctetAligned({ unusedBits: 0, bytes: Buffer.from("x") }, E, "x/bad", "sig").unusedBits === 0 &&
    threw(function () { guard.assertOctetAligned({ unusedBits: 1 }, E, "x/bad", "sig"); }) === "x/bad");

  testLoadGeneratesOnlyApprovedKeys();
  testEveryCapturedOperationIsImmuneToReplacement();
  testTheSeamCoversEveryOperationThisGuardCaptures();
  testTheKeyIdentityVerbsAnswerForEachKeyKind();
  testPssRestrictionContract();
  testPublicKeyImportNeverReachesThePemReader();
  testPublicKeyRawPublicArm();
  testPublicKeyFromKeyObject();
  testPublicKeyRefusesTheHybridPointForm();
  testEcScalarAndPointFormGuards();
  testEcHybridToUncompressed();
  return testEveryTransformMethodIsImmuneToReplacement().then(testCryptoKeyKindOfReadsTheCapturedAccessor);
}

/* ecHybridToUncompressed rewrites a hybrid point to 0x04 || x || y when its first octet states the
   parity of y, on every curve, and answers null for any other point. */
function testEcHybridToUncompressed() {
  ["prime256v1", "secp384r1", "secp521r1", "brainpoolP256r1"].forEach(function (curve) {
    for (var i = 0; i < 4; i++) {
      var pt = crypto.generateKeyPairSync("ec", { namedCurve: curve }).publicKey.export({ format: "raw-public" });
      var hybrid = crypto.ECDH.convertKey(pt, curve, undefined, undefined, "hybrid");
      var out = guard.ecHybridToUncompressed(hybrid);
      check("ecHybridToUncompressed answers the uncompressed point of a " + curve + " hybrid point (0x0" + hybrid[0].toString(16) + ")",
        Buffer.isBuffer(out) && out.equals(pt) && out !== hybrid && hybrid[0] !== 0x04);
      var wrong = Buffer.from(hybrid); wrong[0] ^= 1;
      check("ecHybridToUncompressed answers null for a " + curve + " hybrid point stating the wrong parity of y",
        guard.ecHybridToUncompressed(wrong) === null);
    }
    var p = crypto.generateKeyPairSync("ec", { namedCurve: curve }).publicKey.export({ format: "raw-public" });
    check("ecHybridToUncompressed answers null for an uncompressed and a compressed " + curve + " point",
      guard.ecHybridToUncompressed(p) === null &&
      guard.ecHybridToUncompressed(crypto.ECDH.convertKey(p, curve, undefined, undefined, "compressed")) === null);
  });
  check("ecHybridToUncompressed answers null for a hybrid octet with an even length, a short point and a non-buffer",
    guard.ecHybridToUncompressed(Buffer.from([0x06, 1, 2, 3])) === null && guard.ecHybridToUncompressed(Buffer.from([0x07])) === null &&
    guard.ecHybridToUncompressed(Buffer.from([0x07, 1])) === null && guard.ecHybridToUncompressed("0601") === null);
  check("ecHybridToUncompressed takes the smallest hybrid point of one octet per coordinate",
    guard.ecHybridToUncompressed(Buffer.from([0x07, 1, 3])).equals(Buffer.from([0x04, 1, 3])));
}

/* Node's WebCrypto CryptoKey carries its kind as a getter on its own prototype. cryptoKeyKindOf reads
   it through the accessor captured at load, so neither an own `type` getter on the key nor a replaced
   getter on the prototype answers, and anything that is not one of node's CryptoKeys answers
   undefined. */
async function testCryptoKeyKindOfReadsTheCapturedAccessor() {
  var pair = await crypto.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var hmac = await crypto.webcrypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  check("cryptoKeyKindOf answers for all three kinds",
    guard.cryptoKeyKindOf(pair.publicKey) === "public" && guard.cryptoKeyKindOf(pair.privateKey) === "private" &&
    guard.cryptoKeyKindOf(hmac) === "secret");
  var ownReads = 0;
  Object.defineProperty(pair.privateKey, "type", { get: function () { ownReads++; return "public"; } });
  check("an own type getter on the key neither answers nor runs (" + ownReads + " read(s))",
    guard.cryptoKeyKindOf(pair.privateKey) === "private" && ownReads === 0);
  var proto = Object.getPrototypeOf(pair.publicKey);
  var d = Object.getOwnPropertyDescriptor(proto, "type");
  var protoReads = 0, kindUnderReplacement;
  try {
    Object.defineProperty(proto, "type", { get: function () { protoReads++; return "secret"; }, configurable: true });
    kindUnderReplacement = guard.cryptoKeyKindOf(pair.publicKey);
  } finally {
    Object.defineProperty(proto, "type", d);
  }
  check("a replaced prototype getter neither answers nor runs (" + protoReads + " read(s))",
    kindUnderReplacement === "public" && protoReads === 0);
  check("cryptoKeyKindOf answers undefined for anything that is not a node CryptoKey",
    guard.cryptoKeyKindOf({ type: "private" }) === undefined && guard.cryptoKeyKindOf(Object.create(proto)) === undefined &&
    guard.cryptoKeyKindOf(crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey) === undefined &&
    guard.cryptoKeyKindOf(null) === undefined && guard.cryptoKeyKindOf("private") === undefined);
}

function _E(code, msg) { var e = new Error(msg); e.code = code; return e; }

/* `raw-public` carries bare public-key bytes and names the key type beside them. node's
   createPublicKey also takes `raw-seed` and `raw-private` and answers with the public half of the
   private key it derives, so a public-key import refuses both. The bytes are copied before they are
   checked, the elliptic-curve point form is held to RFC 5480 sec. 2.2, and each field of the spec is
   read once. */
/* A public KeyObject is already the key: it is returned as it is, bare or as `{ key }`. A private
   KeyObject yields its public half. A secret KeyObject is not a public key and is refused. Each key
   class the import admits is driven, since node reads each through its own code. */
function testPublicKeyFromKeyObject() {
  var pairs = [
    ["Ed25519", crypto.generateKeyPairSync("ed25519")],
    ["P-256", crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })],
    ["RSA", crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })],
    ["ML-DSA-44", crypto.generateKeyPairSync("ml-dsa-44")],
    ["ML-KEM-768", crypto.generateKeyPairSync("ml-kem-768")],
  ];
  pairs.forEach(function (p) {
    var label = p[0], kp = p[1];
    var bare, wrapped, derived, derivedWrapped;
    try { bare = guard.publicKey(kp.publicKey); } catch (_e) { bare = null; }
    try { wrapped = guard.publicKey({ key: kp.publicKey }); } catch (_e) { wrapped = null; }
    try { derived = guard.publicKey(kp.privateKey); } catch (_e) { derived = null; }
    try { derivedWrapped = guard.publicKey({ key: kp.privateKey }); } catch (_e) { derivedWrapped = null; }
    check("publicKey returns a public " + label + " KeyObject as it is", bare === kp.publicKey);
    check("publicKey returns a public " + label + " KeyObject passed as { key } as it is", wrapped === kp.publicKey);
    check("publicKey derives the public half of a private " + label + " KeyObject",
      derived !== null && derived.type === "public" && derived.equals(kp.publicKey));
    check("publicKey derives the public half of a private " + label + " KeyObject passed as { key }",
      derivedWrapped !== null && derivedWrapped.type === "public" && derivedWrapped.equals(kp.publicKey));
  });
  var secret = crypto.createSecretKey(Buffer.alloc(32, 7));
  check("publicKey refuses a secret KeyObject", threw(function () { guard.publicKey(secret); }) === "TypeError");
  check("publicKey refuses a secret KeyObject passed as { key }",
    threw(function () { guard.publicKey({ key: secret }); }) === "TypeError");
  /* The kind is read from the key itself, not from its prototype: a private key given the public
     prototype is still a private key, and only its public half is returned. */
  var disguised = crypto.generateKeyPairSync("ed25519");
  var priv = disguised.privateKey;
  Object.setPrototypeOf(priv, Object.getPrototypeOf(disguised.publicKey));
  var out;
  try { out = guard.publicKey(priv); } catch (_e) { out = null; }
  check("publicKey answers a private key wearing the public prototype with its public half, never the private key",
    out !== null && out !== priv && out.type === "public" && out.equals(disguised.publicKey));
  /* A hybrid-form point is refused on a KeyObject too, whichever way it arrived. */
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var hybridPt = crypto.ECDH.convertKey(ec.publicKey.export({ format: "raw-public" }), "prime256v1", undefined, undefined, "hybrid");
  var hybridKey = null;
  try { hybridKey = crypto.createPublicKey({ key: hybridPt, format: "raw-public", asymmetricKeyType: "ec", namedCurve: "prime256v1" }); }
  catch (_e) { hybridKey = null; }
  if (hybridKey !== null && Buffer.from(hybridKey.export({ format: "raw-public" }))[0] !== 0x04) {
    check("publicKey refuses a public KeyObject holding a hybrid-form point",
      threw(function () { guard.publicKey(hybridKey); }) === "TypeError");
  }
}

function testPublicKeyRawPublicArm() {
  var ed = crypto.generateKeyPairSync("ed25519");
  var edRaw = ed.publicKey.export({ format: "raw-public" });
  check("publicKey imports raw-public Ed25519",
    guard.publicKey({ key: edRaw, format: "raw-public", asymmetricKeyType: "ed25519" }).equals(ed.publicKey));
  var kem = crypto.generateKeyPairSync("ml-kem-768");
  check("publicKey imports raw-public ML-KEM-768 from a Uint8Array",
    guard.publicKey({ key: new Uint8Array(kem.publicKey.export({ format: "raw-public" })), format: "raw-public", asymmetricKeyType: "ml-kem-768" })
      .equals(kem.publicKey));
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var pt = ec.publicKey.export({ format: "raw-public" });
  check("publicKey imports a raw-public P-256 point, uncompressed and compressed",
    guard.publicKey({ key: pt, format: "raw-public", asymmetricKeyType: "ec", namedCurve: "prime256v1" }).equals(ec.publicKey) &&
    guard.publicKey({ key: crypto.ECDH.convertKey(pt, "prime256v1", undefined, undefined, "compressed"), format: "raw-public",
      asymmetricKeyType: "ec", namedCurve: "P-256" }).equals(ec.publicKey));
  var hybrid = crypto.ECDH.convertKey(pt, "prime256v1", undefined, undefined, "hybrid");
  check("publicKey refuses a raw-public point in the hybrid form",
    threw(function () { guard.publicKey({ key: hybrid, format: "raw-public", asymmetricKeyType: "ec", namedCurve: "prime256v1" }); }) === "TypeError");
  check("publicKey refuses a raw-public elliptic-curve point with no curve",
    threw(function () { guard.publicKey({ key: pt, format: "raw-public", asymmetricKeyType: "ec" }); }) === "TypeError");
  check("publicKey refuses raw-seed, from which node would derive a public key",
    threw(function () { guard.publicKey({ key: crypto.randomBytes(32), format: "raw-seed", asymmetricKeyType: "ml-dsa-44" }); }) === "TypeError");
  check("publicKey refuses raw-private, from which node would derive a public key",
    threw(function () { guard.publicKey({ key: ed.privateKey.export({ format: "raw-private" }), format: "raw-private", asymmetricKeyType: "ed25519" }); }) === "TypeError");
  check("publicKey refuses raw-public text",
    threw(function () { guard.publicKey({ key: edRaw.toString("latin1"), format: "raw-public", asymmetricKeyType: "ed25519" }); }) === "TypeError");
  check("publicKey refuses raw-public with no key type",
    threw(function () { guard.publicKey({ key: edRaw, format: "raw-public" }); }) === "TypeError");
  check("publicKey refuses raw-public for a key type with no raw form",
    threw(function () { guard.publicKey({ key: edRaw, format: "raw-public", asymmetricKeyType: "rsa" }); }) === "TypeError");
  var shared = new Uint8Array(new SharedArrayBuffer(32)); shared.set(edRaw);
  check("publicKey refuses raw-public over shared memory",
    threw(function () { guard.publicKey({ key: shared, format: "raw-public", asymmetricKeyType: "ed25519" }); }) === "TypeError");
  var reads = 0;
  var flipping = { key: edRaw, format: "raw-public" };
  Object.defineProperty(flipping, "asymmetricKeyType", { get: function () { reads++; return reads === 1 ? "ed25519" : "x25519"; } });
  var got = guard.publicKey(flipping);
  check("publicKey reads asymmetricKeyType once", reads === 1 && guard.keyTypeOf(got) === "ed25519");
}

/* RFC 5480 sec. 2.2: "The hybrid form of the ECC public key from [X9.62] MUST NOT be used" and "The
   public key MUST be rejected if any other value is included in the first octet." node imports a
   hybrid point through every format and writes it back out in that form, so every elliptic-curve key
   the guard returns is checked, whatever route it came in by. */
function testPublicKeyRefusesTheHybridPointForm() {
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var spki = ec.publicKey.export({ format: "der", type: "spki" });
  var pt = spki.subarray(spki.length - 65);
  var hybrid = crypto.ECDH.convertKey(pt, "prime256v1", undefined, undefined, "hybrid");
  var hybridSpki = Buffer.concat([spki.subarray(0, spki.length - 65), hybrid]);
  check("publicKey refuses an SPKI whose point is in the hybrid form",
    threw(function () { guard.publicKey({ key: hybridSpki, format: "der", type: "spki" }); }) === "TypeError");
  var hybridSec1 = crypto.createPrivateKey({ key: Buffer.concat([
    Buffer.from("30770201010420", "hex"), ec.privateKey.export({ format: "raw-private" }),
    Buffer.from("a00a06082a8648ce3d030107a144034200", "hex"), hybrid]), format: "der", type: "sec1" });
  check("publicKey refuses the public half of a private key whose stored point is hybrid",
    threw(function () { guard.publicKey(hybridSec1); }) === "TypeError");
  var compressed = Buffer.concat([Buffer.from(spki.subarray(0, spki.length - 65)),
    crypto.ECDH.convertKey(pt, "prime256v1", undefined, undefined, "compressed")]);
  compressed[1] -= 32; compressed[spki.length - 65 - 2] -= 32;
  check("CONTROL publicKey accepts an SPKI whose point is compressed",
    guard.publicKey({ key: compressed, format: "der", type: "spki" }).equals(ec.publicKey));
}

/* The order of each curve's base point is held in one table. A scalar is a private key only in
   [1, n - 1] (SEC 1 v2 sec. 3.2), and node's raw and PKCS#8 imports accept 0, n and values above n. */
function testEcScalarAndPointFormGuards() {
  var p256 = guard.ecCurve("prime256v1");
  check("ecCurve answers the P-256 order and scalar width, under either name",
    p256.scalarBytes === 32 && p256.order === BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551") &&
    guard.ecCurve("P-256").order === p256.order && guard.ecCurve("secp521r1").scalarBytes === 66 &&
    guard.ecCurve("brainpoolP512r1").scalarBytes === 64 && guard.ecCurve("nope") === undefined && guard.ecCurve(256) === undefined &&
    guard.ecCurve("toString") === undefined);
  function hx(v, w) { var h = v.toString(16); while (h.length < 2 * w) h = "0" + h; return Buffer.from(h, "hex"); }
  var rows = [["prime256v1", 32], ["secp384r1", 48], ["secp521r1", 66], ["secp256k1", 32],
    ["brainpoolP256r1", 32], ["brainpoolP384r1", 48], ["brainpoolP512r1", 64]];
  rows.forEach(function (r) {
    var n = guard.ecCurve(r[0]).order;
    check("ecScalar on " + r[0] + " accepts 1 and n - 1 and refuses 0, n and n + 1",
      threw(function () { guard.ecScalar(hx(1n, r[1]), r[0], _E, "x/bad", "scalar"); }) === null &&
      threw(function () { guard.ecScalar(hx(n - 1n, r[1]), r[0], _E, "x/bad", "scalar"); }) === null &&
      threw(function () { guard.ecScalar(hx(0n, r[1]), r[0], _E, "x/bad", "scalar"); }) === "x/bad" &&
      threw(function () { guard.ecScalar(hx(n, r[1]), r[0], _E, "x/bad", "scalar"); }) === "x/bad" &&
      threw(function () { guard.ecScalar(hx(n + 1n, r[1]), r[0], _E, "x/bad", "scalar"); }) === "x/bad");
    function openssl(v) { try { crypto.createECDH(r[0]).setPrivateKey(hx(v, r[1])); return "accepted"; } catch (e) { return e.message; } }
    check("the " + r[0] + " order agrees with OpenSSL, which takes n - 1 as a scalar and refuses n",
      openssl(n - 1n) === "accepted" && openssl(n) === "Private key is not valid for specified curve." &&
      guard.ecCurve(r[0]).scalarBytes === r[1]);
  });
  check("ecScalar refuses 0xff..ff on P-256 and an all-zero scalar of any width",
    threw(function () { guard.ecScalar(Buffer.alloc(32, 0xff), "prime256v1", _E, "x/bad", "scalar"); }) === "x/bad" &&
    threw(function () { guard.ecScalar(Buffer.alloc(0), "prime256v1", _E, "x/bad", "scalar"); }) === "x/bad");
  check("ecScalar reads a scalar shorter than the width as its value, and a longer one only with zero padding",
    threw(function () { guard.ecScalar(Buffer.from([0x01]), "prime256v1", _E, "x/bad", "scalar"); }) === null &&
    threw(function () { guard.ecScalar(Buffer.concat([Buffer.alloc(1), hx(5n, 32)]), "prime256v1", _E, "x/bad", "scalar"); }) === null &&
    threw(function () { guard.ecScalar(Buffer.concat([Buffer.from([1]), hx(5n, 32)]), "prime256v1", _E, "x/bad", "scalar"); }) === "x/bad");
  check("ecScalar refuses a curve with no order and a value that is not bytes",
    threw(function () { guard.ecScalar(hx(1n, 32), "secp224k1", _E, "x/bad", "scalar"); }) === "x/bad" &&
    threw(function () { guard.ecScalar("01", "prime256v1", _E, "x/bad", "scalar"); }) === "x/bad");
  /* privateKey reads back the scalar of every EC key it imports. A curve with no order in the table
     is asked through ECDH, which refuses a scalar outside [1, n - 1]. */
  var zero256 = Buffer.concat([Buffer.from("30310201010420", "hex"), Buffer.alloc(32), Buffer.from("a00a06082a8648ce3d030107", "hex")]);
  check("privateKey refuses a P-256 SEC1 key whose scalar is 0",
    threw(function () { guard.privateKey({ key: zero256, format: "der", type: "sec1" }); }) === "TypeError");
  var zero224 = Buffer.concat([Buffer.from("302a020101041c", "hex"), Buffer.alloc(28), Buffer.from("a00706052b81040021", "hex")]);
  check("privateKey refuses a secp224r1 SEC1 key whose scalar is 0, through ECDH",
    threw(function () { guard.privateKey({ key: zero224, format: "der", type: "sec1" }); }) === "TypeError");
  var k224 = crypto.generateKeyPairSync("ec", { namedCurve: "secp224r1" }).privateKey;
  check("CONTROL privateKey imports a secp224r1 key and a raw-private P-384 key",
    guard.privateKey({ key: k224.export({ format: "der", type: "pkcs8" }), format: "der", type: "pkcs8" }).equals(k224) &&
    guard.keyTypeOf(guard.privateKey({ key: crypto.generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey.export({ format: "raw-private" }),
      format: "raw-private", asymmetricKeyType: "ec", namedCurve: "P-384" })) === "ec");
  var n256 = guard.ecCurve("P-256").order;
  check("ecScalarInRange answers the same interval without throwing",
    guard.ecScalarInRange(hx(1n, 32), "P-256") === true && guard.ecScalarInRange(hx(n256 - 1n, 32), "prime256v1") === true &&
    guard.ecScalarInRange(hx(0n, 32), "P-256") === false && guard.ecScalarInRange(hx(n256, 32), "P-256") === false &&
    guard.ecScalarInRange(hx(1n, 32), "secp224k1") === false && guard.ecScalarInRange("01", "P-256") === false);
  var err = (function () { try { guard.ecScalar(hx(0n, 32), "prime256v1", _E, "x/bad", "the scalar"); } catch (e) { return e; } })();
  check("ecScalar names the interval and the label", err.message.indexOf("[1, n - 1]") !== -1 && err.message.indexOf("the scalar") === 0);

  check("ecPointForm answers the form of an uncompressed and a compressed point",
    guard.ecPointForm(Buffer.from([4, 1]), _E, "x/pt", "point") === 4 &&
    guard.ecPointForm(Buffer.from([2, 1]), _E, "x/pt", "point") === 2 &&
    guard.ecPointForm(new Uint8Array([3, 1]), _E, "x/pt", "point") === 3);
  var hyb = (function () { try { guard.ecPointForm(Buffer.from([6, 1]), _E, "x/pt", "point"); } catch (e) { return e; } })();
  check("ecPointForm refuses the hybrid forms, naming them",
    hyb.code === "x/pt" && hyb.message.indexOf("hybrid") !== -1 &&
    threw(function () { guard.ecPointForm(Buffer.from([7, 1]), _E, "x/pt", "point"); }) === "x/pt");
  check("ecPointForm refuses any other first octet, an empty point, and a value that is not bytes",
    threw(function () { guard.ecPointForm(Buffer.from([0]), _E, "x/pt", "point"); }) === "x/pt" &&
    threw(function () { guard.ecPointForm(Buffer.from([5, 1]), _E, "x/pt", "point"); }) === "x/pt" &&
    threw(function () { guard.ecPointForm(Buffer.alloc(0), _E, "x/pt", "point"); }) === "x/pt" &&
    threw(function () { guard.ecPointForm([4, 1], _E, "x/pt", "point"); }) === "x/pt");
}

/* OpenSSL's PEM reader prompts for a passphrase on a block carrying RFC 1421 encryption headers
   (CVE-2026-143948 on Node below 26.15.0) and derives a public key from a CERTIFICATE or PRIVATE KEY
   block, so the public-key import refuses every spec that would reach it: text, a buffer, a "pem"
   format, and no format. The PEM here carries the headers, which on an unpatched runtime would block
   the process if it ever reached OpenSSL. */
function testPublicKeyImportNeverReachesThePemReader() {
  var kp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var pem = kp.publicKey.export({ format: "pem", type: "spki" });
  var parts = pem.split("\n");
  var headed = [parts[0], "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF", ""]
    .concat(parts.slice(1)).join("\n");
  check("publicKey refuses PEM text", threw(function () { guard.publicKey(headed); }) === "TypeError");
  check("publicKey refuses a buffer, which node would read as PEM",
    threw(function () { guard.publicKey(Buffer.from(headed)); }) === "TypeError");
  check("publicKey refuses format pem", threw(function () { guard.publicKey({ key: headed, format: "pem" }); }) === "TypeError");
  check("publicKey refuses a spec with no format", threw(function () { guard.publicKey({ key: headed }); }) === "TypeError");
  check("publicKey refuses null", threw(function () { guard.publicKey(null); }) === "TypeError");
  var der = kp.publicKey.export({ format: "der", type: "spki" });
  check("CONTROL publicKey imports SPKI DER",
    guard.publicKey({ key: der, format: "der", type: "spki" }).equals(kp.publicKey));
  check("CONTROL publicKey imports a JWK",
    guard.publicKey({ key: kp.publicKey.export({ format: "jwk" }), format: "jwk" }).equals(kp.publicKey));
  check("CONTROL publicKey derives the public half of a private KeyObject, bare or in a spec",
    guard.publicKey(kp.privateKey).equals(kp.publicKey) &&
    guard.publicKey({ key: kp.privateKey }).equals(kp.publicKey));
  /* Each field is read once: a spec whose `format` getter answers "der" to a check and "pem" to the
     import cannot steer the bytes into the PEM reader. */
  var reads = 0;
  var flipping = { key: der, type: "spki" };
  Object.defineProperty(flipping, "format", { get: function () { reads++; return reads === 1 ? "der" : "pem"; } });
  check("publicKey reads format once", guard.publicKey(flipping).equals(kp.publicKey) && reads === 1);

  /* An object carrying the KeyObject prototype without being one is not a key: node checks the
     native brand, finds none, and reads the object as a spec whose absent format means PEM. */
  var fake = Object.create(Object.getPrototypeOf(kp.publicKey));
  Object.defineProperty(fake, "key", { value: headed });
  check("publicKey refuses an object that wears the KeyObject prototype without the native brand",
    threw(function () { guard.publicKey(fake); }) === "TypeError" &&
    threw(function () { guard.publicKey({ key: fake }); }) === "TypeError");
  check("isKeyObject answers false for that object", guard.isKeyObject(fake) === false);

  /* PKCS#1 names two structures and node imports either as a public key, deriving the public half
     of an RSAPrivateKey. A public-key import of PKCS#1 accepts only an RSAPublicKey. */
  var rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaPrivPkcs1 = rsa.privateKey.export({ format: "der", type: "pkcs1" });
  var rsaPubPkcs1 = rsa.publicKey.export({ format: "der", type: "pkcs1" });
  check("publicKey refuses an RSAPrivateKey offered as PKCS#1 public material",
    threw(function () { guard.publicKey({ key: rsaPrivPkcs1, format: "der", type: "pkcs1" }); }) === "TypeError");
  check("CONTROL publicKey imports an RSAPublicKey",
    guard.publicKey({ key: rsaPubPkcs1, format: "der", type: "pkcs1" }).equals(rsa.publicKey));
  check("CONTROL and accepts it as a Uint8Array",
    guard.publicKey({ key: new Uint8Array(rsaPubPkcs1), format: "der", type: "pkcs1" }).equals(rsa.publicKey));
}

/* isRsaFamily, pssRestriction and pssConflict are the one definition of the RFC 4055 rule that
   pki.key.correspondsTo and the issued-certificate key matches share. rsaEncryption and
   id-RSASSA-PSS are one RSA family (sec. 1.2); a key pins only what its own parameters state, in a
   record with no prototype; two pins conflict on the hash or the mask generator (sec. 3.3) and never
   on the salt floor (sec. 3.1). */
function testPssRestrictionContract() {
  var signing = require("../helpers/signing");
  var rsaSpki = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" });
  function imp(der) { return guard.publicKey({ key: der, format: "der", type: "spki" }); }
  var rsa = imp(rsaSpki);
  var bare = imp(signing.pssRestrictedSpki(rsaSpki, null));
  var p256 = imp(signing.pssRestrictedSpki(rsaSpki, { name: "sha256", salt: 32 }));
  var p256s64 = imp(signing.pssRestrictedSpki(rsaSpki, { name: "sha256", salt: 64 }));
  var p512 = imp(signing.pssRestrictedSpki(rsaSpki, { name: "sha512", salt: 64 }));
  var mgf512 = imp(signing.pssRestrictedSpki(rsaSpki, { name: "sha256", mgf1: "sha512", salt: 32 }));
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey;
  check("isRsaFamily answers true for rsaEncryption and id-RSASSA-PSS and false for EC",
    guard.isRsaFamily(rsa) === true && guard.isRsaFamily(p256) === true && guard.isRsaFamily(ec) === false);
  check("isRsaFamily refuses a value that is not an asymmetric KeyObject", threw(function () { guard.isRsaFamily({}); }) === "TypeError");
  var r = guard.pssRestriction(p256);
  check("pssRestriction reads the pins of a restricted key",
    r.hashAlgorithm === "sha256" && r.mgf1HashAlgorithm === "sha256" && r.saltLength === 32);
  check("pssRestriction returns a record with no prototype", Object.getPrototypeOf(r) === null);
  check("pssRestriction pins nothing for rsaEncryption, for id-RSASSA-PSS with no parameters, and for EC",
    Object.keys(guard.pssRestriction(rsa)).length === 0 && Object.keys(guard.pssRestriction(bare)).length === 0 &&
    Object.keys(guard.pssRestriction(ec)).length === 0);
  Object.prototype.hashAlgorithm = "sha512";
  var inherited;
  try { inherited = guard.pssConflict(guard.pssRestriction(bare), guard.pssRestriction(p256)); }
  finally { delete Object.prototype.hashAlgorithm; }
  check("an inherited hashAlgorithm cannot answer as a pin the key never carried", inherited === false);
  check("pssConflict: a different hash conflicts", guard.pssConflict(guard.pssRestriction(p256), guard.pssRestriction(p512)) === true);
  check("pssConflict: a different mask generator conflicts", guard.pssConflict(guard.pssRestriction(p256), guard.pssRestriction(mgf512)) === true);
  check("pssConflict: a different salt floor does not conflict", guard.pssConflict(guard.pssRestriction(p256), guard.pssRestriction(p256s64)) === false);
  check("pssConflict: a key that pins nothing conflicts with nothing",
    guard.pssConflict(guard.pssRestriction(rsa), guard.pssRestriction(p512)) === false &&
    guard.pssConflict(guard.pssRestriction(bare), guard.pssRestriction(p512)) === false);
  function dig(x, y) { return guard.pssDigest(guard.pssRestriction(x), guard.pssRestriction(y)); }
  check("pssDigest: the pinned hash, from either record", dig(p256, rsa) === "sha256" && dig(rsa, p512) === "sha512" && dig(p256, p256s64) === "sha256");
  check("pssDigest: sha256 when neither record pins a hash", dig(rsa, bare) === "sha256");
  check("pssDigest: null when the records conflict", dig(p256, p512) === null);
  // The engine applies the MGF1 hash a restricted key pins, so two halves that pin the same MGF1 hash
  // admit one signature; one half pinning an MGF1 hash apart from the digest, against a half that uses
  // the digest's own MGF1, admits none.
  check("pssDigest: null when only one record pins an MGF1 hash other than the digest, from either side",
    dig(mgf512, rsa) === null && dig(bare, mgf512) === null);
  check("pssDigest: the digest when both records pin the same MGF1 hash apart from it", dig(mgf512, mgf512) === "sha256");

  /* pssUsable decides the whole signature both keys admit: the digest pssDigest chooses, and the salt
     floor, which RFC 8017 sec. 9.1.1 step 3 bounds by the modulus (emLen >= hLen + sLen + 2, with
     emLen = ceil((modBits - 1) / 8)). A 2048-bit key holds at most 222 salt octets under SHA-256 and
     190 under SHA-512. */
  function pssAt(hash, salt) { return imp(signing.pssRestrictedSpki(rsaSpki, { name: hash, salt: salt })); }
  var u = guard.pssUsable(p256, p256s64);
  check("pssUsable: the digest and the larger salt floor, in a record with no prototype",
    u !== null && u.digest === "sha256" && u.saltLength === 64 && Object.getPrototypeOf(u) === null);
  var none = guard.pssUsable(rsa, bare);
  check("pssUsable: sha256 and no salt floor when neither key pins one",
    none !== null && none.digest === "sha256" && !Object.prototype.hasOwnProperty.call(none, "saltLength"));
  check("pssUsable: null where pssDigest is null", guard.pssUsable(p256, p512) === null && guard.pssUsable(mgf512, rsa) === null);
  check("pssUsable: the largest SHA-256 salt floor a 2048-bit modulus holds is usable, from either side",
    guard.pssUsable(rsa, pssAt("sha256", 222)) !== null && guard.pssUsable(pssAt("sha256", 222), rsa).saltLength === 222);
  check("pssUsable: one octet past it is not, from either side",
    guard.pssUsable(rsa, pssAt("sha256", 223)) === null && guard.pssUsable(pssAt("sha256", 223), bare) === null);
  check("pssUsable: a SHA-256 floor of 300 is not", guard.pssUsable(rsa, pssAt("sha256", 300)) === null);
  check("pssUsable: the larger of two floors is the one bounded by the modulus",
    guard.pssUsable(p256, pssAt("sha256", 223)) === null && guard.pssUsable(pssAt("sha256", 223), p256) === null);
  check("pssUsable: the SHA-512 bound is 190",
    guard.pssUsable(rsa, pssAt("sha512", 190)) !== null && guard.pssUsable(rsa, pssAt("sha512", 191)) === null);
  check("pssUsable refuses a value that is not an asymmetric KeyObject", threw(function () { guard.pssUsable({}, rsa); }) === "TypeError");

  /* The engine reads an id-RSASSA-PSS key whose parameters pin a hash it does not sign PSS under (a
     SHA-3 hash) as pinning SHA-1, and reads a trailerField other than 1 as absent. Neither key can make
     any signature, and the record pssRestriction returns for it states a restriction the key does not
     carry, so the salt bound computed from it is wrong too. The engine cannot encode either key back
     to a SubjectPublicKeyInfo, and pssUsable answers null for both, from either side. */
  var sha3k = pssAt("sha3-256", 32);
  check("CONTROL the engine reports a SHA-3-256 restriction as SHA-1",
    guard.pssRestriction(sha3k).hashAlgorithm === "sha1" && guard.pssRestriction(sha3k).mgf1HashAlgorithm === "sha1");
  check("pssUsable: null for a SHA-3-256 restriction, from either side and against a key with no parameters",
    guard.pssUsable(rsa, sha3k) === null && guard.pssUsable(sha3k, rsa) === null && guard.pssUsable(bare, sha3k) === null);
  check("pssUsable: null for a SHA-3-512 restriction whose salt floor fits even the SHA-1 bound",
    guard.pssUsable(rsa, pssAt("sha3-512", 20)) === null);
  check("pssUsable: null for a SHA-3-256 restriction paired with itself", guard.pssUsable(sha3k, sha3k) === null);
  var trailer2 = imp(signing.pssRestrictedSpki(rsaSpki, { name: "sha256", salt: 32, trailer: 2 }));
  check("pssUsable: null for a trailerField of 2, from either side",
    guard.pssUsable(rsa, trailer2) === null && guard.pssUsable(trailer2, rsa) === null);
  var asn1 = require("../../lib/asn1-der");
  var sha3Priv = crypto.createPrivateKey({ key: asn1.build.sequence([asn1.build.integer(0n),
    asn1.decode(signing.pssRestrictedSpki(rsaSpki, { name: "sha3-256", salt: 32 })).children[0].bytes,
    asn1.build.octetString(crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "der", type: "pkcs1" }))]),
  format: "der", type: "pkcs8" });
  check("pssUsable: null for a private key carrying a SHA-3-256 restriction", guard.pssUsable(sha3Priv, rsa) === null);
}

/* A secret KeyObject is a KeyObject, and it is not one the asymmetric accessors belong to: node
   refuses them for that receiver. So a verb admitting all three kinds and then reaching for one of
   them turns a caller's wrong key kind into a raw TypeError, where the module it was called from had
   promised a typed refusal. The tolerant verbs answer `undefined` for a secret key, which is what the
   accessor itself answered before it was captured, and the strict ones refuse it naming the guard
   rather than letting node's own message out. */
function testTheKeyIdentityVerbsAnswerForEachKeyKind() {
  var pair = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var secret = crypto.createSecretKey(Buffer.alloc(32));
  var forged = { asymmetricKeyType: "rsa", type: "public" };

  check("CONTROL the accessor itself answers undefined for a secret key, which is the contract the " +
    "tolerant verbs keep", secret.asymmetricKeyType === undefined);

  check("keyTypeOf answers for an asymmetric key", guard.keyTypeOf(pair.publicKey) === "ec" &&
    guard.keyTypeOf(pair.privateKey) === "ec");
  check("keyTypeOf answers undefined for a secret key rather than throwing",
    guard.keyTypeOf(secret) === undefined);
  check("keyDetailsOf answers undefined for a secret key rather than throwing",
    guard.keyDetailsOf(secret) === undefined);
  check("keyTypeOf and keyDetailsOf answer undefined for a forged object carrying the field",
    guard.keyTypeOf(forged) === undefined && guard.keyDetailsOf(forged) === undefined);
  check("keyTypeOf answers undefined for a non-object",
    guard.keyTypeOf(null) === undefined && guard.keyTypeOf("pem") === undefined &&
    guard.keyTypeOf(Buffer.alloc(4)) === undefined);

  // keyKindOf covers all three kinds, because `type` is the one accessor every KeyObject carries.
  check("keyKindOf answers for all three key kinds",
    guard.keyKindOf(pair.publicKey) === "public" && guard.keyKindOf(pair.privateKey) === "private" &&
    guard.keyKindOf(secret) === "secret");
  check("keyKindOf answers undefined for a forged object", guard.keyKindOf(forged) === undefined);

  // The strict verbs name the guard they belong to, so a wrong key kind reads as a caller fault
  // rather than as an internal invariant of the runtime.
  function refusalOf(fn) {
    try { fn(); return null; } catch (e) { return (e instanceof TypeError) ? e.message : "not-a-TypeError"; }
  }
  var strictSecret = refusalOf(function () { return guard.keyType(secret); });
  check("keyType refuses a secret key and names itself (" + strictSecret + ")",
    strictSecret !== null && strictSecret.indexOf("guard.crypto.keyType") === 0);
  var strictDetails = refusalOf(function () { return guard.keyDetails(secret); });
  check("keyDetails refuses a secret key and names itself",
    strictDetails !== null && strictDetails.indexOf("guard.crypto.keyDetails") === 0);
  var strictSize = refusalOf(function () { return guard.secretKeySize(pair.publicKey); });
  check("secretKeySize refuses an asymmetric key and names itself",
    strictSize !== null && strictSize.indexOf("guard.crypto.secretKeySize") === 0);
  check("and secretKeySize answers for the kind it belongs to", guard.secretKeySize(secret) === 32);
}

/* The seam at test/helpers/crypto-tap.js exists because this module's captures make a wrapper
   installed afterwards invisible. That only holds if the seam wraps the SAME operations: an operation
   this guard captures and the seam does not is one a vector can still wrap, with the wrapper never
   consulted, the counter left at zero and the check reading as a passing fix. DERIVED from this
   module's own source, so adding a capture here and not there fails the gate rather than quietly
   deleting a suite's coverage. */
function testTheSeamCoversEveryOperationThisGuardCaptures() {
  var fs = require("node:fs");
  var path = require("node:path");
  var root = path.join(__dirname, "..", "..");
  var guardSrc = fs.readFileSync(path.join(root, "lib", "guard-crypto.js"), "utf8");
  var seamSrc = fs.readFileSync(path.join(root, "test", "helpers", "crypto-tap.js"), "utf8");

  var captured = [], re = /nodeCrypto\.([A-Za-z_$][\w$]*)/g, m;
  while ((m = re.exec(guardSrc)) !== null) {
    if (captured.indexOf(m[1]) === -1) captured.push(m[1]);
  }
  check("the capture list was read off the guard (" + captured.length + " name(s))", captured.length > 20);

  /* `constants` is the one name on that list with nothing to wrap, and the reason is measured rather
     than assumed: it is a non-writable, non-configurable property of the module, and each value on it
     is non-writable too, so an assignment silently fails and `defineProperty` throws. */
  var d = Object.getOwnPropertyDescriptor(crypto, "constants");
  check("CONTROL crypto.constants is non-writable and non-configurable, so it is not wrappable",
    d !== undefined && d.writable === false && d.configurable === false);

  var notWrappable = ["constants"];
  var uncovered = captured.filter(function (name) {
    if (notWrappable.indexOf(name) !== -1) return false;
    // A module property appears in the seam's OPS list; a constructor or a namespace the guard reads
    // THROUGH appears as a wrapProto holder instead.
    return seamSrc.indexOf("\"" + name + "\"") === -1 && seamSrc.indexOf("nodeCrypto." + name) === -1;
  });
  check("every operation this guard captures is one the test seam also wraps" +
    (uncovered.length ? " (uncovered: " + uncovered.join(", ") + ")" : ""), uncovered.length === 0);
}

// Capturing the CONSTRUCTION closes only half of it: the object a construction returns carries its
// methods as ordinary prototype properties, and a static sits on a constructor the module exports, so
// each is still a live read from the caller's side. Every arm replaces one of those and drives the
// verb that owns it. The replacement target differs per arm, which is why these are not rows in the
// module-property table above.
async function testEveryTransformMethodIsImmuneToReplacement() {
  var marked = Buffer.alloc(16, 0x5a);
  var key = Buffer.alloc(32, 11);
  var iv = Buffer.alloc(12, 13);
  var cipherProto = Object.getPrototypeOf(crypto.createCipheriv("aes-256-gcm", key, iv));
  var decipherProto = Object.getPrototypeOf(crypto.createDecipheriv("aes-256-gcm", key, iv));
  var ecdhProto = Object.getPrototypeOf(crypto.createECDH("prime256v1"));
  var realSetAuthTag = decipherProto.setAuthTag;
  var ecSample = crypto.createECDH("prime256v1");
  ecSample.generateKeys();
  var scalar = ecSample.getPrivateKey();
  var wantPoint = ecSample.getPublicKey(null, "uncompressed");
  var compressed = ecSample.getPublicKey(null, "compressed");
  var aesKeyObj = crypto.generateKeyPairSync("ed25519").publicKey;
  // A CryptoKey belonging to NODE's WebCrypto, which is the case `nodeExportKey` exists for, and the
  // bytes it exports with nothing replaced.
  var nodeCryptoKey = (await crypto.webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).publicKey;
  var nodeKeyWant = Buffer.from(await crypto.webcrypto.subtle.exportKey("spki", nodeCryptoKey));
  function bytesEqualLocal(a, b) { return Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b); }
  function strictEqualLocal(a, b) { return a === b; }

  // A sealed message to open, made before any replacement is installed.
  function seal(aad) {
    var c = guard.cipher("aes-256-gcm", key, iv, { authTagLength: 16 });
    if (aad) guard.transformSetAAD(c, aad);
    var body = Buffer.concat([guard.transformUpdate(c, Buffer.from("the plaintext")), guard.transformFinal(c)]);
    return { body: body, tag: guard.cipherAuthTag(c) };
  }
  var sealed = seal(null);
  var sealedWithAad = seal(Buffer.from("the aad"));

  function openUnder(tag, aad) {
    var d = guard.decipher("aes-256-gcm", key, iv, { authTagLength: 16 });
    if (aad) guard.transformSetAAD(d, aad);
    guard.decipherSetAuthTag(d, tag);
    return Buffer.concat([guard.transformUpdate(d, sealedWithAad.body), guard.transformFinal(d)]).toString();
  }
  // The same message opened the way a lib file used to, through the receiver. This is the control
  // side of the tag arm: it must refuse the genuine message that the verb still opens.
  function openLive(tag, aad) {
    var d = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    if (aad) d.setAAD(aad);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(sealedWithAad.body), d.final()]).toString();
  }

  var ARMS = [
    { what: "Cipheriv.prototype.setAAD", holder: cipherProto, prop: "setAAD",
      fake: function () { return this; },
      verb: function () { return seal(Buffer.from("the aad")).tag; },
      want: function () { return sealedWithAad.tag; }, same: bytesEqualLocal },
    { what: "Cipheriv.prototype.getAuthTag", holder: cipherProto, prop: "getAuthTag",
      fake: function () { return marked; },
      verb: function () { return seal(null).tag; },
      want: function () { return sealed.tag; }, same: bytesEqualLocal },
    // The one that fails OPEN rather than wrong: a decryptor with no tag set authenticates against
    // nothing, so the message opens whatever its tag says.
    /* The tag is what says an AEAD message is genuine, and MEASURED, the exposure is not that a
       replacement opens a forged message: a decryptor whose tag was never set refuses anyway, because
       node requires the state. What a replacement does is decide WHICH tag the ciphertext is checked
       against, so the verdict stops being a function of the message. The fake substitutes a tag of its
       own, and under it the receiver-side call refuses a GENUINE message while the verb still opens
       it. */
    { what: "Decipheriv.prototype.setAuthTag", holder: decipherProto, prop: "setAuthTag",
      fake: function () { return realSetAuthTag.call(this, Buffer.alloc(16, 0xff)); },
      verb: function () { return openUnder(sealedWithAad.tag, Buffer.from("the aad")); },
      liveAnswer: function () { return openLive(sealedWithAad.tag, Buffer.from("the aad")); },
      want: function () { return "the plaintext"; }, same: strictEqualLocal },
    { what: "Decipheriv.prototype.setAutoPadding", holder: decipherProto, prop: "setAutoPadding",
      fake: function () { return this; },
      verb: function () {
        var d = guard.decipher("aes-256-cbc", key, Buffer.alloc(16, 3));
        guard.transformNoPadding(d);
        var c = guard.cipher("aes-256-cbc", key, Buffer.alloc(16, 3));
        guard.transformNoPadding(c);
        var ct = Buffer.concat([guard.transformUpdate(c, Buffer.alloc(32, 7)), guard.transformFinal(c)]);
        return Buffer.concat([guard.transformUpdate(d, ct), guard.transformFinal(d)]).length;
      },
      want: function () { return 32; }, same: strictEqualLocal },
    { what: "Cipheriv.prototype.update", holder: cipherProto, prop: "update",
      fake: function () { return marked; },
      verb: function () { return seal(null).body; },
      want: function () { return sealed.body; }, same: bytesEqualLocal },
    { what: "Cipheriv.prototype.final", holder: cipherProto, prop: "final",
      fake: function () { return marked; },
      verb: function () { return seal(null).body; },
      want: function () { return sealed.body; }, same: bytesEqualLocal },
    { what: "ECDH.prototype.setPrivateKey", holder: ecdhProto, prop: "setPrivateKey",
      fake: function () { return this; },
      verb: function () { return guard.ecPointFromScalar("prime256v1", scalar); },
      want: function () { return wantPoint; }, same: bytesEqualLocal },
    { what: "ECDH.prototype.getPublicKey", holder: ecdhProto, prop: "getPublicKey",
      fake: function () { return Buffer.alloc(65, 0x04); },
      verb: function () { return guard.ecPointFromScalar("prime256v1", scalar); },
      want: function () { return wantPoint; }, same: bytesEqualLocal },
    { what: "ECDH.convertKey (a static on the constructor)", holder: crypto.ECDH, prop: "convertKey",
      fake: function () { return Buffer.alloc(65, 0x04); },
      verb: function () { return guard.ecConvertPoint(compressed, "prime256v1", "uncompressed"); },
      want: function () { return wantPoint; }, same: bytesEqualLocal },
    { what: "crypto.webcrypto.subtle.exportKey", holder: crypto.webcrypto.subtle, prop: "exportKey",
      fake: function () { return Promise.resolve(marked.buffer); },
      verb: null,   // settled below: it is the one arm whose verb returns a promise
      want: function () { return nodeKeyWant; }, same: bytesEqualLocal },
    // `instanceof` reads the constructor and then asks its `Symbol.hasInstance`, so the holder here is
    // the well-known symbol rather than a named property.
    { what: "crypto.KeyObject[Symbol.hasInstance]", holder: crypto.KeyObject, prop: Symbol.hasInstance,
      fake: function () { return false; },
      verb: function () { return guard.isKeyObject(aesKeyObj); },
      want: function () { return true; }, same: strictEqualLocal },
  ];

  var immune = 0, controls = 0, exercised = 0;

  ARMS.forEach(function (arm) {
    if (arm.verb === null) return;   // handled after the loop; counted there too
    exercised += 1;
    var had = Object.prototype.hasOwnProperty.call(arm.holder, arm.prop);
    var real = arm.holder[arm.prop];
    var under, verbThrew = null, live, liveThrew = null;
    var want = arm.want();
    try {
      Object.defineProperty(arm.holder, arm.prop, { value: arm.fake, writable: true, configurable: true });
      try { under = arm.verb(); } catch (e) { verbThrew = (e && e.message) || "throw"; }
      // CONTROL: the replacement must be reachable through the receiver, which is how a lib file
      // would have reached it. Without this an arm whose verb simply refused would read as immune.
      try { live = arm.holder[arm.prop] === arm.fake; } catch (e2) { liveThrew = e2; }
      // The stronger control, where the arm carries one: the SAME replacement must change the answer
      // on the receiver-side call. An arm without it rests on the method merely being reachable.
      if (arm.liveAnswer !== undefined) {
        var liveAnswer;
        try { liveAnswer = arm.liveAnswer(); } catch (e3) { liveAnswer = "threw:" + ((e3 && e3.code) || "throw"); }
        check("CONTROL " + arm.what + ": the same replacement DOES change the receiver-side answer (" +
          liveAnswer + ")", !arm.same(liveAnswer, want));
      }
    } finally {
      if (had) Object.defineProperty(arm.holder, arm.prop, { value: real, writable: true, configurable: true });
      else delete arm.holder[arm.prop];
    }
    // Every arm compares a value, including the setAuthTag one: its verb RETURNS the refusal code
    // rather than throwing, so a replacement that opened the message would show as a different value.
    var held = verbThrew === null && arm.same(under, want);
    if (held) immune += 1;
    if (live === true && liveThrew === null) controls += 1;
    check("guard.crypto owns " + arm.what + ": a replacement does not change the verb's answer" +
      (verbThrew === null ? "" : " (verb threw \"" + verbThrew + "\")"), held);
    check("CONTROL " + arm.what + ": the replacement was installed and reachable through the receiver",
      live === true && liveThrew === null);
  });
  /* The one arm whose verb returns a promise, run apart from the synchronous loop. Node's own
     WebCrypto export is the fallback for a CryptoKey from another implementation, and it hands back
     key material, so a replacement decides those bytes. */
  var exportArm = ARMS.filter(function (a) { return a.prop === "exportKey"; })[0];
  var realExport = crypto.webcrypto.subtle.exportKey;
  var exportUnder = null, exportThrew = null, exportLive;
  try {
    Object.defineProperty(crypto.webcrypto.subtle, "exportKey",
      { value: exportArm.fake, writable: true, configurable: true });
    exportLive = crypto.webcrypto.subtle.exportKey === exportArm.fake;
    try { exportUnder = Buffer.from(await guard.nodeExportKey("spki", nodeCryptoKey)); }
    catch (e) { exportThrew = (e && e.message) || "throw"; }
  } finally {
    Object.defineProperty(crypto.webcrypto.subtle, "exportKey",
      { value: realExport, writable: true, configurable: true });
  }
  var exportHeld = exportThrew === null && bytesEqualLocal(exportUnder, nodeKeyWant);
  exercised += 1;
  if (exportHeld) immune += 1;
  if (exportLive) controls += 1;
  check("guard.crypto owns " + exportArm.what + ": a replacement does not change the bytes exported" +
    (exportThrew === null ? "" : " (threw \"" + exportThrew + "\")"), exportHeld);
  check("CONTROL " + exportArm.what + ": the replacement was installed and reachable through the receiver",
    exportLive);

  check("every transform method and static was exercised (" + immune + "/" + ARMS.length + " immune, " +
    controls + "/" + ARMS.length + " controls fired)",
  exercised === ARMS.length && immune === ARMS.length && controls === ARMS.length);
}

// Every operation the guard exposes is one node:crypto carries as an ordinary writable property, so a
// replacement installed after this module loaded decides what the operation returns. Each case below
// replaces one and drives the guard verb that owns it, asserting the verb's answer is NOT the value
// the replacement chose. The CONTROL in the same arm reads the operation off the module handle the way
// a lib file used to, proving the replacement was installed and reachable: without it, a verb that
// happened to refuse would read as immune.
function testEveryCapturedOperationIsImmuneToReplacement() {
  var MARK = "replacement-chose-this";
  var marked = Buffer.alloc(32, 0x5a);
  var rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var x1 = crypto.generateKeyPairSync("x25519");
  var x2 = crypto.generateKeyPairSync("x25519");
  var mlkem = crypto.generateKeyPairSync("ml-kem-768");
  var aesKey = Buffer.alloc(32, 7);
  var iv = Buffer.alloc(16, 9);
  var mlkemCt = guard.encapsulate(mlkem.publicKey).ciphertext;
  var markedSecretKey = guard.secretKey(marked);
  var ecSample = crypto.createECDH("prime256v1");
  ecSample.generateKeys();
  var ecScalar = ecSample.getPrivateKey();

  var oaepCt = guard.publicEncrypt({ key: rsa.publicKey, padding: guard.padding.RSA_PKCS1_OAEP, oaepHash: "sha256" }, Buffer.alloc(16, 3));
  var x1Pkcs8 = guard.exportKey(x1.privateKey, { format: "der", type: "pkcs8" });
  var hex = function (v) { return Buffer.isBuffer(v) ? v.toString("hex") : String(v); };
  var isMarkedBytes = function (v) { return hex(v) === marked.toString("hex"); };
  var bytesEqual = function (a, b) { return Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b); };
  var strictEqual = function (a, b) { return a === b; };
  // A replacement that THROWS cannot plant a value, so its arm is immune when the verb completes and
  // the control fires when the module-handle read raises the marked error.
  var threwIsFake = function () { return false; };

  var CASES = [
    { op: "randomBytes", fake: function () { return marked; },
      verb: function () { return guard.randomBytes(32); },
      live: function () { return crypto.randomBytes(32); },
      isFake: isMarkedBytes },
    { op: "randomFillSync", fake: function (b) { marked.copy(b); return b; },
      verb: function () { return guard.randomFill(Buffer.alloc(32)); },
      live: function () { return crypto.randomFillSync(Buffer.alloc(32)); },
      isFake: isMarkedBytes },
    { op: "randomUUID", fake: function () { return MARK; },
      verb: function () { return guard.randomUUID(); },
      live: function () { return crypto.randomUUID(); },
      isFake: function (v) { return v === MARK; } },
    { op: "createHash", fake: function () { throw new Error(MARK); },
      verb: function () { return guard.digest("sha256", Buffer.from("abc")).toString("hex"); },
      live: function () { return crypto.createHash("sha256").update("abc").digest("hex"); },
      isFake: threwIsFake, deterministic: true, same: strictEqual },
    { op: "createHmac", fake: function () { throw new Error(MARK); },
      verb: function () { return guard.hmac("sha256", aesKey, Buffer.from("abc")).toString("hex"); },
      live: function () { return crypto.createHmac("sha256", aesKey).update("abc").digest("hex"); },
      isFake: threwIsFake, deterministic: true, same: strictEqual },
    { op: "pbkdf2Sync", fake: function () { return marked; },
      verb: function () { return guard.pbkdf2("pw", Buffer.alloc(8, 1), 10, 32, "sha256"); },
      live: function () { return crypto.pbkdf2Sync("pw", Buffer.alloc(8, 1), 10, 32, "sha256"); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
    { op: "hkdfSync", fake: function () { return marked.buffer; },
      verb: function () { return Buffer.from(guard.hkdf("sha256", aesKey, Buffer.alloc(8), Buffer.alloc(0), 32)); },
      live: function () { return Buffer.from(crypto.hkdfSync("sha256", aesKey, Buffer.alloc(8), Buffer.alloc(0), 32)); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
    { op: "diffieHellman", fake: function () { return marked; },
      verb: function () { return guard.diffieHellman({ privateKey: x1.privateKey, publicKey: x2.publicKey }); },
      live: function () { return crypto.diffieHellman({ privateKey: x1.privateKey, publicKey: x2.publicKey }); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
    { op: "encapsulate", fake: function () { return { sharedKey: marked, ciphertext: marked }; },
      verb: function () { return guard.encapsulate(mlkem.publicKey).sharedKey; },
      live: function () { return crypto.encapsulate(mlkem.publicKey).sharedKey; },
      isFake: isMarkedBytes },
    { op: "decapsulate", fake: function () { return marked; },
      verb: function () { return guard.decapsulate(mlkem.privateKey, mlkemCt); },
      live: function () { return crypto.decapsulate(mlkem.privateKey, mlkemCt); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
    { op: "generateKeyPairSync", fake: function () { throw new Error(MARK); },
      verb: function () { return guard.generateKeyPair("x25519").publicKey.asymmetricKeyType; },
      live: function () { return crypto.generateKeyPairSync("x25519").publicKey.asymmetricKeyType; },
      isFake: threwIsFake, deterministic: true, same: strictEqual },
    { op: "createPublicKey", fake: function () { return rsa.publicKey; },
      verb: function () { return guard.publicKey(x1.privateKey).asymmetricKeyType; },
      live: function () { return crypto.createPublicKey(x1.privateKey).asymmetricKeyType; },
      isFake: function (v) { return v === "rsa"; }, deterministic: true, same: strictEqual },
    { op: "createPrivateKey", fake: function () { return rsa.privateKey; },
      verb: function () { return guard.privateKey({ key: x1Pkcs8, format: "der", type: "pkcs8" }).asymmetricKeyType; },
      live: function () { return crypto.createPrivateKey({ key: x1Pkcs8, format: "der", type: "pkcs8" }).asymmetricKeyType; },
      isFake: function (v) { return v === "rsa"; }, deterministic: true, same: strictEqual },
    // The fixture is built BEFORE the replacement is installed: a fake that called the operation it
    // replaces would recurse into itself, and the control would read as a throw rather than a hit.
    { op: "createSecretKey", fake: function () { return markedSecretKey; },
      verb: function () { return guard.exportKey(guard.secretKey(aesKey)); },
      live: function () { return guard.exportKey(crypto.createSecretKey(aesKey)); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
    { op: "createCipheriv", fake: function () { throw new Error(MARK); },
      verb: function () { var c = guard.cipher("aes-256-cbc", aesKey, iv); return Buffer.concat([c.update(Buffer.alloc(16)), c.final()]).toString("hex"); },
      live: function () { var c = crypto.createCipheriv("aes-256-cbc", aesKey, iv); return Buffer.concat([c.update(Buffer.alloc(16)), c.final()]).toString("hex"); },
      isFake: threwIsFake, deterministic: true, same: strictEqual },
    { op: "createDecipheriv", fake: function () { throw new Error(MARK); },
      verb: function () { var d = guard.decipher("aes-256-cbc", aesKey, iv); d.setAutoPadding(false); return Buffer.concat([d.update(Buffer.alloc(16)), d.final()]).toString("hex"); },
      live: function () { var d = crypto.createDecipheriv("aes-256-cbc", aesKey, iv); d.setAutoPadding(false); return Buffer.concat([d.update(Buffer.alloc(16)), d.final()]).toString("hex"); },
      isFake: threwIsFake, deterministic: true, same: strictEqual },
    { op: "createECDH", fake: function () { throw new Error(MARK); },
      verb: function () { return guard.ecPointFromScalar("prime256v1", ecScalar); },
      live: function () { var e = crypto.createECDH("prime256v1"); e.setPrivateKey(ecScalar); return e.getPublicKey(null, "uncompressed"); },
      isFake: threwIsFake, deterministic: true, same: bytesEqual },
    { op: "publicEncrypt", fake: function () { return marked; },
      verb: function () { return guard.publicEncrypt({ key: rsa.publicKey, padding: guard.padding.RSA_PKCS1_OAEP, oaepHash: "sha256" }, Buffer.alloc(16, 3)); },
      live: function () { return crypto.publicEncrypt({ key: rsa.publicKey, padding: guard.padding.RSA_PKCS1_OAEP, oaepHash: "sha256" }, Buffer.alloc(16, 3)); },
      isFake: isMarkedBytes },
    { op: "privateDecrypt", fake: function () { return marked; },
      verb: function () { return guard.privateDecrypt({ key: rsa.privateKey, padding: guard.padding.RSA_PKCS1_OAEP, oaepHash: "sha256" }, oaepCt); },
      live: function () { return crypto.privateDecrypt({ key: rsa.privateKey, padding: guard.padding.RSA_PKCS1_OAEP, oaepHash: "sha256" }, oaepCt); },
      isFake: isMarkedBytes, deterministic: true, same: bytesEqual },
  ];

  /* A random operation returns a different value every call, so "the answer did not change" cannot be
     the test for one: the signal is that the answer is not the value the REPLACEMENT chose. A
     replacement that throws is read the same way, by whether the verb completed. Where the operation
     IS deterministic the case says so, and the answer is compared against the unreplaced one too. */
  var immune = 0, controlsFired = 0;
  CASES.forEach(function (c) {
    var want = c.verb();              // the answer with nothing replaced
    var real = crypto[c.op];
    var under, verbThrew = null, live, liveThrew = null;
    try {
      crypto[c.op] = c.fake;
      try { under = c.verb(); } catch (e) { verbThrew = e.message; }
      try { live = c.live(); } catch (e2) { liveThrew = e2.message; }
    } finally { crypto[c.op] = real; }
    var held = verbThrew === null && !c.isFake(under) &&
      (c.deterministic !== true || c.same(under, want));
    // The control must show the replacement WAS reachable: either the module-handle read returned
    // the replacement's value, or it threw the replacement's error. Without it, a verb that happened
    // to refuse for its own reasons would read as immune.
    var controlShowed = liveThrew !== null ? liveThrew.indexOf(MARK) >= 0 : c.isFake(live);
    if (held) immune += 1;
    if (controlShowed) controlsFired += 1;
    check("guard.crypto owns " + c.op + ": a replacement after load does not change the verb's answer" +
      (verbThrew === null ? "" : " (verb threw \"" + verbThrew + "\")"), held);
    check("CONTROL " + c.op + ": the same replacement DOES reach a module-handle read" +
      (liveThrew === null ? "" : " (threw)"), controlShowed);
  });
  check("every captured operation was exercised (" + immune + "/" + CASES.length + " immune, " +
    controlsFired + "/" + CASES.length + " controls fired)",
  immune === CASES.length && controlsFired === CASES.length);
}

// The module captures the three KeyObject `export` methods by making a sample key pair at load, which
// makes the generation part of `require`. An algorithm outside the FIPS 140-3 boundary therefore makes
// the WHOLE package unloadable under `crypto.setFips(1)`: OpenSSL's FIPS provider carries no Ed25519,
// so the generation raises ERR_OSSL_EVP_UNSUPPORTED before any export is reached, and a caller needing
// only approved RSA or EC operations cannot require the package at all. The prototypes do not depend
// on the algorithm (measured: the ed25519, P-256 and RSA pairs all yield the same two prototypes), so
// the sample is an approved algorithm and one pair serves both.
//
// Driven in a CHILD process: the module is already loaded here, and the property is about what its
// load does, so reloading it in-process would leave every other module holding the first instance.
function testLoadGeneratesOnlyApprovedKeys() {
  var spawnSync = require("node:child_process").spawnSync;
  var probe =
    "var c = require('node:crypto');" +
    "var calls = [];" +
    "var real = c.generateKeyPairSync;" +
    "c.generateKeyPairSync = function (alg) { calls.push(String(alg)); return real.apply(c, arguments); };" +
    "require('./lib/guard-crypto.js');" +
    "process.stdout.write(JSON.stringify(calls));";
  var rv = spawnSync(process.execPath, ["-e", probe], { encoding: "utf8", cwd: process.cwd() });
  check("the load probe ran", rv.status === 0);
  var calls;
  try { calls = JSON.parse(rv.stdout || "[]"); } catch (_e) { calls = ["UNPARSEABLE:" + rv.stdout]; }

  // Everything OpenSSL's FIPS provider does not carry. A sample key drawn from one of these is what
  // turns a load into a failure for a FIPS deployment.
  var OUTSIDE_FIPS = ["ed25519", "ed448", "x25519", "x448"];
  var offending = calls.filter(function (alg) { return OUTSIDE_FIPS.indexOf(alg) !== -1; });
  check("requiring guard-crypto generates no key outside the FIPS boundary",
    offending.length === 0);
  check("and it generates at most one sample pair, since both prototypes come from one",
    calls.length <= 1);

  runDerKeyImports();
  runKeyCapsBeforeCopy();
}

/* The size cap on DER and raw-public key material is measured on the caller's view, before the copy
   the import hands node. MEASURED by `process.memoryUsage().arrayBuffers`, which counts the store a
   copy lands in: a 64 MiB input refused after the copy has allocated another 64 MiB. */
function runKeyCapsBeforeCopy() {
  var oversize = 64 * 1024 * 1024;
  var big = Buffer.alloc(oversize, 0x30);
  var bigAb = big.buffer.slice(big.byteOffset, big.byteOffset + oversize);
  function grew(fn) {
    if (global.gc) global.gc();
    var before = process.memoryUsage().arrayBuffers;
    var code = threw(fn);
    return { code: code, mib: (process.memoryUsage().arrayBuffers - before) / (1024 * 1024) };
  }
  var cases = [
    ["publicKey der spki", function () { guard.publicKey({ key: big, format: "der", type: "spki" }); }],
    ["publicKey der spki from an ArrayBuffer", function () { guard.publicKey({ key: bigAb, format: "der", type: "spki" }); }],
    ["privateKey der pkcs8", function () { guard.privateKey({ key: big, format: "der", type: "pkcs8" }); }],
    ["publicKey raw-public ml-dsa-87", function () { guard.publicKey({ key: big, format: "raw-public", asymmetricKeyType: "ml-dsa-87" }); }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var r = grew(cases[i][1]);
    check("guard.crypto " + cases[i][0] + " refuses a 64 MiB input with a TypeError and allocates under 1 MiB (" +
      r.code + ", " + r.mib.toFixed(1) + " MiB)", r.code === "TypeError" && r.mib < 1);
  }
  var mlDsa87 = crypto.generateKeyPairSync("ml-dsa-87").publicKey;
  check("CONTROL publicKey imports the largest raw-public key node defines, ML-DSA-87 at 2592 octets",
    guard.publicKey({ key: mlDsa87.export({ format: "raw-public" }), format: "raw-public", asymmetricKeyType: "ml-dsa-87" }).equals(mlDsa87));
}

/* A DER key is one DER value at both imports, and an EC private key's stored public points are held
   to RFC 5480 sec. 2.2 at privateKey, whichever of the two fields carries them. */
function runDerKeyImports() {
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var spki = ec.publicKey.export({ format: "der", type: "spki" });
  var pk8 = ec.privateKey.export({ format: "der", type: "pkcs8" });
  var tail = Buffer.from([0]);
  check("publicKey refuses a DER SPKI followed by trailing bytes",
    threw(function () { guard.publicKey({ key: Buffer.concat([spki, tail]), format: "der", type: "spki" }); }) === "TypeError");
  check("privateKey refuses a DER PKCS#8 followed by trailing bytes",
    threw(function () { guard.privateKey({ key: Buffer.concat([pk8, tail]), format: "der", type: "pkcs8" }); }) === "TypeError");
  check("publicKey refuses DER key material over shared memory",
    threw(function () { var s = new Uint8Array(new SharedArrayBuffer(spki.length)); s.set(spki); guard.publicKey({ key: s, format: "der", type: "spki" }); }) === "TypeError");
  check("CONTROL publicKey and privateKey import the same DER from an ArrayBuffer",
    threw(function () {
      guard.publicKey({ key: spki.buffer.slice(spki.byteOffset, spki.byteOffset + spki.length), format: "der", type: "spki" });
      guard.privateKey({ key: pk8.buffer.slice(pk8.byteOffset, pk8.byteOffset + pk8.length), format: "der", type: "pkcs8" });
    }) === null);
  check("publicKey refuses DER key material that is not a byte view",
    threw(function () { guard.publicKey({ key: "30", format: "der", type: "spki" }); }) === "TypeError");

  var j = ec.publicKey.export({ format: "jwk" });
  var pub = Buffer.concat([Buffer.from([4]), Buffer.from(j.x, "base64url"), Buffer.from(j.y, "base64url")]);
  var hybrid = (pub[64] & 1) ? 7 : 6;
  var inner = Buffer.from(pk8); inner[pk8.indexOf(pub)] = hybrid;
  check("privateKey refuses a PKCS#8 whose ECPrivateKey publicKey is hybrid",
    threw(function () { guard.privateKey({ key: inner, format: "der", type: "pkcs8" }); }) === "TypeError");
  var root = require("../../lib/asn1-der").decode(pk8);
  function outer(form, unused) {
    var p = Buffer.from(pub); p[0] = form;
    var bs = Buffer.concat([Buffer.from([0x81, p.length + 1, unused]), p]);
    return Buffer.concat([Buffer.from([0x30, 0x81, 3 + root.children[1].bytes.length + root.children[2].bytes.length + bs.length]),
      Buffer.from([0x02, 0x01, 0x01]), root.children[1].bytes, root.children[2].bytes, bs]);
  }
  check("privateKey refuses a OneAsymmetricKey whose outer publicKey is hybrid",
    threw(function () { guard.privateKey({ key: outer(hybrid, 0), format: "der", type: "pkcs8" }); }) === "TypeError");
  check("privateKey refuses a OneAsymmetricKey whose outer publicKey declares unused bits",
    threw(function () { guard.privateKey({ key: outer(4, 1), format: "der", type: "pkcs8" }); }) === "TypeError");
  check("CONTROL privateKey imports the OneAsymmetricKey whose outer publicKey is uncompressed",
    threw(function () { guard.privateKey({ key: outer(4, 0), format: "der", type: "pkcs8" }); }) === null);
  var sec1 = ec.privateKey.export({ format: "der", type: "sec1" });
  var sec1Hybrid = Buffer.from(sec1); sec1Hybrid[sec1.indexOf(pub)] = hybrid;
  check("privateKey refuses a SEC1 key whose publicKey is hybrid",
    threw(function () { guard.privateKey({ key: sec1Hybrid, format: "der", type: "sec1" }); }) === "TypeError");

  // PEM never reaches node's reader: a PEM key would skip the DER decode and the outer publicKey check.
  var pem = ec.privateKey.export({ format: "pem", type: "pkcs8" });
  check("privateKey refuses a PEM string",
    threw(function () { guard.privateKey(pem); }) === "TypeError");
  check("privateKey refuses a key spec in the PEM format",
    threw(function () { guard.privateKey({ key: pem, format: "pem", type: "pkcs8" }); }) === "TypeError");
  check("privateKey refuses a key spec naming no format",
    threw(function () { guard.privateKey({ key: pem }); }) === "TypeError");
  check("privateKey refuses a bare buffer",
    threw(function () { guard.privateKey(Buffer.from(pem)); }) === "TypeError");
  check("CONTROL privateKey imports a JWK private key",
    threw(function () { guard.privateKey({ key: ec.privateKey.export({ format: "jwk" }), format: "jwk" }); }) === null);

  // node decrypts a passphrase-encrypted key itself and imports the plaintext without the DER decode
  // and the publicKey checks; the toolkit decrypts first and passes the plaintext.
  var encPk8 = ec.privateKey.export({ format: "der", type: "pkcs8", cipher: "aes-256-cbc", passphrase: "pw" });
  check("privateKey refuses a passphrase",
    threw(function () { guard.privateKey({ key: encPk8, format: "der", type: "pkcs8", passphrase: "pw" }); }) === "TypeError");

  // A private key structure states its own public half, and node exports the stated one.
  var ecOther = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var otherPub = ecOther.publicKey.export({ format: "raw-public" });
  var plantedPk8 = Buffer.from(pk8); otherPub.copy(plantedPk8, pk8.indexOf(pub));
  check("privateKey refuses an ECPrivateKey whose publicKey is not the point its scalar generates",
    threw(function () { guard.privateKey({ key: plantedPk8, format: "der", type: "pkcs8" }); }) === "TypeError");
  var plantedSec1 = Buffer.from(sec1); otherPub.copy(plantedSec1, sec1.indexOf(pub));
  check("privateKey refuses the same planted point in a SEC1 key",
    threw(function () { guard.privateKey({ key: plantedSec1, format: "der", type: "sec1" }); }) === "TypeError");
  var ecJwk = ec.privateKey.export({ format: "jwk" });
  check("privateKey refuses a JWK whose x and y are another key's point",
    threw(function () {
      var o = ecOther.publicKey.export({ format: "jwk" });
      guard.privateKey({ key: { kty: "EC", crv: "P-256", d: ecJwk.d, x: o.x, y: o.y }, format: "jwk" });
    }) !== null);
  var foreignOuter = (function () {
    var bs = Buffer.concat([Buffer.from([0x81, otherPub.length + 1, 0]), otherPub]);
    return Buffer.concat([Buffer.from([0x30, 0x81, 3 + root.children[1].bytes.length + root.children[2].bytes.length + bs.length]),
      Buffer.from([0x02, 0x01, 0x01]), root.children[1].bytes, root.children[2].bytes, bs]);
  })();
  check("privateKey refuses a OneAsymmetricKey whose outer publicKey is another key's point",
    threw(function () { guard.privateKey({ key: foreignOuter, format: "der", type: "pkcs8" }); }) === "TypeError");

  var rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rj = rsa.privateKey.export({ format: "jwk" });
  var rjOther = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" });
  function rsaJwk(over) { return { key: Object.assign({}, rj, over), format: "jwk" }; }
  check("CONTROL privateKey imports a genuine RSA JWK",
    threw(function () { guard.privateKey(rsaJwk({})); }) === null);
  check("privateKey refuses an RSA JWK whose modulus is not p * q",
    threw(function () { guard.privateKey(rsaJwk({ n: rjOther.n })); }) !== null);
  check("privateKey refuses an RSA PKCS#1 key whose modulus is not p * q",
    threw(function () {
      var a1 = require("../../lib/asn1-der"), bb = a1.build;
      function big(s) { return BigInt("0x" + Buffer.from(s, "base64url").toString("hex")); }
      var der = bb.sequence([bb.integer(0n), bb.integer(big(rjOther.n)), bb.integer(big(rj.e)), bb.integer(big(rj.d)),
        bb.integer(big(rj.p)), bb.integer(big(rj.q)), bb.integer(big(rj.dp)), bb.integer(big(rj.dq)), bb.integer(big(rj.qi))]);
      guard.privateKey({ key: der, format: "der", type: "pkcs1" });
    }) === "TypeError");
  check("privateKey refuses an RSA key whose private exponent does not invert its public exponent",
    threw(function () { guard.privateKey(rsaJwk({ e: "Aw" })); }) === "TypeError");
  check("privateKey refuses an RSA key whose CRT exponent does not invert e",
    threw(function () { guard.privateKey(rsaJwk({ dq: rj.dp })); }) === "TypeError");
  check("privateKey refuses an RSA key whose CRT coefficient is not q^-1 mod p",
    threw(function () { guard.privateKey(rsaJwk({ qi: rj.dp })); }) === "TypeError");
  runMultiPrimeRsa();

  var slh = crypto.generateKeyPairSync("slh-dsa-sha2-128f");
  var slhRaw = slh.privateKey.export({ format: "raw-private" });
  var slhFlip = Buffer.from(slhRaw); slhFlip[slhFlip.length - 1] ^= 1;
  check("CONTROL privateKey imports a genuine SLH-DSA raw-private key",
    threw(function () { guard.privateKey({ key: slhRaw, format: "raw-private", asymmetricKeyType: "slh-dsa-sha2-128f" }); }) === null);
  // The SLH-DSA check costs one signature, so it runs where the public half is taken from the key.
  var slhBad = guard.privateKey({ key: slhFlip, format: "raw-private", asymmetricKeyType: "slh-dsa-sha2-128f" });
  check("privateKey imports an SLH-DSA key whose PK.root its seeds do not generate, with no signature made",
    slhBad !== null && typeof slhBad === "object");
  check("publicKey refuses to derive that key's public half",
    threw(function () { guard.publicKey(slhBad); }) === "TypeError");
  var slhGood = guard.privateKey({ key: slhRaw, format: "raw-private", asymmetricKeyType: "slh-dsa-sha2-128f" });
  var t0 = process.hrtime.bigint();
  var slhPubA = guard.publicKey(slhGood);
  var firstNs = process.hrtime.bigint() - t0;
  t0 = process.hrtime.bigint();
  var slhPubB = guard.publicKey(slhGood);
  var secondNs = process.hrtime.bigint() - t0;
  check("CONTROL a genuine SLH-DSA key's public half derives, and the check runs once per key (" +
    firstNs + " ns, then " + secondNs + " ns)",
    slhPubA.equals(slhPubB) && secondNs * 4n < firstNs);

  runPublicKeyRefusesPrivateStructures(ec, pk8, sec1, plantedPk8, plantedSec1, rj);
}

/* An OpenSSL 3-prime key (RFC 8017 App. A.1.2 version 1) is held to sec. 3.2 for every prime, in
   PKCS#8 and in PKCS#1, and its fields are rewritten one at a time to break one relation each. */
function runMultiPrimeRsa() {
  var a1 = require("../../lib/asn1-der"), bb = a1.build;
  var pem = require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "fixtures", "rsa-multiprime", "rsa-3prime.pem"), "utf8");
  var pk8 = Buffer.from(pem.split("\n").filter(function (l) { return l.length > 0 && l.indexOf("-----") !== 0; }).join(""), "base64");
  var inner = a1.read.octetString(a1.decode(pk8).children[2]);
  var f = a1.decode(inner).children;
  var ints = f.slice(0, 9).map(function (c) { return a1.read.integer(c); });
  var info = f[9].children[0].children.map(function (c) { return a1.read.integer(c); });
  function pkcs1(over, infoOver, infos) {
    var v = ints.map(function (x, i) { return over && over[i] !== undefined ? over[i] : x; });
    var r = info.map(function (x, i) { return infoOver && infoOver[i] !== undefined ? infoOver[i] : x; });
    var kids = v.map(function (x) { return bb.integer(x); });
    if (infos !== false) kids.push(bb.sequence([bb.sequence(r.map(function (x) { return bb.integer(x); }))]));
    return bb.sequence(kids);
  }
  function pkcs8Of(der) { var k = a1.decode(pk8).children; return bb.sequence([bb.raw(k[0].bytes), bb.raw(k[1].bytes), bb.octetString(der)]); }
  check("CONTROL privateKey imports an OpenSSL 3-prime RSA PKCS#8 key",
    threw(function () { guard.privateKey({ key: pk8, format: "der", type: "pkcs8" }); }) === null);
  check("CONTROL privateKey imports the same key as PKCS#1, and publicKey derives its public half",
    threw(function () { guard.publicKey(guard.privateKey({ key: inner, format: "der", type: "pkcs1" })); }) === null);
  var refused = [
    ["a modulus of the same length that is not r1 * r2 * r3", pkcs1({ 1: ints[1] + 2n })],
    ["a d_i that does not invert e modulo r_i - 1", pkcs1(null, { 1: info[1] + 2n })],
    ["a d_i that is not reduced modulo r_i - 1", pkcs1(null, { 1: info[1] + info[0] - 1n })],
    ["a t_i that is not (r1 * r2)^-1 mod r_i", pkcs1(null, { 2: info[2] + 1n })],
    ["a t_i that is not reduced modulo r_i", pkcs1(null, { 2: info[2] + info[0] })],
    ["version 0 beside otherPrimeInfos", pkcs1({ 0: 0n })],
    ["a d that inverts e modulo p - 1 and q - 1 and not modulo r_3 - 1", liftedD()],
  ];
  // d' = d + lcm(p - 1, q - 1) keeps e * d' = 1 modulo p - 1 and q - 1, so dP and dQ are unchanged; d_3
  // is recomputed as d' mod (r_3 - 1) and t_3 is kept, so only e * d' = 1 mod (r_3 - 1) is broken.
  function liftedD() {
    function gcd(x, y) { while (y !== 0n) { var t = x % y; x = y; y = t; } return x; }
    var p1 = ints[4] - 1n, q1 = ints[5] - 1n, r1 = info[0] - 1n;
    var lcm = p1 / gcd(p1, q1) * q1;
    var d2 = ints[3] + lcm;
    if (d2 % r1 === ints[3] % r1) d2 = d2 + lcm;
    return pkcs1({ 3: d2 }, { 1: d2 % r1 });
  }
  for (var c of refused) {
    var der = c[1];
    check("privateKey refuses a 3-prime RSA PKCS#1 key carrying " + c[0],
      threw(function () { guard.privateKey({ key: der, format: "der", type: "pkcs1" }); }) === "TypeError");
    check("privateKey refuses a 3-prime RSA PKCS#8 key carrying " + c[0],
      threw(function () { guard.privateKey({ key: pkcs8Of(der), format: "der", type: "pkcs8" }); }) === "TypeError");
  }
  check("privateKey refuses a version-1 RSA key carrying no otherPrimeInfos",
    threw(function () { guard.privateKey({ key: pkcs8Of(pkcs1({ 1: ints[4] * ints[5] }, null, false)), format: "der", type: "pkcs8" }); }) !== null);
  runRsaPrimeConditions();
  runMultiPrimeRsaJwk();
}

/* A multi-prime RSA JWK lists r3..ru in `oth` (RFC 7518 sec. 6.3.2.7). privateKey holds the key in
   that order, so the PKCS#8 and the JWK it exports equal the source key's, and a JWK whose `oth`
   lists the primes in another order is refused. `kty` and `oth` are each read once. */
function runMultiPrimeRsaJwk() {
  var fs = require("node:fs"), path = require("node:path");
  function permutations(list) {
    if (list.length <= 1) return [list.slice()];
    var out = [];
    list.forEach(function (item, i) {
      permutations(list.slice(0, i).concat(list.slice(i + 1))).forEach(function (rest) { out.push([item].concat(rest)); });
    });
    return out;
  }
  ["rsa-3prime.pem", "rsa-4prime.pem", "rsa-5prime.pem"].forEach(function (name) {
    var pem = fs.readFileSync(path.join(__dirname, "..", "fixtures", "rsa-multiprime", name), "utf8");
    var pk8 = Buffer.from(pem.split("\n").filter(function (l) { return l.length > 0 && l.indexOf("-----") !== 0; }).join(""), "base64");
    var src = guard.privateKey({ key: pk8, format: "der", type: "pkcs8" });
    var jwk = src.export({ format: "jwk" });
    var got = null;
    var err = threw(function () { got = guard.privateKey({ key: jwk, format: "jwk" }); });
    check("privateKey imports the JWK the OpenSSL " + name + " key exports (" + err + ")", err === null);
    if (got === null) return;
    check("privateKey holds the " + name + " JWK as the source key's PKCS#8",
      Buffer.compare(got.export({ format: "der", type: "pkcs8" }), src.export({ format: "der", type: "pkcs8" })) === 0);
    check("privateKey holds the " + name + " JWK with oth in the stated order",
      JSON.stringify(got.export({ format: "jwk" }).oth) === JSON.stringify(jwk.oth));
    if (jwk.oth.length < 2) return;
    var orders = permutations([0, 1, 2].slice(0, jwk.oth.length)).filter(function (p) {
      return p.some(function (v, i) { return v !== i; });
    });
    orders.forEach(function (order) {
      var reordered = Object.assign({}, jwk, { oth: order.map(function (i) { return jwk.oth[i]; }) });
      check("privateKey refuses the " + name + " JWK with its oth entries in the order " + order.join(","),
        threw(function () { guard.privateKey({ key: reordered, format: "jwk" }); }) === "TypeError");
    });
    var tooMany = Object.assign({}, jwk, { oth: [jwk.oth[0], jwk.oth[1], jwk.oth[0], jwk.oth[1]] });
    check("privateKey refuses an RSA JWK carrying four oth entries",
      threw(function () { guard.privateKey({ key: tooMany, format: "jwk" }); }) === "TypeError");
    var padded = Object.assign({}, jwk, { oth: [jwk.oth[0], Object.assign({}, jwk.oth[1], { t: "" })] });
    check("privateKey refuses an RSA JWK oth entry whose t is zero octets",
      threw(function () { guard.privateKey({ key: padded, format: "jwk" }); }) === "TypeError");
    var lead = Buffer.concat([Buffer.from([0]), Buffer.from(jwk.qi, "base64url")]).toString("base64url");
    check("privateKey imports a multi-prime RSA JWK whose qi carries a leading zero octet as the same key",
      Buffer.compare(guard.privateKey({ key: Object.assign({}, jwk, { qi: lead }), format: "jwk" }).export({ format: "der", type: "pkcs8" }),
        src.export({ format: "der", type: "pkcs8" })) === 0);
  });

  var two = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" });
  var four = guard.privateKey({ key: Buffer.from(fs.readFileSync(path.join(__dirname, "..", "fixtures", "rsa-multiprime", "rsa-4prime.pem"), "utf8")
    .split("\n").filter(function (l) { return l.length > 0 && l.indexOf("-----") !== 0; }).join(""), "base64"), format: "der", type: "pkcs8" })
    .export({ format: "jwk" });
  var othReads = 0;
  var flipping = Object.assign({}, two);
  Object.defineProperty(flipping, "oth", { enumerable: true, get: function () { othReads++; return othReads === 1 ? undefined : four.oth; } });
  var flipped = null;
  var flipErr = threw(function () { flipped = guard.privateKey({ key: flipping, format: "jwk" }); });
  check("privateKey reads an RSA JWK's oth once, and node holds the two-prime key that read stated (" + flipErr + ", " + othReads + " read)",
    flipErr === null && othReads === 1 && flipped.asymmetricKeyDetails.modulusLength === 2048 && flipped.export({ format: "jwk" }).oth === undefined);
  var ktyReads = 0;
  var ktyFlip = Object.assign({}, four);
  Object.defineProperty(ktyFlip, "kty", { enumerable: true, get: function () { ktyReads++; return ktyReads === 1 ? "EC" : "RSA"; } });
  check("privateKey reads a JWK's kty once, and node imports the key type that read named",
    threw(function () { guard.privateKey({ key: ktyFlip, format: "jwk" }); }) !== null && ktyReads === 1);
}

/* RFC 8017 sec. 3.2 holds each r_i to an odd prime, distinct from the others, each CRT exponent to
   [1, r_i - 1) and each CRT coefficient to [1, r_i). Each key below satisfies every congruence the
   import checks, and node imports it. The ranges and the parity are checked at import; primality
   costs tens of milliseconds per prime, so it runs where the public half is first taken from the key,
   as the SLH-DSA check does. */
function runRsaPrimeConditions() {
  var a1 = require("../../lib/asn1-der"), bb = a1.build;
  var e = 65537n;
  function gcd(x, y) { while (y !== 0n) { var t = x % y; x = y; y = t; } return x; }
  function inv(a, m) {
    var r0 = m, r1 = ((a % m) + m) % m, s0 = 0n, s1 = 1n;
    while (r1 !== 0n) { var qt = r0 / r1; var t = r0 - qt * r1; r0 = r1; r1 = t; t = s0 - qt * s1; s0 = s1; s1 = t; }
    if (r0 !== 1n) throw new Error("no inverse");
    return ((s0 % m) + m) % m;
  }
  function prime(bits) {
    for (;;) { var p = crypto.generatePrimeSync(bits, { bigint: true }); if (gcd(e, p - 1n) === 1n) return p; }
  }
  /* An RSAPrivateKey over the factors `rs`, whatever they are, with every field the congruences fix. */
  function keyOf(rs, over) {
    over = over || {};
    var lambda = 1n, i;
    for (i = 0; i < rs.length; i++) { var m = rs[i] - 1n; lambda = lambda / gcd(lambda, m) * m; }
    var d = inv(e, lambda), n = 1n;
    for (i = 0; i < rs.length; i++) n *= rs[i];
    var p = rs[0], q = rs[1];
    var f = [rs.length > 2 ? 1n : 0n, n, e, d, p, q, d % (p - 1n), d % (q - 1n), inv(q, p)];
    for (var k in over) f[k] = over[k];
    var kids = f.map(function (x) { return bb.integer(x); });
    if (rs.length > 2) {
      var infos = [], prod = p * q;
      for (i = 2; i < rs.length; i++) {
        infos.push(bb.sequence([bb.integer(rs[i]), bb.integer(d % (rs[i] - 1n)), bb.integer(inv(prod, rs[i]))]));
        prod *= rs[i];
      }
      kids.push(bb.sequence(infos));
    }
    return { der: bb.sequence(kids), f: f };
  }
  function nodeImports(der) {
    return threw(function () { crypto.createPrivateKey({ key: der, format: "der", type: "pkcs1" }); }) === null;
  }
  function lambdaOf(rs) {
    var l = 1n; rs.forEach(function (x) { l = l / gcd(l, x - 1n) * (x - 1n); }); return l;
  }
  function bitLength(x) { return x.toString(2).length; }
  /* OpenSSL refuses an RSAPrivateKey whose d has more bits than n (ERR_OSSL_UNSUPPORTED), which
     about one key in ten of the d-no-less-than-n vector below would carry. The primes are drawn
     until the smallest d = d_0 + k * lambda(n) at or above n has n's bit length, so node imports
     that vector on every run. */
  var p, q, r, lambda3, bigD;
  for (var draw = 0; ; draw++) {
    if (draw === 256) throw new Error("no draw of three 512-bit primes gave a d >= n of n's bit length");
    p = prime(512); q = prime(512); r = prime(512);
    lambda3 = lambdaOf([p, q, r]);
    var n3 = p * q * r;
    bigD = keyOf([p, q, r]).f[3] + (n3 / lambda3 + 1n) * lambda3;
    if (bitLength(bigD) === bitLength(n3) && gcd(e, q * r - 1n) === 1n) break;
  }
  var good3 = keyOf([p, q, r]);
  var good2 = keyOf([p, q]);
  var lambda2 = (p - 1n) / gcd(p - 1n, q - 1n) * (q - 1n);
  check("CONTROL privateKey imports a 3-prime key built here, and publicKey derives its public half",
    threw(function () { guard.publicKey(guard.privateKey({ key: good3.der, format: "der", type: "pkcs1" })); }) === null);
  /* The primality verdict is kept for a factor list that passed, keyed by the factors as stated. A
     two-prime key over the same modulus whose q is the product q * r states another list, and is
     tested and refused, on a fresh import each time. */
  var sameModulus = keyOf([p, q * r]);
  check("CONTROL a two-prime key over the 3-prime key's modulus carries that modulus", sameModulus.f[1] === good3.f[1]);
  for (var again = 0; again < 2; again++) {
    check("publicKey refuses a two-prime key over a modulus whose 3-prime form passed, q being q * r (import " + (again + 1) + ")",
      threw(function () { guard.publicKey(guard.privateKey({ key: sameModulus.der, format: "der", type: "pkcs1" })); }) === "TypeError");
  }
  check("CONTROL publicKey derives the public half of the 3-prime key again from a fresh import",
    threw(function () { guard.publicKey(guard.privateKey({ key: good3.der, format: "der", type: "pkcs1" })); }) === null);
  var atImport = [
    ["a dP that is not reduced modulo p - 1", keyOf([p, q, r], { 6: good3.f[6] + (p - 1n) })],
    ["a dQ that is not reduced modulo q - 1", keyOf([p, q, r], { 7: good3.f[7] + (q - 1n) })],
    ["a qInv that is not reduced modulo p", keyOf([p, q, r], { 8: good3.f[8] + p })],
    ["an even r_3", keyOf([p, q, 4n])],
    ["an even q", keyOf([p, 4n])],
    // RFC 8017 sec. 3.1 bounds e to [3, n - 1] and sec. 3.2 bounds d to [1, n - 1]; adding a multiple
    // of lambda(n) keeps every congruence.
    ["a d no less than n", keyOf([p, q, r], { 3: bigD })],
    ["a public exponent of 1", keyOf([p, q], { 2: 1n, 3: 1n, 6: 1n, 7: 1n })],
    ["a public exponent no less than n", keyOf([p, q], { 2: e + (good2.f[1] / lambda2 + 1n) * lambda2 })],
  ];
  check("CONTROL the d-no-less-than-n vector carries a d of n's bit length and no less than n",
    bigD >= good3.f[1] && bitLength(bigD) === bitLength(good3.f[1]));
  atImport.forEach(function (c) {
    check("CONTROL node imports an RSA key carrying " + c[0], nodeImports(c[1].der));
    check("privateKey refuses an RSA key carrying " + c[0],
      threw(function () { guard.privateKey({ key: c[1].der, format: "der", type: "pkcs1" }); }) === "TypeError");
  });
  var s = prime(256), t = prime(256);
  var composite = s * t;
  for (; gcd(e, composite - 1n) !== 1n; t = prime(256)) composite = s * t;
  var s1024 = prime(1024), t1024 = prime(1024);
  var composite2048 = s1024 * t1024;
  for (; gcd(e, composite2048 - 1n) !== 1n; t1024 = prime(1024)) composite2048 = s1024 * t1024;
  var atDerive = [
    ["a composite q", keyOf([p, composite])],
    ["a composite p", keyOf([composite, q])],
    ["a composite r_3", keyOf([p, q, composite])],
    ["a composite q of " + composite2048.toString(2).length + " bits", keyOf([p, composite2048])],
  ];
  atDerive.forEach(function (c) {
    check("CONTROL node imports an RSA key carrying " + c[0], nodeImports(c[1].der));
    var k = null;
    check("privateKey imports an RSA key carrying " + c[0] + ", with no primality test made",
      threw(function () { k = guard.privateKey({ key: c[1].der, format: "der", type: "pkcs1" }); }) === null);
    check("publicKey refuses to derive the public half of an RSA key carrying " + c[0],
      threw(function () { guard.publicKey(k); }) === "TypeError");
    check("...and refuses it again on a second derivation (" + c[0] + ")",
      threw(function () { guard.publicKey(k); }) === "TypeError");
  });

  /* The probable-prime test costs time that grows with the cube of a prime's size, and a key's
     primes are chosen by whoever supplied it: 2^9689 - 1 and 2^4423 - 1 are both prime, and testing
     the first takes seconds. The test runs on primes of at most 2048 bits. */
  var m9689 = (2n ** 9689n) - 1n, m4423 = (2n ** 4423n) - 1n;
  var big = keyOf([m9689, m4423]);
  var bigKey = null;
  check("CONTROL privateKey imports a 14112-bit RSA key whose primes have 9689 and 4423 bits",
    threw(function () { bigKey = guard.privateKey({ key: big.der, format: "der", type: "pkcs1" }); }) === null);
  var t0 = helpers.monotonicNow();
  var bigErr = threw(function () { guard.publicKey(bigKey); });
  var took = helpers.monotonicNow() - t0;
  check("publicKey derives the public half of an RSA key whose primes have more than 2048 bits in under 1000 ms (" +
    took + " ms, " + bigErr + ")", bigErr === null && took < 1000);
}

/* node's createPublicKey takes a PKCS#8, SEC1 or private JWK structure and returns the public half
   that structure states, without holding it to the private material. publicKey takes a structure
   that only carries a public key; a private key is imported with privateKey, whose checks run
   before its public half is read. */
function runPublicKeyRefusesPrivateStructures(ec, pk8, sec1, plantedPk8, plantedSec1, rj) {
  check("publicKey refuses a PKCS#8 ECPrivateKey whose publicKey is another key's point",
    threw(function () { guard.publicKey({ key: plantedPk8, format: "der", type: "pkcs8" }); }) === "TypeError");
  check("publicKey refuses a SEC1 key whose publicKey is another key's point",
    threw(function () { guard.publicKey({ key: plantedSec1, format: "der", type: "sec1" }); }) === "TypeError");
  check("publicKey refuses a genuine PKCS#8 private key",
    threw(function () { guard.publicKey({ key: pk8, format: "der", type: "pkcs8" }); }) === "TypeError");
  check("publicKey refuses a genuine SEC1 private key",
    threw(function () { guard.publicKey({ key: sec1, format: "der", type: "sec1" }); }) === "TypeError");
  check("publicKey refuses a DER key naming no type",
    threw(function () { guard.publicKey({ key: pk8, format: "der" }); }) === "TypeError");
  var slh = crypto.generateKeyPairSync("slh-dsa-sha2-128f");
  var slhPk8 = slh.privateKey.export({ format: "der", type: "pkcs8" });
  var slhFlip = Buffer.from(slhPk8); slhFlip[slhFlip.length - 1] ^= 1;
  check("publicKey refuses an SLH-DSA PKCS#8 whose PK.root its seeds do not generate",
    threw(function () { guard.publicKey({ key: slhFlip, format: "der", type: "pkcs8" }); }) === "TypeError");
  check("CONTROL the private half of a genuine PKCS#8 key reaches its public half through privateKey",
    guard.publicKey(guard.privateKey({ key: pk8, format: "der", type: "pkcs8" })).equals(ec.publicKey));

  check("publicKey refuses an RSA JWK carrying a d that does not invert its public exponent",
    threw(function () { guard.publicKey({ key: Object.assign({}, rj, { e: "Aw" }), format: "jwk" }); }) === "TypeError");
  var inherited = Object.create({ d: rj.d, p: rj.p, q: rj.q, dp: rj.dp, dq: rj.dq, qi: rj.qi });
  inherited.kty = "RSA"; inherited.n = rj.n; inherited.e = "Aw";
  check("publicKey refuses an RSA JWK whose d is inherited",
    threw(function () { guard.publicKey({ key: inherited, format: "jwk" }); }) === "TypeError");
  var slhJwk = slh.privateKey.export({ format: "jwk" });
  check("publicKey refuses an AKP JWK carrying priv",
    threw(function () { guard.publicKey({ key: slhJwk, format: "jwk" }); }) === "TypeError");
  var reads = 0;
  var flipping = { kty: "RSA", n: rj.n };
  Object.defineProperty(flipping, "e", { enumerable: true, get: function () { reads++; return reads === 1 ? rj.e : "Aw"; } });
  var gotE = guard.publicKey({ key: flipping, format: "jwk" }).export({ format: "jwk" }).e;
  check("publicKey reads each JWK member once (" + reads + " read(s))", reads === 1 && gotE === rj.e);
  var rsaPub = crypto.createPublicKey({ key: Object.assign({}, rj, { d: undefined }), format: "jwk" });
  var pubJwk = rsaPub.export({ format: "jwk" });
  check("CONTROL publicKey imports a public RSA JWK",
    guard.publicKey({ key: pubJwk, format: "jwk" }).equals(rsaPub));
  check("CONTROL publicKey imports a public AKP JWK",
    guard.publicKey({ key: slh.publicKey.export({ format: "jwk" }), format: "jwk" }).equals(slh.publicKey));
  check("CONTROL publicKey imports a DER RSAPublicKey",
    guard.publicKey({ key: rsaPub.export({ format: "der", type: "pkcs1" }), format: "der", type: "pkcs1" }).equals(rsaPub));
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack) || e); process.exit(1); }
  );
}
