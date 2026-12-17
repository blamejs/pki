// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal

var nodeCrypto = require("node:crypto");
var intrinsic = require("./guard-intrinsic");
var constants = require("./constants");
var encoding = require("./guard-encoding");
var _freeze = intrinsic.freeze;

/** @internal The hash operations, captured at load. The prototype is read from an instance rather than
 *  from `node:crypto`'s `Hash` export, which is deprecated (DEP0179). */
var _createHash = nodeCrypto.createHash;
var _hashProto = intrinsic.getPrototypeOf(_createHash("sha256"));
var _hashUpdate = intrinsic.uncurry(_hashProto.update);
var _hashDigest = intrinsic.uncurry(_hashProto.digest);

/** @internal The MAC operations, captured at load, the prototype likewise read from an instance
 *  rather than from the deprecated `Hmac` export (DEP0181). An Hmac does not share the Hash
 *  prototype, so it gets its own pair. */
var _createHmac = nodeCrypto.createHmac;
var _hmacProto = intrinsic.getPrototypeOf(_createHmac("sha256", "x"));
var _hmacUpdate = intrinsic.uncurry(_hmacProto.update);
var _hmacDigest = intrinsic.uncurry(_hmacProto.digest);

/** @internal The KMAC operations (`crypto.createMac`, Node 26.9.0 and later), captured at load from
 *  one sample instance. A Mac does not share the Hmac prototype, and its `update` and `final` are
 *  ordinary writable properties, so they get their own pair. Node's WebCrypto KMAC is not used: it
 *  prints an ExperimentalWarning in the process that reaches it. */
var _createMac = nodeCrypto.createMac;
var _macProto = intrinsic.getPrototypeOf(_createMac("kmac128", intrinsic.bufferAlloc(32)));
var _macUpdate = intrinsic.uncurry(_macProto.update);
var _macFinal = intrinsic.uncurry(_macProto.final);

/** @internal The native signature operations, captured at load. */
var _nodeVerify = nodeCrypto.verify;
var _nodeSign = nodeCrypto.sign;

/** @internal The constant-time comparison, captured at load. It is the operation a MAC verdict rests
 *  on, so a replacement answering `true` accepts any equal-length wrong MAC. */
var _timingSafeEqual = nodeCrypto.timingSafeEqual;

/** @internal The RSA padding and salt-length values, in one home rather than read from the module at
 *  each call site. MEASURED: this is NOT a capture against replacement, because there is nothing to
 *  capture against. `crypto.constants` is a non-writable, non-configurable property of the module and
 *  each value on it is non-writable and non-configurable too, so assignment silently fails,
 *  `defineProperty` throws, and replacing the whole object silently fails. What this gives is one place
 *  that answers which padding scheme a verb runs under, so a reader does not re-derive the question per
 *  module and a new module does not pick a value by copying a neighbor. */
var _nodeConstants = nodeCrypto.constants;
var padding = _freeze({
  RSA_PKCS1: _nodeConstants.RSA_PKCS1_PADDING,
  RSA_PKCS1_OAEP: _nodeConstants.RSA_PKCS1_OAEP_PADDING,
  RSA_PKCS1_PSS: _nodeConstants.RSA_PKCS1_PSS_PADDING,
});
var saltLength = _freeze({
  AUTO: _nodeConstants.RSA_PSS_SALTLEN_AUTO,
  DIGEST: _nodeConstants.RSA_PSS_SALTLEN_DIGEST,
});

/** @internal The key imports, captured at load. A verifier checks a signature against whatever key
 *  object it is handed, so the import decides the verdict as surely as the verifier does: one
 *  returning another genuine key of the same family makes a signature made by that key verify against
 *  the material a caller pinned. */
var _createPublicKey = nodeCrypto.createPublicKey;
var _createPrivateKey = nodeCrypto.createPrivateKey;
var _createSecretKey = nodeCrypto.createSecretKey;

/** @internal The key agreement and the key generation, captured at load. Read off the module handle
 *  at call time, each decides a value no later check recovers: a replaced agreement returns the
 *  traditional half of a shared secret outright, measured by driving `pki.hpke.decap` with one
 *  returning a fixed buffer, which derived a secret from the value the replacement chose; and a
 *  replaced generation decides the ephemeral key an encapsulation is made under. `node:crypto` is an
 *  ordinary module object that nothing freezes, so the handle is as replaceable as a prototype. */
var _diffieHellman = nodeCrypto.diffieHellman;
var _generateKeyPairSync = nodeCrypto.generateKeyPairSync;

/** @internal The ML-KEM encapsulation and decapsulation, and the AEAD transform constructions, all
 *  captured at load for the same reason as the agreement above: each returns or decides a value no
 *  later check recovers. `encapsulate` and `decapsulate` carry the post-quantum half of a hybrid
 *  shared secret, and the two transform constructions decide the cipher a seal and an open run
 *  under, so a replacement returns a ciphertext of its own choosing. */
var _encapsulate = nodeCrypto.encapsulate;
var _decapsulate = nodeCrypto.decapsulate;
var _createCipheriv = nodeCrypto.createCipheriv;
var _createDecipheriv = nodeCrypto.createDecipheriv;

/** @internal The randomness, the password-based and extract-and-expand KDFs, the RSA transforms and
 *  the ephemeral-agreement constructor, all captured at load for the same reason. Each decides a
 *  value outright rather than a claim about one: the randomness is where a content-encryption key, a
 *  nonce, an IV and a salt are born, so a replacement returning a value it knows hands it every
 *  message those protect; a replaced KDF decides the key-encryption key a password unwraps; and a
 *  replaced RSA transform decides the key-transport ciphertext a recipient receives, or the secret a
 *  recipient recovers from one. */
var _randomBytes = nodeCrypto.randomBytes;
var _randomFillSync = nodeCrypto.randomFillSync;
var _randomUUID = nodeCrypto.randomUUID;
var _pbkdf2Sync = nodeCrypto.pbkdf2Sync;
var _pbkdf2 = nodeCrypto.pbkdf2;
var _hkdfSync = nodeCrypto.hkdfSync;
var _publicEncrypt = nodeCrypto.publicEncrypt;
var _privateDecrypt = nodeCrypto.privateDecrypt;
var _createECDH = nodeCrypto.createECDH;
var _checkPrimeSync = nodeCrypto.checkPrimeSync;

/** @internal The three KeyObject `export` methods, captured at load. `node:crypto` exports no
 *  constructor carrying them: `KeyObject.prototype` has no `export`, and `PublicKeyObject`,
 *  `PrivateKeyObject` and `SecretKeyObject` each own one. So one sample pair and one secret key are
 *  made here to read the three prototypes from, measured at 0.02 ms, and the keys are discarded.
 *
 *  The sample is a P-256 pair, and the generation is part of `require`. An algorithm outside the
 *  FIPS 140-3 boundary would therefore make the whole package unloadable under `crypto.setFips(1)`:
 *  OpenSSL's FIPS provider carries no Ed25519, so the generation raises ERR_OSSL_EVP_UNSUPPORTED
 *  before any export is reached, and a caller needing only approved RSA or EC operations could not
 *  require the package at all. The prototypes do not depend on the algorithm, measured across the
 *  Ed25519, P-256 and RSA pairs, so one approved pair yields both. */
var _sampleKeyPair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
var _publicProto = intrinsic.getPrototypeOf(_sampleKeyPair.publicKey);
var _privateProto = intrinsic.getPrototypeOf(_sampleKeyPair.privateKey);
var _secretProto = intrinsic.getPrototypeOf(_createSecretKey(intrinsic.bufferAlloc(32)));
var _publicExport = intrinsic.uncurry(_publicProto.export);
var _privateExport = intrinsic.uncurry(_privateProto.export);
var _secretExport = intrinsic.uncurry(_secretProto.export);

/** @internal The KeyObject identity accessors, captured at load. These are GETTERS rather than
 *  methods, which makes them no less replaceable and the reads no less live: `key.asymmetricKeyType`
 *  is a call into a function the prototype holds. What each answers is which key this IS, and that
 *  decides an algorithm binding, a curve, a modulus length and whether a pair corresponds, so a
 *  replacement answering `"rsa"` for an Ed25519 key made an import accept that key as RSA-PSS, which
 *  is a type confusion on the one question the import exists to settle. They sit on the shared
 *  parents (`KeyObject.prototype` and the asymmetric parent between it and the two key prototypes),
 *  so the descriptors are taken from there rather than from the leaf prototypes. */
function _getterOf(proto, name) {
  for (var cur = proto; cur !== null && cur !== intrinsic.ObjectProto; cur = intrinsic.getPrototypeOf(cur)) {
    var d = intrinsic.getOwnPropertyDescriptor(cur, name);
    if (d !== undefined && typeof d.get === "function") return intrinsic.uncurry(d.get);
  }
  throw new TypeError("guard-crypto: node:crypto carries no " + name + " accessor to capture");
}
var _keyTypeGet = _getterOf(_publicProto, "asymmetricKeyType");
var _keyDetailsGet = _getterOf(_publicProto, "asymmetricKeyDetails");
var _keyKindGet = _getterOf(_publicProto, "type");
var _secretSizeGet = _getterOf(_secretProto, "symmetricKeySize");

/** @internal Node's WebCrypto `CryptoKey` carries its kind as a getter on its own prototype, a
 *  different object from the KeyObject prototypes. The prototype is read off a key made here from the
 *  sample public key, so it is not looked up through a global a co-resident module can rebind, and the
 *  accessor is captured from it. */
var _nativeCryptoKeyProto = intrinsic.getPrototypeOf(intrinsic.uncurry(_publicProto.toCryptoKey)(
  _sampleKeyPair.publicKey, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]));
var _cryptoKeyKindGet = _getterOf(_nativeCryptoKeyProto, "type");

/** @internal The AEAD transform methods, captured at load off the two prototypes. Capturing the
 *  CONSTRUCTION is not enough on its own: the object it returns carries its methods as ordinary
 *  prototype properties, so a caller reaching one through that object takes a live read. The
 *  authentication tag is the worst of them, because a replaced `setAuthTag` makes a decryptor
 *  authenticate against a tag it was never handed, which is a fail-open on the only check that says
 *  an AEAD message is genuine, and a replaced `getAuthTag` puts a chosen tag on the wire.
 *
 *  `Cipheriv` and `Decipheriv` own SEPARATE copies and carry different sets: only an encryptor has
 *  `getAuthTag` and only a decryptor has `setAuthTag`, so the two are captured apart and a verb that
 *  belongs to one refuses the other rather than reaching a method that is not there. The sample
 *  transforms are discarded; AES-256-GCM is inside the FIPS boundary, so the load stays loadable
 *  under `crypto.setFips(1)` for the reason the key pair above gives. */
var _sampleKey = intrinsic.bufferAlloc(32);
var _sampleIv = intrinsic.bufferAlloc(12);
var _cipherProto = intrinsic.getPrototypeOf(_createCipheriv("aes-256-gcm", _sampleKey, _sampleIv));
var _decipherProto = intrinsic.getPrototypeOf(_createDecipheriv("aes-256-gcm", _sampleKey, _sampleIv));
var _cipherUpdate = intrinsic.uncurry(_cipherProto.update);
var _cipherFinal = intrinsic.uncurry(_cipherProto.final);
var _cipherSetAAD = intrinsic.uncurry(_cipherProto.setAAD);
var _cipherGetAuthTag = intrinsic.uncurry(_cipherProto.getAuthTag);
var _cipherSetAutoPadding = intrinsic.uncurry(_cipherProto.setAutoPadding);
var _decipherUpdate = intrinsic.uncurry(_decipherProto.update);
var _decipherFinal = intrinsic.uncurry(_decipherProto.final);
var _decipherSetAAD = intrinsic.uncurry(_decipherProto.setAAD);
var _decipherSetAuthTag = intrinsic.uncurry(_decipherProto.setAuthTag);
var _decipherSetAutoPadding = intrinsic.uncurry(_decipherProto.setAutoPadding);

/** @internal The ephemeral-agreement methods and the point conversion, captured at load for the same
 *  reason. Each decides an EC point, which is a public key: a replacement returns a point of its own
 *  choosing, and a caller that pins a key then pins the replacement's. `convertKey` is a static on
 *  the constructor rather than a module property, which makes it no less replaceable. */
var _ecdhProto = intrinsic.getPrototypeOf(_createECDH("prime256v1"));
var _ecdhSetPrivateKey = intrinsic.uncurry(_ecdhProto.setPrivateKey);
var _ecdhGetPublicKey = intrinsic.uncurry(_ecdhProto.getPublicKey);
var _ecdhConvertKey = nodeCrypto.ECDH.convertKey;

/** @internal Node's own WebCrypto `exportKey`, with the object it is called on, both captured at
 *  load. It is reached as `crypto.webcrypto.subtle.exportKey`, which is three property reads deep,
 *  and it returns key material. */
var _nodeSubtle = nodeCrypto.webcrypto.subtle;
var _nodeSubtleExportKey = intrinsic.uncurry(_nodeSubtle.exportKey);

/** A signature verified through the operation captured at load. Same arguments as `crypto.verify`.
 *
 * `crypto.verify` is an ordinary writable property of the module object, and it was read once per
 * signature at every call site, so a replacement installed after the package loaded decided the
 * verdict: one returning `true` made TUF metadata carrying a 64-byte all-zero signature meet its
 * threshold against a genuine pinned key. That is the whole answer, not a detail of it.
 *
 * The shape excludes its own routing call: `guard.crypto.verify(` contains `crypto.verify(`, so
 * without the lookbehind the detector fires on every consumer it is meant to bless.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.)(?:nodeCrypto|crypto)\.verify\s*\(
 */
function verify(algorithm, data, key, signature) {
  return _nodeVerify(algorithm, data, key, signature);
}

/** A signature produced through the operation captured at load. Same arguments as `crypto.sign`.
 *
 * Captured for the reason `verify` above gives: a replaced signer produces a signature over bytes
 * the caller did not ask about, and the key-pair probe in `pki.key` checks a signature it made
 * itself, so a replacement that agreed with its own forgery would pass the probe.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.)(?:nodeCrypto|crypto)\.sign\s*\(
 */
function sign(algorithm, data, key) {
  return _nodeSign(algorithm, data, key);
}

/** A digest taken through operations captured at load. `createHash(name).update(b).digest()` reaches
 * `update` and `digest` off the live hash prototype, both ordinary writable properties, so a
 * replacement decides what the digest is OVER. Measured: a replaced `update` that filled the content
 * buffer before forwarding put the digest of other bytes into the attribute set
 * `pki.cms.authenticate` computes its MAC over, and the message then failed to verify against the
 * content it carries. A digest in this toolkit names a key, binds a certificate, or is the value a
 * signature covers, so the operation that computes it is not the caller's to choose.
 *
 * @enforced-by behavioral -- the shape detector for this one is written and NOT armed. Its rule is
 * `createHash\s*\([^)]*\)\s*\.(?:update|digest)\s*\(`, which is rename-proof and would catch the class
 * anywhere, and 19 sites across 11 lib modules still carry it, so arming it now would fail the gate on
 * a clean tree. It arms with that migration. A module that captures `createHash` into a local and then
 * chains off it is the worst of the three states, since it reads as converted and is not: those are
 * gone. Until then the guard is the RED conformance vector: a
 * replaced hash `update` cannot choose the content a message digest covers, driven through
 * `pki.cms.authenticate` and read back with `pki.cms.decrypt`.
 */
function digest(name, bytes, encodings) {
  var inputEncoding = encodings === undefined ? undefined : encodings.input;
  var outputEncoding = encodings === undefined ? undefined : encodings.output;
  return _hashDigest(_hashUpdate(_createHash(name), bytes, inputEncoding), outputEncoding);
}

/** A digest over SEVERAL parts, fed in order through the operations captured at load. It is `digest`
 * for a preimage the caller assembles as a list rather than as one buffer, which keeps a multi-part
 * hash from having to concatenate first: a transparency-log key identifier is a digest over a name, a
 * separator, an algorithm byte and the key, and the identifier is what matches a signature line to a
 * caller's key.
 *
 * A part is passed to the captured `update` as it is, so a string part is read as UTF-8 exactly as
 * `hash.update(string)` would read it.
 *
 * @enforced-by behavioral -- shares the unarmed shape `digest` below describes.
 */
function digestParts(name, parts, outLen) {
  var h = outLen === undefined ? _createHash(name) : _createHash(name, { outputLength: outLen });
  for (var i = 0; i < parts.length; i++) _hashUpdate(h, parts[i]);
  return _hashDigest(h);
}

/** A hash handle, through the construction captured at load, for a caller that feeds it in chunks and
 * cannot hold the whole input. An unavailable digest name throws here, which is also how a caller
 * asks whether one is available.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createHash\s*\(
 */
function hash(name, outLen) {
  return outLen === undefined ? _createHash(name) : _createHash(name, { outputLength: outLen });
}

/** An extendable-output function squeezed to `outLen` bytes, through the operations captured at load.
 * A single-stage KDF derives a key pair and the HPKE key schedule's secrets this way, so a replaced
 * `update` chooses what the derivation covers and a replaced `digest` chooses the key material itself.
 * Measured: an `update` returning its receiver without forwarding made two X25519/SHAKE128 setups with
 * different encapsulations derive identical exports, so a session key no longer depended on the
 * encapsulation it was negotiated under.
 *
 * @enforced-by behavioral -- shares the unarmed shape `digest` above describes. The guard is the RED
 * conformance vector: two HPKE setups whose encapsulations differ must not export the same secret
 * while the hash prototype is replaced.
 */
function xof(name, bytes, outLen) {
  return _hashDigest(_hashUpdate(_createHash(name, { outputLength: outLen }), bytes));
}

/** A MAC over `bytes` under `key`, through the operations captured at load. HKDF-Extract and each
 * HKDF-Expand round are MACs, so a replacement here decides the pseudo-random key an entire key
 * schedule hangs off, and the HPKE and CMC paths both derive their traffic keys through it.
 *
 * @enforced-by behavioral -- the Hmac prototype's `update` and `digest` are ordinary writable
 * properties, with the same absence of a rename-proof shape as `digest` above. The guard is the RED
 * conformance vector over the key schedule.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createHmac\s*\(
 */
function hmac(name, key, bytes) {
  return _hmacDigest(_hmacUpdate(_createHmac(name, key), bytes));
}

/** @internal The KMAC bounds `kmac` enforces, in octets. The key, customization and output bounds are
 * OpenSSL's: a key of 0..3 or more than 512 octets, a customization over 512 octets, or an output
 * over 2097151 octets makes `createMac` throw a plain `Error`. The output floor of 4 octets is the
 * 32 bits NIST SP 800-185 sec. 8.4.2 sets as the least a MAC application may select. */
var kmacLimits = _freeze({
  keyMinOctets: 4, keyMaxOctets: 512, customizationMaxOctets: 512,
  outputMinOctets: 4, outputMaxOctets: 2097151,
});
var _KMAC_NODE = _freeze(intrinsic.assign(intrinsic.create(null), { KMAC128: "kmac128", KMAC256: "kmac256" }));

/** @internal The octet length of a KMAC key: a byte view, or a secret KeyObject read through the
 *  accessor captured at load. Anything else answers -1. */
function _kmacKeyOctets(key) {
  if (intrinsic.isView(key)) return intrinsic.sizeOf(key);
  var proto = key === null || key === undefined ? null : intrinsic.getPrototypeOf(key);
  if (proto === _secretProto && intrinsic.types.isKeyObject(key) === true) return _secretSizeGet(key);
  return -1;
}

/** A KMAC128 or KMAC256 tag (NIST SP 800-185 sec. 4.3) of `outLen` octets over `bytes` under `key`,
 * with customization string `customization` (a byte view, or null/undefined for the empty string),
 * through the operations captured at load. `variant` is "KMAC128" or "KMAC256". N is always "KMAC";
 * OpenSSL sets it and gives no way to choose another.
 *
 * Every bound in `kmacLimits` is checked before the call and refused with `E(code, message)`, so no
 * plain OpenSSL `Error` reaches a caller. The output floor matters most: at an output length of 0
 * every key yields the same empty tag, and a constant-time comparison of two empty buffers is true,
 * so a verifier that let the message choose the length would accept a forgery under any key. The
 * tag is computed at `outLen`, never computed longer and truncated: KMAC binds the length into the
 * output (SP 800-185 sec. 4.1), so an L = 256 tag is not a prefix of the L = 512 tag.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createMac\s*\(
 */
function kmac(variant, key, bytes, outLen, customization, E, code, label) {
  var what = label || "a KMAC";
  var nodeName = typeof variant === "string" ? _KMAC_NODE[variant] : undefined;
  if (nodeName === undefined) throw E(code, what + ": unknown KMAC variant (KMAC128 or KMAC256)");
  var keyOctets = _kmacKeyOctets(key);
  if (keyOctets < 0) throw E(code, what + ": the key must be a byte view or a secret KeyObject");
  if (keyOctets < kmacLimits.keyMinOctets || keyOctets > kmacLimits.keyMaxOctets) {
    throw E(code, what + ": a KMAC key must be " + kmacLimits.keyMinOctets + ".." + kmacLimits.keyMaxOctets +
      " octets, got " + keyOctets);
  }
  if (typeof outLen !== "number" || !intrinsic.isSafeInteger(outLen) ||
      outLen < kmacLimits.outputMinOctets || outLen > kmacLimits.outputMaxOctets) {
    throw E(code, what + ": a KMAC output must be a whole number of octets in " + kmacLimits.outputMinOctets +
      ".." + kmacLimits.outputMaxOctets + " (NIST SP 800-185 sec. 8.4.2 sets 32 bits as the least)");
  }
  var options = intrinsic.create(null);
  options.outputLength = outLen;
  if (customization !== null && customization !== undefined) {
    if (!intrinsic.isView(customization)) throw E(code, what + ": the customization string must be a byte view");
    var customOctets = intrinsic.sizeOf(customization);
    if (customOctets > kmacLimits.customizationMaxOctets) {
      throw E(code, what + ": a KMAC customization string must be at most " + kmacLimits.customizationMaxOctets +
        " octets, got " + customOctets);
    }
    if (customOctets > 0) options.customization = customization;
  }
  if (!intrinsic.isView(bytes)) throw E(code, what + ": the input must be a byte view");
  return _macFinal(_macUpdate(_createMac(nodeName, key, options), bytes));
}

/** @internal The order n of each curve's base point: SEC 2 v2 sec. 2.4.2, 2.5.1 and 2.6.1 for
 *  secp256k1, P-384 and P-521, FIPS 186-5 / SEC 2 sec. 2.4.2 for P-256, and RFC 5639 sec. 3.4, 3.6
 *  and 3.7 for the brainpool curves. The scalar width of RFC 5915 sec. 3, `ceiling(log2(n)/8)`, is
 *  the length of each value. */
var _EC_ORDER_HEX = intrinsic.assign(intrinsic.create(null), {
  "prime256v1": "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
  "secp384r1": "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
  "secp521r1": "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
  "secp256k1": "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
  "brainpoolP256r1": "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
  "brainpoolP384r1": "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
  "brainpoolP512r1": "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
});
/** @internal The WebCrypto names of the three NIST curves (RFC 5480 sec. 2.1.1.1 writes them this way),
 *  which node also takes as a `namedCurve`. */
var _EC_ALIAS = intrinsic.assign(intrinsic.create(null), { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" });
var _EC_ORDER_BYTES = intrinsic.create(null);
var _EC_CURVE = intrinsic.create(null);
(function () {
  var names = intrinsic.keys(_EC_ORDER_HEX);
  for (var i = 0; i < names.length; i++) {
    var hex = _EC_ORDER_HEX[names[i]];
    var bytes = intrinsic.bufferFrom(hex, "hex");
    _EC_ORDER_BYTES[names[i]] = bytes;
    _EC_CURVE[names[i]] = _freeze({ name: names[i], scalarBytes: intrinsic.sizeOf(bytes), order: intrinsic.BigInt("0x" + hex) });
  }
})();
function _ecCurveName(curve) {
  if (typeof curve !== "string") return undefined;
  var name = intrinsic.hasOwn(_EC_ALIAS, curve) ? _EC_ALIAS[curve] : curve;
  return intrinsic.hasOwn(_EC_CURVE, name) ? name : undefined;
}

/** The named curve's group order and scalar width, as `{ name, scalarBytes, order }` with `order` a
 * BigInt, or `undefined` for a curve with no row. `curve` is node's name for it (`prime256v1`) or the
 * WebCrypto one (`P-256`). This is the one table of curve orders in the toolkit.
 *
 * @enforced-by behavioral -- a wrong constant has no code shape; the guard is the vector in
 * guard-crypto.test.js that has OpenSSL refuse n as a scalar on every curve in the table.
 */
function ecCurve(curve) {
  var name = _ecCurveName(curve);
  return name === undefined ? undefined : _EC_CURVE[name];
}

/** Refuse an elliptic-curve private scalar outside [1, n - 1] (SEC 1 v2 sec. 3.2: "an elliptic curve
 * secret key d which is an integer in the interval [1, n - 1]"). node's raw, PKCS#8 and SEC1 imports
 * accept 0, n and values above n, and sign with them. The bytes are read as a big-endian unsigned
 * integer, so leading zero octets do not change the value; the caller holds the width. A curve with no
 * order in the table is refused.
 *
 * @enforced-by behavioral -- a range compare against a curve order is written against a renameable
 * table, so it has no rename-proof shape; the guard is the RED vector at every import door in
 * key-raw-formats.test.js and the per-curve vectors in guard-crypto.test.js.
 */
function ecScalar(scalar, curve, E, code, label) {
  var name = _ecCurveName(curve);
  if (name === undefined) throw E(code, label + ": no group order is known for the curve " + intrinsic.String(curve));
  if (!intrinsic.types.isUint8Array(scalar)) throw E(code, label + ": expected the scalar as bytes");
  if (!_scalarBelowOrder(scalar, name)) {
    throw E(code, label + " is outside [1, n - 1] for the curve " + name + " (SEC 1 v2 sec. 3.2)");
  }
}

/** Whether `scalar` is in [1, n - 1] on the named curve, for a caller that samples candidates and
 * skips the ones outside (RFC 9180 sec. 7.1.3 DeriveKeyPair). `false` for a curve with no order in the
 * table and for a value that is not bytes. `ecScalar` is the refusing form.
 *
 * @enforced-by behavioral -- shares the reason on `ecScalar`; the guard is the per-curve vector in
 * guard-crypto.test.js.
 */
function ecScalarInRange(scalar, curve) {
  var name = _ecCurveName(curve);
  return name !== undefined && intrinsic.types.isUint8Array(scalar) && _scalarBelowOrder(scalar, name);
}

/** @internal The big-endian compare, aligned on the last octet so leading zeros carry no weight. */
function _scalarBelowOrder(scalar, name) {
  var order = _EC_ORDER_BYTES[name];
  var len = intrinsic.sizeOf(scalar), w = intrinsic.sizeOf(order);
  var span = len > w ? len : w;
  var nonzero = 0, decided = 0, below = 0;
  for (var i = 0; i < span; i++) {
    var si = len - span + i, oi = w - span + i;
    var s = si >= 0 ? scalar[si] : 0;
    var o = oi >= 0 ? order[oi] : 0;
    nonzero |= s;
    if (!decided && s !== o) { decided = 1; below = s < o ? 1 : 0; }
  }
  return nonzero !== 0 && below === 1;
}

/** The point form an elliptic-curve public key's first octet names: 0x04 uncompressed, 0x02 or 0x03
 * compressed. RFC 5480 sec. 2.2: "The hybrid form of the ECC public key from [X9.62] MUST NOT be used"
 * and "The public key MUST be rejected if any other value is included in the first octet." The hybrid
 * forms 0x06 and 0x07, any other value, and an empty point are refused. The width belongs to the
 * caller, which knows the curve.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \b0x04\b
 * @guard-shape \b0x06\b[\s\S]*\b0x07\b
 */
function ecPointForm(point, E, code, label) {
  if (!intrinsic.types.isUint8Array(point)) throw E(code, label + " is not a byte string");
  if (intrinsic.sizeOf(point) === 0) throw E(code, label + " is empty (RFC 5480 sec. 2.2)");
  var form = point[0];
  if (form === 0x06 || form === 0x07) {
    throw E(code, label + " is in a hybrid point form, 0x06 or 0x07, which RFC 5480 sec. 2.2 refuses");
  }
  if (form !== 0x02 && form !== 0x03 && form !== 0x04) {
    throw E(code, label + ": the first octet names no point form (RFC 5480 sec. 2.2)");
  }
  return form;
}

/** The uncompressed form 0x04 || x || y of an elliptic-curve point in the hybrid form 0x06 || x || y
 * or 0x07 || x || y (X9.62 sec. 4.3.6), as a new buffer, or `null` for any other point. The result
 * does not depend on the curve or on how the key names it, so a point under explicit parameters is
 * converted the same way as one on a named curve. A hybrid point whose first octet does not state
 * the parity of y (0x06 for even, 0x07 for odd), or whose length is not one octet plus two coordinates
 * of equal width, answers `null`: node refuses that encoding as a key.
 *
 * @enforced-by behavioral -- the conversion is a byte rewrite with no shape apart from the point-form
 * octets `ecPointForm` already holds; the guard is the explicit-parameter hybrid vectors in
 * guard-distrust.test.js and the parity vectors in guard-crypto.test.js.
 */
function ecHybridToUncompressed(point) {
  if (!intrinsic.types.isUint8Array(point)) return null;
  var size = intrinsic.sizeOf(point);
  if (size < 3 || size % 2 !== 1) return null;
  var form = point[0];
  if (form !== 0x06 && form !== 0x07) return null;
  if ((point[size - 1] & 1) !== (form & 1)) return null;
  var out = intrinsic.bufferAlloc(size);
  intrinsic.typedArraySet(out, point);
  out[0] = 0x04;
  return out;
}

function _typeError(_code, msg) { return new TypeError(msg); }

/** @internal The key types node reads `raw-public` for (node `crypto.md`, "Asymmetric key types"). RSA,
 *  DSA and DH have no raw form. */
var _RAW_PUBLIC_TYPES = intrinsic.create(null);
/** @internal The twelve SLH-DSA key types (FIPS 205 sec. 11). */
var _SLH_DSA_TYPES = intrinsic.create(null);
(function () {
  var t = ["ec", "ed25519", "ed448", "x25519", "x448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    "ml-kem-512", "ml-kem-768", "ml-kem-1024"];
  var slh = ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
    "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"];
  for (var i = 0; i < t.length; i++) _RAW_PUBLIC_TYPES[t[i]] = 1;
  for (var j = 0; j < slh.length; j++) {
    _RAW_PUBLIC_TYPES["slh-dsa-" + slh[j]] = 1;
    _SLH_DSA_TYPES["slh-dsa-" + slh[j]] = 1;
  }
})();
var _taBufferOf = intrinsic.getter(intrinsic.getPrototypeOf(Uint8Array.prototype), "buffer", "%TypedArray%.prototype");

/** @internal The longest raw public key of the types in `_RAW_PUBLIC_TYPES`: the 2592-octet ML-DSA-87
 *  public key (FIPS 204 Table 2). */
var RAW_PUBLIC_MAX_OCTETS = 2592;

/** @internal A `raw-public` import. The bytes are copied into a buffer of this module's own before
 *  anything reads them, so the first octet checked is the one node reads. Shared memory is refused,
 *  since another thread can rewrite it while it is being copied. */
function _rawPublic(key, keyType, curve) {
  if (!intrinsic.types.isUint8Array(key)) {
    throw new TypeError("guard.crypto.publicKey: raw-public key material must be a Buffer or a Uint8Array");
  }
  if (intrinsic.types.isSharedArrayBuffer(_taBufferOf(key))) {
    throw new TypeError("guard.crypto.publicKey: raw-public key material over shared memory is refused");
  }
  if (typeof keyType !== "string" || _RAW_PUBLIC_TYPES[keyType] !== 1) {
    throw new TypeError("guard.crypto.publicKey: asymmetricKeyType names no key type with a raw public form");
  }
  var size = intrinsic.sizeOf(key);
  if (size > RAW_PUBLIC_MAX_OCTETS) {
    throw new TypeError("guard.crypto.publicKey: raw-public key material of " + size + " octets exceeds the " +
      RAW_PUBLIC_MAX_OCTETS + " octets of the longest raw public key");
  }
  var copy = intrinsic.bufferAlloc(size);
  intrinsic.typedArraySet(copy, key);
  var spec = { key: copy, format: "raw-public", asymmetricKeyType: keyType };
  if (keyType === "ec") {
    if (typeof curve !== "string") {
      throw new TypeError("guard.crypto.publicKey: an elliptic-curve raw-public key names its curve in namedCurve");
    }
    ecPointForm(copy, _typeError, null, "guard.crypto.publicKey: the raw-public point");
    spec.namedCurve = curve;
  }
  return _createPublicKey(spec);
}

/** @internal node keeps the point form a DER key was imported in: the SubjectPublicKeyInfo it writes
 *  back ends with the point as it arrived, 0x06 or 0x07 for a hybrid one and 0x02 or 0x03 followed by
 *  x alone for a compressed one, while its `raw-public` export is always 0x04 || x || y. So when the
 *  written SubjectPublicKeyInfo ends with x || y, the octet before them is the form the key arrived
 *  in. A `raw-public` import is held to the form before node reads it, by `_rawPublic`. */
function _refuseHybridForm(key, who) {
  if (_keyTypeGet(key) !== "ec") return key;
  var raw = _publicExport(key, { format: "raw-public" });
  var der = _publicExport(key, { format: "der", type: "spki" });
  var r = intrinsic.sizeOf(raw), l = intrinsic.sizeOf(der);
  if (l >= r && intrinsic.bufferEquals(intrinsic.byteSlice(der, l - r + 1, l), intrinsic.byteSlice(raw, 1, r)) &&
      der[l - r] !== 0x04) {
    throw new TypeError((who || "guard.crypto.publicKey") + ": the elliptic-curve key carries its point in a hybrid form, " +
      "which RFC 5480 sec. 2.2 refuses");
  }
  return key;
}

/** @internal The DER codec, required at first use: asn1-der requires guard-all, which requires this
 *  module, so neither can be required at the other's load. */
var _asn1Codec = null;
function _asn1() {
  if (_asn1Codec === null) _asn1Codec = require("./asn1-der");   // allow:inline-require -- circular load: asn1-der -> guard-all -> this module
  return _asn1Codec;
}

/** @internal DER key material as a buffer of this module's own, decoded strictly before node reads
 *  it, as `{ bytes, root }`. node imports a key followed by trailing bytes, or one whose lengths are
 *  not minimally encoded, so a caller hashing or comparing its own copy of the input would read bytes
 *  that are not the key. The copy is what node is handed, so the bytes decoded are the bytes
 *  imported. Shared memory is refused. */
function _derKey(key, who) {
  var view;
  if (intrinsic.types.isUint8Array(key)) {
    if (intrinsic.types.isSharedArrayBuffer(_taBufferOf(key))) throw new TypeError(who + ": DER key material over shared memory is refused");
    view = key;
  } else if (intrinsic.types.isArrayBuffer(key)) {
    view = intrinsic.bufferFrom(key);
  } else {
    throw new TypeError(who + ": DER key material must be a Buffer, a Uint8Array or an ArrayBuffer");
  }
  var size = intrinsic.sizeOf(view);
  if (size > constants.LIMITS.DER_MAX_BYTES) {
    throw new TypeError(who + ": DER key material of " + size + " octets exceeds the " +
      constants.LIMITS.DER_MAX_BYTES + "-octet DER cap");
  }
  var copy = intrinsic.bufferAlloc(size);
  intrinsic.typedArraySet(copy, view);
  var root;
  try { root = _asn1().decode(copy); }
  catch (e) {
    _clear(copy);
    throw new TypeError(who + ": the key is not one DER value", { cause: e });
  }
  return { bytes: copy, root: root };
}

/** @internal A PKCS#8 OneAsymmetricKey's own `[1] publicKey` (RFC 5958 sec. 2), which node does not
 *  read, held to the subjectPublicKey of the SubjectPublicKeyInfo node derives from the private half.
 *  An elliptic-curve point is first held to the forms RFC 5480 sec. 2.2 allows, then compared
 *  uncompressed, so the compressed form of the right point is accepted. */
function _refuseOuterPublicKey(root, imported, who) {
  var kids = root.children;
  if (kids === undefined) return;
  for (var i = 0; i < kids.length; i++) {
    var c = kids[i];
    if (c.tagClass !== "context" || c.tagNumber !== 1) continue;
    var bits;
    try { bits = _asn1().read.bitStringImplicit(c, 1); }
    catch (e) { throw new TypeError(who + ": the OneAsymmetricKey publicKey is not a BIT STRING", { cause: e }); }
    if (bits.unusedBits !== 0) throw new TypeError(who + ": the OneAsymmetricKey publicKey is not a whole number of octets");
    var pub = _createPublicKey(imported);
    var stated = bits.bytes, derived, curve;
    if (_keyTypeGet(imported) === "ec") {
      ecPointForm(stated, _typeError, null, who + ": the OneAsymmetricKey publicKey");
      var details = _keyDetailsGet(imported);
      curve = details ? details.namedCurve : undefined;
    }
    if (typeof curve === "string") {
      try { stated = ecConvertPoint(stated, curve, "uncompressed"); }
      catch (e) { throw new TypeError(who + ": the OneAsymmetricKey publicKey is not a point on the curve " + curve, { cause: e }); }
      derived = _publicExport(pub, { format: "raw-public" });
    } else {
      var a = _asn1();
      derived = a.read.bitString(a.decode(_publicExport(pub, { format: "der", type: "spki" })).children[1]).bytes;
    }
    if (!constantTimeEqual(stated, derived)) {
      throw new TypeError(who + ": the OneAsymmetricKey publicKey is not the public key of its private key (RFC 5958 sec. 2)");
    }
  }
}

/** @internal The public key a native KeyObject holds. The kind is read from the key through the
 *  accessor captured at load, so a private key carrying the public prototype is still read as
 *  private. A public key is returned as it is, because node's import refuses a public KeyObject as
 *  its input. A private key yields the public half node derives from it, once the public half its
 *  structure states is held to its private material, and a secret key is refused. */
function _publicOfKeyObject(key) {
  var kind = _keyKindGet(key);
  if (kind === "public") return _refuseHybridForm(key);
  if (kind === "private") {
    return _refuseHybridForm(_createPublicKey(_refuseStoredPublicMismatch(key, "guard.crypto.publicKey", true)));
  }
  throw new TypeError("guard.crypto.publicKey: a secret KeyObject is not a public key");
}

/** @internal The members of a public JWK other than `kty` (RFC 7517 sec. 4, RFC 7518 sec. 6.2.1 and
 *  6.3.1, RFC 8037 sec. 2, and the AKP `alg` and `pub`). */
var _PUBLIC_JWK_MEMBERS = intrinsic.freeze(["crv", "x", "y", "n", "e", "alg", "pub"]);

/** @internal A public JWK copied member by member into an object with no prototype, each member read
 *  once. node's JWK import reads `d`, and `priv` on an AKP key, own or inherited, and answers with the
 *  public half a private JWK states without holding it to the private material, so a JWK carrying
 *  either is refused. `priv` on another key type is not a member of that type and is not copied. */
function _publicJwk(jwk) {
  if (jwk === null || typeof jwk !== "object") {
    throw new TypeError("guard.crypto.publicKey: a JWK key is an object");
  }
  var kty = jwk.kty;
  if (jwk.d !== undefined || (kty === "AKP" && jwk.priv !== undefined)) {
    throw new TypeError("guard.crypto.publicKey: the JWK carries a private key; import it with guard.crypto.privateKey " +
      "and take its public half from the KeyObject");
  }
  var out = intrinsic.create(null);
  if (kty !== undefined) out.kty = kty;
  for (var i = 0; i < _PUBLIC_JWK_MEMBERS.length; i++) {
    var name = _PUBLIC_JWK_MEMBERS[i];
    var v = jwk[name];
    if (v !== undefined) out[name] = v;
  }
  return out;
}

/** A public key imported through the operation captured at load. It takes a KeyObject, or
 * `{ key, format, type }` where `key` is a KeyObject or `format` is `"der"` or `"jwk"`, or
 * `{ key, format: "raw-public", asymmetricKeyType, namedCurve }` for a key held as its bare public
 * bytes. A public KeyObject is returned as it is, a private KeyObject yields its public half, and a
 * secret KeyObject is refused with a TypeError. A verifier checks a signature against whatever key
 * object it is handed, so an import returning another genuine key of the same family makes a
 * signature made by that key verify against the material a caller pinned.
 *
 * A string, a buffer, or a spec whose `format` is `"pem"` or absent is refused with a TypeError.
 * Each of those sends the bytes to OpenSSL's PEM reader, which treats RFC 1421 `Proc-Type` and
 * `DEK-Info` headers as an encrypted body and prompts for a passphrase on the terminal
 * (CVE-2026-143948 on Node below 26.15.0), and which derives a public key from a CERTIFICATE or
 * PRIVATE KEY block. A caller holding PEM decodes it with `schema-pkix`'s reader first and passes
 * the DER. `raw-seed` and `raw-private` are refused too: node derives the public half of the private
 * key they carry. Each field of the spec is read once.
 *
 * A `"der"` key is typed `"spki"` or `"pkcs1"`, and a `"pkcs1"` key must be exactly an RSAPublicKey.
 * A `"pkcs8"` or `"sec1"` type, or none, is refused with a TypeError, and so is a JWK carrying `d`, or
 * an AKP JWK carrying `priv`, own or inherited: node would answer with the public half the private
 * structure states. A private key is imported with `privateKey`, which holds that half to the private
 * material, and the resulting KeyObject is passed here. The members of a JWK are each read once.
 *
 * Every elliptic-curve key returned carries its point in the uncompressed or compressed form; one
 * whose point is in the hybrid form 0x06 / 0x07 is refused (RFC 5480 sec. 2.2), whichever format
 * it arrived in.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createPublicKey\s*\(
 */
function publicKey(spec) {
  if (isKeyObject(spec)) return _publicOfKeyObject(spec);
  if (spec === null || typeof spec !== "object") {
    throw new TypeError("guard.crypto.publicKey: expects a KeyObject or a { key, format } spec, not PEM text");
  }
  var specProto = intrinsic.getPrototypeOf(spec);
  if (specProto === _publicProto || specProto === _privateProto || specProto === _secretProto) {
    throw new TypeError("guard.crypto.publicKey: the value carries the KeyObject prototype without being a KeyObject");
  }
  var key = spec.key, format = spec.format, type = spec.type;
  if (isKeyObject(key)) return _publicOfKeyObject(key);
  if (format === "raw-public") return _refuseHybridForm(_rawPublic(key, spec.asymmetricKeyType, spec.namedCurve));
  if (format === "raw-seed" || format === "raw-private") {
    throw new TypeError("guard.crypto.publicKey: " + format + " carries a private key, and node would answer with " +
      "the public half it derives; import it with guard.crypto.privateKey");
  }
  if (format !== "der" && format !== "jwk") {
    throw new TypeError("guard.crypto.publicKey: format must be \"der\", \"jwk\" or \"raw-public\"; PEM is decoded " +
      "by the toolkit's own reader before import");
  }
  if (format === "der" && type !== "spki" && type !== "pkcs1") {
    throw new TypeError("guard.crypto.publicKey: a DER key is typed \"spki\" or \"pkcs1\"; a PKCS#8 or SEC1 private key " +
      "is imported with guard.crypto.privateKey and its public half taken from the KeyObject");
  }
  if (format === "jwk") return _refuseHybridForm(_createPublicKey({ key: _publicJwk(key), format: "jwk" }));
  /** @internal The DER copy may hold a private key, since node derives a public key from a PKCS#1
   *  private structure, so it is cleared on every way out. */
  var copy = _derKey(key, "guard.crypto.publicKey").bytes;
  var imported;
  try {
    imported = _createPublicKey({ key: copy, format: format, type: type });
    /** @internal `pkcs1` names both RSAPublicKey and RSAPrivateKey, and node imports either, deriving the
     *  public half of a private key. Only an input that is exactly the RSAPublicKey DER of the key it
     *  imported to is accepted. */
    if (copy !== null && type === "pkcs1") {
      var back = _publicExport(imported, { format: "der", type: "pkcs1" });
      if (intrinsic.sizeOf(copy) !== intrinsic.sizeOf(back) || !_timingSafeEqual(back, copy)) {
        throw new TypeError("guard.crypto.publicKey: PKCS#1 public-key material must be a DER RSAPublicKey");
      }
    }
  } finally {
    if (copy !== null) _clear(copy);
  }
  return _refuseHybridForm(imported);
}

/** @internal Zeroes a buffer this module allocated, by index, so a replaced `fill` is not the step that
 *  clears it. */
function _clear(buf) {
  for (var i = 0; i < intrinsic.sizeOf(buf); i++) buf[i] = 0;
}

/** @internal node's imports take an elliptic-curve scalar of 0, of n and above n, and sign with it
 *  (SEC 1 v2 sec. 3.2 holds d to [1, n - 1]). The scalar node holds is read back and checked against
 *  the curve's order. A curve with no row in the table is asked through ECDH, whose `setPrivateKey`
 *  refuses a scalar outside the interval. A key node reports no curve name for, one carrying explicit
 *  parameters, is returned as node read it. The scalar read back is private material and is cleared. */
function _refuseOutOfRangeScalar(key) {
  if (_keyTypeGet(key) !== "ec") return key;
  var details = _keyDetailsGet(key);
  var curve = details ? details.namedCurve : undefined;
  if (typeof curve !== "string") return key;
  var d = _privateExport(key, { format: "raw-private" });
  try {
    if (_ecCurveName(curve) !== undefined) {
      ecScalar(d, curve, _typeError, null, "guard.crypto.privateKey: the elliptic-curve private scalar");
    } else {
      try { _ecdhSetPrivateKey(_createECDH(curve), d); }
      catch (e) {
        throw new TypeError("guard.crypto.privateKey: the elliptic-curve private scalar is outside [1, n - 1] for the " +
          "curve " + curve + " (SEC 1 v2 sec. 3.2)", { cause: e });
      }
    }
  } finally {
    for (var i = 0; i < intrinsic.sizeOf(d); i++) d[i] = 0;
  }
  return key;
}

/** @internal An elliptic-curve private key carries its public point in the ECPrivateKey `[1]
 *  publicKey` (RFC 5915 sec. 3), and the public half node exports is that stored point, not d * G.
 *  The point the scalar generates is compared with the point node holds, both uncompressed. A key node
 *  reports no curve name for, one carrying explicit parameters, is left as node read it. The scalar
 *  read back is cleared. */
function _refuseStoredEcPoint(key, who) {
  var details = _keyDetailsGet(key);
  var curve = details ? details.namedCurve : undefined;
  if (typeof curve !== "string") return;
  var d = _privateExport(key, { format: "raw-private" });
  var derived;
  try { derived = ecPointFromScalar(curve, d); }
  catch (e) {
    throw new TypeError(who + ": the public point of the elliptic-curve private scalar could not be computed on the curve " + curve, { cause: e });
  } finally {
    _clear(d);
  }
  if (!constantTimeEqual(derived, _publicExport(_createPublicKey(key), { format: "raw-public" }))) {
    throw new TypeError(who + ": the elliptic-curve private key states a public point that its private scalar does not generate " +
      "(RFC 5915 sec. 3)");
  }
}

/** @internal The most primes an RSAPrivateKey may carry: OpenSSL's RSA_MAX_PRIME_NUM. node's import
 *  refuses a key with more. */
var _RSA_MAX_PRIMES = 5;

/** @internal The OtherPrimeInfo entries of an RSAPrivateKey's fields, `[]` for a version-0 key of
 *  nine fields, or null when the version and the field count disagree (RFC 8017 App. A.1.2: version
 *  1 "if otherPrimeInfos present", and otherPrimeInfos is SIZE(1..MAX)) or the key carries more than
 *  `_RSA_MAX_PRIMES` primes. */
function _rsaOtherPrimes(a, f) {
  var version = f.length > 0 ? a.read.integer(f[0]) : -1n;
  if (f.length === 9) return version === 0n ? [] : null;
  if (f.length !== 10 || version !== 1n) return null;
  var infos = f[9].children;
  if (infos === undefined || infos.length < 1 || infos.length + 2 > _RSA_MAX_PRIMES) return null;
  return infos;
}

/** @internal One past the largest RSA prime the probable-prime test is run on: 2^2048, the size of
 *  each prime of a two-prime RSA-4096 key. The test's cost grows with the cube of the prime's size:
 *  about 70 ms for a 2048-bit prime, and seconds for a prime of several thousand bits, which a key's
 *  supplier chooses. A key carries at most `_RSA_MAX_PRIMES` primes, so testing every prime below the
 *  bound costs at most a few hundred milliseconds. */
var _RSA_TESTED_PRIME_BOUND = 2n ** 2048n;

/** @internal Whether `r` can be one of an RSA key's primes before its primality is tested: odd and
 *  greater than 2, and not already in `seen` (RFC 8017 sec. 3.1, "distinct odd primes"). */
function _rsaPrimeCandidate(r, seen) {
  if (r <= 2n || r % 2n !== 1n) return false;
  for (var i = 0; i < seen.length; i++) if (seen[i] === r) return false;
  return true;
}

/** @internal An RSA private key carries its modulus and public exponent beside the private values
 *  (RFC 8017 App. A.1.2), and the public half node exports is the stated pair. The RSAPrivateKey is
 *  read back from node and held to RFC 8017 secs. 3.1 and 3.2: e in [3, n) and d in [1, n), and for
 *  its u primes r1 = p, r2 = q, r3..ru: each
 *  r_i is odd, greater than 2 and distinct from the others; n is r1 * r2 * ... * ru; e * d = 1
 *  modulo each r_i - 1 (so modulo lambda(n)); dP in [1, p - 1) with e * dP = 1 mod (p - 1), dQ in
 *  [1, q - 1) with e * dQ = 1 mod (q - 1), and qInv in [1, p) with q * qInv = 1 mod p; and each
 *  OtherPrimeInfo carries d_i = d mod (r_i - 1) and t_i in [1, r_i) with t_i = (r1 * ... *
 *  r_(i-1))^-1 mod r_i. A version-0 key carries two primes and a version-1 key more than two, at most
 *  `_RSA_MAX_PRIMES`. When `deriving` is set each r_i below `_RSA_TESTED_PRIME_BOUND` must also pass
 *  node's probable-prime test, which costs tens of milliseconds per prime of an RSA-4096 key; a prime
 *  of more than 2048 bits is not tested. The exported copy is cleared. */
function _refuseInconsistentRsa(key, who, deriving) {
  var der = _privateExport(key, { format: "der", type: "pkcs8" });
  var consistent = false;
  var primes = [];
  var primeNodes = [];
  var verdictTag = null;
  try {
    var a = _asn1();
    var f = a.decode(a.read.octetString(a.decode(der).children[2])).children;
    var others = _rsaOtherPrimes(a, f);
    if (others !== null) {
      var n = a.read.integer(f[1]), e = a.read.integer(f[2]), d = a.read.integer(f[3]);
      var p = a.read.integer(f[4]), q = a.read.integer(f[5]);
      var dp = a.read.integer(f[6]), dq = a.read.integer(f[7]), qi = a.read.integer(f[8]);
      var p1 = p - 1n, q1 = q - 1n, ed = e * d;
      consistent = e >= 3n && e < n && d > 0n && d < n && _rsaPrimeCandidate(p, primes);
      intrinsic.append(primes, p);
      intrinsic.append(primeNodes, f[4]);
      consistent = consistent && _rsaPrimeCandidate(q, primes) && ed % p1 === 1n && ed % q1 === 1n &&
        dp > 0n && dp < p1 && (e * dp) % p1 === 1n && dq > 0n && dq < q1 && (e * dq) % q1 === 1n &&
        qi > 0n && qi < p && (q * qi) % p === 1n;
      intrinsic.append(primes, q);
      intrinsic.append(primeNodes, f[5]);
      var product = p * q;
      for (var i = 0; consistent && i < others.length; i++) {
        var info = others[i].children;
        if (info === undefined || info.length !== 3) { consistent = false; break; }
        var r = a.read.integer(info[0]), di = a.read.integer(info[1]), ti = a.read.integer(info[2]);
        var r1 = r - 1n;
        consistent = _rsaPrimeCandidate(r, primes) && ed % r1 === 1n && di === d % r1 && ti > 0n && ti < r &&
          (product * ti) % r === 1n;
        intrinsic.append(primes, r);
        intrinsic.append(primeNodes, info[0]);
        product = product * r;
      }
      consistent = consistent && n === product;
      if (consistent && deriving === true) verdictTag = _primeVerdictTag(primeNodes);
    }
  } catch (err) {
    throw new TypeError(who + ": the RSA private key could not be read back", { cause: err });
  } finally {
    _clear(der);
  }
  if (!consistent) {
    throw new TypeError(who + ": the RSA private key's modulus, public exponent and private values are not one RSA key " +
      "(RFC 8017 sec. 3.2)");
  }
  if (deriving !== true) return;
  if (intrinsic.mapHas(_primeVerdicts, verdictTag)) return;
  for (var j = 0; j < primes.length; j++) {
    if (primes[j] >= _RSA_TESTED_PRIME_BOUND) continue;
    if (_checkPrimeSync(primes[j]) !== true) {
      throw new TypeError(who + ": the RSA private key's factor r_" + (j + 1) + " is not prime (RFC 8017 sec. 3.1)");
    }
  }
  _recordPrimeVerdict(verdictTag);
}

/** @internal The RSA factor lists whose every factor below `_RSA_TESTED_PRIME_BOUND` passed the
 *  probable-prime test. A PEM or DER key is imported into a new key object on each call, so the
 *  record of key objects already checked does not cover a caller that passes the same key again.
 *  Each list is keyed by an HMAC-SHA-256, under a key drawn once per process, over the DER INTEGER
 *  encodings of its factors in the order the key states them; the factors themselves are not kept.
 *  Only a list that passed is recorded, and at `_PRIME_VERDICTS_MAX` entries the record is emptied. */
var _PRIME_VERDICTS_MAX = 256;
var _primeVerdictKey = _randomBytes(32);
var _primeVerdicts = new intrinsic.Map();
var _primeVerdictCount = 0;

function _primeVerdictTag(nodes) {
  var h = _createHmac("sha256", _primeVerdictKey);
  for (var i = 0; i < nodes.length; i++) _hmacUpdate(h, nodes[i].bytes);
  return _hmacDigest(h, "hex");
}

function _recordPrimeVerdict(tag) {
  if (_primeVerdictCount >= _PRIME_VERDICTS_MAX) {
    _primeVerdicts = new intrinsic.Map();
    _primeVerdictCount = 0;
  }
  intrinsic.mapSet(_primeVerdicts, tag, true);
  _primeVerdictCount++;
}

/** @internal The message an SLH-DSA private key signs to be checked against the root it states. */
var _SLH_PROBE = intrinsic.bufferFrom("guard.crypto.privateKey", "utf8");

/** @internal An SLH-DSA private key is SK.seed || SK.prf || PK.seed || PK.root (FIPS 205 sec. 9.1),
 *  and the public half node exports is the stated PK.seed || PK.root. PK.root is the root of the top
 *  hypertree layer, which node computes from SK.seed only in a key generation or a signature, so a
 *  signature made with the key is verified under the public half node derives. */
function _refuseInconsistentSlhDsa(key, who) {
  if (_nodeVerify(null, _SLH_PROBE, _createPublicKey(key), _nodeSign(null, _SLH_PROBE, key)) !== true) {
    throw new TypeError(who + ": the SLH-DSA private key states a PK.root that its SK.seed and PK.seed do not generate " +
      "(FIPS 205 sec. 9.1)");
  }
}

/** @internal Private KeyObjects whose stated public half has been held to their private material. */
var _consistentPrivate = new intrinsic.WeakMap();

/** @internal Holds the public half a private key states to the public half its private material
 *  determines, for the key types whose public half node exports as stated: elliptic-curve, RSA and
 *  RSA-PSS, and SLH-DSA. node derives the public half of an EdDSA, X25519 or X448 key from the private
 *  one, and refuses an ML-DSA or ML-KEM expandedKey whose public part disagrees with its private part.
 *  The SLH-DSA check costs one signature and the RSA primality test, run on each prime of at most 2048
 *  bits, tens of milliseconds per prime, so each runs when `deriving` is set, which is when the public
 *  half is taken from the private key; at
 *  import the SLH-DSA check and the primality test are skipped. A key that passes every check its type
 *  has is recorded when `deriving` is set, so a later derivation of its public half is not checked
 *  again. */
function _refuseStoredPublicMismatch(key, who, deriving) {
  if (intrinsic.weakHas(_consistentPrivate, key)) return key;
  var type = _keyTypeGet(key);
  if (type === "ec") _refuseStoredEcPoint(key, who);
  else if (type === "rsa" || type === "rsa-pss") {
    _refuseInconsistentRsa(key, who, deriving);
    if (deriving !== true) return key;
  } else if (typeof type === "string" && _SLH_DSA_TYPES[type] === 1) {
    if (deriving !== true) return key;
    _refuseInconsistentSlhDsa(key, who);
  }
  intrinsic.weakSet(_consistentPrivate, key, true);
  return key;
}

/** @internal The RSA JWK members that become the RSAPrivateKey fields n through qInv, in the field
 *  order of RFC 8017 App. A.1.2 (RFC 7518 sec. 6.3), and the members of one `oth` entry, which become
 *  an OtherPrimeInfo (r_i, d_i, t_i). */
var _RSA_JWK_FIELDS = _freeze(["n", "e", "d", "p", "q", "dp", "dq", "qi"]);
var _RSA_JWK_OTHER_FIELDS = _freeze(["r", "d", "t"]);

/** @internal One Base64urlUInt JWK member (RFC 7518 sec. 2) as a DER INTEGER. Every buffer made on the
 *  way, the returned one included, is appended to `held` for the caller to clear. */
function _jwkUintTlv(value, label, held) {
  var raw = encoding.base64url(value, constants.LIMITS.DER_MAX_INTEGER_BYTES, _typeError, null, label);
  intrinsic.append(held, raw);
  var n = intrinsic.sizeOf(raw);
  if (n === 0) throw new TypeError(label + " is a zero-length octet sequence (RFC 7518 sec. 2, Base64urlUInt)");
  var s = 0;
  while (s < n - 1 && raw[s] === 0) s++;
  var pad = (raw[s] & 0x80) !== 0 ? 1 : 0;
  var content = intrinsic.bufferAlloc(n - s + pad);
  intrinsic.append(held, content);
  for (var i = s; i < n; i++) content[i - s + pad] = raw[i];
  var tlv = _asn1().build.integer(content);
  intrinsic.append(held, tlv);
  return tlv;
}

/** @internal The RSAPrivateKey DER (RFC 8017 App. A.1.2, version 1) of a multi-prime RSA JWK, its
 *  OtherPrimeInfos in the order `oth` lists them (RFC 7518 sec. 6.3.2.7). node's JWK import reverses
 *  the `oth` entries of a key with four or more primes. `oth` is an array of one to three entries, each
 *  an object carrying `r`, `d` and `t`, and the JWK carries every member of `_RSA_JWK_FIELDS`; anything
 *  else is refused with a TypeError. Each member is read once. The intermediate buffers are cleared;
 *  the caller clears the DER returned. */
function _multiPrimeRsaPkcs1(jwk, oth, who) {
  var entries = intrinsic.isArray(oth) ? intrinsic.copyList(oth, 0, _RSA_MAX_PRIMES - 1) : null;
  if (entries === null || entries.length < 1 || entries.length + 2 > _RSA_MAX_PRIMES) {
    throw new TypeError(who + ": the RSA JWK member oth must be an array of 1 to " + (_RSA_MAX_PRIMES - 2) +
      " entries (RFC 7518 sec. 6.3.2.7)");
  }
  var a = _asn1();
  var held = [];
  try {
    var fields = [a.build.integer(1n)];
    for (var i = 0; i < _RSA_JWK_FIELDS.length; i++) {
      intrinsic.append(fields, _jwkUintTlv(jwk[_RSA_JWK_FIELDS[i]], who + ": the RSA JWK member " + _RSA_JWK_FIELDS[i], held));
    }
    var infos = [];
    for (var j = 0; j < entries.length; j++) {
      var entry = entries[j];
      if (entry === null || typeof entry !== "object") {
        throw new TypeError(who + ": the RSA JWK oth entry " + j + " must be an object (RFC 7518 sec. 6.3.2.7)");
      }
      var info = [];
      for (var k = 0; k < _RSA_JWK_OTHER_FIELDS.length; k++) {
        var m = _RSA_JWK_OTHER_FIELDS[k];
        intrinsic.append(info, _jwkUintTlv(entry[m], who + ": the RSA JWK oth entry " + j + " member " + m, held));
      }
      var infoTlv = a.build.sequence(info);
      intrinsic.append(held, infoTlv);
      intrinsic.append(infos, infoTlv);
    }
    var infosTlv = a.build.sequence(infos);
    intrinsic.append(held, infosTlv);
    intrinsic.append(fields, infosTlv);
    return a.build.sequence(fields);
  } finally {
    for (var h = 0; h < held.length; h++) _clear(held[h]);
  }
}

/** @internal The key node reads for a private JWK, as `{ key, der }`. `kty`, and `oth` on an RSA key,
 *  are read once. A multi-prime RSA JWK is answered as RSAPrivateKey DER in `der`, so node holds the
 *  primes in the order the JWK states them. Any other JWK is answered in `key` as an object inheriting
 *  from it whose own `kty` is the value read and whose own `oth` is undefined, so node reads the same
 *  key type and no other primes. */
function _privateJwk(jwk, who) {
  if (jwk === null || typeof jwk !== "object") return { key: jwk, der: null };
  var kty = jwk.kty;
  var oth = kty === "RSA" ? jwk.oth : undefined;
  if (oth !== undefined) return { key: null, der: _multiPrimeRsaPkcs1(jwk, oth, who) };
  var view = intrinsic.create(jwk);
  intrinsic.defineProperty(view, "kty", { value: kty, enumerable: true });
  intrinsic.defineProperty(view, "oth", { value: undefined, enumerable: true });
  return { key: view, der: null };
}

/** A private key imported through the operation captured at load. The signer's own key is chosen
 * here, so a replacement signs with a key the caller never named. An elliptic-curve key whose scalar
 * is outside [1, n - 1] is refused with a TypeError, whichever format it arrived in.
 *
 * A private key states its own public half, and node exports the stated one for an elliptic-curve,
 * RSA, RSA-PSS or SLH-DSA key. Each is held to its private material, whichever format it arrived in,
 * and refused with a TypeError when they disagree: an elliptic-curve key whose ECPrivateKey `[1]
 * publicKey` (RFC 5915 sec. 3) is not d * G; an RSA key whose n, e, d, p, q, dP, dQ and qInv, and the
 * r_i, d_i and t_i of each OtherPrimeInfo of a multi-prime key, do not satisfy RFC 8017 sec. 3.2. A
 * multi-prime key carries version 1 and at most five primes, and a two-prime key carries version 0
 * (RFC 8017 App. A.1.2). An SLH-DSA key whose PK.root its SK.seed and PK.seed do not
 * generate (FIPS 205 sec. 9.1) imports, and `publicKey` refuses to derive its public half: that check
 * signs a fixed message and verifies it under the stated public key, so it costs one signature and
 * runs once per key, when the public half is first taken from it. An RSA key with an even or repeated
 * prime is refused at import; an RSA key with a prime of at most 2048 bits that fails node's
 * probable-prime test imports, and `publicKey` refuses to derive its public half. A prime of more than
 * 2048 bits is not tested.
 *
 * An elliptic-curve key whose stored public point is in the hybrid form 0x06 / 0x07 is refused with a
 * TypeError (RFC 5480 sec. 2.2). The `[1] publicKey` of a PKCS#8 OneAsymmetricKey (RFC 5958 sec. 2),
 * which node does not read, is refused unless it is the public key node derives from the private half;
 * an elliptic-curve point there may be compressed or uncompressed. A `{ key, format: "der" }` spec is
 * decoded as one DER value first, and one followed by trailing bytes or carrying a non-minimal length
 * is refused.
 *
 * The spec is `{ key, format, type?, asymmetricKeyType?, namedCurve? }` with `format` `"der"`,
 * `"jwk"`, `"raw-private"` or `"raw-seed"`, and each of those fields is read once. A string, a buffer,
 * a KeyObject, or a spec whose `format` is `"pem"` or absent is refused with a TypeError, since node's
 * PEM reader would take the key without the DER decode and the publicKey checks above. A caller
 * holding PEM decodes it with `schema-pkix`'s reader first and passes the DER. A spec carrying a
 * `passphrase` is refused with a TypeError for the same reason: node would decrypt the key and import
 * the plaintext without either. An encrypted PKCS#8 is decrypted with `pki.key.decrypt` first.
 *
 * A JWK's `kty`, and the `oth` of an RSA JWK, are each read once. A multi-prime RSA JWK (RFC 7518
 * sec. 6.3.2.7) is imported as the RSAPrivateKey its members state, with its other primes in the
 * order `oth` lists them, so each t_i is held to the product of the primes listed before it. Its `oth`
 * must be an array of one to three entries, each carrying `r`, `d` and `t`, and the JWK must carry
 * `n`, `e`, `d`, `p`, `q`, `dp`, `dq` and `qi`, each as canonical base64url of at least one octet;
 * any other shape is refused with a TypeError.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createPrivateKey\s*\(
 */
function privateKey(spec) {
  if (spec === null || typeof spec !== "object" || intrinsic.types.isArrayBufferView(spec) ||
      intrinsic.types.isAnyArrayBuffer(spec) || isKeyObject(spec)) {
    throw new TypeError("guard.crypto.privateKey: expects a { key, format } spec, not PEM text, a buffer or a KeyObject");
  }
  var key = spec.key, format = spec.format, type = spec.type, passphrase = spec.passphrase;
  var asymmetricKeyType = spec.asymmetricKeyType, namedCurve = spec.namedCurve;
  if (format !== "der" && format !== "jwk" && format !== "raw-private" && format !== "raw-seed") {
    throw new TypeError("guard.crypto.privateKey: format must be \"der\", \"jwk\", \"raw-private\" or \"raw-seed\"; PEM is " +
      "decoded by the toolkit's own reader before import");
  }
  if (passphrase !== undefined) {
    throw new TypeError("guard.crypto.privateKey: an encrypted private key is decrypted with pki.key.decrypt before import");
  }
  if (format === "jwk") {
    var jwk = _privateJwk(key, "guard.crypto.privateKey");
    if (jwk.der !== null) {
      try { return _importPrivate(jwk.der, "der", "pkcs1", undefined, undefined); }
      finally { _clear(jwk.der); }
    }
    key = jwk.key;
  }
  return _importPrivate(key, format, type, asymmetricKeyType, namedCurve);
}

/** @internal The import `privateKey` makes once its spec is read and a JWK is resolved. */
function _importPrivate(key, format, type, asymmetricKeyType, namedCurve) {
  var root = null, copy = null;
  if (format === "der") {
    var der = _derKey(key, "guard.crypto.privateKey");
    copy = der.bytes;
    root = der.root;
    key = copy;
  }
  var use = intrinsic.create(null);
  use.key = key;
  use.format = format;
  if (type !== undefined) use.type = type;
  if (asymmetricKeyType !== undefined) use.asymmetricKeyType = asymmetricKeyType;
  if (namedCurve !== undefined) use.namedCurve = namedCurve;
  /** @internal The copy holds the private key and is cleared once node holds its own, on every way
   *  out. The outer publicKey is read from the decoded tree, before the clear. */
  try {
    var imported = _refuseOutOfRangeScalar(_createPrivateKey(use));
    if (_keyTypeGet(imported) === "ec") _refuseHybridForm(_createPublicKey(imported), "guard.crypto.privateKey");
    _refuseStoredPublicMismatch(imported, "guard.crypto.privateKey");
    if (root !== null && type === "pkcs8") _refuseOuterPublicKey(root, imported, "guard.crypto.privateKey");
    return imported;
  } finally {
    if (copy !== null) _clear(copy);
  }
}

/** A raw key imported through the operation captured at load. A MAC key substituted at import makes
 * a MAC verify against material the caller never supplied.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createSecretKey\s*\(
 */
function secretKey(material) { return _createSecretKey(material); }

/** The static Diffie-Hellman agreement, through the operation captured at load. `crypto.diffieHellman`
 * read off the module handle at call time returns the traditional half of a shared secret, so a
 * replacement supplies that half outright: driving `pki.hpke.decap` with one returning a fixed buffer
 * derived a secret from the value the replacement chose, and no later check recovers it, because the
 * value IS the secret rather than a claim about it.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.diffieHellman\s*\(
 */
function diffieHellman(spec) { return _diffieHellman(spec); }

/** A key pair, through the operation captured at load. A replacement decides the ephemeral key an
 * encapsulation is made under, which is the other half of the same exchange.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.generateKeyPairSync\s*\(
 */
function generateKeyPair(type, options) {
  return options === undefined ? _generateKeyPairSync(type) : _generateKeyPairSync(type, options);
}

/** The ML-KEM encapsulation, through the operation captured at load. It returns the post-quantum half
 * of a hybrid shared secret outright, so a replacement supplies that half.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.encapsulate\s*\(
 * @guard-via compositeKem\.encapsulate\s*\(
 */
function encapsulate(publicKeyObject) { return _encapsulate(publicKeyObject); }

/** The ML-KEM decapsulation, through the operation captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.decapsulate\s*\(
 * @guard-via compositeKem\.decapsulate\s*\(
 */
function decapsulate(privateKeyObject, enc) { return _decapsulate(privateKeyObject, enc); }

/** An AEAD encryption transform, through the construction captured at load. A replacement decides the
 * cipher a seal runs under, and therefore the ciphertext and the tag.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createCipheriv\s*\(
 */
function cipher(algorithm, key, iv, options) {
  return options === undefined ? _createCipheriv(algorithm, key, iv)
    : _createCipheriv(algorithm, key, iv, options);
}

/** An AEAD decryption transform, through the construction captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createDecipheriv\s*\(
 */
function decipher(algorithm, key, iv, options) {
  return options === undefined ? _createDecipheriv(algorithm, key, iv)
    : _createDecipheriv(algorithm, key, iv, options);
}

/** Random octets, through the operation captured at load. This is where a content-encryption key, a
 * MAC key, an IV, a nonce and a salt are born, so a replacement returning a value it already knows
 * hands it every message those protect, and nothing downstream can tell a chosen key from a random
 * one.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.randomBytes\s*\(
 */
function randomBytes(n) { return _randomBytes(n); }

/** A buffer filled with random octets in place, through the operation captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.randomFillSync\s*\(
 */
function randomFill(buffer) { return _randomFillSync(buffer); }

/** A random UUID, through the operation captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.randomUUID\s*\(
 */
function randomUUID() { return _randomUUID(); }

/** The PBKDF2 derivation, through the operation captured at load. It decides the key-encryption key a
 * password unwraps, so a replacement returning a fixed value makes every password open the message.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.pbkdf2Sync\s*\(
 */
function pbkdf2(password, salt, iterations, keylen, digestName) {
  return _pbkdf2Sync(password, salt, iterations, keylen, digestName);
}

/** The PBKDF2 derivation in its callback form, through the operation captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.pbkdf2\s*\(
 */
function pbkdf2Async(password, salt, iterations, keylen, digestName, callback) {
  return _pbkdf2(password, salt, iterations, keylen, digestName, callback);
}

/** The HKDF expand-and-extract, through the operation captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.hkdfSync\s*\(
 */
function hkdf(digestName, ikm, salt, info, keylen) {
  return _hkdfSync(digestName, ikm, salt, info, keylen);
}

/** The RSA public-key transform, through the operation captured at load. It decides the key-transport
 * ciphertext a recipient receives, so a replacement encrypts to a key of its own choosing.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.publicEncrypt\s*\(
 */
function publicEncrypt(spec, bytes) { return _publicEncrypt(spec, bytes); }

/** The RSA private-key transform, through the operation captured at load. It returns the secret a
 * recipient recovers from a key-transport ciphertext, so a replacement supplies that secret.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.privateDecrypt\s*\(
 */
function privateDecrypt(spec, bytes) { return _privateDecrypt(spec, bytes); }

/** An ephemeral elliptic-curve agreement, through the constructor captured at load. The object it
 * returns carries its methods live, so a caller derives a point with `ecPointFromScalar` rather than
 * driving this one.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.createECDH\s*\(
 */
function ecdh(curveName) { return _createECDH(curveName); }

/** The EC point a scalar generates, in uncompressed SEC1 form, with the agreement built and driven
 * entirely through operations captured at load. A point is a public key, so a replaced
 * `setPrivateKey` or `getPublicKey` returns one of its own choosing and a caller that pins a key
 * pins the replacement's.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.setPrivateKey\s*\(
 */
function ecPointFromScalar(curveName, scalar) {
  var handle = _createECDH(curveName);
  _ecdhSetPrivateKey(handle, scalar);
  return _ecdhGetPublicKey(handle, null, "uncompressed");
}

/** An EC point converted between SEC1 forms, through the static captured at load. De-compressing a
 * point is also what decides it is ON the curve, so a replacement answers both questions.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.convertKey\s*\(
 */
function ecConvertPoint(point, curveName, format) {
  return _ecdhConvertKey(point, curveName, undefined, undefined, format);
}

/** Key material exported through NODE's own WebCrypto, reached through the operation and the receiver
 * captured at load. This is the fallback for a `CryptoKey` from another implementation, and it
 * returns key material, so a replacement decides those bytes.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.webcrypto\.subtle\.exportKey\s*\(
 */
function nodeExportKey(format, key) { return _nodeSubtleExportKey(_nodeSubtle, format, key); }

/** @internal Which of the two transform prototypes `t` has. A verb that belongs to one direction
 *  refuses the other rather than reaching for a method that is not there, and the question is asked
 *  of the PROTOTYPE rather than with `instanceof`, which consults a `Symbol.hasInstance` the
 *  constructor's holder can replace. */
function _transformKind(t) {
  var proto = t === null || t === undefined ? null : intrinsic.getPrototypeOf(t);
  if (proto === _cipherProto) return "cipher";
  if (proto === _decipherProto) return "decipher";
  return null;
}

/** Bytes put through an AEAD or block transform, in either direction, through the method captured at
 * load for that direction.
 *
 * @enforced-by behavioral -- the shape it would declare is the one `guard.secret.cipherFinish`
 * already owns (an `update` paired with a `final`), and that guard is the only caller: a transform is
 * driven to produce bytes that owe a wipe, so the two rules live at one door.
 */
function transformUpdate(t, bytes) {
  var kind = _transformKind(t);
  if (kind === "cipher") return _cipherUpdate(t, bytes);
  if (kind === "decipher") return _decipherUpdate(t, bytes);
  throw new TypeError("guard.crypto.transformUpdate: expects a node:crypto cipher or decipher");
}

/** The trailing bytes of a transform, through the method captured at load for its direction.
 *
 * @enforced-by behavioral -- shares the note on `transformUpdate` above, whose pair it is.
 */
function transformFinal(t) {
  var kind = _transformKind(t);
  if (kind === "cipher") return _cipherFinal(t);
  if (kind === "decipher") return _decipherFinal(t);
  throw new TypeError("guard.crypto.transformFinal: expects a node:crypto cipher or decipher");
}

/** The additional authenticated data an AEAD transform covers, in either direction. A replacement
 * changes what the tag commits to without changing the tag.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.setAAD\s*\(
 */
function transformSetAAD(t, aad) {
  var kind = _transformKind(t);
  if (kind === "cipher") return _cipherSetAAD(t, aad);
  if (kind === "decipher") return _decipherSetAAD(t, aad);
  throw new TypeError("guard.crypto.transformSetAAD: expects a node:crypto cipher or decipher");
}

/** Turns a transform's automatic padding off, in either direction. The key-wrap and CBC paths need
 * the block boundary they computed, not one the transform adds, so a replacement that leaves padding
 * on changes the block count a wrap produces.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.setAutoPadding\s*\(
 */
function transformNoPadding(t) {
  var kind = _transformKind(t);
  if (kind === "cipher") return _cipherSetAutoPadding(t, false);
  if (kind === "decipher") return _decipherSetAutoPadding(t, false);
  throw new TypeError("guard.crypto.transformNoPadding: expects a node:crypto cipher or decipher");
}

/** The authentication tag an encryptor produced. Only an encryptor carries it, so a decryptor is
 * refused rather than silently answering undefined, and a replacement puts a chosen tag on the wire.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.getAuthTag\s*\(
 */
function cipherAuthTag(t) {
  if (_transformKind(t) !== "cipher") {
    throw new TypeError("guard.crypto.cipherAuthTag: expects a node:crypto cipher");
  }
  return _cipherGetAuthTag(t);
}

/** The authentication tag a decryptor must verify against. Only a decryptor carries it. This is the
 * single check that says an AEAD message is genuine, so a replacement that discards the tag makes the
 * decryptor authenticate against one it was never handed, and the message opens.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.setAuthTag\s*\(
 */
function decipherSetAuthTag(t, tag) {
  if (_transformKind(t) !== "decipher") {
    throw new TypeError("guard.crypto.decipherSetAuthTag: expects a node:crypto decipher");
  }
  return _decipherSetAuthTag(t, tag);
}

/** @internal Whether `v` is a public or a private KeyObject, which are the two the asymmetric
 *  accessors belong to. A SECRET KeyObject is a KeyObject and is not one of them: node refuses the
 *  accessor outright for that receiver, so a verb that admitted all three and then reached for it
 *  turned a caller's wrong key kind into a raw TypeError where its module had promised a typed
 *  refusal. The tolerant verbs below ask this rather than `isKeyObject`. */
function _isAsymmetricKeyObject(v) {
  var proto = v === null || v === undefined ? null : intrinsic.getPrototypeOf(v);
  return proto === _publicProto || proto === _privateProto;
}

/** The algorithm family of `v` when `v` is an asymmetric KeyObject, and `undefined` for anything
 * else, a secret key included. The call sites that ask this are deciding whether a caller handed them
 * an asymmetric key at all, and the duck-typed form they asked it with (`typeof v === "object" &&
 * v.asymmetricKeyType != null`) is satisfied by a plain object carrying that one field, so a forged
 * object passed as a key and was then used as one. Asking the prototype first settles both questions
 * at once, and a secret key answers `undefined` here exactly as the accessor itself did.
 *
 * @enforced-by behavioral -- the shape is `keyType`'s, which is declared on it below; this is the
 * tolerant door onto the same accessor, and the RED conformance vector drives a forged object and a
 * secret key through the verbs that used to accept them.
 */
function keyTypeOf(v) { return _isAsymmetricKeyObject(v) ? _keyTypeGet(v) : undefined; }

/** Whether `v` is "public", "private" or "secret" when it IS a KeyObject, and `undefined` otherwise.
 *
 * @enforced-by behavioral -- shares the note on `keyTypeOf` above.
 */
function keyKindOf(v) { return isKeyObject(v) ? _keyKindGet(v) : undefined; }

/** Whether `v` is "public", "private" or "secret" when it IS one of node's WebCrypto `CryptoKey`s, and
 * `undefined` otherwise. The brand is checked natively, and the kind is read through the accessor
 * captured at load, so an own `type` getter on the key, or a replaced one on its prototype, does not
 * answer.
 *
 * @enforced-by behavioral -- shares the note on `keyKind` below.
 */
function cryptoKeyKindOf(v) { return intrinsic.types.isCryptoKey(v) === true ? _cryptoKeyKindGet(v) : undefined; }

/** A key's algorithm parameters when `v` is an asymmetric KeyObject, and `undefined` for anything
 * else, a secret key included.
 *
 * @enforced-by behavioral -- shares the note on `keyTypeOf` above.
 */
function keyDetailsOf(v) { return _isAsymmetricKeyObject(v) ? _keyDetailsGet(v) : undefined; }

/** Which algorithm family a key belongs to ("ed25519", "rsa", "rsa-pss", "ec", "x25519", ...), read
 * through the accessor captured at load. This is the one question an import exists to settle, and it
 * decides which algorithm a signature is checked under, so a replacement answering `"rsa"` for an
 * Ed25519 key made an import accept it as RSA-PSS.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.asymmetricKeyType\b
 */
function keyType(keyObject) {
  if (!_isAsymmetricKeyObject(keyObject)) {
    throw new TypeError("guard.crypto.keyType: expects a node:crypto public or private KeyObject");
  }
  return _keyTypeGet(keyObject);
}

/** A key's algorithm parameters (`modulusLength`, `namedCurve`, `hashAlgorithm`, ...), read through
 * the accessor captured at load. A modulus length and a curve name are both checks a caller pinned.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.asymmetricKeyDetails\b
 */
function keyDetails(keyObject) {
  if (!_isAsymmetricKeyObject(keyObject)) {
    throw new TypeError("guard.crypto.keyDetails: expects a node:crypto public or private KeyObject");
  }
  return _keyDetailsGet(keyObject);
}

/** @internal The RSA key types the engine reports. RFC 4055 sec. 1.2 lets ONE RSA key be identified
 * either by rsaEncryption or by id-RSASSA-PSS, and the engine reports those as two types. */
var _RSA_FAMILY = _freeze(intrinsic.assign(intrinsic.create(null), { rsa: 1, "rsa-pss": 1 }));
var _PSS_PINS = _freeze(["hashAlgorithm", "mgf1HashAlgorithm", "saltLength"]);

/** Whether a key is an RSA key under either of its two identifiers (RFC 4055 sec. 1.2).
 *
 * @enforced-by behavioral -- a type-name lookup with no rename-proof shape; the RED vectors that
 * drive an rsaEncryption key against its id-RSASSA-PSS encoding through pki.key.correspondsTo and
 * the ACME, EST and SCEP issued-certificate matches are the guard.
 */
function isRsaFamily(keyObject) { return _RSA_FAMILY[keyType(keyObject)] === 1; }

/** What an id-RSASSA-PSS key pins (`hashAlgorithm`, `mgf1HashAlgorithm`, `saltLength`), as a
 * null-prototype record carrying only what the key itself states. A key pins nothing when it is not
 * an id-RSASSA-PSS key, and equally when it is one whose parameters are absent, which RFC 4055
 * sec. 3.1 leaves optional. The record has no prototype, so an inherited `saltLength` or
 * `hashAlgorithm` cannot answer as a restriction the key never carried.
 *
 * @enforced-by behavioral -- shares the note on `isRsaFamily` above.
 */
function pssRestriction(keyObject) {
  var out = intrinsic.create(null);
  if (keyType(keyObject) !== "rsa-pss") return out;
  var details = _keyDetailsGet(keyObject);
  if (details == null) return out;
  for (var i = 0; i < _PSS_PINS.length; i++) {
    var name = _PSS_PINS[i];
    if (intrinsic.hasOwn(details, name) && details[name] != null) out[name] = details[name];
  }
  return out;
}

/** Whether two `pssRestriction` records pin restrictions that no one signature satisfies. RFC 4055
 * sec. 3.3 requires a signature's hash and mask generator to match the key's, so two keys naming
 * different ones admit no common signature. The salt length is treated differently: "The saltLength
 * field in the signature parameters MUST be greater or equal to that in the key parameters field",
 * and sec. 3.1 says the field "does not need to be fixed for a given RSA key pair", so two different
 * salt floors are both satisfied by the larger and do not conflict. A field only one record states
 * constrains only that key, so it cannot disagree with anything.
 *
 * @enforced-by behavioral -- shares the note on `isRsaFamily` above.
 */
function pssConflict(a, b) {
  if (a.hashAlgorithm != null && b.hashAlgorithm != null && a.hashAlgorithm !== b.hashAlgorithm) return true;
  if (a.mgf1HashAlgorithm != null && b.mgf1HashAlgorithm != null && a.mgf1HashAlgorithm !== b.mgf1HashAlgorithm) return true;
  return false;
}

/** The digest of the one signature both `pssRestriction` records admit, or null when there is none
 * the engine can make. The digest is the hash either record pins, or "sha256" when neither pins one.
 * The answer is null when the two records conflict (`pssConflict`), and when only one of them pins an
 * MGF1 hash other than that digest. RFC 4055 sec. 3.1 allows an MGF1 hash apart from the signature
 * hash, and the engine applies the one a restricted key pins, so two records that pin the same MGF1
 * hash admit one signature; a half that pins none signs with the digest's own MGF1, which a half
 * pinning another MGF1 hash does not accept.
 *
 * @enforced-by behavioral -- shares the note on `isRsaFamily` above.
 */
function pssDigest(a, b) {
  if (pssConflict(a, b)) return null;
  var digest = a.hashAlgorithm || b.hashAlgorithm || "sha256";
  var mgfA = a.mgf1HashAlgorithm, mgfB = b.mgf1HashAlgorithm;
  if (mgfA != null && mgfA !== digest && mgfB !== mgfA) return null;
  if (mgfB != null && mgfB !== digest && mgfA !== mgfB) return null;
  return digest;
}

/** @internal The empty preimage `pssUsable` hashes to learn a digest's output length. */
var _EMPTY = intrinsic.bufferAlloc(0);

/** @internal emLen = ceil((modBits - 1) / 8), RFC 8017 sec. 9.1.1, in integer arithmetic. */
function _pssEmLen(modBits) { return (modBits + 6 - ((modBits + 6) % 8)) / 8; }

/** @internal Whether the engine can write an id-RSASSA-PSS key back out as a SubjectPublicKeyInfo,
 * true for any other key. The engine reads a restriction pinning a hash it does not sign PSS under,
 * such as SHA3-256, as pinning SHA-1, and reads a trailerField other than 1 as absent, so the record
 * `pssRestriction` returns for such a key states a restriction the key does not carry. The engine
 * cannot encode either key, and it makes no signature under either. A private key is checked through
 * the public key it derives, so no copy of the private material is made. */
function _pssEncodable(keyObject) {
  if (keyType(keyObject) !== "rsa-pss") return true;
  try {
    var pub = _keyKindGet(keyObject) === "private" ? _createPublicKey(keyObject) : keyObject;
    _publicExport(pub, { format: "der", type: "spki" });
    return true;
  } catch (_e) { return false; } // allow:swallow-unverified a key the engine cannot encode is one it cannot sign under, so the verdict is the refusal pssUsable returns
}

/** The one RSASSA-PSS signature two RSA-family keys both admit, as a null-prototype record carrying
 * `digest` and, when either key pins one, `saltLength`; or null when there is no such signature the
 * engine can make. The digest is `pssDigest`'s answer over the two keys' `pssRestriction` records, and
 * the salt length is the larger of the two floors, which RFC 4055 sec. 3.3 lets one signature satisfy.
 * RFC 8017 sec. 9.1.1 step 3 refuses an encoding where emLen < hLen + sLen + 2, with
 * emLen = ceil((modBits - 1) / 8), so the answer is also null when that salt length does not fit
 * either key's modulus: a 2048-bit key holds at most 222 salt octets under SHA-256. The answer is
 * null as well when the engine cannot encode either id-RSASSA-PSS key back out, which is how a
 * restriction it read as something else shows (a SHA-3 hash read as SHA-1, a trailerField other than
 * 1 read as absent): no signature can be made under that key. Two keys neither of which is an
 * id-RSASSA-PSS key pin nothing, and the record names "sha256" with no salt length.
 *
 * @enforced-by behavioral -- shares the note on `isRsaFamily` above.
 */
function pssUsable(keyA, keyB) {
  var a = pssRestriction(keyA), b = pssRestriction(keyB);
  if (!_pssEncodable(keyA) || !_pssEncodable(keyB)) return null;
  var digestName = pssDigest(a, b);
  if (digestName === null) return null;
  var salt = a.saltLength;
  if (salt == null || (b.saltLength != null && b.saltLength > salt)) salt = b.saltLength;
  var out = intrinsic.create(null);
  out.digest = digestName;
  if (salt != null) out.saltLength = salt;
  if (keyType(keyA) !== "rsa-pss" && keyType(keyB) !== "rsa-pss") return out;
  var need = digest(digestName, _EMPTY).length + (salt == null ? 0 : salt) + 2;
  var keys = [keyA, keyB];
  for (var i = 0; i < keys.length; i++) {
    var details = _keyDetailsGet(keys[i]);
    var bits = details != null && intrinsic.hasOwn(details, "modulusLength") ? details.modulusLength : null;
    if (typeof bits !== "number" || _pssEmLen(bits) < need) return null;
  }
  return out;
}

/** Whether a key is "public", "private" or "secret", read through the accessor captured at load. A
 * signer that accepts a public key where it needed a private one, or the reverse, is deciding on this.
 *
 * @enforced-by behavioral -- `.type` is the most common field name in the toolkit, carried by every
 * parsed ASN.1 node and every algorithm descriptor, so a shape matching it would fire on hundreds of
 * sites that are not key objects at all. The guard is the RED conformance vector over the import.
 */
function keyKind(keyObject) { return _keyKindGet(keyObject); }

/** A secret key's length in bytes, read through the accessor captured at load.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape (?<!guard\.crypto)\.symmetricKeySize\b
 */
function secretKeySize(keyObject) {
  var proto = keyObject === null || keyObject === undefined ? null : intrinsic.getPrototypeOf(keyObject);
  if (proto !== _secretProto) {
    throw new TypeError("guard.crypto.secretKeySize: expects a node:crypto secret KeyObject");
  }
  return _secretSizeGet(keyObject);
}

/** Whether `v` is one of node's three KeyObject kinds, asked of its PROTOTYPE. `v instanceof
 * crypto.KeyObject` reads the constructor off the module object and then consults a
 * `Symbol.hasInstance` either side can replace, so the answer is taken from the prototypes this
 * module captured at load instead.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape instanceof\s+(?:nodeCrypto|crypto)\.KeyObject
 */
function isKeyObject(v) {
  var proto = v === null || v === undefined ? null : intrinsic.getPrototypeOf(v);
  if (proto !== _publicProto && proto !== _privateProto && proto !== _secretProto) return false;
  /** @internal The prototype alone is not the key: an object created from KeyObject.prototype carries
   *  no native key, and node, which checks the native brand, reads such an object as an options spec. */
  return intrinsic.types.isKeyObject(v) === true;
}

/** A KeyObject exported through the operation captured at load. `keyObject.export(spec)` reaches the
 * method off the live prototype, so a replacement decides the bytes a caller is handed: one exporting
 * a fixed value made two distinct authorized TUF keys carry the same material identifier, which took a
 * two-key threshold down to one signature. The method is chosen by the key's PROTOTYPE rather than by
 * its `type`, which is itself a replaceable accessor, and an object whose prototype is none of the
 * three is refused rather than guessed at.
 *
 * @enforced-by behavioral -- shares the migration note on the imports above.
 */
function exportKey(keyObject, spec) {
  var proto = keyObject === null || keyObject === undefined ? null : intrinsic.getPrototypeOf(keyObject);
  if (proto === _publicProto) return _publicExport(keyObject, spec);
  if (proto === _privateProto) return _privateExport(keyObject, spec);
  if (proto === _secretProto) return _secretExport(keyObject, spec);
  throw new TypeError("guard.crypto.exportKey: expects a node:crypto KeyObject");
}

// @enforced-by guard-shape-reinlined
// @guard-shape \.timingSafeEqual\s*\(
function constantTimeEqual(a, b) {
  return a.length === b.length && _timingSafeEqual(a, b);
}

// @enforced-by behavioral -- shares the octet-alignment rule below; a bare
function isOctetAligned(bitString) {
  return !!bitString && bitString.unusedBits === 0;
}

// @enforced-by behavioral -- .unusedBits !== 0 is a per-field RFC rule, and the
function assertOctetAligned(bitString, E, code, label) {
  if (!isOctetAligned(bitString)) {
    throw E(code, (label || "signature") + " BIT STRING must be octet-aligned (0 unused bits)");
  }
  return bitString;
}

module.exports = _freeze({ constantTimeEqual: constantTimeEqual, digest: digest,
  digestParts: digestParts, xof: xof, hash: hash, hmac: hmac, kmac: kmac, kmacLimits: kmacLimits,
  verify: verify, sign: sign,
  publicKey: publicKey, privateKey: privateKey, secretKey: secretKey, exportKey: exportKey,
  diffieHellman: diffieHellman, generateKeyPair: generateKeyPair,
  encapsulate: encapsulate, decapsulate: decapsulate, cipher: cipher, decipher: decipher,
  randomBytes: randomBytes, randomFill: randomFill, randomUUID: randomUUID,
  pbkdf2: pbkdf2, pbkdf2Async: pbkdf2Async, hkdf: hkdf,
  publicEncrypt: publicEncrypt, privateDecrypt: privateDecrypt,
  ecdh: ecdh, ecPointFromScalar: ecPointFromScalar,
  ecCurve: ecCurve, ecScalar: ecScalar, ecScalarInRange: ecScalarInRange, ecPointForm: ecPointForm,
  ecHybridToUncompressed: ecHybridToUncompressed, ecConvertPoint: ecConvertPoint, nodeExportKey: nodeExportKey, isKeyObject: isKeyObject,
  keyType: keyType, keyDetails: keyDetails, keyKind: keyKind, secretKeySize: secretKeySize,
  isRsaFamily: isRsaFamily, pssRestriction: pssRestriction, pssConflict: pssConflict, pssDigest: pssDigest, pssUsable: pssUsable,
  keyTypeOf: keyTypeOf, keyKindOf: keyKindOf, keyDetailsOf: keyDetailsOf, cryptoKeyKindOf: cryptoKeyKindOf,
  transformUpdate: transformUpdate, transformFinal: transformFinal,
  transformSetAAD: transformSetAAD, transformNoPadding: transformNoPadding,
  cipherAuthTag: cipherAuthTag, decipherSetAuthTag: decipherSetAuthTag,
  padding: padding, saltLength: saltLength,
  isOctetAligned: isOctetAligned, assertOctetAligned: assertOctetAligned });
