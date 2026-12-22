// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.webcrypto
 * @nav        Core
 * @title      WebCrypto
 * @fullname   WebCrypto: a SubtleCrypto surface over node:crypto
 * @order      50
 * @featured   true
 * @slug       webcrypto
 *
 * @intro
 *   A zero-dependency W3C Web Cryptography API (`Crypto` / `SubtleCrypto`
 *   / `CryptoKey`) built directly on Node's native `node:crypto`. It is
 *   the toolkit's injectable crypto engine, presented in the standard
 *   WebCrypto shape, so operators, and every higher structure (X.509,
 *   CMS, OCSP), reach for one familiar surface.
 *
 *   Unlike the browser's built-in `crypto.subtle`, this engine is
 *   **PQC-first without being PQC-only**: the FIPS 204 ML-DSA and FIPS
 *   205 SLH-DSA signature suites sit alongside the full classical set PKI
 *   still runs on: RSASSA-PKCS1-v1_5, RSA-PSS, RSA-OAEP, ECDSA, ECDH,
 *   Ed25519 / Ed448, AES-GCM / CBC / KW, HMAC, KMAC128 / KMAC256, HKDF, PBKDF2, the SHA family
 *   (including legacy SHA-1 for old certificates and signatures), and the
 *   SHAKE128 / SHAKE256 extendable-output functions as message digests.
 *   FIPS 203 ML-KEM key generation, encoding, certificate/PKCS#8 import,
 *   and encapsulation/decapsulation (encapsulateBits / decapsulateBits and
 *   encapsulateKey / decapsulateKey over Node's crypto.encapsulate/decapsulate)
 *   are all available.
 *   Because it is OpenSSL-backed, every key and signature it emits is
 *   interoperable with OpenSSL, NSS, and other PKI implementations.
 *
 * @card
 *   A zero-dep, PQC-first W3C WebCrypto (`SubtleCrypto`) engine over
 *   `node:crypto`: ML-DSA and SLH-DSA signatures alongside the full
 *   classical algorithm set.
 */

var nodeCrypto = require("node:crypto");
var frameworkError = require("./framework-error");
var guard = require("./guard-all");
var constants = require("./constants");
var asn1 = require("./asn1-der");
var oid = require("./oid");
var intrinsic = require("./guard-intrinsic");
var _isArray = intrinsic.isArray;
var _hasOwn = intrinsic.hasOwn;
var _stringify = intrinsic.stringify;
var _bufferFrom = intrinsic.bufferFrom;
var _bufToString = intrinsic.uncurry(Buffer.prototype.toString);
/** @internal The hash prototype is read from an instance rather than from node:crypto's `Hash`
 *  export, which is deprecated (DEP0179). */
var _hashProto = intrinsic.getPrototypeOf(guard.crypto.hash("sha256"));
var _hashUpdate = intrinsic.uncurry(_hashProto.update);
var _hashDigest = intrinsic.uncurry(_hashProto.digest);
var _cipherUpdate = intrinsic.uncurry(nodeCrypto.Cipheriv.prototype.update);
var _cipherFinal = intrinsic.uncurry(nodeCrypto.Cipheriv.prototype.final);
var _cipherGetAuthTag = intrinsic.uncurry(nodeCrypto.Cipheriv.prototype.getAuthTag);
var _cipherSetAAD = intrinsic.uncurry(nodeCrypto.Cipheriv.prototype.setAAD);
var _decipherUpdate = intrinsic.uncurry(nodeCrypto.Decipheriv.prototype.update);
var _decipherFinal = intrinsic.uncurry(nodeCrypto.Decipheriv.prototype.final);
var _STREAM_CHUNK = constants.BYTES.kib(64);
var _bufferConcat = intrinsic.bufferConcat;
var _bufferAlloc = intrinsic.bufferAlloc;
var _keys = intrinsic.keys;
var _map = intrinsic.map;
var _forEach = intrinsic.forEach;
var _indexOf = intrinsic.indexOf;
var _isInteger = intrinsic.isInteger;
var _join = intrinsic.join;
var _filter = intrinsic.filter;
var _arraySlice = intrinsic.arraySlice;
var _defineProperty = intrinsic.defineProperty;
var _max = intrinsic.max;
var _ceil = intrinsic.ceil;
var _parseInt = intrinsic.parseInt;
var _isFinite = intrinsic.isFinite;
var _String = intrinsic.String;
var _Number = intrinsic.Number;
var _BigInt = intrinsic.BigInt;
var _Uint8Array = intrinsic.Uint8Array;
var _assign = intrinsic.assign;
var _create = intrinsic.create;
var _isView = intrinsic.isView;
var _asyncIterator = intrinsic.asyncIterator;
var _apply = intrinsic.apply;
var _NO_ARGS = intrinsic.freeze([]);
var _toUpperCase = intrinsic.toUpperCase;
var _toLowerCase = intrinsic.toLowerCase;
var _stringIndexOf = intrinsic.stringIndexOf;
var _subarray = intrinsic.subarray;
var _arrayBufferSlice = intrinsic.arrayBufferSlice;
var _numberToString = intrinsic.numberToString;
var _bigIntToString = intrinsic.bigIntToString;
/** @internal `append`, not a captured `push`: a store at an index walks the prototype chain for a
 *  setter, so an accessor there takes the element being appended. `append` defines it. */
var _push = intrinsic.append;
var _resolve = intrinsic.uncurry(intrinsic.promiseResolve);
/** @internal The promise constructor, captured at load. `promiseResolve` builds its promise from the
 * RECEIVER, so reading the global binding at the call handed that construction over: measured, a
 * replacement whose constructor filled the message buffer made `signOverTbs` sign rewritten bytes
 * through the key-adoption path below, and the signature then verified against the rewritten message
 * and failed against the caller's. */
var _Promise = intrinsic.Promise;
var _types = intrinsic.types;

var WebCryptoError = frameworkError.defineClass("WebCryptoError", { withCause: true });

var MAX_RANDOM_BYTES = 65536;


function _toBuf(data, who) {
  return guard.bytes.source(data, WebCryptoError, "webcrypto/data", who || "input");
}

/** @internal An optional BufferSource member of an algorithm. Only `undefined` is an absent member
 *  (WebIDL); a null, 0, "" or false is a value of the wrong type and is refused as one. */
function _optionalBytes(value, absent, who) {
  return value === undefined ? absent : _toBuf(value, who);
}

/** @internal An optional whole-number member of an algorithm, `absent` when it is `undefined`. A
 *  negative number is refused: node reads some of them as settings of its own, as a saltLength of -2
 *  accepts a salt of any length. */
function _optionalCount(value, absent, who) {
  if (value === undefined) return absent;
  if (typeof value !== "number" || !_isInteger(value) || value < 0) {
    throw new WebCryptoError("webcrypto/syntax", who + " must be a non-negative whole number");
  }
  return value;
}

function _toArrayBuffer(buf) {
  return guard.bytes.toArrayBuffer(buf);
}

function _wcErr(code, msg) { return new WebCryptoError(code, msg); }
function _wcErrC(code, msg, cause) { return new WebCryptoError(code, msg, cause); }
function _b64urlToBuf(s, who, maxBytes) { return guard.encoding.base64url(s, maxBytes === undefined ? null : maxBytes, _wcErr, "webcrypto/data", who || "base64url value"); }

/** @internal A copy of the caller's algorithm with each name read once: the algorithm's own `name`,
 *  upper-cased, and an object `hash` member replaced by `{ name }` holding the value its `name` gave
 *  on that read (W3C WebCrypto sec. 18.4, normalizing an algorithm member of an algorithm). */
/** @internal The members of the dictionary W3C WebCrypto sec. 18.4 selects for an operation and an
 *  algorithm, other than `name`, which this engine reads: an algorithm normalized for one operation
 *  reads only those, so a member the operation does not use is never read. `derivedKey` is a
 *  `deriveKey` target, normalized for both "importKey" and "get key length". Each list is in the order
 *  WebIDL converts the dictionary: an inherited dictionary's members first, then its own in
 *  lexicographic order (RsaHashedKeyGenParams reads RsaKeyGenParams' modulusLength and publicExponent
 *  before its own hash), so the caller's getters run in the order the specification gives. */
var _RSA_GEN = intrinsic.freeze(["modulusLength", "publicExponent", "hash"]);
var _SLH_SIGN_MEMBERS = intrinsic.freeze(["context"]);
function _table(rows) { return intrinsic.freeze(intrinsic.assign(intrinsic.create(null), rows)); }
var _ALG_MEMBERS_BY_OP = _table({
  digest: _table({}),
  generateKey: _table({
    "RSASSA-PKCS1-V1_5": _RSA_GEN, "RSA-PSS": _RSA_GEN, "RSA-OAEP": _RSA_GEN, "ECDSA": ["namedCurve"], "ECDH": ["namedCurve"],
    "AES-GCM": ["length"], "AES-CBC": ["length"], "AES-CTR": ["length"], "AES-KW": ["length"], "HMAC": ["hash", "length"],
    "KMAC128": ["length"], "KMAC256": ["length"],
  }),
  sign: _table({
    "RSA-PSS": ["saltLength"], "ECDSA": ["hash"], "ML-DSA-44": ["context"], "ML-DSA-65": ["context"], "ML-DSA-87": ["context"],
    "ED448": ["context"],
    "KMAC128": ["customization", "outputLength"], "KMAC256": ["customization", "outputLength"],
  }),
  encrypt: _table({
    "RSA-OAEP": ["label"], "AES-GCM": ["additionalData", "iv", "tagLength"], "AES-CBC": ["iv"], "AES-CTR": ["counter", "length"],
  }),
  derive: _table({
    "ECDH": ["public"], "X25519": ["public"], "X448": ["public"], "HKDF": ["hash", "info", "salt"],
    "PBKDF2": ["hash", "iterations", "salt"], "X963KDF": ["hash", "info"],
  }),
  importKey: _table({
    "RSASSA-PKCS1-V1_5": ["hash"], "RSA-PSS": ["hash"], "RSA-OAEP": ["hash"], "ECDSA": ["namedCurve"], "ECDH": ["namedCurve"],
    "HMAC": ["hash", "length"], "KMAC128": ["length"], "KMAC256": ["length"],
  }),
  derivedKey: _table({
    "AES-GCM": ["length"], "AES-CBC": ["length"], "AES-CTR": ["length"], "AES-KW": ["length"], "HMAC": ["hash", "length"],
    "KMAC128": ["length"], "KMAC256": ["length"],
  }),
  encapsulate: _table({}),
  /** @internal The raw key formats of `pki.key.import`, and a lookup by name alone. Neither uses a
   *  hash, so neither reads one or requires it. */
  rawKey: _table({ "ECDSA": ["namedCurve"], "ECDH": ["namedCurve"] }),
  nameOnly: _table({}),
});
/** @internal The members W3C WebCrypto declares `required` in the dictionary an operation selects, by
 *  operation and algorithm; each is also listed in `_ALG_MEMBERS_BY_OP`, which fixes the order they are
 *  read and refused in. A member not listed here is optional. Four required members keep this engine's
 *  defaults instead, as the `pki.webcrypto.subtle` block states: an RSA key generated with no
 *  `modulusLength` is 2048 bits and one with no `publicExponent` uses 65537, an RSA-PSS signature with
 *  no `saltLength` uses a salt the length of the digest, and an EC key imported with no `namedCurve`
 *  takes the curve its own encoding names. */
var _RSA_GEN_REQUIRED = intrinsic.freeze(["hash"]);
var _HASH_REQUIRED = intrinsic.freeze(["hash"]);
var _CURVE_REQUIRED = intrinsic.freeze(["namedCurve"]);
var _LENGTH_REQUIRED = intrinsic.freeze(["length"]);
var _PUBLIC_REQUIRED = intrinsic.freeze(["public"]);
var _NONE_REQUIRED = intrinsic.freeze([]);
var _REQUIRED_BY_OP = _table({
  generateKey: _table({
    "RSASSA-PKCS1-V1_5": _RSA_GEN_REQUIRED, "RSA-PSS": _RSA_GEN_REQUIRED, "RSA-OAEP": _RSA_GEN_REQUIRED,
    "ECDSA": _CURVE_REQUIRED, "ECDH": _CURVE_REQUIRED, "AES-GCM": _LENGTH_REQUIRED, "AES-CBC": _LENGTH_REQUIRED,
    "AES-CTR": _LENGTH_REQUIRED, "AES-KW": _LENGTH_REQUIRED, "HMAC": _HASH_REQUIRED,
  }),
  sign: _table({ "ECDSA": _HASH_REQUIRED }),
  encrypt: _table({
    "AES-GCM": intrinsic.freeze(["iv"]), "AES-CBC": intrinsic.freeze(["iv"]), "AES-CTR": intrinsic.freeze(["counter", "length"]),
  }),
  derive: _table({
    "ECDH": _PUBLIC_REQUIRED, "X25519": _PUBLIC_REQUIRED, "X448": _PUBLIC_REQUIRED,
    "HKDF": intrinsic.freeze(["hash", "info", "salt"]), "PBKDF2": intrinsic.freeze(["hash", "iterations", "salt"]),
  }),
  importKey: _table({
    "RSASSA-PKCS1-V1_5": _HASH_REQUIRED, "RSA-PSS": _HASH_REQUIRED, "RSA-OAEP": _HASH_REQUIRED, "HMAC": _HASH_REQUIRED,
  }),
  derivedKey: _table({
    "AES-GCM": _LENGTH_REQUIRED, "AES-CBC": _LENGTH_REQUIRED, "AES-CTR": _LENGTH_REQUIRED, "AES-KW": _LENGTH_REQUIRED,
    "HMAC": _HASH_REQUIRED,
  }),
});
function _requiredMembers(op, upperName) {
  var byName = intrinsic.hasOwn(_REQUIRED_BY_OP, op) ? _REQUIRED_BY_OP[op] : null;
  return byName !== null && intrinsic.hasOwn(byName, upperName) ? byName[upperName] : _NONE_REQUIRED;
}

var _OP_OF_WHO = _table({
  digest: "digest", digestStream: "digest", generateKey: "generateKey", sign: "sign", verify: "sign",
  encrypt: "encrypt", decrypt: "encrypt", wrapKey: "encrypt", unwrapKey: "encrypt", deriveBits: "derive",
  deriveKey: "derive", importKey: "importKey", encapsulateBits: "encapsulate", decapsulateBits: "encapsulate",
  encapsulateKey: "encapsulate", decapsulateKey: "encapsulate",
});

/** @internal The members other than `name` of the dictionary `op` selects for the algorithm named
 *  `upperName`, from `_ALG_MEMBERS_BY_OP`; none for an operation or algorithm it does not list. */
function _algorithmMembers(op, upperName) {
  /** @internal Every SLH-DSA parameter set signs under a context (FIPS 205 sec. 10.2), as ML-DSA does. */
  if (op === "sign" && SLH_DSA_NODE[upperName]) return _SLH_SIGN_MEMBERS;
  var byName = intrinsic.hasOwn(_ALG_MEMBERS_BY_OP, op) ? _ALG_MEMBERS_BY_OP[op] : null;
  return byName !== null && intrinsic.hasOwn(byName, upperName) ? byName[upperName] : [];
}

/** @internal `op` names the operation's dictionary in `_ALG_MEMBERS_BY_OP`; omitted, it is the one
 *  `who` names. */
function _normalizeAlg(algorithm, who, op) {
  /** @internal A string names the algorithm and carries no member, so it becomes a record with no
   *  prototype: an ordinary `{ name }` literal would read each dictionary member from Object.prototype. */
  var alg = algorithm;
  if (typeof algorithm === "string") {
    alg = intrinsic.create(null);
    alg.name = algorithm;
  }
  /** @internal W3C WebCrypto sec. 18.4 converts the object to the dictionary the operation selects, and
   *  WebIDL reads each member that dictionary declares once, own or inherited, and no other. The name
   *  is read once, then each member of the operation's dictionary once, into a record of its own: the
   *  name checked is the name used, an inherited `outputLength` or `customization` is used rather than
   *  lost, and a member the operation does not use, own or inherited, is not read. */
  if (alg === null || typeof alg !== "object") {
    throw new WebCryptoError("webcrypto/syntax", (who || "operation") + ": algorithm must be a string or an object with a name");
  }
  /** @internal Each member is read below Object.prototype (`memberBelowObjectPrototype`): a member the
   *  caller's own prototype chain supplies is the caller's, and a value found only on Object.prototype
   *  is not, so it cannot fill an omitted iv, saltLength or modulusLength. */
  var label = (who || "operation") + ": algorithm";
  var name = guard.identifier.memberBelowObjectPrototype(alg, "name", _wcErr, "webcrypto/syntax", label);
  if (typeof name !== "string") {
    throw new WebCryptoError("webcrypto/syntax", (who || "operation") + ": algorithm must be a string or an object with a name");
  }
  var out = intrinsic.create(null);
  var opKey = op || (intrinsic.hasOwn(_OP_OF_WHO, who) ? _OP_OF_WHO[who] : "");
  var upper = _toUpperCase(name);
  var members = _algorithmMembers(opKey, upper);
  var required = _requiredMembers(opKey, upper);
  for (var m = 0; m < members.length; m++) {
    var member = members[m];
    var value = guard.identifier.memberBelowObjectPrototype(alg, member, _wcErr, "webcrypto/syntax", label);
    if (value !== undefined) out[member] = value;
    /** @internal WebIDL throws a TypeError converting a dictionary whose required member is absent, at
     *  the member, in conversion order; the operation does not go on to default it or fail later. */
    else if (intrinsic.indexOf(required, member) !== -1) {
      throw new WebCryptoError("webcrypto/syntax", (who || "operation") + ": " + member + " is required for " + _stdName(upper));
    }
  }
  out.name = upper;
  /** @internal A `hash` member is snapshot only for an operation whose dictionary carries one; another
   *  operation does not read it, as WebIDL does not convert a member the dictionary lacks. */
  if (intrinsic.indexOf(members, "hash") !== -1) {
    var hash = out.hash;
    if (typeof hash === "function") {
      throw new WebCryptoError("webcrypto/syntax", (who || "operation") + ": hash must be a string or an object with a name");
    }
    if (hash !== null && typeof hash === "object") {
      var hashRecord = intrinsic.create(null);
      hashRecord.name = guard.identifier.memberBelowObjectPrototype(hash, "name", _wcErr, "webcrypto/syntax",
        (who || "operation") + ": hash");
      out.hash = hashRecord;
    }
  }
  return out;
}

var _STD_ALG_NAME = intrinsic.assign(intrinsic.create(null), { "RSASSA-PKCS1-V1_5": "RSASSA-PKCS1-v1_5", "ED25519": "Ed25519", "ED448": "Ed448" });
function _stdName(name) { return _STD_ALG_NAME[name] || name; }

var HASH_NODE = intrinsic.assign(intrinsic.create(null), {
  "SHA-1":   "sha1",
  "SHA-224": "sha224",
  "SHA-256": "sha256",
  "SHA-384": "sha384",
  "SHA-512": "sha512",
  "SHA3-256": "sha3-256",
  "SHA3-384": "sha3-384",
  "SHA3-512": "sha3-512",
});

var XOF_NODE = intrinsic.assign(intrinsic.create(null), {
  "SHAKE128": { node: "shake128", length: 32 },
  "SHAKE256": { node: "shake256", length: 64 },
});

function _hashNode(h, who) {
  var name = (typeof h === "string") ? h : (h && h.name);
  var node = HASH_NODE[_toUpperCase(_String(name))];
  if (!node) throw new WebCryptoError("webcrypto/not-supported", (who || "operation") + ": unsupported hash " + _stringify(name));
  return node;
}

var HMAC_BLOCK_BITS = intrinsic.assign(intrinsic.create(null), {
  "SHA-1": 512, "SHA-256": 512, "SHA-384": 1024, "SHA-512": 1024,
  "SHA3-256": 1088, "SHA3-384": 832, "SHA3-512": 576,
});

/** @internal The bit length of an HMAC key to generate or derive: the hash's block size when no
 *  `length` is named, otherwise that length, which may end inside an octet. A zero length is `zeroCode`
 *  (W3C HMAC generate key and get key length). */
function _hmacLengthBits(alg, who, zeroCode) {
  var name = (typeof alg.hash === "string") ? alg.hash : (alg.hash && alg.hash.name);
  var blockBits = HMAC_BLOCK_BITS[_toUpperCase(_String(name))];
  if (!blockBits) throw new WebCryptoError("webcrypto/not-supported", who + ": unsupported hash " + _stringify(name));
  var len = alg.length;
  if (len === undefined) return blockBits;
  if (typeof len !== "number" || !_isInteger(len) || len < 0) {
    throw new WebCryptoError("webcrypto/syntax", who + ": HMAC length must be a whole number of bits");
  }
  if (len === 0) throw new WebCryptoError(zeroCode, who + ": HMAC length must not be zero");
  if (len > HMAC_MAX_LENGTH_BITS) {
    throw new WebCryptoError("webcrypto/operation", who + ": HMAC length " + len + " is above " + HMAC_MAX_LENGTH_BITS +
      " bits, the most a generated or derived HMAC key may hold");
  }
  return len;
}

/** @internal The most bits a generated or derived HMAC key may hold, the ceiling of node:crypto's
 *  HMAC key generation (2^31 - 1). It is checked before any octet is drawn or derived. */
var HMAC_MAX_LENGTH_BITS = 2147483647;

/** @internal The mask that keeps the first `n` bits of an octet, indexed by `n` from 1 to 7. */
var LEADING_BITS_MASK = intrinsic.freeze([0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe]);

/** @internal The secret KeyObject for `bytes` under the algorithm record `symAlg`. An HMAC key whose
 *  length ends inside its last octet is the first `length` bits of `bytes` (W3C HMAC import key and
 *  generate key steps): the low bits of that octet are cleared in a copy this module owns, and the copy
 *  is zeroed once the KeyObject holds the key. The caller's bytes are not written. */
function _secretKeyOf(bytes, symAlg) {
  var spare = symAlg.name === "HMAC" ? symAlg.length % 8 : 0;
  if (spare === 0) return guard.crypto.secretKey(bytes);
  var owned = guard.bytes.snapshotSource(bytes, WebCryptoError, "webcrypto/data", "the HMAC key");
  owned[owned.length - 1] = owned[owned.length - 1] & LEADING_BITS_MASK[spare];
  try { return guard.crypto.secretKey(owned); }
  finally { guard.secret.zeroize(owned, WebCryptoError, "webcrypto/operation", "the HMAC key copy"); }
}

/** @internal A secret KeyObject over `octets` random octets. The engine keeps a copy of its own, and
 *  the drawn buffer is zeroed on every way out. */
function _secretKeyOfDraw(octets, label) {
  var drawn = guard.crypto.randomBytes(octets);
  try { return guard.crypto.secretKey(drawn); }
  finally { guard.secret.zeroize(drawn, WebCryptoError, "webcrypto/operation", label); }
}

var CURVE_NODE = intrinsic.assign(intrinsic.create(null), { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" });
var CURVE_FIELD_BYTES = intrinsic.assign(intrinsic.create(null), { "P-256": 32, "P-384": 48, "P-521": 66 });

var ML_DSA_NODE = intrinsic.assign(intrinsic.create(null), { "ML-DSA-44": "ml-dsa-44", "ML-DSA-65": "ml-dsa-65", "ML-DSA-87": "ml-dsa-87" });
var ML_KEM_NODE = intrinsic.assign(intrinsic.create(null), { "ML-KEM-512": "ml-kem-512", "ML-KEM-768": "ml-kem-768", "ML-KEM-1024": "ml-kem-1024" });

var SLH_DSA_NODE = intrinsic.create(null);
_forEach(["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
  "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"
], function (s) { SLH_DSA_NODE["SLH-DSA-" + _toUpperCase(s)] = "slh-dsa-" + s; });

/** @internal The two KMAC algorithms (NIST SP 800-185 sec. 4), with the key length `generateKey` and
 *  `deriveKey` use when none is named and the JWK `alg` value of the WICG "Modern Algorithms in the Web
 *  Cryptography API" draft. Every KMAC computation runs through `guard.crypto.kmac`. */
var KMAC_ALGS = intrinsic.assign(intrinsic.create(null), {
  "KMAC128": intrinsic.freeze({ defaultKeyBits: 128, jwkAlg: "K128" }),
  "KMAC256": intrinsic.freeze({ defaultKeyBits: 256, jwkAlg: "K256" }),
});

var SIGN_VERIFY_NAMES = intrinsic.create(null);
["RSASSA-PKCS1-V1_5", "RSA-PSS", "ECDSA", "ED25519", "ED448", "HMAC"]
  .concat(_keys(ML_DSA_NODE), _keys(SLH_DSA_NODE), _keys(KMAC_ALGS))
  .forEach(function (n) { SIGN_VERIFY_NAMES[n] = true; });
var ENCRYPT_DECRYPT_NAMES = intrinsic.assign(intrinsic.create(null), { "RSA-OAEP": true, "AES-GCM": true, "AES-CBC": true, "AES-CTR": true });
var DERIVE_NAMES = intrinsic.assign(intrinsic.create(null), { "ECDH": true, "X25519": true, "X448": true, "HKDF": true, "PBKDF2": true, "X963KDF": true });
var SECRET_KEY_NAMES = intrinsic.assign(intrinsic.create(null), { "AES-GCM": true, "AES-CBC": true, "AES-CTR": true, "AES-KW": true, "HMAC": true, "HKDF": true, "PBKDF2": true, "X963KDF": true, "KMAC128": true, "KMAC256": true });
var KDF_KEY_NAMES = intrinsic.assign(intrinsic.create(null), { "HKDF": true, "PBKDF2": true, "X963KDF": true });

/** @internal The `KmacParams` of a sign or verify: `outputLength` in bits, required, a multiple of 8
 *  and at least 32 (NIST SP 800-185 sec. 8.4.2), and an optional `customization` BufferSource. The
 *  floor is what keeps a zero-length tag, which every key produces, from verifying. */
function _kmacParams(alg, who) {
  var bits = alg.outputLength;
  if (typeof bits !== "number" || !_isInteger(bits)) {
    throw new WebCryptoError("webcrypto/syntax", who + ": KMAC needs outputLength, a whole number of bits");
  }
  var lim = guard.crypto.kmacLimits;
  if (bits % 8 !== 0 || bits < lim.outputMinOctets * 8 || bits > lim.outputMaxOctets * 8) {
    throw new WebCryptoError("webcrypto/operation", who + ": a KMAC outputLength must be a multiple of 8 bits from " +
      (lim.outputMinOctets * 8) + " to " + (lim.outputMaxOctets * 8) + " (NIST SP 800-185 sec. 8.4.2 sets 32 bits as the least)");
  }
  var custom = _optionalBytes(alg.customization, null, who + " KMAC customization");
  return { outLen: bits / 8, customization: custom };
}

function _kmac(alg, key, buf, who) {
  var p = _kmacParams(alg, who);
  return guard.crypto.kmac(alg.name, key._handle, buf, p.outLen, p.customization, _wcErrC, "webcrypto/operation", who + " " + alg.name);
}

/** @internal The bit length of a KMAC key to generate or derive: the algorithm's default when `length`
 *  is absent, otherwise a multiple of 8 within the octet range of an imported KMAC key. Another length
 *  is `webcrypto/operation`, checked before any octet is drawn or derived. */
function _kmacKeyBits(alg, who) {
  var bits = alg.length === undefined ? KMAC_ALGS[alg.name].defaultKeyBits : alg.length;
  var lim = guard.crypto.kmacLimits;
  if (typeof bits !== "number" || !_isInteger(bits) || bits % 8 !== 0 ||
      bits < lim.keyMinOctets * 8 || bits > lim.keyMaxOctets * 8) {
    throw new WebCryptoError("webcrypto/operation", who + ": length must be a multiple of 8 bits from " +
      (lim.keyMinOctets * 8) + " to " + (lim.keyMaxOctets * 8));
  }
  return bits;
}

/** @internal The bit length an imported KMAC key reports. The key holds 4 to 512 octets, the range
 *  OpenSSL computes a KMAC under, and a stated `length` must equal its bit count. */
function _kmacImportLength(alg, byteLen, who) {
  var lim = guard.crypto.kmacLimits;
  if (byteLen < lim.keyMinOctets || byteLen > lim.keyMaxOctets) {
    throw new WebCryptoError("webcrypto/data", who + ": a KMAC key must hold " + lim.keyMinOctets + " to " +
      lim.keyMaxOctets + " octets, got " + byteLen);
  }
  if (alg.length !== undefined && alg.length !== byteLen * 8) {
    throw new WebCryptoError("webcrypto/data", who + ": KMAC length " + _stringify(alg.length) + " does not match the " +
      byteLen + "-octet key");
  }
  return byteLen * 8;
}

/** @internal The most octets a secret key of `name` may hold, or undefined where the algorithm sets no
 *  ceiling (HMAC). An encoded key is held to it before it is decoded. */
function _secretImportMax(name) {
  if (name === "AES-GCM" || name === "AES-CBC" || name === "AES-CTR" || name === "AES-KW") return 32;
  if (KMAC_ALGS[name]) return guard.crypto.kmacLimits.keyMaxOctets;
  return undefined;
}

/** @internal A private or secret key is imported or generated with at least one usage (W3C Web
 *  Cryptography API, importKey step 10 and generateKey step 9). A public key may carry none. */
function _requireAUsage(usages, kind, E, code, who) {
  if (_isArray(usages) && usages.length === 0) {
    throw E(code, who + ": a " + kind + " key carries at least one usage, and the usage list for it is empty");
  }
}

/** @internal The usages each algorithm admits, by key type (W3C Web Cryptography API, the generate key
 *  and import key steps of each algorithm; WICG "Modern Algorithms in the Web Cryptography API" for
 *  ML-KEM, ML-DSA, SLH-DSA and KMAC). A secret-key algorithm has a `secret` row, and a key-pair
 *  algorithm a `private` and a `public` row. A key-agreement public key admits no usage. */
var KEY_USAGES = intrinsic.create(null);
function _usageRow(names, row) {
  var frozen = intrinsic.create(null);
  _forEach(_keys(row), function (kind) { frozen[kind] = intrinsic.freeze(row[kind]); });
  intrinsic.freeze(frozen);
  _forEach(names, function (n) { KEY_USAGES[n] = frozen; });
}
_usageRow(["HMAC", "KMAC128", "KMAC256"], { secret: ["sign", "verify"] });
_usageRow(["AES-GCM", "AES-CBC", "AES-CTR"], { secret: ["encrypt", "decrypt", "wrapKey", "unwrapKey"] });
_usageRow(["AES-KW"], { secret: ["wrapKey", "unwrapKey"] });
_usageRow(["HKDF", "PBKDF2", "X963KDF"], { secret: ["deriveKey", "deriveBits"] });
_usageRow(["RSASSA-PKCS1-V1_5", "RSA-PSS", "ECDSA", "ED25519", "ED448"]
  .concat(_keys(ML_DSA_NODE), _keys(SLH_DSA_NODE)), { "private": ["sign"], "public": ["verify"] });
_usageRow(["RSA-OAEP"], { "private": ["decrypt", "unwrapKey"], "public": ["encrypt", "wrapKey"] });
_usageRow(["ECDH", "X25519", "X448"], { "private": ["deriveKey", "deriveBits"], "public": [] });
_usageRow(_keys(ML_KEM_NODE), { "private": ["decapsulateKey", "decapsulateBits"], "public": ["encapsulateKey", "encapsulateBits"] });

/** @internal The usages the algorithm `name` admits for a key of `kind` ("secret", "private" or
 *  "public"), or for either half of a generated pair ("pair"). Undefined for a name with no row, which
 *  the algorithm checks of the operation refuse. */
function allowedUsages(name, kind) {
  var row = KEY_USAGES[name];
  if (row === undefined) return undefined;
  if (kind !== "pair") return row[kind];
  if (row.secret !== undefined) return row.secret;
  var both = intrinsic.copyList(row["private"]);
  _forEach(row["public"], function (u) { _push(both, u); });
  return both;
}

/** @internal Each usage in `usages` is one the algorithm admits for a key of `kind`; another is
 *  `code` (W3C Web Cryptography API, a SyntaxError at generateKey and importKey). */
function _checkUsages(usages, name, kind, E, code, who) {
  var allowed = allowedUsages(name, kind);
  if (allowed === undefined || !_isArray(usages)) return;
  for (var i = 0; i < usages.length; i++) {
    if (_indexOf(allowed, usages[i]) === -1) {
      throw E(code, who + ": " + (kind === "pair" ? "a key pair" : "a " + kind + " key") + " of " + _stdName(name) +
        " is not permitted for " + _stringify(usages[i]) + " (" + (allowed.length ? _join(allowed, ", ") : "no usage") + ")");
    }
  }
}

/** @internal The most members a caller's usage list may hold. */
var KEY_USAGES_MAX = 32;

/** @internal A caller's usage list copied into an array this module owns, refused on its length before
 *  any member is read. Above `KEY_USAGES_MAX` members the list is `code` from `E`. */
function _boundedUsages(usages, E, code, who) {
  var list = guard.list.copyUpTo(usages, KEY_USAGES_MAX, E, code, who + ": keyUsages");
  if (list === null) throw E(code, who + ": keyUsages holds more than " + KEY_USAGES_MAX + " members");
  return list;
}

/** @internal The usage names WebCrypto defines, in the order its usage intersection lists them (W3C Web
 *  Cryptography API sec. "recognized key usage values"; WICG "Modern Algorithms in the Web Cryptography
 *  API" for the four encapsulation usages). */
var RECOGNIZED_USAGES = intrinsic.freeze(["encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits",
  "wrapKey", "unwrapKey", "encapsulateKey", "encapsulateBits", "decapsulateKey", "decapsulateBits"]);

/** @internal A usage list holding each member once: the recognized usages in `RECOGNIZED_USAGES` order,
 *  then any other member in the order it first appears. `list` is an array this module owns. */
function _canonicalUsages(list) {
  var out = [];
  for (var r = 0; r < RECOGNIZED_USAGES.length; r++) {
    if (_indexOf(list, RECOGNIZED_USAGES[r]) !== -1) _push(out, RECOGNIZED_USAGES[r]);
  }
  for (var i = 0; i < list.length; i++) {
    if (_indexOf(RECOGNIZED_USAGES, list[i]) === -1 && _indexOf(out, list[i]) === -1) _push(out, list[i]);
  }
  return out;
}

/** @internal The usages of a key this engine did not make, read once from its `usages` and held to the
 *  recognized usage names, in `RECOGNIZED_USAGES` order. A value that is not an array, holds more than
 *  `KEY_USAGES_MAX` members, or names anything but a recognized usage is `code` from `E`; `who` names
 *  the operation in the message. */
function _foreignKeyOps(key, E, code, who) {
  var usages = key.usages;
  if (!_isArray(usages)) throw E(code, "the CryptoKey's usages is not an array of key-usage strings");
  var list = _boundedUsages(usages, E, code, who);
  for (var i = 0; i < list.length; i++) {
    if (typeof list[i] !== "string" || _indexOf(RECOGNIZED_USAGES, list[i]) === -1) {
      throw E(code, "the CryptoKey's usages names " + _stringify(list[i]) + ", which is not a WebCrypto key usage");
    }
  }
  return _canonicalUsages(list);
}

/** @internal The caller's usage list read once into an array this module owns, or `[]` when it is
 *  absent. A value that is not an array, or one holding more than `KEY_USAGES_MAX` members, is
 *  `webcrypto/syntax`. */
function _usageList(keyUsages, who) {
  if (keyUsages == null) return [];
  if (!_isArray(keyUsages)) throw new WebCryptoError("webcrypto/syntax", who + ": keyUsages must be an array of key-usage strings");
  return _boundedUsages(keyUsages, _wcErrC, "webcrypto/syntax", who);
}

/** @internal The JWA `alg` of an HMAC key by its hash (RFC 7518 sec. 3.2; W3C HMAC "HS1"), and the mode
 *  suffix of an AES key's `alg` (RFC 7518 sec. 4.4 / 5.3; W3C AES-CTR / AES-CBC). */
var HMAC_JWK_ALG = intrinsic.assign(intrinsic.create(null), { "SHA-1": "HS1", "SHA-256": "HS256", "SHA-384": "HS384", "SHA-512": "HS512" });
var AES_JWK_SUFFIX = intrinsic.assign(intrinsic.create(null), { "AES-GCM": "GCM", "AES-CBC": "CBC", "AES-CTR": "CTR", "AES-KW": "KW" });

/** @internal The `alg` an oct JWK of `name` carries, or undefined where the algorithm defines none (an
 *  HMAC hash outside the W3C set). `hash` is the algorithm's hash member and `octets` the key length. */
function _octJwkAlg(name, hash, octets) {
  if (name === "HMAC") {
    var hashName = (typeof hash === "string") ? hash : (hash !== null && typeof hash === "object" ? hash.name : undefined);
    return typeof hashName === "string" ? HMAC_JWK_ALG[_toUpperCase(hashName)] : undefined;
  }
  if (AES_JWK_SUFFIX[name]) return "A" + _String(octets * 8) + AES_JWK_SUFFIX[name];
  if (KMAC_ALGS[name]) return KMAC_ALGS[name].jwkAlg;
  return undefined;
}

/** @internal The JWA hash suffix of the RSA `alg` values (RFC 7518 sec. 3.3, 3.5, 4.3; W3C RSA-OAEP,
 *  RSA-PSS and RSASSA-PKCS1-v1_5 "export key" steps). */
var RSA_JWK_HASH = intrinsic.assign(intrinsic.create(null), { "SHA-1": "1", "SHA-256": "256", "SHA-384": "384", "SHA-512": "512" });
var RSA_JWK_PREFIX = intrinsic.assign(intrinsic.create(null), { "RSA-PSS": "PS", "RSASSA-PKCS1-v1_5": "RS" });
/** @internal The `alg` an ECDSA JWK may carry for its curve (W3C ECDSA "import key" steps). */
var ECDSA_JWK_ALG = intrinsic.assign(intrinsic.create(null), { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512" });
/** @internal The algorithms whose JWK `alg` is the algorithm's own name (W3C Ed25519 and Ed448; WICG
 *  ML-DSA and ML-KEM), with the `kty` that JWK has. */
var NAMED_JWK_ALG = intrinsic.assign(intrinsic.create(null), {
  "Ed25519": "OKP", "Ed448": "OKP", "ML-DSA-44": "AKP", "ML-DSA-65": "AKP", "ML-DSA-87": "AKP",
  "ML-KEM-512": "AKP", "ML-KEM-768": "AKP", "ML-KEM-1024": "AKP",
});

/** @internal The `alg` the export of an asymmetric key of `name` writes, or undefined where the
 *  algorithm defines none (ECDSA, ECDH, X25519, X448). `hash` is the algorithm's hash member. */
function _asymJwkAlg(name, hash) {
  if (NAMED_JWK_ALG[name]) return name;
  if (name !== "RSA-OAEP" && !RSA_JWK_PREFIX[name]) return undefined;
  var hashName = (typeof hash === "string") ? hash : (hash !== null && typeof hash === "object" ? hash.name : undefined);
  var bits = typeof hashName === "string" ? RSA_JWK_HASH[_toUpperCase(hashName)] : undefined;
  if (bits === undefined) return undefined;
  if (name === "RSA-OAEP") return bits === "1" ? "RSA-OAEP" : "RSA-OAEP-" + bits;
  return RSA_JWK_PREFIX[name] + bits;
}

/** @internal Whether a JWK `alg` member is one an import of an asymmetric key accepts, held to
 *  `resolved`, the algorithm `_algFromImport` returned for that import: the value the export writes,
 *  `EdDSA` for Ed25519 and Ed448, and for ECDSA the value that names the key's curve. An algorithm
 *  that defines no `alg` accepts any. */
function _asymJwkAlgAccepted(jwkAlg, resolved) {
  var std = _stdName(resolved.name);
  if (std === "ECDSA") return jwkAlg === ECDSA_JWK_ALG[resolved.namedCurve];
  if ((std === "Ed25519" || std === "Ed448") && jwkAlg === "EdDSA") return true;
  var want = _asymJwkAlg(std, resolved.hash);
  return want === undefined ? (std !== "RSA-OAEP" && !RSA_JWK_PREFIX[std]) : jwkAlg === want;
}

/** @internal The JWK `use` of an algorithm: "enc" for encryption, key wrapping, key agreement and
 *  key encapsulation, "sig" for the rest (RFC 7517 sec. 4.2). */
function _jwkUse(name) {
  return (ENCRYPT_DECRYPT_NAMES[name] || name === "AES-KW" || DERIVE_NAMES[name] || ML_KEM_NODE[name]) ? "enc" : "sig";
}

/** @internal The most members a JWK `key_ops` may hold. */
var JWK_KEY_OPS_MAX = 32;

/** @internal The importKey jwk checks every algorithm shares (W3C Web Cryptography API, each
 *  algorithm's import key steps for "jwk"; WICG draft sec. 16.7.4 for KMAC): a `use` other than the
 *  algorithm's when at least one usage is requested, a `key_ops` that is not a list of distinct
 *  strings holding every requested usage, and an `ext` that is not a boolean or is false for an
 *  extractable import are each `webcrypto/data`. Each member is read once. */
function _checkJwkMembers(jwk, name, extractable, usages) {
  var use = jwk.use;
  if (use !== undefined && use !== _jwkUse(name) && !(_isArray(usages) && usages.length === 0)) {
    throw new WebCryptoError("webcrypto/data", "importKey jwk: use " + _stringify(use) + " is not " +
      _stringify(_jwkUse(name)) + ", the JWK use of " + name);
  }
  var ops = jwk.key_ops;
  if (ops !== undefined) {
    if (!_isArray(ops)) throw new WebCryptoError("webcrypto/data", "importKey jwk: key_ops must be an array of strings");
    var list = guard.list.copyUpTo(ops, JWK_KEY_OPS_MAX, _wcErrC, "webcrypto/data", "importKey jwk: key_ops");
    if (list === null) {
      throw new WebCryptoError("webcrypto/data", "importKey jwk: key_ops holds more than " + JWK_KEY_OPS_MAX + " members");
    }
    for (var i = 0; i < list.length; i++) {
      if (typeof list[i] !== "string") throw new WebCryptoError("webcrypto/data", "importKey jwk: key_ops must be an array of strings");
      if (_indexOf(list, list[i]) !== i) {
        throw new WebCryptoError("webcrypto/data", "importKey jwk: key_ops names " + _stringify(list[i]) + " twice (RFC 7517 sec. 4.3)");
      }
    }
    if (_isArray(usages)) {
      for (var u = 0; u < usages.length; u++) {
        if (_indexOf(list, usages[u]) === -1) {
          throw new WebCryptoError("webcrypto/data", "importKey jwk: key_ops does not include the requested usage " + _stringify(usages[u]));
        }
      }
    }
  }
  var ext = jwk.ext;
  if (ext !== undefined) {
    if (typeof ext !== "boolean") throw new WebCryptoError("webcrypto/data", "importKey jwk: ext must be a boolean");
    if (ext === false && !!extractable) {
      throw new WebCryptoError("webcrypto/data", "importKey jwk: the JWK has ext false and the import asks for an extractable key");
    }
  }
}

/** @internal The algorithm a secret-key import reports, for the HMAC, KMAC and other secret-key names. */
function _secretImportAlg(name, alg, raw, who) {
  if (name === "HMAC") return { name: name, hash: _hashObj(alg.hash, who + " HMAC"), length: _hmacImportLength(alg, raw.length, who + " HMAC") };
  if (KMAC_ALGS[name]) return { name: name, length: _kmacImportLength(alg, raw.length, who + " " + name) };
  /** @internal An HKDF or PBKDF2 key's algorithm is a plain KeyAlgorithm, its name alone (W3C WebCrypto
   *  HKDF and PBKDF2 import key): the length of a key-derivation secret is not part of it. */
  if (name === "HKDF" || name === "PBKDF2") return { name: name };
  return { name: name, length: raw.length * 8 };
}


/**
 * @primitive  pki.webcrypto.CryptoKey
 * @signature  new pki.webcrypto.CryptoKey(type, extractable, algorithm, usages, handle)
 * @since      0.1.0
 * @status     stable
 * @spec       W3C WebCrypto sec. cryptokey
 *
 * Opaque handle to key material, matching the W3C `CryptoKey` shape:
 * `{ type, extractable, algorithm, usages }`. The underlying
 * `node:crypto` KeyObject is non-enumerable and never serialized.
 * Extract material only through `subtle.exportKey`, and only when the key
 * was created `extractable`. Instances are produced by
 * `subtle.generateKey` / `subtle.importKey`; the constructor is rarely
 * called directly. `extractable`, `algorithm` and `usages` are read-only,
 * and `usages` is a frozen array holding each usage once, in the order node's
 * WebCrypto lists them (`encrypt`, `decrypt`, `sign`, `verify`, `deriveKey`,
 * `deriveBits`, `wrapKey`, `unwrapKey`, then the four encapsulation usages),
 * whatever order and repetition the caller's list had. `subtle` accepts only a key this constructor made: an
 * object created from `CryptoKey.prototype`, or with a key as its prototype,
 * is refused with `webcrypto/invalid-access`.
 *
 * @example
 *   var kp = await pki.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
 *   kp.publicKey.type;       // "public"
 *   kp.publicKey.algorithm;  // { name: "Ed25519" }
 */
function CryptoKey(type, extractable, algorithm, usages, handle) {
  this.type = type;
  _defineProperty(this, "extractable", { value: !!extractable, enumerable: true, writable: false, configurable: false });
  var frozenAlg = algorithm;
  if (frozenAlg && typeof frozenAlg === "object") {
    frozenAlg = _assign({}, algorithm);
    if (frozenAlg.hash && typeof frozenAlg.hash === "object") frozenAlg.hash = intrinsic.freeze(_assign({}, frozenAlg.hash));
    frozenAlg = intrinsic.freeze(frozenAlg);
  }
  _defineProperty(this, "algorithm", { value: frozenAlg, enumerable: true });
  if (usages != null && !_isArray(usages)) {
    throw new WebCryptoError("webcrypto/syntax", "usages must be an array of key-usage strings");
  }
  /** @internal `guard.list.copyUpTo`, not the captured `slice`. `Array.prototype.slice` builds its
   *  result through `ArraySpeciesCreate`, which reads the receiver's `constructor` and then its
   *  `Symbol.species`, so the copy of a caller's usage list ran a lookup the caller could answer.
   *  `copyUpTo` defines each index on a plain array, and refuses a list longer than `KEY_USAGES_MAX`
   *  before reading a member. The list is frozen and the property read-only, so a holder of the key
   *  cannot grant it a usage. Each usage is held once, in `RECOGNIZED_USAGES` order, which is the
   *  order node's WebCrypto holds them in. */
  _defineProperty(this, "usages", { value: intrinsic.freeze(usages ? _canonicalUsages(_boundedUsages(usages, _wcErrC, "webcrypto/syntax", "CryptoKey")) : []),
    enumerable: true, writable: false, configurable: false });
  _defineProperty(this, "_handle", { value: handle, enumerable: false, writable: false, configurable: false });
  intrinsic.weakSetAdd(_OWN_KEYS, this);
}

/** @internal The objects `CryptoKey` constructed. Each holds its KeyObject in a non-writable,
 *  non-configurable `_handle`, so every read of it answers the same KeyObject. */
var _OWN_KEYS = new WeakSet();

/** @internal Whether `key` is a key this module's constructor made. `instanceof` also answers true
 *  for an object created from `CryptoKey.prototype` or from a key, whose `_handle` can be a getter. */
function _isOwnKey(key) {
  return key !== null && typeof key === "object" && intrinsic.weakSetHas(_OWN_KEYS, key);
}

/** @internal The KeyObject a key from another copy of this engine holds, read once from an own,
 *  non-writable, non-configurable `_handle` data property, which is how that copy's constructor
 *  defines it. Any other `_handle` (absent, inherited, writable or a getter) answers `undefined`. */
function _stableHandle(key) {
  if (key === null || typeof key !== "object") return undefined;
  var d = intrinsic.getOwnPropertyDescriptor(key, "_handle");
  if (d === undefined || !_hasOwn(d, "value") || d.writable !== false || d.configurable !== false) return undefined;
  return d.value;
}

function _requireOwnKey(key, who) {
  if (_isOwnKey(key)) return;
  if (isCryptoKeyLike(key)) {
    throw new WebCryptoError("webcrypto/invalid-access", who + ": the key was created by a different WebCrypto implementation; re-import it through this one");
  }
  throw new WebCryptoError("webcrypto/invalid-access", who + ": a CryptoKey is required");
}

function _requireUsage(key, usage) {
  _requireOwnKey(key, usage);
  if (_indexOf(key.usages, usage) === -1) {
    throw new WebCryptoError("webcrypto/invalid-access", "key is not permitted for '" + usage + "' (usages: " + _join(key.usages, ",") + ")");
  }
}

function _requireAlgMatch(alg, key, who) {
  var keyName = key && key.algorithm && key.algorithm.name;
  if (_toUpperCase(_String(keyName)) !== alg.name) {
    throw new WebCryptoError("webcrypto/invalid-access", who + ": algorithm " + _stringify(alg.name) + " does not match the key's algorithm " + _stringify(keyName));
  }
}


function SubtleCrypto() {}

SubtleCrypto.prototype.digest = async function digest(algorithm, data) {
  var name = _normalizeAlg(algorithm, "digest").name;
  var xof = XOF_NODE[_toUpperCase(_String(name))];
  var h = xof
    ? guard.crypto.hash(xof.node, xof.length)
    : guard.crypto.hash(_hashNode(name, "digest"));
  _hashUpdate(h, _toBuf(data, "digest"));
  return _toArrayBuffer(_hashDigest(h));
};

SubtleCrypto.prototype.digestStream = async function digestStream(algorithms, source) {
  if (!_isArray(algorithms) || !algorithms.length) {
    throw new WebCryptoError("webcrypto/syntax", "digestStream: algorithms must be a non-empty array of digest algorithms");
  }
  var hashes = [];
  for (var _h = 0; _h < algorithms.length; _h++) {
    var name = _normalizeAlg(algorithms[_h], "digestStream").name;
    var xof = XOF_NODE[_toUpperCase(_String(name))];
    hashes[_h] = xof
      ? guard.crypto.hash(xof.node, xof.length)
      : guard.crypto.hash(_hashNode(name, "digestStream"));
  }
  var acquire = source == null ? undefined : source[_asyncIterator];
  if (typeof acquire !== "function") {
    throw new WebCryptoError("webcrypto/syntax", "digestStream: source must be an async iterable of byte chunks");
  }
  var iterator = _apply(acquire, source, _NO_ARGS);
  try {
    var nextMethod = iterator == null ? undefined : iterator.next;
    if (typeof nextMethod !== "function") {
      throw new WebCryptoError("webcrypto/syntax", "digestStream: source must be an async iterable of byte chunks");
    }
    for (;;) {
      var step = await _apply(nextMethod, iterator, _NO_ARGS);
      if (step && step.done) break;
      var buf = _toBuf(step == null ? undefined : step.value, "digestStream chunk");
      for (var i = 0; i < hashes.length; i++) _hashUpdate(hashes[i], buf);
    }
  } catch (e) {
    try {
      var ret = iterator == null ? undefined : iterator.return;
      if (typeof ret === "function") await _apply(ret, iterator, _NO_ARGS);
    } catch (_r) { }
    throw e;
  }
  return _map(hashes, function (h) { return _toArrayBuffer(_hashDigest(h)); });
};

SubtleCrypto.prototype.encryptStream = async function encryptStream(spec, source) {
  var cipher = spec.authTagLength
    ? guard.crypto.cipher(spec.algNode, spec.key, spec.iv, { authTagLength: spec.authTagLength })
    : guard.crypto.cipher(spec.algNode, spec.key, spec.iv);
  if (spec.aad && spec.aad.length) _cipherSetAAD(cipher, spec.aad);
  var acquire = source == null ? undefined : source[_asyncIterator];
  if (typeof acquire !== "function") {
    throw new WebCryptoError("webcrypto/syntax", "encryptStream: source must be an async iterable of byte chunks");
  }
  var iterator = _apply(acquire, source, _NO_ARGS);
  var out = [];
  try {
    var nextMethod = iterator == null ? undefined : iterator.next;
    if (typeof nextMethod !== "function") {
      throw new WebCryptoError("webcrypto/syntax", "encryptStream: source must be an async iterable of byte chunks");
    }
    for (;;) {
      var step = await _apply(nextMethod, iterator, _NO_ARGS);
      if (step && step.done) break;
      var buf = _toBuf(step == null ? undefined : step.value, "encryptStream chunk");
      var piece = _cipherUpdate(cipher, buf);
      if (piece && piece.length) guard.list.append(out, piece);
    }
  } catch (e) {
    try {
      var ret = iterator == null ? undefined : iterator.return;
      if (typeof ret === "function") await _apply(ret, iterator, _NO_ARGS);
    } catch (_r) { }
    throw e;
  }
  /** @internal Each block is appended as an OWN property. An index assignment writes through Set,
   * which walks the prototype for a numeric setter, so an accessor installed there takes the block
   * and the index reads back as its getter's value: the final block carries the padding and, for an
   * AEAD, is what the tag is computed over. */
  guard.list.append(out, _cipherFinal(cipher));
  return { ciphertext: _bufferConcat(out), tag: spec.authTagLength ? _cipherGetAuthTag(cipher) : null };
};

SubtleCrypto.prototype.decryptStream = function decryptStream(spec, ct) {
  var decipher = guard.crypto.decipher(spec.algNode, spec.key, spec.iv);
  return _decipherDrive(decipher, _bufferFrom(_toBuf(ct, "decryptStream ciphertext")), _STREAM_CHUNK);
};
async function* _decipherDrive(decipher, ct, chunkSize) {
  for (var off = 0; off < ct.length; off += chunkSize) {
    var end = off + chunkSize;
    var piece = _decipherUpdate(decipher, _subarray(ct, off, end < ct.length ? end : ct.length));
    if (piece && piece.length) yield piece;
  }
  var last = _decipherFinal(decipher);
  if (last && last.length) yield last;
}

SubtleCrypto.prototype.generateKey = async function generateKey(algorithm, extractable, keyUsages) {
  var alg = _normalizeAlg(algorithm, "generateKey");
  var usages = _usageList(keyUsages, "generateKey");
  var name = alg.name;
  if (KEY_USAGES[name] === undefined || KDF_KEY_NAMES[name]) {
    throw new WebCryptoError("webcrypto/not-supported", "generateKey: unsupported algorithm " + _stringify(name));
  }
  _checkUsages(usages, name, "pair", _wcErrC, "webcrypto/syntax", "generateKey " + _stdName(name));

  if (name === "AES-GCM" || name === "AES-CBC" || name === "AES-CTR" || name === "AES-KW") {
    var bits = alg.length;
    if (bits !== 128 && bits !== 192 && bits !== 256) throw new WebCryptoError("webcrypto/syntax", name + ": length must be 128/192/256");
    _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "generateKey " + name);
    var secret = _secretKeyOfDraw(bits / 8, "the generated " + name + " key");
    return new CryptoKey("secret", extractable, { name: name, length: bits }, usages, secret);
  }
  if (name === "HMAC") {
    var lenBits = _hmacLengthBits(alg, "generateKey HMAC", "webcrypto/operation");
    _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "generateKey HMAC");
    var hAlg = { name: name, hash: _hashObj(alg.hash, "generateKey HMAC"), length: lenBits };
    var hBytes = guard.crypto.randomBytes(_ceil(lenBits / 8));
    var hkey;
    try { hkey = _secretKeyOf(hBytes, hAlg); }
    finally { guard.secret.zeroize(hBytes, WebCryptoError, "webcrypto/operation", "the generated HMAC key"); }
    return new CryptoKey("secret", extractable, hAlg, usages, hkey);
  }
  if (KMAC_ALGS[name]) {
    var kmBits = _kmacKeyBits(alg, "generateKey " + name);
    _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "generateKey " + name);
    var kmKey = _secretKeyOfDraw(kmBits / 8, "the generated " + name + " key");
    return new CryptoKey("secret", extractable, { name: name, length: kmBits }, usages, kmKey);
  }

  var privAllowed = allowedUsages(name, "private");
  var pubAllowed = allowedUsages(name, "public");
  var privUsages = _filter(usages, function (u) { return _indexOf(privAllowed, u) !== -1; });
  var pubUsages = _filter(usages, function (u) { return _indexOf(pubAllowed, u) !== -1; });
  _requireAUsage(privUsages, "private", _wcErrC, "webcrypto/syntax", "generateKey " + name);
  var pair = _generateKeyPair(alg);
  var pubAlg = pair.algorithm;
  return {
    privateKey: new CryptoKey("private", extractable, pubAlg, privUsages, pair.privateKey),
    publicKey:  new CryptoKey("public", true, pubAlg, pubUsages, pair.publicKey),
  };
};

function _generateKeyPair(alg) {
  var name = alg.name, kp, algorithm;
  if (name === "RSASSA-PKCS1-V1_5" || name === "RSA-PSS" || name === "RSA-OAEP") {
    var rsaHash = _hashObj(alg.hash, "generateKey " + name);
    var modulusLength = _optionalCount(alg.modulusLength, 2048, "generateKey " + name + ": modulusLength");
    if (modulusLength < 512) {
      throw new WebCryptoError("webcrypto/operation", "generateKey " + name + ": modulusLength must be at least 512 bits");
    }
    var exponent = alg.publicExponent === undefined ? 65537 : _bufToBigIntNum(alg.publicExponent);
    try { kp = guard.crypto.generateKeyPair("rsa", { modulusLength: modulusLength, publicExponent: exponent }); }
    catch (e) {
      throw new WebCryptoError("webcrypto/operation", "generateKey " + name + ": no key was generated for modulusLength " +
        modulusLength + " and publicExponent " + exponent, e);
    }
    algorithm = _rsaAlgorithm(name, rsaHash, kp.publicKey);
  } else if (name === "ECDSA" || name === "ECDH") {
    var curve = alg.namedCurve;
    if (!CURVE_NODE[curve]) throw new WebCryptoError("webcrypto/not-supported", name + ": unsupported curve " + _stringify(curve));
    kp = guard.crypto.generateKeyPair("ec", { namedCurve: CURVE_NODE[curve] });
    algorithm = { name: name, namedCurve: curve };
  } else if (name === "ED25519" || name === "ED448" || name === "X25519" || name === "X448") {
    kp = guard.crypto.generateKeyPair(_toLowerCase(name));
    algorithm = { name: _stdName(name) };
  } else if (ML_DSA_NODE[name]) {
    kp = guard.crypto.generateKeyPair(ML_DSA_NODE[name]);
    algorithm = { name: name };
  } else if (ML_KEM_NODE[name]) {
    kp = guard.crypto.generateKeyPair(ML_KEM_NODE[name]);
    algorithm = { name: name };
  } else if (SLH_DSA_NODE[name]) {
    kp = guard.crypto.generateKeyPair(SLH_DSA_NODE[name]);
    algorithm = { name: name };
  } else {
    throw new WebCryptoError("webcrypto/not-supported", "generateKey: unsupported algorithm " + _stringify(name));
  }
  return { publicKey: kp.publicKey, privateKey: kp.privateKey, algorithm: algorithm };
}

/** @internal The hash member a key's `algorithm` reports: the registered name, which is upper case,
 *  whatever case the caller wrote it in (W3C algorithm normalization). */
function _hashObj(h, who) {
  var n = (typeof h === "string" ? h : (h && h.name));
  _hashNode(n, who || "importKey");
  return { name: _toUpperCase(_String(n)) };
}
/** @internal The `algorithm` of an RSA key, generated or imported: its modulus length and public
 *  exponent are read from the key itself (W3C RsaHashedKeyAlgorithm). */
function _rsaAlgorithm(name, hash, keyObject) {
  var details = guard.crypto.keyDetailsOf(keyObject);
  var hex = _bigIntToString(details.publicExponent, 16);
  return {
    name: _stdName(name), modulusLength: details.modulusLength,
    publicExponent: new _Uint8Array(_bufferFrom(hex.length % 2 ? "0" + hex : hex, "hex")), hash: hash,
  };
}
/** @internal The `saltLength` of an RSA-PSS sign or verify: the digest's length when it is absent. */
function _pssSaltLength(alg, who) {
  return _optionalCount(alg.saltLength, guard.crypto.saltLength.DIGEST, who + ": RSA-PSS saltLength");
}
/** @internal The octets of an AES-GCM tag: 16 when `tagLength` is absent, otherwise one of the bit
 *  lengths the W3C AES-GCM encrypt and decrypt steps list. */
function _gcmTagOctets(alg, who) {
  var bits = _optionalCount(alg.tagLength, 128, who + ": AES-GCM tagLength");
  if (bits !== 32 && bits !== 64 && bits !== 96 && bits !== 104 && bits !== 112 && bits !== 120 && bits !== 128) {
    throw new WebCryptoError("webcrypto/operation", who + ": AES-GCM tagLength must be 32, 64, 96, 104, 112, 120 or 128 bits");
  }
  return bits / 8;
}
/** @internal The key argument for a signature scheme that signs under a context: ML-DSA (FIPS 204),
 *  SLH-DSA (FIPS 205) and Ed448 (RFC 8032 Ed448ctx). Each caps the context at 255 bytes. */
function _contextKeyArg(alg, keyHandle, who) {
  if (alg.context === undefined) return keyHandle;
  var ctx = _toBuf(alg.context, who + " context");
  if (ctx.length > 255) {
    throw new WebCryptoError("webcrypto/operation", who + ": a signature context must be at most 255 bytes (FIPS 204, FIPS 205, RFC 8032)");
  }
  return { key: keyHandle, context: ctx };
}
function _bufToBigIntNum(exp) {
  var b = _toBuf(exp, "publicExponent");
  if (b.length === 0) {
    throw new WebCryptoError("webcrypto/syntax", "publicExponent must be a non-empty BigInteger octet string");
  }
  var v = _BigInt("0x" + _bufToString(b, "hex"));
  if (v > 0xffffffffn) {
    throw new WebCryptoError("webcrypto/syntax", "publicExponent " + _bigIntToString(v) + " exceeds the 2^32-1 bound");
  }
  return _Number(v);
}

SubtleCrypto.prototype.sign = async function sign(algorithm, key, data) {
  var alg = _normalizeAlg(algorithm, "sign");
  _requireUsage(key, "sign");
  var buf = _toBuf(data, "sign");
  var name = alg.name;
  if (!SIGN_VERIFY_NAMES[name]) throw new WebCryptoError("webcrypto/not-supported", "sign: unsupported algorithm " + _stringify(name));
  _requireAlgMatch(alg, key, "sign");
  /** @internal A signature the engine refuses (an RSASSA-PSS salt longer than emLen - hLen - 2 octets,
   *  RFC 8017 sec. 9.1.1, a digest too long for the modulus, a key restriction the engine enforces) is
   *  the W3C OperationError; an error the toolkit raised keeps its own code. */
  try { return _signWith(alg, key, buf, name); }
  catch (e) {
    if (e instanceof frameworkError.PkiError) throw e;
    throw new WebCryptoError("webcrypto/operation", "sign: the " + name + " signature could not be made");
  }
};

function _signWith(alg, key, buf, name) {
  if (name === "RSASSA-PKCS1-V1_5") {
    return _toArrayBuffer(guard.crypto.sign(_hashNode(key.algorithm.hash, "sign"), buf, key._handle));
  }
  if (name === "RSA-PSS") {
    return _toArrayBuffer(guard.crypto.sign(_hashNode(key.algorithm.hash, "sign"), buf, {
      key: key._handle, padding: guard.crypto.padding.RSA_PKCS1_PSS,
      saltLength: _pssSaltLength(alg, "sign"),
    }));
  }
  if (name === "ECDSA") {
    return _toArrayBuffer(guard.crypto.sign(_hashNode(alg.hash, "sign"), buf, { key: key._handle, dsaEncoding: "ieee-p1363" }));
  }
  if (ML_DSA_NODE[name]) {
    return _toArrayBuffer(guard.crypto.sign(null, buf, _contextKeyArg(alg, key._handle, "sign")));
  }
  if (name === "ED448" || SLH_DSA_NODE[name]) {
    return _toArrayBuffer(guard.crypto.sign(null, buf, _contextKeyArg(alg, key._handle, "sign")));
  }
  if (name === "ED25519") {
    return _toArrayBuffer(guard.crypto.sign(null, buf, key._handle));
  }
  if (name === "HMAC") {
    return _toArrayBuffer(guard.crypto.hmac(_hashNode(key.algorithm.hash, "sign"), key._handle, buf));
  }
  if (KMAC_ALGS[name]) return _toArrayBuffer(_kmac(alg, key, buf, "sign"));
  throw new WebCryptoError("webcrypto/not-supported", "sign: unsupported algorithm " + _stringify(name));
}

SubtleCrypto.prototype.verify = async function verify(algorithm, key, signature, data) {
  var alg = _normalizeAlg(algorithm, "verify");
  _requireUsage(key, "verify");
  var sig = _toBuf(signature, "verify");
  var buf = _toBuf(data, "verify");
  var name = alg.name;
  if (!SIGN_VERIFY_NAMES[name]) throw new WebCryptoError("webcrypto/not-supported", "verify: unsupported algorithm " + _stringify(name));
  _requireAlgMatch(alg, key, "verify");
  if (name === "RSASSA-PKCS1-V1_5") {
    return guard.crypto.verify(_hashNode(key.algorithm.hash, "verify"), buf, key._handle, sig);
  }
  if (name === "RSA-PSS") {
    return guard.crypto.verify(_hashNode(key.algorithm.hash, "verify"), buf, {
      key: key._handle, padding: guard.crypto.padding.RSA_PKCS1_PSS,
      saltLength: _pssSaltLength(alg, "verify"),
    }, sig);
  }
  if (name === "ECDSA") {
    return guard.crypto.verify(_hashNode(alg.hash, "verify"), buf, { key: key._handle, dsaEncoding: "ieee-p1363" }, sig);
  }
  if (ML_DSA_NODE[name]) {
    return guard.crypto.verify(null, buf, _contextKeyArg(alg, key._handle, "verify"), sig);
  }
  if (name === "ED448" || SLH_DSA_NODE[name]) {
    return guard.crypto.verify(null, buf, _contextKeyArg(alg, key._handle, "verify"), sig);
  }
  if (name === "ED25519") {
    return guard.crypto.verify(null, buf, key._handle, sig);
  }
  if (name === "HMAC") {
    var digest = guard.crypto.hmac(_hashNode(key.algorithm.hash, "verify"), key._handle, buf);
    return guard.crypto.constantTimeEqual(digest, sig);
  }
  if (KMAC_ALGS[name]) return guard.crypto.constantTimeEqual(_kmac(alg, key, buf, "verify"), sig);
  throw new WebCryptoError("webcrypto/not-supported", "verify: unsupported algorithm " + _stringify(name));
};

/** @internal An RSA-OAEP operation node refuses (a message longer than k - 2*hLen - 2 octets, RFC
 *  8017 sec. 7.1.1, or a ciphertext that does not decode, sec. 7.1.2) is the W3C OperationError.
 *  The message names neither the cause node reported nor which decoding step failed. */
function _runOaep(fn, who) {
  try { return fn(); }
  catch (_e) { throw new WebCryptoError("webcrypto/operation", who + ": the RSA-OAEP operation failed"); }
}

function _runCipher(fn, who) {
  try { return fn(); }
  catch (e) { throw new WebCryptoError("webcrypto/operation", who + ": AES cipher operation failed (bad key / iv / tag / padding)", e); }
}

SubtleCrypto.prototype.encrypt = async function encrypt(algorithm, key, data) {
  var alg = _normalizeAlg(algorithm, "encrypt");
  _requireUsage(key, "encrypt");
  var buf = _toBuf(data, "encrypt");
  var name = alg.name;
  if (!ENCRYPT_DECRYPT_NAMES[name]) throw new WebCryptoError("webcrypto/not-supported", "encrypt: unsupported algorithm " + _stringify(name));
  _requireAlgMatch(alg, key, "encrypt");
  if (name === "RSA-OAEP") {
    var encOpts = {
      key: key._handle, padding: guard.crypto.padding.RSA_PKCS1_OAEP,
      oaepHash: _hashNode(key.algorithm.hash, "encrypt"),
      oaepLabel: _optionalBytes(alg.label, undefined, "encrypt label"),
    };
    return _toArrayBuffer(_runOaep(function () { return guard.crypto.publicEncrypt(encOpts, buf); }, "encrypt"));
  }
  if (name === "AES-GCM") {
    var iv = _toBuf(alg.iv, "AES-GCM iv");
    var aad = _optionalBytes(alg.additionalData, null, "AES-GCM aad");
    var encTagLen = _gcmTagOctets(alg, "encrypt");
    return _toArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var cipher = guard.crypto.cipher("aes-" + key.algorithm.length + "-gcm", kb, iv, { authTagLength: encTagLen });
        if (aad) guard.crypto.transformSetAAD(cipher, aad);
        var ct = guard.secret.cipherFinish(cipher, buf, WebCryptoError, "webcrypto/operation", "an AES-GCM encrypt intermediate");
        return _bufferConcat([ct, guard.crypto.cipherAuthTag(cipher)]);
      });
    }, "encrypt"));
  }
  if (name === "AES-CBC") {
    var cbcIv = _toBuf(alg.iv, "AES-CBC iv");
    return _toArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var c2 = guard.crypto.cipher("aes-" + key.algorithm.length + "-cbc", kb, cbcIv);
        return guard.secret.cipherFinish(c2, buf, WebCryptoError, "webcrypto/operation", "an AES-CBC encrypt intermediate");
      });
    }, "encrypt"));
  }
  if (name === "AES-CTR") {
    _requireCtrLength128(alg);
    var ctrCounter = _toBuf(alg.counter, "AES-CTR counter");
    return _toArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var c3 = guard.crypto.cipher("aes-" + key.algorithm.length + "-ctr", kb, ctrCounter);
        return guard.secret.cipherFinish(c3, buf, WebCryptoError, "webcrypto/operation", "an AES-CTR encrypt intermediate");
      });
    }, "encrypt"));
  }
  throw new WebCryptoError("webcrypto/not-supported", "encrypt: unsupported algorithm " + _stringify(name));
};

SubtleCrypto.prototype.decrypt = async function decrypt(algorithm, key, data) {
  var alg = _normalizeAlg(algorithm, "decrypt");
  _requireUsage(key, "decrypt");
  var buf = _toBuf(data, "decrypt");
  var name = alg.name;
  if (!ENCRYPT_DECRYPT_NAMES[name]) throw new WebCryptoError("webcrypto/not-supported", "decrypt: unsupported algorithm " + _stringify(name));
  _requireAlgMatch(alg, key, "decrypt");
  if (name === "RSA-OAEP") {
    var decOpts = {
      key: key._handle, padding: guard.crypto.padding.RSA_PKCS1_OAEP,
      oaepHash: _hashNode(key.algorithm.hash, "decrypt"),
      oaepLabel: _optionalBytes(alg.label, undefined, "decrypt label"),
    };
    var oaepOut = _runOaep(function () { return guard.crypto.privateDecrypt(decOpts, buf); }, "decrypt");
    try { return _toArrayBuffer(oaepOut); }
    finally { guard.secret.zeroize(oaepOut, WebCryptoError, "webcrypto/operation", "the RSA-OAEP decryption output"); }
  }
  if (name === "AES-GCM") {
    var tagLen = _gcmTagOctets(alg, "decrypt");
    var iv = _toBuf(alg.iv, "AES-GCM iv");
    if (buf.length < tagLen) throw new WebCryptoError("webcrypto/operation", "decrypt: AES-GCM ciphertext is shorter than its authentication tag");
    var ct = _subarray(buf, 0, buf.length - tagLen);
    var tag = _subarray(buf, buf.length - tagLen);
    var gcmAad = _optionalBytes(alg.additionalData, null, "AES-GCM aad");
    return _plaintextArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var d = guard.crypto.decipher("aes-" + key.algorithm.length + "-gcm", kb, iv, { authTagLength: tagLen });
        if (gcmAad) guard.crypto.transformSetAAD(d, gcmAad);
        guard.crypto.decipherSetAuthTag(d, tag);
        return guard.secret.cipherFinish(d, ct, WebCryptoError, "webcrypto/operation", "the recovered AES-GCM plaintext");
      });
    }, "decrypt"));
  }
  if (name === "AES-CBC") {
    var cbcIv2 = _toBuf(alg.iv, "AES-CBC iv");
    return _plaintextArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var d2 = guard.crypto.decipher("aes-" + key.algorithm.length + "-cbc", kb, cbcIv2);
        return guard.secret.cipherFinish(d2, buf, WebCryptoError, "webcrypto/operation", "the recovered AES-CBC plaintext");
      });
    }, "decrypt"));
  }
  if (name === "AES-CTR") {
    _requireCtrLength128(alg);
    var ctrCounter2 = _toBuf(alg.counter, "AES-CTR counter");
    return _plaintextArrayBuffer(_runCipher(function () {
      return _withSecretBytes(key, function (kb) {
        var d3 = guard.crypto.decipher("aes-" + key.algorithm.length + "-ctr", kb, ctrCounter2);
        return guard.secret.cipherFinish(d3, buf, WebCryptoError, "webcrypto/operation", "the recovered AES-CTR plaintext");
      });
    }, "decrypt"));
  }
  throw new WebCryptoError("webcrypto/not-supported", "decrypt: unsupported algorithm " + _stringify(name));
};

/** @internal A recovered plaintext as the ArrayBuffer of its own a WebCrypto decrypt returns. The
 *  assembled buffer it is copied from is zeroed. */
function _plaintextArrayBuffer(plain) {
  try { return _toArrayBuffer(plain); }
  finally { guard.secret.zeroize(plain, WebCryptoError, "webcrypto/operation", "the assembled plaintext"); }
}

function _withSecretBytes(key, fn) {
  var kb = guard.crypto.exportKey(key._handle);
  var deferred = false;
  try {
    var out = fn(kb);
    if (out && typeof out.then === "function") {
      deferred = true;
      return out.then(function (v) { _wipeExport(kb); return v; }, function (e) { _wipeExport(kb); throw e; });
    }
    return out;
  } finally {
    if (!deferred) guard.secret.zeroize(kb, WebCryptoError, "webcrypto/operation", "the exported key material");
  }
}
function _wipeExport(kb) { guard.secret.zeroize(kb, WebCryptoError, "webcrypto/operation", "the exported key material"); }

function _requireCtrLength128(alg) {
  if (alg.length !== 128) {
    throw new WebCryptoError("webcrypto/not-supported", "AES-CTR length must be 128");
  }
}

function _requireDeriveLength(length, who) {
  if (typeof length !== "number" || !_isFinite(length) || length <= 0 || length % 8 !== 0) {
    throw new WebCryptoError("webcrypto/operation", who + ": length must be a positive multiple of 8 bits");
  }
}

var _PBKDF2_MAX_CONCURRENT = _max(1, (_parseInt(process.env.UV_THREADPOOL_SIZE, 10) || 4) - 2);
var _pbkdf2InFlight = 0;
var _pbkdf2Waiters = [];
function _pbkdf2Async(pw, salt, iterations, keylen, digest) {
  return new _Promise(function (resolve, reject) {
    function start() {
      _pbkdf2InFlight++;
      function done(err, derived) {
        _pbkdf2InFlight--;
        var next = _pbkdf2Waiters.shift();
        if (next) next();
        if (err) reject(err); else resolve(derived);
      }
      try { guard.crypto.pbkdf2Async(pw, salt, iterations, keylen, digest, done); }
      catch (e) { done(e); }
    }
    if (_pbkdf2InFlight < _PBKDF2_MAX_CONCURRENT) start(); else _push(_pbkdf2Waiters,start);
  });
}

async function _deriveBitsRaw(alg, key, length) {
  var name = alg.name;
  if (name === "ECDH" || name === "X25519" || name === "X448") {
    _requireAlgMatch(alg, alg.public, name + " public key");
    _requireOwnKey(alg.public, "deriveBits public key");
    var secret = guard.crypto.diffieHellman({ privateKey: key._handle, publicKey: alg.public._handle });
    try {
      if (length == null) return _toArrayBuffer(secret);
      _requireDeriveLength(length, name);
      if (length / 8 > secret.length) {
        throw new WebCryptoError("webcrypto/operation", name + ": requested " + length + " bits but the shared secret has " + (secret.length * 8));
      }
      return _toArrayBuffer(_subarray(secret, 0, length / 8));
    } finally {
      guard.secret.zeroize(secret, WebCryptoError, "webcrypto/operation", "the raw key-agreement shared secret");
    }
  }
  if (name === "HKDF") {
    _requireDeriveLength(length, "HKDF");
    return _withSecretBytes(key, function (ikm) {
      var derived = guard.crypto.hkdf(_hashNode(alg.hash, "HKDF"), ikm, _toBuf(alg.salt, "HKDF salt"), _toBuf(alg.info, "HKDF info"), length / 8);
      return _types.isArrayBuffer(derived) ? derived : _toArrayBuffer(_bufferFrom(derived));
    });
  }
  if (name === "PBKDF2") {
    _requireDeriveLength(length, "PBKDF2");
    return _withSecretBytes(key, function (pw) {
      return _pbkdf2Async(pw, _toBuf(alg.salt, "PBKDF2 salt"), alg.iterations, length / 8, _hashNode(alg.hash, "PBKDF2"))
        .then(function (out) {
          try { return _toArrayBuffer(out); }
          finally { guard.secret.zeroize(out, WebCryptoError, "webcrypto/operation", "the PBKDF2 output"); }
        });
    });
  }
  if (name === "X963KDF") {
    _requireDeriveLength(length, "X963KDF");
    return _withSecretBytes(key, function (z) {
      var derived = _x963Kdf(_hashNode(alg.hash, "X963KDF"), z, _optionalBytes(alg.info, _bufferAlloc(0), "X963KDF SharedInfo"), length / 8);
      try { return _toArrayBuffer(derived); }
      finally { guard.secret.zeroize(derived, WebCryptoError, "webcrypto/operation", "the X9.63 KDF output"); }
    });
  }
  throw new WebCryptoError("webcrypto/not-supported", "deriveBits: unsupported algorithm " + _stringify(name));
}

function _x963Kdf(hashNode, z, sharedInfo, lenBytes) {
  var blocks = [], counter = 1, got = 0;
  while (got < lenBytes) {
    if (counter > 0xffffffff) throw new WebCryptoError("webcrypto/operation", "X963KDF: requested output exceeds the counter range");
    /** @internal The counter block is written with the capture. Each block of the derived key is the
     * hash of the shared secret with this counter in it, so a replaced write makes two blocks derive
     * from the same input and the key material repeats. */
    var ctr = _bufferAlloc(4); intrinsic.writeUInt32BE(ctr, counter, 0);
    var h = guard.crypto.digestParts(hashNode, [z, ctr, sharedInfo]);
    _push(blocks, h); got += h.length; counter += 1;
  }
  var joined = _bufferConcat(blocks);
  var exact = _bufferAlloc(lenBytes);
  joined.copy(exact, 0, 0, lenBytes);
  guard.secret.zeroize(joined, WebCryptoError, "webcrypto/operation", "the KDF accumulator");
  for (var bi = 0; bi < blocks.length; bi++) guard.secret.zeroize(blocks[bi], WebCryptoError, "webcrypto/operation", "a KDF block");
  return exact;
}

SubtleCrypto.prototype.deriveBits = async function deriveBits(algorithm, key, length) {
  var alg = _normalizeAlg(algorithm, "deriveBits");
  _requireUsage(key, "deriveBits");
  if (!DERIVE_NAMES[alg.name]) throw new WebCryptoError("webcrypto/not-supported", "deriveBits: unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, key, "deriveBits");
  return _deriveBitsRaw(alg, key, length);
};

SubtleCrypto.prototype.deriveKey = async function deriveKey(algorithm, baseKey, derivedKeyType, extractable, keyUsages) {
  _requireUsage(baseKey, "deriveKey");
  var alg = _normalizeAlg(algorithm, "deriveKey");
  if (!DERIVE_NAMES[alg.name]) throw new WebCryptoError("webcrypto/not-supported", "deriveKey: unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, baseKey, "deriveKey");
  var dk = _normalizeAlg(derivedKeyType, "deriveKey", "derivedKey");
  if (!SECRET_KEY_NAMES[dk.name]) {
    throw new WebCryptoError("webcrypto/not-supported", "deriveKey: " + _stringify(dk.name) + " is not a secret-key algorithm, and a derived key is one");
  }
  var usages = _usageList(keyUsages, "deriveKey");
  _checkUsages(usages, dk.name, "secret", _wcErrC, "webcrypto/syntax", "deriveKey");
  _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "deriveKey " + dk.name);
  if (KDF_KEY_NAMES[dk.name] && extractable !== false) {
    throw new WebCryptoError("webcrypto/syntax", "deriveKey: an " + dk.name + " key is derived with extractable set to false");
  }
  var bits;
  if (_stringIndexOf(dk.name, "AES") === 0) {
    if (dk.length !== 128 && dk.length !== 192 && dk.length !== 256) {
      throw new WebCryptoError("webcrypto/syntax", "deriveKey: " + dk.name + " length must be 128/192/256");
    }
    bits = dk.length;
  } else if (dk.name === "HMAC") {
    bits = _hmacLengthBits(dk, "deriveKey", "webcrypto/syntax");
  } else if (KMAC_ALGS[dk.name]) {
    bits = _kmacKeyBits(dk, "deriveKey " + dk.name);
  } else {
    bits = null;
  }
  var raw = await _deriveBitsRaw(alg, baseKey, bits);
  try { return await _apply(_importKeyOp, this, ["raw", raw, dk, extractable, usages]); }
  finally { guard.secret.zeroize(new _Uint8Array(raw), WebCryptoError, "webcrypto/operation", "the derived key material"); }
};

/** @internal The ML-KEM encapsulation shared by encapsulateBits and encapsulateKey: the key holds
 *  `usage`, names the algorithm, and is a public key. The caller zeroes `sharedKey`. */
function _encapsulate(alg, encapsulationKey, usage) {
  _requireUsage(encapsulationKey, usage);
  if (!ML_KEM_NODE[alg.name]) throw new WebCryptoError("webcrypto/not-supported", usage + ": unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, encapsulationKey, usage);
  var encHandle = encapsulationKey._handle;
  var encKind = guard.crypto.keyKindOf(encHandle);
  if (encKind !== "public") throw new WebCryptoError("webcrypto/invalid-access", usage + " requires a public (encapsulation) key, got " + _stringify(encKind));
  try { return guard.crypto.encapsulate(encHandle); }
  catch (e) { throw new WebCryptoError("webcrypto/operation", usage + ": ML-KEM encapsulation failed", e); }
}

/** @internal The ML-KEM decapsulation shared by decapsulateBits and decapsulateKey: the key holds
 *  `usage`, names the algorithm, and is a private key, and the ciphertext has the parameter set's
 *  length (FIPS 203 sec. 7.3). The caller zeroes the returned shared secret. */
function _decapsulate(alg, decapsulationKey, ciphertext, usage) {
  _requireUsage(decapsulationKey, usage);
  if (!ML_KEM_NODE[alg.name]) throw new WebCryptoError("webcrypto/not-supported", usage + ": unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, decapsulationKey, usage);
  var decHandle = decapsulationKey._handle;
  var decKind = guard.crypto.keyKindOf(decHandle);
  if (decKind !== "private") throw new WebCryptoError("webcrypto/invalid-access", usage + " requires a private (decapsulation) key, got " + _stringify(decKind));
  var ct = _toBuf(ciphertext, usage + " ciphertext");
  var kemRow = oid.kemParams("id-" + ML_KEM_NODE[alg.name]);
  if (kemRow && ct.length !== kemRow.ct) {
    throw new WebCryptoError("webcrypto/bad-kem-ciphertext",
      usage + ": " + alg.name + " expects a " + kemRow.ct + "-octet ciphertext, got " + ct.length + " (FIPS 203 sec. 7.3)");
  }
  try { return guard.crypto.decapsulate(decHandle, ct); }
  catch (e) { throw new WebCryptoError("webcrypto/operation", usage + ": ML-KEM decapsulation failed (malformed or wrong-length ciphertext)", e); }
}

SubtleCrypto.prototype.encapsulateBits = async function encapsulateBits(algorithm, encapsulationKey) {
  var alg = _normalizeAlg(algorithm, "encapsulateBits");
  var r = _encapsulate(alg, encapsulationKey, "encapsulateBits");
  try {
    return { sharedKey: _toArrayBuffer(r.sharedKey), ciphertext: _toArrayBuffer(r.ciphertext) };
  } finally {
    guard.secret.zeroize(r.sharedKey, WebCryptoError, "webcrypto/operation", "the KEM shared secret");
  }
};

SubtleCrypto.prototype.decapsulateBits = async function decapsulateBits(algorithm, decapsulationKey, ciphertext) {
  var alg = _normalizeAlg(algorithm, "decapsulateBits");
  var ss = _decapsulate(alg, decapsulationKey, ciphertext, "decapsulateBits");
  try {
    return _toArrayBuffer(ss);
  } finally {
    guard.secret.zeroize(ss, WebCryptoError, "webcrypto/operation", "the KEM shared secret");
  }
};

/** @internal encapsulateKey and decapsulateKey (WICG "Modern Algorithms in the Web Cryptography API",
 *  the ML-KEM encapsulate and decapsulate key operations): the shared secret is imported as a
 *  `raw-secret` key of `sharedKeyAlgorithm`, so that import's algorithm, length and usage checks apply. */
SubtleCrypto.prototype.encapsulateKey = async function encapsulateKey(encapsulationAlgorithm, encapsulationKey, sharedKeyAlgorithm, extractable, keyUsages) {
  var alg = _normalizeAlg(encapsulationAlgorithm, "encapsulateKey");
  var r = _encapsulate(alg, encapsulationKey, "encapsulateKey");
  try {
    var sharedKey = await _apply(_importKeyOp, this, ["raw-secret", r.sharedKey, sharedKeyAlgorithm, extractable, keyUsages]);
    return { sharedKey: sharedKey, ciphertext: _toArrayBuffer(r.ciphertext) };
  } finally {
    guard.secret.zeroize(r.sharedKey, WebCryptoError, "webcrypto/operation", "the KEM shared secret");
  }
};

SubtleCrypto.prototype.decapsulateKey = async function decapsulateKey(decapsulationAlgorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable, keyUsages) {
  var alg = _normalizeAlg(decapsulationAlgorithm, "decapsulateKey");
  var ss = _decapsulate(alg, decapsulationKey, ciphertext, "decapsulateKey");
  try {
    return await _apply(_importKeyOp, this, ["raw-secret", ss, sharedKeyAlgorithm, extractable, keyUsages]);
  } finally {
    guard.secret.zeroize(ss, WebCryptoError, "webcrypto/operation", "the KEM shared secret");
  }
};

/** @internal The octets wrapKey wraps: the exported key, or the JSON text of an exported JWK. Under
 *  AES-KW the JSON is padded with trailing spaces to a multiple of 8 octets (W3C Web Cryptography API,
 *  wrapKey, the note on AES-KW), as node's WebCrypto pads it, and unwrapKey's JSON reader skips the
 *  trailing whitespace. */
function _wrapPlaintext(format, exported, algName) {
  if (format !== "jwk") return _bufferFrom(exported);
  var json = _stringify(exported);
  if (algName === "AES-KW") {
    for (var size = intrinsic.byteLength(json, "utf8"); size % 8 !== 0; size++) json += " ";
  }
  return _bufferFrom(json);
}

/** @internal The wrap algorithm, the wrapping key's usage and its algorithm are checked before the key
 *  is exported (W3C Web Cryptography API, wrapKey steps 2 to 9), and every step after the export runs
 *  inside the scope that zeroes it, so a refused call leaves no exported key bytes behind. */
/** @internal The KeyFormat argument is a WebIDL enum, converted to a string once (WebIDL sec. 3.2.18);
 *  every later check and dispatch reads that string, so a boxed or object format names one format. */
function _formatArg(format) { return typeof format === "string" ? format : _String(format); }

SubtleCrypto.prototype.wrapKey = async function wrapKey(format, key, wrappingKey, wrapAlgorithm) {
  format = _formatArg(format);
  var alg = _normalizeAlg(wrapAlgorithm, "wrapKey");
  _requireUsage(wrappingKey, "wrapKey");
  if (alg.name !== "AES-KW" && !ENCRYPT_DECRYPT_NAMES[alg.name]) throw new WebCryptoError("webcrypto/not-supported", "wrapKey: unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, wrappingKey, "wrapKey");
  var exported = await this.exportKey(format, key);
  var bytes = null;
  try {
  bytes = _wrapPlaintext(format, exported, alg.name);
  if (alg.name === "AES-KW") {
    if (bytes.length < 16 || bytes.length % 8 !== 0) {
      throw new WebCryptoError("webcrypto/operation", "wrapKey: AES-KW requires the serialized key be a multiple of 8 bytes (>= 16); got " + bytes.length + " -- format " + _stringify(format) + " is not AES-KW-wrappable");
    }
    try {
      return _withSecretBytes(wrappingKey, function (wkBytes) {
        var c = guard.crypto.cipher("aes" + wrappingKey.algorithm.length + "-wrap", wkBytes, _bufferFrom("A6A6A6A6A6A6A6A6", "hex"));
        return _toArrayBuffer(guard.secret.cipherFinish(c, bytes, WebCryptoError, "webcrypto/operation", "an AES-KW wrap intermediate"));
      });
    } catch (e) { throw new WebCryptoError("webcrypto/operation", "wrapKey: AES-KW key wrap failed", e); }
  }
  var wrapKeyClone = _cloneWithUsage(wrappingKey, "encrypt");
  return await this.encrypt(alg, wrapKeyClone, bytes);
  } finally {
    if (bytes !== null) guard.secret.zeroize(bytes, WebCryptoError, "webcrypto/operation", "the exported key being wrapped");
    if (format !== "jwk" && _types.isArrayBuffer(exported)) {
      guard.secret.zeroize(new _Uint8Array(exported), WebCryptoError, "webcrypto/operation", "the exported key being wrapped");
    }
  }
};

/** @internal The `constants.LIMITS` cap on the plaintext of a wrapped key in a variable-length format,
 *  and the octets each wrapping algorithm adds to a plaintext: the 8-octet AES-KW integrity block, the
 *  AES-GCM tag of at most 16 octets, 1 to 16 octets of AES-CBC padding, and none for AES-CTR. */
var UNWRAP_PLAINTEXT_CAP = intrinsic.assign(intrinsic.create(null), { pkcs8: "DER_MAX_BYTES", spki: "DER_MAX_BYTES", jwk: "JSON_MAX_BYTES" });
var UNWRAP_OVERHEAD = intrinsic.assign(intrinsic.create(null), { "AES-KW": 8, "AES-GCM": 16, "AES-CBC": 16, "AES-CTR": 0 });
var RAW_IMPORT_FORMATS = intrinsic.assign(intrinsic.create(null), { "raw": 1, "raw-secret": 1, "raw-public": 1, "raw-seed": 1, "raw-private": 1 });

/** @internal The most octets the plaintext of a wrapped key can hold, by the format and the
 *  unwrapped-key algorithm importKey reads it with, or undefined where the format sets no bound (a
 *  `raw` or `raw-secret` HMAC, HKDF, PBKDF2 or X963KDF key). An AES or KMAC key has the largest
 *  length its import admits, and a raw public-key form the exact length importKey takes. A raw format
 *  importKey refuses for the algorithm at every length is refused here through the same
 *  `_subtleRawFormat` and `_rawForm` checks, with the code importKey gives. */
function _unwrapPlaintextMax(format, keyAlg) {
  if (UNWRAP_PLAINTEXT_CAP[format] !== undefined) return constants.LIMITS[UNWRAP_PLAINTEXT_CAP[format]];
  if ((format === "raw" || format === "raw-secret") && SECRET_KEY_NAMES[keyAlg.name]) return _secretImportMax(keyAlg.name);
  return _rawForm(_subtleRawFormat(format, keyAlg), keyAlg, SUBTLE_RAW).len;
}

/** @internal Refuse, before it is decrypted, a wrapped key longer than any wrapped plaintext of
 *  `format` can be. Under RSA-OAEP the ciphertext is the length of the modulus (RFC 8017 sec. 7.1.2);
 *  under the AES algorithms it is the plaintext bound plus the octets the algorithm adds. A format
 *  importKey does not read, or does not read for the unwrapped-key algorithm, is refused here, before
 *  anything is decrypted. */
function _capWrappedKey(format, wrapped, alg, unwrappingKey, keyAlg) {
  if (UNWRAP_PLAINTEXT_CAP[format] === undefined && RAW_IMPORT_FORMATS[format] !== 1) {
    throw new WebCryptoError("webcrypto/not-supported", "unwrapKey: unsupported format " + _stringify(format));
  }
  var plainMax = _unwrapPlaintextMax(format, keyAlg);
  var max;
  if (alg.name === "RSA-OAEP") {
    /** @internal The ciphertext bound holds whatever the plaintext format, a raw HMAC or KDF key with
     *  no length limit of its own included. */
    max = intrinsic.ceil(guard.crypto.keyDetails(unwrappingKey._handle).modulusLength / 8);
  } else {
    if (plainMax === undefined) return;
    max = plainMax + UNWRAP_OVERHEAD[alg.name];
  }
  guard.limits.byteCap(wrapped, max, _wcErr, "webcrypto/data", "unwrapKey: the wrapped " + format + " key");
}

SubtleCrypto.prototype.unwrapKey = async function unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages) {
  format = _formatArg(format);
  var alg = _normalizeAlg(unwrapAlgorithm, "unwrapKey");
  _requireUsage(unwrappingKey, "unwrapKey");
  if (alg.name !== "AES-KW" && !ENCRYPT_DECRYPT_NAMES[alg.name]) throw new WebCryptoError("webcrypto/not-supported", "unwrapKey: unsupported algorithm " + _stringify(alg.name));
  _requireAlgMatch(alg, unwrappingKey, "unwrapKey");
  var wrapped = _toBuf(wrappedKey, "unwrapKey");
  /** @internal The unwrapped-key algorithm is normalized once (W3C Web Cryptography API, unwrapKey
   *  step 3), and the ceiling and the import both read that copy. */
  var keyAlg = _normalizeAlg(unwrappedKeyAlgorithm, "unwrapKey", "importKey");
  _capWrappedKey(format, wrapped, alg, unwrappingKey, keyAlg);
  var bytes;
  if (alg.name === "AES-KW") {
    if (wrapped.length < 24 || wrapped.length % 8 !== 0) {
      throw new WebCryptoError("webcrypto/operation", "unwrapKey: AES-KW wrapped key must be a multiple of 8 bytes (>= 24); got " + wrapped.length);
    }
    try {
      bytes = _withSecretBytes(unwrappingKey, function (kwBytes) {
        var d = guard.crypto.decipher("aes" + unwrappingKey.algorithm.length + "-wrap", kwBytes, _bufferFrom("A6A6A6A6A6A6A6A6", "hex"));
        return guard.secret.cipherFinish(d, wrapped, WebCryptoError, "webcrypto/operation", "the unwrapped key material");
      });
    } catch (e) { throw new WebCryptoError("webcrypto/operation", "unwrapKey: AES-KW key unwrap failed (integrity or length)", e); }
  } else {
    var unwrapKeyClone = _cloneWithUsage(unwrappingKey, "decrypt");
    bytes = _bufferFrom(await this.decrypt(alg, unwrapKeyClone, wrapped));
  }
  try {
    var keyData = bytes;
    if (format === "jwk") {
      keyData = guard.json.parse(bytes, _wcErr, {
        maxBytes: constants.LIMITS.JSON_MAX_BYTES, maxDepth: constants.LIMITS.JSON_MAX_DEPTH,
        badJson: "webcrypto/data", tooDeep: "webcrypto/data", duplicateMember: "webcrypto/data",
        tooLarge: "webcrypto/data", badInput: "webcrypto/data", label: "the unwrapped JWK",
      });
    }
    return await this.importKey(format, keyData, keyAlg, extractable, keyUsages);
  } finally {
    guard.secret.zeroize(bytes, WebCryptoError, "webcrypto/operation", "the unwrapped key material");
  }
};

function _cloneWithUsage(key, usage) {
  var handle = key._handle;
  var k = new CryptoKey(guard.crypto.keyKindOf(handle), key.extractable, key.algorithm, [usage], handle);
  return k;
}

function _assertAesImportLen(name, byteLen) {
  if ((name === "AES-GCM" || name === "AES-CBC" || name === "AES-CTR" || name === "AES-KW") &&
      byteLen !== 16 && byteLen !== 24 && byteLen !== 32) {
    throw new WebCryptoError("webcrypto/data", name + ": an imported AES key must be 128, 192, or 256 bits");
  }
}

/** @internal The length an imported HMAC key reports (W3C Web Cryptography API, HMAC import key
 *  steps). The key holds at least one octet. A stated `length` is above the key's bit count less 8
 *  and at most its bit count; with no `length` the key reports its bit count. */
function _hmacImportLength(alg, byteLen, who) {
  if (byteLen === 0) throw new WebCryptoError("webcrypto/data", who + ": an HMAC key must hold at least one octet");
  var bits = byteLen * 8;
  var len = alg.length;
  if (len === undefined) return bits;
  if (typeof len !== "number" || !_isFinite(len) || len < 0 || len % 1 !== 0) {
    throw new WebCryptoError("webcrypto/syntax", who + ": HMAC length must be a non-negative integer number of bits");
  }
  if (len === 0 || len > bits || len <= bits - 8) {
    throw new WebCryptoError("webcrypto/data", who + ": HMAC length " + len + " does not fit a " + byteLen + "-octet key (" +
      (bits - 7) + " to " + bits + " bits)");
  }
  return len;
}

function _nodeKey(fn, who) {
  try { return fn(); }
  catch (e) {
    if (e instanceof WebCryptoError) throw e;
    throw new WebCryptoError("webcrypto/data", who + ": the key material is malformed or internally inconsistent", e);
  }
}

/** @internal The sizes of the seed and of the expanded key each ML-KEM and ML-DSA parameter set's
 *  private-key CHOICE carries (RFC 9935 sec. 6, RFC 9881 sec. 6), keyed by the algorithm OID. */
var SEED_CHOICE_INNER = intrinsic.create(null);
_forEach([["id-ml-kem-512", "ml-kem-512"], ["id-ml-kem-768", "ml-kem-768"], ["id-ml-kem-1024", "ml-kem-1024"]], function (r) {
  SEED_CHOICE_INNER[oid.byName(r[0])] = { seed: 64, expanded: oid.kemParams(r[0]).dk, family: "ML-KEM", rfc: "RFC 9935", node: r[1] };
});
_forEach([["id-ml-dsa-44", "ml-dsa-44"], ["id-ml-dsa-65", "ml-dsa-65"], ["id-ml-dsa-87", "ml-dsa-87"]], function (r) {
  var p = oid.mlDsaParams(r[0]);
  SEED_CHOICE_INNER[oid.byName(r[0])] = { seed: p.seed, expanded: p.sk, family: "ML-DSA", rfc: "RFC 9881", node: r[1] };
});

function _isOctet(node, size) {
  return node && node.tagClass === "universal" && node.tagNumber === asn1.TAGS.OCTET_STRING &&
    !node.constructed && node.content && node.content.length === size;
}
/** @internal The privateKey OCTET STRING of an ML-KEM or ML-DSA PKCS#8 holds the CHOICE of RFC 9935
 *  sec. 6 / RFC 9881 sec. 6: `seed [0] IMPLICIT OCTET STRING`, `expandedKey OCTET STRING`, or `both
 *  SEQUENCE { seed, expandedKey }`. An OCTET STRING holding the bare seed or the bare expanded key, with
 *  no tag of its own, is not an encoding of that CHOICE, and the tag decides which arm is present. */
function _validateSeedChoiceInner(innerBytes, sizes) {
  var fam = sizes.family, rfc = sizes.rfc;
  var node;
  try { node = asn1.decode(innerBytes); }
  catch (e) { throw new WebCryptoError("webcrypto/data", "an " + fam + " private key must be the " + rfc + " sec. 6 seed/expandedKey/both CHOICE, not a bare key", e); }
  if (node.tagClass === "context" && node.tagNumber === 0 && !node.constructed) {
    if (!node.content || node.content.length !== sizes.seed) throw new WebCryptoError("webcrypto/data", "an " + fam + " seed must be exactly " + sizes.seed + " octets (" + rfc + " sec. 6)");
    return;
  }
  if (_isOctet(node, sizes.expanded)) return;
  if (node.tagClass === "universal" && node.tagNumber === asn1.TAGS.OCTET_STRING && !node.constructed) {
    throw new WebCryptoError("webcrypto/data", "an " + fam + " expandedKey must be exactly " + sizes.expanded + " octets for this parameter set (" + rfc + " sec. 6)");
  }
  if (node.tagClass === "universal" && node.tagNumber === asn1.TAGS.SEQUENCE) {
    var kids = node.children || [];
    if (kids.length !== 2 || !_isOctet(kids[0], sizes.seed) || !_isOctet(kids[1], sizes.expanded)) {
      throw new WebCryptoError("webcrypto/data", "an " + fam + " both-arm must be SEQUENCE { seed OCTET STRING(" + sizes.seed + "), expandedKey OCTET STRING(" + sizes.expanded + ") } (" + rfc + " sec. 6)");
    }
    return;
  }
  throw new WebCryptoError("webcrypto/data", "an " + fam + " private key must be the seed, expandedKey, or both CHOICE (" + rfc + " sec. 6)");
}

/** @internal An elliptic-curve PKCS#8 is read here for the two rules node does not hold it to: the
 *  scalar in [1, n - 1] (SEC 1 v2 sec. 3.2) and a stored public point in a form RFC 5480 sec. 2.2
 *  allows. Bytes this strict reader does not decode are left to node, whose import is refused by the
 *  same two rules in guard-crypto. A curve with no order in the table is left to the curve check in
 *  `_algFromImport`. */
function _preValidateEcPkcs8(root, name) {
  var curveName, scalar, stored;
  try {
    var params = root.children[1].children[1];
    curveName = oid.name(asn1.read.oid(params));
    var inner = asn1.decode(asn1.read.octetString(root.children[2]));
    scalar = asn1.read.octetString(inner.children[1]);
    for (var i = 2; i < inner.children.length; i++) {
      var c = inner.children[i];
      if (c.tagClass === "context" && c.tagNumber === 1 && c.children && c.children.length === 1) stored = asn1.read.bitString(c.children[0]).bytes;
    }
  } catch (_e) {
    // allow:swallow-unverified bytes the strict reader does not decode are judged by node and by guard-crypto's scalar check
    return;
  }
  if (guard.crypto.ecCurve(curveName) === undefined) return;
  guard.crypto.ecScalar(scalar, curveName, _wcErrC, "webcrypto/data", "importKey pkcs8: the " + name + " private scalar");
  if (stored !== undefined) guard.crypto.ecPointForm(stored, _wcErrC, "webcrypto/data", "importKey pkcs8: the stored " + name + " public point");
}

function _preValidatePkcs8(p8, name) {
  if (name === "ECDSA" || name === "ECDH") {
    var ecRoot;
    try { ecRoot = asn1.decode(p8); }
    catch (_e) {
      // allow:swallow-unverified bytes the strict reader does not decode are judged by node and by guard-crypto's scalar check
      return;
    }
    _preValidateEcPkcs8(ecRoot, name);
    return;
  }
  if (!ML_KEM_NODE[name] && !ML_DSA_NODE[name]) return;
  var algOid, innerBytes;
  try {
    var root = asn1.decode(p8);
    algOid = asn1.read.oid(root.children[1].children[0]);
    innerBytes = asn1.read.octetString(root.children[2]);
  } catch (e) { throw new WebCryptoError("webcrypto/data", "importKey pkcs8: the " + (ML_KEM_NODE[name] ? "ML-KEM" : "ML-DSA") + " PKCS#8 envelope is not well-formed", e); }
  var sizes = SEED_CHOICE_INNER[algOid];
  if (!sizes || IMPORT_KEY_TYPE[name][sizes.node] !== 1) {
    throw new WebCryptoError("webcrypto/data", "importKey pkcs8: " + name + " does not match the key's algorithm OID");
  }
  _validateSeedChoiceInner(innerBytes, sizes);
}

function _preValidateSpki(spki, name) {
  if (name !== "ECDSA" && name !== "ECDH") return;
  var params, point;
  try {
    var root = asn1.decode(spki);
    var alg = root.children[0];
    params = alg.children.length > 1 ? alg.children[1] : null;
    point = asn1.read.bitString(root.children[1]).bytes;
  } catch (e) { throw new WebCryptoError("webcrypto/data", "importKey spki: the SubjectPublicKeyInfo is not well-formed", e); }
  if (!(params && params.tagClass === "universal" && !params.constructed && params.tagNumber === asn1.TAGS.OBJECT_IDENTIFIER)) {
    throw new WebCryptoError("webcrypto/data",
      "importKey spki: an " + name + " key must name its curve as a namedCurve OBJECT IDENTIFIER, " +
      "and this SubjectPublicKeyInfo carries " + (params ? "explicit domain parameters" : "none") + " (RFC 5480 sec. 2.1.1)");
  }
  guard.crypto.ecPointForm(point, _wcErrC, "webcrypto/data", "importKey spki: the " + name + " public point");
}

SubtleCrypto.prototype.importKey = async function importKey(format, keyData, algorithm, extractable, keyUsages) {
  format = _formatArg(format);
  var alg = _normalizeAlg(algorithm, "importKey");
  var usages = _usageList(keyUsages, "importKey");
  var name = alg.name;

  if ((format === "spki" || format === "pkcs8") && SECRET_KEY_NAMES[name]) {
    throw new WebCryptoError("webcrypto/not-supported", "importKey: " + name + " does not support the " + format + " key format");
  }

  if (format === "raw" || format === "raw-secret") {
    if (SECRET_KEY_NAMES[name]) {
      var raw = _toBuf(keyData, "importKey " + format);
      _checkUsages(usages, name, "secret", _wcErrC, "webcrypto/syntax", "importKey " + format);
      if (KDF_KEY_NAMES[name] && extractable !== false) {
        throw new WebCryptoError("webcrypto/syntax", "importKey: an " + name + " key is imported with extractable set to false");
      }
      _assertAesImportLen(name, raw.length);
      var symAlg = _secretImportAlg(name, alg, raw, "importKey " + format);
      _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "importKey " + format);
      var secret = _secretKeyOf(raw, symAlg);
      return new CryptoKey("secret", extractable, symAlg, usages, secret);
    }
  }
  if (RAW_IMPORT_FORMATS[format] === 1) {
    return importRawKey(_subtleRawFormat(format, alg), keyData, alg, extractable, usages, SUBTLE_RAW);
  }

  if (format === "spki") {
    _checkUsages(usages, name, "public", _wcErrC, "webcrypto/syntax", "importKey spki");
    var spkiBuf = _toBuf(keyData, "importKey spki");
    _preValidateSpki(spkiBuf, name);
    var pub = _nodeKey(function () { return guard.crypto.publicKey({ key: spkiBuf, format: "der", type: "spki" }); }, "importKey spki");
    return new CryptoKey("public", extractable, _algFromImport(name, alg, pub), usages, pub);
  }
  if (format === "pkcs8") {
    _checkUsages(usages, name, "private", _wcErrC, "webcrypto/syntax", "importKey pkcs8");
    var p8Buf = _toBuf(keyData, "importKey pkcs8");
    _preValidatePkcs8(p8Buf, name);
    var priv = _nodeKey(function () { return guard.crypto.privateKey({ key: p8Buf, format: "der", type: "pkcs8" }); }, "importKey pkcs8");
    var p8Alg = _algFromImport(name, alg, priv);
    _requireAUsage(usages, "private", _wcErrC, "webcrypto/syntax", "importKey pkcs8");
    return new CryptoKey("private", extractable, p8Alg, usages, priv);
  }
  if (format === "jwk") {
    var jwk = keyData;
    if (KDF_KEY_NAMES[name]) {
      throw new WebCryptoError("webcrypto/not-supported", "importKey: " + name + " does not support the jwk key format");
    }
    if (jwk === null || typeof jwk !== "object" || _isArray(jwk)) {
      throw new WebCryptoError("webcrypto/data", "importKey jwk: keyData must be a JsonWebKey object");
    }
    /** @internal The JWK's own members, each read once, into a record with no prototype: the key-type
     *  and private-member tests below and the import that follows read this copy, so an accessor
     *  member cannot classify the key one way and import it as another.
     *  @guard-via guard.identifier.ownJwk */
    jwk = guard.identifier.ownJwk(jwk, _wcErrC, "webcrypto/data", "importKey jwk: keyData");
    var isSecret = !!SECRET_KEY_NAMES[name];
    var isPrivate = !isSecret && (_hasOwn(jwk, "d") || (jwk.kty === "AKP" && _hasOwn(jwk, "priv")));
    _checkUsages(usages, name, isSecret ? "secret" : (isPrivate ? "private" : "public"), _wcErrC, "webcrypto/syntax", "importKey jwk");
    _checkJwkMembers(jwk, name, extractable, usages);
    if (jwk.kty === "oct") {
      if (!isSecret) {
        throw new WebCryptoError("webcrypto/data", "importKey jwk: an oct JWK is a secret key, and " + _stringify(name) +
          " is not a secret-key algorithm");
      }
      var kbuf = _b64urlToBuf(jwk.k, "JWK oct key material", _secretImportMax(name));
      var a2, s2;
      try {
        _assertAesImportLen(name, kbuf.length);
        var jwkAlgMember = jwk.alg;
        a2 = _secretImportAlg(name, alg, kbuf, "importKey jwk");
        var wantAlg = _octJwkAlg(name, a2.hash, kbuf.length);
        if (jwkAlgMember !== undefined && wantAlg !== undefined && jwkAlgMember !== wantAlg) {
          throw new WebCryptoError("webcrypto/data", "importKey jwk: alg " + _stringify(jwkAlgMember) + " is not " +
            wantAlg + ", the JWK alg of this " + name + " key");
        }
        _requireAUsage(usages, "secret", _wcErrC, "webcrypto/syntax", "importKey jwk");
        s2 = _secretKeyOf(kbuf, a2);
      } finally { guard.secret.zeroize(kbuf, WebCryptoError, "webcrypto/operation", "the decoded JWK key material"); }
      return new CryptoKey("secret", extractable, a2, usages, s2);
    }
    if (isSecret) {
      throw new WebCryptoError("webcrypto/data", "importKey jwk: a " + name + " key is an oct JWK, and this one has kty " +
        _stringify(jwk.kty));
    }
    var asymAlgMember = jwk.alg;
    var ko = _nodeKey(function () { return isPrivate ? guard.crypto.privateKey({ key: jwk, format: "jwk" }) : guard.crypto.publicKey({ key: jwk, format: "jwk" }); }, "importKey jwk");
    var jwkAlg = _algFromImport(name, alg, ko);
    if (asymAlgMember !== undefined && !_asymJwkAlgAccepted(asymAlgMember, jwkAlg)) {
      throw new WebCryptoError("webcrypto/data", "importKey jwk: alg " + _stringify(asymAlgMember) + " does not name " +
        _stdName(name) + " with the requested parameters");
    }
    if (isPrivate) _requireAUsage(usages, "private", _wcErrC, "webcrypto/syntax", "importKey jwk");
    return new CryptoKey(isPrivate ? "private" : "public", extractable, jwkAlg, usages, ko);
  }
  throw new WebCryptoError("webcrypto/not-supported", "importKey: unsupported format " + _stringify(format));
};

/** @internal The import the operations that end in a key call (deriveKey, encapsulateKey,
 *  decapsulateKey), captured at load rather than read from the receiver. */
var _importKeyOp = SubtleCrypto.prototype.importKey;

/** @internal How a raw-format door reports. The subtle surface answers with the WebCrypto errors the
 *  WICG draft names (DataError, SyntaxError, NotSupportedError, OperationError); `pki.key` passes its
 *  own error factory and codes, and `wide` admits the `raw-private` form of the Edwards, Montgomery and
 *  NIST curves, which the draft does not define for WebCrypto. */
var SUBTLE_RAW = intrinsic.freeze({
  E: _wcErrC, data: "webcrypto/data", syntax: "webcrypto/syntax", unsupportedAlg: "webcrypto/not-supported",
  unsupportedFormat: "webcrypto/not-supported", noSeed: "webcrypto/operation", operation: "webcrypto/operation", wide: false,
});

var _OKP_RAW = intrinsic.assign(intrinsic.create(null), {
  "ED25519": { node: "ed25519", len: 32 }, "ED448": { node: "ed448", len: 57 },
  "X25519": { node: "x25519", len: 32 }, "X448": { node: "x448", len: 56 },
});
/** @internal FIPS 205 Table 2: n is 16, 24 or 32 octets at security category 128, 192 or 256. The
 *  public key is 2n octets (PK.seed || PK.root) and the private key 4n (RFC 9909 sec. 7). */
function _slhN(node) {
  if (intrinsic.stringIndexOf(node, "-128") !== -1) return 16;
  if (intrinsic.stringIndexOf(node, "-192") !== -1) return 24;
  return 32;
}

/** @internal The raw forms of one algorithm and their exact lengths, or null for an algorithm with
 *  none (RSA). `pub` is the `raw-public` length (RFC 9881 sec. 4, RFC 9935 sec. 4, RFC 9909 sec. 5,
 *  RFC 8410, and the uncompressed point of RFC 5480 sec. 2.2); `seed` is the `raw-seed` length (32
 *  for ML-DSA, the 64-octet (d, z) of FIPS 203 sec. 7.1 for ML-KEM); `priv` is the `raw-private`
 *  length. `alias` marks the algorithms WebCrypto already had, for which `raw` names `raw-public`. */
function _rawRow(name, namedCurve) {
  if (ML_DSA_NODE[name]) {
    var dsa = oid.mlDsaParams("id-" + ML_DSA_NODE[name]);
    return { family: "ML-DSA", node: ML_DSA_NODE[name], pub: dsa.pk, seed: dsa.seed };
  }
  if (ML_KEM_NODE[name]) {
    return { family: "ML-KEM", node: ML_KEM_NODE[name], pub: oid.kemParams("id-" + ML_KEM_NODE[name]).ek, seed: 64 };
  }
  if (SLH_DSA_NODE[name]) {
    var n = _slhN(SLH_DSA_NODE[name]);
    return { family: "SLH-DSA", node: SLH_DSA_NODE[name], pub: 2 * n, priv: 4 * n, webPrivate: true };
  }
  if (_OKP_RAW[name]) return { family: _stdName(name), node: _OKP_RAW[name].node, pub: _OKP_RAW[name].len, priv: _OKP_RAW[name].len, alias: true };
  if (name === "ECDSA" || name === "ECDH") {
    var w = typeof namedCurve === "string" ? CURVE_FIELD_BYTES[namedCurve] : undefined;
    return { family: name, node: "ec", ec: true, curve: w ? CURVE_NODE[namedCurve] : undefined,
      pub: w ? 1 + 2 * w : undefined, pubCompressed: w ? 1 + w : undefined, priv: w, alias: true };
  }
  return null;
}

/** @internal The `_rawRow` entry of `alg` and the exact length `format` (`raw-public`, `raw-seed` or
 *  `raw-private`) takes for it. An algorithm with no raw form, an elliptic-curve key that names no
 *  curve, and a format the algorithm does not have are refused with the policy's codes, before any
 *  key bytes are read. */
function _rawForm(format, alg, policy) {
  var E = policy.E, name = alg.name;
  var row = _rawRow(name, alg.namedCurve);
  if (row === null) throw E(policy.unsupportedAlg, "importKey " + format + ": " + _stringify(name) + " has no raw key form");
  var len = format === "raw-public" ? row.pub : (format === "raw-seed" ? row.seed : row.priv);
  if (format === "raw-private" && !row.webPrivate && !policy.wide) len = undefined;
  if (row.ec && row.curve === undefined) {
    throw E(policy.data, "importKey " + format + ": an " + name + " key names its curve in algorithm.namedCurve (P-256, P-384 or P-521)");
  }
  if (len === undefined) {
    throw E(policy.unsupportedFormat, "importKey: " + format + " is not a key format of " + row.family +
      (row.seed !== undefined ? "; its private key is a raw-seed" : ""));
  }
  return { row: row, len: len };
}

/** @internal The raw format importKey reads a key of the non-secret algorithm `alg` in: `raw`
 *  names `raw-public` for the algorithms that had a raw form before the modern formats, and the other
 *  raw formats name themselves. `raw-secret`, `raw` for any other algorithm, and a modern raw format
 *  of a secret-key algorithm are refused with webcrypto/not-supported. */
function _subtleRawFormat(format, alg) {
  var name = alg.name;
  if (SECRET_KEY_NAMES[name]) {
    throw new WebCryptoError("webcrypto/not-supported", "importKey: " + name + " does not support the " + format + " key format");
  }
  if (format === "raw-secret") {
    throw new WebCryptoError("webcrypto/not-supported", "importKey: raw-secret is a format of secret-key algorithms, and " + _stringify(name) + " is not one");
  }
  if (format === "raw") {
    var aliasRow = _rawRow(name, alg.namedCurve);
    if (aliasRow === null || !aliasRow.alias) {
      throw new WebCryptoError("webcrypto/not-supported", "importKey raw: unsupported public-key algorithm " + _stringify(name));
    }
    return "raw-public";
  }
  return format;
}
// @internal
/** @internal Import a key held as its bare bytes: `raw-public`, `raw-seed` or `raw-private`. The bytes
 *  name no parameter set, so the algorithm comes from `alg`. The caller's view is held to the exact
 *  length before anything is copied. They are then copied once, the copy is held to the same length,
 *  an elliptic-curve point to the RFC 5480 sec. 2.2 forms and an elliptic-curve scalar to [1, n - 1],
 *  and node reads that same copy. A private copy is cleared after the import. */
function importRawKey(format, keyData, alg, extractable, usages, policy) {
  var E = policy.E, name = alg.name;
  var form = _rawForm(format, alg, policy);
  var row = form.row, len = form.len;
  var isPrivate = format !== "raw-public";
  var list = _isArray(usages) ? _boundedUsages(usages, E, policy.syntax, "importKey " + format) : usages;
  _checkUsages(list, name, isPrivate ? "private" : "public", E, policy.syntax, "importKey " + format);
  var compressedOk = row.ec && !isPrivate && policy.wide;
  function checkLength(n) {
    if (n !== len && !(compressedOk && n === row.pubCompressed)) {
      throw E(policy.data, "importKey " + format + ": " + (row.ec ? name + " " + alg.namedCurve : _stdName(name)) +
        " takes " + len + " octets" + (compressedOk ? " (or " + row.pubCompressed + " as a compressed point)" : "") + ", got " + n);
    }
  }
  var view = guard.bytes.source(keyData, E, policy.data, "importKey " + format);
  checkLength(intrinsic.sizeOf(view));
  var bytes = guard.bytes.snapshot(view, E, policy.data, "importKey " + format);
  try {
    checkLength(intrinsic.sizeOf(bytes));
    if (row.ec && isPrivate) guard.crypto.ecScalar(bytes, row.curve, E, policy.data, "importKey raw-private: the " + name + " scalar");
    if (row.ec && !isPrivate) guard.crypto.ecPointForm(bytes, E, policy.data, "importKey " + format + ": the " + name + " point");
    var ko;
    try {
      ko = isPrivate
        ? guard.crypto.privateKey({ key: bytes, format: format, asymmetricKeyType: row.node, namedCurve: row.curve })
        : guard.crypto.publicKey({ key: bytes, format: "raw-public", asymmetricKeyType: row.node, namedCurve: row.curve });
    } catch (e) {
      throw E(policy.data, "importKey " + format + ": the " + name + " key material is malformed or internally inconsistent", e);
    }
    var rawAlg = _algFromImport(name, alg, ko);
    if (isPrivate) _requireAUsage(list, "private", E, policy.syntax, "importKey " + format);
    return new CryptoKey(isPrivate ? "private" : "public", extractable, rawAlg, list, ko);
  } finally {
    if (isPrivate) guard.secret.zeroize(bytes, WebCryptoError, "webcrypto/operation", "the raw private key copy");
  }
}

/** @internal Each inner set is asked whether it holds the key's own type, so it answers from its own
 * entries alone: a type naming an Object.prototype member would otherwise resolve to a truthy
 * inherited value and pass a key the algorithm does not accept. */
function _typeSet(names) {
  var t = intrinsic.create(null);
  _forEach(names, function (n) { t[n] = 1; });
  return t;
}
var IMPORT_KEY_TYPE = intrinsic.assign(intrinsic.create(null), {
  "RSASSA-PKCS1-V1_5": _typeSet(["rsa"]), "RSA-PSS": _typeSet(["rsa", "rsa-pss"]), "RSA-OAEP": _typeSet(["rsa"]),
  "ECDSA": _typeSet(["ec"]), "ECDH": _typeSet(["ec"]),
  "ED25519": _typeSet(["ed25519"]), "ED448": _typeSet(["ed448"]),
  "X25519": _typeSet(["x25519"]), "X448": _typeSet(["x448"]),
});
_forEach([ML_DSA_NODE, ML_KEM_NODE, SLH_DSA_NODE], function (m) {
  _forEach(_keys(m), function (webName) { IMPORT_KEY_TYPE[webName] = _typeSet([m[webName]]); });
});
function _algFromImport(name, alg, keyObject) {
  var wantType = IMPORT_KEY_TYPE[name];
  /** @internal The key's own family, read through the accessor captured at load. This is the check
   *  that binds the algorithm a caller named to the key they supplied, so reading it off the live
   *  prototype let a replaced accessor answer `"rsa"` for an Ed25519 key and the import accepted it
   *  as RSA-PSS. */
  var actualType = guard.crypto.keyTypeOf(keyObject);
  if (wantType && actualType && !wantType[actualType]) {
    throw new WebCryptoError("webcrypto/data", name + ": the imported key is a " + actualType +
      " key, which is not compatible with algorithm " + name);
  }
  if (name === "ECDSA" || name === "ECDH") {
    var actualCurve = _curveFromKey(keyObject);
    if (!actualCurve) {
      throw new WebCryptoError("webcrypto/not-supported", name + ": imported key uses an unsupported EC curve");
    }
    if (alg.namedCurve !== undefined && alg.namedCurve !== actualCurve) {
      throw new WebCryptoError("webcrypto/data", name + ": importKey namedCurve " + _stringify(alg.namedCurve) +
        " does not match the imported key's curve " + _stringify(actualCurve));
    }
    return { name: name, namedCurve: actualCurve };
  }
  if (name === "RSASSA-PKCS1-V1_5" || name === "RSA-PSS" || name === "RSA-OAEP") return _rsaAlgorithm(name, _hashObj(alg.hash, "importKey " + name), keyObject);
  if (name === "ED25519" || name === "ED448") return { name: _stdName(name) };
  return { name: alg.name };
}

function _curveFromKey(ko) {
  try {
    var jwk = guard.crypto.exportKey(ko, { format: "jwk" });
    var curves = guard.identifier.optionNames(CURVE_NODE);
    for (var k = 0; k < curves.length; k++) { if (jwk.crv === curves[k]) return curves[k]; }
  }
  catch (_e) { }
  return undefined;
}

/**
 * @primitive  pki.webcrypto.subtle
 * @signature  await pki.webcrypto.subtle.exportKey(format, key)
 * @since      0.1.0
 * @status     stable
 * @spec       W3C WebCrypto sec. subtlecrypto, FIPS 186-5, FIPS 203, FIPS 204, FIPS 205, RFC 8017, NIST SP 800-185
 * @related    pki.webcrypto.CryptoKey
 *
 * Export a `CryptoKey` to `spki` (public), `pkcs8` (private), `jwk`
 * (either), or `raw` (symmetric, or an uncompressed EC / OKP public
 * point). Throws unless the key was created `extractable`.
 *
 * `raw` is defined for public and secret keys only; asking for it on a private
 * key throws `webcrypto/not-supported` instead of answering with the public half.
 * This matters through `wrapKey`, which forwards the caller's format here: wrapping
 * a private key as `raw` would otherwise escrow the public key, and unwrapping it
 * returns a handle announcing `usages: ["sign"]` that cannot sign, with the private
 * key gone. Use `pkcs8` or `jwk` to serialize a private key.
 *
 * A private `jwk` round-trips as a private key for every algorithm, ML-DSA, ML-KEM
 * and SLH-DSA included: those are `kty: "AKP"` and carry the private half in `priv`
 * in place of the `d` an EC or OKP key uses.
 *
 * An algorithm missing a member its WebCrypto dictionary marks required is refused with
 * `webcrypto/syntax` when it is read: `hash` for RSA and HMAC keys and ECDSA signatures,
 * `iv` for AES-GCM and AES-CBC, `counter` and `length` for AES-CTR, `public` for ECDH,
 * X25519 and X448, and `hash`, `info` and `salt` for HKDF (`hash`, `iterations` and `salt`
 * for PBKDF2). Four members keep a default instead: `generateKey` makes a 2048-bit RSA key
 * with no `modulusLength` and uses 65537 with no `publicExponent`, an RSA-PSS signature with
 * no `saltLength` uses a salt the length of the digest, and `importKey` takes an EC key's
 * curve from the key when `namedCurve` is omitted. Members
 * are read from the algorithm object and its own prototype chain, never from
 * `Object.prototype`.
 *
 * `importKey` and `exportKey` also take the key formats of the WICG "Modern Algorithms in
 * the Web Cryptography API" draft. `raw-public` is the bare public key of every
 * asymmetric algorithm: the ML-DSA, ML-KEM and SLH-DSA public key, the Ed25519, Ed448,
 * X25519 and X448 point, and the uncompressed EC point. For Ed25519, Ed448, X25519, X448,
 * ECDSA and ECDH it is the same format as `raw`, and `raw` stays unsupported for ML-DSA,
 * ML-KEM and SLH-DSA. `raw-seed` is the 32-octet ML-DSA seed or the 64-octet ML-KEM seed
 * (FIPS 203 sec. 7.1). `raw-private` is the 4n-octet SLH-DSA private key (RFC 9909 sec. 7).
 * `raw-secret` is the same format as `raw` for the secret-key algorithms. A wrong length is
 * `webcrypto/data`, and it is checked before the key bytes are copied. Exporting `raw-seed`
 * from a key imported from the expandedKey form throws `webcrypto/operation`, since the
 * seed cannot be recovered from it.
 *
 * `wrapKey` with AES-KW and the `jwk` format pads the JSON text of the JWK with trailing
 * spaces to a multiple of 8 octets, as node's WebCrypto does, and `unwrapKey` reads the
 * padded JSON. Another format under AES-KW must already be a multiple of 8 octets of at
 * least 16, or `wrapKey` throws `webcrypto/operation`. `unwrapKey` refuses a wrapped key
 * longer than the format can hold with `webcrypto/data` before it decrypts anything. For
 * `raw`, `raw-secret`, `raw-public`, `raw-seed` and `raw-private` the plaintext bound is the
 * exact or largest length the unwrapped-key algorithm imports in that format, for `pkcs8`
 * and `spki` it is the 16 MiB DER cap, and for `jwk` the JSON cap; AES-KW adds 8 octets to
 * the bound, AES-GCM and AES-CBC 16 and AES-CTR none, and under RSA-OAEP the bound is the
 * modulus length. A `raw` or `raw-secret` HMAC or key-derivation key has no length bound. A
 * format `importKey` does not take, or a raw format it does not take for the unwrapped-key
 * algorithm, is refused before decryption with the code `importKey` gives:
 * `webcrypto/not-supported`, or `webcrypto/data` for an ECDSA or ECDH key that names no curve.
 *
 * `generateKey`, every `importKey` format, `deriveKey`, `unwrapKey`, `encapsulateKey` and
 * `decapsulateKey` accept only the usages the algorithm admits for the key type, and another
 * usage is `webcrypto/syntax`. HMAC, KMAC128 and KMAC256 keys admit `sign` and `verify`;
 * AES-GCM, AES-CBC and AES-CTR keys admit `encrypt`, `decrypt`, `wrapKey` and `unwrapKey`;
 * AES-KW keys admit `wrapKey` and `unwrapKey`; HKDF, PBKDF2 and X963KDF keys admit
 * `deriveKey` and `deriveBits`. For RSASSA-PKCS1-v1_5, RSA-PSS, ECDSA, Ed25519, Ed448,
 * ML-DSA and SLH-DSA a private key admits `sign` and a public key `verify`. For RSA-OAEP a
 * private key admits `decrypt` and `unwrapKey` and a public key `encrypt` and `wrapKey`. For
 * ECDH, X25519 and X448 a private key admits `deriveKey` and `deriveBits` and a public key
 * admits no usage. For ML-KEM a private key admits `decapsulateKey` and `decapsulateBits` and
 * a public key `encapsulateKey` and `encapsulateBits`. `generateKey` takes the union of the
 * two halves and gives each half its own.
 *
 * `importKey` sets `extractable` from its argument for every key type, a public key
 * included. A private or secret key imported with an empty usage list is `webcrypto/syntax`;
 * a public key may carry none. `generateKey` also throws `webcrypto/syntax` for a secret key
 * with no usages, and for a key pair whose usage list names no usage of the private key
 * (`sign`, `decrypt`, `unwrapKey`, `deriveKey`, `deriveBits`, `decapsulateKey` or
 * `decapsulateBits`). A JWK whose `kty` is not `oct` is `webcrypto/data` for AES, HMAC
 * and KMAC, and an `oct` JWK is `webcrypto/data` for an asymmetric algorithm. HKDF,
 * PBKDF2 and X963KDF keys import from `raw` and `raw-secret` only, with `extractable` false
 * (`true` is `webcrypto/syntax`), and `jwk` import or export of one is
 * `webcrypto/not-supported`.
 *
 * A `jwk` import checks the JWK's `use`, `key_ops` and `ext` for every algorithm. When the
 * import requests at least one usage, a `use` other than `sig` for a signature or MAC
 * algorithm, or other than `enc` for an encryption, key-wrapping, key-agreement or
 * key-encapsulation algorithm, is `webcrypto/data`. So is a `key_ops` that is not an
 * array of distinct strings, holds more than 32 members, or leaves out a requested usage,
 * and an `ext` that is not a boolean or is `false` while `extractable` is true. A `jwk`
 * export carries `key_ops` (the key's usages) and `ext`. An HMAC JWK carries `alg` `HS1`,
 * `HS256`, `HS384` or `HS512` for its hash, and an AES JWK carries `A128GCM`, `A256KW` and
 * the like for its length and mode; an import whose `alg` names another is
 * `webcrypto/data`.
 *
 * An HMAC key imported as `raw`, `raw-secret` or `jwk` holds at least one octet, and an
 * `algorithm.length` must lie in the key's last octet (above the bit count less 8, at
 * most the bit count); either violation is `webcrypto/data`. A length that ends inside
 * the last octet keeps the first `length` bits of the key: the remaining low bits of that
 * octet are cleared, in the signing key and in its export, and the caller's bytes are not
 * written. `generateKey` takes an HMAC `length` that ends inside an octet the same way. A
 * zero HMAC `length` is `webcrypto/operation` at `generateKey` and `webcrypto/syntax` at
 * `deriveKey`, and `deriveKey` hands any other length to the key-derivation algorithm,
 * which refuses one that is not a multiple of 8 with `webcrypto/operation`. An HMAC
 * `length` above 2147483647 bits is `webcrypto/operation` at both, before any key octet is
 * drawn or derived.
 *
 * `deriveKey` derives a secret key only (AES, HMAC, KMAC, HKDF, PBKDF2 or X963KDF); another
 * derived-key algorithm is `webcrypto/not-supported`. It checks the derived key's length, its
 * usages, a non-empty usage list and, for a KDF key, `extractable` false before it runs the
 * key-derivation function, so a refused target costs no derivation. An HKDF, PBKDF2 or
 * X963KDF target has no length (W3C WebCrypto secs. 33.4.3 and 34.4.3, "Get key length":
 * "Return null."): a `length` on it is not read, an ECDH or X25519 base keys the KDF key with
 * the whole shared secret, and an HKDF or PBKDF2 base refuses with `webcrypto/operation`.
 * Releases before 0.9.14 read that `length`, so a key derived that way then held only its first
 * bits; to derive the same key now, call `deriveBits` at that length and `importKey` the result
 * as the KDF key.
 *
 * `KMAC128` and `KMAC256` (NIST SP 800-185 sec. 4) are secret-key algorithms with the
 * shape of the WICG draft. `generateKey` makes a 128-bit or 256-bit key unless `length`
 * names another multiple of 8 from 32 to 4096 bits. `deriveKey` takes the same lengths and
 * the same default, and refuses another length with `webcrypto/operation` before it derives
 * anything. A key imported as `raw`,
 * `raw-secret` or `jwk` holds 4 to 512 octets, and a stated `length` must equal its bit
 * count; a JWK exports with `alg` `K128` or `K256`, and an import whose `alg` names the
 * other variant is refused. Either violation is `webcrypto/data`. `sign` and `verify`
 * take `{ name, outputLength, customization }`: `outputLength` is in bits, required, a
 * multiple of 8 and at least 32 (SP 800-185 sec. 8.4.2), and `customization` is an
 * optional BufferSource of at most 512 octets. An outputLength below 32 bits, past the
 * KMAC limit or not a multiple of 8, and an oversize customization, are
 * `webcrypto/operation`. The tag is computed at `outputLength` and never truncated. These
 * algorithms run on `crypto.createMac` and print no Node.js experimental-feature warning.
 *
 * `encapsulateKey(algorithm, encapsulationKey, sharedKeyAlgorithm, extractable, usages)` and
 * `decapsulateKey(algorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable,
 * usages)` are the ML-KEM operations of the WICG draft. They need a key carrying the
 * `encapsulateKey` or `decapsulateKey` usage (`webcrypto/invalid-access` otherwise) and import
 * the 32-octet shared secret as a `raw-secret` key of `sharedKeyAlgorithm`, so the import's
 * algorithm and usage checks apply. `encapsulateKey` returns `{ sharedKey, ciphertext }` and
 * `decapsulateKey` returns the key. A ciphertext of the wrong length is
 * `webcrypto/bad-kem-ciphertext` here and at `decapsulateBits` (FIPS 203 sec. 7.3).
 *
 * Every elliptic-curve import refuses a point in the hybrid form 0x06 / 0x07 (RFC 5480
 * sec. 2.2) and a private scalar outside [1, n - 1] (SEC 1 v2 sec. 3.2), and an ML-DSA
 * or ML-KEM PKCS#8 must carry the seed, expandedKey or both CHOICE of RFC 9881 sec. 6 /
 * RFC 9935 sec. 6, each with `webcrypto/data`.
 *
 * @example
 *   var keyPair = await pki.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
 *   var spki = await pki.webcrypto.subtle.exportKey("spki", keyPair.publicKey);
 *   var mlkem = await pki.webcrypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
 *   var seed = await pki.webcrypto.subtle.exportKey("raw-seed", mlkem.privateKey);
 */
SubtleCrypto.prototype.exportKey = async function exportKey(format, key) {
  format = _formatArg(format);
  _requireOwnKey(key, "exportKey");
  if (!key.extractable) throw new WebCryptoError("webcrypto/invalid-access", "key is not extractable");
  if (format === "jwk") {
    var algName = key.algorithm ? key.algorithm.name : undefined;
    if (typeof algName === "string" && KDF_KEY_NAMES[algName]) {
      throw new WebCryptoError("webcrypto/not-supported", "exportKey: " + algName + " does not support the jwk key format");
    }
    var jwkOut = guard.crypto.exportKey(key._handle, { format: "jwk" });
    if (typeof algName === "string" && guard.crypto.keyKindOf(key._handle) === "secret") {
      var octAlg = _octJwkAlg(algName, key.algorithm.hash, guard.crypto.secretKeySize(key._handle));
      if (octAlg !== undefined) jwkOut.alg = octAlg;
    } else if (typeof algName === "string") {
      var asymAlg = _asymJwkAlg(algName, key.algorithm.hash);
      if (asymAlg !== undefined) jwkOut.alg = asymAlg;
    }
    jwkOut.key_ops = intrinsic.copyList(key.usages);
    jwkOut.ext = key.extractable;
    return jwkOut;
  }
  /** @internal The kind is the one the key material has. The `type` property is writable and can be an
   *  own getter, so a private key answering "public" or "secret" took the export path of a kind it is
   *  not. */
  var kind = guard.crypto.keyKindOf(key._handle);
  if (kind === "secret") {
    return _withSecretBytes(key, function (raw) {
      if (format === "raw" || format === "raw-secret") return _toArrayBuffer(raw);
      throw new WebCryptoError("webcrypto/not-supported", "exportKey: secret keys support 'raw' / 'raw-secret' / 'jwk' only");
    });
  }
  if (format === "spki") return _toArrayBuffer(guard.crypto.exportKey(key._handle, { format: "der", type: "spki" }));
  if (format === "pkcs8") {
    /** @internal The ArrayBuffer returned is a copy, so node's DER export is cleared here. */
    var p8 = guard.crypto.exportKey(key._handle, { format: "der", type: "pkcs8" });
    try { return _toArrayBuffer(p8); }
    finally { guard.secret.zeroize(p8, WebCryptoError, "webcrypto/operation", "the PKCS#8 export of the key"); }
  }
  if (format === "raw") {
    if (kind !== "public") {
      throw new WebCryptoError("webcrypto/not-supported",
        "exportKey: 'raw' is defined for public and secret keys only -- a " + kind +
        " key has no raw serialization; use 'pkcs8' or 'jwk'");
    }
    var aliasRow = _rawExportRow(key._handle);
    if (aliasRow === null || !aliasRow.alias) {
      throw new WebCryptoError("webcrypto/not-supported", "exportKey raw: unsupported key type " +
        _stringify(guard.crypto.keyTypeOf(key._handle)) + "; use raw-public");
    }
    return _toArrayBuffer(_exportRaw(key, "raw-public", SUBTLE_RAW));
  }
  if (format === "raw-public" || format === "raw-seed" || format === "raw-private") {
    var out = _exportRaw(key, format, SUBTLE_RAW);
    try { return _toArrayBuffer(out); }
    finally { if (format !== "raw-public") guard.secret.zeroize(out, WebCryptoError, "webcrypto/operation", "the raw private key export"); }
  }
  throw new WebCryptoError("webcrypto/not-supported", "exportKey: unsupported format " + _stringify(format));
};

/** @internal The raw forms a key holds, read from node's key type. */
function _rawExportRow(handle) {
  var t = guard.crypto.keyTypeOf(handle);
  if (typeof t !== "string") return null;
  if (intrinsic.stringIndexOf(t, "ml-dsa-") === 0) return { family: "ML-DSA", seed: true };
  if (intrinsic.stringIndexOf(t, "ml-kem-") === 0) return { family: "ML-KEM", seed: true };
  if (intrinsic.stringIndexOf(t, "slh-dsa-") === 0) return { family: "SLH-DSA", priv: true, webPrivate: true };
  if (t === "ed25519" || t === "ed448" || t === "x25519" || t === "x448" || t === "ec") return { family: t, priv: true, alias: true };
  return null;
}

/** @internal Export the bare bytes of one of this engine's own keys. `raw-public` asks for a public
 *  key and the two private formats for a private one, from the kind of the key material. An elliptic-
 *  curve point is written uncompressed (RFC 5480 sec. 2.2). */
function _exportRaw(key, format, policy) {
  return _exportRawHandle(key._handle, key.algorithm && key.algorithm.name, format, policy);
}

/** @internal Export the bare bytes a KeyObject holds, under the raw-format policy `policy`. `label`
 *  names the algorithm in a refusal. */
function _exportRawHandle(handle, label, format, policy) {
  var E = policy.E;
  var type = guard.crypto.keyKindOf(handle);
  var wantPublic = format === "raw-public";
  if (wantPublic ? type !== "public" : type !== "private") {
    throw new WebCryptoError("webcrypto/invalid-access", "exportKey " + format + ": the key must be a " +
      (wantPublic ? "public" : "private") + " key, and this one is " + _stringify(type));
  }
  var row = _rawExportRow(handle);
  if (row === null) throw E(policy.unsupportedAlg, "exportKey " + format + ": " + _stringify(label) + " has no raw key form");
  if ((format === "raw-seed" && !row.seed) || (format === "raw-private" && !(row.priv && (row.webPrivate || policy.wide)))) {
    throw E(policy.unsupportedFormat, "exportKey: " + format + " is not a key format of " + row.family +
      (row.seed ? "; its private key is exported as raw-seed" : ""));
  }
  try {
    return guard.crypto.exportKey(handle, { format: format });
  } catch (e) {
    if (format === "raw-seed") {
      throw E(policy.noSeed, "exportKey raw-seed: the key holds no seed. It was imported from the expandedKey form, " +
        "from which the seed cannot be recovered (RFC 9935 sec. 7, RFC 9881 sec. 8.1)", e);
    }
    throw E(policy.operation, "exportKey " + format + ": the key material could not be exported", e);
  }
}

// @internal
/** @internal `pki.key`'s raw export, under the caller's policy, which admits the curves' `raw-private`.
 *  Every key is exported by the same policy. One of this engine's own keys is exported directly. A key
 *  from node's WebCrypto is exported as PKCS#8 or SubjectPublicKeyInfo, which node's WebCrypto writes
 *  for every algorithm, read into a KeyObject, and exported from that; the PKCS#8 bytes are cleared
 *  afterward. Node's WebCrypto has no `raw-private` for Ed25519, Ed448, X25519, X448 or the NIST
 *  curves. A key from another copy of this engine is exported from the KeyObject it holds. Any other
 *  key is refused by `exportAnyKey`. */
async function exportRawKey(key, format, policy, foreignCode) {
  if (_isOwnKey(key)) {
    if (!key.extractable) throw new WebCryptoError("webcrypto/invalid-access", "key is not extractable");
    return _exportRaw(key, format, policy);
  }
  var E = policy.E;
  var nativeKind = guard.crypto.cryptoKeyKindOf(key);
  if (nativeKind === "private" || nativeKind === "public") {
    var isPrivate = nativeKind === "private";
    var der = await exportAnyKey(key, E, foreignCode, isPrivate ? "pkcs8" : "spki");
    var ko;
    try {
      ko = isPrivate ? guard.crypto.privateKey({ key: der, format: "der", type: "pkcs8" })
        : guard.crypto.publicKey({ key: der, format: "der", type: "spki" });
    } catch (e) {
      throw E(foreignCode, "the CryptoKey comes from a different WebCrypto implementation and its " +
        (isPrivate ? "PKCS#8" : "SubjectPublicKeyInfo") + " export could not be read", e);
    } finally {
      if (isPrivate) guard.secret.zeroize(der, WebCryptoError, "webcrypto/operation", "the PKCS#8 export of the key");
    }
    return _exportRawHandle(ko, guard.crypto.keyTypeOf(ko), format, policy);
  }
  var handle = nativeKind === undefined ? _stableHandle(key) : undefined;
  if (guard.crypto.isKeyObject(handle) && key.extractable === true) {
    return _exportRawHandle(handle, guard.crypto.keyTypeOf(handle), format, policy);
  }
  return exportAnyKey(key, E, foreignCode, format);
}


/**
 * @primitive  pki.webcrypto
 * @signature  pki.webcrypto.getRandomValues(typedArray) / pki.webcrypto.subtle
 * @since      0.1.0
 * @status     stable
 * @spec       W3C WebCrypto
 * @related    pki.webcrypto.subtle
 *
 * A ready `Crypto` instance (the shape of `globalThis.crypto`) exposing
 * `getRandomValues`, `randomUUID`, and `subtle`. Construct additional
 * instances with `new pki.webcrypto.Crypto()`.
 *
 * @example
 *   var iv = pki.webcrypto.getRandomValues(new Uint8Array(12));
 */
function Crypto() {
  this.subtle = new SubtleCrypto();
}

Crypto.prototype.getRandomValues = function getRandomValues(typedArray) {
  if (!_isView(typedArray) || _types.isFloat32Array(typedArray) || _types.isFloat64Array(typedArray) || _types.isDataView(typedArray)) {
    throw new WebCryptoError("webcrypto/data", "getRandomValues: expected an integer TypedArray");
  }
  var out = guard.bytes.outputView(typedArray, WebCryptoError, "webcrypto/data", "getRandomValues");
  if (out.length > MAX_RANDOM_BYTES) {
    throw new WebCryptoError("webcrypto/data", "getRandomValues: byteLength exceeds " + MAX_RANDOM_BYTES);
  }
  guard.crypto.randomFill(out);
  return typedArray;
};

Crypto.prototype.randomUUID = function randomUUID() { return guard.crypto.randomUUID(); };

function decompressEcPoint(sec1Compressed, nodeCurve, E, code) {
  var head = sec1Compressed[0];
  if (head !== 0x02 && head !== 0x03) throw E(code, "EC point de-compression expects a compressed SEC1 point (0x02/0x03)");
  try {
    return guard.crypto.ecConvertPoint(sec1Compressed, nodeCurve, "uncompressed");
  } catch (e) {
    throw E(code, "EC point is not on curve " + nodeCurve + " (de-compression failed)", e);
  }
}

var _crypto = new Crypto();
var _EXPORT_FORMAT = _assign(_create(null), { "private": "pkcs8", "public": "spki", "secret": "raw" });

// @internal
function isCryptoKeyLike(x) {
  return !!x && typeof x === "object" && typeof x.type === "string" &&
    typeof x.extractable === "boolean" && !!x.algorithm && typeof x.algorithm === "object" &&
    typeof x.algorithm.name === "string" && _isArray(x.usages);
}

/** @internal Whether a CryptoKey is "public", "private" or "secret", taken from the key material and
 *  never from its `type` property, which this engine's key holds as a writable field and which any key
 *  can shadow with an own getter. Node's own CryptoKey answers through the accessor captured at load.
 *  This engine's key, and one made by another copy of it, answers through the KeyObject it holds in a
 *  non-writable `_handle`. Anything else, including an object whose `_handle` is a getter or is
 *  inherited, answers `undefined`. */
function keyKindOf(key) {
  var nativeKind = guard.crypto.cryptoKeyKindOf(key);
  if (nativeKind !== undefined) return nativeKind;
  return guard.crypto.keyKindOf(_stableHandle(key));
}

// @internal
/** @internal `want` names the WebCrypto export format, defaulting to the DER one the key's type
 * calls for. A key from another implementation can be reached three ways, and which of them works
 * is a property of the key rather than of the format asked for, so every format is exported
 * through the same three; a format that went straight to this engine's `exportKey` would refuse a
 * key this engine did not make while the others returned it. A JWK is an object rather than
 * bytes, so only the byte formats are wrapped. */
function exportAnyKey(key, E, code, want) {
  /** @internal The key's kind comes from its key material, read once: node's own CryptoKey through
   *  the accessor captured at load, and a key holding a KeyObject in a non-writable `_handle` through
   *  that KeyObject, which is read here once and is the one exported below. A `_handle` getter reads
   *  as no KeyObject. The `type` property is never consulted. A getter
   *  answering "private" where a PEM label was chosen and "public" where the bytes were put a public
   *  key inside a `PRIVATE KEY` block. */
  var nativeKind = guard.crypto.cryptoKeyKindOf(key);
  var own = nativeKind === undefined && _isOwnKey(key);
  var handle = nativeKind === undefined && !own ? _stableHandle(key) : undefined;
  var keyType = nativeKind !== undefined ? nativeKind : own ? keyKindOf(key) : guard.crypto.keyKindOf(handle);
  var known = _EXPORT_FORMAT[keyType] !== undefined;
  var format = want || _EXPORT_FORMAT[keyType];
  /** @internal A key with no readable kind is refused: here when it is this engine's, no object at all,
   *  or declares no usable type, and otherwise by the steps below, which name why its key material
   *  cannot be reached. The declared `type` chooses only which of the two refusals is reported. */
  var declared = !known && !own && key !== null && typeof key === "object" ? key.type : undefined;
  if (!known && (typeof declared !== "string" || _EXPORT_FORMAT[declared] === undefined)) {
    throw E(code, "a CryptoKey with a private, public, or secret type is required");
  }
  var asJwk = format === "jwk";
  /** @internal A Buffer the export produced is returned as it is, and an ArrayBuffer is wrapped without
   *  a copy: a copy of a private key's export would leave the export itself uncleared. */
  function wrap(b) { return asJwk || intrinsic.isBuffer(b) ? b : _bufferFrom(b); }
  if (own) {
    return _resolve(_Promise)
      .then(function () { return _crypto.subtle.exportKey(format, key); })
      .then(wrap);
  }
  if (!key.extractable) {
    throw E(code, "the CryptoKey comes from a different WebCrypto implementation and is not extractable, so its key material cannot be reached; import it through pki.webcrypto.subtle, or pass the key as DER");
  }
  if (guard.crypto.isKeyObject(handle)) {
    /** @internal The JWK carries the key's usages and extractability as `key_ops` and `ext`, as an
     *  export through this engine's `exportKey` does; the usages are read here, once. */
    var keyOps = asJwk ? _foreignKeyOps(key, E, code, "exportKey jwk") : undefined;
    var foreignAlg = asJwk ? key.algorithm : undefined;
    var foreignName = foreignAlg !== null && typeof foreignAlg === "object" ? foreignAlg.name : undefined;
    var foreignHash = typeof foreignName === "string" ? foreignAlg.hash : undefined;
    return _resolve(_Promise).then(function () {
      if (asJwk) {
        var jwkOut = guard.crypto.exportKey(handle, { format: "jwk" });
        /** @internal The `alg` comes from the algorithm the key states, and is written only where the
         *  exported key material has that algorithm's key type. */
        var namedKty = typeof foreignName === "string" ? NAMED_JWK_ALG[foreignName] : undefined;
        var statedAlg = typeof foreignName === "string" ? _asymJwkAlg(foreignName, foreignHash) : undefined;
        if (statedAlg !== undefined && jwkOut.kty === (namedKty || "RSA") &&
            (namedKty !== "OKP" || jwkOut.crv === foreignName) && (namedKty !== "AKP" || jwkOut.alg === foreignName)) {
          jwkOut.alg = statedAlg;
        }
        jwkOut.key_ops = keyOps;
        jwkOut.ext = true;
        return jwkOut;
      }
      if (format === "raw") return guard.crypto.exportKey(handle);
      if (format === "raw-public" || format === "raw-private" || format === "raw-seed") return guard.crypto.exportKey(handle, { format: format });
      return guard.crypto.exportKey(handle, { format: "der", type: format });
    }).then(wrap, function (e) {
      throw E(code, "the CryptoKey comes from a different copy of this WebCrypto engine and its key material could not be read; import it through pki.webcrypto.subtle, or pass the key as DER", e);
    });
  }
  var notExported = "the CryptoKey comes from a different WebCrypto implementation and could not be exported for re-import; import it through pki.webcrypto.subtle, or pass the key as DER";
  if (!known) throw E(code, notExported);
  return _resolve(_Promise)
    .then(function () { return guard.crypto.nodeExportKey(format, key); })
    .then(wrap, function (e) { throw E(code, notExported, e); });
}

// @internal
/** @internal The DER SubjectPublicKeyInfo of a public key this engine made, whether or not the key is
 *  extractable. A public key's SubjectPublicKeyInfo is public material, so a caller holding a public
 *  JWK with `ext: false` imports it non-extractable and reads its SubjectPublicKeyInfo here. The kind
 *  comes from the key material; a private or secret key, or a key this engine did not make, is
 *  `webcrypto/invalid-access`. */
function publicSpki(key) {
  _requireOwnKey(key, "publicSpki");
  if (guard.crypto.keyKindOf(key._handle) !== "public") {
    throw new WebCryptoError("webcrypto/invalid-access", "publicSpki: the key is not a public key");
  }
  return guard.crypto.exportKey(key._handle, { format: "der", type: "spki" });
}

// @internal
function adoptKey(key, importParams, usages, E, code) {
  if (_isOwnKey(key)) return _resolve(_Promise, key);
  var held = _foreignKeyOps(key, E, code, "adopting the CryptoKey");
  for (var i = 0; i < usages.length; i++) {
    if (_indexOf(held, usages[i]) === -1) {
      throw E(code, "the CryptoKey is not permitted for '" + usages[i] + "' (usages: " + _join(held, ",") + ")");
    }
  }
  /** @internal One kind, from the key material, names both the export format and the import format. A
   *  key with no readable kind leaves it undefined, and the export refuses that key. */
  var format = _EXPORT_FORMAT[keyKindOf(key)];
  return _resolve(_Promise)
    .then(function () { return exportAnyKey(key, E, code, format); })
    .then(function (der) {
      return _crypto.subtle.importKey(format, der, importParams || key.algorithm, false, usages);
    });
}

module.exports = {
  webcrypto:     _crypto,
  Crypto:        Crypto,
  SubtleCrypto:  SubtleCrypto,
  CryptoKey:     CryptoKey,
  WebCryptoError: WebCryptoError,
  decompressEcPoint: decompressEcPoint,
  isCryptoKeyLike: isCryptoKeyLike,
  keyKindOf:     keyKindOf,   // @internal
  exportAnyKey:  exportAnyKey,
  publicSpki:    publicSpki,   // @internal
  JWK_KEY_OPS_MAX: JWK_KEY_OPS_MAX,   // @internal
  algorithmMembers: _algorithmMembers,   // @internal
  adoptKey:      adoptKey,
  importRawKey:  function (format, keyData, algorithm, extractable, usages, policy) {   // @internal
    return importRawKey(format, keyData, _normalizeAlg(algorithm, "importKey", "rawKey"), extractable, usages, policy);
  },
  exportRawKey:  exportRawKey,   // @internal
  allowedUsages: function (algorithm, kind) {   // @internal
    var list = allowedUsages(_normalizeAlg(algorithm, "importKey", "nameOnly").name, kind);
    return list === undefined ? undefined : intrinsic.copyList(list);
  },
};
