// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal
// @primitive pki.cms.encrypt block live in cms-verify.js, which re-exports this function (the

var asn1 = require("./asn1-der");
var pkiBuild = require("./pki-build");
var oid = require("./oid");
var x509 = require("./schema-x509");
var schemaCms = require("./schema-cms");
var webcrypto = require("./webcrypto");
var frameworkError = require("./framework-error");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
/** @internal The append every list here is built with: `push` stores at the index and a store
 *  consults a setter inherited there. These lists become a recipient info and the key-derivation
 *  input beside it. */
var _push = intrinsic.append;
var pbes2 = require("./pbes2");
var compositeKem = require("./composite-kem");
var b = asn1.build;
var subtle = webcrypto.webcrypto.subtle;
var pkix = require("./schema-pkix");
var CmsError = frameworkError.CmsError;
var _KU_NS = pkix.makeNS("cms", CmsError, oid);
var WRAP_KEK_LENGTHS = schemaCms.WRAP_KEK_LENGTHS;

function O(n) { return oid.byName(n); }
function _err(code, message, cause) { return new CmsError(code, message, cause); }

function _algId(name, shape) { return shape === "null" ? b.sequence([b.oid(O(name)), b.nullValue()]) : b.sequence([b.oid(O(name))]); }

/** @internal One DER `Attribute` TLV read as the `{ type, values }` record the shared attribute
 *  policies take. A TLV that does not decode as an attribute reads as a record naming no type, so
 *  the policy passes over it and the structural refusal stays with the decoder that owns it. */
function _attrRecordOf(tlv) {
  var node;
  try { node = asn1.decode(tlv); }
  catch (_e) { return { type: null, values: [] }; }
  if (!node.children || node.children.length !== 2 || !node.children[1].children) return { type: null, values: [] };
  var type;
  try { type = asn1.read.oid(node.children[0]); }
  catch (_e2) { return { type: null, values: [] }; }
  return { type: type, values: intrinsic.map(node.children[1].children, function (v) { return v.bytes; }) };
}

function _normCertDer(cert, what) {
  if (guard.bytes.isByteSource(cert)) return guard.bytes.snapshotSource(cert, CmsError, "cms/bad-input", what || "a certificate");
  if (typeof cert === "string") { try { return x509.pemDecode(cert); } catch (e) { throw _err("cms/bad-input", (what || "a certificate") + " PEM could not be decoded", e); } }
  throw _err("cms/bad-input", (what || "a certificate") + " must be a DER Buffer, Uint8Array, or PEM string");
}

var CONTENT_ALGS = intrinsic.assign(intrinsic.create(null), {
  "aes-128-gcm": { oid: "aes128-GCM", keyBits: 128, aead: true },
  "aes-192-gcm": { oid: "aes192-GCM", keyBits: 192, aead: true },
  "aes-256-gcm": { oid: "aes256-GCM", keyBits: 256, aead: true },
  "aes-128-cbc": { oid: "aes128-CBC", keyBits: 128, aead: false },
  "aes-192-cbc": { oid: "aes192-CBC", keyBits: 192, aead: false },
  "aes-256-cbc": { oid: "aes256-CBC", keyBits: 256, aead: false },
});

function _wrapOidForKek(keyBytes) {
  if (keyBytes === 16) return "aes128-wrap";
  if (keyBytes === 24) return "aes192-wrap";
  if (keyBytes === 32) return "aes256-wrap";
  throw _err("cms/bad-input", "no AES key-wrap algorithm for a " + keyBytes + "-octet key-encryption key");
}

function _gcmParams(nonce, icvLen) {
  var kids = [b.octetString(nonce)];
  if (icvLen !== 12) _push(kids,b.integer(BigInt(icvLen)));
  return b.sequence(kids);
}

function _assertKeyIdentifier(form) {
  if (form != null && form !== "issuerAndSerial" && form !== "issuerAndSerialNumber" && form !== "subjectKeyIdentifier") {
    throw _err("cms/bad-input", "unsupported keyIdentifier " + guard.text.showValue(form) + " (use \"issuerAndSerial\" or \"subjectKeyIdentifier\")");
  }
}
function _rid(cert, form) {
  _assertKeyIdentifier(form);
  if (form === "subjectKeyIdentifier") {
    var ski = _skiOf(cert);
    if (!ski) throw _err("cms/bad-input", "keyIdentifier: \"subjectKeyIdentifier\" requires the recipient certificate to carry a subjectKeyIdentifier extension");
    return { node: b.contextPrimitive(0, ski), riVersion: 2 };
  }
  return { node: _issuerAndSerial(cert), riVersion: 0 };
}
/** @internal The IssuerAndSerialNumber naming a recipient certificate. The issuer Name is written into
 *  this message, so a control character in it is refused as in any Name a builder writes
 *  (CVE-2009-2408). */
function _issuerAndSerial(cert) {
  return b.sequence([b.raw(guard.name.assertIssuableName(cert.issuer.bytes, _err, "cms/bad-name",
    "the recipient certificate's issuer, which the recipient identifier names")), b.integer(cert.serialNumber)]);
}
function _skiOf(cert) {
  var exts = cert.extensions || [];
  for (var i = 0; i < exts.length; i++) if (exts[i].name === "subjectKeyIdentifier" && exts[i].value != null) {
    try { return asn1.read.octetString(asn1.decode(exts[i].value)); } catch (e) { throw _err("cms/bad-input", "the certificate's subjectKeyIdentifier extension is malformed", e); }
  }
  return null;
}

function _assertKeyUsage(cert, bitName, arm) {
  var ku = pkix.keyUsageOf(_KU_NS, cert, _err, "cms/bad-input", "recipient certificate's");
  if (ku && ku[bitName] !== true) throw _err("cms/bad-key-usage", "the " + arm + " recipient certificate's keyUsage does not assert " + bitName);
}

var OAEP_HASH = intrinsic.assign(intrinsic.create(null), { sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" });
function _oaepParams(hashName) {
  var hAlg = _algId(hashName, "null");
  var mgf = b.sequence([b.oid(O("mgf1")), hAlg]);
  return b.sequence([b.explicit(0, hAlg), b.explicit(1, mgf)]);
}
async function _buildKtri(cek, cert, opts) {
  _assertKeyUsage(cert, "keyEncipherment", "ktri");
  var hashName = opts.oaepHash || "sha256";
  if (!OAEP_HASH[guard.text.keyOf(hashName)]) throw _err("cms/bad-input", "unsupported oaepHash " + guard.text.showValue(hashName));
  var pub = await subtle.importKey("spki", cert.subjectPublicKeyInfo.bytes, { name: "RSA-OAEP", hash: OAEP_HASH[hashName] }, false, ["encrypt"]);
  var encryptedKey = Buffer.from(await subtle.encrypt({ name: "RSA-OAEP" }, pub, cek));
  var rid = _rid(cert, opts.keyIdentifier);
  var keyEncAlg = b.sequence([b.oid(O("rsaesOaep")), _oaepParams(hashName)]);
  return { tag: null, _riVersion: rid.riVersion, node: b.sequence([b.integer(BigInt(rid.riVersion)), rid.node, keyEncAlg, b.octetString(encryptedKey)]) };
}

var EC_KA = intrinsic.create(null);
EC_KA[O("prime256v1")] = { curve: "P-256", hash: "SHA-256", scheme: "dhSinglePass-stdDH-sha256kdf-scheme" };
EC_KA[O("secp384r1")] = { curve: "P-384", hash: "SHA-384", scheme: "dhSinglePass-stdDH-sha384kdf-scheme" };
EC_KA[O("secp521r1")] = { curve: "P-521", hash: "SHA-512", scheme: "dhSinglePass-stdDH-sha512kdf-scheme" };
var MONT_KA = intrinsic.create(null);
MONT_KA[O("X25519")] = { name: "X25519", hkdf: "SHA-256", scheme: "dhSinglePass-stdDH-hkdf-sha256-scheme" };
MONT_KA[O("X448")] = { name: "X448", hkdf: "SHA-512", scheme: "dhSinglePass-stdDH-hkdf-sha512-scheme" };

function _eccSharedInfo(wrapName, ukm, kekBytes) {
  var kids = [_algId(wrapName, "absent")];
  if (ukm) _push(kids,b.explicit(0, b.octetString(ukm)));
  /** @internal The SuppPubInfo key length is written with the capture. It is KDF input, so it is part
   *  of what the key-encryption key derives from, and a replaced write derives a different KEK from
   *  the same shared secret. */
  var supp = Buffer.alloc(4); intrinsic.writeUInt32BE(supp, kekBytes * 8, 0);
  _push(kids,b.explicit(2, b.octetString(supp)));
  return b.sequence(kids);
}
async function _buildKari(cek, cert, opts) {
  _assertKeyUsage(cert, "keyAgreement", "kari");
  var keyAlg = cert.subjectPublicKeyInfo.algorithm;
  var wrapName = _wrapOidForKek(cek.length);
  var ukm = opts.ukm ? guard.bytes.view(opts.ukm, CmsError, "cms/bad-input", "ukm") : null;
  var ecdhPub, origKeyAlgId, kek, z, mz;
  try {
    if (keyAlg.oid === O("ecPublicKey")) {
      var curveOid = asn1.read.oid(asn1.decode(keyAlg.parameters));
      var ka = EC_KA[curveOid];
      if (!ka) throw _err("cms/unsupported-algorithm", "unsupported recipient EC curve for kari");
      var recipPub = await subtle.importKey("spki", cert.subjectPublicKeyInfo.bytes, { name: "ECDH", namedCurve: ka.curve }, false, []);
      var eph = await subtle.generateKey({ name: "ECDH", namedCurve: ka.curve }, true, ["deriveBits"]);
      origKeyAlgId = { spki: Buffer.from(await subtle.exportKey("spki", eph.publicKey)), scheme: ka.scheme };
      z = Buffer.from(await subtle.deriveBits({ name: "ECDH", public: recipPub }, eph.privateKey, null));
      var zKey = await subtle.importKey("raw", z, { name: "X963KDF" }, false, ["deriveBits"]);
      var sharedInfo = _eccSharedInfo(wrapName, ukm, cek.length);
      kek = Buffer.from(await subtle.deriveBits({ name: "X963KDF", hash: ka.hash, info: sharedInfo }, zKey, cek.length * 8));
      void ecdhPub;
    } else if (MONT_KA[keyAlg.oid]) {
      var mka = MONT_KA[keyAlg.oid];
      var rPub = await subtle.importKey("spki", cert.subjectPublicKeyInfo.bytes, { name: mka.name }, false, []);
      var meph = await subtle.generateKey({ name: mka.name }, true, ["deriveBits"]);
      origKeyAlgId = { spki: Buffer.from(await subtle.exportKey("spki", meph.publicKey)), scheme: mka.scheme };
      mz = Buffer.from(await subtle.deriveBits({ name: mka.name, public: rPub }, meph.privateKey, null));
      if (mz.every(function (x) { return x === 0; })) throw _err("cms/bad-input", "the X25519/X448 shared secret is all-zero (low-order point)");
      var mzKey = await subtle.importKey("raw", mz, { name: "HKDF" }, false, ["deriveBits"]);
      kek = Buffer.from(await subtle.deriveBits({ name: "HKDF", hash: mka.hkdf, salt: ukm || Buffer.alloc(0), info: _eccSharedInfo(wrapName, ukm, cek.length) }, mzKey, cek.length * 8));
    } else {
      throw _err("cms/unsupported-algorithm", "unsupported recipient key algorithm for kari");
    }
    var encryptedKey = await _aesKwWrap(kek, cek);
    var origSpki = asn1.decode(origKeyAlgId.spki);
    var origPubBits = origSpki.children[1];
    var originatorKey = b.contextConstructed(1, Buffer.concat([origSpki.children[0].bytes, origPubBits.bytes]));
    var ridNode;
    _assertKeyIdentifier(opts.keyIdentifier);
    if (opts.keyIdentifier === "subjectKeyIdentifier") {
      var ski = _skiOf(cert);
      if (!ski) throw _err("cms/bad-input", "keyIdentifier: \"subjectKeyIdentifier\" requires the recipient certificate to carry a subjectKeyIdentifier extension");
      ridNode = b.contextConstructed(0, b.octetString(ski));
    } else {
      ridNode = _issuerAndSerial(cert);
    }
    var rek = b.sequence([b.sequence([ridNode, b.octetString(encryptedKey)])]);
    var kekAlg = b.sequence([b.oid(O(origKeyAlgId.scheme)), _algId(wrapName, "absent")]);
    var kariKids = [b.integer(3n), b.explicit(0, originatorKey)];
    if (ukm) _push(kariKids,b.explicit(1, b.octetString(ukm)));
    _push(kariKids,kekAlg);
    _push(kariKids,rek);
    return { tag: 1, node: b.sequence(kariKids) };
  } finally {
    guard.secret.zeroizeAll([z, mz, kek], CmsError, "cms/bad-input", "the key-agreement shared secret");
  }
}

async function _buildKekri(cek, desc) {
  var kek = guard.bytes.view(desc.kek, CmsError, "cms/bad-input", "kek");
  if (desc.kekId == null) throw _err("cms/bad-input", "a kek recipient needs a kekId");
  var wrapName = _wrapOidForKek(kek.length);
  var encryptedKey = await _aesKwWrap(kek, cek);
  var kekid = b.sequence([b.octetString(guard.bytes.view(desc.kekId, CmsError, "cms/bad-input", "kekId"))]);
  return { tag: 2, node: b.sequence([b.integer(4n), kekid, _algId(wrapName, "absent"), b.octetString(encryptedKey)]) };
}

async function _buildPwri(cek, desc) {
  var iterations = pbes2.assertIterations(desc.iterations == null ? 600000 : desc.iterations, _err, "cms");
  var salt = desc.salt ? pbes2.assertSalt(guard.bytes.view(desc.salt, CmsError, "cms/bad-input", "salt"), _err, "cms") : guard.crypto.randomBytes(16);
  var prf = desc.prf || "hmacWithSHA256";
  _prfHash(prf);
  var innerKeyBytes = 32;
  var pwOwn = pbes2.passwordBytesOwned(desc.password, _err, "cms");
  var password = pwOwn.bytes;
  var kekKey = await subtle.importKey("raw", password, { name: "PBKDF2" }, false, ["deriveBits"]);
  var kek = Buffer.from(await subtle.deriveBits({ name: "PBKDF2", hash: _prfHash(prf), salt: salt, iterations: iterations }, kekKey, innerKeyBytes * 8));
  if (pwOwn.owned) guard.secret.zeroize(password, CmsError, "cms/bad-input", "the password encoding");
  try {
    var iv = guard.crypto.randomBytes(16);
    var encryptedKey = _pwriWrapIv(kek, cek, iv);
    var kdfParams = pbes2.pbkdf2ParamsSeq(salt, iterations, prf);
    var kdfAlg = b.contextConstructed(0, Buffer.concat([b.oid(O("pbkdf2")), kdfParams]));
    var keyEncAlg = b.sequence([b.oid(O("id-alg-PWRI-KEK")), b.sequence([b.oid(O("aes256-CBC")), b.octetString(iv)])]);
    return { tag: 3, node: b.sequence([b.integer(0n), kdfAlg, keyEncAlg, b.octetString(encryptedKey)]) };
  } finally {
    guard.secret.zeroize(kek, CmsError, "cms/bad-input", "the password-derived key-encryption key");
  }
}

var KEM_WRAP = intrinsic.create(null);
KEM_WRAP[O("id-ml-kem-512")] = "aes128-wrap";
KEM_WRAP[O("id-ml-kem-768")] = "aes256-wrap";
KEM_WRAP[O("id-ml-kem-1024")] = "aes256-wrap";
var KEM_WC = intrinsic.create(null); KEM_WC[O("id-ml-kem-512")] = "ML-KEM-512"; KEM_WC[O("id-ml-kem-768")] = "ML-KEM-768"; KEM_WC[O("id-ml-kem-1024")] = "ML-KEM-1024";

function _kemOtherInfo(wrapName, kekBytes, ukm) {
  var kids = [_algId(wrapName, "absent"), b.integer(BigInt(kekBytes))];
  if (ukm) _push(kids,b.explicit(0, b.octetString(ukm)));
  return b.sequence(kids);
}
async function _kemEncapsulate(keyOid, cert) {
  if (KEM_WC[keyOid]) {
    var pub = await subtle.importKey("spki", cert.subjectPublicKeyInfo.bytes, { name: KEM_WC[keyOid] }, false, ["encapsulateBits"]);
    var kem = await subtle.encapsulateBits({ name: KEM_WC[keyOid] }, pub);
    return { ss: Buffer.from(kem.sharedKey), kemct: Buffer.from(kem.ciphertext), wrapName: KEM_WRAP[keyOid], raw: kem.sharedKey };
  }
  if (compositeKem.isCompositeKem(keyOid)) {
    var out = await compositeKem.encapsulate(cert.subjectPublicKeyInfo.bytes);
    return { ss: out.sharedSecret, kemct: out.ciphertext, wrapName: "aes256-wrap", raw: null };
  }
  throw _err("cms/unsupported-algorithm", "unsupported KEM recipient key algorithm");
}
async function _buildKemri(cek, cert, opts) {
  _assertKeyUsage(cert, "keyEncipherment", "kemri");
  var keyOid = cert.subjectPublicKeyInfo.algorithm.oid;
  var ukm = opts.ukm ? guard.bytes.view(opts.ukm, CmsError, "cms/bad-input", "ukm") : null;
  var enc = await _kemEncapsulate(keyOid, cert);
  var wrapName = enc.wrapName;
  var kekBytes = WRAP_KEK_LENGTHS[O(wrapName)];
  var ss = enc.ss, kemct = enc.kemct;
  var kek = null, kekAb = null;
  try {
    var ssKey = await subtle.importKey("raw", ss, { name: "HKDF" }, false, ["deriveBits"]);
    kekAb = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: _kemOtherInfo(wrapName, kekBytes, ukm) }, ssKey, kekBytes * 8);
    kek = Buffer.from(kekAb);
    var encryptedKey = await _aesKwWrap(kek, cek);
    var rid = _rid(cert, opts.keyIdentifier);
    var kemriKids = [b.integer(0n), rid.node, _algId(oid.name(keyOid), "absent"), b.octetString(kemct), _algId("hkdfWithSha256", "absent"), b.integer(BigInt(kekBytes))];
    if (ukm) _push(kemriKids,b.explicit(0, b.octetString(ukm)));
    _push(kemriKids,_algId(wrapName, "absent"));
    _push(kemriKids,b.octetString(encryptedKey));
    var kemri = b.sequence(kemriKids);
    return { tag: 4, node: b.sequence([b.oid(O("kem")), kemri]) };
  } finally {
    guard.secret.zeroizeAll([ss, kek, enc.raw ? new Uint8Array(enc.raw) : null, kekAb ? new Uint8Array(kekAb) : null],
      CmsError, "cms/bad-input", "the KEM shared secret");
  }
}

async function _aesKwWrap(kek, cek) {
  var kekKey = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["wrapKey"]);
  var cekKey = await subtle.importKey("raw", cek, { name: "AES-CBC" }, true, ["encrypt", "decrypt"]);
  return Buffer.from(await subtle.wrapKey("raw", cekKey, kekKey, { name: "AES-KW" }));
}

function _pwriFormat(cek) {
  var count = cek.length;
  if (count < 1 || count > 255) throw _err("cms/bad-input", "the CEK length is out of the RFC 3211 range");
  var check = Buffer.from([count, cek[0] ^ 0xff, cek[1] ^ 0xff, cek[2] ^ 0xff]);
  var body = Buffer.concat([check, cek]);
  var blk = 16;
  var padLen = body.length % blk === 0 ? 0 : blk - (body.length % blk);
  if (body.length + padLen < 2 * blk) padLen += (2 * blk - (body.length + padLen));
  var wrapped = Buffer.concat([body, guard.crypto.randomBytes(padLen)]);
  guard.secret.zeroizeAll([check, body], CmsError, "cms/bad-input", "a PWRI formatting intermediate");
  return wrapped;
}
function _pwriWrapIv(kek, cek, iv) {
  var wk = _pwriFormat(cek);
  try {
    var c1 = guard.crypto.cipher("aes-256-cbc", kek, iv); guard.crypto.transformNoPadding(c1);
    var pass1 = guard.secret.cipherFinish(c1, wk, CmsError, "cms/bad-input", "the PWRI first-pass ciphertext");
    var iv2 = pass1.subarray(pass1.length - 16);
    var c2 = guard.crypto.cipher("aes-256-cbc", kek, iv2); guard.crypto.transformNoPadding(c2);
    return guard.secret.cipherFinish(c2, pass1, CmsError, "cms/bad-input", "the PWRI wrapped key");
  } finally {
    guard.secret.zeroize(wk, CmsError, "cms/bad-input", "the PWRI plaintext block");
  }
}

var PRF_HASH = intrinsic.assign(intrinsic.create(null), { hmacWithSHA1: "SHA-1", hmacWithSHA256: "SHA-256", hmacWithSHA384: "SHA-384", hmacWithSHA512: "SHA-512" });
function _prfHash(prf) { if (!PRF_HASH[guard.text.keyOf(prf)]) throw _err("cms/bad-input", "unsupported pwri prf " + guard.text.showValue(prf)); return PRF_HASH[guard.text.keyOf(prf)]; }

var _PWRI_KEYS = intrinsic.assign(intrinsic.create(null), { password: 1, iterations: 1, prf: 1, salt: 1 });
var _KEKRI_KEYS = intrinsic.assign(intrinsic.create(null), { kek: 1, kekId: 1 });
var _KTRI_RECIPIENT_KEYS = intrinsic.assign(intrinsic.create(null), { cert: 1, oaepHash: 1, keyIdentifier: 1 });
var _AGREE_RECIPIENT_KEYS = intrinsic.assign(intrinsic.create(null), { cert: 1, keyIdentifier: 1, ukm: 1 });

var _RECIPIENT_DEFAULTS = ["oaepHash", "keyIdentifier", "ukm"];

function _assertRecipientKeys(desc, known, arm) {
  guard.identifier.assertKnownKeys(desc, known, _err, "cms/bad-input", function (k) {
    return "unknown field " + JSON.stringify(k) + " on a " + arm +
      " recipient; that field is not read for this recipient type";
  });
}

function _assertDefaultsConsumed(opts, consumed) {
  for (var i = 0; i < _RECIPIENT_DEFAULTS.length; i++) {
    var name = _RECIPIENT_DEFAULTS[i];
    if (opts[name] != null && !consumed[name]) {
      throw _err("cms/bad-input", "opts." + name + " is a per-recipient default and no recipient of this message reads it" +
        (name === "oaepHash" ? " (only an RSA certificate recipient does)"
          : name === "ukm" ? " (only a key-agreement or KEM certificate recipient does)"
            : " (only a certificate recipient does)"));
    }
  }
}

async function _buildRecipient(cek, desc, opts, consumed) {
  if (desc == null || typeof desc !== "object") throw _err("cms/bad-input", "each recipient must be a descriptor object");
  if (desc.password != null) { _assertRecipientKeys(desc, _PWRI_KEYS, "password"); return _buildPwri(cek, desc); }
  if (desc.kek != null) { _assertRecipientKeys(desc, _KEKRI_KEYS, "KEK"); return _buildKekri(cek, desc); }
  if (desc.cert != null) {
    var cert = x509.parse(_normCertDer(desc.cert, "a recipient certificate"));
    var keyOid = cert.subjectPublicKeyInfo.algorithm.oid;
    if (keyOid === O("rsaEncryption") || keyOid === O("rsassaPss")) {
      _assertRecipientKeys(desc, _KTRI_RECIPIENT_KEYS, "RSA certificate");
      return _buildKtri(cek, cert, mergeOpts(opts, desc, _KTRI_RECIPIENT_KEYS, consumed));
    }
    if (keyOid === O("ecPublicKey") || MONT_KA[keyOid]) {
      _assertRecipientKeys(desc, _AGREE_RECIPIENT_KEYS, "key-agreement certificate");
      return _buildKari(cek, cert, mergeOpts(opts, desc, _AGREE_RECIPIENT_KEYS, consumed));
    }
    if (KEM_WC[keyOid] || compositeKem.isCompositeKem(keyOid)) {
      _assertRecipientKeys(desc, _AGREE_RECIPIENT_KEYS, "KEM certificate");
      return _buildKemri(cek, cert, mergeOpts(opts, desc, _AGREE_RECIPIENT_KEYS, consumed));
    }
    throw _err("cms/unsupported-algorithm", "unsupported recipient certificate key algorithm " + keyOid);
  }
  throw _err("cms/bad-input", "a recipient needs { cert }, { password }, or { kek, kekId }");
}
function _pickDefault(desc, opts, name, known, consumed, nullish) {
  var supplied = desc[name], fromDesc = nullish ? supplied != null : !!supplied;
  if (!fromDesc && known[name] && consumed && opts[name] != null) consumed[name] = 1;
  return fromDesc ? supplied : opts[name];
}
function mergeOpts(opts, desc, known, consumed) {
  return {
    oaepHash: _pickDefault(desc, opts, "oaepHash", known, consumed, false),
    keyIdentifier: _pickDefault(desc, opts, "keyIdentifier", known, consumed, false),
    ukm: _pickDefault(desc, opts, "ukm", known, consumed, true),
  };
}
function _taggedRecipient(r) {
  if (r.tag == null) return r.node;
  return b.contextConstructed(r.tag, r.node.subarray(_tlvHeaderLen(r.node)));
}

function _envelopedVersion(recips, hasUnprotected) {
  var anyOri = recips.some(function (r) { return r.tag === 4 || r.tag === 3; });
  if (anyOri) return 3;
  var forcesTwo = hasUnprotected || recips.some(function (r) { return r.tag === 1 || r.tag === 2 || (r.tag == null && r._riVersion === 2); });
  return forcesTwo ? 2 : 0;
}

var _ENCRYPT_OPTS_AEAD = intrinsic.assign(intrinsic.create(null), {
  contentEncryptionAlgorithm: 1, contentType: 1, authAttrs: 1, oaepHash: 1, keyIdentifier: 1,
  ukm: 1, pem: 1,
});
var _ENCRYPT_OPTS_CBC = intrinsic.assign(intrinsic.create(null), {
  contentEncryptionAlgorithm: 1, contentType: 1, oaepHash: 1, keyIdentifier: 1, ukm: 1, pem: 1,
});
var _AUTHENTICATE_OPTS_ATTRS = intrinsic.assign(intrinsic.create(null), {
  macAlgorithm: 1, digestAlgorithm: 1, authenticatedAttributes: 1, authAttrs: 1, contentType: 1,
  keyIdentifier: 1, oaepHash: 1, ukm: 1, pem: 1, algorithmProtection: 1,
  kmacOutputLength: 1, kmacCustomization: 1,
});
/** @internal `algorithmProtection` is accepted in bare mode so its documented off forms mean here
 *  what they mean everywhere: `false`, `null` and an absent option all say "no attribute", and a
 *  caller passing one options object to several messages should not have to strip a disabled switch.
 *  Asking for the attribute is what bare mode cannot do, and that is refused below by placement
 *  rather than by the key being unknown. */
var _AUTHENTICATE_OPTS_BARE = intrinsic.assign(intrinsic.create(null), {
  macAlgorithm: 1, authenticatedAttributes: 1, contentType: 1,
  keyIdentifier: 1, oaepHash: 1, ukm: 1, pem: 1, algorithmProtection: 1,
  kmacOutputLength: 1, kmacCustomization: 1,
});

/** @internal A byte content is fixed first, ahead of the recipients and the options. Copying either of
 *  those reads the caller's own objects, so a property on one of them is caller code that runs before
 *  the content would otherwise have been read, and over a view it could replace what gets encrypted
 *  after this verb had accepted the content it was handed. The discriminator is a type test, which reads
 *  no property and so cannot be that accessor itself. A streamed content has no fixed form here: it is
 *  read through its iterator, which `_encryptImpl` probes only after the options have been copied, and
 *  is held to the same rule where it is consumed. */
function encrypt(content, recipients, opts) {
  if (!guard.bytes.isByteSource(content)) {
    return guard.bytes.fixedCall(CmsError, "cms/bad-input",
      [[recipients, "recipients"], [opts, "pki.cms.encrypt options"]],
      function (recipientsCopy, optsCopy) { return _encryptImpl(content, recipientsCopy, optsCopy); });
  }
  /** @internal The argument list is written out rather than assembled from a shorter one. Built with
   *  `Array.prototype.concat`, the list a fixed call fixes was chosen by that method: a replacement
   *  could keep the caller's recipients and options and put OTHER bytes in the content slot, and this
   *  verb then encrypted those. A literal is not a dispatch, so there is nothing to replace. */
  return guard.bytes.fixedCall(CmsError, "cms/bad-input",
    [[content, "content", guard.bytes.CONTENT], [recipients, "recipients"], [opts, "pki.cms.encrypt options"]],
    function (contentCopy, recipientsCopy, optsCopy) {
      return _encryptImpl(contentCopy, recipientsCopy, optsCopy);
    });
}

async function _encryptImpl(content, recipients, opts) {
  opts = opts || intrinsic.create(null);
  var algName = opts.contentEncryptionAlgorithm || "aes-256-gcm";
  var ca = CONTENT_ALGS[guard.text.keyOf(algName)];
  if (!ca) throw _err("cms/bad-input", "unsupported contentEncryptionAlgorithm " + guard.text.showValue(algName));
  guard.identifier.assertKnownKeys(opts, ca.aead ? _ENCRYPT_OPTS_AEAD : _ENCRYPT_OPTS_CBC, _err, "cms/bad-input",
    function (k) {
      return "pki.cms.encrypt has an unknown option " + JSON.stringify(k) +
        (!ca.aead && k === "authAttrs"
          ? " for a CBC content algorithm; authenticated attributes are carried only by an AuthEnvelopedData, which an AEAD algorithm produces"
          : "");
    });
  var contentStream = guard.bytes.asyncStreamOf(content);
  /** @internal A view is enough here: `encrypt` fixed a byte content at the door, ahead of the recipient
   *  and option copies, so these bytes are already this module's own and no caller accessor reaches
   *  them. */
  var contentBytes = contentStream ? null : guard.bytes.view(content, CmsError, "cms/bad-input", "content");
  var contentType = opts.contentType || "data";
  var cek = guard.crypto.randomBytes(ca.keyBits / 8);

  try {
    if (!Array.isArray(recipients)) return await _encryptedData(contentBytes, contentStream, recipients, ca, contentType, opts, cek);

    /** @internal The count is refused above the shared caller-list ceiling before any recipient is read. */
    guard.list.countCapped(recipients, "encrypt", _err, "cms/bad-input", "recipients");
    if (!recipients.length) throw _err("cms/bad-input", "at least one recipient is required (RFC 5652 sec. 6.1)");
    var recips = [];
    var consumed = intrinsic.create(null);
    for (var i = 0; i < recipients.length; i++) _push(recips,await _buildRecipient(cek, recipients[i], opts, consumed));
    _assertDefaultsConsumed(opts, consumed);
    var riNodes = recips.map(_taggedRecipient);

    if (ca.aead) return _emit(await _authEnvelopedData(contentBytes, contentStream, cek, ca, contentType, opts, riNodes, recips), "authEnvelopedData", opts);
    return _emit(await _envelopedData(contentBytes, contentStream, cek, ca, contentType, riNodes, recips), "envelopedData", opts);
  } finally {
    guard.secret.zeroize(cek, CmsError, "cms/bad-input", "the content-encryption key");
  }
}

function _emit(inner, ctName, opts) {
  var ci = b.sequence([b.oid(O(ctName)), b.explicit(0, inner)]);
  return opts.pem ? schemaCms.pemEncode(ci, "CMS") : ci;
}

async function _encStream(spec, stream) {
  try {
    return await subtle.encryptStream(spec, stream);
  } catch (e) {
    guard.bytes.translateStreamError(e, _err, "cms/bad-input");
  }
}

async function _envelopedData(contentBytes, contentStream, cek, ca, contentType, riNodes, recips) {
  var iv = guard.crypto.randomBytes(16);
  var enc = contentStream
    ? (await _encStream({ algNode: "aes-" + ca.keyBits + "-cbc", key: cek, iv: iv }, contentStream)).ciphertext
    : pbes2.cbcEncrypt(cek, iv, contentBytes, ca.keyBits, CmsError, "cms/bad-input");
  var eci = b.sequence([b.oid(O(contentType)), b.sequence([b.oid(O(ca.oid)), b.octetString(iv)]), b.contextPrimitive(0, enc)]);
  return b.sequence([b.integer(BigInt(_envelopedVersion(recips, false))), b.setOf(riNodes), eci]);
}

function _assertAuthAttrs(pairs, forbidden) {
  var dense = pkiBuild.reqDenseArray(pairs, "authAttrs", _err, "cms/bad-input");
  var seenTypes = intrinsic.create(null);
  dense.forEach(function (p) {
    var node;
    try { node = asn1.decode(p); } catch (e) { throw _err("cms/bad-input", "an authenticated attribute is not well-formed DER", e); }
    if (node.tagClass !== "universal" || node.tagNumber !== asn1.TAGS.SEQUENCE || !node.children || node.children.length !== 2 ||
      node.children[1].tagClass !== "universal" || node.children[1].tagNumber !== asn1.TAGS.SET ||
      !node.children[1].children || node.children[1].children.length < 1) {
      throw _err("cms/bad-input", "an authenticated attribute must be an Attribute SEQUENCE { type, non-empty SET OF value } (RFC 5652)");
    }
    var t;
    try { t = asn1.read.oid(node.children[0]); } catch (e) { throw _err("cms/bad-input", "an authenticated attribute type is not an OBJECT IDENTIFIER", e); }
    if (intrinsic.hasOwn(seenTypes, t)) throw _err("cms/bad-input", "authenticated attributes must not repeat an attribute type (RFC 5652): " + t);
    seenTypes[t] = 1;
    /** @internal Each value is held to the rule the object form applies to names (CVE-2009-2408): read
     *  by the syntax its type registers, or its universal strings scanned. */
    for (var v = 0; v < node.children[1].children.length; v++) {
      pkiBuild.assertAttributeTextIssuable(t, node.children[1].children[v].bytes, _err, "cms/bad-input",
        "authenticated attribute " + (oid.name(t) || t) + " value " + v);
    }
    /** @internal An Attribute is 2 levels above its values, which are held to the nesting cap the
     *  parser reads each value under. */
    guard.der.tlvToWrite(p, _err, "cms/bad-input", "an authenticated attribute", 2);
    if (forbidden && t === forbidden.oid) throw _err("cms/bad-input", forbidden.why);
    /** @internal RFC 8933 sec. 6, verbatim: "the CMSAlgorithmProtection attribute provides no
     *  protection for the algorithm identifiers used in the authenticated-enveloped-data content
     *  type defined in [RFC5083]". That structure has no digestAlgorithm and no macAlgorithm field
     *  for the copy to name, so an attribute there says a message is protected when it is not.
     *  Refused on the way out, not on the way in: an inbound message from elsewhere carrying one is
     *  pointless rather than malformed, and this is this package's own emission door. */
    if (forbidden === AUTH_ENVELOPED_FORBIDDEN && schemaCms.isAlgorithmProtectionType(t)) {
      throw _err("cms/bad-input", "authAttrs must not carry the algorithm protection attribute in " +
        "an AuthEnvelopedData: that content type has no digest or MAC algorithm field for it to " +
        "copy, so it protects nothing there (RFC 8933 sec. 6)");
    }
  });
  return dense;
}

var AUTH_ENVELOPED_FORBIDDEN = intrinsic.assign(intrinsic.create(null), {
  oid: O("messageDigest"),
  why: "authAttrs must not carry the message-digest attribute in an AuthEnvelopedData: its value is the unencrypted hash of the plaintext, which enables content tracking and confirmation of a guessed plaintext (RFC 5083 sec. 2.1, sec. 5)",
});

async function _authEnvelopedData(contentBytes, contentStream, cek, ca, contentType, opts, riNodes, recips) {
  var nonce = guard.crypto.randomBytes(12);
  var authAttrsDer = null, aad = Buffer.alloc(0);
  if (contentType !== "data" && !(opts.authAttrs && opts.authAttrs.length)) {
    throw _err("cms/bad-input", "AuthEnvelopedData with a non-data contentType requires authAttrs (RFC 5083 sec. 2.1)");
  }
  if (opts.authAttrs && opts.authAttrs.length) {
    var denseAttrs = _assertAuthAttrs(opts.authAttrs, AUTH_ENVELOPED_FORBIDDEN);
    var setOf = b.setOf(denseAttrs);
    aad = setOf; authAttrsDer = b.contextConstructed(1, setOf.subarray(_tlvHeaderLen(setOf)));
  }
  var g;
  if (contentStream) {
    var r = await _encStream({ algNode: "aes-" + ca.keyBits + "-gcm", key: cek, iv: nonce, aad: aad, authTagLength: 16 }, contentStream);
    g = { ct: r.ciphertext, tag: r.tag };
  } else {
    g = _gcmEncrypt(cek, nonce, contentBytes, aad, ca.keyBits, 16);
  }
  var eci = b.sequence([b.oid(O(contentType)), b.sequence([b.oid(O(ca.oid)), _gcmParams(nonce, 16)]), b.contextPrimitive(0, g.ct)]);
  var kids = [b.integer(0n), b.setOf(riNodes), eci];
  if (authAttrsDer) _push(kids,authAttrsDer);
  _push(kids,b.octetString(g.tag));
  void recips;
  return b.sequence(kids);
}

var _ENCRYPTED_DATA_CEK_KEYS = intrinsic.assign(intrinsic.create(null), { cek: 1 });
var _ENCRYPTED_DATA_PW_KEYS = intrinsic.assign(intrinsic.create(null), { password: 1, iterations: 1, salt: 1, prf: 1 });

async function _encryptedData(contentBytes, contentStream, desc, ca, contentType, opts, cek) {
  if (ca.aead) throw _err("cms/bad-input", "EncryptedData supports only CBC content encryption");
  _assertDefaultsConsumed(opts, {});
  if (desc != null && typeof desc === "object") {
    var edKeys = desc.cek != null ? _ENCRYPTED_DATA_CEK_KEYS : _ENCRYPTED_DATA_PW_KEYS;
    var edArm = desc.cek != null ? "cek" : "password";
    guard.identifier.assertKnownKeys(desc, edKeys, _err, "cms/bad-input", function (k) {
      return "unknown field " + JSON.stringify(k) + " on a " + edArm +
        " EncryptedData descriptor; that field is not read for this arm";
    });
  }
  var iv = guard.crypto.randomBytes(16);
  var contentAlgNode, encKey;
  if (desc && desc.cek != null) {
    encKey = guard.bytes.view(desc.cek, CmsError, "cms/bad-input", "cek");
    if (encKey.length !== ca.keyBits / 8) throw _err("cms/bad-input", "the supplied cek length does not match " + opts.contentEncryptionAlgorithm);
    contentAlgNode = b.sequence([b.oid(O(ca.oid)), b.octetString(iv)]);
  } else if (desc && desc.password != null) {
    return _encryptedDataPbes2(contentBytes, contentStream, desc, ca, contentType, iv, opts);
  } else {
    throw _err("cms/bad-input", "EncryptedData needs a single { cek } or { password } descriptor");
  }
  var enc = contentStream
    ? (await _encStream({ algNode: "aes-" + ca.keyBits + "-cbc", key: encKey, iv: iv }, contentStream)).ciphertext
    : pbes2.cbcEncrypt(encKey, iv, contentBytes, ca.keyBits, CmsError, "cms/bad-input");
  var eci = b.sequence([b.oid(O(contentType)), contentAlgNode, b.contextPrimitive(0, enc)]);
  var inner = b.sequence([b.integer(0n), eci]);
  return _emit(inner, "encryptedData", opts);
}

async function _encryptedDataPbes2(contentBytes, contentStream, desc, ca, contentType, iv, opts) {
  var pwOwn2 = pbes2.passwordBytesOwned(desc.password, _err, "cms");
  var password = pwOwn2.bytes;
  var iterations = pbes2.assertIterations(desc.iterations == null ? 600000 : desc.iterations, _err, "cms");
  var salt = desc.salt ? pbes2.assertSalt(guard.bytes.view(desc.salt, CmsError, "cms/bad-input", "salt"), _err, "cms") : guard.crypto.randomBytes(16);
  var prf = desc.prf || "hmacWithSHA256";
  var key = guard.crypto.pbkdf2(password, salt, iterations, ca.keyBits / 8, pbes2.prfNodeByName(prf, _err, "cms"));
  if (pwOwn2.owned) guard.secret.zeroize(password, CmsError, "cms/bad-input", "the password encoding");
  try {
    var enc = contentStream
      ? (await _encStream({ algNode: "aes-" + ca.keyBits + "-cbc", key: key, iv: iv }, contentStream)).ciphertext
      : pbes2.cbcEncrypt(key, iv, contentBytes, ca.keyBits, CmsError, "cms/bad-input");
    var contentAlg = pbes2.pbes2AlgId(salt, iterations, prf, ca.oid, iv);
    var eci = b.sequence([b.oid(O(contentType)), contentAlg, b.contextPrimitive(0, enc)]);
    var inner = b.sequence([b.integer(0n), eci]);
    return _emit(inner, "encryptedData", opts);
  } finally {
    guard.secret.zeroize(key, CmsError, "cms/bad-input", "the password-derived content-encryption key");
  }
}

function _gcmEncrypt(key, nonce, plaintext, aad, keyBits, tagLen) {
  var c = guard.crypto.cipher("aes-" + keyBits + "-gcm", key, nonce, { authTagLength: tagLen });
  if (aad && aad.length) guard.crypto.transformSetAAD(c, aad);
  var ct = guard.secret.cipherFinish(c, plaintext, CmsError, "cms/bad-input", "a content-encryption intermediate");
  return { ct: ct, tag: guard.crypto.cipherAuthTag(c) };
}

function _tlvHeaderLen(der) {
  var lenByte = der[1];
  if (lenByte < 0x80) return 2;
  return 2 + (lenByte & 0x7f);
}


/** @internal The MAC registry. An HMAC row names its WebCrypto hash; a KMAC row names its WebCrypto
 *  algorithm and the RFC 8702 Appendix A default output length. `digest` is the authenticated-attribute
 *  digest used when the caller names none: the HMAC's own hash, or the SHAKE of the KMAC's strength. */
var MAC_ALGS = intrinsic.assign(intrinsic.create(null), {
  "hmac-sha256": { oid: "hmacWithSHA256", wc: "SHA-256", digest: "sha256" },
  "hmac-sha384": { oid: "hmacWithSHA384", wc: "SHA-384", digest: "sha384" },
  "hmac-sha512": { oid: "hmacWithSHA512", wc: "SHA-512", digest: "sha512" },
  "kmac128": { oid: "kmacWithSHAKE128", kmac: "KMAC128", defaultBits: 256, digest: "shake128" },
  "kmac256": { oid: "kmacWithSHAKE256", kmac: "KMAC256", defaultBits: 512, digest: "shake256" },
});
var MAC_KEY_OCTETS = 32;
var SUPPORTED_DIGEST = intrinsic.assign(intrinsic.create(null), { sha256: 1, sha384: 1, sha512: 1, shake128: 1, shake256: 1 });
/** @internal RFC 8702 sec. 3.1: a SHAKE used as a CMS digest is squeezed to 32 (SHAKE128) or 64
 *  (SHAKE256) octets. Without a length node's SHAKE128 returns 16. */
var DIGEST_XOF_OCTETS = intrinsic.assign(intrinsic.create(null), { shake128: 32, shake256: 64 });

/** @internal The KMAC options of `authenticate`, resolved against the chosen MAC: `{ bits,
 *  customization }` for a KMAC, `null` for an HMAC. Either option with an HMAC is refused, since
 *  neither would reach the wire. RFC 8702 sec. 3.4 fixes L at 256 (KMAC128) or 512 (KMAC256) bits
 *  and S as the empty string in CMS, so an option naming another value is refused, and the
 *  identifier is written with its parameters absent. */
function _kmacOptions(macRow, opts) {
  var hasL = opts.kmacOutputLength !== undefined && opts.kmacOutputLength !== null;
  var hasS = opts.kmacCustomization !== undefined && opts.kmacCustomization !== null;
  if (!macRow.kmac) {
    if (hasL || hasS) {
      throw _err("cms/bad-input", "kmacOutputLength and kmacCustomization apply to macAlgorithm \"kmac128\" or \"kmac256\" only");
    }
    return null;
  }
  if (hasL && opts.kmacOutputLength !== macRow.defaultBits) {
    throw _err("cms/bad-input", "kmacOutputLength for " + macRow.kmac + " must be " + macRow.defaultBits +
      " or omitted (RFC 8702 sec. 3.4 fixes L in CMS), got " + guard.text.showValue(opts.kmacOutputLength));
  }
  if (hasS) {
    var given = opts.kmacCustomization;
    var octets = typeof given === "string" ? given.length
      : guard.bytes.lengthOf(guard.bytes.source(given, CmsError, "cms/bad-input", "kmacCustomization"));
    if (octets !== 0) {
      throw _err("cms/bad-input", "kmacCustomization must be empty or omitted (RFC 8702 sec. 3.4 fixes S as the empty string in CMS)");
    }
  }
  return { bits: macRow.defaultBits, customization: intrinsic.bufferAlloc(0) };
}

/** @internal The same door `encrypt` has, and for the same reason. This verb reads the caller's options
 *  before anything else, to decide whether authenticated attributes are built, so an accessor there is
 *  caller code that runs before the content would otherwise have been read; a getter on a recipient runs
 *  later, while the RecipientInfos are built. Over a view of the content either one could replace what
 *  the message authenticates and carries, after this verb had accepted the content it was handed, so a
 *  byte content is fixed first and the recipients and options are copies from there on. Closing one of
 *  those two routes and not the other leaves the rule holding for the argument that was looked at. The
 *  discriminator is a type test, which reads no property and so cannot be the accessor itself; a content
 *  that is not a byte source is passed through and refused where it is read, as before. */
function authenticate(content, recipients, opts) {
  return guard.async.deferred(function () {
    _refuseNonEmptyKmacCustomization(opts);
    return _authenticateFixed(content, recipients, opts);
  });
}

/** @internal The empty-customization rule, applied before the door below copies the options: the copy
 *  takes every byte source in them whole, an inherited one included. The value is found the way the
 *  copy reads it, as the first data property on the prototype chain, through descriptors and captured
 *  length reads, so no caller code runs ahead of the content copy. A chain holding a Proxy or an
 *  accessor is refused by the copy itself, and a value this cannot measure without running caller code
 *  is copied and then checked by `_kmacOptions`, which holds the rule on every route. */
function _refuseNonEmptyKmacCustomization(opts) {
  var d = null;
  for (var o = opts; o !== null && typeof o === "object"; o = intrinsic.getPrototypeOf(o)) {
    if (intrinsic.types.isProxy(o)) return;
    d = intrinsic.getOwnPropertyDescriptor(o, "kmacCustomization");
    if (d) break;
  }
  if (!d || !intrinsic.hasOwn(d, "value")) return;
  var v = d.value;
  if (v === null || typeof v !== "object" || intrinsic.types.isProxy(v) || !guard.bytes.isByteSource(v)) return;
  var octets = guard.bytes.lengthOf(guard.bytes.source(v, CmsError, "cms/bad-input", "kmacCustomization"));
  if (octets !== 0) {
    throw _err("cms/bad-input", "kmacCustomization must be empty or omitted (RFC 8702 sec. 3.4 fixes S as the empty string in CMS)");
  }
}

function _authenticateFixed(content, recipients, opts) {
  if (!guard.bytes.isByteSource(content)) {
    return guard.bytes.fixedCall(CmsError, "cms/bad-input",
      [[recipients, "recipients"], [opts, "pki.cms.authenticate options"]],
      function (recipientsCopy, optsCopy) { return _authenticateImpl(content, recipientsCopy, optsCopy); });
  }
  /** @internal Written out for the reason `encrypt` above gives: a list assembled by a live
   *  `Array.prototype.concat` is a list that method chooses, and here it decides which bytes the MAC
   *  is computed over. */
  return guard.bytes.fixedCall(CmsError, "cms/bad-input",
    [[content, "content", guard.bytes.CONTENT], [recipients, "recipients"], [opts, "pki.cms.authenticate options"]],
    function (contentCopy, recipientsCopy, optsCopy) {
      return _authenticateImpl(contentCopy, recipientsCopy, optsCopy);
    });
}

async function _authenticateImpl(content, recipients, opts) {
  opts = opts || intrinsic.create(null);
  /** @internal Typed before it is used, because this switch picks the option set the door below
   *  checks against as well as the message that gets built: with `authenticatedAttributes: false`
   *  the MAC covers the content octets directly, so a value of any other type selected a
   *  structurally different message than the caller asked for and said nothing. */
  var withAttrs = guard.identifier.booleanOptionDefaultOn(opts.authenticatedAttributes, _err,
    "cms/bad-input", "pki.cms.authenticate opts.authenticatedAttributes");
  guard.identifier.assertKnownKeys(opts, withAttrs ? _AUTHENTICATE_OPTS_ATTRS : _AUTHENTICATE_OPTS_BARE,
    _err, "cms/bad-input", function (k) {
      return "pki.cms.authenticate has an unknown option " + JSON.stringify(k) +
        (!withAttrs && (k === "digestAlgorithm" || k === "authAttrs")
          ? " with authenticatedAttributes: false; the MAC then covers the content octets directly and no attribute set is built"
          : "");
    });
  /** @internal Resolved at the door, like the signing verbs resolve theirs: below this the content
   *  is hashed and every recipient's key is wrapped, so an unsupported value read where the
   *  attribute is built is a configuration fault reported after all of that work. */
  var protectionOid = schemaCms.algorithmProtectionOid(opts.algorithmProtection, _err);
  /** @internal An asked-for protection that cannot be placed is a refusal, the same rule the signing
   *  verbs hold: with `authenticatedAttributes: false` the MAC covers the content octets directly and
   *  no attribute set is built, so there is nowhere for the attribute RFC 6211 sec. 2 places in
   *  `authAttrs` to ride. */
  if (!withAttrs && protectionOid) {
    throw _err("cms/bad-input", "algorithmProtection needs authenticated attributes to ride in, and " +
      "authenticatedAttributes: false has the MAC cover the content octets directly (RFC 6211 " +
      "sec. 2 places the attribute in AuthenticatedData.authAttrs); drop one of the two");
  }
  /** @internal A view is enough here: `authenticate` fixed a byte content at the door, ahead of the
   *  recipient and option copies, so these bytes are already this module's own and no caller accessor
   *  reaches them. */
  var contentBytes = guard.bytes.view(content, CmsError, "cms/bad-input", "content");
  var macName = opts.macAlgorithm || "hmac-sha256";
  var mac = MAC_ALGS[guard.text.keyOf(macName)];
  if (!mac) throw _err("cms/bad-input", "unsupported macAlgorithm " + guard.text.showValue(macName) + " (hmac-sha256/384/512, kmac128, kmac256)");
  var kmacOpts = _kmacOptions(mac, opts);
  var macAlgNode = _algId(mac.oid);
  if (!Array.isArray(recipients)) throw _err("cms/bad-input", "at least one recipient is required (RFC 5652 sec. 9.1)");
  /** @internal The count is refused above the shared caller-list ceiling before any recipient is read. */
  guard.list.countCapped(recipients, "authenticate", _err, "cms/bad-input", "recipients");
  if (!recipients.length) throw _err("cms/bad-input", "at least one recipient is required (RFC 5652 sec. 9.1)");
  var contentType = opts.contentType || "data";
  if (contentType !== "data" && !withAttrs) throw _err("cms/bad-input", "AuthenticatedData with a non-data contentType requires authenticated attributes (RFC 5652 sec. 9.1)");

  var macKey = guard.crypto.randomBytes(MAC_KEY_OCTETS);
  try {
    var recips = [];
    var consumedAuth = {};
    for (var i = 0; i < recipients.length; i++) _push(recips,await _buildRecipient(macKey, recipients[i], opts, consumedAuth));
    _assertDefaultsConsumed(opts, consumedAuth);
    var riNodes = recips.map(_taggedRecipient);

    var digestAlgTagged = null, authAttrsDer = null, preimage;
    if (withAttrs) {
      var digestName = opts.digestAlgorithm || mac.digest;
      if (!SUPPORTED_DIGEST[guard.text.keyOf(digestName)]) throw _err("cms/bad-input", "unsupported digestAlgorithm " + guard.text.showValue(digestName) + " (sha256/384/512, shake128, shake256)");
      /** @internal Through the captured operations: `update` and `digest` are ordinary writable
       *  properties of the hash prototype, so a replacement decided what this digest was OVER, and the
       *  MAC below covers the attribute set carrying it. Measured, a replaced `update` put the digest
       *  of other bytes into the messageDigest attribute and the message no longer verified against
       *  the content it carries. A SHAKE is squeezed to its RFC 8702 sec. 3.1 length. */
      var xofOctets = DIGEST_XOF_OCTETS[guard.text.keyOf(digestName)];
      var mdDigest = xofOctets !== undefined
        ? guard.crypto.xof(digestName, contentBytes, xofOctets)
        : guard.crypto.digest(digestName, contentBytes);
      var pairs = [
        b.sequence([b.oid(O("contentType")), b.setOf([b.oid(O(contentType))])]),
        b.sequence([b.oid(O("messageDigest")), b.setOf([b.octetString(mdDigest)])]),
      ];
      /** @internal The attribute's whole purpose on this content type: RFC 5652 sec. 9.2 makes the
       *  MAC input the DER encoding of `authAttrs` alone, so `AuthenticatedData.digestAlgorithm` and
       *  `macAlgorithm` sit outside it and the MAC covers neither. A copy inside `authAttrs` is what
       *  puts them under it, and RFC 8933 sec. 6 states the result: an attacker must then "mount a
       *  MAC algorithm substitution attack, which is difficult because the attacker does not know
       *  the authentication key". Built from the same values the two outer fields are built from. */
      if (protectionOid) {
        intrinsic.append(pairs, b.sequence([
          b.oid(protectionOid),
          b.setOf([b.sequence([_algId(digestName), b.implicit(2, macAlgNode)])]),
        ]));
      }
      if (opts.authAttrs && opts.authAttrs.length) pairs = pairs.concat(opts.authAttrs);
      /** @internal The same producer door the signing verbs hold, applied before the MAC is
       *  computed: `authAttrs` reaches the wire unread, so a caller-supplied protection attribute
       *  naming other algorithms would produce a message this package's own `decrypt` refuses. The
       *  attributes are DER TLVs here, so they are adapted to the records the shared policy reads. */
      schemaCms.assertAlgorithmProtectionEmission(
        intrinsic.map(pairs, _attrRecordOf),
        b.sequence([_algId(digestName), b.implicit(2, macAlgNode)]), _err);
      pairs = _assertAuthAttrs(pairs, null);
      var setOf = b.setOf(pairs);
      preimage = setOf;
      authAttrsDer = b.contextConstructed(2, setOf.subarray(_tlvHeaderLen(setOf)));
      digestAlgTagged = b.contextConstructed(1, b.oid(O(digestName)));
    } else {
      preimage = contentBytes;
    }

    var macValue;
    if (kmacOpts !== null) {
      var kmacKey = await subtle.importKey("raw-secret", macKey, { name: mac.kmac }, false, ["sign"]);
      macValue = intrinsic.bufferFrom(await subtle.sign({ name: mac.kmac, outputLength: kmacOpts.bits,
        customization: kmacOpts.customization }, kmacKey, preimage));
    } else {
      var hmacKey = await subtle.importKey("raw", macKey, { name: "HMAC", hash: mac.wc }, false, ["sign"]);
      macValue = Buffer.from(await subtle.sign({ name: "HMAC" }, hmacKey, preimage));
    }

    var eci = b.sequence([b.oid(O(contentType)), b.explicit(0, b.octetString(contentBytes))]);
    var kids = [b.integer(0n), b.setOf(riNodes), macAlgNode];
    if (digestAlgTagged) _push(kids,digestAlgTagged);
    _push(kids,eci);
    if (authAttrsDer) _push(kids,authAttrsDer);
    _push(kids,b.octetString(macValue));
    var ci = b.sequence([b.oid(O("authData")), b.explicit(0, b.sequence(kids))]);
    try { schemaCms.parse(ci); } catch (e) { throw (e instanceof CmsError) ? e : _err("cms/bad-input", "the supplied authenticated attributes produced an invalid AuthenticatedData", e); }
    return opts.pem ? schemaCms.pemEncode(ci, "CMS") : ci;
  } finally {
    guard.secret.zeroize(macKey, CmsError, "cms/bad-input", "the message-authentication key");
  }
}

module.exports = { encrypt: encrypt, authenticate: authenticate };
