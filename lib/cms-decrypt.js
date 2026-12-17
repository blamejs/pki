// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal
// @primitive pki.cms.decrypt block live in cms-verify.js, which re-exports this function.

var asn1 = require("./asn1-der");
var oid = require("./oid");
var x509 = require("./schema-x509");
var pkcs8 = require("./schema-pkcs8");
var schemaCms = require("./schema-cms");
var webcrypto = require("./webcrypto");
var frameworkError = require("./framework-error");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var pbes2 = require("./pbes2");
var compositeKem = require("./composite-kem");
var C = require("./constants");
var b = asn1.build;
var subtle = webcrypto.webcrypto.subtle;
/** @internal The verify operation, captured at load. It checks the AuthenticatedData MAC, and one
 * answering true accepts content nothing authenticated while returning it as plaintext. */
var _subtleVerify = intrinsic.uncurry(subtle.verify);
var CmsError = frameworkError.CmsError;
var WRAP_KEK_LENGTHS = schemaCms.WRAP_KEK_LENGTHS;
var KEM_CT_LENGTHS = schemaCms.KEM_CT_LENGTHS;
var AEAD_ALGS = schemaCms.AEAD_ALGS;

function O(n) { return oid.byName(n); }
function _err(code, message, cause) { return new CmsError(code, message, cause); }
function _fail() { return new CmsError("cms/decrypt-failed", "the CMS content could not be decrypted (uniform by design -- padding / integrity / key-unwrap failures are indistinguishable to defeat oracles)"); }

var CONTENT_KEYBITS = pbes2.CONTENT_KEYBITS;
var CONTENT_MODE = pbes2.CONTENT_MODE;

async function decrypt(input, keyMaterial, opts) {
  opts = opts || intrinsic.create(null);
  if (keyMaterial == null || typeof keyMaterial !== "object") throw _err("cms/bad-input", "decrypt requires a key-material object");
  /** @internal Read on every route, not only the one that applies it, and read before the message
   * is derived: deriving one runs accessors on a parsed input, which is the caller's own code and
   * can write to an options object the caller still holds. RFC 8933 sec. 6 gives the attribute a
   * place in an `AuthenticatedData` alone, so a caller asking for it on any other content type is
   * asking for a requirement that content type cannot satisfy, and answering that with plaintext is
   * the same silence as reading the option itself by coercion. */
  var wantsProtection = guard.identifier.booleanOption(opts.requireAlgorithmProtection, _err,
    "cms/bad-input", "pki.cms.decrypt opts.requireAlgorithmProtection");
  var rsa15 = _rsa15OptIn(opts);
  var parsed = _parse(input);
  var ct = parsed.contentTypeName;
  if (wantsProtection && ct !== "authData") {
    throw _err("cms/bad-input", "opts.requireAlgorithmProtection asks for the RFC 6211 " +
      "CMSAlgorithmProtection attribute, and a " + ct + " carries no digest or MAC algorithm field " +
      "for one to name (RFC 8933 sec. 6); drop the option or decrypt an AuthenticatedData");
  }
  if (ct === "encryptedData") return _decryptEncryptedData(parsed, keyMaterial, opts);
  if (ct === "authData") return _verifyAuthenticatedData(parsed, keyMaterial, opts, wantsProtection);
  if (ct !== "envelopedData" && ct !== "authEnvelopedData") throw _err("cms/bad-input", "input is not an EnvelopedData / AuthEnvelopedData / EncryptedData / AuthenticatedData (got " + ct + ")");
  return decryptEnvelopedData(parsed, keyMaterial, opts, ct, rsa15);
}

// @internal
function _originFields(res, authenticatedBy, originatorInfo) {
  res.authenticatedBy = authenticatedBy || null;
  res.originAuthenticated = false;
  res.originatorInfo = originatorInfo || null;
  return res;
}

/** @internal `rsa15` is the `allowUnauthenticatedRsa15` value the calling verb already checked; each
 *  caller reads the option once at its own door and passes that value, so no later read decides. */
async function decryptEnvelopedData(parsed, keyMaterial, opts, contentTypeName, rsa15) {
  opts = opts || intrinsic.create(null);
  if (keyMaterial == null || typeof keyMaterial !== "object") throw _err("cms/bad-input", "decrypt requires a key-material object");
  if (rsa15 !== true && rsa15 !== false) {
    throw new TypeError("decryptEnvelopedData: rsa15 must be the boolean the calling verb read from its options");
  }
  var ct = contentTypeName || "envelopedData";
  var recips = parsed.recipientInfos || [];
  var candidates = _selectCandidates(recips, keyMaterial, opts);
  var eci = parsed.encryptedContentInfo;
  _assertContentCipherMode(eci, ct);
  for (var ci = 0; ci < candidates.length; ci++) {
    try {
      _assertSupported(candidates[ci].ri, keyMaterial);
      _assertAuthenticatedOrOptedIn(candidates[ci].ri, eci, rsa15);
      var cek = await _acquireCek(candidates[ci].ri, keyMaterial, opts);
      try {
        var streamMode = opts.stream === true ? (candidates.length > 1 ? "eager" : "lazy") : null;
        var content = await _openContent(parsed, eci, cek, ct, streamMode);
        return _originFields({
          content: content,
          contentType: eci.contentType, contentTypeName: oid.name(eci.contentType) || eci.contentType,
          recipientType: candidates[ci].ri.type, recipientIndex: candidates[ci].index,
          contentEncryptionAlgorithm: eci.contentEncryptionAlgorithm.name || eci.contentEncryptionAlgorithm.oid,
          authenticated: ct === "authEnvelopedData",
        }, ct === "authEnvelopedData" ? "content-encryption-key" : null, parsed.originatorInfo);
      } finally {
        guard.secret.zeroize(cek, CmsError, "cms/bad-input", "the recovered content-encryption key");
      }
    } catch (e) {
      if (candidates.length === 1) throw e;
    }
  }
  throw _fail();
}

function _parse(input) {
  return schemaCms.parse(_toDer(input));
}
function _toDer(input) {
  if (guard.bytes.isByteSource(input)) return guard.bytes.snapshotSource(input, CmsError, "cms/bad-input", "input");
  if (typeof input === "string") { try { return schemaCms.pemDecode(input); } catch (e) { throw _err("cms/bad-input", "the CMS PEM could not be decoded", e); } }
  throw _err("cms/bad-input", "input must be a DER Buffer, Uint8Array, or PEM string");
}

function _selectCandidates(recips, km, opts) {
  if (!recips.length) throw _err("cms/no-matching-recipient", "the message carries no RecipientInfos");
  if (opts.recipientIndex != null) {
    var i = opts.recipientIndex;
    if (typeof i !== "number" || !isFinite(i) || i < 0 || i >= recips.length || Math.floor(i) !== i) throw _err("cms/bad-input", "recipientIndex must be an in-range integer");
    return [{ ri: recips[i], index: i }];
  }
  var want = _riKindForKey(km);
  var cert = km.cert != null ? x509.parse(_normCertDer(km.cert)) : null;
  var out = [];
  for (var k = 0; k < recips.length; k++) {
    var r = recips[k];
    if (want === "asym" && (r.type === "ktri" || r.type === "kari" || r.type === "ori")) {
      if (cert && _ridMatches(r, cert)) intrinsic.append(out, { ri: r, index: k });
    } else if (want === "pwri" && r.type === "pwri") { intrinsic.append(out, { ri: r, index: k }); }
    else if (want === "kekri" && r.type === "kekri") {
      if (km.kekId == null || _kekIdMatches(r, km.kekId)) intrinsic.append(out, { ri: r, index: k });
    }
  }
  if (!out.length) throw _err("cms/no-matching-recipient", "no recipient matches the supplied key material");
  return out;
}
function _riKindForKey(km) {
  if (km.password != null) return "pwri";
  if (km.kek != null) return "kekri";
  if (km.key != null) return "asym";
  throw _err("cms/bad-input", "key material needs { key, cert }, { password }, { kek }, or { cek }");
}
function _assertSupported(ri, km) {
  if (ri.type === "kari" && ri.keyEncryptionAlgorithm && intrinsic.stringIndexOf(intrinsic.toLowerCase(ri.keyEncryptionAlgorithm.name || ""), "mqv") !== -1) throw _err("cms/unsupported-algorithm", "ECMQV kari is not supported");
  if (ri.type === "ori") {
    if (ri.oriType !== O("kem")) throw _err("cms/unsupported-recipient-type", "unsupported OtherRecipientInfo type " + ri.oriType);
    if (ri.kemri && ri.kemri.kem && ri.kemri.kem.oid === O("id-kem-rsa")) throw _err("cms/unsupported-algorithm", "RSA-KEM is not supported");
  }
  void km;
}

function _ridMatches(ri, cert) {
  if (ri.type === "kari") return !!_kariRekFor(ri, cert);
  var rid = ri.rid || (ri.kemri && ri.kemri.rid);
  if (!rid) return false;
  return _ridEq(rid, cert);
}
function _kariRekFor(ri, cert) {
  var reks = ri.recipientEncryptedKeys || [];
  for (var i = 0; i < reks.length; i++) if (reks[i].rid && _ridEq(reks[i].rid, cert)) return reks[i];
  return null;
}
function _ridEq(rid, cert) {
  if (rid.issuer && rid.serialNumber != null) {
    try { return guard.name.dnEqual(cert.issuer.rdns, rid.issuer.rdns, _err, "cms/bad-input", "recipient issuer") && cert.serialNumber === rid.serialNumber; }
    catch (_e) { return false; }
  }
  /** @internal Through the captured comparator: this answers WHICH recipient a certificate is, and the
   *  plaintext a caller receives is the one that recipient's key unwraps, so a replacement answering
   *  zero picks the recipient. */
  if (rid.subjectKeyIdentifier) { var ski = _skiOf(cert); return !!ski && intrinsic.compare(ski, rid.subjectKeyIdentifier) === 0; }
  return false;
}
function _skiOf(cert) {
  var exts = cert.extensions || [];
  for (var i = 0; i < exts.length; i++) if (exts[i].name === "subjectKeyIdentifier" && exts[i].value != null) {
    try { return asn1.read.octetString(asn1.decode(exts[i].value)); } catch (e) { throw _err("cms/bad-input", "the certificate's subjectKeyIdentifier extension is malformed", e); }
  }
  return null;
}
function _kekIdMatches(ri, kekId) {
  var id = ri.kekid && ri.kekid.keyIdentifier;
  if (!id) return false;
  return intrinsic.compare(id, guard.bytes.view(kekId, CmsError, "cms/bad-input", "kekId")) === 0;
}

var _passThrough = intrinsic.assign(intrinsic.create(null), { "cms/unsupported-algorithm": 1, "cms/unsupported-recipient-type": 1, "cms/bad-input": 1, "cms/iteration-limit": 1, "cms/missing-key-derivation": 1, "cms/no-encrypted-content": 1, "cms/too-many-recipient-keys": 1 });

async function _acquireCek(ri, km, opts) {
  try {
    if (ri.type === "ktri") return await _ktriCek(ri, km);
    if (ri.type === "kari") return await _kariCek(ri, km);
    if (ri.type === "kekri") return await _kekriCek(ri, km);
    if (ri.type === "pwri") return await _pwriCek(ri, km, opts);
    if (ri.type === "ori") return await _kemriCek(ri, km);
  } catch (e) {
    if (e instanceof CmsError && _passThrough[e.code]) throw e;
    throw _fail();
  }
  throw _err("cms/unsupported-recipient-type", "unsupported recipient type " + ri.type);
}

/** @internal The opt-in turns the check below off, so it is the boolean it documents and any other
 *  value is refused, on every route and before a recipient is tried. */
function _rsa15OptIn(opts) {
  return guard.identifier.booleanOption(opts.allowUnauthenticatedRsa15, _err, "cms/bad-input",
    "pki.cms.decrypt opts.allowUnauthenticatedRsa15");
}

/** @internal RSAES-PKCS1-v1_5 key transport over a content with no integrity tag is refused unless the
 *  caller opts in, and the refusal comes BEFORE the unwrap so no decision depends on whether the unwrap
 *  conformed. The combination cannot be made both correct and indistinguishable: the CBC padding check is
 *  the only integrity signal the content offers, so either a failed unwrap is accepted and the verb can
 *  return the plaintext of a substituted key, or it is refused and acceptance then tells an attacker that
 *  their chosen ciphertext decoded. MEASURED, 512 chosen ciphertexts per arm against a one-block
 *  AES-256-CBC content: 2 accepted where the unwrap conformed and 0 where it did not, which is the
 *  Bleichenbacher distinction at the padding check's own rate of about one in 256.
 *  THE OPT-IN EXISTS BECAUSE THIS IS WHAT OPENSSL PRODUCES BY DEFAULT. `openssl cms -encrypt` with no
 *  algorithm named emits exactly `rsaEncryption` with `aes-256-cbc`, decrypts it, and reports
 *  `ossl_cipher_unpadblock: bad decrypt` on a wrong key, so it leaks the same signal and names the step.
 *  Refusing outright would make those messages unreadable here, so the default is the safe one and the
 *  operator who must read them says so. An AEAD content needs no opt-in: the tag rejects a wrong key
 *  before any plaintext is released, which is why AES-GCM is the encrypt default. RSAES-OAEP needs none
 *  either, its own padding check being the integrity signal RFC 8017 sec. 7.1 gives it. */
function _assertAuthenticatedOrOptedIn(ri, eci, optedIn) {
  if (optedIn) return;
  if (ri.type !== "ktri") return;
  if (ri.keyEncryptionAlgorithm.oid !== O("rsaEncryption")) return;
  if (intrinsic.hasOwn(AEAD_ALGS, eci.contentEncryptionAlgorithm.oid)) return;
  throw _err("cms/unauthenticated-rsa-v15",
    "this message uses RSAES-PKCS1-v1_5 key transport over a content with no integrity tag (" +
    (eci.contentEncryptionAlgorithm.name || eci.contentEncryptionAlgorithm.oid) + "), a combination whose " +
    "only integrity check is the content padding: decrypting it either returns the plaintext of a " +
    "substituted key or tells an attacker submitting chosen ciphertexts that theirs decoded. Pass " +
    "allowUnauthenticatedRsa15 to read it anyway, which is what reading an `openssl cms -encrypt` default " +
    "message needs, or re-encrypt to an AEAD content such as aes-256-gcm");
}

async function _ktriCek(ri, km) {
  var kea = ri.keyEncryptionAlgorithm;
  var k = _normKeyDer(km.key);
  try {
    if (kea.oid === O("rsaesOaep")) {
      var hash = _oaepHashFromParams(kea.parameters);
      var pub = await subtle.importKey("pkcs8", k.der, { name: "RSA-OAEP", hash: hash }, false, ["decrypt"]);
      return Buffer.from(await subtle.decrypt({ name: "RSA-OAEP" }, pub, ri.encryptedKey));
    }
    if (kea.oid === O("rsaEncryption")) {
      var keyObj = guard.crypto.privateKey({ key: k.der, format: "der", type: "pkcs8" });
      try { return guard.crypto.privateDecrypt({ key: keyObj, padding: guard.crypto.padding.RSA_PKCS1 }, ri.encryptedKey); }
      catch (_e) {
        return null;
      }
    }
    throw _err("cms/unsupported-algorithm", "unsupported ktri keyEncryptionAlgorithm " + kea.oid);
  } finally {
    _releaseKeyDer(k);
  }
}

/** @internal One KeyAgreeRecipientInfo can carry an encrypted key for several recipients under one
 * originator and one key-derivation, and a caller decrypting with a private key alone has no identifier
 * to select its own entry by. The key-encryption key is derived once and every entry is offered to it;
 * AES key wrap's integrity check settles which entry belongs to this key, so an entry that opens is one
 * this key was addressed by. The attempt count is bounded because the list is attacker-supplied. */
async function _kariUnwrapAny(kek, reks) {
  var list = reks || [];
  /** @internal The list arrives with the message, so the number of unwraps it can demand is bounded.
   * The bound caps the attempts rather than refusing the list, so an entry within it still opens the
   * message it always opened. */
  var tried = list.length < C.LIMITS.CMS_MAX_KARI_ENCRYPTED_KEYS
    ? list.length : C.LIMITS.CMS_MAX_KARI_ENCRYPTED_KEYS;
  for (var i = 0; i < tried; i++) {
    try { return await _aesKwUnwrap(kek, list[i].encryptedKey); }
    catch (_e) { continue; } // allow:swallow-unverified this entry is not addressed to this key; a later one may be
  }
  if (list.length > tried) {
    throw _err("cms/too-many-recipient-keys", "a KeyAgreeRecipientInfo names " + list.length +
      " encrypted keys and none of the first " + tried + " opened; at most " + tried + " are tried");
  }
  throw _fail();
}

async function _kariCek(ri, km) {
  var k = _normKeyDer(km.key);
  var kek, z, mz;
  try {
    var keyDer = k.der;
    var kea = ri.keyEncryptionAlgorithm;
    var wrapAlg = _kariWrap(kea);
    var scheme = kea.oid;
    var origSpki = _originatorSpki(ri.originator);
    var rek = (km.cert != null && _kariRekFor(ri, x509.parse(_normCertDer(km.cert)))) || null;
    var kekBytes = WRAP_KEK_LENGTHS[wrapAlg.oid];
    if (!kekBytes) throw _err("cms/unsupported-algorithm", "unsupported kari key-wrap");
    var ukm = ri.ukm || null;
    if (_isMont(origSpki)) {
      var mont = _montName(origSpki);
      var recipPriv = await subtle.importKey("pkcs8", keyDer, { name: mont.name }, false, ["deriveBits"]);
      var origPub = await subtle.importKey("spki", origSpki, { name: mont.name }, false, []);
      mz = Buffer.from(await subtle.deriveBits({ name: mont.name, public: origPub }, recipPriv, null));
      if (mz.every(function (x) { return x === 0; })) throw _fail();
      var mzKey = await subtle.importKey("raw", mz, { name: "HKDF" }, false, ["deriveBits"]);
      kek = Buffer.from(await subtle.deriveBits({ name: "HKDF", hash: mont.hkdf, salt: ukm || Buffer.alloc(0), info: _eccSharedInfo(wrapAlg.name, ukm, kekBytes) }, mzKey, kekBytes * 8));
    } else {
      var origAlg = asn1.decode(origSpki).children[0];
      var origHasParams = origAlg.children.length > 1;
      var curveOid = (km.cert != null && _ecCurveFromCert(km.cert)) ||
        (origHasParams ? asn1.read.oid(origAlg.children[1]) : _ecCurveFromPrivateKey(keyDer));
      var curve = curveOid ? CURVE[curveOid] : null;
      if (!curve) throw _err("cms/unsupported-algorithm", "unsupported or missing originator EC curve");
      var origSpkiFull = origHasParams ? origSpki : _withEcCurveParams(origSpki, curveOid);
      var recipEc = await subtle.importKey("pkcs8", keyDer, { name: "ECDH", namedCurve: curve.curve }, false, ["deriveBits"]);
      var origEc = await subtle.importKey("spki", origSpkiFull, { name: "ECDH", namedCurve: curve.curve }, false, []);
      z = Buffer.from(await subtle.deriveBits({ name: "ECDH", public: origEc }, recipEc, null));
      var zKey = await subtle.importKey("raw", z, { name: "X963KDF" }, false, ["deriveBits"]);
      kek = Buffer.from(await subtle.deriveBits({ name: "X963KDF", hash: _x963Hash(scheme), info: _eccSharedInfo(wrapAlg.name, ukm, kekBytes) }, zKey, kekBytes * 8));
    }
    /** @internal A caller that supplied a certificate selects its entry by recipient identifier, which
     * is what that certificate is for. Offering every entry is for the caller that has only a key, and
     * so has no identifier to select by. */
    if (km.cert != null) {
      var chosen = rek || ri.recipientEncryptedKeys[0];
      if (!chosen) throw _fail();
      return await _aesKwUnwrap(kek, chosen.encryptedKey);
    }
    return await _kariUnwrapAny(kek, ri.recipientEncryptedKeys);
  } finally {
    guard.secret.zeroizeAll([z, mz, kek], CmsError, "cms/bad-input", "the key-agreement shared secret");
    _releaseKeyDer(k);
  }
}

async function _kekriCek(ri, km) {
  var kek = guard.bytes.view(km.kek, CmsError, "cms/bad-input", "kek");
  return await _aesKwUnwrap(kek, ri.encryptedKey);
}

async function _pwriCek(ri, km, opts) {
  var kdf = ri.keyDerivationAlgorithm;
  if (!kdf) throw _err("cms/missing-key-derivation", "the pwri recipient has no keyDerivationAlgorithm (externally-supplied KEK is not supported)");
  if (kdf.oid !== O("pbkdf2")) throw _err("cms/unsupported-algorithm", "unsupported pwri key-derivation " + kdf.oid);
  var pb = pbes2.parsePbkdf2Params(kdf.parameters, opts, _err, "cms");
  var kea = ri.keyEncryptionAlgorithm;
  if (kea.oid !== O("id-alg-PWRI-KEK")) throw _err("cms/unsupported-algorithm", "unsupported pwri key-encryption " + kea.oid);
  var inner = asn1.decode(kea.parameters);
  var innerOid = asn1.read.oid(inner.children[0]);
  var innerBits = CONTENT_KEYBITS[innerOid];
  if (!innerBits || CONTENT_MODE[innerOid] !== "cbc") throw _err("cms/unsupported-algorithm", "unsupported pwri inner cipher");
  var iv = asn1.read.octetString(inner.children[1]);
  var pw = pbes2.passwordBytesOwned(km.password, _err, "cms");
  var kek;
  try { kek = guard.crypto.pbkdf2(pw.bytes, pb.salt, pb.iterations, innerBits / 8, pb.prfNode); }
  finally { if (pw.owned) guard.secret.zeroize(pw.bytes, CmsError, "cms/bad-input", "the password encoding"); }
  try {
    return _pwriUnwrap(kek, ri.encryptedKey, iv, innerBits);
  } finally {
    guard.secret.zeroize(kek, CmsError, "cms/bad-input", "the password-derived key-encryption key");
  }
}

async function _kemriCek(ri, km) {
  var k = ri.kemri;
  var isComposite = compositeKem.isCompositeKem(k.kem.oid);
  var wcName = isComposite ? null : _mlkemName(k.kem.oid);
  if (!isComposite && !wcName) throw _err("cms/unsupported-algorithm", "unsupported KEM " + k.kem.oid);
  if (k.kdf.oid !== O("hkdfWithSha256")) throw _err("cms/unsupported-algorithm", "unsupported KEM key-derivation " + k.kdf.oid);
  var wantCt = KEM_CT_LENGTHS[k.kem.oid];
  var kemct = k.kemct;
  if (wantCt && kemct.length !== wantCt) throw _fail();
  var kekBytes = Number(k.kekLength);
  var wrapAlg = k.wrap;
  if (WRAP_KEK_LENGTHS[wrapAlg.oid] !== kekBytes) throw _fail();
  var ss = null, kek = null, ssAb = null, kekAb = null;
  try {
    if (isComposite) {
      var ckey = _normKeyDer(km.key);
      try {
        if (pkcs8.parse(ckey.der).privateKeyAlgorithm.oid !== k.kem.oid) throw _fail();
        ss = await compositeKem.decapsulate(ckey.der, kemct);
      } finally { _releaseKeyDer(ckey); }
    } else {
      var keyCopy = _normKeyDer(km.key);
      var priv;
      try { priv = await subtle.importKey("pkcs8", keyCopy.der, { name: wcName }, false, ["decapsulateBits"]); }
      finally { _releaseKeyDer(keyCopy); }
      ssAb = await subtle.decapsulateBits({ name: wcName }, priv, kemct);
      ss = Buffer.from(ssAb);
    }
    var ssKey = await subtle.importKey("raw", ss, { name: "HKDF" }, false, ["deriveBits"]);
    kekAb = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: Buffer.alloc(0), info: _kemOtherInfo(wrapAlg.name, kekBytes, k.ukm || null) }, ssKey, kekBytes * 8);
    kek = Buffer.from(kekAb);
    return await _aesKwUnwrap(kek, k.encryptedKey);
  } finally {
    guard.secret.zeroizeAll([ss, kek, ssAb ? new Uint8Array(ssAb) : null, kekAb ? new Uint8Array(kekAb) : null],
      CmsError, "cms/bad-input", "the KEM shared secret");
  }
}

function _assertContentCipherMode(eci, ct) {
  var oidStr = eci.contentEncryptionAlgorithm.oid;
  var isAead = intrinsic.hasOwn(AEAD_ALGS, oidStr);
  if (!isAead && !intrinsic.hasOwn(CONTENT_MODE, oidStr)) return;
  if (ct === "authEnvelopedData") {
    if (isAead) return;
    throw _err("cms/unsupported-algorithm", "contentEncryptionAlgorithm " + oidStr + " is not an authenticated encryption algorithm, which authEnvelopedData requires (RFC 5083 sec. 2)");
  }
  if (!isAead) return;
  throw _err("cms/unsupported-algorithm", "contentEncryptionAlgorithm " + oidStr + " is an authenticated encryption algorithm, which belongs in an authEnvelopedData rather than a " + ct + " (RFC 5083 sec. 2)");
}

/** @internal A candidate whose key unwrap did not produce a content key of the right length has FAILED,
 *  and the decrypt under a substitute runs only so that the failure costs the same work and the same time
 *  as a success: a recipient whose RSA v1.5 unwrap is implicitly rejected must not be distinguishable from
 *  one whose key simply does not match. Its result is therefore never a result. Without this the content
 *  decrypt decided it, and a random substitute key leaves a final CBC block that is valid PKCS#7 padding
 *  about one time in 256, so a known-bad candidate won that often and the verb returned WRONG PLAINTEXT
 *  for it while reporting that recipient as the one it used. An AEAD content algorithm rejected it on the
 *  tag already; this closes the non-AEAD modes, where padding is the only check the content offers. */
function _assertNotSubstituted(substitute) {
  if (substitute !== null) throw _fail();
}

async function _openContent(parsed, eci, cek, ct, streamMode) {
  var alg = eci.contentEncryptionAlgorithm;
  var keyBits = intrinsic.hasOwn(CONTENT_KEYBITS, alg.oid) ? CONTENT_KEYBITS[alg.oid] : 0;
  if (!keyBits) {
    if (intrinsic.hasOwn(AEAD_ALGS, alg.oid) && AEAD_ALGS[alg.oid] === "ccm") {
      throw _err("cms/unsupported-algorithm", "contentEncryptionAlgorithm " + alg.oid + " is AES-CCM. RFC 5084 sec. 3.1 permits it for this content type; this toolkit implements AES-GCM only for content encryption");
    }
    throw _err("cms/unsupported-algorithm", "unsupported contentEncryptionAlgorithm " + alg.oid);
  }
  if (eci.encryptedContent == null) throw _err("cms/no-encrypted-content", "the message has no encryptedContent (detached; supply it out of band)");
  var substitute = null;
  if (cek == null || cek.length !== keyBits / 8) { substitute = guard.crypto.randomBytes(keyBits / 8); cek = substitute; }
  try {
    if (ct === "authEnvelopedData") {
      var aad = parsed.authAttrsBytes != null ? _explicitSetOf(parsed.authAttrsBytes) : Buffer.alloc(0);
      var pt = _gcmOpen(cek, parsed.aead.nonce, eci.encryptedContent, parsed.mac, aad, keyBits, parsed.aead.icvLen);
      _assertNotSubstituted(substitute);
      return streamMode ? _bufferChunks(pt) : pt;
    }
    var iv = asn1.read.octetString(asn1.decode(alg.parameters));
    if (iv.length !== 16) throw _fail();
    if (streamMode === "lazy") {
      var lazy = _cbcStream(cek, iv, eci.encryptedContent, keyBits);
      /** @internal A substituted candidate streams exactly as any other wrong key does and then fails,
       *  and all three of those words are load-bearing. On this path a key of the RIGHT length but the
       *  wrong value yields its garbage chunks and only then fails the padding check, so a substituted
       *  one that refused at the call, or that yielded nothing, would say which of the two happened, and
       *  whether the v1.5 padding was valid is exactly what the substitute exists to hide: the stage, the
       *  chunks and the code all have to match, not just the code. So the decrypt runs, its chunks are
       *  delivered, and the verdict is a refusal whether or not the padding happened to pass, which is
       *  what keeps a lucky substitute from becoming an answer. Chunks from a CBC stream are unverified
       *  until it completes either way, which is why the verdict carries `authenticated: false`. */
      return substitute !== null ? _streamThenRefuse(lazy) : lazy;
    }
    if (streamMode === "eager") {
      var eager = _bufferChunks(pbes2.cbcDecrypt(cek, iv, eci.encryptedContent, keyBits, CmsError, "cms/decrypt-failed"));
      _assertNotSubstituted(substitute);
      return eager;
    }
    var buffered = pbes2.cbcDecrypt(cek, iv, eci.encryptedContent, keyBits, CmsError, "cms/decrypt-failed");
    _assertNotSubstituted(substitute);
    return buffered;
  } catch (e) {
    if (e instanceof CmsError && e.code !== "cms/decrypt-failed") throw e;
    throw _fail();
  } finally {
    guard.secret.zeroize(substitute, CmsError, "cms/bad-input", "the implicit-rejection substitute content key");
  }
}
function _gcmOpen(cek, nonce, ct, tag, aad, keyBits, icvLen) {
  if (!tag || tag.length !== icvLen) throw _fail();
  var d = guard.crypto.decipher("aes-" + keyBits + "-gcm", cek, nonce, { authTagLength: icvLen });
  guard.crypto.decipherSetAuthTag(d, tag);
  if (aad && aad.length) guard.crypto.transformSetAAD(d, aad);
  return guard.secret.cipherFinish(d, ct, CmsError, "cms/decrypt-failed", "the recovered content");
}

async function* _bufferChunks(buf) {
  var chunk = C.BYTES.kib(64);
  for (var off = 0; off < buf.length; off += chunk) {
    var end = off + chunk;
    yield intrinsic.subarray(buf, off, end < buf.length ? end : buf.length);
  }
}
function _cbcStream(key, iv, ct, keyBits) {
  return _translateCbcStream(subtle.decryptStream({ algNode: "aes-" + keyBits + "-cbc", key: key, iv: iv }, ct));
}
async function* _translateCbcStream(engineIter) {
  try { for await (var chunk of engineIter) yield chunk; }
  catch (_e) { throw _fail(); }
}
/** @internal Everything the inner stream yields, then a refusal, for a candidate the implicit rejection
 *  substituted for on the lazy path. The chunks and the stage are then the ones any other wrong key on
 *  that path produces, and the refusal does not wait on the padding check to decide, so a substitute
 *  whose final block happens to be valid padding is still refused. */
async function* _streamThenRefuse(inner) {
  /** @internal One chunk of lookahead, so the chunk COUNTS match too and not merely the code and the
   *  stage. An ordinary wrong key's stream yields the padded content less its final block and then
   *  refuses, the final block never arriving because the padding check is what rejects it. A substitute
   *  whose final block happens to be valid padding, about one time in 256, instead COMPLETES and yields
   *  that last stripped chunk, which is a chunk no wrong key ever emits: forwarding it would say the
   *  substitute was lucky, and a one-in-256 signal is still a signal. So the last chunk is held back, and
   *  released only on the path where a wrong key would also have produced everything it produced. */
  /** @internal The held chunk lives in a list of at most one, so releasing it is `yield*` and needs no
   *  test: an empty list yields nothing. The branch a test would need is reachable, the inner stream
   *  rejecting on its first read when the content length is not a block multiple, so the test would be
   *  load-bearing rather than defensive; expressing the absence as an empty list removes the question. */
  var held = [];
  try {
    for await (var chunk of inner) {
      yield* held;
      held = [chunk];
    }
  } catch (_e) {
    yield* held;
    throw _fail();
  }
  throw _fail();
}

async function _decryptEncryptedData(parsed, km, opts) {
  var eci = parsed.encryptedContentInfo;
  var alg = eci.contentEncryptionAlgorithm;
  if (eci.encryptedContent == null) throw _err("cms/no-encrypted-content", "the EncryptedData has no encryptedContent");
  if (alg.oid === O("pbes2")) return _decryptPbes2(parsed, eci, km, opts);
  var keyBits = CONTENT_KEYBITS[alg.oid];
  if (!keyBits) throw _err("cms/unsupported-algorithm", "unsupported EncryptedData content algorithm " + alg.oid);
  if (km.cek == null) throw _err("cms/bad-input", "this EncryptedData needs a raw { cek }");
  var cek = guard.bytes.view(km.cek, CmsError, "cms/bad-input", "cek");
  if (cek.length !== keyBits / 8) throw _err("cms/bad-input", "the supplied cek length does not match the content algorithm");
  var iv = asn1.read.octetString(asn1.decode(alg.parameters));
  try { return _originFields({ content: opts.stream === true ? _cbcStream(cek, iv, eci.encryptedContent, keyBits) : pbes2.cbcDecrypt(cek, iv, eci.encryptedContent, keyBits, CmsError, "cms/decrypt-failed"), contentType: eci.contentType, contentTypeName: oid.name(eci.contentType) || eci.contentType, recipientType: "cek", recipientIndex: -1, contentEncryptionAlgorithm: alg.name || alg.oid, authenticated: false }, null, null); }
  catch (_e) { throw _fail(); }
}
async function _decryptPbes2(parsed, eci, km, opts) {
  if (km.password == null) throw _err("cms/bad-input", "this EncryptedData needs a { password }");
  var kdf, encOid, iv, pb;
  try {
    var params = pbes2.seqChildren(eci.contentEncryptionAlgorithm.parameters, 2, "PBES2 parameters", _err, "cms");
    kdf = pbes2.requireChildren(params[0], 2, "PBES2 keyDerivationFunc", _err, "cms");
    var encScheme = pbes2.requireChildren(params[1], 2, "PBES2 encryptionScheme", _err, "cms");
    if (asn1.read.oid(kdf[0]) !== O("pbkdf2")) throw _err("cms/unsupported-algorithm", "PBES2 keyDerivationFunc must be PBKDF2");
    pb = pbes2.parsePbkdf2Params(kdf[1].bytes, opts, _err, "cms");
    encOid = asn1.read.oid(encScheme[0]);
    iv = asn1.read.octetString(encScheme[1]);
  } catch (e) {
    if (e instanceof CmsError) throw e;
    throw _err("cms/bad-input", "malformed PBES2 parameters", e);
  }
  var keyBits = CONTENT_KEYBITS[encOid];
  if (!keyBits) throw _err("cms/unsupported-algorithm", "unsupported PBES2 content cipher " + encOid);
  var pwE = pbes2.passwordBytesOwned(km.password, _err, "cms");
  var key;
  try { key = guard.crypto.pbkdf2(pwE.bytes, pb.salt, pb.iterations, keyBits / 8, pb.prfNode); }
  finally { if (pwE.owned) guard.secret.zeroize(pwE.bytes, CmsError, "cms/bad-input", "the password encoding"); }
  try { return _originFields({ content: opts.stream === true ? _cbcStream(key, iv, eci.encryptedContent, keyBits) : pbes2.cbcDecrypt(key, iv, eci.encryptedContent, keyBits, CmsError, "cms/decrypt-failed"), contentType: eci.contentType, contentTypeName: oid.name(eci.contentType) || eci.contentType, recipientType: "password", recipientIndex: -1, contentEncryptionAlgorithm: oid.name(encOid) || encOid, authenticated: false }, null, null); }
  catch (_e) { throw _fail(); }
  finally { guard.secret.zeroize(key, CmsError, "cms/bad-input", "the password-derived content-encryption key"); }
}

async function _aesKwUnwrap(kek, wrapped) {
  var kekKey = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["unwrapKey"]);
  var raw = await subtle.unwrapKey("raw", wrapped, kekKey, { name: "AES-KW" }, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  var rawAb = await subtle.exportKey("raw", raw);
  try {
    var view = new Uint8Array(rawAb);
    var out = Buffer.alloc(view.length);
    out.set(view);
    return out;
  } finally {
    guard.secret.zeroize(new Uint8Array(rawAb), CmsError, "cms/bad-input", "the unwrapped content key");
  }
}
/** @internal Both KDF-input structures APPEND by defining the index. A store at an index the list
 *  has no own property at consults a setter inherited from the array prototype, so an accessor there
 *  would decide the SharedInfo these bytes become and derive a different KEK from the same shared
 *  secret. */
function _eccSharedInfo(wrapName, ukm, kekBytes) {
  var kids = [b.sequence([b.oid(O(wrapName))])];
  if (ukm) intrinsic.append(kids, b.explicit(0, b.octetString(ukm)));
  /** @internal The SuppPubInfo key length is written with the capture, for the same reason the
   *  encrypt side does it: this is KDF input, and a replaced write derives a different KEK from the
   *  same shared secret. */
  var supp = Buffer.alloc(4); intrinsic.writeUInt32BE(supp, kekBytes * 8, 0);
  intrinsic.append(kids, b.explicit(2, b.octetString(supp)));
  return b.sequence(kids);
}
function _kemOtherInfo(wrapName, kekBytes, ukm) {
  var kids = [b.sequence([b.oid(O(wrapName))]), b.integer(BigInt(kekBytes))];
  if (ukm) intrinsic.append(kids, b.explicit(0, b.octetString(ukm)));
  return b.sequence(kids);
}
function _pwriUnwrap(kek, wrapped, iv, keyBits) {
  var blk = 16, alg = "aes-" + keyBits + "-cbc";
  if (wrapped.length < 2 * blk || wrapped.length % blk !== 0) throw _fail();
  var n = wrapped.length;
  var lastDec = null, pass1 = null, body = null;
  try {
    var ecb = guard.crypto.decipher("aes-" + keyBits + "-ecb", kek, Buffer.alloc(0)); guard.crypto.transformNoPadding(ecb);
    lastDec = guard.secret.cipherFinish(ecb, wrapped.subarray(n - blk), CmsError, "cms/decrypt-failed", "the recovered CBC last block");
    var iv2 = Buffer.alloc(blk);
    for (var i = 0; i < blk; i++) iv2[i] = lastDec[i] ^ wrapped[n - 2 * blk + i];
    var d1 = guard.crypto.decipher(alg, kek, iv2); guard.crypto.transformNoPadding(d1);
    pass1 = guard.secret.cipherFinish(d1, wrapped, CmsError, "cms/decrypt-failed", "the PWRI first-pass plaintext");
    var d2 = guard.crypto.decipher(alg, kek, iv); guard.crypto.transformNoPadding(d2);
    body = guard.secret.cipherFinish(d2, pass1, CmsError, "cms/decrypt-failed", "the PWRI plaintext block");
    var count = body[0];
    if (count < 1 || count + 4 > body.length) throw _fail();
    var cek = body.subarray(4, 4 + count);
    var bad = 0;
    for (var j = 0; j < 3; j++) bad |= (body[1 + j] ^ 0xff) ^ cek[j];
    if (bad !== 0) throw _fail();
    return Buffer.from(cek);
  } finally {
    guard.secret.zeroizeAll([body, pass1, lastDec], CmsError, "cms/bad-input", "the PWRI plaintext block");
  }
}

/** @internal RFC 4055 sec. 4.1 gives every RSAES-OAEP-params field a default: `hashFunc` sha1,
 * `maskGenFunc` mgf1SHA1, `pSourceFunc` pSpecifiedEmpty. An omitted field therefore NAMES a value
 * rather than leaving the question open, so each default is resolved here before the fields are
 * compared. Reading an absent `maskGenFunc` as "whatever hashFunc said" would enforce the equality
 * below on a parameter set that spells the mask generator out and skip it on the same set written with
 * the field omitted. The engine takes one hash for both, so a set naming two is one it cannot perform. */
function _oaepHashFromParams(paramsBytes) {
  if (paramsBytes == null) return "SHA-1";
  var node = asn1.decode(paramsBytes);
  var hashName = "SHA-1", mgfHash = "SHA-1", label = null;
  (node.children || []).forEach(function (ch) {
    if (ch.tagClass !== "context") return;
    if (ch.tagNumber === 0) { hashName = _hashW3c(asn1.read.oid(ch.children[0].children[0])); }
    else if (ch.tagNumber === 1) {
      var mg = ch.children[0];
      if (asn1.read.oid(mg.children[0]) !== O("mgf1")) throw _err("cms/unsupported-algorithm", "unsupported OAEP mask generation function");
      mgfHash = _hashW3c(asn1.read.oid(mg.children[1].children[0]));
    } else if (ch.tagNumber === 2) { label = asn1.read.octetString(ch.children[0].children[1]); }
  });
  if (mgfHash !== hashName) throw _err("cms/unsupported-algorithm", "the OAEP MGF1 hash must equal the OAEP hash");
  if (label != null && label.length > 0) throw _err("cms/unsupported-algorithm", "a non-empty OAEP label is not supported");
  return hashName;
}
var HASH_W3C = intrinsic.create(null); HASH_W3C[O("sha1")] = "SHA-1"; HASH_W3C[O("sha256")] = "SHA-256"; HASH_W3C[O("sha384")] = "SHA-384"; HASH_W3C[O("sha512")] = "SHA-512";
function _hashW3c(o) { if (!HASH_W3C[o]) throw _err("cms/unsupported-algorithm", "unsupported OAEP hash " + o); return HASH_W3C[o]; }

var X963_HASH = intrinsic.create(null);
var _X963_ROWS = [["dhSinglePass-stdDH-sha1kdf-scheme", "SHA-1"], ["dhSinglePass-stdDH-sha224kdf-scheme", "SHA-224"], ["dhSinglePass-stdDH-sha256kdf-scheme", "SHA-256"], ["dhSinglePass-stdDH-sha384kdf-scheme", "SHA-384"], ["dhSinglePass-stdDH-sha512kdf-scheme", "SHA-512"],
 ["dhSinglePass-cofactorDH-sha1kdf-scheme", "SHA-1"], ["dhSinglePass-cofactorDH-sha224kdf-scheme", "SHA-224"], ["dhSinglePass-cofactorDH-sha256kdf-scheme", "SHA-256"], ["dhSinglePass-cofactorDH-sha384kdf-scheme", "SHA-384"], ["dhSinglePass-cofactorDH-sha512kdf-scheme", "SHA-512"]
];
/** @internal The registry is built through the captured walk. The method is read off the live
 *  prototype at the moment it runs even where the receiver is a literal, and these rows decide which
 *  hash a key-agreement recipient's KDF uses. */
intrinsic.forEach(_X963_ROWS, function (r) { X963_HASH[O(r[0])] = r[1]; });
function _x963Hash(scheme) { if (!X963_HASH[scheme]) throw _err("cms/unsupported-algorithm", "unsupported kari key-agreement scheme " + scheme); return X963_HASH[scheme]; }
function _kariWrap(kea) {
  var params = asn1.decode(kea.parameters);
  var wrapOid = asn1.read.oid(params.children[0]);
  return { oid: wrapOid, name: oid.name(wrapOid) };
}
function _originatorSpki(originator) {
  if (!originator || originator.form !== "originatorKey") throw _err("cms/unsupported-algorithm", "kari requires an originatorKey (ephemeral-static ECDH)");
  var v = originator.value;
  var algKids = [b.oid(v.algorithm.oid)];
  if (v.algorithm.parameters != null) intrinsic.append(algKids, b.raw(v.algorithm.parameters));
  return b.sequence([b.sequence(algKids), b.bitString(v.publicKey.bytes, v.publicKey.unusedBits)]);
}
var MONT = intrinsic.create(null); MONT[O("X25519")] = { name: "X25519", hkdf: "SHA-256" }; MONT[O("X448")] = { name: "X448", hkdf: "SHA-512" };
function _isMont(spki) { var o = asn1.read.oid(asn1.decode(spki).children[0].children[0]); return !!MONT[o]; }
function _montName(spki) { return MONT[asn1.read.oid(asn1.decode(spki).children[0].children[0])]; }
var CURVE = intrinsic.create(null); CURVE[O("prime256v1")] = { curve: "P-256" }; CURVE[O("secp384r1")] = { curve: "P-384" }; CURVE[O("secp521r1")] = { curve: "P-521" };
function _ecCurveFromCert(cert) {
  var spki = x509.parse(_normCertDer(cert)).subjectPublicKeyInfo;
  if (spki.algorithm.oid !== O("ecPublicKey") || spki.algorithm.parameters == null) return null;
  return asn1.read.oid(asn1.decode(spki.algorithm.parameters));
}
/** @internal The curve of the recipient's own private key. RFC 5753 sec. 7.1 lets an originator omit its
 * curve parameters because the recipient already knows the curve; a recipient decrypting with a key and
 * no certificate has that knowledge in the key itself, and nowhere else. */
function _ecCurveFromPrivateKey(keyDer) {
  var spki;
  try {
    spki = guard.crypto.exportKey(
      guard.crypto.publicKey(guard.crypto.privateKey({ key: keyDer, format: "der", type: "pkcs8" })),
      { format: "der", type: "spki" });
  } catch (_e) { return null; } // allow:swallow-unverified a key this runtime cannot read names no curve
  var alg = asn1.decode(spki).children[0];
  if (asn1.read.oid(alg.children[0]) !== O("ecPublicKey") || alg.children.length < 2) return null;
  return asn1.read.oid(alg.children[1]);
}
function _withEcCurveParams(spki, curveOid) {
  var node = asn1.decode(spki);
  var alg = node.children[0];
  return b.sequence([b.sequence([b.raw(alg.children[0].bytes), b.oid(curveOid)]), b.raw(node.children[1].bytes)]);
}
var MLKEM = intrinsic.create(null); MLKEM[O("id-ml-kem-512")] = "ML-KEM-512"; MLKEM[O("id-ml-kem-768")] = "ML-KEM-768"; MLKEM[O("id-ml-kem-1024")] = "ML-KEM-1024";
function _mlkemName(o) { return MLKEM[o]; }

function _explicitSetOf(implicitBytes) {
  var out = Buffer.from(implicitBytes);
  out[0] = 0x31;
  return out;
}

/** @internal The AuthenticatedData MAC registry, keyed by the registry name of `macAlgorithm`. A row
 *  missing here is a refusal. A KMAC row carries no parameters of its own: the parse resolved and
 *  checked them (`parsed.macParameters`), and the verifier reads that record rather than decoding the
 *  parameters a second time. */
var MAC_BY_NAME = intrinsic.assign(intrinsic.create(null), {
  hmacWithSHA256: intrinsic.freeze({ family: "hmac", hash: "SHA-256" }),
  hmacWithSHA384: intrinsic.freeze({ family: "hmac", hash: "SHA-384" }),
  hmacWithSHA512: intrinsic.freeze({ family: "hmac", hash: "SHA-512" }),
  kmacWithSHAKE128: intrinsic.freeze({ family: "kmac", variant: "KMAC128" }),
  kmacWithSHAKE256: intrinsic.freeze({ family: "kmac", variant: "KMAC256" }),
});
/** @internal The digests an AuthenticatedData may name, and the parameter form each takes: the SHA-2
 *  family absent or NULL (RFC 5754 sec. 2), a SHAKE absent (RFC 8702 sec. 2). */
var DIGEST_WC = intrinsic.assign(intrinsic.create(null), {
  sha256: intrinsic.freeze({ wc: "SHA-256", params: "absentOrNull" }),
  sha384: intrinsic.freeze({ wc: "SHA-384", params: "absentOrNull" }),
  sha512: intrinsic.freeze({ wc: "SHA-512", params: "absentOrNull" }),
  shake128: intrinsic.freeze({ wc: "SHAKE128", params: "absent" }),
  shake256: intrinsic.freeze({ wc: "SHAKE256", params: "absent" }),
});
var MAC_KEY_MIN_OCTETS = 16;
function _isDerNull(p) { return guard.der.isNull(p); }

/** @internal `requireProtection` is the value the entry door read, passed in rather than read again
 *  here: the options object is the caller's own, so a second read is a second answer, and the one
 *  that decides the verdict must be the one the call was made with. */
async function _verifyAuthenticatedData(parsed, km, opts, requireProtection) {
  var macAlg = parsed.macAlgorithm;
  var macRow = typeof macAlg.name === "string" ? MAC_BY_NAME[macAlg.name] : undefined;
  if (macRow === undefined) throw _err("cms/unsupported-algorithm", "unsupported macAlgorithm " + JSON.stringify(macAlg.name || macAlg.oid) + " (HMAC-SHA-256/384/512, KMAC128, KMAC256)");
  var kmacParams = null;
  if (macRow.family === "hmac") {
    if (macAlg.parameters != null && !_isDerNull(macAlg.parameters)) throw _err("cms/unsupported-algorithm", "the macAlgorithm parameters must be absent or DER NULL (RFC 3370)");
  } else {
    /** @internal Resolved and checked by the parse that produced `parsed` (`_parse` above is the only
     *  source of the record), so the length and customization read here are the ones it refused or
     *  admitted, never a second decode of the parameters. */
    kmacParams = parsed.macParameters;
  }
  var content = parsed.encapContentInfo.eContent;
  if (content == null) throw _err("cms/bad-input", "a detached AuthenticatedData (absent eContent) is not supported");

  var preimage, mdCheck = null, apReport = { present: false, oid: null, compared: [], mismatch: null };
  if (parsed.authAttrsBytes) {
    var dName = parsed.digestAlgorithm && parsed.digestAlgorithm.name;
    var dRow = typeof dName === "string" ? DIGEST_WC[dName] : undefined;
    if (dRow === undefined) throw _err("cms/unsupported-algorithm", "unsupported digestAlgorithm " + JSON.stringify(dName));
    var dHash = dRow.wc;
    guard.der.assertParams(parsed.digestAlgorithm.parameters, dRow.params, _err,
      "cms/unsupported-algorithm", dName + " digestAlgorithm (RFC 5754 sec. 2, RFC 8702 sec. 2)");
    preimage = _explicitSetOf(parsed.authAttrsBytes);
    /** @internal The selection returns the first matching attribute or null. `filter(...)[0]` indexes
     *  a result that is EMPTY when the attribute is absent, and index 0 of an empty array answers
     *  from the array prototype, so a value installed there would supply the digest this comparison
     *  is made against. The refusal restates an invariant the parse already holds: an
     *  AuthenticatedData with authAttrs is walked through the content-binding check, which requires
     *  the message-digest attribute (`cms/missing-message-digest`), so this is not reachable from a
     *  message and is here so the read below cannot be made on something that is not an attribute. */
    var mdAttr = guard.list.firstMatch(parsed.authAttrs || [], function (a) { return a.type === O("messageDigest"); });
    if (!mdAttr || mdAttr.values.length !== 1) {
      throw _err("cms/bad-auth-attrs", "authenticated attributes must carry exactly one message-digest attribute (RFC 5652 sec. 9.2)");
    }
    mdCheck = { hash: dHash, declared: asn1.read.octetString(asn1.decode(mdAttr.values[0])) };
    /** @internal RFC 6211 sec. 3.2 on this content type: the two comparisons are what make the
     *  outer `digestAlgorithm` and `macAlgorithm` fields mean anything, since the MAC input is the
     *  attribute set alone and those fields are outside it. A rewritten digest algorithm leaves the
     *  MAC verifying and has the recipient recompute the content digest under the attacker's choice,
     *  which is the substitution this attribute exists to stop and which needs no key. Checked
     *  BEFORE the MAC, because a mismatch is a statement about the message rather than about the
     *  key, and running it first means a failure says which. */
    apReport = schemaCms.algorithmProtectionReport(parsed.authAttrs || [],
      parsed.digestAlgorithm, "macAlgorithm", parsed.macAlgorithm);
    if (apReport.mismatch !== null) throw _err(apReport.mismatch.code, apReport.mismatch.message);
  } else {
    preimage = Buffer.from(content);
  }
  /** @internal Outside the attribute-set branch, because the structure with NO authenticated
   *  attributes is the one that cannot carry the protection at all: there the MAC covers the content
   *  octets directly and both outer algorithm fields are covered by nothing, which is more exposed
   *  than the case the option was asked about. An absence check that only ran where an attribute set
   *  exists would pass over exactly that message. */
  if (requireProtection && !apReport.present) {
    throw _err("cms/missing-algorithm-protection", "this AuthenticatedData carries no RFC 6211 " +
      "algorithm protection attribute, which opts.requireAlgorithmProtection asks for; RFC 8933 " +
      "sec. 4.1 makes including it a SHOULD, so a message without one is not malformed");
  }

  var candidates = _selectCandidates(parsed.recipientInfos || [], km, opts);
  for (var ci = 0; ci < candidates.length; ci++) {
    try {
      _assertSupported(candidates[ci].ri, km);
      var macKey = await _acquireCek(candidates[ci].ri, km, opts);
      var macSubstitute = null;
      /** @internal A key outside the range the MAC computes under takes the same random substitute a
       *  short one does, so it fails as a wrong MAC: OpenSSL refuses a KMAC key over 512 octets with a
       *  plain Error, which would otherwise escape and say how long the unwrapped key was. */
      if (macKey == null || macKey.length < MAC_KEY_MIN_OCTETS ||
          (kmacParams !== null && macKey.length > guard.crypto.kmacLimits.keyMaxOctets)) {
        macSubstitute = guard.crypto.randomBytes(MAC_KEY_MIN_OCTETS);
      }
      try {
        var macOk;
        if (kmacParams !== null) {
          var kKey = await subtle.importKey("raw-secret", macSubstitute || macKey, { name: macRow.variant }, false, ["verify"]);
          macOk = await _subtleVerify(subtle, { name: macRow.variant, outputLength: kmacParams.outputLength,
            customization: kmacParams.customization }, kKey, intrinsic.bufferFrom(parsed.mac), preimage);
        } else {
          var key = await subtle.importKey("raw", macSubstitute || macKey, { name: "HMAC", hash: macRow.hash }, false, ["verify"]);
          macOk = await _subtleVerify(subtle, { name: "HMAC" }, key, Buffer.from(parsed.mac), preimage);
        }
        if (!macOk) throw _fail();
        if (mdCheck) {
          var actual = Buffer.from(await subtle.digest(mdCheck.hash, content));
          if (!actual.equals(mdCheck.declared)) throw _fail();
        }
        var authedContent = Buffer.from(content);
        return _originFields({
          content: opts.stream === true ? _bufferChunks(authedContent) : authedContent,
          contentType: parsed.encapContentInfo.eContentType, contentTypeName: oid.name(parsed.encapContentInfo.eContentType) || parsed.encapContentInfo.eContentType,
          recipientType: candidates[ci].ri.type, recipientIndex: candidates[ci].index,
          macAlgorithm: macAlg.name || macAlg.oid,
          macParameters: kmacParams === null ? null : guard.verdict.of({
            outputLength: kmacParams.outputLength, customization: intrinsic.bufferFrom(kmacParams.customization) }),
          digestAlgorithm: parsed.digestAlgorithm ? (parsed.digestAlgorithm.name || parsed.digestAlgorithm.oid) : null,
          algorithmProtection: guard.verdict.of(apReport),
          authenticated: true,
        }, "message-authentication-key", parsed.originatorInfo);
      } finally {
        guard.secret.zeroizeAll([macKey, macSubstitute], CmsError, "cms/bad-input", "the message-authentication key");
      }
    } catch (e) {
      if (candidates.length === 1) throw e;
    }
  }
  throw _fail();
}
function _normKeyDer(key) {
  if (Buffer.isBuffer(key)) return { der: key, owned: false };
  if (key instanceof Uint8Array) return { der: Buffer.from(key), owned: true };
  if (typeof key === "string") {
    var der;
    try { der = pkcs8.pemDecode(key); }
    catch (e) { throw _err("cms/bad-input", "the recipient private-key PEM could not be decoded", e); }
    return { der: der, owned: true };
  }
  throw _err("cms/bad-input", "the recipient private key must be a PKCS#8 DER Buffer or PEM string");
}
function _releaseKeyDer(k) {
  if (k && k.owned) guard.secret.zeroize(k.der, CmsError, "cms/bad-input", "the recipient private-key copy");
}
function _normCertDer(cert) {
  if (guard.bytes.isByteSource(cert)) return guard.bytes.snapshotSource(cert, CmsError, "cms/bad-input", "the recipient certificate");
  if (typeof cert === "string") { try { return x509.pemDecode(cert); } catch (e) { throw _err("cms/bad-input", "the recipient certificate PEM could not be decoded", e); } }
  throw _err("cms/bad-input", "the recipient certificate must be a DER Buffer or PEM string");
}

module.exports = { decrypt: decrypt, decryptEnvelopedData: decryptEnvelopedData };
