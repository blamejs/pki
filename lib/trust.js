// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.trust
 * @nav        Path validation
 * @title      Trust-store ingestion
 * @fullname   Trust stores: load and pin root certificate anchors
 * @order      230
 * @slug       trust
 *
 * @intro
 *   Mozilla / CCADB root-program ingestion into constraint-carrying trust
 *   anchors. The bare root list (`tls.rootCertificates`) throws away exactly
 *   the metadata that decides which roots may vouch for what: the per-purpose
 *   trust bits (a root trusted for TLS is not thereby trusted for S/MIME) and
 *   the per-purpose distrust-after dates (a sunsetting root keeps validating
 *   already-issued certificates while certificates issued after the cutoff are
 *   rejected). `parseCertdata` reads the NSS `certdata.txt` object stream and
 *   `parseCcadbCsv` the CCADB CSV export into one identical `Anchor` shape, so
 *   enforcement downstream is source-agnostic; `anchor()` hands an entry to
 *   `pki.path.validate({ trustAnchor, checkPurpose })`.
 *
 *   Everything is fail-closed and offline: the caller supplies the text (no
 *   network fetch); every malformed or oversized input throws a typed
 *   `trust/*` error before the offending allocation; a certificate object and
 *   its trust object are paired by byte-exact (CKA_ISSUER, CKA_SERIAL_NUMBER),
 *   never by adjacency, and cross-checked against the parsed DER, so
 *   trust metadata can never attach to the wrong root; only
 *   `CKT_NSS_TRUSTED_DELEGATOR` grants a purpose (everything else, including
 *   an absent bit, is untrusted).
 *
 * @card
 *   `parseCertdata` / `parseCcadbCsv` -> constraint-carrying trust anchors
 *   (per-purpose trust bits + distrust-after dates); `anchor()` feeds
 *   `pki.path.validate`. Fail-closed, offline, source-agnostic.
 */

var constants = require("./constants");
var errors = require("./framework-error");
var asn1 = require("./asn1-der");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var _hasOwn = intrinsic.hasOwn;
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
/** @internal The operations a Trust Bits cell is read through. The token lookup GRANTS a purpose, so
 * read off the live prototype these decide what an anchor is trusted for: measured, with the fold
 * replaced for one token, a row stating only `Email` produced an anchor carrying `serverAuth`. */
var _strSplit = intrinsic.uncurry(String.prototype.split);
var _strTrim = intrinsic.uncurry(String.prototype.trim);
var _charAt = intrinsic.uncurry(String.prototype.charAt);
var _arrIndexOf = intrinsic.uncurry(Array.prototype.indexOf);
var _arrJoin = intrinsic.uncurry(Array.prototype.join);
var _arrEvery = intrinsic.uncurry(Array.prototype.every);
var x509 = require("./schema-x509");
var pkix = require("./schema-pkix");
var oid = require("./oid");
var nodeFs = require("fs");
/** @internal The three file operations a CA bundle is read with, captured at load. The bytes they
 * return become the host's trust anchors, so a replaced `readSync` substitutes the anchor set
 * itself, which is a wider result than any single verdict. The exports are writable. */
var _fsOpenSync = nodeFs.openSync;
var _fsReadSync = nodeFs.readSync;
var _fsCloseSync = nodeFs.closeSync;
var nodeTls = require("tls");
/** @internal The operating system store reader, captured at load. The certificates it returns become
 * trust anchors, so a replacement installed after load would supply the anchor set itself. */
var _getCACertificates = nodeTls.getCACertificates;
var nodeCrypto = require("crypto");
/** @internal Node's certificate reader and its signature check, captured at load. Whether an operating
 * system store certificate verifies under its own key decides whether it becomes a trust anchor, so a
 * replacement installed after load would decide the anchor set. */
var _X509Certificate = nodeCrypto.X509Certificate;
var _x509Verify = intrinsic.uncurry(_X509Certificate.prototype.verify);
var _x509PublicKey = intrinsic.uncurry(intrinsic.getOwnPropertyDescriptor(_X509Certificate.prototype, "publicKey").get);
var trustanchorSchema = require("./schema-trustanchor");

var TrustError = errors.TrustError;
var LIMITS = constants.LIMITS;

function E(code, message, cause) { return new TrustError(code, message, cause); }
var _NS = pkix.makeNS("trust", TrustError, oid);

var PURPOSES = ["serverAuth", "emailProtection", "codeSigning"];

var PURPOSE_ATTRS = [
  ["CKA_TRUST_SERVER_AUTH", "serverAuth"],
  ["CKA_TRUST_EMAIL_PROTECTION", "emailProtection"],
  ["CKA_TRUST_CODE_SIGNING", "codeSigning"],
];

var CKT_RECOGNIZED = intrinsic.create(null);
intrinsic.forEach(["CKT_NSS_TRUSTED_DELEGATOR", "CKT_NSS_TRUSTED", "CKT_NSS_MUST_VERIFY_TRUST",
  "CKT_NSS_TRUST_UNKNOWN", "CKT_NSS_NOT_TRUSTED", "CKT_NSS_VALID_DELEGATOR"],
  function (t) { CKT_RECOGNIZED[t] = true; });
var CKT_DELEGATOR = "CKT_NSS_TRUSTED_DELEGATOR";

function _isNameChar(c) { return (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95; }
function _isDigitCode(c) { return c >= 48 && c <= 57; }
function _isDateSepCode(c) { return c === 46 || c === 47 || c === 45; }
function _isOctalDigit(c) { return c >= 48 && c <= 55; }
function _isWsCode(c) { return pkix.isJsWhitespace(c); }
function _containsWs(s) { for (var i = 0; i < s.length; i++) { if (_isWsCode(_charCodeAt(s, i))) return true; } return false; }

function _parseAttrLine(s) {
  var n = s.length;
  if (_strSlice(s, 0, 4) !== "CKA_") return null;
  var p = 4;
  while (p < n && _isNameChar(_charCodeAt(s, p))) p += 1;
  if (p === 4) return null;
  var name = _strSlice(s, 0, p);
  if (p === n) return [name, undefined, undefined];
  if (!_isWsCode(_charCodeAt(s, p))) return null;
  while (p < n && _isWsCode(_charCodeAt(s, p))) p += 1;
  var typeStart = p;
  while (p < n && !_isWsCode(_charCodeAt(s, p))) p += 1;
  if (p === typeStart) return null;
  var type = _strSlice(s, typeStart, p);
  if (p === n) return [name, type, undefined];
  if (!_isWsCode(_charCodeAt(s, p))) return null;
  while (p < n && _isWsCode(_charCodeAt(s, p))) p += 1;
  return [name, type, _strSlice(s, p)];
}

function _unquote(s) {
  var n = s.length;
  if (n < 2 || _charCodeAt(s, 0) !== 34 || _charCodeAt(s, n - 1) !== 34) return null;
  for (var i = 1; i < n - 1; i++) if (_charCodeAt(s, i) === 34) return null;
  return _strSlice(s, 1, n - 1);
}

/** @internal Each piece is APPENDED with the operation that defines an own property. An index
 *  assignment writes through Set, which walks the prototype for a numeric setter, so an accessor
 *  installed on `Array.prototype` takes the piece and the index reads back as whatever its getter
 *  answers: substituting a line of a certdata trust object replaced its `CK_TRUST` token, and a root
 *  the file marks NOT_TRUSTED produced an anchor trusted as a delegator for server authentication. */
function _splitWhitespace(s) {
  var out = [], i = 0, n = s.length, pieceStart = 0;
  while (i < n) {
    if (_isWsCode(_charCodeAt(s, i))) {
      intrinsic.append(out, _strSlice(s, pieceStart, i));
      while (i < n && _isWsCode(_charCodeAt(s, i))) i += 1;
      pieceStart = i;
    } else i += 1;
  }
  intrinsic.append(out, _strSlice(s, pieceStart));
  return out;
}

function _isOctal3(d) {
  if (d.length !== 3) return false;
  for (var i = 0; i < 3; i++) { if (!_isOctalDigit(_charCodeAt(d, i))) return false; }
  return true;
}

function _splitLines(text) {
  var out = [], start = 0, i = 0, n = text.length;
  while (i < n) {
    var c = _charCodeAt(text, i);
    if (c === 13) {
      intrinsic.append(out, _strSlice(text, start, i));
      if (i + 1 < n && _charCodeAt(text, i + 1) === 10) i += 1;
      i += 1; start = i;
    } else if (c === 10) {
      intrinsic.append(out, _strSlice(text, start, i));
      i += 1; start = i;
    } else i += 1;
  }
  intrinsic.append(out, _strSlice(text, start));
  return out;
}

function _parseYmd(s) {
  var n = s.length;
  for (var a = 0; a < 4; a++) if (!_isDigitCode(_charCodeAt(s, a))) return null;
  var year = _strSlice(s, 0, 4), p = 4;
  if (!_isDateSepCode(_charCodeAt(s, p))) return null; p += 1;
  var ms = p;
  while (p < n && p - ms < 2 && _isDigitCode(_charCodeAt(s, p))) p += 1;
  if (p === ms) return null;
  var month = _strSlice(s, ms, p);
  if (!_isDateSepCode(_charCodeAt(s, p))) return null; p += 1;
  var ds = p;
  while (p < n && p - ds < 2 && _isDigitCode(_charCodeAt(s, p))) p += 1;
  if (p === ds) return null;
  var day = _strSlice(s, ds, p);
  if (p !== n) return null;
  return [year, month, day];
}


function _readOctalBody(lines, idx) {
  var out = [];
  var cap = LIMITS.TRUST_MAX_OCTAL_BYTES;
  for (var i = idx; i < lines.length; i++) {
    var t = _strTrim(lines[i]);
    /** @internal The bytes a MULTILINE_OCTAL body decodes to are constructed with the capture. This is
     *  the certificate DER itself, along with the CKA_ISSUER and CKA_SERIAL_NUMBER a pairing is decided
     *  on, so a replaced construction substitutes an anchor rather than steering one check. */
    if (t === "END") return { bytes: intrinsic.bufferFrom(out), next: i + 1 };
    if (t === "") throw E("trust/bad-octal", "MULTILINE_OCTAL body interrupted by a blank line before END");
    var chunks = _splitWhitespace(t);
    for (var c = 0; c < chunks.length; c++) {
      var chunk = chunks[c];
      for (var k = 0; k < chunk.length; k += 4) {
        if (_charCodeAt(chunk, k) !== 92 ) {
          throw E("trust/bad-octal", "MULTILINE_OCTAL expects \\ooo escapes, got " + intrinsic.stringify(_strSlice(chunk, k, k + 4)));
        }
        var d = _strSlice(chunk, k + 1, k + 4);
        if (!_isOctal3(d)) {
          throw E("trust/bad-octal", "a MULTILINE_OCTAL escape is a backslash + exactly three octal digits, got " + intrinsic.stringify("\\" + d));
        }
        if (_charCodeAt(d, 0) > 51 ) {
          throw E("trust/bad-octal", "octal escape \\" + d + " exceeds \\377 (one byte)");
        }
        if (out.length >= cap) throw E("trust/bad-block", "MULTILINE_OCTAL blob exceeds LIMITS.TRUST_MAX_OCTAL_BYTES");
        guard.list.append(out, intrinsic.parseInt(d, 8));
      }
    }
  }
  throw E("trust/bad-octal", "MULTILINE_OCTAL body reached end of input before END");
}

function _lexObjects(text) {
  var lines = _splitLines(text);
  var n = lines.length;
  var i = 0, sawBegin = false;
  for (; i < n; i++) {
    if (_strTrim(lines[i]) === "BEGINDATA") { sawBegin = true; i++; break; }
  }
  if (!sawBegin) throw E("trust/bad-input", "not a certdata stream: no BEGINDATA line");

  var objects = [];
  var cur = null;
  while (i < n) {
    var t = _strTrim(lines[i]);
    if (t === "") {
      if (cur) { guard.list.append(objects, cur); cur = null; }
      i++; continue;
    }
    if (_charAt(t, 0) === "#") { i++; continue; }
    var m = _parseAttrLine(t);
    if (!m) throw E("trust/bad-block", "unexpected line in the certdata object stream: " + intrinsic.stringify(_strSlice(t, 0, 64)));
    var name = m[0], type = m[1];
    var rawVal = m[2] !== undefined ? _strTrim(m[2]) : undefined;
    if (!type) throw E("trust/bad-block", "attribute line is missing its type token: " + name);
    if (!cur) {
      if (objects.length >= LIMITS.TRUST_MAX_OBJECTS) throw E("trust/bad-block", "certdata object count exceeds LIMITS.TRUST_MAX_OBJECTS");
      cur = { attrs: intrinsic.create(null) };
    }
    if (cur.attrs[name]) throw E("trust/bad-block", "duplicate attribute " + name + " within one object block");

    var entry;
    if (type === "MULTILINE_OCTAL") {
      if (rawVal !== undefined && rawVal !== "") throw E("trust/bad-block", name + " MULTILINE_OCTAL carries an unexpected inline value");
      var r = _readOctalBody(lines, i + 1);
      cur.attrs[name] = { type: type, bytes: r.bytes };
      i = r.next;
      continue;
    }
    if (type === "CK_BBOOL") {
      if (rawVal !== "CK_TRUE" && rawVal !== "CK_FALSE") throw E("trust/bad-block", name + " CK_BBOOL must be CK_TRUE or CK_FALSE");
      entry = { type: type, value: rawVal === "CK_TRUE" };
    } else if (type === "UTF8") {
      var q = rawVal !== undefined ? _unquote(rawVal) : null;
      if (q === null) throw E("trust/bad-block", name + " UTF8 must carry one double-quoted value");
      entry = { type: type, value: q };
    } else if (type === "CK_TRUST") {
      if (rawVal === undefined || _containsWs(rawVal)) throw E("trust/bad-block", name + " CK_TRUST must carry a single token value");
      if (!CKT_RECOGNIZED[rawVal]) throw E("trust/bad-trust-value", "unrecognized CK_TRUST value " + intrinsic.stringify(rawVal) + " on " + name);
      entry = { type: type, value: rawVal };
    } else if (type === "CK_OBJECT_CLASS" || type === "CK_CERTIFICATE_TYPE") {
      if (rawVal === undefined || _containsWs(rawVal)) throw E("trust/bad-block", name + " " + type + " must carry a single token value");
      entry = { type: type, value: rawVal };
    } else {
      throw E("trust/bad-block", "unrecognized attribute type " + intrinsic.stringify(type) + " on " + name);
    }
    cur.attrs[name] = entry;
    i++;
  }
  if (cur) guard.list.append(objects, cur);
  return objects;
}


function _requireOctal(obj, name, what) {
  var a = obj.attrs[name];
  if (!a || a.type !== "MULTILINE_OCTAL") {
    throw E("trust/bad-block", what + " object is missing its " + name + " MULTILINE_OCTAL attribute");
  }
  return a.bytes;
}

/** @internal The TLV the time is decoded from is assembled with captured operations. A distrust date
 *  decides from when an anchor is no longer trusted for a purpose, so an assembly answering with a
 *  later date leaves a distrusted root in service. */
function _strictTime(payload, code, label) {
  var tlv;
  if (payload.length === 13) tlv = intrinsic.bufferConcat([intrinsic.bufferFrom([0x17, 0x0d]), payload]);
  else if (payload.length === 15) tlv = intrinsic.bufferConcat([intrinsic.bufferFrom([0x18, 0x0f]), payload]);
  else throw E(code, label + " must be a 13-byte UTCTime or a 15-byte GeneralizedTime payload, got " + payload.length + " bytes");
  try { return asn1.read.time(asn1.decode(tlv)); }
  catch (e) { throw E(code, label + " does not decode as a strict time", e); }
}

function _distrustDate(obj, name) {
  var a = obj.attrs[name];
  if (!a) return null;
  if (a.type === "CK_BBOOL") {
    if (a.value === false) return null;
    throw E("trust/bad-distrust-after", name + " CK_BBOOL may only be CK_FALSE");
  }
  if (a.type !== "MULTILINE_OCTAL") throw E("trust/bad-distrust-after", name + " must be CK_BBOOL CK_FALSE or MULTILINE_OCTAL");
  return _strictTime(a.bytes, "trust/bad-distrust-after", name);
}

function _certEntry(obj) {
  var der = _requireOctal(obj, "CKA_VALUE", "certificate");
  var cert;
  try { cert = x509.parse(der); }
  catch (e) { throw E("trust/not-a-certificate", "CKA_VALUE does not parse as an X.509 certificate", e); }

  var issuer = _requireOctal(obj, "CKA_ISSUER", "certificate");
  var serial = _requireOctal(obj, "CKA_SERIAL_NUMBER", "certificate");

  /** @internal Each of the three pairing refusals below compares through a captured operation. They
   *  decide that a certdata trust object describes THIS certificate, so one answering that two
   *  different values are equal attaches another object's purposes to it. */
  if (!intrinsic.bufferEquals(issuer, cert.issuer.bytes)) {
    throw E("trust/pairing-mismatch", "CKA_ISSUER disagrees with the certificate's issuer DER");
  }
  var serialContentHex;
  try {
    var sn = asn1.decode(serial);
    asn1.read.integer(sn);
    serialContentHex = intrinsic.bufToString(sn.content, "hex");
  } catch (e) {
    throw E("trust/pairing-mismatch", "CKA_SERIAL_NUMBER is not a DER INTEGER", e);
  }
  if (serialContentHex !== cert.serialNumberHex) {
    throw E("trust/pairing-mismatch", "CKA_SERIAL_NUMBER disagrees with the certificate's serial");
  }
  var subject = obj.attrs["CKA_SUBJECT"];
  if (subject && (subject.type !== "MULTILINE_OCTAL" || !intrinsic.bufferEquals(subject.bytes, cert.subject.bytes))) {
    throw E("trust/pairing-mismatch", "CKA_SUBJECT disagrees with the certificate's subject DER");
  }

  var label = obj.attrs["CKA_LABEL"];
  if (label && label.type !== "UTF8") throw E("trust/bad-block", "CKA_LABEL must be UTF8");
  var policy = obj.attrs["CKA_NSS_MOZILLA_CA_POLICY"];
  if (policy && policy.type !== "CK_BBOOL") throw E("trust/bad-block", "CKA_NSS_MOZILLA_CA_POLICY must be CK_BBOOL");

  var distrustAfter = intrinsic.create(null);
  var server = _distrustDate(obj, "CKA_NSS_SERVER_DISTRUST_AFTER");
  if (server) distrustAfter.serverAuth = server;
  var email = _distrustDate(obj, "CKA_NSS_EMAIL_DISTRUST_AFTER");
  if (email) distrustAfter.emailProtection = email;

  /** @internal The pairing key is built with the captured encoding. It is what a trust object and a
   *  certificate are matched on, so an encoding answering with another certificate's issuer or serial
   *  hands an otherwise orphaned object's delegator purposes to an unrelated certificate. */
  return {
    key: intrinsic.bufToString(issuer, "hex") + "/" + intrinsic.bufToString(serial, "hex"),
    der: der,
    cert: cert,
    label: label ? label.value : null,
    mozillaCaPolicy: !!(policy && policy.value === true),
    distrustAfter: distrustAfter,
    purposes: null,
  };
}

function _trustEntry(obj) {
  var issuer = _requireOctal(obj, "CKA_ISSUER", "trust");
  var serial = _requireOctal(obj, "CKA_SERIAL_NUMBER", "trust");
  var purposes = intrinsic.assign(intrinsic.create(null), { serverAuth: false, emailProtection: false, codeSigning: false });
  intrinsic.forEach(PURPOSE_ATTRS, function (pair) {
    var a = obj.attrs[pair[0]];
    if (!a) return;
    if (a.type !== "CK_TRUST") throw E("trust/bad-block", pair[0] + " must be CK_TRUST");
    purposes[pair[1]] = a.value === CKT_DELEGATOR;
  });
  return { key: intrinsic.bufToString(issuer, "hex") + "/" + intrinsic.bufToString(serial, "hex"), purposes: purposes };
}


function _mkAnchor(cert, meta) {
  var spki = cert.subjectPublicKeyInfo;
  var entry = {
    name: cert.subject,
    publicKey: spki.bytes,
    algorithm: spki.algorithm.oid,
    parameters: spki.algorithm.parameters,
    subjectDer: cert.subject.bytes,
    distrustAfter: meta.distrustAfter,
    purposes: meta.purposes,
    label: meta.label,
    mozillaCaPolicy: meta.mozillaCaPolicy,
  };
  /** @internal The certificate's own basic constraints are associated with the anchor, so its
   * pathLenConstraint bounds the path below it (RFC 5937 sec. 3.2). */
  var certPathLen = pkix.anchorPathLenFromExtensions(cert.extensions, _NS, "the trust anchor certificate");
  if (certPathLen !== null) {
    var cc = intrinsic.create(null);
    cc.pathLenConstraint = certPathLen;
    guard.verdict.set(entry, "constraints", cc);
  }
  var derived = {
    name: _copyName(cert.subject),
    publicKey: intrinsic.bufferFrom(spki.bytes),
    algorithm: spki.algorithm.oid,
    parameters: spki.algorithm.parameters == null ? spki.algorithm.parameters : intrinsic.bufferFrom(spki.algorithm.parameters),
    purposes: _purposesOrNull(meta.purposes),
    distrustAfter: _copyDistrustAfter(meta.distrustAfter),
  };
  /** @internal An independent copy, so editing the entry's own constraints cannot change what
   * `anchor()` enforces; it reads this record where there is one. */
  if (certPathLen !== null) {
    var dc = intrinsic.create(null);
    dc.pathLenConstraint = certPathLen;
    derived.constraints = dc;
  }
  intrinsic.weakSet(_DERIVED_FROM, entry, derived);
  return entry;
}
var _DERIVED_FROM = new WeakMap();

function _copyPurposes(src) {
  return intrinsic.assign(intrinsic.create(null), {
    serverAuth: !!src && src.serverAuth === true,
    emailProtection: !!src && src.emailProtection === true,
    codeSigning: !!src && src.codeSigning === true,
  });
}

/** @internal An EXPLICIT null purposes set stays null; an absent one still defaults to all-false,
 *  which is the fail-closed reading of a store entry that named no purpose.
 *
 *  The two differ because the formats do. A store that lists a root and grants it nothing says
 *  something, and all-false is how that is written. A format carrying no purpose bits at all, such
 *  as an RFC 5914 trust anchor, says nothing: turning that into all-false would read as "trusted
 *  for no purpose" and make `pki.path.validate` demand a purpose to check a constraint the anchor
 *  never stated. The `anchor` entry gate directly below reads a null the same way, refusing an
 *  entry whose `purposes` is `!= null` and letting a null through as absent. */
function _purposesOrNull(src) { return src === null ? null : _copyPurposes(src); }

function _copyDistrustAfter(src) {
  var out = intrinsic.create(null);
  if (!src || typeof src !== "object") return out;
  var names = guard.identifier.optionNames(src);
  for (var i = 0; i < names.length; i++) {
    out[names[i]] = guard.time.isDate(src[names[i]]) ? new intrinsic.Date(guard.time.instantOf(src[names[i]])) : src[names[i]];
  }
  return out;
}

/** @internal The three classifications that decide whether a field is copied are captured. Each one
 *  answering `false` returns the caller's own object or buffer in place of the copy, which leaves the
 *  anchor's name mutable after it has been validated. */
function _copyName(name) {
  if (!name || !intrinsic.isArray(name.rdns)) return name;
  var out = guard.identifier.ownOptions(name);
  out.rdns = guard.list.copyMap(name.rdns, function (rdn) {
    return intrinsic.isArray(rdn)
      ? guard.list.copyMap(rdn, function (atv) { return guard.identifier.ownOptions(atv); }, undefined, E, "trust/bad-input", "an anchor name's rdn")
      : rdn;
  }, undefined, E, "trust/bad-input", "an anchor name's rdns");
  out.bytes = intrinsic.isBuffer(name.bytes) ? intrinsic.bufferFrom(name.bytes) : name.bytes;
  return out;
}

/** @internal The sort comes from the capture like the join and the test below it. Read off the live
 * prototype it decides what the comparison SEES: a replacement answering with empty arrays makes the
 * joins equal and the per-name test vacuous, so two rows for one root stop disagreeing without a
 * single date being compared, and the pairing refusal is skipped while the later cutoff is kept. */
function _datesEqual(x, y) {
  var kx = intrinsic.sort(guard.identifier.optionNames(x)), ky = intrinsic.sort(guard.identifier.optionNames(y));
  if (_arrJoin(kx, ",") !== _arrJoin(ky, ",")) return false;
  return _arrEvery(kx, function (k) { return guard.time.instantOf(x[k]) === guard.time.instantOf(y[k]); });
}

/** @internal The comparison that decides whether two rows for one root AGREE comes from the capture.
 * A replacement answering `true` makes a conflicting pair compare equal, so the pairing refusal is
 * skipped and the first row's grants are kept for both. */
function _purposesEqual(x, y) {
  return _arrEvery(PURPOSES, function (p) { return x[p] === y[p]; });
}

function _paramsEqual(x, y) {
  if (x === null || y === null) return x === y;
  return intrinsic.isBuffer(x) && intrinsic.isBuffer(y) && intrinsic.bufferEquals(x, y);
}

function _anchorsAgree(x, y) {
  return x.label === y.label &&
    x.mozillaCaPolicy === y.mozillaCaPolicy &&
    x.algorithm === y.algorithm &&
    _paramsEqual(x.parameters, y.parameters) &&
    _purposesEqual(x.purposes, y.purposes) &&
    _datesEqual(x.distrustAfter, y.distrustAfter);
}

/** @internal The dedup key identifies a root by its subject and its key, and the map that holds the
 *  keys is constructed here. Both come from captures: an encoding that answers with another root's
 *  bytes, or a map already holding this root's key, makes a second row for one root compare against
 *  metadata it never carried, which is how a disagreeing pair passes the refusal below. */
function _dedupAnchors(anchors) {
  var seen = intrinsic.create(null);
  var out = [];
  intrinsic.forEach(anchors, function (a) {
    var key = intrinsic.bufToString(a.subjectDer, "hex") + "/" + intrinsic.bufToString(a.publicKey, "hex");
    var prev = seen[key];
    if (!prev) { seen[key] = a; guard.list.append(out, a); return; }
    if (!_anchorsAgree(prev, a)) {
      throw E("trust/pairing-mismatch", "two entries for one root (same subject + key) disagree on trust metadata");
    }
  });
  return out;
}


/**
 * @primitive  pki.trust.parseCertdata
 * @signature  pki.trust.parseCertdata(text) -> { anchors }
 * @since      0.2.0
 * @status     stable
 * @spec       RFC 5280 (NSS certdata.txt object stream)
 * @defends    trust-metadata-misattribution (CWE-345), trust-store-parser-DoS (CWE-770)
 * @related    pki.trust.parseCcadbCsv, pki.trust.anchor, pki.path.validate
 *
 * Parse the Mozilla/NSS `certdata.txt` root-store object stream into
 * constraint-carrying trust anchors. Each CKO_CERTIFICATE object's
 * MULTILINE_OCTAL `CKA_VALUE` is decoded and parsed as a DER certificate; the
 * paired CKO_NSS_TRUST object (joined by byte-exact CKA_ISSUER +
 * CKA_SERIAL_NUMBER, never adjacency, and cross-checked against the parsed
 * DER) contributes the purpose trust bits (only CKT_NSS_TRUSTED_DELEGATOR
 * grants a purpose); the per-purpose distrust-after dates ride in the
 * certificate object as bare ASCII times routed through the strict DER time
 * reader. Every anchor carries the exact `{ name, publicKey, algorithm,
 * parameters }` shape `pki.path.validate` consumes plus `distrustAfter`,
 * `purposes`, `subjectDer`, `label`, `mozillaCaPolicy`. A certificate with no
 * trust object becomes an anchor trusted for nothing (never silently
 * dropped); a trust object with no certificate grants nothing. Malformed
 * octal, an oversized block, an unrecognized trust value, a mispaired or
 * ambiguous-duplicate block, or an undecodable distrust-after time throws a
 * typed `trust/*` error, never a silently truncated or misattributed root.
 *
 * @example
 *   // Real input is the NSS certdata.txt read from disk; a one-root stream is
 *   // synthesized here from a DER certificate to show the object shape.
 *   var pair = await pki.key.generate("Ed25519");
 *   var der = await pki.x509.sign({ subject: "Example Root", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } },
 *     { key: await pki.key.export(pair.privateKey) });
 *   var cert = pki.schema.x509.parse(der);
 *   var oct = function (buf) { return Array.prototype.map.call(buf, function (b) { return "\\" + ("000" + b.toString(8)).slice(-3); }).join(""); };
 *   var blk = function (n, v) { return n + " MULTILINE_OCTAL\n" + oct(v) + "\nEND\n"; };
 *   var store = pki.trust.parseCertdata("BEGINDATA\n\n" +
 *     "CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE\n" +
 *     blk("CKA_ISSUER", cert.issuer.bytes) +
 *     blk("CKA_SERIAL_NUMBER", pki.asn1.build.integer(cert.serialNumber)) +
 *     blk("CKA_VALUE", der));
 *   store.anchors[0].purposes.serverAuth;   // -> false (no trust object: trusted for nothing)
 */
function parseCertdata(text) {
  text = guard.text.decode(text, LIMITS.TRUST_MAX_BYTES, TrustError, {
    charset: "latin1", tooLarge: "trust/bad-block", badInput: "trust/bad-input", label: "certdata input",
  });
  var objects = _lexObjects(text);

  var certs = [];
  /** @internal The pairing map is constructed from the capture. A map that already holds an entry
   *  under a key a trust object will present is the same bypass as a mis-encoded key: the lookup
   *  below finds it and the object's purposes reach a certificate it does not describe. */
  var byKey = intrinsic.create(null);
  var trusts = [];
  intrinsic.forEach(objects, function (obj) {
    var cls = obj.attrs["CKA_CLASS"];
    if (!cls || cls.type !== "CK_OBJECT_CLASS") {
      throw E("trust/bad-block", "object block is missing CKA_CLASS CK_OBJECT_CLASS");
    }
    if (cls.value === "CKO_CERTIFICATE") {
      var e = _certEntry(obj);
      var prev = byKey[e.key];
      if (prev) {
        if (!intrinsic.bufferEquals(prev.der, e.der) || prev.label !== e.label ||
            prev.mozillaCaPolicy !== e.mozillaCaPolicy ||
            !_datesEqual(prev.distrustAfter, e.distrustAfter)) {
          throw E("trust/pairing-mismatch", "two certificate objects share an (issuer, serial) but disagree");
        }
        return;
      }
      byKey[e.key] = e;
      guard.list.append(certs, e);
    } else if (cls.value === "CKO_NSS_TRUST") {
      guard.list.append(trusts, _trustEntry(obj));
    }
  });

  intrinsic.forEach(trusts, function (t) {
    var c = byKey[t.key];
    if (!c) return;
    if (c.purposes) {
      if (!_purposesEqual(c.purposes, t.purposes)) {
        throw E("trust/pairing-mismatch", "two trust objects for one certificate disagree on purpose bits");
      }
      return;
    }
    c.purposes = t.purposes;
  });

  return {
    anchors: _dedupAnchors(intrinsic.mapList(certs, function (c) {
      return _mkAnchor(c.cert, {
        distrustAfter: c.distrustAfter,
        purposes: c.purposes || _copyPurposes(null),
        label: c.label,
        mozillaCaPolicy: c.mozillaCaPolicy,
      });
    })),
  };
}


var CSV_REQUIRED = [
  "Common Name or Certificate Name",
  "Trust Bits",
  "Distrust for TLS After Date",
  "Distrust for S/MIME After Date",
  "PEM Info",
];

function _csvRows(text) {
  var rows = [], row = [], field = "";
  var inQuotes = false, quoted = false, closed = false;
  var fieldCap = LIMITS.TRUST_MAX_CSV_FIELD_BYTES;

  function appendChar(c) {
    if (field.length >= fieldCap) throw E("trust/bad-csv", "a CSV field exceeds LIMITS.TRUST_MAX_CSV_FIELD_BYTES");
    field += c;
  }
  function endField() { guard.list.append(row, field); field = ""; quoted = false; closed = false; }
  function endRow() {
    endField();
    if (rows.length >= LIMITS.TRUST_MAX_CSV_ROWS) throw E("trust/bad-csv", "CSV row count exceeds LIMITS.TRUST_MAX_CSV_ROWS");
    guard.list.append(rows, row); row = [];
  }

  /** @internal The lexer reads every character through the capture. It decides which characters
   * reach the cell readers, so a replaced `charAt` changes the TOKEN those readers are handed even
   * though they read it safely: measured, feeding the characters of `Email` at a `Bogus` token's
   * offsets turned a refusal into an anchor carrying `emailProtection`. Converting the readers alone
   * left this, which is why the module is converted rather than the sites that kept being found. */
  var i = 0, n = text.length;
  while (i < n) {
    var ch = _charAt(text, i);
    if (inQuotes) {
      if (ch === "\"") {
        if (_charAt(text, i + 1) === "\"") { appendChar("\""); i += 2; continue; }
        inQuotes = false; closed = true; i++; continue;
      }
      appendChar(ch); i++; continue;
    }
    if (ch === "\"") {
      if (field !== "" || quoted) throw E("trust/bad-csv", "a quote may only open at the start of a field (RFC 4180)");
      inQuotes = true; quoted = true; i++; continue;
    }
    if (ch === ",") { endField(); i++; continue; }
    if (ch === "\r" && _charAt(text, i + 1) === "\n") { endRow(); i += 2; continue; }
    if (ch === "\n" || ch === "\r") { endRow(); i++; continue; }
    if (closed) throw E("trust/bad-csv", "content after a closing quote (RFC 4180)");
    appendChar(ch); i++;
  }
  if (inQuotes) throw E("trust/bad-csv", "unterminated quoted field at end of input");
  if (field !== "" || quoted || row.length > 0) endRow();
  return rows;
}

var _TRUST_BIT_TOKENS = intrinsic.assign(intrinsic.create(null), {
  "websites": "serverAuth", "server authentication": "serverAuth",
  "email": "emailProtection", "secure email": "emailProtection",
  "code": "codeSigning", "code signing": "codeSigning",
  "client authentication": null, "document signing": null,
  "time stamping": null, "ocsp signing": null,
});
function _trustBits(cell) {
  var purposes = intrinsic.assign(intrinsic.create(null), { serverAuth: false, emailProtection: false, codeSigning: false });
  /** @internal The string conversion is captured as well. A CSV field is already a string, so this
   * guards the case where it is not; read off the live global it is one more operation that decides
   * the TOKEN, and a `String` replacement mapping the cell `Email` to `Websites` reproduced the whole
   * trust-widening bypass that the captured split, trim and fold had just closed. */
  /** @internal The cell is scanned on the delimiter CHARACTER. A separator string carries a
   * `Symbol.split` method the split operation is specified to look up and call, so capturing `split`
   * leaves the separator's prototype chain in the operation; hard rule 11 bans `split` in lib/ for
   * that reason. A hook answering `Websites` for a cell reading `Email` grants `serverAuth`. */
  intrinsic.forEach(intrinsic.splitChar(intrinsic.String(cell), 59), function (tok) {
    var t = _strTrim(tok);
    if (t === "") return;
    var l = intrinsic.toLowerCase(t);
    if (!_hasOwn(_TRUST_BIT_TOKENS, l)) {
      throw E("trust/bad-csv", "unrecognized Trust Bits token " + intrinsic.stringify(t));
    }
    var p = _TRUST_BIT_TOKENS[l];
    if (p) purposes[p] = true;
  });
  return purposes;
}

/** @internal The trim comes from the capture: an empty cell means NO distrust date, so a replacement
 * answering with the empty string for a cell the parser would have refused removes a distrust date
 * rather than failing. Measured, `not-a-date` trimmed to `""` turned `trust/bad-csv` into `null`. */
function _csvDate(cell, label) {
  var s = _strTrim(intrinsic.String(cell));
  if (s === "") return null;
  var m = _parseYmd(s);
  if (!m) throw E("trust/bad-csv", label + " must be a Y-M-D date, got " + intrinsic.stringify(s));
  var pad = function (x) { return x.length === 1 ? "0" + x : x; };
  var payload = intrinsic.bufferFrom(m[0] + pad(m[1]) + pad(m[2]) + "235959Z", "latin1");
  try { return _strictTime(payload, "trust/bad-csv", label); }
  catch (e) {
    if (e && e.code === "trust/bad-csv") throw e;
    throw E("trust/bad-csv", label + " is not a real calendar date: " + intrinsic.stringify(s), e);
  }
}

/** @internal The cell this reads holds the CERTIFICATE an anchor is built from, so the operations
 * that unquote it come from the captures like the rest of the CSV path. */
function _pemCell(cell) {
  var s = _strTrim(intrinsic.String(cell));
  if (_charCodeAt(s, 0) === 39) s = _strSlice(s, 1);
  if (_charCodeAt(s, s.length - 1) === 39) s = _strSlice(s, 0, -1);
  s = _strTrim(s);
  if (s === "") throw E("trust/bad-csv", "PEM Info cell is empty");
  try { return x509.parse(s); }
  catch (e) { throw E("trust/not-a-certificate", "PEM Info does not parse as an X.509 certificate", e); }
}

/**
 * @primitive  pki.trust.parseCcadbCsv
 * @signature  pki.trust.parseCcadbCsv(text) -> { anchors }
 * @since      0.2.0
 * @status     stable
 * @spec       RFC 4180, RFC 5280 (CCADB certificate-records CSV)
 * @defends    trust-metadata-misattribution (CWE-345), trust-store-parser-DoS (CWE-770)
 * @related    pki.trust.parseCertdata, pki.trust.anchor, pki.path.validate
 *
 * Parse a CCADB certificate-records CSV export into the same `Anchor` shape
 * `parseCertdata` produces, so downstream enforcement is source-agnostic.
 * Columns are located by header name, never by position, and unknown,
 * reordered, or extra columns are tolerated; a MISSING required column
 * (`Common Name or Certificate Name`, `Trust Bits`, `Distrust for TLS After
 * Date`, `Distrust for S/MIME After Date`, `PEM Info`) fails closed with
 * `trust/bad-csv`. Fields follow RFC 4180 quoting (embedded commas, newlines,
 * doubled-quote escapes; the PEM Info column depends on it). `Trust Bits`
 * is set-valued (Websites -> serverAuth, Email -> emailProtection, Code ->
 * codeSigning; absent -> untrusted). A DATE-only distrust cell expands to the
 * end-of-day `...T23:59:59Z` instant, matching the NSS `...235959Z`
 * encoding, through the same strict time reader.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var pemText = await pki.x509.sign({ subject: "Example Root", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign", "cRLSign"] } },
 *     { key: await pki.key.export(pair.privateKey) }, { pem: true });
 *   var csv = "Common Name or Certificate Name,Trust Bits," +
 *             "Distrust for TLS After Date,Distrust for S/MIME After Date,PEM Info\n" +
 *             'Example Root,"Websites; Email",2027.06.01,,"' + pemText + '"';
 *   var store = pki.trust.parseCcadbCsv(csv);
 *   store.anchors[0].purposes.serverAuth;                    // -> true
 *   store.anchors[0].distrustAfter.serverAuth.toISOString(); // -> "2027-06-01T23:59:59.000Z"
 */
function parseCcadbCsv(text) {
  text = guard.text.decode(text, LIMITS.TRUST_MAX_BYTES, TrustError, {
    charset: "utf-8", fatal: true,
    tooLarge: "trust/bad-block", badDecode: "trust/bad-csv", badInput: "trust/bad-input",
    label: "CCADB CSV input",
  });
  var rows = _csvRows(text);
  if (rows.length === 0) throw E("trust/bad-csv", "CSV input carries no header row");

  /** @internal The header names decide WHICH column each field is read from, so the trim comes from
   * the capture. Read off the live prototype, a replacement that renames the real Trust Bits header
   * and answers `Trust Bits` for another column makes the purposes come from that column: measured, a
   * row stating `Email` produced an anchor carrying `serverAuth` taken from a decoy cell. */
  var header = intrinsic.mapList(rows[0], function (h) { return _strTrim(h); });
  /** @internal The name-to-index map is constructed from the capture as well. A map handed back
   *  already holding `Trust Bits` is the same result as a mis-trimmed header: the required-column
   *  check below finds the name present and every field is read from the column it names. */
  var col = intrinsic.create(null);
  /** @internal The iteration that maps a header NAME to its column index, and the membership test
   * that refuses a duplicated required column, both come from the captures. A replaced `forEach`
   * supplied the decoy column's index for `Trust Bits` and swapped the two distrust-date columns, and
   * a replaced `indexOf` answering -1 let a duplicated required column through. */
  intrinsic.forEach(header, function (h, idx) {
    if (col[h] !== undefined) {
      if (_arrIndexOf(CSV_REQUIRED, h) !== -1) throw E("trust/bad-csv", "duplicate required column " + intrinsic.stringify(h));
      return;
    }
    col[h] = idx;
  });
  intrinsic.forEach(CSV_REQUIRED, function (r) {
    if (col[r] === undefined) throw E("trust/bad-csv", "CSV is missing the required column " + intrinsic.stringify(r));
  });

  var anchors = [];
  for (var i = 1; i < rows.length; i++) {
    var row = rows[i];
    if (row.length !== header.length) {
      throw E("trust/bad-csv", "CSV row " + (i + 1) + " has " + row.length + " fields; the header has " + header.length);
    }
    var distrustAfter = intrinsic.create(null);
    var tls = _csvDate(row[col["Distrust for TLS After Date"]], "Distrust for TLS After Date");
    if (tls) distrustAfter.serverAuth = tls;
    var smime = _csvDate(row[col["Distrust for S/MIME After Date"]], "Distrust for S/MIME After Date");
    if (smime) distrustAfter.emailProtection = smime;
    var label = _strTrim(row[col["Common Name or Certificate Name"]]);
    guard.list.append(anchors, _mkAnchor(_pemCell(row[col["PEM Info"]]), {
      distrustAfter: distrustAfter,
      purposes: _trustBits(row[col["Trust Bits"]]),
      label: label === "" ? null : label,
      mozillaCaPolicy: false,
    }));
  }
  return { anchors: _dedupAnchors(anchors) };
}

/**
 * @primitive  pki.trust.anchor
 * @signature  pki.trust.anchor(entry, opts?) -> trustAnchor
 * @since      0.2.0
 * @status     stable
 * @spec       RFC 5280 sec. 6.1.1 (NSS trust-bit semantics)
 * @related    pki.trust.parseCertdata, pki.trust.parseCcadbCsv, pki.path.validate
 *
 * Turn a parsed trust-store entry into the `trustAnchor` object
 * `pki.path.validate` consumes: `{ name, publicKey, algorithm, parameters,
 * distrustAfter, purposes }`, a straight hand-off (validate reads
 * `distrustAfter` as a per-purpose map and `purposes` as the delegator set,
 * selected by its own `opts.checkPurpose`). With `opts.purpose` it
 * fail-fasts: an entry that is not a trusted delegator for that purpose
 * throws `trust/purpose-not-trusted` at build time, so an operator wiring a
 * store catches the wrong root before a single validation runs (the
 * authoritative gate stays inside `validate`).
 *
 * `opts.nameConstraints` attaches the namespace a root program trusts a root
 * for, when that is narrower than the root certificate itself states. Such a
 * restriction lives in the program's data rather than in any `nameConstraints`
 * extension the certificate carries, so it has to be supplied here. It is a
 * `{ permitted, excluded }` pair of `{ tag, base }` subtrees, the same shape
 * `pki.path.validate` takes for `opts.initialPermittedSubtrees`, and validate
 * seeds it as the RFC 5280 sec. 6.1.1(h)(i) initial value: it intersects with
 * every certificate's own constraints, so a leaf must satisfy both, and an
 * excluded subtree rejects whatever is permitted. The subtrees are copied out
 * of the caller's object, so changing that object afterwards does not change
 * the namespace an anchor already vouches for. An overlay naming no subtree,
 * or one supplying its subtrees through an accessor, is refused rather than
 * carried, since either would widen the namespace the operator meant to
 * restrict. A verdict reports `anchorConstraints.nameConstraintsApplied`.
 *
 * A base is held to the form its tag names, and one outside that form is
 * refused here rather than carried to a comparison that cannot reach a verdict
 * on it. Tag 1 (`rfc822Name`) is a mailbox, a host name, or a host name written
 * as a subtree with a leading dot, and a mailbox may name its domain as a
 * bracketed address literal; tag 2 (`dNSName`) is a host name, with or
 * without that leading dot; tag 6 (`uniformResourceIdentifier`) is the dotted
 * host name a certificate's URI is compared by, not a URI; tag 4
 * (`directoryName`) is `{ rdns }` naming at least one relative name, whose
 * attribute types are dotted-decimal object identifiers and whose values are
 * strings; tag 7 (`iPAddress`) is 8 bytes for IPv4 or 32 for IPv6, an address
 * followed by its mask. A host name is labels of letters, digits and hyphens,
 * with a hyphen at neither edge of a label, 63 characters to a label and 253 to
 * the name, and it may carry the one trailing dot the comparison strips. Tags
 * outside that set are refused.
 *
 * @opts
 *   purpose: string   // "serverAuth" | "emailProtection" | "codeSigning"; fail-fast purpose check
 *   nameConstraints: { permitted?: [{ tag, base }], excluded?: [{ tag, base }] }   // the root program's applied namespace; tags 1, 2, 4, 6, 7
 *
 * @example
 *   var ca = await pki.key.generate("Ed25519");
 *   var caKey = await pki.key.export(ca.privateKey);
 *   var caDer = await pki.x509.sign({ subject: "Example Root", subjectPublicKey: await pki.key.export(ca.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign", "cRLSign"], subjectKeyIdentifier: true } },
 *     { key: caKey });
 *   var pemText = pki.schema.x509.pemEncode(caDer, "CERTIFICATE");
 *   var leaf = await pki.key.generate("Ed25519");
 *   var der = await pki.x509.sign({ subject: "leaf.example", subjectPublicKey: await pki.key.export(leaf.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["serverAuth"], authorityKeyIdentifier: true } },
 *     { cert: caDer, key: caKey });
 *   var csv = "Common Name or Certificate Name,Trust Bits," +
 *             "Distrust for TLS After Date,Distrust for S/MIME After Date,PEM Info\n" +
 *             'Example Root,Websites,,,"' + pemText + '"';
 *   var entry = pki.trust.parseCcadbCsv(csv).anchors[0];
 *   var anchor = pki.trust.anchor(entry, { purpose: "serverAuth" });
 *   await pki.path.validate([pki.schema.x509.parse(der)],
 *     { time: new Date("2026-06-01T00:00:00Z"), trustAnchors: anchor, checkPurpose: "serverAuth" });
 */
var _ANCHOR_OPTS = intrinsic.assign(intrinsic.create(null), { purpose: 1, nameConstraints: 1 });

/** @internal A subtree list copied entry by entry, reading `tag` and `base` from their own data
 * properties. An accessor could answer with a narrow subtree while it is checked and a wide one
 * when it is read again, and a dropped entry widens the namespace the anchor vouches for, so a
 * list that does not describe itself in plain values is refused rather than partly copied. */
function _copySubtrees(list, where) {
  if (list === undefined || list === null) return [];
  if (!intrinsic.isArray(list) || intrinsic.types.isProxy(list)) {
    throw E("trust/bad-input", "anchor: nameConstraints." + where + " must be a plain array of { tag, base } subtree entries");
  }
  var out = [];
  var n = guard.list.countCapped(list, "_copySubtrees", E, "trust/bad-input", "anchor: nameConstraints." + where);
  for (var i = 0; i < n; i++) {
    var d = intrinsic.getOwnPropertyDescriptor(list, i);
    if (!d || !_hasOwn(d, "value")) {
      throw E("trust/bad-input", "anchor: nameConstraints." + where + " entry " + i + " must be a data property, not a hole or an accessor");
    }
    var st = d.value;
    if (!st || typeof st !== "object" || intrinsic.types.isProxy(st)) {
      throw E("trust/bad-input", "anchor: nameConstraints." + where + " entry " + i + " must be a { tag, base } object");
    }
    var tagD = intrinsic.getOwnPropertyDescriptor(st, "tag");
    var baseD = intrinsic.getOwnPropertyDescriptor(st, "base");
    if (!tagD || !_hasOwn(tagD, "value") || !baseD || !_hasOwn(baseD, "value")) {
      throw E("trust/bad-input", "anchor: nameConstraints." + where + " entry " + i + " must carry its own tag and base as plain values");
    }
    var tag = tagD.value;
    if (typeof tag !== "number" || !intrinsic.isInteger(tag) || tag < 0 || tag > 8) {
      throw E("trust/bad-input", "anchor: nameConstraints." + where + " entry " + i + " tag must be a GeneralName tag number 0..8, got " + guard.text.showValue(tag));
    }
    _assertSubtreeBaseForm(tag, baseD.value, where, i);
    /** @internal Appended through the list guard: a setter planted on the array prototype swallows
     * a plain index assignment, and a subtree list that came back empty would restrict nothing. */
    guard.list.append(out, { tag: tag, base: _copySubtreeBase(tag, baseD.value, where) });
  }
  return out;
}

/** @internal The base of one subtree, copied by its name form so the anchor holds no reference the
 * caller can still reach. A byte base is snapshotted through the byte guard, which accepts every
 * source `pki.path.validate` does rather than Buffers alone, so bytes changed afterwards do not
 * change the namespace. A directoryName goes through the guard that owns distinguished-name
 * capture, which refuses a Proxy or an accessor anywhere in the name instead of running it: reading
 * such a name is caller code, and it could clear the restriction it is being asked to describe. */
function _copySubtreeBase(tag, base, where) {
  if (typeof base === "string") return base;
  if (tag === 7) {
    return guard.bytes.snapshotSource(base, TrustError, "trust/bad-input", "anchor: nameConstraints." + where + " iPAddress base");
  }
  var rdns = guard.name.capturedRdns(base, E, "trust/bad-input", "anchor: nameConstraints." + where + " directoryName base");
  if (rdns === undefined) {
    throw E("trust/bad-input", "anchor: nameConstraints." + where + " directoryName base must carry its own rdns array");
  }
  return { rdns: rdns };
}

var _NC_KEYS = intrinsic.assign(intrinsic.create(null), { permitted: 1, excluded: 1 });

/** @internal One of the overlay's two subtree lists, taken from its own data property. A list the
 * object only inherits is refused rather than read as absent: treating it as absent drops the
 * restriction it carries, and dropping an exclusion admits the namespace it was written to keep
 * out. An accessor is refused for the same reason, since it decides what it says while it is read. */
function _subtreeListDescriptor(nc, key) {
  var d = intrinsic.getOwnPropertyDescriptor(nc, key);
  if (d === undefined) {
    if (key in intrinsic.Object(nc)) {
      throw E("trust/bad-input", "anchor: opts.nameConstraints." + key + " must be the object's own property, not one it inherits");
    }
    return undefined;
  }
  if (!_hasOwn(d, "value")) {
    throw E("trust/bad-input", "anchor: opts.nameConstraints." + key + " must be a plain value, not an accessor");
  }
  return d;
}

/** @internal A subtree base held to the form its tag names, so a base that cannot describe a
 * namespace is refused here rather than carried to the validator, and so no shape falls through to
 * being returned by reference: a base the anchor still shares with the caller is one the caller can
 * complete afterwards, which moves the namespace an anchor has already vouched for. */
function _assertSubtreeBaseForm(tag, base, where, index) {
  var who = "anchor: nameConstraints." + where + " entry " + index;
  if (tag === 1 || tag === 2 || tag === 6) {
    var why = guard.name.constraintBaseRefusal(tag, base);
    if (why !== null) throw E("trust/bad-input", who + " base " + why);
    return;
  }
  if (tag === 7) {
    if (!guard.bytes.isByteSource(base)) throw E("trust/bad-input", who + " iPAddress base must be a byte source");
    /** @internal An iPAddress subtree is an address followed by its mask, so 8 bytes for IPv4 and
     * 32 for IPv6. Any other length names no range, and the validator refuses it later; refusing it
     * here means the anchor an operator is handed is one that can be enforced. */
    var ipLen = guard.bytes.lengthOf(guard.bytes.source(base, TrustError, "trust/bad-input", who + " iPAddress base"));
    if (ipLen !== 8 && ipLen !== 32) {
      throw E("trust/bad-input", who + " iPAddress base must be 8 bytes (IPv4 address and mask) or 32 (IPv6), got " + ipLen);
    }
    return;
  }
  if (tag === 4) {
    if (base === null || typeof base !== "object") throw E("trust/bad-input", who + " directoryName base must be an object carrying rdns");
    return;
  }
  throw E("trust/bad-input", who + " tag " + tag + " names a form this overlay cannot constrain; use tag 1, 2, 4, 6 or 7");
}

/** @internal The overlay a root program applies to a root outside any nameConstraints extension the
 * certificate carries. It only ever narrows, so an absent one is the status quo and is left off the
 * anchor entirely; a malformed one is refused, since carrying it wrongly would widen a namespace the
 * operator meant to restrict. The subtrees are held to their shapes again by `pki.path.validate`,
 * which is where the RFC 5280 sec. 6.1.1(h)(i) seeding happens. */
function _copyNameConstraints(nc) {
  if (nc === undefined || nc === null) return null;
  if (typeof nc !== "object" || intrinsic.isArray(nc) || intrinsic.types.isProxy(nc)) {
    throw E("trust/bad-input", "anchor: opts.nameConstraints must be a { permitted, excluded } object of { tag, base } subtree entries");
  }
  /** @internal Runs before the membership tests below, which is what makes them safe to ask: this
   * refuses an overlay inheriting from a Proxy, whose has trap would otherwise answer `in` with
   * caller code while the lists are being read. It also names a misspelled field, which would
   * otherwise be read as an absent list, and an absent excluded list admits the namespace the
   * operator wrote it to keep out. */
  guard.identifier.assertKnownKeys(nc, _NC_KEYS, E, "trust/bad-input", "anchor: opts.nameConstraints has an unknown field ");
  var pD = _subtreeListDescriptor(nc, "permitted");
  var eD = _subtreeListDescriptor(nc, "excluded");
  var out = {
    permitted: _copySubtrees(pD ? pD.value : null, "permitted"),
    excluded: _copySubtrees(eD ? eD.value : null, "excluded"),
  };
  if (!out.permitted.length && !out.excluded.length) {
    throw E("trust/bad-input", "anchor: opts.nameConstraints names no subtree; omit it rather than passing an empty restriction");
  }
  return out;
}
function anchor(entry, opts) {
  if (!entry || typeof entry !== "object") {
    throw E("trust/bad-input", "anchor expects a trust-store entry ({ name, publicKey, algorithm, ... })");
  }
  opts = guard.identifier.optionsObject(opts, E, "trust/bad-input", "pki.trust.anchor options");
  guard.identifier.assertKnownKeys(opts, _ANCHOR_OPTS, E, "trust/bad-input", "unknown pki.trust.anchor option ");
  /** @internal The provenance lookup goes through the capture. A hit here is what says this entry is
   *  one the store produced, so a replacement answering with metadata of its own both supplies the
   *  purposes the gate below reads and waives the refusal that stops a rebuilt entry carrying them. */
  var derived = intrinsic.weakGet(_DERIVED_FROM, entry);
  var meta = derived || entry;
  if (!derived && (!intrinsic.isBuffer(entry.publicKey) || typeof entry.algorithm !== "string" ||
      !entry.name || !intrinsic.isArray(entry.name.rdns))) {
    throw E("trust/bad-input", "anchor expects a trust-store entry ({ name, publicKey, algorithm, ... })");
  }
  // allow:caller-option-presence-tested-against-undefined -- absence means no purpose restricts the bundle, so a null must be refused
  if (opts.purpose !== undefined) {
    if (_arrIndexOf(PURPOSES, opts.purpose) === -1) {
      throw E("trust/bad-input", "anchor: opts.purpose must be one of " + _arrJoin(PURPOSES, " | "));
    }
    if (!meta.purposes || meta.purposes[opts.purpose] !== true) {
      throw E("trust/purpose-not-trusted", "this root is not a trusted delegator for " + opts.purpose);
    }
  }
  if (!derived && (entry.purposes != null || (entry.distrustAfter && guard.identifier.optionNames(entry.distrustAfter).length))) {
    throw E("trust/bad-input", "this entry carries a trust store's per-purpose metadata but is not the entry the store produced -- it has been rebuilt, and the metadata is a statement about the key the store read, not about whichever key the copy now names. Pass pki.trust.parseCertdata / parseCcadbCsv output unmodified");
  }
  var nameConstraints = _copyNameConstraints(opts.nameConstraints);
  var out = {
    name: _copyName(meta.name),
    publicKey: intrinsic.isBuffer(meta.publicKey) ? intrinsic.bufferFrom(meta.publicKey) : meta.publicKey,
    algorithm: meta.algorithm,
    parameters: intrinsic.isBuffer(meta.parameters) ? intrinsic.bufferFrom(meta.parameters)
      : (meta.parameters !== undefined ? meta.parameters : null),
    distrustAfter: _copyDistrustAfter(meta.distrustAfter),
    purposes: _purposesOrNull(meta.purposes),
  };
  /** @internal Set only when an overlay was supplied, so an anchor without one is the object this
   * verb returned before the option existed, and defined rather than assigned: an accessor planted
   * on Object.prototype under this name would otherwise take the assignment and leave the anchor
   * carrying no restriction at all. */
  if (nameConstraints) guard.verdict.set(out, "nameConstraints", nameConstraints);
  /** @internal The RFC 5914 anchor's own constraints, kept separate from the `nameConstraints`
   * overlay a caller may also supply: RFC 5937 sec. 3.2 intersects every permitting set rather than
   * letting one replace another, so the two have to reach the validator as two statements.
   *
   * Read from `meta`, which is the derived record when there is one and the caller's entry when
   * there is not, so a copy of an entry keeps the restrictions the original carried. They can only
   * narrow a validation, so an entry that states them is safe to honor whoever built it. */
  if (meta.constraints) guard.verdict.set(out, "constraints", _copyConstraints(meta.constraints));
  return out;
}

/** @internal Copied entry by entry, for the same reason every other anchor field is: what the
 *  validator enforces must be what this verb read, not what a caller's object answers later. */
function _copyConstraints(c) {
  var out = intrinsic.create(null);
  if (c.nameConstraints) {
    out.nameConstraints = {
      permitted: _copySubtrees(c.nameConstraints.permitted, "permitted"),
      excluded: _copySubtrees(c.nameConstraints.excluded, "excluded"),
    };
  }
  if (c.policySet) out.policySet = intrinsic.mapList(c.policySet, function (p) { return p; });
  if (c.policyFlags) {
    var f = intrinsic.create(null);
    intrinsic.forEach(trustanchorSchema.policyFlagBits, function (k) { f[k] = c.policyFlags[k] === true; });
    out.policyFlags = f;
  }
  if (c.pathLenConstraint !== undefined) out.pathLenConstraint = c.pathLenConstraint;
  return out;
}

/** @internal An RFC 5914 anchor's constraints, in the shape `pki.path.validate` reads them. Each
 *  field is absent rather than null when the anchor states nothing, so an anchor that constrains
 *  nothing is the object this module produced before the format existed. */
function _anchorConstraintsOf(taInfo) {
  var cp = taInfo.certPath;
  /** @internal `exts` is where RFC 5914 sec. 2.6 says an anchor associates any extension outside
   * the four `certPath` already carries, and basic constraints is one of them, so a path length
   * stated there binds as much as one stated in `certPath` (RFC 5937 sec. 3.2). Where both state
   * one, the stricter wins: an anchor may only narrow. */
  var extsPathLen = pkix.anchorPathLenFromExtensions(taInfo.exts, _NS, "the TrustAnchorInfo exts");
  if (cp === null) {
    if (extsPathLen === null) return null;
    var only = intrinsic.create(null);
    only.pathLenConstraint = extsPathLen;
    return only;
  }
  var out = intrinsic.create(null);
  var any = false;
  if (cp.nameConstr !== null) {
    out.nameConstraints = {
      permitted: intrinsic.mapList(cp.nameConstr.permittedSubtrees || [], _subtreeOf),
      excluded: intrinsic.mapList(cp.nameConstr.excludedSubtrees || [], _subtreeOf),
    };
    any = true;
  }
  if (cp.policySet !== null) {
    out.policySet = intrinsic.mapList(cp.policySet, function (p) { return p.policyIdentifier; });
    any = true;
  }
  if (cp.policyFlags !== null) { out.policyFlags = cp.policyFlags; any = true; }
  var pathLen = pkix.lowerPathLen(cp.pathLenConstraint, extsPathLen);
  if (pathLen !== null) { out.pathLenConstraint = pathLen; any = true; }
  return any ? out : null;
}
function _subtreeOf(st) { return { tag: st.base.tagNumber, base: st.base.value }; }

/**
 * @primitive  pki.trust.parseTrustAnchorList
 * @signature  pki.trust.parseTrustAnchorList(input, opts?) -> { anchors }
 * @since      0.8.13
 * @status     stable
 * @spec       RFC 5914, RFC 5937 sec. 3.2
 * @related    pki.trust.anchor, pki.schema.trustanchor.parse, pki.path.validate
 *
 * Read an RFC 5914 `TrustAnchorList` into the trust-store entries `pki.trust.anchor` takes, the
 * same shape `parseCertdata` and `parseCcadbCsv` produce. Each entry carries the anchor's name,
 * public key and algorithm, so a list published by a root program drives `pki.path.validate`
 * without the operator mapping it by hand.
 *
 * A `taInfo` anchor's constraints ride on the entry and are applied as RFC 5937 section 3.2 states,
 * which is that the stricter of the anchor's value and the caller's always wins: its name
 * constraints intersect the caller's permitted subtrees and union its excluded ones, its
 * `policySet` intersects `opts.userInitialPolicySet`, each of its `policyFlags` may turn the
 * matching `initial*` option on and never off, and its `pathLenConstraint` bounds the path.
 *
 * The `certificate` and `tbsCert` arms carry no constraints of their own, so an entry from either
 * is the anchor that certificate's subject and key describe.
 *
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (integer) -- decode caps for the parse.
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var der = pki.trustanchor.build({ anchors: [{ taInfo: {
 *     pubKey: await pki.key.export(pair.publicKey), keyId: Buffer.alloc(20, 1),
 *     certPath: { taName: "Example Root" } } }] });
 *   pki.trust.parseTrustAnchorList(der).anchors.length;   // -> 1
 */
function parseTrustAnchorList(input, opts) {
  var list = trustanchorSchema.parse(input, opts);
  var out = [];
  intrinsic.forEach(list.anchors, function (a, i) {
    guard.list.append(out, _entryFromAnchor(a, i));
  });
  return { anchors: out };
}

function _entryFromAnchor(a, i) {
  if (a.kind === "certificate" || a.kind === "tbsCert") {
    var cert = a.kind === "certificate" ? a.certificate : a.tbsCert;
    return _mkAnchor(cert, { distrustAfter: {}, purposes: null, label: null, mozillaCaPolicy: false });
  }
  var info = a.taInfo;
  if (info.certPath === null) {
    throw E("trust/bad-input", "anchors[" + i + "] is a TrustAnchorInfo carrying no certPath, so it names no " +
      "distinguished name to chain to; a trust anchor needs one (RFC 5914 sec. 2)");
  }
  var spki = info.pubKey;
  var constraints = _anchorConstraintsOf(info);
  var entry = {
    name: info.certPath.taName,
    publicKey: spki.bytes,
    algorithm: spki.algorithm.oid,
    parameters: spki.algorithm.parameters,
    subjectDer: info.certPath.taName.bytes,
    distrustAfter: {},
    purposes: null,
    label: info.taTitle,
    mozillaCaPolicy: false,
  };
  /** @internal On the ENTRY, not only in the derived record behind it. The entry carries a name, a
   * public key and an algorithm, which is exactly the anchor tuple `pki.path.validate` accepts, so
   * an operator passing `parseTrustAnchorList(der).anchors` straight to `trustAnchors` is doing the
   * obvious thing. Keeping the constraints out of reach of that call would hand them an
   * UNCONSTRAINED anchor and silently drop every restriction the list stated. */
  if (constraints) guard.verdict.set(entry, "constraints", constraints);
  intrinsic.weakSet(_DERIVED_FROM, entry, {
    name: _copyName(info.certPath.taName),
    publicKey: intrinsic.bufferFrom(spki.bytes),
    algorithm: spki.algorithm.oid,
    parameters: spki.algorithm.parameters == null ? spki.algorithm.parameters : intrinsic.bufferFrom(spki.algorithm.parameters),
    purposes: null,
    distrustAfter: _copyDistrustAfter({}),
    /** @internal Its OWN copy, not the object the entry carries. The derived record is what
     * `anchor` trusts in preference to the entry, precisely because the entry is reachable: a
     * caller who edits `entry.constraints` would otherwise be editing what the anchor enforces,
     * which is the one thing this record exists to prevent for the name and the key. */
    constraints: constraints === null ? null : _copyConstraints(constraints),
  });
  return entry;
}

/** @internal The bundle paths a Unix host keeps its CA set in, in the order a reader should try
 *  them. Each is a concatenated PEM file the distribution maintains. macOS and Windows keep theirs
 *  in a binary keychain and a registry-backed store, so neither has a path here. */
var _BUNDLE_PATHS = [
  "/etc/ssl/certs/ca-certificates.crt",
  "/etc/pki/tls/certs/ca-bundle.crt",
  "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
  "/etc/ssl/ca-bundle.pem",
  "/etc/ssl/cert.pem",
  "/usr/local/share/certs/ca-root-nss.crt",
];

var _SYSTEM_ANCHOR_OPTS = intrinsic.assign(intrinsic.create(null), {
  path: 1, allowNodeBundle: 1, maxBytes: 1, distrustedKeys: 1, systemStore: 1,
});

/** @internal What an operator passes or runs to produce anchors this verb can read, per platform.
 *  Named in the refusal, because the alternative an operator reaches for otherwise is Node's
 *  compiled-in set, which is not what their host trusts. */
function _exportHint() {
  if (process.platform === "darwin") {
    return "pass opts.systemStore to read the certificates Node.js loads from the macOS keychains, or " +
      "export the host's roots with: security find-certificate -a -p " +
      "/System/Library/Keychains/SystemRootCertificates.keychain > roots.pem";
  }
  if (process.platform === "win32") {
    return "pass opts.systemStore to read the certificates Node.js loads from the Windows certificate " +
      "stores, or export the host's roots with: certutil -store ROOT";
  }
  return "point opts.path at the CA bundle this host keeps";
}

/** @internal The serverAuth-only purposes every `node-system` anchor carries: Node.js keeps a store
 *  certificate when the operating system allows it for TLS server authentication, and states nothing
 *  about any other purpose. A fresh object per anchor, so editing one result cannot reach another. */
function _nodeSystemPurposes() {
  return intrinsic.assign(intrinsic.create(null), { serverAuth: true, emailProtection: false, codeSigning: false });
}

/** @internal The certificates Node.js loads from the operating system store, as `{ pems, error }`.
 *  A reader that throws or answers with something other than a list yields no certificate, and the
 *  error it threw is kept for the refusal. */
function _systemStorePems() {
  var pems;
  try { pems = intrinsic.apply(_getCACertificates, nodeTls, ["system"]); }
  catch (e) { return { pems: [], error: e }; }
  return { pems: intrinsic.isArray(pems) ? pems : [], error: null };
}

/**
 * @primitive  pki.trust.discoversBundles
 * @signature  pki.trust.discoversBundles(platform) -> boolean
 * @since      0.8.15
 * @status     stable
 * @spec       RFC 5280
 * @defends    trust-store-misattribution (CWE-345)
 * @related    pki.trust.systemAnchors
 *
 * Whether `systemAnchors` searches for a CA bundle on this platform. A Unix host's bundle IS the
 * set its TLS stack trusts. macOS keeps its trust decisions in Keychain and Windows in a
 * registry-backed store, and on macOS `/etc/ssl/cert.pem` can exist as OpenSSL's own copy, which
 * is not the host's trust and omits both locally installed roots and Keychain overrides. Reporting
 * that file as the host's anchors is the misattribution this verb exists to prevent, so those
 * platforms are refused rather than searched. `opts.path` still reads an exported bundle anywhere,
 * and on those two platforms `opts.systemStore` reads the certificates Node.js loads from the
 * operating system store.
 *
 * @example
 *   pki.trust.discoversBundles("linux");  // -> true
 *   pki.trust.discoversBundles("darwin"); // -> false
 */
function discoversBundles(platform) {
  if (typeof platform !== "string" || platform.length === 0) {
    throw E("trust/bad-input", "discoversBundles takes a process.platform string");
  }
  return platform !== "darwin" && platform !== "win32";
}

/** @internal Reads at most `maxBytes + 1` so the cap bounds what is ALLOCATED rather than being
 *  checked after an unbounded read: a file far above the cap must not reach memory first. */
function _readBundleText(chosen, maxBytes) {
  var fd = null, raw, read;
  try {
    fd = _fsOpenSync(chosen, "r");
    var buf = intrinsic.bufferAlloc(maxBytes + 1);
    /** @internal readSync may return fewer bytes than asked for, so the prefix of one call is not
     * the file. Taking it as the whole bundle would drop the roots below the break with nothing
     * reported, and would let a file above the cap pass the check underneath it. */
    read = 0;
    for (;;) {
      var got = _fsReadSync(fd, buf, read, (maxBytes + 1) - read, read);
      if (got === 0) break;
      read += got;
      if (read >= maxBytes + 1) break;
    }
    raw = intrinsic.byteSlice(buf, 0, read);
  } catch (e) {
    throw E("trust/no-readable-store", "no CA bundle could be read at " + guard.text.showValue(chosen) +
      "; " + _exportHint() + ", or pass opts.allowNodeBundle to use the Mozilla set compiled into " +
      "Node, which is NOT what this host trusts", e);
  } finally {
    if (fd !== null) {
      try { _fsCloseSync(fd); }
      // allow:swallow-unverified the descriptor is released on a best-effort basis
      catch (_e) { void 0; }
    }
  }
  if (read > maxBytes) {
    throw E("trust/too-large", "the CA bundle at " + guard.text.showValue(chosen) +
      " is larger than the " + maxBytes + "-byte cap this read admits");
  }
  return raw;
}

/**
 * @primitive  pki.trust.spkiDigest
 * @signature  pki.trust.spkiDigest(cert) -> string
 * @since      0.9.6
 * @status     stable
 * @spec       RFC 5280
 * @related    pki.path.validate, pki.trust.systemAnchors, pki.transport.https
 *
 * The SHA-256 digest of a certificate's DER SubjectPublicKeyInfo in canonical form, as 64 lower-case
 * hexadecimal characters. Canonical form is an uncompressed EC point with its named curve and an RSA
 * key with NULL parameters, which is how nearly every certificate encodes a key, so for those it is
 * the digest of the bytes the certificate carries and the SPKI SHA-256 root programs publish. This is
 * the entry `distrustedKeys` takes on `pki.path.validate`, `pki.path.build`,
 * `pki.trust.systemAnchors`, the TLS policy of `pki.transport.https`, and the verbs that validate a
 * chain on a caller's behalf. Every certificate that carries the same key has the same digest, however
 * it encodes the key, so one entry covers a CA certificate and each of its cross-signatures. `cert` is
 * DER bytes, a PEM string, or a `pki.schema.x509.parse` result. An identifier that restricts a key to
 * one use names the same key: id-ecDH and id-ecMQV read as ecPublicKey, and RSASSA-PSS and RSAES-OAEP
 * read as rsaEncryption. A key node does not read, such as a composite or stateful hash-based key, is
 * digested as the certificate encodes it, and a composite key is its own key, so listing one of its
 * component keys does not list the composite.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var der = await pki.x509.sign({ subject: "Example CA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } },
 *     { key: await pki.key.export(pair.privateKey) });
 *   pki.trust.spkiDigest(der).length;   // 64
 */
function spkiDigest(cert) {
  if (cert === undefined || cert === null) throw E("trust/bad-input", "spkiDigest takes a certificate (DER, PEM, or a parsed certificate)");
  var spki;
  if (typeof cert === "string") spki = x509.parse(x509.pemDecode(cert, "CERTIFICATE")).subjectPublicKeyInfo.bytes;
  else if (guard.bytes.isByteSource(cert)) spki = x509.parse(guard.bytes.snapshotSource(cert, E, "trust/bad-input", "the certificate")).subjectPublicKeyInfo.bytes;
  else if (typeof cert === "object" && cert.subjectPublicKeyInfo && guard.bytes.isByteSource(cert.subjectPublicKeyInfo.bytes)) {
    spki = guard.bytes.snapshotSource(cert.subjectPublicKeyInfo.bytes, E, "trust/bad-input", "the certificate's subjectPublicKeyInfo.bytes");
  } else {
    throw E("trust/bad-input", "spkiDigest takes a certificate (DER, PEM, or a parsed certificate)");
  }
  return guard.distrust.keyDigest(spki);
}

/**
 * @primitive  pki.trust.knownCompromisedKeys
 * @signature  pki.trust.knownCompromisedKeys() -> Array<{ spkiSha256, name, reason, sources }>
 * @since      0.9.7
 * @status     stable
 * @spec       CA/Browser Forum TLS BR
 * @related    pki.trust.spkiDigest, pki.path.validate, pki.transport.https, pki.x509.sign
 *
 * The keys every verb in this toolkit refuses because their private key is public. Each record holds
 * `spkiSha256`, the `pki.trust.spkiDigest` value of the key; `name`, the subject common name of a
 * certificate that carries it, or the product's CA name for a key published without a certificate;
 * `reason`, how the private key became public; and `sources`, the URLs where that is recorded. Each
 * record is frozen, and the array is a new one on every call.
 *
 * The toolkit also refuses an elliptic curve key on P-256, P-384, P-521 or secp256k1 whose private key
 * is an integer below 256, or below 256 short of the group order, whether or not it is listed here.
 *
 * Path validation fails a chain whose trust anchor, intermediate or target carries such a key with
 * `path/compromised-key`. `pki.trust.systemAnchors` skips such a certificate with the reason
 * `trust/compromised-key`. `pki.transport.https` refuses a server whose certificate chain carries one
 * with `transport/server-key-compromised`, and a proxy with `transport/proxy-key-compromised`.
 * `pki.x509.sign`, `pki.csr.sign` and `pki.crmf.build` refuse to certify, sign with or request a
 * certificate for one, with `x509/compromised-key`, `csr/compromised-key` and `crmf/compromised-key`.
 * None of these refusals can be turned off.
 *
 * @example
 *   var listed = pki.trust.knownCompromisedKeys();
 *   listed[0].spkiSha256.length;   // 64
 */
function knownCompromisedKeys() {
  return guard.distrust.knownCompromised();
}

/**
 * @primitive  pki.trust.systemAnchors
 * @signature  pki.trust.systemAnchors(opts?) -> { anchors, intermediates, source, path, skipped }
 * @since      0.8.15
 * @status     stable
 * @spec       RFC 7468 (PEM), RFC 5280
 * @defends    trust-store-misattribution (CWE-345), trust-store-parser-DoS (CWE-770)
 * @related    pki.trust.parseCertdata, pki.trust.parseCcadbCsv, pki.trust.anchor, pki.path.validate
 *
 * Read the host's CA bundle into the trust anchors `pki.path.validate` consumes. `source` names
 * which set was read: `"ca-bundle"` for a file on this host, with `path` naming it,
 * `"node-system"` for the certificates Node.js loads from the Windows or macOS store under
 * `opts.systemStore`, or `"node-bundled"` for the Mozilla set compiled into Node. `path` is `null`
 * for the last two. A block the bundle carries that is not a certificate is listed in `skipped`
 * with the label that named it, rather than dropped.
 *
 * Only a self-issued certificate becomes an anchor. A certificate whose issuer name differs from its
 * subject name is listed in `skipped` with the reason `trust/not-self-issued` and returned, as DER,
 * in `intermediates`, which `pki.path.build` takes as `candidates`. A Windows store export includes
 * the Intermediate Certification Authorities store, which holds certificates the host has seen
 * rather than ones it trusts. This test keeps the store's non-self-issued certificates out of the
 * anchors, but a self-signed certificate in that store is self-issued and becomes an anchor; pass
 * its key in `opts.distrustedKeys` to leave it out. A certificate whose names cannot be compared,
 * because an attribute value carries a control byte, is listed in `skipped` with that reason and is
 * returned in neither list. A self-issued certificate whose basicConstraints does not decode is
 * listed in `skipped` with the reason `trust/bad-basic-constraints`, and the other certificates are
 * still read.
 *
 * A certificate whose key is listed in `opts.distrustedKeys` is neither an anchor nor an
 * intermediate; it is listed in `skipped` with the reason `trust/distrusted-key`. A certificate whose
 * private key is public (see `pki.trust.knownCompromisedKeys`) is skipped the same way with the reason
 * `trust/compromised-key`, whether or not a list is given. A bundle left with no anchor is refused
 * with `trust/no-anchors`.
 *
 * A host whose roots are not in a readable PEM file is refused, and the refusal names the option or
 * command that reads them. macOS keeps its roots in a binary keychain and Windows in a
 * registry-backed store. This toolkit does not run another program to export either. Falling back
 * to Node's set takes the explicit `opts.allowNodeBundle`. Node's set is the Mozilla list as of
 * the Node release that compiled it, so a root that Mozilla has since removed stays in it until
 * Node is upgraded; `opts.distrustedKeys` removes one sooner.
 *
 * On Windows and macOS, `opts.systemStore: true` reads the certificates Node.js loads from the
 * operating system store (`tls.getCACertificates("system")`) and labels the result `"node-system"`.
 * Node.js keeps a store certificate when the operating system allows it for TLS server
 * authentication, and every anchor this option returns carries `purposes` of
 * `serverAuth: true`, `emailProtection: false` and `codeSigning: false`. `pki.path.validate` then
 * requires `opts.checkPurpose` with these anchors and fails an S/MIME or code-signing chain that
 * ends at one with `path/purpose-not-trusted`. A certificate the store lists more than once is
 * returned once, and each further copy is listed in `skipped` with the reason `trust/duplicate`.
 * An expired certificate is listed with `trust/expired`, and a certificate whose notBefore is later
 * than the time of the call with `trust/not-yet-valid`; neither is an anchor or an intermediate. A
 * self-issued certificate whose basicConstraints does not assert cA is listed with `trust/not-a-ca`.
 * A self-issued CA certificate becomes an anchor only when its signature verifies under its own key.
 * One that does not, such as a CA key rollover certificate signed by the CA's previous key, or one
 * whose signature algorithm Node.js cannot verify, is listed with `trust/not-self-signed` and returned
 * in `intermediates`. An anchor carries no validity period, so a root that becomes valid after the
 * call is not returned by it; call the verb again once it is valid. An empty store, or one Node.js cannot read, is refused with
 * `trust/no-readable-store` unless `opts.allowNodeBundle` is set, and the result is then labeled
 * `"node-bundled"`.
 *
 * The `"node-system"` set is not the platform's full trust decision. Node.js does not report which
 * store a certificate came from: on Windows it reads the Trusted Root, Intermediate Certification
 * Authorities and Trusted People stores into one list. It does not apply the Windows Disallowed
 * store or the distrust dates of the Microsoft root program, so a root Windows has distrusted can
 * be returned as an anchor. On macOS it does not read the system domain trust settings or a trust
 * setting's key-usage limits. Pass the key of any such certificate in `opts.distrustedKeys` to
 * leave it out.
 *
 * @opts
 *   - `path` -- read this file instead of searching the per-platform list.
 *   - `allowNodeBundle` -- `true` returns Node's compiled-in set when no bundle can be read.
 *     It takes `true`, `false`, `null` or an absent option, and any other value is refused with
 *     `trust/bad-input`.
 *   - `maxBytes` -- cap the bundle read (default `C.LIMITS.TRUST_MAX_BYTES`).
 *   - `distrustedKeys` -- SHA-256 digests of SubjectPublicKeyInfo values (64 hex characters or 32
 *     bytes each, see `pki.trust.spkiDigest`) whose certificates are left out.
 *   - `systemStore` -- `true` reads the certificates Node.js loads from the operating system store,
 *     on `win32` and `darwin` only; on any other platform it is refused with `trust/bad-input`, as
 *     is combining it with `path`. It takes `true`, `false`, `null` or an absent option.
 *
 * @example
 *   // Read the host's bundle where there is one, and say so when there is not. Check `source`
 *   // before trusting the answer: "node-bundled" is Node's compiled-in set, not this machine's.
 *   var store = pki.trust.systemAnchors({ allowNodeBundle: true });
 *   console.log(store.source);            // -> "ca-bundle" on a Unix host, else "node-bundled"
 *   console.log(store.anchors.length > 0); // -> true
 *   console.log(store.skipped.length >= 0); // -> true (entries named, never dropped silently)
 */
function systemAnchors(opts) {
  opts = opts || intrinsic.create(null);
  guard.identifier.assertPlainRecord(opts, E, "trust/bad-input", "systemAnchors opts");
  guard.identifier.assertKnownKeys(opts, _SYSTEM_ANCHOR_OPTS, E, "trust/bad-input",
    "unknown systemAnchors option ");
  var maxBytes = guard.limits.cap(opts.maxBytes, "systemAnchors: opts.maxBytes",
    LIMITS.TRUST_MAX_BYTES, { E: E, code: "trust/bad-input", min: 1, max: LIMITS.TRUST_MAX_BYTES });
  var allowNodeBundle = guard.identifier.booleanOption(opts.allowNodeBundle, E, "trust/bad-input",
    "systemAnchors: opts.allowNodeBundle");
  var distrusted = guard.distrust.keys(opts.distrustedKeys, E, "trust/bad-input", "systemAnchors: opts.distrustedKeys");
  var systemStore = guard.identifier.booleanOption(opts.systemStore, E, "trust/bad-input",
    "systemAnchors: opts.systemStore");

  if (systemStore) {
    if (opts.path != null) {
      throw E("trust/bad-input", "systemAnchors: opts.systemStore reads the operating system store, so it " +
        "cannot be combined with opts.path");
    }
    if (discoversBundles(process.platform)) {
      throw E("trust/bad-input", "systemAnchors: opts.systemStore is read on win32 and darwin only, and this " +
        "platform is " + guard.text.showValue(process.platform) + "; omit it to read the CA bundle");
    }
    var store = _systemStorePems();
    if (store.pems.length === 0) {
      if (!allowNodeBundle) {
        throw E("trust/no-readable-store", "the operating system store Node.js reads returned no certificate" +
          (store.error === null ? "" : " (" + guard.text.describeThrown(store.error) + ")") +
          "; pass opts.allowNodeBundle to use the Mozilla set compiled into Node, which is NOT what this " +
          "host trusts", store.error === null ? undefined : store.error);
      }
      return _anchorsFromPems(nodeTls.rootCertificates, "node-bundled", null, distrusted, false);
    }
    return _anchorsFromPems(store.pems, "node-system", null, distrusted, true);
  }

  var chosen = null;
  if (opts.path != null) {
    if (typeof opts.path !== "string" || opts.path.length === 0) {
      throw E("trust/bad-input", "systemAnchors: opts.path must be a non-empty string");
    }
    chosen = opts.path;
  }

  var text = null;
  if (chosen !== null) {
    /** @internal `allowNodeBundle` says what to do when there is NO readable bundle, so an absent
     * file falls back to Node's set under it. A bundle that EXISTS and breaks the cap does not:
     * the caller asked about that file, and a resource refusal must never quietly swap the trust
     * set a validation runs against for a different one. */
    try { text = _readBundleText(chosen, maxBytes); }
    catch (e) {
      if (!allowNodeBundle || !e || e.code !== "trust/no-readable-store") throw e;
      text = null;
      chosen = null;
    }
  } else if (discoversBundles(process.platform)) {
    for (var i = 0; i < _BUNDLE_PATHS.length && text === null; i++) {
      /** @internal Readability is established by READING, not by a stat: a candidate that exists
       * but cannot be opened must not stop the search and strand a readable one below it. */
      try { text = _readBundleText(_BUNDLE_PATHS[i], maxBytes); chosen = _BUNDLE_PATHS[i]; }
      catch (e) {
        if (e && e.code === "trust/too-large") throw e;
        // allow:swallow-unverified a candidate this host cannot read is not this host's bundle
        text = null;
      }
    }
  }

  if (text === null) {
    if (!allowNodeBundle) {
      throw E("trust/no-readable-store", "this host keeps no CA bundle this toolkit can read" +
        (chosen === null ? "" : " at " + guard.text.showValue(chosen)) + "; " + _exportHint() +
        ", or pass opts.allowNodeBundle to use the Mozilla set compiled into Node, which is NOT " +
        "what this host trusts");
    }
    return _anchorsFromPems(nodeTls.rootCertificates, "node-bundled", null, distrusted, false);
  }
  return _anchorsFromBundle(text, chosen, distrusted);
}

/** @internal Why a parsed bundle certificate is not an anchor, or null when it is one. A
 * distrusted key is reported first, so a listed intermediate is not offered as a candidate either.
 * The name comparison is the RFC 5280 sec. 7.1 one, and a name it cannot compare (a control byte
 * in an attribute value) is reported rather than thrown, so one malformed entry does not refuse the
 * whole bundle. A self-issued certificate whose basicConstraints does not decode is reported the
 * same way, before `_mkAnchor` reads the path length from it, on every route that calls this. */
function _systemEntryRefusal(cert, distrusted) {
  var compromised = guard.distrust.compromised(cert.subjectPublicKeyInfo.bytes);
  if (compromised !== null) return { intermediate: false, reason: "trust/compromised-key: " + compromised };
  if (guard.distrust.has(distrusted, cert.subjectPublicKeyInfo.bytes)) {
    return { intermediate: false, reason: "trust/distrusted-key: the certificate's key is listed in opts.distrustedKeys" };
  }
  var selfIssued;
  try { selfIssued = guard.name.dnEqual(cert.subject.rdns, cert.issuer.rdns, E, "trust/bad-input", "the bundle certificate"); }
  catch (e) {
    return { intermediate: false, reason: (e && e.code ? e.code : "trust/bad-input") + ": " + guard.text.describeThrown(e) };
  }
  if (!selfIssued) {
    return { intermediate: true, reason: "trust/not-self-issued: the issuer name differs from the subject name, so the " +
      "certificate is not a root; it is returned in intermediates for chain building" };
  }
  try { pkix.anchorPathLenFromExtensions(cert.extensions, _NS, "the trust anchor certificate"); }
  catch (e2) {
    return { intermediate: false, reason: e2.code + ": " + guard.text.describeThrown(e2) };
  }
  return null;
}

/** @internal A line that reads as a BEGIN boundary but does not start one, because RFC 7468 sec. 2
 *  puts the boundary at the start of a line and this one is indented or trailed. The decoder is
 *  right to pass over it as explanatory text, and in a trust bundle that is an anchor the operator
 *  believes they installed and does not have. Reported with the offset, never a throw: the file is
 *  readable and the other roots in it are usable. */
/** @internal The bytes of "-----BEGIN ", held as codes because this directory scans by character
 *  code rather than by pattern. */
var _BEGIN_MARK = [0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x42, 0x45, 0x47, 0x49, 0x4e, 0x20];

function _reportUnusableBoundaries(bytes, rows, skipped) {
  var used = intrinsic.create(null);
  for (var r = 0; r < rows.length; r++) used[rows[r].offset] = true;
  var lineStart = 0;
  for (var i = 0; i <= bytes.length; i++) {
    if (i !== bytes.length && bytes[i] !== 0x0a) continue;
    var at = lineStart;
    while (at < i && (bytes[at] === 0x20 || bytes[at] === 0x09)) at += 1;
    var indented = at > lineStart;
    var matches = indented && at + _BEGIN_MARK.length <= i;
    for (var m = 0; matches && m < _BEGIN_MARK.length; m++) {
      if (bytes[at + m] !== _BEGIN_MARK[m]) matches = false;
    }
    if (matches && used[at] !== true) {
      guard.list.append(skipped, {
        index: null, offset: at, label: null,
        reason: "pem/unusable-boundary: a BEGIN boundary at byte " + at + " does not start its " +
          "line, so RFC 7468 sec. 2 reads it as text and the object it opens is not decoded",
      });
    }
    lineStart = i + 1;
  }
}

/** @internal Every certificate block becomes an anchor and every other block is reported, because
 *  a bundle an operator assembled by hand is exactly where a key or a CRL ends up, and a reader
 *  that drops one silently leaves them believing it was read. */
function _anchorsFromBundle(text, chosen, distrusted) {
  var rows;
  try { rows = pkix.pemDecodeBundle(text, {}, errors.PemError); }
  catch (e) {
    if (e && e.code === "pem/no-block") {
      throw E("trust/no-anchors", "the CA bundle at " + guard.text.showValue(chosen) +
        " carries no PEM block, so it names no trust anchor", e);
    }
    throw E("trust/bad-bundle", "the CA bundle at " + guard.text.showValue(chosen) +
      " is not readable as PEM: " + guard.text.describeThrown(e), e);
  }
  var anchors = [], skipped = [], intermediates = [];
  _reportUnusableBoundaries(text, rows, skipped);
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i];
    if (row.label === "TRUSTED CERTIFICATE") {
      /** @internal OpenSSL's TRUSTED CERTIFICATE is a Certificate followed by an X509_CERT_AUX
       * carrying the purposes the operator trusted it FOR. Reading the leading certificate and
       * dropping the aux would hand back a root restricted to one purpose as an unrestricted
       * anchor, which is a widening, so the block is reported until the aux is read. */
      guard.list.append(skipped, {
        index: row.index, offset: row.offset, label: row.label,
        reason: "trust/aux-not-read: an OpenSSL trusted certificate carries the purposes it is " +
          "trusted for in a trailing X509_CERT_AUX this reader does not decode, and ingesting it " +
          "without them would widen the trust it states; pass the certificate alone, as a CERTIFICATE " +
          "block, only where you have approved it as an anchor for this use",
      });
      continue;
    }
    if (row.label !== "CERTIFICATE") {
      guard.list.append(skipped, {
        index: row.index, offset: row.offset, label: row.label,
        reason: "trust/not-a-certificate-block: a " + guard.text.showValue(row.label) +
          " block names no trust anchor",
      });
      continue;
    }
    var cert = null, why = null;
    try { cert = x509.parse(row.der); }
    catch (e) { why = (e && e.code ? e.code : "trust/not-a-certificate") + ": " + guard.text.describeThrown(e); }
    if (cert === null) {
      /** @internal Reported, not thrown. A host CA bundle is distribution-managed and real ones
       * carry certificates this toolkit refuses: the Mozilla set Node ships has a root encoding
       * pre-2050 dates as GeneralizedTime against the RFC 5280 sec. 4.1.2.5 MUST. Refusing the
       * whole file would leave the operator with no anchors over a root they do not control,
       * and relaxing the reader to admit it would weaken every other caller. The entry is named
       * with the reason instead, so a missing anchor is visible rather than silent. */
      guard.list.append(skipped, { index: row.index, offset: row.offset, label: row.label, reason: why });
      continue;
    }
    var refusal = _systemEntryRefusal(cert, distrusted);
    if (refusal !== null) {
      guard.list.append(skipped, { index: row.index, offset: row.offset, label: row.label, reason: refusal.reason });
      if (refusal.intermediate) guard.list.append(intermediates, intrinsic.bufferFrom(row.der));
      continue;
    }
    guard.list.append(anchors, _mkAnchor(cert, {
      distrustAfter: {}, purposes: null, label: null, mozillaCaPolicy: false,
    }));
  }
  if (anchors.length === 0) {
    throw E("trust/no-anchors", "the CA bundle at " + guard.text.showValue(chosen) +
      " carries no self-issued certificate this read admits, so it names no trust anchor");
  }
  return _systemResult(anchors, intermediates, "ca-bundle", chosen, skipped);
}

/** @internal `native` marks the operating system store Node.js reads. That list repeats a
 *  certificate once per store location holding it, carries expired certificates on Windows, and
 *  carries self-signed end-entity certificates, so for it a repeated or expired entry is skipped, a
 *  self-issued certificate must be a CA to become an anchor, and every anchor is scoped to
 *  serverAuth. */
function _anchorsFromPems(pems, source, chosen, distrusted, native) {
  var anchors = [], skipped = [], intermediates = [];
  var seen = intrinsic.create(null);
  var now = guard.time.instantOf(new intrinsic.Date());
  for (var i = 0; i < pems.length; i++) {
    var cert = null, why = null, der = null;
    try { der = x509.pemDecode(pems[i], "CERTIFICATE"); cert = x509.parse(der); }
    catch (e) { why = (e && e.code ? e.code : "trust/not-a-certificate") + ": " + guard.text.describeThrown(e); }
    if (cert === null) {
      guard.list.append(skipped, { index: i, offset: null, label: "CERTIFICATE", reason: why });
      continue;
    }
    var nativeRefusal = native ? _nativeEntryRefusal(cert, der, seen, now) : null;
    if (nativeRefusal !== null) {
      guard.list.append(skipped, { index: i, offset: null, label: "CERTIFICATE", reason: nativeRefusal });
      continue;
    }
    var refusal = _systemEntryRefusal(cert, distrusted);
    if (refusal === null && native) refusal = _nativeAnchorRefusal(cert, der);
    if (refusal !== null) {
      guard.list.append(skipped, { index: i, offset: null, label: "CERTIFICATE", reason: refusal.reason });
      if (refusal.intermediate) guard.list.append(intermediates, intrinsic.bufferFrom(der));
      continue;
    }
    guard.list.append(anchors, _mkAnchor(cert, {
      distrustAfter: {}, purposes: native ? _nodeSystemPurposes() : null, label: null, mozillaCaPolicy: false,
    }));
  }
  if (anchors.length === 0) throw E("trust/no-anchors", "the " + source + " set carries no self-issued certificate this read admits");
  return _systemResult(anchors, intermediates, source, chosen, skipped);
}

/** @internal Why an operating system store entry is skipped before it is classified, or null: a
 *  byte-identical copy of an earlier entry, or a certificate outside its validity period at the time
 *  of the read. `seen` holds the DER of every entry read so far. An anchor carries no validity
 *  period, and `pki.path.validate` does not check one for the anchor it chains to (RFC 5280 sec.
 *  6.1.1 (d)), so a root installed before its notBefore would otherwise validate chains from the
 *  read onward. */
function _nativeEntryRefusal(cert, der, seen, now) {
  var key = intrinsic.bufToString(der, "hex");
  if (seen[key] === true) {
    return "trust/duplicate: the store lists this certificate again, once for each store location that holds it";
  }
  seen[key] = true;
  if (guard.time.instantOf(cert.validity.notAfter) < now) {
    return "trust/expired: the certificate expired at " + guard.time.isoOf(cert.validity.notAfter) +
      ", so it is neither an anchor nor an intermediate";
  }
  if (guard.time.instantOf(cert.validity.notBefore) > now) {
    return "trust/not-yet-valid: the certificate is not valid until " + guard.time.isoOf(cert.validity.notBefore) +
      ", so it is neither an anchor nor an intermediate";
  }
  return null;
}

/** @internal Why a self-issued operating system store certificate is not an anchor, or null. Node.js
 *  returns self-signed end-entity certificates from the Windows stores alongside the roots, and only
 *  a certificate whose basicConstraints asserts cA (RFC 5280 sec. 4.2.1.9) becomes an anchor. It
 *  runs after `_systemEntryRefusal`, which has already reported a basicConstraints that does not
 *  decode, so the decode here does not throw.
 *
 *  A self-issued CA certificate must also be self-signed (RFC 5280 sec. 3.2 and 6.1) to become an
 *  anchor. The Windows Intermediate Certification Authorities store, which Node.js lists with the
 *  roots, holds CA key rollover certificates (RFC 4210 sec. 4.4): the CA's name as issuer and subject,
 *  the new key, and a signature by the old key. Such a certificate is offered for chain building as
 *  an intermediate, so a path through it still has to reach the root that signed it. */
function _nativeAnchorRefusal(cert, der) {
  var bcOid = oid.byName("basicConstraints");
  var decode = pkix.certExtensionDecoders(_NS).byOid[bcOid];
  var exts = cert.extensions;
  var isCa = false;
  for (var i = 0; i < exts.length; i++) {
    if (exts[i].oid !== bcOid) continue;
    isCa = decode(exts[i].value).cA === true;
  }
  if (!isCa) {
    return { intermediate: false, reason: "trust/not-a-ca: the certificate is self-issued but its " +
      "basicConstraints does not assert cA, so it is an end-entity certificate rather than a root" };
  }
  if (!_selfSigned(der)) {
    return { intermediate: true, reason: "trust/not-self-signed: the certificate names itself as its issuer, but its " +
      "signature does not verify under its own key, or uses an algorithm Node.js cannot verify, so it is not a " +
      "root; it is returned in intermediates for chain building" };
  }
  return null;
}

/** @internal Whether the certificate `der` carries a signature that verifies under its own subject
 *  public key. A certificate Node.js cannot read, or whose signature algorithm it cannot verify,
 *  answers false, so it is not made an anchor. */
function _selfSigned(der) {
  try {
    var c = new _X509Certificate(der);
    return _x509Verify(c, _x509PublicKey(c)) === true;
  } catch (_e) {
    // allow:swallow-unverified a signature Node.js cannot check is reported as not self-signed, and the certificate is not an anchor
    return false;
  }
}

/** @internal Defined rather than assigned, and a fresh list each call: the caller owns what it is
 *  handed, so emptying it must not change what the next call returns. */
function _systemResult(anchors, intermediates, source, chosen, skipped) {
  var out = intrinsic.create(null);
  guard.verdict.set(out, "anchors", anchors);
  guard.verdict.set(out, "intermediates", intermediates);
  guard.verdict.set(out, "source", source);
  guard.verdict.set(out, "path", chosen);
  guard.verdict.set(out, "skipped", skipped);
  return out;
}

/** @internal Frozen, so a consumer that reads one of these off this object at the call cannot be
 *  handed a replacement in place of it. */
module.exports = intrinsic.freeze({
  parseCertdata: parseCertdata,
  parseCcadbCsv: parseCcadbCsv,
  parseTrustAnchorList: parseTrustAnchorList,
  systemAnchors: systemAnchors,
  discoversBundles: discoversBundles,
  anchor: anchor,
  spkiDigest: spkiDigest,
  knownCompromisedKeys: knownCompromisedKeys,
});
