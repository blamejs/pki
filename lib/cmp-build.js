// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

/**
 * @module     pki.cmp
 * @nav        Signing
 * @title      Certificate management protocol messages
 * @fullname   CMP (Certificate Management Protocol, RFC 4210)
 * @intro The RFC 9810 Certificate Management Protocol producing side. `pki.cmp.build` assembles a
 *   `PKIMessage`: a `PKIHeader` (sender / recipient / transaction metadata), a `PKIBody` carrying one
 *   request or transaction (an `ir` / `cr` / `kur` certificate request via `pki.crmf.build`, a `p10cr`
 *   PKCS#10 via `pki.csr.sign`, a `certConf` / `pollReq` / `genm` / `rr`, or a `nested` wrapper of other
 *   PKIMessages an RA forwards), and an optional
 *   `PKIProtection` computed over the message. Protection is a signature under the sender key (any
 *   registry algorithm), a PBMAC1 shared-secret MAC, or a KEM-based MAC keyed by a secret the peer
 *   encapsulated to the sender's ML-KEM key. The emitted message round-trips through
 *   `pki.schema.cmp.parse` and its protection verifies. `pki.cmp.transfer` carries a message to a CMP
 *   endpoint (RFC 9811), `pki.cmp.verify` checks an incoming message's protection, and `pki.cmp.session`
 *   drives a full enrollment transaction end to end over these. Parsing lives at `pki.schema.cmp.parse`.
 * @spec RFC 9810
 * @card Build a CMP PKIMessage with signature, PBMAC1 or KEM-based protection.
 */

var asn1 = require("./asn1-der");
var schema = require("./schema-engine");
var oid = require("./oid");
var cmp = require("./schema-cmp");
var crmf = require("./crmf-sign");
var schemaCrmf = require("./schema-crmf");
var intrinsic = require("./guard-intrinsic");
var _strTrim = intrinsic.uncurry(String.prototype.trim);
/** @internal The promise a signature self-check is awaited through, built from the constructor captured
 *  at load. `Promise.resolve` builds from its RECEIVER, so reading the global binding at the call hands
 *  the construction to whatever that binding holds, and one settling without awaiting its argument runs
 *  the continuation before the check has finished. */
var _Promise = intrinsic.Promise;
/** @internal The URL parser, taken at load: what it returns names the host a transfer is sent to. The
 *  conversion it is handed is taken with it, since a replacement answers with a host of its own. */
var _URL = intrinsic.URL;
var _stringOf = intrinsic.String;
/** @internal And the accessors its result is read through: the constructor's capture does not cover
 *  the prototype the value reads its parts off. */
var _urlProtocol = intrinsic.urlProtocol;
var _urlSearch = intrinsic.urlSearch;
var _urlHash = intrinsic.urlHash;
var _promiseResolve = intrinsic.uncurry(intrinsic.promiseResolve);
var _hasOwn = intrinsic.hasOwn;
var _isArray = intrinsic.isArray;
var _isBuffer = intrinsic.isBuffer;
var _charAt = intrinsic.uncurry(String.prototype.charAt);
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _strIndexOf = intrinsic.uncurry(String.prototype.indexOf);
var _bufferConcat = intrinsic.bufferConcat;
var _map = intrinsic.map;
var _keys = intrinsic.keys;
var _forEach = intrinsic.forEach;
/** @internal `append`, not a captured `push`: a store at an index walks the prototype chain for a
 *  setter, so an accessor there takes the element being appended. `append` defines it. */
var _push = intrinsic.append;
var _stringify = intrinsic.stringify;
var _bigInt = intrinsic.BigInt;
var _Date = intrinsic.Date;
var csr = require("./schema-csr");
require("./path-validate");
var csrVerify = require("./csr-verify");
var crl = require("./schema-crl");
var x509 = require("./schema-x509");
var signScheme = require("./sign-scheme");
var pkix = require("./schema-pkix");
var pkiBuild = require("./pki-build");
var webcrypto = require("./webcrypto");
var subtle = webcrypto.webcrypto.subtle;
var pbes2 = require("./pbes2");
var constants = require("./constants");
var guard = require("./guard-all");
var httpTransport = require("./http-transport");
var frameworkError = require("./framework-error");

var CmpError = frameworkError.CmpError;
var b = asn1.build;
function _err(code, message, cause) { return new CmpError(code, message, cause); }
function _signE(kind, message, cause) { return new CmpError("cmp/" + kind, message, cause); }
function O(n) { return oid.byName(n); }

var NS = pkix.makeNS("cmp", CmpError, oid);
var EXT_DECODERS = pkix.certExtensionDecoders(NS).byOid;
var _b = pkiBuild.makeBuilder({
  ErrorClass: CmpError, prefix: "cmp", O: O, NS: NS,
  NAME_SCHEMA: pkix.name(NS), SPKI_SCHEMA: pkix.spki(NS), EXT_DECODERS: EXT_DECODERS,
});

var KNOWN_HEADER_KEYS = intrinsic.assign(intrinsic.create(null), {
  sender: 1, recipient: 1, pvno: 1, messageTime: 1, senderKID: 1, recipKID: 1,
  transactionID: 1, senderNonce: 1, recipNonce: 1, freeText: 1, generalInfo: 1,
});
var KNOWN_BODY_KEYS = intrinsic.assign(intrinsic.create(null), {
  ir: 1, cr: 1, kur: 1, krr: 1, ccr: 1, p10cr: 1, certConf: 1, pollReq: 1, genm: 1, rr: 1,
  ip: 1, cp: 1, kup: 1, ccp: 1, krp: 1, rp: 1, genp: 1, error: 1, pollRep: 1, pkiconf: 1,
  nested: 1,
});
var BODY_TAG = intrinsic.assign(intrinsic.create(null), {
  ir: 0, cr: 2, p10cr: 4, kur: 7, krr: 9, ccr: 13, rr: 11, genm: 21, certConf: 24, pollReq: 25,
  ip: 1, cp: 3, kup: 8, krp: 10, rp: 12, ccp: 14, pkiconf: 19, genp: 22, error: 23, pollRep: 26,
  nested: 20,
});
var CRMF_BODY = intrinsic.assign(intrinsic.create(null), { ir: 1, cr: 1, kur: 1, krr: 1, ccr: 1 });
var CERT_REP_ARM = intrinsic.assign(intrinsic.create(null), { ip: 1, cp: 1, kup: 1, ccp: 1 });
var KNOWN_OPTS_KEYS = intrinsic.assign(intrinsic.create(null), { key: 1, cert: 1, mac: 1, kem: 1, extraCerts: 1, pem: 1, pss: 1, digestAlgorithm: 1 });
var KNOWN_OPTS_SIG_KEYS = intrinsic.assign(intrinsic.create(null), { key: 1, cert: 1, extraCerts: 1, pem: 1, pss: 1, digestAlgorithm: 1 });
var KNOWN_OPTS_MAC_KEYS = intrinsic.assign(intrinsic.create(null), { mac: 1, extraCerts: 1, pem: 1 });
var KNOWN_OPTS_KEM_KEYS = intrinsic.assign(intrinsic.create(null), { kem: 1, extraCerts: 1, pem: 1 });
var KNOWN_MESSAGE_KEYS = intrinsic.assign(intrinsic.create(null), { header: 1, body: 1 });
var KNOWN_MAC_KEYS = intrinsic.assign(intrinsic.create(null), { secret: 1, salt: 1, iterationCount: 1, prf: 1, keyLength: 1, algorithm: 1 });

var PBMAC1_DEFAULT_ITER = 100000;
var PBMAC1_DEFAULT_SALT_BYTES = 16;
var PBMAC1_MIN_SALT = 8;
var PBMAC1_DEFAULT_KEYLEN = 32;
var PBMAC1_MIN_KEYLEN = 20;
var PBMAC1_MAX_KEYLEN = 1024;
var PBMAC1_MIN_ITER = 1000;
var PBMAC1_PRF = intrinsic.assign(intrinsic.create(null), { "SHA-256": "hmacWithSHA256", "SHA-384": "hmacWithSHA384", "SHA-512": "hmacWithSHA512" });
var PBMAC1_MAC_OID = intrinsic.assign(intrinsic.create(null), { "SHA-256": "hmacWithSHA256", "SHA-384": "hmacWithSHA384", "SHA-512": "hmacWithSHA512" });
var PBMAC1_PRF_HLEN = intrinsic.assign(intrinsic.create(null), { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 });
var FAIL_INFO_NAMES = ["badAlg", "badMessageCheck", "badRequest", "badTime", "badCertId", "badDataFormat",
  "wrongAuthority", "incorrectData", "missingTimeStamp", "badPOP", "certRevoked", "certConfirmed",
  "wrongIntegrity", "badRecipientNonce", "timeNotAvailable", "unacceptedPolicy", "unacceptedExtension",
  "addInfoNotAvailable", "badSenderNonce", "badCertTemplate", "signerNotTrusted", "transactionIdInUse",
  "unsupportedVersion", "notAuthorized", "systemUnavail", "systemFailure", "duplicateCertReq"];
var FAIL_INFO_INDEX = intrinsic.create(null);
FAIL_INFO_NAMES.forEach(function (n, i) { FAIL_INFO_INDEX[n] = i; });
var CERT_CONF_HASH_ALGS = intrinsic.assign(intrinsic.create(null), { sha1: 1, sha256: 1, sha384: 1, sha512: 1, "sha3-256": 1, "sha3-512": 1 });


function _reqOctets(v, what) {
  var buf = _b.reqDer(v, what);
  return b.octetString(buf);
}

/** @internal A caller's list mapped through `fn`, with its count read once and refused above the shared
 *  caller-list ceiling before any element is read: a `.map` over a sparse array of length 2^32-1 runs
 *  four billion slot reads. An emptiness rule is tested on the returned copy, so the test and the walk
 *  see one count. */
function _mapCapped(list, fn, code, what) {
  return guard.list.copyMap(list, fn, undefined, _err, code, what);
}

/** @internal `_mapCapped` for a list that must be an array holding at least one entry; `message` is the
 *  refusal for a value that is not an array and for an empty one. */
function _mapNonEmpty(list, fn, code, what, message) {
  if (!Array.isArray(list)) throw _err(code, message);
  var out = _mapCapped(list, fn, code, what);
  if (!out.length) throw _err(code, message);
  return out;
}

function _encodePkiFreeText(strings, code, what) {
  return b.sequence(_mapNonEmpty(strings, function (s) {
    if (typeof s !== "string") throw _err(code, what + " entries must be strings");
    return b.utf8(s);
  }, code, what, what + " must be a non-empty array of strings"));
}

function _encodeInfoValue(itav) {
  var name = itav.infoType;
  if (name === "implicitConfirm") {
    if (itav.infoValue != null) throw _err("cmp/bad-info-value", "implicitConfirm carries a NULL infoValue");
    return b.nullValue();
  }
  if (name === "confirmWaitTime") {
    guard.time.assertEncodable(itav.infoValue, _err, "cmp/bad-info-value", "confirmWaitTime infoValue");
    return b.generalizedTime(itav.infoValue);
  }
  if (name === "certProfile") {
    return _encodePkiFreeText(itav.infoValue, "cmp/bad-info-value", "certProfile");
  }
  if (itav.infoValue == null) return null;
  var der = guard.der.tlvToWrite(_b.reqDer(itav.infoValue, "infoValue (a pre-encoded DER value)"),
    _err, "cmp/bad-info-value", "infoValue");
  /** @internal The names in the value are held to the rule the object form applies (CVE-2009-2408):
   *  read by the syntax its infoType registers, or its universal strings scanned. */
  return b.raw(pkiBuild.assertAttributeTextIssuable(O(name), der, _err, "cmp/bad-info-value", "the " + name + " infoValue"));
}

function _encodeInfoTypeAndValue(itav) {
  if (!itav || typeof itav !== "object" || Buffer.isBuffer(itav)) throw _err("cmp/bad-info-value", "an InfoTypeAndValue must be an object { infoType, infoValue? }");
  if (typeof itav.infoType !== "string" || O(itav.infoType) == null) throw _err("cmp/bad-name", "unknown infoType " + guard.text.showValue(itav.infoType));
  var children = [b.oid(O(itav.infoType))];
  var val = _encodeInfoValue(itav);
  if (val != null) _push(children,val);
  return b.sequence(children);
}

function _encodeGeneralInfo(itavs, code, what) {
  return b.sequence(_mapNonEmpty(itavs, _encodeInfoTypeAndValue, code, what,
    what + " must be a non-empty array of InfoTypeAndValue"));
}


function _algIdNoParams(name) { return b.sequence([b.oid(O(name))]); }

/** @internal The header as this verb read it, with the transaction fields a receiver requires filled
 * when the caller omitted them. RFC 9483 sec. 3.5 has a receiver refuse a PKIMessage without a
 * transactionID or with a senderNonce under 128 bits, and RFC 9810 sec. 5.1.1 recommends 128 random
 * bits for each, so a message built without them carries fresh 16-byte values rather than being sent
 * to be refused; a senderNonce the caller states under 128 bits is refused here for the same reason. A
 * recipNonce is never filled, since it echoes the other side's value or is absent. The header's known
 * fields are read once into a record, so the protection (a KEM MAC binds to the transactionID) and
 * the encoding see one value. */
function _headerWithTransactionFields(headerSpec) {
  if (!headerSpec || typeof headerSpec !== "object" || _isBuffer(headerSpec)) throw _err("cmp/bad-input", "message.header must be an object");
  guard.identifier.assertKnownKeys(headerSpec, KNOWN_HEADER_KEYS, _err, "cmp/bad-input", "unknown header field ");
  var header = guard.identifier.snapshotOptions(headerSpec, KNOWN_HEADER_KEYS);
  if (header.transactionID == null) header.transactionID = _freshTransactionField();
  if (header.senderNonce == null) header.senderNonce = _freshTransactionField();
  else if (_b.reqDer(header.senderNonce, "header.senderNonce").length < TRANSACTION_FIELD_BYTES) {
    throw _err("cmp/bad-input", "header.senderNonce must carry at least 128 bits, since a receiver refuses a shorter one (RFC 9483 sec. 3.5)");
  }
  return header;
}

var TRANSACTION_FIELD_BYTES = 16;

/** @internal A signature-protected message names its signer, so a `sender` the caller omits is filled
 * with the signer certificate's subject (RFC 9483 sec. 3.1), the value a receiver holds it to, the
 * same way the transaction fields are filled. This is the fill alone: a `sender` the caller states,
 * whether or not it names the signer, is left as given. An empty-subject signer names itself by a
 * subjectAltName entry, which cannot be chosen for the caller, so an omitted sender there is refused.
 * The header record is this build's own (from `_headerWithTransactionFields`), so the field is set on
 * the object the encoder reads. */
function _fillSenderFromSigner(header, certDer) {
  if (header.sender != null) return;
  var subject;
  try { subject = x509.parse(certDer).subject; }
  catch (e) { throw _err("cmp/bad-input", "opts.cert is not a valid X.509 certificate", e); }
  if (!subject.rdns.length) {
    throw _err("cmp/bad-input", "message.header.sender is required: the signer certificate's subject is empty, so name one of its subjectAltName entries (RFC 9483 sec. 3.1)");
  }
  header.sender = { directoryName: subject.bytes };
}

/** @internal 128 fresh random bits, the width RFC 9810 sec. 5.1.1 recommends for a transactionID and
 * a senderNonce, drawn the way pki.cmp.session draws its nonces. */
function _freshTransactionField() {
  return intrinsic.bufferFrom(webcrypto.webcrypto.getRandomValues(new intrinsic.Uint8Array(TRANSACTION_FIELD_BYTES)));
}

function _encodeHeader(headerSpec, protectionAlgDer, pvno) {
  if (!headerSpec || typeof headerSpec !== "object" || Buffer.isBuffer(headerSpec)) throw _err("cmp/bad-input", "message.header must be an object");
  guard.identifier.assertKnownKeys(headerSpec, KNOWN_HEADER_KEYS, _err, "cmp/bad-input", "unknown header field ");
  if (headerSpec.sender == null) throw _err("cmp/bad-input", "message.header.sender is required (GeneralName)");
  if (headerSpec.recipient == null) throw _err("cmp/bad-input", "message.header.recipient is required (GeneralName)");

  var children = [
    b.integer(BigInt(pvno)),
    _b.encodeGeneralName(headerSpec.sender),
    _b.encodeGeneralName(headerSpec.recipient),
  ];
  if (headerSpec.messageTime != null) {
    guard.time.assertEncodable(headerSpec.messageTime, _err, "cmp/bad-input", "header.messageTime");
    _push(children,b.explicit(0, b.generalizedTime(headerSpec.messageTime)));
  }
  if (protectionAlgDer != null) _push(children,b.explicit(1, b.raw(protectionAlgDer)));
  if (headerSpec.senderKID != null) _push(children,b.explicit(2, _reqOctets(headerSpec.senderKID, "header.senderKID")));
  if (headerSpec.recipKID != null) _push(children,b.explicit(3, _reqOctets(headerSpec.recipKID, "header.recipKID")));
  if (headerSpec.transactionID != null) _push(children,b.explicit(4, _reqOctets(headerSpec.transactionID, "header.transactionID")));
  if (headerSpec.senderNonce != null) _push(children,b.explicit(5, _reqOctets(headerSpec.senderNonce, "header.senderNonce")));
  if (headerSpec.recipNonce != null) _push(children,b.explicit(6, _reqOctets(headerSpec.recipNonce, "header.recipNonce")));
  if (headerSpec.freeText != null) _push(children,b.explicit(7, _encodePkiFreeText(headerSpec.freeText, "cmp/bad-freetext", "header.freeText")));
  if (headerSpec.generalInfo != null) _push(children,b.explicit(8, _encodeGeneralInfo(headerSpec.generalInfo, "cmp/bad-general-info", "header.generalInfo")));
  return b.sequence(children);
}


function _reqIdInt(v, code, what) { return guard.range.authoredInteger(v, _err, code, what); }

function _encodeFailInfo(names, code) {
  if (!Array.isArray(names)) throw _err(code, "statusInfo.failInfo must be an array of PKIFailureInfo bit names");
  return b.namedBitString(_mapCapped(names, function (n) {
    if (typeof n !== "string" || FAIL_INFO_INDEX[n] === undefined) throw _err(code, "unknown PKIFailureInfo bit " + guard.text.showValue(n));
    return FAIL_INFO_INDEX[n];
  }, code, "statusInfo.failInfo"));
}

function _encodePkiStatusInfo(si, code) {
  code = code || "cmp/bad-status-info";
  if (!si || typeof si !== "object" || Buffer.isBuffer(si)) throw _err(code, "a PKIStatusInfo must be an object { status, statusString?, failInfo? }");
  if (typeof si.status !== "number" || !Number.isInteger(si.status) || si.status < 0 || si.status > 6) throw _err(code, "statusInfo.status must be a PKIStatus 0..6 (RFC 9810 sec. 5.2.3)");
  var children = [b.integer(BigInt(si.status))];
  if (si.statusString != null) _push(children,_encodePkiFreeText(si.statusString, code, "statusInfo.statusString"));
  if (si.failInfo != null) _push(children,_encodeFailInfo(si.failInfo, code));
  return b.sequence(children);
}

function _encodeCertStatus(cs, state) {
  if (!cs || typeof cs !== "object" || Buffer.isBuffer(cs)) throw _err("cmp/bad-cert-status", "each CertStatus must be an object");
  var children = [
    _reqOctets(cs.certHash, "certConf certHash"),
    b.integer(_reqIdInt(cs.certReqId, "cmp/bad-cert-status", "CertStatus certReqId")),
  ];
  if (cs.statusInfo != null) _push(children,_encodePkiStatusInfo(cs.statusInfo, "cmp/bad-cert-status"));
  if (cs.hashAlg != null) {
    if (typeof cs.hashAlg !== "string" || !CERT_CONF_HASH_ALGS[cs.hashAlg]) throw _err("cmp/bad-name", "certConf hashAlg must be a hash algorithm (sha256 / sha384 / sha512 / sha3-256 / sha3-512 / sha1); got " + guard.text.showValue(cs.hashAlg));
    _push(children,b.explicit(0, _algIdNoParams(cs.hashAlg)));
    state.usesCmp2021 = true;
  }
  return b.sequence(children);
}

function _encodeCertConfirmContent(list, state) {
  if (!Array.isArray(list)) throw _err("cmp/bad-cert-status", "certConf must be an array of CertStatus");
  return b.sequence(_mapCapped(list, function (cs) { return _encodeCertStatus(cs, state); }, "cmp/bad-cert-status", "certConf"));
}

function _encodePollReqContent(list) {
  if (!Array.isArray(list)) throw _err("cmp/bad-poll-req", "pollReq must be an array of { certReqId }");
  return b.sequence(_mapCapped(list, function (pr) {
    if (!pr || typeof pr !== "object" || Buffer.isBuffer(pr)) throw _err("cmp/bad-poll-req", "each pollReq entry must be { certReqId: <integer> }");
    return b.sequence([b.integer(_reqIdInt(pr.certReqId, "cmp/bad-poll-req", "pollReq certReqId"))]);
  }, "cmp/bad-poll-req", "pollReq"));
}

function _encodeGenMsgContent(list) {
  if (!Array.isArray(list)) throw _err("cmp/bad-info-type-and-value", "genm must be an array of InfoTypeAndValue");
  return b.sequence(_mapCapped(list, _encodeInfoTypeAndValue, "cmp/bad-info-type-and-value", "genm"));
}

function _encodeRevDetails(rd) {
  if (!rd || typeof rd !== "object" || Buffer.isBuffer(rd)) throw _err("cmp/bad-rev-req", "each RevDetails must be an object { certDetails, crlEntryDetails? }");
  guard.identifier.assertKnownKeys(rd, KNOWN_REV_DETAILS_KEYS, _err, "cmp/bad-rev-req", "unknown RevDetails field ");
  if (rd.certDetails == null) throw _err("cmp/bad-rev-req", "RevDetails.certDetails (a CertTemplate) is required");
  var certDetails;
  if (guard.bytes.isByteSource(rd.certDetails)) {
    var certDetailsDer = guard.der.tlvToWrite(guard.bytes.snapshotSource(rd.certDetails, CmpError, "cmp/bad-rev-req",
      "RevDetails.certDetails (a pre-encoded CertTemplate DER)"), _err, "cmp/bad-rev-req", "RevDetails.certDetails");
    _assertRevDetailsText(certDetailsDer, true, "pre-encoded RevDetails.certDetails");
    certDetails = b.raw(certDetailsDer);
  } else {
    if (rd.certDetails.issuer == null || rd.certDetails.serialNumber == null) throw _err("cmp/bad-rev-req", "a revocation certDetails must identify the certificate by issuer and serialNumber");
    certDetails = b.raw(crmf.buildCertTemplate(rd.certDetails));
  }
  var children = [certDetails];
  if (rd.crlEntryDetails != null) _push(children,b.raw(_encodeCrlEntryDetails(rd.crlEntryDetails)));
  return b.sequence(children);
}

var KNOWN_REV_DETAILS_KEYS = intrinsic.assign(intrinsic.create(null), { certDetails: 1, crlEntryDetails: 1 });
var KNOWN_CRL_ENTRY_DETAIL_KEYS = intrinsic.assign(intrinsic.create(null), { reason: 1 });
var CRL_REASON_BY_NAME = intrinsic.create(null);
_forEach(_keys(constants.NAMES.CRL_REASON), function (v) { CRL_REASON_BY_NAME[constants.NAMES.CRL_REASON[v]] = intrinsic.Number(v); });
/** @internal The names and extension text inside a pre-encoded CertTemplate or Extensions a revocation
 *  request carries, held to the rule the object form applies: an issuer or subject Name through
 *  `guard.name.assertIssuableName`, and each extension through `assertExtensionTextIssuable`. A
 *  CertTemplate is first read the way the CMP parser reads certDetails. */
function _assertRevDetailsText(der, isTemplate, what) {
  var node;
  // allow:bare-decode bytes a caller hands this builder, already held to tlvToWrite's DER check.
  try { node = asn1.decode(der); }
  catch (e) { throw _err("cmp/bad-rev-req", what + " is not one DER value", e); }
  if (isTemplate) {
    try { schemaCrmf.walkCertTemplate(node); }
    catch (e) { throw _err("cmp/bad-rev-req", what + " is not a CertTemplate (RFC 4211 sec. 5)", e); }
  }
  if (node.tagClass !== "universal" || node.tagNumber !== asn1.TAGS.SEQUENCE || !node.children) {
    throw _err("cmp/bad-rev-req", what + " must be a SEQUENCE");
  }
  for (var i = 0; i < node.children.length; i++) {
    var f = node.children[i];
    if (isTemplate && f.tagClass === "context" && (f.tagNumber === 3 || f.tagNumber === 5)) {
      var nameDer = (f.children.length === 1 && f.children[0].tagNumber === asn1.TAGS.SEQUENCE)
        ? f.children[0].bytes : b.sequence(intrinsic.map(f.children, function (c) { return b.raw(c.bytes); }));
      guard.name.assertIssuableName(nameDer, _err, "cmp/bad-rev-req", what + (f.tagNumber === 3 ? " issuer" : " subject"));
    } else if (!isTemplate || (f.tagClass === "context" && f.tagNumber === 9)) {
      var exts = isTemplate ? f.children : [f];
      for (var j = 0; j < exts.length; j++) _assertRevExtensionText(exts[j], what + " extension [" + (isTemplate ? j : i) + "]");
    }
  }
}
function _assertRevExtensionText(ext, label) {
  var kids = ext.children;
  if (ext.tagClass !== "universal" || ext.tagNumber !== asn1.TAGS.SEQUENCE || !kids || kids.length < 2 || kids.length > 3) {
    throw _err("cmp/bad-rev-req", label + " must be an Extension SEQUENCE { extnID, critical?, extnValue }");
  }
  var extnId, value;
  try { extnId = asn1.read.oid(kids[0]); value = asn1.read.octetString(kids[kids.length - 1]); }
  catch (e) { throw _err("cmp/bad-rev-req", label + " must be an Extension SEQUENCE { extnID, critical?, extnValue }", e); }
  pkiBuild.assertExtensionTextIssuable(extnId, value, _err, "cmp/bad-rev-req", label);
}
function _encodeCrlEntryDetails(spec) {
  if (guard.bytes.isByteSource(spec)) {
    var der = guard.bytes.snapshotSource(spec, CmpError, "cmp/bad-rev-req", "RevDetails.crlEntryDetails (a pre-encoded Extensions DER)");
    _assertRevDetailsText(der, false, "pre-encoded RevDetails.crlEntryDetails");
    return der;
  }
  guard.identifier.assertPlainRecord(spec, _err, "cmp/bad-rev-req", "RevDetails.crlEntryDetails ({ reason } or a pre-encoded Extensions DER)");
  guard.identifier.assertKnownKeys(spec, KNOWN_CRL_ENTRY_DETAIL_KEYS, _err, "cmp/bad-rev-req", "unknown crlEntryDetails field ");
  var reason = spec.reason;
  if (reason != null && (typeof reason !== "string" || !_hasOwn(CRL_REASON_BY_NAME, reason))) {
    throw _err("cmp/bad-rev-req", "unknown CRLReason " + guard.text.showValue(reason) + " (RFC 5280 sec. 5.3.1)");
  }
  var code = reason == null ? 0 : CRL_REASON_BY_NAME[reason];
  return b.sequence([_b.ext(O("reasonCode"), false, b.enumerated(_bigInt(code)))]);
}

var KNOWN_CRL_STATUS_KEYS = intrinsic.assign(intrinsic.create(null), { dpn: 1, issuer: 1, thisUpdate: 1 });
var KNOWN_DPN_KEYS = intrinsic.assign(intrinsic.create(null), { fullName: 1 });
function buildCrlStatusList(spec) {
  if (!spec || typeof spec !== "object" || _isBuffer(spec)) throw _err("cmp/bad-input", "a crlUpdate request must be an object { dpn | issuer, thisUpdate? }");
  guard.identifier.assertKnownKeys(spec, KNOWN_CRL_STATUS_KEYS, _err, "cmp/bad-input", "unknown crlUpdate field ");
  var dpnSpec = spec.dpn, issuerSpec = spec.issuer;
  if (dpnSpec == null && issuerSpec == null) {
    throw _err("cmp/bad-input", "a crlUpdate identifies the requested CRL by a dpn (a distribution point name), an issuer (the CA that issues it), or both (RFC 9483 sec. 4.3.4)");
  }
  if (dpnSpec != null && issuerSpec == null) {
    throw _err("cmp/bad-input", "a crlUpdate naming a dpn must also name the issuer whose CRL is acceptable: a distribution point name alone leaves the response unbound, since a complete CRL states no scope to compare it against (RFC 9483 sec. 4.3.4, RFC 5280 sec. 5.2.5). Drive an unbound request with pki.cmp.build + pki.cmp.transfer.");
  }
  var source, issuerNameDer = null, dpnNames = null;
  if (issuerSpec != null) issuerNameDer = _b.encodeName(issuerSpec);
  if (dpnSpec != null) {
    if (typeof dpnSpec !== "object" || _isBuffer(dpnSpec)) throw _err("cmp/bad-input", "crlUpdate.dpn must be { fullName: [<GeneralName>...] }");
    guard.identifier.assertKnownKeys(dpnSpec, KNOWN_DPN_KEYS, _err, "cmp/bad-input", "unknown crlUpdate.dpn field ");
    var fullName = dpnSpec.fullName;
    if (fullName == null) throw _err("cmp/bad-input", "crlUpdate.dpn requires fullName (the nameRelativeToCRLIssuer arm is not built; pki.crl.sign draws the same line for issuingDistributionPoint)");
    dpnNames = _mapNonEmpty(_isArray(fullName) ? fullName : [fullName], function (e) { return _b.encodeGeneralName(e); },
      "cmp/bad-input", "crlUpdate.dpn.fullName", "crlUpdate.dpn.fullName must carry at least one GeneralName");
    source = b.explicit(0, b.contextConstructed(0, _bufferConcat(dpnNames)));
  } else {
    source = b.explicit(1, b.sequence([b.explicit(4, b.raw(issuerNameDer))]));
  }
  var status = [source], askedInstant = null, asked = spec.thisUpdate;
  if (asked != null) {
    guard.time.assertEncodable(asked, _err, "cmp/bad-input", "crlUpdate.thisUpdate");
    askedInstant = guard.time.instantOf(asked);
    _push(status, b.raw(_b.timeDer(new _Date(askedInstant), "crlUpdate.thisUpdate")));
  }
  return {
    der: b.sequence([b.sequence(status)]),
    issuerName: issuerNameDer,
    thisUpdate: askedInstant,
    dpn: dpnNames === null ? null : { kind: "fullName", names: dpnNames },
  };
}

var IDP_SCHEMA = pkix.issuingDistributionPoint("cmp/bad-info-value");
function decodeIdpDistributionPoint(valueBytes) {
  var m;
  try { m = schema.walk(IDP_SCHEMA, asn1.decode(valueBytes), NS); }
  catch (e) { throw _err("cmp/bad-info-value", "the returned CRL carries a malformed issuingDistributionPoint extension (RFC 5280 sec. 5.2.5)", e); }
  if (!m.fields.distributionPoint.present) return null;
  var wrap = m.fields.distributionPoint.node;
  if (!wrap.children || wrap.children.length !== 1) {
    throw _err("cmp/bad-info-value", "an issuingDistributionPoint distributionPoint [0] must wrap exactly one DistributionPointName (RFC 5280 sec. 5.2.5)");
  }
  return pkix.distributionPointName(NS, wrap.children[0], "cmp/bad-info-value");
}

function _encodeRevReqContent(list) {
  return b.sequence(_mapNonEmpty(list, _encodeRevDetails, "cmp/bad-rev-req", "rr", "rr must be a non-empty array of RevDetails"));
}


function _encodeCertOrEncCert(coec, state) {
  if (!coec || typeof coec !== "object" || Buffer.isBuffer(coec)) throw _err("cmp/bad-cert-response", "certifiedKeyPair must carry certificate or encryptedCert");
  if (coec.certificate != null && coec.encryptedCert != null) throw _err("cmp/bad-cert-response", "certOrEncCert is a CHOICE: supply exactly one of certificate or encryptedCert, not both");
  if (coec.certificate != null) {
    var certDer = _b.reqDerSequence(coec.certificate, "certifiedKeyPair.certificate (a Certificate DER)");
    try { x509.parse(certDer); } catch (e) { if (e instanceof CmpError) throw e; throw _err("cmp/bad-cert-response", "certifiedKeyPair.certificate is not a valid X.509 certificate", e); }
    return b.explicit(0, b.raw(certDer));
  }
  if (coec.encryptedCert != null) {
    var ec = guard.der.tlvToWrite(_b.reqDer(coec.encryptedCert, "certifiedKeyPair.encryptedCert (a pre-encoded EncryptedKey DER)"),
      _err, "cmp/bad-cert-response", "certifiedKeyPair.encryptedCert");
    var ecNode;
    try { ecNode = asn1.decode(ec); } catch (e) { throw _err("cmp/bad-cert-response", "certifiedKeyPair.encryptedCert is not valid DER", e); }
    if (ecNode.tagClass === "context" && ecNode.tagNumber === 0) state.usesCmp2021 = true;
    return b.explicit(1, b.raw(ec));
  }
  throw _err("cmp/bad-cert-response", "certifiedKeyPair must carry certificate or encryptedCert");
}

function _encodeCertifiedKeyPair(ckp, state) {
  if (!ckp || typeof ckp !== "object" || Buffer.isBuffer(ckp)) throw _err("cmp/bad-cert-response", "certifiedKeyPair must be an object");
  var children = [_encodeCertOrEncCert(ckp, state)];
  if (ckp.privateKey != null) {
    var pk = guard.der.tlvToWrite(_b.reqDer(ckp.privateKey, "certifiedKeyPair.privateKey (a pre-encoded EncryptedKey DER)"),
      _err, "cmp/bad-cert-response", "certifiedKeyPair.privateKey");
    _push(children,b.explicit(0, b.raw(pk)));
    var pkNode;
    try { pkNode = asn1.decode(pk); } catch (e) { throw _err("cmp/bad-cert-response", "certifiedKeyPair.privateKey is not valid DER", e); }
    if (pkNode.tagClass === "context" && pkNode.tagNumber === 0) state.usesCmp2021 = true;
  }
  if (ckp.publicationInfo != null) {
    var pubInfo = guard.der.tlvToWrite(_b.reqDer(ckp.publicationInfo,
      "certifiedKeyPair.publicationInfo (a pre-encoded DER)"), _err, "cmp/bad-cert-response", "certifiedKeyPair.publicationInfo");
    /** @internal Read as the PKIPublicationInfo it is, so a pubLocation GeneralName is held to the rule
     *  the object form applies to a GeneralName (CVE-2009-2408). */
    _push(children, b.explicit(1, b.raw(pkiBuild.assertAttributeTextIssuable(O("pkiPublicationInfo"), pubInfo,
      _err, "cmp/bad-cert-response", "certifiedKeyPair.publicationInfo"))));
  }
  return b.sequence(children);
}

function _encodeCertResponse(cr, state) {
  if (!cr || typeof cr !== "object" || Buffer.isBuffer(cr)) throw _err("cmp/bad-cert-response", "each CertResponse must be an object");
  if (cr.status == null) throw _err("cmp/bad-cert-response", "CertResponse.status (a PKIStatusInfo) is required");
  var hasCkp = cr.certifiedKeyPair != null;
  if (hasCkp && cr.status.failInfo != null) throw _err("cmp/bad-cert-response", "a CertResponse must not carry both failInfo and certifiedKeyPair");
  if (hasCkp && cr.status.status !== 0 && cr.status.status !== 1) throw _err("cmp/bad-cert-response", "a CertResponse certifiedKeyPair is allowed only under a granting status (accepted / grantedWithMods)");
  var children = [b.integer(_reqIdInt(cr.certReqId, "cmp/bad-cert-response", "CertResponse certReqId")), _encodePkiStatusInfo(cr.status, "cmp/bad-cert-response")];
  if (hasCkp) _push(children,_encodeCertifiedKeyPair(cr.certifiedKeyPair, state));
  if (cr.rspInfo != null) _push(children,_reqOctets(cr.rspInfo, "CertResponse.rspInfo"));
  return b.sequence(children);
}

function _encodeCertRepMessage(spec, state, arm) {
  if (!spec || typeof spec !== "object" || Buffer.isBuffer(spec)) throw _err("cmp/bad-cert-rep", arm + " must be an object { caPubs?, response }");
  if (!Array.isArray(spec.response)) throw _err("cmp/bad-cert-rep", arm + ".response must be an array of CertResponse");
  var children = [];
  if (spec.caPubs != null) {
    _push(children,b.explicit(1, b.sequence(_mapNonEmpty(spec.caPubs, function (c) { return _certRaw(c, "cmp/bad-cert-rep", "a caPubs entry"); },
      "cmp/bad-cert-rep", arm + ".caPubs", arm + ".caPubs must be a non-empty array of certificate DERs"))));
  }
  _push(children,b.sequence(_mapCapped(spec.response, function (cr) { return _encodeCertResponse(cr, state); }, "cmp/bad-cert-rep", arm + ".response")));
  return b.sequence(children);
}

function _certRaw(c, code, what) {
  var der = _b.reqDerSequence(c, what + " (a Certificate DER)");
  try { x509.parse(der); } catch (e) { if (e instanceof CmpError) throw e; throw _err(code, what + " is not a valid X.509 certificate", e); }
  return b.raw(der);
}

function _encodeCertIdRr(cid) {
  if (!cid || typeof cid !== "object" || Buffer.isBuffer(cid) || cid.issuer == null || cid.serialNumber == null) throw _err("cmp/bad-rev-rep", "each revCerts CertId must be { issuer, serialNumber }");
  return b.sequence([_b.encodeGeneralName(cid.issuer), b.integer(_reqIdInt(cid.serialNumber, "cmp/bad-rev-rep", "CertId serialNumber"))]);
}
function _encodeRevRepContent(spec) {
  if (!spec || typeof spec !== "object" || Buffer.isBuffer(spec)) throw _err("cmp/bad-rev-rep", "rp must be an object { status, revCerts?, crls? }");
  var children = [b.sequence(_mapNonEmpty(spec.status, function (si) { return _encodePkiStatusInfo(si, "cmp/bad-rev-rep"); },
    "cmp/bad-rev-rep", "rp.status", "rp.status must be a non-empty array of PKIStatusInfo"))];
  if (spec.revCerts != null) {
    _push(children,b.explicit(0, b.sequence(_mapNonEmpty(spec.revCerts, _encodeCertIdRr,
      "cmp/bad-rev-rep", "rp.revCerts", "rp.revCerts must be a non-empty array of CertId"))));
  }
  if (spec.crls != null) {
    _push(children,b.explicit(1, b.sequence(_mapNonEmpty(spec.crls, function (c) {
      var der = _b.reqDerSequence(c, "crls entry (a CertificateList DER)");
      try { crl.parse(der); }
      catch (e) { if (e instanceof CmpError) throw e; throw _err("cmp/bad-rev-rep", "a crls entry is not a valid CRL (CertificateList)", e); }
      return b.raw(der);
    }, "cmp/bad-rev-rep", "rp.crls", "rp.crls must be a non-empty array of CertificateList DERs"))));
  }
  return b.sequence(children);
}

function _encodeErrorMsgContent(spec) {
  if (!spec || typeof spec !== "object" || Buffer.isBuffer(spec)) throw _err("cmp/bad-error", "error must be an object { pKIStatusInfo, errorCode?, errorDetails? }");
  if (spec.pKIStatusInfo == null) throw _err("cmp/bad-error", "error.pKIStatusInfo is required");
  var children = [_encodePkiStatusInfo(spec.pKIStatusInfo, "cmp/bad-error")];
  if (spec.errorCode != null) _push(children,b.integer(_reqIdInt(spec.errorCode, "cmp/bad-error", "error.errorCode")));
  if (spec.errorDetails != null) _push(children,_encodePkiFreeText(spec.errorDetails, "cmp/bad-error", "error.errorDetails"));
  return b.sequence(children);
}

function _encodePollRepContent(list) {
  return b.sequence(_mapNonEmpty(list, function (pr) {
    if (!pr || typeof pr !== "object" || Buffer.isBuffer(pr)) throw _err("cmp/bad-poll-rep", "each pollRep entry must be an object");
    if (typeof pr.checkAfter !== "number" || !Number.isInteger(pr.checkAfter) || pr.checkAfter < 0 || pr.checkAfter > 0x7fffffff) throw _err("cmp/bad-poll-rep", "pollRep checkAfter must be a non-negative uint31 delay in seconds (RFC 9810 sec. 5.3.22)");
    var kids = [b.integer(_reqIdInt(pr.certReqId, "cmp/bad-poll-rep", "pollRep certReqId")), b.integer(BigInt(pr.checkAfter))];
    if (pr.reason != null) _push(kids,_encodePkiFreeText(pr.reason, "cmp/bad-poll-rep", "pollRep reason"));
    return b.sequence(kids);
  }, "cmp/bad-poll-rep", "pollRep", "pollRep must be a non-empty array of { certReqId, checkAfter, reason? }"));
}

function _encodeKeyRecRepContent(spec, state) {
  if (!spec || typeof spec !== "object" || Buffer.isBuffer(spec)) throw _err("cmp/bad-key-rec-rep", "krp must be an object { status, newSigCert?, caCerts?, keyPairHist? }");
  if (spec.status == null) throw _err("cmp/bad-key-rec-rep", "krp.status is required");
  var children = [_encodePkiStatusInfo(spec.status, "cmp/bad-key-rec-rep")];
  if (spec.newSigCert != null) _push(children,b.explicit(0, _certRaw(spec.newSigCert, "cmp/bad-key-rec-rep", "krp.newSigCert")));
  if (spec.caCerts != null) {
    _push(children,b.explicit(1, b.sequence(_mapNonEmpty(spec.caCerts, function (c) { return _certRaw(c, "cmp/bad-key-rec-rep", "a krp.caCerts entry"); },
      "cmp/bad-key-rec-rep", "krp.caCerts", "krp.caCerts must be a non-empty array of certificate DERs"))));
  }
  if (spec.keyPairHist != null) {
    _push(children,b.explicit(2, b.sequence(_mapNonEmpty(spec.keyPairHist, function (ckp) { return _encodeCertifiedKeyPair(ckp, state); },
      "cmp/bad-key-rec-rep", "krp.keyPairHist", "krp.keyPairHist must be a non-empty array of CertifiedKeyPair"))));
  }
  return b.sequence(children);
}

var CMP2021_POP_METHODS = intrinsic.assign(intrinsic.create(null), { agreeMAC: 1, encryptedKey: 1 });

/** @internal RFC 9480 sec. 2.20: cmp2021 is needed when a message exchange uses EnvelopedData,
 * "for the request being sent or for the expected response". A request that omits the certTemplate
 * publicKey, or fills its subjectPublicKey with a zero-length BIT STRING, asks the authority to
 * generate the key pair, and the response then carries it in an EnvelopedData, so RFC 9483 sec. 4.1.6
 * requires the version in the header "already for the initial request message". */
function _templateRequestsCentralKeyGeneration(certTemplate) {
  if (!certTemplate) return true;
  var spki = certTemplate.publicKey;
  if (spki == null) return true;
  return !!spki.publicKey && spki.publicKey.bytes.length === 0;
}

/** @internal The enrollment arms, and the only ones a keyless certTemplate speaks for. RFC 9483
 * sec. 4.1.6 asks the authority to generate the key pair by omitting the public key from an
 * enrollment request; a krr names a key to recover and a ccr names one to cross-certify, so the same
 * omission there says nothing about who generates a key and does not decide the version. */
var CENTRAL_KEYGEN_ARMS = intrinsic.assign(intrinsic.create(null), { ir: 1, cr: 1, kur: 1 });

function _certReqNeedsCmp2021(crmfDer, arm) {
  var messages;
  try { messages = schemaCrmf.parse(crmfDer).messages; }
  catch (e) {
    throw _err("cmp/bad-body", "the certificate request body this message just built did not parse back: " +
      ((e && e.message) || e), e);
  }
  for (var i = 0; i < messages.length; i++) {
    var popo = messages[i].popo;
    if (popo && popo.method && _hasOwn(CMP2021_POP_METHODS, popo.method)) return true;
    if (!popo && _hasOwn(CENTRAL_KEYGEN_ARMS, arm)
      && _templateRequestsCentralKeyGeneration(messages[i].certReq.certTemplate)) return true;
  }
  return false;
}

function _encodeNestedContent(list) {
  if (!intrinsic.isArray(list) || list.length === 0) {
    throw _err("cmp/bad-input", "nested must be a non-empty array of PKIMessage DER (RFC 9810 sec. 5.1.3.5 PKIMessages is SIZE (1..MAX))");
  }
  return b.sequence(intrinsic.map(_b.reqDenseArray(list, "nested"), function (m, i) {
    var der = _b.reqDerSequence(m, "nested[" + i + "] (a PKIMessage DER)");
    try { cmp.parse(der); }
    catch (e) { throw _err("cmp/bad-input", "nested[" + i + "] does not parse as a PKIMessage", e); }
    return b.raw(der);
  }));
}

function _encodeBody(bodySpec, key, opts) {
  if (!bodySpec || typeof bodySpec !== "object" || Buffer.isBuffer(bodySpec)) throw _err("cmp/bad-input", "message.body must be a single-key object");
  var keys = guard.identifier.optionNames(bodySpec);
  if (keys.length !== 1) throw _err("cmp/bad-input", "message.body must have exactly one arm, got " + keys.length);
  var arm = keys[0];
  if (!KNOWN_BODY_KEYS[guard.text.keyOf(arm)]) throw _err("cmp/bad-input", "unknown body arm " + guard.text.showValue(arm));
  var tag = BODY_TAG[arm], state = { usesCmp2021: false };

  if (CRMF_BODY[arm]) {
    var reqSpec = bodySpec[arm], popKey = key;
    if (reqSpec && typeof reqSpec === "object" && !Buffer.isBuffer(reqSpec) && "key" in reqSpec) {
      popKey = reqSpec.key;
      reqSpec = Object.assign({}, reqSpec);
      delete reqSpec.key;
    }
    return crmf.build(reqSpec, popKey, {}).then(function (crmfDer) {
      return { bodyTLV: b.explicit(tag, b.raw(crmfDer)), usesCmp2021: _certReqNeedsCmp2021(crmfDer, arm) };
    });
  }
  var inner;
  if (arm === "p10cr") {
    var csrDer = _b.reqDerSequence(bodySpec.p10cr, "p10cr (a CertificationRequest DER)");
    var parsedCsr;
    try { parsedCsr = csr.parse(csrDer); }
    catch (e) { if (e instanceof CmpError) throw e; throw _err("cmp/bad-input", "p10cr is not a valid PKCS#10 CertificationRequest", e); }
    /** @internal The request's names are held to the rule the CSR writer applies (CVE-2009-2408), since
     *  this message is protected and a relying party that reads it reads them again. */
    pkiBuild.assertCsrTextIssuable(csrDer, _err, "cmp/bad-input", "p10cr");
    return _p10crBody(csrDer, parsedCsr, tag, state);
  }
  if (arm === "certConf") {
    inner = _encodeCertConfirmContent(bodySpec.certConf, state);
  } else if (arm === "pollReq") {
    inner = _encodePollReqContent(bodySpec.pollReq);
  } else if (arm === "genm") {
    inner = _encodeGenMsgContent(bodySpec.genm);
  } else if (arm === "rr") {
    inner = _encodeRevReqContent(bodySpec.rr);
  } else if (CERT_REP_ARM[arm]) {
    inner = _encodeCertRepMessage(bodySpec[arm], state, arm);
  } else if (arm === "rp") {
    inner = _encodeRevRepContent(bodySpec.rp);
  } else if (arm === "genp") {
    inner = _encodeGenMsgContent(bodySpec.genp);
  } else if (arm === "error") {
    inner = _encodeErrorMsgContent(bodySpec.error);
  } else if (arm === "pollRep") {
    inner = _encodePollRepContent(bodySpec.pollRep);
  } else if (arm === "krp") {
    inner = _encodeKeyRecRepContent(bodySpec.krp, state);
  } else if (arm === "nested") {
    inner = _encodeNestedContent(bodySpec.nested);
  } else {
    if (bodySpec.pkiconf !== null && bodySpec.pkiconf !== true) throw _err("cmp/bad-input", "pkiconf takes null or true (PKIConfirmContent is NULL)");
    inner = b.nullValue();
  }
  return _promiseResolve(_Promise, { bodyTLV: b.explicit(tag, inner), usesCmp2021: state.usesCmp2021 });
}

async function _p10crBody(csrDer, parsedCsr, tag, state) {
  if (!(await csrVerify.verifyCsrSignature(parsedCsr))) {
    throw _err("cmp/bad-popo", "the p10cr CertificationRequest failed its proof-of-possession: its PKCS#10 signature does not verify under its own subject public key, so a CA would reject it");
  }
  return { bodyTLV: b.explicit(tag, b.raw(csrDer)), usesCmp2021: state.usesCmp2021 };
}



/** @internal A byte field of the KEM protection spec, taken through the toolkit's byte door so a
 * caller object cannot answer differently on a second read. */
function _kemBytes(v, what) {
  if (v == null) throw _err("cmp/bad-input", what + " is required for KEM-based protection");
  if (!guard.bytes.isByteSource(v)) throw _err("cmp/bad-input", what + " must be DER bytes");
  return guard.bytes.snapshotSource(v, CmpError, "cmp/bad-input", what);
}

var KEM_STATIC_STRING = "CMP-KEM";
var KNOWN_KEM_KEYS = intrinsic.assign(intrinsic.create(null),
  { key: 1, ciphertext: 1, kemAlgorithm: 1, kemContext: 1, transactionID: 1, len: 1 });
/** @internal The KEM algorithms a ciphertext can be decapsulated under, and the MAC the derived key
 * drives. RFC 9810 sec. 5.1.3.4 leaves both to the profile and points at RFC 9481; the shipped set is
 * the ML-KEM parameter sets this toolkit already establishes secrets with, under HMAC-SHA256. */
/** @internal Keyed by the DOTTED OID, not by a display name: `pki.oid.register` can re-point a name,
 * and an algorithm this client supports must not become unsupported because a caller renamed it. */
var KEM_DECAPSULATE = intrinsic.create(null);
KEM_DECAPSULATE[O("id-ml-kem-512")] = "ML-KEM-512";
KEM_DECAPSULATE[O("id-ml-kem-768")] = "ML-KEM-768";
KEM_DECAPSULATE[O("id-ml-kem-1024")] = "ML-KEM-1024";
var KEM_MAC_KEY_BYTES = 32;

/** @internal The context a KEM-derived protection key is bound to (RFC 9810 sec. 5.1.3.4). Written
 * ONCE and read by both the protecting and the verifying half, because two copies of one derivation
 * drift: the static string, the transaction identifier and any kemContext all feed the KDF, so a
 * single byte of disagreement yields a key the peer cannot reproduce. The CMP module is EXPLICIT TAGS,
 * so `[0]` wraps the OCTET STRING. */
function kemOtherInfo(transactionID, kemContext) {
  var kids = [b.sequence([b.utf8(KEM_STATIC_STRING)]), b.octetString(transactionID)];
  if (kemContext != null) guard.list.append(kids, b.explicit(0, b.octetString(kemContext)));
  return b.sequence(kids);
}

/** @internal The shared secret key: HKDF over the KEM shared secret, with the DER KemOtherInfo as
 * info and `len` as the output size the MAC algorithm needs. */
async function kemSharedKey(sharedSecret, len, transactionID, kemContext) {
  var info = kemOtherInfo(transactionID, kemContext);
  var ikm = await subtle.importKey("raw", sharedSecret, { name: "HKDF" }, false, ["deriveBits"]);
  var bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: intrinsic.bufferAlloc(0), info: info }, ikm, len * 8);
  return intrinsic.bufferFrom(bits);
}

/** @internal The protecting half of RFC 9810 sec. 5.1.3.4: the holder of the KEM private key
 * decapsulates the ciphertext the peer sent, derives the shared secret key, and MACs the message with
 * it. Decapsulation failure terminates the operation with the failInfo the section names, rather than
 * falling through to another flavor. */
/** @internal The decapsulation key, from the shapes every other key option in this module accepts: a
 * WebCrypto CryptoKey is adopted as it is, which is what `pki.key.generate` hands back, and an encoded
 * key is decoded and imported. Any copy the decode makes is collected for the caller to wipe. */
async function _kemPrivateKey(rawKey, wcName, ownedKeyCopies) {
  /** @internal The kind is read from the key material; the `type` property decides only that the value
   *  is shaped as a CryptoKey. A key whose material cannot be read has no kind here, and the adoption
   *  below refuses it naming why. */
  var kind = webcrypto.keyKindOf(rawKey);
  if (kind !== undefined || (rawKey && typeof rawKey === "object" && !guard.bytes.isByteSource(rawKey) &&
      typeof rawKey.type === "string" && rawKey.algorithm != null)) {
    if (kind !== undefined && kind !== "private") {
      throw _err("cmp/bad-input", "opts.kem.key is a CryptoKey of type " + guard.text.showValue(kind) +
        "; decapsulation needs the private key (type \"private\")");
    }
    return webcrypto.adoptKey(rawKey, { name: wcName }, ["decapsulateBits"], _signE, "bad-input");
  }
  var keyDer = signScheme.normalizePkcs8(rawKey, "opts.kem.key", _signE, ownedKeyCopies);
  return subtle.importKey("pkcs8", keyDer, { name: wcName }, false, ["decapsulateBits"]);
}

/** @internal The KemBMParameter fields in the order sec. 5.1.3.4 gives them, with the optional
 * kemContext between the KDF and the length. */
function _kemBmParameterKids(len, kemContext) {
  var kids = [b.sequence([b.oid(oid.byName("hkdfWithSha256"))])];
  if (kemContext != null) guard.list.append(kids, b.explicit(0, b.octetString(kemContext)));
  guard.list.append(kids, b.integer(_bigInt(len)));
  guard.list.append(kids, b.sequence([b.oid(oid.byName("hmacWithSHA256"))]));
  return kids;
}

/** @internal The MAC the derived key drives, computed the same way on both halves. */
async function kemMac(sharedKey, protectedPartDer) {
  var k = await subtle.importKey("raw", sharedKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return intrinsic.bufferFrom(await subtle.sign({ name: "HMAC" }, k, protectedPartDer));
}

function _resolveKemProtection(kemSpec, message) {
  if (!kemSpec || typeof kemSpec !== "object" || _isBuffer(kemSpec)) {
    throw _err("cmp/bad-input", "opts.kem must be an object { key, ciphertext, kemAlgorithm, kemContext?, transactionID?, len? }");
  }
  guard.identifier.assertKnownKeys(kemSpec, KNOWN_KEM_KEYS, _err, "cmp/bad-input", "unknown opts.kem field ");
  if (kemSpec.key == null) throw _err("cmp/bad-input", "opts.kem.key is the KEM private key the ciphertext was encapsulated to");
  /** @internal Taken once, and decoded LATER: normalizing a PEM or a Uint8Array allocates a buffer
   * holding the private key, and anything that throws between here and the MAC would leave it behind.
   * The copy is therefore made inside the protected region below, where its cleanup runs on every
   * exit; a caller-owned Buffer is only viewed and is never wiped. */
  var rawKey = kemSpec.key;
  var ct = _kemBytes(kemSpec.ciphertext, "opts.kem.ciphertext (the KEM ciphertext the peer sent)");
  var algName = kemSpec.kemAlgorithm;
  if (typeof algName !== "string") throw _err("cmp/bad-input", "opts.kem.kemAlgorithm names the KEM the ciphertext was produced under");
  var algOid = oid.isDottedDecimal(algName) ? algName : oid.byName(algName);
  var wcName = KEM_DECAPSULATE[guard.text.keyOf(algOid)];
  if (!wcName) {
    throw _err("cmp/unsupported-algorithm",
      "unsupported KEM " + algName + " for KEM-based message protection (ML-KEM-512/768/1024)");
  }
  /** @internal The ASN.1 admits len 1, and a one-byte key is one an observer of a single message can
   * search exhaustively, so the floor is the one this module already applies to a MAC key rather than
   * the syntax's. */
  var len = kemSpec.len == null ? KEM_MAC_KEY_BYTES : kemSpec.len;
  if (typeof len !== "number" || !Number.isInteger(len) ||
      len < constants.LIMITS.CMP_KEM_MIN_KEY_BYTES || len > constants.LIMITS.CMP_KEM_MAX_KEY_BYTES) {
    throw _err("cmp/bad-input", "opts.kem.len is the derived key size in bytes, " +
      constants.LIMITS.CMP_KEM_MIN_KEY_BYTES + ".." + constants.LIMITS.CMP_KEM_MAX_KEY_BYTES +
      " (a shorter key would not carry the strength the MAC is meant to have)");
  }
  var kemContext = kemSpec.kemContext == null ? null
    : _kemBytes(kemSpec.kemContext, "opts.kem.kemContext");
  /** @internal "transactionID MUST be the value from the message containing the ciphertext", which is
   * this message's own id in the ordinary flow and the peer's when it sent the ciphertext first, so
   * the caller can name it. */
  var txid = kemSpec.transactionID != null
    ? _kemBytes(kemSpec.transactionID, "opts.kem.transactionID")
    /** @internal `_build` has already refused a spec with no header, so this reads the header it
     * verified rather than re-testing for one. */
    : _kemBytes(message.header.transactionID,
      "message.header.transactionID (a KEM-derived key is bound to it)");
  return {
    protectionAlgDer: b.sequence([b.oid(oid.byName("kemBasedMac")), b.sequence(_kemBmParameterKids(len, kemContext))]),
    certDer: null,
    computeBits: async function (protectedPartDer) {
      var ss = null, ssk = null, ownedKeyCopies = [];
      try {
        try {
          var priv = await _kemPrivateKey(rawKey, wcName, ownedKeyCopies);
          ss = intrinsic.bufferFrom(await subtle.decapsulateBits({ name: wcName }, priv, ct));
        } catch (e) {
          if (e instanceof CmpError) throw e;
          throw _err("cmp/bad-message-check",
            "the KEM ciphertext did not decapsulate under opts.kem.key, so no protection key can be " +
            "derived and the operation is terminated (RFC 9810 sec. 5.1.3.4 step 2)", e);
        }
        ssk = await kemSharedKey(ss, len, txid, kemContext);
        return b.bitString(await kemMac(ssk, protectedPartDer), 0);
      } finally {
        var owned = [];
        if (ss) guard.list.append(owned, ss);
        if (ssk) guard.list.append(owned, ssk);
        for (var ci = 0; ci < ownedKeyCopies.length; ci++) guard.list.append(owned, ownedKeyCopies[ci]);
        ownedKeyCopies.length = 0;
        if (owned.length) guard.secret.zeroizeAll(owned, CmpError, "cmp/bad-input", "the KEM shared secret");
      }
    },
  };
}

function _resolveProtection(opts, message) {
  var hasSig = opts.key != null || opts.cert != null;
  var hasMac = opts.mac != null;
  var hasKem = opts.kem != null;
  if ((hasSig ? 1 : 0) + (hasMac ? 1 : 0) + (hasKem ? 1 : 0) > 1) {
    throw _err("cmp/bad-input", "supply exactly one of { key, cert } (signature), { mac } (PBMAC1) or { kem } (KEM-based MAC), not more than one");
  }
  if (hasKem) return _resolveKemProtection(opts.kem, message);
  if (!hasSig && !hasMac) throw _err("cmp/bad-input", "a PKIMessage requires protection: supply { key, cert } for a signature, { mac } for PBMAC1, or { kem } for a KEM-based MAC");

  if (hasSig) {
    if (opts.key == null || opts.cert == null) throw _err("cmp/bad-input", "signature protection requires both opts.key (the private key) and opts.cert (the signer certificate)");
    var certDer = _b.reqDerSequence(opts.cert, "opts.cert (the signer certificate DER)");
    var senderSpki;
    try { senderSpki = x509.parse(certDer).subjectPublicKeyInfo.bytes; }
    catch (e) { throw _err("cmp/bad-input", "opts.cert is not a valid X.509 certificate", e); }
    _b.assertValidSpki(senderSpki, "the sender certificate SPKI");
    var scheme = signScheme.resolveSignScheme(_b.certLikeFromSpki(senderSpki), { combinedRsaSig: true, pss: opts.pss, digestAlgorithm: opts.digestAlgorithm }, true, _signE);
    return {
      protectionAlgDer: scheme.sigAlgId,
      certDer: certDer,
      computeBits: function (protectedPartDer) {
        return _promiseResolve(_Promise, signScheme.signOverTbs(scheme, opts.key, protectedPartDer, _signE)).then(function (sig) {
          return _promiseResolve(_Promise, _b.assertSignatureVerifies(protectedPartDer, sig, senderSpki, scheme)).then(function () {
            return b.bitString(sig, 0);
          });
        });
      },
    };
  }

  var m = opts.mac;
  if (!m || typeof m !== "object" || Buffer.isBuffer(m)) throw _err("cmp/bad-input", "opts.mac must be an object { secret, salt?, iterationCount?, prf?, keyLength? }");
  guard.identifier.assertKnownKeys(m, KNOWN_MAC_KEYS, _err, "cmp/bad-input", "unknown opts.mac field ");
  if (m.algorithm != null && m.algorithm !== "pbmac1") throw _err("cmp/unsupported-algorithm", "opts.mac.algorithm " + guard.text.showValue(m.algorithm) + " is not supported; MAC protection is computed under pbmac1 (RFC 9481 sec. 6.1.2), the one password-based MAC in the RFC 9481 profile");
  var secret = m.secret;
  if (typeof secret !== "string" || !secret) {
    if (!Buffer.isBuffer(secret) || !secret.length) throw _err("cmp/bad-input", "opts.mac.secret must be a non-empty string or Buffer");
  }
  var secretBuf = Buffer.isBuffer(secret) ? secret : Buffer.from(secret, "utf8");
  var prf = m.prf != null ? m.prf : "SHA-256";
  if (!PBMAC1_PRF[prf]) throw _err("cmp/bad-input", "opts.mac.prf must be SHA-256 / SHA-384 / SHA-512");
  var iterationCount = m.iterationCount != null ? m.iterationCount : PBMAC1_DEFAULT_ITER;
  if (typeof iterationCount !== "number" || !Number.isInteger(iterationCount) || iterationCount < PBMAC1_MIN_ITER) throw _err("cmp/bad-input", "opts.mac.iterationCount must be at least " + PBMAC1_MIN_ITER + " (RFC 8018 sec. 4.2)");
  if (iterationCount > constants.LIMITS.PBKDF2_MAX_ITERATIONS) throw _err("cmp/bad-input", "opts.mac.iterationCount exceeds the PBKDF2 work-factor cap " + constants.LIMITS.PBKDF2_MAX_ITERATIONS);
  var keyLength = m.keyLength != null ? m.keyLength : PBMAC1_DEFAULT_KEYLEN;
  if (typeof keyLength !== "number" || !Number.isInteger(keyLength) || keyLength < PBMAC1_MIN_KEYLEN) throw _err("cmp/bad-input", "opts.mac.keyLength must be an integer >= " + PBMAC1_MIN_KEYLEN + " bytes (RFC 9579 sec. 9)");
  if (keyLength > PBMAC1_MAX_KEYLEN) throw _err("cmp/bad-input", "opts.mac.keyLength exceeds the cap " + PBMAC1_MAX_KEYLEN + " bytes");
  var blocks = Math.ceil(keyLength / PBMAC1_PRF_HLEN[prf]);
  if (iterationCount * blocks > constants.LIMITS.PBKDF2_MAX_ITERATIONS) throw _err("cmp/bad-input", "opts.mac combined work (iterationCount " + iterationCount + " x " + blocks + " derived blocks) exceeds the PBKDF2 work-factor cap " + constants.LIMITS.PBKDF2_MAX_ITERATIONS);
  var salt = m.salt != null ? _b.reqDer(m.salt, "opts.mac.salt") : Buffer.from(webcrypto.webcrypto.getRandomValues(new Uint8Array(PBMAC1_DEFAULT_SALT_BYTES)));
  if (salt.length < PBMAC1_MIN_SALT) throw _err("cmp/bad-input", "opts.mac.salt must be at least " + PBMAC1_MIN_SALT + " octets (RFC 8018 sec. 4.1)");
  if (salt.length > constants.LIMITS.PBKDF2_MAX_SALT) throw _err("cmp/bad-input", "opts.mac.salt exceeds " + constants.LIMITS.PBKDF2_MAX_SALT + " bytes");
  var macDesc = { salt: salt, iterationCount: iterationCount, keyLength: keyLength, prfName: PBMAC1_PRF[prf], macName: PBMAC1_MAC_OID[prf] };

  return {
    protectionAlgDer: pbes2.pbmac1AlgId(macDesc),
    certDer: null,
    computeBits: function (protectedPartDer) {
      return pbes2.pbmac1(secretBuf, salt, iterationCount, keyLength, prf, prf, protectedPartDer).then(function (mac) {
        return b.bitString(mac, 0);
      });
    },
  };
}


function build(message, opts) {
  return guard.bytes.fixedCall(CmpError, "cmp/bad-input", [
    [message, "the PKIMessage spec"], [opts, "pki.cmp.build options"],
  ], _build);
}

async function _build(message, opts) {
  opts = opts || intrinsic.create(null);
  if (!message || typeof message !== "object" || Buffer.isBuffer(message)) throw _err("cmp/bad-input", "the PKIMessage spec must be an object { header, body }");
  guard.identifier.assertKnownKeys(message, KNOWN_MESSAGE_KEYS, _err, "cmp/bad-input", function (k) {
    return "unknown message field " + JSON.stringify(k) + " (a message carries only header + body)";
  });
  var sigForm = opts.key != null || opts.cert != null, macForm = opts.mac != null;
  var kemForm = opts.kem != null;
  var formCount = (sigForm ? 1 : 0) + (macForm ? 1 : 0) + (kemForm ? 1 : 0);
  guard.identifier.assertKnownKeys(opts,
    formCount !== 1 ? KNOWN_OPTS_KEYS
      : sigForm ? KNOWN_OPTS_SIG_KEYS : macForm ? KNOWN_OPTS_MAC_KEYS : KNOWN_OPTS_KEM_KEYS,
    _err, "cmp/bad-input", function (k) {
      return "unknown opts field " + JSON.stringify(k) +
        (macForm && (k === "pss" || k === "digestAlgorithm")
          ? " for MAC protection; the signature parameters are read only by the { key, cert } form"
          : "");
    });
  if (message.header == null) throw _err("cmp/bad-input", "message.header is required");
  if (message.body == null) throw _err("cmp/bad-input", "message.body is required");
  message = { header: _headerWithTransactionFields(message.header), body: message.body };

  var prot = _resolveProtection(opts, message);
  if (prot.certDer != null) _fillSenderFromSigner(message.header, prot.certDer);
  var senderKey = opts.key;

  var bodyResult = await _encodeBody(message.body, senderKey, opts);
  var bodyTLV = bodyResult.bodyTLV;
  var pvno = message.header.pvno != null ? message.header.pvno : 2;
  if (typeof pvno !== "number" || !Number.isInteger(pvno)) throw _err("cmp/bad-input", "header.pvno must be an integer");
  if (bodyResult.usesCmp2021 && pvno < 3) pvno = 3;

  var headerTLV = _encodeHeader(message.header, prot.protectionAlgDer, pvno);
  var protectedPartDer = b.sequence([headerTLV, bodyTLV]);

  var protectionBits = await prot.computeBits(protectedPartDer);
  var msgChildren = [headerTLV, bodyTLV, b.explicit(0, protectionBits)];
  var extraCertsDers = _collectExtraCerts(opts, prot.certDer);
  if (extraCertsDers.length) _push(msgChildren,b.explicit(1, b.sequence(extraCertsDers)));
  var der = b.sequence(msgChildren);

  cmp.parse(der);
  if (opts.pem != null) {
    if (opts.pem === true) return cmp.pemEncode(der, "CMP");
    if (typeof opts.pem !== "string" || !opts.pem) throw _err("cmp/bad-input", "opts.pem must be true or a non-empty PEM label string");
    return cmp.pemEncode(der, opts.pem);
  }
  return der;
}

function _collectExtraCerts(opts, protCertDer) {
  var out = [];
  if (protCertDer != null) _push(out,b.raw(protCertDer));
  if (opts.extraCerts != null) {
    if (!Array.isArray(opts.extraCerts)) throw _err("cmp/bad-extra-certs", "opts.extraCerts must be an array of certificate DERs");
    _mapCapped(opts.extraCerts, function (c) {
      var der = _b.reqDerSequence(c, "extraCerts entry (a Certificate DER)");
      try { x509.parse(der); }
      catch (e) { if (e instanceof CmpError) throw e; throw _err("cmp/bad-extra-certs", "an extraCerts entry is not a valid X.509 certificate", e); }
      _push(out,b.raw(der));
    }, "cmp/bad-extra-certs", "opts.extraCerts");
  }
  return out;
}

/**
 * @primitive  pki.cmp.build
 * @signature  pki.cmp.build(message, opts?) -> Promise<Buffer|string>
 * @since      0.3.5
 * @status     stable
 * @spec       RFC 9810, RFC 9481, RFC 9579
 * @related    pki.schema.cmp.parse
 *
 * Build an RFC 9810 CMP `PKIMessage`, the producing-side inverse of `pki.schema.cmp.parse`. `message` is
 * `{ header, body }`: `header` carries the `sender` / `recipient` GeneralNames plus optional transaction
 * metadata (`transactionID`, `senderNonce`, `messageTime`, `freeText`, `generalInfo`, ...). A `transactionID`
 * or `senderNonce` the caller omits is filled with 16 fresh random bytes, the width RFC 9810 sec. 5.1.1
 * recommends and RFC 9483 sec. 3.5 has a receiver require, so every built message is receivable; a
 * `senderNonce` given under 128 bits is refused (`cmp/bad-input`), and a `recipNonce` is never filled. `body` is a
 * single-key object naming the arm. Request-side: `{ ir }` / `{ cr }` / `{ kur }` / `{ krr }` (key recovery,
 * RFC 9810 sec. 5.3.7) / `{ ccr }` (cross-certification, RFC 9810 sec. 5.3.11: the requesting CA keeps its
 * private key, so a ccr carrying the private-key-transport encryptedKey proof-of-possession is refused; a
 * ccr is a CertReqMessages at the normative floor and the optional App. D.6 single-request cardinality is
 * not enforced); each
 * a `CertReqMessages` spec
 * delegated to `pki.crmf.build`; the proof-of-possession key is `key` on the arm spec), `{ p10cr }` (a PKCS#10
 * CertificationRequest DER), `{ certConf }`, `{ pollReq }`, `{ genm }`, `{ rr }`. CA/responder-side: `{ ip }` /
 * `{ cp }` / `{ kup }` / `{ ccp }` (a `CertRepMessage`: `caPubs` plus `response` of `CertResponse` each with a
 * `PKIStatusInfo` and, under a granting status, a `certifiedKeyPair`), `{ rp }` (`RevRepContent`), `{ genp }`,
 * `{ error }` (`ErrorMsgContent`), `{ pollRep }`, `{ krp }` (`KeyRecRepContent`), `{ pkiconf }` (NULL).
 * Registration-authority: `{ nested }` (an array of complete PKIMessage DER, each forwarded unchanged and
 * wrapped as `NestedMessageContent`, RFC 9810 sec. 5.1.3.5; each entry is checked to parse as a PKIMessage
 * before it is wrapped, and an empty array or an entry that does not parse is refused). The
 * message is protected: `opts` carries exactly
 * A signature-protected `header.sender` the caller omits is filled with the signer certificate's subject
 * (RFC 9483 sec. 3.1, the value a receiver holds it to), as the transaction fields are filled; an
 * empty-subject signer, which names itself by a subjectAltName entry, requires an explicit sender. The
 * message is protected: `opts` carries exactly
 * one of `{ key, cert }` (a signature under the sender key over the message, using any registry algorithm: RSA
 * / ECDSA / EdDSA / ML-DSA / SLH-DSA / composite, resolved from the certificate) or `{ mac }` (a PBMAC1
 * shared-secret MAC). The protection is computed over the exact DER of the virtual
 * `ProtectedPart ::= SEQUENCE { header, body }` and self-verified before the message is returned. An
 * embedded `p10cr` request is checked against its own proof-of-possession first: a PKCS#10 whose
 * self-signature does not verify under its subject public key is refused (`cmp/bad-popo`) rather than
 * protected and sent. The emitted PKIMessage round-trips byte-identically through `pki.schema.cmp.parse`.
 *
 * @opts
 *   - `key` (Buffer|CryptoKey) + `cert` (Buffer): signature protection under the sender key; `cert` is
 *     the signer certificate (its SPKI resolves the algorithm) and is placed in `extraCerts`.
 *   - `mac` ({ secret, salt?, iterationCount?, prf?, keyLength? }): PBMAC1 protection from a shared secret.
 *   - `kem` ({ key, ciphertext, kemAlgorithm, kemContext?, transactionID?, len? }): KEM-based MAC
 *     protection (RFC 9810 sec. 5.1.3.4), for a sender whose key establishes secrets rather than
 *     signing. `key` is the KEM private key as a CryptoKey (what `pki.key.generate` returns), a
 *     PKCS#8 DER Buffer / Uint8Array, or a PEM string. `ciphertext` is what the peer encapsulated to
 *     it, `kemAlgorithm` names the ML-KEM
 *     parameter set it was produced under, and the derived key is bound to `transactionID` (this
 *     message's, unless the ciphertext arrived under another) and any `kemContext`.
 *   - `extraCerts` (array of Buffer): additional certificates to carry in `extraCerts [1]`.
 *   - `pem` (boolean|string): return a PEM `CMP` block instead of DER.
 *   - `pss` (boolean) / `digestAlgorithm` (string): signature-protection algorithm options.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var signerKeyPkcs8 = await pki.key.export(pair.privateKey);
 *   var signerCertDer = await pki.x509.sign({ subject: "client", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: signerKeyPkcs8 });
 *   var csrDer = await pki.csr.sign({ subject: "client", subjectPublicKey: await pki.key.export(pair.publicKey) },
 *     { key: signerKeyPkcs8 });
 *   var der = await pki.cmp.build(
 *     { header: { sender: { directoryName: "client" }, recipient: { directoryName: "CA" } },
 *       body: { p10cr: csrDer } },
 *     { key: signerKeyPkcs8, cert: signerCertDer });
 *   pki.schema.cmp.parse(der).body.arm;   // "p10cr"
 */


var DEFAULT_TRANSFER_TIMEOUT = constants.TIME.seconds(30);
var MAX_TRANSFER_TIMEOUT = constants.TIME.seconds(600);
var PKIXCMP = "application/pkixcmp";
var PKIXCMP_POLL = "application/pkixcmp-poll";
var KNOWN_TRANSFER_OPTS = intrinsic.assign(intrinsic.create(null), { transport: 1, tls: 1, headers: 1, timeout: 1, maxResponseBytes: 1, proxy: 1 });

function _cmpMessageDer(input) {
  var der;
  if (guard.bytes.isByteSource(input)) der = guard.bytes.source(input, CmpError, "cmp/bad-input", "the CMP message DER");
  else if (typeof input === "string") {
    try { der = cmp.pemDecode(input); }
    catch (e) { throw _err("cmp/bad-input", "the CMP message is not a valid PEM CMP block", e); }
  } else throw _err("cmp/bad-input", "a CMP message must be a DER Buffer/Uint8Array or a PEM CMP string");
  try { cmp.parse(der); }
  catch (e) { throw _err("cmp/bad-input", "the CMP message is not a valid PKIMessage", e); }
  return der;
}

/** @internal The settings this transfer forwards to its transport, with the distrust list typed into a
 *  frozen copy. A setting not on the list is refused. */
var TLS_SETTINGS = ["anchors", "useSystemStore", "cert", "key", "minVersion", "servername", "checkServerIdentity", "distrustedKeys"];
var TLS_KNOWN = intrinsic.freeze(guard.identifier.pickSettings(null, TLS_SETTINGS));
function _tlsForTransfer(opts) {
  var tls = opts.tls;
  guard.identifier.assertKnownKeys(tls, TLS_KNOWN, _err, "cmp/bad-input", "unknown opts.tls setting ");
  var t = guard.identifier.pickSettings(tls, TLS_SETTINGS);
  t.distrustedKeys = guard.distrust.keys(t.distrustedKeys, _err, "cmp/bad-input", "opts.tls.distrustedKeys");
  return t;
}

/** @internal The media type is read through the captured operations, and on the delimiter CHARACTER
 *  rather than through `split`, which hard rule 11 bans in lib/ because the separator's own
 *  `Symbol.split` is part of that operation. The token decides which parser a response body is
 *  handed to. */
function _ctypeToken(headers) {
  var raw = intrinsic.String((headers || intrinsic.create(null))["content-type"] || "");
  var parts = intrinsic.splitChar(raw, 59);
  return intrinsic.toLowerCase(_strTrim(parts.length ? parts[0] : ""));
}
function _isPkixcmp(headers) { var t = _ctypeToken(headers); return t === PKIXCMP || t === PKIXCMP_POLL; }

/** @internal The sentinel is added at the one exit rather than at each `return`, so a branch added
 * later carries it without being told to. */
function _classifyCmpResponse(status, headers, body, tls) {
  return guard.verdict.shield(_classifyCmpResponseBody(status, headers, body, tls));
}

function _classifyCmpResponseBody(status, headers, body, tls) {
  var ctype = _ctypeToken(headers);
  if (status === 200) {
    if (!_isPkixcmp(headers)) throw _err("cmp/bad-content-type", "a 200 CMP response must be application/pkixcmp (RFC 9811 sec. 3.2), got " + JSON.stringify(ctype || null));
    if (body.length === 0) throw _err("cmp/empty-response", "a 200 CMP response carried an empty body (RFC 9811 sec. 3.3)");
    return guard.verdict.of({ response: cmp.parse(body), responseBytes: body, status: 200, contentType: ctype, tls: tls });
  }
  var httpStatus = (typeof status === "number" && Number.isSafeInteger(status) && status >= 100 && status <= 599) ? status : null;
  if (httpStatus !== null && httpStatus >= 300 && httpStatus < 400) throw _err("cmp/redirect-not-followed", "a CMP " + httpStatus + " redirect is not followed (RFC 9811 sec. 3.1, sec. 5); reconfigure the endpoint URL");
  if (httpStatus !== null && httpStatus >= 400 && httpStatus <= 599) {
    if (_isPkixcmp(headers) && body.length > 0) {
      var forwarded;
      try { forwarded = cmp.parse(body); }
      catch (e) { throw _err("cmp/http-error", "the CMP server returned HTTP " + httpStatus + " with an undecodable body", e); }
      if (forwarded.body.arm !== "error") throw _err("cmp/http-error", "the CMP server returned HTTP " + httpStatus + " with a non-error '" + forwarded.body.arm + "' body; an HTTP failure forwards only a CMP error message (RFC 9811 sec. 1.2/3.1)");
      return guard.verdict.of({ response: forwarded, responseBytes: body, status: httpStatus, contentType: ctype, tls: tls });
    }
    throw _err("cmp/http-error", "the CMP server returned HTTP " + httpStatus + " with no forwardable CMP error body");
  }
  throw _err("cmp/unexpected-status", "a CMP response must be HTTP 200 (or a 4xx/5xx carrying a CMP error), not " + JSON.stringify(status) + " (RFC 9811 sec. 3.1)");
}

function transfer(url, message, opts) {
  return guard.async.deferred(function () { return _transfer(url, message, opts); });
}

/** @internal Refused at the door and again where the value is used. The checked value is RETURNED
 * and it is that one the caller uses: reading the option again would ask a second time, and an
 * accessor can answer differently on each read. */
function _assertTransport(opts) {
  return guard.identifier.assertCallableOption(opts, "transport", _err, "cmp/bad-input", "opts.transport",
    "(request) => Promise<{ status, headers, body }>");
}

function _transfer(url, message, opts) {
  opts = opts || intrinsic.create(null);
  guard.identifier.assertKnownKeys(opts, KNOWN_TRANSFER_OPTS, _err, "cmp/bad-input", "unknown opts field ");
  /** @internal Read once, at the door, and carried from here. Asking again would let an option that
   * answers differently on each read hand back something other than the value that was checked. */
  var transport = _assertTransport(opts);
  var der = _cmpMessageDer(message);
  var parsedUrl;
  try { parsedUrl = new _URL(_stringOf(url)); }
  catch (e) { throw _err("cmp/bad-url", "the CMP URL did not parse: " + guard.text.showValue(url), e); }
  /** @internal One record answers both the trust-anchor check and the request. */
  var tls = _tlsForTransfer(opts);
  if (!transport) {
    var t = tls;
    var hasAnchors = t.anchors !== undefined && t.anchors !== null && !(Array.isArray(t.anchors) && t.anchors.length === 0);
    if (!hasAnchors && t.useSystemStore !== true) throw _err("cmp/no-trust-anchors", "no explicit trust anchor and tls.useSystemStore not set to true -- refusing an unpinned server (RFC 9811 sec. 5)");
    transport = httpTransport.https({ E: _err, errPrefix: "cmp" });
  }
  var timeout = guard.limits.cap(opts.timeout, "timeout", DEFAULT_TRANSFER_TIMEOUT, { E: _err, code: "cmp/bad-input", min: 1, max: MAX_TRANSFER_TIMEOUT });
  var maxResponseBytes = guard.limits.cap(opts.maxResponseBytes, "maxResponseBytes", constants.LIMITS.HTTP_MAX_RESPONSE_BYTES, { E: _err, code: "cmp/bad-input", min: 1, max: constants.LIMITS.HTTP_MAX_RESPONSE_BYTES });
  var proxy;
  try { proxy = httpTransport.snapshotProxy(opts.proxy); }
  catch (e) { throw _err("cmp/bad-input", "the options object could not be read", e); }
  var headers = intrinsic.create(null);
  guard.identifier.optionNames(opts.headers).forEach(function (k) {
    var lk = k.toLowerCase();
    if (lk !== "content-length" && lk !== "transfer-encoding" && lk !== "content-type") headers[k] = opts.headers[k];
  });
  headers["content-type"] = PKIXCMP;
  return guard.async.invoked(transport, [{ method: "POST", url: parsedUrl.href, headers: headers, body: der, tls: tls, proxy: proxy, timeout: timeout, maxResponseBytes: maxResponseBytes }], _err, "cmp/bad-input", "opts.transport").then(function (res) {
    res = res || intrinsic.create(null);
    var h = guard.header.lowerCased(res.headers);
    var body = guard.bytes.isByteSource(res.body)
      ? guard.bytes.source(res.body, CmpError, "cmp/bad-response", "the CMP response body")
      : Buffer.from(String(res.body == null ? "" : res.body), "utf8");
    if (body.length > maxResponseBytes) throw _err("cmp/response-too-large", "the response body (" + body.length + " bytes) exceeds the " + maxResponseBytes + "-byte cap");
    return _classifyCmpResponse(res.status, h, body, res.tls || null);
  });
}

function _hasUnsafeSegChar(s) {
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    if (c === 0x2f || c === 0x3f || c === 0x23 || c === 0x5c || pkix.isJsWhitespace(c)) return true;
  }
  return false;
}
function _wellKnownSeg(v, name) {
  var s = String(v);
  if (s === "" || s === "." || s === ".." || _hasUnsafeSegChar(s)) throw _err("cmp/bad-url", "the CMP " + name + " must be a single safe path segment (no '/', dot-segment, or reserved char): " + JSON.stringify(s));
  try { return encodeURIComponent(s); }
  catch (e) { throw _err("cmp/bad-url", "the CMP " + name + " is not encodable (e.g. an unpaired surrogate): " + JSON.stringify(s), e); }
}

var KNOWN_WELLKNOWN_OPTS = intrinsic.assign(intrinsic.create(null), { label: 1, operation: 1 });

function _isAsciiLetter(ch) { return (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z"); }
function _stripSchemeAuthority(s) {
  var p = 0, n = s.length;
  while (p < n && _isAsciiLetter(_charAt(s, p))) p += 1;
  if (p === 0 || _strSlice(s, p, p + 3) !== "://") return s;
  p += 3;
  while (p < n) { var ch = _charAt(s, p); if (ch === "/" || ch === "?" || ch === "#") break; p += 1; }
  return _strSlice(s, p);
}
function _beforeQueryOrFragment(s) {
  for (var i = 0; i < s.length; i++) { var ch = _charAt(s, i); if (ch === "?" || ch === "#") return _strSlice(s, 0, i); }
  return s;
}

function wellKnownUrl(base, opts) {
  opts = opts || intrinsic.create(null);
  guard.identifier.assertKnownKeys(opts, KNOWN_WELLKNOWN_OPTS, _err, "cmp/bad-input", function (k) {
    return "unknown wellKnownUrl option " + JSON.stringify(k) + " (expected label / operation)";
  });
  var u;
  try { u = new _URL(_stringOf(base)); }
  catch (e) { throw _err("cmp/bad-url", "the CMP base URL did not parse: " + guard.text.showValue(base), e); }
  var baseScheme = _urlProtocol(u);
  if (baseScheme !== "https:" && baseScheme !== "http:") throw _err("cmp/bad-url", "the CMP base URL must be http or https (a well-known URI is authority-rooted over HTTP), got " + baseScheme + ": " + JSON.stringify(String(base)));
  if (_urlSearch(u) || _urlHash(u)) throw _err("cmp/bad-url", "the CMP base URL must not carry a query or fragment component (RFC 9811 sec. 3.4)");
  if (_strIndexOf(String(base), "\\") !== -1) throw _err("cmp/bad-url", "the CMP base URL must not contain a backslash (WHATWG rewrites it to a path separator): " + JSON.stringify(String(base)));
  var rawBasePath = _beforeQueryOrFragment(_stripSchemeAuthority(String(base)));
  if (rawBasePath !== "" && rawBasePath !== "/") throw _err("cmp/bad-url", "an RFC 8615 well-known URI is authority-rooted; the CMP base URL must have no path component (pass a full operation URL to transfer instead): " + JSON.stringify(String(base)));
  var segs = [".well-known", "cmp"];
  if (opts.label != null) {
    guard.list.append(segs, "p");
    guard.list.append(segs, _wellKnownSeg(opts.label, "label"));
  }
  if (opts.operation != null) guard.list.append(segs, _wellKnownSeg(opts.operation, "operation"));
  return intrinsic.urlOrigin(u) + "/" + intrinsic.join(segs, "/");
}

/**
 * @primitive  pki.cmp.transfer
 * @signature  pki.cmp.transfer(url, message, opts?) -> Promise<{ response, responseBytes, status, contentType, tls }>
 * @since      0.3.19
 * @status     stable
 * @spec       RFC 9811, RFC 9810
 * @related    pki.cmp.build, pki.cmp.wellKnownUrl, pki.schema.cmp.parse, pki.transport.https
 *
 * POST a DER `PKIMessage` to a CMP endpoint and return the parsed response `PKIMessage`, over the shared
 * `pki.transport`. RFC 9811 transfers every CMP exchange identically, as one HTTP POST of a DER PKIMessage
 * and one response PKIMessage, so a single stateless verb carries `ir` / `cr` / `kur` / `p10cr` / `certConf`
 * / `pollReq` / `rr` / `genm` and their responses; the caller builds and protects the message upstream with
 * `pki.cmp.build` and hands the finished bytes here. `message` is a DER `Buffer`/`Uint8Array` or a PEM `CMP`
 * string, sent verbatim (the message-layer protection covers these exact bytes; they are never re-encoded).
 * The response is classified fail-closed: HTTP 200 carrying an `application/pkixcmp` body is parsed and
 * resolved; another 2xx is `cmp/unexpected-status` (RFC 9811 requires 200); a 3xx is `cmp/redirect-not-followed`
 * (never auto-followed, sec. 3.1/5); a 4xx/5xx carrying a well-formed CMP `error` PKIMessage FORWARDS that
 * integrity-protected verdict (sec. 1.2/3.1) with the HTTP status surfaced as data, while a 4xx/5xx that is
 * not a CMP `error` message (no body, an undecodable body, or a non-error arm) is `cmp/http-error`.
 * Protection is surfaced, not verified: the client confers no trust, and the
 * caller (or a future `pki.cmp.verify`) checks the response protection using the raw `headerBytes`/`bodyBytes`.
 * By default the transport is https-only and requires an explicit trust anchor; there is no client scheme
 * gate, so an operator who injects an http-capable transport reaches the RFC-9811-permitted plain-HTTP path.
 *
 * @opts
 *   - `transport` -- an injectable `transport(request) -> Promise<{status,headers,body}>` (default
 *     `pki.transport.https`, which fail-closes on a non-https URL and an unpinned server).
 *   - `tls` -- `{ anchors, useSystemStore, cert, key, minVersion, servername, checkServerIdentity, distrustedKeys }` for the
 *     default transport (mutual-TLS `cert`/`key` is common for CMP in addition to message protection).
 *     `distrustedKeys` lists SHA-256 SubjectPublicKeyInfo digests (see pki.trust.spkiDigest); a server whose chain
 *     carries a listed key is refused with `cmp/server-key-distrusted`, and a malformed list is `cmp/bad-input`. A
 *     setting not named in that list is refused `cmp/bad-input`.
 *   - `headers` -- extra request headers. The `content-type: application/pkixcmp` is always set and not
 *     overridable (any casing), and the request-framing headers (`content-length`, `transfer-encoding`) are
 *     stripped -- the transport computes Content-Length from the exact body, so a caller cannot desync framing.
 *   - `timeout` -- ms (default 30s); `maxResponseBytes` -- streaming cap, tightenable downward only.
 *   - `proxy` -- reach the CA through a forward HTTP proxy (`{ url, auth?, tls? }`; see pki.transport).
 * @example
 *   var reqDer = await pki.cmp.build(
 *     { header: { sender: { directoryName: "client" }, recipient: { directoryName: "CA" } },
 *       body: { p10cr: csrDer } },
 *     { key: signerKeyPkcs8, cert: signerCertDer });
 *   var url = pki.cmp.wellKnownUrl("https://ca.example", { operation: "p10cr" });
 *   var res = await pki.cmp.transfer(url, reqDer, { transport: transport });
 *   res.response.body.arm;   // "ip" | "cp" | "error"
 */

/**
 * @primitive  pki.cmp.wellKnownUrl
 * @signature  pki.cmp.wellKnownUrl(base, opts?) -> string
 * @since      0.3.19
 * @status     stable
 * @spec       RFC 9811, RFC 8615
 * @related    pki.cmp.transfer
 *
 * Build an RFC 9811 sec. 3.4 CMP request-URI under the `/.well-known/cmp` prefix (RFC 8615). The four forms:
 * `<base>/.well-known/cmp`, `.../<operation>`, `.../p/<label>`, and `.../p/<label>/<operation>`. A pure string
 * builder over an authority-rooted well-known path (RFC 8615): https vs http is left to the transport (both
 * forms are accepted, RFC 9811 sec. 3.4), but the `base` MUST be an http(s) URL. It rejects (`cmp/bad-url`) an
 * unparseable `base`, a non-http(s) scheme (`file:`/`data:`/a custom scheme has an opaque origin), a `base`
 * carrying a path / query / fragment (a well-known URI is authority-rooted; a path would capture it), and a
 * `label`/`operation` that is empty, a dot-segment, or contains a `/` or other reserved char (never silently
 * retarget the resource). The `operation` label is a caller-supplied string, not validated against a profile
 * vocabulary (RFC 9483 is out of scope).
 *
 * @opts
 *   - `label` -- an optional CA/RA name inserted as `.../p/<label>` (a single percent-encoded path segment).
 *   - `operation` -- an optional operation label appended as the final path segment.
 * @example
 *   pki.cmp.wellKnownUrl("https://ca.example");                          // "https://ca.example/.well-known/cmp"
 *   pki.cmp.wellKnownUrl("https://ca.example", { label: "myca", operation: "cr" });
 *   //                                                                   // ".../.well-known/cmp/p/myca/cr"
 */
module.exports = {
  build: build, transfer: transfer, wellKnownUrl: wellKnownUrl,
  buildCrlStatusList: buildCrlStatusList,   // @internal
  // @internal
  samePublicKey: function (a, b) { return _b.samePublicKey(a, b); },
  // @internal
  decodeCertExtension: function (dottedOid, valueBytes) {
    var dec = EXT_DECODERS[dottedOid];
    return dec ? dec(valueBytes) : null;
  },
  // @internal
  decodeIdpDistributionPoint: decodeIdpDistributionPoint,
  /** @internal The KEM protection derivation, read by pki.cmp.verify so the two halves of one
   * key agreement cannot drift apart. */
  kemSharedKey: kemSharedKey,
  kemMac: kemMac,
};
