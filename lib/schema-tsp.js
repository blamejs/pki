// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.schema.tsp
 * @nav        Schema
 * @title      TSP
 * @fullname   RFC 3161 timestamps (TSP): request, sign and verify
 * @order      170
 * @slug       tsp
 *
 * @intro
 *   RFC 3161 Time-Stamp Protocol handling. A `TimeStampResp` is what a client
 *   receives from a TSA: a `PKIStatusInfo` plus, on success, a `TimeStampToken`;
 *   `parse` decodes it and enforces the status-to-token coupling (a granted
 *   response carries a token, a rejection does not). A `TimeStampToken` is itself a
 *   CMS SignedData whose encapsulated content is a `TSTInfo`, so `parseToken`
 *   composes the CMS parser, asserts the `id-ct-TSTInfo` content type and the
 *   single-signer rule, and decodes the inner `TSTInfo`. `parseTstInfo` decodes a
 *   bare `TSTInfo` payload directly.
 *
 *   The parser surfaces everything a verifier needs and interprets nothing it
 *   cannot: `messageImprint.hashAlgorithm` and the raw `hashedMessage`, the
 *   `genTime` (with sub-second precision), the `serialNumber` and `nonce` (lossless,
 *   as BigInt + hex), and the `policy`. The PRESENCE of the ESS
 *   SigningCertificate(V2) attribute is asserted at parse (a structural token
 *   property); the imprint-to-request and nonce-to-request round-trips, the ESS
 *   hash-vs-certificate binding, the timestamping EKU, and the signature are
 *   verification-layer concerns above parse altitude. DER-only, fail-closed.
 *
 * @card
 *   Parse DER / PEM RFC 3161 timestamp responses and tokens: per-response status,
 *   the TSTInfo payload (imprint, genTime, serial, nonce, accuracy), raw verifier
 *   inputs, single-signer token composition over CMS, fail-closed.
 */

var nodeCrypto = require("crypto");
var asn1 = require("./asn1-der");
var schema = require("./schema-engine");
var pkix = require("./schema-pkix");
var oid = require("./oid");
var smime = require("./schema-smime");
var cms = require("./schema-cms");
var frameworkError = require("./framework-error");
var guard = require("./guard-all");
/** @internal The append this module's lists are built with: `push` stores at the index and a store
 *  consults a setter inherited there, which takes the element being appended. */
var _push = guard.list.append;

var TspError = frameworkError.TspError;
var PemError = frameworkError.PemError;

var NS = pkix.makeNS("tsp", TspError, oid);

var _TOKEN_PARSE_OPTS = pkix.parseOpts({ ErrorClass: TspError, prefix: "tsp", what: "the timeStampToken" });

var ALGORITHM_IDENTIFIER = pkix.algorithmIdentifier(NS);
var EXTENSION = pkix.extension(NS);

var VERSION = pkix.versionReader(NS, { "1": 1 });

var OID_TST_INFO = oid.byName("tSTInfo");

var OID_SIGNING_CERT = oid.byName("signingCertificate");
var OID_SIGNING_CERT_V2 = oid.byName("signingCertificateV2");

var TAGS = asn1.TAGS;

var FAILURE_BITS = Object.assign(Object.create(null), {
  0: "badAlg", 2: "badRequest", 5: "badDataFormat", 14: "timeNotAvailable",
  15: "unacceptedPolicy", 16: "unacceptedExtension", 17: "addInfoNotAvailable", 25: "systemFailure",
});


var GEN_TIME = pkix.generalizedTime(NS, { code: "tsp/bad-gentime", message: "genTime must be a GeneralizedTime (RFC 3161 sec. 2.4.2)", allowFractional: true });

var GENERAL_NAME_RAW = pkix.generalName(NS, { code: "tsp/bad-tsa" });

var UTF8_TEXT = pkix.utf8Text(NS, { code: "tsp/bad-status-info", message: "PKIFreeText elements must be UTF8String" });


var MESSAGE_IMPRINT = schema.seq([
  schema.field("hashAlgorithm", ALGORITHM_IDENTIFIER),
  schema.field("hashedMessage", schema.octetString()),
], {
  assert: "sequence", arity: { exact: 2 }, code: "tsp/bad-message-imprint", what: "MessageImprint",
  build: function (m) {
    return { hashAlgorithm: m.fields.hashAlgorithm.value.result, hashedMessage: m.fields.hashedMessage.value };
  },
});


var ACCURACY = schema.seq([
  schema.optional("seconds", schema.integerLeaf(), { whenUniversal: [TAGS.INTEGER] }),
  schema.trailing([
    { tag: 0, name: "millis", schema: schema.implicitInteger(0) },
    { tag: 1, name: "micros", schema: schema.implicitInteger(1) },
  ], { minTag: 0, maxTag: 1, unexpectedCode: "tsp/bad-accuracy", orderCode: "tsp/bad-accuracy" }),
], {
  assert: "sequence", code: "tsp/bad-accuracy", what: "Accuracy",
  build: function (m) {
    function sub(f) {
      if (!f.present) return 0;
      var v = f.value;
      if (v < 1n || v > 999n) throw NS.E("tsp/bad-accuracy", "Accuracy millis/micros must be in 1..999");
      return Number(v);
    }
    if (m.fields.seconds.present && m.fields.seconds.value < 0n) {
      throw NS.E("tsp/bad-accuracy", "Accuracy seconds must not be negative (RFC 3161 sec. 2.4.2)");
    }
    return {
      seconds: m.fields.seconds.present ? m.fields.seconds.value : 0n,
      millis: sub(m.fields.millis),
      micros: sub(m.fields.micros),
    };
  },
});


var TST_INFO = schema.seq([
  schema.field("version", VERSION),
  schema.field("policy", schema.oidLeaf()),
  schema.field("messageImprint", MESSAGE_IMPRINT),
  schema.field("serialNumber", schema.integerLeaf()),
  schema.field("genTime", GEN_TIME),
  schema.optional("accuracy", ACCURACY, { whenUniversal: [TAGS.SEQUENCE] }),
  schema.optional("ordering", schema.boolean(), { whenUniversal: [TAGS.BOOLEAN] }),
  schema.optional("nonce", schema.integerLeaf(), { whenUniversal: [TAGS.INTEGER] }),
  schema.trailing([
    { tag: 0, name: "tsa", schema: GENERAL_NAME_RAW, explicit: true, emptyCode: "tsp/bad-tsa" },
    { tag: 1, name: "extensions", schema: schema.implicitSeqOf(1, EXTENSION, { min: 1, unique: function (it) { return it.value.oid; }, dupCode: "tsp/duplicate-extension", code: "tsp/bad-extensions", what: "extensions" }) },
  ], { minTag: 0, maxTag: 1, unexpectedCode: "tsp/bad-tst-info", orderCode: "tsp/bad-tst-info" }),
], {
  assert: "sequence", code: "tsp/bad-tst-info", what: "TSTInfo",
  build: function (m, ctx) {
    if (m.fields.ordering.present && m.fields.ordering.value === false) {
      throw NS.E("tsp/bad-ordering", "ordering is BOOLEAN DEFAULT FALSE -- an explicit FALSE must be omitted");
    }
    var policy = m.fields.policy.value;
    var tsa = m.fields.tsa;
    return {
      version: m.fields.version.value,
      policy: policy,
      policyName: ctx.oid.name(policy) || null,
      messageImprint: m.fields.messageImprint.value.result,
      serialNumber: m.fields.serialNumber.value,
      serialNumberHex: m.fields.serialNumber.node.content.toString("hex"),
      genTime: m.fields.genTime.value,
      genTimeFraction: (function () {
        var s = m.fields.genTime.node.content.toString("latin1"), n = s.length;
        if (n < 3 || s.charAt(n - 1) !== "Z") return null;
        var dot = s.lastIndexOf(".");
        if (dot < 0 || dot > n - 3) return null;
        var frac = s.slice(dot + 1, n - 1);
        for (var fi = 0; fi < frac.length; fi++) { var cc = frac.charCodeAt(fi); if (cc < 48 || cc > 57) return null; }
        return frac;
      })(),
      accuracy: m.fields.accuracy.present ? m.fields.accuracy.value.result : null,
      ordering: m.fields.ordering.present ? m.fields.ordering.value : false,
      nonce: m.fields.nonce.present ? m.fields.nonce.value : null,
      nonceHex: m.fields.nonce.present ? m.fields.nonce.node.content.toString("hex") : null,
      tsa: tsa.present ? tsa.value : null,
      extensions: m.fields.extensions.present ? m.fields.extensions.value.items.map(function (it) { return it.value; }) : null,
    };
  },
});


var PKI_STATUS_INFO = schema.seq([
  schema.field("status", schema.integerLeaf()),
  schema.optional("statusString", schema.seqOf(UTF8_TEXT, { assert: "sequence", min: 1, code: "tsp/bad-status-info", what: "statusString" }), { whenUniversal: [TAGS.SEQUENCE] }),
  schema.optional("failInfo", schema.bitString(), { whenUniversal: [TAGS.BIT_STRING] }),
], {
  assert: "sequence", code: "tsp/bad-status-info", what: "PKIStatusInfo",
  build: function (m) {
    var status = m.fields.status.value;
    if (status < 0n || status > 5n) throw NS.E("tsp/bad-status", "PKIStatus " + status + " is outside 0..5 (RFC 3161 sec. 2.4.2)");
    var failInfo = null;
    if (m.fields.failInfo.present) {
      var bs = m.fields.failInfo.value;
      _assertMinimalNamedBits(bs.unusedBits, bs.bytes);
      failInfo = { unusedBits: bs.unusedBits, bytes: bs.bytes, bits: _namedBits(bs.bytes) };
    }
    return guard.verdict.of({
      status: Number(status),
      statusString: m.fields.statusString.present ? m.fields.statusString.value.items.map(function (it) { return it.value; }) : null,
      failInfo: failInfo,
    });
  },
});

function _assertMinimalNamedBits(unusedBits, bytes) {
  schema.assertMinimalNamedBits(unusedBits, bytes, function (m) { throw NS.E("tsp/bad-failinfo", m); });
}

function _namedBits(bytes) {
  var out = [];
  for (var i = 0; i < bytes.length * 8; i++) {
    if ((bytes[i >> 3] >> (7 - (i & 7))) & 1) {
      var nm = FAILURE_BITS[i];
      if (!nm) throw NS.E("tsp/bad-failinfo", "unsupported PKIFailureInfo bit " + i + " (RFC 3161 sec. 2.4.2)");
      _push(out, nm);
    }
  }
  return out;
}

/** @internal The sec. 2.4.2 rules joining the status to the token: a token is present exactly when the
 *  status is granted(0) or grantedWithMods(1), and failInfo only when the token is not. */
function _assertResponseStatus(m) {
  var status = m.fields.status.value.result;
  var present = m.fields.timeStampToken.present;
  var granted = status.status === 0 || status.status === 1;
  if (granted && !present) throw NS.E("tsp/missing-token", "a granted TimeStampResp must carry a timeStampToken (RFC 3161 sec. 2.4.2)");
  if (!granted && present) throw NS.E("tsp/unexpected-token", "a non-granted TimeStampResp must not carry a timeStampToken (RFC 3161 sec. 2.4.2)");
  if (granted && status.failInfo) throw NS.E("tsp/unexpected-failinfo", "failInfo states why a request was rejected, and a granted TimeStampResp must not carry it (RFC 3161 sec. 2.4.2)");
  return status;
}

var TIME_STAMP_RESP_FIELDS = [
  schema.field("status", PKI_STATUS_INFO),
  schema.optional("timeStampToken", schema.any(), { whenUniversal: [TAGS.SEQUENCE] }),
];

/** @internal The TimeStampResp envelope and its status rules, with the token left unparsed: the
 *  token's bytes, or null. A reader that judges the token itself (the lint) reads the response here. */
var TIME_STAMP_RESP_ENVELOPE = schema.seq(TIME_STAMP_RESP_FIELDS, {
  assert: "sequence", arity: { min: 1 }, code: "tsp/bad-response", what: "TimeStampResp",
  build: function (m) {
    var status = _assertResponseStatus(m);
    return guard.verdict.of({
      status: status.status,
      timeStampToken: m.fields.timeStampToken.present ? m.fields.timeStampToken.value.bytes : null,
    });
  },
});

var TIME_STAMP_RESP = schema.seq(TIME_STAMP_RESP_FIELDS, {
  assert: "sequence", arity: { min: 1 }, code: "tsp/bad-response", what: "TimeStampResp",
  build: function (m, ctx) {
    var status = _assertResponseStatus(m);
    var present = m.fields.timeStampToken.present;
    return guard.verdict.of({
      status: status.status,
      statusString: status.statusString,
      failInfo: status.failInfo,
      /** @internal The token is a second parse of bytes carried inside this one, so it takes the
       *  caps this door was given rather than the built-in ceilings. */
      timeStampToken: present ? parseToken(m.fields.timeStampToken.value.bytes, ctx ? ctx.caps : undefined) : null,
    });
  },
});


var TIME_STAMP_REQ = schema.seq([
  schema.field("version", VERSION),
  schema.field("messageImprint", MESSAGE_IMPRINT),
  schema.optional("reqPolicy", schema.oidLeaf(), { whenUniversal: [TAGS.OBJECT_IDENTIFIER] }),
  schema.optional("nonce", schema.integerLeaf(), { whenUniversal: [TAGS.INTEGER] }),
  schema.optional("certReq", schema.boolean(), { whenUniversal: [TAGS.BOOLEAN] }),
  schema.trailing([
    { tag: 0, name: "extensions", schema: schema.implicitSeqOf(0, EXTENSION, { min: 1, unique: function (it) { return it.value.oid; }, dupCode: "tsp/duplicate-extension", code: "tsp/bad-extensions", what: "extensions" }) },
  ], { minTag: 0, maxTag: 0, unexpectedCode: "tsp/bad-request", orderCode: "tsp/bad-request" }),
], {
  assert: "sequence", code: "tsp/bad-request", what: "TimeStampReq",
  build: function (m, ctx) {
    if (m.fields.certReq.present && m.fields.certReq.value === false) {
      throw NS.E("tsp/bad-request", "certReq is BOOLEAN DEFAULT FALSE -- an explicit FALSE must be omitted (DER)");
    }
    var reqPolicy = m.fields.reqPolicy.present ? m.fields.reqPolicy.value : null;
    return {
      version: m.fields.version.value,
      messageImprint: m.fields.messageImprint.value.result,
      reqPolicy: reqPolicy,
      reqPolicyName: reqPolicy ? (ctx.oid.name(reqPolicy) || null) : null,
      nonce: m.fields.nonce.present ? m.fields.nonce.value : null,
      nonceHex: m.fields.nonce.present ? m.fields.nonce.node.content.toString("hex") : null,
      certReq: m.fields.certReq.present ? m.fields.certReq.value : false,
      extensions: m.fields.extensions.present ? m.fields.extensions.value.items.map(function (it) { return it.value; }) : null,
    };
  },
});

/**
 * @primitive  pki.schema.tsp.parseRequest
 * @signature  pki.schema.tsp.parseRequest(input, caps?) -> timeStampReq
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.schema.tsp.parse, pki.tsp.request
 *
 * Parse a DER `Buffer` or PEM string into a `TimeStampReq` (RFC 3161 sec. 2.4.1):
 * `{ version, messageImprint, reqPolicy, reqPolicyName, nonce, nonceHex, certReq, extensions }`.
 * `version` MUST be 1; `certReq` is BOOLEAN DEFAULT FALSE (an explicit FALSE is non-DER and
 * rejected `tsp/bad-request`); `nonce` is lossless (BigInt + hex); `messageImprint.hashedMessage`
 * is the raw digest. A malformed structure throws a typed `TspError`.
 *
 * @example
 *   var der = pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { certReq: true });
 *   var req = pki.schema.tsp.parseRequest(der);
 *   req.certReq;                        // -> boolean
 *   req.messageImprint.hashedMessage;   // -> Buffer (the raw digest)
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
var parseRequest = pkix.makeParser({ pemLabel: null, PemError: PemError, ErrorClass: TspError, prefix: "tsp", what: "TimeStampReq", topSchema: TIME_STAMP_REQ, ns: NS });

/**
 * @primitive  pki.schema.tsp.parseTstInfo
 * @signature  pki.schema.tsp.parseTstInfo(input, caps?) -> tstInfo
 * @since      0.1.13
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.schema.tsp.parseToken, pki.schema.tsp.parse
 *
 * Parse a bare `TSTInfo` payload (a DER `Buffer`, the structure a timestamp token
 * encapsulates) into `{ version, policy, messageImprint, serialNumber, genTime,
 * accuracy, ordering, nonce, tsa, extensions }`. `messageImprint.hashedMessage` is
 * the raw digest; `serialNumber` / `nonce` are lossless (BigInt + hex); `genTime` is
 * a `Date` with sub-second precision. A malformed structure throws a typed
 * `TspError` (`tsp/*`); a leaf-level codec fault surfaces as `asn1/*`.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: key });
 *   var token = await pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { cert: cert, key: key }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   var der = pki.schema.tsp.parseToken(token).eContent;   // the raw TSTInfo the TSA signed
 *   var tst = pki.schema.tsp.parseTstInfo(der);
 *   tst.genTime;                       // -> Date
 *   tst.messageImprint.hashedMessage;  // -> Buffer (the raw digest)
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
var parseTstInfo = pkix.makeParser({ pemLabel: null, PemError: PemError, ErrorClass: TspError, prefix: "tsp", what: "TSTInfo", topSchema: TST_INFO, ns: NS });

/**
 * @primitive  pki.schema.tsp.parse
 * @signature  pki.schema.tsp.parse(input, caps?) -> timeStampResp
 * @since      0.1.13
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.schema.tsp.parseToken, pki.schema.parse
 *
 * Parse a DER `Buffer` or a PEM string into a `TimeStampResp`: `{ status,
 * statusString, failInfo, timeStampToken }`. The status-to-token coupling is
 * enforced: a granted response (status 0/1) carries `timeStampToken` (surfaced raw
 * for `parseToken`), any other status does not. `failInfo` decodes the
 * `PKIFailureInfo` named bits. A malformed structure throws a typed `TspError`.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: key });
 *   var token = await pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { cert: cert, key: key }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   var der = pki.tsp.response(token, {});
 *   var res = pki.schema.tsp.parse(der);
 *   res.status;                              // -> 0 (granted)
 *   res.timeStampToken.tstInfo.genTime;      // -> Date (a granted token is decoded)
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
var parse = pkix.makeParser({ pemLabel: null, PemError: PemError, ErrorClass: TspError, prefix: "tsp", what: "TimeStampResp", topSchema: TIME_STAMP_RESP, ns: NS });
var parseResponseEnvelope = pkix.makeParser({ pemLabel: null, PemError: PemError, ErrorClass: TspError, prefix: "tsp", what: "TimeStampResp", topSchema: TIME_STAMP_RESP_ENVELOPE, ns: NS });

/**
 * @primitive  pki.schema.tsp.parseToken
 * @signature  pki.schema.tsp.parseToken(input, caps?) -> tstInfo
 * @since      0.1.13
 * @status     stable
 * @spec       RFC 3161, RFC 5652
 * @related    pki.schema.tsp.parse, pki.schema.cms.parse
 *
 * Parse a `TimeStampToken` (a DER `Buffer` or PEM): a CMS SignedData whose
 * encapsulated content is a `TSTInfo`. Composes `pki.schema.cms.parse`, asserts the
 * `id-ct-TSTInfo` content type (`tsp/wrong-econtent-type`), that the content is
 * attached (`tsp/detached-token`), the single-signer rule (`tsp/multi-signer`,
 * RFC 3161 sec. 2.4.2), and that the signerInfo carries a SigningCertificate or
 * SigningCertificateV2 signed attribute (`tsp/missing-signing-certificate`,
 * RFC 3161 sec. 2.4.2 / RFC 5816; the hash-vs-certificate binding stays a
 * verification-layer concern), then decodes the inner `TSTInfo`. Returns
 * `{ tstInfo, eContent, signerInfo, certificates }`: the decoded payload, the raw
 * eContent bytes a verifier hashes for the CMS message-digest, and the CMS signer
 * material.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: key });
 *   var tokenDer = await pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { cert: cert, key: key }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   var token = pki.schema.tsp.parseToken(tokenDer);
 *   token.tstInfo.genTime;   // -> Date
 *   token.signerInfo.sid;    // -> the TSA signer identifier
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
function parseToken(input, callerOpts) {
  /** @internal The caller's options are this door's to answer for, so they are read here rather
   *  than inside the CMS parser: a complaint about an option must not come back wearing the
   *  delegate's verdict about the content. The snapshot travels onward, because handing the
   *  caller's own object to the CMS parser would read each cap a second time. */
  var caps = pkix.parseCaps(callerOpts, _TOKEN_PARSE_OPTS);
  var der = pkix.coerceToDer(input, { pemLabel: null, PemError: PemError, ErrorClass: TspError, prefix: "tsp" });
  var signed;
  try { signed = cms.parse(der, caps); }
  catch (e) {
    if (e instanceof TspError) throw e;
    /** @internal A resource refusal says the cap was too small, not that the token is malformed,
     *  so it keeps that meaning rather than becoming a statement about the bytes. */
    if (e && typeof e.code === "string" && e.code.indexOf("/too-large") !== -1) {
      throw new TspError("tsp/too-large", "the timeStampToken exceeds the decode budget for this parse: " + (e.message || ""), e);
    }
    throw new TspError("tsp/bad-token", "the timeStampToken did not decode as a CMS SignedData: " + ((e && e.message) || String(e)), e);
  }
  if (signed.contentTypeName !== "signedData") {
    throw new TspError("tsp/not-signed-data", "a TimeStampToken must be a CMS SignedData, got " + (signed.contentTypeName || signed.contentType));
  }
  var encap = signed.encapContentInfo;
  if (encap.eContentType !== OID_TST_INFO) {
    throw new TspError("tsp/wrong-econtent-type", "a TimeStampToken must encapsulate id-ct-TSTInfo, got " + encap.eContentType);
  }
  if (encap.eContent === null) throw new TspError("tsp/detached-token", "a TimeStampToken must carry attached eContent (RFC 3161 sec. 2.4.2)");
  if (signed.signerInfos.length !== 1) {
    throw new TspError("tsp/multi-signer", "a TimeStampToken must contain exactly one (TSA) signerInfo (RFC 3161 sec. 2.4.2)");
  }
  var signedAttrs = signed.signerInfos[0].signedAttrs || [];
  var hasSigningCert = false;
  for (var a = 0; a < signedAttrs.length; a++) {
    if (signedAttrs[a].type === OID_SIGNING_CERT || signedAttrs[a].type === OID_SIGNING_CERT_V2) { hasSigningCert = true; break; }
  }
  if (!hasSigningCert) {
    throw new TspError("tsp/missing-signing-certificate", "a TimeStampToken signerInfo must carry a SigningCertificate or SigningCertificateV2 signed attribute (RFC 3161 sec. 2.4.2, RFC 5816)");
  }
  /** @internal The TSTInfo is decoded out of the eContent the CMS layer handed back, so it is a
   *  second decode and takes the caller's caps the way the carrier did. The latch is re-read
   *  below, because the catch here answers in this domain and would otherwise report a cap that
   *  was too small as a malformed TSTInfo. */
  var nested = pkix.nestedContext(NS, caps);
  var tstInfo;
  try { tstInfo = schema.embeddedDer(TST_INFO, encap.eContent, nested.ns, { code: "tsp/bad-der", what: "the encapsulated TSTInfo" }); }
  catch (e) {
    if (nested.budget.exhausted()) {
      throw new TspError("tsp/too-large", "the timeStampToken exceeds the decode budget for this parse", e);
    }
    if (e instanceof TspError) throw e;
    throw new TspError("tsp/bad-der", "the encapsulated TSTInfo did not decode: " + ((e && e.message) || String(e)), e);
  }
  if (nested.budget.exhausted()) {
    throw new TspError("tsp/too-large", "the timeStampToken exceeds the decode budget for this parse");
  }
  return { tstInfo: tstInfo.result, eContent: encap.eContent, signerInfo: signed.signerInfos[0], certificates: signed.certificates };
}

/**
 * @primitive  pki.schema.tsp.pemDecode
 * @signature  pki.schema.tsp.pemDecode(text, label?) -> Buffer
 * @since      0.1.13
 * @status     stable
 * @spec       RFC 7468, RFC 3161
 * @related    pki.schema.tsp.parse
 *
 * Extract the DER bytes from a PEM block (RFC 3161 defines no standard label, so the
 * a block of any label is accepted unless `label` is given). The text holds one
 * object: a file of several is refused with `pem/multiple-blocks` and read with
 * `pki.schema.pem.decodeBundle`. Throws `PemError` on a missing envelope or a
 * non-base64 body.
 *
 * @example
 *   var req = pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) }, {});
 *   var pemText = pki.schema.tsp.pemEncode(req, "TIMESTAMP REQUEST");
 *   var der = pki.schema.tsp.pemDecode(pemText);
 */
// @internal
function decodeGeneralName(bytes) {
  return schema.embeddedDer(pkix.generalName(NS, { decodeValue: true, code: "tsp/bad-tsa" }), bytes, NS, { code: "tsp/bad-tsa", what: "GeneralName" });
}

function pemDecode(text, label) { return pkix.pemDecode(text, label || null, PemError); }

/**
 * @primitive  pki.schema.tsp.pemEncode
 * @signature  pki.schema.tsp.pemEncode(der, label) -> string
 * @since      0.1.23
 * @status     stable
 * @spec       RFC 7468, RFC 3161
 * @related    pki.schema.tsp.pemDecode
 *
 * Wrap DER bytes in a PEM envelope. RFC 3161 defines no standard PEM label, so
 * `label` is REQUIRED: the operator names the envelope explicitly (mirroring
 * `pemDecode`, which accepts any label). Omitting it throws `pem/bad-label`.
 *
 * @example
 *   var der = pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) }, {});
 *   var pem = pki.schema.tsp.pemEncode(der, "TIMESTAMP REQUEST");
 */
function pemEncode(der, label) { return pkix.pemEncode(der, label, PemError); }

function matches(root) {
  var k = pkix.rootSequenceChildren(root, 1, 2);
  if (!k) return false;
  var si = k[0];
  if (!(schema.isUniversal(si, TAGS.SEQUENCE) && si.children && si.children.length >= 1)) return false;
  if (!schema.isUniversal(si.children[0], TAGS.INTEGER)) return false;
  if (k.length === 2 && !schema.isUniversal(k[1], TAGS.SEQUENCE)) return false;
  return true;
}

/** @internal The output length RFC 8702 sec. 2 fixes for each XOF where it names a message digest.
 *  A certHash of any other length is not that digest, and the length comparison below refuses it. */
var ESS_XOF_BYTES = Object.assign(Object.create(null), { shake128: 32, shake256: 64 });

/** @internal Which digest an ESS certHash names. RFC 5035 sec. 4's ESSCertIDv2 carries a hashAlgorithm
 *  AlgorithmIdentifier and fixes no set of algorithms for it, and RFC 2634 sec. 5.4's ESSCertID carries
 *  no such field at all, where SHA-1 is implied. Both attributes satisfy RFC 3161 sec. 2.4.2, so both
 *  are read here, and each name comes from the OID registry rather than the token, so the registry is
 *  the set of names this is asked about. A hand-kept table of four names left the signer of a token
 *  naming any other registered digest unresolved and every row that reads the signer certificate
 *  silent, so the question asked is whether this build computes the digest.
 *  The digest answers WHICH of the certificates a token already carries the token says signed it,
 *  which is a different question from whether that binding is strong enough to trust: a sender who
 *  could find a collision here also chose the certificates it would collide, and `pki.tsp.verify`
 *  keeps its own narrower table for the binding it accepts. */
var ESS_NODE_DIGESTS = Object.create(null);
nodeCrypto.getHashes().forEach(function (n) { ESS_NODE_DIGESTS[n] = true; });
function essDigest(name) {
  if (typeof name !== "string" || ESS_NODE_DIGESTS[name] !== true) return null;
  var xof = ESS_XOF_BYTES[name];
  /** @internal One read of the name answers both whether the digest can be computed and how to
   *  compute it, so the hash every candidate is put through is the one that read settled. */
  return function (bytes) {
    return xof ? guard.crypto.xof(name, bytes, xof) : guard.crypto.digest(name, bytes);
  };
}

/** @internal Which of the certificates a token embeds is the one that signed it. RFC 3161 sec. 2.4.2
 *  requires the ESS SigningCertificate or SigningCertificateV2 signed attribute and `parseToken`
 *  refuses a token carrying neither, so the certHash is present, and it names exactly one
 *  certificate. The SignerInfo sid names no certificate uniquely: an issuer with a serial, and a
 *  subject key identifier, are both values an issuer wrote, two certificates can carry either, and
 *  the `certificates` SET is outside the signature, so a reader that takes the first sid match
 *  answers from an order the sender chose. Returns the signer's DER, or null when no embedded
 *  certificate hashes to the ESS value, which is the answer a token supplying its certificate out of
 *  band gets, and when two attributes name two different embedded certificates. The hash is a public
 *  value and is compared by content. */
function signerCertificateDer(token) {
  var attrs = (token.signerInfo && token.signerInfo.signedAttrs) || [];
  if (!Array.isArray(attrs)) return null;
  var found = null;
  for (var i = 0; i < attrs.length; i++) {
    if (attrs[i].type !== OID_SIGNING_CERT_V2 && attrs[i].type !== OID_SIGNING_CERT) continue;
    var named = _essNamedCertificate(token, attrs[i]);
    if (named === null) continue;
    /** @internal RFC 5035 sec. 7: the two attributes "are generated and evaluated independently" and
     * "the contents could conceivably be in conflict", where a signer holds several certificates over
     * one key. Two that name two different certificates leave which of them signed the token
     * unsettled, so this answers with nothing and the caller says so, rather than taking one of
     * them. */
    if (found !== null) return guard.bytes.compare(found, named) === 0 ? found : null;
    found = named;
  }
  return found;
}

/** @internal The certificate one ESS attribute names, or null when the token embeds none that hashes
 *  to its value. Each attribute is read on its own, so a token carrying both, which RFC 5035 sec. 7
 *  permits so that a legacy reader keeps its protection against certificate substitution, resolves
 *  from whichever of them names a certificate it carries. */
function _essNamedCertificate(token, attr) {
  var decoded;
  // allow:swallow-unverified no token reaches here with an unreadable ESS attribute, since parseToken refuses one as tsp/bad-token; this answers for a caller that resolves against a token it parsed elsewhere
  try { decoded = smime.decodeAttribute(attr); } catch (_e) { return null; }
  var essCert = decoded && decoded.certs && decoded.certs[0];
  if (!essCert || !essCert.hashAlgorithm || !essCert.certHash) return null;
  var digest = essDigest(essCert.hashAlgorithm.name);
  if (digest === null) return null;
  var want = Buffer.from(essCert.certHash);
  var certs = Array.isArray(token.certificates) ? token.certificates : [];
  for (var j = 0; j < certs.length; j++) {
    var element = certs[j];
    if (!element || element.tagClass !== "universal" || !Buffer.isBuffer(element.bytes)) continue;
    var actual = digest(element.bytes);
    if (actual.length === want.length && guard.bytes.compare(actual, want) === 0) return element.bytes;
  }
  return null;
}

module.exports = {
  parse: parse,
  parseResponse: parse,
  parseResponseEnvelope: parseResponseEnvelope,   // @internal
  parseRequest: parseRequest,
  decodeGeneralName: decodeGeneralName,   // @internal
  parseTstInfo: parseTstInfo,
  parseToken: parseToken,
  signerCertificateDer: signerCertificateDer,   // @internal
  pemDecode: pemDecode,
  pemEncode: pemEncode,
  matches: matches,
};
