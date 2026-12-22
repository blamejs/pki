// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.tsp
 * @nav        Signing
 * @title      Timestamps
 * @fullname   RFC 3161 trusted timestamps: request, sign and verify
 * @intro Create an RFC 3161 timestamp token. A TimeStampToken IS a CMS SignedData whose
 *   encapsulated content is a `TSTInfo` (the timestamped message imprint + trusted time), so
 *   `sign(messageImprint, tsa, opts)` builds the `TSTInfo`, attaches the RFC 3161 sec. 2.4.2
 *   signing-certificate attribute that binds the token to the TSA certificate, and signs it
 *   through `pki.cms.sign`. It is the producing side of `pki.schema.tsp.parseToken`.
 * @spec RFC 3161
 * @card Create an RFC 3161 timestamp token (a CMS SignedData over a TSTInfo).
 */

var asn1 = require("./asn1-der");
var oid = require("./oid");
var cmsSign = require("./cms-sign");
var cmsVerify = require("./cms-verify");
var pathValidate = require("./path-validate");
var pkiX509 = require("./schema-x509");
var smime = require("./schema-smime");
var schemaTsp = require("./schema-tsp");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var _compare = intrinsic.compare;
var _pop = intrinsic.pop;
var _reverse = intrinsic.reverse;
var _arrSlice = intrinsic.arraySlice;
var _bufferFrom = intrinsic.bufferFrom;
var frameworkError = require("./framework-error");

var pkix = require("./schema-pkix");
var pkiBuild = require("./pki-build");
var constants = require("./constants");
var TspError = frameworkError.TspError;
var _NS = pkix.makeNS("tsp", TspError, oid);
/** @internal The shared certificate-extension decoders, so an extension this module reads is read
 * under the rules every other consumer reads it under rather than under a second set written here. */
var _EXT_DECODERS = pkix.certExtensionDecoders(_NS).byOid;
var b = asn1.build;
function _err(code, message, cause) { return new TspError(code, message, cause); }

function O(name) { return oid.byName(name); }

var _b = pkiBuild.makeBuilder({
  ErrorClass: TspError, prefix: "tsp", O: O, NS: _NS,
  NAME_SCHEMA: pkix.name(_NS), SPKI_SCHEMA: pkix.spki(_NS),
});

var NODE_DIGEST = intrinsic.assign(intrinsic.create(null), { sha256: "sha256", sha384: "sha384", sha512: "sha512" });
var HASH_LEN = constants.NAMES.DIGEST_OCTETS;

var _REVOCATION_RANK = intrinsic.assign(intrinsic.create(null), { "false": 0, "undetermined": 1, "waived": 2, "determined": 3 });
function _rankRevocation(v) {
  var r = _REVOCATION_RANK[String(v)];
  return r === undefined ? 0 : r;
}
function _moreEstablished(candidate, current) {
  return _rankRevocation(candidate) > _rankRevocation(current);
}

/** @internal The message imprint's algorithm identifier, emitted with the parameters field ABSENT.
 *  RFC 5754 sec. 2: "Implementations MUST generate SHA2 AlgorithmIdentifiers with absent
 *  parameters", and it is a SHA-2 digest here because that is the whole set this verb signs under.
 *  Both forms are still read: a request or token from elsewhere carrying NULL parameters verifies,
 *  and nothing compares the identifier's bytes, since an imprint is matched by the algorithm it
 *  names and the digest it carries. */
function _hashAlgId(name) {
  if (!NODE_DIGEST[guard.text.keyOf(name)]) throw _err("tsp/unsupported-algorithm", "unsupported hash algorithm " + guard.text.showValue(name));
  return b.sequence([b.oid(O(name))]);
}
function _policy(p) {
  if (typeof p !== "string") throw _err("tsp/bad-input", "the timestamp policy must be an OID name or dotted string");
  return oid.isDottedDecimal(p) ? b.oid(p) : b.oid(O(p));
}
function _certDer(c) {
  if (c == null) throw _err("tsp/bad-input", "the TSA signer requires a certificate (cert)");
  if (guard.bytes.isByteSource(c)) {
    var buf = guard.bytes.source(c, TspError, "tsp/bad-input", "the TSA certificate");
    if (buf[0] === 0x30) return buf;
    c = buf.toString("latin1");
  }
  if (typeof c !== "string") throw _err("tsp/bad-input", "the TSA certificate must be a DER BufferSource or a PEM string");
  var der = pkix.pemDecodeLenient(c, "CERTIFICATE", _err, "tsp/bad-input");
  if (der === null) throw _err("tsp/bad-input", "the TSA certificate PEM is not a CERTIFICATE block");
  return der;
}

/** @internal The sec. 2.4.2 binding, encoded by the one builder that owns the ESS domain. A second
 *  encoder here would be a second answer to "which bytes bind this certificate", and the two can
 *  drift: the SHA-384 and SHA-512 algorithm identifiers are generated with the parameters field
 *  absent (RFC 5754 sec. 2), and the SHA-256 field omitted as the RFC 5035 sec. 4 DEFAULT. */
function _signingCertV2(certDer, hashName) {
  return smime.buildSigningCertificateV2(certDer, { hashAlgorithm: hashName });
}

/**
 * @primitive  pki.tsp.sign
 * @signature  pki.tsp.sign(messageImprint, tsa, opts) -> Promise<Buffer|string>
 * @since      0.2.15
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.schema.tsp.parseToken, pki.cms.sign
 *
 * Create an RFC 3161 TimeStampToken over `messageImprint` (`{ hashAlgorithm, hashedMessage }`:
 * the hash of the data being timestamped, computed by the requester). `tsa` is the
 * timestamp authority's `{ cert, key }` (as `pki.cms.sign` takes them). The token is a CMS
 * SignedData whose content is a `TSTInfo` carrying the imprint, the TSA policy, a serial
 * number, and `genTime`; the RFC 3161 sec. 2.4.2 signing-certificate attribute binding the
 * token to the TSA certificate is attached automatically. The TSA certificate is held to
 * sec. 2.3 before anything is signed: one critical extendedKeyUsage naming id-kp-timeStamping
 * alone, and a keyUsage, when present, that allows signing; a certificate that fails is refused
 * with the code `pki.tsp.verify` would answer (`tsp/bad-eku`, `tsp/eku-not-critical`,
 * `tsp/eku-not-exclusive`, `tsp/bad-key-usage`).
 *
 * @opts  policy        REQUIRED -- the TSA policy identifier (an OID name or dotted string).
 * @opts  serialNumber  REQUIRED -- a unique token serial number (a number or BigInt).
 * @opts  genTime       The trusted time (a `Date`). Default: now. Milliseconds are kept as the
 *                      sec. 2.4.2 fraction of a second, which `pki.schema.tsp.parseToken` reads back.
 * @opts  nonce         The request nonce to echo (a number or BigInt), for replay protection.
 * @opts  accuracy      The genTime +/- accuracy, as `{ seconds?, millis?, micros? }`, naming at
 *                      least one field; omit it to make no accuracy claim.
 * @opts  ordering      Whether tokens from this TSA are strictly ordered in time (boolean). A value
 *                      other than `true`, `false`, `null` or an absent option is refused
 *                      `tsp/bad-input`.
 * @opts  certHashAlgorithm  The ESSCertIDv2 hash algorithm name. Default `sha256`.
 * @opts  digestAlgorithm / pss  Passed through to `pki.cms.sign` (the signer digest algorithm, RSA-PSS padding).
 * @opts  additionalSignedAttributes  Extra signed attributes to carry on the token, as `[{ type, values }]` (forwarded to `pki.cms.sign`).
 * @opts  sid / pem     Passed through to `pki.cms.sign` (signer identifier, PEM output).
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var signerKeyPkcs8 = await pki.key.export(pair.privateKey);
 *   var signerCertDer = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     // RFC 3161 sec. 2.3: a TSA certificate's extendedKeyUsage MUST be critical
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: signerKeyPkcs8 });
 *   var sha256Digest = Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello")));
 *   var imprint = { hashAlgorithm: "sha256", hashedMessage: sha256Digest };
 *   var token = await pki.tsp.sign(imprint, { cert: signerCertDer, key: signerKeyPkcs8 }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   (await pki.cms.verify(token)).valid;   // true
 */
function sign(messageImprint, tsa, opts) {
  return guard.bytes.fixedCall(TspError, "tsp/bad-input", [
    [messageImprint, "the messageImprint"], [tsa, "the TSA"], [opts, "pki.tsp.sign options"],
  ], _sign);
}

var _TSA_KEYS = intrinsic.assign(intrinsic.create(null), { cert: 1, key: 1 });
var _IMPRINT_KEYS = intrinsic.assign(intrinsic.create(null), { hashAlgorithm: 1, hashedMessage: 1 });
var _SIGN_OPTS = intrinsic.assign(intrinsic.create(null), {
  policy: 1, serialNumber: 1, genTime: 1, nonce: 1, accuracy: 1, ordering: 1, sid: 1,
  digestAlgorithm: 1, certHashAlgorithm: 1, additionalSignedAttributes: 1, pss: 1, pem: 1,
});

function _sign(messageImprint, tsa, opts) {
  opts = opts || intrinsic.create(null);
  if (messageImprint && typeof messageImprint === "object" && !Buffer.isBuffer(messageImprint)) {
    guard.identifier.assertKnownKeys(messageImprint, _IMPRINT_KEYS, _err, "tsp/bad-input", function (k) {
      return "unknown messageImprint field " + JSON.stringify(k) + " (the imprint is { hashAlgorithm, hashedMessage })";
    });
  }
  guard.identifier.assertKnownKeys(opts, _SIGN_OPTS, _err, "tsp/bad-input", "pki.tsp.sign has an unknown option ");
  if (typeof opts !== "object" || Buffer.isBuffer(opts)) throw _err("tsp/bad-input", "pki.tsp.sign options must be an object");
  /** @internal The ordering claim is emitted below only for the boolean `true`, so a value of any
   *  other type left the TSTInfo saying the opposite of what the caller asked, which is what RFC
   *  3161 sec. 2.4.2 has a relying party read to compare two tokens from this TSA. `certReq` on the
   *  request verb has been typed since it was written; this is the same read. */
  guard.identifier.booleanOption(opts.ordering, _err, "tsp/bad-input", "pki.tsp.sign opts.ordering");
  if (tsa && typeof tsa === "object" && !Buffer.isBuffer(tsa)) {
    guard.identifier.assertKnownKeys(tsa, _TSA_KEYS, _err, "tsp/bad-input", function (k) {
      return "unknown TSA field " + JSON.stringify(k) +
        " (the TSA is { cert, key }; a signing option belongs in the third argument)";
    });
  }
  var mi = messageImprint || intrinsic.create(null);
  if (!mi.hashAlgorithm || !NODE_DIGEST[guard.text.keyOf(mi.hashAlgorithm)]) throw _err("tsp/unsupported-algorithm", "messageImprint.hashAlgorithm must be a supported hash name");
  if (!guard.bytes.isByteSource(mi.hashedMessage)) throw _err("tsp/bad-input", "messageImprint.hashedMessage must be a BufferSource");
  var _signHmLen = guard.bytes.source(mi.hashedMessage, TspError, "tsp/bad-input", "messageImprint.hashedMessage").length;
  if (_signHmLen !== HASH_LEN[mi.hashAlgorithm]) throw _err("tsp/bad-input", "messageImprint.hashedMessage length (" + _signHmLen + ") does not match the " + mi.hashAlgorithm + " digest length (" + HASH_LEN[mi.hashAlgorithm] + ")");
  if (!opts.policy) throw _err("tsp/bad-input", "a timestamp token requires a policy identifier (opts.policy)");
  if (opts.serialNumber == null) throw _err("tsp/bad-input", "a timestamp token requires a serialNumber (opts.serialNumber)");

  var certDer = _certDer(tsa && tsa.cert);
  /** @internal Sec. 2.3 binds the TSA: its certificate carries one critical extendedKeyUsage naming
   *  id-kp-timeStamping alone, and a keyUsage, when present, that allows signing. The verifier
   *  refuses a token under any other certificate, so the same check runs here, with the same
   *  codes, before a token no relying party would accept is signed. */
  var certFault = _checkTsaCertUsage(certDer);
  if (certFault !== true) throw _err(certFault, "the TSA certificate does not satisfy RFC 3161 sec. 2.3 (" + certFault + "): a relying party would refuse every token signed under it");
  var certHashAlg = opts.certHashAlgorithm || "sha256";
  if (!NODE_DIGEST[guard.text.keyOf(certHashAlg)]) throw _err("tsp/unsupported-algorithm", "unsupported certHashAlgorithm " + guard.text.showValue(certHashAlg));

  var imprint = b.sequence([_hashAlgId(mi.hashAlgorithm), b.octetString(guard.bytes.source(mi.hashedMessage, TspError, "tsp/bad-input", "messageImprint.hashedMessage"))]);
  if (opts.genTime != null) guard.time.assertEncodable(opts.genTime, _err, "tsp/bad-input", "genTime");
  var genTime = guard.time.isDate(opts.genTime) ? opts.genTime : new Date();
  var serial = guard.range.authoredInteger(opts.serialNumber, _err, "tsp/bad-input", "serialNumber");
  /** @internal Sec. 2.4.2 lets genTime carry a fraction of a second, which the parser reads, so a
   *  Date's milliseconds reach the token rather than being dropped at the encoder. */
  var fields = [b.integer(1n), _policy(opts.policy), imprint, b.integer(serial), b.generalizedTime(genTime, { fractional: true })];
  if (opts.accuracy) guard.list.append(fields,_accuracy(opts.accuracy));
  if (opts.ordering === true) guard.list.append(fields,b.boolean(true));
  if (opts.nonce != null) guard.list.append(fields,b.integer(guard.range.authoredInteger(opts.nonce, _err, "tsp/bad-input", "nonce")));
  var tstInfo = b.sequence(fields);

  var signCert = { type: "signingCertificateV2", values: [_signingCertV2(certDer, certHashAlg)] };
  /** @internal Through the capture: assembled by a live `Array.prototype.concat`, the signed attribute
   *  set was that method's to choose, and the first entry is the signing-certificate attribute that
   *  binds the token to the certificate it names. A replacement could drop it. */
  var extra = intrinsic.concat([signCert], opts.additionalSignedAttributes || []);
  var signer = { cert: certDer, key: tsa && tsa.key, digestAlgorithm: opts.digestAlgorithm, pss: opts.pss };
  return cmsSign.sign(tstInfo, signer, {
    eContentType: "tSTInfo",
    additionalSignedAttributes: extra,
    sid: opts.sid,
    pem: opts.pem,
  });
}

var _ACCURACY_KEYS = intrinsic.assign(intrinsic.create(null), { seconds: 1, millis: 1, micros: 1 });

function _accuracy(a) {
  guard.identifier.assertKnownKeys(a, _ACCURACY_KEYS, _err, "tsp/bad-input", function (k) {
    return "unknown accuracy field " + JSON.stringify(k) + "; Accuracy is { seconds?, millis?, micros? }";
  });
  var f = [];
  var sec = a.seconds, mil = a.millis, mic = a.micros;
  if (sec != null) {
    if (typeof sec !== "number" && typeof sec !== "bigint") throw _err("tsp/bad-input", "Accuracy seconds must be a non-negative integer, got " + guard.text.showValue(sec));
    var s = intrinsic.Number(sec);
    if (!Number.isInteger(s) || s < 0 || s > 0x7fffffff) throw _err("tsp/bad-input", "Accuracy seconds must be a non-negative integer");
    guard.list.append(f,b.integer(BigInt(s)));
  }
  if (mil != null) guard.list.append(f,b.contextPrimitive(0, _subMilliBytes(mil, "millis")));
  if (mic != null) guard.list.append(f,b.contextPrimitive(1, _subMilliBytes(mic, "micros")));
  /** @internal Sec. 2.4.2 reads an absent field as zero, so an Accuracy naming none asserts a zero
   *  deviation; a caller with no accuracy to state omits the option instead. */
  if (!f.length) throw _err("tsp/bad-input", "accuracy must name at least one of seconds, millis, micros; omit it to make no accuracy claim (RFC 3161 sec. 2.4.2)");
  return b.sequence(f);
}
function _subMilliBytes(n, label) {
  if (typeof n !== "number" && typeof n !== "bigint") throw _err("tsp/bad-input", "Accuracy " + label + " must be an integer in 1..999 (RFC 3161 sec. 2.4.2), got " + guard.text.showValue(n));
  var v = intrinsic.Number(n);
  if (!Number.isInteger(v) || v < 1 || v > 999) throw _err("tsp/bad-input", "Accuracy " + label + " must be an integer in 1..999 (RFC 3161 sec. 2.4.2)");
  return b.integer(BigInt(v)).subarray(2);
}


var FAILINFO_BIT = intrinsic.assign(intrinsic.create(null), { badAlg: 0, badRequest: 2, badDataFormat: 5, timeNotAvailable: 14, unacceptedPolicy: 15, unacceptedExtension: 16, addInfoNotAvailable: 17, systemFailure: 25 });

function _failInfoBits(names) {
  if (!Array.isArray(names)) throw _err("tsp/bad-input", "failInfo must be an array of PKIFailureInfo names");
  /** @internal Mapped through the capped copy: the count is refused above the shared caller-list
   *  ceiling before any name is read, so a sparse array of length 2^32-1 is not walked. */
  var idxs = guard.list.copyMap(names, function (n) {
    var i = FAILINFO_BIT[guard.text.keyOf(n)];
    if (i == null) throw _err("tsp/bad-input", "unknown PKIFailureInfo name " + guard.text.showValue(n) + " (RFC 3161 sec. 2.4.2)");
    return i;
  }, undefined, _err, "tsp/bad-input", "failInfo");
  return b.namedBitString(idxs);
}

function _tokenDer(t) {
  if (guard.bytes.isByteSource(t)) { var u = guard.bytes.source(t, TspError, "tsp/bad-input", "the timeStampToken"); if (u[0] === 0x30) return u; }
  if (typeof t === "string") return schemaTsp.pemDecode(t);
  throw _err("tsp/bad-input", "the timeStampToken must be a DER BufferSource or a PEM string");
}

function _assertImprint(mi) {
  if (!mi.hashAlgorithm || !NODE_DIGEST[guard.text.keyOf(mi.hashAlgorithm)]) throw _err("tsp/unsupported-algorithm", "messageImprint.hashAlgorithm must be a supported hash name");
  if (!guard.bytes.isByteSource(mi.hashedMessage)) throw _err("tsp/bad-input", "messageImprint.hashedMessage must be a BufferSource");
  var hmLen = guard.bytes.source(mi.hashedMessage, TspError, "tsp/bad-input", "messageImprint.hashedMessage").length;
  if (hmLen !== HASH_LEN[mi.hashAlgorithm]) throw _err("tsp/bad-input", "messageImprint.hashedMessage length (" + hmLen + ") does not match the " + mi.hashAlgorithm + " digest length (" + HASH_LEN[mi.hashAlgorithm] + ")");
}

/**
 * @primitive  pki.tsp.request
 * @signature  pki.tsp.request(messageImprint, opts) -> Buffer|string
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.tsp.parseRequest, pki.tsp.sign
 *
 * Build an RFC 3161 `TimeStampReq` (sec. 2.4.1) over `messageImprint`
 * (`{ hashAlgorithm, hashedMessage }`, the same shape `pki.tsp.sign` takes). `version` is 1;
 * `certReq` is BOOLEAN DEFAULT FALSE, so it is emitted only when explicitly `true`. Returns DER
 * (or PEM when `opts.pem`).
 *
 * @opts  reqPolicy   The requested TSA policy (an OID name or dotted string).
 * @opts  nonce       A large random nonce (number/BigInt) the client checks the token echoes.
 * @opts  certReq     Whether the TSA should include its certificate in the token (boolean).
 * @opts  extensions  An array of encoded Extension DER buffers ([0] IMPLICIT Extensions).
 * @opts  pem         Return a PEM "TIMESTAMP REQUEST" string instead of DER (boolean).
 * @example
 *   var sha256Digest = Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello")));
 *   var req = pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: sha256Digest }, { nonce: 0x0102030405060708n, certReq: true });
 */
var _REQUEST_OPTS = intrinsic.assign(intrinsic.create(null), { reqPolicy: 1, nonce: 1, certReq: 1, extensions: 1, pem: 1 });

function request(messageImprint, opts) {
  opts = opts || intrinsic.create(null);
  if (typeof opts !== "object" || Buffer.isBuffer(opts)) throw _err("tsp/bad-input", "pki.tsp.request options must be an object");
  guard.identifier.assertKnownKeys(opts, _REQUEST_OPTS, _err, "tsp/bad-input", "pki.tsp.request has an unknown option ");
  var mi = messageImprint || intrinsic.create(null);
  if (mi && typeof mi === "object" && !Buffer.isBuffer(mi)) {
    guard.identifier.assertKnownKeys(mi, _IMPRINT_KEYS, _err, "tsp/bad-input", function (k) {
      return "unknown messageImprint field " + JSON.stringify(k) +
        " (the imprint is { hashAlgorithm, hashedMessage }; a request option belongs in the second argument)";
    });
  }
  _assertImprint(mi);
  var imprint = b.sequence([_hashAlgId(mi.hashAlgorithm), b.octetString(guard.bytes.source(mi.hashedMessage, TspError, "tsp/bad-input", "messageImprint.hashedMessage"))]);
  var fields = [b.integer(1n), imprint];
  if (opts.reqPolicy != null) guard.list.append(fields,_policy(opts.reqPolicy));
  if (opts.nonce != null) guard.list.append(fields,b.integer(guard.range.authoredInteger(opts.nonce, _err, "tsp/bad-input", "nonce")));
  if (opts.certReq != null && typeof opts.certReq !== "boolean") throw _err("tsp/bad-input", "certReq must be a boolean");
  if (opts.certReq === true) guard.list.append(fields,b.boolean(true));
  if (opts.extensions != null) {
    var extMessage = "extensions must be an array of encoded Extension DER buffers";
    if (!Array.isArray(opts.extensions)) throw _err("tsp/bad-input", extMessage);
    /** @internal One capped copy of the caller's list, tested and then encoded: its count is refused
     *  above the shared caller-list ceiling before any entry is read. */
    var extList = guard.list.snapshot(opts.extensions, _err, "tsp/bad-input", "extensions");
    if (!guard.list.allMatch(extList, function (e) { return guard.bytes.isByteSource(e); })) throw _err("tsp/bad-input", extMessage);
    var seenExt = intrinsic.create(null);
    var encoded = intrinsic.map(extList, function (e, i) {
      var der = guard.bytes.source(e, TspError, "tsp/bad-input", "an extension");
      _b.assertValidExtension(der, i);
      _b.assertPreEncodedNamesIssuable(der, i);
      var extnId = asn1.read.oid(asn1.decode(der).children[0]);
      if (seenExt[extnId]) throw _err("tsp/bad-input", "duplicate request extension " + extnId + " (RFC 5280 sec. 4.2)");
      seenExt[extnId] = true;
      return der;
    });
    if (encoded.length) guard.list.append(fields,b.contextConstructed(0, Buffer.concat(encoded)));
  }
  var der = b.sequence(fields);
  return opts.pem ? schemaTsp.pemEncode(der, "TIMESTAMP REQUEST") : der;
}

/**
 * @primitive  pki.tsp.parseRequest
 * @signature  pki.tsp.parseRequest(input) -> timeStampReq
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.tsp.request, pki.schema.tsp.parseRequest
 *
 * Parse a `TimeStampReq` (DER `Buffer` or PEM), the `pki.schema.tsp.parseRequest` decoder on the
 * `pki.tsp` namespace. Returns `{ version, messageImprint, reqPolicy, reqPolicyName, nonce,
 * nonceHex, certReq, extensions }`; a malformed structure throws a typed `TspError`.
 *
 * @example
 *   var der = pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { certReq: true });
 *   var req = pki.tsp.parseRequest(der);
 *   req.certReq;   // -> boolean
 */
function parseRequest(input) { return schemaTsp.parseRequest(input); }

/**
 * @primitive  pki.tsp.response
 * @signature  pki.tsp.response(token, opts) -> Buffer|string
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.tsp.parseResponse, pki.tsp.sign
 *
 * Build an RFC 3161 `TimeStampResp` (sec. 2.4.2): a `PKIStatusInfo` and, on success, the
 * `timeStampToken`. Pass a `token` (the CMS ContentInfo `pki.tsp.sign` produces) with the default
 * granted status, or build a rejection with `response(null, { status, failInfo, statusString })`.
 * The status-to-token coupling is enforced (granted 0/1 carries a token, any other status must not),
 * mirroring the parse-side gate. The response is read back through `pki.tsp.parseResponse` before
 * it is returned, and a token it refuses, such as one that is not a CMS SignedData or one followed by
 * trailing bytes, is refused with `tsp/bad-input`. Returns DER (or PEM when `opts.pem`).
 *
 * @opts  status        PKIStatus 0..5 (default 0 granted). granted(0)/grantedWithMods(1) carry a token.
 * @opts  failInfo      Array of PKIFailureInfo names (only on a status that carries no token): e.g. ["badAlg"].
 * @opts  statusString  Human-readable PKIFreeText (string or array of strings).
 * @opts  pem           Return a PEM "TIMESTAMP RESPONSE" string instead of DER (boolean).
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: key });
 *   var token = await pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello"))) },
 *     { cert: cert, key: key }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   var resp = pki.tsp.response(token, {});                                  // granted
 *   var rej  = pki.tsp.response(null, { status: 2, failInfo: ["badAlg"] });  // rejection
 */
var _RESPONSE_OPTS = intrinsic.assign(intrinsic.create(null), { status: 1, statusString: 1, failInfo: 1, pem: 1 });

function response(token, opts) {
  opts = opts || intrinsic.create(null);
  if (typeof opts !== "object" || Buffer.isBuffer(opts)) throw _err("tsp/bad-input", "pki.tsp.response options must be an object");
  guard.identifier.assertKnownKeys(opts, _RESPONSE_OPTS, _err, "tsp/bad-input", "pki.tsp.response has an unknown option ");
  var st = opts.status;
  if (st != null && typeof st !== "number" && typeof st !== "bigint") throw _err("tsp/bad-input", "PKIStatus must be an integer in 0..5 (RFC 3161 sec. 2.4.2), got " + guard.text.showValue(st));
  var status = st == null ? 0 : intrinsic.Number(st);
  if (!Number.isInteger(status) || status < 0 || status > 5) throw _err("tsp/bad-input", "PKIStatus must be an integer in 0..5 (RFC 3161 sec. 2.4.2)");
  var granted = status === 0 || status === 1;
  if (granted && token == null) throw _err("tsp/missing-token", "a granted TimeStampResp requires a timeStampToken (RFC 3161 sec. 2.4.2)");
  if (!granted && token != null) throw _err("tsp/unexpected-token", "a non-granted TimeStampResp must not carry a timeStampToken (RFC 3161 sec. 2.4.2)");
  var siFields = [b.integer(BigInt(status))];
  if (opts.statusString != null) {
    var texts = guard.list.copyMap(Array.isArray(opts.statusString) ? opts.statusString : [opts.statusString],
      function (t, i) {
        if (typeof t !== "string") throw _err("tsp/bad-input", "statusString[" + i + "] must be a string, got " + guard.text.showValue(t));
        return b.utf8(t);
      }, undefined, _err, "tsp/bad-input", "statusString");
    if (!texts.length) throw _err("tsp/bad-input", "statusString must carry at least one PKIFreeText element (RFC 4210 SEQUENCE SIZE 1..MAX)");
    guard.list.append(siFields,b.sequence(texts));
  }
  if (opts.failInfo != null) {
    if (granted) throw _err("tsp/unexpected-failinfo", "failInfo states why a request was rejected, and a granted TimeStampResp must not carry it (RFC 3161 sec. 2.4.2)");
    guard.list.append(siFields,_failInfoBits(opts.failInfo));
  }
  var respFields = [b.sequence(siFields)];
  if (token != null) guard.list.append(respFields, b.raw(_tokenDer(token)));
  var der = b.sequence(respFields);
  /** @internal The token is written as given, so the response is read back by the parser before it
   *  is returned: a token `pki.tsp.parseResponse` refuses is refused here. */
  try { schemaTsp.parse(der); }
  catch (e) {
    throw _err("tsp/bad-input", "the TimeStampResp built from this token does not read back through pki.tsp.parseResponse: " +
      guard.text.describeThrown(e), e);
  }
  return opts.pem ? schemaTsp.pemEncode(der, "TIMESTAMP RESPONSE") : der;
}

/**
 * @primitive  pki.tsp.parseResponse
 * @signature  pki.tsp.parseResponse(input) -> timeStampResp
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161
 * @related    pki.tsp.response, pki.schema.tsp.parse
 *
 * Parse a `TimeStampResp` (DER `Buffer` or PEM), the shipped `pki.schema.tsp.parse` decoder on
 * the `pki.tsp` namespace. Returns `{ status, statusString, failInfo, timeStampToken }` with the
 * status-to-token coupling enforced; a granted response's token is decoded via `parseToken`.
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
 *   var resp = pki.tsp.parseResponse(der);
 *   resp.timeStampToken.tstInfo.genTime;   // -> Date (on a granted response)
 */
function parseResponse(input) { return schemaTsp.parse(input); }


var _VERIFY_DIGEST = constants.NAMES.TIMESTAMP_IMPRINT_DIGESTS;
var _VERIFY_DIGEST_LEN = constants.NAMES.DIGEST_OCTETS;
/** @internal The digests admitted for an imprint that are not collision resistant, so a token under one
 *  binds nothing an attacker with a collision cannot move. They verify only under `allowWeakDigests`. */
var _WEAK_IMPRINT_DIGEST = constants.NAMES.WEAK_DIGESTS;

function _imprintMatches(mi, data, allowWeakDigests) {
  var name = mi.hashAlgorithm && mi.hashAlgorithm.name;
  var nodeAlg = (name && intrinsic.hasOwn(_VERIFY_DIGEST, name)) ? _VERIFY_DIGEST[name] : null;
  if (!nodeAlg) return "tsp/unsupported-algorithm";
  /** @internal The identifier is held to its own encoding as well as to its name. A digest
   *  AlgorithmIdentifier carries absent or DER NULL parameters (RFC 5754 clause 2), and the ANY
   *  field reaches here unvalidated from the generic PKIX decoder, so an imprint naming sha256
   *  beside arbitrary bytes would otherwise be hashed as a well-formed one. */
  if (!guard.der.paramsAbsentOrNull(mi.hashAlgorithm.parameters)) return "tsp/unsupported-algorithm";
  /** @internal The imprint is the ONLY thing binding a token to the data it timestamps, so the digest
   *  that computes it carries the whole binding and a collision in it substitutes the data under a
   *  genuine token. `allowWeakDigests` used to reach only the token's own signature digest, through
   *  `cmsVerify.verify`, so a SHA-1 imprint verified under every setting of it including `false`.
   *  NO FETCHED CLAUSE FORBIDS SHA-1 HERE: the one quoted algorithm prohibition is EN 319 122-1 clause
   *  6.2.1 on MD5. Refusing it by default is this toolkit's posture, matching what `pki.cms.verify`
   *  already does with a signature digest, and the opt-in is the same option an archived token needs. */
  if (!allowWeakDigests && intrinsic.hasOwn(_WEAK_IMPRINT_DIGEST, name)) return "tsp/weak-digest";
  var wantLen = _VERIFY_DIGEST_LEN[name];
  /** @internal An imprint whose length is not the output length of the algorithm it names cannot be
   *  a digest under that algorithm, which is a different fault from a digest that covers other
   *  bytes, and it gets a code of its own: the first says the token is malformed, the second that it
   *  is well formed and stamps something else (RFC 3161 sec. 2.4.2). */
  if (mi.hashedMessage.length !== wantLen) return "tsp/imprint-length";
  var actual;
  if (guard.bytes.isByteSource(data)) {
    var dataBytes = guard.bytes.source(data, TspError, "tsp/bad-input", "data");
    actual = guard.crypto.digest(nodeAlg, dataBytes);
  } else if (data && typeof data === "object" && guard.bytes.isByteSource(data.hashedMessage)) {
    if (data.hashAlgorithm !== name) return "tsp/imprint-mismatch";
    var dhmLen = guard.bytes.source(data.hashedMessage, TspError, "tsp/bad-input", "precomputed imprint hashedMessage").length;
    if (dhmLen !== wantLen) throw _err("tsp/bad-input", "precomputed imprint hashedMessage length (" + dhmLen + ") does not match the " + name + " digest length (" + wantLen + ")");
    actual = guard.bytes.source(data.hashedMessage, TspError, "tsp/bad-input", "precomputed imprint hashedMessage");
  } else {
    throw _err("tsp/bad-input", "pki.tsp.verify data must be a Buffer or a { hashAlgorithm, hashedMessage } imprint");
  }
  return _compare(actual, _bufferFrom(mi.hashedMessage)) === 0 ? true : "tsp/imprint-mismatch";
}

/** @internal An ESSCertID v1 carries NO hashAlgorithm field: it is SHA-1 by definition (RFC 2634
 *  sec. 5.4.1), and EN 319 122-1 clause 5.2.2.2 says the v1 attribute "shall be used if the SHA-1 hash
 *  algorithm is used", so these tokens exist. The reader therefore reports SHA-1 as WEAK rather than as
 *  unsupported, which is a different refusal: the algorithm is known and the binding is deliberately
 *  weak, where an ESSCertIDv2 naming an OID this build does not know carries one that genuinely cannot
 *  be computed. Which of the two a caller refuses on is the caller's policy, applied below. */

function _checkCertBinding(signerInfo, tsaCertDer) {
  var facts = smime.certBindingFacts((signerInfo && signerInfo.signedAttrs) || [], tsaCertDer);
  if (!facts.present) return "tsp/missing-signing-certificate";
  /** @internal A v2 binding supersedes a v1 one (RFC 5035), and that is why the verdict rests on the v2
   *  where there is one. But the v1 attribute does not stop existing: a token carrying both used to be
   *  checked against the v2 alone, so one naming the real signer in v2 and a DIFFERENT certificate in v1
   *  verified, and a legacy verifier reading only v1 resolves a certificate this one never checked. Both
   *  sit in signedAttrs, so the TSA signed the contradiction. One structure making two incompatible
   *  claims about one fact is refused rather than resolved in favor of whichever attribute a reader
   *  prefers. Which attribute is `chosen` and which is `superseded` is decided over EVERY binding
   *  attribute rather than the first of each type, because signedAttrs is a DER SET OF and a hostile
   *  producer picks the order through the encodings.
   *  THE SHA-1 ON A SUPERSEDED ATTRIBUTE PINS NOTHING. It detects a disagreement, while the binding the
   *  verdict rests on is the v2 one. A collision would let a disagreeing v1 pass for an agreeing one,
   *  which costs an attacker the refusal and gains them nothing: the certificate the token is held to is
   *  the one v2 names, under its own digest. */
  for (var k = 0; k < facts.superseded.length; k++) {
    var altCode = _bindingClaimCode(facts.superseded[k]);
    if (altCode !== true) return altCode;
  }
  var read = facts.chosen;
  if (!read.readable) return "tsp/bad-signing-certificate";
  if (!read.supported) return "tsp/unsupported-algorithm";
  /** @internal The refusal of a weak binding stands whatever `allowWeakDigests` says, because a binding
   *  is not the archived-signature case the option exists for. Whether it should follow the imprint and
   *  become an opt-in is a posture question, and the refusal was pinned deliberately, so it is left as
   *  it was. */
  if (read.weak) return "tsp/weak-digest";
  return _bindingClaimCode(read);
}

/** @internal The refusal one binding attribute's claims earn, in the order the claims are decided:
 *  an attribute that does not decode, then a digest this build does not bind with, then the hash,
 *  then the certificate the issuer and serial would be read off, then those two. The hash is
 *  compared before the certificate is parsed, because a hash that disagrees is a mismatch whatever
 *  the certificate turns out to be. The weak-digest refusal is the caller's, since it applies to the
 *  attribute the verdict rests on and not to one read only for agreement. */
function _bindingClaimCode(e) {
  if (!e.readable) return "tsp/bad-signing-certificate";
  if (!e.supported) return "tsp/unsupported-algorithm";
  if (e.matches !== true) return "tsp/cert-binding-mismatch";
  if (e.certUnreadable) return "tsp/bad-signing-certificate";
  if (e.issuerSerialMatches === false) return "tsp/cert-binding-mismatch";
  return true;
}

function _checkTsaCertUsage(tsaCertDer) {
  var cert;
  try { cert = pkiX509.parse(tsaCertDer); }
  catch (_e) { return "tsp/bad-tsa-certificate"; }
  var exts = (cert.extensions || []).filter(function (e) { return e.oid === O("extKeyUsage"); });
  if (exts.length !== 1) return "tsp/bad-eku";
  if (!exts[0].critical) return "tsp/eku-not-critical";
  /** @internal Read through the shared decoder, which is where the sec. 4.2.1.12 rules live: an
   * ExtKeyUsage carries at least one KeyPurposeId. Reading the SEQUENCE here instead called an
   * empty one well-formed and then reported it as the wrong PURPOSE, so the same class of fault
   * answered with a different code here than at every other consumer of this extension. */
  var purposes;
  try { purposes = _EXT_DECODERS[O("extKeyUsage")](exts[0].value); }
  catch (_e) { return "tsp/bad-eku"; }   // allow:swallow-unverified this verb answers with a code rather than throwing, and every malformed shape is the one code
  if (purposes.length !== 1 || purposes[0] !== O("timeStamping")) return "tsp/eku-not-exclusive";
  var ku;
  try { ku = pkix.keyUsageOf(_NS, cert, _err, "tsp/bad-key-usage", "TSA certificate"); }
  catch (_e) { return "tsp/bad-key-usage"; }
  if (ku && !ku.digitalSignature && !ku.nonRepudiation) return "tsp/bad-key-usage";
  return true;
}

function _tsaMatchesCert(tsaBytes, signerCert) {
  var gn;
  try { gn = schemaTsp.decodeGeneralName(tsaBytes); }
  catch (_e) { return false; }
  if (gn.tagNumber === 4 && gn.value && guard.name.dnEqual(gn.value.rdns, signerCert.subject.rdns, _err, "tsp/tsa-mismatch", "the TSA subject")) return true;
  var sanExt = (signerCert.extensions || []).filter(function (e) { return e.oid === O("subjectAltName"); })[0];
  if (sanExt) {
    /** @internal Gated by the shared decoder before the comparison, so a SAN this toolkit refuses
     * everywhere else cannot be a source of identity here. The match itself stays a comparison of
     * the encoded GeneralName bytes, which is what "the token names this TSA" means: the name in
     * the token and the name in the certificate have to be the same name, not merely names that
     * decode alike. */
    var names;
    try { names = _EXT_DECODERS[O("subjectAltName")](sanExt.value).names || []; }
    catch (_e) { return false; }   // allow:swallow-unverified a SAN that does not decode names no TSA, which is what this verb answers
    for (var i = 0; i < names.length; i++) {
      if (names[i].bytes && names[i].bytes.equals(tsaBytes)) return true;
    }
  }
  return false;
}

var MAX_TSA_CHAINS = 32;

function _buildTsaChains(leaf, pool) {
  var chains = [];
  function dfs(current, acc, used) {
    if (chains.length >= MAX_TSA_CHAINS) return;
    guard.list.append(chains, acc.slice());
    for (var i = 0; i < pool.length && chains.length < MAX_TSA_CHAINS; i++) {
      if (used[i]) continue;
      if (pool[i].serialNumberHex === current.serialNumberHex && guard.name.dnEqual(pool[i].issuer.rdns, current.issuer.rdns, _err, "tsp/bad-tsa-certificate", "the TSA certificate issuer")) continue;
      if (guard.name.dnEqual(pool[i].subject.rdns, current.issuer.rdns, _err, "tsp/bad-tsa-certificate", "the TSA certificate subject")) {
        used[i] = true; guard.list.append(acc, pool[i]);
        dfs(pool[i], acc, used);
        _pop(acc); used[i] = false;
      }
    }
  }
  dfs(leaf, [leaf], []);
  return chains.map(function (c) { return _reverse(_arrSlice(c)); }).sort(function (a, b) { return b.length - a.length; });
}

/**
 * @primitive  pki.tsp.verify
 * @signature  pki.tsp.verify(token, data, opts) -> Promise<result>
 * @since      0.2.19
 * @status     stable
 * @spec       RFC 3161, RFC 5816
 * @related    pki.tsp.sign, pki.cms.verify, pki.path.validate
 *
 * Verify an RFC 3161 TimeStampToken against the data it should cover. `token` is the token DER /
 * PEM, never a parsed object: every checked field is read from the CMS-verified eContent, so a
 * mutated parsed structure cannot desynchronize the checks from the signed bytes. `data` is the
 * original bytes (hashed under the token's messageImprint algorithm) or a precomputed
 * `{ hashAlgorithm, hashedMessage }`. Returns `{ valid, trusted, revocationChecked,
 * anchorConstraints, genTime, accuracy, serialNumber,
 * serialNumberHex, policy, policyName, nonce, tsa, tstInfo, signer, code?, reason? }`. `valid` is true only
 * when the CMS signature, the imprint match, the eContentType, the ESSCertID(V2) binding, the
 * RFC 3161 sec. 2.3 critical single-`timeStamping` extendedKeyUsage rule, the requested nonce (when
 * supplied), and, when `trustAnchors` is supplied, the full out-of-path TSA-cert path
 * validation all pass. A conformance / trust failure of a well-formed token is a
 * `{ valid:false, code }` verdict; malformed or config input throws a typed `TspError`.
 *
 * `trusted` is the second claim and is kept apart from the first. `valid` says the token's
 * signature and structural bindings hold; `trusted` says the timestamp authority chained to an
 * anchor this caller named. Without `trustAnchors` there is nothing to chain to and `trusted` is
 * `false`: every branch, refusing and accepting alike, carries the field with a definite
 * value. A timestamp is archived precisely to be re-read years later, and one boolean
 * cannot answer both questions then.
 *
 * `revocationChecked` is the third claim, for the same reason. Revocation runs only when a
 * `revocationChecker` is supplied. Without a field naming which happened, a `trusted` token whose
 * TSA was never checked against a CRL or an OCSP responder reads identically to one established
 * un-revoked. It is `false` whenever no path ran at all. `anchorConstraints` carries whatever the anchor
 * itself constrained, from `pki.path.validate`.
 *
 * @opts  trustAnchors  Anchor `{ name, publicKey, algorithm }`, or a non-empty array of them. Runs
 *                       `pki.path.validate` on the TSA certificate chain from the token's certificates
 *                       (validity at genTime, requiredEku timeStamping, and revocation when a
 *                       `revocationChecker` is supplied, with `revocationChecked` reporting which),
 *                       so a TSA under an intermediate CA validates, not only one directly under
 *                       the anchor. Omit to verify signature + imprint + binding + EKU only and
 *                       anchor the cert yourself.
 * @opts  nonce         Require the token's TSTInfo.nonce to equal this (a number/BigInt).
 * @opts  reqPolicy     Require the token's policy to equal this (an OID name or dotted string).
 * @opts  certs         Out-of-band TSA certificates (an array of DER `Buffer`s) added to the signer
 *                      candidates and the path pool, so a cert-less token (the TSA omits its
 *                      certificate when `certReq` was false) and an intermediate absent from the
 *                      token can still verify and chain.
 * @opts  revocationChecker  Passed through to `pki.path.validate`.
 * @opts  distrustedKeys  SHA-256 digests of SubjectPublicKeyInfo DER (64 hexadecimal characters or
 *                      32 bytes each, see `pki.trust.spkiDigest`). A listed key on the TSA chain,
 *                      the anchor included, fails the token with `tsp/untrusted-tsa`.
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var signerKeyPkcs8 = await pki.key.export(pair.privateKey);
 *   var signerCertDer = await pki.x509.sign({ subject: "Example TSA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["timeStamping"], extendedKeyUsageCritical: true } },
 *     { key: signerKeyPkcs8 });
 *   var sha256Digest = Buffer.from(await pki.webcrypto.subtle.digest("SHA-256", Buffer.from("hello")));
 *   var imprint = { hashAlgorithm: "sha256", hashedMessage: sha256Digest };
 *   var token = await pki.tsp.sign(imprint, { cert: signerCertDer, key: signerKeyPkcs8 }, { policy: "1.3.6.1.4.1.1", serialNumber: 1 });
 *   var res = await pki.tsp.verify(token, Buffer.from("hello"), {});
 *   res.valid;     // boolean; pass opts.trustAnchors to also chain the TSA cert to a root
 *   res.genTime;   // Date, read from the verified eContent
 */
var _VERIFY_OPTS = intrinsic.assign(intrinsic.create(null), { certs: 1, trustAnchors: 1, nonce: 1, reqPolicy: 1, revocationChecker: 1, allowWeakDigests: 1, distrustedKeys: 1 });

function _anyCritical(extensions) {
  return guard.list.anyMatches(extensions, function (e) { return !!e && !!e.critical; });
}

/** @internal A caller's trust anchors, one entry or a list, copied one entry at a time. Bytes are
 *  refused above the parser input cap before they are copied, and parsed before the next slot is
 *  read, a PEM string or a parsed certificate is kept, and any other object is an anchor tuple
 *  handed to the path engine's conversion, whose result holds its own copies. */
function _ownTrustAnchors(v) {
  function own(a, where) {
    if (guard.bytes.isByteSource(a)) {
      var der = guard.bytes.snapshotParserInput(a, _err, "tsp/bad-input", where);
      try { return pkiX509.parse(der); }
      catch (e) { throw _err("tsp/bad-input", where + " is not an X.509 certificate", e); }
    }
    if (a === null || typeof a !== "object" || guard.parsed.isRecorded(a)) return a;
    return pathValidate.anchorFromCert(a);
  }
  if (!intrinsic.isArray(v)) return own(v, "pki.tsp.verify opts.trustAnchors");
  return guard.list.copyMap(v, function (a, i) { return own(a, "pki.tsp.verify opts.trustAnchors[" + i + "]"); },
    undefined, _err, "tsp/bad-input", "pki.tsp.verify opts.trustAnchors");
}

async function verify(token, data, opts) {
  opts = opts || intrinsic.create(null);
  if (typeof opts !== "object" || Buffer.isBuffer(opts)) throw _err("tsp/bad-input", "pki.tsp.verify options must be an object");
  guard.identifier.assertKnownKeys(opts, _VERIFY_OPTS, _err, "tsp/bad-input",
    "pki.tsp.verify has an unknown option (the anchor option is `trustAnchors`) ");
  /** @internal Every option is taken once, here, and each pass below reads that copy. A token is
   * examined in several passes: the signature over it, then the chain from the signer to the
   * caller's anchors. An option left on the caller's object is read again by each, and an option
   * reached through an accessor answers each read separately, so the certificates that verified the
   * signature need not be the certificates the chain was built from. */
  opts = guard.identifier.snapshotOptions(opts, _VERIFY_OPTS);
  if (opts.certs != null) {
    var certsMessage = "pki.tsp.verify opts.certs must be an array of DER certificate Buffers";
    if (!Array.isArray(opts.certs)) throw _err("tsp/bad-input", certsMessage);
    /** @internal Replaced by one capped copy, so the type test and both later readers walk the same
     *  entries and a count above the shared caller-list ceiling is refused before any is read. Each
     *  certificate is refused above the parser input cap before it is copied, and copied and parsed
     *  before the next slot is read: a malformed or oversized entry is refused before a later entry is
     *  copied, and a later slot's accessor that overwrites an earlier certificate's buffer runs after
     *  that certificate was copied. */
    opts.certs = guard.list.copyMap(opts.certs, function (c, i) {
      if (!guard.bytes.isByteSource(c)) throw _err("tsp/bad-input", certsMessage);
      var where = "pki.tsp.verify opts.certs[" + i + "]";
      var der = guard.bytes.snapshotParserInput(c, _err, "tsp/bad-input", where);
      try { pkiX509.parse(der); }
      catch (e) { throw _err("tsp/bad-input", where + " is not an X.509 certificate", e); }
      return der;
    }, undefined, _err, "tsp/bad-input", "pki.tsp.verify opts.certs");
  }
  /** @internal Typed here, ahead of the path step, whose throws all become `tsp/untrusted-tsa`. */
  var distrustedKeys = guard.distrust.keys(opts.distrustedKeys, _err, "tsp/bad-input", "pki.tsp.verify opts.distrustedKeys");
  /** @internal The anchors are copied now, before the signature check awaits. Certificate bytes are
   *  copied, and an anchor tuple is replaced by the anchor the path engine builds from it, which holds
   *  its own copy of the key, name and constraints. An anchor that cannot be copied is reported by the
   *  path step as `tsp/untrusted-tsa`, as an anchor the path engine refuses is. */
  var anchorsGiven = !!opts.trustAnchors, ownAnchors = null, anchorFault = null;
  if (anchorsGiven) {
    try { ownAnchors = _ownTrustAnchors(opts.trustAnchors); }
    catch (e) { anchorFault = e; }
  }
  var tokenDer = _tokenDer(token);
  var parsed = schemaTsp.parseToken(tokenDer);
  var tst = parsed.tstInfo;
  var revocationChecked = false;
  var anchorConstraints = null;
  function fail(code, reason) {
    return guard.verdict.of({ valid: false, trusted: false, revocationChecked: revocationChecked, anchorConstraints: anchorConstraints, code: code, reason: reason || null, genTime: tst.genTime, accuracy: tst.accuracy, serialNumber: tst.serialNumber, serialNumberHex: tst.serialNumberHex, policy: tst.policy, policyName: tst.policyName, nonce: tst.nonce, tsa: tst.tsa, tstInfo: tst, signer: null });
  }
  var cmsRes = await cmsVerify.verify(tokenDer, { certs: opts.certs, allowWeakDigests: opts.allowWeakDigests === true });
  var signer = cmsRes.signers[0];
  if (!cmsRes.valid) return fail("tsp/bad-signature", signer && (signer.code || signer.message));
  var tsaCertDer = signer && signer.cert;
  if (!tsaCertDer) return fail("tsp/bad-signature", "the TSA signer certificate was not found");
  var mi = _imprintMatches(tst.messageImprint, data, opts.allowWeakDigests === true);
  if (mi !== true) return fail(mi);
  if (opts.nonce != null) {
    var wantNonce = guard.range.authoredInteger(opts.nonce, _err, "tsp/bad-input", "opts.nonce");
    if (tst.nonce == null || tst.nonce !== wantNonce) return fail("tsp/nonce-mismatch");
  }
  if (opts.reqPolicy != null) {
    var wantPolicy = oid.isDottedDecimal(opts.reqPolicy) ? opts.reqPolicy : O(opts.reqPolicy);
    if (tst.policy !== wantPolicy) return fail("tsp/policy-mismatch");
  }
  if (tst.extensions && _anyCritical(tst.extensions)) {
    return fail("tsp/unknown-critical-extension");
  }
  var bind = _checkCertBinding(parsed.signerInfo, tsaCertDer);
  if (bind !== true) return fail(bind);
  var usage = _checkTsaCertUsage(tsaCertDer);
  if (usage !== true) return fail(usage);
  if (tst.tsa) {
    var sc;
    try { sc = pkiX509.parse(tsaCertDer); }
    catch (_e) { return fail("tsp/bad-tsa-certificate"); }
    if (!_tsaMatchesCert(tst.tsa.bytes, sc)) return fail("tsp/tsa-mismatch");
  }
  var trusted = false;
  if (anchorsGiven) {
    var pathRes = null;
    var floorT = tst.genTime;
    var ceilAt = guard.time.ceilInstantOf(floorT, tst.genTimeFraction);
    var ceilT = ceilAt === guard.time.instantOf(floorT) ? floorT : new Date(ceilAt);
    try {
      if (anchorFault !== null) throw anchorFault;
      var pool = (parsed.certificates || []).filter(function (c) { return c.tagClass === "universal"; }).map(function (c) { return pkiX509.parse(c.bytes); });
      (opts.certs || []).forEach(function (c) { guard.list.append(pool, pkiX509.parse(c)); });
      async function validateAt(chain, when) {
        var res = await pathValidate.validate(chain, {
          time: when, trustAnchors: ownAnchors, requiredEku: ["timeStamping"], checkPurpose: "timeStamping", revocationChecker: opts.revocationChecker,
          distrustedKeys: distrustedKeys,
        });
        if (_moreEstablished(res.revocationChecked, revocationChecked)) revocationChecked = res.revocationChecked;
        if (anchorConstraints == null && res.anchorConstraints != null) anchorConstraints = res.anchorConstraints;
        return res;
      }
      var chains = _buildTsaChains(pkiX509.parse(tsaCertDer), pool);
      for (var ci = 0; ci < chains.length && !(pathRes && pathRes.valid); ci++) {
        pathRes = await validateAt(chains[ci], floorT);
        if (pathRes.valid && ceilT !== floorT) pathRes = await validateAt(chains[ci], ceilT);
      }
    } catch (e) { return fail("tsp/untrusted-tsa", (e && e.message) || String(e)); }
    if (!pathRes || !pathRes.valid) return fail("tsp/untrusted-tsa", "the TSA certificate did not validate to the trust anchor at genTime");
    revocationChecked = pathRes.revocationChecked;
    anchorConstraints = pathRes.anchorConstraints;
    trusted = true;
  }
  return guard.verdict.of({
    valid: true, trusted: trusted, revocationChecked: revocationChecked, anchorConstraints: anchorConstraints,
    genTime: tst.genTime, accuracy: tst.accuracy,
    serialNumber: tst.serialNumber, serialNumberHex: tst.serialNumberHex,
    policy: tst.policy, policyName: tst.policyName, nonce: tst.nonce, tsa: tst.tsa,
    tstInfo: tst, signer: { cert: tsaCertDer, sid: signer.sid },
  });
}

module.exports = intrinsic.freeze({ sign: sign, request: request, parseRequest: parseRequest, response: response, parseResponse: parseResponse, verify: verify });
