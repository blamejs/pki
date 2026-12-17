// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.est
 * @nav        Schema
 * @title      EST
 * @fullname   EST (Enrollment over Secure Transport, RFC 7030)
 * @order      190
 * @slug       est
 *
 * @intro
 *   Enrollment over Secure Transport (RFC 7030, updated by RFC 8951 and RFC 9908).
 *   The network verbs (`cacerts`, `simpleenroll`, `simplereenroll`) run the thin
 *   RFC 7030 client: they compose the codecs below over the shared `pki.transport`
 *   (a caller MAY inject `opts.transport`; the default is a fail-closed
 *   `pki.transport.https`). This module opens no socket itself: the sole socket
 *   choke point is `pki.transport`, so the verbs stay a thin, fail-closed shell:
 *   https-only (`est/insecure-url`), an explicit trust anchor required
 *   (`est/no-trust-anchors`), same-origin redirects followed but a downgrade / loop
 *   refused, a 202 Retry-After SURFACED and never slept, HTTP Basic or Digest answered
 *   only after the transport authenticated the server, and the issued certificate chosen
 *   by public-key match. Under them sit the transport-agnostic codecs, validators, and
 *   request builders over the shipped CMS / CSR / PKCS#8 / X.509 parsers:
 *   `transferDecode` / `transferEncode` are the RFC 8951
 *   sec. 3 base64 transfer codec (RFC 4648, and deliberately blind to any
 *   Content-Transfer-Encoding header, per errata 5904/5107); `splitMultipartMixed`
 *   is the /serverkeygen `multipart/mixed` splitter; `parseCertsOnly` validates a
 *   certs-only Simple PKI Response (RFC 5272 sec. 4.1) over `cms.parse` output;
 *   `parseServerKeygenResponse` dispatches the two-part key + certificate
 *   response with recipient-arm coherence; `classifyResponse` is the HTTP status
 *   / content-type / Retry-After state machine (202 accepted-not-ready surfaces
 *   `retryAfterSeconds`, never an internal sleep; 204/404 on /csrattrs is a
 *   "none available" verdict, not an error). The builders assemble the CSR
 *   attributes EST adds: a channel-binding challengePassword, the
 *   out-of-band-key identifiers, SMIMECapabilities, and the RFC 9908
 *   template-priority enroll plan.
 *
 *   Altitude matches the toolkit: structural validation, no crypto verdicts.
 *   Certificates come back raw and unordered ("Clients MUST NOT assume the
 *   certificates are in any order", RFC 5272 sec. 4.1), so `findIssuedCert` picks
 *   the issued certificate by a public-key match, never a positional guess. The
 *   serverkeygen encrypted-key part's EnvelopedData is surfaced structurally
 *   (ciphertext raw, decryption external). A /fullcmc response is classified:
 *   a 200 may carry either arm RFC 7030 sec. 4.3.2 permits (`certs-only` or
 *   `CMC-response`), and a 404 or 501 is the distinct `not-implemented`
 *   verdict, meaning this service is absent, not that the transport faulted. Reading the
 *   CMC message itself is the CMC module's job. DER-only where DER,
 *   fail-closed everywhere.
 *
 * @card
 *   EST (RFC 7030 / 8951 / 9908) client: the cacerts / simpleenroll / simplereenroll
 *   verbs over the shared pki.transport, plus the codecs they compose: base64 transfer,
 *   multipart splitter, certs-only + serverkeygen validators over CMS, the
 *   enroll-attribute builders, and the HTTP response classifier. Fail-closed.
 */

var asn1 = require("./asn1-der");
var oid = require("./oid");
var constants = require("./constants");
var cms = require("./schema-cms");
var x509 = require("./schema-x509");
var pkcs8 = require("./schema-pkcs8");
var key = require("./key");
var csr = require("./schema-csr");
var csrattrsFmt = require("./schema-csrattrs");
var cmcVerify = require("./cmc-verify");
var cmcFmt = require("./schema-cmc");
var OID_CMC_TRANSACTION_ID = oid.byName("id-cmc-transactionId");
var OID_CMC_SENDER_NONCE = oid.byName("id-cmc-senderNonce");
var OID_CMC_DATA_RETURN = oid.byName("id-cmc-dataReturn");
var crmfFmt = require("./schema-crmf");
var pkiBuild = require("./pki-build");
var frameworkError = require("./framework-error");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
/** @internal The append every list here is built with: `push` stores at the index and a store
 *  consults a setter inherited there, which takes the element being appended. */
var _push = intrinsic.append;
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _toLowerCase = intrinsic.uncurry(String.prototype.toLowerCase);
var _estTrim = intrinsic.uncurry(String.prototype.trim);
var _estCharAt = intrinsic.uncurry(String.prototype.charAt);
var _estIndexOf = intrinsic.stringIndexOf;
/** @internal Each verb gates its body on a resolved promise and returns its refusals as rejected ones,
 *  and both build from the RECEIVER, so reading the global binding at the call decides whether the body
 *  runs and whether a refusal stays a refusal. Taken at load. */
var _Promise = intrinsic.Promise;
/** @internal The URL parser, taken at load: what it returns names the host an enrollment request goes
 *  to, and a redirect is resolved against the current operation URL with it. The conversion the parser
 *  is handed is taken with it, since a replacement answers with a host of its own. */
var _URL = intrinsic.URL;
var _stringOf = intrinsic.String;
/** @internal And the accessors its result is read through: capturing the constructor does not capture
 *  the prototype the value reads its parts off, and each part here decides something, the scheme
 *  whether the request is allowed, the origin whether credentials may still be sent after a redirect. */
var _urlHref = intrinsic.urlHref;
var _urlOrigin = intrinsic.urlOrigin;
var _urlProtocol = intrinsic.urlProtocol;
var _urlPathname = intrinsic.urlPathname;
var _urlSearch = intrinsic.urlSearch;
var _urlHash = intrinsic.urlHash;
var _promiseResolve = intrinsic.uncurry(intrinsic.promiseResolve);
var _promiseReject = intrinsic.uncurry(intrinsic.promiseReject);
var pkix = require("./schema-pkix");
var _hasOwn = intrinsic.hasOwn;
var httpTransport = require("./http-transport");
var httpDigest = require("./http-digest");
var retryAfter = require("./http-retry-after");

var EstError = frameworkError.EstError;
function E(code, message, cause) { return new EstError(code, message, cause); }
var ID_SIGNED_DATA = oid.byName("signedData");
var OID_CHALLENGE_PASSWORD = oid.byName("challengePassword");
var OID_DECRYPT_KEY_ID = oid.byName("decryptKeyID");

var _DIGITS_TABLE = pkix.charTable("0123456789");
var _LABEL_TABLE = pkix.charTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-");

function _stripTrailingSlashEnd(s) { var end = s.length; while (end > 0 && _charCodeAt(s, end - 1) === 0x2f) end -= 1; return end; }
var OID_ASYMM_DECRYPT_KEY_ID = oid.byName("asymmDecryptKeyID");
var OID_SMIME_CAPABILITIES = oid.byName("smimeCapabilities");
var OID_TEMPLATE = oid.byName("certificationRequestInfoTemplate");

var OPERATIONS = ["cacerts", "simpleenroll", "simplereenroll", "fullcmc", "serverkeygen", "csrattrs"];

var CLIENT_OPTS = intrinsic.assign(intrinsic.create(null), {
  transport: 1, tls: 1, label: 1, timeout: 1, maxResponseBytes: 1, maxRedirects: 1, now: 1,
  auth: 1, username: 1, password: 1, allowCrossOriginRedirect: 1, proxy: 1,
});
function _withClient(extra) {
  var out = intrinsic.create(null);
  Object.keys(CLIENT_OPTS).forEach(function (k) { out[k] = 1; });
  var en = guard.identifier.optionNames(extra);
  for (var ei = 0; ei < en.length; ei++) out[en[ei]] = 1;
  return out;
}
var CACERTS_OPTS = _withClient(null);
var SIMPLEENROLL_OPTS = _withClient({ strict: 1 });
var SIMPLEREENROLL_OPTS = _withClient({ strict: 1, oldCert: 1 });
var SERVERKEYGEN_OPTS = _withClient({
  requestedEncryption: 1, expectedRecipientKeyId: 1, expectedRecipientIssuerSerial: 1,
});
var CSRATTRS_OPTS = _withClient(null);
var FULLCMC_OPTS = _withClient({
  transactionId: 1, senderNonce: 1, dataReturn: 1,
  responderCerts: 1, responseRecipient: 1, allowUnverifiedResponse: 1, allowUnboundResponse: 1,
});
var CLASSIFY_OPTS = intrinsic.assign(intrinsic.create(null), { op: 1, now: 1 });
var PATHS_OPTS = intrinsic.assign(intrinsic.create(null), { label: 1 });
var PARSE_SERVERKEYGEN_OPTS = intrinsic.assign(intrinsic.create(null), {
  requestedEncryption: 1, expectedRecipientKeyId: 1, expectedRecipientKind: 1,
  expectedRecipientIssuerSerial: 1,
});

var TRANSPORT_SHAPE = "(request) => Promise<{ status, headers, body }>";

/** @internal Refused at the door, before any payload work, and again where the value is used. The
 * checked value is RETURNED and it is that one the caller uses: reading the option again would ask
 * a second time, and an accessor can answer differently on each read, so a value that passed here
 * need not be the value that gets called. */
function _assertTransport(opts) {
  return guard.identifier.assertCallableOption(opts, "transport", E, "est/bad-input", "opts.transport", TRANSPORT_SHAPE);
}

/** @internal Settled first, as the sibling clients do: an options object whose reads change what it
 * carries is refused here rather than answering one way to the check and another to the use, which
 * is how a transport that passed could be replaced before it is called. */
function _knownOpts(opts, known, verb) {
  var settled = guard.identifier.optionsObject(opts, E, "est/bad-input", "pki.est." + verb + " options");
  guard.identifier.assertKnownKeys(settled, known, E, "est/bad-input", function (k) {
    return "unknown option " + JSON.stringify(k) + " for pki.est." + verb + " -- accepted: " +
      Object.keys(known).sort().join(", ");
  });
  _assertTransport(settled);
  /** @internal The two switches these verbs document, typed here because this is the one door every
   * one of them passes through and it runs before any request goes out. Both are read further down
   * by truthiness: `allowCrossOriginRedirect: "false"` is truthy, so it ALLOWED the cross-origin
   * redirect on an unsafe method that the check exists to refuse (sec. 3.2.1), and
   * `requestedEncryption: "false"` is read as "encryption was requested", which skips the
   * sec. 4.4.2 check that an encrypted key part was advertised. A verb that does not accept one of
   * them never sees a value for it. */
  guard.identifier.booleanOption(settled.allowCrossOriginRedirect, E, "est/bad-input",
    "pki.est." + verb + " opts.allowCrossOriginRedirect");
  guard.identifier.booleanOption(settled.requestedEncryption, E, "est/bad-input",
    "pki.est." + verb + " opts.requestedEncryption");
  /** @internal `strict` is read by truthiness at the response check, so `"false"` turned it on. The two
   *  fullcmc switches turn a response check off and are read by `=== true`, so `"true"` left the check
   *  on without saying so. */
  var more = ["strict", "allowUnverifiedResponse", "allowUnboundResponse"];
  for (var i = 0; i < more.length; i++) {
    guard.identifier.booleanOption(settled[more[i]], E, "est/bad-input", "pki.est." + verb + " opts." + more[i]);
  }
  return settled;
}

function _snapProxy(opts) { return httpTransport.snapshotProxy(opts.proxy); }
function _rej(e) { return _promiseReject(_Promise, e); }


/**
 * @primitive  pki.est.transferDecode
 * @signature  pki.est.transferDecode(body) -> Buffer
 * @since      0.1.24
 * @status     stable
 * @spec       RFC 8951, RFC 4648
 * @related    pki.est.transferEncode
 *
 * Decode an EST payload body (a base64 string or Buffer) to DER. CR/LF/space/tab
 * are stripped anywhere (RFC 8951 sec. 3.1); any other non-alphabet byte fails
 * closed with `est/bad-base64`. A Content-Transfer-Encoding header is never read
 * (errata 5904/5107). Bounded twice: the raw length before decode and the
 * decoded DER against `DER_MAX_BYTES` (`est/too-large`).
 *
 * @example
 *   var der = pki.asn1.build.sequence([pki.asn1.build.integer(1n)]);
 *   var roundTripped = pki.est.transferDecode(pki.est.transferEncode(der));
 */
function transferDecode(body) {
  var b64Len = Math.ceil(constants.LIMITS.DER_MAX_BYTES * 4 / 3);
  var cap = b64Len + Math.ceil(b64Len / 8) + constants.BYTES.kib(64);
  var s = guard.text.decode(body, cap, EstError, {
    charset: "latin1", tooLarge: "est/too-large", badInput: "est/bad-input", label: "the EST payload",
  });
  var stripped = pkix.stripBase64Whitespace(s);
  var der = guard.encoding.base64(stripped, null, E, "est/bad-base64", "the EST payload");
  if (der.length > constants.LIMITS.DER_MAX_BYTES) throw E("est/too-large", "the decoded EST DER exceeds the size cap");
  return der;
}

function _bodyLen(res) {
  var body = res.body;
  return body == null ? 0 : (typeof body === "string" ? Buffer.byteLength(body, "utf8")
    : (Buffer.isBuffer(body) ? guard.bytes.lengthOf(body) : guard.bytes.lengthOf(guard.bytes.source(body, EstError, "est/bad-input", "the response body"))));
}

/**
 * @primitive  pki.est.transferEncode
 * @signature  pki.est.transferEncode(der) -> string
 * @since      0.1.24
 * @status     stable
 * @spec       RFC 8951, RFC 4648
 * @related    pki.est.transferDecode
 *
 * Encode DER as an EST payload body: bare RFC 4648 base64, no line wrapping
 * (senders need not insert whitespace, RFC 8951 sec. 3.1).
 *
 * @example
 *   var der = pki.asn1.build.sequence([pki.asn1.build.integer(1n)]);
 *   var body = pki.est.transferEncode(der);
 */
function transferEncode(der) {
  if (!Buffer.isBuffer(der)) throw E("est/bad-input", "transferEncode requires a DER Buffer");
  der = guard.bytes.view(der, EstError, "est/bad-input", "transferEncode DER input");
  return der.toString("base64");
}


function _ciStartsWith(s, litUpper) {
  if (s.length < litUpper.length) return false;
  for (var k = 0; k < litUpper.length; k++) {
    var c = _charCodeAt(s, k);
    if (c >= 97 && c <= 122) c -= 32;
    if (c !== _charCodeAt(litUpper, k)) return false;
  }
  return true;
}
var _MULTIPART_MIXED = "MULTIPART/MIXED";
function _isMultipartMixedPrefix(ct) {
  if (!_ciStartsWith(ct, _MULTIPART_MIXED)) return false;
  var p = _MULTIPART_MIXED.length;
  while (p < ct.length && pkix.isJsWhitespace(_charCodeAt(ct, p))) p++;
  return p === ct.length || _charCodeAt(ct, p) === 0x3b;
}

function _multipartBoundary(contentType) {
  var ct = _stringOf(contentType || "");
  if (!_isMultipartMixedPrefix(ct)) return null;
  var bp = _ctParam(ct, "boundary");
  if (bp.duplicated) {
    throw E("est/bad-multipart",
      "the multipart Content-Type declares more than one boundary, so where the parts begin is ambiguous (RFC 2045 sec. 5.1)");
  }
  return bp.value;
}

function _matchDelimAt(text, ls, boundary) {
  var n = text.length, q = ls, blen = boundary.length, k;
  if (q + 2 > n || _charCodeAt(text, q) !== 0x2d || _charCodeAt(text, q + 1) !== 0x2d) return null;
  q += 2;
  if (q + blen > n) return null;
  for (k = 0; k < blen; k++) { if (_charCodeAt(text, q + k) !== _charCodeAt(boundary, k)) return null; }
  q += blen;
  var close = false;
  if (q + 2 <= n && _charCodeAt(text, q) === 0x2d && _charCodeAt(text, q + 1) === 0x2d) { close = true; q += 2; }
  while (q < n && (_charCodeAt(text, q) === 0x20 || _charCodeAt(text, q) === 0x09)) q += 1;
  if (q === n) return { end: q, close: close };
  if (_charCodeAt(text, q) === 0x0a) return { end: q + 1, close: close };
  if (_charCodeAt(text, q) === 0x0d && q + 1 < n && _charCodeAt(text, q + 1) === 0x0a) return { end: q + 2, close: close };
  return null;
}
/** @internal The delimiter count is bounded before the list is built, since one mark is appended per
 *  delimiter found anywhere in the body and the scan does not stop at the terminal one. The bound is
 *  the part cap plus that terminal delimiter, and it is the same `C.LIMITS` row the MIME reader
 *  counts parts against, so the two doors hold a multipart body to one number. */
function _findMultipartMarks(text, boundary) {
  var marks = [], n = text.length, searchStart = 0, p;
  var counted = guard.limits.counter(constants.LIMITS.MIME_MAX_PARTS, E, "est/bad-multipart",
    "the multipart body part");
  while (searchStart <= n) {
    var found = null, foundAt = -1;
    for (p = searchStart; p <= n; p++) {
      if (p === 0) { var r0 = _matchDelimAt(text, 0, boundary); if (r0) { found = r0; foundAt = 0; break; } }
      var lsN = -1;
      if (_charCodeAt(text, p) === 0x0a) lsN = p + 1;
      else if (_charCodeAt(text, p) === 0x0d && p + 1 < n && _charCodeAt(text, p + 1) === 0x0a) lsN = p + 2;
      if (lsN !== -1) { var r1 = _matchDelimAt(text, lsN, boundary); if (r1) { found = r1; foundAt = p; break; } }
    }
    if (!found) break;
    /** @internal The closing delimiter opens no part, so it is not charged and the cap counts the
     *  parts an operator is told it counts. */
    if (!found.close) counted.tick();
    guard.list.append(marks, { at: foundAt, bodyStart: found.end, close: found.close });
    /** @internal RFC 2046 sec. 5.1.1 discards everything after the closing delimiter, and the caller
     *  reads no mark past the first one that closes, so the scan stops there. Running on charged the
     *  epilogue against the part budget: a body at the cap was refused for text it never reads, while
     *  the same body without that epilogue was accepted. */
    if (found.close) break;
    searchStart = found.end === foundAt ? found.end + 1 : found.end;
  }
  return marks;
}
function _stripTwoLeadingEol(seg, from) {
  var q = from;
  for (var t = 0; t < 2; t++) {
    if (_charCodeAt(seg, q) === 0x0d && _charCodeAt(seg, q + 1) === 0x0a) q += 2;
    else if (_charCodeAt(seg, q) === 0x0a) q += 1;
    else return from;
  }
  return q;
}
function _stripOneTrailingEol(seg, end) {
  if (end >= 1 && _charCodeAt(seg, end - 1) === 0x0a) {
    if (end >= 2 && _charCodeAt(seg, end - 2) === 0x0d) return end - 2;
    return end - 1;
  }
  return end;
}
/** @internal Every line break in the part's header area is charged as the scan passes it, before the
 *  unfolded text is split, so the refusal costs the cap rather than the input. Counting the split
 *  lines afterwards instead read 2,000,000 one-line headers in 425 ms and 172 MiB of resident memory
 *  before refusing, and never reached two on 1,500,000 continuation lines, which fold into one line. */
function _unfoldHeaders(raw, counted) {
  var out = "", last = 0, i = 0, n = raw.length, afterLastBreak = 0;
  while (i < n) {
    var nlLen = 0;
    if (_charCodeAt(raw, i) === 0x0d && i + 1 < n && _charCodeAt(raw, i + 1) === 0x0a) nlLen = 2;
    else if (_charCodeAt(raw, i) === 0x0a) nlLen = 1;
    if (nlLen === 0) { i += 1; continue; }
    /** @internal The scan steps PAST the whole break rather than one byte into it, so a CRLF is one
     *  line and not two: stepping one byte left the LF to be read as a second break on the next pass,
     *  which charged every CRLF twice and halved the cap a part was actually held to. */
    counted.tick();
    var after = i + nlLen;
    afterLastBreak = after;
    if (after < n && (_charCodeAt(raw, after) === 0x20 || _charCodeAt(raw, after) === 0x09)) { out += _strSlice(raw, last, i); last = after; i = after; continue; }
    i = after;
  }
  /** @internal The run after the last break is a line as well, and a header area that ends at a break
   *  has no run after it, so the charge is the LINE count the cap is stated in and not one less. */
  if (afterLastBreak < n) counted.tick();
  return out + _strSlice(raw, last, n);
}
function _splitCrlf(s) {
  var out = [], last = 0, i = 0, n = s.length;
  while (i < n) {
    var nlLen = 0;
    if (_charCodeAt(s, i) === 0x0d && i + 1 < n && _charCodeAt(s, i + 1) === 0x0a) nlLen = 2;
    else if (_charCodeAt(s, i) === 0x0a) nlLen = 1;
    if (nlLen > 0) { guard.list.append(out, _strSlice(s, last, i)); i += nlLen; last = i; } else i += 1;
  }
  guard.list.append(out, _strSlice(s, last, n));
  return out;
}

function splitMultipartMixed(body, contentType) {
  var boundary = _multipartBoundary(contentType);
  if (!boundary) throw E("est/bad-multipart", "a serverkeygen response must be multipart/mixed with a boundary (RFC 7030 sec. 4.4.2)");
  var text = guard.text.decode(body, constants.LIMITS.DER_MAX_BYTES * 2, EstError, {
    charset: "latin1", tooLarge: "est/too-large", badInput: "est/bad-input", label: "the multipart body",
  });
  var marks = _findMultipartMarks(text, boundary);
  var closeAt = -1;
  for (var c = 0; c < marks.length; c++) { if (marks[c].close) { closeAt = c; break; } }
  if (closeAt === -1) throw E("est/bad-multipart", "the multipart body is missing its terminal boundary (RFC 2046)");
  var parts = [];
  for (var i = 0; i < closeAt; i++) {
    var seg = _strSlice(text, marks[i].bodyStart, marks[i + 1].at);
    var sep = seg.indexOf("\r\n\r\n");
    if (sep === -1) sep = seg.indexOf("\n\n");
    if (sep === -1) throw E("est/bad-multipart", "a multipart part is missing its header/body separator");
    var rawHeaders = _strSlice(seg, 0, sep);
    var partBody = _strSlice(seg, _stripTwoLeadingEol(seg, sep), _stripOneTrailingEol(seg, seg.length));
    var headers = intrinsic.create(null);
    var countedHeaders = guard.limits.counter(constants.LIMITS.MIME_MAX_HEADERS, E, "est/bad-multipart",
      "the multipart part header line");
    var lines = _splitCrlf(_unfoldHeaders(rawHeaders, countedHeaders));
    for (var li = 0; li < lines.length; li++) {
      var line = lines[li];
      /** @internal A part's header name and value are cut, trimmed and folded through the captured
       *  operations. One of those headers is the part's own content type, which selects the reader
       *  its body goes to: measured, a part stating `application/pkcs8` was read as
       *  `application/pkcs7-mime` with a `smime-type` of `certs-only`. */
      var col = _estIndexOf(line, ":");
      if (col <= 0) continue;
      var fname = _toLowerCase(_estTrim(_strSlice(line, 0, col)));
      /** @internal A repeat is refused rather than overwritten. Storing each value in turn left the
       *  LAST line deciding the field, and the field this decides is the part's own content type,
       *  which selects the reader its body goes to: measured, the same two Content-Type lines swapped
       *  reported `application/pkcs7-mime; smime-type=certs-only` one way and `application/pkcs8` the
       *  other, which is which part is the private key and which is the certificate. RFC 5322 sec. 3.6
       *  gives a singleton field one occurrence, and taking the first is as conforming as taking the
       *  last, so there is no value here to resolve to. */
      if (intrinsic.hasOwn(headers, fname)) {
        throw E("est/bad-multipart", "a multipart part declares the " + guard.text.showValue(fname) +
          " header field more than once, so the value it resolves to is ambiguous (RFC 5322 sec. 3.6)");
      }
      headers[fname] = _estTrim(_strSlice(line, col + 1));
    }
    var partCt = headers["content-type"] || "";
    if (_ciStartsWith(partCt, "MULTIPART/")) throw E("est/bad-multipart", "a nested multipart part is not permitted");
    intrinsic.append(parts, { headers: headers, contentType: partCt, body: partBody });
  }
  return parts;
}


/**
 * @primitive  pki.est.parseCertsOnly
 * @signature  pki.est.parseCertsOnly(der) -> { certificates, crls }
 * @since      0.1.24
 * @status     stable
 * @spec       RFC 7030, RFC 5272, RFC 5652
 * @related    pki.est.findIssuedCert, pki.schema.cms.parse
 *
 * Validate a certs-only CMS Simple PKI Response (RFC 5272 sec. 4.1) over the
 * shipped `cms.parse` output: a SignedData with no eContent and EMPTY
 * signerInfos, carrying at least one plain X.509 certificate (a context-tagged
 * CertificateChoices alternative is rejected `est/bad-certificate-choice`). CRLs
 * MAY be present. Certificates come back raw and in as-received order (never
 * sorted, per RFC 5272 sec. 4.1). A non-conformant response throws a typed
 * `EstError` (`est/not-certs-only`, `est/no-certificates`).
 *
 * @example
 *   var b = pki.asn1.build;
 *   var pair = await pki.key.generate("Ed25519");
 *   var certDer = await pki.x509.sign({ subject: "Example CA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") },
 *     { key: await pki.key.export(pair.privateKey) });
 *   // the certs-only Simple PKI Response shape (RFC 7030 sec. 4.1.3): a SignedData
 *   // v1 over id-data with no eContent, the certificates, and an EMPTY signerInfos
 *   var caCertsDer = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, b.sequence([
 *     b.integer(1n), b.set([]), b.sequence([b.oid("1.2.840.113549.1.7.1")]),
 *     b.contextConstructed(0, certDer), b.set([])]))]);
 *   var r = pki.est.parseCertsOnly(caCertsDer);
 *   r.certificates;   // -> [Buffer, ...] raw, unordered
 */
function parseCertsOnly(der) {
  return cms.parseCertsOnly(der, E, "est");
}

function findIssuedCert(certs, target) {
  var want = Buffer.isBuffer(target) ? target : (target && target.bytes);
  if (!Buffer.isBuffer(want)) return null;
  for (var i = 0; i < certs.length; i++) {
    var spki;
    try { spki = x509.parse(certs[i]).subjectPublicKeyInfo; }
    catch (_e) { continue; }
    if (spki && Buffer.isBuffer(spki.bytes) && pkiBuild.samePublicKey(spki.bytes, want)) return certs[i];
  }
  return null;
}


function _recipientKeyIds(recipientInfos, kind) {
  var ids = [];
  function push(v) { if (Buffer.isBuffer(v)) _push(ids,v); }
  (recipientInfos || []).forEach(function (r) {
    if (kind !== "symmetric") {
      if (r.rid) push(r.rid.subjectKeyIdentifier);
      if (r.kemri && r.kemri.rid) push(r.kemri.rid.subjectKeyIdentifier);
      (r.recipientEncryptedKeys || []).forEach(function (rek) { if (rek.rid) push(rek.rid.subjectKeyIdentifier); });
    }
    if (kind !== "asymmetric") {
      if (r.kekid) push(r.kekid.keyIdentifier);
    }
  });
  return ids;
}

function _recipientIssuerSerials(recipientInfos) {
  var out = [];
  function push(rid) { if (rid && rid.issuer && Buffer.isBuffer(rid.issuer.bytes) && rid.serialNumber != null) _push(out,{ issuer: rid.issuer.bytes, serialNumber: rid.serialNumber }); }
  (recipientInfos || []).forEach(function (r) {
    push(r.rid);
    if (r.kemri) push(r.kemri.rid);
    (r.recipientEncryptedKeys || []).forEach(function (rek) { push(rek.rid); });
  });
  return out;
}

function _recipientMatches(recipientInfos, opts) {
  if (Buffer.isBuffer(opts.expectedRecipientKeyId) &&
      _recipientKeyIds(recipientInfos, opts.expectedRecipientKind).some(function (id) { return id.equals(opts.expectedRecipientKeyId); })) return true;
  var ias = opts.expectedRecipientIssuerSerial;
  if (ias && Buffer.isBuffer(ias.issuer) && ias.serialNumber != null) {
    var sn = ias.serialNumber, want;
    if (typeof sn === "bigint" && sn >= 0n) want = sn;
    else if (typeof sn === "number" && Number.isSafeInteger(sn) && sn >= 0) want = BigInt(sn);
    else if (typeof sn === "string" && pkix.allCharsIn(sn, _DIGITS_TABLE)) want = BigInt(sn);
    else throw E("est/bad-input", "expectedRecipientIssuerSerial.serialNumber must be a NON-NEGATIVE bigint, a safe non-negative integer, or a decimal digit string (a certificate serial is non-negative, RFC 5280 sec. 4.1.2.2)");
    if (opts.expectedRecipientKind !== "symmetric" &&
        _recipientIssuerSerials(recipientInfos).some(function (r) { return r.issuer.equals(ias.issuer) && r.serialNumber === want; })) return true;
  }
  return false;
}

/** @internal The segments are collected through the captured append. Read off the prototype, a
 *  replacement decides which segments a parameter is then looked for in, and one of those parameters
 *  is the multipart boundary a response body is divided on: measured, a `boundary=wire` header
 *  yielded `forged`. */
/** @internal The first segment is the media type rather than a parameter, so it is not charged, and
 *  the charge comes BEFORE the segment is stored, so a refusal costs the cap and not the input: with
 *  no cap here a 3.8 MiB Content-Type carrying 1,000,000 parameters was accepted in 194 ms and 100 MiB
 *  of resident memory, and a part's media type splits the same value a second time. The bound is the
 *  `C.LIMITS` row the MIME reader counts parameters against, so both doors hold one media type to one
 *  number. */
function _pushCtSegment(segs, seg, counted) {
  if (segs.length > 0) counted.tick();
  intrinsic.append(segs, seg);
}

function _splitContentTypeParams(s) {
  var segs = [], cur = "", inQuote = false;
  var counted = guard.limits.counter(constants.LIMITS.MIME_MAX_PARAMS, E, "est/bad-multipart",
    "the Content-Type parameter");
  for (var i = 0; i < s.length; i++) {
    var ch = _estCharAt(s, i);
    if (ch === '"') { inQuote = !inQuote; cur += ch; }
    else if (ch === ";" && !inQuote) { _pushCtSegment(segs, cur, counted); cur = ""; }
    else cur += ch;
  }
  _pushCtSegment(segs, cur, counted);
  return segs;
}

function _ctParam(contentType, name) {
  var segs = _splitContentTypeParams(_stringOf(contentType || ""));
  var value = null, plain = 0, starred = 0;
  /** @internal Each parameter is read through the captured operations. The name decides which
   *  parameter this is, and the value it returns is the one a caller acts on: for the RFC 7030
   *  multipart boundary, it is where a response body is split. */
  for (var i = 1; i < segs.length; i++) {
    var seg = segs[i];
    var eq = _estIndexOf(seg, "=");
    /** @internal An occurrence counts whether or not it carries a value, which is why a bare
     *  attribute is counted: skipping it let `boundary; boundary="b"` through while
     *  `boundary="a"; boundary="b"` was refused. The plain and the starred RFC 2231 spellings are
     *  counted apart, because what has to be refused is two readings carrying DIFFERENT values.
     *  `boundary*=us-ascii''DECOY; boundary=REAL` is read here as REAL and by an RFC 2231 reader as
     *  DECOY, while continuation segments alone leave this reader no boundary at all, which the
     *  caller already refuses (RFC 2231 sec. 3, sec. 4, sec. 7). */
    var attr = _toLowerCase(_estTrim(eq === -1 ? seg : _strSlice(seg, 0, eq)));
    var star = _estIndexOf(attr, "*");
    if ((star > 0 ? _strSlice(attr, 0, star) : attr) !== name) continue;
    if (star > 0) { starred++; continue; }
    plain++;
    if (eq === -1 || plain > 1) continue;
    var val = _estTrim(_strSlice(seg, eq + 1));
    if (val.length >= 2 && _estCharAt(val, 0) === '"' && _estCharAt(val, val.length - 1) === '"') val = _strSlice(val, 1, -1);
    value = val;
  }
  return { value: value, duplicated: plain > 1 || (plain > 0 && starred > 0) };
}

var _MT_FIRST = pkix.charTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");
var _MT_REST = pkix.charTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&^_.+-");
function _isMediaToken(s, from, to) {
  if (to <= from || !_MT_FIRST[_charCodeAt(s, from)]) return false;
  for (var i = from + 1; i < to; i++) { if (!_MT_REST[_charCodeAt(s, i)]) return false; }
  return true;
}
function _mediaType(seg) {
  var a = 0, b = seg.length, slash = -1, i;
  while (a < b && pkix.isJsWhitespace(_charCodeAt(seg, a))) a += 1;
  while (b > a && pkix.isJsWhitespace(_charCodeAt(seg, b - 1))) b -= 1;
  for (i = a; i < b; i++) { if (_charCodeAt(seg, i) === 0x2f) { if (slash !== -1) return null; slash = i; } }
  if (slash === -1 || !_isMediaToken(seg, a, slash) || !_isMediaToken(seg, slash + 1, b)) return null;
  return _toLowerCase(_strSlice(seg, a, b));
}

/** @internal The media type and the S/MIME type are produced through the captured conversions. The
 *  media type selects which reader a part's body goes to, and read through the live global `String`
 *  a replacement chose it: measured, `text/plain` arrived as `application/pkcs8`. */
function _partMediaType(contentType) {
  var segs = _splitContentTypeParams(_stringOf(contentType || ""));
  var st = _ctParam(contentType, "smime-type");
  return {
    media: _mediaType(segs[0]),
    smimeType: st.value === null ? null : _toLowerCase(st.value),
    ambiguous: st.duplicated,
  };
}

function parseServerKeygenResponse(body, contentType, opts) {
  opts = opts || intrinsic.create(null);
  opts = _knownOpts(opts, PARSE_SERVERKEYGEN_OPTS, "parseServerKeygenResponse");
  var parts = splitMultipartMixed(body, contentType);
  if (parts.length !== 2) throw E("est/bad-multipart", "a serverkeygen response must have exactly two parts (RFC 7030 sec. 4.4.2)");
  var keyPart = null, certPart = null, encrypted = false;
  for (var i = 0; i < parts.length; i++) {
    var pt = _partMediaType(parts[i].contentType);
    if (pt.ambiguous) {
      throw E("est/bad-multipart",
        "a serverkeygen response part declares more than one smime-type, so which part it is cannot be told from it (RFC 2045 sec. 5.1)");
    }
    if (pt.media === "application/pkcs8") { keyPart = parts[i]; encrypted = false; }
    else if (pt.media === "application/pkcs7-mime" && pt.smimeType === "server-generated-key") { keyPart = parts[i]; encrypted = true; }
    else if (pt.media === "application/pkcs7-mime" && pt.smimeType === "certs-only") certPart = parts[i];
    else throw E("est/bad-multipart", "unrecognized serverkeygen part content-type " + JSON.stringify(parts[i].contentType));
  }
  if (!keyPart || !certPart) throw E("est/bad-multipart", "a serverkeygen response needs one key part and one certificate part");
  if (opts.requestedEncryption && !encrypted) throw E("est/expected-encrypted-key", "encryption was requested but the private-key part is cleartext (RFC 7030 sec. 4.4.2)");
  if (opts.requestedEncryption === false && encrypted) throw E("est/unexpected-encrypted-key", "the server returned an encrypted key but the CSR advertised no DecryptKeyIdentifier / AsymmetricDecryptKeyIdentifier to decrypt it (RFC 7030 sec. 4.4.2)");
  var out = { certificates: parseCertsOnly(transferDecode(certPart.body)).certificates };
  if (encrypted) {
    var parsedKey = cms.parse(transferDecode(keyPart.body));
    if (parsedKey.contentTypeName !== "envelopedData") throw E("est/bad-key-part", "a server-generated encrypted key part must be a CMS EnvelopedData (RFC 7030 sec. 4.4.2), got " + JSON.stringify(parsedKey.contentTypeName));
    if (!parsedKey.encryptedContentInfo || parsedKey.encryptedContentInfo.contentType !== ID_SIGNED_DATA) throw E("est/bad-key-part", "a server-generated encrypted key's EnvelopedData must encapsulate a CMS SignedData (RFC 7030 sec. 4.4.2)");
    cms.assertAttachedCiphertext(parsedKey.encryptedContentInfo, E, "est/bad-key-part", "a server-generated encrypted key's EnvelopedData");
    if (Buffer.isBuffer(opts.expectedRecipientKeyId) || opts.expectedRecipientIssuerSerial) {
      if (!_recipientMatches(parsedKey.recipientInfos, opts)) throw E("est/recipient-mismatch", "the server-generated key is not encrypted to the advertised recipient (RFC 7030 sec. 4.4.2)");
    }
    out.encryptedKey = parsedKey;
  } else {
    var keyDer = transferDecode(keyPart.body);
    out.privateKey = pkcs8.parse(keyDer);
    out.privateKeyDer = keyDer;
  }
  return out;
}


var CONTENT_TYPE_BY_OP = intrinsic.assign(intrinsic.create(null), {
  cacerts: { media: "application/pkcs7-mime" },
  simpleenroll: { media: "application/pkcs7-mime", smimeTypes: ["certs-only"] },
  simplereenroll: { media: "application/pkcs7-mime", smimeTypes: ["certs-only"] },
  fullcmc: { media: "application/pkcs7-mime", smimeTypes: ["certs-only", "cmc-response"] },
  serverkeygen: { media: "multipart/mixed" },
  csrattrs: { media: "application/csrattrs" },
});

var CLASSIFIABLE_OPS = ["cacerts", "simpleenroll", "simplereenroll", "fullcmc", "serverkeygen", "csrattrs"];

var NOT_IMPLEMENTED_OPS = intrinsic.assign(intrinsic.create(null), { fullcmc: 1 });

/**
 * @primitive  pki.est.classifyResponse
 * @signature  pki.est.classifyResponse(status, headers, body, opts?) -> verdict
 * @since      0.1.24
 * @status     stable
 * @spec       RFC 7030, RFC 8951
 * @related    pki.est.paths, pki.est.parseCertsOnly
 *
 * Classify an EST HTTP response into a verdict or a typed fault. A 200 requires
 * the operation's exact content-type (`est/bad-content-type`); a 202 requires a
 * Retry-After (absent -> `est/missing-retry-after`): a delay-seconds value is
 * surfaced as bounded `retryAfterSeconds`, an HTTP-date as absolute
 * `retryAfterDate` (epoch ms; `retryAfterSeconds` too when `opts.now` is given),
 * and any other value is `est/bad-retry-after` (never slept on either way);
 * 204/404 on `/csrattrs` is a `none-available` verdict (an error on any other
 * operation); 4xx/5xx surface the capped diagnostic on `est/http-error`.
 *
 * @opts
 *   op: string   // the EST operation this response answers
 *   now: number  // the response receipt time (epoch ms), to turn an HTTP-date Retry-After into retryAfterSeconds
 *
 * @example
 *   var v = pki.est.classifyResponse(202, { "retry-after": "120" }, "", { op: "simpleenroll" });
 *   v.retryAfterSeconds;   // -> 120
 */
/** @internal Every branch below answers with a fresh classification object, and the sentinel is added
 * at the one exit rather than at each `return`, so a branch added later carries it without being
 * told to. */
function classifyResponse(status, headers, body, opts) {
  return guard.verdict.shield(_classifyResponse(status, headers, body, opts));
}

function _classifyResponse(status, headers, body, opts) {
  opts = opts || intrinsic.create(null);
  opts = _knownOpts(opts, CLASSIFY_OPTS, "classifyResponse");
  var op = opts.op;
  if (op !== undefined && op !== null && CLASSIFIABLE_OPS.indexOf(op) === -1) throw E("est/unsupported-operation", "unrecognized EST operation " + guard.text.showValue(op));
  var h = intrinsic.assign(intrinsic.create(null), {
    "content-type": _ciHeader(headers, "content-type"),
    "retry-after": _ciHeader(headers, "retry-after"),
    "location": _ciHeader(headers, "location"),
    "www-authenticate": _ciHeaderList(headers, "www-authenticate"),
  });
  if (status === 200) {
    var spec = CONTENT_TYPE_BY_OP[op];
    var ct = h["content-type"] || "";
    if (spec) {
      var pt = _partMediaType(ct);
      var smimeOk = !pt.ambiguous && (!spec.smimeTypes || spec.smimeTypes.indexOf(pt.smimeType) !== -1);
      if (pt.media !== spec.media || !smimeOk) {
        throw E("est/bad-content-type", "a 200 " + op + " response must carry content-type " + spec.media + (spec.smimeTypes ? "; smime-type=" + spec.smimeTypes.join(" or ") : "") + ", got " + JSON.stringify(ct));
      }
    }
    return guard.verdict.of({ status: "ok", contentType: ct });
  }
  if (status === 202) {
    var ra = h["retry-after"];
    if (ra === undefined || ra === null || String(ra).trim() === "") throw E("est/missing-retry-after", "an HTTP 202 EST response must include Retry-After (RFC 7030 sec. 4.2.3)");
    var raStr = String(ra).trim();
    var parsed = retryAfter.parse(raStr, { now: opts.now, E: E, code: "est/bad-retry-after" });
    return guard.verdict.of({ status: "retry", retryAfter: raStr, retryAfterSeconds: parsed.retryAfterSeconds, retryAfterDate: parsed.retryAfterDate });
  }
  if (status === 501 && NOT_IMPLEMENTED_OPS[op]) return guard.verdict.of({ status: "not-implemented", httpStatus: status });
  if (status === 204 || status === 404) {
    if (op === "csrattrs") return guard.verdict.of({ status: "none-available" });
    if (status === 404 && NOT_IMPLEMENTED_OPS[op]) return guard.verdict.of({ status: "not-implemented", httpStatus: status });
    throw E("est/http-error", "HTTP " + status + " is not a valid " + op + " response");
  }
  if (status >= 300 && status < 400) return guard.verdict.of({ status: "redirect", location: h["location"] || null });
  if (status >= 400) {
    var text;
    if (Buffer.isBuffer(body)) {
      text = body.toString("utf8", 0, 512);
    } else if (guard.bytes.isByteSource(body)) {
      try { text = guard.bytes.source(body, EstError, "est/bad-input", "the EST error body").toString("utf8", 0, 512); }
      catch (_e) { /* allow:swallow-unverified a detached / unreadable error body reads as an empty snippet rather than masking the est/http-error verdict with a raw TypeError */ text = ""; }
    } else {
      text = String(body || "").slice(0, 512);
    }
    throw E("est/http-error", "EST server returned HTTP " + status + (text ? ": " + text : ""));
  }
  return guard.verdict.of({ status: "unexpected", httpStatus: status });
}


/**
 * @primitive  pki.est.paths
 * @signature  pki.est.paths(baseUrl, opts?) -> { cacerts, simpleenroll, ... }
 * @since      0.1.24
 * @status     stable
 * @spec       RFC 7030
 * @related    pki.est.classifyResponse
 *
 * Build the RFC 7030 sec. 3.2.2 operation URLs for a base server URL. An OPTIONAL
 * CA label (`opts.label`) MUST be non-empty, carry no `/`, and not collide with
 * an operation name, else `est/bad-label`.
 *
 * @opts
 *   label: string   // an OPTIONAL CA label path segment
 *
 * @example
 *   pki.est.paths("https://ca.example").cacerts;
 *   // -> "https://ca.example/.well-known/est/cacerts"
 */
function paths(baseUrl, opts) {
  opts = opts || intrinsic.create(null);
  opts = _knownOpts(opts, PATHS_OPTS, "paths");
  var base = String(baseUrl);
  var prefix = base.slice(0, _stripTrailingSlashEnd(base)) + "/.well-known/est";
  if (opts.label != null) {
    var label = String(opts.label);
    if (label === "" || label === "." || label === ".." || !pkix.allCharsIn(label, _LABEL_TABLE) || OPERATIONS.indexOf(label) !== -1) {
      throw E("est/bad-label", "an EST CA label must be a single path segment of unreserved characters, not '.' / '..' or an operation name (RFC 7030 sec. 3.2.2)");
    }
    prefix += "/" + label;
  }
  var out = intrinsic.create(null);
  OPERATIONS.forEach(function (op) { out[op] = prefix + "/" + op; });
  return out;
}


function _attr(typeOid, valueNodes) { return asn1.build.sequence([asn1.build.oid(typeOid), asn1.build.set(valueNodes)]); }

/**
 * @primitive  pki.est.challengePasswordFromTlsUnique
 * @signature  pki.est.challengePasswordFromTlsUnique(channelBinding) -> Buffer
 * @since      0.6.31
 * @originated 0.1.24
 * @status     stable
 * @spec       RFC 7030, RFC 5929, RFC 2985
 * @related    pki.csr.sign, pki.transport.https, pki.est.simpleenroll
 *
 * Encode RFC 5929 tls-unique channel-binding bytes as the RFC 7030 sec. 3.5
 * challengePassword, binding an enrollment request to the TLS session it is sent over.
 * The returned Buffer is a DER `Attribute` (`SEQUENCE { type OID, SET { PrintableString } }`)
 * carrying the base64 of the binding, for a caller assembling certification-request
 * attributes directly. Empty or non-byte input is `est/bad-input`; a base64 value longer
 * than 255 octets is `est/tls-unique-too-long`.
 *
 * To sign a channel-bound request with `pki.csr.sign`, pass the base64 string as
 * `spec.challengePassword` instead: that signer builds this same attribute itself and
 * REFUSES a pre-encoded challengePassword in `spec.attributes` (`csr/bad-input`), so the
 * two forms are alternatives, never combined. `pki.transport.https` supplies the binding
 * as `tls.tlsUnique`, and a request body given as a function receives it before the body
 * is written, which is the point at which the request can still be signed over it.
 *
 * @example
 *   // the binding comes from the connection; pki.transport surfaces it as tls.tlsUnique
 *   var binding = Buffer.from("9f86d081884c7d65", "hex");
 *   var attr = pki.est.challengePasswordFromTlsUnique(binding);
 *   attr[0] === 0x30;                                  // a DER Attribute SEQUENCE
 *   // to SIGN a channel-bound request, hand pki.csr.sign the same value as a string
 *   // via spec.challengePassword; it builds this identical attribute itself.
 *   var challengePassword = binding.toString("base64");
 */
function challengePasswordFromTlsUnique(channelBinding) {
  if (!guard.bytes.isByteSource(channelBinding)) throw E("est/bad-input", "challengePasswordFromTlsUnique requires the channel-binding bytes");
  var _cb = guard.bytes.source(channelBinding, EstError, "est/bad-input", "the channel-binding bytes");
  if (_cb.length === 0) throw E("est/bad-input", "challengePasswordFromTlsUnique requires the channel-binding bytes");
  var b64 = _cb.toString("base64");
  if (b64.length > 255) throw E("est/tls-unique-too-long", "the base64 tls-unique value exceeds 255 octets (RFC 7030 sec. 3.5)");
  return _attr(OID_CHALLENGE_PASSWORD, [asn1.build.printable(b64)]);
}

function decryptKeyIdentifierAttr(keyId) {
  if (!Buffer.isBuffer(keyId)) throw E("est/bad-input", "decryptKeyIdentifierAttr requires the key-identifier bytes");
  return _attr(OID_DECRYPT_KEY_ID, [asn1.build.octetString(keyId)]);
}
function asymmetricDecryptKeyIdentifierAttr(keyId) {
  if (!Buffer.isBuffer(keyId)) throw E("est/bad-input", "asymmetricDecryptKeyIdentifierAttr requires the key-identifier bytes");
  return _attr(OID_ASYMM_DECRYPT_KEY_ID, [asn1.build.octetString(keyId)]);
}
function smimeCapabilitiesAttr(capabilities) {
  var capsMessage = "smimeCapabilitiesAttr requires a non-empty capability list";
  if (!Array.isArray(capabilities)) throw E("est/bad-input", capsMessage);
  /** @internal Through the capped copy: the count is refused above the shared caller-list ceiling
   *  before any capability is read, and the emptiness test reads the copy. */
  var caps = guard.list.copyMap(capabilities, function (c) {
    if (!c || typeof c !== "object") throw E("est/bad-input", "each smimeCapabilitiesAttr entry must be { capabilityID, parameters? }");
    var seq = [asn1.build.oid(c.capabilityID)];
    var params = c.parameters;
    /** @internal Buffer parameters are written as given, so they are held to one canonical DER
     *  element, the rule `pki.schema.smime.parseSmimeCapabilities` reads them back under. */
    if (params !== undefined && params !== null) {
      _push(seq, Buffer.isBuffer(params)
        ? guard.der.tlvToWrite(params, E, "est/bad-input", "smimeCapabilitiesAttr parameters")
        : asn1.build.oid(params));
    }
    return asn1.build.sequence(seq);
  }, undefined, E, "est/bad-input", "the capability list");
  if (caps.length === 0) throw E("est/bad-input", capsMessage);
  return _attr(OID_SMIME_CAPABILITIES, [asn1.build.sequence(caps)]);
}

function buildEnrollAttributes(csrattrsParsed) {
  var items = (csrattrsParsed && csrattrsParsed.items) || [];
  var template = null;
  for (var i = 0; i < items.length; i++) {
    if (items[i].kind === "attribute" && items[i].oid === OID_TEMPLATE) { template = items[i].template; break; }
  }
  if (template) return { fromTemplate: true, template: template, channelBindingRequired: false, unhandled: [] };
  var plan = { fromTemplate: false, channelBindingRequired: false, keyType: null, extensions: null, unhandled: [] };
  for (var j = 0; j < items.length; j++) {
    var it = items[j];
    if (it.oid === OID_CHALLENGE_PASSWORD) plan.channelBindingRequired = true;
    else if (it.kind === "attribute" && it.extensions) plan.extensions = it.extensions;
    else if (it.kind === "attribute" && it.isKeyType) {
      if (plan.keyType) throw E("est/ambiguous-key-type", "a non-template CsrAttrs response must carry exactly one key-type attribute (RFC 9908 sec. 3.2)");
      plan.keyType = { type: it.name, curve: it.curve || null, keySize: it.keySize || null, values: it.values || [] };
    }
    else _push(plan.unhandled,{ kind: it.kind, oid: it.oid, name: it.name });
  }
  return plan;
}

var SAN_OID = oid.byName("subjectAltName");

function _san(extList) {
  if (!Array.isArray(extList)) return null;
  for (var i = 0; i < extList.length; i++) {
    if (extList[i].oid === SAN_OID) return { critical: !!extList[i].critical, value: extList[i].value };
  }
  return null;
}

function _csrRequestedExtensions(parsedCsr) {
  var attrs = (parsedCsr && parsedCsr.attributes) || [];
  var extReqOid = oid.byName("extensionRequest");
  var found = null, count = 0;
  for (var i = 0; i < attrs.length; i++) {
    if (attrs[i].type === extReqOid) { count += 1; found = attrs[i].extensions || null; }
  }
  if (count > 1) throw E("est/reenroll-ambiguous-request", "a re-enroll CSR must not carry more than one extensionRequest attribute (RFC 7030 sec. 4.2.2)");
  return found;
}

function reenrollGuard(oldCertDer, newCsrDer) {
  var oldCert = x509.parse(oldCertDer);
  var oldSubject = oldCert.subject.rdns;
  var oldSubjectDn = oldCert.subject.dn;
  var oldSubjectBytes = oldCert.subject.bytes;
  var oldSan = _san(oldCert.extensions);
  if (newCsrDer === undefined) return { subjectDn: oldSubjectDn, subject: oldSubject, subjectAltName: oldSan };
  var parsedCsr = csr.parse(newCsrDer);
  var subjectMatches = Buffer.isBuffer(oldSubjectBytes) && Buffer.isBuffer(parsedCsr.subject.bytes) && oldSubjectBytes.equals(parsedCsr.subject.bytes);
  if (!subjectMatches) throw E("est/reenroll-subject-mismatch", "a re-enroll CSR subject must be byte-identical to the certificate being renewed (RFC 7030 sec. 4.2.2)");
  var newSan = _san(_csrRequestedExtensions(parsedCsr));
  var sanMatches = (oldSan === null && newSan === null) ||
    (oldSan && newSan && oldSan.critical === newSan.critical && Buffer.isBuffer(oldSan.value) && Buffer.isBuffer(newSan.value) && oldSan.value.equals(newSan.value));
  if (!sanMatches) throw E("est/reenroll-san-mismatch", "a re-enroll CSR subjectAltName (names and criticality) must be identical to the certificate being renewed (RFC 7030 sec. 4.2.2)");
  return { subjectDn: oldSubjectDn, subjectAltName: oldSan };
}


var DEFAULT_TIMEOUT = constants.TIME.seconds(30);
var MAX_TIMEOUT = constants.TIME.seconds(600);

function _csrDer(input) {
  if (guard.bytes.isByteSource(input)) return guard.bytes.snapshotSource(input, EstError, "est/bad-input", "a CSR");
  if (typeof input === "string") return csr.pemDecode(input);
  throw E("est/bad-input", "a CSR must be a DER BufferSource or a PEM CERTIFICATE REQUEST string");
}

function _parseUrl(urlStr) {
  var url;
  try { url = new _URL(_stringOf(urlStr)); }
  catch (e) { throw E("est/bad-url", "the EST server URL did not parse: " + String(urlStr), e); }
  var scheme = _urlProtocol(url);
  if (scheme !== "https:") throw E("est/insecure-url", "EST requires https (RFC 7030 sec. 3.3), got " + scheme + " for " + urlStr);
  return url;
}

/** @internal The settings this client forwards to its transport. The distrust list is typed here, once
 *  per verb, and the frozen copy is the one every hop carries. A setting not on the list is refused. */
var TLS_SETTINGS = ["anchors", "useSystemStore", "cert", "key", "minVersion", "servername", "checkServerIdentity", "distrustedKeys"];
var TLS_KNOWN = intrinsic.freeze(guard.identifier.pickSettings(null, TLS_SETTINGS));
function _tlsForRequest(tls) {
  guard.identifier.assertKnownKeys(tls, TLS_KNOWN, E, "est/bad-input", "unknown opts.tls setting ");
  var t = guard.identifier.pickSettings(tls, TLS_SETTINGS);
  t.distrustedKeys = guard.distrust.keys(t.distrustedKeys, E, "est/bad-input", "opts.tls.distrustedKeys");
  return t;
}
/** @internal The proxy and the tls settings, taken at the synchronous verb door. Every request and
 *  redirect hop of the verb uses this record. */
function _doorSnapshot(opts) {
  var proxy, tls;
  try { proxy = _snapProxy(opts); tls = opts.tls; }
  catch (_pe) { throw E("est/bad-input", "the options object could not be read", _pe); }
  return { proxy: proxy, tls: _tlsForRequest(tls) };
}

function _redirectTarget(current, location, method, opts) {
  if (location == null || String(location).trim() === "") throw E("est/http-error", "a redirect response carried no Location header");
  var resolved;
  try { resolved = new _URL(_stringOf(location), _urlHref(current)); }
  catch (e) { throw E("est/bad-url", "a redirect Location did not parse: " + location, e); }
  var resolvedScheme = _urlProtocol(resolved);
  if (resolvedScheme !== "https:") throw E("est/insecure-redirect", "a redirect to a non-https URL is refused (RFC 7030 sec. 3.2.1): " + resolvedScheme);
  var safeMethod = method === "GET" || method === "HEAD";
  if (_urlOrigin(resolved) !== _urlOrigin(current) && !safeMethod && !opts.allowCrossOriginRedirect) {
    throw E("est/cross-origin-redirect", "a cross-origin redirect on a " + method + " needs opts.allowCrossOriginRedirect (RFC 7030 sec. 3.2.1)");
  }
  return resolved;
}

function _blankQuotedStrings(s) {
  var out = "", last = 0, i = 0, n = s.length;
  while (i < n) {
    if (_charCodeAt(s, i) === 0x22) {
      var j = i + 1, closed = -1;
      while (j < n) { var c = _charCodeAt(s, j); if (c === 0x5c) { j += 2; continue; } if (c === 0x22) { closed = j; break; } j += 1; }
      if (closed === -1) break;
      out += _strSlice(s, last, i) + "\"\"";
      last = closed + 1; i = closed + 1;
    } else i += 1;
  }
  return out + _strSlice(s, last, n);
}
function _schemeOffered(s, scheme) {
  var n = s.length, slen = scheme.length, p, k;
  for (p = 0; p <= n; p++) {
    if (p !== 0 && _charCodeAt(s, p - 1) !== 0x2c) continue;
    var q = p;
    while (q < n && pkix.isJsWhitespace(_charCodeAt(s, q))) q += 1;
    if (q + slen > n) continue;
    var ok = true;
    for (k = 0; k < slen; k++) {
      var x = _charCodeAt(s, q + k), y = _charCodeAt(scheme, k);
      if (x >= 65 && x <= 90) x += 32;
      if (y >= 65 && y <= 90) y += 32;
      if (x !== y) { ok = false; break; }
    }
    if (!ok) continue;
    var after = q + slen;
    if (after === n || pkix.isJsWhitespace(_charCodeAt(s, after)) || _charCodeAt(s, after) === 0x2c) return true;
  }
  return false;
}
function _offersScheme(www, scheme) {
  return _schemeOffered(_blankQuotedStrings(String(www || "")), scheme);
}
function _authScheme(opts) {
  if (opts.auth && opts.auth.scheme != null) {
    var sc = String(opts.auth.scheme).toLowerCase();
    if (sc !== "basic" && sc !== "digest") throw E("est/bad-input", "opts.auth.scheme must be \"basic\" or \"digest\"");
    return sc;
  }
  if (opts.username != null || opts.password != null) return "basic";
  return null;
}
function _authUser(opts) { return opts.auth && opts.auth.username !== undefined ? opts.auth.username : opts.username; }
function _authPass(opts) { return opts.auth && opts.auth.password !== undefined ? opts.auth.password : opts.password; }
function _hasCreds(opts) { return _authUser(opts) !== undefined || _authPass(opts) !== undefined; }
var DIGEST_CODES = intrinsic.assign(intrinsic.create(null), { unsupportedAlgorithm: "est/digest-unsupported-algorithm", weakAlgorithm: "est/digest-weak-algorithm", noQop: "est/digest-no-qop", badChallenge: "est/digest-bad-challenge" });
function _digestPolicy(opts) { return { allowMD5: !!(opts.auth && opts.auth.allowMD5), allowLegacyQop: !!(opts.auth && opts.auth.allowLegacyQop), codes: DIGEST_CODES }; }

function _drive(method, url, body, headers, opts, transport, budgets) {
  var redirects = 0;
  var authTried = false;
  var staleRetries = 0;
  var authSpaces = 0;
  var lastDigestNonce = null;
  var initialOrigin = _urlOrigin(url);
  function _tlsFor(u) {
    var t = budgets.tls;
    if (t && _urlOrigin(u) !== initialOrigin) {
      t = Object.assign({}, t);
      t.cert = null; t.key = null; t.servername = null;
    }
    return t;
  }
  var authValue = null;
  var digestChallenge = null;
  var digestNcByNonce = Object.create(null);
  var digestSent = false;
  function _headersFor(u) {
    digestSent = false;
    /** @internal The origin and the request target are each read ONCE and both the protection-space
     *  test and the answer are built from those locals: the credential is bound to the target it is
     *  computed over, so a part answering two reads differently would answer for one target and be
     *  sent to another. */
    var uOrigin = _urlOrigin(u);
    var uTarget = _urlPathname(u) + _urlSearch(u);
    if (uOrigin !== initialOrigin || (!authValue && !digestChallenge)) return headers;
    var hh = guard.identifier.ownOptions(headers);
    if (digestChallenge) {
      if (!httpDigest.inProtectionSpace(digestChallenge, uOrigin, uTarget)) return headers;
      var nkey = digestChallenge.nonce;
      digestNcByNonce[nkey] = (digestNcByNonce[nkey] || 0) + 1;
      hh.authorization = httpDigest.answer(digestChallenge, { method: method, uri: uTarget, username: _authUser(opts), password: _authPass(opts), body: body, nc: digestNcByNonce[nkey], policy: _digestPolicy(opts) }, E);
      digestSent = true;
    } else { hh.authorization = authValue; }
    return hh;
  }
  function step() {
    var hopBody = (typeof body === "function" && budgets.onAttempt) ? budgets.onAttempt() : body;
    return guard.async.invoked(transport, [{ method: method, url: _urlHref(url), headers: _headersFor(url), body: hopBody, tls: _tlsFor(url), proxy: budgets.proxy, timeout: budgets.timeout, maxResponseBytes: budgets.maxResponseBytes }], E, "est/bad-input", "opts.transport").then(function (res) {
      res = res || intrinsic.create(null);
      var blen = _bodyLen(res);
      if (blen > budgets.maxResponseBytes) throw E("est/response-too-large", "the response body (" + blen + " bytes) exceeds the " + budgets.maxResponseBytes + "-byte cap (RFC 7030 sec. 6)");
      var h = intrinsic.assign(intrinsic.create(null), {
        location: _ciHeader(res.headers, "location"),
        "www-authenticate": _ciHeaderList(res.headers, "www-authenticate"),
      });
      var status = res.status;
      if (status >= 300 && status < 400) {
        if (redirects >= budgets.maxRedirects) throw E("est/too-many-redirects", "the redirect chain exceeded maxRedirects=" + budgets.maxRedirects + " (RFC 7030 sec. 3.2.1)");
        if (status === 303 && method !== "GET" && method !== "HEAD") {
          method = "GET";
          body = null;
          if (headers["content-type"]) { headers = guard.identifier.ownOptions(headers); delete headers["content-type"]; }
        }
        url = _redirectTarget(url, h.location, method, opts);
        redirects += 1;
        return step();
      }
      if (status === 401) {
        if (_urlOrigin(url) !== initialOrigin) throw E("est/auth-required", "refusing to send HTTP credentials to a redirected origin (RFC 7030 sec. 3.6)");
        var www = String(h["www-authenticate"] || "");
        if (www.length > constants.LIMITS.HTTP_AUTH_HEADER_MAX_BYTES) throw E("est/auth-required", "the WWW-Authenticate header exceeds the " + constants.LIMITS.HTTP_AUTH_HEADER_MAX_BYTES + "-byte cap (RFC 7030 sec. 3.2.3)");
        var scheme = _authScheme(opts);
        if (scheme === null) throw E("est/auth-required", "the server requires HTTP authentication but no credentials were supplied (RFC 7030 sec. 3.2.3)");
        if (scheme === "digest") {
          if (!_offersScheme(www, "Digest")) throw E("est/auth-required", "opts.auth.scheme is \"digest\" but the server offered no Digest challenge: " + www);
          if (!_hasCreds(opts)) throw E("est/auth-required", "Digest authentication requires opts.auth.username / password (RFC 7030 sec. 3.2.3)");
          var selPol = _digestPolicy(opts);
          selPol.preferStale = digestSent;
          selPol.priorNonce = lastDigestNonce;
          selPol.priorRealm = digestChallenge && digestChallenge.realm;
          selPol.requestOrigin = _urlOrigin(url);
          selPol.requestTarget = _urlPathname(url) + _urlSearch(url);
          var ch = httpDigest.parseChallenge(www, E, "est/digest-bad-challenge", selPol);
          if (!ch) throw E("est/auth-required", "the server offered no usable Digest challenge: " + www);
          if (digestSent && digestChallenge && ch.realm === digestChallenge.realm) {
            if (!(ch.stale && ch.nonce !== lastDigestNonce && staleRetries < budgets.maxStaleRetries)) throw E("est/auth-required", "the server rejected the credentialed Digest request (RFC 7030 sec. 3.2.3)");
            staleRetries += 1;
          } else {
            if (authTried && authSpaces >= budgets.maxRedirects) throw E("est/auth-required", "the server demanded Digest authentication for too many distinct protection spaces (RFC 7616 sec. 3.3)");
            if (authTried) authSpaces += 1;
            authTried = true;
            staleRetries = 0;
          }
          lastDigestNonce = ch.nonce;
          digestChallenge = ch;
          return step();
        }
        if (authTried) throw E("est/auth-required", "the server rejected the credentialed request (RFC 7030 sec. 3.2.3)");
        if (!_offersScheme(www, "Basic")) throw E("est/auth-required", "the server requires an unsupported HTTP authentication scheme (only Basic and Digest are supported): " + www);
        if (!_hasCreds(opts)) throw E("est/auth-required", "the server requires HTTP authentication but no credentials were supplied (RFC 7030 sec. 3.2.3)");
        authValue = "Basic " + Buffer.from((_authUser(opts) || "") + ":" + (_authPass(opts) || ""), "utf8").toString("base64");
        authTried = true;
        return step();
      }
      return res;
    });
  }
  return step();
}

/** @internal `checked` is the transport the verb already took at its door. Taking it again here
 * would ask the caller's options a second time, and anything read in between could change the
 * answer, so a verb that holds one passes it and this reads the option only when none was held. */
function _client(op, method, baseUrl, body, headers, opts, snap, onAttempt, checked) {
  var base;
  try { base = new _URL(_stringOf(baseUrl)); }
  catch (e) { throw E("est/bad-url", "the EST base URL did not parse: " + guard.text.showValue(baseUrl), e); }
  if (_urlSearch(base) || _urlHash(base)) throw E("est/bad-url", "the EST base URL must not carry a query or fragment component (RFC 7030 sec. 3.2.2)");
  var url = _parseUrl(paths(baseUrl, { label: opts.label })[op]);
  var transport = checked !== undefined ? checked : _assertTransport(opts);
  if (!transport) {
    var t = snap.tls;
    var hasAnchors = t.anchors !== undefined && t.anchors !== null && !(Array.isArray(t.anchors) && t.anchors.length === 0);
    if (!hasAnchors && t.useSystemStore !== true) throw E("est/no-trust-anchors", "no explicit trust anchor and tls.useSystemStore not set to true -- refusing an unpinned server (RFC 7030 sec. 3.6)");
    transport = httpTransport.https({ E: E, errPrefix: "est" });
  }
  var budgets = {
    tls: snap.tls,
    proxy: snap.proxy,
    timeout: guard.limits.cap(opts.timeout, "timeout", DEFAULT_TIMEOUT, { E: E, code: "est/bad-input", min: 1, max: MAX_TIMEOUT }),
    maxResponseBytes: guard.limits.cap(opts.maxResponseBytes, "maxResponseBytes", constants.LIMITS.HTTP_MAX_RESPONSE_BYTES, { E: E, code: "est/bad-input", min: 1, max: constants.LIMITS.HTTP_MAX_RESPONSE_BYTES }),
    maxRedirects: guard.limits.cap(opts.maxRedirects, "maxRedirects", 5, { E: E, code: "est/bad-input", min: 0, max: 32 }),
    maxStaleRetries: guard.limits.cap(opts.auth && opts.auth.maxStaleRetries, "maxStaleRetries", 1, { E: E, code: "est/bad-input", min: 0, max: 8 }),
    onAttempt: typeof onAttempt === "function" ? onAttempt : null,
  };
  _authScheme(opts);
  return _drive(method, url, body, guard.identifier.ownOptions(headers), opts, transport, budgets);
}

function _certsResult(op, res, opts, csrSpki) {
  var verdict = classifyResponse(res.status, res.headers, res.body, { op: op, now: opts.now });
  if (verdict.status === "retry") {
    if (op === "cacerts") throw E("est/http-error", "a /cacerts response must be HTTP 200, not 202 (RFC 7030 sec. 4.1.3)");
    return { retry: true, retryAfterSeconds: verdict.retryAfterSeconds, retryAfterDate: verdict.retryAfterDate };
  }
  if (verdict.status !== "ok") throw E("est/http-error", "an EST " + op + " response must be HTTP 200 or 202 (RFC 7030 sec. 4.1.3 / 4.2.3), got " + res.status);
  var bodyLen = _bodyLen(res);
  if (bodyLen === 0) throw E("est/empty-body", "a 200 " + op + " response carried an empty body (RFC 7030 sec. 4.1.3 / 4.2.3)");
  var parsed = parseCertsOnly(transferDecode(res.body));
  if (op === "cacerts") return { certificates: parsed.certificates, crls: parsed.crls };
  var issued = findIssuedCert(parsed.certificates, csrSpki);
  if (!issued) throw E("est/issued-cert-not-found", "no returned certificate matched the submitted CSR public key (RFC 5272 sec. 4.1)");
  var chain = parsed.certificates.filter(function (c) { return c !== issued; });
  if (findIssuedCert(chain, csrSpki)) throw E("est/ambiguous-issued-cert", "the enroll response carried more than one certificate matching the submitted CSR public key; the issued certificate is ambiguous (RFC 5272 sec. 4.1)");
  if (opts.strict && chain.length > 0) throw E("est/unexpected-certs", "strict: the enroll response carried " + parsed.certificates.length + " certificates, expected exactly the issued one");
  return { certificate: issued, chain: chain, certificates: parsed.certificates };
}


/**
 * @primitive  pki.est.fullcmc
 * @signature  pki.est.fullcmc(baseUrl, request, opts?) -> Promise<verdict | { retry, retryAfterSeconds }>
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 7030, RFC 8951, RFC 5273, RFC 5272
 * @related    pki.cmc.build, pki.cmc.verify, pki.est.simpleenroll
 *
 * Enroll through the full CMC message layer: POST a Full PKI Request (from `pki.cmc.build`, as a
 * DER Buffer or a PEM `CMS` block) to `<baseUrl>/.well-known/est/fullcmc` as
 * `application/pkcs7-mime; smime-type=CMC-request`, base64 per RFC 8951, over the shared
 * `pki.transport`.
 *
 * A 200 answers with either `smime-type=certs-only` (a Simple PKI Response) or
 * `smime-type=CMC-response` (a Full PKI Response). RFC 7030 sec. 4.3.2 names both, and the label
 * must agree with the bytes. Either way the result is the `pki.cmc.verify` verdict shape, so a
 * caller reads one `outcome` (`issued` / `pending` / `confirm-required` / `pop-required` /
 * `rejected`) regardless of which arm the server chose.
 *
 * The exchange binding is read out of the request itself, never taken on the caller's word: whatever
 * Transaction Identifier, Sender Nonce or Data Return the submitted bytes carry is what the response
 * must echo, and `transactionId` / `senderNonce` / `dataReturn` are a cross-check that is refused if
 * it disagrees. A request that carries none of the three leaves nothing for the response to echo, so
 * the answer is refused instead of being accepted as an enrollment result that could be a replay of
 * any earlier exchange. The code is `cmc/unbound-response` on the `CMC-response` arm, which the CMC
 * layer interprets, and `est/unbound-response` on the `certs-only` arm, which this verb owns. Build
 * the request with a `senderNonce` (`pki.cmc.build`) to bind it, or pass `allowUnboundResponse: true` to
 * accept that it is unbound. The verdict reports which halves ran as `bound` and `boundToRequest`.
 *
 * A 404 **or** a 501 is the distinct `est/not-implemented` verdict, since support for this verb is
 * optional on both sides (sec. 4.3). A 202 surfaces its Retry-After and does not sleep. A
 * rejection carries a CMC response (sec. 4.3.2 makes it a MUST), which is decoded and attached to
 * a typed `est/cmc-failed` as `err.cmc` and `err.httpStatus`, while a body that cannot be read
 * never masks the HTTP fault it arrived with.
 *
 * On the `certs-only` arm the issued certificates are identified by public-key match against the
 * requests that were submitted, the only identification RFC 5272 sec. 4.1 sanctions, since "the
 * certificates are in any order". Every certification request in the message must be answered
 * before the exchange reads as `issued`: a key wanted by N requests needs N certificates, so a
 * bag that answers only some of them, or none, is a refusal and not a partial success. That arm
 * carries no controls, so it cannot echo a Transaction Identifier, Sender Nonce or Data Return: a
 * request that sent those asked for replay binding it cannot provide (the key match is not one,
 * since an old response for the same key still matches), and it is refused as
 * `est/unbound-response`, never accepted with silently none of what was asked for. A request
 * that asked for no binding reaches the same refusal on this arm, for the same reason: nothing here
 * can tie the bag to the exchange, so `allowUnboundResponse: true` is what accepts it. They are
 * surfaced as `issuedCertificates` (with `certificate` the first), distinct from `certificates`,
 * which is the whole returned bag including any chain. Where the requested keys are distinct that
 * list is in request order; where several requests deliberately SHARE one key it is not, and does
 * not claim to be: the public key is the only identification sec. 4.1 sanctions, so when it is
 * shared nothing in the response says which of those requests a given certificate answers. That arm reports `signatureVerified: false`: a certs-only body is
 * a degenerate SignedData with no signers by definition, so its security rests on the authenticated
 * TLS channel, not on a signature.
 *
 * Every EST transport gate holds unchanged, including on a bootstrap enrollment: https-only, an
 * explicit trust anchor required, redirect and size bounds. A Publish Trust Anchors control in the
 * response is SURFACED, never acted on (RFC 5272 sec. 6.15 makes accepting one a manual decision).
 *
 * @opts
 *   - `transport` / `tls` / `label` / `timeout` / `maxResponseBytes` / `maxRedirects` / `proxy` / `now`, as in pki.est.cacerts.
 *   - `transactionId` / `senderNonce` / `dataReturn`: what the request sent. The values are read out
 *     of the request itself; supplying them here cross-checks that, and a disagreement is refused.
 *   - `responderCerts`: extra certificates for CMC signer lookup, for a response that does not carry
 *     its own signer; the certificates the response carries are searched either way. The carrier's
 *     signature MUST be verified (RFC 5272 sec. 3.2.1.3.4), so a `CMC-response` whose signer is found
 *     nowhere and which does not name the opt-out below is refused.
 *   - `responseRecipient` -- key material for a response carried in AuthenticatedData, in the shape
 *     `pki.cms.decrypt` takes. Its MAC is then checked and the verdict reports
 *     `signatureVerified: true`, so the carrier is not reachable only unauthenticated.
 *   - `allowUnverifiedResponse` -- accept a `CMC-response` whose signer certificate cannot be found,
 *     without checking its signature; the verdict then reports `signatureVerified: false`. For an
 *     unauthenticated bootstrap only, and it never excuses a signature that is present and wrong.
 *   - `allowUnboundResponse` -- accept an answer to a request that carried no Transaction Identifier,
 *     Sender Nonce or Data Return, so nothing ties it to this exchange; the verdict then reports
 *     `boundToRequest: false`. A separate question from the one above, because a replayed response
 *     is authentic, so naming one does not name the other.
 *   - `username` / `password` / `allowCrossOriginRedirect` -- as pki.est.simpleenroll.
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var spki = await pki.key.export(pair.publicKey);
 *   var cert = await pki.x509.sign({ subject: "device.example", subjectPublicKey: spki,
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: key });
 *   var csr = await pki.csr.sign({ subject: "device.example", subjectPublicKey: spki }, { key: key });
 *   var request = await pki.cmc.build({ requests: [{ tcr: csr }] }, { cert: cert, key: key });
 *   // a 202 means the CA queued the request -- the verb surfaces the delay, never sleeps
 *   var r = await pki.est.fullcmc("https://ca.example", request,
 *     { transport: function () { return Promise.resolve({ status: 202, headers: { "retry-after": "60" }, body: "" }); } });
 *   r.retry && r.retryAfterSeconds;   // 60
 */
function fullcmc(baseUrl, request, opts) {
  opts = opts || intrinsic.create(null);
  var der, wanted, sent;
  try {
    if (typeof opts !== "object" || Buffer.isBuffer(opts)) throw E("est/bad-input", "pki.est.fullcmc options must be an object");
    opts = _knownOpts(opts, FULLCMC_OPTS, "fullcmc");
    /** @internal Held from the door, before the request is read. What follows traverses the
     * caller's nested objects, and one of those reads must not be able to change which transport
     * the request goes out on, so the value that was checked is the value carried below. */
    var carriedTransport = opts.transport;
    /** @internal Taken before the own-property copy below, so a tls a defaults bag carries on its
     *  prototype is the one the request uses. */
    var snap = _doorSnapshot(opts);
    der = _cmcRequestDer(request);
    wanted = _requestedPublicKeys(der);
    sent = _cmcSent(opts, der);
    /** @internal The copy below keeps own properties only, and a defaults bag holds its options on
     * a prototype, so the transport is put back from the value held at the door. */
    opts = _shallowCopy(opts);
    if (carriedTransport != null) opts.transport = carriedTransport;
    var body = transferEncode(der);
    return _client("fullcmc", "POST", baseUrl, body,
      { accept: "application/pkcs7-mime", "content-type": "application/pkcs7-mime; smime-type=CMC-request" }, opts, snap, undefined, carriedTransport)
      .then(function (res) { return _fullcmcResult(res, opts, wanted, sent); });
  } catch (e) {
    return _rej(e);
  }
}


function _correlateIssued(bag, wanted, arm) {
  if (!wanted.length) {
    throw E("est/no-issued-cert",
      "this /fullcmc request declared no certification request whose key a returned certificate could be " +
      "matched against, so a " + arm + " response cannot be read as an issuance (RFC 5272 sec. 4.1)");
  }
  var byKey = intrinsic.create(null);
  wanted.forEach(function (k) {
    var hex = k.toString("hex");
    if (!byKey[hex]) byKey[hex] = { key: k, want: 0, have: null };
    byKey[hex].want += 1;
  });
  Object.keys(byKey).forEach(function (hex) {
    var e = byKey[hex];
    e.have = _allMatching(bag || [], e.key);
    if (e.have.length < e.want) {
      throw E("est/no-issued-cert",
        "the /fullcmc " + arm + " response carried " + e.have.length + " certificate(s) for a public key " +
        e.want + " certification request(s) asked to have certified, so it does not answer this request " +
        "(RFC 5272 sec. 4.1)");
    }
    if (e.have.length > e.want) {
      throw E("est/ambiguous-issued-cert",
        "the /fullcmc response carried more certificates matching a submitted request key than there were " +
        "requests for it; the issued certificate is ambiguous (RFC 5272 sec. 4.1)");
    }
  });
  return wanted.map(function (k) { return byKey[k.toString("hex")].have.shift(); });
}

function _allMatching(bag, key) {
  var rest = bag.slice(), out = [], hit;
  while ((hit = findIssuedCert(rest, key)) !== null) {
    _push(out,hit);
    rest = rest.filter(function (c) { return c !== hit; });
  }
  return out;
}

function _requestedPublicKeys(der) {
  var out = [], body;
  try { body = cmcFmt.parse(der); }
  catch (e) {
    throw E("est/bad-input",
      "pki.est.fullcmc requires a Full PKI Request (id-cct-PKIData); this input did not parse as one", e);
  }
  if (body.kind !== "pkiData") {
    throw E("est/bad-input",
      "pki.est.fullcmc sends a Full PKI Request (id-cct-PKIData); this input is a " + body.kind);
  }
  (body.requests || []).forEach(function (r) {
    var before = out.length;
    var keyBearing = !!(r.certificationRequestBytes || r.certReqMsgBytes);
    try {
      if (r.certificationRequestBytes) {
        var spki = csr.parse(r.certificationRequestBytes).subjectPublicKeyInfo;
        if (spki && Buffer.isBuffer(spki.bytes)) _push(out,spki.bytes);
        if (out.length === before) _unreadableArm();
        return;
      }
      if (r.certReqMsgBytes) {
        var msgs = crmfFmt.parse(asn1.build.sequence([r.certReqMsgBytes])).messages;
        var msg0 = msgs && msgs[0];
        var tmpl = msg0 && msg0.certReq && msg0.certReq.certTemplate;
        var pk = (tmpl && tmpl.publicKey) ||
          (msg0 && msg0.popo && msg0.popo.poposkInput && msg0.popo.poposkInput.publicKey);
        var pkBytes = Buffer.isBuffer(pk) ? pk : (pk && pk.bytes);
        if (Buffer.isBuffer(pkBytes)) _push(out,pkBytes);
        if (out.length === before) _unreadableArm();
      }
    } catch (e) {
      if (!keyBearing) return;
      throw (e && e.code === "est/bad-input") ? e : E("est/bad-input",
        "a certification request in this Full PKI Request could not be read, so a response could not be " +
        "tied back to it; pki.est.fullcmc will not send a request it cannot check the answer to", e);
    }
  });
  return out;
}

function _unreadableArm() {
  throw E("est/bad-input", "a certification request in this Full PKI Request declares no readable public key");
}

function _cmcSent(opts, der) {
  var carried = _requestBinding(der);
  _assertAgrees("transactionId", opts.transactionId, carried.transactionId);
  _assertAgrees("senderNonce", opts.senderNonce, carried.senderNonce);
  _assertAgrees("dataReturn", opts.dataReturn, carried.dataReturn);
  return {
    transactionId: carried.transactionId,
    senderNonce: _copyBytes(carried.senderNonce),
    dataReturn: _copyBytes(carried.dataReturn),
    bodyPartIDs: carried.bodyPartIDs,
    bodyPartPaths: carried.bodyPartPaths,
    certs: Array.isArray(opts.responderCerts) ? guard.list.copyMap(opts.responderCerts, _copyBytes, undefined, E, "est/bad-input", "opts.responderCerts") : opts.responderCerts,
    recipient: _copyRecipient(opts.responseRecipient),
    allowUnverified: opts.allowUnverifiedResponse === true,
    allowUnbound: opts.allowUnboundResponse === true,
  };
}

function _copyBytes(v) {
  if (!guard.bytes.isByteSource(v)) return v;
  return guard.bytes.snapshotSource(v, EstError, "est/bad-input", "a byte field of the request");
}

function _requestBinding(der) {
  var out = intrinsic.assign(intrinsic.create(null), { transactionId: undefined, senderNonce: undefined, dataReturn: undefined, bodyPartIDs: undefined,
    bodyPartPaths: undefined });
  var body = cmcFmt.parse(der);
  var ids = [];
  var paths = [];
  intrinsic.forEach([body.requests, body.controls, body.cmsSequence, body.otherMsgs], function (list) {
    (list || []).forEach(function (el) {
      if (el && el.bodyPartID != null) { _push(ids,el.bodyPartID); _push(paths,[el.bodyPartID]); }
    });
  });
  _collectNestedPaths(body.cmsSequence, [], paths, 0);
  out.bodyPartIDs = ids;
  out.bodyPartPaths = paths;
  (body.controls || []).forEach(function (c) {
    var field = c.attrType === OID_CMC_TRANSACTION_ID ? "transactionId"
      : c.attrType === OID_CMC_SENDER_NONCE ? "senderNonce"
        : c.attrType === OID_CMC_DATA_RETURN ? "dataReturn" : null;
    if (!field) return;
    if (out[field] !== undefined) {
      throw E("est/bad-input",
        "the Full PKI Request carries more than one " + field + " control, so there is no single value " +
        "the response can be bound to (RFC 5272 sec. 6.6 / 6.4)");
    }
    var v = c.values && c.values.length === 1 ? c.values[0] : null;
    if (!v) {
      throw E("est/bad-input",
        "the Full PKI Request's " + field + " control must carry exactly one value (RFC 5272 sec. 6.6 / 6.4)");
    }
    try {
      out[field] = field === "transactionId"
        ? asn1.read.integer(asn1.decode(v))
        : asn1.read.octetString(asn1.decode(v));
    } catch (e) {
      throw E("est/bad-input",
        "the Full PKI Request's " + field + " control could not be read, so the response could not be " +
        "checked against it; a request is not sent under a binding that cannot be enforced", e);
    }
  });
  return out;
}

var NESTED_PATH_DEPTH_CAP = 8;
function _collectNestedPaths(list, prefix, out, depth) {
  if (depth >= NESTED_PATH_DEPTH_CAP) return;
  (list || []).forEach(function (el) {
    if (!el || el.bodyPartID == null || !el.contentInfoBytes) return;
    var inner;
    try { inner = cmcFmt.parse(el.contentInfoBytes); }
    catch (_e) { /* allow:swallow-unverified the outer request must itself parse for this to run, which already rejects a malformed nested ContentInfo; a payload that survives that and still fails to read back lands on the same no-path refusal the non-pkiData route below takes, which the vectors drive */ return; }
    if (!inner || inner.kind !== "pkiData") return;
    var path = prefix.concat([el.bodyPartID]);
    intrinsic.forEach([inner.requests, inner.controls, inner.cmsSequence, inner.otherMsgs], function (l) {
      (l || []).forEach(function (e2) { if (e2 && e2.bodyPartID != null) _push(out,path.concat([e2.bodyPartID])); });
    });
    _collectNestedPaths(inner.cmsSequence, path, out, depth + 1);
  });
}

function _assertAgrees(name, supplied, carried) {
  if (supplied == null) return;
  var same;
  if (guard.bytes.isByteSource(supplied)) {
    same = Buffer.isBuffer(carried) && guard.bytes.source(supplied, EstError, "est/bad-input", "opts.senderNonce").equals(carried);
  } else {
    same = carried != null &&
      guard.range.authoredInteger(supplied, E, "est/bad-input", "opts." + name) === BigInt(carried);
  }
  if (!same) {
    throw E("est/bad-input",
      "opts." + name + " does not match the " + name + " control the Full PKI Request carries; the " +
      "response is checked against what was sent, so the two must agree (RFC 5272 sec. 6.6 / 6.4)");
  }
}

function _copyRecipient(r) {
  if (!r || typeof r !== "object") return r;
  var out = intrinsic.create(null);
  var rNames = guard.identifier.optionNames(r);
  for (var ri = 0; ri < rNames.length; ri++) out[rNames[ri]] = _copyBytes(r[rNames[ri]]);
  return out;
}

function _shallowCopy(o) {
  var out = guard.identifier.ownOptions(o);
  if (out.auth && typeof out.auth === "object") {
    out.auth = guard.identifier.ownOptions(out.auth);
  }
  return out;
}

function _cmcRequestDer(request) {
  if (guard.bytes.isByteSource(request)) {
    return guard.bytes.snapshotSource(request, EstError, "est/bad-input", "the Full PKI Request");
  }
  if (typeof request === "string") return cms.pemDecode(request);
  throw E("est/bad-input", "pki.est.fullcmc requires the Full PKI Request as DER bytes or a PEM CMS block");
}

function _fullcmcResult(res, opts, wanted, sent) {
  var verdict;
  try {
    verdict = classifyResponse(res.status, res.headers, res.body, { op: "fullcmc", now: opts.now });
  } catch (httpFault) {
    if (!(res.status >= 400 && res.status <= 599)) throw httpFault;
    return _tryDecodeCmcFault(res, sent).then(function (cmcErr) { throw cmcErr || httpFault; });
  }

  if (verdict.status === "not-implemented") {
    throw E("est/not-implemented",
      "the EST server does not implement /fullcmc (HTTP " + verdict.httpStatus + "; RFC 7030 sec. 4.3.2)");
  }
  if (verdict.status === "retry") {
    return { retry: true, retryAfterSeconds: verdict.retryAfterSeconds, retryAfterDate: verdict.retryAfterDate };
  }
  if (verdict.status !== "ok") {
    throw E("est/http-error",
      "an EST /fullcmc response must be HTTP 200 or 202 (RFC 7030 sec. 4.3.2), got " + res.status);
  }

  var bodyLen = _bodyLen(res);
  if (bodyLen === 0) throw E("est/empty-body", "a 200 /fullcmc response carried an empty body (RFC 7030 sec. 4.3.2)");
  var der = transferDecode(res.body);

  var pt200 = _partMediaType(_ciHeader(res.headers, "content-type"));
  if (pt200.ambiguous) {
    throw E("est/bad-content-type",
      "the 200 /fullcmc Content-Type declares more than one smime-type, so which response arm this is " +
      "cannot be told from it (RFC 7030 sec. 4.3.2)");
  }
  var smimeType = pt200.smimeType;
  if (smimeType === "certs-only") {
    var unecho = intrinsic.selectList(["transactionId", "senderNonce", "dataReturn"], function (k) {
      return sent[k] != null;
    });
    if (unecho.length) {
      throw E("est/unbound-response",
        "the request carried " + unecho.join(" / ") + ", which a certs-only response has no controls to " +
        "echo, so the replay binding it asked for cannot be checked (RFC 5272 sec. 6.6 / 6.4)");
    }
    if (sent.allowUnbound !== true) {
      throw E("est/unbound-response",
        "nothing ties this certs-only response to the request just sent: a certs-only body carries no " +
        "controls at all, so build the request with a `senderNonce` (pki.cmc.build) and use a server that " +
        "answers with a CMC-response, or pass `allowUnboundResponse: true` to accept a bag of certificates " +
        "that could answer any earlier request for the same key (RFC 5272 sec. 6.6)");
    }
    var certs = parseCertsOnly(der);
    var issuedCerts = _correlateIssued(certs.certificates, wanted, "certs-only");
    var issued = issuedCerts[0];
    return guard.verdict.of({ outcome: "issued", certificate: issued, issuedCertificates: issuedCerts,
      certificates: certs.certificates, crls: certs.crls,
      controls: [], statuses: [], publishTrustAnchors: null, trusted: false,
      signatureVerified: false,
      bound: { transactionId: false, senderNonce: false, dataReturn: false, bodyPartIDs: false },
      boundToRequest: false });
  }
  return intrinsic.chain(cmcVerify.verify(der, sent), function (verdict) {
    if (verdict.outcome !== "issued") return verdict;
    if (!wanted.length) { verdict.issuedCertificates = []; return verdict; }
    var issuedCerts = _correlateIssued(verdict.certificates, wanted, "CMC-response");
    verdict.certificate = issuedCerts[0];
    verdict.issuedCertificates = issuedCerts;
    return verdict;
  });
}

function _tryDecodeCmcFault(res, sent) {
  return intrinsic.chain(intrinsic.chain(_promiseResolve(_Promise, undefined), function () {
    var pt = _partMediaType(_ciHeader(res.headers, "content-type"));
    if (pt.media !== "application/pkcs7-mime") return null;
    if (pt.ambiguous) return null;
    if (String(pt.smimeType || "").toLowerCase() !== "cmc-response") return null;
    return intrinsic.chain(cmcVerify.verify(transferDecode(res.body), sent), function (verdict) {
      if (verdict.outcome !== "rejected") return null;
      var e = E("est/cmc-failed",
        "the EST server rejected the Full PKI Request: " + verdict.outcome +
        (verdict.failInfo ? " (" + verdict.failInfo + ")" : "") + " [HTTP " + res.status + "]");
      e.cmc = verdict;
      e.httpStatus = res.status;
      return e;
    });
  }), null, function () { return null; });
}

function _isTypedError(e) {
  try { return !!(e && e.isPkiError === true); }
  catch (_re) { return false; }
}

function _causedBy(e, target) {
  if (!target) return false;
  var cur = e, depth = 0;
  while (cur && depth < 8) {
    if (cur === target) return true;
    try { cur = cur.cause; }
    catch (_ce) { return false; }
    depth += 1;
  }
  return false;
}

var ENROLL_HEADERS = intrinsic.assign(intrinsic.create(null), { accept: "application/pkcs7-mime", "content-type": "application/pkcs10" });

function _enrollBound(op, baseUrl, builder, opts, snap) {
  /** @internal Held before anything else the caller supplied is read, and carried to the client:
   * the builder runs during the handshake, so a later read could answer with a different value. */
  var checkedTransport = opts.transport;
  if (_authScheme(opts) === "digest") {
    throw E("est/channel-binding-digest-unsupported",
      "Digest authentication cannot be combined with a channel-bound CSR builder: the Authorization header " +
      "is computed over the request body before the handshake, while the bound body exists only after it " +
      "(RFC 7030 sec. 3.5). Use Basic authentication or a pre-built CSR.");
  }
  var current = null;
  function hopBody() {
    var attempt = { spki: null, error: null, done: false };
    current = attempt;
    return function (channel) {
      return guard.async.deferred(function () { return builder(channel); })
        .then(null, function (e) {
          if (_isTypedError(e)) throw e;
          throw E("est/csr-builder-failed", "the CSR builder threw", e);
        })
        .then(function (built) {
          var der = _csrDer(built);
          if (op === "simplereenroll") reenrollGuard(opts.oldCert, der);
          attempt.spki = csr.parse(der).subjectPublicKeyInfo;
          attempt.done = true;
          return transferEncode(der);
        })
        .then(null, function (e) { attempt.error = e; attempt.done = true; throw e; });
    };
  }
  return _client(op, "POST", baseUrl, hopBody, ENROLL_HEADERS, opts, snap, hopBody, checkedTransport)
    .then(function (res) {
      if (current && current.error) throw current.error;
      if (!current || !current.done) {
        throw E("est/csr-builder-failed",
          "the response was accepted without a completed channel-bound certification request, so no CSR " +
          "was sent on this attempt (RFC 7030 sec. 3.5); a transport must request the body and await it");
      }
      return _certsResult(op, res, opts, current.spki);
    },
    function (e) {
      var failed = current && current.error;
      throw _causedBy(e, failed) ? failed : e;
    });
}

function _enroll(op, baseUrl, csrInput, opts, snap) {
  if (typeof csrInput === "function") return _enrollBound(op, baseUrl, csrInput, opts, snap);
  var checkedTransport = opts.transport;
  var csrDer = _csrDer(csrInput);
  var spki = csr.parse(csrDer).subjectPublicKeyInfo;
  var body = transferEncode(csrDer);
  return _client(op, "POST", baseUrl, body, ENROLL_HEADERS, opts, snap, undefined, checkedTransport)
    .then(function (res) { return _certsResult(op, res, opts, spki); });
}

/**
 * @primitive  pki.est.cacerts
 * @signature  pki.est.cacerts(baseUrl, opts?) -> Promise<{ certificates, crls } | { retry, retryAfterSeconds }>
 * @since      0.3.16
 * @status     stable
 * @spec       RFC 7030, RFC 8951
 * @related    pki.est.simpleenroll, pki.transport.https
 *
 * Fetch a CA's certificates over the wire: GET `<baseUrl>/.well-known/est/cacerts` through
 * the shared `pki.transport` (inject `opts.transport`, else a fail-closed
 * `pki.transport.https`). Returns the raw, unordered certs-only set
 * (`{ certificates, crls }`), or `{ retry: true, retryAfterSeconds }` on a 202 (surfaced,
 * never slept). https-only (`est/insecure-url`); an explicit `opts.tls.anchors` (or an
 * `opts.tls.useSystemStore` opt-in) is required (`est/no-trust-anchors`); the returned CA
 * certificate is not auto-trusted: the caller path-validates it and supplies the accepted
 * anchor on the next call.
 *
 * @opts
 *   - `transport`: an injected `transport(request) -> Promise<{status, headers, body, tls}>`; default pki.transport.https. It must return a promise of the response; anything else is `est/bad-input`.
 *   - `tls` -- { anchors, useSystemStore, cert, key, minVersion, servername, checkServerIdentity, distrustedKeys }. `distrustedKeys` lists SHA-256 SubjectPublicKeyInfo digests (see pki.trust.spkiDigest); a server whose chain carries a listed key is refused with `est/server-key-distrusted`, on every hop including a cross-origin redirect, and a malformed list is `est/bad-input`. A setting not named in that list is refused `est/bad-input`. The verb reads `tls` when it is called, so a change the caller makes to it afterward does not reach the request.
 *   - `label` -- an OPTIONAL CA label path segment; `timeout` / `maxResponseBytes` / `maxRedirects` -- budgets.
 *   - `proxy` -- reach the CA through a forward HTTP proxy (`{ url, auth?, tls? }`; see pki.transport).
 *   - `now` -- receipt time (epoch ms) to render a 202 Retry-After HTTP-date as seconds.
 *   - `auth` -- HTTP authentication: `{ scheme: "basic" | "digest", username, password, allowMD5, allowLegacyQop, maxStaleRetries }`.
 *     There is no `"auto"`: the scheme is chosen here, not by whatever a server offers. `username` / `password`
 *     at the top level are the older form and mean Basic. Answered only after the transport authenticated the server.
 *   - `allowCrossOriginRedirect` -- opt in to following a cross-origin redirect on an unsafe method.
 *     A value other than `true`, `false`, `null` or an absent option is refused `est/bad-input`
 *     before the request goes out.
 * @example
 *   // a live CA uses the default pki.transport.https; here an injected transport returns a canned bag
 *   var r = await pki.est.cacerts("https://ca.example",
 *     { transport: function () { return Promise.resolve({ status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: caCertsDer.toString("base64") }); } });
 *   r.certificates;   // -> [Buffer, ...] raw, unordered
 */
function cacerts(baseUrl, opts) {
  opts = opts || intrinsic.create(null);
  var snap; try { snap = _doorSnapshot(opts); } catch (e) { return _rej(e); }
  return _promiseResolve(_Promise, undefined).then(function () {
    opts = _knownOpts(opts, CACERTS_OPTS, "cacerts");
    return _client("cacerts", "GET", baseUrl, null, { accept: "application/pkcs7-mime" }, opts, snap, undefined, opts.transport);
  }).then(function (res) { return _certsResult("cacerts", res, opts, null); });
}

/**
 * @primitive  pki.est.simpleenroll
 * @signature  pki.est.simpleenroll(baseUrl, csr | builder, opts?) -> Promise<{ certificate, chain, certificates } | { retry, retryAfterSeconds }>
 * @since      0.3.16
 * @status     stable
 * @spec       RFC 7030, RFC 5272
 * @related    pki.csr.sign, pki.est.simplereenroll, pki.est.cacerts
 *
 * Enroll for a certificate: POST a PKCS#10 `csr` (a DER Buffer or a PEM CERTIFICATE REQUEST,
 * e.g. from `pki.csr.sign`) to `<baseUrl>/.well-known/est/simpleenroll` as
 * `application/pkcs10`, over the shared `pki.transport`. Returns the issued certificate
 * chosen by public-key match against the submitted CSR (`certificate`), the remaining
 * certificates (`chain`), and the raw set (`certificates`); or `{ retry: true,
 * retryAfterSeconds }` on a 202. No returned certificate matching the CSR key fails closed
 * (`est/issued-cert-not-found`); `opts.strict` requires exactly the issued certificate. A
 * 401 is answered once with HTTP Basic only when `opts.username`/`password` are supplied and
 * the transport already authenticated the server.
 *
 * For RFC 7030 sec. 3.5 channel binding, pass a BUILDER `(tls) -> csr | Promise<csr>` in place of a
 * CSR. The transport runs it after the handshake with that connection's
 * `{ protocol, cipher, peerCertificate, tlsUnique }`, so the request is signed over the tls-unique of
 * the connection it is POSTed on, which is what links identity and proof-of-possession. Every new
 * connection that carries a request body re-runs the builder and the CSR is recreated for that session
 * (sec. 3.2.1), so a redirect or a Basic-auth retry re-signs; reuse one key pair across invocations,
 * since only the binding changes. A 303 is the exception, because it turns the follow-up into a GET
 * that carries no request body: the certification request stays the one posted, and bound, on the POST
 * connection, and the GET only collects the result.
 * On TLS 1.3 `tlsUnique` is `null`, as RFC 5929 defines no tls-unique there. A builder cannot be combined
 * with Digest authentication (`est/channel-binding-digest-unsupported`): that Authorization header is
 * computed over the body before the handshake the body must be bound to. A builder that throws fails the
 * request `est/csr-builder-failed` and a typed toolkit error it raises keeps its own code; either way no
 * CSR is sent. `simplereenroll` runs its identity check on each built CSR before that CSR is written.
 *
 * @opts
 *   - `transport` / `tls` / `label` / `timeout` / `maxResponseBytes` / `maxRedirects` / `proxy` / `now`, as in pki.est.cacerts.
 *   - `strict`: reject an enroll response that carries more than the single issued certificate.
 *   - `username` / `password` / `auth` -- HTTP credentials: top-level `username` / `password` mean Basic; `auth` (`{ scheme: "basic" | "digest", username, password, ... }`, as in pki.est.cacerts) selects Basic or Digest. Answered only after server authorization (empty username allowed).
 *   - `allowCrossOriginRedirect` -- opt in to following a cross-origin redirect on this POST. A
 *     value other than `true`, `false`, `null` or an absent option is refused `est/bad-input`
 *     before the request goes out.
 * @example
 *   var req = await pki.csr.sign({ subject: "device.example", subjectPublicKey: signerSpki }, { key: signerKeyPkcs8 });
 *   // a 202 means the CA queued the request -- the verb surfaces the delay, never sleeps
 *   var r = await pki.est.simpleenroll("https://ca.example", req,
 *     { transport: function () { return Promise.resolve({ status: 202, headers: { "retry-after": "60" }, body: "" }); } });
 *   r.retry && r.retryAfterSeconds;   // 60
 *   // channel binding: a builder signs the CSR over the connection's own tls-unique. A transport
 *   // stands in for the CA here, so it must request and await the body the way a real one does.
 *   var bound = await pki.est.simpleenroll("https://ca.example",
 *     async function (tls) {
 *       return pki.csr.sign({ subject: "device.example", subjectPublicKey: signerSpki,
 *         challengePassword: tls.tlsUnique.toString("base64") }, { key: signerKeyPkcs8 });
 *     },
 *     { transport: async function (request) {
 *         await request.body({ protocol: "TLSv1.2", cipher: null, peerCertificate: null, tlsUnique: Buffer.alloc(12, 1) });
 *         return { status: 202, headers: { "retry-after": "60" }, body: "" };
 *       } });
 *   bound.retry;   // true
 */
function simpleenroll(baseUrl, csrInput, opts) {
  opts = opts || intrinsic.create(null);
  var snap; try { snap = _doorSnapshot(opts); } catch (e) { return _rej(e); }
  return _promiseResolve(_Promise, undefined).then(function () {
    opts = _knownOpts(opts, SIMPLEENROLL_OPTS, "simpleenroll");
    return _enroll("simpleenroll", baseUrl, csrInput, opts, snap);
  });
}

/**
 * @primitive  pki.est.simplereenroll
 * @signature  pki.est.simplereenroll(baseUrl, csr | builder, opts?) -> Promise<{ certificate, chain, certificates } | { retry, retryAfterSeconds }>
 * @since      0.3.16
 * @status     stable
 * @spec       RFC 7030
 * @related    pki.est.simpleenroll, pki.est.reenrollGuard
 *
 * Renew / rekey a certificate: identical to `pki.est.simpleenroll` but POSTs to
 * `/.well-known/est/simplereenroll` and REQUIRES `opts.oldCert` (the certificate being
 * renewed). Before anything crosses the wire, `reenrollGuard` enforces that the CSR's
 * Subject and SubjectAltName (names and criticality) are byte-identical to `opts.oldCert`
 * (RFC 7030 sec. 4.2.2). A mismatch fails closed (`est/reenroll-subject-mismatch` /
 * `est/reenroll-san-mismatch`) and the transport is never called. A missing `opts.oldCert`
 * is `est/bad-input`.
 *
 * Given a channel-binding BUILDER instead of a CSR (see `pki.est.simpleenroll`), the identity check
 * runs on each CSR the builder produces, inside the post-handshake callback and before that CSR is
 * written, so a mismatch still aborts the request without sending it. The connection is opened in that
 * case, since the builder needs the handshake's tls-unique; a redirect or auth retry rebuilds the CSR
 * and re-checks it.
 *
 * @opts
 *   - `oldCert` -- REQUIRED, the DER certificate being renewed (the re-enroll identity check).
 *   - every option of pki.est.simpleenroll (transport, tls, label, budgets, strict, credentials).
 * @example
 *   // reenrollGuard enforces the RFC 7030 sec. 4.2.2 identity check before anything is sent
 *   var r = await pki.est.simplereenroll("https://ca.example", renewCsr,
 *     { oldCert: signerCertDer, transport: function () { return Promise.resolve({ status: 202, headers: { "retry-after": "60" }, body: "" }); } });
 *   r.retry;   // true
 */
function simplereenroll(baseUrl, csrInput, opts) {
  opts = opts || intrinsic.create(null);
  var snap; try { snap = _doorSnapshot(opts); } catch (e) { return _rej(e); }
  return _promiseResolve(_Promise, undefined).then(function () {
    opts = _knownOpts(opts, SIMPLEREENROLL_OPTS, "simplereenroll");
    if (!opts.oldCert) throw E("est/bad-input", "simplereenroll requires opts.oldCert (the certificate being renewed, RFC 7030 sec. 4.2.2)");
    if (typeof csrInput !== "function") reenrollGuard(opts.oldCert, _csrDer(csrInput));
    return _enroll("simplereenroll", baseUrl, csrInput, opts, snap);
  });
}


function _serverkeygenEncryptionFromCsr(csrDer) {
  var attrs = csr.parse(csrDer).attributes || [];
  var keyId = null, kind = null;
  for (var i = 0; i < attrs.length; i++) {
    if (attrs[i].type !== OID_DECRYPT_KEY_ID && attrs[i].type !== OID_ASYMM_DECRYPT_KEY_ID) continue;
    var thisKind = attrs[i].type === OID_ASYMM_DECRYPT_KEY_ID ? "asymmetric" : "symmetric";
    var vals = attrs[i].values || [];
    if (vals.length !== 1) throw E("est/bad-input", "a serverkeygen key-identifier attribute must carry exactly one value (RFC 7030 sec. 4.4.1)");
    var id;
    try { id = asn1.read.octetString(asn1.decode(vals[0])); }
    catch (e) { throw E("est/bad-input", "a serverkeygen key-identifier attribute value is not a valid OCTET STRING", e); }
    if (keyId !== null && !keyId.equals(id)) throw E("est/bad-input", "the CSR advertised two different serverkeygen key identifiers (RFC 7030 sec. 4.4.1)");
    if (kind !== null && kind !== thisKind) throw E("est/bad-input", "the CSR advertised both a symmetric (DecryptKeyIdentifier) and an asymmetric (AsymmetricDecryptKeyIdentifier) serverkeygen key -- the recipient mechanism is ambiguous (RFC 7030 sec. 4.4.1)");
    keyId = id; kind = thisKind;
  }
  return { requestedEncryption: keyId !== null, expectedRecipientKeyId: keyId, expectedRecipientKind: kind };
}

function _isWordChar(c) { return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95; }
function _subAt(s, sub, i) { var m = sub.length; if (i + m > s.length) return false; for (var k = 0; k < m; k++) { if (_charCodeAt(s, i + k) !== _charCodeAt(sub, k)) return false; } return true; }
function _containsSub(s, sub) { for (var i = 0; i + sub.length <= s.length; i++) { if (_subAt(s, sub, i)) return true; } return false; }
function _wbBefore(s, i) { return i === 0 || !_isWordChar(_charCodeAt(s, i - 1)); }
function _wbAfter(s, j) { return j === s.length || !_isWordChar(_charCodeAt(s, j)); }
function _hasWeakCipherToken(name) {
  if (_containsSub(name, "NULL") || _containsSub(name, "ANON") || _containsSub(name, "EXPORT")) return true;
  var i, n = name.length;
  for (i = 0; i + 3 <= n; i++) {
    if (_subAt(name, "EXP", i) && _wbBefore(name, i)) {
      var c = _charCodeAt(name, i + 3);
      if (c === 45 || c === 95 || (c >= 48 && c <= 57)) return true;
    }
  }
  for (i = 0; i < n; i++) {
    if (_subAt(name, "ADH", i) && _wbBefore(name, i) && _wbAfter(name, i + 3)) return true;
    if (_subAt(name, "AECDH", i) && _wbBefore(name, i) && _wbAfter(name, i + 5)) return true;
  }
  return false;
}
function _assertConfidentialCipher(res) {
  if (!res || !res.tls || !res.tls.cipher) return;
  var c = res.tls.cipher;
  var name = (String(c.name || "") + " " + String(c.standardName || "")).toUpperCase();
  if (_hasWeakCipherToken(name)) throw E("est/weak-cipher", "the serverkeygen channel negotiated a NULL / anonymous / EXPORT cipher (" + (c.standardName || c.name) + "), which cannot protect the delivered private key (RFC 7030 sec. 4.4)");
}

function _ciHeaderList(headers, name) {
  headers = headers || intrinsic.create(null);
  /** @internal The header NAME a value is selected under is folded through the captured conversion on
   *  both sides of the comparison: the match decides which header this response is read from. */
  var lname = _toLowerCase(name), keys = guard.identifier.optionNames(headers), parts = [];
  for (var i = 0; i < keys.length; i++) {
    if (_toLowerCase(keys[i]) !== lname) continue;
    var v = headers[keys[i]];
    if (v == null) continue;
    intrinsic.append(parts, intrinsic.isArray(v) ? intrinsic.join(v, ", ") : _stringOf(v));
  }
  return parts.length ? intrinsic.join(parts, ", ") : null;
}

function _ciHeader(headers, name) {
  headers = headers || intrinsic.create(null);
  var lname = _toLowerCase(name), keys = guard.identifier.optionNames(headers), found = null, n = 0;
  for (var i = 0; i < keys.length; i++) {
    if (_toLowerCase(keys[i]) !== lname) continue;
    n += 1;
    if (n === 1) found = headers[keys[i]];
  }
  if (n > 1) {
    throw E("est/bad-content-type",
      "the response carries more than one " + lname + " header field, so what the body is cannot be told " +
      "from it (RFC 9110 sec. 5.1: field names are case-insensitive)");
  }
  /** @internal One key can still hold SEVERAL values, which is how `node:http` reports a field that
   *  arrived more than once, and these three fields each carry one value. Counting keys alone left a
   *  two-element array to be read as one string: measured, the two orders of the same pair gave
   *  `est/bad-content-type` one way and an accepted classification the other, because the joined text
   *  parsed as a media type in one order and not in the other. */
  if (intrinsic.isArray(found) && found.length > 1) {
    throw E("est/bad-content-type",
      "the response carries " + found.length + " values for " + lname + ", so what the body is cannot be " +
      "told from it (RFC 9110 sec. 5.1)");
  }
  return n === 0 ? null : found;
}

async function _serverkeygenResult(res, opts, derived) {
  var verdict = classifyResponse(res.status, res.headers, res.body, { op: "serverkeygen", now: opts.now });
  if (verdict.status === "retry") return { retry: true, retryAfterSeconds: verdict.retryAfterSeconds, retryAfterDate: verdict.retryAfterDate };
  if (verdict.status !== "ok") throw E("est/http-error", "an EST serverkeygen response must be HTTP 200 or 202 (RFC 7030 sec. 4.4.2), got " + res.status);
  var bodyLen = _bodyLen(res);
  if (bodyLen === 0) throw E("est/empty-body", "a 200 serverkeygen response carried an empty body (RFC 7030 sec. 4.4.2)");
  _assertConfidentialCipher(res);
  var out = parseServerKeygenResponse(res.body, _ciHeader(res.headers, "content-type"), {
    requestedEncryption: derived.requestedEncryption,
    expectedRecipientKeyId: derived.expectedRecipientKeyId,
    expectedRecipientKind: derived.expectedRecipientKind,
    expectedRecipientIssuerSerial: opts.expectedRecipientIssuerSerial,
  });
  if (out.privateKeyDer) {
    var spki;
    try { spki = await key.publicFromPrivate(out.privateKeyDer); }
    catch (e) { throw E("est/key-cert-mismatch", "the cleartext server-generated private key's public half could not be derived to bind it to a returned certificate (RFC 7030 sec. 4.4.2)", e); }
    var bound = findIssuedCert(out.certificates, spki);
    if (!bound) throw E("est/key-cert-mismatch", "the cleartext server-generated private key matches no returned certificate's public key (RFC 7030 sec. 4.4.2)");
    if (findIssuedCert(out.certificates.filter(function (c) { return c !== bound; }), spki)) throw E("est/ambiguous-issued-cert", "more than one returned certificate carries the server-generated key; the issued certificate is ambiguous (RFC 7030 sec. 4.4.2)");
    /** @internal The public half the key states selected the certificate; the pair is then proven
     * with the PRIVATE half, since a private structure states public components of its own that a
     * server could set to the certificate's beside private material that cannot use it. A
     * finite-field Diffie-Hellman PrivateKeyInfo carries the exponent alone, so the value derived
     * from it above IS the proof, at any width the runtime reads. */
    var keyAlg = key.algorithmOidAt(out.privateKeyDer, 1);
    if (keyAlg === null || !key.isDhOid(keyAlg)) {
      var pair;
      try { pair = await key.correspondsTo(out.privateKeyDer, spki); }
      catch (e2) { throw E("est/key-cert-mismatch", "the cleartext server-generated private key could not be exercised with the returned certificate's public key, so the two cannot be shown to be a pair (RFC 7030 sec. 4.4.2)", e2); }
      if (pair !== true) throw E("est/key-cert-mismatch", "the cleartext server-generated private key is not the private half of the returned certificate's public key (RFC 7030 sec. 4.4.2)");
    }
    delete out.privateKeyDer;
  }
  return out;
}

/**
 * @primitive  pki.est.serverkeygen
 * @signature  pki.est.serverkeygen(baseUrl, csr, opts?) -> Promise<{ certificates, privateKey } | { certificates, encryptedKey } | { retry, retryAfterSeconds, retryAfterDate }>
 * @since      0.3.28
 * @status     stable
 * @spec       RFC 7030, RFC 8951
 * @related    pki.est.simpleenroll, pki.est.parseServerKeygenResponse
 *
 * Request a SERVER-GENERATED key pair + certificate: POST the CSR (base64 DER, `Content-Type:
 * application/pkcs10`, identical request encoding to `simpleenroll`) to
 * `<baseUrl>/.well-known/est/serverkeygen`. The two-part `multipart/mixed` response is surfaced as
 * `{ certificates, privateKey }` (a cleartext PKCS#8 `PrivateKeyInfo`) or `{ certificates,
 * encryptedKey }` (the CMS `EnvelopedData` the caller decrypts out-of-band with its key-encryption key;
 * the verb never decrypts, so it is not a decryption oracle), or `{ retry, retryAfterSeconds }` on a 202.
 * The certificates are raw and unordered: unlike `simpleenroll` no leaf is picked, because the CA generated
 * the key so the issued certificate's public key is the generated one, not the throwaway CSR key. A cleartext
 * key is bound to its certificate before it resolves: the delivered private key's public half MUST match
 * exactly one returned certificate (`est/key-cert-mismatch` on none, `est/ambiguous-issued-cert` on more than
 * one), and the key is then proven the private half of that certificate's public key with the key itself
 * (`est/key-cert-mismatch` when it is not; a finite-field DH key, whose structure carries the exponent alone,
 * is proven by the value it derives), so a mis-associated or unusable key is refused, never handed back.
 * The encryption requirement + expected recipient are derived from the CSR's own DecryptKeyIdentifier /
 * AsymmetricDecryptKeyIdentifier attribute; an `opts` value that contradicts the CSR is `est/bad-input`
 * (a cleartext-key downgrade cannot slip past). The delivered key's channel is asserted confidentiality-
 * bearing (a NULL / anonymous / EXPORT cipher is `est/weak-cipher`). https-only, explicit-anchor, and the
 * whole redirect / auth / budget machinery of `simpleenroll` apply.
 *
 * @opts
 *   - `requestedEncryption` / `expectedRecipientKeyId` / `expectedRecipientIssuerSerial` -- OPTIONAL
 *     overrides of the CSR-derived recipient coherence; a value that contradicts the CSR is `est/bad-input`.
 *     `requestedEncryption` is a boolean: a value other than `true`, `false`, `null` or an absent
 *     option is refused `est/bad-input`.
 *   - every option of pki.est.simpleenroll (transport, tls, label, budgets, credentials incl. `auth`).
 * @example
 *   var r = await pki.est.serverkeygen("https://ca.example", csrDer,
 *     { transport: function () { return Promise.resolve({ status: 202, headers: { "retry-after": "60" }, body: "" }); } });
 *   r.retry;   // true -- a 202 is surfaced, never slept
 */
function serverkeygen(baseUrl, csrInput, opts) {
  opts = opts || intrinsic.create(null);
  var snap; try { snap = _doorSnapshot(opts); } catch (e) { return _rej(e); }
  return _promiseResolve(_Promise, undefined).then(function () {
    opts = _knownOpts(opts, SERVERKEYGEN_OPTS, "serverkeygen");
    var checkedTransport = opts.transport;
    var csrDer = _csrDer(csrInput);
    var derived = _serverkeygenEncryptionFromCsr(csrDer);
    /** @internal An override is a value the caller stated, and `null` states nothing: it is the
     * absent form the switch door accepts, so the CSR's own answer stands. Read as present it
     * coerced to `false` and contradicted a CSR the caller never disagreed with. The value is a
     * boolean by the time it reaches here, so it is compared rather than coerced. */
    if (opts.requestedEncryption != null && opts.requestedEncryption !== derived.requestedEncryption) throw E("est/bad-input", "opts.requestedEncryption (" + opts.requestedEncryption + ") contradicts the CSR's advertised key-encryption attribute (" + derived.requestedEncryption + ") (RFC 7030 sec. 4.4.1)");
    // allow:caller-option-presence-tested-against-undefined -- absence means the recipient is not checked against the CSR, so a null must be refused
    if (opts.expectedRecipientKeyId !== undefined) {
      if (!Buffer.isBuffer(opts.expectedRecipientKeyId)) throw E("est/bad-input", "opts.expectedRecipientKeyId must be a Buffer");
      if (derived.expectedRecipientKeyId && !opts.expectedRecipientKeyId.equals(derived.expectedRecipientKeyId)) throw E("est/bad-input", "opts.expectedRecipientKeyId contradicts the key identifier the CSR advertised (RFC 7030 sec. 4.4.1)");
    }
    if (opts.expectedRecipientIssuerSerial != null) {
      var eis = opts.expectedRecipientIssuerSerial;
      if (typeof eis !== "object" || Buffer.isBuffer(eis) || !Buffer.isBuffer(eis.issuer)) throw E("est/bad-input", "opts.expectedRecipientIssuerSerial must be { issuer: Buffer, serialNumber }");
      var s = eis.serialNumber;
      if (!((typeof s === "bigint" && s >= 0n) || (typeof s === "number" && Number.isSafeInteger(s) && s >= 0) || (typeof s === "string" && pkix.allCharsIn(s, _DIGITS_TABLE)))) throw E("est/bad-input", "opts.expectedRecipientIssuerSerial.serialNumber must be a NON-NEGATIVE bigint, a safe non-negative integer, or a decimal digit string (a certificate serial is non-negative, RFC 5280 sec. 4.1.2.2)");
    }
    if ((opts.expectedRecipientKeyId !== undefined || opts.expectedRecipientIssuerSerial != null) && !derived.requestedEncryption) {
      throw E("est/bad-input", "a recipient expectation (expectedRecipientKeyId / expectedRecipientIssuerSerial) implies an encrypted key, but the CSR advertised no DecryptKeyIdentifier / AsymmetricDecryptKeyIdentifier attribute (RFC 7030 sec. 4.4.1)");
    }
    return _client("serverkeygen", "POST", baseUrl, transferEncode(csrDer), { accept: "multipart/mixed", "content-type": "application/pkcs10" }, opts, snap, undefined, checkedTransport)
      .then(function (res) { return _serverkeygenResult(res, opts, derived); });
  });
}


function _csrattrsResult(res, opts) {
  var verdict = classifyResponse(res.status, res.headers, res.body, { op: "csrattrs", now: opts.now });
  if (verdict.status === "none-available") return { available: false, attrs: null };
  if (verdict.status === "retry") throw E("est/http-error", "a /csrattrs response must be HTTP 200, 204, or 404, not 202 (RFC 7030 sec. 4.5.2)");
  if (verdict.status !== "ok") throw E("est/http-error", "an EST csrattrs response must be HTTP 200 / 204 / 404 (RFC 7030 sec. 4.5.2), got " + res.status);
  var bodyLen = _bodyLen(res);
  if (bodyLen === 0) throw E("est/empty-body", "a 200 csrattrs response carried an empty body (RFC 7030 sec. 4.5.2)");
  var attrs = csrattrsFmt.parse(transferDecode(res.body));
  return { available: true, attrs: attrs, plan: buildEnrollAttributes(attrs) };
}

/**
 * @primitive  pki.est.csrattrs
 * @signature  pki.est.csrattrs(baseUrl, opts?) -> Promise<{ available: true, attrs, plan } | { available: false, attrs: null }>
 * @since      0.3.28
 * @status     stable
 * @spec       RFC 7030, RFC 8951, RFC 9908
 * @related    pki.est.simpleenroll, pki.est.buildEnrollAttributes
 *
 * Fetch the CA's CSR-attributes policy: GET `<baseUrl>/.well-known/est/csrattrs` (`Accept:
 * application/csrattrs`). A 200 body is base64-decoded, parsed as an RFC 9908 `CsrAttrs`, and returned
 * with a `plan` (`buildEnrollAttributes`) the caller applies to its next CSR; the verb never auto-applies
 * attributes to a CSR (single responsibility). A 204 or 404 is `{ available: false }` (a valid "no specific
 * attributes") and not an error; an empty SEQUENCE (`30 00`) is a complete empty policy (`attrs.items` empty),
 * distinct from an empty HTTP body (`est/empty-body`). Server auth is not required for this policy GET but a
 * 401 is tolerated (the shared auth path stays live). https-only + explicit-anchor as elsewhere.
 *
 * @opts
 *   - every transport / tls / label / budget / credential option of the other verbs.
 * @example
 *   var r = await pki.est.csrattrs("https://ca.example",
 *     { transport: function () { return Promise.resolve({ status: 404, headers: {}, body: "" }); } });
 *   r.available;   // false -- a 404 is "no CSR-attributes policy available"
 */
function csrattrs(baseUrl, opts) {
  opts = opts || intrinsic.create(null);
  var snap; try { snap = _doorSnapshot(opts); } catch (e) { return _rej(e); }
  return _promiseResolve(_Promise, undefined).then(function () {
    opts = _knownOpts(opts, CSRATTRS_OPTS, "csrattrs");
    return _client("csrattrs", "GET", baseUrl, null, { accept: "application/csrattrs" }, opts, snap, undefined, opts.transport);
  }).then(function (res) { return _csrattrsResult(res, opts); });
}

module.exports = {
  cacerts: cacerts,
  simpleenroll: simpleenroll,
  simplereenroll: simplereenroll,
  serverkeygen: serverkeygen,
  csrattrs: csrattrs,
  transferDecode: transferDecode,
  transferEncode: transferEncode,
  splitMultipartMixed: splitMultipartMixed,
  parseCertsOnly: parseCertsOnly,
  findIssuedCert: findIssuedCert,
  parseServerKeygenResponse: parseServerKeygenResponse,
  classifyResponse: classifyResponse,
  paths: paths,
  challengePasswordFromTlsUnique: challengePasswordFromTlsUnique,
  decryptKeyIdentifierAttr: decryptKeyIdentifierAttr,
  asymmetricDecryptKeyIdentifierAttr: asymmetricDecryptKeyIdentifierAttr,
  smimeCapabilitiesAttr: smimeCapabilitiesAttr,
  buildEnrollAttributes: buildEnrollAttributes,
  reenrollGuard: reenrollGuard,
  fullcmc: fullcmc,
};
