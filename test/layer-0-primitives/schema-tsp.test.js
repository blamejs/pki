// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.schema.tsp (RFC 3161 timestamp protocol: TSTInfo payload,
 * TimeStampResp wire message, and the TimeStampToken wrapper over CMS). Spec-first
 * conformance vectors, RED-first: every valid structure parses to the documented
 * shape; every malformed structure is rejected fail-closed with a typed tsp/* (or
 * leaf-level asn1/*) error. The TSTInfo payload parses standalone; the token wrapper
 * composes pki.schema.cms.parse and asserts the id-ct-TSTInfo content type + the
 * single-signer rule.
 *
 * RED baseline: pki.schema.tsp.* is undefined until the parser lands, so every vector
 * throws — the suite drives the build to GREEN.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var b = pki.asn1.build;
var TAGS = pki.asn1.TAGS;

// ---- OIDs ------------------------------------------------------------
var ID_SIGNED_DATA = "1.2.840.113549.1.7.2";
var ID_DATA        = "1.2.840.113549.1.7.1";
var ID_CT_TSTINFO  = "1.2.840.113549.1.9.16.1.4";
var CT_ATTR        = "1.2.840.113549.1.9.3";  // id-contentType
var MD_ATTR        = "1.2.840.113549.1.9.4";  // id-messageDigest
var SHA256         = "2.16.840.1.101.3.4.2.1";
var SIG_ALG        = "1.2.840.113549.1.1.11";
var POLICY         = "1.3.6.1.4.1.4146.2.3";  // a sample TSA policy OID
var CN             = "2.5.4.3";

// ---- fixture builders ------------------------------------------------
function algId(o) { return b.sequence([b.oid(o)]); }
function name(cn) { return b.sequence([b.set([b.sequence([b.oid(CN), b.utf8(cn)])])]); }
function genRaw(str) { return pki.asn1.encode(0x00, false, TAGS.GENERALIZED_TIME, Buffer.from(str, "latin1")); }
function utcRaw(str) { return pki.asn1.encode(0x00, false, TAGS.UTC_TIME, Buffer.from(str, "latin1")); }
function messageImprint(hashOid, hashBytes) { return b.sequence([algId(hashOid || SHA256), b.octetString(hashBytes || Buffer.alloc(32, 0xAB))]); }
// [tag] IMPLICIT INTEGER: context-primitive over the minimal INTEGER content.
function implicitInt(tag, n) { return b.contextPrimitive(tag, b.integer(BigInt(n)).slice(2)); }
function accuracy(o) {
  o = o || {};
  var c = [];
  if (o.seconds !== undefined) c.push(b.integer(BigInt(o.seconds)));
  if (o.millis !== undefined) c.push(implicitInt(0, o.millis));
  if (o.micros !== undefined) c.push(implicitInt(1, o.micros));
  return b.sequence(c);
}
function tstExtensions(list) { return b.contextConstructed(1, Buffer.concat(list)); }
function extension(oid, val) { return b.sequence([b.oid(oid), b.octetString(val || b.octetString(Buffer.from([1])))]); }

// TSTInfo builder — the 5 mandatory fields, then tag-ordered optionals.
function tstInfo(o) {
  o = o || {};
  if (o.children) return b.sequence(o.children);
  var c = [
    o.version !== undefined ? o.version : b.integer(1n),
    o.policy || b.oid(POLICY),
    o.imprint || messageImprint(),
    o.serial || b.integer(42n),
    o.genTime || genRaw("20260705120000Z"),
  ];
  if (o.accuracy) c.push(o.accuracy);
  if (o.ordering !== undefined) c.push(b.boolean(o.ordering));
  if (o.orderingRaw) c.push(o.orderingRaw);
  if (o.nonce !== undefined) c.push(b.integer(BigInt(o.nonce)));
  if (o.tsa) c.push(b.explicit(0, o.tsa));
  if (o.extensions) c.push(tstExtensions(o.extensions));
  if (o.tail) o.tail.forEach(function (t) { c.push(t); });
  return b.sequence(c);
}

// CMS SignedData token wrapper. A non-id-data eContentType requires signedAttrs
// (content-type == eContentType + message-digest), per RFC 5652 §5.3, and the TSA
// signerInfo carries a SigningCertificate(V2) attribute (RFC 3161 §2.4.2 / RFC 5816).
var SIGNING_CERT_ATTR    = "1.2.840.113549.1.9.16.2.12"; // id-aa-signingCertificate
var SIGNING_CERT_V2_ATTR = "1.2.840.113549.1.9.16.2.47"; // id-aa-signingCertificateV2
function attribute(typeOid, values) { return b.sequence([b.oid(typeOid), b.set(values)]); }
function implicitSetOf(tag, members) { var a = members.slice().sort(Buffer.compare); return b.contextConstructed(tag, Buffer.concat(a)); }
function iasn(cn, s) { return b.sequence([name(cn), b.integer(BigInt(s))]); }
// SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF ESSCertID(v2) } — a
// minimal one-cert value; the hash-vs-certificate binding is a verification concern.
function signingCertValue(hashLen) { return b.sequence([b.sequence([b.sequence([b.octetString(Buffer.alloc(hashLen, 0x0C))])])]); }
function signerInfo(ctOid, opts) {
  opts = opts || {};
  // The content-type signed attribute value MUST equal the eContentType (RFC 5652
  // §5.3), so thread the token's eContentType through.
  var attrs = [attribute(CT_ATTR, [b.oid(ctOid || ID_CT_TSTINFO)]), attribute(MD_ATTR, [b.octetString(Buffer.alloc(32, 0x01))])];
  if (!opts.omitSigningCert) {
    attrs.push(opts.signingCertV2
      ? attribute(SIGNING_CERT_V2_ATTR, [signingCertValue(32)])
      : attribute(SIGNING_CERT_ATTR, [signingCertValue(20)]));
  }
  return b.sequence([
    b.integer(1n), iasn("TSA", 7), algId(SHA256),
    implicitSetOf(0, attrs), algId(SIG_ALG), b.octetString(Buffer.from([0xDE, 0xAD])),
  ]);
}
function signedData(eContentType, eContent, signerCount, signerOpts) {
  var n = signerCount === undefined ? 1 : signerCount;
  var signers = [];
  for (var i = 0; i < n; i++) signers.push(signerInfo(eContentType, signerOpts));
  var encap = eContent !== null
    ? b.sequence([b.oid(eContentType), b.explicit(0, b.octetString(eContent))])
    : b.sequence([b.oid(eContentType)]);
  // RFC 5652 §5.1 — SignedData version is v1 for id-data content, v3 otherwise.
  var version = eContentType === ID_DATA ? 1n : 3n;
  return b.sequence([b.integer(version), b.set([algId(SHA256)]), encap, b.set(signers)]);
}
function timeStampToken(tstInfoDer, opts) {
  opts = opts || {};
  var ct = opts.eContentType || ID_CT_TSTINFO;
  var ec = opts.detached ? null : (tstInfoDer || tstInfo({}));
  return b.sequence([b.oid(ID_SIGNED_DATA), b.explicit(0, signedData(ct, ec, opts.signerCount, opts))]);
}
function pkiStatusInfo(o) {
  o = o || {};
  var c = [b.integer(BigInt(o.status === undefined ? 0 : o.status))];
  if (o.statusString) c.push(b.sequence(o.statusString.map(function (s) { return b.utf8(s); })));
  if (o.failInfo) c.push(o.failInfo);
  return b.sequence(c);
}
function timeStampResp(o) {
  o = o || {};
  if (o.children) return b.sequence(o.children);
  var c = [o.status || pkiStatusInfo({ status: 0 })];
  if (o.token) c.push(o.token);
  return b.sequence(c);
}

function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }
function tstCode(der) { return code(function () { pki.schema.tsp.parseTstInfo(der); }); }
function respCode(der, caps) { return code(function () { pki.schema.tsp.parse(der, caps); }); }
function tokenCode(der) { return code(function () { pki.schema.tsp.parseToken(der); }); }

// ---- ACCEPT — TSTInfo ------------------------------------------------
function testAcceptTstInfo() {
  var m = pki.schema.tsp.parseTstInfo(tstInfo({}));
  check("2. minimal: version 1", m.version === 1);
  check("2. minimal: policy dotted", m.policy === POLICY);
  check("2. minimal: hashedMessage 32 raw bytes", Buffer.isBuffer(m.messageImprint.hashedMessage) && m.messageImprint.hashedMessage.length === 32);
  check("2. minimal: serialNumberHex", m.serialNumberHex === "2a");
  check("2. minimal: genTime Date", m.genTime instanceof Date && m.genTime.toISOString() === "2026-07-05T12:00:00.000Z");
  check("2. minimal: accuracy null", m.accuracy === null);
  check("2. minimal: ordering false", m.ordering === false);
  check("2. minimal: nonce null", m.nonce === null);
  check("2. minimal: tsa null", m.tsa === null);

  var s = pki.schema.tsp.parseTstInfo(tstInfo({ accuracy: accuracy({ seconds: 1 }) }));
  check("3. accuracy seconds only (lossless BigInt)", s.accuracy.seconds === 1n && s.accuracy.millis === 0 && s.accuracy.micros === 0);
  // seconds is OPTIONAL with no DEFAULT (RFC 3161 §2.4.2), so an explicit 0 is a
  // legal encoding — unlike millis/micros, whose 1..999 range excludes 0.
  var z = pki.schema.tsp.parseTstInfo(tstInfo({ accuracy: accuracy({ seconds: 0 }) }));
  check("3b. accuracy explicit seconds 0 accepted (OPTIONAL, no DEFAULT)", z.accuracy.seconds === 0n);
  var mm = pki.schema.tsp.parseTstInfo(tstInfo({ accuracy: accuracy({ millis: 500, micros: 250 }) }));
  check("4. accuracy millis/micros [0]/[1] IMPLICIT", mm.accuracy.millis === 500 && mm.accuracy.micros === 250 && mm.accuracy.seconds === 0n);
  check("5. ordering TRUE present", pki.schema.tsp.parseTstInfo(tstInfo({ ordering: true })).ordering === true);
  var n = pki.schema.tsp.parseTstInfo(tstInfo({ nonce: 123456789 }));
  check("6. nonce BigInt + hex", typeof n.nonce === "bigint" && n.nonce === 123456789n && typeof n.nonceHex === "string");
  var t = pki.schema.tsp.parseTstInfo(tstInfo({ tsa: b.contextPrimitive(2, Buffer.from("tsa@ca.example", "latin1")) }));
  check("7. tsa surfaced raw", t.tsa && Buffer.isBuffer(t.tsa.bytes) && t.tsa.tagNumber === 2);
  check("7b. non-GeneralName tsa rejected", tstCode(tstInfo({ tsa: b.integer(5n) })) === "tsp/bad-tsa");
  // 7c. a malformed GeneralName ALTERNATIVE (3-octet iPAddress [7]) is now rejected —
  //     tsa routes through the shared pkix.generalName form/content validator.
  check("7c. malformed tsa alternative rejected", tstCode(tstInfo({ tsa: b.contextPrimitive(7, Buffer.from([1, 2, 3])) })) === "tsp/bad-tsa");
  // 7d. a valid rfc822Name [1] tsa -> accept (7-bit IA5, primitive).
  check("7d. valid rfc822Name tsa accepted", pki.schema.tsp.parseTstInfo(tstInfo({ tsa: b.contextPrimitive(1, Buffer.from("tsa@ca.example", "latin1")) })).tsa.tagNumber === 1);
  var e = pki.schema.tsp.parseTstInfo(tstInfo({ extensions: [extension("1.3.6.1.5.5.7.48.1.2")] }));
  check("8. extensions [1] IMPLICIT decoded", Array.isArray(e.extensions) && e.extensions.length === 1 && typeof e.extensions[0].oid === "string");
  var big = Buffer.from("00ffffffffffffffff", "hex"); // 9-byte positive with sign pad
  var bs = pki.schema.tsp.parseTstInfo(tstInfo({ serial: pki.asn1.encode(0x00, false, TAGS.INTEGER, big) }));
  check("9. big serial lossless hex", bs.serialNumberHex === "00ffffffffffffffff" && typeof bs.serialNumber === "bigint");
  var fr = pki.schema.tsp.parseTstInfo(tstInfo({ genTime: genRaw("20260705120000.5Z") }));
  check("10. fractional genTime sub-second", fr.genTime.getUTCMilliseconds() === 500 && fr.genTimeFraction === "5");
  // 10b. a sub-millisecond genTime (RFC 3161 §2.4.2 permits any fraction length) is
  //      accepted; genTime is ms-precision and genTimeFraction carries the exact digits.
  var sub = pki.schema.tsp.parseTstInfo(tstInfo({ genTime: genRaw("20260705120000.34352Z") }));
  check("10b. sub-millisecond genTime accepted, fraction lossless", sub.genTime.getUTCMilliseconds() === 343 && sub.genTimeFraction === "34352");
}

// ---- REJECT — TSTInfo ------------------------------------------------
function testRejectTstInfo() {
  check("11. version 2 rejected", tstCode(tstInfo({ version: b.integer(2n) })) === "tsp/bad-version");
  check("12. version ENUMERATED rejected", tstCode(tstInfo({ version: b.enumerated(1n) })) === "asn1/unexpected-tag");
  check("13. missing policy rejected", tstCode(b.sequence([b.integer(1n), messageImprint(), b.integer(42n), genRaw("20260705120000Z")])) !== "NO-THROW");
  check("14. policy not an OID rejected", tstCode(tstInfo({ policy: b.integer(5n) })) === "asn1/unexpected-tag");
  check("15. messageImprint not a SEQUENCE rejected", tstCode(tstInfo({ imprint: b.set([algId(SHA256), b.octetString(Buffer.alloc(32))]) })) === "tsp/bad-message-imprint");
  check("16. hashedMessage not OCTET STRING rejected", tstCode(tstInfo({ imprint: b.sequence([algId(SHA256), b.bitString(Buffer.alloc(32), 0)]) })) === "asn1/unexpected-tag");
  check("17. genTime UTCTime rejected", tstCode(tstInfo({ genTime: utcRaw("260705120000Z") })) === "tsp/bad-gentime");
  check("18. genTime no seconds rejected", tstCode(tstInfo({ genTime: genRaw("202607051200Z") })) === "asn1/bad-generalizedtime");
  check("19. genTime trailing-zero fraction rejected", tstCode(tstInfo({ genTime: genRaw("20260705120000.500Z") })) === "asn1/bad-generalizedtime");
  check("20. genTime empty fraction rejected", tstCode(tstInfo({ genTime: genRaw("20260705120000.Z") })) === "asn1/bad-generalizedtime");
  check("21. genTime comma separator rejected", tstCode(tstInfo({ genTime: genRaw("20260705120000,5Z") })) === "asn1/bad-generalizedtime");
  check("22. genTime no Z rejected", tstCode(tstInfo({ genTime: genRaw("20260705120000") })) === "asn1/bad-generalizedtime");
  check("23. accuracy millis 0 rejected", tstCode(tstInfo({ accuracy: accuracy({ millis: 0 }) })) !== "NO-THROW");
  check("24. accuracy micros 1000 rejected", tstCode(tstInfo({ accuracy: accuracy({ micros: 1000 }) })) === "tsp/bad-accuracy");
  // A negative seconds inverts the [genTime-accuracy, genTime+accuracy] window a
  // verifier computes — the same semantically-impossible class as millis/micros 0.
  check("25. accuracy negative seconds rejected", tstCode(tstInfo({ accuracy: accuracy({ seconds: -5 }) })) === "tsp/bad-accuracy");
  check("26. ordering explicit FALSE rejected", tstCode(tstInfo({ ordering: false })) === "tsp/bad-ordering");
  check("28. accuracy after nonce (out of order) rejected", tstCode(tstInfo({ nonce: 5, tail: [accuracy({ seconds: 1 })] })) !== "NO-THROW");
  check("30. extensions [1] before tsa [0] rejected", tstCode(tstInfo({ tail: [tstExtensions([extension("1.2.3")]), b.explicit(0, b.contextPrimitive(2, Buffer.from("x")))] })) === "tsp/bad-tst-info");
  check("31. unknown [2] trailing field rejected", tstCode(tstInfo({ tail: [b.contextPrimitive(2, Buffer.from("x"))] })) === "tsp/bad-tst-info");
  // 31b. extensions [1] IMPLICIT is SEQUENCE SIZE(1..MAX) — an empty [1] is rejected.
  check("31b. empty extensions rejected", tstCode(tstInfo({ extensions: [] })) === "tsp/bad-extensions");
  // 31c. duplicate extension OID -> reject (RFC 5280 §4.1.2.9 uniqueness).
  check("31c. duplicate extension rejected", tstCode(tstInfo({ extensions: [extension("1.2.3"), extension("1.2.3")] })) === "tsp/duplicate-extension");
}

// ---- PKIStatusInfo / TimeStampResp -----------------------------------
function testResp() {
  var respDer = timeStampResp({ status: pkiStatusInfo({ status: 0 }), token: timeStampToken(tstInfo({})) });
  var g = pki.schema.tsp.parse(respDer);
  check("32. granted response: status 0 + decoded token", g.status === 0 && g.timeStampToken.tstInfo.version === 1);
  // The pem surface: pemDecode returns the exact DER inside the armor.
  var respPem = "-----BEGIN TIMESTAMP RESPONSE-----\n" +
    respDer.toString("base64").replace(/(.{64})/g, "$1\n").replace(/\n$/, "") +
    "\n-----END TIMESTAMP RESPONSE-----\n";
  check("tsp.pemDecode yields the armored DER",
    pki.schema.tsp.pemDecode(respPem, "TIMESTAMP RESPONSE").equals(respDer));
  check("tsp.pemEncode with an explicit label round-trips",
    pki.schema.tsp.pemDecode(pki.schema.tsp.pemEncode(respDer, "TIMESTAMP RESPONSE"), "TIMESTAMP RESPONSE").equals(respDer));
  check("tsp.pemEncode without a label fails closed",
    code(function () { pki.schema.tsp.pemEncode(respDer); }) === "pem/bad-label");
  // 32b. a granted response whose token is not a well-formed CMS TimeStampToken -> a
  //      typed TspError (not a leaked CmsError), so tsp.parse keeps its contract.
  check("32b. granted response with a malformed token -> tsp/bad-token", respCode(timeStampResp({ status: pkiStatusInfo({ status: 0 }), token: b.sequence([b.integer(5n)]) })) === "tsp/bad-token");
  // grantedWithMods(1) is the other granted arm of the status-to-token coupling —
  // it must carry (and decode) a token, and reject when the token is absent.
  var gwm = pki.schema.tsp.parse(timeStampResp({ status: pkiStatusInfo({ status: 1 }), token: timeStampToken(tstInfo({})) }));
  check("32c. grantedWithMods(1) + token parses and decodes", gwm.status === 1 && gwm.timeStampToken.tstInfo.version === 1);
  check("32d. grantedWithMods(1) without token rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 1 }) })) === "tsp/missing-token");
  var badRequestBit = b.bitString(Buffer.from([0x20]), 5); // bit 2 set (badRequest), canonical NamedBitList
  var rej = pki.schema.tsp.parse(timeStampResp({ status: pkiStatusInfo({ status: 2, failInfo: badRequestBit }) }));
  check("33. rejection: status 2, failInfo named bits, no token", rej.status === 2 && rej.failInfo.bits.indexOf("badRequest") !== -1 && rej.timeStampToken === null);
  // 33b. a non-minimal PKIFailureInfo NamedBitList (trailing zero bits not removed) -> reject.
  check("33b. non-minimal failInfo rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 2, failInfo: b.bitString(Buffer.from([0x20]), 0) }) })) === "tsp/bad-failinfo");
  check("34. status ENUMERATED rejected", respCode(timeStampResp({ status: b.sequence([b.enumerated(0n)]) })) === "asn1/unexpected-tag");
  check("35. status 6 (outside 0..5) rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 6 }) })) === "tsp/bad-status");
  check("36. granted without token rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 0 }) })) === "tsp/missing-token");
  check("37. rejection WITH token rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 2 }), token: timeStampToken(tstInfo({})) })) === "tsp/unexpected-token");
  check("39. statusString non-UTF8 rejected", respCode(timeStampResp({ status: b.sequence([b.integer(0n), b.sequence([b.printable("hi")])]), token: timeStampToken(tstInfo({})) })) !== "NO-THROW");
  // 39b. an unsupported PKIFailureInfo bit (bit 1) -> reject (RFC 3161 §2.4.2). bit 1
  //      is 0x40 with a canonical unusedBits of 6, so this probes the value check.
  check("39b. unsupported failInfo bit rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 2, failInfo: b.bitString(Buffer.from([0x40]), 6) }) })) === "tsp/bad-failinfo");
  // 39c. a granted response carrying failInfo is contradictory -> reject.
  check("39c. granted + failInfo rejected", respCode(timeStampResp({ status: pkiStatusInfo({ status: 0, failInfo: b.bitString(Buffer.from([0x20]), 5) }), token: timeStampToken(tstInfo({})) })) === "tsp/unexpected-failinfo");
  // 39d. an empty PKIFreeText statusString (SIZE 1..MAX) -> reject.
  check("39d. empty statusString rejected", respCode(timeStampResp({ status: b.sequence([b.integer(2n), b.sequence([])]) })) === "tsp/bad-status-info");
  // 39e. RFC 3161 sec. 2.4.2 gives failInfo a meaning whenever the token is absent, which is every
  //      status from rejection(2) to revocationNotification(5).
  [2, 3, 4, 5].forEach(function (st) {
    check("39e. failInfo on tokenless status " + st + " is read", respCode(timeStampResp({ status: pkiStatusInfo({ status: st, failInfo: b.bitString(Buffer.from([0x20]), 5) }) })) === "NO-THROW");
  });
}

// ---- Strict-DER (inherited asn1/*) -----------------------------------
function testStrictDer() {
  check("40. indefinite-length outer rejected", tstCode(Buffer.from([0x30, 0x80, 0x00, 0x00])) === "tsp/bad-der");
  check("41. trailing byte rejected", tstCode(Buffer.concat([tstInfo({}), Buffer.from([0x00])])) === "tsp/bad-der");
  check("43. non-minimal serial rejected", tstCode(tstInfo({ serial: Buffer.from([0x02, 0x02, 0x00, 0x01]) })) === "asn1/non-minimal-integer");
}

// ---- Token composition (over CMS) ------------------------------------
function testToken() {
  var tstDer = tstInfo({ nonce: 99 });
  var tk = timeStampToken(tstDer);
  var parsed = pki.schema.tsp.parseToken(tk);
  check("44. token accept: TSTInfo decoded", parsed.tstInfo.version === 1 && parsed.tstInfo.nonce === 99n);
  check("44. token accept: single signerInfo surfaced", parsed.signerInfo && Array.isArray(parsed.certificates));
  // 44a. the raw eContent (verification feed for the CMS message-digest) is byte-exact.
  check("44a. raw eContent surfaced byte-exact", Buffer.isBuffer(parsed.eContent) && parsed.eContent.equals(tstDer));
  // The TSTInfo is decoded out of the eContent the CMS layer hands back, so its decode restarts
  // node counting from zero and takes the caller's caps the way the carrier does. The carrier
  // here counts far fewer nodes than the TSTInfo, because the root decode stops at the eContent
  // OCTET STRING; the controls measure that rather than assume it.
  function nodeCount(node) {
    var n = 1;
    (node.children || []).forEach(function (kid) { n += nodeCount(kid); });
    return n;
  }
  var manyExts = [];
  for (var xi = 1; xi <= 40; xi++) {
    manyExts.push(extension("1.3.6.1.4.1.4." + xi, b.octetString(b.sequence([b.integer(BigInt(xi))]))));
  }
  var richTst = tstInfo({ extensions: manyExts });
  var richTk = timeStampToken(richTst);
  var carrierNodes = nodeCount(pki.asn1.decode(richTk));
  var tstNodes = nodeCount(pki.asn1.decode(richTst));
  check("48a. CONTROL: the carrier counts fewer nodes than the TSTInfo inside it",
        carrierNodes < tstNodes);
  check("48a. CONTROL: the token parses with no caps", pki.schema.tsp.parseToken(richTk).tstInfo.version === 1);
  check("48a. CONTROL: the carrier alone decodes under a cap between the two counts",
        pki.asn1.decode(richTk, { maxItems: tstNodes - 1 }).children.length === 2);
  check("48a. a cap the carrier satisfies still refuses the TSTInfo that exceeds it",
        code(function () { pki.schema.tsp.parseToken(richTk, { maxItems: tstNodes - 1 }); }) === "tsp/too-large");
  check("48a. CONTROL: a cap the TSTInfo satisfies parses through the same door",
        pki.schema.tsp.parseToken(richTk, { maxItems: tstNodes }).tstInfo.version === 1);

  // A TimeStampResp carries a token, and the token carries a TSTInfo. A cap named at the response
  // door reaches both, not just the response envelope.
  var richResp = timeStampResp({ token: richTk });
  check("48b. CONTROL: the response parses with no caps",
        pki.schema.tsp.parse(richResp).timeStampToken.tstInfo.version === 1);
  check("48b. CONTROL: the response envelope alone decodes under a cap between the two counts",
        pki.asn1.decode(richResp, { maxItems: tstNodes - 1 }).children.length === 2);
  check("48b. a cap the response satisfies still refuses the TSTInfo inside its token",
        respCode(richResp, { maxItems: tstNodes - 1 }) === "tsp/too-large");
  check("48b. CONTROL: a cap the TSTInfo satisfies parses through the same door",
        pki.schema.tsp.parse(richResp, { maxItems: tstNodes }).timeStampToken.tstInfo.version === 1);

  check("45. wrong eContentType rejected", tokenCode(timeStampToken(tstInfo({}), { eContentType: ID_DATA })) === "tsp/wrong-econtent-type");
  check("46. detached token rejected", tokenCode(timeStampToken(tstInfo({}), { detached: true })) === "tsp/detached-token");
  check("47. multi-signer token rejected", tokenCode(timeStampToken(tstInfo({}), { signerCount: 2 })) === "tsp/multi-signer");
  // RFC 3161 §2.4.2 / RFC 5816 — the TSA certificate identifier MUST be present as
  // a SigningCertificate (or SigningCertificateV2) signed attribute; a token whose
  // signerInfo carries neither is structurally nonconformant.
  check("47b. token without a SigningCertificate attribute rejected", tokenCode(timeStampToken(tstInfo({}), { omitSigningCert: true })) === "tsp/missing-signing-certificate");
  check("47c. token with SigningCertificateV2 accepted (RFC 5816)", tokenCode(timeStampToken(tstInfo({}), { signingCertV2: true })) === "NO-THROW");
  // 44b. parseToken accepts a PEM-armored token regardless of label (RFC 3161 has no
  //      standard label), de-armoring with the TSP rules before the CMS parse.
  var tokDer = timeStampToken(tstInfo({}));
  var pem = "-----BEGIN TIMESTAMP TOKEN-----\n" + tokDer.toString("base64").replace(/(.{64})/g, "$1\n") + "\n-----END TIMESTAMP TOKEN-----\n";
  check("44b. non-CMS-labeled PEM token accepted", tokenCode(pem) === "NO-THROW");
  // 44c. a token that is not a well-formed CMS message throws a typed TspError, never a
  //      leaked CmsError (parseToken wraps the composed cms.parse).
  var c44c = tokenCode(b.sequence([b.integer(5n)]));
  check("44c. malformed token -> tsp/bad-token (typed)", c44c === "tsp/bad-token");
  // 44d. an AuthenticatedData ContentInfo whose eContentType is id-ct-TSTInfo now
  //      DECODES via cms.parse (it is no longer a deferred content type), but it is
  //      not a SignedData -- parseToken must reject it with a typed TspError before
  //      dereferencing SignedData-only fields (signerInfos), never a raw TypeError.
  var ID_CT_AUTHDATA = "1.2.840.113549.1.9.16.1.2";
  var HMAC_SHA256 = "1.2.840.113549.2.9";
  var authEncap = b.sequence([b.oid(ID_CT_TSTINFO), b.explicit(0, b.octetString(tstInfo({})))]);
  var ktriR = b.sequence([b.integer(0n), iasn("R", 9), algId("1.2.840.113549.1.1.1"), b.octetString(Buffer.from([0xAA, 0xBB]))]);
  // A VALID AuthenticatedData (RFC 5652 sec. 9): digestAlgorithm [1] + authAttrs [2]
  // (content-type == the id-ct-TSTInfo eContentType, message-digest), so cms.parse
  // SUCCEEDS -- and parseToken must still reject it (it is not a SignedData) with a
  // typed code, not a raw TypeError on the absent signerInfos.
  var authAttrs = [attribute(CT_ATTR, [b.oid(ID_CT_TSTINFO)]), attribute(MD_ATTR, [b.octetString(Buffer.alloc(32, 0x02))])];
  var authData = b.sequence([b.integer(0n), b.set([ktriR]), algId(HMAC_SHA256),
    b.contextConstructed(1, b.oid(SHA256)), authEncap, implicitSetOf(2, authAttrs), b.octetString(Buffer.alloc(32, 0x4D))]);
  var authToken = b.sequence([b.oid(ID_CT_AUTHDATA), b.explicit(0, authData)]);
  check("44d. AuthenticatedData token (not SignedData) rejected typed", tokenCode(authToken) === "tsp/not-signed-data");
  // 44e-44g. a well-formed CMS SignedData token that passes every structural token
  //          gate (content type, single signer, SigningCertificate attr) but whose
  //          encapsulated eContent is NOT a decodable TSTInfo -- parseToken decodes the
  //          inner payload and MUST keep its typed-TspError contract at each layer, never
  //          leak a bare codec error nor accept the malformed payload.
  // 44e. the inner eContent is a well-formed DER value of the wrong type (an INTEGER,
  //      not the TSTInfo SEQUENCE) -> the schema walk rejects it fail-closed.
  check("44e. token with a non-TSTInfo eContent -> tsp/bad-tst-info", tokenCode(timeStampToken(b.integer(2n))) === "tsp/bad-tst-info");
  // 44f. the inner eContent is undecodable DER (a SEQUENCE header claiming more content
  //      than is present) -> the embedded-DER decode fails and surfaces tsp/bad-der.
  check("44f. token with an undecodable eContent -> tsp/bad-der", tokenCode(timeStampToken(Buffer.from([0x30, 0x05, 0x02, 0x01, 0x01]))) === "tsp/bad-der");
  // 44g. the inner TSTInfo decodes as DER but a leaf carries the wrong tag (version is
  //      ENUMERATED, not INTEGER) -> the leaf-level codec fault is wrapped into the
  //      typed tsp/bad-der, not leaked as a bare asn1/* error from the composed decode.
  check("44g. token whose inner TSTInfo has a codec fault -> tsp/bad-der", tokenCode(timeStampToken(tstInfo({ version: b.enumerated(1n) }))) === "tsp/bad-der");
}

// ---- Dispatch + coercion ---------------------------------------------
function testDispatch() {
  var resp = timeStampResp({ status: pkiStatusInfo({ status: 0 }), token: timeStampToken(tstInfo({})) });
  var r = pki.schema.parse(resp);
  check("48. response routes to tsp", r && r.status !== undefined && r.validity === undefined);
  check("48. all() lists tsp", pki.schema.all().indexOf("tsp") !== -1);
  // 48b. a TOKENLESS TimeStampResp (a bare PKIStatusInfo) shares the SEQUENCE-of-1
  //      shape with an OCSPRequest; it must route to tsp (whose detector is the strict
  //      refinement), not be shadowed by ocsp-request.
  var tokenless = pki.schema.parse(timeStampResp({ status: pkiStatusInfo({ status: 2, statusString: ["rejected"] }) }));
  check("48b. tokenless response routes to tsp, not ocsp-request", tokenless && tokenless.status === 2 && tokenless.requestList === undefined);
  // 49. a CMS SignedData (OID-first) still routes to cms, not tsp.
  var cmsMsg = b.sequence([b.oid(ID_SIGNED_DATA), b.explicit(0, b.sequence([b.integer(1n), b.set([]), b.sequence([b.oid(ID_DATA)]), b.set([])]))]);
  check("49. cms routes to cms, not tsp", pki.schema.parse(cmsMsg).signerInfos !== undefined);
  // 50. a bare TSTInfo is NOT auto-routed (INTEGER-then-OID leads; no tsp detector matches a payload).
  check("50. bare TSTInfo not auto-routed", code(function () { pki.schema.parse(tstInfo({})); }) === "schema/unknown-format");
  // 51. input coercion via the shared parse-entry.
  check("51. non-buffer input -> tsp/bad-input", respCode(42) === "tsp/bad-input");
  // 52. multi-defect fail-closed.
  var c52 = tstCode(tstInfo({ version: b.integer(2n), genTime: utcRaw("260705120000Z"), ordering: false }));
  check("52. multi-defect fail-closed (typed reject)", c52 !== "NO-THROW" && c52.indexOf("RAW:") !== 0);
}

function run() {
  testAcceptTstInfo();
  testRejectTstInfo();
  testResp();
  testStrictDer();
  testToken();
  testDispatch();
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
