// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.est (RFC 7030 / 8951 / 9908 EST protocol codecs + validators).
 * Transport-agnostic: every codec, validator, and builder is exercised without a
 * socket. RED-first: pki.est is undefined until the module lands, so every vector
 * throws -- the suite drives it GREEN. Fail-closed with typed est/* codes; the
 * certs-only + serverkeygen validators constrain the shipped cms.parse output.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var vectors = require("../helpers/vectors");
var b = pki.asn1.build;

var ID_SIGNED_DATA = "1.2.840.113549.1.7.2";
var ID_ENVELOPED_DATA = "1.2.840.113549.1.7.3";
var ID_DATA        = "1.2.840.113549.1.7.1";
var RSA_OID        = "1.2.840.113549.1.1.1";
var AES256_CBC     = "2.16.840.1.101.3.4.1.42";
var AES256_WRAP    = "2.16.840.1.101.3.4.1.45";
var ECDSA_SHA256   = "1.2.840.10045.4.3.2";
var SAN_OID        = "2.5.29.17";
var EXTREQ_OID     = "1.2.840.113549.1.9.14";
var DECRYPT_KEY_ID = "1.2.840.113549.1.9.16.2.37";
var CHALLENGE_PW   = "1.2.840.113549.1.9.7";

var KEM_ORI_OID = "1.2.840.113549.1.9.16.13.3";  // id-ori-kem (RFC 9629)
function algId(o) { return b.sequence([b.oid(o)]); }
// A KEM-recipient EnvelopedData ContentInfo (KEMRecipientInfo under the ori [4]
// arm, RFC 9629) with a subjectKeyIdentifier recipient. Uses unregistered kem /
// kdf / wrap OIDs so no algorithm-specific length rule fires.
function kemEnvelopedKeyCI(skid) {
  var kemri = b.sequence([
    b.integer(0n),                                     // version
    b.contextPrimitive(0, Buffer.from(skid)),          // rid = subjectKeyIdentifier [0]
    algId("1.3.6.1.4.1.99999.1"),                      // kem (unregistered)
    b.octetString(Buffer.from([1, 2, 3, 4])),          // kemct
    algId("1.3.6.1.4.1.99999.2"),                      // kdf (unregistered)
    b.integer(32n),                                    // kekLength
    algId("1.3.6.1.4.1.99999.3"),                      // wrap (unregistered)
    b.octetString(Buffer.from([0xAA, 0xBB])),          // encryptedKey
  ]);
  var ori = b.contextConstructed(4, Buffer.concat([b.oid(KEM_ORI_OID), kemri]));  // [4] { oriType, oriValue }
  var eci = b.sequence([b.oid(ID_SIGNED_DATA), algId(AES256_CBC), b.contextPrimitive(0, Buffer.from([0x11, 0x22]))]);
  var env = b.sequence([b.integer(3n), b.set([ori]), eci]);   // ori recipient -> EnvelopedData version 3
  return b.sequence([b.oid(ID_ENVELOPED_DATA), b.explicit(0, env)]);
}
// A minimal, structurally valid CMS EnvelopedData ContentInfo (one KTRI, opaque
// ciphertext) -- the server-generated encrypted-key shape (RFC 7030 sec. 4.4.2):
// the encapsulated content type is id-signedData (the SignedData holding the key).
// o.skid: a Buffer -> a subjectKeyIdentifier recipient (ktri v2, envelope v2);
// otherwise an issuerAndSerialNumber recipient (ktri v0, envelope v0).
// o.innerType overrides the encapsulated content type for the reject vector.
function envelopedKeyCI(o) {
  o = o || {};
  var iasn = b.sequence([b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("R")])])]), b.integer(9n)]);
  var rid = o.skid ? b.contextPrimitive(0, Buffer.from(o.skid)) : iasn;
  var ktri = b.sequence([b.integer(o.skid ? 2n : 0n), rid, algId(RSA_OID), b.octetString(Buffer.from([0xAA, 0xBB]))]);
  var eciChildren = [b.oid(o.innerType || ID_SIGNED_DATA), algId(AES256_CBC)];
  if (o.emptyContent) eciChildren.push(b.contextPrimitive(0, Buffer.alloc(0)));   // encryptedContent [0] present but zero-length
  else if (!o.detached) eciChildren.push(b.contextPrimitive(0, Buffer.from([0x11, 0x22])));   // encryptedContent [0] (omitted = detached)
  var eci = b.sequence(eciChildren);
  var env = b.sequence([b.integer(o.skid ? 2n : 0n), b.set([ktri]), eci]);
  return b.sequence([b.oid(ID_ENVELOPED_DATA), b.explicit(0, env)]);
}
// A structurally valid PKCS#10 CSR reusing REAL_CERT's raw subject + SPKI, with
// an optional extensionRequest SubjectAltName (o.san = raw GeneralNames DER). The
// signature is a placeholder BIT STRING (csr.parse is structural, not verifying).
function extReqAttr(sanVal, critical) {
  var extChildren = [b.oid(SAN_OID)];
  if (critical) extChildren.push(b.boolean(true));                                  // critical BOOLEAN (DEFAULT FALSE)
  extChildren.push(b.octetString(sanVal));
  var exts = b.sequence([b.sequence(extChildren)]);                                 // Extensions ::= SEQ OF Extension
  return b.sequence([b.oid(EXTREQ_OID), b.set([exts])]);                            // extensionRequest Attribute
}
function reenrollCsr(o) {
  o = o || {};
  var tbs = pki.asn1.decode(REAL_CERT).children[0];
  var subjectDer = o.subjectDer || tbs.children[5].bytes;
  var spkiDer = tbs.children[6].bytes;
  var sans = o.sans || (o.san !== undefined ? [o.san] : []);
  var attrList = sans.map(function (sv) { return extReqAttr(sv, o.criticalSan); });
  // [0] IMPLICIT SET OF Attribute: DER-sort when more than one is present.
  var attrs = attrList.length ? Buffer.concat(attrList.slice().sort(Buffer.compare)) : Buffer.alloc(0);
  var cri = b.sequence([b.integer(0n), subjectDer, spkiDer, b.contextConstructed(0, attrs)]);
  return b.sequence([cri, algId(ECDSA_SHA256), b.bitString(Buffer.from([1, 2, 3]), 0)]);
}

// A real EC certificate (universal-SEQUENCE plain-certificate CertificateChoices).
var REAL_CERT = pki.schema.x509.pemDecode(vectors.CERT_EC_PEM);

// Build a certs-only CMS Simple PKI Response (RFC 5272 sec. 4.1): SignedData with
// no eContent, EMPTY signerInfos, certificates in the certificates [0] field.
function certsOnly(certs, o) {
  o = o || {};
  var sd = [b.integer(BigInt(o.version === undefined ? 1 : o.version)), b.set(o.digestAlgs || []), b.sequence([b.oid(o.eContentType || ID_DATA)])];
  if (o.eContent) sd[2] = b.sequence([b.oid(o.eContentType || ID_DATA), b.explicit(0, b.octetString(o.eContent))]);
  if (certs) sd.push(b.contextConstructed(0, Buffer.concat(certs.slice().sort(Buffer.compare))));
  if (o.crls) sd.push(b.contextConstructed(1, Buffer.concat(o.crls.slice().sort(Buffer.compare))));
  sd.push(b.set(o.signers || []));
  return b.sequence([b.oid(ID_SIGNED_DATA), b.explicit(0, b.sequence(sd))]);
}
// A minimal SignerInfo (issuerAndSerialNumber, no signedAttrs) for the not-certs-only vector.
function signerInfo() {
  var name = b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("S")])])]);
  return b.sequence([b.integer(1n), b.sequence([name, b.integer(1n)]), b.sequence([b.oid("2.16.840.1.101.3.4.2.1")]), b.sequence([b.oid("1.2.840.10045.4.3.2")]), b.octetString(Buffer.from([1, 2]))]);
}

// A minimal, structurally valid X.509 CRL (CertificateList): v1, no revoked list,
// the inner + outer signature algorithms agreeing (crl.parse checks that).
function validCrl() {
  var tbs = b.sequence([
    b.sequence([b.oid(ECDSA_SHA256)]),                                           // signature AlgId
    b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("Test CA")])])]),    // issuer
    b.utcTime(new Date("2026-01-01T00:00:00Z")),                                 // thisUpdate
  ]);
  return b.sequence([tbs, b.sequence([b.oid(ECDSA_SHA256)]), b.bitString(Buffer.from([0x00]), 0)]);
}

function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }

// ---- transfer codec (RFC 8951 sec. 3/3.1) ----------------------------
function testTransferCodec() {
  var der = certsOnly([REAL_CERT]);
  var b64 = der.toString("base64");
  // 30. CRLF-wrapped base64 decodes (receivers tolerate CR/LF/space/tab).
  var wrapped = b64.replace(/(.{16})/g, "$1\r\n");
  check("30. CRLF-wrapped base64 decodes", pki.est.transferDecode(wrapped).equals(der));
  // 31. bare single-line base64 decodes.
  check("31. bare base64 decodes", pki.est.transferDecode(b64).equals(der));
  // 31b. transferEncode round-trips (DER -> base64 -> DER).
  check("31b. transferEncode round-trip", pki.est.transferDecode(pki.est.transferEncode(der)).equals(der));
  // 31c. transferEncode fails closed on a detached-backed Buffer (reads as zero-length).
  check("31c. transferEncode rejects a detached Buffer", code(function () { var ab = new ArrayBuffer(3); var bb = Buffer.from(ab); structuredClone(ab, { transfer: [ab] }); pki.est.transferEncode(bb); }) === "est/bad-input");
  // 32. a hostile non-alphabet byte -> est/bad-base64 fail-closed.
  check("32. hostile byte rejected", code(function () { pki.est.transferDecode(b64.slice(0, 8) + "*" + b64.slice(9)); }) === "est/bad-base64");
  // 32b. a detached-backed Buffer reads as zero-length: the text guard must fail
  // closed typed here (matching the byte boundaries), not decode as empty.
  check("32b. detached-backed Buffer rejected", code(function () {
    var ab = new ArrayBuffer(8); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.est.transferDecode(b);
  }) === "est/bad-input");
  // 32b. a non-canonical / truncated body (length 1 mod 4, e.g. "A") -> est/bad-base64,
  //      not a silently truncated decode.
  check("32b. truncated base64 rejected", code(function () { pki.est.transferDecode("A"); }) === "est/bad-base64");
  check("32c. unpadded base64 rejected", code(function () { pki.est.transferDecode("QQ"); }) === "est/bad-base64");
  // 33. an oversize body -> est/too-large BEFORE decode.
  check("33. oversize body rejected", code(function () { pki.est.transferDecode("A".repeat(pki.C.LIMITS.DER_MAX_BYTES * 2)); }) === "est/too-large");
  // 33b. a CRLF-wrapped body whose DECODED DER is exactly at the limit is accepted:
  //      the pre-decode ceiling allows normal line-wrapping whitespace (the wrapped
  //      form exceeds a base64-length-only cap even though the DER is within bounds).
  var atLimit = Buffer.alloc(pki.C.LIMITS.DER_MAX_BYTES, 0);
  var wrappedLimit = atLimit.toString("base64").replace(/(.{64})/g, "$1\r\n");
  check("33b. CRLF-wrapped near-limit body accepted", pki.est.transferDecode(wrappedLimit).length === atLimit.length);
}

// ---- certs-only validators (RFC 7030 sec. 4.1.3 / 4.2.3) -------------
function testCertsOnly() {
  // 34. a 3-cert certs-only response parses; certs surfaced raw, as-received.
  var three = pki.est.parseCertsOnly(certsOnly([REAL_CERT, REAL_CERT, REAL_CERT]));
  check("34. 3-cert certs-only parses", three.certificates.length === 3 && Buffer.isBuffer(three.certificates[0]));
  // 36. certs-only with NO certificates -> est/no-certificates.
  check("36. zero certificates rejected", code(function () { pki.est.parseCertsOnly(certsOnly(null)); }) === "est/no-certificates");
  // 37. a valid CRL present in crls is accepted and surfaced (RFC 5272 MAY).
  var withCrl = pki.est.parseCertsOnly(certsOnly([REAL_CERT], { crls: [validCrl()] }));
  check("37. crl surfaced", Array.isArray(withCrl.crls) && withCrl.crls.length === 1);
  // 37b. a [1] otherRevInfo RevocationInfoChoice is not a CRL -> est/bad-crl
  //      (an otherRevInfo forces SignedData version 5, RFC 5652 sec. 5.1).
  //      The format OID is an UNREGISTERED id-ri leaf, so the CMS parse surfaces the entry opaquely
  //      and est's own refusal is the one that fires. Under `id-ri-ocsp-response` the interior is
  //      walked as an OCSPResponse (RFC 5940 sec. 2), an empty SEQUENCE there is a malformed response,
  //      and the parse would throw first as est/bad-response, which is not what this row tests.
  //      `other [1] IMPLICIT OtherRevocationInfoFormat` carries its two fields DIRECTLY: the implicit
  //      tag replaces the SEQUENCE's universal tag, so wrapping a SEQUENCE inside the [1] produces a
  //      one-child arm the CMS parse refuses before this module's own rule is reached.
  var otherRevInfo = b.contextConstructed(1,
    Buffer.concat([b.oid("1.3.6.1.5.5.7.16.99"), b.sequence([])]));
  check("37b. otherRevInfo choice rejected", code(function () { pki.est.parseCertsOnly(certsOnly([REAL_CERT], { crls: [otherRevInfo], version: 5 })); }) === "est/bad-crl");
  // 37c. a universal SEQUENCE that is not a CertificateList -> est/bad-crl.
  check("37c. non-CRL SEQUENCE rejected", code(function () { pki.est.parseCertsOnly(certsOnly([REAL_CERT], { crls: [b.sequence([b.integer(1n)])] })); }) === "est/bad-crl");
  // 38. a SignerInfo present -> est/not-certs-only (P2).
  check("38. signerInfo present rejected", code(function () { pki.est.parseCertsOnly(certsOnly([REAL_CERT], { signers: [signerInfo()] })); }) === "est/not-certs-only");
  // 39. eContent present -> est/not-certs-only.
  check("39. eContent present rejected", code(function () { pki.est.parseCertsOnly(certsOnly([REAL_CERT], { eContent: Buffer.from("x") })); }) === "est/not-certs-only");
  // 40. eContentType not id-data -> rejected.
  check("40. eContentType not id-data rejected", code(function () { pki.est.parseCertsOnly(certsOnly([REAL_CERT], { eContentType: ID_SIGNED_DATA, version: 3 })); }) === "est/not-certs-only");
  // 41. a [2] v2AttrCert CertificateChoices element -> est/bad-certificate-choice.
  var attrCertEl = b.contextConstructed(2, b.sequence([b.integer(1n)]));
  check("41. attrcert choice rejected", code(function () { pki.est.parseCertsOnly(certsOnly([attrCertEl], { version: 4 })); }) === "est/bad-certificate-choice");
  // 41b. a universal SEQUENCE that is not a valid X.509 Certificate -> est/bad-certificate
  //      (the tag check alone would let a malformed SEQUENCE through).
  check("41b. non-certificate SEQUENCE rejected", code(function () { pki.est.parseCertsOnly(certsOnly([b.sequence([b.integer(1n)])])); }) === "est/bad-certificate");
  // 42. findIssuedCert matches the issued cert by public key (SPKI bytes).
  var spki = pki.schema.x509.parse(REAL_CERT).subjectPublicKeyInfo;
  var found = pki.est.findIssuedCert([REAL_CERT], spki);
  check("42. findIssuedCert matches by public key", Buffer.isBuffer(found) && found.equals(REAL_CERT));
  check("42b. findIssuedCert null on no match", pki.est.findIssuedCert([REAL_CERT], { bytes: Buffer.from([0x30, 0x00]) }) === null);
}

// ---- serverkeygen (RFC 7030 sec. 4.4) -------------------------------
function testServerKeygen() {
  var pkcs8 = b.sequence([b.integer(0n), b.sequence([b.oid("1.3.101.112")]), b.octetString(Buffer.alloc(34, 7))]);
  var certPart = certsOnly([REAL_CERT]);
  function multipart(parts, boundary) {
    boundary = boundary || "estBoundary";
    var body = parts.map(function (p) { return "--" + boundary + "\r\nContent-Type: " + p.ct + "\r\n\r\n" + p.body; }).join("\r\n");
    return body + "\r\n--" + boundary + "--\r\n";
  }
  var ct = 'multipart/mixed; boundary="estBoundary"';
  // 43. pkcs8 part + certs-only part -> PrivateKeyInfo + cert list.
  var body43 = multipart([{ ct: "application/pkcs8", body: pkcs8.toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  var r43 = pki.est.parseServerKeygenResponse(body43, ct, {});
  check("43. two-part pkcs8 + certs", !!r43.privateKey && Array.isArray(r43.certificates) && r43.certificates.length === 1);
  // 45. missing terminal boundary -> est/bad-multipart.
  var noTerm = '--estBoundary\r\nContent-Type: application/pkcs8\r\n\r\n' + pkcs8.toString("base64") + "\r\n";
  check("45. missing terminator rejected", code(function () { pki.est.parseServerKeygenResponse(noTerm, ct, {}); }) === "est/bad-multipart");
  // 46. three parts -> rejected fail-closed.
  var body46 = multipart([{ ct: "application/pkcs8", body: "AA==" }, { ct: "application/pkcs8", body: "AA==" }, { ct: "text/plain", body: "x" }]);
  check("46. three parts rejected", code(function () { pki.est.parseServerKeygenResponse(body46, ct, {}); }) === "est/bad-multipart");
  // 46b. a look-alike key media type (application/pkcs8evil) is not a valid part -> est/bad-multipart.
  var body46b = multipart([{ ct: "application/pkcs8evil", body: pkcs8.toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("46b. look-alike key media type rejected", code(function () { pki.est.parseServerKeygenResponse(body46b, ct, {}); }) === "est/bad-multipart");
  // 46c. a stray smime-type=server-generated-key on the wrong media type is not a key part.
  var body46c = multipart([{ ct: "text/plain; smime-type=server-generated-key", body: "AA==" }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("46c. smime-type on wrong media type rejected", code(function () { pki.est.parseServerKeygenResponse(body46c, ct, {}); }) === "est/bad-multipart");
  // 46e. a smime-type-like substring inside another quoted parameter is NOT the
  //      smime-type parameter -> the part is not dispatched as the encrypted key.
  var body46e = multipart([{ ct: 'application/pkcs7-mime; name="; smime-type=server-generated-key"', body: "AA==" }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("46e. quoted smime-type substring not a key part", code(function () { pki.est.parseServerKeygenResponse(body46e, ct, { requestedEncryption: true }); }) === "est/bad-multipart");
  // 46f. the certificate part must be smime-type=certs-only too (RFC 7030 sec. 4.4.2);
  //      a bare application/pkcs7-mime cert part is rejected.
  var body46f = multipart([{ ct: "application/pkcs8", body: pkcs8.toString("base64") }, { ct: "application/pkcs7-mime", body: certPart.toString("base64") }]);
  check("46f. cert part missing certs-only rejected", code(function () { pki.est.parseServerKeygenResponse(body46f, ct, {}); }) === "est/bad-multipart");
  // 46d. a "--boundaryX" line is NOT an RFC 2046 delimiter -> it stays part body,
  //      not a split point (a raw-substring split would treat it as a boundary).
  var trick = "--bnd\r\nContent-Type: text/plain\r\n\r\nhello\r\n--bndX still body\r\nmore\r\n--bnd--\r\n";
  var tparts = pki.est.splitMultipartMixed(trick, 'multipart/mixed; boundary="bnd"');
  check("46d. non-delimiter --boundaryX stays body", tparts.length === 1 && /--bndX still body/.test(tparts[0].body));
  // 46i. The boundary is the parameter that decides where a response body is divided, and the media
  // type decides which reader each part goes to. Both were produced by operations read off the live
  // prototype and the live global: a replaced `Array.prototype.push` turned a `boundary=wire` header
  // into `forged`, and a replaced global `String` turned `text/plain` into `application/pkcs8`.
  var realPushE = Array.prototype.push;
  var realStringE = global.String;
  var boundaryParts, pushSeen = 0, stringSeen = 0;
  try {
    // Pass-through counters rather than forged answers: a `String` that answers one value for every
    // argument refuses at the outer media-type check and the probe never reaches the boundary.
    Array.prototype.push = function () { pushSeen += 1; return realPushE.apply(this, arguments); };
    global.String = function (v) { stringSeen += 1; return realStringE(v); };
    boundaryParts = pki.est.splitMultipartMixed(trick, 'multipart/mixed; boundary="bnd"');
  } finally {
    Array.prototype.push = realPushE;
    global.String = realStringE;
  }
  check("46i. the boundary and the part media type are read through captured operations (" +
    boundaryParts.length + " part(s), push x" + pushSeen + ", String x" + stringSeen + ")",
  boundaryParts.length === 1 && pushSeen === 0 && stringSeen === 0);
  // 46g/46h. RFC 2045 sec. 5.1 gives a parameter at most one value. Two boundaries
  // name two different splits of the same body, and two smime-types on a part leave
  // which part it is undecided -- neither is resolvable by taking the first, since
  // the choice IS the answer.
  check("46g. two boundary parameters -> ambiguous, refused",
    code(function () { pki.est.splitMultipartMixed(trick, 'multipart/mixed; boundary="bnd"; boundary="other"'); })
      === "est/bad-multipart");
  check("46h. two smime-types on a part -> ambiguous, refused",
    code(function () {
      pki.est.parseServerKeygenResponse(
        body43.replace("application/pkcs8",
          "application/pkcs7-mime; smime-type=server-generated-key; smime-type=certs-only"), ct, {});
    }) === "est/bad-multipart");
  /* 46j/46k. The work a multipart response can ask for is counted before it is done (CWE-834,
     CWE-770). Measured before the caps: a 7031 KiB body declaring 200,000 parts was split into all
     200,000 in 276 ms. The bounds are the same `C.LIMITS` rows the MIME reader uses, so one structural
     concept has one number. */
  var estCaps = require("../../lib/constants.js").LIMITS;
  var overParts = new Array(estCaps.MIME_MAX_PARTS + 3).join("--bnd\r\nContent-Type: text/plain\r\n\r\nx\r\n") + "--bnd--\r\n";
  check("46j. a part count over MIME_MAX_PARTS -> refused",
    code(function () { pki.est.splitMultipartMixed(Buffer.from(overParts, "latin1"), 'multipart/mixed; boundary="bnd"'); })
      === "est/bad-multipart");
  // CONTROL: a part count AT the cap still splits, so the arm above is a bound, not a blanket refusal.
  var atParts = new Array(estCaps.MIME_MAX_PARTS + 1).join("--bnd\r\nContent-Type: text/plain\r\n\r\nx\r\n") + "--bnd--\r\n";
  check("46j. CONTROL a part count AT the cap still splits",
    pki.est.splitMultipartMixed(Buffer.from(atParts, "latin1"), 'multipart/mixed; boundary="bnd"').length
      === estCaps.MIME_MAX_PARTS);
  /* RFC 2046 sec. 5.1.1 discards everything after the closing delimiter, so an epilogue cannot spend
     the part budget. A body at the cap carrying boundary-looking epilogue lines splits into the same
     parts as the same body without them. */
  var atPartsEpilogue = atParts + "--bnd\r\n--bnd\r\n--bnd\r\nignored epilogue\r\n";
  check("46j. CONTROL an epilogue that looks like a delimiter does not spend the part budget",
    pki.est.splitMultipartMixed(Buffer.from(atPartsEpilogue, "latin1"), 'multipart/mixed; boundary="bnd"').length
      === estCaps.MIME_MAX_PARTS);
  /* A Content-Type is parameter-counted as it is split, like the MIME reader's. Measured before the
     cap: a 3.8 MiB Content-Type carrying 1,000,000 parameters was ACCEPTED in 194 ms and 100 MiB of
     resident memory, and a part's media type splits the value a second time. */
  var ctCapBody = Buffer.from("--bnd\r\nContent-Type: text/plain\r\n\r\nx\r\n--bnd--\r\n", "latin1");
  var overCtParams = 'multipart/mixed; boundary="bnd"';
  for (var cp = 0; cp < estCaps.MIME_MAX_PARAMS + 1; cp++) overCtParams += "; q" + cp + "=v";
  check("46o. a Content-Type parameter count over MIME_MAX_PARAMS is refused",
    code(function () { pki.est.splitMultipartMixed(ctCapBody, overCtParams); }) === "est/bad-multipart");
  // CONTROL: a Content-Type AT the cap still splits, so the arm above is a bound and not a refusal
  // of every parameterized media type. `boundary` is one of the 256, so this adds 255 more.
  var atCtParams = 'multipart/mixed; boundary="bnd"';
  for (var ap3 = 0; ap3 < estCaps.MIME_MAX_PARAMS - 1; ap3++) atCtParams += "; q" + ap3 + "=v";
  check("46o. CONTROL a Content-Type AT the cap still splits",
    pki.est.splitMultipartMixed(ctCapBody, atCtParams).length === 1);
  var overHeaders = "";
  for (var eh = 0; eh < estCaps.MIME_MAX_HEADERS + 1; eh++) overHeaders += "X-H-" + eh + ": v\r\n";
  check("46k. a per-part header count over MIME_MAX_HEADERS -> refused",
    code(function () {
      pki.est.splitMultipartMixed(Buffer.from("--bnd\r\n" + overHeaders + "\r\nx\r\n--bnd--\r\n", "latin1"),
        'multipart/mixed; boundary="bnd"');
    }) === "est/bad-multipart");
  // CONTROL: a per-part header count AT the cap still parses, and the headers arrive.
  var atHeaders = "";
  for (var ah2 = 0; ah2 < estCaps.MIME_MAX_HEADERS; ah2++) atHeaders += "X-H-" + ah2 + ": v\r\n";
  check("46k. CONTROL a per-part header count AT the cap still parses",
    pki.est.splitMultipartMixed(Buffer.from("--bnd\r\n" + atHeaders + "\r\nx\r\n--bnd--\r\n", "latin1"),
      'multipart/mixed; boundary="bnd"')[0].headers["x-h-0"] === "v");
  /* 46l/46m/46n. The same ambiguity on EST's own three readers, each of which resolves a name to one
     value. Measured before the rules: a PART declaring Content-Type twice took the LAST line, so the
     same two lines swapped reported `application/pkcs7-mime; smime-type=certs-only` one way and
     `application/pkcs8` the other, which is which part is the private key and which is the
     certificate; `boundary; boundary="bnd"` was accepted where `boundary="a"; boundary="b"` was
     refused, because only a valued occurrence was counted; and a Content-Type arriving as a
     two-element array was refused in one order and accepted in the other. */
  var partTwoCt = "--bnd\r\nContent-Type: application/pkcs8\r\n" +
    "Content-Type: application/pkcs7-mime; smime-type=certs-only\r\n\r\nP\r\n--bnd--\r\n";
  var partTwoCtSwapped = "--bnd\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\n" +
    "Content-Type: application/pkcs8\r\n\r\nP\r\n--bnd--\r\n";
  check("46l. a part declaring one header field twice is refused, in either order",
    code(function () { pki.est.splitMultipartMixed(Buffer.from(partTwoCt, "latin1"), 'multipart/mixed; boundary="bnd"'); })
      === "est/bad-multipart" &&
    code(function () { pki.est.splitMultipartMixed(Buffer.from(partTwoCtSwapped, "latin1"), 'multipart/mixed; boundary="bnd"'); })
      === "est/bad-multipart");
  // CONTROL: one of each still parses, and a part may still carry several DIFFERENT fields.
  var partOneCt = "--bnd\r\nContent-Type: application/pkcs8\r\nContent-Transfer-Encoding: base64\r\n\r\nP\r\n--bnd--\r\n";
  var okParts = pki.est.splitMultipartMixed(Buffer.from(partOneCt, "latin1"), 'multipart/mixed; boundary="bnd"');
  check("46l. CONTROL distinct part header fields still parse",
    okParts.length === 1 && okParts[0].contentType === "application/pkcs8" &&
    okParts[0].headers["content-transfer-encoding"] === "base64");
  var oneBodyPart = "--bnd\r\nContent-Type: text/plain\r\n\r\nx\r\n--bnd--\r\n";
  /* RFC 2231 sec. 3 and sec. 4 spell one parameter three ways, and sec. 7 makes them the same
     logical parameter. This reader assembles neither the extended nor the continued form, so a
     reader that does splits the body somewhere else: measured, `boundary*=us-ascii''DECOY;
     boundary=REAL` split on REAL and was accepted. */
  check("46p. an RFC 2231 spelling beside the plain one is a repeat, in either order",
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), "multipart/mixed; boundary*=us-ascii''DECOY; boundary=\"bnd\""); })
      === "est/bad-multipart" &&
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), "multipart/mixed; boundary=\"bnd\"; boundary*=us-ascii''DECOY"); })
      === "est/bad-multipart" &&
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), "multipart/mixed; boundary*0=b; boundary*1=nd; boundary=\"bnd\""); })
      === "est/bad-multipart");
  // CONTROL: a different base attribute spelled RFC 2231 is not a repeat of the boundary.
  check("46p. CONTROL an RFC 2231 spelling of ANOTHER attribute still splits",
    pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), "multipart/mixed; charset*=us-ascii''x; boundary=\"bnd\"").length === 1);
  /* Continuation segments ALONE carry no plain occurrence, so this reader holds no boundary rather
     than one that differs from an RFC 2231 reader's, and the missing boundary is what refuses. */
  check("46q. a boundary spelled only as a continuation is refused for being absent, not ambiguous",
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), "multipart/mixed; boundary*0=b; boundary*1=nd"); })
      === "est/bad-multipart");
  check("46m. a bare parameter name beside a valued one is a repeat, in either order",
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), 'multipart/mixed; boundary; boundary="bnd"'); })
      === "est/bad-multipart" &&
    code(function () { pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), 'multipart/mixed; boundary="bnd"; boundary'); })
      === "est/bad-multipart");
  // CONTROL: a single bare parameter is not a repeat, and a single valued one still splits.
  check("46m. CONTROL one boundary parameter still splits",
    pki.est.splitMultipartMixed(Buffer.from(oneBodyPart, "latin1"), 'multipart/mixed; boundary="bnd"').length === 1);
  check("46n. a single-value response header arriving as a two-element array is refused, either order",
    code(function () {
      pki.est.classifyResponse(200, { "content-type": ["application/pkcs8", "application/pkcs7-mime"] }, Buffer.from("x"), { op: "cacerts" });
    }) === "est/bad-content-type" &&
    code(function () {
      pki.est.classifyResponse(200, { "content-type": ["application/pkcs7-mime", "application/pkcs8"] }, Buffer.from("x"), { op: "cacerts" });
    }) === "est/bad-content-type");
  // CONTROL: the ordinary string form, and a one-element array, are unambiguous and still classify.
  check("46n. CONTROL a string and a one-element array still classify",
    pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, Buffer.from("x"), { op: "cacerts" }).status === "ok" &&
    pki.est.classifyResponse(200, { "content-type": ["application/pkcs7-mime; smime-type=certs-only"] }, Buffer.from("x"), { op: "cacerts" }).status === "ok");
  // 47. whitespace before the semicolon is tolerated (erratum 5779 rejected).
  var r47 = pki.est.parseServerKeygenResponse(body43, 'multipart/mixed ; boundary="estBoundary"', {});
  check("47. whitespace before ; tolerated", !!r47.privateKey);
  // 49. a cleartext pkcs8 part when encryption was requested -> est/expected-encrypted-key.
  check("49. cleartext key when encryption requested", code(function () { pki.est.parseServerKeygenResponse(body43, ct, { requestedEncryption: true }); }) === "est/expected-encrypted-key");
  // 48. an encrypted key part carrying a real EnvelopedData -> encryptedKey surfaced.
  var encPart = "application/pkcs7-mime; smime-type=server-generated-key";
  var body48 = multipart([{ ct: encPart, body: envelopedKeyCI().toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  var r48 = pki.est.parseServerKeygenResponse(body48, ct, { requestedEncryption: true });
  check("48. encrypted key part -> EnvelopedData surfaced", !!r48.encryptedKey && r48.encryptedKey.contentTypeName === "envelopedData" && r48.certificates.length === 1);
  // 48b. an encrypted-labeled key part that is a SignedData (not EnvelopedData) -> est/bad-key-part.
  var body48b = multipart([{ ct: encPart, body: certsOnly([REAL_CERT]).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("48b. non-EnvelopedData encrypted key rejected", code(function () { pki.est.parseServerKeygenResponse(body48b, ct, { requestedEncryption: true }); }) === "est/bad-key-part");
  // 48b2. an EnvelopedData that encapsulates id-data (not id-signedData) -> est/bad-key-part.
  var body48b2 = multipart([{ ct: encPart, body: envelopedKeyCI({ innerType: ID_DATA }).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("48b2. non-SignedData encapsulated content rejected", code(function () { pki.est.parseServerKeygenResponse(body48b2, ct, { requestedEncryption: true }); }) === "est/bad-key-part");
  // 48b3. a detached EnvelopedData (no encryptedContent) has no ciphertext -> est/bad-key-part.
  var body48b3 = multipart([{ ct: encPart, body: envelopedKeyCI({ detached: true }).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("48b3. detached EnvelopedData key rejected", code(function () { pki.est.parseServerKeygenResponse(body48b3, ct, { requestedEncryption: true }); }) === "est/bad-key-part");
  // 48b4. a present-but-zero-length encryptedContent is as void as a detached one --
  //       the shared cms.assertAttachedCiphertext rejects null OR empty (RFC 5652 sec. 6.1).
  var body48b4 = multipart([{ ct: encPart, body: envelopedKeyCI({ emptyContent: true }).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  check("48b4. empty encryptedContent key rejected", code(function () { pki.est.parseServerKeygenResponse(body48b4, ct, { requestedEncryption: true }); }) === "est/bad-key-part");
  // 48c. the recipient key id matches the advertised decryptKeyID -> accepted.
  var kid = Buffer.from([0x33, 0x44]);
  var bodySkid = multipart([{ ct: encPart, body: envelopedKeyCI({ skid: kid }).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  var r48c = pki.est.parseServerKeygenResponse(bodySkid, ct, { requestedEncryption: true, expectedRecipientKeyId: kid });
  check("48c. matching recipient key id accepted", !!r48c.encryptedKey);
  // 48d. a DIFFERENT recipient key id than advertised -> est/recipient-mismatch fail-closed.
  check("48d. recipient key id mismatch rejected", code(function () { pki.est.parseServerKeygenResponse(bodySkid, ct, { requestedEncryption: true, expectedRecipientKeyId: Buffer.from([0x99, 0x99]) }); }) === "est/recipient-mismatch");
  // 48e. a KEM-recipient (RFC 9629) key id is collected too -> a matching one is accepted.
  var bodyKem = multipart([{ ct: encPart, body: kemEnvelopedKeyCI(kid).toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  var r48e = pki.est.parseServerKeygenResponse(bodyKem, ct, { requestedEncryption: true, expectedRecipientKeyId: kid });
  check("48e. KEM recipient key id matched", !!r48e.encryptedKey);
  // 48f-g. an issuerAndSerialNumber recipient (the server mapped the advertised
  //        identifier to a cert) is matched by opts.expectedRecipientIssuerSerial.
  var recipIssuer = b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("R")])])]);
  var bodyIas = multipart([{ ct: encPart, body: envelopedKeyCI().toString("base64") }, { ct: "application/pkcs7-mime; smime-type=certs-only", body: certPart.toString("base64") }]);
  var r48f = pki.est.parseServerKeygenResponse(bodyIas, ct, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: recipIssuer, serialNumber: 9n } });
  check("48f. issuerAndSerial recipient matched", !!r48f.encryptedKey);
  check("48g. issuerAndSerial mismatch rejected", code(function () { pki.est.parseServerKeygenResponse(bodyIas, ct, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: recipIssuer, serialNumber: 42n } }); }) === "est/recipient-mismatch");
}

// ---- builders -------------------------------------------------------
function testBuilders() {
  // 50. a 12-byte channel binding -> challengePassword = its base64; parse-back shows the attr.
  var attr = pki.est.challengePasswordFromTlsUnique(Buffer.alloc(12, 0x5a));
  check("50. challengePassword attr from tls-unique", Buffer.isBuffer(attr) && pki.asn1.decode(attr).children[0] && pki.asn1.read.oid(pki.asn1.decode(attr).children[0]) === CHALLENGE_PW);
  // 50a. the channel binding accepts any BufferSource, not only a Buffer: an ArrayBuffer of the same
  // bytes builds the identical attribute. Before the widening the one-form Buffer.isBuffer gate refused it.
  var _cbAB = new ArrayBuffer(12); new Uint8Array(_cbAB).fill(0x5a);
  check("50a. challengePasswordFromTlsUnique accepts an ArrayBuffer channel binding (#68)",
    Buffer.compare(pki.est.challengePasswordFromTlsUnique(_cbAB), attr) === 0);
  // 50b. a > 190-byte binding (base64 > 255) -> est/tls-unique-too-long.
  check("50b. over-long tls-unique rejected", code(function () { pki.est.challengePasswordFromTlsUnique(Buffer.alloc(200, 1)); }) === "est/tls-unique-too-long");
  // 51. decrypt-key attributes encode to attributes carrying the right OID.
  var dk = pki.est.decryptKeyIdentifierAttr(Buffer.from([1, 2, 3]));
  check("51. decryptKeyIdentifier attr", pki.asn1.read.oid(pki.asn1.decode(dk).children[0]) === DECRYPT_KEY_ID);
  var caps = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP }]);
  check("51b. smimeCapabilities attr", pki.asn1.read.oid(pki.asn1.decode(caps).children[0]) === "1.2.840.113549.1.9.15");
  // 52. csrattrs -> plan: template priority (a CsrAttrs with template + legacy uses template only).
  var tplAttr = b.sequence([b.oid("1.2.840.113549.1.9.16.2.61"), b.set([b.sequence([b.integer(0n), b.contextConstructed(1, Buffer.alloc(0))])])]);
  var legacy = b.sequence([b.oid(RSA_OID), b.set([b.integer(2048n)])]);
  var csrattrsParsed = pki.schema.csrattrs.parse(b.sequence([tplAttr, legacy]));
  var plan = pki.est.buildEnrollAttributes(csrattrsParsed);
  check("52. template priority: plan derived from template only", plan.fromTemplate === true);
  // 53. challengePassword OID in the response -> channelBindingRequired, no password invented.
  var plan53 = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.oid(CHALLENGE_PW)])));
  check("53. challengePassword -> channelBindingRequired flag", plan53.channelBindingRequired === true);
  // 53b. an empty rsaEncryption key-type hint ("any size") is carried into the plan.
  var planAny = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.sequence([b.oid(RSA_OID), b.set([])])])));
  check("53b. empty key-type hint -> keyType any", !!planAny.keyType && planAny.keyType.type === "rsaEncryption" && planAny.keyType.keySize === null);
  // 53c. two key-type attributes (rsaEncryption + ecPublicKey) -> ambiguous, fail closed
  //      (RFC 9908 sec. 3.2 non-template form: exactly one key-type attribute).
  var twoKt = b.sequence([b.sequence([b.oid(RSA_OID), b.set([])]), b.sequence([b.oid("1.2.840.10045.2.1"), b.set([])])]);
  check("53c. two key-type attributes rejected", code(function () { pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(twoKt)); }) === "est/ambiguous-key-type");
  // 53d. a registered-but-unmodeled bare OID (ecdsaWithSHA384 signature-scheme
  //      instruction, RFC 8951) is surfaced on unhandled, never silently dropped.
  var sigPlan = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.oid("1.2.840.10045.4.3.3")])));
  check("53d. registered unmodeled OID surfaced", sigPlan.unhandled.length === 1 && sigPlan.unhandled[0].oid === "1.2.840.10045.4.3.3" && sigPlan.unhandled[0].name === "ecdsaWithSHA384");
  // 53e. a non-RSA/EC key type (Ed25519) is modeled as keyType, not unhandled.
  var planEd = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.sequence([b.oid("1.3.101.112"), b.set([])])])));
  check("53e. Ed25519 key-type modeled", !!planEd.keyType && planEd.keyType.type === "Ed25519" && planEd.unhandled.length === 0);
  // 53f. rsaEncryption + Ed25519 are two key types -> ambiguous, fail closed.
  var twoKt2 = b.sequence([b.sequence([b.oid(RSA_OID), b.set([])]), b.sequence([b.oid("1.3.101.112"), b.set([])])]);
  check("53f. mixed RSA + Ed25519 key types rejected", code(function () { pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(twoKt2)); }) === "est/ambiguous-key-type");
  // 53g. an undecoded key type's raw values (RFC 9908 key-type parameters) are
  //      surfaced on keyType.values, never silently dropped.
  var planEdParam = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.sequence([b.oid("1.3.101.112"), b.set([b.integer(1n)])])])));
  check("53g. non-RSA key-type params preserved", planEdParam.keyType.type === "Ed25519" && Array.isArray(planEdParam.keyType.values) && planEdParam.keyType.values.length === 1);
  // 54. reenrollGuard: the new CSR carries the old cert's subject bytes; a mutated subject rejects.
  check("54. reenrollGuard surfaces the old subject for reuse", pki.est.reenrollGuard(REAL_CERT).subjectDn === pki.schema.x509.parse(REAL_CERT).subject.dn);
  var OLD_SAN = pki.schema.x509.parse(REAL_CERT).extensions.filter(function (e) { return e.oid === SAN_OID; })[0].value;
  // 54b. a re-enroll CSR reusing subject + the identical SAN passes.
  check("54b. matching subject + SAN accepted", pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ san: OLD_SAN })).subjectDn === pki.schema.x509.parse(REAL_CERT).subject.dn);
  // reenrollGuard reads the re-enroll CSR through csr.parse, which takes any BufferSource: an
  // ArrayBuffer CSR guards identically to a Buffer.
  var _reCsr = reenrollCsr({ san: OLD_SAN });
  var _reCsrAB = new ArrayBuffer(_reCsr.length); new Uint8Array(_reCsrAB).set(_reCsr);
  check("54b'. reenrollGuard accepts an ArrayBuffer CSR (via csr.parse)",
    pki.est.reenrollGuard(REAL_CERT, _reCsrAB).subjectDn === pki.schema.x509.parse(REAL_CERT).subject.dn);
  // 54c. the old cert has a SAN but the CSR omits it -> est/reenroll-san-mismatch (RFC 7030 sec. 4.2.2 MUST).
  check("54c. omitted SAN rejected", code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({})); }) === "est/reenroll-san-mismatch");
  // 54d. the CSR requests a DIFFERENT SAN -> est/reenroll-san-mismatch.
  var otherSan = b.sequence([b.contextPrimitive(2, Buffer.from("other.example", "latin1"))]);
  check("54d. changed SAN rejected", code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ san: otherSan })); }) === "est/reenroll-san-mismatch");
  // 54d2. the same SAN names but the critical flag flipped -> est/reenroll-san-mismatch
  //       ("identical" covers criticality, not just the GeneralNames bytes).
  check("54d2. flipped SAN criticality rejected", code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ san: OLD_SAN, criticalSan: true })); }) === "est/reenroll-san-mismatch");
  // 54e. a mutated subject still rejects (subject guard precedes the SAN guard).
  var otherSubject = b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("other")])])]);
  check("54e. mutated subject rejected", code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ subjectDer: otherSubject, san: OLD_SAN })); }) === "est/reenroll-subject-mismatch");
  // 54f. two extensionRequest attributes -> ambiguous, fail closed (a later one
  //      could request a different SAN than the DER-first one).
  check("54f. duplicate extensionRequest rejected", code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ sans: [OLD_SAN, b.sequence([b.contextPrimitive(2, Buffer.from("x.example", "latin1"))])] })); }) === "est/reenroll-ambiguous-request");
  // 54g. the SAME rendered DN re-encoded with a different ASN.1 string type is
  //      NOT byte-identical -> rejected (RFC 7030 sec. 4.2.2 compares DER, not DN).
  function atv(o, enc, val) { return b.set([b.sequence([b.oid(o), enc(val)])]); }
  var sameDnDiffDer = b.sequence([atv("2.5.4.6", b.printable, "US"), atv("2.5.4.8", b.utf8, "California"), atv("2.5.4.10", b.utf8, "blamejs pki"), atv("2.5.4.11", b.utf8, "Test"), atv("2.5.4.3", b.printable, "pkijs.com")]);
  check("54g. same DN string encoding differs -> byte-mismatch rejected",
    pki.schema.csr.parse(reenrollCsr({ subjectDer: sameDnDiffDer, san: OLD_SAN })).subject.dn === pki.schema.x509.parse(REAL_CERT).subject.dn &&
    code(function () { pki.est.reenrollGuard(REAL_CERT, reenrollCsr({ subjectDer: sameDnDiffDer, san: OLD_SAN })); }) === "est/reenroll-subject-mismatch");
  // 55. path builder (T2).
  check("55. path cacerts", pki.est.paths("https://ca.example").cacerts === "https://ca.example/.well-known/est/cacerts");
  check("55b. labeled path", pki.est.paths("https://ca.example", { label: "label1" }).simpleenroll === "https://ca.example/.well-known/est/label1/simpleenroll");
  check("55c. label == op name rejected", code(function () { pki.est.paths("https://ca.example", { label: "cacerts" }); }) === "est/bad-label");
  check("55d. label with slash rejected", code(function () { pki.est.paths("https://ca.example", { label: "a/b" }); }) === "est/bad-label");
  // 55e-g. dot-segment + reserved-character labels retarget the URL -> rejected.
  check("55e. dot-segment label rejected", code(function () { pki.est.paths("https://ca.example", { label: ".." }); }) === "est/bad-label");
  check("55f. query-char label rejected", code(function () { pki.est.paths("https://ca.example", { label: "a?b" }); }) === "est/bad-label");
  check("55g. fragment-char label rejected", code(function () { pki.est.paths("https://ca.example", { label: "a#b" }); }) === "est/bad-label");
}

// ---- HTTP classification (RFC 7030 sec. 4.2.3 / RFC 8951 sec. 3.3/3.4) ----
function testClassify() {
  // 56. 200 with the wrong content-type -> est/bad-content-type.
  check("56. 200 wrong content-type", code(function () { pki.est.classifyResponse(200, { "content-type": "text/html" }, Buffer.alloc(0), { op: "cacerts" }); }) === "est/bad-content-type");
  // 56b. a look-alike type that only PREFIXES the required token -> rejected (exact token).
  check("56b. content-type prefix look-alike rejected", code(function () { pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mimeevil" }, Buffer.alloc(0), { op: "cacerts" }); }) === "est/bad-content-type");
  // 56c. the exact token, bare or with parameters -> ok.
  check("56c. exact content-type with params ok", pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, Buffer.alloc(0), { op: "cacerts" }).status === "ok");
  // 56e. The same ambiguity ONE LEVEL UP: HTTP field names are case-insensitive
  // (RFC 9110 sec. 5.1), so these two keys are one field carrying two values. A
  // reader that lowercases into a map and a reader that prefers the exact key keep
  // DIFFERENT ones, and this client has both -- so the two stages could route the
  // same body down different arms.
  check("56e. the same header field under two spellings is refused",
    code(function () {
      return pki.est.classifyResponse(200,
        { "content-type": "application/pkcs7-mime; smime-type=certs-only",
          "Content-Type": "application/pkcs7-mime; smime-type=server-generated-key" },
        Buffer.alloc(0), { op: "cacerts" });
    }) === "est/bad-content-type");

  // 56f. ...and the rule stops where repetition is the field working as DEFINED.
  // WWW-Authenticate carries one challenge per element (RFC 9110 sec. 11.6.1), so a
  // server offering Digest and Basic is not ambiguous; both reach the scheme scan,
  // combined the way sec. 5.3 permits a recipient to combine list-field lines.
  check("56f. repeated WWW-Authenticate challenges are combined, not refused",
    // The classifier reports the 401 as the HTTP fault it is (the challenge is
    // answered by the request loop, not here). What matters is the code: NOT
    // est/bad-content-type, which is what refusing the repetition would give.
    code(function () {
      return pki.est.classifyResponse(401,
        { "WWW-Authenticate": "Digest realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm=SHA-256",
          "www-authenticate": "Basic realm=\"r\"" },
        Buffer.alloc(0), { op: "cacerts" });
    }) === "est/http-error");

  // 56d. A duplicated smime-type is not a value the whitelist can be applied to:
  // one of the two may be on it while the other is not, and matching the first
  // would pass a header that also declares something else (RFC 2045 sec. 5.1).
  check("56d. two smime-types, one of them allowed, is still refused",
    code(function () {
      return pki.est.classifyResponse(200,
        { "content-type": "application/pkcs7-mime; smime-type=certs-only; smime-type=server-generated-key" },
        Buffer.alloc(0), { op: "cacerts" });
    }) === "est/bad-content-type");
  check("56d. exact content-type bare ok", pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime" }, Buffer.alloc(0), { op: "cacerts" }).status === "ok");
  // 56e-g. simpleenroll requires smime-type=certs-only (RFC 7030 sec. 4.2.3): a
  //        different S/MIME message type or a missing smime-type is not a success.
  check("56e. enroll wrong smime-type rejected", code(function () { pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=CMC-response" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-content-type");
  check("56f. enroll certs-only ok", pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, Buffer.alloc(0), { op: "simpleenroll" }).status === "ok");
  check("56g. enroll missing smime-type rejected", code(function () { pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-content-type");
  // 57. 202 with Retry-After surfaced (seconds); missing Retry-After -> est/missing-retry-after.
  var r202 = pki.est.classifyResponse(202, { "retry-after": "120" }, Buffer.alloc(0), { op: "simpleenroll" });
  check("57. 202 retry-after surfaced bounded", r202.status === "retry" && r202.retryAfterSeconds === 120);
  check("57b. 202 missing retry-after", code(function () { pki.est.classifyResponse(202, {}, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/missing-retry-after");
  // 57c. an HTTP-date Retry-After -> retryAfterDate (epoch ms); with opts.now -> bounded seconds.
  var when = Date.parse("Wed, 01 Jan 2020 00:00:00 GMT");
  var r57c = pki.est.classifyResponse(202, { "retry-after": "Wed, 01 Jan 2020 00:00:00 GMT" }, Buffer.alloc(0), { op: "simpleenroll", now: when - 120000 });
  check("57c. HTTP-date retry-after -> date + bounded seconds", r57c.retryAfterDate === when && r57c.retryAfterSeconds === 120);
  var r57d = pki.est.classifyResponse(202, { "retry-after": "Wed, 01 Jan 2020 00:00:00 GMT" }, Buffer.alloc(0), { op: "simpleenroll" });
  check("57d. HTTP-date retry-after without now -> date, seconds null", r57d.retryAfterDate === when && r57d.retryAfterSeconds === null);
  // 57e. an uninterpretable Retry-After -> est/bad-retry-after (no delay-less retry verdict).
  check("57e. garbage retry-after rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": "soon" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-retry-after");
  // 57e2. a non-HTTP-date string Date.parse would accept (ISO "2026-07-10") is NOT a
  //       valid Retry-After header value -> est/bad-retry-after.
  check("57e2. ISO-form retry-after rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": "2026-07-10" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-retry-after");
  // 57e3. a syntactically-shaped but impossible calendar date (Feb 31) that V8 would
  //       normalize to March -> est/bad-retry-after, not an accepted retry date.
  check("57e3. impossible calendar date rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": "Wed, 31 Feb 2020 00:00:00 GMT" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-retry-after");
  // 57i. the obsolete asctime form carries no GMT token -> it MUST be parsed as
  //      UTC (Date.UTC), not local time, so retryAfterDate is timezone-independent.
  var ascWhen = Date.UTC(1994, 10, 6, 8, 49, 37);
  check("57i. asctime retry-after parsed as UTC", pki.est.classifyResponse(202, { "retry-after": "Sun Nov  6 08:49:37 1994" }, Buffer.alloc(0), { op: "simpleenroll" }).retryAfterDate === ascWhen);
  // 57f-g. an overflowing / nonsensical delay-seconds -> est/bad-retry-after, never an unsafe number.
  check("57f. overflow retry-after rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": "99999999999999999999" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-retry-after");
  check("57g. over-cap retry-after rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": "40000000" }, Buffer.alloc(0), { op: "simpleenroll" }); }) === "est/bad-retry-after");
  // 57h. an HTTP-date more than a year ahead (with opts.now) exceeds the same cap.
  var farDate = "Wed, 01 Jan 2020 00:00:00 GMT";
  check("57h. far-future HTTP-date rejected", code(function () { pki.est.classifyResponse(202, { "retry-after": farDate }, Buffer.alloc(0), { op: "simpleenroll", now: Date.parse(farDate) - 63072000000 }); }) === "est/bad-retry-after");
  // 58. 204/404 on csrattrs -> "none available" verdict; 204 on cacerts -> error.
  check("58. 204 csrattrs -> none-available", pki.est.classifyResponse(204, {}, Buffer.alloc(0), { op: "csrattrs" }).status === "none-available");
  check("58b. 404 csrattrs -> none-available", pki.est.classifyResponse(404, {}, Buffer.alloc(0), { op: "csrattrs" }).status === "none-available");
  check("58c. 204 cacerts -> error", code(function () { pki.est.classifyResponse(204, {}, Buffer.alloc(0), { op: "cacerts" }); }).indexOf("est/") === 0);
  // 59. a 4xx text/plain body surfaced capped as the diagnostic on the typed error.
  var c59 = code(function () { pki.est.classifyResponse(400, { "content-type": "text/plain" }, Buffer.from("bad request details"), { op: "simpleenroll" }); });
  check("59. 4xx typed http-error", c59 === "est/http-error");
  // 59b. a 4xx error body delivered as a Uint8Array (an injected transport) is decoded for the diagnostic,
  // not String()-coerced to a "104,105,..." comma list.
  check("59b. a Uint8Array 4xx error body is decoded in the est/http-error message (not String()-coerced)", (function () {
    try { pki.est.classifyResponse(400, { "content-type": "text/plain" }, new Uint8Array([0x68, 0x69]), { op: "simpleenroll" }); return false; }
    catch (e) { return e.code === "est/http-error" && e.message.indexOf("hi") !== -1 && e.message.indexOf("104,105") === -1; }
  })());
  // 59b. a DETACHED-backed error body must not crash the message decode -- the
  // bounded toString reads it as empty so the est/http-error verdict survives.
  check("59b. 4xx with a detached body still yields est/http-error", code(function () {
    var ab = new ArrayBuffer(16); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.est.classifyResponse(500, { "content-type": "text/plain" }, b, { op: "cacerts" });
  }) === "est/http-error");
  // 59c. a DETACHED non-Buffer byte source (a Uint8Array whose backing ArrayBuffer was transferred) reaches
  // the byte-guard arm; guard.bytes.source throws on the detached backing and the snippet reads as empty
  // rather than masking the est/http-error verdict with a raw TypeError.
  check("59c. 4xx with a detached Uint8Array error body still yields est/http-error", code(function () {
    var ab2 = new ArrayBuffer(16); var u8 = new Uint8Array(ab2); structuredClone(ab2, { transfer: [ab2] });
    pki.est.classifyResponse(500, { "content-type": "text/plain" }, u8, { op: "cacerts" });
  }) === "est/http-error");
  // 60. /fullcmc responses are CLASSIFIED, not refused (RFC 7030 sec. 4.3.2).
  //
  // FC5: a 200 must be application/pkcs7-mime with smime-type EITHER certs-only OR
  // CMC-response -- the CA chooses which arm it answers with, and both are legal.
  check("60. fullcmc 200 accepts the certs-only arm",
    pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, Buffer.alloc(0), { op: "fullcmc" }).status === "ok");
  check("60a. fullcmc 200 accepts the CMC-response arm",
    pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=CMC-response" }, Buffer.alloc(0), { op: "fullcmc" }).status === "ok");
  // FC3a: RFC 5273 sec. 3 prose spells it CMC-Request while Table 1 and RFC 7030 spell
  // CMC-request, so the comparison is case-insensitive in BOTH directions.
  check("60b. fullcmc smime-type comparison is case-insensitive (sec. 3 vs Table 1 disagree)",
    pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=cmc-RESPONSE" }, Buffer.alloc(0), { op: "fullcmc" }).status === "ok");
  // ... and an arm that is neither is still a content-type fault, not a silent accept.
  check("60c. fullcmc 200 with a foreign smime-type is a content-type fault",
    code(function () { pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime; smime-type=pkcs7-mime" }, Buffer.alloc(0), { op: "fullcmc" }); }) === "est/bad-content-type");

  // FC8 / FC8a: 404 now carries a THIRD meaning, so all three are pinned together --
  // adding one branch without re-deriving the others is exactly how this goes wrong.
  check("60d. FC8 fullcmc 404 means the service is not implemented",
    pki.est.classifyResponse(404, {}, Buffer.alloc(0), { op: "fullcmc" }).status === "not-implemented");
  check("60e. FC8 fullcmc 501 means the same",
    pki.est.classifyResponse(501, {}, Buffer.alloc(0), { op: "fullcmc" }).status === "not-implemented");
  check("60f. FC8a cacerts 404 is still an http-error (unchanged)",
    code(function () { pki.est.classifyResponse(404, {}, Buffer.alloc(0), { op: "cacerts" }); }) === "est/http-error");
  check("60g. FC8a csrattrs 404 is still none-available (unchanged)",
    pki.est.classifyResponse(404, {}, Buffer.alloc(0), { op: "csrattrs" }).status === "none-available");
  // 60b. an unrecognized operation name -> est/unsupported-operation (not a pass).
  check("60h. unrecognized op rejected", code(function () { pki.est.classifyResponse(200, { "content-type": "application/pkcs7-mime" }, Buffer.alloc(0), { op: "bogus" }); }) === "est/unsupported-operation");
}

// ---- adversarial / edge-branch coverage (error + fail-closed paths) ----
// A [2] KEKRecipientInfo EnvelopedData (RFC 5652 sec. 6.2.3) encapsulating a
// SignedData: the KEKIdentifier's keyIdentifier is the byte id a decryptKeyID
// would match, so _recipientKeyIds must collect the kekri arm too.
function kekEnvelopedKeyCI(kekId) {
  var kekid = b.sequence([b.octetString(kekId)]);                 // KEKIdentifier { keyIdentifier OCTET STRING }
  var kekri = b.contextConstructed(2, Buffer.concat([b.integer(4n), kekid, algId(AES256_WRAP), b.octetString(Buffer.from([0xAA, 0xBB]))]));
  var eci = b.sequence([b.oid(ID_SIGNED_DATA), algId(AES256_CBC), b.contextPrimitive(0, Buffer.from([0x11, 0x22]))]);
  var env = b.sequence([b.integer(2n), b.set([kekri]), eci]);     // kekri recipient -> EnvelopedData version 2
  return b.sequence([b.oid(ID_ENVELOPED_DATA), b.explicit(0, env)]);
}
function testCoverageBranches() {
  var certPart = certsOnly([REAL_CERT]);
  var encSGK = "application/pkcs7-mime; smime-type=server-generated-key";
  var certsOnlyCt = "application/pkcs7-mime; smime-type=certs-only";
  var pkcs8 = b.sequence([b.integer(0n), b.sequence([b.oid("1.3.101.112")]), b.octetString(Buffer.alloc(34, 7))]);
  function mp(parts, boundary) {
    boundary = boundary || "cvBnd";
    var body = parts.map(function (p) {
      var hdr = (p.ct === null || p.ct === undefined) ? "X-Other: v" : "Content-Type: " + p.ct;
      return "--" + boundary + "\r\n" + hdr + "\r\n\r\n" + p.body;
    }).join("\r\n");
    return body + "\r\n--" + boundary + "--\r\n";
  }
  var CT = 'multipart/mixed; boundary="cvBnd"';

  // ---- transfer codec ----
  // 61. a base64 body that clears the pre-decode text cap but decodes to a DER
  //     over DER_MAX_BYTES -> est/too-large from the POST-decode length check.
  var bigB64 = Buffer.alloc(pki.C.LIMITS.DER_MAX_BYTES + 16, 0).toString("base64");
  check("61. oversize decoded DER rejected post-decode", code(function () { pki.est.transferDecode(bigB64); }) === "est/too-large");
  // 61b. transferEncode of a non-Buffer -> est/bad-input.
  check("61b. transferEncode non-Buffer rejected", code(function () { pki.est.transferEncode("not a buffer"); }) === "est/bad-input");

  // ---- multipart splitter (RFC 2046) ----
  // 62. a non-multipart content-type -> est/bad-multipart (no boundary).
  check("62. non-multipart content-type rejected", code(function () { pki.est.splitMultipartMixed("body", "text/plain"); }) === "est/bad-multipart");
  // 62b. a null content-type coerces to "" -> est/bad-multipart.
  check("62b. null content-type rejected", code(function () { pki.est.splitMultipartMixed("body", null); }) === "est/bad-multipart");
  // 62c. multipart/mixed with no boundary parameter -> est/bad-multipart.
  check("62c. missing boundary parameter rejected", code(function () { pki.est.splitMultipartMixed("body", "multipart/mixed"); }) === "est/bad-multipart");
  // 62d. an UNQUOTED boundary is accepted; a part with no Content-Type header
  //      surfaces contentType === "".
  var rawNoCt = "--bnd\r\nX-Foo: bar\r\n\r\nhello\r\n--bnd--\r\n";
  var pNoCt = pki.est.splitMultipartMixed(rawNoCt, "multipart/mixed; boundary=bnd");
  check("62d. unquoted boundary + no-content-type part", pNoCt.length === 1 && pNoCt[0].contentType === "" && /hello/.test(pNoCt[0].body));
  // 62d-i. RFC 2046 allows linear whitespace between a delimiter and its line break, so a boundary
  // line padded with spaces or tabs still delimits a part rather than being read as body bytes.
  var rawPad = "--bnd  \r\nContent-Type: text/plain\r\n\r\nhello\r\n--bnd--\t\r\n";
  var pPad = pki.est.splitMultipartMixed(rawPad, "multipart/mixed; boundary=bnd");
  check("62d-i. whitespace after a boundary delimiter still delimits", pPad.length === 1 && /hello/.test(pPad[0].body));
  // 62d-ii. A delimiter that only PREFIXES the boundary is body text, not a delimiter, so a part
  // whose content happens to start with the boundary's first bytes is not split at it.
  var rawPrefix = "--bnd\r\nContent-Type: text/plain\r\n\r\n--bndx not a delimiter\r\n--bnd--\r\n";
  var pPrefix = pki.est.splitMultipartMixed(rawPrefix, "multipart/mixed; boundary=bnd");
  check("62d-ii. a longer token sharing the boundary prefix is body, not a delimiter",
    pPrefix.length === 1 && /--bndx not a delimiter/.test(pPrefix[0].body));
  // 62d-iii. A close delimiter ending the input with no trailing line break still closes the part.
  var rawEnd = "--bnd\r\nContent-Type: text/plain\r\n\r\nhello\r\n--bnd--";
  var pEnd = pki.est.splitMultipartMixed(rawEnd, "multipart/mixed; boundary=bnd");
  check("62d-iii. a close delimiter at end of input with no trailing newline closes the part",
    pEnd.length === 1 && /hello/.test(pEnd[0].body));
  // 62d-iv. A folded header continuation line (RFC 5322 sec. 2.2.3) belongs to the header above it,
  // so the folded value is read whole rather than the continuation being taken as a new field.
  var rawFold = "--bnd\r\nContent-Type: text/plain;\r\n charset=utf-8\r\n\r\nhello\r\n--bnd--\r\n";
  var pFold = pki.est.splitMultipartMixed(rawFold, "multipart/mixed; boundary=bnd");
  check("62d-iv. a folded header line is unfolded into the field above it",
    pFold.length === 1 && pFold[0].contentType.indexOf("text/plain") === 0);
  // 62e. an LF-only (not CRLF) header/body separator is tolerated.
  var rawLf = "--bnd\nContent-Type: text/plain\n\nhello\n--bnd--\n";
  var pLf = pki.est.splitMultipartMixed(rawLf, 'multipart/mixed; boundary="bnd"');
  check("62e. LF-only header/body separator parsed", pLf.length === 1 && /hello/.test(pLf[0].body));
  // 62f. a part with no header/body separator at all -> est/bad-multipart.
  var rawNoSep = "--bnd\r\nContent-Type: text/plain no blank line\r\n--bnd--\r\n";
  check("62f. missing header/body separator rejected", code(function () { pki.est.splitMultipartMixed(rawNoSep, "multipart/mixed; boundary=bnd"); }) === "est/bad-multipart");
  // 62g. a nested multipart part is not permitted -> est/bad-multipart.
  var rawNested = "--bnd\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\nx\r\n--bnd--\r\n";
  check("62g. nested multipart part rejected", code(function () { pki.est.splitMultipartMixed(rawNested, "multipart/mixed; boundary=bnd"); }) === "est/bad-multipart");

  // ---- certs-only validator ----
  // 63. bytes that do not decode as CMS at all -> est/bad-response.
  check("63. non-CMS bytes -> bad-response", code(function () { pki.est.parseCertsOnly(Buffer.from([0x30, 0x00])); }) === "est/bad-response");
  // 63b. a CMS EnvelopedData (not SignedData) -> est/not-certs-only.
  check("63b. EnvelopedData -> not-certs-only", code(function () { pki.est.parseCertsOnly(envelopedKeyCI()); }) === "est/not-certs-only");

  // ---- findIssuedCert ----
  var spkiBytes = pki.schema.x509.parse(REAL_CERT).subjectPublicKeyInfo.bytes;
  // 64. a raw SPKI-bytes Buffer target matches by public key.
  var f64 = pki.est.findIssuedCert([REAL_CERT], spkiBytes);
  check("64. findIssuedCert raw Buffer target matches", Buffer.isBuffer(f64) && f64.equals(REAL_CERT));
  // 64b. a null target and a target object with no .bytes -> null (never a guess).
  check("64b. null target -> null", pki.est.findIssuedCert([REAL_CERT], null) === null);
  check("64c. object without bytes -> null", pki.est.findIssuedCert([REAL_CERT], {}) === null);
  // 64d. an unparseable certificate in the list is skipped, not fatal.
  var f64d = pki.est.findIssuedCert([Buffer.from([0x30, 0x00]), REAL_CERT], spkiBytes);
  check("64d. findIssuedCert skips unparseable cert", Buffer.isBuffer(f64d) && f64d.equals(REAL_CERT));
  // 64e. A CSR may carry its EC point compressed (RFC 5480 sec. 2.2) while the CA writes it uncompressed
  // into the certificate; the certificate still certifies that key, so it is the issued one.
  var realPoint = spkiBytes.subarray(spkiBytes.length - 65);
  var realCompressed = require("crypto").ECDH.convertKey(realPoint, "prime256v1", undefined, undefined, "compressed");
  var compressedSpki = b.sequence([b.sequence([b.oid(pki.oid.byName("ecPublicKey")), b.oid(pki.oid.byName("prime256v1"))]), b.bitString(realCompressed, 0)]);
  var f64e = pki.est.findIssuedCert([REAL_CERT], compressedSpki);
  check("64e. findIssuedCert matches the key when the target SPKI carries the point compressed", Buffer.isBuffer(f64e) && f64e.equals(REAL_CERT));

  // ---- serverkeygen recipient collection + coherence ----
  // 65. a KEKRecipientInfo key id (kekid.keyIdentifier) is collected and matched.
  var kekKid = Buffer.from([0x33, 0x44]);
  var bodyKek = mp([{ ct: encSGK, body: kekEnvelopedKeyCI(kekKid).toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  var rKek = pki.est.parseServerKeygenResponse(bodyKek, CT, { requestedEncryption: true, expectedRecipientKeyId: kekKid });
  check("65. KEKRecipientInfo key id matched", !!rKek.encryptedKey && rKek.encryptedKey.contentTypeName === "envelopedData");
  // 65b. a KEM recipient names a subjectKeyIdentifier, never an issuerAndSerial --
  //      an issuer+serial expectation therefore cannot match it -> est/recipient-mismatch.
  var kemBody = mp([{ ct: encSGK, body: kemEnvelopedKeyCI(kekKid).toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  check("65b. issuer+serial expectation vs kem recipient -> mismatch", code(function () {
    pki.est.parseServerKeygenResponse(kemBody, CT, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: Buffer.from([0x30, 0x00]), serialNumber: 1n } });
  }) === "est/recipient-mismatch");
  // 65c-d. a malformed issuer+serial expectation (non-Buffer issuer / null serial)
  //        fails the coherence check closed -> est/recipient-mismatch, never a pass.
  var encBody = mp([{ ct: encSGK, body: envelopedKeyCI().toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  check("65c. non-Buffer issuer expectation -> mismatch", code(function () {
    pki.est.parseServerKeygenResponse(encBody, CT, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: "notbuf", serialNumber: 1n } });
  }) === "est/recipient-mismatch");
  check("65d. null serialNumber expectation -> mismatch", code(function () {
    pki.est.parseServerKeygenResponse(encBody, CT, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: Buffer.from([1]), serialNumber: null } });
  }) === "est/recipient-mismatch");

  // ---- serverkeygen part dispatch ----
  // 66. a part with no content-type ("") is not a recognized part -> est/bad-multipart.
  var noCtBody = mp([{ ct: null, body: pkcs8.toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  check("66. empty-content-type part rejected", code(function () { pki.est.parseServerKeygenResponse(noCtBody, CT, {}); }) === "est/bad-multipart");
  // 66b. a valueless parameter (no '=') is skipped and a QUOTED smime-type value is
  //      unquoted -> the key part is still dispatched as the encrypted key.
  var quotedKey = 'application/pkcs7-mime; foo; smime-type="server-generated-key"';
  var bodyQ = mp([{ ct: quotedKey, body: envelopedKeyCI().toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  var rQ = pki.est.parseServerKeygenResponse(bodyQ, CT, { requestedEncryption: true });
  check("66b. valueless param + quoted smime-type dispatched", !!rQ.encryptedKey);
  // 66c. two certificate parts (no key part) -> est/bad-multipart.
  var twoCerts = mp([{ ct: certsOnlyCt, body: certPart.toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  check("66c. two cert parts, no key part rejected", code(function () { pki.est.parseServerKeygenResponse(twoCerts, CT, {}); }) === "est/bad-multipart");
  // 66d. parseServerKeygenResponse tolerates an omitted opts argument.
  var okBody = mp([{ ct: "application/pkcs8", body: pkcs8.toString("base64") }, { ct: certsOnlyCt, body: certPart.toString("base64") }]);
  check("66d. omitted opts argument", !!pki.est.parseServerKeygenResponse(okBody, CT).privateKey);

  // ---- HTTP classifier ----
  // 67. an omitted op (and omitted opts) opts out of the content-type gate -> ok.
  check("67. classify no opts is permissive", pki.est.classifyResponse(200, { "content-type": "text/whatever" }, Buffer.alloc(0)).status === "ok");
  // 67b. null headers coerce to {}; a 3xx is a redirect verdict (location null when absent).
  var r301 = pki.est.classifyResponse(301, null, "", {});
  check("67b. 301 null headers -> redirect, null location", r301.status === "redirect" && r301.location === null);
  check("67c. 302 -> redirect with surfaced location", pki.est.classifyResponse(302, { location: "https://x" }, "", { op: "cacerts" }).location === "https://x");
  // 67d-e. a 4xx with a STRING body (or a null body) still yields est/http-error.
  check("67d. 4xx string body -> http-error", code(function () { pki.est.classifyResponse(400, {}, "err text", { op: "simpleenroll" }); }) === "est/http-error");
  check("67e. 4xx null body -> http-error", code(function () { pki.est.classifyResponse(400, {}, null, {}); }) === "est/http-error");
  // 67f-g. a status outside every handled band -> the neutral "unexpected" verdict.
  check("67f. status 250 -> unexpected", pki.est.classifyResponse(250, {}, "", {}).status === "unexpected");
  check("67g. status 100 -> unexpected carries httpStatus", pki.est.classifyResponse(100, {}, "", {}).httpStatus === 100);
  // 67h-i. an rfc850-date Retry-After with a two-digit year (RFC 7231 sec. 7.1.1.1):
  //        >= 70 maps to 19xx, < 70 to 20xx.
  var r850a = pki.est.classifyResponse(202, { "retry-after": "Sunday, 06-Nov-94 08:49:37 GMT" }, Buffer.alloc(0), { op: "simpleenroll" });
  check("67h. rfc850 two-digit year >= 70 -> 19xx", r850a.retryAfterDate === Date.UTC(1994, 10, 6, 8, 49, 37));
  var r850b = pki.est.classifyResponse(202, { "retry-after": "Friday, 06-Nov-20 08:49:37 GMT" }, Buffer.alloc(0), { op: "simpleenroll" });
  check("67i. rfc850 two-digit year < 70 -> 20xx", r850b.retryAfterDate === Date.UTC(2020, 10, 6, 8, 49, 37));

  // ---- builders: config-time input validation ----
  check("68. challengePassword non-Buffer rejected", code(function () { pki.est.challengePasswordFromTlsUnique("x"); }) === "est/bad-input");
  check("68b. challengePassword empty rejected", code(function () { pki.est.challengePasswordFromTlsUnique(Buffer.alloc(0)); }) === "est/bad-input");
  check("68c. decryptKeyIdentifierAttr non-Buffer rejected", code(function () { pki.est.decryptKeyIdentifierAttr("x"); }) === "est/bad-input");
  check("68d. asymmetricDecryptKeyIdentifierAttr non-Buffer rejected", code(function () { pki.est.asymmetricDecryptKeyIdentifierAttr(123); }) === "est/bad-input");
  check("68e. smimeCapabilities empty list rejected", code(function () { pki.est.smimeCapabilitiesAttr([]); }) === "est/bad-input");
  check("68f. smimeCapabilities non-array rejected", code(function () { pki.est.smimeCapabilitiesAttr("x"); }) === "est/bad-input");
  // 68g-h. a capability's optional parameters -- a raw Buffer or an OID string -- are carried.
  var capBuf = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP, parameters: Buffer.from([0x05, 0x00]) }]);
  check("68g. smimeCapabilities Buffer parameters", pki.asn1.read.oid(pki.asn1.decode(capBuf).children[0]) === "1.2.840.113549.1.9.15");
  var capOid = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP, parameters: AES256_CBC }]);
  check("68h. smimeCapabilities OID parameters", pki.asn1.read.oid(pki.asn1.decode(capOid).children[0]) === "1.2.840.113549.1.9.15");
  // 68i-m. Buffer parameters are written only when they are exactly one canonical DER value, so
  //        every attribute the builder returns is one pki.schema.smime.parseSmimeCapabilities reads.
  function capValue(attr) { return pki.asn1.decode(attr).children[1].children[0].bytes; }
  var capRead = pki.schema.smime.parseSmimeCapabilities(capValue(capBuf)).capabilities[0];
  check("68i. CONTROL Buffer parameters 05 00 round-trip through parseSmimeCapabilities",
    capRead.capabilityID === AES256_WRAP && Buffer.compare(capRead.parameters, Buffer.from([0x05, 0x00])) === 0);
  [["a BOOLEAN whose TRUE is 0x01, not the DER 0xFF", [0x01, 0x01, 0x01]],
    ["a NULL followed by trailing bytes", [0x05, 0x00, 0x05, 0x00]],
    ["an INTEGER with a non-minimal encoding", [0x02, 0x02, 0x00, 0x01]],
    ["a SET whose members are out of DER order", [0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]],
    ["a GeneralString holding an escape, whose content the toolkit cannot prove canonical", [0x1b, 0x01, 0x1b]],
    ["bytes that are not a DER element", [0xff]]].forEach(function (pc, n) {
    var tag = "68" + "jklmno"[n];
    var built = null, refused = code(function () {
      built = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP, parameters: Buffer.from(pc[1]) }]);
    });
    var readBack = built === null ? "NOT-BUILT" : code(function () { pki.schema.smime.parseSmimeCapabilities(capValue(built)); });
    check(tag + ". smimeCapabilities refuses Buffer parameters holding " + pc[0] + " with est/bad-input (" + refused +
      ", read back: " + readBack + ")", refused === "est/bad-input");
  });
  // 68p-q. The nesting depth of Buffer parameters is counted where they sit in the attribute: for
  //        every depth, the builder either refuses with est/bad-input or returns an attribute that
  //        pki.asn1.decode and parseSmimeCapabilities read with their default caps.
  function nestedParams(n) {
    var v = Buffer.from([0x05, 0x00]);
    for (var k = 0; k < n; k++) v = b.sequence([v]);
    return v;
  }
  var shallow = null, shallowErr = code(function () {
    shallow = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP, parameters: nestedParams(8) }]);
  });
  check("68p. CONTROL parameters nested 8 deep build and read back (" + shallowErr + ")",
    shallow !== null && pki.schema.smime.parseSmimeCapabilities(capValue(shallow)).capabilities.length === 1);
  var unreadable = [];
  for (var depth = 40; depth <= 66; depth++) {
    var deep = null, deepErr = code(function () {
      deep = pki.est.smimeCapabilitiesAttr([{ capabilityID: AES256_WRAP, parameters: nestedParams(depth) }]);
    });
    if (deep === null) { if (deepErr !== "est/bad-input") unreadable.push(depth + ":" + deepErr); continue; }
    var back = code(function () { pki.schema.smime.parseSmimeCapabilities(capValue(deep)); });
    if (back !== "NO-THROW") unreadable.push(depth + ":built, read back " + back);
  }
  check("68q. no parameters depth from 40 to 66 builds an attribute the toolkit cannot read back (" +
    unreadable.join(", ") + ")", unreadable.length === 0);

  // ---- buildEnrollAttributes ----
  // 69. a null / empty CsrAttrs yields an empty (non-template) plan, never a throw.
  var pNull = pki.est.buildEnrollAttributes(null);
  check("69. null CsrAttrs -> empty plan", pNull.fromTemplate === false && pNull.keyType === null && pNull.unhandled.length === 0);
  check("69b. empty-object CsrAttrs -> empty plan", pki.est.buildEnrollAttributes({}).keyType === null);
  // 69c. an extensionRequest attribute's decoded extensions are surfaced on plan.extensions.
  var extAttr = b.sequence([b.oid(EXTREQ_OID), b.set([b.sequence([b.sequence([b.oid("2.5.29.19"), b.octetString(b.sequence([]))])])])]);
  var pExt = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([extAttr])));
  check("69c. extensionRequest -> plan.extensions", Array.isArray(pExt.extensions) && pExt.extensions[0].oid === "2.5.29.19");
  // 69d. an RSA key-type hint's keySize is surfaced; an EC hint's curve is surfaced.
  var pRsa = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.sequence([b.oid(RSA_OID), b.set([b.integer(2048n)])])])));
  check("69d. RSA keySize surfaced", pRsa.keyType.keySize === 2048);
  var pEc = pki.est.buildEnrollAttributes(pki.schema.csrattrs.parse(b.sequence([b.sequence([b.oid("1.2.840.10045.2.1"), b.set([b.oid("1.2.840.10045.3.1.7")])])])));
  check("69e. EC curve surfaced", pEc.keyType.curve === "1.2.840.10045.3.1.7");

  // ---- reenrollGuard extension paths ----
  var tbs = pki.asn1.decode(REAL_CERT).children[0];
  var subjectDer = tbs.children[5].bytes, spkiDer = tbs.children[6].bytes;
  function csrWithAttr(attrDer) {
    var cri = b.sequence([b.integer(0n), subjectDer, spkiDer, b.contextConstructed(0, attrDer)]);
    return b.sequence([cri, algId(ECDSA_SHA256), b.bitString(Buffer.from([1, 2, 3]), 0)]);
  }
  // 70. a CSR whose extensionRequest carries a non-SAN extension (so it requests NO
  //     SAN) does not match the old cert's SAN -> est/reenroll-san-mismatch.
  var bcExtReq = b.sequence([b.oid(EXTREQ_OID), b.set([b.sequence([b.sequence([b.oid("2.5.29.19"), b.octetString(b.sequence([]))])])])]);
  check("70. reenroll CSR extReq without SAN -> san-mismatch", code(function () { pki.est.reenrollGuard(REAL_CERT, csrWithAttr(bcExtReq)); }) === "est/reenroll-san-mismatch");
  // 70b. a CSR carrying only a non-extensionRequest attribute (challengePassword)
  //      requests no extensions -> est/reenroll-san-mismatch against the SAN-bearing cert.
  var cpAttr = b.sequence([b.oid(CHALLENGE_PW), b.set([b.printable("secret")])]);
  check("70b. reenroll CSR non-extReq attribute -> san-mismatch", code(function () { pki.est.reenrollGuard(REAL_CERT, csrWithAttr(cpAttr)); }) === "est/reenroll-san-mismatch");
  // 71. a re-enroll where the OLD cert has no SubjectAltName AND the new CSR
  //     requests none: both-absent is a match (RFC 7030 sec. 4.2.2), returning
  //     subjectAltName null -- the only path taking the SAN comparison's both-null
  //     arm. The no-SAN cert is REAL_CERT rebuilt with its SAN extension removed.
  var extField = tbs.children[7];                                     // [3] EXPLICIT SEQUENCE OF Extension
  var keptExts = extField.children[0].children
    .filter(function (e) { return pki.asn1.read.oid(e.children[0]) !== SAN_OID; })
    .map(function (e) { return e.bytes; });
  var noSanTbs = b.sequence([tbs.children[0].bytes, tbs.children[1].bytes, tbs.children[2].bytes, tbs.children[3].bytes, tbs.children[4].bytes, subjectDer, spkiDer, b.contextConstructed(3, b.sequence(keptExts))]);
  var certNode = pki.asn1.decode(REAL_CERT);
  var noSanCert = b.sequence([noSanTbs, certNode.children[1].bytes, certNode.children[2].bytes]);
  var noSanCsr = b.sequence([b.sequence([b.integer(0n), subjectDer, spkiDer, b.contextConstructed(0, Buffer.alloc(0))]), algId(ECDSA_SHA256), b.bitString(Buffer.from([1, 2, 3]), 0)]);
  var reNoSan = pki.est.reenrollGuard(noSanCert, noSanCsr);
  check("71. reenroll with no SAN on either side accepted", reNoSan.subjectAltName === null && reNoSan.subjectDn === pki.schema.x509.parse(REAL_CERT).subject.dn);
  // 72. expectedRecipientIssuerSerial.serialNumber given as a plain Number (not a
  //     BigInt) is coerced via BigInt(...) before the equality -- a matching serial
  //     still matches (encBody's issuerAndSerial recipient names serial 9), and a
  //     different Number still fails closed.
  var recipDn = b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("R")])])]);
  check("72. number serialNumber coerced + matched", !!pki.est.parseServerKeygenResponse(encBody, CT, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: recipDn, serialNumber: 9 } }).encryptedKey);
  check("72b. number serialNumber mismatch rejected", code(function () { pki.est.parseServerKeygenResponse(encBody, CT, { requestedEncryption: true, expectedRecipientIssuerSerial: { issuer: recipDn, serialNumber: 42 } }); }) === "est/recipient-mismatch");
  // 73. a 200 response for an op with a required content-type but NO content-type
  //     header at all: the ct defaults to "" and fails the gate est/bad-content-type,
  //     never a silent ok on a missing header.
  check("73. 200 missing content-type header rejected", code(function () { pki.est.classifyResponse(200, {}, Buffer.alloc(0), { op: "cacerts" }); }) === "est/bad-content-type");
  // 74. asymmetricDecryptKeyIdentifierAttr with a valid Buffer builds the attribute
  //     carrying id-aa-asymmDecryptKeyID (only its reject path was covered before).
  var adk = pki.est.asymmetricDecryptKeyIdentifierAttr(Buffer.from([9, 8, 7]));
  check("74. asymmetricDecryptKeyIdentifier attr", pki.asn1.read.oid(pki.asn1.decode(adk).children[0]) === "1.2.840.113549.1.9.16.2.54");
}

// ---- the option surface each verb accepts ----------------------------------
// A misspelled option reads as an omission rather than as a value: a misspelled `strict` accepts
// the extra certificates it was set to reject, a misspelled `expectedRecipientKeyId` drops a
// recipient pin on a server-generated private key, and a misspelled `oldCert` fails the
// re-enrollment outright. Every one of those is silent today.
//
// The network verbs are driven with an injected transport that never answers, because the refusal
// has to happen BEFORE the request: an option checked after the exchange has already told a server
// something is not a check, it is a report.
async function testOptionSurface() {
  // The injected transport REFUSES rather than answering: an accepted option set has to get past the
  // door and reach the exchange, and what happens after that is another vector's business. It must
  // also settle -- a transport that never answers would hang the suite instead of failing it.
  var never = function () { return Promise.reject(new Error("transport not exercised by this vector")); };
  var BASE = "https://ca.example";
  var csr = vectors.CSR_DER || Buffer.alloc(0);
  // Several verbs raise est/bad-input for their OWN reasons (simplereenroll wants oldCert, an empty
  // CSR does not parse), so "was this refused as an unknown option" is asked of the message the door
  // writes, not of the code alone -- otherwise the vector would pass for the wrong reason.
  async function refusedUnknown(fn) {
    try { await fn(); return false; }
    catch (e) { return !!e && e.code === "est/bad-input" && String(e.message).indexOf("unknown option") === 0; }
  }
  var VERBS = {
    cacerts: function (o) { return pki.est.cacerts(BASE, o); },
    simpleenroll: function (o) { return pki.est.simpleenroll(BASE, csr, o); },
    simplereenroll: function (o) { return pki.est.simplereenroll(BASE, csr, o); },
    serverkeygen: function (o) { return pki.est.serverkeygen(BASE, csr, o); },
    csrattrs: function (o) { return pki.est.csrattrs(BASE, o); },
    fullcmc: function (o) { return pki.est.fullcmc(BASE, Buffer.alloc(0), o); },
  };
  // The refusal is a REJECTION, not a synchronous throw. These verbs are documented as
  // Promise-returning, so a caller writes `verb(url, opts).catch(...)` -- and a check that throws
  // before the promise exists escapes that catch entirely, turning a misspelled option into an
  // uncaught exception. Asserted by CALLING each verb bare and catching nothing: if it throws
  // synchronously the surrounding try sees it, which is the failure.
  for (var pverb of Object.keys(VERBS)) {
    var threwSync = false;
    var p = null;
    try { p = VERBS[pverb]({ transport: never, tls: { useSystemStore: true }, tiemout: 5 }); }
    catch (_e) {
      threwSync = true;   // escaped the promise: the caller's .catch() would never see it
    }
    if (p && typeof p.then === "function") { try { await p; } catch (_e2) { /* the expected rejection */ } }
    check("74a. pki.est." + pverb + " REJECTS an unknown option rather than throwing synchronously",
      threwSync === false && !!p && typeof p.then === "function");
  }
  for (var verb of Object.keys(VERBS)) {
    check("75. pki.est." + verb + " refuses an unknown option",
      (await refusedUnknown(function () { return VERBS[verb]({ transport: never, tls: { useSystemStore: true }, tiemout: 5 }); })) === true);
    // ...and the shared client surface is accepted at every one of them, since they all go through
    // the same client: a table that listed it at only some verbs would refuse a working call.
    check("76. pki.est." + verb + " accepts the shared client options",
      (await refusedUnknown(function () {
        return VERBS[verb]({ transport: never, tls: { useSystemStore: true }, label: "l", timeout: 5,
          maxResponseBytes: 1024, maxRedirects: 0, now: 0, auth: { scheme: "basic" }, username: "u",
          password: "p", allowCrossOriginRedirect: false });
      })) === false);
  }
  // A transport option that is not callable is a wiring fault the operator makes at config time, so
  // every verb names the option in its own typed error. Without the check the value reaches the call
  // site and the operator gets a bare `TypeError: transport is not a function`, which names no
  // option and carries no domain code.
  async function transportRefused(fn) {
    try { await fn(); return "NO-THROW"; }
    catch (e) { return (e && e.code === "est/bad-input" && String(e.message).indexOf("opts.transport") !== -1) ? "typed" : ("RAW:" + (e && e.message || "").slice(0, 40)); }
  }
  for (var tverb of Object.keys(VERBS)) {
    check("76a. pki.est." + tverb + " refuses a non-callable transport with a typed error",
      (await transportRefused(function () { return VERBS[tverb]({ transport: 42, tls: { useSystemStore: true } }); })) === "typed");
  }
  // A defaults bag carries its options on a prototype, and the verbs read them with a plain lookup,
  // so the check has to ask the same way. An inherited callable is used; an inherited unusable value
  // is refused rather than skipped and then read back as absent, which would install the real client.
  check("76e. an inherited callable transport is accepted and reached",
    (await _reachedTransport(function () {
      return pki.est.cacerts(BASE, Object.create({ transport: never, tls: { useSystemStore: true } }));
    })) === true);
  check("76f. an inherited null transport is refused, not read as absent",
    (await transportRefused(function () {
      return pki.est.cacerts(BASE, Object.create({ transport: null, tls: { useSystemStore: true } }));
    })) === "typed");
  // An option that answers differently on each read cannot be checked and then read again: the
  // value that passed would not be the value called. The checked value is the one used, so a getter
  // that yields a function first and null afterwards cannot slip a null past the check and have the
  // default network client installed in its place.
  var reads = 0;
  var shifting = {};
  Object.defineProperty(shifting, "transport", {
    enumerable: true, configurable: true,
    get: function () { reads += 1; return reads === 1 ? never : null; },
  });
  shifting.tls = { useSystemStore: true };
  var shiftingOutcome = await (async function () {
    try { await pki.est.cacerts(BASE, shifting); return "NO-THROW"; }
    catch (e) { return (e && e.code) + " :: " + String(e && e.message); }
  })();
  check("76g. a transport option whose reads differ cannot substitute a value after the check",
    shiftingOutcome.indexOf("est/bad-input") === 0 && shiftingOutcome.indexOf("accessor") !== -1 && reads === 0);
  // A class constructor is callable as far as any test of the value can tell, so it reaches the
  // call. Calling it throws synchronously, because a class cannot be invoked without new, and that
  // throw is translated the same way a rejected promise from a transport already is, rather than
  // escaping as a bare TypeError. Binding one hides its source and changes nothing here.
  check("76a-i. a class constructor transport is refused when it is called",
    (await transportRefused(function () {
      return pki.est.cacerts(BASE, { transport: class T {}, tls: { useSystemStore: true } });
    })) === "typed");
  check("76a-ii. a bound class constructor transport is refused the same way",
    (await transportRefused(function () {
      return pki.est.cacerts(BASE, { transport: (class U {}).bind(null), tls: { useSystemStore: true } });
    })) === "typed");
  // A FALSY transport is the same fault and must not be read as "no transport supplied": falling
  // back to the default client would open a real connection to the CA on behalf of a caller who
  // believed it had injected one.
  for (var fverb of Object.keys(VERBS)) {
    check("76b. pki.est." + fverb + " refuses a falsy transport rather than falling back to the network",
      (await transportRefused(function () { return VERBS[fverb]({ transport: 0, tls: { useSystemStore: true } }); })) === "typed");
    // An explicit null is a supplied value, not an omitted option: reading it as absent would install
    // the real client and open the connection the caller was trying to replace. Only an option that
    // is genuinely absent, which reads as undefined, falls back.
    check("76c. pki.est." + fverb + " refuses an explicit null transport",
      (await transportRefused(function () { return VERBS[fverb]({ transport: null, tls: { useSystemStore: true } }); })) === "typed");
    // A merge that produced { transport: undefined } set the key, so it is a value rather than an
    // omitted option; only an object that does not carry the key at all falls back.
    check("76d. pki.est." + fverb + " refuses a present-but-undefined transport",
      (await transportRefused(function () { return VERBS[fverb]({ transport: undefined, tls: { useSystemStore: true } }); })) === "typed");
  }
  // The enroll CSR is accepted as any BufferSource, not only a Buffer: an ArrayBuffer CSR passes
  // _csrDer and reaches the transport (which this vector's transport then refuses). Before the widening
  // _csrDer refused it synchronously with est/bad-input, so the transport was never reached.
  async function _reachedTransport(fn) {
    try { await fn(); return false; }
    catch (e) { return !!e && String(e.message).indexOf("transport not exercised") !== -1; }
  }
  var _enrollCsr = reenrollCsr({});
  var _enrollCsrAB = new ArrayBuffer(_enrollCsr.length); new Uint8Array(_enrollCsrAB).set(_enrollCsr);
  check("76a. an ArrayBuffer CSR passes est.simpleenroll's _csrDer and reaches the transport (#68 est _csrDer 1-form widening)",
    (await _reachedTransport(function () { return pki.est.simpleenroll(BASE, _enrollCsrAB, { transport: never, tls: { useSystemStore: true } }); })) === true);
  // Per-verb keys stay per verb: `strict` is read only after the /cacerts branch has returned, and
  // `oldCert` means nothing to a first enrollment -- accepting either everywhere would advertise a
  // check that cannot run.
  check("77. strict is not accepted on cacerts (it cannot run there)",
    (await refusedUnknown(function () { return pki.est.cacerts(BASE, { transport: never, tls: { useSystemStore: true }, strict: true }); })) === true);
  check("78. ...and is accepted on simpleenroll",
    (await refusedUnknown(function () { return pki.est.simpleenroll(BASE, csr, { transport: never, tls: { useSystemStore: true }, strict: true }); })) === false);
  check("79. oldCert is not accepted on simpleenroll",
    (await refusedUnknown(function () { return pki.est.simpleenroll(BASE, csr, { transport: never, tls: { useSystemStore: true }, oldCert: Buffer.alloc(0) }); })) === true);
  // The recipient pin a caller can set, versus the one derived from the CSR: expectedRecipientKind
  // comes from the request's own advertised attribute, so offering it as an option would name a pin
  // nothing reads.
  check("80. serverkeygen accepts the caller's recipient pins",
    (await refusedUnknown(function () {
      return pki.est.serverkeygen(BASE, csr, { transport: never, tls: { useSystemStore: true },
        expectedRecipientKeyId: Buffer.from([1]), requestedEncryption: true });
    })) === false);
  check("81. ...and refuses expectedRecipientKind, which is derived from the CSR",
    (await refusedUnknown(function () {
      return pki.est.serverkeygen(BASE, csr, { transport: never, tls: { useSystemStore: true }, expectedRecipientKind: "ktri" });
    })) === true);
  // 81z. RFC 7030 sec. 6 response cap: a near-cap BufferSource body is sized by its real bytes, not a
  // String()-coerced comma list (which over-counts ~4x and falsely trips est/response-too-large). Only a
  // caller-injected non-Buffer transport reaches this; the default transport returns a capped Buffer.
  var _ccU8 = new Uint8Array(Buffer.from(Buffer.from(certsOnly([REAL_CERT])).toString("base64"), "ascii"));
  var _ccT = function () { return Promise.resolve({ status: 200, headers: { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, body: _ccU8 }); };
  var _ccRes = await pki.est.cacerts(BASE, { transport: _ccT, tls: { useSystemStore: true }, maxResponseBytes: _ccU8.length + 32 });
  check("81z. a near-cap Uint8Array cacerts body is sized by its real bytes (not String()-coerced) -> parsed, not est/response-too-large",
    _ccRes && Array.isArray(_ccRes.certificates) && _ccRes.certificates.length === 1);
  // 81a. _bodyLen null arm: a 200 with a null / absent body sizes to 0 -> est/empty-body.
  var _ccNullT = function () { return Promise.resolve({ status: 200, headers: { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, body: null }); };
  check("81a. a null cacerts response body sizes to 0 -> est/empty-body (_bodyLen null arm)",
    (await pki.est.cacerts(BASE, { transport: _ccNullT, tls: { useSystemStore: true } }).then(function () { return "NO-THROW"; }, function (e) { return e.code; })) === "est/empty-body");
  // 81b. _bodyLen string arm: a base64 string body is sized by its UTF-8 length and parsed.
  var _ccStrT = function () { return Promise.resolve({ status: 200, headers: { "content-type": "application/pkcs7-mime; smime-type=certs-only" }, body: Buffer.from(certsOnly([REAL_CERT])).toString("base64") }); };
  var _ccStrRes = await pki.est.cacerts(BASE, { transport: _ccStrT, tls: { useSystemStore: true } });
  check("81b. a string cacerts response body is sized + parsed (_bodyLen string arm)",
    _ccStrRes && Array.isArray(_ccStrRes.certificates) && _ccStrRes.certificates.length === 1);
  // 81c. _drive falsy-response arm: a transport that resolves a falsy value (null) -> res = res || {} ->
  // status undefined -> classifyResponse 'unexpected' -> est/http-error.
  check("81c. a falsy transport response is refused -> est/http-error (_drive res||{} arm)",
    (await pki.est.cacerts(BASE, { transport: function () { return Promise.resolve(null); }, tls: { useSystemStore: true } }).then(function () { return "NO-THROW"; }, function (e) { return e.code; })) === "est/http-error");
  // The two verbs that take options without going near the network.
  check("82. pki.est.classifyResponse refuses an unknown option",
    code(function () { pki.est.classifyResponse(200, {}, Buffer.alloc(0), { op: "cacerts", nwo: 1 }); }) === "est/bad-input");
  check("83. pki.est.paths refuses an unknown option",
    code(function () { pki.est.paths(BASE, { lable: "x" }); }) === "est/bad-input");
  check("84. ...and still accepts the documented one", pki.est.paths(BASE, { label: "x" }).cacerts.indexOf("/x/") > 0);
  check("85. pki.est.parseServerKeygenResponse refuses an unknown option",
    code(function () { pki.est.parseServerKeygenResponse(Buffer.alloc(0), "multipart/mixed; boundary=b", { expectedRecipientKeyid: Buffer.alloc(1) }); }) === "est/bad-input");
}

// The capability list is counted before it is walked: a `map` over a sparse array of length 2^32-1
// visits four billion indices.
async function testCapabilityListCappedBeforeWalk() {
  await helpers.checkRefusedOnCount("LC1. pki.est.smimeCapabilitiesAttr capabilities", function () {
    return pki.est.smimeCapabilitiesAttr(helpers.hugeSparseList());
  }, "est/bad-input");
}

async function run() {
  await testCapabilityListCappedBeforeWalk();
  testTransferCodec();
  testCertsOnly();
  testServerKeygen();
  testBuilders();
  testClassify();
  testCoverageBranches();
  await testOptionSurface();
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
