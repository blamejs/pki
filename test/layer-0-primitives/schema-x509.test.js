// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.schema.x509 (certificate parsing).
 * Oracle: a real OpenSSL-generated self-signed P-256 certificate whose
 * fields were read out independently with `openssl x509 -noout -text`.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var vectors = helpers.vectors;
var pkix = require("../../lib/schema-pkix");
var oidReg = require("../../lib/oid");
var signing = require("../helpers/signing");
var guard = require("../../lib/guard-all");
var errors = require("../../lib/framework-error");
function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }

var EXPECT = vectors.CERT_EC_EXPECT;

function testParseFields() {
  var cert = pki.schema.x509.parse(vectors.CERT_EC_PEM);
  check("version is 3", cert.version === EXPECT.version);
  check("serial hex matches", cert.serialNumberHex.toLowerCase() === EXPECT.serialHex);
  check("serial is a BigInt", typeof cert.serialNumber === "bigint");
  check("subject DN", cert.subject.dn === EXPECT.subjectDn);
  check("issuer DN", cert.issuer.dn === EXPECT.issuerDn);
  check("notBefore", cert.validity.notBefore.toISOString() === EXPECT.notBeforeIso);
  check("notAfter", cert.validity.notAfter.toISOString() === EXPECT.notAfterIso);
  check("signature algorithm OID", cert.signatureAlgorithm.oid === EXPECT.sigAlgOid);
  check("signature algorithm name", cert.signatureAlgorithm.name === EXPECT.sigAlgName);
  check("outer/tbs sig algs agree", cert.signatureAlgorithm.oid === cert.tbsSignatureAlgorithm.oid);
  check("SPKI algorithm OID", cert.subjectPublicKeyInfo.algorithm.oid === EXPECT.spkiAlgOid);
  check("SPKI algorithm name", cert.subjectPublicKeyInfo.algorithm.name === EXPECT.spkiAlgName);
  check("public key bytes present", cert.subjectPublicKeyInfo.publicKey.bytes.length > 0);
  check("tbsBytes is a non-empty Buffer", Buffer.isBuffer(cert.tbsBytes) && cert.tbsBytes.length > 0);
  // tbsBytes is the exact signed region an external verifier hashes — it must
  // be the tbsCertificate TLV byte-for-byte off the wire, never re-serialized.
  var wireDer = pki.schema.x509.pemDecode(vectors.CERT_EC_PEM, "CERTIFICATE");
  check("tbsBytes byte-identical to the tbsCertificate TLV on the wire",
    cert.tbsBytes.equals(pki.asn1.decode(wireDer).children[0].bytes));
  check("signature value present", cert.signatureValue.bytes.length > 0);
}

function testExtensions() {
  var cert = pki.schema.x509.parse(vectors.CERT_EC_PEM);
  var oids = cert.extensions.map(function (e) { return e.oid; });
  EXPECT.extnOids.forEach(function (o) {
    check("has extension " + o, oids.indexOf(o) !== -1);
  });
  var bc = cert.extensions.filter(function (e) { return e.oid === "2.5.29.19"; })[0];
  check("basicConstraints is critical", bc && bc.critical === true);
  check("basicConstraints named", bc && bc.name === "basicConstraints");
  check("extension value is a Buffer", bc && Buffer.isBuffer(bc.value));

  // Known-answer SAN decode against the openssl oracle: drive the RFC 5280
  // sec. 4.2.1.6 subjectAltName decoder (the same OID-keyed registry
  // certification-path validation uses on attacker-supplied bytes) over the
  // real certificate's extension value and compare the dNSName entries to
  // the independently-read expectation.
  var sanOid = oidReg.byName("subjectAltName");
  var sanExt = cert.extensions.filter(function (e) { return e.oid === sanOid; })[0];
  check("subjectAltName extension present", Boolean(sanExt));
  var NS = pkix.makeNS("path", pki.errors.PathError, oidReg);
  var san = pkix.certExtensionDecoders(NS).byOid[sanOid](sanExt.value);
  var dns = san.names
    .filter(function (nm) { return nm.tagClass === "context" && nm.tagNumber === 2; })
    .map(function (nm) { return nm.value; });
  check("SAN dNSName entries match the openssl-read expectation",
    dns.length === EXPECT.sanDnsNames.length &&
    dns.every(function (d, i) { return d === EXPECT.sanDnsNames[i]; }));
}

function testPem() {
  var der = pki.schema.x509.pemDecode(vectors.CERT_EC_PEM, "CERTIFICATE");
  check("pemDecode yields DER", Buffer.isBuffer(der) && der[0] === 0x30);
  var reencoded = pki.schema.x509.pemEncode(der, "CERTIFICATE");
  check("PEM round-trips to same DER", pki.schema.x509.pemDecode(reencoded, "CERTIFICATE").equals(der));
  check("parse(DER) === parse(PEM)", (function () {
    var a = pki.schema.x509.parse(der);
    var b = pki.schema.x509.parse(vectors.CERT_EC_PEM);
    return a.subject.dn === b.subject.dn && a.serialNumberHex === b.serialNumberHex;
  })());
  // #68 stage 3: coerceToDer accepts the full BufferSource. An ArrayBuffer and an OFFSET DataView (proving
  // byteOffset/byteLength are read from the slot) parse IDENTICALLY to the Buffer. RED before the widening:
  // coerceToDer threw "parse expects a DER Buffer or a PEM string".
  check("parse(ArrayBuffer) === parse(DER)", (function () {
    var ab = new ArrayBuffer(der.length);
    new Uint8Array(ab).set(der);
    var a = pki.schema.x509.parse(ab), b = pki.schema.x509.parse(der);
    return a.subject.dn === b.subject.dn && a.serialNumberHex === b.serialNumberHex;
  })());
  check("parse(offset DataView) === parse(DER)", (function () {
    var ab = new ArrayBuffer(der.length + 3);
    new Uint8Array(ab, 2).set(der);
    var a = pki.schema.x509.parse(new DataView(ab, 2, der.length)), b = pki.schema.x509.parse(der);
    return a.subject.dn === b.subject.dn && a.serialNumberHex === b.serialNumberHex;
  })());
  check("pemDecode rejects wrong label", code(function () { pki.schema.x509.pemDecode(vectors.CERT_EC_PEM, "PRIVATE KEY"); }) === "pem/label-mismatch");
  // The format's canonical RFC 7468 label (CERTIFICATE) is the default, matching
  // every sibling format: called label-less on text whose first block is a
  // foreign type, pemDecode refuses rather than returning the first block of
  // anything; an explicit null label opts into the any-block behavior.
  check("label-less pemDecode enforces the CERTIFICATE label", pki.schema.x509.pemDecode(vectors.CERT_EC_PEM).equals(der));
  var bundle = pki.schema.x509.pemEncode(Buffer.from([0x30, 0x00]), "PRIVATE KEY") + vectors.CERT_EC_PEM;
  check("label-less pemDecode rejects a foreign first block", code(function () { pki.schema.x509.pemDecode(bundle); }) === "pem/label-mismatch");
  // `null` opts out of the label, not out of the count: the verb still reads one object, and a
  // file holding two is a question it cannot answer by taking whichever came first.
  check("pemDecode(text, null) takes a block of any type",
    pki.schema.x509.pemDecode(pki.schema.x509.pemEncode(Buffer.from([0x30, 0x00]), "PRIVATE KEY"), null)
      .equals(Buffer.from([0x30, 0x00])));
  check("pemDecode(text, null) refuses a file holding two objects",
    code(function () { pki.schema.x509.pemDecode(bundle, null); }) === "pem/multiple-blocks");
  // A detached-backed PEM Buffer must fail closed as a typed PemError, not a raw
  // TypeError -- the text guard re-views through the byte guard, which threads
  // the raw failure as the cause (PemError carries withCause).
  check("pemDecode rejects a detached-backed Buffer", code(function () {
    var ab = new ArrayBuffer(8); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.schema.x509.pemDecode(b);
  }) === "pem/bad-input");
}

function testRejects() {
  check("rejects empty SEQUENCE", code(function () { pki.schema.x509.parse(Buffer.from("3000", "hex")); }) === "x509/not-a-certificate");
  check("rejects non-buffer input", code(function () { pki.schema.x509.parse(42); }) === "x509/bad-input");
  // A detached-backed input fails closed via the shared coerceToDer byte guard --
  // the defense propagates to every DER format that composes it, not per-format.
  check("rejects a detached-backed Buffer", code(function () {
    var ab = new ArrayBuffer(4); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.schema.x509.parse(b);
  }) === "x509/bad-input");
  check("rejects garbage DER", code(function () { pki.schema.x509.parse(Buffer.from("ffffffff", "hex")); }) !== "NO-THROW");
}

// ---- synthetic-certificate builders (hand-built canonical DER) --------
// Composed from the strict DER builders so each malformed shape is exact.

var build = pki.asn1.build;

function _algId(oidStr) { return build.sequence([build.oid(oidStr)]); }

function _atv(typeOid, value) { return build.sequence([build.oid(typeOid), build.utf8(value)]); }

// A one-RDN Name; extraRdns lets a test add legally-repeated attribute types.
function _name(cn, extraRdns) {
  var rdns = [build.set([_atv("2.5.4.3", cn)])];
  if (extraRdns) for (var i = 0; i < extraRdns.length; i++) rdns.push(extraRdns[i]);
  return build.sequence(rdns);
}

function _validity() {
  return build.sequence([
    build.utcTime(new Date("2026-01-01T00:00:00Z")),
    build.utcTime(new Date("2030-01-01T00:00:00Z")),
  ]);
}

function _spki() {
  return build.sequence([
    build.sequence([build.oid("1.2.840.10045.2.1"), build.oid("1.2.840.10045.3.1.7")]),
    build.bitString(Buffer.from([0x04, 0x01, 0x02, 0x03]), 0),
  ]);
}

function _ext(oidStr) {
  return build.sequence([build.oid(oidStr), build.octetString(Buffer.from([0x04, 0x02, 0xaa, 0xbb]))]);
}

// Assemble a Certificate SEQUENCE from an array of already-built tbs children.
function _cert(tbsChildren) {
  var tbs = build.sequence(tbsChildren);
  return build.sequence([tbs, _algId("1.2.840.10045.4.3.2"), build.bitString(Buffer.from([0x30, 0x03]), 0)]);
}

// a tbs with an explicit version [0] but only six children (SPKI
// omitted): 6 children survive a bare `< 6` guard, then the positional SPKI
// read is `undefined` and `.children` throws a raw TypeError (no `.code`).
function testShortTbsWithVersion() {
  var cert = _cert([
    build.explicit(0, build.integer(2n)), // version v3
    build.integer(1n),                    // serial
    _algId("1.2.840.10045.4.3.2"),        // signature alg
    _name("issuer"),                      // issuer
    _validity(),                          // validity
    _name("subject"),                     // subject — SPKI intentionally omitted
  ]);
  var c = code(function () { pki.schema.x509.parse(cert); });
  check("short tbs (version + 6 children) throws a CertificateError, not a raw TypeError",
    typeof c === "string" && c.indexOf("x509/") === 0);
}

// two identical subjectKeyIdentifier extensions must be refused.
function testDuplicateExtension() {
  var cert = _cert([
    build.explicit(0, build.integer(2n)),
    build.integer(1n),
    _algId("1.2.840.10045.4.3.2"),
    _name("issuer"),
    _validity(),
    _name("subject"),
    _spki(),
    build.explicit(3, build.sequence([_ext("2.5.29.14"), _ext("2.5.29.14")])),
  ]);
  check("duplicate extension rejected", code(function () { pki.schema.x509.parse(cert); }) === "x509/duplicate-extension");

  // Guard the anti-regression: repeated RDN attribute types are LEGAL.
  var multiOu = _cert([
    build.explicit(0, build.integer(2n)),
    build.integer(1n),
    _algId("1.2.840.10045.4.3.2"),
    _name("issuer", [build.set([_atv("2.5.4.11", "Eng")]), build.set([_atv("2.5.4.11", "Ops")])]),
    _validity(),
    _name("subject"),
    _spki(),
  ]);
  check("repeated RDN attribute types (multiple OU) still parse",
    code(function () { pki.schema.x509.parse(multiOu); }) === "NO-THROW");
}

// the certificate version is validated against the RFC 5280 set.
function testVersionValidation() {
  function withVersion(vInt) {
    return _cert([
      build.explicit(0, build.integer(vInt)),
      build.integer(1n),
      _algId("1.2.840.10045.4.3.2"),
      _name("issuer"),
      _validity(),
      _name("subject"),
      _spki(),
    ]);
  }
  check("explicit version 41 rejected", code(function () { pki.schema.x509.parse(withVersion(41n)); }) === "x509/bad-version");
  check("explicit version -1 rejected", code(function () { pki.schema.x509.parse(withVersion(-1n)); }) === "x509/bad-version");
  check("explicitly-encoded default v1 rejected", code(function () { pki.schema.x509.parse(withVersion(0n)); }) === "x509/bad-version");

  // ENUMERATED shares INTEGER's content encoding but is a distinct universal type.
  // version and serialNumber are INTEGER-pinned, so an ENUMERATED at either
  // position is a type mismatch, rejected fail-closed (never coerced).
  var enumVersion = _cert([
    build.explicit(0, build.enumerated(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
    _name("issuer"), _validity(), _name("subject"), _spki(),
  ]);
  var ev = code(function () { pki.schema.x509.parse(enumVersion); });
  check("cert version encoded as ENUMERATED rejected", typeof ev === "string" && (ev.indexOf("x509/") === 0 || ev.indexOf("asn1/") === 0));
  var enumSerial = _cert([
    build.explicit(0, build.integer(2n)), build.enumerated(5n), _algId("1.2.840.10045.4.3.2"),
    _name("issuer"), _validity(), _name("subject"), _spki(),
  ]);
  var es = code(function () { pki.schema.x509.parse(enumSerial); });
  check("cert serialNumber encoded as ENUMERATED rejected", typeof es === "string" && (es.indexOf("x509/") === 0 || es.indexOf("asn1/") === 0));

  // SubjectPublicKeyInfo MUST be a universal SEQUENCE — a [0]-constructed node
  // carrying the right children is not a SEQUENCE and must be rejected.
  var ctxSpki = build.contextConstructed(0, Buffer.concat([_algId("1.2.840.10045.2.1"), build.bitString(Buffer.from([0x04, 1, 2, 3]), 0)]));
  var certCtxSpki = _cert([
    build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
    _name("issuer"), _validity(), _name("subject"), ctxSpki,
  ]);
  check("cert subjectPublicKeyInfo as [0]-constructed (non-SEQUENCE) rejected", code(function () { pki.schema.x509.parse(certCtxSpki); }) === "x509/bad-spki");

  // No version field parses as v1.
  var v1 = _cert([
    build.integer(1n),
    _algId("1.2.840.10045.4.3.2"),
    _name("issuer"),
    _validity(),
    _name("subject"),
    _spki(),
  ]);
  check("no version field parses as v1", (function () {
    var cert = pki.schema.x509.parse(v1);
    return cert.version === 1;
  })());

  // Extensions with a non-v3 version are rejected.
  var v1WithExts = _cert([
    build.integer(1n),
    _algId("1.2.840.10045.4.3.2"),
    _name("issuer"),
    _validity(),
    _name("subject"),
    _spki(),
    build.explicit(3, build.sequence([_ext("2.5.29.14")])),
  ]);
  check("extensions on a v1 cert rejected", code(function () { pki.schema.x509.parse(v1WithExts); }) === "x509/bad-version");
}

// A malformed KNOWN string type in a DN (invalid UTF-8 CN) must fail the
// certificate closed — _attrValueToString must not hex-encode it away and
// silently bypass the decoder's strict string validation. An ANY-typed value
// (a non-string tag) still legitimately falls back to a hex #-string.
function testMalformedDnStringRejected() {
  function certWithDnValue(valueNode) {
    var atv = build.sequence([build.oid("2.5.4.3"), valueNode]);
    var subject = build.sequence([build.set([atv])]);
    return _cert([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), subject, _spki(),
    ]);
  }
  // No try/catch: these certs are built to parse; a regression that made one
  // throw should surface the real parse error, not be hidden behind a null.
  function dnOf(cert) { return pki.schema.x509.parse(cert).subject.dn; }

  // A malformed KNOWN string type (invalid UTF-8 UTF8String) must fail the
  // certificate closed — not hex-encode the invalid bytes away.
  var badCert = certWithDnValue(pki.asn1.encode(0x00, false, pki.asn1.TAGS.UTF8_STRING, Buffer.from([0xFF, 0xFE])));
  check("x509.parse rejects a malformed UTF8String in a DN (fails closed, not hex)",
    code(function () { pki.schema.x509.parse(badCert); }) === "x509/bad-atv");

  // A CONSTRUCTED encoding of a known string type is DER-illegal and must fail
  // the certificate closed at decode — it must NOT reach the RFC 4514 hex
  // fallback (which would bypass the restricted-string content checks). Only a
  // genuinely non-string constructed value (a SEQUENCE) takes the # fallback.
  check("x509.parse rejects a constructed string type in a DN (DER-illegal)",
    code(function () { pki.schema.x509.parse(certWithDnValue(pki.asn1.encode(0x00, true, pki.asn1.TAGS.UTF8_STRING, build.utf8("x")))); }) === "x509/bad-der");

  // An ANY-typed non-string value (INTEGER 5 = DER 02 01 05) is rendered as its
  // FULL DER encoding per RFC 4514 §2.4 — tag + length + content, not content-only.
  check("x509.parse hex-renders an ANY-typed DN value as full DER (#020105)",
    (dnOf(certWithDnValue(build.integer(5n))) || "").indexOf("#020105") !== -1);

  // A CONSTRUCTED ANY value (SEQUENCE{INTEGER 1} = DER 30 03 02 01 01) must NOT
  // reject the certificate: read.string throws asn1/expected-primitive, which is
  // a representable ANY value (RFC 4514 §2.4), not a malformed string.
  check("x509.parse hex-renders a constructed ANY DN value (does not reject)",
    (dnOf(certWithDnValue(build.sequence([build.integer(1n)]))) || "").indexOf("#3003020101") !== -1);

  // RFC 4514 sec. 2.4 escapes — a literal '#'-leading string is surfaced and
  // rendered escaped ('\#...'), so it cannot collide with the '#'+hex form the
  // non-string fallback emits; leading/trailing spaces and NUL are escaped too.
  check("x509.parse renders a literal '#'-leading string escaped, distinct from the hex form",
    dnOf(certWithDnValue(build.utf8("#0500"))) === "CN=\\#0500");
  check("literal '#'-leading value surfaced escaped in rdns",
    pki.schema.x509.parse(certWithDnValue(build.utf8("#0500"))).subject.rdns[0][0].value === "\\#0500");
  check("x509.parse escapes leading/trailing spaces in a DN value",
    dnOf(certWithDnValue(build.utf8(" padded "))) === "CN=\\ padded\\ ");
  check("x509.parse escapes NUL in a DN value",
    dnOf(certWithDnValue(build.utf8("a\u0000b"))) === "CN=a\\00b");
}

// RFC 5280 §4.1 — the optional trailing tbs fields (issuerUniqueID [1],
// subjectUniqueID [2], extensions [3]) each appear at most once, in strictly
// increasing tag order. A second [3] would otherwise overwrite the first and
// split duplicate extension OIDs across two wrappers past the per-sequence
// duplicate-extension check.
function testTbsTrailingFieldGrammar() {
  function tbs(trailing) {
    return _cert([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subject"), _spki(),
    ].concat(trailing));
  }
  var exts = build.explicit(3, build.sequence([_ext("2.5.29.14")]));
  // [1] IMPLICIT BIT STRING (RFC 5280 sec. 4.1.2.8): context PRIMITIVE,
  // content = unusedBits octet + bits.
  var uid1 = build.contextPrimitive(1, Buffer.from([0x00, 0x01]));
  check("two [3] extension wrappers rejected",
    code(function () { pki.schema.x509.parse(tbs([exts, build.explicit(3, build.sequence([_ext("2.5.29.15")]))])); }) === "x509/bad-tbs");
  check("out-of-order trailing fields ([3] before [1]) rejected",
    code(function () { pki.schema.x509.parse(tbs([exts, uid1])); }) === "x509/bad-tbs");
  check("unknown trailing context tag [4] rejected",
    code(function () { pki.schema.x509.parse(tbs([build.explicit(4, build.integer(1n))])); }) === "x509/bad-tbs");
  check("a single extensions [3] still parses",
    code(function () { pki.schema.x509.parse(tbs([exts])); }) === "NO-THROW");
  check("ordered issuerUniqueID [1] then extensions [3] still parses",
    code(function () { pki.schema.x509.parse(tbs([uid1, exts])); }) === "NO-THROW");
}

// RFC 5280 sec. 4.1.2.8 — issuerUniqueID / subjectUniqueID MUST NOT appear
// when the version is 1; they require a v2 or v3 certificate.
function testUniqueIdVersionCoupling() {
  var uid1 = build.contextPrimitive(1, Buffer.from([0x00, 0x01]));
  var uid2 = build.contextPrimitive(2, Buffer.from([0x00, 0x01]));
  function v1Cert(trailing) {
    return _cert([
      build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subject"), _spki(),
    ].concat(trailing));
  }
  check("v1 cert with issuerUniqueID [1] rejected",
    code(function () { pki.schema.x509.parse(v1Cert([uid1])); }) === "x509/bad-version");
  check("v1 cert with subjectUniqueID [2] rejected",
    code(function () { pki.schema.x509.parse(v1Cert([uid2])); }) === "x509/bad-version");
  // v2 is the minimum version for the unique identifiers. RFC 5280 sec. 4.1.2.8:
  // the field is [1] IMPLICIT BIT STRING -- a context PRIMITIVE whose content
  // is unusedBits + bits, never an EXPLICIT wrap around a universal BIT STRING.
  function v2Cert(trailing) {
    return _cert([
      build.explicit(0, build.integer(1n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subject"), _spki(),
    ].concat(trailing));
  }
  var v2WithUid = v2Cert([build.contextPrimitive(1, Buffer.from([0x00, 0xAF]))]);
  check("v2 cert with IMPLICIT issuerUniqueID [1] parses",
    code(function () { pki.schema.x509.parse(v2WithUid); }) === "NO-THROW");
  check("constructed (EXPLICIT-wrapped) issuerUniqueID rejected",
    code(function () { pki.schema.x509.parse(v2Cert([build.explicit(1, build.bitString(Buffer.from([0x01]), 0))])); }) !== "NO-THROW");
  check("subjectUniqueID with unusedBits above 7 rejected",
    code(function () { pki.schema.x509.parse(v2Cert([build.contextPrimitive(2, Buffer.from([0x09, 0x01]))])); }) !== "NO-THROW");
}

// RFC 5280 sec. 4.1 -- Validity, TBSCertificate, and AttributeTypeAndValue are
// SEQUENCEs in the normative ASN.1; a SET-tagged (0x31) body is a different
// type a conforming decoder cannot decode, even though it is constructed.
function testSequenceTagEnforcement() {
  function setTag(der) { var c = Buffer.from(der); c[0] = 0x31; return c; }
  var sig = "1.2.840.10045.4.3.2";
  var tbsChildren = [build.integer(1n), _algId(sig), _name("issuer"), _validity(), _name("subject"), _spki()];
  var certSetTbs = build.sequence([setTag(build.sequence(tbsChildren)), _algId(sig), build.bitString(Buffer.from([0x30, 0x03]), 0)]);
  check("SET-tagged tbsCertificate rejected",
    code(function () { pki.schema.x509.parse(certSetTbs); }) === "x509/bad-tbs");
  var certSetValidity = _cert([build.integer(1n), _algId(sig), _name("issuer"), setTag(_validity()), _name("subject"), _spki()]);
  check("SET-tagged Validity rejected",
    code(function () { pki.schema.x509.parse(certSetValidity); }) === "x509/bad-validity");
  var badRdnName = build.sequence([build.set([setTag(_atv("2.5.4.3", "x"))])]);
  var certSetAtv = _cert([build.integer(1n), _algId(sig), badRdnName, _validity(), _name("subject"), _spki()]);
  check("SET-tagged AttributeTypeAndValue rejected",
    code(function () { pki.schema.x509.parse(certSetAtv); }) === "x509/bad-atv");
}

// RFC 5280 sec. 4.1.2.5 — validity dates through the year 2049 MUST be
// encoded as UTCTime; GeneralizedTime is reserved for 2050 or later.
function testValidityTimeEncodingCutover() {
  function certWithValidity(validityNode) {
    return _cert([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), validityNode, _name("subject"), _spki(),
    ]);
  }
  var genPre2050 = build.sequence([
    build.generalizedTime(new Date("2020-01-01T00:00:00Z")),
    build.utcTime(new Date("2030-01-01T00:00:00Z")),
  ]);
  check("notBefore as GeneralizedTime 2020 rejected (must be UTCTime through 2049)",
    code(function () { pki.schema.x509.parse(certWithValidity(genPre2050)); }) === "x509/bad-time");
  var genPost2050 = build.sequence([
    build.utcTime(new Date("2026-01-01T00:00:00Z")),
    build.generalizedTime(new Date("2050-01-01T00:00:00Z")),
  ]);
  check("notAfter as GeneralizedTime 2050 parses",
    code(function () { pki.schema.x509.parse(certWithValidity(genPost2050)); }) === "NO-THROW");
}

// Additional RFC 5280 tbsCertificate conformance MUSTs.
function testRfc5280Conformance() {
  // §4.1.1.2 — outer signatureAlgorithm MUST equal tbsCertificate.signature.
  function certSig(innerOid, outerOid) {
    var tbs = build.sequence([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId(innerOid),
      _name("issuer"), _validity(), _name("subject"), _spki(),
    ]);
    return build.sequence([tbs, _algId(outerOid), build.bitString(Buffer.from([0x30, 0x03]), 0)]);
  }
  check("mismatched outer/inner signatureAlgorithm rejected (algorithm substitution)",
    code(function () { pki.schema.x509.parse(certSig("1.2.840.10045.4.3.2", "1.2.840.10045.4.3.4")); }) === "x509/bad-signature-algorithm");
  check("matching signatureAlgorithm parses",
    code(function () { pki.schema.x509.parse(certSig("1.2.840.10045.4.3.2", "1.2.840.10045.4.3.2")); }) === "NO-THROW");

  // §4.1.2.9 — Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension.
  function certExt(extNode) {
    return _cert([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subject"), _spki(), build.explicit(3, extNode),
    ]);
  }
  check("empty extensions SEQUENCE rejected",
    code(function () { pki.schema.x509.parse(certExt(build.sequence([]))); }) === "x509/bad-extensions");
  check("non-SEQUENCE extensions wrapper rejected (CertificateError, not a raw TypeError)",
    code(function () { pki.schema.x509.parse(certExt(build.integer(5n))); }) === "x509/bad-extensions");

  // §4.1.2.4 — issuer MUST be non-empty; §4.1.2.6 — empty subject is permitted.
  function certNames(issuerNode, subjectNode) {
    return _cert([
      build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
      issuerNode, _validity(), subjectNode, _spki(),
    ]);
  }
  check("empty issuer distinguished name rejected",
    code(function () { pki.schema.x509.parse(certNames(build.sequence([]), _name("subject"))); }) === "x509/bad-issuer");
  check("empty subject distinguished name permitted (subjectAltName case)",
    code(function () { pki.schema.x509.parse(certNames(_name("issuer"), build.sequence([]))); }) === "NO-THROW");
}

// A certificate is validated as a whole structure before the cross-field
// checks (signatureAlgorithm agreement §4.1.1.2, non-empty issuer §4.1.2.4,
// extension uniqueness §4.2) run, so which typed error a MULTIPLY-malformed
// certificate reports first is precedence-dependent and deliberately not
// pinned. The invariant that must hold for every such combination is that it
// stays fail-closed: rejected with a typed x509/* or asn1/* error, never
// accepted and never a raw crash.
function testMultiDefectFailClosed() {
  function rejected(label, cert) {
    var c = code(function () { pki.schema.x509.parse(cert); });
    check(label, c !== "NO-THROW" && c.indexOf("RAW:") !== 0);
  }
  var badValidity = build.sequence([build.utcTime(new Date("2026-01-01T00:00:00Z"))]); // 1 child, not 2
  rejected("multi-defect: sig-alg mismatch + malformed validity stays fail-closed", _cert([
    build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.4"),
    _name("issuer"), badValidity, _name("subject"), _spki(),
  ]));
  rejected("multi-defect: empty issuer + malformed validity stays fail-closed", _cert([
    build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
    build.sequence([]), badValidity, _name("subject"), _spki(),
  ]));
  var dupExts = build.explicit(3, build.sequence([
    _ext("2.5.29.14"),
    build.sequence([build.oid("2.5.29.14"), build.integer(5n)]), // dup OID, value is INTEGER not OCTET STRING
  ]));
  rejected("multi-defect: duplicate extension OID + malformed value stays fail-closed", _cert([
    build.explicit(0, build.integer(2n)), build.integer(1n), _algId("1.2.840.10045.4.3.2"),
    _name("issuer"), _validity(), _name("subject"), _spki(), dupExts,
  ]));
}

// RFC 3739 sec. 3.2.6 + ETSI EN 319 412-5 qualified-certificate statements (the id-pe-qcStatements
// extension decoder registered in certExtensionDecoders, surfaced via x509.parse -> byOid).
function testQcStatements() {
  var NS = pkix.makeNS("path", pki.errors.PathError, oidReg);
  var qcOid = oidReg.byName("qcStatements");
  var dec = pkix.certExtensionDecoders(NS).byOid[qcOid];
  var C = oidReg.byName("qcCompliance"), L = oidReg.byName("qcLimitValue"), SSCD = oidReg.byName("qcSSCD");
  var T = oidReg.byName("qcType"), Tesign = oidReg.byName("qctEsign"), Tweb = oidReg.byName("qctWeb");
  var V1 = oidReg.byName("qcsPkixQCSyntaxV1");

  // 1. QcCompliance (info-absent) accepts; info === null.
  var r1 = dec(build.sequence([build.sequence([build.oid(C)])]));
  check("qc: QcCompliance decodes info-absent", r1.length === 1 && r1[0].statementId === C && r1[0].name === "qcCompliance" && r1[0].info === null);
  // 2. QcType (SEQUENCE OF OID) -> types + typeNames.
  var r2 = dec(build.sequence([build.sequence([build.oid(T), build.sequence([build.oid(Tesign), build.oid(Tweb)])])]));
  check("qc: QcType decodes the purpose OIDs + names", r2[0].name === "qcType" && r2[0].info.types.join(",") === Tesign + "," + Tweb && r2[0].info.typeNames.join(",") === "qctEsign,qctWeb");
  // 3. QcLimitValue MonetaryValue (alphabetic currency), uint31/int-narrowed to Numbers.
  var r3 = dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.printable("EUR"), build.integer(100000n), build.integer(2n)])])]));
  check("qc: QcLimitValue decodes currency/amount/exponent", r3[0].info.currency === "EUR" && r3[0].info.amount === 100000 && r3[0].info.exponent === 2);
  // 4. Unknown statementId preserved OPAQUE (no throw), raw statementInfo TLV byte-identical.
  var infoTlv = build.utf8("whatever");
  var r4 = dec(build.sequence([build.sequence([build.oid("1.3.6.1.4.1.99999.1"), infoTlv])]));
  check("qc: unknown statementId preserved opaque", r4[0].name === null && r4[0].info.opaque === true && Buffer.isBuffer(r4[0].info.bytes) && r4[0].info.bytes.equals(infoTlv));
  // 5-8. Structural rejects.
  check("qc: not a SEQUENCE -> bad-qc-statements", code(function () { dec(build.integer(5n)); }) === "path/bad-qc-statements");
  check("qc: non-OID statementId -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.integer(1n), build.nullValue()])])); }) === "path/bad-qc-statement");
  // RFC 3739 defines QCStatements as a SEQUENCE OF QCStatement with no uniqueness constraint, so a
  // repeated statementId is valid on the wire -- every statement decodes in order (a linter may flag the
  // repeat; the decoder must not drop it and make the extension undecodable for inspect / lint).
  var rDup = dec(build.sequence([build.sequence([build.oid(C)]), build.sequence([build.oid(C)])]));
  check("qc: a repeated statementId decodes in wire order (no uniqueness constraint)", rDup.length === 2 && rDup[0].name === "qcCompliance" && rDup[1].name === "qcCompliance");
  check("qc: empty SEQUENCE OF -> bad-qc-statements", code(function () { dec(build.sequence([])); }) === "path/bad-qc-statements");
  // 9. A presence-only statement carrying statementInfo rejects.
  check("qc: QcCompliance with statementInfo -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(C), build.nullValue()])])); }) === "path/bad-qc-statement");
  check("qc: QcSSCD with statementInfo -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(SSCD), build.nullValue()])])); }) === "path/bad-qc-statement");
  // 10. QcType shape violations.
  check("qc: QcType member not an OID -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(T), build.sequence([build.integer(1n)])])])); }) === "path/bad-qc-statement");
  check("qc: QcType empty inner -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(T), build.sequence([])])])); }) === "path/bad-qc-statement");
  check("qc: QcType statementInfo absent -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(T)])])); }) === "path/bad-qc-statement");
  // 11. QcLimitValue currency arms.
  check("qc: QcLimitValue bad alphabetic currency length -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.printable("EU"), build.integer(1n), build.integer(0n)])])])); }) === "path/bad-qc-statement");
  var rNum = dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.integer(978n), build.integer(1n), build.integer(0n)])])]));
  check("qc: QcLimitValue numeric currency accepts", rNum[0].info.currency === 978);
  check("qc: QcLimitValue numeric currency out of range -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.integer(1000n), build.integer(1n), build.integer(0n)])])])); }) === "path/bad-qc-statement");
  // 12. Mixed statements: wire order preserved, known + unknown coexist.
  var r12 = dec(build.sequence([build.sequence([build.oid(C)]), build.sequence([build.oid(T), build.sequence([build.oid(Tesign)])]), build.sequence([build.oid("1.3.6.1.4.1.99999.2"), build.printable("x")])]));
  check("qc: mixed statements preserve order + known/unknown", r12.length === 3 && r12[0].info === null && r12[1].info.types[0] === Tesign && r12[2].info.opaque === true && r12[2].name === null);
  // 16. SemanticsInformation (v1): at least one field; empty rejects.
  var r16 = dec(build.sequence([build.sequence([build.oid(V1), build.sequence([build.oid("1.3.6.1.4.1.99999.9")])])]));
  check("qc: SemanticsInformation decodes semanticsIdentifier", r16[0].info.semanticsIdentifier === "1.3.6.1.4.1.99999.9" && r16[0].info.nameRegistrationAuthorities.length === 0);
  // The identifier resolves to its registered name the way QcType's and QcIdentMethod's values do,
  // and stays null for one the registry does not name.
  check("qc: SemanticsInformation resolves a registered identifier to its name",
    r16[0].info.semanticsIdentifierName === null);
  check("qc: empty SemanticsInformation -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(V1), build.sequence([])])])); }) === "path/bad-qc-statement");
  // SemanticsInformation with nameRegistrationAuthorities (a SEQUENCE OF GeneralName); a QCStatement of >2 children.
  var rSem = dec(build.sequence([build.sequence([build.oid(V1), build.sequence([build.oid("1.2.3.4"), build.sequence([build.contextPrimitive(6, Buffer.from("https://ra", "ascii"))])])])]));
  check("qc: SemanticsInformation decodes nameRegistrationAuthorities", rSem[0].info.semanticsIdentifier === "1.2.3.4" && rSem[0].info.nameRegistrationAuthorities.length === 1);
  check("qc: a nameRegistrationAuthority that is not a GeneralName -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(V1), build.sequence([build.oid("1.2.3"), build.sequence([build.integer(5n)])])])])); }) === "path/bad-qc-statement");
  check("qc: a QCStatement of more than two elements -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(C), build.nullValue(), build.nullValue()])])); }) === "path/bad-qc-statement");
  // ETSI V2.5.1 additions: QcIdentMethod (SEQUENCE OF OID) + QcQSCDlegislation (SEQUENCE OF CountryName).
  var IM = oidReg.byName("qcIdentMethod"), QSCDL = oidReg.byName("qcQSCDlegislation");
  check("qc: QcIdentMethod decodes its method OIDs", dec(build.sequence([build.sequence([build.oid(IM), build.sequence([build.oid("1.2.3.4")])])]))[0].info.methods[0] === "1.2.3.4");
  check("qc: QcQSCDlegislation decodes its country codes", dec(build.sequence([build.sequence([build.oid(QSCDL), build.sequence([build.printable("DE")])])]))[0].info.countries[0] === "DE");
  // Remaining ETSI statement decoders + the signed MonetaryValue exponent.
  var RP = oidReg.byName("qcRetentionPeriod"), PDS = oidReg.byName("qcPDS"), CCL = oidReg.byName("qcCClegislation");
  check("qc: QcRetentionPeriod decodes the year count", dec(build.sequence([build.sequence([build.oid(RP), build.integer(10n)])]))[0].info.years === 10);
  var rPds = dec(build.sequence([build.sequence([build.oid(PDS), build.sequence([build.sequence([build.ia5("https://x/pds"), build.printable("en")])])])]));
  check("qc: QcPDS decodes url + language", rPds[0].info.locations[0].url === "https://x/pds" && rPds[0].info.locations[0].language === "en");
  check("qc: QcPDS bad language length -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(PDS), build.sequence([build.sequence([build.ia5("u"), build.printable("eng")])])])])); }) === "path/bad-qc-statement");
  // ETSI EN 319 412-5 Annex B: PdsLocation ::= SEQUENCE { url IA5String, language PrintableString (SIZE(2)) }
  // -- language is mandatory (no OPTIONAL) in every version V1.1.1..V2.5.1; a location missing it is
  // non-conformant and fails closed (inspect degrades to opaque bytes). Do not loosen to accept one child.
  check("qc: QcPDS language-less location -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(PDS), build.sequence([build.sequence([build.ia5("https://x/pds")])])])])); }) === "path/bad-qc-statement");
  var rCcl = dec(build.sequence([build.sequence([build.oid(CCL), build.sequence([build.printable("US"), build.printable("CA")])])]));
  check("qc: QcCClegislation decodes the country codes", rCcl[0].info.countries.join(",") === "US,CA");
  check("qc: QcCClegislation bad country length -> bad-qc-statement", code(function () { dec(build.sequence([build.sequence([build.oid(CCL), build.sequence([build.printable("USA")])])])); }) === "path/bad-qc-statement");
  var rNeg = dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.printable("USD"), build.integer(100n), build.integer(-2n)])])]));
  check("qc: QcLimitValue decodes a negative (fractional) exponent", rNeg[0].info.exponent === -2);
  var rBig = dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.printable("JPY"), build.integer(5000000000n), build.integer(0n)])])]));
  check("qc: QcLimitValue accepts a large amount beyond uint31", rBig[0].info.amount === 5000000000);
  var rExp = dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.printable("USD"), build.integer(1n), build.integer(1000n)])])]));
  check("qc: QcLimitValue accepts an exponent beyond a small window", rExp[0].info.exponent === 1000);
  // A PrintableString currency carrying a disallowed byte (0x40 '@', not in the PrintableString set)
  // decodes structurally but fails the leaf read; the decoder must surface its own typed
  // bad-qc-statement, not leak asn1/bad-printable-string. Raw TLV: 13 03 'U' 'S' '@'.
  check("qc: QcLimitValue currency with a disallowed byte -> bad-qc-statement (typed, not asn1/*)", code(function () { dec(build.sequence([build.sequence([build.oid(L), build.sequence([build.raw(Buffer.from([0x13, 0x03, 0x55, 0x53, 0x40])), build.integer(1n), build.integer(0n)])])])); }) === "path/bad-qc-statement");

  // 13. Orchestrator: the SHIPPED consumer path (x509.parse -> extensions -> byOid).
  function _certWithQc(critical, qcVal) {
    var ext = [build.oid(qcOid)];
    if (critical) ext.push(build.boolean(true));
    ext.push(build.octetString(qcVal));
    return _cert([build.explicit(0, build.integer(2n)), build.integer(2n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subj"), _spki(), build.explicit(3, build.sequence([build.sequence(ext)]))]);
  }
  var qcVal = build.sequence([build.sequence([build.oid(C)]), build.sequence([build.oid(T), build.sequence([build.oid(Tweb)])]), build.sequence([build.oid("1.3.6.1.4.1.99999.3"), build.printable("z")])]);
  var certDer = _certWithQc(false, qcVal);
  var parsed = pki.schema.x509.parse(certDer);
  var qcExt = parsed.extensions.filter(function (e) { return e.oid === qcOid; })[0];
  check("qc: x509.parse surfaces the qcStatements extension (name + raw value)", qcExt && qcExt.name === "qcStatements" && Buffer.isBuffer(qcExt.value));
  var decoded = pkix.certExtensionDecoders(NS).byOid[qcExt.oid](qcExt.value);
  check("qc: orchestrator parse -> extensions -> byOid decodes end to end", decoded[0].name === "qcCompliance" && decoded[1].info.typeNames[0] === "qctWeb");

  // 14. inspect renders the decoded statements AND their decoded values (not just the name, not raw
  // bytes): the cert carries a QcType(web), so the rendered purpose value must appear.
  var rendered = pki.inspect.certificate(certDer);
  check("qc: inspect renders the decoded qcStatement names", /qcCompliance|qcType/i.test(rendered));
  check("qc: inspect renders the decoded qcStatement values (QcType purpose)", /qctWeb/i.test(rendered));
  // Exercise every value-bearing renderer branch (QcLimitValue amount, QcRetentionPeriod years, QcPDS
  // location, legislation countries) so a statement's decoded payload -- not just its name -- is shown.
  // IM (qcIdentMethod) is already in scope from the decode vectors above.
  var richQc = build.sequence([
    build.sequence([build.oid(L), build.sequence([build.printable("USD"), build.integer(100000n), build.integer(0n)])]),
    build.sequence([build.oid(RP), build.integer(10n)]),
    build.sequence([build.oid(PDS), build.sequence([build.sequence([build.ia5("https://x/pds"), build.printable("en")])])]),
    build.sequence([build.oid(CCL), build.sequence([build.printable("DE"), build.printable("FR")])]),
    build.sequence([build.oid(IM), build.sequence([build.oid("0.4.0.1862.1.8.1")])]),
    build.sequence([build.oid(V1), build.sequence([build.oid("1.2.3.4")])]),   // SemanticsInformation (id-qcs)
    build.sequence([build.oid("1.2.3.99")])]);                                 // unknown statementId -> opaque
  var richRendered = pki.inspect.certificate(_certWithQc(false, richQc));
  check("qc: inspect renders a QcLimitValue amount", /100000 USD/.test(richRendered));
  check("qc: inspect renders a QcRetentionPeriod", /10 years/.test(richRendered));
  check("qc: inspect renders a QcPDS location", /https:\/\/x\/pds \(en\)/.test(richRendered));
  check("qc: inspect renders QcCClegislation countries", /DE, FR/.test(richRendered));
  check("qc: inspect renders a SemanticsInformation identifier", /1\.2\.3\.4/.test(richRendered));
  check("qc: inspect renders an unknown statement as opaque", /1\.2\.3\.99 \(opaque\)/.test(richRendered));

  // 15. A CRITICAL qcStatements IS flagged unknown-critical: its qualified-certificate semantics are
  // not processed here (path-validate rejects a critical instance for the same reason), so the linter
  // must surface it. Findings expose the rule id as .id (not .code) and the extension via .context.
  var critCertDer = _certWithQc(true, build.sequence([build.sequence([build.oid(C)])]));
  var lintFindings = pki.lint.certificate(critCertDer).findings;
  check("qc: a critical qcStatements is flagged unknown-critical", lintFindings.some(function (f) { return f.id === "lint/rfc5280/unknown-critical-extension" && f.context && f.context.name === "qcStatements"; }));
}

// [MS-WCCE] / [MS-CRTD] Microsoft enterprise CA certificate extensions -- the five
// certExtensionDecoders rows (certificate template v2, v1 enroll cert-type name, CA version,
// previous-CA-cert hash, application policies) surfaced via x509.parse -> byOid + pki.inspect.
function testMsCaExtensions() {
  var NS = pkix.makeNS("path", pki.errors.PathError, oidReg);
  var byOid = pkix.certExtensionDecoders(NS).byOid;
  var TPL = oidReg.byName("msCertificateTemplate"), ECT = oidReg.byName("msEnrollCertType");
  var CAV = oidReg.byName("msCaVersion"), PCH = oidReg.byName("msPreviousCertHash");
  var AP = oidReg.byName("msApplicationPolicies"), CP = oidReg.byName("certificatePolicies");
  var tpl = byOid[TPL], ect = byOid[ECT], cav = byOid[CAV], pch = byOid[PCH];
  function _certWithExt(extOid, critical, valBytes) {
    var ext = [build.oid(extOid)];
    if (critical) ext.push(build.boolean(true));
    ext.push(build.octetString(valBytes));
    return _cert([build.explicit(0, build.integer(2n)), build.integer(2n), _algId("1.2.840.10045.4.3.2"),
      _name("issuer"), _validity(), _name("subj"), _spki(), build.explicit(3, build.sequence([build.sequence(ext)]))]);
  }

  // --- 1. msCertificateTemplate (CertificateTemplateOID) ---
  var t1 = tpl(build.sequence([build.oid("1.2.3"), build.integer(100n), build.integer(0n)]));
  check("ms: template full -> {id, major, minor}", t1.templateID === "1.2.3" && t1.templateMajorVersion === 100 && t1.templateMinorVersion === 0);
  var t2 = tpl(build.sequence([build.oid("1.2.3")]));
  check("ms: template OID-only -> both versions null", t2.templateMajorVersion === null && t2.templateMinorVersion === null);
  var t3 = tpl(build.sequence([build.oid("1.2.3"), build.integer(100n)]));
  check("ms: template major-only -> minor null", t3.templateMajorVersion === 100 && t3.templateMinorVersion === null);
  var t4 = tpl(build.sequence([build.oid("1.2.3"), build.integer(2147483649n)]));   // 0x80000001, a DWORD > 2^31-1
  check("ms: template major accepts a DWORD beyond uint31", t4.templateMajorVersion === 2147483649);
  check("ms: template missing templateID -> bad-ms-certificate-template", code(function () { tpl(build.sequence([])); }) === "path/bad-ms-certificate-template");
  check("ms: template non-OID first child -> reject", code(function () { tpl(build.sequence([build.integer(100n)])); }) === "path/bad-ms-certificate-template");
  check("ms: template trailing 4th field -> reject", code(function () { tpl(build.sequence([build.oid("1.2.3"), build.integer(1n), build.integer(0n), build.integer(1n)])); }) === "path/bad-ms-certificate-template");
  check("ms: template non-minimal major INTEGER -> reject", code(function () { tpl(build.sequence([build.oid("1.2.3"), build.raw(Buffer.from([0x02, 0x02, 0x00, 0x64]))])); }) === "path/bad-ms-certificate-template");

  // --- 2. msEnrollCertType (bare BMPString "User" = 1e 08 00 55 00 73 00 65 00 72) ---
  check("ms: enroll cert-type BMPString decodes", ect(build.raw(Buffer.from([0x1e, 0x08, 0x00, 0x55, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72]))) === "User");
  check("ms: enroll cert-type empty BMPString -> ''", ect(build.raw(Buffer.from([0x1e, 0x00]))) === "");
  check("ms: enroll cert-type wrong string type (UTF8) -> reject", code(function () { ect(build.utf8("User")); }) === "path/bad-ms-enroll-cert-type");
  check("ms: enroll cert-type odd BMP length -> reject", code(function () { ect(build.raw(Buffer.from([0x1e, 0x03, 0x00, 0x55, 0x00]))); }) === "path/bad-ms-enroll-cert-type");

  // --- 3. msCaVersion (INTEGER, keyIndex<<16 | certIndex) ---
  var v1 = cav(build.integer(65541n));   // 0x00010005
  check("ms: CA version splits keyIndex/certIndex", v1.caVersion === 65541 && v1.caKeyIndex === 1 && v1.certIndex === 5);
  var v2 = cav(build.integer(2147483648n));   // 0x80000000, high bit set
  check("ms: CA version high-bit DWORD (not uint31)", v2.caKeyIndex === 32768 && v2.certIndex === 0);
  var v3 = cav(build.integer(4294967295n));   // 0xFFFFFFFF
  check("ms: CA version max DWORD splits", v3.caKeyIndex === 65535 && v3.certIndex === 65535);
  check("ms: CA version negative -> reject", code(function () { cav(build.integer(-1n)); }) === "path/bad-ms-ca-version");
  check("ms: CA version over DWORD -> reject", code(function () { cav(build.integer(4294967296n)); }) === "path/bad-ms-ca-version");
  check("ms: CA version wrong tag (OCTET STRING) -> reject", code(function () { cav(build.octetString(Buffer.from([0, 1, 0, 5]))); }) === "path/bad-ms-ca-version");

  // --- 4. msPreviousCertHash (the SHA-1 thumbprint of the prior CA cert -- exactly 20 octets) ---
  check("ms: previous-cert-hash SHA-1 (20) -> Buffer(20)", pch(build.octetString(Buffer.alloc(20, 0xab))).length === 20);
  check("ms: previous-cert-hash SHA-256 length (32) -> reject (not a SHA-1 thumbprint)", code(function () { pch(build.octetString(Buffer.alloc(32, 0xcd))); }) === "path/bad-ms-previous-cert-hash");
  check("ms: previous-cert-hash empty -> reject", code(function () { pch(build.octetString(Buffer.alloc(0))); }) === "path/bad-ms-previous-cert-hash");
  check("ms: previous-cert-hash 19 octets -> reject (off-by-one)", code(function () { pch(build.octetString(Buffer.alloc(19, 0x01))); }) === "path/bad-ms-previous-cert-hash");
  check("ms: previous-cert-hash wrong tag (INTEGER) -> reject", code(function () { pch(build.integer(0n)); }) === "path/bad-ms-previous-cert-hash");

  // --- 5. msApplicationPolicies (= RFC 5280 certificatePolicies, reuse not re-impl) ---
  check("ms: application-policies reuses the certificatePolicies closure (identity)", byOid[AP] === byOid[CP]);
  var ap = byOid[AP](build.sequence([build.sequence([build.oid("2.5")])]));
  check("ms: application-policies decodes a PolicyInformation", ap[0].policyIdentifier === "2.5");
  check("ms: application-policies empty SEQUENCE -> reject", code(function () { byOid[AP](build.sequence([])); }) !== "NO-THROW");

  // --- strict-DER: trailing bytes after the TLV and constructed strings fail closed with the typed code ---
  check("ms: CA version with trailing bytes -> reject", code(function () { cav(Buffer.concat([build.integer(65541n), Buffer.from([0xff, 0xff])])); }) === "path/bad-ms-ca-version");
  check("ms: CA version non-minimal INTEGER -> reject", code(function () { cav(build.raw(Buffer.from([0x02, 0x02, 0x00, 0x05]))); }) === "path/bad-ms-ca-version");
  check("ms: template with trailing bytes -> reject", code(function () { tpl(Buffer.concat([build.sequence([build.oid("1.2.3")]), Buffer.from([0x00])])); }) === "path/bad-ms-certificate-template");
  check("ms: constructed BMPString enroll cert-type -> reject", code(function () { ect(build.raw(Buffer.from([0x3e, 0x04, 0x1e, 0x02, 0x00, 0x55]))); }) === "path/bad-ms-enroll-cert-type");
  check("ms: constructed OCTET STRING previous-cert-hash -> reject", code(function () { pch(build.raw(Buffer.from([0x24, 0x04, 0x04, 0x02, 0xab, 0xcd]))); }) === "path/bad-ms-previous-cert-hash");

  // --- orchestrator: x509.parse -> extensions -> byOid, per extension ---
  var certDer = _certWithExt(TPL, false, build.sequence([build.oid("1.2.3"), build.integer(5n), build.integer(2n)]));
  var parsed = pki.schema.x509.parse(certDer);
  var extNode = parsed.extensions.filter(function (e) { return e.oid === TPL; })[0];
  check("ms: orchestrator surfaces msCertificateTemplate on x509.parse", !!extNode && byOid[TPL](extNode.value).templateMajorVersion === 5);

  // --- inspect renders each extension's decoded values ---
  var rTpl = pki.inspect.certificate(certDer);
  check("ms: inspect renders the template id + version", /1\.2\.3/.test(rTpl) && /v5\.2|5\.2/.test(rTpl));
  var rCav = pki.inspect.certificate(_certWithExt(CAV, false, build.integer(65541n)));
  check("ms: inspect renders the CA version", /1\.5/.test(rCav));
  var rPch = pki.inspect.certificate(_certWithExt(PCH, false, build.octetString(Buffer.from("deadbeef".repeat(5), "hex"))));
  check("ms: inspect renders the previous-cert-hash upper-hex", /DE:AD:BE:EF/.test(rPch));
  var rEct = pki.inspect.certificate(_certWithExt(ECT, false, build.raw(Buffer.from([0x1e, 0x08, 0x00, 0x55, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72]))));
  check("ms: inspect renders the enroll cert-type name", /User/.test(rEct));
  var rTplOid = pki.inspect.certificate(_certWithExt(TPL, false, build.sequence([build.oid("1.4.9")])));
  check("ms: inspect renders an OID-only template (no version suffix)", /Template: 1\.4\.9/.test(rTplOid) && !/1\.4\.9 v/.test(rTplOid));
  var rTplMaj = pki.inspect.certificate(_certWithExt(TPL, false, build.sequence([build.oid("1.4.9"), build.integer(5n)])));
  check("ms: inspect renders a major-only template (minor defaults to 0)", /1\.4\.9 v5\.0/.test(rTplMaj));
}

// The authorityInfoAccess (RFC 5280 sec. 4.2.2.1) extension decoder: AuthorityInfoAccessSyntax
// SEQUENCE SIZE(1..MAX) OF AccessDescription { accessMethod OID, accessLocation GeneralName }. The AIA
// caIssuers path-building fetcher composes this; it also serves OCSP responder discovery. Drives the SHIPPED
// consumer path (certExtensionDecoders(ns).byOid[oid](value)) -- the same OID-keyed table path validation uses.
function testAuthorityInfoAccess() {
  var b = pki.asn1.build;
  var NS = pkix.makeNS("path", pki.errors.PathError, oidReg);
  var dec = pkix.certExtensionDecoders(NS).byOid[oidReg.byName("authorityInfoAccess")];
  var caIssuers = oidReg.byName("caIssuers"), ocsp = oidReg.byName("ocsp");
  function uriGN(url) { return b.contextPrimitive(6, Buffer.from(url, "latin1")); }
  function ad(method, gn) { return b.sequence([b.oid(method), gn]); }

  // A1: a single caIssuers URI decodes to { accessMethod, accessLocation { tag, value } }.
  var a1 = dec(b.sequence([ad(caIssuers, uriGN("https://ca.example/issuer.der"))]));
  check("AIA A1: a single caIssuers URI decodes to accessMethod + accessLocation{tag,value}", a1.length === 1 && a1[0].accessMethod === caIssuers && a1[0].accessLocation.tag === 6 && a1[0].accessLocation.value === "https://ca.example/issuer.der");
  // A2: id-ad-ocsp is decoded DISTINCTLY from caIssuers (by accessMethod); the builder's filter, not the decoder, ignores ocsp.
  var a2 = dec(b.sequence([ad(ocsp, uriGN("https://ocsp.example")), ad(caIssuers, uriGN("https://ca.example/i.p7c"))]));
  check("AIA A2: id-ad-ocsp decodes distinctly from caIssuers (by accessMethod)", a2.length === 2 && a2[0].accessMethod === ocsp && a2[1].accessMethod === caIssuers);
  // A3: a non-URI (rfc822Name [1]) and a non-https URI [6] both decode -- fetchability (tag===6 && https) is filtered in the builder, not the decoder.
  var a3 = dec(b.sequence([ad(caIssuers, b.contextPrimitive(1, Buffer.from("ca@example", "latin1"))), ad(caIssuers, uriGN("http://ca.example/i.der"))]));
  check("AIA A3: a non-URI accessLocation and a non-https URI both decode (fetchability filtered later)", a3[0].accessLocation.tag === 1 && a3[0].accessLocation.value === "ca@example" && a3[1].accessLocation.tag === 6 && a3[1].accessLocation.value === "http://ca.example/i.der");
  // A4: multiple caIssuers instances (RFC 5280 sec. 4.2.2.1 MAY) decode in wire order.
  var a4 = dec(b.sequence([ad(caIssuers, uriGN("https://a.example/i")), ad(caIssuers, uriGN("https://b.example/i")), ad(caIssuers, uriGN("https://c.example/i"))]));
  check("AIA A4: multiple caIssuers instances decode in order", a4.length === 3 && a4[0].accessLocation.value === "https://a.example/i" && a4[2].accessLocation.value === "https://c.example/i");
  // A5: SIZE(1..MAX) + malformed AccessDescription fail closed.
  check("AIA A5: an empty AuthorityInfoAccessSyntax SEQUENCE -> typed reject (SIZE(1..MAX))", code(function () { dec(b.sequence([])); }) === "path/bad-extension-value");
  check("AIA A5: an AccessDescription that is not a 2-element SEQUENCE -> typed reject", code(function () { dec(b.sequence([b.sequence([b.oid(caIssuers)])])); }) === "path/bad-extension-value");
  check("AIA A5: an AccessDescription whose accessMethod is not an OID -> typed reject", code(function () { dec(b.sequence([b.sequence([uriGN("https://x"), uriGN("https://y")])])); }) === "path/bad-extension-value");
  // A6: a control byte in the URI trips the generalName CVE-2009-2408 guard.
  check("AIA A6: a control byte in a caIssuers URI -> typed reject (CVE-2009-2408 guard)", code(function () { dec(b.sequence([ad(caIssuers, uriGN("https://a" + String.fromCharCode(1) + "b"))])); }) === "path/bad-extension-value");
  // orchestrator: a non-SEQUENCE extension value fails closed.
  check("AIA: a non-SEQUENCE extension value -> typed reject", code(function () { dec(b.oid(caIssuers)); }) === "path/bad-extension-value");
}

// subjectInfoAccess (RFC 5280 sec. 4.2.2.2), subjectDirectoryAttributes (sec. 4.2.1.8) and
// ocspNoCheck (RFC 6960 sec. 4.2.2.2.1). Each is decoded through the same OID-keyed table path
// validation and pki.lint read, so the reader and the signer share one definition of the structure.
function testSiaSdaNoCheck() {
  var b = pki.asn1.build;
  var NS = pkix.makeNS("path", pki.errors.PathError, oidReg);
  var byOid = pkix.certExtensionDecoders(NS).byOid;
  var sia = byOid[oidReg.byName("subjectInfoAccess")];
  var sda = byOid[oidReg.byName("subjectDirectoryAttributes")];
  var noCheck = byOid[oidReg.byName("ocspNoCheck")];
  var caRepo = oidReg.byName("id-ad-caRepository"), ts = oidReg.byName("id-ad-timeStamping");
  function uriGN(url) { return b.contextPrimitive(6, Buffer.from(url, "latin1")); }
  function ad(method, gn) { return b.sequence([b.oid(method), gn]); }

  // Sec. 4.2.2.2 gives SubjectInfoAccessSyntax the same AccessDescription syntax as sec. 4.2.2.1.
  var s1 = sia(b.sequence([ad(caRepo, uriGN("https://ca.example/repo"))]));
  check("SIA: a caRepository URI decodes to accessMethod + accessLocation{tag,value}",
    s1.length === 1 && s1[0].accessMethod === caRepo && s1[0].accessLocation.tag === 6 && s1[0].accessLocation.value === "https://ca.example/repo");
  // The two access methods sec. 4.2.2.2 defines are distinct, and id-ad-timeStamping is NOT the
  // extended-key-usage timeStamping OID.
  var s2 = sia(b.sequence([ad(caRepo, uriGN("https://a.example/r")), ad(ts, uriGN("https://t.example"))]));
  check("SIA: caRepository and id-ad-timeStamping decode distinctly", s2.length === 2 && s2[0].accessMethod === caRepo && s2[1].accessMethod === ts);
  check("SIA: id-ad-timeStamping is the id-ad OID, not the extended-key-usage one",
    ts !== oidReg.byName("timeStamping"));
  check("SIA: an empty SubjectInfoAccessSyntax -> typed reject (SIZE(1..MAX))",
    code(function () { sia(b.sequence([])); }) === "path/bad-extension-value");
  // The message names the structure that actually failed, not the sec. 4.2.2.1 one it shares code with.
  check("SIA: the failure names SubjectInfoAccess, not AuthorityInfoAccess", (function () {
    try { sia(b.sequence([])); return false; }
    catch (e) { return /SubjectInfoAccess/.test(e.message) && !/AuthorityInfoAccess/.test(e.message); }
  })());

  // Sec. 4.2.1.8: SEQUENCE SIZE (1..MAX) OF Attribute.
  var attr = b.sequence([b.oid("1.3.6.1.4.1.99999.1"), b.set([b.utf8("value")])]);
  var d1 = sda(b.sequence([attr]));
  check("SDA: one Attribute decodes to its type and values", d1.length === 1 && d1[0].type === "1.3.6.1.4.1.99999.1");
  check("SDA: an empty SubjectDirectoryAttributes -> typed reject (SIZE(1..MAX))",
    code(function () { sda(b.sequence([])); }) === "path/bad-extension-value");
  check("SDA: a member that is not an Attribute SEQUENCE -> typed reject",
    code(function () { sda(b.sequence([b.oid("1.2.3")])); }) === "path/bad-extension-value");

  // RFC 6960 sec. 4.2.2.2.1: "The value of the extension SHALL be NULL."
  check("ocspNoCheck: a NULL value decodes", noCheck(b.nullValue()) === null);
  check("ocspNoCheck: a non-NULL value -> typed reject (the value SHALL be NULL)",
    code(function () { noCheck(b.integer(1)); }) === "path/bad-extension-value");
  check("ocspNoCheck: trailing bytes after the NULL -> typed reject",
    code(function () { noCheck(Buffer.concat([b.nullValue(), b.nullValue()])); }) === "path/bad-extension-value");
}

function run() {
  testParseFields();
  testExtensions();
  testQcStatements();
  testMsCaExtensions();
  testAuthorityInfoAccess();
  testSiaSdaNoCheck();
  testPem();
  testRejects();
  testShortTbsWithVersion();
  testDuplicateExtension();
  testVersionValidation();
  testMalformedDnStringRejected();
  testTbsTrailingFieldGrammar();
  testUniqueIdVersionCoupling();
  testSequenceTagEnforcement();
  testValidityTimeEncodingCutover();
  testRfc5280Conformance();
  testMultiDefectFailClosed();
  testMlKemCertificates();
  testOidArcCountBound();
  testExplicitEcParametersRefused();
  testOpenValuesAreStrictDer();
}

// A format parser took no options, so the DER size and depth bounds were fixed at the
// defaults and a caller parsing untrusted input could not tighten them for its own context.
// A second argument was accepted and ignored, which is the worse half: a caller who passed
// one believed it applied. The caps may only TIGHTEN -- an option that could raise the
// bound would hand an attacker the resource ceiling the bound exists to hold.
// RFC 5480 sec. 2.1.1: an id-ecPublicKey SubjectPublicKeyInfo carries its parameters as a
// namedCurve OBJECT IDENTIFIER. The specifiedCurve SEQUENCE and implicitlyCA NULL forms are
// not permitted in PKIX, and accepting one is the CVE-2020-0601 class: the curve a relying
// party verifies against stops being the curve the issuer vouched for, so a signature can be
// made to verify under an attacker-chosen generator. CVE-2022-0778 is the same encoding
// reached as a parser bug rather than a trust bug.
//
// Both fixtures are OpenSSL 3.5 output for the SAME curve (prime256v1), differing only in
// -param_enc, so the named one is the control that proves the refusal is about the encoding.
function testExplicitEcParametersRefused() {
  var EXPLICIT_PARAMS_CERT = [
    "-----BEGIN CERTIFICATE-----",
    "MIICfjCCAiOgAwIBAgIUUP1JhTllljRwV3PzKnPFrRqdXoQwCgYIKoZIzj0EAwIw",
    "GjEYMBYGA1UEAwwPZXhwbGljaXQtcGFyYW1zMB4XDTI2MDkxOTE0MTgyNVoXDTM2",
    "MDkxNjE0MTgyNVowGjEYMBYGA1UEAwwPZXhwbGljaXQtcGFyYW1zMIIBSzCCAQMG",
    "ByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA",
    "////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8",
    "BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ4",
    "4ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li",
    "/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+8",
    "5vqtpxeehPO5ysL8YyVRAgEBA0IABOd0sN0AScy5JwCCrpPs93rjoQUlrJ4BKcxN",
    "tqv53ebz1G0anto9/gDWlzjhVDd0YCq0M/5/nJs8EAdSBTXbyCWjUzBRMB0GA1Ud",
    "DgQWBBSgs/8/KsiFoweU8qvUIACzJq3+/zAfBgNVHSMEGDAWgBSgs/8/KsiFoweU",
    "8qvUIACzJq3+/zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCp",
    "sxonzPQGtwGaMtBP0Xv1HV79YSFgqQN7QGVbQ0QQUAIhAJ+ueuT1/cplHdKiQHfS",
    "kJS3QQGM+WkSua4n6d6nW9cx",
    "-----END CERTIFICATE-----",
  ].join("\n");
  var NAMED_CURVE_CERT = [
    "-----BEGIN CERTIFICATE-----",
    "MIIBgTCCASegAwIBAgIUAYh26GoLWZ+3WbpvJXM4fO3J/MMwCgYIKoZIzj0EAwIw",
    "FjEUMBIGA1UEAwwLbmFtZWQtY3VydmUwHhcNMjYwOTE5MTQxODI1WhcNMzYwOTE2",
    "MTQxODI1WjAWMRQwEgYDVQQDDAtuYW1lZC1jdXJ2ZTBZMBMGByqGSM49AgEGCCqG",
    "SM49AwEHA0IABGdrXeuKrVP7X6Cwt3Bkdiew9ehj/Iq4cnL1hDKmugFFYb8R0hbR",
    "P2SpOF0XvHblmWO2rIcjRzzCdX6wXQ4g6JijUzBRMB0GA1UdDgQWBBSbm/IyT+0J",
    "lqHY0PhyhJkhlIXUKjAfBgNVHSMEGDAWgBSbm/IyT+0JlqHY0PhyhJkhlIXUKjAP",
    "BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIDeipZXAGvRzzJYSJ22E",
    "H9qlTMt5E0xAeLzSXk11pxKjAiEApk6Q9shW28raa8EWDmcGCqMNVhWW7ZtEJ4YM",
    "T1mVlGs=",
    "-----END CERTIFICATE-----",
  ].join("\n");

  // Parse stays DESCRIPTIVE on purpose: pki.inspect and pki.lint have to be able to open a
  // non-conforming certificate and report on it, and an OCSP delegate legitimately omits its
  // parameters to inherit the CA's (path-validate's O30 vector). The refusal belongs at the
  // point the key is imported to VERIFY something, which is pinned in webcrypto.test.js.
  check("CONTROL: a namedCurve EC certificate parses",
    pki.schema.x509.parse(NAMED_CURVE_CERT).subject.dn === "CN=named-curve");
  check("an explicit-parameters EC certificate still parses, so it can be inspected and linted",
    pki.schema.x509.parse(EXPLICIT_PARAMS_CERT).subject.dn === "CN=explicit-params");

  // The other two forbidden forms, driven through the same shipped verb: implicitlyCA is the
  // parameters field present as NULL (inherit the issuer's curve), and an absent parameters
  // field names no curve at all.
  var b2 = pki.asn1.build, O2 = pki.oid.byName;
  function certWithSpkiAlg(algSeq) {
    var sk = signing.makeSigner("ec-p256");
    var pt = pki.asn1.read.bitString(pki.asn1.decode(sk.spki).children[1]).bytes;
    var nm = b2.sequence([b2.set([b2.sequence([b2.oid(O2("commonName")), b2.printable("ecparams")])])]);
    var alg = b2.sequence([b2.oid(O2("ecdsaWithSHA256"))]);
    var tbs = b2.sequence([b2.explicit(0, b2.integer(2n)), b2.integer(1n), alg, nm,
      b2.sequence([b2.utcTime(new Date("2026-01-01T00:00:00Z")), b2.utcTime(new Date("2027-01-01T00:00:00Z"))]), nm,
      b2.sequence([algSeq, b2.bitString(pt, 0)])]);
    return b2.sequence([tbs, alg, b2.bitString(b2.sequence([b2.integer(1n), b2.integer(1n)]), 0)]);
  }
  check("CONTROL: a hand-built namedCurve EC SPKI parses",
    code(function () { pki.schema.x509.parse(certWithSpkiAlg(b2.sequence([b2.oid(O2("ecPublicKey")), b2.oid(O2("prime256v1"))]))); }) === "NO-THROW");
  check("an implicitlyCA (NULL parameters) EC SPKI parses",
    code(function () { pki.schema.x509.parse(certWithSpkiAlg(b2.sequence([b2.oid(O2("ecPublicKey")), b2.nullValue()]))); }) === "NO-THROW");
  check("an EC SPKI with no parameters at all parses, the form an OCSP delegate inherits",
    code(function () { pki.schema.x509.parse(certWithSpkiAlg(b2.sequence([b2.oid(O2("ecPublicKey"))]))); }) === "NO-THROW");
  check("CONTROL: an Ed25519 SPKI parses with parameters absent (RFC 8410 sec. 3)",
    code(function () { pki.schema.x509.parse(certWithSpkiAlg(b2.sequence([b2.oid(O2("Ed25519"))]))); }) === "NO-THROW");
}

// RESOURCE BOUND: every certificate field that is an OBJECT IDENTIFIER routes through the
// shared oidLeaf, so the arc-count bound the codec enforces must be reachable through the
// shipped consumer path rather than only through pki.asn1. An extension OID is the widest
// door -- a certificate may carry an unregistered extension whose OID is arbitrary -- and
// each arc costs a BigInt and a decimal string, so an unbounded count turns a certificate
// inside the DER size bound into hundreds of megabytes of heap.
function testOidArcCountBound() {
  var b = pki.asn1.build, O = pki.oid.byName;
  function certWithExtensionOid(oidContent) {
    var sk = signing.makeSigner("ec-p256");
    var pt = pki.asn1.read.bitString(pki.asn1.decode(sk.spki).children[1]).bytes;
    var nm = b.sequence([b.set([b.sequence([b.oid(O("commonName")), b.printable("arc-bound")])])]);
    var alg = b.sequence([b.oid(O("ecdsaWithSHA256"))]);
    var ext = b.sequence([
      pki.asn1.encode(0x00, false, pki.asn1.TAGS.OBJECT_IDENTIFIER, oidContent),
      b.octetString(Buffer.from([0x05, 0x00])),
    ]);
    var tbs = b.sequence([b.explicit(0, b.integer(2n)), b.integer(1n), alg, nm,
      b.sequence([b.utcTime(new Date("2026-01-01T00:00:00Z")), b.utcTime(new Date("2027-01-01T00:00:00Z"))]), nm,
      b.sequence([b.sequence([b.oid(O("ecPublicKey")), b.oid(O("prime256v1"))]), b.bitString(pt, 0)]),
      b.explicit(3, b.sequence([ext]))]);
    return b.sequence([tbs, alg, b.bitString(b.sequence([b.integer(1n), b.integer(1n)]), 0)]);
  }
  // PASSING CONTROL: an ordinary unregistered extension OID still parses, so a refusal
  // below is about the arc count and not about the certificate shape this test builds.
  var okCert = certWithExtensionOid(pki.asn1.encodeOidContent("1.3.6.1.4.1.99999.1"));
  check("a certificate carrying an unregistered extension OID parses",
    pki.schema.x509.parse(okCert).extensions.length === 1);
  var arcCap = pki.C.LIMITS.OID_MAX_SUBIDENTIFIERS;
  check("a certificate whose extension OID sits at the arc cap parses",
    code(function () { pki.schema.x509.parse(certWithExtensionOid(Buffer.alloc(arcCap, 0x01))); }) === "NO-THROW");
  check("a certificate whose extension OID exceeds the arc cap is refused",
    code(function () { pki.schema.x509.parse(certWithExtensionOid(Buffer.alloc(arcCap + 1, 0x01))); }) === "oid/too-many-subidentifiers");
  // The measured case: 400k arcs cost ~55 MB of heap before this bound existed.
  check("a 400k-arc extension OID is refused rather than decoded",
    code(function () { pki.schema.x509.parse(certWithExtensionOid(Buffer.alloc(400000, 0x01))); }) === "oid/too-many-subidentifiers");
}

// ML-KEM certificates (RFC 9935): the parse acceptance surface for all three parameter
// sets -- OID resolution both directions, ABSENT parameters (the shared algorithmIdentifier
// choke point rejects NULL/present), the raw ek surfaced byte-exact, orchestrator routing,
// and the published App C.3 certificates. Parse stays size-agnostic (house precedent:
// sizes enforce in lint + at the import boundary).
function testMlKemCertificates() {
  var fs = require("fs");
  var path = require("path");
  var FIX = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "mlkem", "rfc9935-appc.json"), "utf8")).vectors;
  function fx(n) { return Buffer.from(FIX[n].derHex, "hex"); }
  var b = pki.asn1.build;
  var EK_LEN = { 512: 800, 768: 1184, 1024: 1568 };
  [512, 768, 1024].forEach(function (set) {
    var certDer = fx("cert-" + set);
    var c = pki.schema.x509.parse(certDer);
    check("ML-KEM-" + set + " published cert (RFC 9935 C.3) parses with the id-ml-kem OID resolved",
      c.subjectPublicKeyInfo.algorithm.name === "id-ml-kem-" + set &&
      c.subjectPublicKeyInfo.algorithm.oid === oidReg.byName("id-ml-kem-" + set));
    check("ML-KEM-" + set + " SPKI parameters are absent (RFC 9935 sec. 3)",
      c.subjectPublicKeyInfo.algorithm.parameters === null);
    check("ML-KEM-" + set + " raw ek surfaced at its exact FIPS 203 size",
      c.subjectPublicKeyInfo.publicKey.bytes.length === EK_LEN[set]);
    check("ML-KEM-" + set + " orchestrator routes to x509", (function () { var r = pki.schema.parse(certDer); return r.tbsBytes !== undefined && r.subjectPublicKeyInfo.algorithm.name === "id-ml-kem-" + set; })());
  });
  // The shared algorithmIdentifier choke point: NULL parameters on an ML-KEM SPKI reject.
  var good = pki.asn1.decode(fx("cert-768"));
  var tbs = good.children[0];
  var ek = pki.asn1.read.bitString(tbs.children[6].children[1]).bytes;
  var badSpki = b.sequence([b.sequence([b.oid(oidReg.byName("id-ml-kem-768")), b.nullValue()]), b.bitString(ek, 0)]);
  var kids = tbs.children.map(function (ch) { return ch.bytes; });
  kids[6] = badSpki;
  var badCert = b.sequence([b.sequence(kids), good.children[1].bytes, good.children[2].bytes]);
  check("ML-KEM SPKI with NULL parameters -> rejected by the shared algorithmIdentifier choke point",
    code(function () { pki.schema.x509.parse(badCert); }) !== "NO-THROW");

  // DISTINGUISHED-NAME IDENTITY: RFC 5280 sec. 7.1 compares names after the RFC 4518 preparation, whose
  // first step (sec. 2.1) transcodes every character string to Unicode. A NumericString value is a character
  // string, so it is rendered as its text and compares by that text, the way an IA5String value already does.
  // The shared
  // string reader (asn1.read.string) still refuses NumericString; only the AttributeValue reader admits it.
  var dnB = pki.asn1.build, dnO = pki.oid.byName;
  function dnCertWith(valueTlv, typeOid) {
    var sk = signing.makeSigner("ec-p256");
    var pt = pki.asn1.read.bitString(pki.asn1.decode(sk.spki).children[1]).bytes;
    var nm = dnB.sequence([dnB.set([dnB.sequence([dnB.oid(typeOid || dnO("commonName")), valueTlv])])]);
    var alg = dnB.sequence([dnB.oid(dnO("ecdsaWithSHA256"))]);
    var tbs = dnB.sequence([dnB.explicit(0, dnB.integer(2n)), dnB.integer(1n), alg, nm,
      dnB.sequence([dnB.utcTime(new Date("2026-01-01T00:00:00Z")), dnB.utcTime(new Date("2027-01-01T00:00:00Z"))]), nm,
      dnB.sequence([dnB.sequence([dnB.oid(dnO("ecPublicKey")), dnB.oid(dnO("prime256v1"))]), dnB.bitString(pt, 0)]),
      dnB.explicit(3, dnB.sequence([dnB.sequence([dnB.oid(dnO("basicConstraints")), dnB.octetString(dnB.sequence([]))])]))]);
    return dnB.sequence([tbs, alg, dnB.bitString(dnB.sequence([dnB.integer(1n), dnB.integer(1n)]), 0)]);
  }
  var numTlv = pki.asn1.encode(0x00, false, pki.asn1.TAGS.NUMERIC_STRING, Buffer.from("123", "latin1"));
  var dnPrintable = pki.schema.x509.parse(dnCertWith(dnB.printable("123"))).subject;
  var dnNumeric = pki.schema.x509.parse(dnCertWith(numTlv)).subject;
  var dnUtf8 = pki.schema.x509.parse(dnCertWith(dnB.utf8("123"))).subject;
  // A commonName in a NumericString, IA5String or VisibleString is given as its text, the one form
  // pki.x509.parseDn reads back: the name builder writes a commonName only as a DirectoryString
  // (RFC 5280 App. A.1) and refuses #hex of any other string type.
  var dnIa5 = pki.schema.x509.parse(dnCertWith(dnB.ia5("123"))).subject;
  var dnVisible = pki.schema.x509.parse(dnCertWith(
    pki.asn1.encode(0x00, false, pki.asn1.TAGS.VISIBLE_STRING, Buffer.from("123", "latin1")))).subject;
  check("a commonName in a NumericString, IA5String or VisibleString is given as its text (" +
    dnNumeric.dn + ", " + dnIa5.dn + ", " + dnVisible.dn + ")",
    dnNumeric.dn === "CN=123" && dnIa5.dn === "CN=123" && dnVisible.dn === "CN=123" && dnPrintable.dn === "CN=123");
  [dnNumeric, dnIa5, dnVisible].forEach(function (s, i) {
    check("pki.x509.parseDn reads the dn string of a commonName in a " + ["NumericString", "IA5String", "VisibleString"][i] +
      " (" + code(function () { pki.x509.parseDn(s.dn); }) + ")", code(function () { pki.x509.parseDn(s.dn); }) === "NO-THROW");
  });
  check("a NumericString commonName compares equal to a PrintableString value with the same text",
    guard.name.dnEqual(dnPrintable.rdns, dnNumeric.rdns, errors.CertificateError, "x509/bad-name", "dn") === true);
  var dnNumericOther = pki.schema.x509.parse(dnCertWith(
    pki.asn1.encode(0x00, false, pki.asn1.TAGS.NUMERIC_STRING, Buffer.from("124", "latin1")))).subject;
  check("CONTROL: NumericString values with different digits do not compare equal",
    guard.name.dnEqual(dnNumeric.rdns, dnNumericOther.rdns, errors.CertificateError, "x509/bad-name", "dn") === false);
  // The type has its own strict reader, so a value outside its alphabet is refused.
  var numBad = pki.asn1.encode(0x00, false, pki.asn1.TAGS.NUMERIC_STRING, Buffer.from("12@4", "latin1"));
  check("a malformed NumericString attribute value is rejected",
    code(function () { pki.schema.x509.parse(dnCertWith(numBad)); }) === "x509/bad-atv");
  check("PrintableString and UTF8String DO still share DN identity (RFC 5280 sec. 7.1)",
    guard.name.dnEqual(dnPrintable.rdns, dnUtf8.rdns, errors.CertificateError, "x509/bad-name", "dn") === true);

  // X.520 gives x121Address (2.5.4.24) and internationalISDNNumber (2.5.4.25) numericStringMatch, and
  // RFC 4518 sec. 2.6.2 removes every space for that rule, where the caseIgnoreMatch preparation of
  // sec. 2.6.1 only collapses inner runs and trims the ends.
  function numStr(s) { return pki.asn1.encode(0x00, false, pki.asn1.TAGS.NUMERIC_STRING, Buffer.from(s, "latin1")); }
  function subjectOf(valueTlv, typeOid) { return pki.schema.x509.parse(dnCertWith(valueTlv, typeOid)).subject; }
  function nameEq(x, y) { return guard.name.dnEqual(x.rdns, y.rdns, errors.CertificateError, "x509/bad-name", "dn"); }
  ["2.5.4.24", "2.5.4.25"].forEach(function (t) {
    var spaced = subjectOf(numStr("1 23"), t), packed = subjectOf(numStr("123"), t);
    check(t + ": NumericString values differing only in spaces compare equal (RFC 4518 sec. 2.6.2)", nameEq(spaced, packed) === true);
    check(t + ": a spaced PrintableString value compares equal to the packed NumericString value",
      nameEq(subjectOf(dnB.printable(" 1  2 3 "), t), packed) === true);
    check(t + ": the value is still surfaced as its own text", spaced.rdns[0][0].value === "1 23");
    check("CONTROL " + t + ": different digits still compare unequal", nameEq(spaced, subjectOf(numStr("124"), t)) === false);
  });
  check("CONTROL: a commonName keeps its inner space under the caseIgnoreMatch preparation",
    nameEq(subjectOf(dnB.printable("1 23")), subjectOf(dnB.printable("123"))) === false);
  // The registry names both types, so RFC 4514 sec. 3 lets the string form write the value as text.
  check("x121Address and internationalISDNNumber are registry names",
    dnO("x121Address") === "2.5.4.24" && dnO("internationalISDNNumber") === "2.5.4.25");
  check("an x121Address value is written under its name in the string form",
    subjectOf(numStr("123"), "2.5.4.24").dn === "x121Address=123" &&
    subjectOf(numStr("123"), "2.5.4.25").dn === "internationalISDNNumber=123");
}

// An AlgorithmIdentifier's parameters and an AttributeValue are open types (RFC 5280 sec. 4.1.1.2,
// sec. 4.1.2.4), and the certificate is DER throughout (RFC 5280 sec. 4.1, X.690 sec. 10-11), so a
// value the field carries is held to the same encoding rules as every typed field. The fixtures are
// the differential oracle's seed corpus, where each shape was first found.
function testOpenValuesAreStrictDer() {
  var fs = require("fs");
  var path = require("path");
  var seedDir = path.join(__dirname, "..", "..", "fuzz", "x509-node-oracle_seed_corpus");
  function seed(name) { return fs.readFileSync(path.join(seedDir, name)); }
  function refusal(der) {
    try { pki.schema.x509.parse(der); return { code: "NO-THROW", cause: null }; }
    catch (e) { return { code: e.code, cause: e.cause && e.cause.code }; }
  }
  var oidTrunc = refusal(seed("edge-spkiParamsOidTruncated.der"));
  check("SPKI parameters holding an OID that ends inside a subidentifier -> x509/bad-algorithm-parameters",
    oidTrunc.code === "x509/bad-algorithm-parameters");
  var bool01 = refusal(seed("edge-sigAlgParamsBool01.der"));
  check("signature AlgorithmIdentifier parameters BOOLEAN 01 -> x509/bad-algorithm-parameters",
    bool01.code === "x509/bad-algorithm-parameters");
  check("the BOOLEAN 01 refusal carries the codec's reason as its cause (X.690 sec. 11.1)",
    bool01.cause === "asn1/bad-boolean");
  var atvBool = refusal(seed("edge-issuerAtvBooleanLong.der"));
  check("an issuer AttributeValue BOOLEAN of eleven octets -> x509/bad-atv", atvBool.code === "x509/bad-atv");
  var atvInt = refusal(seed("edge-subjectAtvIntegerNonMinimal.der"));
  check("a subject AttributeValue INTEGER with a redundant leading octet -> x509/bad-atv", atvInt.code === "x509/bad-atv");
  check("the non-minimal INTEGER refusal carries the codec's reason as its cause (X.690 sec. 8.3.2)",
    atvInt.cause === "asn1/non-minimal-integer");

  // Each refused shape beside its DER control at the same position: the control must parse.
  var b = pki.asn1.build;
  var base = pki.asn1.decode(pki.schema.x509.pemDecode(vectors.CERT_EC_PEM, "CERTIFICATE"));
  var tbsKids = base.children[0].children.map(function (c) { return Buffer.from(c.bytes); });
  function withSigParams(paramsTlv) {
    var alg = b.sequence([b.oid("1.2.3.4"), paramsTlv]);
    var kids = tbsKids.slice();
    kids[2] = alg;
    return b.sequence([b.sequence(kids), alg, Buffer.from(base.children[2].bytes)]);
  }
  function withSubjectValue(valueTlv) {
    var kids = tbsKids.slice();
    kids[5] = b.sequence([b.set([b.sequence([b.oid("1.2.3.4"), valueTlv])])]);
    return b.sequence([b.sequence(kids), Buffer.from(base.children[1].bytes), Buffer.from(base.children[2].bytes)]);
  }
  var hex = function (h) { return Buffer.from(h, "hex"); };
  var SHAPES = [
    ["BOOLEAN", "0101ff", "010101"],
    ["INTEGER", "020101", "02020001"],
    ["OBJECT IDENTIFIER", "06012a", "060181"],
    ["SET", "3106020101020102", "3106020102020101"],
    ["UTCTime", "170d3236303130313030303030305a", "170d3236313330313030303030305a"],
    ["BIT STRING", "03020780", "03020781"],
    ["NULL", "0500", "050100"],
    // REAL (X.690 sec. 8.5, 11.3): base 2 with an odd mantissa, F = 0 and the fewest octets; NR3
    // decimal; one of the four special values; plus zero as no content octets.
    ["REAL base 2 (even mantissa)", "0903800003", "0903800006"],
    ["REAL base 2 (scale factor)", "0903800003", "0903840003"],
    ["REAL base 2 (base 8)", "0903800003", "0903900003"],
    ["REAL base 2 (mantissa leading zero)", "0903800003", "090480000003"],
    ["REAL base 2 (two-octet exponent 0)", "0903800003", "090481000003"],
    ["REAL base 2 (exponent leading 0x00)", "090481008003", "09058200008003"],
    ["REAL base 2 (no mantissa)", "0903c0ff03", "09028000"],
    ["REAL decimal (trailing mantissa zero)", "090603312e452b30", "09070331302e452b30"],
    ["REAL decimal (NR1 form)", "090603312e452b30", "09020131"],
    ["REAL decimal (plus sign on a non-zero exponent)", "09070331322e452d31", "090603312e452b31"],
    ["REAL special", "090140", "090144"],
    ["REAL special (trailing octet)", "090143", "09024300"],
    ["REAL plus zero", "0900", "09020300"],
    ["RELATIVE-OID", "0d022a03", "0d028001"],
    ["RELATIVE-OID (truncated)", "0d022a03", "0d0181"],
    ["EXTERNAL", "280706012a81026162", "280806012aa003010101"],
    ["EXTERNAL (missing encoding)", "280706012a81026162", "2800"],
    ["EXTERNAL arbitrary (BIT STRING content)", "280606012a820100", "280506012a8200"],
    // X.690 sec. 8.18.4 Table 2: every identification puts a direct-reference, an indirect-reference
    // or both on the wire, so an EXTERNAL carrying neither encodes no value.
    ["EXTERNAL octet-aligned (no reference)", "280702010581026162", "280481026162"],
    ["EXTERNAL single-ASN1-type (no reference)", "280b06012a020105a0030101ff", "2805a0030101ff"],
    ["EXTERNAL arbitrary (no reference)", "280706012a82020080", "280482020080"],
    ["EXTERNAL descriptor only (no reference)", "280c06012a070361626381026162", "2809070361626381026162"],
    ["EMBEDDED PDV", "2b08a00381012a820100", "2b08a003850100820100"],
    ["EMBEDDED PDV (no data-value)", "2b07a0028500820100", "2b04a0028500"],
    ["CHARACTER STRING", "3d07a0028500820100", "3d07a0028600820100"],
  ];
  SHAPES.forEach(function (s) {
    check("CONTROL: a DER " + s[0] + " as signature parameters parses",
      code(function () { pki.schema.x509.parse(withSigParams(hex(s[1]))); }) === "NO-THROW");
    check("a non-DER " + s[0] + " as signature parameters -> x509/bad-algorithm-parameters",
      code(function () { pki.schema.x509.parse(withSigParams(hex(s[2]))); }) === "x509/bad-algorithm-parameters");
    check("CONTROL: a DER " + s[0] + " as a subject AttributeValue parses",
      code(function () { pki.schema.x509.parse(withSubjectValue(hex(s[1]))); }) === "NO-THROW");
    check("a non-DER " + s[0] + " as a subject AttributeValue -> x509/bad-atv",
      code(function () { pki.schema.x509.parse(withSubjectValue(hex(s[2]))); }) === "x509/bad-atv");
  });
  // GeneralString, GraphicString and ObjectDescriptor start with ASCII designated as G0 (X.690 sec.
  // 8.23.5.2 Table 3): a value holding only octets 0x20 to 0x7E is canonical (X.690 sec. 11.4) and is
  // read as #hex. GeneralString also has the C0 set and DELETE in its repertoire, so one holding a
  // control character is DER in an open field such as signature parameters, and a name refuses it
  // (CVE-2009-2408); GraphicString and ObjectDescriptor have neither and are refused everywhere. One
  // holding an escape sequence or an 8-bit octet, and a universal type the toolkit has no DER content
  // check for, is refused too.
  [["GeneralString holding SHIFT IN", "1b02610f"], ["GeneralString holding NUL", "1b03610062"],
    ["GeneralString holding a line feed", "1b02610a"], ["GeneralString holding DELETE", "1b02617f"]].forEach(function (s) {
    check("a " + s[0] + " as signature parameters parses (open type, not a name)",
      code(function () { pki.schema.x509.parse(withSigParams(hex(s[1]))); }) === "NO-THROW");
    // A name holding it parses, as one holding a control character in any string type does, and is
    // refused where it is compared, as those are.
    var subj = pki.schema.x509.parse(withSubjectValue(hex(s[1]))).subject;
    var inName = code(function () {
      guard.name.dnEqual(subj.rdns, subj.rdns, function (c, m) { return new errors.CertificateError(c, m); }, "x509/bad-name", "dn");
    });
    check("a " + s[0] + " in a subject is refused where the name is compared (" + inName + ")", inName === "x509/bad-name");
  });
  var OPAQUE = [
    ["GeneralString", "1b03616263"],
    ["GraphicString", "1903616263"],
    ["ObjectDescriptor", "0703616263"],
    ["GeneralString with a space and a tilde", "1b0461207e62"],
  ];
  var UNCHECKED = [
    ["GeneralString holding an escape sequence", "1b081b061b2842616263"],
    ["GeneralString holding 8-bit octets", "1b02e9ff"],
    ["GraphicString holding a line feed", "1902610a"],
    ["GraphicString holding an escape", "19031b2842"],
    ["ObjectDescriptor holding DELETE", "0702617f"],
    ["VideotexString", "1503616263"],
    ["TIME", "0e0132"],
    ["OID-IRI", "1f23022f61"],
    ["RELATIVE-OID-IRI", "1f240161"],
    ["SEQUENCE holding a GeneralString with an escape", "30051b031b2842"],
  ];
  UNCHECKED.forEach(function (s) {
    check("a " + s[0] + " as signature parameters -> x509/bad-algorithm-parameters",
      code(function () { pki.schema.x509.parse(withSigParams(hex(s[1]))); }) === "x509/bad-algorithm-parameters");
    check("a " + s[0] + " as a subject AttributeValue -> x509/bad-atv",
      code(function () { pki.schema.x509.parse(withSubjectValue(hex(s[1]))); }) === "x509/bad-atv");
  });
  // DATE carries a content rule: the X.690 sec. 8.26.2.2 encoding is YYYYMMDD with the hyphens of the
  // value notation removed. A valid one is read as #hex; one in the hyphenated value notation is refused.
  check("a DER DATE as signature parameters parses",
    code(function () { pki.schema.x509.parse(withSigParams(hex("1f1f083230323631323134"))); }) === "NO-THROW");
  check("a DER DATE subject AttributeValue renders as #hex of its encoding",
    pki.schema.x509.parse(withSubjectValue(hex("1f1f083230323631323134"))).subject.rdns[0][0].value === "#1f1f083230323631323134");
  check("a DATE in its hyphenated value notation as signature parameters -> x509/bad-algorithm-parameters",
    code(function () { pki.schema.x509.parse(withSigParams(hex("1f1f0a323032362d31322d3134"))); }) === "x509/bad-algorithm-parameters");
  check("a DATE in its hyphenated value notation as a subject AttributeValue -> x509/bad-atv",
    code(function () { pki.schema.x509.parse(withSubjectValue(hex("1f1f0a323032362d31322d3134"))); }) === "x509/bad-atv");
  OPAQUE.forEach(function (s) {
    check("a DER " + s[0] + " as signature parameters parses",
      code(function () { pki.schema.x509.parse(withSigParams(hex(s[1]))); }) === "NO-THROW");
    check("a DER " + s[0] + " subject AttributeValue renders as #hex of its encoding",
      pki.schema.x509.parse(withSubjectValue(hex(s[1]))).subject.rdns[0][0].value === "#" + s[1]);
  });
  var consParams = refusal(withSigParams(hex("3b051b03616263")));
  check("a constructed GeneralString (not DER, X.690 sec. 10.2) as signature parameters is refused (got " +
    consParams.code + " <- " + consParams.cause + ")",
    consParams.code !== "NO-THROW" && consParams.cause === "asn1/constructed-primitive-type");
  var consAtv = refusal(withSubjectValue(hex("3b051b03616263")));
  check("a constructed GeneralString subject AttributeValue is refused (got " + consAtv.code + " <- " + consAtv.cause + ")",
    consAtv.code !== "NO-THROW" && consAtv.cause === "asn1/constructed-primitive-type");
  // A non-DER value nested inside constructed parameters is reached too.
  check("a non-DER BOOLEAN nested inside SEQUENCE parameters -> x509/bad-algorithm-parameters",
    code(function () { pki.schema.x509.parse(withSigParams(hex("3006020101010101"))); }) === "x509/bad-algorithm-parameters");
  check("CONTROL: the same SEQUENCE with BOOLEAN FF parses",
    code(function () { pki.schema.x509.parse(withSigParams(hex("30060201010101ff"))); }) === "NO-THROW");
  // A context-tagged value carries no universal type to validate its content against; its
  // structure is still walked, so a non-DER universal value inside one is refused.
  check("CONTROL: a context-tagged primitive AttributeValue parses as #hex",
    pki.schema.x509.parse(withSubjectValue(hex("80026162"))).subject.rdns[0][0].value === "#80026162");
  check("a non-DER BOOLEAN inside a context-tagged constructed AttributeValue -> x509/bad-atv",
    code(function () { pki.schema.x509.parse(withSubjectValue(hex("a003010101"))); }) === "x509/bad-atv");

  // NumericString (x121Address, RFC 5280 sec. 4.1.2.4 via X.520) is a character string; its value
  // is rendered as text, like every other string type the reader accepts.
  var x121 = pki.schema.x509.parse(seed("edge-x121NumericString.der")).subject;
  var x121Value = x121.rdns[x121.rdns.length - 1][0].value;
  check("a NumericString AttributeValue is rendered as its text", x121Value === "00");
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
