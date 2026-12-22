// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0: the x509 differential oracle (test/helpers/x509-node-oracle.js).
 *
 * The oracle reads one certificate with pki.schema.x509.parse and with the node:crypto
 * X509Certificate getters added in Node.js 26.14.0 (tbs, version, signature, issuerName,
 * subjectName, extensions) and sorts the outcome into a verdict class. These vectors prove each
 * class fires: an injected parse function stands in for a toolkit defect, a hand-assembled
 * certificate stands in for hostile bytes, and a stub constructor stands in for an older Node.
 *
 * Normative sources for the witnesses the oracle checks:
 *   X.690 (02/2021) 10.1, 10.2, 11.1, 11.2.1, 11.6, 8.3.2, 8.19.2 (the strict-DER walker);
 *   RFC 5280 sec. 4.1 (Extensions SIZE (1..MAX)), 4.1.1.2, 4.1.2.1, 4.1.2.4, 4.1.2.5,
 *   4.1.2.5.2, 4.1.2.8, 4.1.2.9, 4.2 ("A certificate MUST NOT include more than one instance of
 *   a particular extension");
 *   RFC 3279 sec. 2.2.2, 2.2.3, RFC 5758 sec. 3.1, 3.2, RFC 8410 sec. 3, RFC 8702 sec. 2, 3.2,
 *   RFC 9881 sec. 3, RFC 9909 sec. 4, 6, RFC 9935 sec. 3 (absent parameters);
 *   X.680 (02/2021) Tables 8, 9 and 10 (IA5String, NumericString, PrintableString repertoires);
 *   OpenSSL 3.5.4 crypto/x509/x_name.c and crypto/asn1/tasn_dec.c (B_ASN1_PRINTABLE, tag2bit).
 */

var nodeCrypto = require("node:crypto");
var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var fs = helpers.fs;
var path = helpers.path;
var oracle = require("../helpers/x509-node-oracle");

var asn1 = pki.asn1;
var X509 = nodeCrypto.X509Certificate;

// ---- fixture assembly (raw bytes, so a non-DER shape can be expressed) ----

function L(n) {
  if (n < 128) return Buffer.from([n]);
  var b = [];
  while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.concat([Buffer.from([0x80 | b.length]), Buffer.from(b)]);
}
function T(tag, content, lenOverride) {
  return Buffer.concat([Buffer.from([tag]), lenOverride || L(content.length), content]);
}
function S() { return T(0x30, Buffer.concat([].slice.call(arguments))); }
function oidTlv(dotted) { return Buffer.from(asn1.build.oid(dotted)); }
function hex(h) { return Buffer.from(h, "hex"); }

var FIXTURE = path.join(__dirname, "..", "fixtures", "pkijs-selfsigned-ec.pem");
var BASE = new X509(fs.readFileSync(FIXTURE)).raw;
var ROOT = asn1.decode(BASE);
var TBS = Buffer.from(ROOT.children[0].bytes);
var SA = Buffer.from(ROOT.children[1].bytes);
var SV = Buffer.from(ROOT.children[2].bytes);
// K: 0 version, 1 serial, 2 signature, 3 issuer, 4 validity, 5 subject, 6 spki, 7 [3] extensions
var K = ROOT.children[0].children.map(function (c) { return Buffer.from(c.bytes); });
var EXT = ROOT.children[0].children[7].children[0].children.map(function (c) { return Buffer.from(c.bytes); });

function cert(tbs, sa, sv) { return S(tbs, sa || SA, sv || SV); }
function tbsOf(parts) { return S.apply(null, parts); }
function exts(list) { return T(0xa3, S.apply(null, list)); }
function withSubject(name) { return cert(tbsOf(K.slice(0, 5).concat([name, K[6], K[7]]))); }
function withValidity(v) { return cert(tbsOf(K.slice(0, 4).concat([v], K.slice(5)))); }
function oneAtv(dotted, valueTlv) { return S(T(0x31, S(oidTlv(dotted), valueTlv))); }
function ut(s) { return T(0x17, Buffer.from(s)); }
function gt(s) { return T(0x18, Buffer.from(s)); }

var BC_OID = oidTlv("2.5.29.19");
var BC_VAL = T(0x04, hex("30030101ff"));

var CASES = {
  emptyExtensions: cert(tbsOf(K.slice(0, 7).concat([exts([])]))),
  duplicateExtension: cert(tbsOf(K.slice(0, 7).concat([exts([EXT[0], EXT[0]])]))),
  v1NoVersion: cert(tbsOf(K.slice(1, 7))),
  v1ExplicitDefault: cert(tbsOf([T(0xa0, hex("020100"))].concat(K.slice(1, 7)))),
  v2NoExts: cert(tbsOf([T(0xa0, hex("020101"))].concat(K.slice(1, 7)))),
  v1WithExts: cert(tbsOf(K.slice(1, 8))),
  v1WithUniqueId: cert(tbsOf(K.slice(1, 7).concat([T(0x81, hex("000102"))]))),
  versionThree: cert(tbsOf([T(0xa0, hex("020103"))].concat(K.slice(1, 8)))),
  critFalseExplicit: cert(tbsOf(K.slice(0, 7).concat([exts([S(BC_OID, hex("010100"), BC_VAL)])]))),
  critTrue01: cert(tbsOf(K.slice(0, 7).concat([exts([S(BC_OID, hex("010101"), BC_VAL)])]))),
  extnValueConstructed: cert(tbsOf(K.slice(0, 7).concat([exts([S(BC_OID, T(0x24, BC_VAL))])]))),
  tbsNonMinLen: S(Buffer.concat([hex("308300"), TBS.subarray(2)]), SA, SV),
  outerIndefinite: Buffer.concat([hex("3080"), TBS, SA, SV, hex("0000")]),
  trailingBytes: Buffer.concat([BASE, hex("0000")]),
  sigUnused3: cert(TBS, SA, T(0x03, Buffer.concat([hex("03"), SV.subarray(3)]))),
  sigAlgMismatch: cert(TBS, S(oidTlv("1.2.840.113549.1.1.11"), hex("0500")), SV),
  sigAlgParamsExtraNull: cert(TBS, S(oidTlv("1.2.840.10045.4.3.2"), hex("0500")), SV),
  oidNonMinimal: cert(tbsOf(K.slice(0, 7).concat([exts([S(hex("0604551d8013"), T(0x04, hex("3000")))])]))),
  serialNonMinimal: cert(tbsOf([K[0], hex("02020001")].concat(K.slice(2, 8)))),
  emptyIssuer: cert(tbsOf(K.slice(0, 3).concat([S()], K.slice(4, 8)))),
  emptyRdnSet: withSubject(S(T(0x31, Buffer.alloc(0)))),
  emptySubject: withSubject(S()),
  gt2049: withValidity(S(ut("260101000000Z"), gt("20491231235959Z"))),
  gtFraction: withValidity(S(ut("260101000000Z"), gt("20600101000000.5Z"))),
  gt2050: withValidity(S(ut("260101000000Z"), gt("20500101000000Z"))),
  utcNul: withValidity(S(ut("260101000000Z"), T(0x17, Buffer.concat([Buffer.from("3607010700"), hex("0000"), Buffer.from("Z")])))),
  utcMonth13: withValidity(S(ut("261301000000Z"), ut("270101000000Z"))),
  gtFeb30: withValidity(S(ut("260101000000Z"), gt("20600230000000Z"))),
  validityThreeTimes: withValidity(S(ut("260101000000Z"), ut("270101000000Z"), ut("280101000000Z"))),
  cnPrintableAt: withSubject(oneAtv("2.5.4.3", T(0x13, Buffer.from("a@b")))),
  cnNumericLetter: withSubject(oneAtv("2.5.4.3", T(0x12, Buffer.from("1a")))),
  cnIa5High: withSubject(oneAtv("2.5.4.3", T(0x16, hex("41c3a9")))),
  cnInteger: withSubject(oneAtv("2.5.4.3", T(0x02, hex("05")))),
  cnOctetString: withSubject(oneAtv("2.5.4.3", T(0x04, Buffer.from("ab")))),
  cnVisibleString: withSubject(oneAtv("2.5.4.3", T(0x1a, Buffer.from("ab")))),
  cnContextTag: withSubject(oneAtv("2.5.4.3", T(0x80, Buffer.from("ab")))),
  cnBadUtf8: withSubject(oneAtv("2.5.4.3", T(0x0c, hex("c328")))),
  cnBmp: withSubject(oneAtv("2.5.4.3", T(0x1e, hex("00410042")))),
  cnT61: withSubject(oneAtv("2.5.4.3", T(0x14, hex("41e9")))),
};
(function () {
  var a1 = S(oidTlv("2.5.4.11"), T(0x0c, Buffer.from("zzz")));
  var a2 = S(oidTlv("2.5.4.10"), T(0x0c, Buffer.from("aaa")));
  var sorted = [a1, a2].sort(Buffer.compare);
  CASES.mvRdnSorted = withSubject(S(T(0x31, Buffer.concat(sorted))));
  CASES.mvRdnUnsorted = withSubject(S(T(0x31, Buffer.concat(sorted.slice().reverse()))));
  // Non-DER (the unsorted RDN) AND a profile violation the toolkit reports first.
  var unsortedAlg = S(oidTlv("1.2.840.113549.1.1.10"), T(0x31, hex("020102020101")));
  CASES.unsortedParamsAndSigAlgMismatch = cert(tbsOf(K.slice(0, 2).concat([unsortedAlg], K.slice(3, 8))));
  // The SubjectPublicKeyInfo namedCurve OID ending inside a subidentifier, at the same length.
  var curve = hex("06082a8648ce3d030107");
  var at = BASE.indexOf(curve);
  var spkiOid = Buffer.from(BASE);
  spkiOid[at + curve.length - 1] = 0x87;
  CASES.spkiParamsOidTruncated = spkiOid;
  // The same unknown signature algorithm in both positions, with BOOLEAN 01 as its parameters.
  // An issuer AttributeValue that is a BOOLEAN of eleven octets, and a subject one that is a
  // non-minimal INTEGER.
  CASES.issuerAtvBooleanLong = cert(tbsOf(K.slice(0, 3).concat([oneAtv("2.5.4.103", T(0x01, Buffer.from("oracle seed")))], K.slice(4, 8))));
  CASES.subjectAtvIntegerNonMinimal = withSubject(oneAtv("1.2.3.4", hex("02020001")));
  // x121Address (2.5.4.24) is a NumericString attribute.
  CASES.x121NumericString = withSubject(oneAtv("2.5.4.24", T(0x12, Buffer.from("00"))));
  // The SubjectPublicKeyInfo algorithm rewritten to ecdsa-with-SHA1, keeping the namedCurve
  // parameters: 06 07 2a8648ce3d0201 becomes 06 07 2a8648ce3d0401.
  var ecPub = hex("06072a8648ce3d0201");
  var spkiSha1 = Buffer.from(BASE);
  spkiSha1[BASE.indexOf(ecPub) + 7] = 0x04;
  CASES.spkiAlgEcdsaSha1WithParams = spkiSha1;
  // issuerUniqueID / subjectUniqueID: IMPLICIT BIT STRING with a set padding bit, and constructed.
  CASES.issuerUidPadding = cert(tbsOf([T(0xa0, hex("020102"))].concat(K.slice(1, 7), [T(0x81, hex("0402"))])));
  CASES.subjectUidConstructed = cert(tbsOf([T(0xa0, hex("020102"))].concat(K.slice(1, 7), [T(0xa2, hex("03020000"))])));
  CASES.v3WithUniqueIds = cert(tbsOf(K.slice(0, 7).concat([T(0x81, hex("0400")), T(0x82, hex("01fe")), K[7]])));
  var boolAlg = S(oidTlv("1.2.3.4"), hex("010101"));
  CASES.sigAlgParamsBool01 = cert(tbsOf(K.slice(0, 2).concat([boolAlg], K.slice(3, 8))), boolAlg, SV);
  // signatureValue with one unused bit whose padding is zero: valid DER, Node cannot expose it.
  var raw = Buffer.from(SV.subarray(3));
  raw[raw.length - 1] &= 0xfe;
  CASES.sigUnused1ZeroPad = cert(TBS, SA, T(0x03, Buffer.concat([hex("01"), raw])));
  // The SubjectPublicKeyInfo parameters retagged as a constructed private [29] (0xfd), so their
  // first octets 2a 86 read as a constructed ENUMERATED with a six-octet length.
  var spkiAlg = hex("06072a8648ce3d0201" + "06082a8648ce3d030107");
  var privAt = BASE.indexOf(spkiAlg);
  var privParams = Buffer.from(BASE);
  privParams[privAt + 8] = 0x00;
  privParams[privAt + 9] = 0xfd;
  CASES.spkiParamsConstructedEnumLongLength = privParams;
  // RSASSA-PSS signatureAlgorithm parameters, a SEQUENCE OpenSSL keeps as its octets, holding an
  // OCTET STRING whose length octets are the reserved 0xff, a five- or six-octet length past the
  // input, or a seven- or eight-octet length.
  var pss = oidTlv("1.2.840.113549.1.1.10");
  ["04ff", "0485ffffffff00", "0486ffffffffffff00", "0487ffffffffffffff00", "04880000000000000001ff"].forEach(function (h, i) {
    CASES["sigAlgParamsLength" + i] = cert(TBS, S(pss, S(hex(h))), SV);
  });
})();

function realParse(d) { return pki.schema.x509.parse(d); }

// A parse wrapper that returns the real result with one field replaced, for the D1 vectors.
// The result object is copied rather than mutated so a frozen result cannot mask the change.
function wrap(edit) {
  return function (d) { var p = Object.assign({}, realParse(d)); edit(p); return p; };
}
// A parse wrapper that accepts anything by parsing `der` instead, with tbsBytes taken from the
// real input, for the vectors where Node accepts a certificate the toolkit refuses.
function acceptAs(der) {
  return function (d) {
    var p = Object.assign({}, realParse(der));
    var r = asn1.decode(Buffer.from(d));
    p.tbsBytes = Buffer.from(r.children[0].bytes);
    return p;
  };
}
function throwing(code) {
  return function () { throw new pki.errors.CertificateError(code, "injected refusal"); };
}
// A refusal that wraps a codec error, the way the toolkit reports a body that did not decode.
function throwingWithCause(code, causeCode) {
  return function () {
    throw new pki.errors.CertificateError(code, "injected refusal", new pki.errors.Asn1Error(causeCode, "injected cause"));
  };
}
function hasField(r, name) {
  return r.divergences.some(function (d) { return d.field === name; });
}

// ---- V1: AGREE on the fixture and on one certificate per signature-algorithm class ----

function testAgreeFixture() {
  var r = oracle.compare(BASE);
  check("V1: the EC fixture is AGREE", r.verdict === "AGREE" && r.finding === false);
  check("V1: the EC fixture compares at least 9 fields", r.compared >= 9);
  check("V1: AGREE carries no divergence", r.divergences.length === 0);
  check("V1: a Uint8Array input is read the same way",
    oracle.compare(new Uint8Array(BASE)).verdict === "AGREE");
  ["v1NoVersion", "v2NoExts", "mvRdnSorted", "emptySubject", "gt2050", "cnBmp", "cnT61"].forEach(function (k) {
    var c = oracle.compare(CASES[k]);
    check("V1: the valid edge case " + k + " is AGREE", c.verdict === "AGREE" && !c.finding && c.compared >= 9);
  });
  // A private attribute in a NumericString or IA5String is rendered by Node as text and by the toolkit
  // as #hex of its encoding, which carries the same text, so the two agree.
  [["NumericString", T(0x12, Buffer.from("123"))], ["IA5String", T(0x16, Buffer.from("abc"))]].forEach(function (row) {
    [["a private attribute", "1.3.6.1.4.1.99999.7"], ["a commonName", "2.5.4.3"]].forEach(function (attr) {
      var pc = oracle.compare(withSubject(oneAtv(attr[1], row[1])));
      check("V1: " + attr[0] + " in a " + row[0] + " is AGREE (" + pc.verdict + ", " +
        pc.divergences.map(function (d) { return d.field; }).join(",") + ")", pc.verdict === "AGREE" && !pc.finding);
    });
  });
}

var NB = new Date("2026-01-01T00:00:00Z");
var NA = new Date("2027-01-01T00:00:00Z");
var ALGS = [
  { name: "Ed25519" }, { name: "Ed448" },
  { name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", namedCurve: "P-384" }, { name: "ECDSA", namedCurve: "P-521" },
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
];

async function testAgreeAlgorithms() {
  for (var i = 0; i < ALGS.length; i++) {
    var a = ALGS[i];
    var label = typeof a === "string" ? a : a.name + (a.namedCurve ? "-" + a.namedCurve : "");
    var pair = await pki.key.generate(a);
    var spki = await pki.key.export(pair.publicKey);
    var der = await pki.x509.sign({
      subject: pki.x509.parseDn("CN=t,O=Multi").bytes, subjectPublicKey: spki, notBefore: NB, notAfter: NA,
      extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true },
    }, { key: pair.privateKey }, a.name === "RSA-PSS" ? { pss: true } : undefined);
    var r = oracle.compare(Buffer.from(der));
    check("V1: " + label + " is AGREE", r.verdict === "AGREE" && !r.finding);
    check("V1: " + label + " compares at least 9 fields", r.compared >= 9);
  }
}

// ---- V2: every compared field fires D1 when the toolkit's reading of it is wrong ----

function testFieldDivergence() {
  function expectD1(label, edit, field) {
    var r = oracle.compare(BASE, { parse: wrap(edit) });
    check("V2: " + label + " is D1 naming " + field,
      r.verdict === "D1" && r.finding === true && hasField(r, field));
  }
  expectD1("tbs one byte short", function (p) { p.tbsBytes = p.tbsBytes.subarray(0, p.tbsBytes.length - 1); }, "tbs");
  expectD1("extensions reordered", function (p) { p.extensions = p.extensions.slice().reverse(); }, "extensions[0].oid");
  expectD1("an extension dropped", function (p) { p.extensions = p.extensions.slice(1); }, "extensions.length");
  expectD1("critical flipped", function (p) {
    p.extensions = p.extensions.map(function (e, i) { return i === 0 ? Object.assign({}, e, { critical: !e.critical }) : e; });
  }, "extensions[0].critical");
  expectD1("extension value altered", function (p) {
    p.extensions = p.extensions.map(function (e, i) {
      if (i !== 0) return e;
      var v = Buffer.from(e.value); v[v.length - 1] ^= 1;
      return Object.assign({}, e, { value: v });
    });
  }, "extensions[0].value");
  expectD1("an RDN dropped", function (p) {
    p.subject = Object.assign({}, p.subject, { rdns: p.subject.rdns.slice(1) });
  }, "subjectName.rdns.length");
  expectD1("two ATVs merged into one RDN", function (p) {
    var r = p.subject.rdns;
    p.subject = Object.assign({}, p.subject, { rdns: [r[0].concat(r[1])].concat(r.slice(2)) });
  }, "subjectName.rdns.length");
  expectD1("an RDN with one ATV too many", function (p) {
    var r = p.issuer.rdns;
    p.issuer = Object.assign({}, p.issuer, { rdns: [r[0].concat(r[0])].concat(r.slice(1)) });
  }, "issuerName.rdns[0].length");
  expectD1("ATV type swapped", function (p) {
    var r = p.subject.rdns.map(function (rdn) { return rdn.slice(); });
    r[0][0] = Object.assign({}, r[0][0], { type: "2.5.4.3" });
    p.subject = Object.assign({}, p.subject, { rdns: r });
  }, "subjectName.rdns[0][0].type");
  expectD1("ATV value altered", function (p) {
    var r = p.subject.rdns.map(function (rdn) { return rdn.slice(); });
    r[0][0] = Object.assign({}, r[0][0], { value: "XX" });
    p.subject = Object.assign({}, p.subject, { rdns: r });
  }, "subjectName.rdns[0][0].value");
  expectD1("ATV value rendered as a non-string", function (p) {
    var r = p.subject.rdns.map(function (rdn) { return rdn.slice(); });
    r[0][0] = Object.assign({}, r[0][0], { value: Buffer.from("US") });
    p.subject = Object.assign({}, p.subject, { rdns: r });
  }, "subjectName.rdns[0][0].value");
  expectD1("issuer bytes altered", function (p) {
    var b = Buffer.from(p.issuer.bytes); b[b.length - 1] ^= 1;
    p.issuer = Object.assign({}, p.issuer, { bytes: b });
  }, "issuerName.raw");
  expectD1("signatureAlgorithm OID swapped", function (p) {
    p.signatureAlgorithm = Object.assign({}, p.signatureAlgorithm, { oid: "1.2.840.10045.4.3.3" });
  }, "signatureAlgorithm.oid");
  expectD1("parameters 05 00 where Node has none", function (p) {
    p.signatureAlgorithm = Object.assign({}, p.signatureAlgorithm, { parameters: hex("0500") });
  }, "signatureAlgorithm.parameters");
  expectD1("signature bytes altered", function (p) {
    var b = Buffer.from(p.signatureValue.bytes); b[0] ^= 1;
    p.signatureValue = Object.assign({}, p.signatureValue, { bytes: b });
  }, "signatureValue");
  expectD1("unused bits reported where Node exposed the signature", function (p) {
    p.signatureValue = Object.assign({}, p.signatureValue, { unusedBits: 1 });
  }, "signatureValue.unusedBits");
  expectD1("version off by one", function (p) { p.version = p.version - 1; }, "version");
  expectD1("serial sign flipped", function (p) { p.serialNumber = -p.serialNumber; }, "serialNumber");
  expectD1("serial not a BigInt", function (p) { p.serialNumber = String(p.serialNumber); }, "serialNumber");
  expectD1("notBefore moved", function (p) {
    p.validity = { notBefore: new Date(p.validity.notBefore.getTime() + 1000), notAfter: p.validity.notAfter };
  }, "validity.notBefore");
  expectD1("notAfter moved", function (p) {
    p.validity = { notBefore: p.validity.notBefore, notAfter: new Date(p.validity.notAfter.getTime() - 1000) };
  }, "validity.notAfter");

  // parameters: Node present, toolkit absent, on a certificate whose parameters are a NULL.
  var rsaLike = CASES.sigAlgParamsExtraNull;
  var r = oracle.compare(rsaLike, { parse: acceptAs(BASE) });
  check("V2: parameters present in Node and null in the toolkit is D1",
    r.verdict === "D1" && hasField(r, "signatureAlgorithm.parameters"));
}

// ---- V3: the RFC 4514 leading-character escape is normalized, and only that ----

function testEscapeNormalization() {
  var BS = "\\";
  [["#abc", "#abc"], [BS + "abc", BS + "abc"], ["a,b+c", "a,b+c"], [" a ", " a "]].forEach(function (c) {
    var der = withSubject(oneAtv("2.5.4.3", T(0x0c, Buffer.from(c[0]))));
    var r = oracle.compare(der);
    check("V3: CN " + JSON.stringify(c[1]) + " is AGREE", r.verdict === "AGREE" && !r.finding);
    // The same certificate read by a toolkit that did not escape the leading character.
    var unescaped = oracle.compare(der, { parse: wrap(function (p) {
      var rd = p.subject.rdns.map(function (x) { return x.map(function (a) { return Object.assign({}, a, { value: c[0] }); }); });
      p.subject = Object.assign({}, p.subject, { rdns: rd });
    }) });
    if (c[0].charAt(0) === "#" || c[0].charAt(0) === BS) {
      check("V3: CN " + JSON.stringify(c[1]) + " without the toolkit's escape is D1",
        unescaped.verdict === "D1" && hasField(unescaped, "subjectName.rdns[0][0].value"));
    } else {
      check("V3: CN " + JSON.stringify(c[1]) + " needs no escape and stays AGREE", unescaped.verdict === "AGREE");
    }
  });
}

// ---- V4 / V9: non-DER input is judged by the independent walker ----

function testNonDer() {
  function expect(name, clause, verdict) {
    var r = oracle.compare(CASES[name]);
    check("V4: " + name + " is rejected by the walker under " + clause,
      r.der.ok === false && r.der.clause === clause);
    check("V4: " + name + " is the expected " + verdict, r.verdict === verdict && r.finding === false);
  }
  expect("tbsNonMinLen", "X.690 10.1", "N1");
  expect("outerIndefinite", "X.690 10.1", "N1");
  expect("extnValueConstructed", "X.690 10.2", "N1");
  expect("critTrue01", "X.690 11.1", "N1");
  expect("sigUnused3", "X.690 11.2.1", "N1");
  expect("mvRdnUnsorted", "X.690 11.6", "N1");
  expect("trailingBytes", "trailing-bytes", "N1");
  // The IMPLICIT BIT STRING unique identifiers are held to the BIT STRING rules.
  var uid = oracle.compare(CASES.issuerUidPadding);
  check("V4: an issuerUniqueID with a set padding bit is rejected under X.690 11.2.1",
    uid.der.clause === "X.690 11.2.1" && uid.der.at === "0.0.7" && uid.verdict === "N1" && !uid.finding);
  var sc = oracle.compare(CASES.subjectUidConstructed);
  check("V4: a constructed subjectUniqueID is rejected under X.690 10.2",
    sc.der.clause === "X.690 10.2" && sc.finding === false);
  var good = oracle.compare(CASES.v3WithUniqueIds);
  check("V1: a v3 certificate with both unique identifiers is AGREE", good.verdict === "AGREE" && good.der.ok === true);
  // Node refuses these too, so both readers refuse.
  expect("serialNonMinimal", "X.690 8.3.2", "R");
  expect("oidNonMinimal", "X.690 8.19.2", "R");

  var t = oracle.compare(CASES.trailingBytes);
  check("V9: trailing bytes are N1, not a field divergence", t.verdict === "N1" && t.divergences.length === 0);

  // A walker rejection explains only a refusal from the DER family of codes.
  var wrong = oracle.compare(CASES.tbsNonMinLen, { parse: throwing("x509/bad-version") });
  check("V4: a non-DER input refused with an unrelated code is a finding", wrong.verdict === "N1" && wrong.finding === true);
  var b6 = oracle.compare(CASES.tbsNonMinLen, { parse: throwing("x509/bad-rdn") });
  check("V4: x509/bad-rdn is explained only when the walker cites X.690 11.6", b6.finding === true);

  // The toolkit accepting what the walker rejects is a finding whatever Node does.
  var w = oracle.compare(CASES.trailingBytes, { parse: function () { return realParse(BASE); } });
  check("V4: the toolkit accepting non-DER is the W1 finding", w.verdict === "W1" && w.finding === true);

  // A non-DER input refused for a profile reason is explained by the witness read off the tree
  // the walker built past the first content-level violation.
  var both = oracle.compare(CASES.unsortedParamsAndSigAlgMismatch);
  check("V4: unsorted SET parameters are refused under x509/bad-algorithm-parameters with the walker's X.690 11.6 witness",
    both.der.clause === "X.690 11.6" && both.code === "x509/bad-algorithm-parameters" &&
    both.verdict === "N1" && both.finding === false);

  // Open values: AlgorithmIdentifier parameters and AttributeValues are held to DER by the toolkit.
  var spki = oracle.compare(CASES.spkiParamsOidTruncated);
  check("V4: a malformed SPKI parameters OID is refused by both readers",
    spki.verdict === "R" && spki.finding === false && spki.code === "x509/bad-algorithm-parameters" &&
    spki.der.at === "0.0.6.0.1");
  // The toolkit refuses a constructed ENUMERATED from its identifier octet; the walker reaches the
  // same identifier before the six-octet length that stops it.
  var enumLen = oracle.compare(CASES.spkiParamsConstructedEnumLongLength);
  check("V4: a constructed ENUMERATED with a six-octet length inside SPKI parameters is the expected N1",
    enumLen.verdict === "N1" && enumLen.finding === false && enumLen.code === "x509/bad-der" &&
    enumLen.causeCode === "asn1/constructed-primitive-type" && enumLen.der.clause === "X.690 8.1" &&
    enumLen.der.at === "0.0.6.0.1.0");
  // Length octets past the walker's four-octet cap are still read for the rules they break.
  [["asn1/length-too-large", "reserved length octet"], ["asn1/truncated", "five-octet length"],
    ["asn1/truncated", "six-octet length"], ["asn1/length-too-large", "seven-octet length"],
    ["asn1/length-too-large", "eight-octet length with leading zeros"]].forEach(function (c, i) {
    var lr = oracle.compare(CASES["sigAlgParamsLength" + i]);
    check("V4: a " + c[1] + " inside opaque signature parameters is the expected N1 under " + c[0] +
      " (" + oracle.describe(lr) + ")",
      lr.verdict === "N1" && lr.finding === false && lr.code === "x509/bad-der" && lr.causeCode === c[0]);
  });
  // Each universal type below 31, holding each octet alone and a few longer values, inside opaque
  // signature parameters and as a subject AttributeValue: the oracle explains every refusal.
  var pssOid = oidTlv("1.2.840.113549.1.1.10");
  var contents = [];
  for (var octet = 0; octet < 256; octet++) contents.push(Buffer.from([octet]));
  ["", "0041", "d800", "00000041", "00110000", "c328", "a10630", "41004100"].forEach(function (h) { contents.push(hex(h)); });
  var unexplained = Object.create(null), swept = 0;
  for (var tag = 1; tag < 31; tag++) {
    contents.forEach(function (c) {
      var value = T(tag === 16 || tag === 17 ? tag | 0x20 : tag, c);
      [["parameters", cert(TBS, S(pssOid, S(value)), SV)], ["attribute", withSubject(oneAtv("2.5.4.3", value))],
        ["unregistered attribute", withSubject(oneAtv("2.5.4.103", value))]].forEach(function (at) {
        swept++;
        var got = oracle.compare(at[1]);
        if (got.finding && !got.getterOnly) unexplained[tag + " in " + at[0]] = value.toString("hex") + " " + got.code;
      });
    });
  }
  check("V4: every refusal of a universal type inside an open value is explained (" + swept + " values; " +
    JSON.stringify(unexplained) + ")", swept === 30 * 264 * 3 && Object.keys(unexplained).length === 0);
  // Identifier octets that end inside a high tag number, below, at and past the walker's tag cap.
  var tagFindings = [];
  ["ff", "ffff", "ffffff", "ffffff85", "ffffffff85", "ffffffffff85", "1fffffff85", "1fffffffff05", "bfffffff7f00"].forEach(function (h) {
    var got = oracle.compare(cert(TBS, S(pssOid, S(hex("0400"), hex(h))), SV));
    if (got.finding) tagFindings.push(h + " " + oracle.describe(got));
  });
  check("V4: a high tag number cut short inside opaque signature parameters is explained (" + tagFindings.join("; ") + ")", tagFindings.length === 0);
  var sigp = oracle.compare(CASES.sigAlgParamsBool01);
  check("V4: BOOLEAN 01 signature-algorithm parameters are the expected N1, explained by the walker",
    sigp.verdict === "N1" && sigp.finding === false && sigp.code === "x509/bad-algorithm-parameters" &&
    sigp.causeCode === "asn1/bad-boolean" && sigp.der.clause === "X.690 11.1" && sigp.der.at === "0.0.2.1");
  ["issuerAtvBooleanLong", "subjectAtvIntegerNonMinimal"].forEach(function (k) {
    var a = oracle.compare(CASES[k]);
    check("V4: " + k + " is refused by the toolkit under x509/bad-atv and is not a finding",
      a.code === "x509/bad-atv" && a.finding === false && (a.verdict === "R" || a.verdict === "N1"));
  });
  var num = oracle.compare(CASES.x121NumericString);
  check("V1: a NumericString AttributeValue is AGREE, rendered as its text by both readers",
    num.verdict === "AGREE" && num.finding === false);
  // A #hex rendering where Node renders text is a finding.
  var utf = oracle.compare(withSubject(oneAtv("2.5.4.3", T(0x0c, Buffer.from("ab")))), { parse: wrap(function (p) {
    var rd = p.subject.rdns.map(function (x) { return x.map(function (a) { return Object.assign({}, a, { value: "#0c026162" }); }); });
    p.subject = Object.assign({}, p.subject, { rdns: rd });
  }) });
  check("V2: a UTF8String rendered #hex is a D1 finding", utf.verdict === "D1" && utf.finding === true);
  var numHex = oracle.compare(CASES.x121NumericString, { parse: wrap(function (p) {
    var rd = p.subject.rdns.map(function (x) { return x.map(function (a) { return a.type === "2.5.4.24" ? Object.assign({}, a, { value: "#12023030" }) : a; }); });
    p.subject = Object.assign({}, p.subject, { rdns: rd });
  }) });
  check("V2: a NumericString rendered #hex is a D1 finding", numHex.verdict === "D1" && numHex.finding === true);
}

// ---- V13: a witness explains only the defect it names, and a W1 is always a finding ----

function testWitnessScope() {
  var B = CASES.sigAlgParamsBool01;
  // A toolkit that accepted B, standing in for the reader before parameters were held to DER: it
  // returns the input's raw parameters and every other field as it read them.
  var boolFF = S(oidTlv("1.2.3.4"), hex("0101ff"));
  var ffCert = cert(tbsOf(K.slice(0, 2).concat([boolFF], K.slice(3, 8))), boolFF, SV);
  function acceptingB(edit) {
    return function (d) {
      var p = Object.assign({}, realParse(ffCert));
      var r = asn1.decode(Buffer.from(d), { allowTrailing: true });
      p.tbsBytes = Buffer.from(r.children[0].bytes);
      p.signatureAlgorithm = Object.assign({}, p.signatureAlgorithm, { parameters: hex("010101") });
      if (edit) edit(p);
      return p;
    };
  }

  // The toolkit accepting non-DER parameters is a W1 finding, and its fields are still compared.
  var accepted = oracle.compare(B, { parse: acceptingB() });
  check("V13: a toolkit accepting BOOLEAN 01 parameters is the W1 finding, still compared field by field",
    accepted.verdict === "W1" && accepted.finding === true && accepted.compared >= 9);
  var v99 = oracle.compare(B, { parse: acceptingB(function (p) { p.version = 99; }) });
  check("V13: a version divergence on a W1 input is reported", v99.verdict === "W1" && v99.finding === true && hasField(v99, "version"));
  var short = oracle.compare(B, { parse: acceptingB(function (p) { p.tbsBytes = p.tbsBytes.subarray(1); }) });
  check("V13: a tbs divergence on a W1 input is reported", short.finding === true && hasField(short, "tbs"));
  // A parameters divergence on a DER input is a finding.
  var validParams = oracle.compare(BASE, { parse: wrap(function (p) {
    p.signatureAlgorithm = Object.assign({}, p.signatureAlgorithm, { parameters: hex("0500") });
  }) });
  check("V13: a parameters divergence on a DER input is not explained", validParams.verdict === "D1" && validParams.finding === true);
  check("V13: BOOLEAN FF parameters are AGREE", oracle.compare(ffCert).verdict === "AGREE");
  var nodeParams = withGetter("signature", function () {
    var s = Object.getOwnPropertyDescriptor(X509.prototype, "signature").get.call(this);
    return { algorithm: { oid: s.algorithm.oid, parameters: hex("010100") }, value: s.value };
  });
  var rawNoViolation = oracle.compare(ffCert, { X509Certificate: nodeParams });
  check("V13: raw parameters that differ from Node's with no violation in them are a finding",
    rawNoViolation.verdict === "D1" && rawNoViolation.finding === true &&
    hasField(rawNoViolation, "signatureAlgorithm.parameters"));
  // A Node signature getter with no OID, so the parameters are the only signature divergence.
  var noOid = withGetter("signature", function () {
    var s = Object.getOwnPropertyDescriptor(X509.prototype, "signature").get.call(this);
    return { algorithm: { oid: undefined, parameters: s.algorithm.parameters }, value: s.value };
  });
  var noAlg = oracle.compare(B, { X509Certificate: noOid, parse: acceptingB(function (p) { delete p.signatureAlgorithm; }) });
  check("V13: a toolkit result without signatureAlgorithm on a W1 input is a finding",
    noAlg.finding === true && hasField(noAlg, "signatureAlgorithm.parameters") &&
    !hasField(noAlg, "signatureAlgorithm.oid"));
  // Node refuses this input, so the toolkit's TBSCertificate is checked against the input alone.
  var nodeless = oracle.compare(CASES.issuerAtvBooleanLong, { parse: acceptAs(BASE) });
  var nodelessShort = oracle.compare(CASES.issuerAtvBooleanLong, { parse: function (d) {
    var p = acceptAs(BASE)(d);
    p.tbsBytes = p.tbsBytes.subarray(0, p.tbsBytes.length - 1);
    return p;
  } });
  check("V13: a toolkit accepting a non-DER AttributeValue Node refuses is the W1 finding",
    nodeless.verdict === "W1" && nodeless.finding === true);
  check("V13: a toolkit TBSCertificate that is not the input's is a finding when Node refuses",
    nodelessShort.verdict === "W1" && nodelessShort.finding === true && hasField(nodelessShort, "tbs.input"));

  // A walker violation outside the open values is reported whatever else the input carries.
  var trailing = Buffer.concat([B, hex("0000")]);
  var masked = oracle.compare(trailing, { parse: acceptingB() });
  check("V13: trailing bytes accepted after non-DER parameters are a W1 finding naming both",
    masked.verdict === "W1" && masked.finding === true &&
    masked.der.violations.some(function (x) { return x.clause === "trailing-bytes"; }));
  // An open-value refusal is explained only by a reason inside the open value it names.
  var atvCode = oracle.compare(B, { parse: throwingWithCause("x509/bad-atv", "asn1/bad-boolean") });
  check("V13: x509/bad-atv on an input whose only violation is in the parameters is a finding",
    atvCode.verdict === "N1" && atvCode.finding === true);
  var paramsCode = oracle.compare(CASES.cnPrintableAt, { parse: throwing("x509/bad-algorithm-parameters") });
  check("V13: x509/bad-algorithm-parameters on an input whose only fault is in an AttributeValue is a finding",
    paramsCode.verdict === "N1" && paramsCode.finding === true);
  var validParamsRefused = oracle.compare(ffCert, { parse: throwing("x509/bad-algorithm-parameters") });
  check("V13: x509/bad-algorithm-parameters on DER parameters is a finding",
    validParamsRefused.verdict === "N1" && validParamsRefused.finding === true);
  var utcParams = S(oidTlv("1.2.3.4"), T(0x17, Buffer.from("261301000000Z")));
  var utcCert = cert(tbsOf(K.slice(0, 2).concat([utcParams], K.slice(3, 8))), utcParams, SV);
  var utcR = oracle.compare(utcCert);
  check("V13: a UTCTime naming month 13 inside the parameters is refused and explained",
    utcR.code === "x509/bad-algorithm-parameters" && utcR.finding === false);
  var genParams = S(oidTlv("1.2.3.4"), T(0x1b, Buffer.from("ab")));
  var genCert = cert(tbsOf(K.slice(0, 2).concat([genParams], K.slice(3, 8))), genParams, SV);
  var genR = oracle.compare(genCert);
  check("V13: a DER GeneralString inside the parameters is kept as its octets, and is not a finding (" + genR.verdict + ")",
    genR.verdict === "AGREE" && genR.finding === false);
  var genRefused = oracle.compare(genCert, { parse: throwing("x509/bad-algorithm-parameters") });
  check("V13: x509/bad-algorithm-parameters on DER GeneralString parameters is a finding",
    genRefused.verdict === "N1" && genRefused.finding === true);
  function nested(levels) { var v = T(0x0c, Buffer.from("a")); for (var k = 0; k < levels; k++) v = S(v); return v; }
  // A GeneralString carries the C0 set and DELETE (X.690 sec. 8.23.5.2 Table 3), so one holding a line
  // feed and DELETE, or NUL, inside the parameters is DER the toolkit keeps as its octets, and agrees.
  [["a GeneralString holding a line feed and DELETE", T(0x1b, Buffer.from([0x61, 0x0a, 0x7f]))],
    ["a GeneralString holding NUL", T(0x1b, Buffer.from([0x61, 0x00, 0x62]))]].forEach(function (u) {
    var p = S(oidTlv("1.2.3.4"), u[1]);
    var r = oracle.compare(cert(tbsOf(K.slice(0, 2).concat([p], K.slice(3, 8))), p, SV));
    check("V13: " + u[0] + " inside the parameters is kept and agrees (" + r.code + ", " + r.verdict + ")",
      r.verdict === "AGREE" && r.finding === false);
  });
  // A GeneralString holding an escape, a VideotexString and a value nesting more than 48 levels below
  // itself are refused by the toolkit and Node accepts them; the refusal is explained, so none is a
  // finding.
  [["a GeneralString holding an escape", T(0x1b, Buffer.from([0x1b, 0x28, 0x42]))],
    ["a VideotexString", T(0x15, Buffer.from("ab"))], ["a value nested 49 levels", nested(49)]].forEach(function (u) {
    var p = S(oidTlv("1.2.3.4"), u[1]);
    var r = oracle.compare(cert(tbsOf(K.slice(0, 2).concat([p], K.slice(3, 8))), p, SV));
    check("V13: " + u[0] + " inside the parameters is refused and explained (" + r.code + ", " + r.verdict + ")",
      r.code === "x509/bad-algorithm-parameters" && r.finding === false);
  });
  // REAL 0x01 0x00 is base 2 with a zero mantissa, which X.690 sec. 11.3.1 does not allow.
  var realParams = S(oidTlv("1.2.3.4"), T(0x09, Buffer.from([0x80, 0x00, 0x00])));
  var realCert = cert(tbsOf(K.slice(0, 2).concat([realParams], K.slice(3, 8))), realParams, SV);
  var realR = oracle.compare(realCert);
  check("V13: a non-DER REAL inside the parameters is refused, explained as a type whose rule the oracle does not reproduce",
    realR.code === "x509/bad-algorithm-parameters" && realR.finding === false && /universal type 9/.test(realR.witness || ""));

  // A DER-family refusal is explained only by a violation of the rule its code names.
  ["asn1/bad-time", "asn1/bad-utctime"].forEach(function (code) {
    var r = oracle.compare(B, { parse: throwing(code) });
    check("V13: " + code + " on an input whose only violation is a BOOLEAN is a finding",
      r.verdict === "N1" && r.finding === true);
  });
  var boolRefusal = oracle.compare(B, { parse: throwing("asn1/bad-boolean") });
  check("V13: asn1/bad-boolean on a BOOLEAN 01 input is explained", boolRefusal.verdict === "N1" && !boolRefusal.finding);
  var wrongCause = oracle.compare(CASES.tbsNonMinLen, { parse: throwingWithCause("x509/bad-der", "asn1/bad-boolean") });
  check("V13: x509/bad-der caused by asn1/bad-boolean on a length violation is a finding", wrongCause.finding === true);
  var rightCause = oracle.compare(CASES.tbsNonMinLen, { parse: throwingWithCause("x509/bad-der", "asn1/non-minimal-length") });
  check("V13: x509/bad-der caused by asn1/non-minimal-length on a length violation is explained",
    rightCause.verdict === "N1" && rightCause.finding === false);
  var noCause = oracle.compare(CASES.tbsNonMinLen, { parse: throwing("x509/bad-der") });
  check("V13: x509/bad-der with no codec cause is a finding", noCause.finding === true);

  // A NumericString of ten digits reads as the same text in both readers.
  var tenDigits = withSubject(oneAtv("2.5.4.24", T(0x12, Buffer.from("0123456789"))));
  check("V13: a ten-digit NumericString is AGREE", oracle.compare(tenDigits).verdict === "AGREE");

  // A getter throw with no witness is a finding, flagged getterOnly when it is the only reason.
  var throwsExt = withGetter("extensions", function () { throw new Error("stub"); });
  var numThrow = oracle.compare(CASES.x121NumericString, { X509Certificate: throwsExt });
  check("V13: an unexplained getter throw on an otherwise agreeing input is a getterOnly finding",
    numThrow.finding === true && numThrow.unexplainedGetter === true && numThrow.getterOnly === true);
  var w1Throw = oracle.compare(B, { X509Certificate: throwsExt, parse: acceptingB() });
  check("V13: an unexplained getter throw on a W1 input is not getterOnly",
    w1Throw.verdict === "W1" && w1Throw.finding === true && w1Throw.unexplainedGetter === true && w1Throw.getterOnly === false);
  var both = oracle.compare(CASES.x121NumericString, { X509Certificate: throwsExt, parse: wrap(function (p) { p.version = 1; }) });
  check("V13: a getter throw alongside an unexplained divergence is not getterOnly",
    both.finding === true && both.getterOnly === false);
  check("V13: an unexplained getter throw on its own is getterOnly",
    oracle.compare(BASE, { X509Certificate: throwsExt }).getterOnly === true);
  check("V13: a finding with no getter throw is not getterOnly", v99.getterOnly === false);
}

// ---- V5: every PROFILE row is explained by its witness ----

function testProfile() {
  function expect(name, code) {
    var r = oracle.compare(CASES[name]);
    check("V5: " + name + " is refused with " + code, r.code === code);
    check("V5: " + name + " is the expected N1 with a witness",
      r.verdict === "N1" && r.finding === false && typeof r.witness === "string" && r.witness.length > 0);
  }
  expect("emptyExtensions", "x509/bad-extensions");
  expect("duplicateExtension", "x509/duplicate-extension");
  expect("v1ExplicitDefault", "x509/bad-version");
  expect("v1WithExts", "x509/bad-version");
  expect("v1WithUniqueId", "x509/bad-version");
  expect("versionThree", "x509/bad-version");
  expect("critFalseExplicit", "x509/bad-extension");
  expect("sigAlgMismatch", "x509/bad-signature-algorithm");
  expect("sigAlgParamsExtraNull", "x509/bad-algorithm-parameters");
  expect("spkiAlgEcdsaSha1WithParams", "x509/bad-algorithm-parameters");
  expect("emptyIssuer", "x509/bad-issuer");
  expect("emptyRdnSet", "x509/bad-rdn");
  expect("gt2049", "x509/bad-time");
  expect("gtFraction", "asn1/bad-generalizedtime");
  expect("utcNul", "asn1/bad-utctime");
  expect("utcMonth13", "asn1/bad-time");
  expect("gtFeb30", "asn1/bad-time");
  // Node refuses a Validity of three times at the constructor; a constructor that accepts every
  // input stands in for it so the x509/bad-validity witness is exercised.
  function Lenient() { return Reflect.construct(X509, [BASE], Lenient); }
  Lenient.prototype = Object.create(X509.prototype);
  var lv = oracle.compare(CASES.validityThreeTimes, { X509Certificate: Lenient });
  check("V5: validityThreeTimes is the expected N1 under x509/bad-validity",
    lv.code === "x509/bad-validity" && lv.verdict === "N1" && lv.finding === false);
  expect("cnPrintableAt", "x509/bad-atv");
  expect("cnNumericLetter", "x509/bad-atv");
  expect("cnIa5High", "x509/bad-atv");
}

// ---- V6: a refusal whose witness does not hold is a finding ----

function testUnexplainedRefusal() {
  var r = oracle.compare(BASE, { parse: throwing("x509/duplicate-extension") });
  check("V6: x509/duplicate-extension on a certificate with no duplicate is a finding",
    r.verdict === "N1" && r.finding === true);
  var u = oracle.compare(BASE, { parse: throwing("x509/not-a-listed-code") });
  check("V6: an unlisted code on the valid fixture is a finding", u.verdict === "N1" && u.finding === true);
  // Each PROFILE witness must be false on the valid fixture, so none can excuse a wrong refusal.
  oracle.PROFILE_CODES.forEach(function (code) {
    var c = oracle.compare(BASE, { parse: throwing(code) });
    check("V6: " + code + " on the valid fixture is a finding", c.verdict === "N1" && c.finding === true);
  });
  // A non-PkiError throw from the parse function is not a verdict: it propagates.
  var threw = null;
  try { oracle.compare(BASE, { parse: function () { throw new TypeError("raw"); } }); } catch (e) { threw = e; }
  check("V6: a non-PkiError throw from the toolkit propagates", threw instanceof TypeError);
}

// ---- V7: a Node getter that throws after the constructor succeeded ----

function testGetterThrows() {
  var r = oracle.compare(CASES.sigUnused1ZeroPad);
  check("V7: signature with one zero-padded unused bit is the expected N2",
    r.verdict === "N2" && r.finding === false && typeof r.getterThrows.signature === "string");
  check("V7: the other fields are still compared", r.compared >= 7);

  var v = oracle.compare(CASES.versionThree, { parse: acceptAs(BASE) });
  check("V7: version INTEGER 3 is the expected N2 on the version getter",
    v.verdict === "N2" && v.finding === false && typeof v.getterThrows.version === "string");

  var e = oracle.compare(CASES.emptyRdnSet, { parse: acceptAs(BASE) });
  check("V7: an empty RDN SET is the expected N2 on the subjectName getter",
    e.verdict === "N2" && e.finding === false && typeof e.getterThrows.subjectName === "string");

  function Stub(d) { return Reflect.construct(X509, [d], Stub); }
  Stub.prototype = Object.create(X509.prototype);
  Object.defineProperty(Stub.prototype, "extensions", { get: function () { throw new Error("stub getter failure"); } });
  var s = oracle.compare(BASE, { X509Certificate: Stub });
  check("V7: an unexplained getter throw is an N2 finding",
    s.verdict === "N2" && s.finding === true && s.unexplainedGetter === true);
}

// ---- V8: Node refuses and the toolkit accepts ----

function testNodeRefuses() {
  ["cnInteger", "cnOctetString", "cnVisibleString", "cnContextTag"].forEach(function (k) {
    var r = oracle.compare(CASES[k]);
    check("V8: " + k + " is the expected N3 under the B_ASN1_PRINTABLE witness",
      r.verdict === "N3" && r.finding === false && typeof r.witness === "string");
  });
  var bad = oracle.compare(CASES.cnBadUtf8, { parse: acceptAs(BASE) });
  check("V8: a toolkit accepting a bad UTF-8 CN Node refuses is an N3 finding",
    bad.verdict === "N3" && bad.finding === true);
  var both = oracle.compare(CASES.cnBadUtf8);
  check("V8: the real toolkit refuses the bad UTF-8 CN too, so both refuse", both.verdict === "R" && !both.finding);
}

// ---- V10: PEM text is outside the oracle's input policy ----

function testPemPolicy() {
  var r = oracle.compare(fs.readFileSync(FIXTURE));
  check("V10: a PEM-text Buffer is SKIP", r.verdict === "SKIP" && r.finding === false && r.compared === 0);
  check("V10: an empty input is SKIP", oracle.compare(Buffer.alloc(0)).verdict === "SKIP");
}

// ---- V11: the oracle refuses to run without the Node 26.14.0 getters ----

function testGetterAssertion() {
  function Old() {}
  var threw = null;
  try { oracle.compare(BASE, { X509Certificate: Old }); } catch (e) { threw = e; }
  check("V11: a constructor without the getters is refused", threw !== null && threw.message.indexOf("26.14.0") !== -1);
  check("V11: the message names every missing getter", threw !== null && threw.message.indexOf("extensions") !== -1);
  function NoTbs(d) { return Reflect.construct(X509, [d], NoTbs); }
  NoTbs.prototype = Object.create(X509.prototype);
  Object.defineProperty(NoTbs.prototype, "tbs", { value: undefined });
  var t = null;
  try { oracle.assertGetters(NoTbs); } catch (e) { t = e; }
  check("V11: one missing getter is refused and named", t !== null && t.message.indexOf("tbs") !== -1 &&
    t.message.indexOf("version") === -1);
  check("V11: the real constructor passes", oracle.assertGetters() === X509);
  var n = null;
  try { oracle.assertGetters(null); } catch (e) { n = e; }
  check("V11: a missing constructor is refused", n !== null);
}

// ---- V12: the walker's own disambiguation vectors, one accept and one reject per clause ----

function testWalker() {
  function ok(h) { return oracle.walkDer(hex(h)).ok === true; }
  function rej(h, clause) { var w = oracle.walkDer(hex(h)); return w.ok === false && w.clause === clause; }
  var long128 = "0481" + "80" + "00".repeat(128);
  check("V12 X.690 10.1: a long-form length of 128 is accepted", ok(long128));
  check("V12 X.690 10.1: a long-form length below 128 is rejected", rej("04810100", "X.690 10.1"));
  check("V12 X.690 10.1: a length with a leading zero octet is rejected", rej("04820080" + "00".repeat(128), "X.690 10.1"));
  var soft = oracle.walkDer(hex("3009" + "010101" + "0202007f" + "0500"));
  check("V12: a content-level violation keeps the tree and reports the first violation",
    soft.ok === false && soft.clause === "X.690 11.1" && soft.at === "0.0" && soft.root !== null && soft.root.children.length === 3);
  check("V12: a structural violation leaves no tree", oracle.walkDer(hex("3080")).root === null);
  check("V12 X.690 10.1: the indefinite form is rejected", rej("308005000000", "X.690 10.1"));
  check("V12 X.690 10.2: a primitive OCTET STRING is accepted", ok("0403414243"));
  check("V12 X.690 10.2: a constructed OCTET STRING is rejected", rej("24050403414243", "X.690 10.2"));
  check("V12 X.690 10.2: a constructed UTF8String is rejected", rej("2c030c0141", "X.690 10.2"));
  check("V12 X.690 11.1: BOOLEAN FF is accepted", ok("0101ff"));
  check("V12 X.690 11.1: BOOLEAN 01 is rejected", rej("010101", "X.690 11.1"));
  check("V12 X.690 11.2.1: a zero padding bit is accepted", ok("030201fe"));
  check("V12 X.690 11.2.1: a set padding bit is rejected", rej("030201ff", "X.690 11.2.1"));
  check("V12 X.690 11.6: an ascending SET OF is accepted", ok("3106020101020102"));
  check("V12 X.690 11.6: equal SET OF elements are accepted", ok("3106020101020101"));
  check("V12 X.690 11.6: the shorter element pads with zero octets", ok("31060400040200ff") && rej("310604020100" + "0400", "X.690 11.6"));
  check("V12 X.690 11.6: a descending SET OF is rejected", rej("3106020102020101", "X.690 11.6"));
  check("V12 X.690 8.3.2: INTEGER 00 80 is accepted", ok("02020080") && ok("0202ff7f") && ok("020100"));
  check("V12 X.690 8.3.2: INTEGER 00 7f is rejected", rej("0202007f", "X.690 8.3.2"));
  check("V12 X.690 8.3.2: INTEGER ff 80 is rejected", rej("0202ff80", "X.690 8.3.2"));
  check("V12 X.690 8.3.2: an ENUMERATED is held to the same rule", rej("0a02007f", "X.690 8.3.2"));
  check("V12 X.690 8.19.2: a minimal OID is accepted", ok("06032a8648"));
  check("V12 X.690 8.19.2: a subidentifier led by 0x80 is rejected", rej("06032a8001", "X.690 8.19.2"));
  check("V12 X.690 8.19.2: a RELATIVE-OID is held to the same rule", rej("0d028001", "X.690 8.19.2"));
  check("V12: trailing bytes after the outermost value are rejected", rej("050000", "trailing-bytes"));

  // Structural rules outside the B-clauses, each with its own reason.
  var S81 = "X.690 8.1";
  check("V12: an empty input is rejected", oracle.walkDer(Buffer.alloc(0)).clause === S81);
  check("V12: a truncated identifier is rejected", rej("3001", S81));
  check("V12: a missing length is rejected", rej("04", S81));
  check("V12: a value longer than its container is rejected", rej("040341", S81));
  check("V12: a truncated long-form length is rejected", rej("0482", S81));
  check("V12: a length of more than four octets is rejected", rej("04850100000000", "cap"));
  // A rule decided by the identifier octets is recorded before the length octets are read.
  [["2a850100000000", "X.690 8.1", 3], ["24850100000000", "X.690 10.2", 3], ["10850100000000", "X.690 8.1", 3],
    ["0085010000000000", "X.690 8.1", 3], ["2a8201", "X.690 8.1", 2], ["2a80", "X.690 8.1", 2]].forEach(function (c) {
    var w = oracle.walkDer(hex(c[0]));
    check("V12: " + c[0] + " records the identifier violation under " + c[1] + " before the length stops the walk",
      w.ok === false && w.clause === c[1] && w.at === "0" && w.root === null && w.violations.length === c[2]);
  });
  // A length past the four-octet cap records the cap and is still read for the rules it breaks.
  function clauses(h) { return oracle.walkDer(hex(h)).violations.map(function (v) { return v.clause; }).join(","); }
  check("V12: a five-octet length past the input records the cap and the overrun",
    clauses("04850100000000") === "cap," + S81);
  check("V12: a truncated seven-octet length records the cap and the truncation", clauses("048701") === "cap," + S81);
  check("V12: an eight-octet length with leading zeros records the cap and both X.690 10.1 rules",
    clauses("04880000000000000001ff") === "cap,X.690 10.1,X.690 10.1");
  var capTree = oracle.walkDer(hex("04880000000000000001ff"));
  check("V12: a length past the cap that fits its container still yields the tree",
    capTree.root !== null && capTree.root.end === 11);
  check("V12: the reserved length octet records the cap of 127 octets and then its own rule",
    clauses("04ff") === "cap," + S81 && oracle.walkDer(hex("04ff")).root === null);
  check("V12: universal tag 0 is rejected", rej("0000", S81));
  check("V12: reserved universal tags 15 and 37 are rejected", rej("0f00", S81) && rej("1f2500", S81));
  check("V12: universal tags 14 and 36 are accepted", ok("0e00") && ok("1f2400"));
  check("V12: a primitive SEQUENCE is rejected", rej("1000", S81));
  check("V12: a primitive EXTERNAL, EMBEDDED PDV or CHARACTER STRING is rejected",
    rej("0800", S81) && rej("0b00", S81) && rej("1d00", S81));
  check("V12: a constructed EXTERNAL is accepted", ok("2803020101"));
  check("V12: a constructed INTEGER is rejected", rej("2203020101", S81));
  check("V12: a constructed TIME or DATE is rejected", rej("2e020500", S81) && rej("3f1f020500", S81));
  check("V12: BOOLEAN of length 2 is rejected", rej("0102ffff", S81));
  check("V12: an empty INTEGER is rejected", rej("0200", S81));
  check("V12: an empty BIT STRING is rejected", rej("0300", S81));
  check("V12: a BIT STRING with 8 unused bits is rejected", rej("030208ff", S81));
  check("V12: an empty BIT STRING with unused bits is rejected", rej("030101", S81));
  check("V12: a BIT STRING of only the unused-bits octet is accepted", ok("030100"));
  check("V12: NULL with content is rejected", rej("050100", S81));
  check("V12: an empty OID is rejected", rej("0600", S81));
  check("V12: an OID ending inside a subidentifier is rejected", rej("06022a86", S81));
  check("V12: a high tag number is accepted", ok("9f1f00") && ok("bf810000"));
  check("V12: a high tag number below 31 is rejected", rej("9f0500", S81));
  check("V12: a high tag led by 0x80 is rejected", rej("9f800100", S81));
  check("V12: a truncated high tag is rejected", rej("9f", S81) && rej("9f81", S81));
  check("V12: a tag number longer than four octets is rejected", rej("9f818181810100", "cap"));
  var deep = "";
  for (var i = 0; i < 70; i++) deep = "30" + L(deep.length / 2).toString("hex") + deep;
  check("V12: nesting past the depth cap is rejected", rej(deep, "cap"));
  // 65537 NULLs inside one SEQUENCE: one node past the cap of 65536.
  var body = Buffer.alloc((1 << 16) * 2 + 2);
  for (var j = 0; j + 1 < body.length; j += 2) { body[j] = 0x05; body[j + 1] = 0x00; }
  var wide = Buffer.concat([hex("30"), L(body.length), body]);
  check("V12: more nodes than the node cap is rejected", oracle.walkDer(wide).clause === "cap");

  // The walker is independent of the toolkit's codec.
  var src = fs.readFileSync(path.join(__dirname, "..", "helpers", "x509-node-oracle.js"), "utf8");
  check("V12: the walker does not use the toolkit's DER codec",
    src.indexOf("asn1-der") === -1 && src.indexOf("pki.asn1") === -1 && src.indexOf(".asn1.") === -1);
}

// ---- the witness helpers that read the walker's tree defensively ----

function testWitnessShapes() {
  // A SEQUENCE that is not a Certificate: neither reader accepts it, and no witness is consulted.
  var notCert = oracle.compare(hex("3003020101"));
  check("a non-certificate SEQUENCE is R", notCert.verdict === "R" && !notCert.finding);
  check("certView refuses a non-certificate tree", oracle.certView(hex("3003020101"), oracle.walkDer(hex("3003020101")).root) === null);
  check("certView refuses a missing tree", oracle.certView(hex("05"), null) === null);
  var three = hex("3007" + "3000" + "3000" + "030100");
  check("certView refuses an empty TBSCertificate", oracle.certView(three, oracle.walkDer(three).root) === null);
  check("the OID decoder reads every first-arc form",
    oracle.oidText(hex("2a864886f70d")) === "1.2.840.113549" && oracle.oidText(hex("0a")) === "0.10" &&
    oracle.oidText(hex("8837")) === "2.999");
  check("describe renders a one-line summary",
    oracle.describe(oracle.compare(BASE, { parse: throwing("x509/x") })).indexOf("N1") === 0);
}

// ---- every branch of the witness tables, the snapshot and the field comparison ----

// A Node constructor that accepts every input and reads it as the EC fixture.
function Lenient() { return Reflect.construct(X509, [BASE], Lenient); }
Lenient.prototype = Object.create(X509.prototype);

// A Node constructor over the real input whose getter `name` is replaced by `get`.
function withGetter(name, get) {
  function C(d) { return Reflect.construct(X509, [d], C); }
  C.prototype = Object.create(X509.prototype);
  Object.defineProperty(C.prototype, name, { get: get });
  return C;
}

function testBranches() {
  check("walkDer reads a Uint8Array", oracle.walkDer(new Uint8Array([5, 0])).ok === true);
  var badAlg = S(S(hex("020101"), hex("020101"), hex("020101"), hex("020101"), hex("020101"), hex("020101")),
    hex("020101"), hex("030100"));
  check("certView refuses a Certificate whose signatureAlgorithm is not a SEQUENCE",
    oracle.certView(badAlg, oracle.walkDer(badAlg).root) === null);

  // With no Certificate view, no PROFILE witness can hold.
  oracle.PROFILE_CODES.forEach(function (code) {
    var r = oracle.compare(hex("3003020101"), { X509Certificate: Lenient, parse: throwing(code) });
    check("PROFILE " + code + " without a Certificate view is a finding", r.verdict === "N1" && r.finding === true);
  });

  // Witness rows over shapes they must not mistake for their rule.
  var extNoOid = cert(tbsOf(K.slice(0, 7).concat([exts([S(hex("020101"), T(0x04, hex("3000"))), S(hex("020101"), T(0x04, hex("3000")))])])));
  check("duplicate-extension does not count an extension without an OID",
    oracle.compare(extNoOid, { X509Certificate: Lenient, parse: throwing("x509/duplicate-extension") }).finding === true);
  var algNoOid = cert(TBS, S(hex("020101")), SV);
  check("bad-algorithm-parameters needs an OID in signatureAlgorithm",
    oracle.compare(algNoOid, { X509Certificate: Lenient, parse: throwing("x509/bad-algorithm-parameters") }).finding === true);
  ["020100", "0401000000"].forEach(function (h, i) {
    var v = cert(tbsOf([T(0xa0, hex(i === 0 ? "02020100" : "040100"))].concat(K.slice(1, 8))));
    var r = oracle.compare(v, { X509Certificate: Lenient, parse: throwing("x509/bad-version") });
    check("bad-version holds for a version that is not a one-octet INTEGER (" + i + ")", r.verdict === "N1" && !r.finding);
  });
  var primValidity = withValidity(hex("1000"));
  check("bad-validity holds for a primitive Validity",
    oracle.compare(primValidity, { X509Certificate: Lenient, parse: throwing("x509/bad-validity") }).finding === false);
  check("bad-validity does not hold for a UTCTime and a GeneralizedTime",
    oracle.compare(CASES.gt2050, { parse: throwing("x509/bad-validity") }).finding === true);
  check("bad-validity holds for a Validity holding an INTEGER",
    oracle.compare(withValidity(S(ut("260101000000Z"), hex("020101"))),
      { X509Certificate: Lenient, parse: throwing("x509/bad-validity") }).finding === false);
  function LenientNoVersion() { return Reflect.construct(X509, [BASE], LenientNoVersion); }
  LenientNoVersion.prototype = Object.create(X509.prototype);
  Object.defineProperty(LenientNoVersion.prototype, "version", { get: function () { throw new Error("stub"); } });
  var nv = oracle.compare(hex("3003020101"), { X509Certificate: LenientNoVersion, parse: function () { return realParse(BASE); } });
  check("a version getter throw with no Certificate view is unexplained",
    nv.getterThrows.version === "stub" && nv.finding === true);
  var utc19xx = withValidity(S(ut("991301000000Z"), ut("270101000000Z")));
  var r19 = oracle.compare(utc19xx);
  check("a UTCTime in the 1900s names no instant when its month is 13", r19.code === "asn1/bad-time" && !r19.finding);

  // Getters that throw without a witness.
  ["signature", "version", "issuerName"].forEach(function (g) {
    var r = oracle.compare(BASE, { X509Certificate: withGetter(g, function () { throw new Error("stub"); }) });
    check("a " + g + " getter throw on the valid fixture is unexplained",
      r.verdict === "N2" && r.finding === true && r.getterThrows[g] === "stub");
  });
  // A thrown value that is not an Error, held in a variable.
  var plain = "plain";
  var noCtor = "no constructor";
  var str = oracle.compare(BASE, { X509Certificate: withGetter("tbs", function () { throw plain; }) });
  check("a non-Error getter throw is recorded as its text", str.getterThrows.tbs === "plain");
  function Throws() { throw noCtor; }
  Throws.prototype = Object.create(X509.prototype);
  var ct = oracle.compare(BASE, { X509Certificate: Throws });
  check("a non-Error constructor throw is recorded as its text", ct.nodeError === "no constructor" && ct.verdict === "N3");

  // Node's serial text.
  var lower = new X509(BASE).serialNumber.toLowerCase();
  check("a lowercase serial text reads as the same number",
    !hasField(oracle.compare(BASE, { X509Certificate: withGetter("serialNumber", function () { return lower; }) }), "serialNumber"));
  ["", "zz", "-", "0g", "G1", "-:", 5].forEach(function (s) {
    var r = oracle.compare(BASE, { X509Certificate: withGetter("serialNumber", function () { return s; }) });
    check("a serial text of " + JSON.stringify(s) + " is a serialNumber divergence", hasField(r, "serialNumber"));
  });
  var neg = cert(tbsOf([K[0], hex("0201ff")].concat(K.slice(2, 8))));
  check("a negative serial is AGREE", oracle.compare(neg).verdict === "AGREE");

  // A toolkit result missing a field diverges instead of throwing.
  [["signatureAlgorithm", "signatureAlgorithm.oid"], ["signatureValue", "signatureValue.unusedBits"],
    ["extensions", "extensions.length"], ["validity", "validity.notBefore"], ["issuer", "issuerName.raw"]].forEach(function (c) {
    var r = oracle.compare(BASE, { parse: wrap(function (p) { delete p[c[0]]; }) });
    check("a toolkit result without " + c[0] + " is D1 on " + c[1], r.verdict === "D1" && hasField(r, c[1]));
  });
  var noRdns = oracle.compare(BASE, { parse: wrap(function (p) { p.subject = { bytes: p.subject.bytes }; }) });
  check("a toolkit Name without rdns is D1 on the RDN count", hasField(noRdns, "subjectName.rdns.length"));

  // Node omits the value of a BIT STRING AttributeValue, so only the type is compared.
  check("a BIT STRING AttributeValue is AGREE",
    oracle.compare(withSubject(oneAtv("1.2.3.4", T(0x03, hex("0030"))))).verdict === "AGREE");
  var issuerNum = cert(tbsOf(K.slice(0, 3).concat([oneAtv("2.5.4.24", T(0x12, Buffer.from("00")))], K.slice(4, 8))));
  var inum = oracle.compare(issuerNum);
  check("an issuer NumericString is AGREE", inum.verdict === "AGREE" && !inum.finding);

  // A W1 with no Certificate view is a finding.
  var hard = oracle.compare(CASES.outerIndefinite, { parse: function () { return realParse(BASE); } });
  check("a W1 over a structure the walker cannot read is a finding", hard.verdict === "W1" && hard.finding === true);

  var d = oracle.describe(oracle.compare(BASE, { parse: wrap(function (p) { p.tbsBytes = p.tbsBytes.subarray(1); }) }));
  check("describe lists a divergence without detail by its field alone",
    d === "D1 finding | fields tbs.input [the toolkit's tbsBytes are not the input's TBSCertificate], tbs");
}

// ---- the curated seed corpus carries no finding ----

function testSeedCorpus() {
  var dir = path.join(__dirname, "..", "..", "fuzz", "x509-node-oracle_seed_corpus");
  var files = fs.readdirSync(dir).sort();
  check("the seed corpus is not empty", files.length >= 20);
  var verdicts = {};
  files.forEach(function (f) {
    var r = oracle.compare(fs.readFileSync(path.join(dir, f)));
    check("seed " + f + " carries no finding (" + oracle.describe(r) + ")", r.finding === false);
    verdicts[r.verdict] = (verdicts[r.verdict] || 0) + 1;
  });
  check("the seed corpus reaches AGREE, N1, N2 and N3",
    verdicts.AGREE > 0 && verdicts.N1 > 0 && verdicts.N2 > 0 && verdicts.N3 > 0);
}

async function run() {
  testAgreeFixture();
  await testAgreeAlgorithms();
  testFieldDivergence();
  testEscapeNormalization();
  testNonDer();
  testWitnessScope();
  testProfile();
  testUnexplainedRefusal();
  testGetterThrows();
  testNodeRefuses();
  testPemPolicy();
  testGetterAssertion();
  testWalker();
  testWitnessShapes();
  testBranches();
  testSeedCorpus();
}

module.exports = { run: run, CASES: CASES };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
