// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- guard-name (@internal): fail-closed DN name integrity.
 * Oracle: the RFC 5280 sec. 7.1 canonical comparison (case-fold + internal-
 * whitespace collapse), the multiset RDN rule, and the CVE-2009-2408 control-byte
 * reject. The DN comparison is the shared primitive pki.path.validate name
 * chaining, revocation issuer / OCSP responder matching, and name constraints
 * compose -- it is exercised end-to-end there; these pin its contract directly.
 */

var name = require("../../lib/guard-name");
var errors = require("../../lib/framework-error");
var helpers = require("../helpers");
var check = helpers.check;

var TestError = errors.defineClass("TestError");
// defineClass subclasses take (code, message).
function E(code, message) { return new TestError(code, message); }
function rdn() { var a = []; for (var i = 0; i < arguments.length; i += 2) a.push({ type: arguments[i], value: arguments[i + 1] }); return a; }
var CN = "2.5.4.3", O = "2.5.4.10";
var NUL = String.fromCharCode(0), SOH = String.fromCharCode(1);
function codeOf(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }

/* An attribute's equality rule belongs to the attribute, and folding case on one whose rule is
   case-EXACT makes two distinct names compare as the same name. Measured before this table, through
   `pki.x509.parseDn` and the shipped comparison: `challengePassword=Secret` and
   `challengePassword=secret` are different DER and compared EQUAL, as did `localKeyId=AB` vs `ab`
   and `role=http://Example.COM/Admin` vs its lowercase form. RFC 2985 sec. 5.4.1 gives
   challengePassword caseExactMatch, sec. 5.5.2 gives localKeyId octetStringMatch, and RFC 5755
   sec. 4.4.5 makes a role a URI.

   The table names only the attributes whose rule is NOT case-ignoring. Everything else keeps the
   fold, which is what RFC 5280 sec. 4.1.2.4 requires of every attribute it requires support for,
   so a conforming PKIX name compares exactly as it did. */
function testCaseExactAttributes() {
  var pki = helpers.pki;
  function differsOnlyInCase(dn) {
    var a = pki.x509.parseDn(dn), b = pki.x509.parseDn(dn.toLowerCase());
    if (a.bytes.equals(b.bytes)) return "FIXTURE: the two forms encode identically";
    return name.dnEqual(a.rdns, b.rdns, E, "x/n", "dn");
  }
  // The PKCS#9 attributes are not distinguished-name attribute types, so `parseDn` refuses them as
  // DN text. A peer's certificate can still carry one in its subject, so these names are built as
  // DER and read back through the certificate parser, which is where the comparison meets them.
  var bld = pki.asn1.build;
  var spki = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" })
    .publicKey.export({ type: "spki", format: "der" });
  function wireSubject(attrName, text) {
    var subj = bld.sequence([bld.set([bld.sequence([bld.oid(pki.oid.byName(attrName)), bld.utf8(text)])])]);
    var alg = bld.sequence([bld.oid(pki.oid.byName("ecdsaWithSHA256"))]);
    var issuer = bld.sequence([bld.set([bld.sequence([bld.oid(pki.oid.byName("commonName")), bld.printable("I")])])]);
    var validity = bld.sequence([bld.utcTime(new Date("2020-01-01T00:00:00Z")), bld.utcTime(new Date("2040-01-01T00:00:00Z"))]);
    var tbs = bld.sequence([bld.explicit(0, bld.integer(2n)), bld.integer(5n), alg, issuer, validity, subj, bld.raw(spki)]);
    return pki.schema.x509.parse(bld.sequence([tbs, alg, bld.bitString(Buffer.from([0, 0, 0, 0]), 0)])).subject;
  }
  function wireDiffersOnlyInCase(attrName, text) {
    var a = wireSubject(attrName, text), b = wireSubject(attrName, text.toLowerCase());
    if (a.bytes.equals(b.bytes)) return "FIXTURE: the two forms encode identically";
    if (a.rdns[0][0].type !== pki.oid.byName(attrName)) return "FIXTURE: the attribute type did not survive the parse";
    return name.dnEqual(a.rdns, b.rdns, E, "x/n", "dn");
  }
  var EXACT = [
    ["challengePassword", "Secret", "RFC 2985 sec. 5.4.1 caseExactMatch"],
    ["localKeyId", "AB", "RFC 2985 sec. 5.5.2 octetStringMatch"],
  ];
  var foldedEvery = false, stillFolds = null;
  for (var i = 0; i < EXACT.length; i++) {
    if (wireDiffersOnlyInCase(EXACT[i][0], EXACT[i][1]) !== false) { foldedEvery = true; stillFolds = EXACT[i][0]; }
  }
  check("CONTROL the same wire text under commonName still folds",
    wireDiffersOnlyInCase("commonName", "Secret") === true);
  check("a case-exact attribute is no longer folded" +
    (stillFolds === null ? "" : " [still folds " + stillFolds + "]"), foldedEvery === false);

  // CONTROL: every attribute RFC 5280 sec. 4.1.2.4 requires support for still folds, which is the
  // rule those attributes carry and what a conforming name comparison depends on.
  var IGNORING = ["CN=Example CA", "C=US", "O=Example", "OU=Unit", "L=Town", "ST=State", "SN=Smith"];
  var foldsEvery = true, lost = null;
  for (var j = 0; j < IGNORING.length; j++) {
    if (differsOnlyInCase(IGNORING[j]) !== true) { foldsEvery = false; lost = IGNORING[j]; }
  }
  check("CONTROL every case-ignoring attribute still folds" +
    (lost === null ? "" : " [lost " + lost + "]"), foldsEvery);

  // CONTROL: the rule is the attribute's, so the same value under a case-ignoring type still folds.
  check("CONTROL the same text under commonName still folds",
    differsOnlyInCase("CN=Secret") === true);
  // An attribute the registry names but the table does not keeps the RFC 5280 default rather than
  // being given a rule nothing states. (An UNregistered type cannot be reached: `parseDn` refuses
  // one outright, so there is no comparison to make.)
  check("CONTROL a registered attribute the table does not name keeps the default comparison",
    differsOnlyInCase("DC=Example") === true);
}

function testDnEqual() {
  // RFC 5280 sec. 4.1.2.4: an attribute type outside DirectoryString with no matching rule the toolkit
  // applies compares as its encoding. A NumericString under an unfamiliar type is binary-compared; the
  // types X.520 gives numericStringMatch (x121Address 2.5.4.24) drop spaces before comparing.
  var PRIV = "1.3.6.1.4.1.99999.9";
  check("NumericString under an unfamiliar type compares as its encoding (#1203312032 vs #12023132)",
    name.dnEqual([rdn(PRIV, "#1203312032")], [rdn(PRIV, "#12023132")], E, "x/n", "dn") === false);
  check("NumericString under an unfamiliar type keeps its spaces: \"1  2\" differs from \"1 2\" (#120431202032 vs #1203312032)",
    name.dnEqual([rdn(PRIV, "#120431202032")], [rdn(PRIV, "#1203312032")], E, "x/n", "dn") === false);
  check("NumericString under an unfamiliar type keeps a leading space: \" 12\" differs from \"12\"",
    name.dnEqual([rdn(PRIV, "#1203203132")], [rdn(PRIV, "#12023132")], E, "x/n", "dn") === false);
  check("NumericString under an unfamiliar type equals its identical encoding",
    name.dnEqual([rdn(PRIV, "#12023132")], [rdn(PRIV, "#12023132")], E, "x/n", "dn") === true);
  // A character string compared on its encoding is still read for control characters, as text is: two
  // names carrying the same IA5String or NumericString with NUL under an unfamiliar type are refused.
  var nulIa5 = "#1603610062";      // IA5String "a" NUL "b"
  var nulNum = "#1203310032";      // NumericString "1" NUL "2"
  function codeOfEq(x, y) {
    try { name.dnEqual([rdn(PRIV, x)], [rdn(PRIV, y)], E, "x/n", "dn"); return "NO-THROW"; } catch (e) { return e.code; }
  }
  check("an IA5String holding NUL under an unfamiliar type is refused, not compared as bytes (" + codeOfEq(nulIa5, nulIa5) + ")",
    codeOfEq(nulIa5, nulIa5) === "x/n");
  check("and a NumericString holding NUL (" + codeOfEq(nulNum, nulNum) + ")", codeOfEq(nulNum, nulNum) === "x/n");
  check("x121Address applies numericStringMatch, which removes spaces (#1203312032 vs #12023132)",
    name.dnEqual([rdn("2.5.4.24", "#1203312032")], [rdn("2.5.4.24", "#12023132")], E, "x/n", "dn") === true);
  check("identical DNs equal", name.dnEqual([rdn(CN, "Root")], [rdn(CN, "Root")], E, "x/n", "dn") === true);
  check("case-folded equal (Root == root)", name.dnEqual([rdn(CN, "Root")], [rdn(CN, "root")], E, "x/n", "dn") === true);
  check("internal whitespace collapsed", name.dnEqual([rdn(CN, "Root  CA")], [rdn(CN, "Root CA")], E, "x/n", "dn") === true);
  check("leading/trailing whitespace trimmed", name.dnEqual([rdn(CN, "  Root  ")], [rdn(CN, "Root")], E, "x/n", "dn") === true);
  check("genuinely different not equal", name.dnEqual([rdn(CN, "Root")], [rdn(CN, "Evil")], E, "x/n", "dn") === false);
  check("different RDN count not equal", name.dnEqual([rdn(CN, "Root")], [rdn(CN, "Root"), rdn(O, "Org")], E, "x/n", "dn") === false);

  /* The COUNT is narrowed where it is taken, and the equality test and the walk ask the same local.
     `Array.isArray` is true for a Proxy whose target is an array and a `get` trap answers `length`
     afresh on each read, so a length answering equal to its partner and then SHORTER had the walk stop
     before the element that differs: measured, two DNs differing in their second RDN compared EQUAL.
     This comparison is what chains a certificate to its issuer, matches a CRL to its scope and applies
     a name constraint, so an equal verdict there is a name-chaining bypass. */
  var differsLate = [rdn(CN, "Root"), rdn(O, "Org")];
  var otherLate = [rdn(CN, "Root"), rdn(O, "OTHER")];
  check("CONTROL two DNs differing only in their second RDN are not equal",
    name.dnEqual(differsLate, otherLate, E, "x/n", "dn") === false);
  function shrinkingLength(target, values) {
    var k = 0;
    return new Proxy(target, {
      get: function (t, p, r) {
        if (p === "length") { var v = k < values.length ? values[k] : t.length; k++; return v; }
        return Reflect.get(t, p, r);
      },
    });
  }
  check("a length that answers 2 and then 1 does not walk the comparison past the element that differs",
    name.dnEqual(shrinkingLength(differsLate, [2, 2, 1, 1]), otherLate, E, "x/n", "dn") === false);
  var objLenOutcome = "NO-THROW";
  try {
    name.dnEqual(shrinkingLength(differsLate, [{ valueOf: function () { return 2; } }]), otherLate,
      E, "x/n", "dn");
  } catch (e) { objLenOutcome = e.code || e.constructor.name; }
  check("and a length that is an object is refused with the caller's code rather than coerced (" + objLenOutcome + ")",
    objLenOutcome === "x/n");
  /* The same question one level down: an RDN is a SET, compared as a multiset, and its own two counts
     are narrowed the same way. */
  var setA = [{ type: CN, value: "Root" }, { type: O, value: "Org" }];
  var setB = [{ type: CN, value: "Root" }, { type: O, value: "OTHER" }];
  check("CONTROL two RDNs differing in their second attribute are not equal",
    name.rdnEqual(setA, setB, E, "x/n", "rdn") === false);
  check("and a shrinking length does not make them equal either",
    name.rdnEqual(shrinkingLength(setA, [2, 2, 1, 1]), setB, E, "x/n", "rdn") === false);

  /* The ELEMENT is read once and each of its two fields once. Read twice, the attribute's TYPE came
     from one read and its VALUE from another, so an RDN answering a different attribute on each index
     read compared EQUAL to a name matching neither of them. A name that equals a name it does not hold
     is this comparison's one unacceptable answer. */
  /* COUNTED, not inferred from one alternation. Which attribute a cycling Proxy hands back depends on
     how many reads happen, so a behavioral probe can pass because the sequence shifted rather than
     because the element is read once. The property is the count: one read of the element per side per
     iteration. */
  var elementReads = 0;
  var countingRdn = new Proxy([{ type: CN, value: "good" }], {
    get: function (t, p, r) {
      if (p === "0") elementReads++;
      return Reflect.get(t, p, r);
    },
  });
  var countedVerdict = name.rdnEqual(countingRdn, [{ type: CN, value: "good" }], E, "x/n", "rdn");
  check("the element is read once per comparison, not once per field (" + elementReads + " read(s))",
    elementReads === 1 && countedVerdict === true);
  /* And the behavioral half, driven in BOTH alternation orders so neither can pass on the sequence
     happening to line up. */
  function cycling(values) {
    var k = 0;
    return new Proxy([values[0]], {
      get: function (t, p, r) {
        if (p === "0") { var v = values[k % values.length]; k++; return v; }
        return Reflect.get(t, p, r);
      },
    });
  }
  var pairA = [{ type: CN, value: "evil" }, { type: O, value: "good" }];
  var pairB = [{ type: O, value: "good" }, { type: CN, value: "evil" }];
  check("an RDN answering a different attribute on each read does not equal one matching neither, " +
    "in either order",
  name.rdnEqual(cycling(pairA), [{ type: CN, value: "good" }], E, "x/n", "rdn") === false &&
    name.rdnEqual(cycling(pairB), [{ type: CN, value: "good" }], E, "x/n", "rdn") === false);
  /* CONTROL: the two halves it was combining each exist, and neither of them equals the subject, so the
     check above is about the combination rather than about either attribute. */
  check("CONTROL neither of the two attributes it alternated equals that subject",
    name.rdnEqual([{ type: CN, value: "evil" }], [{ type: CN, value: "good" }], E, "x/n", "rdn") === false &&
    name.rdnEqual([{ type: O, value: "good" }], [{ type: CN, value: "good" }], E, "x/n", "rdn") === false);
  check("CONTROL and an RDN that really does match still does",
    name.rdnEqual([{ type: CN, value: "good" }], [{ type: CN, value: "good" }], E, "x/n", "rdn") === true);

  /* Two residuals, both in the direction that refuses, pinned so neither is "fixed" into an acceptance.
     An attribute value that is not a primitive string skips canonicalization and is compared by
     identity, so two separately allocated boxed strings of the same text are NOT equal; a parsed name
     carries primitives. And an attribute whose value answers differently on each read has no value to
     compare, so it does not even equal itself. A name that cannot be shown equal is not equal. */
  check("an attribute value that is not a primitive string is compared by identity, so two boxed " +
    "strings of one text are not equal",
  name.rdnEqual([{ type: CN, value: new String("same") }],
    [{ type: CN, value: new String("same") }], E, "x/n", "rdn") === false);
  var flip = 0;
  var unstable = [{ type: CN }];
  Object.defineProperty(unstable[0], "value", {
    enumerable: true, configurable: true,
    get: function () { return (flip++ % 2) === 0 ? "first" : "second"; },
  });
  check("and an attribute whose value answers differently on each read does not equal itself",
    name.rdnEqual(unstable, unstable, E, "x/n", "rdn") === false);
  check("different attribute type not equal", name.dnEqual([rdn(CN, "Root")], [rdn(O, "Root")], E, "x/n", "dn") === false);

  // A parsed Name carries its RDN sequence in `.rdns`; the Name itself has no `length`. Handed one,
  // the length comparison is undefined-against-undefined, the loop never runs, and this returns a
  // fabricated TRUE for two unrelated names -- an identity guard answering "equal" because it was
  // handed the wrong shape. It refuses instead, so the mistake surfaces at the call site.
  var parsedRoot = { rdns: [rdn(CN, "Root")], dn: "CN=Root" };
  var parsedEvil = { rdns: [rdn(CN, "Evil")], dn: "CN=Evil" };
  check("a parsed Name is refused, never compared as though equal",
    codeOf(function () { name.dnEqual(parsedRoot, parsedEvil, E, "x/name", "dn"); }) === "x/name");
  check("...in either position", codeOf(function () { name.dnEqual([rdn(CN, "Root")], parsedEvil, E, "x/name", "dn"); }) === "x/name");
  check("...and rdnEqual refuses it too",
    codeOf(function () { name.rdnEqual(parsedRoot, parsedEvil, E, "x/name", "dn"); }) === "x/name");
  // The correct call on the same values still decides them apart.
  check("the RDN sequence of those same names is not equal",
    name.dnEqual(parsedRoot.rdns, parsedEvil.rdns, E, "x/name", "dn") === false);
}

function testRdnMultiset() {
  // An RDN is an unordered SET: order within the RDN must not matter.
  check("multi-value RDN order-independent", name.rdnEqual(rdn(CN, "Root", O, "Org"), rdn(O, "Org", CN, "Root"), E, "x/n", "dn") === true);
  check("multi-value RDN mismatch", name.rdnEqual(rdn(CN, "Root", O, "Org"), rdn(CN, "Root", O, "Other"), E, "x/n", "dn") === false);
}

function testControlByteReject() {
  // CVE-2009-2408: an embedded NUL / C0 control byte throws the caller's typed error
  // so a truncation name never compares equal. TAB (0x09) is exempt (collapsed).
  check("embedded NUL throws the typed code", codeOf(function () { name.dnEqual([rdn(CN, "Root" + NUL + ".evil")], [rdn(CN, "Root")], E, "x/name", "dn"); }) === "x/name");
  check("C0 control byte throws the typed code", codeOf(function () { name.dnEqual([rdn(CN, "Ro" + SOH + "ot")], [rdn(CN, "Root")], E, "x/name", "dn"); }) === "x/name");
  check("TAB is exempt and collapsed to a space", name.dnEqual([rdn(CN, "Root\tCA")], [rdn(CN, "Root CA")], E, "x/name", "dn") === true);
  // DELETE and the C1 range are control characters too. The comparison and the writers share one
  // predicate, so a name the writers refuse is also refused where two names are compared.
  check("DELETE throws the typed code", codeOf(function () { name.dnEqual([rdn(CN, "Ro" + String.fromCharCode(0x7f) + "ot")], [rdn(CN, "Root")], E, "x/name", "dn"); }) === "x/name");
  check("a C1 control (U+009B) throws the typed code", codeOf(function () { name.dnEqual([rdn(CN, "Ro" + String.fromCharCode(0x9b) + "ot")], [rdn(CN, "Root")], E, "x/name", "dn"); }) === "x/name");
  check("CONTROL U+00A0 and U+00E9 are not control characters",
    name.dnEqual([rdn(CN, "R" + String.fromCharCode(0xe9) + String.fromCharCode(0xa0) + "t")], [rdn(CN, "R" + String.fromCharCode(0xe9) + String.fromCharCode(0xa0) + "t")], E, "x/name", "dn") === true);
}

// The control-character predicate the name scans share: every C0 code but TAB, DELETE, and the C1
// range U+0080 to U+009F.
function testIsControlCode() {
  var bad = [], good = [];
  for (var c = 0; c <= 0xa0; c++) {
    var want = (c < 0x20 && c !== 0x09) || (c >= 0x7f && c <= 0x9f);
    if (name.isControlCode(c) !== want) (want ? bad : good).push(c);
  }
  check("isControlCode answers every code 0x00 to 0xA0 as C0-but-TAB, DELETE and C1 (wrong: " + bad.concat(good).join(",") + ")",
    bad.length === 0 && good.length === 0);
}

// The write-side guard: every character string anywhere inside an attribute value of a Name is read
// as text and refused when it carries a control character.
function testAssertIssuableName() {
  var asn1 = require("../../lib/asn1-der");
  var oidReg = require("../../lib/oid");
  var b = asn1.build;
  function nameOf(valueTlv, type) { return b.sequence([b.set([b.sequence([b.oid(type || CN), valueTlv])])]); }
  function tlv(tag, hex) { return Buffer.concat([Buffer.from([tag, hex.length / 2]), Buffer.from(hex, "hex")]); }
  function code(der) { return codeOf(function () { name.assertIssuableName(der, E, "x/bad-name", "the subject"); }); }
  var PRIV = "1.3.6.1.4.1.99999.4519";
  var refused = [
    ["UTF8String NUL", tlv(0x0c, "610062")], ["UTF8String LF", tlv(0x0c, "610a62")],
    ["UTF8String DELETE", tlv(0x0c, "617f62")], ["UTF8String U+009B", tlv(0x0c, "61c29b62")],
    ["TeletexString 0x9B", tlv(0x14, "619b62")], ["TeletexString NUL", tlv(0x14, "610062")],
    ["IA5String DELETE", tlv(0x16, "617f62")], ["IA5String CR", tlv(0x16, "610d62")],
    ["BMPString NUL", tlv(0x1e, "00610000")], ["BMPString U+0085", tlv(0x1e, "00610085")],
    ["UniversalString NUL", tlv(0x1c, "0000006100000000")],
  ];
  for (var i = 0; i < refused.length; i++) {
    var got = code(nameOf(refused[i][1]));
    check("assertIssuableName refuses a commonName " + refused[i][0] + " x/bad-name (got " + got + ")", got === "x/bad-name");
  }
  // A GeneralString carries the C0 set and DELETE in its repertoire (X.690 sec. 8.23.5.2 Table 3), and a
  // name holding one with a control character is refused, under a private type as under commonName.
  [["NUL", "610062"], ["LF", "610a62"], ["DELETE", "617f62"]].forEach(function (g) {
    var priv = code(nameOf(tlv(0x1b, g[1]), PRIV));
    check("assertIssuableName refuses a private attribute in a GeneralString holding " + g[0] + " (got " + priv + ")",
      priv === "x/bad-name");
  });
  var nested = code(nameOf(b.sequence([tlv(0x0c, "610062")]), PRIV));
  check("assertIssuableName refuses a control character in a string nested inside a constructed value (got " + nested + ")",
    nested === "x/bad-name");
  var second = code(b.sequence([b.set([b.sequence([b.oid(CN), b.utf8("ok")])]),
    b.set([b.sequence([b.oid(O), b.utf8("ok")]), b.sequence([b.oid(CN), tlv(0x0c, "610062")])])]));
  check("assertIssuableName reaches the second attribute of a later RDN (got " + second + ")", second === "x/bad-name");
  var clean = [["UTF8String TAB", tlv(0x0c, "610962")], ["UTF8String U+00E9", tlv(0x0c, "61c3a962")],
    ["TeletexString 0xE9", tlv(0x14, "61e962")], ["BMPString U+00A0", tlv(0x1e, "006100a0")]];
  for (var j = 0; j < clean.length; j++) {
    var der = nameOf(clean[j][1], CN);
    check("CONTROL assertIssuableName passes a commonName " + clean[j][0] + " and returns the bytes",
      name.assertIssuableName(der, E, "x/bad-name", "the subject") === der);
  }
  // A value of an attribute type whose standard syntax is text, encoded as something other than a
  // character string, is still copied as text by a relying party that reads an attribute by type, so
  // its octets are scanned too, unless the leaf is a number, a bit string, an identifier, a time or
  // NULL. An octet of an undeclared encoding is refused only below 0x80. A private attribute type has
  // no syntax the toolkit knows, and only its character strings are scanned.
  var opaque = [["a commonName OCTET STRING holding NUL", nameOf(tlv(0x04, "610062"))],
    ["a commonName [0] IMPLICIT value holding NUL", nameOf(tlv(0x80, "610062"))],
    ["a commonName OCTET STRING nested in a SEQUENCE holding LF", nameOf(b.sequence([tlv(0x04, "610a62")]))],
    ["a domainComponent OCTET STRING holding DELETE", nameOf(tlv(0x04, "617f62"), oidReg.byName("domainComponent"))],
    ["an organizationIdentifier [1] IMPLICIT value holding ESC", nameOf(tlv(0x81, "611b62"), oidReg.byName("organizationIdentifier"))],
    ["a private-type UTF8String holding NUL", nameOf(tlv(0x0c, "610062"), PRIV)],
    ["a private-type TeletexString nested in a SEQUENCE holding LF", nameOf(b.sequence([tlv(0x14, "610a62")]), PRIV)]];
  for (var k = 0; k < opaque.length; k++) {
    var og = code(opaque[k][1]);
    check("assertIssuableName refuses " + opaque[k][0] + " x/bad-name (got " + og + ")", og === "x/bad-name");
  }
  // An attribute type under a standard attribute arc (X.520 2.5.4, PKCS #9, COSINE 0.9.2342.19200300.100.1)
  // is scanned at every leaf whether or not the toolkit registers it: description, telephoneNumber,
  // postalAddress, physicalDeliveryOfficeName, houseIdentifier, unstructuredName, unstructuredAddress and
  // mail are text that a relying party reads by type.
  var arcTypes = [["description", "2.5.4.13"], ["telephoneNumber", "2.5.4.20"], ["postalAddress", "2.5.4.16"],
    ["physicalDeliveryOfficeName", "2.5.4.19"], ["houseIdentifier", "2.5.4.51"],
    ["unstructuredName", "1.2.840.113549.1.9.2"], ["unstructuredAddress", "1.2.840.113549.1.9.8"],
    ["mail", "0.9.2342.19200300.100.1.3"]];
  for (var at = 0; at < arcTypes.length; at++) {
    var atOct = code(nameOf(tlv(0x04, "610062"), arcTypes[at][1]));
    var atCtx = code(nameOf(tlv(0x80, "610a62"), arcTypes[at][1]));
    check("assertIssuableName refuses a " + arcTypes[at][0] + " OCTET STRING holding NUL and a [0] IMPLICIT value " +
      "holding LF x/bad-name (got " + atOct + ", " + atCtx + ")", atOct === "x/bad-name" && atCtx === "x/bad-name");
    check("CONTROL assertIssuableName passes a " + arcTypes[at][0] + " OCTET STRING holding 0xE9 (got " +
      code(nameOf(tlv(0x04, "61e962"), arcTypes[at][1])) + ")", code(nameOf(tlv(0x04, "61e962"), arcTypes[at][1])) === "NO-THROW");
  }
  var opaqueClean = [["INTEGER 0x0080", tlv(0x02, "0080")], ["BIT STRING of zero octets", tlv(0x03, "000000")],
    ["OBJECT IDENTIFIER", b.oid("1.2.840.0.1")], ["NULL", tlv(0x05, "")], ["BOOLEAN false", tlv(0x01, "00")],
    ["ENUMERATED 0", tlv(0x0a, "00")], ["OCTET STRING holding 0x9B and 0xE9", tlv(0x04, "619be9")],
    ["OCTET STRING holding NUL", tlv(0x04, "610062")], ["OCTET STRING holding DELETE", tlv(0x04, "617f62")],
    ["OCTET STRING nested in a SEQUENCE holding LF", b.sequence([tlv(0x04, "610a62")])],
    ["[0] IMPLICIT value holding NUL", tlv(0x80, "610062")]];
  for (var m = 0; m < opaqueClean.length; m++) {
    var od = nameOf(opaqueClean[m][1], PRIV);
    check("CONTROL assertIssuableName passes a private-type " + opaqueClean[m][0] + " (got " + code(od) + ")", code(od) === "NO-THROW");
  }
  check("CONTROL assertIssuableName passes the empty Name", code(b.sequence([])) === "NO-THROW");
  check("assertIssuableName refuses bytes that are not a Name", code(b.utf8("x")) === "x/bad-name");
  // One GeneralName, each form held to its own rule: an IA5String form refuses a control character,
  // TAB and an octet above 0x7F; a directoryName is scanned as a Name; an otherName value, an
  // ediPartyName and an x400Address have their character strings scanned, the IMPLICIT-tagged strings
  // of an x400Address included; an iPAddress and a registeredID carry no text.
  function ia5(tag, hex) { return tlv(0x80 | tag, hex); }
  var gnRows = [["a dNSName holding NUL", ia5(2, "610062")], ["an rfc822Name holding DELETE", ia5(1, "617f62")],
    ["a URI holding TAB", ia5(6, "610962")], ["a dNSName holding 0xE9", ia5(2, "61e962")],
    ["a directoryName holding NUL", b.explicit(4, nameOf(tlv(0x0c, "610062")))],
    ["an otherName whose UTF8String holds NUL", b.contextConstructed(0, Buffer.concat([b.oid("1.3.6.1.4.1.311.20.2.3"), b.explicit(0, tlv(0x0c, "610062"))]))],
    ["an ediPartyName partyName holding U+0085", b.contextConstructed(5, b.explicit(1, tlv(0x1e, "00610085")))],
    ["an x400Address whose TeletexString holds LF", b.contextConstructed(3, b.sequence([tlv(0x14, "610a62")]))],
    ["an x400Address whose [5] personal-name [0] IMPLICIT surname holds NUL", b.contextConstructed(3, b.sequence([b.contextConstructed(5, tlv(0x80, "610062"))]))],
    ["an x400Address whose [0] IMPLICIT network-address holds ESC", b.contextConstructed(3, b.sequence([tlv(0x80, "311b32")]))],
    ["an x400Address whose extension attribute value holds NUL", b.contextConstructed(3, Buffer.concat([b.sequence([]),
      b.set([b.sequence([tlv(0x80, "01"), b.explicit(1, tlv(0x13, "610062"))])])]))],
    ["an x400Address whose extension attribute is not { type [0], value [1] }", b.contextConstructed(3, Buffer.concat([b.sequence([]),
      b.set([b.sequence([tlv(0x80, "01")])])]))],
    ["an x400Address that does not begin with its built-in standard attributes", b.contextConstructed(3, tlv(0x13, "61"))]];
  for (var g = 0; g < gnRows.length; g++) {
    var gg = codeOf(function () { name.assertIssuableGeneralName(gnRows[g][1], E, "x/bad-input", "subjectAltName GeneralName 0"); });
    check("assertIssuableGeneralName refuses " + gnRows[g][0] + " x/bad-input (got " + gg + ")", gg === "x/bad-input");
  }
  var gnClean = [["a dNSName", ia5(2, "612e6578616d706c65")], ["a directoryName", b.explicit(4, nameOf(b.utf8("ok")))],
    ["an otherName whose OCTET STRING holds binary octets", b.contextConstructed(0, Buffer.concat([b.oid("1.3.6.1.5.5.7.8.4"), b.explicit(0, b.sequence([b.oid("1.2.840.0.1"), tlv(0x04, "00ff00")]))]))],
    ["an iPAddress", b.contextPrimitive(7, Buffer.from([0, 0, 0, 1]))], ["a registeredID", b.contextPrimitive(8, Buffer.from("2a03", "hex"))],
    ["an empty dNSName (a subtree base)", ia5(2, "")],
    ["an x400Address whose extension attribute types are the INTEGERs 1 and 23", b.contextConstructed(3, Buffer.concat([
      b.sequence([tlv(0x80, "313233"), b.contextConstructed(5, tlv(0x80, "536d697468"))]),
      b.set([b.sequence([tlv(0x80, "01"), b.explicit(1, b.printable("Jo"))]), b.sequence([tlv(0x80, "17"), b.explicit(1, b.integer(3n))])])]))],
    ["an otherName of unregistered syntax whose [1] IMPLICIT primitive holds 0x01", b.contextConstructed(0, Buffer.concat([b.oid("1.3.6.1.4.1.99999.5.5"),
      b.explicit(0, b.sequence([tlv(0x81, "01")]))]))]];
  for (var gc = 0; gc < gnClean.length; gc++) {
    check("CONTROL assertIssuableGeneralName passes " + gnClean[gc][0], name.assertIssuableGeneralName(gnClean[gc][1], E, "x/bad-input", "gn") === gnClean[gc][1]);
  }
  check("assertIssuableGeneralName refuses a universal SEQUENCE, which is not a GeneralName",
    codeOf(function () { name.assertIssuableGeneralName(b.sequence([]), E, "x/bad-input", "gn"); }) === "x/bad-input");
  check("assertIssuableGeneralName refuses a directoryName [4] that does not wrap one Name",
    codeOf(function () { name.assertIssuableGeneralName(b.explicit(4, b.utf8("x")), E, "x/bad-input", "gn"); }) === "x/bad-input");
  // nameRelativeToCRLIssuer is [1] IMPLICIT RelativeDistinguishedName (RFC 5280 sec. 4.2.1.13): the
  // RDN appended to the CRL issuer's name, scanned as an RDN of a Name is.
  function rdn(valueTlv) { return b.contextConstructed(1, b.sequence([b.oid(CN), valueTlv])); }
  var rdnRows = [["UTF8String NUL", tlv(0x0c, "610062")], ["TeletexString 0x9B", tlv(0x14, "619b62")],
    ["OCTET STRING DELETE", tlv(0x04, "617f62")]];
  for (var r = 0; r < rdnRows.length; r++) {
    var rg = codeOf(function () { name.assertIssuableRdn(rdn(rdnRows[r][1]), E, "x/bad-input", "nameRelativeToCRLIssuer"); });
    check("assertIssuableRdn refuses a nameRelativeToCRLIssuer " + rdnRows[r][0] + " x/bad-input (got " + rg + ")", rg === "x/bad-input");
  }
  var cleanRdn = rdn(b.utf8("ok"));
  check("CONTROL assertIssuableRdn passes a clean nameRelativeToCRLIssuer",
    name.assertIssuableRdn(cleanRdn, E, "x/bad-input", "nameRelativeToCRLIssuer") === cleanRdn);
  check("assertIssuableRdn refuses an empty relative name",
    codeOf(function () { name.assertIssuableRdn(b.contextConstructed(1, Buffer.alloc(0)), E, "x/bad-input", "rdn"); }) === "x/bad-input");
  // The character strings of any encoded value: an otherName value, whose other leaves are opaque.
  var upn = b.explicit(0, tlv(0x0c, "610062"));
  var upnGot = codeOf(function () { name.assertControlFreeStrings(upn, E, "x/bad-input", "otherName value"); });
  check("assertControlFreeStrings refuses a UTF8String holding NUL inside an EXPLICIT wrapper (got " + upnGot + ")", upnGot === "x/bad-input");
  var c1Got = codeOf(function () { name.assertControlFreeStrings(b.sequence([tlv(0x1e, "00610085")]), E, "x/bad-input", "v"); });
  check("assertControlFreeStrings refuses a BMPString holding U+0085 (got " + c1Got + ")", c1Got === "x/bad-input");
  var binary = b.sequence([b.oid("1.2.840.0.1"), tlv(0x04, "00ff00")]);
  check("CONTROL assertControlFreeStrings passes an OCTET STRING of binary octets",
    name.assertControlFreeStrings(binary, E, "x/bad-input", "v") === binary);
}

function testRenderEscaping() {
  // escapeControlBytes: the render-side sibling -- a control byte a display must still
  // show becomes \xHH (never a raw CR/LF/NUL that forges a report line); printable
  // ASCII passes through unchanged.
  check("control byte -> \\xHH (NUL, LF)", name.escapeControlBytes("a" + NUL + "b" + String.fromCharCode(10)) === "a\\x00b\\x0A");
  check("printable ASCII passes through", name.escapeControlBytes("plain.text-123 (x)") === "plain.text-123 (x)");
  check("DEL 0x7f is escaped", name.escapeControlBytes(String.fromCharCode(0x7f)) === "\\x7F");
  // escapeDnValue (this IS the behavioral guard): RFC 4514 -- a separator inside a DN
  // value is backslash-escaped so it cannot read as a second RDN in the report.
  check("DN comma escaped, not a forged RDN", name.escapeDnValue("foo, CN=admin") === "foo\\, CN=admin");
  check("DN plus escaped", name.escapeDnValue("a+b") === "a\\+b");
  check("DN leading '#' escaped", name.escapeDnValue("#x") === "\\#x");
  check("DN leading + trailing space escaped", name.escapeDnValue(" x ") === "\\ x\\ ");
  // RFC 4514 sec. 2.4 hex form: a NUL / control octet is '\' + two hex digits, so an
  // embedded CR / LF in a DN value cannot forge a report line when the dn is displayed.
  check("DN NUL -> \\00 (RFC 4514 hex)", name.escapeDnValue("a" + NUL + "b") === "a\\00b");
  check("DN LF -> \\0A (RFC 4514 hex, no forged line)", name.escapeDnValue("a" + String.fromCharCode(10) + "b") === "a\\0Ab");
  check("clean DN value untouched", name.escapeDnValue("pkijs.com") === "pkijs.com");
  // C1 controls are escaped too. The display form is \xHH of the code; the RFC 4514 form is the
  // hex of the UTF-8 octets, so U+009B is \C2\9B and reads back as the same character.
  var NEL = String.fromCharCode(0x85), CSI = String.fromCharCode(0x9b);
  check("U+0085 -> \\x85", name.escapeControlBytes("a" + NEL + "b") === "a\\x85b");
  check("U+009B -> \\x9B", name.escapeControlBytes(CSI) === "\\x9B");
  check("TAB is still escaped for display", name.escapeControlBytes("\t") === "\\x09");
  check("U+00A0 and U+00E9 pass through the display escape", name.escapeControlBytes(String.fromCharCode(0xa0, 0xe9)) === String.fromCharCode(0xa0, 0xe9));
  check("DN U+009B -> \\C2\\9B (the UTF-8 octets)", name.escapeDnValue("a" + CSI + "b") === "a\\C2\\9Bb");
  check("DN U+0085 -> \\C2\\85", name.escapeDnValue(NEL) === "\\C2\\85");
  var back = name.parseDnString("CN=" + name.escapeDnValue("a" + CSI + "b"), E, "x/dn", "dn");
  check("DN escape of U+009B reads back as U+009B", back[0][0].value === "a" + CSI + "b");
  check("DN U+00E9 untouched", name.escapeDnValue(String.fromCharCode(0xe9)) === String.fromCharCode(0xe9));
}

// Every operation this guard is built out of is taken from the prototypes at module load, so a
// caller who rewrites one afterwards changes nothing here. Each value compared is a primitive
// string, so `"x".toLowerCase()` reaches whatever `String.prototype` holds at the moment it runs,
// and those are ordinary writable properties. A `toLowerCase` returning a constant answers the
// whole of this guard's job on the caller's behalf: every DN compares equal to every other, so
// chaining accepts an unrelated issuer, a revocation entry matches a certificate it was never
// written for, and a name constraint stops excluding anything.
//
// Three structurally different members of the class are exercised, since the claim quantifies over
// String.prototype and not over one method: the case fold, the character read the canonical walk is
// built on, and the character-code read the control-byte reject is built on.
function testNotCallerReplaceable() {
  // Equal-length values, so a replacement that answers the same character for every position
  // produces the same canonical form on both sides. Two different lengths would stay different
  // whatever the replacement returns, and the vector would pass without the guard holding.
  var A = rdn(CN, "alice"), B = rdn(CN, "bobby");
  var swaps = [
    // The case fold, answered as one constant for every input.
    ["toLowerCase", function () { return "same"; }],
    // The character read the canonical walk builds its output from.
    ["charAt", function () { return "s"; }],
    // The character-code read the whitespace collapse consults. Answering SPACE for every position
    // drops every character, so each value canonicalizes to the empty string.
    ["charCodeAt", function () { return 0x20; }]
  ];
  for (var i = 0; i < swaps.length; i++) {
    var key = swaps[i][0], real = String.prototype[key], equal;
    try {
      String.prototype[key] = swaps[i][1];
      equal = name.rdnEqual(A, B, E, "x/bad", "the name");
    } finally {
      String.prototype[key] = real;
    }
    check("a replaced String.prototype." + key + " cannot make two different DNs compare equal",
      equal === false);
  }
  // The control-byte reject reads character codes too, and it is the CVE-2009-2408 defense: a
  // charCodeAt that never reports a control byte lets `good.example.com\0.evil.com` through the
  // one check standing between it and a comparison or a display.
  var realCharCodeAt = String.prototype.charCodeAt, nulCode;
  try {
    String.prototype.charCodeAt = function () { return 0x61; };
    nulCode = codeOf(function () {
      name.assertNoControlBytes("good.example.com" + NUL + ".evil.com", E, "x/bad", "the name");
    });
  } finally {
    String.prototype.charCodeAt = realCharCodeAt;
  }
  check("a replaced String.prototype.charCodeAt cannot hide an embedded control byte",
    nulCode === "x/bad");
  // The escaping side of the same class: a replaced charAt decides what a report line says a
  // subject was, which is the display-confusion half of what this module defends.
  var realCharAt = String.prototype.charAt, escaped;
  try {
    String.prototype.charAt = function () { return "s"; };
    escaped = name.escapeDnValue("foo, CN=admin");
  } finally {
    String.prototype.charAt = realCharAt;
  }
  check("a replaced String.prototype.charAt cannot rewrite an escaped DN value",
    escaped === "foo\\, CN=admin");

  // The shape test that decides whether a comparison can happen at all. Replacing it points the
  // wrong way -- comparisons become refusals rather than false matches -- so this pins the
  // capture, and it does so on the refusal side, where a caller could otherwise deny service to
  // every name comparison the toolkit makes.
  var realIsArray = Array.isArray, sameDn;
  try {
    Array.isArray = function () { return false; };
    // Caught inside the swap so the failure reports as this check rather than escaping the suite.
    try { sameDn = name.rdnEqual(rdn(CN, "alice"), rdn(CN, "alice"), E, "x/bad", "the name"); }
    catch (e) { sameDn = "threw " + (e.code || "OTHER"); }
  } finally {
    Array.isArray = realIsArray;
  }
  check("a replaced Array.isArray cannot turn a valid comparison into a refusal", sameDn === true);
}

// A parsed Name gives a value of an attribute type with no known syntax as #hex when it is not a
// UTF8String. RFC 4518 sec. 2.1 transcodes a character string to Unicode before comparing, so the
// comparison reads the text a #hex character string encodes, and compares any other #hex value on
// its encoding. Text and an encoding never compare equal, whatever characters the text holds.
function testHexValuesCompareOnDecodedText() {
  var P = "1.3.6.1.4.1.99999.7102";
  function eq(x, y) { return name.rdnEqual(rdn(P, x), rdn(P, y), E, "t/x", "dn"); }
  var printableAcme = "#13044163" + "6d65";          // PrintableString "Acme"
  var ia5Acme = "#16044163" + "6d65";                // IA5String "Acme"
  var bmpAb = "#1e0400610062";                       // BMPString "ab"
  var numeric = "#1203313233";                       // NumericString "123"
  var octetAcme = "#04044163" + "6d65";              // OCTET STRING of the same octets
  check("a #hex PrintableString equals the same text", eq(printableAcme, "Acme") === true);
  check("and under the case fold and space preparation", eq(printableAcme, "  acme ") === true);
  check("a #hex IA5String, outside DirectoryString, does not equal a #hex PrintableString under a private type",
    eq(printableAcme, ia5Acme) === false);
  check("a #hex BMPString equals its text", eq(bmpAb, "AB") === true);
  check("a #hex NumericString, outside DirectoryString, does not equal its text under a private type", eq(numeric, "123") === false);
  check("a #hex NumericString equals its own identical encoding", eq(numeric, numeric) === true);
  check("uppercase hex digits read the same value", eq("#13044143" + "4D45", "acme") === true);
  check("a #hex character string whose text opens with # equals the escaped text form",
    eq("#0c03236162", "\\#ab") === true);
  check("CONTROL: a #hex PrintableString does not equal different text", eq(printableAcme, "Acmf") === false);
  check("CONTROL: an OCTET STRING does not equal text of the same octets", eq(octetAcme, "Acme") === false);
  check("CONTROL: an OCTET STRING does not equal the text spelling of its own #hex",
    eq(octetAcme, "\\" + octetAcme) === false);
  check("CONTROL: an OCTET STRING equals itself, whatever the case of its hex digits",
    eq(octetAcme, _upperHex(octetAcme)) === true);
  check("CONTROL: an OCTET STRING with different octets is unequal", eq(octetAcme, "#0404416364ff") === false);
  check("CONTROL: a #hex run that is not one DER value compares on its spelling",
    eq("#130441636d6500", "Acme") === false && eq("#130441636d6500", "#130441636d6500") === true);
  check("CONTROL: an odd #hex run does not decode", eq("#130", "#130") === true && eq("#130", "0") === false);
  check("a #hex string holding a control byte is refused, as its text is",
    codeOf(function () { eq("#0c024101", "A"); }) === "t/x");
  check("challengePassword keeps its case-exact rule through #hex",
    name.rdnEqual(rdn("1.2.840.113549.1.9.7", "#0c03416263"), rdn("1.2.840.113549.1.9.7", "abc"), E, "t/x", "dn") === false &&
    name.rdnEqual(rdn("1.2.840.113549.1.9.7", "#0c03616263"), rdn("1.2.840.113549.1.9.7", "abc"), E, "t/x", "dn") === true);
  check("x121Address applies numericStringMatch to a #hex PrintableString",
    name.rdnEqual(rdn("2.5.4.24", "#130431203233"), rdn("2.5.4.24", "123"), E, "t/x", "dn") === true);
}
function _upperHex(v) { return "#" + v.slice(1).toUpperCase(); }

// A multi-valued RDN is compared with each right-hand element read once and each right-hand value
// prepared (hex-decoded and DER-parsed) once, however many left-hand values try it.
function testRdnRightSideReadOnce() {
  var P = "1.3.6.1.4.1.99999.7103";
  var vals = ["#13024141", "#13024242", "#13024343", "#13024444", "#13024545"];
  var left = vals.map(function (v) { return { type: P, value: v }; }).reverse();
  var reads = 0, valueReads = 0;
  var rightArr = vals.map(function (v) {
    return { type: P, get value() { valueReads++; return v; } };
  });
  var right = new Proxy(rightArr, { get: function (t, k, r) {
    if (typeof k === "string" && k !== "" && k.charCodeAt(0) >= 48 && k.charCodeAt(0) <= 57) reads++;
    return Reflect.get(t, k, r);
  } });
  var same = name.rdnEqual(left, right, E, "t/x", "dn");
  check("rdnEqual reads each right-hand element once (" + reads + " reads for " + vals.length + ")", same === true && reads === vals.length);
  check("and reads each right-hand value once (" + valueReads + ")", valueReads <= vals.length);
}

function run() {
  testHexValuesCompareOnDecodedText();
  testRdnRightSideReadOnce();
  testDnEqual();
  testCaseExactAttributes();
  testRdnMultiset();
  testControlByteReject();
  testIsControlCode();
  testAssertIssuableName();
  testRenderEscaping();
  testEmailEqual();
  testDpnCorresponds();
  testNotCallerReplaceable();
  testUriSchemeIs();
  testUriHostIsReadByLabel();
  testPromotedHostReaders();
  testUriParts();
  testUriEqual();
  testDnsNameEqual();
  testGeneralNameEqual();
  testScannerAndCopyDoors();
  testRdnListCap();
}

// An RDN list longer than C.LIMITS.CALLER_LIST_MAX_ENTRIES is refused on its count, before a walk over
// its reported length: a sparse array of length 2^32-1 would otherwise be walked four billion times.
function testRdnListCap() {
  var cap = require("../../lib/constants").LIMITS.CALLER_LIST_MAX_ENTRIES;
  function sparse() { var a = []; a.length = cap + 1; return a; }
  function msgOf(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e.code || "") + " " + e.message; } }
  var cmp = msgOf(function () { name.dnEqual(sparse(), sparse(), E, "x/bad-name", "dn"); });
  check("dnEqual refuses an RDN list over the caller-list cap on its count (" + cmp.slice(0, 90) + ")",
    cmp.indexOf("x/bad-name") === 0 && cmp.indexOf("a list may carry") !== -1);
  var plain = msgOf(function () { name.copyDnRdns(sparse(), E, "x/bad-name", "rdns"); });
  check("copyDnRdns refuses an RDN list over the caller-list cap on its count (" + plain.slice(0, 90) + ")",
    plain.indexOf("x/bad-name") === 0 && plain.indexOf("a list may carry") !== -1);
}

// A dNSName is compared case-insensitively (RFC 4343), and only within ASCII: a value carrying a byte
// above 0x7f is not the RFC 5280 sec. 4.2.1.6 preferred name syntax, so it is "not-comparable" rather than
// compared as written. Folding outside ASCII would collapse separately registrable names into one.
function testDnsNameEqual() {
  var eq = name.dnsNameEqual;
  check("dNSName: identical names match", eq("example.com", "example.com") === "match");
  check("dNSName: case alone does not make two hosts", eq("EXAMPLE.com", "example.COM") === "match");
  check("dNSName: a different label is a different host", eq("a.example.com", "b.example.com") === "no-match");
  // The decoder carries a trailing dot through as written and no lint row reports one, so the two values
  // do reach a comparison. This one does not fold the dot away: it compares what the two artifacts encode,
  // and folding would report a match the bytes do not support. Where a caller's policy reads the dot as
  // insignificant it has the two values and decides, which is what RFC 9883 sec. 3 asks of it.
  check("dNSName: a trailing dot is a different encoded value and is not folded away",
    eq("example.com.", "example.com") === "no-match");
  // U+212A KELVIN SIGN lower-cases onto ASCII "k" under toLowerCase, so a fold reaching outside A-Z
  // would read two separately registrable names as one.
  var kelvin = "ban" + String.fromCharCode(0x212a) + ".com";
  check("dNSName: a Unicode letter folding onto ASCII is not comparable, never a collision",
    eq(kelvin, "bank.com") === "not-comparable");
  check("dNSName: a non-string is not comparable, never a throw", eq(null, "example.com") === "not-comparable");
  check("dNSName: an empty value is not comparable", eq("", "example.com") === "not-comparable");
}

// One GeneralName compared to another, each form under its own rule. The arms reachable through a built
// certificate are driven end-to-end in possession.test.js; these pin the ones a builder cannot produce --
// a form with no rule of its own, a malformed value, and a tag the builder does not emit.
function testGeneralNameEqual() {
  function gn(tagNumber, value, bytes) {
    return { tagClass: "context", tagNumber: tagNumber, value: value, bytes: bytes };
  }
  function eq(a, b) { return name.generalNameEqual(a, b, E, "x/n", "a name"); }

  check("two forms never match, whatever they render to",
    eq(gn(2, "example.com"), gn(6, "example.com")) === "no-match");
  check("a non-object is not comparable, never a throw", eq(null, gn(2, "a.example")) === "not-comparable");

  // tag 8 registeredID: an OID string, exact. The builder emits no registeredID, so this arm is
  // reachable only here, and a decoder that gains the form must not fall through to a byte compare.
  check("registeredID: the same OID matches", eq(gn(8, "2.5.4.3"), gn(8, "2.5.4.3")) === "match");
  check("registeredID: a different OID does not", eq(gn(8, "2.5.4.3"), gn(8, "2.5.4.10")) === "no-match");

  // tag 7 iPAddress: bytes, and a value that is not bytes is not comparable rather than equal.
  var ip1 = Buffer.from([192, 0, 2, 1]), ip2 = Buffer.from([192, 0, 2, 2]);
  check("iPAddress: equal bytes match", eq(gn(7, Buffer.from(ip1)), gn(7, Buffer.from(ip1))) === "match");
  check("iPAddress: different bytes do not", eq(gn(7, ip1), gn(7, ip2)) === "no-match");
  check("iPAddress: a value that is not bytes is not comparable",
    eq(gn(7, "192.0.2.1"), gn(7, ip1)) === "not-comparable");

  // tag 4 directoryName: the sec. 7.1 comparison, and an entry carrying no rdns array is not a
  // directoryName this can compare. Returning "no-match" there would report a verdict it never reached.
  check("directoryName: equal names match under the canonical comparison",
    eq(gn(4, { rdns: [rdn(CN, "Root CA")] }), gn(4, { rdns: [rdn(CN, "root  ca")] })) === "match");
  check("directoryName: different names do not",
    eq(gn(4, { rdns: [rdn(CN, "Root")] }), gn(4, { rdns: [rdn(CN, "Other")] })) === "no-match");
  check("directoryName: an entry carrying no rdns array is not comparable",
    eq(gn(4, { dn: "CN=Root" }), gn(4, { rdns: [rdn(CN, "Root")] })) === "not-comparable");

  // A form with no comparison rule of its own falls back to its encoded bytes, which is the only
  // verdict available without knowing the form's semantics. It must not read `value` instead: two
  // otherName entries of one typeId and different values would then compare as equal.
  var b1 = Buffer.from([0xa0, 0x03, 0x0c, 0x01, 0x78]);
  var b2 = Buffer.from([0xa0, 0x03, 0x0c, 0x01, 0x58]);
  var sameValue = { typeId: "2.5.4.3", valueBytes: Buffer.from([0x0c, 0x01, 0x78]) };
  check("otherName: equal encoded bytes match", eq(gn(0, sameValue, b1), gn(0, sameValue, Buffer.from(b1))) === "match");
  check("otherName: different encoded bytes do not, though both carry one typeId",
    eq(gn(0, sameValue, b1), gn(0, sameValue, b2)) === "no-match");
  check("otherName: an entry carrying no bytes is not comparable",
    eq(gn(0, sameValue, undefined), gn(0, sameValue, b1)) === "not-comparable");
  // A tag nothing has a rule for behaves the same way, so a form added to the decoder later is
  // compared by its bytes rather than silently by a rendering.
  check("a tag with no rule of its own compares by its bytes",
    eq(gn(5, undefined, b1), gn(5, undefined, Buffer.from(b1))) === "match");

  /* Every member is read ONCE and the tag, the dispatch and each comparison ask the local. Read again
     per arm, the tag that was MATCHED need not be the tag that was DISPATCHED on, and the form check
     need not have seen the value the comparison got. This verb decides whether a name matches a name
     constraint, so a match it reports is a subtree a certificate is allowed to speak for. */
  function alternating(field, values, rest) {
    var k = 0, o = {};
    Object.keys(rest || {}).forEach(function (key) { o[key] = rest[key]; });
    Object.defineProperty(o, field, {
      enumerable: true, configurable: true,
      get: function () { var v = values[k % values.length]; k++; return v; },
    });
    return o;
  }
  /* A tag reporting 8 to the equality test and 2 to the switch would compare two registeredID values
     under the case-insensitive dNSName rule, which is looser than the rule their own tag names. */
  check("a tag read twice cannot dispatch on a form other than the one that matched",
    eq(alternating("tagNumber", [8, 2], { value: "Host.Example" }),
      gn(8, "host.example")) === "no-match");
  /* CONTROL: the two rules really do differ on this pair, so the check above is about the dispatch. */
  check("CONTROL dNSName folds case and registeredID does not",
    eq(gn(2, "Host.Example"), gn(2, "host.example")) === "match" &&
    eq(gn(8, "Host.Example"), gn(8, "host.example")) === "no-match");
  /* And the value is read ONCE, so the bytes the form check approved are the bytes compared. Counted
     rather than inferred from a verdict: which of two alternating values a verdict reflects depends on
     how many reads happen, so the count is the property and the verdict follows from it. */
  var valueReads = 0;
  var countedIp = { tagNumber: 7 };
  Object.defineProperty(countedIp, "value", {
    enumerable: true, configurable: true,
    get: function () { valueReads++; return Buffer.from(ip1); },
  });
  var ipVerdict = eq(countedIp, gn(7, Buffer.from(ip1)));
  check("an iPAddress value is read once, so the form check and the comparison see one value (" +
    valueReads + " read(s), " + ipVerdict + ")",
  valueReads === 1 && ipVerdict === "match");
  var alternatingIp = alternating("value", [Buffer.from(ip1), Buffer.from(ip2)], { tagNumber: 7 });
  check("CONTROL a value alternating between two addresses answers for the first one it gave",
    eq(alternatingIp, gn(7, Buffer.from(ip1))) === "match");
}

/* Three doors in this file that a caller could previously reach past. The name-copy door refused a
   Proxy and never required an ARRAY, so a plain object carrying a `length` getter answered one count
   to the validation pass and another to the copy, and the copy carried what was never checked. The
   control-byte scanner is exported and had no type guard of its own, so anything but a primitive
   string answered a length and a character through hooks that can differ on each of the two reads per
   position. And the printable-IA5 scanner read each byte twice when the first bound passed, so a high
   answer and then a low one cleared both bounds although neither is printable. */
function testScannerAndCopyDoors() {
  var withLengthGetter = {};
  var reads = 0;
  Object.defineProperty(withLengthGetter, "length", {
    get: function () { reads++; return reads === 1 ? 2 : 1; },
  });
  withLengthGetter[0] = [{ type: CN, value: "a" }];
  withLengthGetter[1] = [{ type: O, value: "b" }];
  var copyCode = "NO-THROW";
  try { name.copyDnRdns(withLengthGetter, E, "x/n", "the name"); }
  catch (e) { copyCode = e.code || e.constructor.name; }
  check("a name that is not an array is refused before it is validated or copied (" + copyCode + ")",
    copyCode === "x/n");
  check("CONTROL a real relative-name array still copies",
    JSON.stringify(name.copyDnRdns([[{ type: CN, value: "a" }]], E, "x/n", "the name")) ===
      JSON.stringify([[{ type: CN, value: "a" }]]));

  var scanCode = "NO-THROW";
  try { name.assertNoControlBytes({ length: 1 }, E, "x/n", "the value"); }
  catch (e2) { scanCode = e2.code || e2.constructor.name; }
  check("the control-byte scanner requires a primitive string (" + scanCode + ")", scanCode === "x/n");
  check("CONTROL it still passes a clean string and still refuses one carrying a control byte",
    name.assertNoControlBytes("ok", E, "x/n", "the value") === "ok" &&
    (function () {
      try { name.assertNoControlBytes("a" + String.fromCharCode(1) + "b", E, "x/n", "the value"); return false; }
      catch (e3) { return (e3.code || "") === "x/n"; }
    })());

  /* The printable scanner reads each byte once, which a receiver answering a HIGH byte and then a LOW
     one would otherwise walk past, clearing both bounds with neither answer printable. That receiver
     cannot reach the loop: the count comes from `guard.intrinsic.sizeOf`, which refuses anything that
     is not a string or a real byte view, so a Proxy over a Buffer is turned away at the door. Pinned
     here because the door is what makes the one-read shape unreachable rather than merely correct. */
  var ia5Code = "NO-THROW";
  try {
    name.assertPrintableIa5(new Proxy(Buffer.from([0x41, 0x42]), {}), E, "x/n", "the value");
  } catch (e4) { ia5Code = e4.constructor.name; }
  check("a byte view that is a Proxy never reaches the printable scan (" + ia5Code + ")",
    ia5Code === "TypeError");
  check("CONTROL it still refuses a byte outside the printable range",
    (function () {
      try { name.assertPrintableIa5(Buffer.from([0x41, 0x01]), E, "x/n", "the value"); return false; }
      catch (e5) { return (e5.code || "") === "x/n"; }
    })());
}

// The host-label readers and the A-label scanner, read here rather than restated by each
// consumer. `isHostName` and `hostLabels` are what a label-by-label comparison walks;
// `isXnLabel` is the RFC 5890 sec. 2.3.2.1 shape, which is checked and never decoded,
// because RFC 5891 sec. 3.1 rule 2 compares a pair of A-labels as case-insensitive ASCII.
function testPromotedHostReaders() {
  check("isHostName accepts a name written as LDH labels",
    name.isHostName("www.example.com") === true && name.isHostName("a") === true);
  check("isHostName refuses an empty label, a hyphen at a label edge and an empty name",
    name.isHostName("a..b") === false && name.isHostName("-a.b") === false &&
    name.isHostName("a-.b") === false && name.isHostName("") === false);
  check("isHostName refuses a name past 253 characters and a label past 63",
    name.isHostName(new Array(64).join("abcd.") + "example.com") === false &&
    name.isHostName(new Array(66).join("a") + ".example") === false);
  check("isHostName refuses a value that is not a string",
    name.isHostName(null) === false && name.isHostName(7) === false);
  check("isHostName refuses a trailing dot, which the caller strips through stripTrailingDot",
    name.isHostName("example.com.") === false &&
    name.isHostName(name.stripTrailingDot("example.com.")) === true);

  check("hostLabels splits on the dot in order",
    name.hostLabels("a.b.c").join("|") === "a|b|c" && name.hostLabels("a").join("|") === "a");
  check("hostLabels surfaces an empty label rather than dropping it",
    name.hostLabels("a..b").length === 3 && name.hostLabels("a..b")[1] === "");
  check("hostLabels counts a leading and a trailing dot as empty labels",
    name.hostLabels(".a.").join("|") === "|a|" && name.hostLabels(".a.").length === 3);

  check("isXnLabel accepts the A-label shape",
    name.isXnLabel("xn--bcher-kva") === true && name.isXnLabel("xn--a") === true);
  check("isXnLabel refuses the prefix with nothing after it, and a group that is empty",
    name.isXnLabel("xn--") === false && name.isXnLabel("xn--a-") === false &&
    name.isXnLabel("xn--a--b") === false);
  check("isXnLabel refuses a label that does not open with the prefix, and a non-string",
    name.isXnLabel("bcher-kva") === false && name.isXnLabel("xn-a") === false &&
    name.isXnLabel(null) === false);
  check("isXnLabel reads lower-case only, since a caller folds before it asks",
    name.isXnLabel("XN--BCHER-KVA") === false);
}

// RFC 3986 sec. 3: the scheme up to its colon, and an authority only when `//` follows it.
// A URI written without the slashes has no host, which RFC 9525 sec. 7.2 has a caller ignore
// and RFC 5280 sec. 4.2.1.10 has a caller treat as no name; the reader states the fact and
// each caller decides, so neither has to guess from a null.
function testUriParts() {
  function parts(u) { return name.uriParts(u); }
  check("the scheme is read up to its colon",
    parts("https://a.example/").scheme === "https" && parts("sip:a@b.example").scheme === "sip");
  check("an authority is read only when // follows the colon",
    parts("https://a.example/").hasAuthority === true &&
    parts("mailto:a@b.example").hasAuthority === false &&
    parts("mailto:a@b.example").host === null);
  check("userinfo and port are removed",
    parts("https://user:pw@a.example:8443/p").host === "a.example");
  check("the path, query and fragment end the authority",
    parts("https://a.example/p?q#f").host === "a.example" &&
    parts("https://a.example?q").host === "a.example" &&
    parts("https://a.example#f").host === "a.example");
  check("two userinfo separators are not one authority", parts("https://a@b@c.example/") === null);
  check("an IPv6 literal's brackets are stripped and reported",
    parts("https://[2001:db8::1]:443/").host === "2001:db8::1" &&
    parts("https://[2001:db8::1]:443/").bracketed === true &&
    parts("https://a.example/").bracketed === false);
  check("an empty authority carries no host",
    parts("file:///etc/hosts").hasAuthority === true && parts("file:///etc/hosts").host === null);
  check("a value with no scheme, or one opening with something that is not a letter, is not a URI",
    parts("//a.example/") === null && parts("1https://a.example/") === null &&
    parts("") === null && parts(null) === null && parts("nocolon") === null);
  check("a percent-escape in the host is left as written, for the caller to decide about",
    parts("https://ex%61mple.com/").host === "ex%61mple.com");
  // RFC 3986 sec. 3.2.3 writes `port = *DIGIT`, so a colon with nothing after it is a port.
  // Leaving the colon on the host makes the authority compare as a name that has one in it,
  // which no name does, so the entry would be discarded rather than compared.
  check("an empty port is a port, and the colon goes with it",
    parts("https://www.example.com:/p").host === "www.example.com" &&
    parts("https://www.example.com:").host === "www.example.com" &&
    parts("https://user@www.example.com:/p").host === "www.example.com");
  check("a bracketed address with an empty port keeps its own colons",
    parts("https://[2001:db8::1]:/p").host === "2001:db8::1" &&
    parts("https://[2001:db8::1]:/p").bracketed === true);
  check("a host that is all digits is a host, not a port",
    parts("https://1.2.3.4/p").host === "1.2.3.4" && parts("https://12345/p").host === "12345");
  check("an authority that is only a port carries no host",
    parts("https://:8443/p").host === null && parts("https://:/p").host === null);
  check("the authority span bounds the authority as written, userinfo and port included",
    parts("https://user@a.example:8443/p?q").authStart === 8 &&
    parts("https://user@a.example:8443/p?q").authEnd === 27 &&
    parts("mailto:a@b.example").authStart === parts("mailto:a@b.example").authEnd);
}

// RFC 5280 sec. 7.4 fixes five preparation steps a conforming implementation MUST perform before
// comparing two URIs, and then says the comparison itself "shall perform a case-sensitive exact
// match". Step 1 converts an internationalized name to ASCII Compatible Encoding, which a
// `uniformResourceIdentifier` read out of a certificate has already had done to it: the field is an
// IA5String. The other four are steps 2 through 5 below. The exact match after them is what makes
// each of these a claim about the clause rather than about a string comparison.
function testUriEqual() {
  function eq(a, b) { return name.uriEqual(a, b); }
  check("step 2 lowercases the scheme and the host, and nothing else",
    eq("HTTPS://TSA.Example/a", "https://tsa.example/a") === "match" &&
    eq("https://tsa.example/A", "https://tsa.example/a") === "no-match" &&
    eq("https://tsa.example/?Q=1", "https://tsa.example/?q=1") === "no-match" &&
    eq("https://User@tsa.example/", "https://user@tsa.example/") === "no-match");
  check("step 3 decodes a triplet standing for an unreserved character and uppercases the rest",
    eq("https://tsa.example/%7Ea", "https://tsa.example/~a") === "match" &&
    eq("https://tsa.example/%3a", "https://tsa.example/%3A") === "match" &&
    eq("https://tsa.example/%2Fa", "https://tsa.example//a") === "no-match");
  check("step 4 normalizes path segments",
    eq("https://tsa.example/a/./b", "https://tsa.example/a/b") === "match" &&
    eq("https://tsa.example/a/x/../b", "https://tsa.example/a/b") === "match" &&
    eq("https://tsa.example/a/../../b", "https://tsa.example/b") === "match");
  // The shapes RFC 3986 sec. 5.2.4 writes out, each through the comparison: a dot segment at the end
  // leaves the path ending in a separator, a `..` past the root removes nothing, an empty segment is a
  // segment, and a relative `./` or `../` at the front takes its separator with it.
  check("and it keeps the separators and empty segments the algorithm keeps",
    eq("https://tsa.example/a/..", "https://tsa.example/") === "match" &&
    eq("https://tsa.example/a/b/..", "https://tsa.example/a/") === "match" &&
    eq("https://tsa.example/..", "https://tsa.example/") === "match" &&
    eq("https://tsa.example//a", "https://tsa.example//a") === "match" &&
    eq("https://tsa.example//a", "https://tsa.example/a") === "no-match" &&
    eq("https://tsa.example/a/b/", "https://tsa.example/a/b") === "no-match" &&
    eq("urn:./a", "urn:a") === "match" && eq("urn:../a", "urn:a") === "match");
  // A certificate may carry a URI of any length the encoding allows, and this comparison runs on one
  // while an operator waits, so the walk is asked for its cost on a large one rather than for a ratio
  // between two: an implementation that rewrites the remaining path per segment takes seconds here.
  var manyDots = "https://tsa.example/";
  for (var d = 0; d < 120000; d++) manyDots += "a/../";
  manyDots += "z";
  var startedAt = helpers.monotonicNow();
  var bigVerdict = eq(manyDots, "https://tsa.example/z");
  var tookMs = helpers.monotonicNow() - startedAt;
  check("600 KB of dot segments is read once, not once per segment (" + tookMs + "ms)",
    bigVerdict === "match" && tookMs < 2000);
  // "Conforming implementations MUST recognize and perform scheme-based normalization for the
  // following schemes: ldap, http, https, and ftp. If the scheme is not recognized, step 5 is
  // omitted." So a default port is the same URI under those four names and a different one elsewhere.
  check("step 5 drops a default port and writes an empty path for the four schemes the clause names",
    eq("https://tsa.example:443/a", "https://tsa.example/a") === "match" &&
    eq("http://tsa.example:80/a", "http://tsa.example/a") === "match" &&
    eq("ftp://f.example:21/a", "ftp://f.example/a") === "match" &&
    eq("ldap://d.example:389/a", "ldap://d.example/a") === "match" &&
    eq("https://tsa.example", "https://tsa.example/") === "match");
  check("and step 5 is omitted for a scheme the clause does not name",
    eq("sip://x.example:5060/a", "sip://x.example/a") === "no-match" &&
    eq("https://tsa.example:8443/a", "https://tsa.example/a") === "no-match");
  check("a value that is not a URI reaches no verdict rather than a mismatch",
    eq("nocolon", "https://a.example/") === "not-comparable" &&
    eq(null, "https://a.example/") === "not-comparable" &&
    eq("https://a.example/", 7) === "not-comparable");
  // A URI written without an authority has no host to lowercase and no port to drop, so the whole of
  // it after the scheme is compared as written.
  check("a URI with no authority keeps the case of everything after its scheme",
    eq("MAILTO:A@b.example", "mailto:A@b.example") === "match" &&
    eq("mailto:a@b.example", "mailto:A@b.example") === "no-match");
  // No step removes a trailing dot from a host, and the comparison the clause then calls for is exact,
  // so two authorities differing by one are two URIs. The dNSName rule of sec. 7.2 is a different
  // clause about a different form and is not read into this one.
  check("a trailing dot on the host is not removed, since no step removes one",
    eq("https://tsa.example./a", "https://tsa.example/a") === "no-match");
  check("an empty port is dropped for a scheme the clause names, and kept for one it does not",
    eq("https://tsa.example:/a", "https://tsa.example/a") === "match" &&
    eq("sip://x.example:/a", "sip://x.example/a") === "no-match");
}

// RFC 5280 sec. 4.2.1.10 holds a URI name constraint to "a fully qualified domain name" and says
// what that excludes in the same sentence: a URI with no authority component, and one whose
// authority names an IP address. It states no label count, so a single label is a URI constraint
// base like any other. What "fully qualified" does require is a host name, and a host name is read
// by its labels: no empty label, and no hyphen at a label edge.
function testUriHostIsReadByLabel() {
  var fqdn = name.isFqdnHost;
  check("a single label is a host a URI constraint can be compared by", fqdn("com") === true);
  check("and so is one written absolutely, with the root dot", fqdn("com.") === true);
  check("CONTROL: two labels still are", fqdn("example.com") === true);
  check("an empty host is not one", fqdn("") === false);
  check("an address is not one, which is what sec. 4.2.1.10 excludes by name",
    fqdn("192.0.2.1") === false);
  check("an empty label is not a label", fqdn("a..b.com") === false);
  check("a hyphen at the front of a label is outside the host-name syntax",
    fqdn("-bad.com") === false);
  check("and so is one at the end", fqdn("bad-.com") === false);
  check("CONTROL: a hyphen inside a label is ordinary", fqdn("ba-d.com") === true);
  check("a non-string is not a host", fqdn(null) === false && fqdn(undefined) === false);
  // A resolver and WHATWG URL read a host whose last label is a number (decimal, octal or 0x-hex)
  // as an IPv4 address: 0x7f.0.0.1, 0177.0.0.1 and 127.1 all reach 127.0.0.1. Such a host is an
  // address in another spelling, so it is no host name either.
  check("a hex-spelled IPv4 address is not a host", fqdn("0x7f.0.0.1") === false && fqdn("0X7F.0.0.1") === false);
  check("a host whose last label is 0x-hex is not one", fqdn("a.0x10") === false && fqdn("a.0x") === false);
  check("a host whose last label is all digits is not one", fqdn("example.123") === false);
  check("CONTROL: a numeric label that is not the last is ordinary", fqdn("123.example") === true && fqdn("0x7f.example") === true);

  // The door and the comparison read one rule. A base the door accepts is one the comparison can
  // use, and a base it refuses is one the comparison would have no verdict for.
  var refusal = name.constraintBaseRefusal;
  check("the URI door accepts a single-label base", refusal(6, "com") === null);
  check("and the subtree form of it", refusal(6, ".com") === null);
  check("CONTROL: it still accepts a two-label base", refusal(6, "example.com") === null);
  check("it still refuses an address", typeof refusal(6, "192.0.2.1") === "string");
  check("it refuses a hex-spelled address, naming it an address", (function () {
    var r = refusal(6, "0x7f.0.0.1");
    return typeof r === "string" && r.indexOf("rather than an address") !== -1;
  })());
  check("it still refuses an empty label", typeof refusal(6, "a..b.com") === "string");
  check("it still refuses a hyphen at a label edge", typeof refusal(6, "bad-.com") === "string");
  // One trailing dot makes a name absolute; two leave an empty label. The base is stripped of its
  // leading dot here and of its one trailing dot inside isFqdnHost, so a base stripped twice would
  // read as one ending in neither.
  check("one trailing dot is accepted", refusal(6, "example.com.") === null);
  check("two trailing dots are refused", typeof refusal(6, "example.com..") === "string");
  check("and a base that is only dots is refused",
    typeof refusal(6, ".") === "string" && typeof refusal(6, "..") === "string");
  // The door and the comparison are one rule. The door is what `pki.trust.anchor` goes through and
  // the comparison is what `uriMatch` applies to a base a certificate carries, so a base either
  // accepts at both or refuses at both. Anything else is a base an operator can configure and the
  // validator will not enforce, or one the validator enforces and an operator cannot state.
  check("no base is accepted by one of the two and refused by the other", (function () {
    var pieces = ["", "a", "com", "9", "-", "a-b", "-a", "a-", "127", "xn--e1afmkfd", "A", "a_b", "a b", "a..b"];
    var bases = ["192.0.2.1", ".192.0.2.1", "1.2.3.4.5", "https://example.com", "example.com:443", "user@example.com"];
    for (var i = 0; i < pieces.length; i++) {
      bases.push(pieces[i]);
      for (var j = 0; j < pieces.length; j++) {
        bases.push(pieces[i] + "." + pieces[j], "." + pieces[i] + "." + pieces[j],
          pieces[i] + "." + pieces[j] + ".", pieces[i] + "." + pieces[j] + "..");
      }
    }
    var accepted = 0;
    for (var k = 0; k < bases.length; k++) {
      var b = String(bases[k]).toLowerCase();
      var body = b.charAt(0) === "." ? b.slice(1) : b;
      var doorOk = refusal(6, bases[k]) === null;
      if (doorOk) accepted += 1;
      if (doorOk !== name.isFqdnHost(body)) return false;
    }
    return accepted > 0;   // and the corpus is not one the door refuses wholesale
  })());
  check("the two arms now differ only where the clause says they do", (function () {
    var same = ["com", ".com", "example.com", "example.com.", "example.com..", "bad-.com", "a..b.com", ""];
    for (var i = 0; i < same.length; i++) {
      if ((refusal(6, same[i]) === null) !== (refusal(2, same[i]) === null)) return false;
    }
    return refusal(2, "192.0.2.1") === null && typeof refusal(6, "192.0.2.1") === "string";
  })());
  check("the dNSName door is unchanged, accepting a single label as before",
    refusal(2, "com") === null);
}

// The scheme is compared without regard to ASCII case (RFC 3986 sec. 3.1) and must be followed by
// a colon; a prefix match alone ("https" for "http") is not the scheme.
function testUriSchemeIs() {
  var is = name.uriSchemeIs;
  check("uriSchemeIs: the scheme followed by a colon matches", is("http://a.example/", "http") === true);
  check("uriSchemeIs: the scheme is case-folded", is("HTTP://a.example/", "http") === true);
  check("uriSchemeIs: a longer scheme sharing the prefix does not match", is("https://a.example/", "http") === false);
  check("uriSchemeIs: the scheme alone, with no colon, does not match", is("http", "http") === false);
  check("uriSchemeIs: a non-string does not match, never a throw", is(null, "http") === false && is(7, "http") === false);
}

// RFC 5280 sec. 6.3.3(b)(2)(i) correspondence, whose comparison key sec. 5.2.5 pins to the
// identical encoding. Two properties carry the rule and pull in opposite directions: sharing ONE
// name is enough (a point published under several names would otherwise reject its own CRL), and
// the shared name must be the same BYTES (a canonical comparison would accept a CRL scoped to a
// point the reference never named). The third is that a form this comparison cannot decide answers
// no rather than guessing.
function testDpnCorresponds() {
  var eq = name.dpnCorresponds;
  function full() { var n = []; for (var i = 0; i < arguments.length; i++) n.push(Buffer.from(arguments[i], "utf8")); return { kind: "fullName", names: n }; }
  function rel(s) { return { kind: "rdn", bytes: Buffer.from(s, "utf8") }; }
  check("one name in common corresponds", eq(full("a", "b"), full("c", "b"), E, "x/d", "dp") === true);
  check("no name in common does not correspond", eq(full("a"), full("b"), E, "x/d", "dp") === false);
  check("a single shared name is enough, not whole-set equality", eq(full("a"), full("a", "b", "c"), E, "x/d", "dp") === true);
  // The bytes decide. A name that differs only in its encoding is a different distribution point
  // here, which is the opposite of the sec. 7.1 rule dnEqual applies to a DN.
  check("a name differing only in case does NOT correspond", eq(full("Point"), full("point"), E, "x/d", "dp") === false);
  check("a name differing by whitespace does NOT correspond", eq(full("a b"), full("a  b"), E, "x/d", "dp") === false);
  check("an empty name list corresponds with nothing", eq(full(), full("a"), E, "x/d", "dp") === false);
  check("identical nameRelativeToCRLIssuer bytes correspond", eq(rel("ou=1"), rel("ou=1"), E, "x/d", "dp") === true);
  check("different nameRelativeToCRLIssuer bytes do not", eq(rel("ou=1"), rel("ou=2"), E, "x/d", "dp") === false);
  check("mixed forms never correspond", eq(full("a"), rel("a"), E, "x/d", "dp") === false);

  // A comparison handed the wrong shape refuses at the call site. Answering false would read as a
  // clean refusal of a CRL while nothing was compared, which is the failure dnEqual's own shape
  // check exists to prevent.
  check("a missing comparand refuses", codeOf(function () { eq(null, full("a"), E, "x/d", "dp"); }) === "x/d");
  check("an unknown kind refuses", codeOf(function () { eq({ kind: "other", names: [] }, full("a"), E, "x/d", "dp"); }) === "x/d");
  check("a fullName with no names array refuses", codeOf(function () { eq({ kind: "fullName" }, full("a"), E, "x/d", "dp"); }) === "x/d");
  check("a sparse names array refuses", codeOf(function () { var s = full("a"); s.names[3] = Buffer.from("b"); delete s.names[1]; eq(s, full("a"), E, "x/d", "dp"); }) === "x/d");
  // A name that is not bytes cannot be compared as bytes. An object supplying its own `equals` or
  // `length` would be answering the question asked of it.
  check("a non-buffer name refuses", codeOf(function () { eq({ kind: "fullName", names: [{ equals: function () { return true; } }] }, full("a"), E, "x/d", "dp"); }) === "x/d");
  check("an rdn form with no bytes refuses", codeOf(function () { eq({ kind: "rdn" }, rel("a"), E, "x/d", "dp"); }) === "x/d");

  // A field read twice is two values: an accessor can present the name that passes the shape check
  // and a different one to the comparison, so the bytes that decided the answer would be bytes
  // nothing validated. Each field is taken from its own property descriptor, once, which refuses
  // the accessor outright rather than racing it.
  var flip = 0;
  var moving = { get kind() { return "fullName"; }, get names() { flip += 1; return [Buffer.from(flip === 1 ? "checked" : "swapped", "utf8")]; } };
  check("an accessor-backed comparand refuses rather than being read twice",
    codeOf(function () { eq(moving, full("swapped"), E, "x/d", "dp"); }) === "x/d");
  check("the refused accessor was never invoked", flip === 0);
  check("an accessor-backed names element refuses", codeOf(function () {
    var arr = []; Object.defineProperty(arr, 0, { get: function () { return Buffer.from("a"); }, enumerable: true });
    eq({ kind: "fullName", names: arr }, full("a"), E, "x/d", "dp");
  }) === "x/d");
  // An inherited kind, names or bytes is a shape the decoder never produces: the fields are its own.
  check("an inherited kind refuses", codeOf(function () { eq(Object.create({ kind: "fullName", names: [Buffer.from("a")] }), full("a"), E, "x/d", "dp"); }) === "x/d");
  check("an inherited names refuses", codeOf(function () { eq(Object.create({ names: [Buffer.from("a")] }, { kind: { value: "fullName" } }), full("a"), E, "x/d", "dp"); }) === "x/d");
  check("an inherited bytes refuses", codeOf(function () { eq(Object.create({ bytes: Buffer.from("a") }, { kind: { value: "rdn" } }), rel("a"), E, "x/d", "dp"); }) === "x/d");
  check("an inherited names ELEMENT refuses rather than being taken off Array.prototype", codeOf(function () {
    var arr = [Buffer.from("a")]; arr.length = 2;
    try { Object.defineProperty(Array.prototype, "1", { value: Buffer.from("b"), configurable: true });
      eq({ kind: "fullName", names: arr }, full("b"), E, "x/d", "dp");
    } finally { delete Array.prototype[1]; }
  }) === "x/d");
  // A Proxy answers the own-descriptor query and the ordinary read from different places. Taking
  // the value out of the descriptor leaves one answer, so the two cannot disagree.
  check("a Proxy whose descriptor and read disagree cannot smuggle an inherited value", (function () {
    var target = Object.create({ kind: "rdn", bytes: Buffer.from("a", "utf8") });
    var lying = new Proxy(target, {
      getOwnPropertyDescriptor: function (t, k) { return { value: t[k], writable: true, enumerable: true, configurable: true }; },
    });
    // Either it refuses, or it answers from the value the descriptor reported, which is "a" -- so a
    // comparison against "b" is false. What it must never do is report a match.
    try { return eq(lying, rel("b"), E, "x/d", "dp") === false; }
    catch (e) { return e.code === "x/d"; }
  })());
}

// RFC 5280 sec. 7.5 decides the match; RFC 8398 sec. 5 decides what may not be
// transformed on the way. The third state is the load-bearing one: an address this
// toolkit cannot canonicalize must report that, because "no-match" is an answer and
// the comparison never happened.
function testEmailEqual() {
  var eq = name.emailEqual;
  // Built at runtime, so this file stays pure ASCII: a raw Cyrillic host in the source
  // is the kind of byte a later editor silently normalizes.
  var cyrillicHost = "a@" + String.fromCharCode(0x43f, 0x440, 0x438, 0x43c, 0x435, 0x440) + ".example";
  check("an identical address matches", eq("a@example.com", "a@example.com") === "match");
  check("the host-part compares case-insensitively", eq("a@EXAMPLE.COM", "a@example.com") === "match");
  // The rule most likely to be "simplified" into a full lowercase, which would let
  // Alice@ open mail addressed to a different mailbox at the same domain.
  check("the local-part compares case-SENSITIVELY", eq("Alice@example.com", "alice@example.com") === "no-match");
  check("a different host does not match", eq("a@example.com", "a@other.com") === "no-match");
  // RFC 8398 sec. 5: "implementations MUST NOT interpret any characters as wildcards".
  check("a wildcard in the certificate is a literal, matching nothing else",
    eq("*@example.com", "bob@example.com") === "no-match");
  check("...and matching only itself", eq("*@example.com", "*@example.com") === "match");
  // A quoted local-part may legally contain @; splitting on the first would compare a
  // fragment of the mailbox against the wrong host.
  check("the split is on the LAST @, so a quoted local-part survives",
    eq("\"x@y\"@example.com", "\"x@y\"@example.com") === "match");
  // Two hosts already in A-label form are the same encoding, so no IDNA transform is
  // needed and the ordinary ASCII rule decides. Refusing them would make every certificate
  // with an internationalized domain unusable for sender binding, including one whose
  // address matches exactly. The case that DOES need a transform is an A-label against a
  // U-label, and the U-label side is non-ASCII, which is refused below.
  check("two A-label hosts compare under the ordinary ASCII rule",
    eq("a@xn--e1afmkfd.example", "a@XN--E1AFMKFD.EXAMPLE") === "match");
  check("an A-label host does not match a different A-label host",
    eq("a@xn--e1afmkfd.example", "a@xn--bcher-kva.example") === "no-match");
  check("a non-ASCII host is not comparable",
    eq(cyrillicHost, "a@x.example") === "not-comparable");
  // sec. 7.5 authorizes a case-insensitive ASCII fold and no more. A Unicode-aware
  // toLowerCase() maps U+212A KELVIN SIGN onto ASCII "k", so "ban<U+212A>.com" and
  // "bank.com" -- different byte strings, separately registrable -- would collapse into
  // one identity. The fold must never reach outside A-Z.
  var kelvinHost = "a@ban" + String.fromCharCode(0x212a) + ".com";
  check("a Unicode letter that case-folds onto ASCII never collides with the ASCII host",
    eq(kelvinHost, "a@bank.com") !== "match");
  check("an address with no @ is not comparable", eq("noatsign", "a@b.com") === "not-comparable");
  check("an empty host is not comparable", eq("a@", "a@b.com") === "not-comparable");
  check("an empty local-part is not comparable", eq("@b.com", "a@b.com") === "not-comparable");
  check("a non-string is not comparable, never a throw", eq(null, "a@b.com") === "not-comparable");
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
