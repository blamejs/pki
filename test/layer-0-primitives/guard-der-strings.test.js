// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- guard-der: the DER content rule of GraphicString (25), GeneralString (27) and
 * ObjectDescriptor (7, an IMPLICIT GraphicString per X.680 sec. 48), and the refusal of a universal
 * type with no content rule (VideotexString 21, TIME 14, OID-IRI 35, RELATIVE-OID-IRI 36).
 *
 * X.690 sec. 8.23.5.2 Table 3 assumes ISO-IR 6 (ASCII) as G0 at the start of each of the three
 * string types, so a value holding only octets 0x20 to 0x7E designates no other register entry and
 * is canonical under X.690 sec. 11.4. The guard refuses an escape sequence and an octet of 0x80 or
 * above in all three, and a control character and DELETE in GraphicString and ObjectDescriptor.
 * GeneralString has the C0 set and DELETE in its repertoire (X.690 sec. 8.23.5.2 Table 3), so the
 * guard accepts them there; a name refuses a control character in any string type through
 * `guard.name` (CVE-2009-2408).
 * `tlv` (read), `tlvToWrite` (write) and `element` give the same verdict for every value, including
 * the nesting cap.
 *
 * Oracle: the octet ranges in the clause text above, applied to literal octets written out here.
 */

var der = require("../../lib/guard-der");
var errors = require("../../lib/framework-error");
var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;

var TestError = errors.defineClass("TestError");
function E(code, message) { return new TestError(code, message); }

function uni(tag, octets) {
  var t = Array.isArray(tag) ? tag : [tag];
  if (octets.length > 127) throw new Error("fixture too long");
  return Buffer.concat([Buffer.from(t), Buffer.from([octets.length]), Buffer.from(octets)]);
}
function ascii(s) { var out = []; for (var i = 0; i < s.length; i++) out.push(s.charCodeAt(i)); return out; }
function readCode(buf) { try { der.tlv(buf, E, "t/bad", "x"); return "NO-THROW"; } catch (e) { return e.code; } }
function writeCode(buf) { try { der.tlvToWrite(buf, E, "t/bad", "x"); return "NO-THROW"; } catch (e) { return e.code; } }
function elementCode(buf) {
  try { der.element(pki.asn1.decode(buf), E, "t/bad", "x"); return "NO-THROW"; } catch (e) { return e.code; }
}

var G0_TAGS = [["ObjectDescriptor", 0x07], ["GraphicString", 0x19], ["GeneralString", 0x1b]];

function verdicts(t, accepted, refused) {
  accepted.forEach(function (a) {
    var buf = uni(t[1], a[1]);
    check(t[0] + " " + a[0] + ": read accepts", readCode(buf) === "NO-THROW");
    check(t[0] + " " + a[0] + ": write accepts", writeCode(buf) === "NO-THROW");
    check(t[0] + " " + a[0] + ": element accepts", elementCode(buf) === "NO-THROW");
  });
  refused.forEach(function (r) {
    var buf = uni(t[1], r[1]);
    check(t[0] + " holding " + r[0] + ": read refuses", readCode(buf) === "t/bad");
    check(t[0] + " holding " + r[0] + ": write refuses", writeCode(buf) === "t/bad");
    check(t[0] + " holding " + r[0] + ": element refuses", elementCode(buf) === "t/bad");
  });
}

/* GraphicString and ObjectDescriptor have no C0 set and no DELETE in their repertoire (X.680 Table
   8, X.690 sec. 8.23.5.2 Table 3), so a control octet or 0x7F is refused for them. GeneralString has
   the C0 set and DELETE as well as G0 at its start, so the guard accepts every C0 control but ESC,
   which designates another register entry, and DELETE in it. */
function testC0AndDeleteRefusedInEveryG0Type() {
  var c0 = [["NUL 0x00", [0x61, 0x00]], ["TAB 0x09", [0x09]], ["LINE FEED 0x0A", [0x61, 0x0a, 0x62]],
    ["CARRIAGE RETURN 0x0D", [0x0d]], ["SHIFT OUT 0x0E", [0x0e, 0x61]], ["SHIFT IN 0x0F", [0x0f]], ["0x1A", [0x1a]],
    ["UNIT SEPARATOR 0x1F", [0x1f]], ["DELETE 0x7F", [0x61, 0x7f]]];
  var never = [["ESC 0x1B", [0x1b]], ["0x80", [0x80]]];
  G0_TAGS.forEach(function (t) {
    if (t[1] === 0x1b) verdicts(t, c0, never);
    else verdicts(t, [], c0.concat(never));
  });
}

/* A GeneralString holding a line feed in a field that is not a name parses: an SMIMECapability's
   parameters are an open type (RFC 8551 sec. 2.5.2). A name holding the same value is refused. */
function testGeneralStringControlOutsideAName() {
  var b = pki.asn1.build;
  var caps = b.sequence([b.sequence([b.oid("1.2.840.113549.3.7"), b.raw(uni(0x1b, [0x61, 0x0a, 0x62]))])]);
  var got;
  try { got = pki.schema.smime.parseSmimeCapabilities(caps); } catch (e) { got = e.code; }
  check("an SMIMECapability parameter in a GeneralString holding a line feed parses (" +
    (got && got.capabilities ? "parsed" : got) + ")", got !== null && typeof got === "object" && got.capabilities.length === 1);
}

/* The nesting cap every value read or written is held to: a value is decoded at most
   C.LIMITS.DER_MAX_DEPTH - 16 = 48 levels below itself, on read and on write, so a value the
   reader returns is one the writer accepts. `outerLevels` raises the cap by the fixed levels of the
   structure the node is the root of (an Attribute is 2 levels above its values). */
function testDepthCapAgrees() {
  var b = pki.asn1.build, CAP = pki.C.LIMITS.DER_MAX_DEPTH - 16;
  function nest(d) { var v = uni(0x0c, ascii("a")); for (var k = 0; k < d; k++) v = b.sequence([b.raw(v)]); return v; }
  [CAP - 1, CAP].forEach(function (d) {
    var buf = nest(d);
    check("a value nested " + d + " levels: read, write and element accept",
      readCode(buf) === "NO-THROW" && writeCode(buf) === "NO-THROW" && elementCode(buf) === "NO-THROW");
  });
  [CAP + 1, CAP + 4, pki.C.LIMITS.DER_MAX_DEPTH - 6].forEach(function (d) {
    var buf = nest(d);
    check("a value nested " + d + " levels: read refuses (" + readCode(buf) + ")", readCode(buf) === "t/bad");
    check("a value nested " + d + " levels: write refuses (" + writeCode(buf) + ")", writeCode(buf) === "t/bad");
    check("a value nested " + d + " levels: element refuses (" + elementCode(buf) + ")", elementCode(buf) === "t/bad");
  });
  var refusal = null;
  try { der.element(pki.asn1.decode(nest(CAP + 1)), E, "t/bad", "x"); } catch (e) { refusal = e.message; }
  check("the refusal names the nesting cap, not trailing data (" + refusal + ")",
    refusal !== null && refusal.indexOf("nests deeper than " + CAP) !== -1 && refusal.indexOf("trailing") === -1);
  var writeRefusal = null;
  try { der.tlvToWrite(nest(CAP + 1), E, "t/bad", "x"); } catch (e) { writeRefusal = e.message; }
  check("the write refusal names the nesting cap, not trailing data (" + writeRefusal + ")",
    writeRefusal !== null && writeRefusal.indexOf("nests deeper than " + CAP) !== -1 && writeRefusal.indexOf("trailing") === -1);
  /* An Attribute SEQUENCE { type, SET { value } }: the value sits 2 levels below the root. */
  function attr(d) { return b.sequence([b.oid("1.2.3.4"), b.set([b.raw(nest(d))])]); }
  var atCap = attr(CAP), overCap = attr(CAP + 1);
  var atCapCode = "NO-THROW";
  try { der.tlvToWrite(atCap, E, "t/bad", "x", 2); der.element(pki.asn1.decode(atCap), E, "t/bad", "x", 2); }
  catch (e) { atCapCode = e.code; }
  check("an Attribute whose value nests 48 levels, with outerLevels 2: write and element accept (got " + atCapCode + ")",
    atCapCode === "NO-THROW");
  check("an Attribute whose value nests 49 levels, with outerLevels 2: write refuses",
    (function () { try { der.tlvToWrite(overCap, E, "t/bad", "x", 2); return false; } catch (e) { return e.code === "t/bad"; } })());
  check("an Attribute whose value nests 49 levels, with outerLevels 2: element refuses",
    (function () { try { der.element(pki.asn1.decode(overCap), E, "t/bad", "x", 2); return false; } catch (e) { return e.code === "t/bad"; } })());
  [-1, 1.5, 17, "2", null].forEach(function (bad) {
    var thrown = null;
    try { der.element(pki.asn1.decode(uni(0x0c, ascii("a"))), E, "t/bad", "x", bad); } catch (e) { thrown = e; }
    check("outerLevels " + String(bad) + " is refused as a TypeError", thrown instanceof TypeError);
  });
}

function testG0Boundaries() {
  var accepted = [["empty", []], ["SPACE 0x20", [0x20]], ["TILDE 0x7E", [0x7e]],
    ["letters, digits and punctuation", ascii("EXAMPLE.COM a-z_0/9")]];
  var refused = [["ESC 0x1B", [0x1b, 0x28, 0x42]], ["0x80", [0x80]], ["0xA0", [0xa0]], ["0xFF", [0x61, 0xff]]];
  G0_TAGS.forEach(function (t) {
    accepted.forEach(function (a) {
      var buf = uni(t[1], a[1]);
      check(t[0] + " " + a[0] + ": read accepts", readCode(buf) === "NO-THROW");
      check(t[0] + " " + a[0] + ": write accepts", writeCode(buf) === "NO-THROW");
      check(t[0] + " " + a[0] + ": element accepts", elementCode(buf) === "NO-THROW");
    });
    refused.forEach(function (r) {
      var buf = uni(t[1], r[1]);
      check(t[0] + " holding " + r[0] + ": read refuses", readCode(buf) === "t/bad");
      check(t[0] + " holding " + r[0] + ": write refuses", writeCode(buf) === "t/bad");
      check(t[0] + " holding " + r[0] + ": element refuses", elementCode(buf) === "t/bad");
    });
  });
}

function testNoContentRuleRefusedBothWays() {
  [["VideotexString", uni(0x15, ascii("abc"))], ["TIME", uni(0x0e, ascii("2026"))],
    ["OID-IRI", uni([0x1f, 0x23], ascii("/a"))], ["RELATIVE-OID-IRI", uni([0x1f, 0x24], ascii("a"))]]
    .forEach(function (u) {
      check(u[0] + ": read refuses", readCode(u[1]) === "t/bad");
      check(u[0] + ": write refuses", writeCode(u[1]) === "t/bad");
      check(u[0] + ": element refuses", elementCode(u[1]) === "t/bad");
    });
}

function testNestedAndInExternal() {
  var b = pki.asn1.build;
  var okSeq = b.sequence([b.raw(uni(0x1b, ascii("abc")))]);
  var badSeq = b.sequence([b.raw(uni(0x1b, [0x1b, 0x28, 0x42]))]);
  check("a SEQUENCE holding an ASCII GeneralString: read and write accept",
    readCode(okSeq) === "NO-THROW" && writeCode(okSeq) === "NO-THROW");
  check("a SEQUENCE holding a GeneralString with an escape: read and write refuse",
    readCode(badSeq) === "t/bad" && writeCode(badSeq) === "t/bad");
  /* EXTERNAL { direct-reference, data-value-descriptor ObjectDescriptor, octet-aligned [1] }: the
     descriptor is held to the same rule as a top-level ObjectDescriptor. */
  function external(desc) {
    return Buffer.concat([Buffer.from([0x28, 3 + desc.length + 4]), Buffer.from([0x06, 0x01, 0x2a]), desc,
      Buffer.from([0x81, 0x02, 0x61, 0x62])]);
  }
  var extOk = external(uni(0x07, ascii("ab")));
  var extBad = external(uni(0x07, [0x61, 0x7f]));
  check("CONTROL an EXTERNAL with an ASCII data-value-descriptor: read and write accept",
    readCode(extOk) === "NO-THROW" && writeCode(extOk) === "NO-THROW");
  check("an EXTERNAL whose data-value-descriptor holds DELETE: read and write refuse",
    readCode(extBad) === "t/bad" && writeCode(extBad) === "t/bad");
}

function run() {
  testG0Boundaries();
  testC0AndDeleteRefusedInEveryG0Type();
  testGeneralStringControlOutsideAName();
  testDepthCapAgrees();
  testNoContentRuleRefusedBothWays();
  testNestedAndInExternal();
  console.log("CHECKS " + helpers.getChecks());
}

if (require.main === module) run();
module.exports = { run: run };
