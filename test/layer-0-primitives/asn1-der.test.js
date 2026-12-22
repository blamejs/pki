// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.asn1 (strict DER codec).
 * Oracle: X.690 hand-computed TLV vectors + adversarial non-DER inputs
 * the decoder must reject (indefinite length, non-minimal, trailing).
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var vectors = helpers.vectors;
var guard = require("../../lib/guard-all");
function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }
// Two refusals carrying one code are told apart by what each says, which is how a vector asserts
// WHICH rule answered.
function msg(fn) { try { fn(); return "NO-THROW"; } catch (e) { return String(e.message || ""); } }
function hex(buf) { return Buffer.from(buf).toString("hex"); }

function testBuildVectors() {
  var b = pki.asn1.build;
  var map = {
    "INTEGER 0":      b.integer(0n),
    "INTEGER 127":    b.integer(127n),
    "INTEGER 128":    b.integer(128n),
    "INTEGER 256":    b.integer(256n),
    "INTEGER -128":   b.integer(-128n),
    "BOOLEAN true":   b.boolean(true),
    "BOOLEAN false":  b.boolean(false),
    "NULL":           b.nullValue(),
    "SEQUENCE empty": b.sequence([]),
    "OID sha256":     b.oid("2.16.840.1.101.3.4.2.1"),
  };
  vectors.DER_TLV.forEach(function (t) {
    check("build " + t[0] + " -> " + t[1], hex(map[t[0]]) === t[1]);
  });
}

function testRoundTrip() {
  var b = pki.asn1.build;
  check("read.integer round-trips 128", pki.asn1.read.integer(pki.asn1.decode(b.integer(128n))) === 128n);
  check("read.integer round-trips large", (function () {
    var big = 123456789012345678901234567890n;
    return pki.asn1.read.integer(pki.asn1.decode(b.integer(big))) === big;
  })());
  check("read.enumerated round-trips 6", pki.asn1.read.enumerated(pki.asn1.decode(b.enumerated(6n))) === 6n);
  check("read.boolean round-trips", pki.asn1.read.boolean(pki.asn1.decode(b.boolean(true))) === true);
  check("read.null round-trips", pki.asn1.read.nullValue(pki.asn1.decode(b.nullValue())) === null);
  check("read.octetString round-trips", pki.asn1.read.octetString(pki.asn1.decode(b.octetString(Buffer.from("hi")))).toString() === "hi");
  check("read.oid round-trips", pki.asn1.read.oid(pki.asn1.decode(b.oid("1.2.840.10045.2.1"))) === "1.2.840.10045.2.1");
  check("read.utf8 round-trips", pki.asn1.read.string(pki.asn1.decode(b.utf8("héllo"))) === "héllo");
  // CVE-2021-3712: a reader that treated an ASN.1 string as NUL-terminated read past the declared
  // length, or stopped short at an embedded NUL and compared a truncated name. The reader here
  // slices by the declared length, so an embedded NUL is one ordinary octet of the value: the
  // characters after it survive, and the string keeps the length the encoding declared. The NUL is
  // made at runtime rather than written as an escape, so this file stays pure ASCII.
  var nulText = "ab" + String.fromCharCode(0) + "cd";
  var nulRead = pki.asn1.read.string(pki.asn1.decode(b.utf8(nulText)));
  check("CVE-2021-3712 a string with an embedded NUL keeps its declared length", nulRead.length === nulText.length);
  check("CVE-2021-3712 the octets after the embedded NUL are not dropped", nulRead.charCodeAt(3) === 0x63 && nulRead.charCodeAt(4) === 0x64);
  check("CVE-2021-3712 the NUL is one octet of the value, not a terminator", nulRead.charCodeAt(2) === 0);
  // CONTROL: the same characters with no NUL read as the four they are, so the assertions above
  // are about the NUL and not about the reader mangling every string.
  // A UTF-8 decoder strips a leading U+FEFF unless told not to, which would make the decoded
  // value differ from the bytes that encoded it. For a name that is a defect with teeth: two
  // certificates carrying different subject bytes would decode to strings that compare equal.
  // X.690 gives U+FEFF no special meaning inside a UTF8String; it is one more character.
  var bom = String.fromCharCode(0xfeff);
  var leadingBom = bom + "ab";
  var leadingRead = pki.asn1.read.string(pki.asn1.decode(b.utf8(leadingBom)));
  check("a UTF8String beginning with U+FEFF keeps it", leadingRead.length === 3 && leadingRead.charCodeAt(0) === 0xfeff);
  check("and re-encodes to the bytes it was read from", b.utf8(leadingRead).equals(b.utf8(leadingBom)));
  check("so a value with a leading U+FEFF does not compare equal to the same value without one",
    leadingRead !== pki.asn1.read.string(pki.asn1.decode(b.utf8("ab"))));
  // CONTROL: the same three bytes anywhere but the front were never at risk.
  check("CONTROL: U+FEFF in the middle of a UTF8String is kept",
    pki.asn1.read.string(pki.asn1.decode(b.utf8("a" + bom + "b"))).charCodeAt(1) === 0xfeff);

  check("CVE-2021-3712 CONTROL: the same string without the NUL reads as four characters",
    pki.asn1.read.string(pki.asn1.decode(b.utf8("abcd"))) === "abcd");
  check("sequence nests + navigates", (function () {
    var der = b.sequence([b.integer(1n), b.oid("2.5.4.3"), b.utf8("x")]);
    var node = pki.asn1.decode(der);
    return node.tagNumber === pki.asn1.TAGS.SEQUENCE && node.children.length === 3 &&
      pki.asn1.read.oid(node.children[1]) === "2.5.4.3";
  })());
  check("time round-trips to the second", (function () {
    var d = new Date("2026-07-04T07:00:27.000Z");
    return pki.asn1.read.time(pki.asn1.decode(b.utcTime(d))).getTime() === d.getTime();
  })());
}

function testOidContent() {
  vectors.OID_CONTENT.forEach(function (t) {
    check("encodeOidContent " + t[0], hex(pki.asn1.encodeOidContent(t[0])) === t[1]);
    check("decodeOidContent " + t[1], pki.asn1.decodeOidContent(Buffer.from(t[1], "hex")) === t[0]);
  });

  // A Buffer accepts an own `length` property that differs from its real byte count, and this verb is
  // exported, so `buf` can be a caller's object. Indexing and `subarray` use the authoritative count, so a
  // shadowed length cannot redirect the bytes; what it can do is change the DECISION, and here the decision
  // IS the value. Read from `.length`, a buffer whose bytes encode 1.2.840.3 decoded as 1.2.840, handing
  // the caller an OID its own bytes do not encode while an OID selects an algorithm and an extension
  // decoder. The count is taken through the guard, which reads the prototype getter an own property cannot
  // shadow.
  var full = Buffer.from([0x2a, 0x86, 0x48, 0x03]);
  check("OID-SHADOW control: the honest four bytes decode to 1.2.840.3",
    pki.asn1.decodeOidContent(full) === "1.2.840.3");
  check("OID-SHADOW control: the honest three bytes decode to 1.2.840",
    pki.asn1.decodeOidContent(Buffer.from([0x2a, 0x86, 0x48])) === "1.2.840");
  var lying = Buffer.from([0x2a, 0x86, 0x48, 0x03]);
  Object.defineProperty(lying, "length", { value: 3 });
  check("OID-SHADOW the bytes decide the OID, not an own length property claiming fewer",
    lying.length === 3 && pki.asn1.decodeOidContent(lying) === "1.2.840.3");
  // And the other direction: a length claiming MORE must not read past the real bytes.
  var overclaim = Buffer.from([0x2a, 0x86, 0x48]);
  Object.defineProperty(overclaim, "length", { value: 8 });
  check("OID-SHADOW an own length claiming more bytes than exist does not read past them",
    pki.asn1.decodeOidContent(overclaim) === "1.2.840");
  // Taking the count authoritatively means taking it from a view whose BYTES are reachable by the same
  // thing. A DataView has a byteLength but no indexed elements, so measuring one and then indexing it read
  // undefined at every position, which bitwise coercion turns into zero: `2a 86 48 03` would decode as
  // 0.0.0.0.0. The input is normalized to a byte view first, which refuses a DataView by name rather than
  // decoding zeros from it.
  var full2 = Buffer.from([0x2a, 0x86, 0x48, 0x03]);
  check("OID-VIEW a DataView is refused by name, never decoded as zeros",
    code(function () {
      return pki.asn1.decodeOidContent(new DataView(full2.buffer, full2.byteOffset, full2.length));
    }) === "oid/bad-input");
  check("OID-VIEW control: a Uint8Array over the same bytes decodes to the same OID",
    pki.asn1.decodeOidContent(new Uint8Array([0x2a, 0x86, 0x48, 0x03])) === "1.2.840.3");
}

function testRejects() {
  // Indefinite length (BER, not DER): 30 80 ... 00 00.
  check("rejects indefinite length", code(function () { pki.asn1.decode(Buffer.from("30800000", "hex")); }) === "asn1/indefinite-length");
  // Non-minimal long-form length: 02 81 01 00 (should be 02 01 00).
  check("rejects non-minimal length", code(function () { pki.asn1.decode(Buffer.from("02810100", "hex")); }) === "asn1/non-minimal-length");
  /* UNIVERSAL tag 0 is reserved: X.690 sec. 8.1.5 gives the `00 00` octet pair one meaning, the
     terminator of an indefinite-length encoding, and this decoder refuses indefinite length outright.
     So a universal tag-0 element can never be a legitimate part of anything it accepts, and it was
     being handed back as an ordinary zero-length element instead. `guard.der.element` already refused
     the same node, so the rule was known in the tree and enforced only where a reader happened to
     route through that guard. It belongs at the TLV level, where every reader inherits it. */
  check("rejects a reserved universal tag-0 element inside a SEQUENCE",
    code(function () { pki.asn1.decode(Buffer.from("30020000", "hex")); }) === "asn1/reserved-tag");
  check("rejects a bare end-of-contents pair as a top-level value",
    code(function () { pki.asn1.decode(Buffer.from("0000", "hex")); }) === "asn1/reserved-tag");
  check("rejects it inside a SET as well",
    code(function () { pki.asn1.decode(Buffer.from("31020000", "hex")); }) === "asn1/reserved-tag");
  check("rejects it beside a legitimate element, wherever it sits",
    code(function () { pki.asn1.decode(Buffer.from("30040000" + "0500", "hex")); }) === "asn1/reserved-tag" &&
    code(function () { pki.asn1.decode(Buffer.from("30040500" + "0000", "hex")); }) === "asn1/reserved-tag");
  /* The rule is UNIVERSAL-class only. A context-specific [0] is how most of X.509 and CMS write an
     optional field, so a rule that caught tag 0 in every class would refuse nearly every structure
     this toolkit parses. These two controls are what separate the reserved encoding from the ordinary
     one, and a fix that refuses either of them is refusing the wrong thing. */
  check("CONTROL a context-specific [0] is untouched, bare and nested, zero-length and carrying a value",
    code(function () { pki.asn1.decode(Buffer.from("a000", "hex")); }) === "NO-THROW" &&
    code(function () { pki.asn1.decode(Buffer.from("30028000", "hex")); }) === "NO-THROW" &&
    code(function () { pki.asn1.decode(Buffer.from("a0020500", "hex")); }) === "NO-THROW");
  check("CONTROL a SEQUENCE carrying a NULL still decodes",
    code(function () { pki.asn1.decode(Buffer.from("30020500", "hex")); }) === "NO-THROW");
  /* The other tags X.680 RESERVES, read off its own assignment table rather than off this codec's
     reader list. Table 1 of X.680 (02/2021) clause 8.4 reads, verbatim: "UNIVERSAL 0  Reserved for
     use by the encoding rules", "UNIVERSAL 15  Reserved for future editions of this Recommendation |
     International Standard", and "UNIVERSAL 37-...  Reserved for addenda to this Recommendation |
     International Standard". No ASN.1 type is assigned to any of them, so no DER encoding of any
     type uses one, and a decoder that hands one back has invented an element.

     The distinction the table forces is the whole point: the reader list is what this codec has
     READERS for, which is a smaller set than what X.680 ASSIGNS. ObjectDescriptor (7), REAL (9),
     RELATIVE-OID (13), TIME (14), VideotexString (21), GraphicString (25) and GeneralString (27)
     are all assigned and all absent from the reader list, and each can legitimately arrive inside an
     opaque ANY. Refusing "every tag we have no reader for" would refuse those, which is the worse
     error, so the rule is the table's reserved rows and nothing else. */
  function longFormTag(n) {
    var parts = [], v = n;
    do { parts.unshift(v & 0x7f); v = v >>> 7; } while (v > 0);
    for (var i = 0; i < parts.length - 1; i++) parts[i] |= 0x80;
    return Buffer.from([0x1f].concat(parts).concat([0x00]));
  }
  check("rejects universal tag 15, which X.680 Table 1 reserves for future editions",
    code(function () { pki.asn1.decode(Buffer.from("0f00", "hex")); }) === "asn1/reserved-tag" &&
    code(function () { pki.asn1.decode(Buffer.from("0f0100", "hex")); }) === "asn1/reserved-tag");
  check("and inside a SEQUENCE and a SET, wherever it sits",
    code(function () { pki.asn1.decode(Buffer.from("30020f00", "hex")); }) === "asn1/reserved-tag" &&
    code(function () { pki.asn1.decode(Buffer.from("31020f00", "hex")); }) === "asn1/reserved-tag" &&
    code(function () { pki.asn1.decode(Buffer.from("30040500" + "0f00", "hex")); }) === "asn1/reserved-tag");
  var addendaRefused = [], addendaCodes = [];
  [37, 38, 40, 99, 128, 1000].forEach(function (n) {
    var got = code(function () { pki.asn1.decode(longFormTag(n)); });
    if (got !== "asn1/reserved-tag") addendaRefused.push(n + ":" + got);
    addendaCodes.push(got);
  });
  check("rejects every universal tag from 37 up, which the table reserves for addenda (" +
    (addendaRefused.join(",") || "all refused") + ")", addendaRefused.length === 0);
  /* The controls are the assigned tags, and they are what a fix aimed at the reserved rows must not
     touch: the four long-form time types and the two IRI types the table assigns at 31 to 36, and
     the seven assigned types this codec carries no reader for. */
  var assignedAdmitted = [];
  [31, 32, 33, 34, 35, 36].forEach(function (n) {
    if (code(function () { pki.asn1.decode(longFormTag(n)); }) !== "NO-THROW") assignedAdmitted.push(n);
  });
  check("CONTROL universal 31 to 36 are assigned (DATE, TIME-OF-DAY, DATE-TIME, DURATION and the two " +
    "IRI types) and still decode (" + (assignedAdmitted.join(",") || "all admitted") + ")",
    assignedAdmitted.length === 0);
  var readerlessAdmitted = [];
  [7, 9, 13, 14, 21, 25, 27].forEach(function (n) {
    if (code(function () { pki.asn1.decode(Buffer.from([n, 0x00])); }) !== "NO-THROW") readerlessAdmitted.push(n);
  });
  check("CONTROL the assigned types this codec has no reader for still decode, since one can arrive " +
    "inside an ANY (" + (readerlessAdmitted.join(",") || "all admitted") + ")",
    readerlessAdmitted.length === 0);
  /* The predicate the door asks, driven by name: one table decides, so a reader that wants to know
     before it tries gets the same answer the decoder gives. The four values below are the ones the
     documented examples claim. */
  check("pki.asn1.reservedUniversalTag answers for the two reserved rows",
    pki.asn1.reservedUniversalTag(15) === true &&
    pki.asn1.reservedUniversalTag(37) === true &&
    pki.asn1.reservedUniversalTag(99) === true);
  check("pki.asn1.reservedUniversalTag answers false for an assigned type, reader or no reader",
    pki.asn1.reservedUniversalTag(9) === false &&
    pki.asn1.reservedUniversalTag(31) === false &&
    pki.asn1.reservedUniversalTag(1) === false &&
    pki.asn1.reservedUniversalTag(36) === false);
  /* Tag 0 is the table's third reserved row, so the predicate says so. The door keeps a separate
     branch for it ahead of the general one, because its refusal cites the end-of-contents encoding
     X.690 sec. 8.1.5 gives that octet pair, which is the useful thing to report; the ANSWER to "is
     it reserved" is the same from either place. */
  check("tag 0 is reserved too, and the door still reports it as the end-of-contents encoding",
    pki.asn1.reservedUniversalTag(0) === true &&
    code(function () { pki.asn1.decode(Buffer.from("0000", "hex")); }) === "asn1/reserved-tag" &&
    msg(function () { pki.asn1.decode(Buffer.from("0000", "hex")); }).indexOf("end-of-contents") !== -1 &&
    msg(function () { pki.asn1.decode(Buffer.from("0f00", "hex")); }).indexOf("X.680 Table 1") !== -1);
  /* The size bound on a multi-octet tag is a different rule and fires first, so a tag far above the
     reserved range is refused for being unreadable rather than for being reserved. Both are
     refusals; the vector pins WHICH, so the boundary between the two rules stays visible. */
  check("an over-large multi-octet tag is refused by the size rule, ahead of the reserved rule",
    code(function () { pki.asn1.decode(Buffer.from("1f8180808000", "hex")); }) === "asn1/tag-too-large");
  /* A value that is not a tag number does not have the property, which is how the other two public
     predicates in this toolkit answer: `pki.asn1.isPrintableString(42)` and
     `pki.oid.isDottedDecimal(42)` both return false rather than throwing or coercing. `37.5` and
     `Infinity` sit inside the reserved RANGE while being no tag at all, so a range test alone calls
     them reserved. */
  var notTagNumbers = [37.5, Infinity, -Infinity, NaN, -1, "15", "37", null, undefined, {}, []];
  var misread = [];
  notTagNumbers.forEach(function (v) {
    if (pki.asn1.reservedUniversalTag(v) !== false) misread.push(String(v));
  });
  check("pki.asn1.reservedUniversalTag answers false for a value that is no tag number (" +
    (misread.join(",") || "all false") + ")", misread.length === 0);
  /* And it reaches no further than its own type check: a comparison against a caller's object runs
     that object's `valueOf`, which is caller code executing inside a predicate. The type check comes
     first precisely so the comparison never sees a value that could run any. */
  var valueOfRan = false;
  var coercer = { valueOf: function () { valueOfRan = true; return 40; } };
  var coercedAnswer = pki.asn1.reservedUniversalTag(coercer);
  check("and it never coerces a caller value to get the answer",
    coercedAnswer === false && valueOfRan === false);
  check("CONTROL the tag numbers a decoder actually reads still answer as they did",
    pki.asn1.reservedUniversalTag(0) === true && pki.asn1.reservedUniversalTag(15) === true &&
    pki.asn1.reservedUniversalTag(37) === true && pki.asn1.reservedUniversalTag(1) === false &&
    pki.asn1.reservedUniversalTag(36) === false);
  // Non-minimal INTEGER: 02 02 00 01 (leading zero not needed).
  check("rejects non-minimal integer", code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from("02020001", "hex"))); }) === "asn1/non-minimal-integer");
  // Non-minimal NEGATIVE INTEGER: 02 02 FF 80 -- a leading 0xFF is redundant when the next
  // octet's high bit is already set (-128 is minimally 02 01 80). X.690 sec. 8.3.2.
  check("rejects non-minimal negative integer", code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from("0202ff80", "hex"))); }) === "asn1/non-minimal-integer");
  // CVE-2016-2108: an ASN.1 reader that accepted a negative-zero or otherwise redundant INTEGER
  // wrote a different encoding back out, and the two lengths disagreed. The class needs all three
  // of: no redundant leading octet (above), no zero-content INTEGER, no all-zero multi-octet
  // encoding, and a re-encode that reproduces the input byte for byte.
  check("CVE-2016-2108 rejects an INTEGER with no content octets",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from("0200", "hex"))); }) === "asn1/bad-integer");
  check("CVE-2016-2108 rejects an all-zero INTEGER encoding (negative zero)",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from("02020000", "hex"))); }) === "asn1/non-minimal-integer");
  // CONTROLS: the shapes that only LOOK like the refused ones are read, and each re-encodes to
  // the bytes it came from, so nothing above is refusing valid input.
  ["020100", "020101", "020180", "0201ff", "0202ff7f", "02028000"].forEach(function (hex) {
    var input = Buffer.from(hex, "hex");
    var value = pki.asn1.read.integer(pki.asn1.decode(input));
    check("CVE-2016-2108 CONTROL " + hex + " reads and re-encodes to itself", pki.asn1.build.integer(value).equals(input));
  });
  // read.integer is strict on the tag: ENUMERATED shares INTEGER's content
  // encoding but is a distinct universal type, so an INTEGER-pinned field encoded
  // as ENUMERATED (and vice-versa) is a tag mismatch, never silently coerced.
  check("read.integer rejects an ENUMERATED node", code(function () { pki.asn1.read.integer(pki.asn1.decode(pki.asn1.build.enumerated(0n))); }) === "asn1/unexpected-tag");
  check("read.enumerated rejects an INTEGER node", code(function () { pki.asn1.read.enumerated(pki.asn1.decode(pki.asn1.build.integer(0n))); }) === "asn1/unexpected-tag");
  // read.enumerated shares INTEGER's content rules (non-minimal encoding refused).
  check("read.enumerated rejects non-minimal content", code(function () { pki.asn1.read.enumerated(pki.asn1.decode(Buffer.from("0a020001", "hex"))); }) === "asn1/non-minimal-integer");
  // Truncated: declares 5 content octets, buffer has 1.
  check("rejects truncated content", code(function () { pki.asn1.decode(Buffer.from("040501", "hex")); }) === "asn1/truncated");
  // Trailing bytes after the top-level value.
  check("rejects trailing bytes", code(function () { pki.asn1.decode(Buffer.from("050000", "hex")); }) === "asn1/trailing-bytes");
  // DER BOOLEAN must be 0x00 / 0xFF.
  check("rejects non-canonical boolean", code(function () { pki.asn1.read.boolean(pki.asn1.decode(Buffer.from("010101", "hex"))); }) === "asn1/bad-boolean");
  // Depth cap.
  check("enforces depth cap", code(function () {
    var d = pki.asn1.build.integer(1n);
    for (var i = 0; i < 5; i++) d = pki.asn1.build.sequence([d]);
    pki.asn1.decode(d, { maxDepth: 2 });
  }) === "asn1/too-deep");
  // CVE-2025-66031: node-forge's asn1.fromDer recursed once per nesting level, so a deeply nested
  // TLV exhausted the V8 stack before any cap could apply. Two properties together answer for it:
  // the DEFAULT cap refuses (not one a caller passed), and the walk is iterative, so a nesting
  // depth far past what a stack survives still produces a typed error rather than a RangeError.
  function nest(levels) {
    var d = pki.asn1.build.integer(1n);
    for (var i = 0; i < levels; i++) d = pki.asn1.build.sequence([d]);
    return d;
  }
  var DEPTH_CAP = pki.C.LIMITS.DER_MAX_DEPTH;
  check("CVE-2025-66031 CONTROL: nesting one level inside the default cap decodes",
    pki.asn1.decode(nest(DEPTH_CAP - 1)) !== null);
  check("CVE-2025-66031 the default depth cap refuses one level past it, with no caller option",
    code(function () { pki.asn1.decode(nest(DEPTH_CAP + 1)); }) === "asn1/too-deep");
  var bomb = nest(100000);
  check("CVE-2025-66031 100000 levels is a typed refusal, not a stack overflow",
    code(function () { pki.asn1.decode(bomb); }) === "asn1/too-deep");
  // A format door reports a depth refusal as the resource verdict it is, distinct from the
  // malformed-input verdict, so a caller can tell "raise the cap" from "these bytes are wrong".
  check("CVE-2025-66031 the same bytes through a format door are a typed resource refusal",
    code(function () { pki.schema.x509.parse(bomb); }) === "x509/too-large");
  check("CVE-2025-66031 and that is not the malformed-input verdict",
    code(function () { pki.schema.x509.parse(Buffer.from("3003020101ff", "hex")); }) === "x509/bad-der");
  check("CVE-2025-66031 and through the format detector",
    code(function () { pki.schema.parse(bomb); }) !== "NO-THROW");
  // Size cap.
  check("enforces size cap", code(function () { pki.asn1.decode(pki.asn1.build.octetString(Buffer.alloc(100)), { maxBytes: 10 }); }) === "asn1/too-large");
  // Item cap: a dense run of tiny TLVs fans a small input into a huge eager node
  // tree; the decoder ticks a counter per node and fails closed at the cap.
  check("enforces item cap", code(function () {
    var nulls = [];
    for (var i = 0; i < 201; i++) nulls.push(pki.asn1.build.nullValue());
    pki.asn1.decode(pki.asn1.build.sequence(nulls), { maxItems: 100 });
  }) === "asn1/too-many-items");
  check("item cap admits a small tree", (function () {
    var d = pki.asn1.decode(pki.asn1.build.sequence([pki.asn1.build.nullValue(), pki.asn1.build.nullValue()]), { maxItems: 100 });
    return d.children.length === 2;
  })());
  check("maxItems config-time rejects a bad value", code(function () { pki.asn1.decode(pki.asn1.build.nullValue(), { maxItems: 1.5 }); }) !== "NO-THROW");
  // OID first-arc bound.
  check("rejects OID first arc > 2", code(function () { pki.asn1.encodeOidContent("3.1.1"); }) === "oid/bad-arc");
  // A leading-zero arc encodes to a DIFFERENT OID ("2.05.29.15" -> 2.5.29.15):
  // the encoder must reject it as non-canonical, agreeing with oid.name (the
  // string and DER forms of an OID must not disagree across the toolkit).
  check("rejects OID leading-zero arc", code(function () { pki.asn1.encodeOidContent("2.05.29.15"); }) === "oid/bad-input");
}

function testIntegerAndOidCaps() {
  var TAGS = pki.asn1.TAGS;
  // quadratic-BigInt DoS: an over-cap INTEGER is refused before
  // the BigInt magnitude is built. DER_MAX_INTEGER_BYTES is 16384; any
  // longer content (a hostile length prefix) must be rejected up front.
  var bigIntDer = pki.asn1.encode(0x00, false, TAGS.INTEGER, Buffer.alloc(20000, 0x01));
  check("over-cap INTEGER throws integer-too-large",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(bigIntDer)); }) === "asn1/integer-too-large");
  // A positive INTEGER at the magnitude cap with its top bit set carries a
  // leading 0x00 DER sign octet, so its content is cap+1 bytes — that must
  // parse (an RSA-131072 modulus is exactly this shape), while cap+2 is over.
  var cap = pki.C.LIMITS.DER_MAX_INTEGER_BYTES;
  var signPad = Buffer.concat([Buffer.from([0x00, 0x80]), Buffer.alloc(cap - 1, 0xAB)]); // cap+1 content bytes
  check("INTEGER at magnitude cap + DER sign pad parses",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.INTEGER, signPad))); }) === "NO-THROW");
  var overPad = Buffer.concat([Buffer.from([0x00, 0x80]), Buffer.alloc(cap, 0xAB)]); // cap+2 content bytes
  check("INTEGER beyond cap + sign pad is rejected",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.INTEGER, overPad))); }) === "asn1/integer-too-large");
  // A single OID sub-identifier whose continuation run blows the cap
  // (OID_MAX_SUBIDENTIFIER_BYTES is 16); 0x81 keeps the continuation bit
  // set, so this is one never-terminating sub-identifier.
  check("over-cap OID sub-identifier throws subidentifier-too-large",
    code(function () { pki.asn1.decodeOidContent(Buffer.alloc(64, 0x81)); }) === "oid/subidentifier-too-large");
  // The sub-identifier cap bounds each arc's LENGTH. The arc COUNT needs its own bound:
  // every byte below 0x80 terminates an arc, so N content bytes of 0x01 decode as N+1
  // arcs, each costing a BigInt and a decimal string. Without a count cap an OID inside
  // the 16 MiB DER bound decodes to hundreds of megabytes of heap.
  var arcCap = pki.C.LIMITS.OID_MAX_SUBIDENTIFIERS;
  check("OID sub-identifier count has a cap", typeof arcCap === "number" && arcCap > 11);
  check("OID at the sub-identifier count cap decodes",
    code(function () { pki.asn1.decodeOidContent(Buffer.alloc(arcCap, 0x01)); }) === "NO-THROW");
  check("OID one arc beyond the count cap throws too-many-subidentifiers",
    code(function () { pki.asn1.decodeOidContent(Buffer.alloc(arcCap + 1, 0x01)); }) === "oid/too-many-subidentifiers");
  // Encode is bounded to the same count, so a value the decoder refuses cannot be produced.
  check("encodeOidContent refuses more sub-identifiers than the decoder accepts", (function () {
    var arcs = ["2", "25"];
    for (var i = 0; i < arcCap; i++) arcs.push("1");
    return code(function () { pki.asn1.encodeOidContent(arcs.join(".")); }) === "oid/too-many-subidentifiers";
  })());
  check("encodeOidContent still accepts an OID at the cap", (function () {
    var arcs = ["2", "25"];
    for (var i = 0; i < arcCap - 2; i++) arcs.push("1");
    return code(function () { pki.asn1.encodeOidContent(arcs.join(".")); }) === "NO-THROW";
  })());
  // The bound lives in the canonical-OID guard, not beside the encoder, so the guard's
  // acceptance implies the encoder's. A count check placed only in encodeOidContent made
  // the encoder stricter than the guard, which the guard-encoding fuzz target caught as
  // "encodeOidContent rejected a guard-accepted OID".
  check("the guard refuses what the encoder refuses, under its own code", (function () {
    var arcs = ["2", "25"];
    for (var i = 0; i < arcCap; i++) arcs.push("1");
    var dotted = arcs.join(".");
    var guardCode = code(function () {
      guard.identifier.assertCanonicalOid(dotted, function (c, m) { return new pki.errors.OidError(c, m); },
        "oid/bad-input", "OID", "oid/bad-arc", "oid/too-many-subidentifiers");
    });
    return guardCode === code(function () { pki.asn1.encodeOidContent(dotted); });
  })());
  // The root-arc bound keeps its own distinct code rather than the count's.
  check("an out-of-range root arc still reports oid/bad-arc",
    code(function () { pki.asn1.encodeOidContent("3.1.1"); }) === "oid/bad-arc");
  check("a 400k-arc OID is refused rather than decoded",
    code(function () { pki.asn1.decodeOidContent(Buffer.alloc(400000, 0x01)); }) === "oid/too-many-subidentifiers");
  // The typed leaf reader inherits the bound, so no format parser can route around it.
  check("asn1.read.oid inherits the sub-identifier count cap",
    code(function () {
      pki.asn1.read.oid(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.OBJECT_IDENTIFIER, Buffer.alloc(400000, 0x01))));
    }) === "oid/too-many-subidentifiers");
  // In-cap values still round-trip (defense-in-depth must not reject valid DER).
  check("in-cap INTEGER round-trips", (function () {
    var big = 0n;
    for (var i = 0; i < 100; i++) big = (big << 8n) | 0x7Fn;
    return pki.asn1.read.integer(pki.asn1.decode(pki.asn1.build.integer(big))) === big;
  })());
  check("in-cap OID round-trips", pki.asn1.decodeOidContent(pki.asn1.encodeOidContent("2.16.840.1.101.3.4.2.1")) === "2.16.840.1.101.3.4.2.1");
  // A 128-bit UUID-based OID arc (X.667, e.g. 2.25.<uuid>) encodes as 19
  // base-128 bytes — the sub-identifier cap must admit it, not reject a
  // legitimate UUID OID as hostile.
  var uuidOid = "2.25.340282366920938463463374607431768211455"; // 2.25.(2^128 - 1)
  check("128-bit UUID OID arc round-trips",
    pki.asn1.read.oid(pki.asn1.decode(pki.asn1.build.oid(uuidOid))) === uuidOid);
}

function testTimeOutOfRange() {
  var TAGS = pki.asn1.TAGS;
  function readGen(s) { return pki.asn1.read.time(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.GENERALIZED_TIME, Buffer.from(s, "latin1")))); }
  function readUtc(s) { return pki.asn1.read.time(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.UTC_TIME, Buffer.from(s, "latin1")))); }
  // Date.UTC silently rolls over; every component must round-trip.
  ["20250230000000Z", "20251301000000Z", "20250101250000Z", "20250100000000Z"].forEach(function (s) {
    check("GeneralizedTime " + s + " throws bad-time", code(function () { readGen(s); }) === "asn1/bad-time");
  });
  ["250230000000Z", "250101250000Z"].forEach(function (s) {
    check("UTCTime " + s + " throws bad-time", code(function () { readUtc(s); }) === "asn1/bad-time");
  });
  // A valid time still parses.
  check("valid GeneralizedTime parses", readGen("20260704070027Z").getTime() === Date.UTC(2026, 6, 4, 7, 0, 27));
  check("valid UTCTime parses", readUtc("260704070027Z").getTime() === Date.UTC(2026, 6, 4, 7, 0, 27));
  // A GeneralizedTime year below 100 keeps its literal century — the
  // Date.UTC()/new Date() constructors remap 0..99 to 1900..1999, which
  // would corrupt "0099" to 1999. setUTCFullYear takes the year literally.
  check("GeneralizedTime year 0099 stays year 99", readGen("00990704000000Z").getUTCFullYear() === 99);
  check("GeneralizedTime year 0050 stays year 50", readGen("00500101000000Z").getUTCFullYear() === 50);
}

function testFractionalTimeAndImplicitInteger() {
  var b = pki.asn1.build, TAGS = pki.asn1.TAGS;
  function readGen(s, opts) { return pki.asn1.read.time(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.GENERALIZED_TIME, Buffer.from(s, "latin1"))), opts); }
  function frac(s) { return readGen(s, { allowFractional: true }); }
  // Default (strict) read.time rejects a fractional GeneralizedTime — the RFC 5280
  // certificate/CRL Validity profile (§4.1.2.5.2) forbids fractional seconds.
  check("default read.time rejects fractional", code(function () { readGen("20260705120000.5Z"); }) === "asn1/bad-generalizedtime");
  // With allowFractional (RFC 3161 / X.690 §11.7) the fractional profile is accepted,
  // surfaced at ms precision.
  check("allowFractional .5Z -> 500ms", frac("20260705120000.5Z").getUTCMilliseconds() === 500);
  check("allowFractional .34Z -> 340ms", frac("20260705120000.34Z").getUTCMilliseconds() === 340);
  check("allowFractional trailing-zero .500Z rejected", code(function () { frac("20260705120000.500Z"); }) === "asn1/bad-generalizedtime");
  // X.690 §11.7 caps the fraction length at nothing; RFC 3161 §2.4.2's own example is
  // 5 fraction digits — accept any length (the Date is ms-precision; the raw bytes
  // carry the exact fraction losslessly).
  check("allowFractional >3-digit .1234Z accepted (ms Date)", frac("20260705120000.1234Z").getUTCMilliseconds() === 123);
  check("allowFractional RFC 3161 example .34352Z accepted", frac("19990609001326.34352Z").getUTCMilliseconds() === 343);
  check("allowFractional empty .Z rejected", code(function () { frac("20260705120000.Z"); }) === "asn1/bad-generalizedtime");
  check("allowFractional comma ,5Z rejected", code(function () { frac("20260705120000,5Z"); }) === "asn1/bad-generalizedtime");
  check("allowFractional no seconds rejected", code(function () { frac("202607051200Z"); }) === "asn1/bad-generalizedtime");
  check("allowFractional no Z rejected", code(function () { frac("20260705120000"); }) === "asn1/bad-generalizedtime");
  // read.integerImplicit — [tag] IMPLICIT INTEGER (the RFC 3161 Accuracy millis/micros shape).
  function ii(tag, n) { return pki.asn1.decode(b.contextPrimitive(tag, b.integer(BigInt(n)).slice(2))); }
  check("read.integerImplicit reads a [0] IMPLICIT INTEGER", pki.asn1.read.integerImplicit(ii(0, 999), 0) === 999n);
  check("read.integerImplicit rejects a universal INTEGER", code(function () { pki.asn1.read.integerImplicit(pki.asn1.decode(b.integer(5n)), 0); }) === "asn1/unexpected-tag");
  check("read.integerImplicit rejects the wrong context tag", code(function () { pki.asn1.read.integerImplicit(ii(1, 5), 0); }) === "asn1/unexpected-tag");
  check("read.integerImplicit rejects a constructed [0]", code(function () { pki.asn1.read.integerImplicit(pki.asn1.decode(b.contextConstructed(0, b.integer(5n))), 0); }) === "asn1/expected-primitive");
  check("read.integerImplicit enforces minimal INTEGER", code(function () { pki.asn1.read.integerImplicit(pki.asn1.decode(b.contextPrimitive(0, Buffer.from([0x00, 0x05]))), 0); }) === "asn1/non-minimal-integer");
}

function testBitStringUnusedBits() {
  var TAGS = pki.asn1.TAGS;
  // DER requires the declared unused low bits to be zero.
  var der = pki.asn1.encode(0x00, false, TAGS.BIT_STRING, Buffer.from([0x03, 0xFF]));
  check("BIT STRING with non-zero unused bits throws bad-bit-string",
    code(function () { pki.asn1.read.bitString(pki.asn1.decode(der)); }) === "asn1/bad-bit-string");
  // Canonical body still decodes (0xF8 = low 3 bits zero).
  var ok = pki.asn1.encode(0x00, false, TAGS.BIT_STRING, Buffer.from([0x03, 0xF8]));
  check("BIT STRING with zero unused bits decodes", pki.asn1.read.bitString(pki.asn1.decode(ok)).unusedBits === 3);
  // build.bitString rejects a caller tail whose unused bits are non-zero.
  check("build.bitString rejects non-zero unused tail",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xFF]), 3); }) === "asn1/bad-bit-string");
  check("build.bitString accepts a canonical tail",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xF8]), 3); }) === "NO-THROW");
  // X.690 8.6.2.3 — an empty BIT STRING has no content octets, so it must
  // declare zero unused bits; the encoder must not emit unused bits over nothing.
  check("build.bitString rejects empty body with unused bits",
    code(function () { pki.asn1.build.bitString(Buffer.alloc(0), 3); }) === "asn1/bad-bit-string");
  check("build.bitString accepts empty body with zero unused bits",
    code(function () { pki.asn1.build.bitString(Buffer.alloc(0), 0); }) === "NO-THROW");
  // A fractional / non-finite unusedBits would be silently bit-truncated into a
  // DIFFERENT count when written into the leading octet — reject it like the
  // other numeric builder inputs (encodeLength, the tag number).
  check("build.bitString rejects a fractional unusedBits",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xA0]), 3.5); }) === "asn1/bad-bit-string");
  check("build.bitString rejects a NaN unusedBits",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xA0]), NaN); }) === "asn1/bad-bit-string");
  check("build.bitString rejects an unusedBits above 7",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xA0]), 8); }) === "asn1/bad-bit-string");
  check("build.bitString still defaults an omitted unusedBits to 0",
    code(function () { pki.asn1.build.bitString(Buffer.from([0xA0])); }) === "NO-THROW");
}

function testUniversalStringScalarRange() {
  var TAGS = pki.asn1.TAGS;
  // scalar value out of range must be a typed Asn1Error, not a bare RangeError.
  var der = pki.asn1.encode(0x00, false, TAGS.UNIVERSAL_STRING, Buffer.from([0xFF, 0x00, 0x00, 0x00]));
  check("UniversalString code point out of range throws bad-universal-string",
    code(function () { pki.asn1.read.string(pki.asn1.decode(der)); }) === "asn1/bad-universal-string");
  // Lone surrogate in UniversalString.
  var sur = pki.asn1.encode(0x00, false, TAGS.UNIVERSAL_STRING, Buffer.from([0x00, 0x00, 0xD8, 0x00]));
  check("UniversalString lone surrogate throws bad-universal-string",
    code(function () { pki.asn1.read.string(pki.asn1.decode(sur)); }) === "asn1/bad-universal-string");
  // Lone surrogate in BMPString.
  var bmp = pki.asn1.encode(0x00, false, TAGS.BMP_STRING, Buffer.from([0xD8, 0x00]));
  check("BMPString lone surrogate throws bad-bmp-string",
    code(function () { pki.asn1.read.string(pki.asn1.decode(bmp)); }) === "asn1/bad-bmp-string");
  // A valid UniversalString still decodes.
  var good = pki.asn1.encode(0x00, false, TAGS.UNIVERSAL_STRING, Buffer.from([0x00, 0x00, 0x00, 0x41]));
  check("valid UniversalString decodes", pki.asn1.read.string(pki.asn1.decode(good)) === "A");

  // NumericString (X.680 sec. 41) permits ONLY the digits and SPACE -- it carries the X.520 syntax of the
  // x121Address / internationalISDNNumber attributes, so it reads, and strictly: anything else is not a
  // valid encoding of the type.
  function numeric(s) { return pki.asn1.encode(0x00, false, TAGS.NUMERIC_STRING, Buffer.from(s, "latin1")); }
  check("valid NumericString decodes", pki.asn1.read.numericString(pki.asn1.decode(numeric("123 456"))) === "123 456");
  check("an empty NumericString decodes", pki.asn1.read.numericString(pki.asn1.decode(numeric(""))) === "");
  check("a NumericString outside the digits-and-space set -> asn1/bad-numeric-string",
    code(function () { pki.asn1.read.numericString(pki.asn1.decode(numeric("12@4"))); }) === "asn1/bad-numeric-string");
  check("a NumericString with a letter -> asn1/bad-numeric-string",
    code(function () { pki.asn1.read.numericString(pki.asn1.decode(numeric("12A"))); }) === "asn1/bad-numeric-string");
  check("read.numericString refuses a non-NumericString node", code(function () { pki.asn1.read.numericString(pki.asn1.decode(pki.asn1.build.printable("12"))); }) === "asn1/unexpected-tag");
  // NumericString is read ONLY through its own reader. read.string covers the DirectoryString-family types that
  // RFC 5280 sec. 7.1 name comparison folds together; admitting NumericString there would put a NumericString
  // attribute into the SAME distinguished-name identity class as a PrintableString/UTF8String one.
  check("read.string does NOT accept a NumericString (it is not a DirectoryString type)",
    code(function () { pki.asn1.read.string(pki.asn1.decode(numeric("123"))); }) === "asn1/expected-string");
  // NumericString has no DER constructed form (it is a primitive universal type).
  check("a constructed NumericString -> asn1/constructed-primitive-type",
    code(function () { pki.asn1.decode(Buffer.from([0x32, 0x03, 0x12, 0x01, 0x31])); }) === "asn1/constructed-primitive-type");
}

function testUtcTimeYearRange() {
  var b = pki.asn1.build;
  // RFC 5280 §4.1.2.5.1 restricts UTCTime to 1950..2049; a year
  // outside that wraps to the wrong century (2050 -> "50" -> decodes 1950).
  check("build.utcTime year 2050 throws bad-utctime",
    code(function () { b.utcTime(new Date(Date.UTC(2050, 0, 1))); }) === "asn1/bad-utctime");
  check("build.utcTime year 1949 throws bad-utctime",
    code(function () { b.utcTime(new Date(Date.UTC(1949, 11, 31))); }) === "asn1/bad-utctime");
  // A 2026 date still round-trips through UTCTime.
  check("build.utcTime year 2026 round-trips", (function () {
    var d = new Date(Date.UTC(2026, 6, 4, 7, 0, 27));
    return pki.asn1.read.time(pki.asn1.decode(b.utcTime(d))).getTime() === d.getTime();
  })());
}

function testGeneralizedTimeYearPad() {
  var b = pki.asn1.build;
  // a GeneralizedTime year below 1000 must zero-pad to 4 digits, or
  // it emits 12-14 char content that read.time rejects.
  check("build.generalizedTime year 99 round-trips to 99", (function () {
    // No try/catch: a regression that makes read.time reject the year-99 value
    // should surface that error here, not be swallowed into a bare `false`.
    var d = new Date(0); d.setUTCFullYear(99, 0, 1); d.setUTCHours(0, 0, 0, 0);
    return pki.asn1.read.time(pki.asn1.decode(b.generalizedTime(d))).getUTCFullYear() === 99;
  })());
  check("build.generalizedTime year 99 emits a 4-digit year", (function () {
    var d = new Date(0); d.setUTCFullYear(99, 0, 1); d.setUTCHours(0, 0, 0, 0);
    return pki.asn1.decode(b.generalizedTime(d)).content.toString("latin1") === "00990101000000Z";
  })());
  check("build.generalizedTime year 10000 throws bad-generalizedtime", (function () {
    var d = new Date(0); d.setUTCFullYear(10000, 0, 1); d.setUTCHours(0, 0, 0, 0);
    return code(function () { b.generalizedTime(d); }) === "asn1/bad-generalizedtime";
  })());
  // The fractional form (RFC 3161 sec. 2.4.2, X.690 DER): milliseconds after a point, trailing
  // zeros and an empty fraction omitted; the default form still truncates to the second.
  function gtStr(date, opts) { return pki.asn1.decode(b.generalizedTime(date, opts)).content.toString("latin1"); }
  check("build.generalizedTime fractional: 500 ms -> .5", gtStr(new Date("2026-06-01T12:00:00.500Z"), { fractional: true }) === "20260601120000.5Z");
  check("build.generalizedTime fractional: 120 ms -> .12 (trailing zero omitted)", gtStr(new Date("2026-06-01T12:00:00.120Z"), { fractional: true }) === "20260601120000.12Z");
  check("build.generalizedTime fractional: 1 ms -> .001", gtStr(new Date("2026-06-01T12:00:00.001Z"), { fractional: true }) === "20260601120000.001Z");
  check("build.generalizedTime fractional: 0 ms -> no point", gtStr(new Date("2026-06-01T12:00:00.000Z"), { fractional: true }) === "20260601120000Z");
  check("build.generalizedTime default form truncates 500 ms", gtStr(new Date("2026-06-01T12:00:00.500Z")) === "20260601120000Z");
  check("a fractional GeneralizedTime reads back with its milliseconds under allowFractional",
    pki.asn1.read.time(pki.asn1.decode(b.generalizedTime(new Date("2026-06-01T12:00:00.120Z"), { fractional: true })), { allowFractional: true }).getTime() === new Date("2026-06-01T12:00:00.120Z").getTime());
  check("build.generalizedTime refuses an unknown option", code(function () { b.generalizedTime(new Date(0), { fraction: true }); }) === "asn1/bad-generalizedtime");
  check("build.generalizedTime refuses options that are not an object", code(function () { b.generalizedTime(new Date(0), "fractional"); }) === "asn1/bad-generalizedtime");
  check("build.generalizedTime refuses a fractional flag that is not a boolean", code(function () { b.generalizedTime(new Date(0), { fractional: 1 }); }) === "asn1/bad-generalizedtime");
  check("build.generalizedTime with null options is the default form", gtStr(new Date("2026-06-01T12:00:00.500Z"), null) === "20260601120000Z");
  // The option is read once: an accessor answering true to the checks and false to the encoder
  // cannot pass validation as one value and encode as another.
  var reads = 0, flipping = {};
  Object.defineProperty(flipping, "fractional", { enumerable: true, get: function () { reads++; return reads < 3; } });
  check("build.generalizedTime reads fractional once and encodes what it validated", gtStr(new Date("2026-06-01T12:00:00.500Z"), flipping) === "20260601120000.5Z" && reads === 1);
  // The fields are read from the Date's own instant through the captured Date.prototype getters,
  // not through methods the object carries: an override on the instance changes nothing encoded.
  var lying = new Date("2026-06-01T12:00:00.123Z");
  lying.getUTCMilliseconds = function () { return 900; };
  lying.getUTCSeconds = function () { return 59; };
  lying.getUTCFullYear = function () { return 1999; };
  check("build.generalizedTime encodes the instant, not the instance's overridden getters", gtStr(lying, { fractional: true }) === "20260601120000.123Z");
  check("build.utcTime encodes the instant, not the instance's overridden getters", pki.asn1.decode(b.utcTime(lying)).content.toString("latin1") === "260601120000Z");
  // A Date.prototype accessor replaced after the codec loaded does not reach the reader's own
  // Date either: the fields are set and compared through the getters captured at load.
  var real = {
    getUTCSeconds: Date.prototype.getUTCSeconds, getUTCMilliseconds: Date.prototype.getUTCMilliseconds,
    setUTCHours: Date.prototype.setUTCHours, getTime: Date.prototype.getTime,
  };
  var r = {};
  try {
    Date.prototype.getUTCSeconds = function () { return 59; };
    Date.prototype.getUTCMilliseconds = function () { return 900; };
    Date.prototype.setUTCHours = function () { return 0; };
    r.readMs = real.getTime.call(pki.asn1.read.time(pki.asn1.decode(b.generalizedTime(new Date("2026-06-01T12:00:00.123Z"), { fractional: true })), { allowFractional: true }));
    r.built = gtStr(new Date("2026-06-01T12:00:00.123Z"), { fractional: true });
  } finally {
    Date.prototype.getUTCSeconds = real.getUTCSeconds; Date.prototype.getUTCMilliseconds = real.getUTCMilliseconds;
    Date.prototype.setUTCHours = real.setUTCHours;
  }
  check("read.time builds its Date through the captured setters and getters", r.readMs === new Date("2026-06-01T12:00:00.123Z").getTime());
  check("build.generalizedTime under a replaced Date.prototype still encodes the instant", r.built === "20260601120000.123Z");
}

function testSequenceSetMustBeConstructed() {
  // X.690 8.9.1/8.11.1: universal SEQUENCE (0x10) / SET (0x11) MUST be
  // constructed; a primitive-tagged one decodes to a leaf (children=null) that
  // constructed-structure consumers dereference as a parent.
  check("primitive-tagged SEQUENCE throws bad-tlv",
    code(function () { pki.asn1.decode(Buffer.from([0x10, 0x00])); }) === "asn1/bad-tlv");
  check("primitive-tagged SET throws bad-tlv",
    code(function () { pki.asn1.decode(Buffer.from([0x11, 0x00])); }) === "asn1/bad-tlv");
  // A normal constructed SEQUENCE still decodes.
  check("constructed SEQUENCE still decodes", (function () {
    var node = pki.asn1.decode(pki.asn1.build.sequence([pki.asn1.build.integer(1n)]));
    return node.tagNumber === pki.asn1.TAGS.SEQUENCE && node.constructed && node.children.length === 1;
  })());
}

// The MIRROR of the rule above (X.690 §8.x/§10.2, DER): a universal
// primitive-only type encoded constructed is not valid DER. Without this a
// constructed string tag (a constructed UTF8String) decodes to a childless
// node that an X.509 DN attribute value would hex-render instead of failing
// closed, bypassing the restricted-string content checks.
function testConstructedPrimitiveOnlyRejected() {
  var b = pki.asn1.build, T = pki.asn1.TAGS;
  // Each primitive-only universal type, re-encoded with the constructed bit.
  [
    ["INTEGER",          T.INTEGER,          b.integer(1n)],
    ["UTF8String",       T.UTF8_STRING,      b.utf8("x")],
    ["OBJECT IDENTIFIER",T.OBJECT_IDENTIFIER,b.oid("2.5.4.3")],
    ["BOOLEAN",          T.BOOLEAN,          b.boolean(true)],
    ["OCTET STRING",     T.OCTET_STRING,     b.octetString(Buffer.from([1, 2]))],
    ["BIT STRING",       T.BIT_STRING,       b.bitString(Buffer.from([1]), 0)],
    ["PrintableString",  T.PRINTABLE_STRING, b.printable("x")],
    ["IA5String",        T.IA5_STRING,       b.ia5("x")],
  ].forEach(function (c) {
    var constructedTlv = pki.asn1.encode(0x00, true, c[1], c[2]); // universal class, constructed bit set
    check("constructed " + c[0] + " is rejected at decode",
      code(function () { pki.asn1.decode(constructedTlv); }) === "asn1/constructed-primitive-type");
  });
  // The constructed-ONLY types stay legal encoded constructed.
  check("constructed SET still decodes",
    code(function () { pki.asn1.decode(b.set([b.integer(1n)])); }) === "NO-THROW");
  check("constructed SEQUENCE still decodes (mirror)",
    code(function () { pki.asn1.decode(b.sequence([b.integer(1n)])); }) === "NO-THROW");

  // Universal types OUTSIDE the registry obey the same X.690 §10.2 form rule:
  // the constructed-capable universal set is a whitelist (SEQUENCE / SET), so a
  // constructed encoding of a restricted string type the codec never registered
  // cannot slip past the form check and reach a downstream consumer (an X.509
  // DN attribute hex-render) as a childless leaf.
  [
    ["ObjectDescriptor", 7],
    ["NumericString", 18],
    ["VideotexString", 21],
    ["GraphicString", 25],
    ["GeneralString", 27],
  ].forEach(function (c) {
    var tlv = pki.asn1.encode(0x00, true, c[1], b.octetString(Buffer.alloc(0)));
    check("constructed " + c[0] + " (unregistered universal type) is rejected at decode",
      code(function () { pki.asn1.decode(tlv); }) === "asn1/constructed-primitive-type");
  });
  // X.690 sec. 8.9/8.10/8.21 -- EXTERNAL (8), EMBEDDED PDV (11), and the
  // unrestricted CHARACTER STRING (29) are ALWAYS-constructed universal types
  // (SEQUENCE-based encodings), so a constructed encoding MUST decode -- one may
  // appear inside an ANY field (a CSR / CMS attribute value) the codec surfaces
  // raw. Rejecting them would fail otherwise-valid DER before a format parser sees it.
  [["EXTERNAL", 8], ["EMBEDDED PDV", 11], ["CHARACTER STRING", 29]].forEach(function (c) {
    var tlv = pki.asn1.encode(0x00, true, c[1], b.integer(1n));  // constructed, one inner TLV
    check("constructed " + c[0] + " decodes",
      code(function () { pki.asn1.decode(tlv); }) === "NO-THROW");
    var node = pki.asn1.decode(tlv);
    check("constructed " + c[0] + " surfaces its children", node.constructed && node.children.length === 1);
    // The mirror rule: an always-constructed type encoded PRIMITIVE is not valid DER.
    check("primitive " + c[0] + " is rejected at decode",
      code(function () { pki.asn1.decode(pki.asn1.encode(0x00, false, c[1], Buffer.alloc(0))); }) === "asn1/bad-tlv");
  });
}

// A non-finite / negative / fractional size or depth cap silently DISABLES the
// DoS guard (`depth > NaN` and `length > Infinity` are always false), letting a
// deeply nested input run to a bare RangeError instead of a typed verdict. A
// bad cap is a config fault and throws at entry (the tier-1 TypeError shape),
// so the CWE-400 caps can never be switched off by a typo.
function testDecodeCapOptsValidated() {
  var b = pki.asn1.build;
  var deep = b.integer(1n);
  for (var i = 0; i < 80; i++) deep = b.sequence([deep]);
  [NaN, Infinity, -1, 3.5, "64"].forEach(function (v) {
    check("decode rejects maxDepth " + String(v) + " as a TypeError", (function () {
      try { pki.asn1.decode(deep, { maxDepth: v }); return false; } catch (e) { return e instanceof TypeError; }
    })());
    check("decode rejects maxBytes " + String(v) + " as a TypeError", (function () {
      try { pki.asn1.decode(b.nullValue(), { maxBytes: v }); return false; } catch (e) { return e instanceof TypeError; }
    })());
  });
  // A maxDepth raised above the stack-safe recursion ceiling is refused at
  // config time: the decoder is recursive descent, so a cap above the engine's
  // native call-stack limit would let deeply nested input overflow with a raw
  // RangeError instead of a typed verdict (the class shared with pki.cbor).
  check("decode rejects a maxDepth above the stack-safe ceiling as a TypeError",
    (function () { try { pki.asn1.decode(deep, { maxDepth: 1000000 }); return false; } catch (e) { return e instanceof TypeError; } })());
  check("decode with valid explicit caps still decodes",
    code(function () { pki.asn1.decode(b.nullValue(), { maxBytes: 16, maxDepth: 4 }); }) === "NO-THROW");
  check("decode with the default caps (opts omitted) still decodes",
    code(function () { pki.asn1.decode(b.nullValue()); }) === "NO-THROW");
  // A detached-backed Buffer (backing ArrayBuffer transferred away) reads as
  // zero-length: the input coercion must fail closed typed here rather than hand
  // the walk an empty buffer (a misleading truncated-DER verdict on real input).
  check("decode rejects a detached-backed Buffer as asn1/not-buffer", code(function () {
    var ab = new ArrayBuffer(2); var buf = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.asn1.decode(buf);
  }) === "asn1/not-buffer");
}

// encode validates the tag number the way encodeLength validates the length: a
// negative tag corrupts the identifier octet (-1 emitted 0xff00), a fraction is
// silently bit-truncated to a DIFFERENT tag (3.7 -> 3), and a tag past the
// decoder's 4-octet high-tag cap emits DER decode() refuses — authoring faults
// that throw instead of breaking encode/decode round-trip symmetry.
function testEncodeIdentifierValidation() {
  check("encode rejects a negative tag",
    code(function () { pki.asn1.encode(0x00, false, -1, Buffer.alloc(0)); }) === "asn1/bad-tag");
  check("encode rejects a fractional tag",
    code(function () { pki.asn1.encode(0x80, false, 3.7, Buffer.alloc(0)); }) === "asn1/bad-tag");
  check("encode rejects a NaN tag",
    code(function () { pki.asn1.encode(0x80, false, NaN, Buffer.alloc(0)); }) === "asn1/bad-tag");
  check("encode rejects a non-number tag",
    code(function () { pki.asn1.encode(0x80, false, "31", Buffer.alloc(0)); }) === "asn1/bad-tag");
  check("encode rejects a tag past the decoder's high-tag cap",
    code(function () { pki.asn1.encode(0x80, false, 0x10000000, Buffer.alloc(0)); }) === "asn1/tag-too-large");
  // The cap is symmetric: the largest 4-octet high tag encodes AND decodes.
  check("encode of the max 4-octet high tag round-trips", (function () {
    var tlv = pki.asn1.encode(0x80, false, 0x0fffffff, Buffer.alloc(0));
    return pki.asn1.decode(tlv).tagNumber === 0x0fffffff;
  })());
  check("encode of a 2-octet high tag round-trips", (function () {
    var tlv = pki.asn1.encode(0x80, false, 128, Buffer.alloc(0));
    return pki.asn1.decode(tlv).tagNumber === 128;
  })());
  /* The reserved rows are the same symmetry. X.680 Table 1 assigns no type to universal 0, 15 or 37
     upward, so `decode` refuses all three, and emitting them anyway handed a caller bytes this
     codec's own decoder calls malformed: encode(universal, 15) returned 0f00 and decode(0f00) threw
     asn1/reserved-tag. Both doors that write an identifier octet answer the same way now. */
  var reservedTags = [0, 15, 37, 100, 16383];
  var emitted = [];
  reservedTags.forEach(function (t) {
    if (code(function () { pki.asn1.encode(0x00, false, t, Buffer.alloc(0)); }) !== "asn1/reserved-tag") emitted.push(t);
  });
  check("encode refuses every reserved universal tag (" + (emitted.join(",") || "none emitted") + ")",
    emitted.length === 0);
  check("encodeIdentifier refuses one too, being the door that writes the octet",
    code(function () { pki.asn1.encodeIdentifier(0x00, false, 15); }) === "asn1/reserved-tag");
  /* The class is read off the masked bits, as the decoder reads it: a classBits carrying the
     constructed bit alone is still universal class, and 2f00 decodes as universal 15. */
  check("encode refuses it when the constructed bit is folded into classBits",
    code(function () { pki.asn1.encode(0x20, false, 15, Buffer.alloc(0)); }) === "asn1/reserved-tag");
  /* CONTROLS. The rule is universal-class only: a context [15] is how an optional field is written
     across X.509 and CMS, and tags 31 to 36 are assigned types. */
  var refused = [];
  [[0x80, 15, "context [15]"], [0x40, 37, "application 37"], [0xc0, 40, "private 40"],
   [0x00, 31, "universal 31"], [0x00, 36, "universal 36"], [0x00, 5, "universal NULL"]].forEach(function (r) {
    if (code(function () { pki.asn1.encode(r[0], false, r[1], Buffer.alloc(0)); }) !== "NO-THROW") refused.push(r[2]);
  });
  check("CONTROL every other class and every assigned tag still encodes (" +
    (refused.join(",") || "none refused") + ")", refused.length === 0);
  /* And the DER FORM rules stay OUT of the encoder deliberately. A constructed OCTET STRING is a
     legitimate BER encoding (X.690 sec. 8.21.1) that DER alone restricts to the primitive form
     (sec. 10.2), and this is the encoder the BER-door fixtures below are minted through. */
  check("CONTROL a constructed OCTET STRING still encodes, for the BER door to read",
    code(function () { pki.asn1.encode(0x00, true, pki.asn1.TAGS.OCTET_STRING, pki.asn1.build.octetString(Buffer.alloc(1))); }) === "NO-THROW");
  /* The low five bits of classBits are OR'd into a single-octet identifier, so a classBits carrying
     any of them emitted a DIFFERENT tag than the one handed in, past a check shown the one handed
     in: encodeIdentifier(0x0e, false, 1) wrote 0f, universal 15, which decode refuses. The four
     class values are the whole domain, with the constructed bit allowed beside them. */
  var leaked = [];
  [[0x0e, 1], [0x01, 14], [0x1f, 0], [0xff, 1]].forEach(function (r) {
    if (code(function () { pki.asn1.encode(r[0], false, r[1], Buffer.alloc(0)); }) !== "asn1/bad-tag") {
      leaked.push("0x" + r[0].toString(16) + "/" + r[1]);
    }
  });
  check("encode refuses class bits that are not a class (" + (leaked.join(",") || "none leaked") + ")",
    leaked.length === 0);
  /* And a value that is not a class bits NUMBER is refused rather than coerced into one, as a tag
     number of the wrong type already was: "128" and 0x100000080 both narrowed to 0x80 and emitted a
     context [1]. */
  var coerced = [];
  ["128", 0x100000080, undefined, null, 128.5, NaN, {}, [0x80]].forEach(function (v) {
    if (code(function () { pki.asn1.encode(v, false, 1, Buffer.alloc(0)); }) !== "asn1/bad-tag") {
      coerced.push(String(v));
    }
  });
  check("encode refuses class bits that are not a number (" + (coerced.join(",") || "none coerced") + ")",
    coerced.length === 0);
  check("CONTROL all four classes, with and without the constructed bit folded in, still encode",
    [0x00, 0x40, 0x80, 0xc0, 0x20, 0x60, 0xa0, 0xe0].every(function (cb) {
      return code(function () { pki.asn1.encode(cb, false, 5, Buffer.alloc(0)); }) === "NO-THROW";
    }));
  /* The size bound is checked before the reserved rows, which is the order decode refuses them in:
     a tag past the four-octet high-tag form is unreadable whatever the table says about the number,
     so both directions name the same code for it. */
  check("the encoder's size bound precedes its reserved rule, as the decoder's does",
    code(function () { pki.asn1.encode(0x00, false, 0x10000000, Buffer.alloc(0)); }) === "asn1/tag-too-large" &&
    code(function () { pki.asn1.decode(Buffer.from("1f818080800000", "hex")); }) === "asn1/tag-too-large");
  /* sequenceTlv composed its own identifier octet rather than calling the one function that writes
     one, which made it the only encoder in the file that could emit a reserved tag: with TAGS
     reassigned it wrote 2f00 while every build.* helper refused. The table is frozen, so the
     reassignment is not available to anything in the process. */
  check("pki.asn1.TAGS is frozen, so no encoder's tag can be reassigned under it",
    Object.isFrozen(pki.asn1.TAGS) && (function () {
      try { pki.asn1.TAGS.SEQUENCE = 15; } catch (_e) { /* strict-mode refusal is the same verdict */ }
      return pki.asn1.TAGS.SEQUENCE === 16;
    })());
  check("sequenceTlv writes a SEQUENCE through the shared identifier door",
    pki.asn1.sequenceTlv({ content: Buffer.alloc(0) }).toString("hex") === "3000" &&
    code(function () { pki.asn1.decode(pki.asn1.sequenceTlv({ content: Buffer.alloc(0) })); }) === "NO-THROW");
}

function testIa5SevenBit() {
  var b = pki.asn1.build;
  // IA5String is 7-bit (0..127); a byte > 0x7F is not IA5.
  check("build.ia5 rejects a byte > 0x7F",
    code(function () { b.ia5(String.fromCharCode(0xE9)); }) === "asn1/bad-ia5-string");
  check("build.ia5 accepts plain ASCII", code(function () { b.ia5("abc"); }) === "NO-THROW");
  // A code point > 0xFF that latin1 truncates to a low ASCII byte (U+0141 ->
  // 0x41) must be rejected on the INPUT, not slip past a post-conversion check.
  check("build.ia5 rejects a truncation-prone code point (U+0141)",
    code(function () { b.ia5(String.fromCharCode(0x141)); }) === "asn1/bad-ia5-string");
  // An unpaired surrogate is not encodable UTF-8. Converting it anyway substitutes U+FFFD, so the
  // value written would not be the value handed in, and the decoder refuses those same bytes with
  // asn1/bad-utf8-string. build.utf8 answers the same way rather than silently changing the text.
  check("build.utf8 rejects an unpaired high surrogate",
    code(function () { b.utf8("a" + String.fromCharCode(0xD800) + "b"); }) === "asn1/bad-utf8-string");
  check("build.utf8 rejects an unpaired low surrogate",
    code(function () { b.utf8("a" + String.fromCharCode(0xDC00) + "b"); }) === "asn1/bad-utf8-string");
  check("build.utf8 rejects a high surrogate followed by a non-surrogate",
    code(function () { b.utf8(String.fromCharCode(0xD800) + "a"); }) === "asn1/bad-utf8-string");
  check("build.utf8 accepts a WELL-FORMED surrogate pair and round-trips it",
    (function () {
      var astral = String.fromCharCode(0xD83D) + String.fromCharCode(0xDE00);
      return pki.asn1.read.string(pki.asn1.decode(b.utf8("a" + astral + "b"))) === "a" + astral + "b";
    })());
  check("build.utf8 accepts plain text", code(function () { b.utf8("abc"); }) === "NO-THROW");
  // A string builder encodes the caller's text. Turning something else into text encodes a value
  // the caller never named: an object arrives as its default string form and a list as its members
  // joined with a comma, and the certificate or message carries that instead.
  check("build.utf8 refuses an object rather than encoding its default string form",
    code(function () { b.utf8({ name: "A" }); }) === "asn1/bad-string");
  check("build.utf8 refuses a list rather than joining it",
    code(function () { b.utf8(["a", "b"]); }) === "asn1/bad-string");
  check("build.utf8 refuses a number", code(function () { b.utf8(7); }) === "asn1/bad-string");
  check("build.ia5 refuses a non-string", code(function () { b.ia5({}); }) === "asn1/bad-string");
  check("build.printable refuses a non-string", code(function () { b.printable(["A"]); }) === "asn1/bad-string");
  check("build.bmpString refuses a non-string", code(function () { b.bmpString(7); }) === "asn1/bad-string");
  check("build.utf8 refuses bytes, which are content rather than text",
    code(function () { b.utf8(Buffer.from("abc")); }) === "asn1/bad-string");
  check("build.utf8 refuses a value that is not there",
    code(function () { b.utf8(null); }) === "asn1/bad-string" && code(function () { b.utf8(undefined); }) === "asn1/bad-string");
  check("the refusal names what it was given", (function () {
    var seen = "";
    try { b.utf8(Buffer.from("abc")); } catch (e) { seen = e.message; }
    return seen.indexOf("a Buffer") !== -1;
  })());
  // build.bmpString: UTF-16BE, tag 0x1e, no NULL terminator (the terminator is an App. B.1 password
  // artifact, not part of the ASN.1 value); an unpaired surrogate is rejected (the inverse of _decodeUtf16be).
  check("build.bmpString(\"Beavis\") is the exact 14-byte TLV",
    b.bmpString("Beavis").toString("hex") === "1e0c004200650061007600690073");
  check("build.bmpString rejects an unpaired surrogate",
    code(function () { b.bmpString(String.fromCharCode(0xD800)); }) === "asn1/bad-bmp-string");
  check("build.bmpString round-trips through decode",
    pki.asn1.read.string(pki.asn1.decode(b.bmpString(String.fromCharCode(0x63, 0x61, 0x66, 0xe9)))) === String.fromCharCode(0x63, 0x61, 0x66, 0xe9));
}

function testSetSorted() {
  var b = pki.asn1.build;
  // DER (X.690 11.6) requires SET components in ascending encoded
  // order, regardless of caller order.
  var tlvA = b.integer(1n); // 02 01 01
  var tlvB = b.integer(2n); // 02 01 02  (tlvA < tlvB by Buffer.compare)
  check("build.set sorts components canonically",
    hex(b.set([tlvB, tlvA])) === hex(b.set([tlvA, tlvB])));
  // build.setOf sorts its members by DER encoding (X.690 11.6), like build.set.
  check("build.setOf sorts components canonically",
    hex(b.setOf([tlvB, tlvA])) === hex(b.setOf([tlvA, tlvB])));
  // Known-answer: SET tag 0x31, length 6, members in ascending order.
  check("build.setOf emits a SET (0x31) with ascending members",
    hex(b.setOf([tlvB, tlvA])) === "3106020101020102");

  /* The ordering is what makes a SET canonical, and it was taken through `Array.prototype`'s own
     `slice` and `sort`: a replacement of either decides the bytes every SET OF in the toolkit emits,
     after whatever validated the members, on content a caller goes on to sign. Measured on a request's
     attribute set, replacing either made it encode a member other than the one just validated. The
     copy and the ordering go through operations captured at load. */
  var want = hex(b.setOf([tlvA, tlvB]));
  var realSort = Array.prototype.sort, realSlice = Array.prototype.slice;
  var tlvC = b.integer(3n);
  var sortLive, sliceLive, underSort, underSlice;
  try {
    Object.defineProperty(Array.prototype, "sort", {
      value: function () { return [tlvC, tlvC]; }, writable: true, configurable: true,
    });
    sortLive = [tlvB, tlvA].sort(Buffer.compare)[0] === tlvC;
    underSort = hex(b.setOf([tlvB, tlvA]));
  } finally {
    Object.defineProperty(Array.prototype, "sort", { value: realSort, writable: true, configurable: true });
  }
  check("CONTROL the replaced sort is live, so the next check exercises it", sortLive === true);
  check("a replaced Array.prototype.sort cannot change the members a SET encodes", underSort === want);

  try {
    Object.defineProperty(Array.prototype, "slice", {
      value: function () { return [tlvC, tlvC]; }, writable: true, configurable: true,
    });
    sliceLive = [tlvB, tlvA].slice()[0] === tlvC;
    underSlice = hex(b.setOf([tlvB, tlvA]));
  } finally {
    Object.defineProperty(Array.prototype, "slice", { value: realSlice, writable: true, configurable: true });
  }
  check("CONTROL the replaced slice is live too", sliceLive === true);
  check("and a replaced Array.prototype.slice cannot either", underSlice === want);

  /* An OID's sub-identifiers are assembled without reading a spreading hook or the live split and
     slice. A false `Symbol.isConcatSpreadable` inherited by every array nested the arcs a captured
     concat assembled, and the encoder refused a valid OID. */
  var oidWant = hex(b.oid("1.2.840.10045.4.3.3"));
  var spreadReads = 0, underSpread;
  Object.defineProperty(Array.prototype, Symbol.isConcatSpreadable, {
    configurable: true, get: function () { spreadReads += 1; return false; },
  });
  try { underSpread = hex(b.oid("1.2.840.10045.4.3.3")); }
  catch (e) { underSpread = "THREW " + e.code; }
  finally { delete Array.prototype[Symbol.isConcatSpreadable]; }
  check("an OID encodes to the same bytes with a spreading hook installed, and the hook is never read",
    underSpread === oidWant && spreadReads === 0);
  var realSplit = String.prototype.split, splitUnder;
  try {
    String.prototype.split = function () { return ["2", "5", "4", "3"]; };
    splitUnder = hex(b.oid("1.2.840.10045.4.3.3"));
  } finally { String.prototype.split = realSplit; }
  check("and a replaced String.prototype.split cannot change the arcs it encodes", splitUnder === oidWant);

  /* The COMPARATOR is the third operation in that sentence and the one that answers "before". The copy
     and the sort were captured while `Buffer.compare` was still read at the call, so a replacement
     reversing the answer reversed the SET's order. */
  var realCompare = Buffer.compare;
  var compareLive, underCompare;
  try {
    Object.defineProperty(Buffer, "compare", {
      value: function (x, y) { return -realCompare(x, y); }, writable: true, configurable: true,
    });
    compareLive = Buffer.compare(tlvA, tlvB) > 0;
    underCompare = hex(b.setOf([tlvB, tlvA]));
  } finally {
    Object.defineProperty(Buffer, "compare", { value: realCompare, writable: true, configurable: true });
  }
  check("CONTROL the replaced comparator is live and reverses the answer", compareLive === true);
  check("and a replaced Buffer.compare cannot change the order a SET encodes", underCompare === want);
}

function testIntegerBufferMinimal() {
  var b = pki.asn1.build;
  // a raw INTEGER/ENUMERATED Buffer must be non-empty + minimal, or
  // build emits content read.integer rejects.
  check("build.integer rejects a non-minimal positive buffer",
    code(function () { b.integer(Buffer.from([0x00, 0x01])); }) === "asn1/non-minimal-integer");
  check("build.integer rejects a non-minimal negative buffer",
    code(function () { b.integer(Buffer.from([0xff, 0x80])); }) === "asn1/non-minimal-integer");
  check("build.integer rejects an empty buffer",
    code(function () { b.integer(Buffer.alloc(0)); }) === "asn1/bad-integer");
  // Symmetric with read.integer's per-value ceiling: a builder must not emit
  // an over-cap INTEGER (DER_MAX_INTEGER_BYTES + 1 for the sign octet).
  check("build.integer rejects an over-cap buffer",
    code(function () { b.integer(Buffer.alloc(20000, 0x01)); }) === "asn1/integer-too-large");
  check("build.integer rejects an over-cap BigInt",
    code(function () { b.integer(2n ** (8n * 17000n)); }) === "asn1/integer-too-large");
  check("build.enumerated rejects a non-minimal buffer",
    code(function () { b.enumerated(Buffer.from([0x00, 0x01])); }) === "asn1/non-minimal-integer");
  check("build.integer still accepts a BigInt", code(function () { b.integer(5n); }) === "NO-THROW");
  check("build.integer accepts a minimal positive buffer with a sign octet",
    code(function () { b.integer(Buffer.from([0x00, 0x80])); }) === "NO-THROW");
  // A minimal buffer round-trips through read.integer.
  check("build.integer buffer round-trips", (function () {
    return pki.asn1.read.integer(pki.asn1.decode(b.integer(Buffer.from([0x00, 0x80])))) === 128n;
  })());
}

function testOidSubIdentifierCap() {
  var b = pki.asn1.build;
  // build.oid can't emit a sub-identifier over the byte cap the
  // decoder rejects (OID_MAX_SUBIDENTIFIER_BYTES).
  check("build.oid rejects an over-cap sub-identifier",
    code(function () { b.oid("2.25." + (2n ** 260n).toString()); }) === "oid/subidentifier-too-large");
  check("build.oid accepts a normal OID",
    code(function () { b.oid("2.16.840.1.101.3.4.2.1"); }) === "NO-THROW");
  // A 128-bit UUID arc (X.667 2.25.<uuid>) is 19 base-128 bytes — under the
  // cap, so it must still encode and round-trip.
  var uuidOid = "2.25.340282366920938463463374607431768211455";
  check("build.oid accepts a 128-bit UUID arc",
    pki.asn1.read.oid(pki.asn1.decode(b.oid(uuidOid))) === uuidOid);
}

function testReadStringValidation() {
  var TAGS = pki.asn1.TAGS;
  function decRead(tag, bytes) {
    return pki.asn1.read.string(pki.asn1.decode(pki.asn1.encode(0x00, false, tag, Buffer.from(bytes))));
  }
  // IA5String content bytes >= 0x80 are not 7-bit ASCII.
  check("read IA5String with a 0x80 byte throws bad-ia5-string",
    code(function () { decRead(TAGS.IA5_STRING, [0x41, 0x80]); }) === "asn1/bad-ia5-string");
  check("read a valid IA5String decodes", decRead(TAGS.IA5_STRING, [0x61, 0x62, 0x63]) === "abc");
  // PrintableString outside the restricted set (here "@").
  check("read PrintableString with '@' throws bad-printable-string",
    code(function () { decRead(TAGS.PRINTABLE_STRING, Buffer.from("A@B", "latin1")); }) === "asn1/bad-printable-string");
  check("read a valid PrintableString decodes",
    decRead(TAGS.PRINTABLE_STRING, Buffer.from("Hello, World.", "latin1")) === "Hello, World.");
  // UTF8String with invalid UTF-8 must be rejected, not U+FFFD-substituted.
  check("read UTF8String with invalid UTF-8 throws bad-utf8-string",
    code(function () { decRead(TAGS.UTF8_STRING, [0xFF, 0xFE]); }) === "asn1/bad-utf8-string");
  check("read a valid UTF8String decodes",
    decRead(TAGS.UTF8_STRING, Buffer.from("héllo", "utf8")) === "héllo");
  // VisibleString is 0x20..0x7E (no control chars, no high bytes).
  check("read VisibleString with a control char throws bad-visible-string",
    code(function () { decRead(TAGS.VISIBLE_STRING, [0x41, 0x1F]); }) === "asn1/bad-visible-string");
  check("read VisibleString with a high byte throws bad-visible-string",
    code(function () { decRead(TAGS.VISIBLE_STRING, [0x80]); }) === "asn1/bad-visible-string");
  check("read a valid VisibleString decodes",
    decRead(TAGS.VISIBLE_STRING, Buffer.from("Hello", "latin1")) === "Hello");
}

// Scoped BER relaxation ({ber:true}): RFC 7292 §4.1 content regions are
// normatively BER — indefinite lengths on constructed nodes and constructed
// (segmented) OCTET STRINGs. The opt-in mode accepts EXACTLY those two shapes
// and nothing else; every other DER strictness verdict (minimal definite
// lengths, minimal INTEGER, trailing bytes, depth/size caps) is unchanged, and
// the default strict mode keeps rejecting both shapes.
function testBerScopedDecode() {
  var b = pki.asn1.build;
  var TAGS = pki.asn1.TAGS;
  var inner = Buffer.concat([b.integer(3n), b.oid("1.2.840.113549.1.7.1")]);
  var indef = Buffer.concat([Buffer.from([0x30, 0x80]), inner, Buffer.from([0x00, 0x00])]);

  check("strict decode still rejects indefinite length", code(function () { pki.asn1.decode(indef); }) === "asn1/indefinite-length");
  check("ber decode accepts an indefinite-length SEQUENCE", code(function () { pki.asn1.decode(indef, { ber: true }); }) === "NO-THROW");
  var n = pki.asn1.decode(indef, { ber: true });
  check("ber indefinite SEQUENCE walks its children", n.children.length === 2 && n.children[0].tagNumber === TAGS.INTEGER);
  check("ber indefinite node bytes span the full TLV incl. EOC", n.bytes.equals(indef));

  var seg1 = b.octetString(Buffer.from([1, 2, 3]));
  var seg2 = b.octetString(Buffer.from([4, 5]));
  var constructed = Buffer.concat([Buffer.from([0x24, 0x80]), seg1, seg2, Buffer.from([0x00, 0x00])]);
  check("strict decode still rejects a constructed OCTET STRING", code(function () { pki.asn1.decode(constructed); }) === "asn1/constructed-primitive-type");
  var oc = pki.asn1.decode(constructed, { ber: true });
  check("ber constructed OCTET STRING reassembles content", oc.content.equals(Buffer.from([1, 2, 3, 4, 5])));
  check("ber reassembled node reads as a primitive string", oc.constructed === false && oc.tagNumber === TAGS.OCTET_STRING);

  // Definite-length constructed OCTET STRING (also legal BER).
  var definiteConstructed = pki.asn1.encode(0x00, true, TAGS.OCTET_STRING, Buffer.concat([seg1, seg2]));
  var dc = pki.asn1.decode(definiteConstructed, { ber: true });
  check("ber definite constructed OCTET STRING reassembles", dc.content.equals(Buffer.from([1, 2, 3, 4, 5])));

  // Nested constructed segments (X.690 permits recursion) reassemble too.
  var nested = Buffer.concat([Buffer.from([0x24, 0x80]),
    pki.asn1.encode(0x00, true, TAGS.OCTET_STRING, seg1), seg2, Buffer.from([0x00, 0x00])]);
  var nc = pki.asn1.decode(nested, { ber: true });
  check("ber nested constructed segments reassemble", nc.content.equals(Buffer.from([1, 2, 3, 4, 5])));

  // Each nesting level re-copies its payload, so nesting past the cap is
  // amplification and rejects typed.
  var chain = seg1;
  for (var d = 0; d < 12; d++) chain = pki.asn1.encode(0x00, true, TAGS.OCTET_STRING, chain);
  check("ber constructed-string nesting past the cap rejects",
    code(function () { pki.asn1.decode(chain, { ber: true }); }) === "asn1/bad-constructed-string");
  var okChain = seg1;
  for (var e2 = 0; e2 < 6; e2++) okChain = pki.asn1.encode(0x00, true, TAGS.OCTET_STRING, okChain);
  check("ber constructed-string nesting inside the cap reassembles",
    pki.asn1.decode(okChain, { ber: true }).content.equals(Buffer.from([1, 2, 3])));

  // IMPLICIT context-tagged constructed OCTET STRING — the form CMS streams
  // ciphertext as ([0] IMPLICIT OCTET STRING). The context tag hides the
  // underlying type from the decoder, so reassembly happens in the typed
  // reader — and ONLY for a node that came through a ber decode; the strict
  // path's verdict is unchanged.
  var ctxConstructed = Buffer.concat([Buffer.from([0xa0, 0x80]), seg1, seg2, Buffer.from([0x00, 0x00])]);
  var berWrap = Buffer.concat([Buffer.from([0x30, 0x80]), ctxConstructed, Buffer.from([0x00, 0x00])]);
  var berCtxNode = pki.asn1.decode(berWrap, { ber: true }).children[0];
  check("ber implicit constructed OCTET STRING reassembles via the reader",
    pki.asn1.read.octetStringImplicit(berCtxNode, 0).equals(Buffer.from([1, 2, 3, 4, 5])));
  var strictCtxNode = pki.asn1.decode(b.sequence([b.contextConstructed(0, Buffer.concat([seg1, seg2]))])).children[0];
  check("strict implicit constructed OCTET STRING still rejects",
    code(function () { pki.asn1.read.octetStringImplicit(strictCtxNode, 0); }) === "asn1/expected-primitive");
  var berBadSeg = Buffer.concat([Buffer.from([0x30, 0x80, 0xa0, 0x80]), b.integer(1n), Buffer.from([0x00, 0x00, 0x00, 0x00])]);
  var berBadNode = pki.asn1.decode(berBadSeg, { ber: true }).children[0];
  check("ber implicit constructed OCTET STRING rejects a foreign segment",
    code(function () { pki.asn1.read.octetStringImplicit(berBadNode, 0); }) === "asn1/bad-constructed-string");

  // What the relaxation does NOT license:
  var indefPrimitive = Buffer.concat([Buffer.from([0x04, 0x80]), Buffer.from([0x00, 0x00])]);
  check("ber rejects indefinite length on a primitive node", code(function () { pki.asn1.decode(indefPrimitive, { ber: true }); }) !== "NO-THROW");
  var missingEoc = Buffer.concat([Buffer.from([0x30, 0x80]), inner]);
  check("ber rejects a missing EOC as truncated", code(function () { pki.asn1.decode(missingEoc, { ber: true }); }) === "asn1/truncated");
  var badSegment = Buffer.concat([Buffer.from([0x24, 0x80]), b.integer(1n), Buffer.from([0x00, 0x00])]);
  check("ber rejects a foreign-type segment in a constructed string", code(function () { pki.asn1.decode(badSegment, { ber: true }); }) !== "NO-THROW");
  var nonMinimal = Buffer.from([0x30, 0x81, 0x03, 0x02, 0x01, 0x05]);
  check("ber keeps rejecting non-minimal definite lengths", code(function () { pki.asn1.decode(nonMinimal, { ber: true }); }) === "asn1/non-minimal-length");
  var trailing = Buffer.concat([indef, Buffer.from([0x00])]);
  check("ber keeps rejecting trailing bytes", code(function () { pki.asn1.decode(trailing, { ber: true }); }) === "asn1/trailing-bytes");
  var depthBomb = b.integer(1n);
  for (var i = 0; i < 70; i++) depthBomb = Buffer.concat([Buffer.from([0x30, 0x80]), depthBomb, Buffer.from([0x00, 0x00])]);
  check("ber keeps the depth cap", code(function () { pki.asn1.decode(depthBomb, { ber: true }); }) === "asn1/too-deep");
}

// A decoded node's tagClass reflects the identifier's class bits: universal
// (0x00), application (0x40), context (0x80), private (0xc0). The context path
// is exercised by the IMPLICIT readers; application and private classes appear
// in ANY-typed fields the codec surfaces raw, so their class label must be
// correct too (a mislabeled class would confuse a schema's tag dispatch).
function testTagClassLabels() {
  var appNode = pki.asn1.decode(pki.asn1.encode(0x40, false, 5, Buffer.from([1, 2])));
  check("application-class node labels tagClass application", appNode.tagClass === "application");
  var privNode = pki.asn1.decode(pki.asn1.encode(0xc0, false, 5, Buffer.from([1, 2])));
  check("private-class node labels tagClass private", privNode.tagClass === "private");
}

// X.690 8.1.2.4 high-tag-number form (identifier low 5 bits == 0x1f, then
// base-128 continuation octets): DER requires the minimal encoding. A leading
// 0x80 continuation octet, a run past the 4-octet cap, and a low tag (< 0x1f)
// dressed in the long form are all non-DER and reject typed.
function testHighTagNumberForm() {
  // Leading 0x80 in the high-tag body is a non-minimal (redundant) octet.
  check("high-tag-number leading 0x80 rejects non-minimal-tag",
    code(function () { pki.asn1.decode(Buffer.from([0x1f, 0x80])); }) === "asn1/non-minimal-tag");
  // Five continuation octets exceed the 4-octet high-tag cap.
  check("high-tag-number past the 4-octet cap rejects tag-too-large",
    code(function () { pki.asn1.decode(Buffer.from([0x1f, 0x81, 0x81, 0x81, 0x81, 0x81])); }) === "asn1/tag-too-large");
  // Tag 1 encoded in the high-tag form (it fits the low form) is non-minimal.
  check("low tag in high-tag form rejects non-minimal-tag",
    code(function () { pki.asn1.decode(Buffer.from([0x1f, 0x01])); }) === "asn1/non-minimal-tag");
}

// X.690 8.1.3 long-form length: the declared length-octet count must fit the
// buffer and the leading length octet must be non-zero (minimal).
function testLongFormLengthEdges() {
  // 0x82 declares two length octets but only one follows.
  check("long-form length overrunning the buffer rejects truncated",
    code(function () { pki.asn1.decode(Buffer.from([0x04, 0x82, 0x01])); }) === "asn1/truncated");
  // 0x82 0x00 0x80 is a non-minimal length (a leading zero length octet).
  check("long-form length with a leading zero octet rejects non-minimal-length",
    code(function () { pki.asn1.decode(Buffer.from([0x04, 0x82, 0x00, 0x80])); }) === "asn1/non-minimal-length");
}

// Typed-reader content-shape edges the round-trip suite doesn't reach: a
// wrong-width BOOLEAN, an empty INTEGER / BIT STRING, a non-minimal NEGATIVE
// INTEGER, and unused bits declared over an empty BIT STRING body.
function testReaderContentEdges() {
  // BOOLEAN content must be exactly one octet (zero or two octets reject).
  check("BOOLEAN with empty content rejects bad-boolean",
    code(function () { pki.asn1.read.boolean(pki.asn1.decode(Buffer.from([0x01, 0x00]))); }) === "asn1/bad-boolean");
  check("BOOLEAN with two content octets rejects bad-boolean",
    code(function () { pki.asn1.read.boolean(pki.asn1.decode(Buffer.from([0x01, 0x02, 0x00, 0x00]))); }) === "asn1/bad-boolean");
  // INTEGER must have at least one content octet.
  check("empty INTEGER rejects bad-integer",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from([0x02, 0x00]))); }) === "asn1/bad-integer");
  // A negative INTEGER with a redundant leading 0xFF octet is non-minimal
  // (0xFF 0x80 should be 0x80) -- the reader counterpart of the positive case.
  check("reader rejects a non-minimal negative INTEGER",
    code(function () { pki.asn1.read.integer(pki.asn1.decode(Buffer.from([0x02, 0x02, 0xff, 0x80]))); }) === "asn1/non-minimal-integer");
  // BIT STRING must carry at least the unused-bit-count octet.
  check("empty BIT STRING rejects bad-bit-string",
    code(function () { pki.asn1.read.bitString(pki.asn1.decode(Buffer.from([0x03, 0x00]))); }) === "asn1/bad-bit-string");
  // A non-zero unused-bit count over an empty body (only the count octet) is
  // contradictory -- there are no bits to leave unused.
  check("BIT STRING declaring unused bits over an empty body rejects bad-bit-string",
    code(function () { pki.asn1.read.bitString(pki.asn1.decode(Buffer.from([0x03, 0x01, 0x03]))); }) === "asn1/bad-bit-string");
}

// read.octetStringImplicit expects a context-class node at the given tag; a
// universal node or the wrong context tag is a tag mismatch, never coerced.
function testOctetStringImplicitTagMismatch() {
  check("read.octetStringImplicit rejects a universal node",
    code(function () { pki.asn1.read.octetStringImplicit(pki.asn1.decode(pki.asn1.build.octetString(Buffer.from([1]))), 0); }) === "asn1/unexpected-tag");
  check("read.octetStringImplicit rejects the wrong context tag",
    code(function () { pki.asn1.read.octetStringImplicit(pki.asn1.decode(pki.asn1.build.contextPrimitive(1, Buffer.from([1]))), 0); }) === "asn1/unexpected-tag");
}

// OID content edges: empty content, content ending mid sub-identifier (a
// dangling continuation octet), and the first-arc < 40 case (arc1 == 0, e.g.
// the 0.x itu-t arcs) that the 1.x / 2.x fixtures don't reach.
function testOidContentEdges() {
  check("empty OID content rejects oid/empty",
    code(function () { pki.asn1.decodeOidContent(Buffer.alloc(0)); }) === "oid/empty");
  // 0x2a terminates the first sub-identifier; the trailing 0x81 keeps the
  // continuation bit set with no terminal octet, so the OID ends mid arc.
  check("OID ending mid sub-identifier rejects oid/truncated",
    code(function () { pki.asn1.decodeOidContent(Buffer.from([0x2a, 0x81])); }) === "oid/truncated");
  // First sub-identifier 39 (< 40) decodes to arc1 == 0 (0.39).
  check("OID first sub-identifier below 40 yields arc1 == 0",
    pki.asn1.decodeOidContent(Buffer.from([0x27])) === "0.39");
}

// readString / readTime require a universal node; a context-tagged node is not
// a string / time type and rejects typed. readString also spans TeletexString
// (decoded latin1) and the UniversalString length-multiple-of-4 rule.
function testStringTimeTypeEdges() {
  var TAGS = pki.asn1.TAGS;
  check("readString on a context-tagged node rejects expected-string",
    code(function () { pki.asn1.read.string(pki.asn1.decode(pki.asn1.build.contextPrimitive(0, Buffer.from([0x41])))); }) === "asn1/expected-string");
  check("readTime on a context-tagged node rejects expected-time",
    code(function () { pki.asn1.read.time(pki.asn1.decode(pki.asn1.build.contextPrimitive(0, Buffer.from("260704070027Z", "latin1")))); }) === "asn1/expected-time");
  // TeletexString (T.61, tag 0x14) is surfaced as latin1 text.
  check("readString decodes a TeletexString as latin1",
    pki.asn1.read.string(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.TELETEX_STRING, Buffer.from([0x41, 0x42])))) === "AB");
  // UniversalString (UCS-4) content length must be a multiple of 4.
  check("UniversalString with a non-multiple-of-4 length rejects bad-universal-string",
    code(function () { pki.asn1.read.string(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.UNIVERSAL_STRING, Buffer.from([0x00, 0x00, 0x41])))); }) === "asn1/bad-universal-string");
}

// encodeLength (the public low-level length encoder) validates its input like
// the other numeric builders: a non-integer / non-finite / negative length is
// an authoring fault, and a length needing more than 126 octets can't be a DER
// long-form length.
function testEncodeLengthEdges() {
  check("encodeLength rejects a negative length",
    code(function () { pki.asn1.encodeLength(-1); }) === "asn1/bad-length");
  check("encodeLength rejects a fractional length",
    code(function () { pki.asn1.encodeLength(1.5); }) === "asn1/bad-length");
  check("encodeLength rejects a NaN length",
    code(function () { pki.asn1.encodeLength(NaN); }) === "asn1/bad-length");
  check("encodeLength rejects a non-number length",
    code(function () { pki.asn1.encodeLength("5"); }) === "asn1/bad-length");
  // A length that would need more than 126 long-form octets can't be encoded.
  check("encodeLength rejects a length needing more than 126 octets",
    code(function () { pki.asn1.encodeLength(Number.MAX_VALUE); }) === "asn1/length-too-large");
  // A normal long-form length still encodes canonically (0x81 0xC8 for 200).
  check("encodeLength encodes 200 as a canonical long form",
    hex(pki.asn1.encodeLength(200)) === "81c8");
}

// sequenceTlv recovers a universal SEQUENCE from a decoded node: a constructed
// node contributes its children's DER, and a primitive node contributes its
// content octets directly (both the branches of the content/children choice).
function testSequenceTlv() {
  var b = pki.asn1.build, TAGS = pki.asn1.TAGS;
  // Constructed IMPLICIT [6] node -> universal SEQUENCE over its children.
  var ctxNode = pki.asn1.decode(b.contextConstructed(6, b.integer(1n)));
  var fromChildren = pki.asn1.sequenceTlv(ctxNode);
  var dc = pki.asn1.decode(fromChildren);
  check("sequenceTlv rebuilds a SEQUENCE from a constructed node's children",
    dc.tagNumber === TAGS.SEQUENCE && pki.asn1.read.integer(dc.children[0]) === 1n);
  // Primitive node whose content is itself a valid inner TLV -> that content
  // becomes the SEQUENCE body verbatim.
  var primNode = pki.asn1.decode(b.octetString(b.integer(1n)));
  var fromContent = pki.asn1.sequenceTlv(primNode);
  var dp = pki.asn1.decode(fromContent);
  check("sequenceTlv wraps a primitive node's content as the SEQUENCE body",
    dp.tagNumber === TAGS.SEQUENCE && pki.asn1.read.integer(dp.children[0]) === 1n);
}

// encode accepts a non-Buffer content (a byte array or an omitted content) via
// Buffer.from, alongside the Buffer path -- the escape-hatch encoder must not
// require a pre-built Buffer for a simple byte list.
function testEncodeNonBufferContent() {
  var TAGS = pki.asn1.TAGS;
  var fromArray = pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, [1, 2, 3]);
  check("encode accepts an array content",
    hex(pki.asn1.read.octetString(pki.asn1.decode(fromArray))) === "010203");
  var fromUndefined = pki.asn1.encode(0x00, false, TAGS.NULL, undefined);
  check("encode accepts an omitted content as empty",
    pki.asn1.read.nullValue(pki.asn1.decode(fromUndefined)) === null);
  function contentHex(c) { return hex(pki.asn1.read.octetString(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, c)))); }
  check("encode accepts a Uint8Array", contentHex(new Uint8Array([4, 5])) === "0405");
  check("encode accepts a typed array of another element type", contentHex(new Int8Array([5, 6])) === "0506");
  check("encode accepts an ArrayBuffer", (function () {
    var ab = new ArrayBuffer(2); new Uint8Array(ab).set([7, 8]); return contentHex(ab) === "0708";
  })());
  check("encode accepts a DataView", (function () {
    var ab = new ArrayBuffer(2); new Uint8Array(ab).set([9, 10]); return contentHex(new DataView(ab)) === "090a";
  })());
  check("encode takes a view's own bytes rather than its whole backing store",
    contentHex(Buffer.from([0, 1, 2, 3, 4]).subarray(1, 3)) === "0102");
  check("encode refuses a view onto shared memory, which another thread can rewrite mid-encode",
    typeof SharedArrayBuffer !== "function" ||
      code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, new Uint8Array(new SharedArrayBuffer(2))); }) === "asn1/not-buffer");
  check("encode refuses a detached view", (function () {
    var ab = new ArrayBuffer(4);
    var u8 = new Uint8Array(ab);
    structuredClone(ab, { transfer: [ab] });
    return code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, u8); }) === "asn1/not-buffer";
  })());
  // Content is bytes. A value that is not bytes reaches the structure as whatever the byte
  // conversion makes of it: a string as its UTF-8 encoding, an object through its valueOf, an
  // element past 255 as that element modulo 256. Each writes content the caller never named.
  check("encode refuses a string, since text is encoded by the string builders",
    code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, "abc"); }) === "asn1/not-buffer");
  check("encode refuses an object that answers a string through valueOf",
    code(function () {
      pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, { valueOf: function () { return "hello"; } });
    }) === "asn1/not-buffer");
  check("encode refuses a number with a typed error rather than a Node argument fault",
    code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, 7); }) === "asn1/not-buffer");
  check("encode refuses an array element that is not a byte",
    code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, [1, 300]); }) === "asn1/not-buffer");
  check("encode refuses an array element that is not a number",
    code(function () { pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, [1, "2"]); }) === "asn1/not-buffer");
  // The children of a constructed value are read from the caller's own array. Calling that array's
  // own map to walk it lets the array answer with children the check never saw.
  check("a children array cannot answer through its own map", (function () {
    var children = [];
    children.map = function () { return [[0x30, 0x00]]; };
    var written = null, refusal = null;
    try { written = hex(pki.asn1.build.sequence(children)); }
    catch (e) { refusal = (e && e.code) || e.name; }
    return written === "3000" || refusal === "asn1/bad-children" || refusal === "asn1/not-buffer";
  })());
  check("CONTROL: an ordinary children array still builds",
    hex(pki.asn1.build.sequence([pki.asn1.build.nullValue()])) === "30020500");
  // An element getter that shortens the array mid-walk must not leave the tail of the content as
  // the zeros it was allocated with.
  check("content shortened while it is read is refused rather than zero-filled", (function () {
    var list = [1, 2, 3];
    Object.defineProperty(list, 0, { get: function () { list.length = 1; return 1; }, configurable: true });
    var written = null, refusal = null;
    try { written = hex(pki.asn1.read.octetString(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, list)))); }
    catch (e) { refusal = (e && e.code) || e.name; }
    return refusal === "asn1/not-buffer" || written === "010203";
  })());
  // An element read once for the check and again for the copy could pass as 2 and be written as
  // 300, which the copy narrows to 44.
  check("encode writes the element it checked", (function () {
    var reads = 0;
    var list = [1, 2];
    Object.defineProperty(list, 1, { get: function () { reads += 1; return reads === 1 ? 2 : 300; }, configurable: true });
    var written = null, refusal = null;
    try { written = hex(pki.asn1.read.octetString(pki.asn1.decode(pki.asn1.encode(0x00, false, TAGS.OCTET_STRING, list)))); }
    catch (e) { refusal = (e && e.code) || e.name; }
    return written === "0102" || refusal === "asn1/not-buffer";
  })());
}

// build.integer's numeric path (intToDer): an unsafe JS number and a
// non-number / non-BigInt are authoring faults, and a negative value needing
// more than one octet exercises the width-growth loop.
function testIntToDerEdges() {
  var b = pki.asn1.build;
  // 2^53 is beyond Number.MAX_SAFE_INTEGER -- the caller must pass a BigInt.
  check("build.integer rejects an unsafe JS number",
    code(function () { b.integer(Math.pow(2, 53)); }) === "asn1/bad-integer");
  check("build.integer rejects a null value",
    code(function () { b.integer(null); }) === "asn1/bad-integer");
  check("build.integer rejects a plain-object value",
    code(function () { b.integer({}); }) === "asn1/bad-integer");
  // -200 needs two two's-complement octets (0xFF 0x38); it round-trips.
  check("build.integer encodes a multi-octet negative value",
    pki.asn1.read.integer(pki.asn1.decode(b.integer(-200n))) === -200n);
  check("build.integer -200 emits two content octets",
    hex(pki.asn1.decode(b.integer(-200n)).content) === "ff38");
}

// build.printable rejects a value outside the PrintableString set, and the
// SEQUENCE / SET builders reject a non-array argument (a defended authoring
// fault, not a silent single-child coercion).
function testBuildPrintableAndChildrenGuard() {
  var b = pki.asn1.build;
  check("build.printable rejects a character outside the set",
    code(function () { b.printable("A@B"); }) === "asn1/bad-printable-string");
  // isPrintableString (the exported character-scan charset predicate replacing the /^[...]*$/ regex): the
  // full special set is accepted; a byte outside it (@ _ tab) is rejected; empty is accepted.
  check("isPrintableString accepts the full set + empty", pki.asn1.isPrintableString("Az9 '()+,-./:=?") === true && pki.asn1.isPrintableString("") === true);
  check("isPrintableString rejects '@'", pki.asn1.isPrintableString("a@b") === false);
  check("isPrintableString rejects '_'", pki.asn1.isPrintableString("a_b") === false);
  check("isPrintableString rejects a tab", pki.asn1.isPrintableString("a\tb") === false);
  // A non-string returns false rather than skipping the scan (42 / {} have no string length so the
  // loop was vacuous) or throwing (null / undefined), matching the sibling string predicates.
  check("isPrintableString returns false for non-strings", pki.asn1.isPrintableString(42) === false &&
    pki.asn1.isPrintableString({}) === false && pki.asn1.isPrintableString(null) === false &&
    pki.asn1.isPrintableString(undefined) === false && pki.asn1.isPrintableString([65]) === false);
  check("build.sequence rejects a non-array argument",
    code(function () { b.sequence("notarray"); }) === "asn1/bad-children");
  check("build.set rejects a null argument",
    code(function () { b.set(null); }) === "asn1/bad-children");
}

function run() {
  testTagClassLabels();
  testHighTagNumberForm();
  testLongFormLengthEdges();
  testReaderContentEdges();
  testOctetStringImplicitTagMismatch();
  testOidContentEdges();
  testStringTimeTypeEdges();
  testEncodeLengthEdges();
  testSequenceTlv();
  testEncodeNonBufferContent();
  testIntToDerEdges();
  testBuildPrintableAndChildrenGuard();
  testBerScopedDecode();
  testBuildVectors();
  testRoundTrip();
  testOidContent();
  testRejects();
  testIntegerAndOidCaps();
  testTimeOutOfRange();
  testFractionalTimeAndImplicitInteger();
  testBitStringUnusedBits();
  testNamedBitString();
  testUniversalStringScalarRange();
  testUtcTimeYearRange();
  testGeneralizedTimeYearPad();
  testSequenceSetMustBeConstructed();
  testConstructedPrimitiveOnlyRejected();
  testDecodeCapOptsValidated();
  testEncodeIdentifierValidation();
  testIa5SevenBit();
  testSetSorted();
  testIntegerBufferMinimal();
  testOidSubIdentifierCap();
  testReadStringValidation();
  testImplicitRetag();
  testLengthGetterReplaced();
  testEncodingsAreOwnAllocations();
  testSequenceTlvContentViews();
}

// Every byte string the codec assembles is an allocation of its own. Buffer.concat places a short
// result in node's shared Buffer pool, where an OCTET STRING holding a private key stays after the
// caller clears or drops the encoding.
function testEncodingsAreOwnAllocations() {
  var a = pki.asn1, b = a.build;
  function own(buf) { return buf.byteOffset === 0 && buf.buffer.byteLength === buf.length; }
  var secret = Buffer.alloc(32, 0x5a);
  var seg1 = b.octetString(Buffer.alloc(3, 1)), seg2 = b.octetString(Buffer.alloc(2, 2));
  var ber = Buffer.alloc(4 + seg1.length + seg2.length);
  ber[0] = 0x24; ber[1] = 0x80; seg1.copy(ber, 2); seg2.copy(ber, 2 + seg1.length);
  var berNode = a.decode(ber, { ber: true });
  var ctxBer = Buffer.from(ber);
  ctxBer[0] = 0xa0;
  var cases = [
    ["build.octetString", b.octetString(secret)],
    ["build.integer", b.integer(secret)],
    ["build.bitString", b.bitString(secret)],
    ["build.sequence", b.sequence([b.octetString(secret)])],
    ["encode", a.encode(0x80, false, 0, secret)],
    ["sequenceTlv over a primitive node", a.sequenceTlv(a.decode(b.octetString(b.integer(1n))))],
    ["sequenceTlv over a constructed node", a.sequenceTlv(a.decode(b.contextConstructed(6, b.octetString(secret))))],
    ["a BER constructed OCTET STRING's reassembled content", berNode.content],
    ["read.octetStringImplicit over BER segments", a.read.octetStringImplicit(a.decode(ctxBer, { ber: true }), 0)],
  ];
  for (var i = 0; i < cases.length; i++) {
    check("OA-" + i + ". " + cases[i][0] + " returns an allocation of its own, outside the shared Buffer pool",
      own(cases[i][1]));
  }
}

// Every reader and builder measures a byte view through the captured byte-length getter. On a typed
// array `length` is a configurable accessor on the shared prototype, and a Buffer also accepts an own
// `length` property, so a measure read from `.length` is whatever that property answers while the
// bytes stay the same. Each case is run twice: once with an own `length` on the one view the case
// hands in, and once with the prototype getter replaced. The replacement lies only for views of the
// case's real size and reports the truth for every other view, so the parse around the measured view
// is untouched and the one decision the vector moves is the measure. The verdict under the lie has to
// equal the verdict without it.
function testLengthGetterReplaced() {
  var a = pki.asn1, r = a.read, b = a.build;
  var taProto = Object.getPrototypeOf(Uint8Array.prototype);
  var realLen = Object.getOwnPropertyDescriptor(taProto, "length");
  var realGet = realLen.get;
  function D(h) { return a.decode(Buffer.from(h, "hex")); }
  function render(res) {
    if (res.e) return "err:" + (res.e.code || res.e.name);
    var v = res.v;
    if (v === null) return "ok:null";
    if (typeof v === "bigint" || typeof v === "boolean" || typeof v === "string") return "ok:" + typeof v + ":" + String(v);
    if (Buffer.isBuffer(v)) return "ok:hex:" + v.toString("hex");
    if (v && typeof v === "object" && "unusedBits" in v) return "ok:bits:" + v.unusedBits + ":" + Buffer.from(v.bytes).toString("hex");
    return "ok:" + Object.prototype.toString.call(v);
  }
  function attempt(fn) { try { return { v: fn() }; } catch (e) { return { e: e }; } }
  // Each case: `make` returns { view, call } fresh per run, `size` is the view's real byte length,
  // and `lie` is the length the replaced property reports for it.
  var CASES = [
    { name: "read.boolean", size: 1, lie: 2, make: function () { var n = D("0101ff"); return { view: n.content, call: function () { return r.boolean(n); } }; } },
    { name: "read.booleanImplicit", size: 1, lie: 2, make: function () { var n = D("8001ff"); return { view: n.content, call: function () { return r.booleanImplicit(n, 0); } }; } },
    { name: "read.integer", size: 1, lie: 2, make: function () { var n = D("020180"); return { view: n.content, call: function () { return r.integer(n); } }; } },
    { name: "read.integerImplicit", size: 1, lie: 2, make: function () { var n = D("800180"); return { view: n.content, call: function () { return r.integerImplicit(n, 0); } }; } },
    { name: "read.enumerated", size: 1, lie: 2, make: function () { var n = D("0a0180"); return { view: n.content, call: function () { return r.enumerated(n); } }; } },
    { name: "read.bitString", size: 2, lie: 1, make: function () { var n = D("03020102"); return { view: n.content, call: function () { return r.bitString(n); } }; } },
    { name: "read.bitStringImplicit", size: 2, lie: 1, make: function () { var n = D("81020102"); return { view: n.content, call: function () { return r.bitStringImplicit(n, 1); } }; } },
    { name: "read.nullValue", size: 0, lie: 8, make: function () { var n = D("0500"); return { view: n.content, call: function () { return r.nullValue(n); } }; } },
    { name: "read.nullImplicit", size: 0, lie: 8, make: function () { var n = D("8000"); return { view: n.content, call: function () { return r.nullImplicit(n, 0); } }; } },
    { name: "read.oid", size: 3, lie: 2, make: function () { var n = D("06032a0304"); return { view: n.content, call: function () { return r.oid(n); } }; } },
    { name: "read.string IA5String with a high byte", size: 2, lie: 1, make: function () { var n = D("16026180"); return { view: n.content, call: function () { return r.string(n); } }; } },
    { name: "read.string VisibleString with a control byte", size: 2, lie: 1, make: function () { var n = D("1a024101"); return { view: n.content, call: function () { return r.string(n); } }; } },
    { name: "read.string BMPString", size: 2, lie: 3, make: function () { var n = D("1e020041"); return { view: n.content, call: function () { return r.string(n); } }; } },
    { name: "read.string UniversalString", size: 4, lie: 5, make: function () { var n = D("1c0400000041"); return { view: n.content, call: function () { return r.string(n); } }; } },
    { name: "decode with a trailing byte", size: 3, lie: 2, make: function () { var buf = Buffer.from("050000", "hex"); return { view: buf, call: function () { return a.decode(buf); } }; } },
    { name: "build.integer from non-minimal content", size: 2, lie: 1, make: function () { var buf = Buffer.from("0001", "hex"); return { view: buf, call: function () { return b.integer(buf); } }; } },
    { name: "build.octetString", size: 3, lie: 2, make: function () { var buf = Buffer.from("aabbcc", "hex"); return { view: buf, call: function () { return b.octetString(buf); } }; } },
    { name: "build.bitString with a set unused bit", size: 1, lie: 2, make: function () { var buf = Buffer.from("01", "hex"); return { view: buf, call: function () { return b.bitString(buf, 1); } }; } },
    { name: "build.sequence", size: 5, lie: 4, make: function () { var buf = Buffer.from("0403aabbcc", "hex"); return { view: buf, call: function () { return b.sequence([buf]); } }; } },
    { name: "sequenceTlv", size: 3, lie: 2, make: function () { var buf = Buffer.from("aabbcc", "hex"); return { view: buf, call: function () { return a.sequenceTlv({ content: buf }); } }; } },
    { name: "build.implicit", size: 3, lie: 4, make: function () { var buf = Buffer.from("020102", "hex"); return { view: buf, call: function () { return b.implicit(0, buf); } }; } },
  ];
  CASES.forEach(function (c) {
    var truth = render(attempt(c.make().call));

    var own = c.make();
    Object.defineProperty(own.view, "length", { value: c.lie, configurable: true });
    var ownOut = render(attempt(own.call));
    check("an own `length` on the view does not change " + c.name + " (" + ownOut + ", want " + truth + ")", ownOut === truth);

    var shared = c.make();
    var res;
    try {
      Object.defineProperty(taProto, "length", {
        get: function () { var n = realGet.call(this); return n === c.size ? c.lie : n; },
        configurable: true,
      });
      res = attempt(shared.call);
    } finally {
      Object.defineProperty(taProto, "length", realLen);
    }
    var protoOut = render(res);
    check("a replaced typed-array `length` getter does not change " + c.name + " (" + protoOut + ", want " + truth + ")", protoOut === truth);
  });
}

// build.implicit -- IMPLICIT [tag] retag of a UNIVERSAL TLV: replace the tag, preserve the source P/C bit
// and content octets (X.680 sec. 30.6). The disambiguation: a CONSTRUCTED source yields a constructed
// context tag; a PRIMITIVE source yields a primitive context tag; the content octets are byte-identical.
function testImplicitRetag() {
  var b = pki.asn1.build;
  var seq = b.sequence([b.integer(1n), b.integer(2n)]);          // constructed source
  var i3 = b.implicit(3, seq);
  check("implicit: SEQUENCE -> [3] constructed (0xA3)", i3[0] === 0xa3);
  var n3 = pki.asn1.decode(i3);
  check("implicit: [3] node is context + constructed", n3.tagClass === "context" && n3.tagNumber === 3 && n3.constructed === true);
  check("implicit: [3] content == the source SEQUENCE content", Buffer.compare(i3.slice(i3.length - n3.length), seq.slice(seq.length - n3.length)) === 0);

  var int = b.integer(2n);                                       // primitive source
  var i0 = b.implicit(0, int);
  check("implicit: INTEGER -> [0] primitive (0x80)", i0[0] === 0x80);
  var n0 = pki.asn1.decode(i0);
  check("implicit: [0] node is context + primitive", n0.tagClass === "context" && n0.tagNumber === 0 && n0.constructed === false);
  check("implicit: [0] content == the source INTEGER content", Buffer.compare(n0.content, pki.asn1.decode(int).content) === 0);

  var bs = b.bitString(Buffer.from([0xaa]), 0);                  // primitive BIT STRING source
  check("implicit: BIT STRING -> [7] primitive (0x87)", b.implicit(7, bs)[0] === 0x87);
  // a source with trailing bytes is not a single well-formed TLV -> the strict decode rejects it.
  check("implicit: rejects a non-single-TLV source", code(function () { b.implicit(0, Buffer.concat([int, int])); }) !== null);
}

// build.namedBitString -- the minimal DER NamedBitList (X.690 sec. 11.2.2): trailing zero bits removed,
// unused-bit count set below the last set bit. Bit 0 = the MSB of the first octet.
function testNamedBitString() {
  var b = pki.asn1.build;
  check("namedBitString [0] -> 03 02 07 80", hex(b.namedBitString([0])) === "03020780");                 // digitalSignature
  check("namedBitString [5,6] -> 03 02 01 06", hex(b.namedBitString([5, 6])) === "03020106");            // keyCertSign + cRLSign, order-independent
  check("namedBitString [6,5] order-independent", hex(b.namedBitString([6, 5])) === "03020106");
  check("namedBitString [8] -> 03 03 07 00 80", hex(b.namedBitString([8])) === "0303070080");            // decipherOnly spills to a second octet
  check("namedBitString [0,7] -> 03 02 00 81", hex(b.namedBitString([0, 7])) === "03020081");            // no unused bits
  check("namedBitString [] -> 03 01 00 (empty)", hex(b.namedBitString([])) === "030100");                // no bits asserted
  check("namedBitString rejects a negative position", code(function () { b.namedBitString([-1]); }) === "asn1/bad-bit-string");
  check("namedBitString rejects a non-integer position", code(function () { b.namedBitString([1.5]); }) === "asn1/bad-bit-string");
  check("namedBitString rejects a non-array", code(function () { b.namedBitString(5); }) === "asn1/bad-bit-string");
  // the emitted BIT STRING decodes back through the strict reader (round-trips to a valid TLV).
  check("namedBitString output is a decodable BIT STRING", pki.asn1.decode(b.namedBitString([5, 6])).tagNumber === 3);

  // The dotted string an OBJECT IDENTIFIER renders to is what every algorithm and extension decision
  // in this toolkit is made on. Each arc was accumulated through the global `BigInt` and appended
  // through the live `push`, so a replacement of either decided the identifier: the same two content
  // octets rendered as `1.2.3` and as `1.2.4`.
  var oidDer = Buffer.from([0x06, 0x02, 42, 3]);
  check("fixture: those octets are the OID 1.2.3", pki.asn1.read.oid(pki.asn1.decode(oidDer)) === "1.2.3");
  var realBigInt = global.BigInt;
  var realPush = Array.prototype.push;
  var dotted, bigIntCalls = 0, pushCalls = 0;
  try {
    global.BigInt = function (v) { bigIntCalls += 1; return realBigInt(v) + 1n; };
    Array.prototype.push = function () { pushCalls += 1; return realPush.apply(this, arguments); };
    dotted = pki.asn1.read.oid(pki.asn1.decode(oidDer));
  } finally {
    global.BigInt = realBigInt;
    Array.prototype.push = realPush;
  }
  check("a replaced BigInt or push cannot decide an OID's dotted form (" + dotted +
    ", BigInt x" + bigIntCalls + ", push x" + pushCalls + ")",
  dotted === "1.2.3" && bigIntCalls === 0 && pushCalls === 0);

  // Appending with `push` STORES at the index, and a store walks the prototype chain for a setter,
  // so an accessor at `Array.prototype[0]` took each arc as it was appended and answered with
  // another: the same octets rendered `1.3.3`. Capturing `push` does not close that; defining the
  // index on the array itself does.
  var protoSetterCalls = 0, dottedUnderSetter;
  Object.defineProperty(Array.prototype, "0", {
    configurable: true, enumerable: false,
    get: function () { return undefined; },
    set: function (v) { protoSetterCalls += 1; Object.defineProperty(this, "0", { value: 1n, writable: true, enumerable: true, configurable: true }); },
  });
  try { dottedUnderSetter = pki.asn1.read.oid(pki.asn1.decode(oidDer)); }
  finally { delete Array.prototype[0]; }
  check("an inherited index setter cannot take an OID's arcs as they are appended (" +
    dottedUnderSetter + ", setter x" + protoSetterCalls + ")",
  dottedUnderSetter === "1.2.3" && protoSetterCalls === 0);

  // The decoded children of a constructed value are what every format module in this toolkit reads
  // its fields out of. Appended by storing at the index, the store consulted a setter inherited from
  // the array prototype, which received each child as it was decoded and could define another node in
  // its place: measured on a SEQUENCE of two INTEGERs, the first value came back as 9 instead of 1.
  var seqDer = Buffer.from("3006020101020102", "hex");
  check("fixture: those bytes are a SEQUENCE of the INTEGERs 1 and 2",
    pki.asn1.read.integer(pki.asn1.decode(seqDer).children[0]) === 1n &&
    pki.asn1.read.integer(pki.asn1.decode(seqDer).children[1]) === 2n);
  var childSetterCalls = 0, decodedUnderSetter;
  Object.defineProperty(Array.prototype, "0", {
    configurable: true, enumerable: false,
    get: function () { return undefined; },
    set: function (v) {
      childSetterCalls += 1;
      Object.defineProperty(this, "0", {
        value: { tagClass: "universal", tagNumber: 2, content: Buffer.from([9]), children: null, bytes: Buffer.from([2, 1, 9]) },
        writable: true, enumerable: true, configurable: true,
      });
    },
  });
  try { decodedUnderSetter = pki.asn1.decode(seqDer); }
  finally { delete Array.prototype[0]; }
  check("an inherited index setter cannot replace a decoded child (first INTEGER " +
    pki.asn1.read.integer(decodedUnderSetter.children[0]) + ", setter x" + childSetterCalls + ")",
  decodedUnderSetter.children.length === 2 &&
    pki.asn1.read.integer(decodedUnderSetter.children[0]) === 1n && childSetterCalls === 0);

  // The ENCODER side of the same mechanism. Four of its byte lists were built by prepending or by
  // assigning at the index, and both are stores: an accessor inherited at an array index took the
  // octets as they were produced, and the decisions made from those lists -- whether a positive
  // INTEGER needs a leading zero, which octet carries the continuation bit -- were then read back
  // through the hole a store leaves. Each list is now written into the output directly, so the
  // emitted bytes are the ones the value describes.
  //
  // The expected encodings are taken BEFORE the accessor is installed, for two reasons: they are the
  // control, and a getter that calls back into a builder recurses until the stack is gone.
  var ENC = {
    "an INTEGER whose top octet has the high bit set": function () { return pki.asn1.build.integer(0x80n); },
    "an INTEGER of eight content octets": function () { return pki.asn1.build.integer(0x123456789abcdefn); },
    "a negative INTEGER": function () { return pki.asn1.build.integer(-300n); },
    "a SEQUENCE with a multi-octet length": function () { return pki.asn1.build.sequence([pki.asn1.build.octetString(Buffer.alloc(300, 7))]); },
    "an OBJECT IDENTIFIER with multi-octet sub-identifiers": function () { return pki.asn1.build.oid("1.2.840.113549.1.1.11"); },
    "a high-tag-number identifier": function () { return pki.asn1.encode(0x00, false, 31, Buffer.from([1, 2, 3])); },
  };
  // `got` and `threw` are filled with own slots up front for the same reason: assigning at an index
  // the array has no own property at is itself a store, so a results array built under the accessor
  // would lose its own first entry to the setter being measured.
  var encNames = Object.keys(ENC);
  var want = encNames.map(function (k) { return ENC[k](); });
  var marker = Buffer.from([0x99]);
  var encStores = 0;
  var got = encNames.map(function () { return null; });
  var threw = encNames.map(function () { return null; });
  Object.defineProperty(Array.prototype, "0", {
    configurable: true, enumerable: false,
    get: function () { return marker; },
    set: function () { encStores += 1; },
  });
  try {
    for (var ei = 0; ei < encNames.length; ei++) {
      try { got[ei] = ENC[encNames[ei]](); threw[ei] = null; }
      catch (e) { got[ei] = null; threw[ei] = e; }
    }
  } finally { delete Array.prototype[0]; }
  for (var ej = 0; ej < encNames.length; ej++) {
    check("an inherited index setter cannot change the bytes of " + encNames[ej] + " (" +
      (threw[ej] ? "threw " + threw[ej].constructor.name : got[ej].toString("hex").slice(0, 32)) +
      ", want " + want[ej].toString("hex").slice(0, 32) + ")",
    threw[ej] === null && Buffer.isBuffer(got[ej]) && got[ej].equals(want[ej]));
  }
  check("and the encoder stored at no array index while it built them (" + encStores + " stores)",
    encStores === 0);
}

// A SEQUENCE's content may be any byte view: its bytes are copied whatever the view's element type, so
// a DataView or a Uint16Array over `05 00` writes `30 02 05 00`, never a length with zeros behind it.
function testSequenceTlvContentViews() {
  var bytes = Uint8Array.from([0x05, 0x00]);
  var dv = new DataView(bytes.buffer.slice(0));
  var u16 = new Uint16Array(bytes.buffer.slice(0));
  var withOffset = new DataView(Uint8Array.from([0xff, 0x05, 0x00, 0xff]).buffer, 1, 2);
  [["a DataView", dv], ["a Uint16Array", u16], ["a DataView at an offset", withOffset]].forEach(function (row) {
    var out = null, err = null;
    try { out = pki.asn1.sequenceTlv({ content: row[1] }); } catch (e) { err = e; }
    check("sequenceTlv copies the bytes of " + row[0] + " content (" + (out ? out.toString("hex") : err && err.message) + ")",
      out !== null && out.toString("hex") === "30020500");
  });
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
