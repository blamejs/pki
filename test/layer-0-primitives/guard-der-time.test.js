// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- guard-der: the DER content rules of the useful time types DATE, TIME-OF-DAY,
 * DATE-TIME and DURATION (X.680 sec. 38.4, universal tags 31 to 34).
 *
 * X.690 sec. 8.26.2.2 to 8.26.5.2 encode each as the UTF-8 value notation with the hyphens, the
 * colons, the T of a date-time and the P of a duration removed, and X.690 sec. 11.9.1 puts a
 * duration in its canonical form: a full stop for the decimal sign, and no zero-valued component
 * except the least significant one present. A value that meets the rule is read and can be written;
 * one that breaks it is refused on read and on write.
 *
 * Oracle: the clause text above and the ISO 8601 calendar, applied to literal octet strings written
 * out here rather than produced by the toolkit's own builder.
 */

var der = require("../../lib/guard-der");
var errors = require("../../lib/framework-error");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;

var TestError = errors.defineClass("TestError");
function E(code, message) { return new TestError(code, message); }

/** One TLV of universal tag 31 to 34 (the high-tag-number form 1F tt) around ASCII content. */
function tlv(tag, text) {
  var content = Buffer.from(text, "latin1");
  if (content.length > 127) throw new Error("fixture too long");
  return Buffer.concat([Buffer.from([0x1f, tag, content.length]), content]);
}
function readCode(buf) { try { der.tlv(buf, E, "t/bad", "x"); return "NO-THROW"; } catch (e) { return e.code; } }
function writeCode(buf) { try { der.tlvToWrite(buf, E, "t/bad", "x"); return "NO-THROW"; } catch (e) { return e.code; } }

var DATE = 31, TIME_OF_DAY = 32, DATE_TIME = 33, DURATION = 34;

var VALID = [
  ["DATE", DATE, "20261214"], ["DATE leap day 2024", DATE, "20240229"], ["DATE leap day 2000", DATE, "20000229"],
  ["DATE first Gregorian year", DATE, "15821015"], ["DATE last year", DATE, "99991231"],
  ["TIME-OF-DAY", TIME_OF_DAY, "235959"], ["TIME-OF-DAY midnight start", TIME_OF_DAY, "000000"],
  ["TIME-OF-DAY midnight end", TIME_OF_DAY, "240000"], ["TIME-OF-DAY leap second", TIME_OF_DAY, "235960"],
  ["DATE-TIME", DATE_TIME, "20261214093000"],
  ["DURATION years", DURATION, "1Y"], ["DURATION full", DURATION, "1Y2M3DT4H5M6S"],
  ["DURATION time only", DURATION, "T30M"], ["DURATION weeks", DURATION, "2W"],
  ["DURATION fraction on the last component", DURATION, "T1H0.5M"], ["DURATION fractional weeks", DURATION, "1.5W"],
  ["DURATION zero as the only component", DURATION, "T0S"], ["DURATION zero as the last component", DURATION, "1Y0M"],
  ["DURATION days and seconds", DURATION, "3DT1S"],
  ["DURATION single zero digit", DURATION, "0D"], ["DURATION single zero digit with a fraction", DURATION, "T0.5H"],
  ["DURATION integral part ending in zero", DURATION, "10D"], ["DURATION integral part with an inner zero", DURATION, "T105M"],
  ["DURATION fraction with a leading zero digit", DURATION, "T1.05S"],
];

var INVALID = [
  ["DATE empty", DATE, ""], ["DATE with hyphens (the value notation, not the encoding)", DATE, "2026-12-14"],
  ["DATE seven digits", DATE, "2026121"], ["DATE month 13", DATE, "20261314"], ["DATE month 00", DATE, "20260014"],
  ["DATE day 00", DATE, "20261200"], ["DATE 31 April", DATE, "20260431"], ["DATE 29 February 2026", DATE, "20260229"],
  ["DATE 29 February 1900", DATE, "19000229"], ["DATE year before 1582", DATE, "15811231"], ["DATE letter", DATE, "2026121a"],
  ["TIME-OF-DAY empty", TIME_OF_DAY, ""], ["TIME-OF-DAY with colons", TIME_OF_DAY, "23:59:59"],
  ["TIME-OF-DAY hour 25", TIME_OF_DAY, "250000"], ["TIME-OF-DAY 24 past midnight", TIME_OF_DAY, "240001"],
  ["TIME-OF-DAY minute 60", TIME_OF_DAY, "236000"], ["TIME-OF-DAY second 61", TIME_OF_DAY, "235961"],
  ["TIME-OF-DAY UTC designator", TIME_OF_DAY, "235959Z"],
  ["DATE-TIME empty", DATE_TIME, ""], ["DATE-TIME with T", DATE_TIME, "20261214T093000"],
  ["DATE-TIME bad day", DATE_TIME, "20260230093000"], ["DATE-TIME bad hour", DATE_TIME, "20261214253000"],
  ["DURATION empty", DURATION, ""], ["DURATION with its P", DURATION, "P1Y"], ["DURATION bare T", DURATION, "T"],
  ["DURATION trailing T", DURATION, "1YT"], ["DURATION no designator", DURATION, "12"],
  ["DURATION out of order", DURATION, "1M1Y"], ["DURATION repeated", DURATION, "1Y1Y"],
  ["DURATION time unit before T", DURATION, "1H"], ["DURATION weeks with another component", DURATION, "1W1D"],
  ["DURATION comma decimal sign", DURATION, "T0,5S"], ["DURATION fraction not last", DURATION, "1.5YT1H"],
  ["DURATION empty fraction", DURATION, "1.Y"], ["DURATION zero not last", DURATION, "0Y1M"],
  ["DURATION zero before T", DURATION, "0DT1H"], ["DURATION two T", DURATION, "T1HT1M"],
  ["DURATION lower case", DURATION, "1y"],
  ["DURATION leading zero in days", DURATION, "01D"], ["DURATION leading zero in hours", DURATION, "T01H"],
  ["DURATION leading zero in weeks", DURATION, "01W"], ["DURATION leading zeros in years", DURATION, "001Y"],
  ["DURATION leading zero on the last component", DURATION, "1YT1H01M"], ["DURATION zero written twice", DURATION, "T00S"],
  ["DURATION leading zero before a fraction", DURATION, "T00.5H"],
];

function testContentRules() {
  VALID.forEach(function (v) {
    var buf = tlv(v[1], v[2]);
    check("read accepts a " + v[0] + " (" + v[2] + ")", readCode(buf) === "NO-THROW");
    check("write accepts a " + v[0] + " (" + v[2] + ")", writeCode(buf) === "NO-THROW");
  });
  INVALID.forEach(function (v) {
    var buf = tlv(v[1], v[2]);
    check("read refuses a " + v[0] + " (" + JSON.stringify(v[2]) + ")", readCode(buf) === "t/bad");
    check("write refuses a " + v[0] + " (" + JSON.stringify(v[2]) + ")", writeCode(buf) === "t/bad");
  });
  var nestedBad = Buffer.concat([Buffer.from([0x30, 0x0b]), tlv(DATE, "20261314")]);
  check("a DATE nested in a SEQUENCE is checked on read", readCode(nestedBad) === "t/bad");
  var nestedOk = Buffer.concat([Buffer.from([0x30, 0x0b]), tlv(DATE, "20261214")]);
  check("CONTROL a valid DATE nested in a SEQUENCE is writable", writeCode(nestedOk) === "NO-THROW");
  /* TIME (tag 14) and the two IRI types carry no content rule here, so they are refused on read and
     on write alike. */
  [["TIME", Buffer.from("0e0131", "hex")], ["OID-IRI", Buffer.from("1f23022f61", "hex")],
    ["RELATIVE-OID-IRI", Buffer.from("1f240161", "hex")]].forEach(function (u) {
    check(u[0] + " is refused on read", readCode(u[1]) === "t/bad");
    check(u[0] + " is refused on write", writeCode(u[1]) === "t/bad");
  });
}

/** The shipped consumer paths: a pre-encoded otherName value written by `pki.x509.sign`, and a
 *  subject AttributeValue read by `pki.schema.x509.parse`. */
async function testConsumerPaths() {
  var s = signing.makeSigner("ed25519");
  function leaf(value) {
    return { subject: "tt", subjectPublicKey: s.spki, notBefore: new Date("2026-01-01T00:00:00Z"),
      notAfter: new Date("2030-01-01T00:00:00Z"),
      extensions: { subjectAltName: [{ otherName: { typeId: "1.3.6.1.4.1.99999.7", value: value } }] } };
  }
  async function signCode(value) {
    try { await pki.x509.sign(leaf(value), { key: s.key }); return "NO-THROW"; } catch (e) { return e.code; }
  }
  var cases = [["DATE", DATE, "20261214", "20261314"], ["TIME-OF-DAY", TIME_OF_DAY, "093000", "093060a"],
    ["DATE-TIME", DATE_TIME, "20261214093000", "20261214096000"], ["DURATION", DURATION, "T1H30M", "0HT"]];
  for (var i = 0; i < cases.length; i++) {
    var c = cases[i];
    var good = tlv(c[1], c[2]);
    var der2 = await pki.x509.sign(leaf(good), { key: s.key });
    var san = pki.schema.x509.parse(der2).extensions.filter(function (e) { return (e.name || e.oid) === "subjectAltName"; })[0];
    check("x509.sign writes a valid " + c[0] + " otherName value as given",
      san !== undefined && san.value.toString("hex").indexOf(good.toString("hex")) !== -1);
    var badCode = await signCode(tlv(c[1], c[3]));
    check("x509.sign refuses an invalid " + c[0] + " otherName value x509/bad-input (got " + badCode + ")",
      badCode === "x509/bad-input");
  }
  var issued = Buffer.from(await pki.x509.sign({ subject: [{ commonName: "ttt" }], subjectPublicKey: s.spki,
    notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2030-01-01T00:00:00Z") }, { key: s.key }));
  var oldValue = pki.asn1.build.utf8("ttt");
  function withSubjectValue(value) {
    var at = issued.lastIndexOf(oldValue);   // the subject; the issuer of this self-issued certificate comes first
    if (at < 0 || value.length !== oldValue.length) throw new Error("fixture: subject value not found or not the same length");
    return Buffer.concat([issued.subarray(0, at), value, issued.subarray(at + value.length)]);
  }
  function parseCode(buf) { try { pki.schema.x509.parse(buf); return "NO-THROW"; } catch (e) { return e.code; } }
  check("CONTROL a same-length UTF8String subject value parses", parseCode(withSubjectValue(Buffer.from("0c03616263", "hex"))) === "NO-THROW");
  check("a subject AttributeValue that is an invalid DURATION is refused on read",
    parseCode(withSubjectValue(tlv(DURATION, "1y"))) === "x509/bad-atv");
  check("CONTROL a subject AttributeValue that is a valid DURATION reads as #hex",
    pki.schema.x509.parse(withSubjectValue(tlv(DURATION, "1W"))).subject.rdns[0][0].value === "#" + tlv(DURATION, "1W").toString("hex"));
}

async function run() {
  testContentRules();
  await testConsumerPaths();
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
