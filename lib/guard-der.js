// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal
var _compare = require("./guard-intrinsic").compare;
var _freeze = require("./guard-intrinsic").freeze;
var _forEach = require("./guard-intrinsic").forEach;
var _sizeOf = require("./guard-intrinsic").sizeOf;
var _create = require("./guard-intrinsic").create;
var constants = require("./constants");
var limits = require("./guard-limits");
var _isBuffer = require("./guard-intrinsic").isBuffer;
var _isArray = require("./guard-intrinsic").isArray;
var _append = require("./guard-intrinsic").append;

var asn1 = null;
function _asn1() { if (asn1 === null) asn1 = require("./asn1-der"); return asn1; }

/** @internal Everything this file needs from the codec, captured in ONE step on first use: the two
 *  functions it calls, the two tag NUMBERS it compares against, and the reader table. Read per call
 *  instead, each is a property of a module object anything sharing the process can assign to, and
 *  the verdict follows the assignment: `reservedUniversalTag` replaced by a function answering
 *  `true` made `tlv` refuse a valid NULL, and `TAGS.SEQUENCE` reassigned made both `element` and
 *  `tlv` refuse a valid empty SEQUENCE. The tag numbers are copied out rather than the table kept,
 *  because freezing a record holding a reference leaves what it points at writable. One step rather
 *  than two because two initialize at different first calls, and the gap between them was itself a
 *  window: warming the codec through a context node left the readers uncaptured, and `read.nullValue`
 *  replaced in between turned a NULL with content from refused into accepted. The capture is lazy
 *  because the codec requires this file, so neither can be required at the other's load. */
var CODEC = null;
var FRACTIONAL = _create(null);
FRACTIONAL.allowFractional = true;
_freeze(FRACTIONAL);
function _codec() {
  if (CODEC !== null) return CODEC;
  var m = _asn1();
  var R = m.read, T = m.TAGS;
  var readers = _create(null);
  readers[T.BOOLEAN] = R.boolean; readers[T.INTEGER] = R.integer; readers[T.ENUMERATED] = R.enumerated;
  readers[T.BIT_STRING] = R.bitString; readers[T.OCTET_STRING] = R.octetString;
  readers[T.NULL] = R.nullValue; readers[T.OBJECT_IDENTIFIER] = R.oid; readers[T.UTC_TIME] = R.time;
  /** @internal X.690 sec. 11.7 allows a GeneralizedTime fraction in DER when it has no trailing zero,
   *  so the content rule here is the codec's fractional form, which still refuses a trailing zero, an
   *  empty fraction and a comma. RFC 5280 sec. 4.1.2.5.2 forbids a fraction in the certificate and CRL
   *  time fields; the format readers apply that rule to those fields. */
  var readTime = R.time;
  readers[T.GENERALIZED_TIME] = function (n) { return readTime(n, FRACTIONAL); };
  readers[T.NUMERIC_STRING] = R.numericString;
  _forEach([T.UTF8_STRING, T.PRINTABLE_STRING, T.IA5_STRING, T.TELETEX_STRING, T.VISIBLE_STRING,
    T.BMP_STRING, T.UNIVERSAL_STRING], function (t) { readers[t] = R.string; });
  /** @internal The universal types X.680 gives the constructed form only. Every other assigned
   *  universal type is primitive in DER (X.690 sec. 10.2 for the string types), and the codec refuses
   *  either form on the wrong type before a node exists. */
  var constructedOnly = _create(null);
  _forEach([T.SEQUENCE, T.SET, T.EXTERNAL, T.EMBEDDED_PDV, T.CHARACTER_STRING],
    function (t) { constructedOnly[t] = true; });
  CODEC = _freeze({
    decode: m.decode,
    reservedUniversalTag: m.reservedUniversalTag,
    SEQUENCE: T.SEQUENCE,
    SET: T.SET,
    EXTERNAL: T.EXTERNAL,
    EMBEDDED_PDV: T.EMBEDDED_PDV,
    CHARACTER_STRING: T.CHARACTER_STRING,
    OBJECT_IDENTIFIER: T.OBJECT_IDENTIFIER,
    INTEGER: T.INTEGER,
    NULL: T.NULL,
    BIT_STRING: T.BIT_STRING,
    readers: _freeze(readers),
    constructedOnly: _freeze(constructedOnly),
  });
  return CODEC;
}

/** @internal X.680 Table 1 tag numbers the codec's TAGS table does not name. */
var TAG_REAL = 9;
var TAG_RELATIVE_OID = 13;

function _isDigit(o) { return o >= 0x30 && o <= 0x39; }

/** @internal The DER content rule of REAL (X.690 sec. 8.5 and 11.3), as the reason a content breaks
 *  it, or `null` when it holds. Plus zero is no content octets. A special value (PLUS-INFINITY,
 *  MINUS-INFINITY, NOT-A-NUMBER, minus zero) is exactly one octet 0x40 to 0x43. A binary encoding
 *  uses base 2 and a scaling factor of 0, writes the exponent and the mantissa in the fewest octets,
 *  and has an odd mantissa. A decimal encoding is ISO 6093 NR3 with no space, a mantissa whose first
 *  and last digits are not 0 followed by ".E", and an exponent of "+0" or a signed run of digits
 *  whose first digit is not 0 and which carries no plus sign. */
function _realReason(c) {
  var n = _sizeOf(c);
  if (n === 0) return null;
  var f = c[0];
  if ((f & 0x80) !== 0) {
    if ((f & 0x30) !== 0) return "a binary REAL must use base 2 (X.690 sec. 11.3.1)";
    if ((f & 0x0c) !== 0) return "a binary REAL must have a scaling factor of 0 (X.690 sec. 11.3.1)";
    var ef = f & 0x03, eStart = 1, eLen = ef + 1;
    if (ef === 3) {
      if (n < 2) return "a binary REAL is missing its exponent length octet";
      eLen = c[1];
      eStart = 2;
      if (eLen < 4) return "a binary REAL exponent of " + eLen + " octets must use the fixed exponent formats (X.690 sec. 11.3.1)";
    }
    var mStart = eStart + eLen;
    if (mStart >= n) return "a binary REAL must carry its exponent and a non-zero mantissa";
    if (eLen > 1 && ((c[eStart] === 0x00 && (c[eStart + 1] & 0x80) === 0) ||
        (c[eStart] === 0xff && (c[eStart + 1] & 0x80) !== 0))) {
      return "a binary REAL exponent must use the fewest octets (X.690 sec. 11.3.1)";
    }
    if (c[mStart] === 0x00) return "a binary REAL mantissa must use the fewest octets and be non-zero (X.690 sec. 8.5.2, 11.3.1)";
    if ((c[n - 1] & 0x01) === 0) return "a binary REAL mantissa must be odd (X.690 sec. 11.3.1)";
    return null;
  }
  if ((f & 0x40) !== 0) {
    if (n !== 1 || f > 0x43) return "a special REAL value is one octet 0x40 to 0x43 (X.690 sec. 8.5.9)";
    return null;
  }
  if (f !== 0x03) return "a decimal REAL must use the ISO 6093 NR3 form (X.690 sec. 11.3.2)";
  var i = 1;
  if (i < n && c[i] === 0x2d) i++;
  var ms = i;
  while (i < n && _isDigit(c[i])) i++;
  if (i === ms || c[ms] === 0x30 || c[i - 1] === 0x30) {
    return "a decimal REAL mantissa must be digits whose first and last are not 0 (X.690 sec. 11.3.2)";
  }
  if (i + 2 > n || c[i] !== 0x2e || c[i + 1] !== 0x45) return "a decimal REAL mantissa must be followed by \".E\" (X.690 sec. 11.3.2)";
  i += 2;
  if (n - i === 2 && c[i] === 0x2b && c[i + 1] === 0x30) return null;
  if (i < n && c[i] === 0x2d) i++;
  var es = i;
  while (i < n && _isDigit(c[i])) i++;
  if (i !== n || i === es || c[es] === 0x30) {
    return "a decimal REAL exponent must be \"+0\" or digits not starting with 0, with no plus sign (X.690 sec. 11.3.2)";
  }
  return null;
}

/** @internal The DER content rule of RELATIVE-OID (X.690 sec. 8.20): one or more subidentifiers,
 *  each in the fewest base-128 octets, the last octet of the content ending a subidentifier. */
function _relativeOidReason(c) {
  var n = _sizeOf(c);
  if (n === 0) return "a RELATIVE-OID must carry at least one subidentifier (X.690 sec. 8.20.2)";
  var start = true;
  for (var i = 0; i < n; i++) {
    if (start && c[i] === 0x80) return "a RELATIVE-OID subidentifier must use the fewest octets (X.690 sec. 8.20.2)";
    start = (c[i] & 0x80) === 0;
  }
  if (!start) return "a RELATIVE-OID ends inside a subidentifier (X.690 sec. 8.20.2)";
  return null;
}

/** @internal X.680 Table 1 tag numbers of the useful time types (X.680 sec. 38.4). */
var TAG_DATE = 31;
var TAG_TIME_OF_DAY = 32;
var TAG_DATE_TIME = 33;
var TAG_DURATION = 34;

/** @internal The value of the `count` decimal digits at `at`, or -1 when any of them is not a digit. */
function _digitsValue(c, at, count) {
  var v = 0;
  for (var i = at; i < at + count; i++) {
    if (!_isDigit(c[i])) return -1;
    v = v * 10 + (c[i] - 0x30);
  }
  return v;
}

function _isLeapYear(y) { return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0; }
var DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** @internal The eight content octets of a date at `at`, YYYYMMDD: X.680 sec. 38.4.1 defines DATE as
 *  TIME (SETTINGS "Basic=Date Date=YMD Year=Basic"), whose value notation (X.680 Table 7) is the ISO
 *  8601 calendar date YYYY-MM-DD. "Year=Basic" holds "a year in the range 1582 to 9999" (X.680 Table 6).
 *  X.690 sec. 8.26.2.2 encodes "the value notation, after the removal of initial and final QUOTATION
 *  MARK (34) characters and all HYPHEN-MINUS (45) characters". The day is checked against its month in
 *  the Gregorian calendar. */
function _dateAt(c, at) {
  var y = _digitsValue(c, at, 4), m = _digitsValue(c, at + 4, 2), d = _digitsValue(c, at + 6, 2);
  if (y < 0 || m < 0 || d < 0) return "a date must be eight digits YYYYMMDD (X.690 sec. 8.26.2.2)";
  if (y < 1582) return "a date year must be in the range 1582 to 9999 (X.680 Table 6, Year=Basic)";
  if (m < 1 || m > 12) return "a date month must be 01 to 12";
  var dim = m === 2 && _isLeapYear(y) ? 29 : DAYS_IN_MONTH[m - 1];
  if (d < 1 || d > dim) return "a date day must be 01 to " + dim + " in month " + m + " of " + y;
  return null;
}

/** @internal The six content octets of a time of day at `at`, HHMMSS: X.680 sec. 38.4.2 defines
 *  TIME-OF-DAY as TIME (SETTINGS "Basic=Time Time=HMS Local-or-UTC=L"), whose value notation is the
 *  ISO 8601 local time hh:mm:ss. X.690 sec. 8.26.3.2 encodes it "after the removal of initial and final
 *  QUOTATION MARK (34) characters and all COLON (58) characters". Hours are 00 to 24, and X.680 Table 7
 *  uses hour 24 only for "midnight at end of day", so 24 carries minutes and seconds of 00. Seconds run
 *  to 60 for the ISO 8601 positive leap second. */
function _timeAt(c, at) {
  var h = _digitsValue(c, at, 2), mi = _digitsValue(c, at + 2, 2), s = _digitsValue(c, at + 4, 2);
  if (h < 0 || mi < 0 || s < 0) return "a time of day must be six digits HHMMSS (X.690 sec. 8.26.3.2)";
  if (h > 24 || mi > 59 || s > 60) return "a time of day must have hours 00 to 24, minutes 00 to 59 and seconds 00 to 60";
  if (h === 24 && (mi !== 0 || s !== 0)) return "hour 24 is only midnight at the end of the day, 240000 (X.680 Table 7)";
  return null;
}

function _dateReason(c) {
  if (_sizeOf(c) !== 8) return "a DATE is exactly eight digits YYYYMMDD (X.680 sec. 38.4.1, X.690 sec. 8.26.2.2)";
  return _dateAt(c, 0);
}

function _timeOfDayReason(c) {
  if (_sizeOf(c) !== 6) return "a TIME-OF-DAY is exactly six digits HHMMSS (X.680 sec. 38.4.2, X.690 sec. 8.26.3.2)";
  return _timeAt(c, 0);
}

/** @internal X.680 sec. 38.4.3 defines DATE-TIME with the date and time settings of the two types
 *  above, and X.690 sec. 8.26.4.2 removes the hyphens, the colons "and the LATIN CAPITAL LETTER T
 *  character", which leaves YYYYMMDDHHMMSS. */
function _dateTimeReason(c) {
  if (_sizeOf(c) !== 14) return "a DATE-TIME is exactly fourteen digits YYYYMMDDHHMMSS (X.680 sec. 38.4.3, X.690 sec. 8.26.4.2)";
  return _dateAt(c, 0) || _timeAt(c, 8);
}

var DURATION_DATE_UNITS = [0x59, 0x4d, 0x44];
var DURATION_TIME_UNITS = [0x48, 0x4d, 0x53];

/** @internal DURATION (X.680 sec. 38.4.4) is TIME (SETTINGS "Basic=Interval Interval-type=D"), whose
 *  value notation is the ISO 8601 sec. 4.4.3.2 duration: PnW, or PnYnMnDTnHnMnS with any of the
 *  components absent. X.690 sec. 8.26.5.2 encodes it after the removal of "the LATIN CAPITAL LETTER P
 *  character", so the content is nW, or [nY][nM][nD][T[nH][nM][nS]]. X.680 sec. 38.4.4.3 NOTE 1:
 *  "at least one of the time components be present ... but that no other time components be present
 *  when the week is present"; a T is followed by at least one time component. NOTE 2: "The
 *  fractional-part always applies to the least significant time component that is present", so only
 *  the last component carries a fraction, of at least one digit. X.690 sec. 11.9.1 a) converts "all
 *  commas used as decimal signs" to full stop, and 11.9.1 d) removes "all zero time components except
 *  the least significant time component that is present", so in DER the decimal sign is a full stop
 *  and a zero-valued component is the last one or absent. X.680 sec. 38.3.6.11: "The integral part of a
 *  designation shall not contain leading zeros unless it is the single digit zero, optionally followed by
 *  a fractional part. There shall be at least one digit in the integral part if there is a following
 *  fractional part." */
function _durationReason(c) {
  var n = _sizeOf(c), i = 0, count = 0, lastZero = false, sawFraction = false, inTime = false, unitAt = 0;
  var units = DURATION_DATE_UNITS;
  if (n === 0) return "a DURATION carries at least one time component (X.680 sec. 38.4.4.3)";
  while (i < n) {
    if (c[i] === 0x54) {
      if (inTime || i === n - 1) return "a DURATION T must be followed by at least one hour, minute or second component and appear once";
      inTime = true; units = DURATION_TIME_UNITS; unitAt = 0; i++;
      continue;
    }
    if (sawFraction) return "a DURATION fraction belongs to the least significant component present (X.680 sec. 38.4.4.3 NOTE 2)";
    if (lastZero) return "a zero-valued DURATION component other than the least significant one is removed in DER (X.690 sec. 11.9.1 d)";
    var start = i, zero = true;
    while (i < n && _isDigit(c[i])) { if (c[i] !== 0x30) zero = false; i++; }
    if (i === start) return "a DURATION component must start with a digit";
    if (c[start] === 0x30 && i - start > 1) {
      return "a DURATION component's integral part has no leading zero unless it is the single digit zero (X.680 sec. 38.3.6.11)";
    }
    if (i < n && (c[i] === 0x2e || c[i] === 0x2c)) {
      if (c[i] === 0x2c) return "a DURATION decimal sign is a full stop in DER (X.690 sec. 11.9.1 a)";
      var fs = ++i;
      while (i < n && _isDigit(c[i])) { if (c[i] !== 0x30) zero = false; i++; }
      if (i === fs) return "a DURATION fraction carries at least one digit";
      sawFraction = true;
    }
    if (i >= n) return "a DURATION component must end with its designator";
    var u = c[i++];
    if (!inTime && count === 0 && u === 0x57) {
      if (i !== n) return "a DURATION in weeks carries no other component (X.680 sec. 38.4.4.3 NOTE 1)";
      return null;
    }
    while (unitAt < units.length && units[unitAt] !== u) unitAt++;
    if (unitAt === units.length) {
      return "a DURATION " + (inTime ? "time" : "date") + " component must be " + (inTime ? "H, M, S" : "Y, M, D") +
        " in that order, each at most once";
    }
    unitAt++;
    count++;
    lastZero = zero;
  }
  return null;
}

var TAG_OBJECT_DESCRIPTOR = 7;
var TAG_GRAPHIC_STRING = 25;
var TAG_GENERAL_STRING = 27;

/** @internal The DER content rule this toolkit checks for GraphicString, ObjectDescriptor (an
 *  IMPLICIT GraphicString, X.680 sec. 48) and GeneralString. Each starts with ISO-IR 6 (ASCII)
 *  designated and invoked as G0 (X.690 sec. 8.23.5.2 Table 3), so a value holding only octets 0x20
 *  to 0x7E designates no other register entry and is the one encoding X.690 sec. 11.4 allows for it.
 *  An escape sequence and an octet of 0x80 or above are refused: deciding whether a value using
 *  another register entry is canonical needs the International Register of Coded Character Sets,
 *  which the toolkit does not carry. A control character and DELETE are refused for all three.
 *  GraphicString and ObjectDescriptor have neither in their repertoire (X.680 Table 8). GeneralString
 *  has both, and the toolkit refuses its C0 controls and DELETE because a control byte in a name is
 *  the CVE-2009-2408 class. */
function _g0GraphicReason(c) {
  var n = _sizeOf(c);
  for (var i = 0; i < n; i++) {
    var o = c[i];
    if (o < 0x20 || o > 0x7e) {
      return "the toolkit checks this type only in the ASCII G0 set assumed at its start, and octet " + i +
        " is outside 0x20 to 0x7E (an escape sequence, a control character, DELETE or an 8-bit octet; " +
        "X.690 sec. 8.23.5.2 Table 3 and sec. 11.4)";
    }
  }
  return null;
}

/** @internal GeneralString starts with the C0 set, SPACE, G0 (ASCII) and DELETE (X.690 sec. 8.23.5.2
 *  Table 3), so every octet 0x00 to 0x7F but ESC, which designates another register entry, is in that
 *  initial repertoire. A name refuses the control characters through `guard.name` (CVE-2009-2408). */
function _generalStringReason(c) {
  var n = _sizeOf(c);
  for (var i = 0; i < n; i++) {
    var o = c[i];
    if (o === 0x1b || o > 0x7f) {
      return "the toolkit checks this type only in the C0 and ASCII G0 sets assumed at its start, and octet " + i +
        " is outside them (an escape sequence or an 8-bit octet; X.690 sec. 8.23.5.2 Table 3 and sec. 11.4)";
    }
  }
  return null;
}

var CONTENT_RULES = _create(null);
CONTENT_RULES[TAG_OBJECT_DESCRIPTOR] = _g0GraphicReason;
CONTENT_RULES[TAG_REAL] = _realReason;
CONTENT_RULES[TAG_RELATIVE_OID] = _relativeOidReason;
CONTENT_RULES[TAG_GRAPHIC_STRING] = _g0GraphicReason;
CONTENT_RULES[TAG_GENERAL_STRING] = _generalStringReason;
CONTENT_RULES[TAG_DATE] = _dateReason;
CONTENT_RULES[TAG_TIME_OF_DAY] = _timeOfDayReason;
CONTENT_RULES[TAG_DATE_TIME] = _dateTimeReason;
CONTENT_RULES[TAG_DURATION] = _durationReason;
_freeze(CONTENT_RULES);

function _isTagged(m, cls, num, constructed) {
  return m.tagClass === cls && m.tagNumber === num && m.constructed === constructed;
}

/** @internal An IMPLICIT-tagged primitive member held to the content rule of the universal type its
 *  tag replaces, through the codec's reader for that type. */
function _implicitContent(m, underlying, C, E, code, label) {
  var reader = C.readers[underlying];
  try { reader({ tagClass: "universal", tagNumber: underlying, constructed: false, content: m.content, bytes: m.bytes }); }
  catch (e) { throw E(code, label + " carries an IMPLICIT-tagged value that is not valid DER for its type", e); }
}

/** @internal EXTERNAL (X.690 sec. 8.18): SEQUENCE { direct-reference OBJECT IDENTIFIER OPTIONAL,
 *  indirect-reference INTEGER OPTIONAL, data-value-descriptor ObjectDescriptor OPTIONAL, encoding
 *  CHOICE { single-ASN1-type [0] EXPLICIT, octet-aligned [1] IMPLICIT OCTET STRING, arbitrary [2]
 *  IMPLICIT BIT STRING } }. The universal members were walked before this runs. X.690 sec. 8.18.4
 *  Table 2 maps each identification an EXTERNAL can carry (syntax, presentation-context-id,
 *  context-negotiation) to a direct-reference, an indirect-reference or both, so at least one of the
 *  two is present. */
function _externalShape(members, C, E, code, label) {
  var i = 0, n = members.length;
  if (i < n && _isTagged(members[i], "universal", C.OBJECT_IDENTIFIER, false)) i++;
  if (i < n && _isTagged(members[i], "universal", C.INTEGER, false)) i++;
  var references = i;
  if (i < n && _isTagged(members[i], "universal", TAG_OBJECT_DESCRIPTOR, false)) i++;
  if (i !== n - 1) {
    throw E(code, label + " has an EXTERNAL that is not { direct-reference, indirect-reference, " +
      "data-value-descriptor, encoding } with only the first three optional (X.690 sec. 8.18)");
  }
  if (references === 0) {
    throw E(code, label + " has an EXTERNAL with neither a direct-reference nor an indirect-reference " +
      "(X.690 sec. 8.18.4 Table 2)");
  }
  var enc = members[i];
  if (_isTagged(enc, "context", 0, true) && enc.members.length === 1) return;
  if (_isTagged(enc, "context", 1, false)) return;
  if (_isTagged(enc, "context", 2, false)) { _implicitContent(enc, C.BIT_STRING, C, E, code, label); return; }
  throw E(code, label + " has an EXTERNAL encoding that is not single-ASN1-type [0], octet-aligned [1] " +
    "or arbitrary [2] (X.690 sec. 8.18)");
}

/** @internal The `identification` alternatives of EMBEDDED PDV and CHARACTER STRING (X.680 sec. 36.5
 *  and 44.5, AUTOMATIC TAGS): syntaxes [0] { abstract [0] OID, transfer [1] OID }, syntax [1] OID,
 *  presentation-context-id [2] INTEGER, context-negotiation [3] { presentation-context-id [0] INTEGER,
 *  transfer-syntax [1] OID }, transfer-syntax [4] OID, fixed [5] NULL. A row is the universal type
 *  of a primitive alternative, or the pair of types of a constructed one. */
function _identificationRows(C) {
  return [[C.OBJECT_IDENTIFIER, C.OBJECT_IDENTIFIER], C.OBJECT_IDENTIFIER, C.INTEGER,
    [C.INTEGER, C.OBJECT_IDENTIFIER], C.OBJECT_IDENTIFIER, C.NULL];
}

/** @internal EMBEDDED PDV (X.690 sec. 8.19) and CHARACTER STRING (X.690 sec. 8.24): SEQUENCE {
 *  identification [0] CHOICE, data-value [2] OCTET STRING }, the data-value-descriptor [1] being
 *  ABSENT by the type's own constraint. */
function _pdvShape(members, C, E, code, label) {
  if (members.length !== 2 || !_isTagged(members[0], "context", 0, true) || members[0].members.length !== 1 ||
      !_isTagged(members[1], "context", 2, false)) {
    throw E(code, label + " has an EMBEDDED PDV or CHARACTER STRING that is not { identification [0], " +
      "data-value [2] } (X.690 sec. 8.19, 8.24)");
  }
  var id = members[0].members[0], rows = _identificationRows(C);
  var row = id.tagClass === "context" && id.tagNumber >= 0 && id.tagNumber < rows.length ? rows[id.tagNumber] : null;
  if (row === null) {
    throw E(code, label + " has an identification that is none of the six alternatives of X.680 sec. 36.5");
  }
  if (!_isArray(row)) {
    if (id.constructed) throw E(code, label + " has a primitive identification alternative encoded constructed");
    _implicitContent(id, row, C, E, code, label);
    return;
  }
  var inner = id.constructed ? id.members : null;
  if (inner === null || inner.length !== 2 || !_isTagged(inner[0], "context", 0, false) ||
      !_isTagged(inner[1], "context", 1, false)) {
    throw E(code, label + " has an identification alternative " + id.tagNumber + " that is not a pair [0], [1]");
  }
  _implicitContent(inner[0], row[0], C, E, code, label);
  _implicitContent(inner[1], row[1], C, E, code, label);
}

var TAG_CLASS_RANK = _create(null);
TAG_CLASS_RANK.universal = 0;
TAG_CLASS_RANK.application = 1;
TAG_CLASS_RANK.context = 2;
TAG_CLASS_RANK["private"] = 3;
function setOrderOk(kids) {
  var i, dup = false, seen = _create(null);
  for (i = 0; i < kids.length; i++) {
    var key = kids[i].tagClass + ":" + kids[i].tagNumber;
    if (seen[key]) { dup = true; break; }
    seen[key] = true;
  }
  var octetAsc = true, tagAsc = true;
  for (i = 1; i < kids.length; i++) {
    if (_compare(kids[i - 1].bytes, kids[i].bytes) > 0) octetAsc = false;
    var pc = TAG_CLASS_RANK[kids[i - 1].tagClass], cc = TAG_CLASS_RANK[kids[i].tagClass];
    if (pc !== cc ? pc > cc : kids[i - 1].tagNumber > kids[i].tagNumber) tagAsc = false;
  }
  return dup ? octetAsc : (octetAsc || tagAsc);
}

// @enforced-by behavioral -- validating a universal element's content through the codec's own reader
// @enforced-by behavioral -- for its tag has no rename-proof shape: a re-inline builds a table keyed
// @enforced-by behavioral -- by a TAGS member under any local name, and an anchor on one name goes
// @enforced-by behavioral -- silently green on a rename. The RED vectors in guard-der.test.js are the
// @enforced-by behavioral -- guard, and every format parser's strict-DER vectors route through tlv.
function element(node, E, code, label, outerLevels) {
  _element(node, E, code, label, 0, _valueDepthCap(outerLevels));
}

/** @internal Every field of the node is taken ONCE, into the plain record every rule below decides
 *  on, every reader is handed, and the SET-order check compares. Read per rule instead, a node whose
 *  `tagNumber` answers from a getter clears one check as the tag it is not and is then handled as the
 *  tag it is: a node answering 15 and then 5 was ACCEPTED, over four reads. A Proxy saw two reads of
 *  each field, the content validator was handed the caller's object rather than what was checked, and
 *  a SET member's getter answered the order comparison with a value the member's own validation never
 *  saw. The record is TYPED because each field is read as something: the tag becomes a property key at
 *  the reader lookup, which runs a `Symbol.toPrimitive` an object carries, and the form decides a
 *  branch a truthy non-boolean enters. `decode` answers every field with a plain value for every
 *  input it accepts, so this refuses only a node the codec did not produce. The node `tlv` passes
 *  holds plain values; what the record closes is the next caller, which hands this a node it decoded
 *  elsewhere or built itself. Returned so the caller's walk compares the members it validated.
 *  The same rules apply to a value being read and to a value being written, so every value the
 *  reader returns is one the writer emits. `depth` is the node's level below the root handed in, and
 *  a node more than `cap` levels below that root is refused, the cap `_tlv` decodes with. */
function _element(node, E, code, label, depth, cap) {
  if (!node || typeof node !== "object") throw E(code, label + " must be a decoded DER node");
  if (depth > cap) throw E(code, _tooDeepMessage(label, cap));
  var s = {
    tagClass: node.tagClass,
    tagNumber: node.tagNumber,
    constructed: node.constructed,
    content: node.content,
    bytes: node.bytes,
  };
  var kids = s.constructed === true ? node.children : null;
  if (typeof s.tagClass !== "string" || typeof s.tagNumber !== "number" ||
      typeof s.constructed !== "boolean" || (s.constructed && !_isArray(kids))) {
    throw E(code, label + " must be a node this codec decoded, carrying a tag class, a tag number, " +
      "a form, and members when it is constructed");
  }
  var cls = s.tagClass, tag = s.tagNumber, C = _codec();
  if (cls === "universal" && tag === 0) {
    throw E(code, label + " must not use the reserved end-of-contents encoding (tag 0)");
  }
  /** @internal The other reserved rows, asked of the codec's own predicate so the two cannot
   *  disagree about which universal tags X.680 Table 1 assigns to no type. The codec door refuses
   *  these before a node exists, so this answers for a node that reached here by another route. */
  if (cls === "universal" && C.reservedUniversalTag(tag)) {
    throw E(code, label + " must not use universal tag " + tag +
      ", which X.680 Table 1 reserves and assigns to no type");
  }
  if (s.constructed) {
    if (cls === "universal" && !C.constructedOnly[tag]) {
      throw E(code, label + " of universal type " + tag + " must use the primitive form in DER (X.690 sec. 10.2)");
    }
    var n = kids.length, members = [];
    /** @internal Appended by defining the index. A store at an index the list has no own property at
     *  consults a setter inherited from the array prototype, and the SET ordering below is checked
     *  over this list, so a member read back through such a hole is one the canonical-order check
     *  never saw. */
    for (var i = 0; i < n; i++) _append(members, _element(kids[i], E, code, label, depth + 1, cap));
    if (cls === "universal" && tag === C.SET && !setOrderOk(members)) {
      throw E(code, label + " has a SET whose members are in no canonical DER order (X.690 sec. 11.6 / X.680 sec. 8.6)");
    }
    s.members = members;
    if (cls === "universal" && tag === C.EXTERNAL) _externalShape(members, C, E, code, label);
    if (cls === "universal" && (tag === C.EMBEDDED_PDV || tag === C.CHARACTER_STRING)) {
      _pdvShape(members, C, E, code, label);
    }
    return s;
  }
  if (cls === "universal") {
    if (C.constructedOnly[tag]) {
      throw E(code, label + " of universal type " + tag + " must use the constructed form its type requires");
    }
    var reader = C.readers[tag];
    if (reader) {
      try { reader(s); }
      catch (e) { throw E(code, label + " is not a valid DER element for its type", e); }
      return s;
    }
    /** @internal A universal type with no reader in the codec is checked against its content rule
     *  here when it has one (ObjectDescriptor, REAL, RELATIVE-OID, GraphicString, GeneralString,
     *  DATE, TIME-OF-DAY, DATE-TIME, DURATION). A type with neither (VideotexString, TIME, OID-IRI,
     *  RELATIVE-OID-IRI) is refused, when read and when written: a DER TLV does not make its content
     *  octets DER, and no format in the toolkit reads one. */
    var rule = CONTENT_RULES[tag];
    if (!rule) {
      throw E(code, label + " of universal type " + tag + " has no DER content check here, so it is " +
        "refused when read and when written");
    }
    if (!_isBuffer(s.content)) throw E(code, label + " must be a node this codec decoded, carrying its content octets");
    var why = rule(s.content);
    if (why !== null) throw E(code, label + " is not a valid DER element for its type: " + why);
  }
  return s;
}

/** @internal The nesting levels reserved for the structure a value is written into. A value read
 *  or written is held to a depth cap this many levels below `C.LIMITS.DER_MAX_DEPTH`, so a
 *  structure that holds a written value still decodes within the default cap, and a value the
 *  reader returns is one the writer accepts. */
var WRITE_DEPTH_RESERVE = 16;

/** @internal The deepest level below a value that `element`, `tlv` and `tlvToWrite` accept. A caller
 *  whose node is the root of a fixed structure above its values (an Attribute SEQUENCE is 2 levels
 *  above each value, a SET OF Attribute 3) passes those levels as `outerLevels`, so each value is
 *  held to the same cap as a value checked on its own. */
function _valueDepthCap(outerLevels) {
  var extra = limits.cap(outerLevels, "outerLevels", 0, { max: WRITE_DEPTH_RESERVE });
  var base = constants.LIMITS.DER_MAX_DEPTH - WRITE_DEPTH_RESERVE;
  return limits.depthCap(base + extra, "maxDepth", base);
}

function _tooDeepMessage(label, cap) {
  return label + " nests deeper than " + cap + " levels, the most a value the toolkit reads or writes may nest";
}

function _tlv(content, E, code, label, outerLevels) {
  if (!content || _sizeOf(content) === 0) throw E(code, label + " must be a non-empty DER element");
  var cap = _valueDepthCap(outerLevels);
  var node;
  var opts = _create(null);
  opts.maxDepth = cap;
  try { node = _codec().decode(content, opts); }
  catch (e) {
    if (e && e.code === "asn1/too-deep") throw E(code, _tooDeepMessage(label, cap), e);
    throw E(code, label + " must be exactly one well-formed DER element (no trailing data)", e);
  }
  _element(node, E, code, label, 0, cap);
  return content;
}

/** @internal One DER element read from bytes the toolkit was handed to parse, held to the rules of
 *  `element`, including its nesting cap. */
// @enforced-by guard-shape-reinlined
// @guard-shape must be exactly one well-formed DER element
function tlv(content, E, code, label, outerLevels) { return _tlv(content, E, code, label, outerLevels); }

/** @internal One DER element a caller hands a builder to emit as given, held to the same rules and
 *  the same nesting cap as `tlv` and `element`. */
// @enforced-by behavioral -- the RED vectors in x509-sign.test.js and schema-pkix.test.js write each
// @enforced-by behavioral -- unchecked universal type through every builder route and expect a refusal,
// @enforced-by behavioral -- and read the same value back through the parser with the same verdict.
function tlvToWrite(content, E, code, label, outerLevels) { return _tlv(content, E, code, label, outerLevels); }

// @enforced-by guard-shape-reinlined
// @guard-shape \[0\] === 0x05
function isNull(params) {
  return _isBuffer(params) && _sizeOf(params) === 2 && params[0] === 0x05 && params[1] === 0x00;
}

// @enforced-by behavioral -- absence has no rename-proof shape; the RED vector per verb is the guard
function paramsAbsentOrNull(params) {
  return params === null || params === undefined || isNull(params);
}

/** Whether two decoded `AlgorithmIdentifier` records name the same algorithm with the same
 *  parameters, comparing the parameters AS THEY ARE: absent equals absent, and an explicit DER NULL
 *  is a different identifier from one with no parameters field.
 *
 *  This is the comparison for an identifier whose parameters carry meaning. A digest identifier has
 *  the opposite rule, because RFC 3370 clause 2.1 and RFC 5754 clause 2 require an implementation to
 *  accept both spellings of the same digest, and `schema-cms.sameDigestAlgorithm` grants that. A
 *  signature identifier does not: RFC 4055 requires the `*WithRSAEncryption` identifiers to carry a
 *  NULL, RFC 5758 and RFC 8410 require the `ecdsaWith*` and the Edwards and post-quantum ones to omit
 *  the field, and RSASSA-PSS carries its hash, mask generator, salt length and trailer field there
 *  under RFC 4056 clause 2.2. Collapsing the two spellings for one of those is admitting a different
 *  algorithm, which is why the grant does not travel.
 *
 * @enforced-by behavioral -- an equality that is too permissive has no rename-proof shape; the RED
 * vector is an identifier pair differing only in an explicit NULL, which must compare unequal here
 * and equal through the digest helper.
 */
function sameAlgorithmExactly(a, c) {
  if (!a || !c || a.oid !== c.oid) return false;
  /** @internal Each operand's `parameters` is read ONCE, into the value the absence test and the
   *  comparison share. Read twice, the first value decided which branch ran and the second was the
   *  one compared, so a getter answering a DER NULL and then `null` made an algorithm carrying
   *  parameters compare EQUAL to one carrying none. */
  var araw = a.parameters, craw = c.parameters;
  var ap = araw === undefined ? null : araw;
  var cp = craw === undefined ? null : craw;
  if (ap === null || cp === null) return ap === cp;
  return _isBuffer(ap) && _isBuffer(cp) && _sizeOf(ap) === _sizeOf(cp) && _compare(ap, cp) === 0;
}

// @enforced-by behavioral -- see paramsAbsentOrNull.
function assertParams(params, shape, E, code, label) {
  var ok = shape === "null" ? isNull(params) : (shape === "absent"
    ? (params === null || params === undefined)
    : paramsAbsentOrNull(params));
  if (ok) return params;
  throw E(code, "the " + label + " parameters must be " + (shape === "null"
    ? "DER NULL" : (shape === "absent" ? "absent" : "absent or DER NULL")));
}

module.exports = _freeze({
  element: element, tlv: tlv, tlvToWrite: tlvToWrite,
  isNull: isNull, paramsAbsentOrNull: paramsAbsentOrNull, assertParams: assertParams,
  sameAlgorithmExactly: sameAlgorithmExactly,
});
