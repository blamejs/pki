// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal

var asn1 = require("./asn1-der");
var schema = require("./schema-engine");
var compositeSig = require("./composite-sig");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
/** @internal The append every list here is built with: `push` stores at the index and a store
 *  consults a setter inherited there, and these lists become the extension and name structures
 *  every signing verb embeds. */
var _push = intrinsic.append;
var _isArray = intrinsic.isArray;
var _bufferFrom = intrinsic.bufferFrom;
var _bufferEquals = intrinsic.bufferEquals;
var oid = require("./oid");
var C = require("./constants");
var pkix = require("./schema-pkix");
var ipUtils = require("./ip-utils");
var _packIpLiteral = ipUtils.packIpLiteral;
var nodeCrypto = require("crypto");
var _keyEquals = intrinsic.uncurry(nodeCrypto.KeyObject.prototype.equals);
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _stringIndexOf = intrinsic.stringIndexOf;
var _stringLastIndexOf = intrinsic.uncurry(String.prototype.lastIndexOf);
var _sliceStr = intrinsic.uncurry(String.prototype.slice);
var _String = intrinsic.String;
var _objectKeys = intrinsic.keys;
var _isBufferChk = intrinsic.isBuffer;
var _stringify = intrinsic.stringify;
var _mapIntrinsic = intrinsic.map;
var _bufferConcatIntrinsic = intrinsic.bufferConcat;
var OID_SKI = oid.byName("subjectKeyIdentifier");
var OID_SAPKI = oid.byName("subjectAltPublicKeyInfo");

function _isAlphaCode(c) { return (c >= 65 && c <= 90) || (c >= 97 && c <= 122); }
function _isDigitCode(c) { return c >= 48 && c <= 57; }
function _isHexCode(c) { return (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70); }

function _isUnreserved(c) { return _isAlphaCode(c) || _isDigitCode(c) || c === 45 || c === 46 || c === 95 || c === 126; }
function _isSubDelim(c) {
  switch (c) {
    case 33: case 36: case 38: case 39: case 40: case 41: case 42: case 43: case 44: case 59: case 61: return true;
    default: return false;
  }
}
function _isUserinfoByte(c) { return _isUnreserved(c) || _isSubDelim(c) || c === 58; }
/** @internal The bytes RFC 3986 sec. 3.2.2 admits in a reg-name, beside a percent-encoding. A DNS
 *  label admits fewer, which is why a reader does not hold a host it was given to that rule. */
function _isRegNameByte(c) { return _isUnreserved(c) || _isSubDelim(c); }
function _isUriByte(c) {
  return _isUnreserved(c) || _isSubDelim(c) || c === 58 || c === 47 || c === 63 || c === 35 || c === 64;
}

function _isAtextByte(c) {
  if (_isAlphaCode(c) || _isDigitCode(c)) return true;
  switch (c) {
    case 33: case 35: case 36: case 37: case 38: case 39:
    case 42: case 43: case 45: case 47: case 61: case 63:
    case 94: case 95: case 96: case 123: case 124: case 125: case 126:
      return true;
    default: return false;
  }
}

function _looksLikeIPv4Shape(s) {
  var n = s.length, i, c, sawDot = false, atomEmpty = true;
  if (n === 0) return false;
  for (i = 0; i < n; i += 1) {
    c = _charCodeAt(s, i);
    if (c === 46) { if (atomEmpty) return false; sawDot = true; atomEmpty = true; }
    else if (_isDigitCode(c)) { atomEmpty = false; }
    else return false;
  }
  return sawDot && !atomEmpty;
}

function _componentBytesOk(s, from, to, byteOk) {
  var i = from, c;
  while (i < to) {
    c = _charCodeAt(s, i);
    if (c === 37) {
      if (i + 2 >= to || !_isHexCode(_charCodeAt(s, i + 1)) || !_isHexCode(_charCodeAt(s, i + 2))) return false;
      i += 3;
    } else if (byteOk(c)) { i += 1; }
    else return false;
  }
  return true;
}

function _validUriHost(s, from, to, singleLabel) {
  if (to <= from) return false;
  var host = _sliceStr(s, from, to), len = host.length;
  if (_looksLikeIPv4Shape(host)) return _packIpLiteral(host) !== null;
  var end = _charCodeAt(host, len - 1) === 46 ? len - 1 : len;
  if (end > 253) return false;
  var firstDot = _stringIndexOf(host, ".", 0);
  if (!singleLabel && (firstDot === -1 || firstDot >= end)) return false;
  return _labelsValid(host, 0, len, _isHostLabelRange, true);
}

function _validUriIp6Host(s, from, to) {
  if (to <= from) return false;
  var packed = _packIpLiteral(_sliceStr(s, from, to));
  return packed !== null && intrinsic.sizeOf(packed) === 16;
}

/** @internal A port as RFC 3986 sec. 3.2.3 writes it: ":" *DIGIT, or nothing. An empty port after
 *  the colon is what the grammar allows, so it is not a reason to refuse. */
function _validUriPort(s, at, to) {
  if (at === to) return true;
  if (_charCodeAt(s, at) !== 58) return false;
  for (var i = at + 1; i < to; i += 1) { if (!_isDigitCode(_charCodeAt(s, i))) return false; }
  return true;
}
/** @internal An IPvFuture literal, RFC 3986 sec. 3.2.2: "v" 1*HEXDIG "." 1*( unreserved /
 *  sub-delims / ":" ). */
function _validIpvFuture(s, from, to) {
  if (to - from < 4) return false;
  var c = _charCodeAt(s, from);
  if (c !== 118 && c !== 86) return false;
  var i = from + 1, hex = 0;
  while (i < to && _isHexCode(_charCodeAt(s, i))) { i += 1; hex += 1; }
  if (hex === 0 || i >= to || _charCodeAt(s, i) !== 46) return false;
  i += 1;
  if (i >= to) return false;
  for (; i < to; i += 1) {
    c = _charCodeAt(s, i);
    if (!_isUnreserved(c) && !_isSubDelim(c) && c !== 58) return false;
  }
  return true;
}
/** @internal The authority of a URL a reader was GIVEN, as RFC 3986 sec. 3.2 writes it:
 *  [ userinfo "@" ] host [ ":" port ], where host is a non-empty reg-name, an IPv6 literal in
 *  brackets, or an IPvFuture literal. RFC 7230 sec. 2.7.1 forbids an empty host for http, so the
 *  host is required here. The structure is checked; the reg-name's own bytes are not held to DNS
 *  label rules, which is what a URL this toolkit EMITS must satisfy and is not what RFC 3986
 *  conformance means. Applying the emit rule to a value someone else wrote rejects legal URLs, and
 *  dropping the structure with it accepts "http://:80". */
function _validReadAuthority(s, from, to) {
  var i, at = -1;
  for (i = from; i < to; i += 1) { if (_charCodeAt(s, i) === 64) at = i; }
  if (at !== -1 && !_componentBytesOk(s, from, at, _isUserinfoByte)) return false;
  var hostStart = at === -1 ? from : at + 1;
  if (hostStart >= to) return false;
  if (_charCodeAt(s, hostStart) === 91) {
    var close = -1;
    for (i = hostStart + 1; i < to; i += 1) { if (_charCodeAt(s, i) === 93) { close = i; break; } }
    if (close === -1) return false;
    if (!_validUriIp6Host(s, hostStart + 1, close) && !_validIpvFuture(s, hostStart + 1, close)) return false;
    return _validUriPort(s, close + 1, to);
  }
  var colon = -1;
  for (i = hostStart; i < to; i += 1) { if (_charCodeAt(s, i) === 58) { colon = i; break; } }
  var hostEnd = colon === -1 ? to : colon;
  if (hostEnd === hostStart) return false;
  if (!_componentBytesOk(s, hostStart, hostEnd, _isRegNameByte)) return false;
  return colon === -1 ? true : _validUriPort(s, colon, to);
}

function _validUriAuthority(s, from, to, shape) {
  if (shape.anyAuthority) return _validReadAuthority(s, from, to);
  var i, c, at = -1;
  for (i = from; i < to; i += 1) {
    c = _charCodeAt(s, i);
    if (c === 64) { if (at !== -1 || !shape.userinfo) return false; at = i; }
  }
  var hostStart = at === -1 ? from : at + 1;
  if (at !== -1 && !_componentBytesOk(s, from, at, _isUserinfoByte)) return false;
  if (hostStart < to && _charCodeAt(s, hostStart) === 91) {
    var close = -1;
    for (i = hostStart + 1; i < to; i += 1) { if (_charCodeAt(s, i) === 93) { close = i; break; } }
    if (close === -1) return false;
    if (!_validUriIp6Host(s, hostStart + 1, close)) return false;
    var after = close + 1;
    if (after === to) return true;
    if (_charCodeAt(s, after) !== 58) return false;
    for (i = after + 1; i < to; i += 1) { if (!_isDigitCode(_charCodeAt(s, i))) return false; }
    return true;
  }
  var colon = -1;
  for (i = hostStart; i < to; i += 1) { if (_charCodeAt(s, i) === 58) { colon = i; break; } }
  var hostEnd = colon === -1 ? to : colon;
  var portAlone = hostEnd === hostStart && colon !== -1 && shape.emptyHost;
  if (!portAlone && !_validUriHost(s, hostStart, hostEnd, shape.singleLabel)) return false;
  if (colon !== -1) {
    for (i = colon + 1; i < to; i += 1) { if (!_isDigitCode(_charCodeAt(s, i))) return false; }
  }
  return true;
}

/** @internal The shape a bare string must have to be read as a URI GeneralName without being told:
 *  a scheme, "//", an authority naming a multi-label host (a single label reads as a dNSName), and
 *  a well-formed remainder, a fragment included. */
var _URI_SHAPE = intrinsic.assign(intrinsic.create(null), { singleLabel: false, userinfo: true, emptyAuthority: false, emptyHost: false, queryNeedsPath: false, fragment: true });
/** @internal An HTTP URL (RFC 2616 sec. 3.2.2: "http:" "//" host [ ":" port ] [ abs_path [ "?" query ]]):
 *  no userinfo, a host of one label or many, a query only after an absolute path, no fragment. */
var _HTTP_URL_SHAPE = intrinsic.assign(intrinsic.create(null), { singleLabel: true, userinfo: false, emptyAuthority: false, emptyHost: false, queryNeedsPath: true, fragment: false });
/** @internal An http or https URL as RFC 7230 sec. 2.7.1 and 2.7.2 write it: "http:" "//"
 *  authority path-abempty [ "?" query ], where path-abempty MAY be empty, so a query sits directly
 *  after the authority, and where a fragment is allowed on the URI reference (RFC 3986 sec. 3.5).
 *  This is the shape a reader holds a URL it was GIVEN to. The shape above is what the builders
 *  hold the URLs they EMIT to, which is deliberately narrower, and applying it to a value someone
 *  else wrote reports a conforming URL. */
var _HTTP_URL_READ_SHAPE = intrinsic.assign(intrinsic.create(null), { singleLabel: true, userinfo: true, emptyAuthority: false, emptyHost: false, queryNeedsPath: false, fragment: true, anyAuthority: true });
/** @internal An LDAP URL (RFC 4516 sec. 2: scheme "://" [host [":" port]] ["/" dn ...]): no
 *  userinfo, a host of any label count that may be left out, with or without a port, and no
 *  fragment. The dn, attributes, scope and filter after the "/" are not parsed. */
var _LDAP_URL_SHAPE = intrinsic.assign(intrinsic.create(null), { singleLabel: true, userinfo: false, emptyAuthority: true, emptyHost: true, queryNeedsPath: false, fragment: false });

function _looksLikeUri(s) { return _uriShape(s, _URI_SHAPE); }
function isHttpUrl(s) { return typeof s === "string" && guard.name.uriSchemeIs(s, "http") && _uriShape(s, _HTTP_URL_SHAPE); }
/** @internal The scheme of a well-formed http or https URL as a READER judges one, or null where
 *  the string is not one of either. Carrying the scheme token is not the same as being a URI of
 *  that scheme: RFC 7230 sec. 2.7.1 writes http-URI as "http:" "//" authority path-abempty and
 *  forbids an empty host, so "http:example.com/a" and "http://:80" are neither. A caller that
 *  admits one scheme and not the other compares the answer rather than testing a prefix. */
function httpUrlScheme(s) {
  if (typeof s !== "string" || !_uriShape(s, _HTTP_URL_READ_SHAPE)) return null;
  if (guard.name.uriSchemeIs(s, "http")) return "http";
  if (guard.name.uriSchemeIs(s, "https")) return "https";
  return null;
}
function isLdapUrl(s) { return typeof s === "string" && guard.name.uriSchemeIs(s, "ldap") && _uriShape(s, _LDAP_URL_SHAPE); }

function _uriShape(s, shape) {
  var n = s.length, i, c;
  if (n === 0 || !_isAlphaCode(_charCodeAt(s, 0))) return false;
  i = 1;
  while (i < n) {
    c = _charCodeAt(s, i);
    if (_isAlphaCode(c) || _isDigitCode(c) || c === 43 || c === 45 || c === 46) i += 1;
    else break;
  }
  if (i + 3 > n || _charCodeAt(s, i) !== 58 || _charCodeAt(s, i + 1) !== 47 || _charCodeAt(s, i + 2) !== 47) return false;
  i += 3;
  var authStart = i, authEnd = n;
  for (; i < n; i += 1) { c = _charCodeAt(s, i); if (c === 47 || c === 63 || c === 35) { authEnd = i; break; } }
  if (authEnd === authStart) { if (!shape.emptyAuthority) return false; }
  else if (!_validUriAuthority(s, authStart, authEnd, shape)) return false;
  if (authEnd < n && shape.queryNeedsPath && _charCodeAt(s, authEnd) === 63) return false;
  var sawHash = false;
  i = authEnd;
  while (i < n) {
    c = _charCodeAt(s, i);
    if (c === 37) {
      if (i + 2 >= n || !_isHexCode(_charCodeAt(s, i + 1)) || !_isHexCode(_charCodeAt(s, i + 2))) return false;
      i += 3;
      continue;
    }
    if (c === 35) { if (sawHash || !shape.fragment) return false; sawHash = true; }
    if (!_isUriByte(c)) return false;
    i += 1;
  }
  return true;
}

function _isDnsLabelRange(s, from, to) {
  var len = to - from, i, c;
  if (len < 1 || len > 63) return false;
  for (i = from; i < to; i += 1) {
    c = _charCodeAt(s, i);
    if (_isAlphaCode(c) || _isDigitCode(c)) continue;
    if (i === to - 1) return false;
    if (c === 95) continue;
    if (c === 45 && i !== from) continue;
    return false;
  }
  return true;
}

function _isHostLabelRange(s, from, to) {
  var len = to - from, i, c, edge;
  if (len < 1 || len > 63) return false;
  for (i = from; i < to; i += 1) {
    c = _charCodeAt(s, i);
    edge = (i === from || i === to - 1);
    if (_isAlphaCode(c) || _isDigitCode(c)) continue;
    if (c === 45 && !edge) continue;
    return false;
  }
  return true;
}

function _labelsValid(s, from, to, labelFn, allowRootDot) {
  if (allowRootDot && to - from >= 1 && _charCodeAt(s, to - 1) === 46) to -= 1;
  if (to <= from) return false;
  var start = from, dot;
  for (;;) {
    dot = _stringIndexOf(s, ".", start);
    var end = (dot === -1 || dot >= to) ? to : dot;
    if (!labelFn(s, start, end)) return false;
    if (end === to) return true;
    start = end + 1;
  }
}

function _looksLikeDnsName(s) {
  var n = s.length, start = 0;
  if (n < 1) return false;
  var end = _charCodeAt(s, n - 1) === 46 ? n - 1 : n;
  if (end < 1 || end > 253) return false;
  if (end >= 2 && _charCodeAt(s, 0) === 42 && _charCodeAt(s, 1) === 46) start = 2;
  if (start >= end) return false;
  return _labelsValid(s, start, n, _isDnsLabelRange, true);
}

function _looksLikeEmail(s) {
  if (s.length > 254) return false;
  var at = _stringIndexOf(s, "@", 0);
  if (at < 1 || at > 64 || _stringLastIndexOf(s, "@") !== at) return false;
  var i, c, atomEmpty = true;
  for (i = 0; i < at; i += 1) {
    c = _charCodeAt(s, i);
    if (c === 46) { if (atomEmpty) return false; atomEmpty = true; }
    else if (_isAtextByte(c)) { atomEmpty = false; }
    else return false;
  }
  if (atomEmpty) return false;
  var dStart = at + 1, dLen = s.length - dStart;
  if (dLen < 1 || dLen > 253 || _stringIndexOf(s, ".", dStart) === -1) return false;
  return _labelsValid(s, dStart, s.length, _isHostLabelRange, false);
}

function _isDottedOid(s) {
  var n = s.length, i, c, d0, arcs = 0;
  if (n < 3) return false;
  c = _charCodeAt(s, 0);
  if (c < 48 || c > 50) return false;
  i = 1;
  while (i < n) {
    if (_charCodeAt(s, i) !== 46) return false;
    i += 1;
    if (i >= n) return false;
    d0 = _charCodeAt(s, i);
    if (d0 === 48) { i += 1; }
    else if (d0 >= 49 && d0 <= 57) { i += 1; while (i < n && _isDigitCode(_charCodeAt(s, i))) i += 1; }
    else { return false; }
    arcs += 1;
  }
  return arcs >= 1;
}

var b = asn1.build;

/** @internal A NumericString TLV (X.680 sec. 41.2: the digits 0 to 9 and space), written from text.
 *  Each character is checked before a byte is written, so a character outside the set is refused
 *  rather than narrowed to an octet. */
function _numericString(value) {
  var s = _String(value), n = s.length, octets = intrinsic.bufferAlloc(n);
  for (var i = 0; i < n; i++) {
    var c = _charCodeAt(s, i);
    if (c !== 0x20 && (c < 0x30 || c > 0x39)) {
      throw new TypeError("a NumericString carries only the digits 0 to 9 and space");
    }
    octets[i] = c;
  }
  return asn1.encodeTLV(0, false, asn1.TAGS.NUMERIC_STRING, octets);
}

/** @internal The text of a NumericString node, one character per octet, for the `#hex` route to
 *  hold to the same character set and SIZE as `_numericString`. */
function _readNumericString(node) {
  var c = node.content, out = "";
  for (var i = 0; i < c.length; i++) out += intrinsic.fromCharCode(c[i]);
  return out;
}

/** @internal The encoder, SIZE constraint and description of each distinguished-name attribute RFC
 *  5280 App. A.1 and X.520 type as something other than DirectoryString. The string type of each row
 *  is `pkix.DN_VALUE_TAG`, the table the name reader renders values by, and the two tables name the
 *  same attributes. Every other attribute takes UTF8String. */
var ATV_TYPE = intrinsic.assign(intrinsic.create(null), {
  x121Address: { encode: _numericString, read: _readNumericString, size: [1, 15],
    spec: "X.520 UpperBounds ub-x121-address", what: "X121Address, NumericString" },
  internationalISDNNumber: { encode: _numericString, read: _readNumericString, size: [1, 16],
    spec: "X.520 UpperBounds ub-international-isdn-number", what: "InternationalISDNNumber, NumericString" },
  countryName: { encode: b.printable, size: [2, 2], what: "X520countryName, PrintableString SIZE(2)" },
  jurisdictionCountryName: { encode: b.printable, size: [2, 2], what: "a jurisdiction country code, PrintableString SIZE(2)" },
  distinguishedNameQualifier: { encode: b.printable, what: "X520dnQualifier, PrintableString" },
  serialNumber: { encode: b.printable, size: [1, 64], what: "X520SerialNumber, PrintableString" },
  emailAddress: { encode: b.ia5, size: [1, 255], what: "EmailAddress, IA5String" },
  domainComponent: { encode: b.ia5, what: "DomainComponent, IA5String (RFC 4519 sec. 2.4)" },
});
intrinsic.forEach(intrinsic.keys(ATV_TYPE), function (n) {
  if (!intrinsic.hasOwn(pkix.DN_VALUE_TAG, n)) throw new Error("pki-build: the attribute " + n + " has an encoder and no string type in pkix.DN_VALUE_TAG");
});
intrinsic.forEach(intrinsic.keys(pkix.DN_VALUE_TAG), function (n) {
  if (!ATV_TYPE[n]) throw new Error("pki-build: pkix.DN_VALUE_TAG types the attribute " + n + ", which has no encoder");
});

/** @internal The DirectoryString CHOICE of RFC 5280 App. A.1. Every attribute the toolkit
 *  publishes a short name for and does not give its own row above is valued as one, so a
 *  pre-encoded value for one of them must be a member. An attribute with no published short
 *  name has a syntax this toolkit does not claim to know, and its value stays opaque. */
var DIRECTORY_STRING_TAGS = intrinsic.assign(intrinsic.create(null), {});
intrinsic.forEach([asn1.TAGS.TELETEX_STRING, asn1.TAGS.PRINTABLE_STRING, asn1.TAGS.UNIVERSAL_STRING,
  asn1.TAGS.UTF8_STRING, asn1.TAGS.BMP_STRING], function (t) { DIRECTORY_STRING_TAGS[t] = 1; });

var KU_BIT = intrinsic.assign(intrinsic.create(null), {
  digitalSignature: 0, nonRepudiation: 1, contentCommitment: 1, keyEncipherment: 2,
  dataEncipherment: 3, keyAgreement: 4, keyCertSign: 5, cRLSign: 6, encipherOnly: 7, decipherOnly: 8,
});

/** @internal ReasonFlags bit positions (RFC 5280 sec. 4.2.1.13). These do NOT line up with the
 * CRLReason ENUMERATED of sec. 5.3.1, which leaves 7 unused and numbers privilegeWithdrawn 9 and
 * aACompromise 10; here they are bits 7 and 8. Bit 0 is named `unused` and is not settable, and
 * unspecified and removeFromCRL have no bit at all. */
var REASON_FLAG_BIT = intrinsic.assign(intrinsic.create(null), {
  keyCompromise: 1, cACompromise: 2, affiliationChanged: 3, superseded: 4,
  cessationOfOperation: 5, certificateHold: 6, privilegeWithdrawn: 7, aACompromise: 8,
});
var AIA_KEYS = intrinsic.assign(intrinsic.create(null), { accessMethod: 1, accessLocation: 1 });
var PC_KEYS = intrinsic.assign(intrinsic.create(null), { requireExplicitPolicy: 1, inhibitPolicyMapping: 1 });
var PM_KEYS = intrinsic.assign(intrinsic.create(null), { issuerDomainPolicy: 1, subjectDomainPolicy: 1 });
var QC_STATEMENT_KEYS = intrinsic.assign(intrinsic.create(null), { statementId: 1, info: 1 });
/** @internal The fields of a certificate-policy entry and of the qualifiers it may carry (RFC 5280
 *  sec. 4.2.1.4), and of the authority key identifier (sec. 4.2.1.1). A key outside its object's set
 *  is refused rather than ignored: a misspelled field would otherwise be dropped and the certificate
 *  would carry a policy or an identifier the caller did not write. */
var POLICY_ENTRY_KEYS = intrinsic.assign(intrinsic.create(null), { oid: 1, cps: 1, userNotice: 1 });
var USER_NOTICE_KEYS = intrinsic.assign(intrinsic.create(null), { noticeRef: 1, explicitText: 1 });
var NOTICE_REF_KEYS = intrinsic.assign(intrinsic.create(null), { organization: 1, noticeNumbers: 1 });
var AKI_KEYS = intrinsic.assign(intrinsic.create(null), { keyIdentifier: 1, authorityCertIssuer: 1, authorityCertSerialNumber: 1 });
/** @internal The fields of the Active Directory Certificate Services enrollment extensions. These
 *  are proprietary, so the toolkit's own readers in schema-pkix define the shape the builder emits. */
var MS_TEMPLATE_KEYS = intrinsic.assign(intrinsic.create(null), { templateID: 1, templateMajorVersion: 1, templateMinorVersion: 1 });
var MS_CA_VERSION_KEYS = intrinsic.assign(intrinsic.create(null), { caKeyIndex: 1, certIndex: 1 });
var SDA_ATTR_KEYS = intrinsic.assign(intrinsic.create(null), { type: 1, values: 1 });
/** @internal The fields each typed statementInfo defines, by statement id. A key outside its
 *  statement's set is refused rather than ignored: a misspelled field would otherwise be dropped and
 *  the certificate would carry a statement the caller did not write. */
var QC_INFO_KEYS = intrinsic.create(null);
intrinsic.forEach([["qcType", { types: 1 }], ["qcIdentMethod", { methods: 1 }],
  ["qcCClegislation", { countries: 1 }], ["qcQSCDlegislation", { countries: 1 }],
  ["qcRetentionPeriod", { years: 1 }], ["qcLimitValue", { currency: 1, amount: 1, exponent: 1 }],
  ["qcPDS", { locations: 1 }],
  ["qcsPkixQCSyntaxV1", { semanticsIdentifier: 1, nameRegistrationAuthorities: 1 }],
  ["qcsPkixQCSyntaxV2", { semanticsIdentifier: 1, nameRegistrationAuthorities: 1 }]], function (r) {
  QC_INFO_KEYS[oid.byName(r[0])] = intrinsic.assign(intrinsic.create(null), r[1]);
});
var QC_PDS_LOCATION_KEYS = intrinsic.assign(intrinsic.create(null), { url: 1, language: 1 });
var DP_KEYS = intrinsic.assign(intrinsic.create(null), { fullName: 1, reasons: 1, cRLIssuer: 1 });

/** @internal The serial a certificate gets when the caller names none: 20 CSPRNG octets read as a
 * positive integer, the top of the range RFC 5280 sec. 4.1.2.2 allows. The top bit is cleared so the
 * DER INTEGER carries no sign octet. A zero leading octet is drawn again. Substituting a fixed value
 * for it would fold the zero case onto that value and leave one leading octet twice as likely as the
 * others, so the loop keeps the leading octet uniform over 1 to 127. */
function randomSerial() {
  for (;;) {
    var rnd = guard.crypto.randomBytes(20);
    rnd[0] &= 0x7f;
    if (rnd[0] !== 0) return BigInt("0x" + rnd.toString("hex"));
  }
}

function reqDenseArrayImpl(list, what, E, code) {
  if (!_isArray(list)) throw E(code, what + " must be an array");
  var n = guard.list.countCapped(list, "reqDenseArray", E, code, what);
  var out = [];
  for (var i = 0; i < n; i++) {
    if (!intrinsic.hasOwn(list, i)) throw E(code, what + "[" + i + "] is missing (a sparse array is not allowed)");
    var v = list[i];
    if (v === undefined || v === null) throw E(code, what + "[" + i + "] is missing (a nullish array entry is not allowed)");
    intrinsic.defineProperty(out, i, { value: v, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** @internal The criticality RFC 5280 sec. 4.2 fixes for a certificate extension, by OID, read from
 *  the shared table the certificate lint profile reports from, so the two cannot disagree. */
var CERT_FIXED_CRITICALITY = pkix.certFixedCriticality(oid);

var NC_KEYS = intrinsic.assign(intrinsic.create(null), { permitted: 1, excluded: 1 });
var NC_FORM_TAG = intrinsic.assign(intrinsic.create(null), {
  rfc822Name: 1, dNSName: 2, directoryName: 4, uniformResourceIdentifier: 6, uri: 6, iPAddress: 7,
});
/** @internal permittedSubtrees is [0] and excludedSubtrees is [1], in that order. */
function _forEachNcSide(fn) { fn("permitted", 0); fn("excluded", 1); }

/** @internal The text a writer emits inside a pre-encoded extension value, read by the syntax of the
 *  extension its OID registers and held to the rule the object form applies to the same field. A walk
 *  carries the caller's error factory, code and label; a value whose structure is not the one its OID
 *  names is refused, since nothing else on that route may have read it. */
function _textWalk(E, code, label) { return { E: E, code: code, label: label }; }
function _shapeFault(w, what) { return w.E(w.code, w.label + " is not a well-formed " + what + " value"); }
function _isSeqNode(n) { return n.tagClass === "universal" && n.tagNumber === asn1.TAGS.SEQUENCE && !!n.children; }
function _isCtxNode(n, t) { return n.tagClass === "context" && n.tagNumber === t; }
function _seqKids(n, w, what) {
  if (!_isSeqNode(n)) throw _shapeFault(w, what);
  return n.children;
}
function _walkGeneralName(n, w, where) {
  guard.name.assertIssuableGeneralName(n.bytes, w.E, w.code, w.label + " " + where);
}
/** @internal GeneralNames, whether a SEQUENCE or carried under an IMPLICIT context tag. */
function _walkGeneralNames(n, w, where) {
  if (!n.children || !n.children.length) throw _shapeFault(w, where + " GeneralNames");
  for (var i = 0; i < n.children.length; i++) _walkGeneralName(n.children[i], w, where + " GeneralName " + i);
}
/** @internal The [0] EXPLICIT DistributionPointName of a DistributionPoint or an
 *  IssuingDistributionPoint: fullName [0] GeneralNames or nameRelativeToCRLIssuer [1] RDN. */
function _walkDpName(n, w, where) {
  if (!n.children || n.children.length !== 1) throw _shapeFault(w, where + " DistributionPointName");
  var c = n.children[0];
  if (_isCtxNode(c, 0)) _walkGeneralNames(c, w, where + " fullName");
  else if (_isCtxNode(c, 1)) guard.name.assertIssuableRdn(c.bytes, w.E, w.code, w.label + " " + where + " nameRelativeToCRLIssuer");
  else throw _shapeFault(w, where + " DistributionPointName");
}
function _walkDistributionPoints(n, w, what) {
  var dps = _seqKids(n, w, what);
  for (var i = 0; i < dps.length; i++) {
    var fields = _seqKids(dps[i], w, what);
    for (var j = 0; j < fields.length; j++) {
      if (_isCtxNode(fields[j], 0)) _walkDpName(fields[j], w, "DistributionPoint " + i);
      else if (_isCtxNode(fields[j], 2)) _walkGeneralNames(fields[j], w, "DistributionPoint " + i + " cRLIssuer");
    }
  }
}
function _walkAccessDescriptions(n, w, what) {
  var list = _seqKids(n, w, what);
  for (var i = 0; i < list.length; i++) {
    var ad = _seqKids(list[i], w, what);
    if (ad.length !== 2) throw _shapeFault(w, what);
    _walkGeneralName(ad[1], w, "AccessDescription " + i + " accessLocation");
  }
}
/** @internal An IA5String field outside a GeneralName (a CPS pointer, a PDS url, a CRL url), held to
 *  the rule a URI GeneralName is. */
function _walkIa5Text(n, w, where) {
  if (n.tagClass !== "universal" || n.tagNumber !== asn1.TAGS.IA5_STRING || n.children) throw _shapeFault(w, where);
  guard.name.assertIssuableIa5(n.content, w.E, w.code, w.label + " " + where);
}
/** @internal DisplayText (RFC 5280 sec. 4.2.1.4), held to the rule the object form's writer applies:
 *  no control character and no TAB. */
function _walkDisplayText(n, w, where) {
  var text;
  try { text = asn1.read.string(n); }
  catch (e) { throw w.E(w.code, w.label + " " + where + " is not a DisplayText string", e); }
  for (var i = 0; i < text.length; i++) {
    var c = _charCodeAt(text, i);
    if (c === 0x09 || guard.name.isControlCode(c)) {
      throw w.E(w.code, w.label + " " + where + " carries a control character, which RFC 5280 sec. 4.2.1.4 says a DisplayText should not (CVE-2009-2408)");
    }
  }
}
function _walkPolicies(n, w, what) {
  var policies = _seqKids(n, w, what);
  var cpsOid = oid.byName("cps"), noticeOid = oid.byName("unotice");
  for (var i = 0; i < policies.length; i++) {
    var pi = _seqKids(policies[i], w, what);
    if (pi.length < 2) continue;
    var quals = _seqKids(pi[1], w, what);
    for (var q = 0; q < quals.length; q++) {
      var qual = _seqKids(quals[q], w, what);
      if (qual.length !== 2) throw _shapeFault(w, what);
      var qid = asn1.read.oid(qual[0]), at = "policy " + i + " qualifier " + q;
      if (qid === cpsOid) _walkIa5Text(qual[1], w, at + " CPS pointer");
      else if (qid === noticeOid) {
        var notice = _seqKids(qual[1], w, what);
        for (var k = 0; k < notice.length; k++) {
          if (_isSeqNode(notice[k])) {
            var ref = notice[k].children;
            if (!ref.length) throw _shapeFault(w, what);
            _walkDisplayText(ref[0], w, at + " noticeRef organization");
          } else {
            _walkDisplayText(notice[k], w, at + " explicitText");
          }
        }
      }
    }
  }
}
function _walkQcStatements(n, w, what) {
  var list = _seqKids(n, w, what);
  var v1 = oid.byName("qcsPkixQCSyntaxV1"), v2 = oid.byName("qcsPkixQCSyntaxV2"), pds = oid.byName("qcPDS");
  for (var i = 0; i < list.length; i++) {
    var st = _seqKids(list[i], w, what);
    if (!st.length) throw _shapeFault(w, what);
    var id = asn1.read.oid(st[0]);
    if (st.length < 2) continue;
    if (id === v1 || id === v2) {
      var info = _seqKids(st[1], w, what);
      for (var k = 0; k < info.length; k++) {
        if (_isSeqNode(info[k])) _walkGeneralNames(info[k], w, "statement " + i + " nameRegistrationAuthorities");
      }
    } else if (id === pds) {
      var locs = _seqKids(st[1], w, what);
      for (var l = 0; l < locs.length; l++) {
        var loc = _seqKids(locs[l], w, what);
        if (!loc.length) throw _shapeFault(w, what);
        _walkIa5Text(loc[0], w, "statement " + i + " PDS location " + l + " url");
      }
    }
  }
}
function _walkNameConstraints(n, w, what) {
  var sides = _seqKids(n, w, what);
  for (var i = 0; i < sides.length; i++) {
    if (!sides[i].children) throw _shapeFault(w, what);
    var side = sides[i].tagNumber === 0 ? "permitted" : "excluded";
    for (var j = 0; j < sides[i].children.length; j++) {
      var sub = _seqKids(sides[i].children[j], w, what);
      if (!sub.length) throw _shapeFault(w, what);
      _walkGeneralName(sub[0], w, side + " subtree " + j + " base");
    }
  }
}
function _walkDirectoryAttributes(n, w, what) {
  var attrs = _seqKids(n, w, what);
  for (var i = 0; i < attrs.length; i++) {
    var a = _seqKids(attrs[i], w, what);
    if (a.length !== 2 || !a[1].children) throw _shapeFault(w, what);
    var type = asn1.read.oid(a[0]);
    for (var v = 0; v < a[1].children.length; v++) _walkAttributeValue(type, a[1].children[v], w, "attribute " + i + " value " + v);
  }
}
/** @internal One attribute value: read by the syntax its registered type names, when that syntax
 *  carries a Name or GeneralNames, then scanned as `assertControlFreeStrings` scans an opaque value. */
function _walkAttributeValue(type, node, w, where) {
  var entry = ATTRIBUTE_TEXT_WALKERS[type];
  if (entry !== undefined) entry.walk(node, w, where ? where + " " + entry.name : entry.name);
  guard.name.assertControlFreeStrings(node.bytes, w.E, w.code, where ? w.label + " " + where : w.label);
}
/** @internal RoleSyntax (RFC 5755 sec. 4.4.5): roleAuthority [0] IMPLICIT GeneralNames OPTIONAL,
 *  roleName [1] EXPLICIT GeneralName. */
function _walkRoleSyntax(n, w, what) {
  var f = _seqKids(n, w, what);
  for (var i = 0; i < f.length; i++) {
    if (_isCtxNode(f[i], 0)) _walkGeneralNames(f[i], w, what + " roleAuthority");
    else if (_isCtxNode(f[i], 1) && f[i].children && f[i].children.length === 1) _walkGeneralName(f[i].children[0], w, what + " roleName");
    else throw _shapeFault(w, what);
  }
}
/** @internal IetfAttrSyntax (RFC 5755 sec. 4.4): policyAuthority [0] IMPLICIT GeneralNames OPTIONAL,
 *  then a SEQUENCE OF values, each an OCTET STRING, an OBJECT IDENTIFIER or a UTF8String. */
function _walkIetfAttrSyntax(n, w, what) {
  var f = _seqKids(n, w, what);
  for (var i = 0; i < f.length; i++) {
    if (_isCtxNode(f[i], 0)) _walkGeneralNames(f[i], w, what + " policyAuthority");
    else if (_isSeqNode(f[i])) guard.name.assertControlFreeStrings(f[i].bytes, w.E, w.code, w.label + " " + what + " values");
    else throw _shapeFault(w, what);
  }
}
/** @internal SvceAuthInfo (RFC 5755 sec. 4.4.1, sec. 4.4.2): service and ident GeneralNames, then an
 *  optional authInfo OCTET STRING. */
function _walkSvceAuthInfo(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 2) throw _shapeFault(w, what);
  _walkGeneralName(f[0], w, what + " service");
  _walkGeneralName(f[1], w, what + " ident");
}
/** @internal A SEQUENCE OF Extension, such as the value of an extensionRequest attribute or the
 *  extensions of a CertTemplate: each extension value is held by `assertExtensionTextIssuable`. */
function _walkExtensionList(n, w, where) {
  if (!n.children) throw _shapeFault(w, where);
  for (var i = 0; i < n.children.length; i++) {
    var e = _seqKids(n.children[i], w, where);
    if (e.length < 2 || e.length > 3) throw _shapeFault(w, where);
    assertExtensionTextIssuable(asn1.read.oid(e[0]), asn1.read.octetString(e[e.length - 1]),
      w.E, w.code, w.label + " " + where + " [" + i + "]");
  }
}
/** @internal A SEQUENCE OF AttributeTypeAndValue (CRMF Controls and regInfo, RFC 4211 sec. 6 and
 *  sec. 7): each value is held by the syntax its type registers here. */
function _walkTypeAndValues(n, w, where) {
  var list = _seqKids(n, w, where);
  for (var i = 0; i < list.length; i++) {
    var atv = _seqKids(list[i], w, where);
    if (atv.length !== 2) throw _shapeFault(w, where);
    _walkAttributeValue(asn1.read.oid(atv[0]), atv[1], w, where + " [" + i + "]");
  }
}
/** @internal CertTemplate (RFC 4211 sec. 5): issuer [3] and subject [5] wrap a Name, and extensions
 *  [9] IMPLICIT is a SEQUENCE OF Extension. The other fields carry no name. */
function _walkCertTemplate(n, w, what) {
  var f = _seqKids(n, w, what);
  for (var i = 0; i < f.length; i++) {
    if (_isCtxNode(f[i], 3) || _isCtxNode(f[i], 5)) {
      if (!f[i].children || f[i].children.length !== 1) throw _shapeFault(w, what);
      guard.name.assertIssuableName(f[i].children[0].bytes, w.E, w.code,
        w.label + " " + what + (f[i].tagNumber === 3 ? " issuer" : " subject"));
    } else if (_isCtxNode(f[i], 9)) {
      _walkExtensionList(f[i], w, what + " extensions");
    }
  }
}
/** @internal CertRequest (RFC 4211 sec. 5): certReqId, certTemplate, then optional Controls. */
function _walkCertRequest(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 2 || f.length > 3) throw _shapeFault(w, what);
  _walkCertTemplate(f[1], w, what + " certTemplate");
  if (f.length === 3) _walkTypeAndValues(f[2], w, what + " controls");
}
/** @internal CertId (RFC 4211 sec. 6.5) and the CMC GetCert control (RFC 5272 sec. 6.9): an issuer
 *  GeneralName, then a serial number. */
function _walkIssuerGeneralNameSerial(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 2) throw _shapeFault(w, what);
  _walkGeneralName(f[0], w, what + " issuer");
}
/** @internal PKIPublicationInfo (RFC 4211 sec. 6.3): action, then an optional SEQUENCE OF
 *  SinglePubInfo, each a pubMethod and an optional pubLocation GeneralName. */
function _walkPublicationInfo(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 1 || f.length > 2) throw _shapeFault(w, what);
  if (f.length === 1) return;
  var infos = _seqKids(f[1], w, what);
  for (var i = 0; i < infos.length; i++) {
    var spi = _seqKids(infos[i], w, what);
    if (spi.length < 1 || spi.length > 2) throw _shapeFault(w, what);
    if (spi.length === 2) _walkGeneralName(spi[1], w, what + " pubInfo " + i + " pubLocation");
  }
}
/** @internal The CMC GetCRL control (RFC 5272 sec. 6.10): issuerName Name, then an optional cRLName
 *  GeneralName, time and reasons. */
function _walkGetCrl(n, w, what) {
  var f = _seqKids(n, w, what);
  if (!f.length) throw _shapeFault(w, what);
  guard.name.assertIssuableName(f[0].bytes, w.E, w.code, w.label + " " + what + " issuerName");
  for (var i = 1; i < f.length; i++) {
    if (f[i].tagClass === "context") _walkGeneralName(f[i], w, what + " cRLName");
  }
}
/** @internal The CMC AddExtensions control (RFC 5272 sec. 6.5.2): pkiDataReference, certReferences,
 *  then a SEQUENCE OF Extension. */
function _walkAddExtensions(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 3) throw _shapeFault(w, what);
  _walkExtensionList(f[2], w, what + " extensions");
}
/** @internal The CMC ModCertTemplate control (RFC 5272 sec. 6.5.1): pkiDataReference, certReferences,
 *  an optional replace BOOLEAN, then a CertTemplate. */
function _walkModCertTemplate(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 3 || f.length > 4) throw _shapeFault(w, what);
  _walkCertTemplate(f[f.length - 1], w, what + " certTemplate");
}
/** @internal CertReqTemplateContent (RFC 9483 sec. 4.3.3): a CertTemplate, then optional keySpec
 *  Controls. */
function _walkCertReqTemplate(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 1 || f.length > 2) throw _shapeFault(w, what);
  _walkCertTemplate(f[0], w, what + " certTemplate");
  if (f.length === 2) _walkTypeAndValues(f[1], w, what + " keySpec");
}
/** @internal A SEQUENCE OF CRLStatus (RFC 9483 sec. 4.3.4), each a CRLSource and an optional
 *  thisUpdate. CRLSource is dpn [0] DistributionPointName or issuer [1] GeneralNames, both EXPLICIT. */
function _walkCrlStatusList(n, w, what) {
  var list = _seqKids(n, w, what);
  for (var i = 0; i < list.length; i++) {
    var st = _seqKids(list[i], w, what);
    if (!st.length) throw _shapeFault(w, what);
    var src = st[0], at = "CRLStatus " + i;
    if (_isCtxNode(src, 0)) _walkDpName(src, w, at + " dpn");
    else if (_isCtxNode(src, 1) && src.children && src.children.length === 1) _walkGeneralNames(src.children[0], w, at + " issuer");
    else throw _shapeFault(w, what);
  }
}
/** @internal IssuerAndSerialNumber (RFC 5652 sec. 10.2.4): an issuer Name, then a serial number. It is
 *  the CMC CMCCertId (RFC 5272 sec. 6.14) and the certID of an RFC 9763 RequesterCertificate. */
function _walkIssuerAndSerial(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 2) throw _shapeFault(w, what);
  guard.name.assertIssuableName(f[0].bytes, w.E, w.code, w.label + " " + what + " issuer");
}
/** @internal A SEQUENCE OF GeneralNames, whether a SEQUENCE or carried under an IMPLICIT context tag, as
 *  in the ESS receiptsTo, receiptList, insteadOf and inAdditionTo fields. */
function _walkGeneralNamesList(n, w, where) {
  if (!n.children || !n.children.length) throw _shapeFault(w, where);
  for (var i = 0; i < n.children.length; i++) {
    if (!_isSeqNode(n.children[i])) throw _shapeFault(w, where);
    _walkGeneralNames(n.children[i], w, where + " " + i);
  }
}
/** @internal ReceiptRequest (RFC 2634 sec. 2.7, the RFC 5035 module, IMPLICIT TAGS):
 *  signedContentIdentifier, receiptsFrom (allOrFirstTier [0] INTEGER or receiptList [1] SEQUENCE OF
 *  GeneralNames), then receiptsTo SEQUENCE OF GeneralNames. */
function _walkReceiptRequest(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 3) throw _shapeFault(w, what);
  if (_isCtxNode(f[1], 1)) _walkGeneralNamesList(f[1], w, what + " receiptList");
  else if (!_isCtxNode(f[1], 0)) throw _shapeFault(w, what);
  _walkGeneralNamesList(f[2], w, what + " receiptsTo");
}
/** @internal MLExpansionHistory (RFC 2634 sec. 4.1, the RFC 5035 module, IMPLICIT TAGS): a SEQUENCE OF
 *  MLData, each an EntityIdentifier (an IssuerAndSerialNumber or a subjectKeyIdentifier), an
 *  expansionTime, then an optional MLReceiptPolicy (none [0], insteadOf [1] or inAdditionTo [2], the
 *  last two a SEQUENCE OF GeneralNames). */
function _walkMlExpansionHistory(n, w, what) {
  var list = _seqKids(n, w, what);
  for (var i = 0; i < list.length; i++) {
    var md = _seqKids(list[i], w, what), at = what + " MLData " + i;
    if (md.length < 2 || md.length > 3) throw _shapeFault(w, what);
    if (_isSeqNode(md[0])) _walkIssuerAndSerial(md[0], w, at + " mailListIdentifier");
    if (md.length === 3) {
      if (_isCtxNode(md[2], 1)) _walkGeneralNamesList(md[2], w, at + " insteadOf");
      else if (_isCtxNode(md[2], 2)) _walkGeneralNamesList(md[2], w, at + " inAdditionTo");
      else if (!_isCtxNode(md[2], 0)) throw _shapeFault(w, what);
    }
  }
}
/** @internal SigningCertificate and SigningCertificateV2 (RFC 2634 sec. 5.4, RFC 5035 sec. 3 and the
 *  RFC 5035 module): a SEQUENCE OF ESSCertID or ESSCertIDv2, then optional policies. An ESSCertID is a
 *  certHash then an optional IssuerSerial; an ESSCertIDv2 places an optional hashAlgorithm before the
 *  certHash. IssuerSerial is issuer GeneralNames, then a serial number. Each context-tagged member of
 *  an issuer found where an IssuerSerial stands is held to the GeneralName rule. A value of another
 *  structure is not refused: `pki.cms.verify` and `pki.tsp.verify` grade a malformed value of these
 *  two types (`cms/cades-signing-certificate-unreadable`, `tsp/bad-signing-certificate`), and the
 *  universal-string scan that follows this walk still reads it. */
function _walkSigningCertificate(n, w, what) {
  var certs = _isSeqNode(n) && n.children.length ? n.children[0] : null;
  if (certs === null || !_isSeqNode(certs)) return;
  for (var i = 0; i < certs.children.length; i++) {
    var id = certs.children[i].children, k = 0;
    if (!id) continue;
    while (k < id.length && !(id[k].tagClass === "universal" && id[k].tagNumber === asn1.TAGS.OCTET_STRING)) k++;
    if (k + 1 >= id.length) continue;
    var is = id[k + 1];
    if (!_isSeqNode(is) || !is.children.length || !_isSeqNode(is.children[0])) continue;
    var gns = is.children[0].children;
    for (var j = 0; j < gns.length; j++) {
      if (gns[j].tagClass === "context") _walkGeneralName(gns[j], w, what + " cert " + i + " issuerSerial issuer GeneralName " + j);
    }
  }
}
/** @internal RequesterCertificate: certID IssuerAndSerialNumber, requestTime, locationInfo, then a
 *  signature. RFC 9763 sec. 3.1 writes locationInfo as one IA5String and its Appendix A module as
 *  UniformResourceIdentifiers ::= SEQUENCE SIZE (1..MAX) OF URI; the toolkit's CSR encoder and parser
 *  use the module's form, so this reads the same form and checks each URI. */
function _walkRequesterCertificate(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 4) throw _shapeFault(w, what);
  _walkIssuerAndSerial(f[0], w, what + " certID");
  var uris = _seqKids(f[2], w, what + " locationInfo");
  if (uris.length === 0) throw _shapeFault(w, what + " locationInfo");
  for (var i = 0; i < uris.length; i++) _walkIa5Text(uris[i], w, what + " locationInfo " + i);
}
/** @internal The CMC RevokeRequest control (RFC 5272 sec. 6.11): issuerName Name, serialNumber, reason,
 *  then optional invalidityDate, sharedSecret and comment. */
function _walkRevokeRequest(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 3) throw _shapeFault(w, what);
  guard.name.assertIssuableName(f[0].bytes, w.E, w.code, w.label + " " + what + " issuerName");
}
/** @internal The CMC Publication Information control (RFC 5272 sec. 6.18): hashAlg, certHashes, then a
 *  PKIPublicationInfo. */
function _walkPublishCert(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 3) throw _shapeFault(w, what);
  _walkPublicationInfo(f[2], w, what + " pubInfo");
}
/** @internal ChangeSubjectName (RFC 6402 sec. 2.8): an optional subject Name, then an optional
 *  subjectAlt GeneralNames. A GeneralNames opens with a context-tagged member; a Name does not. */
function _walkChangeSubjectName(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 1 || f.length > 2) throw _shapeFault(w, what);
  for (var i = 0; i < f.length; i++) {
    if (!_isSeqNode(f[i])) throw _shapeFault(w, what);
    if (f[i].children.length && f[i].children[0].tagClass === "context") _walkGeneralNames(f[i], w, what + " subjectAlt");
    else guard.name.assertIssuableName(f[i].bytes, w.E, w.code, w.label + " " + what + " subject");
  }
}
/** @internal The fields of a CertReqMsg (RFC 4211 sec. 3, IMPLICIT TAGS): a CertRequest, an optional
 *  ProofOfPossession, then optional regInfo. A signature [1] POPOSigningKey whose poposkInput [0] names
 *  its authInfo as sender [0] GeneralName (sec. 4.1) has that GeneralName read. */
function _walkCertReqMsgFields(f, w, what) {
  if (f.length < 1 || f.length > 3) throw _shapeFault(w, what);
  _walkCertRequest(f[0], w, what + " certReq");
  for (var i = 1; i < f.length; i++) {
    if (_isSeqNode(f[i])) { _walkTypeAndValues(f[i], w, what + " regInfo"); continue; }
    if (!_isCtxNode(f[i], 1)) continue;
    var popo = f[i].children;
    if (!popo || !popo.length) throw _shapeFault(w, what);
    if (!_isCtxNode(popo[0], 0)) continue;
    var input = popo[0].children;
    if (!input || !input.length) throw _shapeFault(w, what);
    if (_isCtxNode(input[0], 0)) {
      if (!input[0].children || input[0].children.length !== 1) throw _shapeFault(w, what);
      _walkGeneralName(input[0].children[0], w, what + " popo sender");
    }
  }
}
/** @internal A PKCS#10 CertificationRequest (RFC 2986 sec. 4): the subject Name, and each attribute
 *  value read as `_walkAttributeValue` reads one. */
function _walkCsr(n, w, what) {
  var outer = _seqKids(n, w, what);
  if (!outer.length) throw _shapeFault(w, what);
  var info = _seqKids(outer[0], w, what);
  if (info.length !== 4 || !info[3].children) throw _shapeFault(w, what);
  guard.name.assertIssuableName(info[1].bytes, w.E, w.code, w.label + " subject");
  for (var i = 0; i < info[3].children.length; i++) {
    var a = _seqKids(info[3].children[i], w, what);
    if (a.length !== 2 || !a[1].children) throw _shapeFault(w, what);
    var type = asn1.read.oid(a[0]);
    for (var v = 0; v < a[1].children.length; v++) _walkAttributeValue(type, a[1].children[v], w, "attribute " + i + " value " + v);
  }
}
/** @internal TaggedRequest (RFC 5272 sec. 3.2.1.2, IMPLICIT TAGS): tcr [0] { bodyPartID,
 *  CertificationRequest }, crm [1] CertReqMsg, or orm [2] { bodyPartID, requestMessageType,
 *  requestMessageValue }, the last read by the syntax its type registers. */
function _walkTaggedRequest(n, w, what) {
  var f = n.children;
  if (!f) throw _shapeFault(w, what);
  if (_isCtxNode(n, 0) && f.length === 2) _walkCsr(f[1], w, what + " tcr");
  else if (_isCtxNode(n, 1)) _walkCertReqMsgFields(f, w, what + " crm");
  else if (_isCtxNode(n, 2) && f.length === 3) _walkAttributeValue(asn1.read.oid(f[1]), f[2], w, what + " orm");
  else throw _shapeFault(w, what);
}
/** @internal The CMC EncryptedPOP control (RFC 5272 sec. 6.7): a TaggedRequest, then the encrypted
 *  proof and its algorithms. */
function _walkEncryptedPop(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length !== 5) throw _shapeFault(w, what);
  _walkTaggedRequest(f[0], w, what + " request");
}
/** @internal The types whose syntax places a GeneralName, or a Name or Extension this module reads
 *  by syntax, in a value, keyed by OID: attribute types, CRMF controls and regInfo, CMC controls and
 *  CMP InfoTypeAndValue types. A value of a registered type is read by its syntax and then has its
 *  universal strings scanned; a type with no entry has its universal strings scanned. */
var ATTRIBUTE_TEXT_WALKERS = intrinsic.create(null);
(function () {
  function add(name, fn) { ATTRIBUTE_TEXT_WALKERS[oid.byName(name)] = { name: name, walk: fn }; }
  add("role", _walkRoleSyntax);
  add("group", _walkIetfAttrSyntax);
  add("chargingIdentity", _walkIetfAttrSyntax);
  add("authenticationInfo", _walkSvceAuthInfo);
  add("accessIdentity", _walkSvceAuthInfo);
  add("extensionRequest", _walkExtensionList);
  add("oldCertID", _walkIssuerGeneralNameSerial);
  add("pkiPublicationInfo", _walkPublicationInfo);
  add("certReq", _walkCertRequest);
  add("id-cmc-getCert", _walkIssuerGeneralNameSerial);
  add("id-cmc-getCRL", _walkGetCrl);
  add("id-cmc-addExtensions", _walkAddExtensions);
  add("id-cmc-modCertTemplate", _walkModCertTemplate);
  add("certReqTemplate", _walkCertReqTemplate);
  add("crlStatusList", _walkCrlStatusList);
  add("receiptRequest", _walkReceiptRequest);
  add("mlExpansionHistory", _walkMlExpansionHistory);
  add("signingCertificate", _walkSigningCertificate);
  add("signingCertificateV2", _walkSigningCertificate);
  add("relatedCertRequest", _walkRequesterCertificate);
  add("id-cmc-revokeRequest", _walkRevokeRequest);
  add("id-cmc-confirmCertAcceptance", _walkIssuerAndSerial);
  add("id-cmc-publishCert", _walkPublishCert);
  add("id-cmc-changeSubjectName", _walkChangeSubjectName);
  add("id-cmc-encryptedPOP", _walkEncryptedPop);
})();
/** @internal ServiceLocator (RFC 6960 sec. 4.4.6): issuer Name, then the locator
 *  AuthorityInfoAccessSyntax. */
function _walkServiceLocator(n, w, what) {
  var f = _seqKids(n, w, what);
  if (f.length < 1 || f.length > 2) throw _shapeFault(w, what);
  guard.name.assertIssuableName(f[0].bytes, w.E, w.code, w.label + " issuer");
  if (f.length === 2) _walkAccessDescriptions(f[1], w, what);
}
/** @internal SEQUENCE OF Targets (RFC 5755 sec. 4.3.2, sec. 4.3.7): targetName [0] and targetGroup [1]
 *  wrap one GeneralName; targetCert [2] carries an IssuerSerial whose issuer is GeneralNames, and an
 *  optional targetName GeneralName after it. */
function _walkTargets(n, w, what) {
  var outer = _seqKids(n, w, what);
  for (var i = 0; i < outer.length; i++) {
    var list = _seqKids(outer[i], w, what);
    for (var j = 0; j < list.length; j++) {
      var t = list[j], at = "Targets " + i + " target " + j;
      if (!t.children || t.children.length < 1) throw _shapeFault(w, what);
      if (_isCtxNode(t, 0) || _isCtxNode(t, 1)) {
        if (t.children.length !== 1) throw _shapeFault(w, what);
        _walkGeneralName(t.children[0], w, at);
      } else if (_isCtxNode(t, 2)) {
        var issuerSerial = _seqKids(t.children[0], w, what);
        if (!issuerSerial.length) throw _shapeFault(w, what);
        _walkGeneralNames(issuerSerial[0], w, at + " targetCertificate issuer");
        if (t.children[1] && t.children[1].tagClass === "context") _walkGeneralName(t.children[1], w, at + " targetName");
      } else {
        throw _shapeFault(w, what);
      }
    }
  }
}
/** @internal CrlID (RFC 6960 sec. 4.4.2): crlUrl [0] EXPLICIT IA5String, crlNum [1], crlTime [2]. */
function _walkCrlId(n, w, what) {
  var fields = _seqKids(n, w, what);
  for (var i = 0; i < fields.length; i++) {
    if (_isCtxNode(fields[i], 0)) {
      if (!fields[i].children || fields[i].children.length !== 1) throw _shapeFault(w, what);
      _walkIa5Text(fields[i].children[0], w, "crlUrl");
    }
  }
}
var EXTENSION_TEXT_WALKERS = intrinsic.create(null);
(function () {
  function add(name, fn) { EXTENSION_TEXT_WALKERS[oid.byName(name)] = { name: name, walk: fn }; }
  function names(n, w) { _walkGeneralNames(n, w, "names"); }
  add("subjectAltName", names);
  add("issuerAltName", names);
  add("certificateIssuer", names);
  add("authorityKeyIdentifier", function (n, w, what) {
    var f = _seqKids(n, w, what);
    for (var i = 0; i < f.length; i++) if (_isCtxNode(f[i], 1)) _walkGeneralNames(f[i], w, "authorityCertIssuer");
  });
  add("cRLDistributionPoints", _walkDistributionPoints);
  add("freshestCRL", _walkDistributionPoints);
  add("issuingDistributionPoint", function (n, w, what) {
    var f = _seqKids(n, w, what);
    if (f.length && _isCtxNode(f[0], 0)) _walkDpName(f[0], w, "distributionPoint");
  });
  add("authorityInfoAccess", _walkAccessDescriptions);
  add("subjectInfoAccess", _walkAccessDescriptions);
  add("nameConstraints", _walkNameConstraints);
  add("subjectDirectoryAttributes", _walkDirectoryAttributes);
  add("qcStatements", _walkQcStatements);
  add("certificatePolicies", _walkPolicies);
  add("msApplicationPolicies", _walkPolicies);
  add("targetInformation", _walkTargets);
  add("acProxying", _walkTargets);
  add("ocspCrl", _walkCrlId);
  add("ocspServiceLocator", _walkServiceLocator);
})();

/** @internal Holds the text inside one encoded attribute value to the rule the object form applies:
 *  a value of a registered type whose syntax carries a Name or GeneralNames (the attribute-certificate
 *  types, the ESS receipt, signing-certificate and expansion-history types, relatedCertRequest, the
 *  CRMF, CMC and CMP types listed in `ATTRIBUTE_TEXT_WALKERS`) has each Name and GeneralName held to
 *  the rule its writer applies; every value then has its universal strings scanned as
 *  `assertControlFreeStrings` scans them. Returns the value bytes. */
function assertAttributeTextIssuable(attrType, valueDer, E, code, label) {
  return _walkWhole(valueDer, E, code, label, "value of its attribute type", function (node, w) {
    _walkAttributeValue(attrType, node, w, "");
  });
}

/** @internal Decodes `der` and runs `walk` over it under the caller's error factory and code; a fault
 *  that is not already the caller's code is reported as a value that is not a well-formed `what`. */
function _walkWhole(der, E, code, label, what, walk) {
  var node;
  try { node = asn1.decode(der); }
  catch (e) { throw E(code, label + " is not one DER value", e); }
  try { walk(node, _textWalk(E, code, label)); }
  catch (e) {
    if (e && e.code === code) throw e;
    throw E(code, label + " is not a well-formed " + what, e);
  }
  return der;
}

/** @internal Holds the names in a PKCS#10 CertificationRequest that a builder carries inside a message
 *  it writes to the rule the CSR writer applies: the subject Name, and each attribute value read as
 *  `assertAttributeTextIssuable` reads one, so an extensionRequest is read extension by extension.
 *  Returns the bytes. */
function assertCsrTextIssuable(der, E, code, label) {
  return _walkWhole(der, E, code, label, "CertificationRequest", function (node, w) { _walkCsr(node, w, "CertificationRequest"); });
}

/** @internal Holds the names in a pre-encoded CertReqMsg (RFC 4211 sec. 3) that a builder carries inside
 *  a message it writes to the rule the CRMF writer applies: the CertTemplate issuer, subject and
 *  extensions, the controls and regInfo values read by the syntax their types register, and a
 *  POPOSigningKey sender GeneralName. Returns the bytes. */
function assertCertReqMsgTextIssuable(der, E, code, label) {
  return _walkWhole(der, E, code, label, "CertReqMsg", function (node, w) {
    _walkCertReqMsgFields(_seqKids(node, w, "CertReqMsg"), w, "CertReqMsg");
  });
}

/** @internal Holds the text inside one encoded extension value to the rule the object form applies:
 *  every GeneralName, Name, relative name, otherName value, URI, CPS pointer and DisplayText the
 *  extension's registered syntax places in it. An OID with no entry carries none of them, or has a
 *  syntax this module does not know, and its value is not read. Returns the value bytes.
 *
 *  `label` names the extension and its position, such as "pre-encoded extension [2]". */
function assertExtensionTextIssuable(extnId, valueDer, E, code, label) {
  var entry = EXTENSION_TEXT_WALKERS[extnId];
  if (entry === undefined) return valueDer;
  var w = _textWalk(E, code, label + " " + entry.name);
  var node;
  try { node = asn1.decode(valueDer); }
  catch (e) { throw E(code, w.label + " value is not one DER value", e); }
  try { entry.walk(node, w, entry.name); }
  catch (e) {
    if (e && e.code === code) throw e;
    throw E(code, w.label + " is not a well-formed " + entry.name + " value", e);
  }
  return valueDer;
}

function makeBuilder(ctx) {
  var ErrorClass = ctx.ErrorClass, O = ctx.O, NS = ctx.NS;
  var NAME_SCHEMA = ctx.NAME_SCHEMA, SPKI_SCHEMA = ctx.SPKI_SCHEMA;
  function E(kind, message, cause) { return new ErrorClass(ctx.prefix + "/" + kind, message, cause); }
  function code(kind) { return ctx.prefix + "/" + kind; }
  function rawErr(fullCode, message, cause) { return new ErrorClass(fullCode, message, cause); }

  function timeDer(date, which) {
    guard.time.assertEncodable(date, rawErr, code("bad-input"), which);
    var y = date.getUTCFullYear();
    return (y >= 1950 && y <= 2049) ? b.utcTime(date) : b.generalizedTime(date);
  }

  function assertAtvValue(attrName, row, value) {
    if (value == null || value === "") throw E("bad-name", "the " + attrName + " attribute value must be a non-empty string");
    if (!row || !row.size) return;
    var len = _String(value).length;
    if (len < row.size[0] || len > row.size[1]) {
      throw E("bad-name", attrName + " must be " + (row.size[0] === row.size[1]
        ? "exactly " + row.size[0] + " characters" : row.size[0] + " to " + row.size[1] + " characters") +
        " (" + row.what + ", " + (row.spec || "RFC 5280 App. A.1") + ")");
    }
  }
  function atvString(attrName, row, value) {
    assertAtvValue(attrName, row, value);
    if (!row) return b.utf8(value);
    return row.encode(value);
  }
  function dnAttributeOid(attrName) {
    var dotted = oid.isDottedDecimal(attrName) ? attrName : O(attrName);
    if (dotted == null) throw E("bad-name", "unknown distinguished-name attribute " + guard.text.showValue(attrName));
    if (dotted === attrName) {
      guard.identifier.assertCanonicalOid(dotted, rawErr, ctx.prefix + "/bad-name", "a distinguished-name attribute OID");
    }
    return dotted;
  }
  function encodeAtv(attrName, value) {
    if (value == null || value === "") throw E("bad-name", "the " + attrName + " attribute value must be a non-empty string");
    var typeOid = dnAttributeOid(attrName);
    /** @internal The value rules below are decided on the OID through `pkix.dnValueSyntax`, the
     *  function the name reader renders values by, so a type written as its dotted OID, or under a
     *  name the caller registered for a toolkit OID, is held to the rules of the attribute that OID
     *  is, and a text value the reader emits is written back as the string type it was read from. */
    var syntax = pkix.dnValueSyntax(oid, typeOid);
    var isHex = typeof value === "string" && _charCodeAt(value, 0) === 0x23;
    /** @internal An OID the toolkit assigns to an algorithm, an extension or another structure is
     *  not a distinguished-name attribute type, and a text value under it is refused. The reader gives
     *  a value of such a type, read from a Name a peer encoded, as `#hex`, and that form is written
     *  back unchanged. */
    if (syntax.syntax === "foreign" && !isHex) {
      throw E("bad-name", guard.text.showValue(attrName) + " is " + (typeOid === attrName ? "" : typeOid + ", ") +
        "the toolkit's OID for " + pkix.seedOidName(typeOid) + ", which is not a distinguished-name attribute type");
    }
    attrName = pkix.seedOidName(typeOid) || oid.name(typeOid) || attrName;
    var typeRow = syntax.syntax === "typed" ? ATV_TYPE[syntax.name] : null;
    var valueTlv;
    if (isHex) {
      var raw = guard.encoding.hex(_sliceStr(value, 1), null, rawErr, ctx.prefix + "/bad-name", "a #hex attribute value");
      guard.der.tlvToWrite(raw, rawErr, ctx.prefix + "/bad-name", "a #hex attribute value");
      if (syntax.syntax === "foreign") return b.sequence([b.oid(typeOid), raw]);
      var rawNode = asn1.decode(raw);
      var universalPrimitive = rawNode.tagClass === "universal" && !rawNode.constructed;
      if (typeRow && (!universalPrimitive || rawNode.tagNumber !== syntax.tag)) {
        throw E("bad-name", "the " + attrName + " #hex value must be encoded as " + typeRow.what);
      }
      if (syntax.syntax === "directoryString" &&
          (!universalPrimitive || !DIRECTORY_STRING_TAGS[rawNode.tagNumber])) {
        throw E("bad-name", "the " + attrName + " #hex value must be a DirectoryString: a TeletexString, PrintableString, UniversalString, UTF8String or BMPString (RFC 5280 App. A.1)");
      }
      /** @internal A value of a typed attribute is always read and checked, so a `#hex` value carries
       *  the character set and SIZE its text form would be held to; one it cannot be read as is
       *  refused. A DirectoryString value in a type the reader does not know is written as given. */
      var rawText;
      try {
        rawText = (typeRow && typeRow.read) ? typeRow.read(rawNode) : asn1.read.string(rawNode);
      } catch (e) {
        if (typeRow) throw E("bad-name", "the " + attrName + " #hex value cannot be read as " + typeRow.what, e);
        rawText = null;
      }
      if (rawText !== null) {
        try { atvString(attrName, typeRow, rawText); }
        catch (e) { if (e instanceof ErrorClass) throw e; throw E("bad-name", "the " + attrName + " #hex value carries characters invalid for that attribute's string type", e); }
      }
      return b.sequence([b.oid(typeOid), raw]);
    }
    if (typeof value === "string" && _charCodeAt(value, 0) === 0x5c) value = _sliceStr(value, 1);
    if (value === "") throw E("bad-name", "the " + attrName + " attribute value must be a non-empty string");
    try { valueTlv = atvString(attrName, typeRow, value); }
    catch (e) { if (e instanceof ErrorClass) throw e; throw E("bad-name", "the " + attrName + " value has characters invalid for its string type", e); }
    return b.sequence([b.oid(typeOid), valueTlv]);
  }
  function encodeRdn(rdnSpec) {
    if (!rdnSpec || typeof rdnSpec !== "object" || Buffer.isBuffer(rdnSpec)) throw E("bad-name", "each RDN must be an object of { attributeName: value }");
    var keys = guard.identifier.optionNames(rdnSpec);
    if (!keys.length) throw E("bad-name", "an RDN must carry at least one attribute");
    /** @internal Two keys can name one attribute type: a name and its dotted OID, or two names a
     *  caller registered for one OID. The type is compared on its OID. */
    var seenType = intrinsic.create(null);
    return b.set(keys.map(function (k) {
      var t = dnAttributeOid(k);
      if (seenType[t]) throw E("bad-name", "an RDN names the attribute type " + t + " more than once");
      seenType[t] = true;
      return encodeAtv(k, rdnSpec[k]);
    }));
  }
  /** @internal Every Name a builder writes, whether a subject, an issuer or a directoryName inside a
   *  GeneralName, passes through here, so the control-character refusal applies to all of them. */
  function encodeName(spec) {
    return guard.name.assertIssuableName(parseName(spec), rawErr, ctx.prefix + "/bad-name", "a name");
  }
  /** @internal The same encoding without the control-character refusal, for `pki.x509.parseDn`, which
   *  reads an RFC 4514 string (whose sec. 4 examples include a carriage return) and writes nothing.
   *  Its bytes reach a certificate only through `encodeName`, which refuses them there. */
  function parseName(spec) {
    if (guard.bytes.isByteSource(spec)) { var _nd = guard.bytes.snapshotSource(spec, ErrorClass, ctx.prefix + "/bad-name", "raw Name DER"); assertValidNameDer(_nd); return _nd; }
    /** @internal A bare string is the common-name shorthand, and a caller who writes a distinguished
     *  name here gets one commonName holding the whole text: measured, `"CN=Example CA, O=Example"`
     *  certified the single RDN `CN=CN=Example CA\, O=Example`, the doubled `CN=` being the caller's
     *  own attribute type read as part of the value. Only one of the two readings can be what was
     *  meant, so the distinguished-name one is refused rather than certified as a name nobody asked
     *  for, and the caller says which by passing `pki.x509.parseDn(s).bytes` or the RDN array. A
     *  common name that contains an `=` further along does not open as a distinguished name
     *  and is untouched. OpenSSL refuses the same string for the same reason, naming the form it
     *  wants; Go has no string form and .NET reads a string as the distinguished name. */
    if (typeof spec === "string" && guard.name.opensAsDnString(spec)) {
      throw E("bad-name", "a bare name string is a common name, and " + guard.text.showValue(spec) +
        " opens as a distinguished name. Pass pki.x509.parseDn(s).bytes for the distinguished name, " +
        "or [{ commonName: s }] to certify it as one common name");
    }
    if (typeof spec === "string") spec = [{ commonName: spec }];
    if (!_isArray(spec)) throw E("bad-name", "a name must be a string, an array of RDNs, or raw Name DER");
    /** @internal Held to the same density every other authoring list is held to. Mapping over a
     * sparse array leaves the hole in place, so an absent element reached the encoder and surfaced
     * as an untyped read of undefined rather than as a refusal a caller can act on. */
    return b.sequence(reqDenseArray(spec, "a name's RDN array").map(encodeRdn));
  }
  function assertValidNameDer(der) {
    var node;
    try { node = asn1.decode(der); }
    catch (e) { throw E("bad-name", "the raw Name DER is not valid DER", e); }
    try { schema.walk(NAME_SCHEMA, node, NS); }
    catch (e) {
      if (e instanceof ErrorClass || (e && e.name === "Asn1Error")) throw e;
      throw E("bad-name", "the raw Name DER is not a well-formed distinguished name", e);
    }
  }
  function isEmptyName(nameDer) { return asn1.decode(nameDer).children.length === 0; }

  /** @internal The text of a dNSName, rfc822Name, URI or CPS pointer. A control character is refused
   *  as in a Name (CVE-2009-2408): a relying party that reads `www.bank.example<NUL>.evil.org` as a C
   *  string matches `www.bank.example`. TAB is refused as well, since none of these forms carries one. */
  function ia5Content(s) {
    s = _String(s);
    for (var i = 0; i < s.length; i++) {
      var c = _charCodeAt(s, i);
      if (c > 0x7F) throw E("bad-input", "value requires 7-bit ASCII (IA5String): " + _stringify(s));
      if (c === 0x09 || guard.name.isControlCode(c)) {
        throw E("bad-input", "value carries a control character, which a name is refused for (CVE-2009-2408): " + _stringify(s));
      }
    }
    return _bufferFrom(s, "latin1");
  }
  function _classifyBareGeneralName(s) {
    if (_packIpLiteral(s) !== null) return { iPAddress: s };
    if (_looksLikeIPv4Shape(s)) {
      throw E("bad-input", "the bare GeneralName string " + _stringify(s) + " looks like an IPv4 address but is not a valid one; pass { iPAddress: ... } for an address or { dNSName: ... } for a name");
    }
    if (_looksLikeUri(s)) return { uniformResourceIdentifier: s };
    if (_looksLikeEmail(s)) return { rfc822Name: s };
    if (_looksLikeDnsName(s)) return { dNSName: s };
    var _qs = _stringify(s);
    throw E("bad-input", "cannot classify the bare GeneralName string " + _qs +
      " as a dNSName, rfc822Name, iPAddress, or URI; pass an explicit form object, e.g. { dNSName: " + _qs + " }");
  }
  function encodeGeneralName(entry) {
    if (typeof entry === "string") {
      if (entry === "") throw E("bad-input", "an empty GeneralName value is not permitted (RFC 5280 sec. 4.2.1.6)");
      entry = _classifyBareGeneralName(entry);
    }
    if (!entry || typeof entry !== "object" || _isBufferChk(entry)) throw E("bad-input", "a GeneralName must be an object with exactly one name form");
    var keys = _objectKeys(entry);
    if (keys.length !== 1) throw E("bad-input", "a GeneralName entry must have exactly one form, got " + keys.length);
    var k = keys[0], v = entry[k];
    if (v == null || v === "") throw E("bad-input", "an empty GeneralName value is not permitted (RFC 5280 sec. 4.2.1.6)");
    switch (k) {
      case "rfc822Name": return b.contextPrimitive(1, ia5Content(v));
      case "dNSName": return b.contextPrimitive(2, ia5Content(v));
      case "uniformResourceIdentifier": case "uri": return b.contextPrimitive(6, ia5Content(v));
      case "iPAddress":
        var ipBuf = v;
        if (typeof v === "string") {
          ipBuf = _packIpLiteral(v);
          if (ipBuf === null) throw E("bad-input", "iPAddress string is not a valid IPv4 or IPv6 literal: " + _stringify(v));
        }
        if (!_isBufferChk(ipBuf) || (ipBuf.length !== 4 && ipBuf.length !== 16)) throw E("bad-input", "iPAddress must be a 4- or 16-octet Buffer or an IPv4/IPv6 string");
        return b.contextPrimitive(7, ipBuf);
      case "directoryName": return b.explicit(4, encodeName(v));
      case "otherName":
        if (typeof v !== "object" || Buffer.isBuffer(v)) throw E("bad-input", "otherName must be an object { typeId, value }");
        if (typeof v.typeId !== "string" || !v.typeId) throw E("bad-input", "otherName requires a `typeId` OID string");
        if (!Buffer.isBuffer(v.value) || v.value.length === 0) {
          throw E("bad-input", "otherName requires a `value` Buffer holding one DER element");
        }
        guard.der.tlvToWrite(v.value, E, "bad-input", "otherName `value`");
        guard.name.assertControlFreeStrings(v.value, rawErr, code("bad-input"), "otherName `value`");
        var typeIdDer;
        try { typeIdDer = b.oid(v.typeId); }
        catch (e) { throw E("bad-input", "invalid otherName type-id OID " + guard.text.showValue(v.typeId) + " (violates the X.660 arc bounds)", e); }
        return b.contextConstructed(0, Buffer.concat([typeIdDer, b.explicit(0, v.value)]));
      default: throw E("bad-input", "unsupported GeneralName form " + JSON.stringify(k) + " (supported: rfc822Name, dNSName, uniformResourceIdentifier, iPAddress, directoryName, otherName)");
    }
  }

  function extKeyUsage(names) {
    var dense = reqNonEmptyDense(names, "keyUsage", "keyUsage must assert at least one bit (RFC 5280 sec. 4.2.1.3)");
    var positions = _mapIntrinsic(dense, function (n) {
      var pos = KU_BIT[guard.text.keyOf(n)];
      if (pos == null) throw E("bad-input", "unknown keyUsage bit " + guard.text.showValue(n));
      return pos;
    });
    return b.namedBitString(positions);
  }
  function _resolveOid(n, label) {
    /** @internal A fault in a producer spec is this module's, so the name is typed BEFORE the OID
     *  registry sees it: `oid.byName` raises its own oid/* error for a non-string, which names a
     *  different domain than the one a caller of this verb branches on. The dotted-but-invalid case
     *  is caught below for the same reason. */
    if (typeof n !== "string" || !n.length) {
      throw E("bad-input", "unknown " + label + " " + guard.text.showValue(n) + " (expected a registered name or a dotted-decimal OID)");
    }
    var dotted = O(n);
    if (dotted != null) return dotted;
    if (typeof n === "string" && _isDottedOid(n)) {
      try { b.oid(n); }
      catch (e) { throw E("bad-input", "invalid " + label + " OID " + guard.text.showValue(n) + " (violates the X.660 arc bounds)", e); }
      return n;
    }
    throw E("bad-input", "unknown " + label + " " + guard.text.showValue(n) + " (expected a registered name or a dotted-decimal OID)");
  }
  function extExtKeyUsage(names) {
    var dense = reqNonEmptyDense(names, "extendedKeyUsage", "extendedKeyUsage must list at least one KeyPurposeId");
    return b.sequence(_mapIntrinsic(dense, function (n) { return b.oid(_resolveOid(n, "extendedKeyUsage purpose")); }));
  }
  function validateBcSpec(bc) {
    if (bc.cA != null && typeof bc.cA !== "boolean") throw E("bad-input", "basicConstraints cA must be a boolean");
    if (bc.critical != null && typeof bc.critical !== "boolean") throw E("bad-input", "basicConstraints critical must be a boolean");
    if (bc.pathLen != null) pathLen(bc.pathLen);
    guard.identifier.assertKnownKeys(bc, BC_KEYS, E, "bad-input", "unknown basicConstraints field ");
  }

  /** @internal The criticality a caller states for an extension, read as the boolean each flag
   * documents and resolved to the default an omitted flag selects. RFC 5280 sec. 4.2 fixes
   * keyUsage critical and leaves the other five non-critical, which is why the defaults differ.
   * `basicConstraints` carries its own flag inside the value and is typed by `validateBcSpec`.
   *
   * The flags are RETURNED, so the emitters below read criticality from this record rather than
   * from the caller's spec a second time. A flag read off the spec at the point of emission is a
   * read of a value that was never typed: measured, `extendedKeyUsageCritical: "false"` emitted
   * that extension critical, and an extension a relying party does not recognize as critical is
   * one RFC 5280 sec. 6.1 requires it to reject. */
  var CRITICALITY_FLAGS = [
    ["keyUsageCritical", true],
    ["extendedKeyUsageCritical", false],
    ["certificatePoliciesCritical", false],
    ["policyMappingsCritical", false],
    ["qcStatementsCritical", false],
    ["tlsFeatureCritical", false],
  ];
  function criticality(extSpec, label) {
    var out = intrinsic.create(null);
    var where = label || "extensions";
    for (var i = 0; i < CRITICALITY_FLAGS.length; i++) {
      var k = CRITICALITY_FLAGS[i][0];
      out[k] = CRITICALITY_FLAGS[i][1]
        ? guard.identifier.booleanOptionDefaultOn(extSpec[k], E, "bad-input", where + "." + k)
        : guard.identifier.booleanOption(extSpec[k], E, "bad-input", where + "." + k);
    }
    return out;
  }
  function extBasicConstraints(spec) {
    var children = [];
    if (spec.cA === true) _push(children,b.boolean(true));
    if (spec.pathLen != null) _push(children,b.integer(pathLen(spec.pathLen)));
    return b.sequence(children);
  }
  function pathLen(v) {
    if (typeof v !== "number" || !isFinite(v) || v < 0 || (v | 0) !== v) throw E("bad-input", "basicConstraints pathLenConstraint must be a non-negative integer");
    return BigInt(v);
  }
  function extSki(keyid) { return b.octetString(keyid); }
  /** @internal AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OPTIONAL, authorityCertIssuer
   *  [1] OPTIONAL, authorityCertSerialNumber [2] OPTIONAL } (RFC 5280 sec. 4.2.1.1), in that order.
   *  The reader requires the issuer name and the serial to be both present or both absent, so the
   *  builder is held to the same rule: one structure drives both directions. */
  function extAki(keyid, issuerNames, serial) {
    if ((issuerNames == null) !== (serial == null)) {
      throw E("bad-input", "authorityKeyIdentifier authorityCertIssuer and authorityCertSerialNumber must both be present or both absent (RFC 5280 sec. 4.2.1.1)");
    }
    var fields = [];
    if (keyid != null) guard.list.append(fields, b.contextPrimitive(0, keyid));
    if (issuerNames != null) {
      guard.list.append(fields, encodeGeneralNames(reqDenseArray(issuerNames, "authorityKeyIdentifier authorityCertIssuer"), 1));
      guard.list.append(fields, b.contextPrimitive(2, asn1.decode(serialInteger(serial)).content));
    }
    if (!fields.length) {
      throw E("bad-input", "authorityKeyIdentifier must name a keyIdentifier, or an authorityCertIssuer with its authorityCertSerialNumber");
    }
    return b.sequence(fields);
  }
  function encodeGeneralNames(entries, implicitTag) {
    var dense = reqNonEmptyDense(entries, "a GeneralNames", "a GeneralNames must carry at least one GeneralName");
    var members = _mapIntrinsic(dense, function (gn) { return encodeGeneralName(gn); });
    if (implicitTag == null) return b.sequence(members);
    return b.contextConstructed(implicitTag, Buffer.concat(members));
  }
  function extSan(entries) { return encodeGeneralNames(entries); }
  /** @internal One QCStatement statementInfo, by statement id (RFC 3739 sec. 3.2.6, ETSI EN 319
   *  412-5). Each entry mirrors the decoder that reads the value back, so a statement this builder
   *  emits is one `pki.schema.x509.parse` decodes under the same syntax. A `null` encoder means the
   *  statement is presence-only and carries no statementInfo at all. */
  /** @internal A PrintableString carries digits, spaces and punctuation, so the string type alone
   *  does not make a value an ISO code. The alphabetic codes these statements declare are checked for
   *  letters, in either case, before the value is encoded. */
  function _alphaCode(s, n, at, what) {
    var ok = typeof s === "string" && s.length === n;
    for (var i = 0; ok && i < n; i++) {
      var c = _charCodeAt(s, i);
      ok = (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A);
    }
    if (!ok) throw E("bad-input", at + " " + guard.text.showValue(s) + " must be " + what);
    return b.printable(s);
  }
  function _qcCountrySeq(info, who) {
    var countries = reqNonEmptyDense(info ? info.countries : undefined, who + " countries",
      who + " requires a non-empty countries array of 2-letter ISO 3166-1 codes");
    return b.sequence(_mapIntrinsic(countries, function (c) {
      return _alphaCode(c, 2, who + " country", "a 2-letter ISO 3166-1 code");
    }));
  }
  function _qcOidSeqOf(list, who) {
    var oids = reqNonEmptyDense(list, who, who + " requires a non-empty array of object identifiers");
    return b.sequence(_mapIntrinsic(oids, function (n) { return b.oid(_resolveOid(n, who + " entry")); }));
  }
  var QC_INFO = intrinsic.create(null);
  QC_INFO[oid.byName("qcCompliance")] = null;
  QC_INFO[oid.byName("qcSSCD")] = null;
  QC_INFO[oid.byName("qcType")] = function (info, who) { return _qcOidSeqOf(info && info.types, who + " types"); };
  QC_INFO[oid.byName("qcIdentMethod")] = function (info, who) { return _qcOidSeqOf(info && info.methods, who + " methods"); };
  QC_INFO[oid.byName("qcCClegislation")] = _qcCountrySeq;
  QC_INFO[oid.byName("qcQSCDlegislation")] = _qcCountrySeq;
  QC_INFO[oid.byName("qcRetentionPeriod")] = function (info, who) {
    if (!info || info.years == null) throw E("bad-input", who + " requires a years count");
    return b.integer(skipCount(info.years, who + " years"));
  };
  QC_INFO[oid.byName("qcLimitValue")] = function (info, who) {
    if (!info || info.amount == null || info.exponent == null || info.currency == null) {
      throw E("bad-input", who + " requires currency, amount and exponent (a MonetaryValue)");
    }
    var cur;
    if (typeof info.currency === "string") {
      cur = _alphaCode(info.currency, 3, who + " alphabetic currency", "a 3-letter ISO 4217 code");
    } else {
      cur = b.integer(guard.range.int(guard.range.authoredInteger(info.currency, rawErr, ctx.prefix + "/bad-input", who + " currency"),
        1n, 999n, rawErr, ctx.prefix + "/bad-input", who + " numeric currency (ISO 4217, 1..999)"));
    }
    /** @internal The decoder reads amount as 0..2^53-1 and exponent as its signed range, so the
     *  builder is held to the same bounds; a wider one would emit a MonetaryValue this toolkit's own
     *  reader refuses. */
    var code = ctx.prefix + "/bad-input";
    var amount = guard.range.int(guard.range.authoredInteger(info.amount, rawErr, code, who + " amount"),
      0n, 9007199254740991n, rawErr, code, who + " amount");
    var exponent = guard.range.int(guard.range.authoredInteger(info.exponent, rawErr, code, who + " exponent"),
      -9007199254740991n, 9007199254740991n, rawErr, code, who + " exponent");
    return b.sequence([cur, b.integer(amount), b.integer(exponent)]);
  };
  QC_INFO[oid.byName("qcPDS")] = function (info, who) {
    var locations = reqNonEmptyDense(info ? info.locations : undefined, who + " locations",
      who + " requires a non-empty locations array of { url, language }");
    return b.sequence(_mapIntrinsic(locations, function (loc, i) {
      var at = who + " location " + i;
      if (!loc || typeof loc !== "object" || _isArray(loc) || _isBufferChk(loc)) throw E("bad-input", at + " must be an object { url, language }");
      guard.identifier.assertKnownKeys(loc, QC_PDS_LOCATION_KEYS, E, "bad-input", function (k) {
        return "unknown " + at + " field " + _stringify(k) + " (accepted: url, language)";
      });
      if (typeof loc.url !== "string" || !loc.url.length) throw E("bad-input", at + " requires a url");
      ia5Content(loc.url);
      return b.sequence([b.ia5(loc.url), _alphaCode(loc.language, 2, at + " language", "a 2-letter ISO 639-1 code")]);
    }));
  };
  function _qcSemanticsInfo(info, who) {
    /** @internal SemanticsInformation is OPTIONAL on this statement, which is the form the decoder
     *  accepts for a null statementInfo, so an omitted info emits the statementId alone. An info
     *  object that IS present must carry at least one of the two fields. */
    if (info == null) return null;
    if (info.semanticsIdentifier == null && info.nameRegistrationAuthorities == null) {
      throw E("bad-input", who + " requires a semanticsIdentifier, nameRegistrationAuthorities, or both (RFC 3739 sec. 3.2.6.1)");
    }
    var fields = [];
    if (info.semanticsIdentifier != null) guard.list.append(fields, b.oid(_resolveOid(info.semanticsIdentifier, who + " semanticsIdentifier")));
    if (info.nameRegistrationAuthorities != null) {
      guard.list.append(fields, encodeGeneralNames(reqDenseArray(info.nameRegistrationAuthorities, who + " nameRegistrationAuthorities")));
    }
    return b.sequence(fields);
  }
  QC_INFO[oid.byName("qcsPkixQCSyntaxV1")] = _qcSemanticsInfo;
  QC_INFO[oid.byName("qcsPkixQCSyntaxV2")] = _qcSemanticsInfo;

  /** @internal QCStatements (RFC 3739 sec. 3.2.6): SEQUENCE OF QCStatement { statementId, info? }.
   *  A statement id the toolkit knows encodes its own value syntax; any other id is reachable only
   *  with pre-encoded DER, since nothing here can know what its statementInfo should look like. */
  function extQcStatements(list) {
    var dense = reqNonEmptyDense(list, "qcStatements", "qcStatements must name at least one statement (RFC 3739 sec. 3.2.6)");
    return b.sequence(_mapIntrinsic(dense, function (st, i) {
      var who = "qcStatements entry " + i;
      if (!st || typeof st !== "object" || _isArray(st) || _isBufferChk(st)) {
        throw E("bad-input", who + " must be an object { statementId, info? }");
      }
      guard.identifier.assertKnownKeys(st, QC_STATEMENT_KEYS, E, "bad-input", function (k) {
        return "unknown " + who + " field " + _stringify(k) + " (accepted: statementId, info)";
      });
      var id = _resolveOid(st.statementId, who + " statementId");
      var known = intrinsic.hasOwn(QC_INFO, id);
      /** @internal The pre-encoded escape hatch is for an id whose syntax is NOT known here. A known
       *  id routed through it would skip the rule its typed form is held to and emit a statement the
       *  reader cannot decode, so it is refused rather than passed through. */
      if (guard.bytes.isByteSource(st.info)) {
        if (known) {
          throw E("bad-input", who + " statementId " + guard.text.showValue(st.statementId) +
            " has a known statementInfo syntax, so its info is named as fields rather than pre-encoded DER");
        }
        return b.sequence([b.oid(id), b.raw(guard.der.tlvToWrite(guard.bytes.source(st.info, ErrorClass, ctx.prefix + "/bad-input", who + " info"),
          rawErr, ctx.prefix + "/bad-input", who + " pre-encoded info"))]);
      }
      if (!known) {
        /** @internal statementInfo is OPTIONAL on every QCStatement (RFC 3739 sec. 3.2.6), so a
         *  proprietary presence-only statement is a valid shape and emits its id alone. Only a
         *  statement that names a value needs a syntax this module does not have for an unknown id. */
        if (st.info == null) return b.sequence([b.oid(id)]);
        throw E("bad-input", who + " statementId " + guard.text.showValue(st.statementId) +
          " has no known statementInfo syntax; supply the info as pre-encoded DER");
      }
      var encode = QC_INFO[id];
      if (encode === null) {
        if (st.info != null) throw E("bad-input", who + " statement carries no statementInfo, so info must be omitted");
        return b.sequence([b.oid(id)]);
      }
      var infoKeys = QC_INFO_KEYS[id];
      if (infoKeys && st.info != null && typeof st.info === "object" && !_isArray(st.info) && !_isBufferChk(st.info)) {
        guard.identifier.assertKnownKeys(st.info, infoKeys, E, "bad-input", function (k) {
          return "unknown " + who + " info field " + _stringify(k);
        });
      }
      /** @internal An encoder returns null when the statement's info is OPTIONAL and omitted, which
       *  is the form the SemanticsInformation decoder accepts. */
      var value;
      /** @internal A statementInfo field is named in a typed spec, so a character its ASN.1 string
       *  type cannot carry is a fault in the spec this verb was handed rather than in bytes a caller
       *  supplied pre-encoded, and it is reported against this verb. */
      try { value = encode(st.info, who); }
      catch (e) {
        if (e instanceof ErrorClass) throw e;
        throw E("bad-input", who + " statementInfo has characters invalid for its string type", e);
      }
      return value === null ? b.sequence([b.oid(id)]) : b.sequence([b.oid(id), value]);
    }));
  }
  /** @internal A path-validation skip count: a BaseDistance the decoders read back through
   *  guard.range.uint31, so the builder is held to the same bound rather than a wider one. */
  function skipCount(v, label) {
    var code = ctx.prefix + "/bad-input";
    return guard.range.uint31(guard.range.authoredInteger(v, rawErr, code, label), rawErr, code, label);
  }
  /** @internal PolicyConstraints (RFC 5280 sec. 4.2.1.11): requireExplicitPolicy [0] and
   *  inhibitPolicyMapping [1], both IMPLICIT SkipCerts. The clause forbids an empty sequence, so one
   *  of the two is required. Emitted critical by its caller, which the same clause requires. */
  function extPolicyConstraints(spec) {
    if (!spec || typeof spec !== "object" || _isArray(spec) || _isBufferChk(spec)) {
      throw E("bad-input", "policyConstraints must be an object naming requireExplicitPolicy and/or inhibitPolicyMapping");
    }
    guard.identifier.assertKnownKeys(spec, PC_KEYS, E, "bad-input", function (k) {
      return "unknown policyConstraints field " + _stringify(k) + " (accepted: requireExplicitPolicy, inhibitPolicyMapping)";
    });
    var fields = [];
    if (spec.requireExplicitPolicy != null) {
      guard.list.append(fields, b.implicit(0, b.integer(skipCount(spec.requireExplicitPolicy, "policyConstraints.requireExplicitPolicy"))));
    }
    if (spec.inhibitPolicyMapping != null) {
      guard.list.append(fields, b.implicit(1, b.integer(skipCount(spec.inhibitPolicyMapping, "policyConstraints.inhibitPolicyMapping"))));
    }
    if (!fields.length) {
      throw E("bad-input", "policyConstraints must name requireExplicitPolicy or inhibitPolicyMapping (RFC 5280 sec. 4.2.1.11 forbids an empty sequence)");
    }
    return b.sequence(fields);
  }
  /** @internal InhibitAnyPolicy (RFC 5280 sec. 4.2.1.14): a bare SkipCerts INTEGER. */
  function extInhibitAnyPolicy(v) { return b.integer(skipCount(v, "inhibitAnyPolicy")); }
  /** @internal Features (RFC 7633 sec. 4): `SEQUENCE OF INTEGER`, each a TLS ExtensionType value.
   *  sec. 4.1 binds those values to the IANA TLS Extensions registry, so the registry names this
   *  build knows are accepted beside the numbers, resolved through the one table `C.NAMES.TLS_FEATURE`
   *  that `pki.inspect` prints them from rather than a second copy of it. The type states no range and
   *  no ordering, so a value outside the registry's 16-bit width and a repeat both encode, and the
   *  linter is what grades them: an encoder that dropped or sorted them would hide what it emitted
   *  from the rule that reads it. An EMPTY list is refused here although the decoder accepts one on
   *  the wire, because an empty Features advertises nothing and makes the extension inert, which is a
   *  caller's typo rather than a document to read. */
  function extTlsFeature(list) {
    var dense = reqNonEmptyDense(list, "tlsFeature",
      "tlsFeature must name at least one TLS ExtensionType value (RFC 7633 sec. 4.1); " +
      "an empty Features advertises nothing, so the extension it would emit is inert");
    return b.sequence(_mapIntrinsic(dense, function (f, i) {
      return b.integer(tlsFeatureValue(f, "tlsFeature entry " + i));
    }));
  }
  /** @internal A registry name resolved off the printing table, so the two directions cannot drift. */
  function tlsFeatureValue(f, who) {
    if (typeof f !== "string") {
      return guard.range.authoredInteger(f, rawErr, ctx.prefix + "/bad-input", who);
    }
    var table = C.NAMES.TLS_FEATURE;
    var keys = intrinsic.keys(table);
    for (var i = 0; i < keys.length; i++) {
      if (table[keys[i]] === f) return intrinsic.BigInt(keys[i]);
    }
    throw E("bad-input", who + " names no TLS ExtensionType this build knows: " + _stringify(f) +
      " (accepted names: " + intrinsic.join(_mapIntrinsic(keys, function (k) { return table[k]; }), ", ") +
      "; any other value is given as its number)");
  }
  /** @internal PolicyMappings (RFC 5280 sec. 4.2.1.5): SEQUENCE SIZE (1..MAX) OF
   *  { issuerDomainPolicy, subjectDomainPolicy }. The clause forbids mapping either to or from
   *  anyPolicy, so neither side may name it. */
  function extPolicyMappings(list) {
    var dense = reqNonEmptyDense(list, "policyMappings",
      "policyMappings must name at least one { issuerDomainPolicy, subjectDomainPolicy } (RFC 5280 sec. 4.2.1.5)");
    var anyPolicy = O("anyPolicy");
    return b.sequence(_mapIntrinsic(dense, function (m, i) {
      var who = "policyMappings entry " + i;
      if (!m || typeof m !== "object" || _isArray(m) || _isBufferChk(m)) {
        throw E("bad-input", who + " must be an object { issuerDomainPolicy, subjectDomainPolicy }");
      }
      guard.identifier.assertKnownKeys(m, PM_KEYS, E, "bad-input", function (k) {
        return "unknown " + who + " field " + _stringify(k) + " (accepted: issuerDomainPolicy, subjectDomainPolicy)";
      });
      if (m.issuerDomainPolicy == null || m.subjectDomainPolicy == null) {
        throw E("bad-input", who + " requires both issuerDomainPolicy and subjectDomainPolicy");
      }
      var idp = _resolveOid(m.issuerDomainPolicy, who + " issuerDomainPolicy");
      var sdp = _resolveOid(m.subjectDomainPolicy, who + " subjectDomainPolicy");
      if (idp === anyPolicy || sdp === anyPolicy) {
        throw E("bad-input", who + " must not map to or from anyPolicy (RFC 5280 sec. 4.2.1.5)");
      }
      return b.sequence([b.oid(idp), b.oid(sdp)]);
    }));
  }
  /** @internal AuthorityInfoAccessSyntax (RFC 5280 sec. 4.2.2.1): SEQUENCE SIZE (1..MAX) OF
   *  AccessDescription { accessMethod OBJECT IDENTIFIER, accessLocation GeneralName }. */
  /** @internal Sec. 4.2.2.1 and sec. 4.2.2.2 define the same SEQUENCE SIZE (1..MAX) OF
   *  AccessDescription, so one encoder serves both and is told which structure it is writing: a fault
   *  in a subjectInfoAccess must not be reported against authorityInfoAccess. */
  function extAccessDescriptions(list, label, clause) {
    var dense = reqNonEmptyDense(list, label, label + " must name at least one { accessMethod, accessLocation } (" + clause + ")");
    return b.sequence(_mapIntrinsic(dense, function (d, i) {
      var who = label + " entry " + i;
      if (!d || typeof d !== "object" || _isArray(d) || _isBufferChk(d)) {
        throw E("bad-input", who + " must be an object { accessMethod, accessLocation }");
      }
      guard.identifier.assertKnownKeys(d, AIA_KEYS, E, "bad-input", function (k) {
        return "unknown " + who + " field " + _stringify(k) + " (accepted: accessMethod, accessLocation)";
      });
      if (d.accessLocation == null) throw E("bad-input", who + " requires an accessLocation GeneralName");
      /** @internal A fault in the SPEC is this module's, so the name is typed here rather than left
       *  to the OID registry, whose own error names a different domain than the one a caller of this
       *  verb branches on. */
      if (typeof d.accessMethod !== "string" || !d.accessMethod.length) {
        throw E("bad-input", who + " requires an accessMethod naming a registered access method or a dotted-decimal OID");
      }
      return b.sequence([b.oid(_resolveOid(d.accessMethod, who + " accessMethod")), encodeGeneralName(d.accessLocation)]);
    }));
  }
  function extAuthorityInfoAccess(list) {
    return extAccessDescriptions(list, "authorityInfoAccess", "RFC 5280 sec. 4.2.2.1");
  }
  function extSubjectInfoAccess(list) {
    return extAccessDescriptions(list, "subjectInfoAccess", "RFC 5280 sec. 4.2.2.2");
  }
  /** @internal SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute (RFC 5280
   *  sec. 4.2.1.8). The reader surfaces each value as its raw DER, so the spec supplies it the same
   *  way and the two directions describe one structure. */
  function extSubjectDirectoryAttributes(list) {
    var dense = reqNonEmptyDense(list, "subjectDirectoryAttributes",
      "subjectDirectoryAttributes must name at least one { type, values } (RFC 5280 sec. 4.2.1.8)");
    return b.sequence(_mapIntrinsic(dense, function (a, i) {
      var who = "subjectDirectoryAttributes entry " + i;
      if (!a || typeof a !== "object" || _isArray(a) || _isBufferChk(a)) {
        throw E("bad-input", who + " must be an object { type, values }");
      }
      guard.identifier.assertKnownKeys(a, SDA_ATTR_KEYS, E, "bad-input", function (k) {
        return "unknown " + who + " field " + _stringify(k) + " (accepted: type, values)";
      });
      /** @internal The reader caps an Attribute's values, so the writer is held to the same ceiling
       *  and cannot emit an attribute this toolkit's own decoder refuses. The count is read once and
       *  capped before any value is read, and the walk below runs over that copy. */
      var givenValues = a.values;
      var valueList = _isArray(givenValues)
        ? guard.list.copyUpTo(givenValues, C.LIMITS.ATTRIBUTE_MAX_VALUES, rawErr, ctx.prefix + "/bad-input", who + " values")
        : undefined;
      if (valueList === null) {
        throw E("bad-input", who + " carries more than " + C.LIMITS.ATTRIBUTE_MAX_VALUES + " values, the most an Attribute may hold");
      }
      if (valueList === undefined || valueList.length === 0) throw E("bad-input", who + " requires a non-empty values array of pre-encoded DER");
      var type = _resolveOid(a.type, who + " type");
      var vals = _mapIntrinsic(reqDenseArray(valueList, who + " values"), function (v, j) {
        var tlv = guard.der.tlvToWrite(guard.bytes.source(v, ErrorClass, ctx.prefix + "/bad-input", who + " value " + j),
          rawErr, ctx.prefix + "/bad-input", who + " value " + j);
        return b.raw(assertAttributeTextIssuable(type, tlv, rawErr, ctx.prefix + "/bad-input", who + " value " + j));
      });
      return b.sequence([b.oid(type), b.set(vals)]);
    }));
  }
  /** @internal One DistributionPoint (RFC 5280 sec. 4.2.1.13). distributionPoint [0] wraps a
   *  DistributionPointName whose fullName is [0] IMPLICIT GeneralNames; reasons is [1] IMPLICIT
   *  ReasonFlags; cRLIssuer is [2] IMPLICIT GeneralNames. A DistributionPoint must not consist of
   *  only the reasons field, so one of the other two is required. An entry that names none of the
   *  three field names is a GeneralName standing for a single fullName. */
  function distributionPoint(entry, what, idx) {
    var who = what + " entry " + idx;
    var spec = entry;
    var isDpObject = !!entry && typeof entry === "object" && !_isArray(entry) && !_isBufferChk(entry) &&
      guard.list.anyMatches(_objectKeys(entry), function (k) { return DP_KEYS[k] === 1; });
    if (!isDpObject) spec = { fullName: [entry] };
    guard.identifier.assertKnownKeys(spec, DP_KEYS, E, "bad-input", function (k) {
      return "unknown " + who + " field " + _stringify(k) + " (accepted: fullName, reasons, cRLIssuer)";
    });
    if (spec.fullName == null && spec.cRLIssuer == null) {
      throw E("bad-input", who + " must name a fullName or a cRLIssuer; a DistributionPoint must not consist of only the reasons field (RFC 5280 sec. 4.2.1.13)");
    }
    var fields = [];
    if (spec.fullName != null) {
      /** @internal [0] distributionPoint wraps [0] fullName, so the GeneralNames tag nests inside it. */
      guard.list.append(fields, b.contextConstructed(0, encodeGeneralNames(reqDenseArray(spec.fullName, who + " fullName"), 0)));
    }
    if (spec.reasons != null) {
      var reasons = reqNonEmptyDense(spec.reasons, who + " reasons", who + " reasons must name at least one ReasonFlags bit");
      var bits = _mapIntrinsic(reasons, function (r) {
        var bit = REASON_FLAG_BIT[guard.text.keyOf(r)];
        if (bit == null) throw E("bad-input", who + " names an unknown CRL reason " + guard.text.showValue(r));
        return bit;
      });
      guard.list.append(fields, b.implicit(1, b.namedBitString(bits)));
    }
    if (spec.cRLIssuer != null) {
      /** @internal Sec. 4.2.1.13 requires cRLIssuer to carry the NAME of the CRL issuer, and a
       *  GeneralName carries an X.501 Name only as directoryName. The path validator compares only
       *  directoryName entries, so a cRLIssuer naming none matches no issuer and the distribution
       *  point would leave revocation undetermined rather than point at a CRL. */
      var issuers = reqDenseArray(spec.cRLIssuer, who + " cRLIssuer");
      /** @internal A Name with no RDNs names nobody, and pki.crl.sign refuses to issue a CRL under
       *  one, so an empty directoryName leaves the point matching no conforming CRL exactly as a
       *  missing one would. The name is encoded to ask, since a caller may write it as a string, an
       *  RDN array, or raw Name DER, and a directoryName that cannot be written is refused here with
       *  the encoder's own code, as it is everywhere else a directoryName is written. */
      var named = guard.list.anyMatches(issuers, function (e) {
        if (!e || typeof e !== "object" || _isArray(e) || _isBufferChk(e) || e.directoryName == null) return false;
        return !isEmptyName(encodeName(e.directoryName));
      });
      if (!named) {
        throw E("bad-input", who + " cRLIssuer must name the CRL issuer as a non-empty directoryName (RFC 5280 sec. 4.2.1.13); a cRLIssuer carrying no usable directoryName matches no CRL issuer");
      }
      guard.list.append(fields, encodeGeneralNames(issuers, 2));
    }
    return b.sequence(fields);
  }
  /** @internal CRLDistributionPoints (RFC 5280 sec. 4.2.1.13). freshestCRL (sec. 4.2.1.15) states
   *  that the same syntax is used, so both route here. */
  function extCrlDistributionPoints(list, what) {
    var dense = reqNonEmptyDense(list, what, what + " must name at least one distribution point (RFC 5280 sec. 4.2.1.13)");
    return b.sequence(_mapIntrinsic(dense, function (e, i) { return distributionPoint(e, what, i); }));
  }
  /** @internal One GeneralSubtree (RFC 5280 sec. 4.2.1.10). Within this profile minimum is 0 and
   *  maximum is absent, so a subtree is its base alone. A base names a NAMESPACE rather than a
   *  subject, so it is held to the constraint-base rule: it may carry a leading dot, and an
   *  iPAddress base is an address followed by its mask. */
  function constraintSubtree(entry, where, idx) {
    var who = "nameConstraints." + where + " entry " + idx;
    if (!entry || typeof entry !== "object" || _isArray(entry) || _isBufferChk(entry)) {
      throw E("bad-input", who + " must be an object naming one GeneralName form; a bare string does not say which namespace is constrained");
    }
    var keys = _objectKeys(entry);
    if (keys.length !== 1) throw E("bad-input", who + " must name exactly one GeneralName form, got " + keys.length);
    var k = keys[0], v = entry[k];
    var tag = NC_FORM_TAG[k];
    if (tag == null) {
      throw E("bad-input", who + " names an unsupported constraint form " + _stringify(k) +
        " (supported: rfc822Name, dNSName, directoryName, uniformResourceIdentifier, iPAddress)");
    }
    if (tag === 7) {
      if (!guard.bytes.isByteSource(v)) throw E("bad-input", who + " iPAddress base must be a byte source");
      var ip = guard.bytes.source(v, ErrorClass, ctx.prefix + "/bad-input", who + " iPAddress base");
      if (ip.length !== 8 && ip.length !== 32) {
        throw E("bad-input", who + " iPAddress base must be 8 octets (an IPv4 address and its mask) or 32 (IPv6), got " + ip.length);
      }
      return b.sequence([b.contextPrimitive(7, ip)]);
    }
    if (tag === 4) return b.sequence([b.explicit(4, encodeName(v))]);
    if (typeof v !== "string") throw E("bad-input", who + " base must be a string for " + k);
    var why = guard.name.constraintBaseRefusal(tag, v);
    if (why !== null) throw E("bad-input", who + " base " + why);
    return b.sequence([b.contextPrimitive(tag, ia5Content(v))]);
  }
  /** @internal NameConstraints (RFC 5280 sec. 4.2.1.10). permittedSubtrees [0] and excludedSubtrees
   *  [1] are IMPLICIT, so each replaces the GeneralSubtrees SEQUENCE tag and holds its members
   *  directly. The extension is emitted critical by its caller, which that clause requires. */
  function extNameConstraints(spec) {
    if (!spec || typeof spec !== "object" || _isArray(spec)) {
      throw E("bad-input", "nameConstraints must be an object naming permitted and/or excluded subtrees");
    }
    guard.identifier.assertKnownKeys(spec, NC_KEYS, E, "bad-input", function (k) {
      return "unknown nameConstraints field " + _stringify(k) + " (accepted: permitted, excluded)";
    });
    var kids = [];
    _forEachNcSide(function (where, implicitTag) {
      var list = spec[where];
      if (list == null) return;
      var dense = reqNonEmptyDense(list, "nameConstraints." + where,
        "nameConstraints." + where + " must be a non-empty array of GeneralName-form objects");
      var subs = _mapIntrinsic(dense, function (e, idx) { return constraintSubtree(e, where, idx); });
      guard.list.append(kids, b.contextConstructed(implicitTag, _bufferConcatIntrinsic(subs)));
    });
    if (!kids.length) {
      throw E("bad-input", "nameConstraints must name at least one of permitted or excluded (RFC 5280 sec. 4.2.1.10 forbids an empty sequence)");
    }
    return b.sequence(kids);
  }
  /** @internal DisplayText is SIZE (1..200) counted in characters, and sec. 4.2.1.4 forbids a
   *  conforming CA from encoding it as VisibleString or BMPString while naming UTF8String as the form
   *  such a CA uses. Emitting UTF8String settles the encoding rule by construction; the size is
   *  counted with the reader's own counter so the two can never disagree, and a control character is
   *  refused because the section says the string should carry none. */
  function displayText(v, who) {
    if (typeof v !== "string") throw E("bad-input", who + " must be a string");
    var chars = pkix.displayTextChars(v);
    if (chars < 1 || chars > pkix.DISPLAY_TEXT_MAX) {
      throw E("bad-input", who + " must be 1 to " + pkix.DISPLAY_TEXT_MAX + " characters (RFC 5280 sec. 4.2.1.4)");
    }
    for (var i = 0; i < v.length; i++) {
      var c = _charCodeAt(v, i);
      if (c === 0x09 || guard.name.isControlCode(c)) {
        throw E("bad-input", who + " must not carry a control character (RFC 5280 sec. 4.2.1.4)");
      }
    }
    /** @internal The text is named in a TYPED spec, so text the codec cannot encode is a fault in
     *  the spec this verb was handed, reported against this verb rather than as an asn1/* code. */
    try { return b.utf8(v); }
    catch (e) {
      if (e instanceof ErrorClass) throw e;
      throw E("bad-input", who + " must be text the UTF8String encoding can carry", e);
    }
  }
  /** @internal UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText OPTIONAL }, in that order.
   *  Both fields are optional, which is the form the reader accepts, so a notice naming neither is
   *  an empty SEQUENCE rather than a fault. */
  function userNoticeDer(notice, who) {
    guard.identifier.assertKnownKeys(notice, USER_NOTICE_KEYS, E, "bad-input", function (k) {
      return "unknown " + who + " field " + _stringify(k) + " (accepted: noticeRef, explicitText)";
    });
    var fields = [];
    if (notice.noticeRef != null) {
      var ref = notice.noticeRef;
      if (typeof ref !== "object" || _isArray(ref) || _isBufferChk(ref)) throw E("bad-input", who + " noticeRef must be an object { organization, noticeNumbers }");
      guard.identifier.assertKnownKeys(ref, NOTICE_REF_KEYS, E, "bad-input", function (k) {
        return "unknown " + who + " noticeRef field " + _stringify(k) + " (accepted: organization, noticeNumbers)";
      });
      if (ref.organization == null) throw E("bad-input", who + " noticeRef requires an organization");
      if (!_isArray(ref.noticeNumbers)) throw E("bad-input", who + " noticeRef requires a noticeNumbers array");
      var nums = _mapIntrinsic(reqDenseArray(ref.noticeNumbers, who + " noticeRef noticeNumbers"), function (n, i) {
        return b.integer(guard.range.authoredInteger(n, rawErr, ctx.prefix + "/bad-input", who + " noticeRef noticeNumber " + i));
      });
      guard.list.append(fields, b.sequence([displayText(ref.organization, who + " noticeRef organization"), b.sequence(nums)]));
    }
    if (notice.explicitText != null) guard.list.append(fields, displayText(notice.explicitText, who + " explicitText"));
    return b.sequence(fields);
  }
  /** @internal PolicyInformation ::= SEQUENCE { policyIdentifier, policyQualifiers SIZE (1..MAX)
   *  OPTIONAL }. The qualifiers sequence is emitted only when a qualifier is named, because the
   *  reader refuses an empty one. A bare name or dotted OID stays the shipped shorthand. */
  function extCertPolicies(names) {
    var dense = reqNonEmptyDense(names, "certificatePolicies", "certificatePolicies must list at least one policy OID");
    var seen = intrinsic.create(null);
    return b.sequence(_mapIntrinsic(dense, function (n, i) {
      var entry = n, quals = [];
      if (n != null && typeof n === "object" && !_isArray(n) && !_isBufferChk(n)) {
        guard.identifier.assertKnownKeys(n, POLICY_ENTRY_KEYS, E, "bad-input", function (k) {
          return "unknown certificatePolicies entry " + i + " field " + _stringify(k) + " (accepted: oid, cps, userNotice)";
        });
        entry = n.oid;
        if (n.cps != null) {
          if (typeof n.cps !== "string" || !n.cps.length) throw E("bad-input", "certificatePolicies entry " + i + " cps must be a non-empty URI string");
          ia5Content(n.cps);
          guard.list.append(quals, b.sequence([b.oid(oid.byName("cps")), b.ia5(n.cps)]));
        }
        if (n.userNotice != null) {
          if (typeof n.userNotice !== "object" || _isArray(n.userNotice) || _isBufferChk(n.userNotice)) {
            throw E("bad-input", "certificatePolicies entry " + i + " userNotice must be an object { noticeRef?, explicitText? }");
          }
          guard.list.append(quals, b.sequence([b.oid(oid.byName("unotice")),
            userNoticeDer(n.userNotice, "certificatePolicies entry " + i + " userNotice")]));
        }
      }
      var pOid = _resolveOid(entry, "certificate policy");
      if (seen[pOid]) throw E("bad-input", "duplicate certificate policy " + guard.text.showValue(entry) + " (RFC 5280 sec. 4.2.1.4)");
      seen[pOid] = true;
      return quals.length ? b.sequence([b.oid(pOid), b.sequence(quals)]) : b.sequence([b.oid(pOid)]);
    }));
  }
  /** @internal A DWORD as the schema-pkix readers bound it: 0 to 2^32-1. */
  function msDword(v, who) {
    var code = ctx.prefix + "/bad-input";
    return guard.range.int(guard.range.authoredInteger(v, rawErr, code, who), 0n, 4294967295n, rawErr, code, who);
  }
  /** @internal CertificateTemplateOID: SEQUENCE { templateID, templateMajorVersion OPTIONAL,
   *  templateMinorVersion OPTIONAL }. The reader takes the versions positionally, so a minor without
   *  a major has no encoding and is refused rather than silently written as the major. */
  function extMsCertificateTemplate(spec) {
    if (!spec || typeof spec !== "object" || _isArray(spec) || _isBufferChk(spec)) {
      throw E("bad-input", "msCertificateTemplate must be an object { templateID, templateMajorVersion?, templateMinorVersion? }");
    }
    guard.identifier.assertKnownKeys(spec, MS_TEMPLATE_KEYS, E, "bad-input", function (k) {
      return "unknown msCertificateTemplate field " + _stringify(k) + " (accepted: templateID, templateMajorVersion, templateMinorVersion)";
    });
    if (spec.templateID == null) throw E("bad-input", "msCertificateTemplate requires a templateID");
    if (spec.templateMinorVersion != null && spec.templateMajorVersion == null) {
      throw E("bad-input", "msCertificateTemplate templateMinorVersion follows templateMajorVersion, so a minor version requires a major one");
    }
    var fields = [b.oid(_resolveOid(spec.templateID, "msCertificateTemplate templateID"))];
    if (spec.templateMajorVersion != null) guard.list.append(fields, b.integer(msDword(spec.templateMajorVersion, "msCertificateTemplate templateMajorVersion")));
    if (spec.templateMinorVersion != null) guard.list.append(fields, b.integer(msDword(spec.templateMinorVersion, "msCertificateTemplate templateMinorVersion")));
    return b.sequence(fields);
  }
  /** @internal CACertVersion is one DWORD the reader splits into a CA key index in the high word and
   *  a certificate index in the low word, so the spec names either the two indexes or the DWORD. */
  function extMsCaVersion(spec) {
    if (spec != null && typeof spec === "object" && !_isArray(spec) && !_isBufferChk(spec)) {
      guard.identifier.assertKnownKeys(spec, MS_CA_VERSION_KEYS, E, "bad-input", function (k) {
        return "unknown msCaVersion field " + _stringify(k) + " (accepted: caKeyIndex, certIndex)";
      });
      if (spec.caKeyIndex == null || spec.certIndex == null) throw E("bad-input", "msCaVersion requires both caKeyIndex and certIndex, or the composed DWORD");
      var code = ctx.prefix + "/bad-input";
      var hi = guard.range.int(guard.range.authoredInteger(spec.caKeyIndex, rawErr, code, "msCaVersion caKeyIndex"), 0n, 65535n, rawErr, code, "msCaVersion caKeyIndex");
      var lo = guard.range.int(guard.range.authoredInteger(spec.certIndex, rawErr, code, "msCaVersion certIndex"), 0n, 65535n, rawErr, code, "msCaVersion certIndex");
      return b.integer((hi * 65536) + lo);
    }
    return b.integer(msDword(spec, "msCaVersion"));
  }
  /** @internal CAPrevCertHash is the SHA-1 thumbprint of the previous CA certificate, and the reader
   *  requires exactly twenty octets. */
  function extMsPreviousCertHash(v) {
    var hash = guard.bytes.snapshotSource(v, ErrorClass, ctx.prefix + "/bad-input", "msPreviousCertHash");
    if (hash.length !== 20) throw E("bad-input", "msPreviousCertHash must be a 20-octet SHA-1 certificate thumbprint");
    return b.octetString(hash);
  }
  /** @internal The legacy v1 template name is a BMPString, which is UCS-2, so a character outside the
   *  basic multilingual plane has no encoding; `b.bmpString` refuses one and the fault is named here. */
  function extMsEnrollCertType(v) {
    if (typeof v !== "string" || !v.length) throw E("bad-input", "msEnrollCertType must be a non-empty template name");
    try { return b.bmpString(v); }
    catch (e) {
      if (e instanceof ErrorClass) throw e;
      throw E("bad-input", "msEnrollCertType must be text a BMPString can carry", e);
    }
  }
  function ext(oidStr, critical, valueDer) {
    var children = [b.oid(oidStr)];
    if (critical) _push(children,b.boolean(true));
    _push(children,b.octetString(valueDer));
    return b.sequence(children);
  }

  function spkiKeyId(spkiDer) {
    var keyBytes = asn1.read.bitString(asn1.decode(spkiDer).children[1]).bytes;
    return guard.crypto.digest("sha1", keyBytes);
  }
  function skiKeyId(val, spkiDer) {
    if (guard.bytes.isByteSource(val)) return guard.bytes.snapshotSource(val, ErrorClass, ctx.prefix + "/bad-input", "subjectKeyIdentifier");
    if (val === true) return spkiKeyId(spkiDer);
    throw E("bad-input", "subjectKeyIdentifier must be true (auto-derive) or a BufferSource key id");
  }

  function reqDer(v, what) {
    if (guard.bytes.isByteSource(v)) return guard.bytes.snapshotSource(v, ErrorClass, ctx.prefix + "/bad-input", what);
    throw E("bad-input", what + " must be a DER Buffer");
  }
  function reqDenseArray(list, what) { return reqDenseArrayImpl(list, what, rawErr, ctx.prefix + "/bad-input"); }
  /** @internal A caller's list that must hold at least one entry, copied once and tested on the copy,
   *  so the emptiness test and the walk see one count. */
  function reqNonEmptyDense(list, what, emptyMessage) {
    if (!_isArray(list)) throw E("bad-input", emptyMessage);
    var dense = reqDenseArray(list, what);
    if (dense.length === 0) throw E("bad-input", emptyMessage);
    return dense;
  }
  function reqDerSequence(v, what) {
    var der = reqDer(v, what);
    if (der.length === 0 || der[0] !== 0x30) throw E("bad-input", what + " must be DER (a SEQUENCE), not PEM or other bytes");
    return der;
  }
  function assertValidSpki(spkiDer, what) {
    var node;
    try { node = asn1.decode(spkiDer); }
    catch (e) { throw E("bad-input", what + " is not valid DER", e); }
    try { schema.walk(SPKI_SCHEMA, node, NS); }
    catch (e) {
      if (e instanceof ErrorClass || (e && e.name === "Asn1Error")) throw e;
      throw E("bad-input", what + " is not a well-formed SubjectPublicKeyInfo", e);
    }
  }
  /** @internal `decoders`, when given, names the extensions the caller decodes itself after this
   *  check, so a malformed value there keeps the decoder's own code; every other extnValue is held
   *  here to being one DER value. */
  function assertValidExtension(der, idx, decoders) {
    var n, extnId;
    try { n = asn1.decode(der); }
    catch (e) { throw E("bad-input", "pre-encoded extension [" + idx + "] is not valid DER", e); }
    if (n.tagNumber !== asn1.TAGS.SEQUENCE || n.tagClass !== "universal" || !n.children || n.children.length < 2 || n.children.length > 3) throw E("bad-input", "pre-encoded extension [" + idx + "] must be an Extension SEQUENCE { extnID, critical?, extnValue }");
    try { extnId = asn1.read.oid(n.children[0]); }
    catch (e) { throw E("bad-input", "pre-encoded extension [" + idx + "] extnID is not an OBJECT IDENTIFIER", e); }
    if (n.children.length === 3) {
      var crit;
      try { crit = asn1.read.boolean(n.children[1]); }
      catch (e) { throw E("bad-input", "pre-encoded extension [" + idx + "] critical must be a BOOLEAN", e); }
      if (crit !== true) throw E("bad-input", "pre-encoded extension [" + idx + "] critical=FALSE must be omitted (DER DEFAULT)");
    }
    var last = n.children[n.children.length - 1];
    if (last.tagNumber !== asn1.TAGS.OCTET_STRING || last.tagClass !== "universal") throw E("bad-input", "pre-encoded extension [" + idx + "] extnValue must be an OCTET STRING");
    if (!(decoders && intrinsic.hasOwn(decoders, extnId))) assertExtnValueIsDer(last.content, "pre-encoded extension [" + idx + "]");
  }
  /** @internal A pre-encoded extension's names and name-like text, held to the rules the object form
   *  applies, through `assertExtensionTextIssuable`. Called once the Extension is known to be one
   *  (`assertValidExtension`), and after the caller's own decoder where one is registered, so a
   *  malformed value keeps the decoder's code. */
  function assertPreEncodedNamesIssuable(der, idx) {
    var n = asn1.decode(der);
    assertExtensionTextIssuable(asn1.read.oid(n.children[0]), asn1.read.octetString(n.children[n.children.length - 1]),
      rawErr, code("bad-input"), "pre-encoded extension [" + idx + "]");
    return der;
  }
  /** @internal RFC 5280 sec. 4.1: extnValue holds the DER encoding of one ASN.1 value, so the octets
   *  must decode as exactly one TLV, which the strict codec's trailing-byte refusal also enforces. */
  function assertExtnValueIsDer(content, label) {
    try { asn1.decode(content); }
    catch (e) { throw E("bad-input", label + " extnValue must hold exactly one DER-encoded value (RFC 5280 sec. 4.1)", e); }
  }
  /** @internal Applies the certificate profile's fixed-criticality table. The CRL, CRL-entry and
   *  attribute-certificate profiles set their own criticality in their own signers. */
  function assertCertCriticality(extnId, isCritical, label) {
    if (!intrinsic.hasOwn(CERT_FIXED_CRITICALITY, extnId)) return;
    var req = CERT_FIXED_CRITICALITY[extnId];
    if (isCritical === req.critical) return;
    throw E("bad-input", label + " " + (oid.name(extnId) || extnId) + " extension must be marked " +
      (req.critical ? "critical" : "non-critical") + " (" + req.citation + ")");
  }
  var BC_KEYS = { cA: 1, pathLen: 1, critical: 1 };
  var REQ_EXT_KEYS = {
    subjectAltName: 1, keyUsage: 1, keyUsageCritical: 1, extendedKeyUsage: 1, extendedKeyUsageCritical: 1,
    basicConstraints: 1, certificatePolicies: 1, certificatePoliciesCritical: 1, subjectKeyIdentifier: 1,
    nameConstraints: 1, authorityInfoAccess: 1, cRLDistributionPoints: 1, freshestCRL: 1,
    policyConstraints: 1, inhibitAnyPolicy: 1, policyMappings: 1, policyMappingsCritical: 1,
    issuerAltName: 1, qcStatements: 1, qcStatementsCritical: 1,
    tlsFeature: 1, tlsFeatureCritical: 1,
    msCertificateTemplate: 1, msEnrollCertType: 1, msApplicationPolicies: 1,
    subjectInfoAccess: 1, subjectDirectoryAttributes: 1,
  };
  /** @internal RFC 2985 sec. 5.4.2 has the attribute carry "certificate extensions the requester
   *  wishes to be included". What the issuing CA assigns is not a wish: the authority key
   *  identifier names the CA's key, the precertificate poison and SCT list are the CA's exchange
   *  with a log, the CA version and previous-certificate hash are the CA's own, and the OCSP
   *  no-check marker is the CA's decision about a responder. Those stay out of this table so a
   *  request naming one is refused rather than written and ignored. */
  function requestedExtensions(extSpec, spki) {
    var EXT_DECODERS = ctx.EXT_DECODERS;
    if (_isArray(extSpec)) {
      var denseExts = reqNonEmptyDense(extSpec, "the requested extensions list", "the requested extensions list must carry at least one extension");
      var seen = intrinsic.create(null);
      return b.sequence(_mapIntrinsic(denseExts, function (e, i) {
        var der = reqDer(e, "extension");
        assertValidExtension(der, i, EXT_DECODERS);
        var n = asn1.decode(der);
        var extnId = asn1.read.oid(n.children[0]);
        if (seen[extnId]) throw E("bad-input", "duplicate requested extension " + extnId + " (RFC 5280 sec. 4.2)");
        seen[extnId] = true;
        assertCertCriticality(extnId, n.children.length === 3, "requested");
        var dec = EXT_DECODERS && EXT_DECODERS[extnId];
        if (dec) {
          try { dec(asn1.read.octetString(n.children[n.children.length - 1])); }
          catch (err) { if (err instanceof ErrorClass) throw err; throw E("bad-input", "pre-encoded " + (oid.name(extnId) || extnId) + " extension value is malformed", err); }
        }
        assertPreEncodedNamesIssuable(der, i);
        return b.raw(der);
      }));
    }
    if (!extSpec || typeof extSpec !== "object") throw E("bad-input", "requested extensions must be an object or an array of pre-encoded Extension DER");
    guard.identifier.assertKnownKeys(extSpec, REQ_EXT_KEYS, E, "bad-input", function (k) {
      return "unknown requested extension " + JSON.stringify(k) + "; pass a pre-encoded Extension DER via the array form for a custom extension";
    });
    var crit = criticality(extSpec, "requested extensions");
    var out = [];
    if (extSpec.subjectKeyIdentifier != null) {
      if (extSpec.subjectKeyIdentifier === true && spki == null) throw E("bad-input", "subjectKeyIdentifier auto-derive (true) requires the public key -- supply a Buffer key id, or include the public key");
      _push(out,ext(O("subjectKeyIdentifier"), false, extSki(skiKeyId(extSpec.subjectKeyIdentifier, spki))));
    }
    if (extSpec.keyUsage != null) _push(out,ext(O("keyUsage"), crit.keyUsageCritical, extKeyUsage(extSpec.keyUsage)));
    if (extSpec.extendedKeyUsage != null) _push(out,ext(O("extKeyUsage"), crit.extendedKeyUsageCritical, extExtKeyUsage(extSpec.extendedKeyUsage)));
    if (extSpec.basicConstraints != null) { validateBcSpec(extSpec.basicConstraints); _push(out,ext(O("basicConstraints"), extSpec.basicConstraints.critical !== false, extBasicConstraints(extSpec.basicConstraints))); }
    if (extSpec.subjectAltName != null) _push(out,ext(O("subjectAltName"), false, extSan(extSpec.subjectAltName)));
    if (extSpec.certificatePolicies != null) _push(out,ext(O("certificatePolicies"), crit.certificatePoliciesCritical, extCertPolicies(extSpec.certificatePolicies)));
    /** @internal RFC 5280 sec. 4.2.1.10 fixes this extension critical, in a request as in the certificate. */
    if (extSpec.nameConstraints != null) guard.list.append(out, ext(O("nameConstraints"), true, extNameConstraints(extSpec.nameConstraints)));
    if (extSpec.authorityInfoAccess != null) guard.list.append(out, ext(O("authorityInfoAccess"), false, extAuthorityInfoAccess(extSpec.authorityInfoAccess)));
    if (extSpec.cRLDistributionPoints != null) guard.list.append(out, ext(O("cRLDistributionPoints"), false, extCrlDistributionPoints(extSpec.cRLDistributionPoints, "cRLDistributionPoints")));
    if (extSpec.freshestCRL != null) guard.list.append(out, ext(O("freshestCRL"), false, extCrlDistributionPoints(extSpec.freshestCRL, "freshestCRL")));
    if (extSpec.policyConstraints != null) guard.list.append(out, ext(O("policyConstraints"), true, extPolicyConstraints(extSpec.policyConstraints)));
    if (extSpec.inhibitAnyPolicy != null) guard.list.append(out, ext(O("inhibitAnyPolicy"), true, extInhibitAnyPolicy(extSpec.inhibitAnyPolicy)));
    if (extSpec.policyMappings != null) guard.list.append(out, ext(O("policyMappings"), crit.policyMappingsCritical, extPolicyMappings(extSpec.policyMappings)));
    if (extSpec.issuerAltName != null) guard.list.append(out, ext(O("issuerAltName"), false, encodeGeneralNames(reqDenseArray(extSpec.issuerAltName, "issuerAltName"))));
    if (extSpec.qcStatements != null) guard.list.append(out, ext(O("qcStatements"), crit.qcStatementsCritical, extQcStatements(extSpec.qcStatements)));
    /** @internal RFC 7633 sec. 4.2.1 lets a request state the features the server supports, and
     *  sec. 4.3.2 asks a server to generate it, so a feature declaration is the requester's wish and
     *  belongs in this table. The criticality knob is here too, because a request carries the
     *  Extension shape whole and the CA decides what it issues. */
    if (extSpec.tlsFeature != null) guard.list.append(out, ext(O("tlsFeature"), crit.tlsFeatureCritical, extTlsFeature(extSpec.tlsFeature)));
    if (extSpec.msCertificateTemplate != null) guard.list.append(out, ext(O("msCertificateTemplate"), false, extMsCertificateTemplate(extSpec.msCertificateTemplate)));
    if (extSpec.msEnrollCertType != null) guard.list.append(out, ext(O("msEnrollCertType"), false, extMsEnrollCertType(extSpec.msEnrollCertType)));
    if (extSpec.msApplicationPolicies != null) guard.list.append(out, ext(O("msApplicationPolicies"), false, extCertPolicies(extSpec.msApplicationPolicies)));
    if (extSpec.subjectInfoAccess != null) guard.list.append(out, ext(O("subjectInfoAccess"), false, extSubjectInfoAccess(extSpec.subjectInfoAccess)));
    if (extSpec.subjectDirectoryAttributes != null) guard.list.append(out, ext(O("subjectDirectoryAttributes"), false, extSubjectDirectoryAttributes(extSpec.subjectDirectoryAttributes)));
    if (!out.length) throw E("bad-input", "the requested extensions object must request at least one extension");
    return b.sequence(out);
  }

  function serialInteger(serial) {
    var v;
    if (serial == null) {
      v = randomSerial();
    } else if (typeof serial === "bigint") { v = serial; }
    else if (typeof serial === "number") { if (!Number.isSafeInteger(serial)) throw E("bad-serial", "serialNumber number must be a safe integer (pass a BigInt, hex string, or Buffer for a value above 2^53-1)"); v = BigInt(serial); }
    else if (typeof serial === "string") { try { v = BigInt(serial); } catch (e) { throw E("bad-serial", "serialNumber string must be a decimal or 0x-hex integer", e); } }
    else if (guard.bytes.isByteSource(serial)) { var _sb = guard.bytes.source(serial, ErrorClass, ctx.prefix + "/bad-serial", "serialNumber"); v = _sb.length ? BigInt("0x" + _sb.toString("hex")) : 0n; }
    else { throw E("bad-serial", "serialNumber must be a BigInt, integer, hex string, or BufferSource"); }
    if (v <= 0n) throw E("bad-serial", "serialNumber must be a positive integer (RFC 5280 sec. 4.1.2.2)");
    var tlv = b.integer(v);
    if (asn1.decode(tlv).content.length > 20) throw E("bad-serial", "serialNumber must not exceed 20 octets (RFC 5280 sec. 4.1.2.2)");
    return tlv;
  }
  function certLikeFromSpki(spkiDer) {
    var spki = asn1.decode(spkiDer);
    if (!spki.children || !spki.children.length) throw E("bad-input", "the signing key SPKI is not a SubjectPublicKeyInfo");
    var alg = spki.children[0];
    var keyOid;
    try { keyOid = asn1.read.oid(alg.children[0]); }
    catch (e) { throw E("bad-input", "the signing key SPKI algorithm is not an OID", e); }
    return { subjectPublicKeyInfo: { bytes: spkiDer, algorithm: { oid: keyOid, parameters: alg.children.length > 1 ? alg.children[1].bytes : undefined } } };
  }

  function assertSignatureVerifies(preimage, sig, spki, scheme) {
    if (scheme.composite) {
      return compositeSig.compositeVerify(spki, sig, preimage, scheme.composite, ErrorClass, code("unsupported-algorithm"), code("bad-input")).then(function (r) {
        if (!r.ok) throw E("bad-input", "the composite signing key does not correspond to the public key -- the signature would not verify");
      });
    }
    var pub;
    try { pub = guard.crypto.publicKey({ key: spki, format: "der", type: "spki" }); }
    catch (e) { throw E("bad-input", "the public key could not be imported for the signature self-check", e); }
    var s = scheme.sign, ok;
    try {
      if (s.name === "ECDSA") ok = guard.crypto.verify(scheme.digest, preimage, { key: pub, dsaEncoding: "der" }, sig);
      else if (s.name === "RSA-PSS") ok = guard.crypto.verify(scheme.digest, preimage, { key: pub, padding: guard.crypto.padding.RSA_PKCS1_PSS, saltLength: s.saltLength }, sig);
      else if (s.name === "RSASSA-PKCS1-v1_5") ok = guard.crypto.verify(scheme.digest, preimage, pub, sig);
      // allow:eddsa-verify-without-loworder-gate -- a self-check that OUR just-produced signature verifies
      else ok = guard.crypto.verify(null, preimage, pub, sig);
    } catch (e) { throw E("bad-input", "the signature self-check could not run against the public key", e); }
    if (!ok) throw E("bad-input", "the signing key does not correspond to the public key -- the signature would not verify");
  }

  return {
    E: E, code: code, KU_BIT: KU_BIT,
    encodeName: encodeName, parseName: parseName, isEmptyName: isEmptyName, encodeGeneralName: encodeGeneralName,
    extNameConstraints: extNameConstraints, extAuthorityInfoAccess: extAuthorityInfoAccess,
    extCrlDistributionPoints: extCrlDistributionPoints, extPolicyConstraints: extPolicyConstraints,
    extInhibitAnyPolicy: extInhibitAnyPolicy, extPolicyMappings: extPolicyMappings,
    extTlsFeature: extTlsFeature,
    extQcStatements: extQcStatements,
    encodeGeneralNames: encodeGeneralNames, serialInteger: serialInteger, timeDer: timeDer,
    requestedExtensions: requestedExtensions,
    extKeyUsage: extKeyUsage, extExtKeyUsage: extExtKeyUsage, validateBcSpec: validateBcSpec,
    criticality: criticality,
    extBasicConstraints: extBasicConstraints, pathLen: pathLen, extSki: extSki, extAki: extAki, AKI_KEYS: AKI_KEYS,
    extSan: extSan, extCertPolicies: extCertPolicies, ext: ext,
    extSubjectInfoAccess: extSubjectInfoAccess, extSubjectDirectoryAttributes: extSubjectDirectoryAttributes,
    extMsCertificateTemplate: extMsCertificateTemplate, extMsCaVersion: extMsCaVersion,
    extMsPreviousCertHash: extMsPreviousCertHash, extMsEnrollCertType: extMsEnrollCertType,
    spkiKeyId: spkiKeyId, skiKeyId: skiKeyId, skiValueOf: skiValueOf,
    altPublicKeyValueOf: altPublicKeyValueOf,
    reqDer: reqDer, reqDenseArray: reqDenseArray, reqDerSequence: reqDerSequence, assertValidSpki: assertValidSpki, assertValidExtension: assertValidExtension,
    assertPreEncodedNamesIssuable: assertPreEncodedNamesIssuable,
    assertExtnValueIsDer: assertExtnValueIsDer,
    assertCertCriticality: assertCertCriticality,
    certLikeFromSpki: certLikeFromSpki, assertSignatureVerifies: assertSignatureVerifies,
    samePublicKey: samePublicKey,
  };
}

function tbsNameField(cert, which) {
  var tbs = asn1.decode(cert.tbsBytes);
  var hasVersion = tbs.children[0].tagClass === "context" && tbs.children[0].tagNumber === 0;
  return tbs.children[(hasVersion ? 1 : 0) + (which === "subject" ? 4 : 2)].bytes;
}

function tbsSerialNumber(cert) {
  var tbs = asn1.decode(cert.tbsBytes);
  var hasVersion = tbs.children[0].tagClass === "context" && tbs.children[0].tagNumber === 0;
  return asn1.read.integer(tbs.children[hasVersion ? 1 : 0]);
}

/** @internal The subjectKeyIdentifier a parsed certificate carries, or null without one. RFC 5280
 *  sec. 4.2.1.1 names it as the authorityKeyIdentifier keyIdentifier of everything issued under
 *  that certificate, so a signer reads it here before deriving one from the key, and a verifier
 *  matches a signer by it. */
function skiValueOf(parsedCert) {
  var exts = intrinsic.filter(parsedCert.extensions, function (e) { return e.oid === OID_SKI; });
  if (!exts.length) return null;
  try { return asn1.read.octetString(asn1.decode(exts[0].value)); }
  catch (_e) { return null; }   // allow:swallow-unverified -- a malformed SKI is read as absent; a signer then derives the authorityKeyIdentifier keyIdentifier from the public key, and a verifier matches on nothing
}

/** @internal The alternative public key a parsed certificate PUBLISHES, from its
 *  subjectAltPublicKeyInfo extension (ITU-T X.509 (2019) clause 9.8.2), or null when it carries none.
 *
 *  A signer needs this to bind an alternative signature to the issuer the same way the native signature
 *  is already bound: the native key is read out of the issuer certificate, while the alternative key is
 *  handed in beside it, so without this the two can be different keys. Clause 9.8.4 has a relying party
 *  check an alternative signature with the issuer's alternative public key, which is the one in the
 *  issuer's own certificate, so a signature made with any other key verifies for nobody. */
function altPublicKeyValueOf(parsedCert) {
  var exts = intrinsic.filter(parsedCert.extensions, function (e) { return e.oid === OID_SAPKI; });
  if (!exts.length) return null;
  /** @internal The extension's value IS a SubjectPublicKeyInfo, so unlike subjectKeyIdentifier there is
   *  no inner OCTET STRING to read through: the bytes are the SPKI. They are decoded only to confirm the
   *  shape, and the original bytes returned rather than a re-encoding, so the comparison a signer makes is
   *  against what the certificate actually carries. */
  try {
    var node = asn1.decode(exts[0].value);
    if (!node.constructed || node.tagNumber !== asn1.TAGS.SEQUENCE) return null;
    return _bufferFrom(exts[0].value);
  } catch (_e) { return null; }   // allow:swallow-unverified -- an unreadable extension publishes no key, and a signer then refuses rather than binding to bytes it could not decode
}

/** @internal Whether two SubjectPublicKeyInfo encodings carry the same public key: byte-equal, or
 *  equal under the runtime's key comparison once both import.
 *
 *  An RSA key is decided by the rule pki.key.correspondsTo applies. RFC 4055 sec. 1.2 lets one RSA
 *  key be identified by rsaEncryption or by id-RSASSA-PSS, so the two identifiers name the same key
 *  when the modulus and exponent agree. An id-RSASSA-PSS key's parameters restrict the hash and mask
 *  generator it signs with (RFC 4055 sec. 3.1), and sec. 3.3 requires every signature to use them,
 *  so two encodings that admit no common signature the engine can make (`guard.crypto.pssUsable`
 *  answers null) are not the same key. That covers two pins that conflict, a pinned MGF1 hash other
 *  than the signature hash, and a salt floor the modulus cannot hold (RFC 8017 sec. 9.1.1 step 3),
 *  each of which pki.key.correspondsTo refuses as key/unsupported-algorithm. A
 *  certificate carrying such a key certifies one its holder cannot sign with as requested. The
 *  runtime's key equality compares the modulus and exponent and not those parameters, so the
 *  restriction is decided here first.
 *
 *  Two byte-identical encodings carry the same key, with one exception: an id-RSASSA-PSS key that
 *  admits no signature at all (`guard.crypto.pssUsable` answers null for the key paired with itself)
 *  is not the same key as anything, its own bytes included, which is the verdict
 *  pki.key.correspondsTo gives for it. Identical bytes the key layer cannot import still match. */
function samePublicKey(spkiA, spkiB) {
  var a = _bufferFrom(spkiA), bb = _bufferFrom(spkiB);
  var sameBytes = _bufferEquals(a, bb);
  var ka, kb, rsaA = null, rsaB = null;
  // allow:swallow-unverified an SPKI the key layer cannot import matches nothing but its own bytes
  try {
    ka = guard.crypto.publicKey({ key: a, format: "der", type: "spki" });
    kb = sameBytes ? ka : guard.crypto.publicKey({ key: bb, format: "der", type: "spki" });
    if (!sameBytes && guard.crypto.isRsaFamily(ka) && guard.crypto.isRsaFamily(kb)) { rsaA = _rsaNumbersOf(a); rsaB = _rsaNumbersOf(bb); }
  } catch (_e) { ka = null; }
  if (sameBytes) return ka === null || !guard.crypto.isRsaFamily(ka) || guard.crypto.pssUsable(ka, ka) !== null;
  if (ka === null) return false;
  if (rsaA !== null) {
    if (guard.crypto.pssUsable(ka, kb) === null) return false;
    return _keyEquals(rsaA, rsaB) === true;
  }
  /** @internal Two keys of different types are never the same key, and comparing them through
   *  the runtime's equality leaves a fault queued in the crypto library that surfaces on the
   *  next unrelated key import in the process, so the type decides that case first. */
  if (guard.crypto.keyType(ka) !== guard.crypto.keyType(kb)) return false;
  return _keyEquals(ka, kb) === true;
}

/** @internal The modulus and exponent of an RSA SubjectPublicKeyInfo the key layer has already
 *  imported, as an rsaEncryption key. The subjectPublicKey BIT STRING of both RSA identifiers holds
 *  the same RSAPublicKey (RFC 4055 sec. 1.2), so importing it alone compares the two identifiers as
 *  one key type, and the runtime is never asked to compare an rsa key with an rsa-pss one. */
function _rsaNumbersOf(spkiDer) {
  var bits = asn1.read.bitString(asn1.decode(spkiDer).children[1]);
  return guard.crypto.publicKey({ key: bits.bytes, format: "der", type: "pkcs1" });
}

module.exports = intrinsic.freeze({ makeBuilder: makeBuilder, reqDenseArray: reqDenseArrayImpl, assertExtensionTextIssuable: assertExtensionTextIssuable, assertAttributeTextIssuable: assertAttributeTextIssuable, assertCsrTextIssuable: assertCsrTextIssuable, assertCertReqMsgTextIssuable: assertCertReqMsgTextIssuable, KU_BIT: KU_BIT, tbsNameField: tbsNameField, tbsSerialNumber: tbsSerialNumber, randomSerial: randomSerial, skiValueOf: skiValueOf, isHttpUrl: isHttpUrl, httpUrlScheme: httpUrlScheme, isLdapUrl: isLdapUrl, samePublicKey: samePublicKey });
