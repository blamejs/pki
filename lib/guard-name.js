// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal

var intrinsic = require("./guard-intrinsic");
var guardList = require("./guard-list");
var _append = guardList.append;
var _assertCanonicalOid = require("./guard-identifier").assertCanonicalOid;
var _ipUtils = require("./ip-utils");
var _isIPv4 = _ipUtils.isIPv4;
var _expandIpv6Hex = _ipUtils.expandIpv6Hex;

var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _charAt = intrinsic.uncurry(String.prototype.charAt);
var _toLowerCase = intrinsic.uncurry(String.prototype.toLowerCase);
var _toUpperCase = intrinsic.uncurry(String.prototype.toUpperCase);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _lastIndexOf = intrinsic.uncurry(String.prototype.lastIndexOf);
var _indexOf = intrinsic.uncurry(String.prototype.indexOf);
var _numToString = intrinsic.uncurry(Number.prototype.toString);
var _create = intrinsic.create;
var _hasOwn = intrinsic.hasOwn;
var _fromCharCode = String.fromCharCode;
var _bufferFrom = intrinsic.bufferFrom;
var _TextDecoderCtor = TextDecoder;
var _utf8Fatal = new _TextDecoderCtor("utf-8", { fatal: true, ignoreBOM: true });
var _decodeUtf8 = intrinsic.uncurry(_TextDecoderCtor.prototype.decode);
var _String = String;
var _isArray = Array.isArray;
var _isBuffer = intrinsic.isBuffer;
var _bufferEquals = intrinsic.bufferEquals;
var _getOwnPropertyDescriptor = intrinsic.getOwnPropertyDescriptor;

/** @internal The control characters a name must not carry: every C0 code except TAB, DELETE, and
 *  the C1 range U+0080 to U+009F. TAB is admitted because RFC 4518 sec. 2.2 maps it to SPACE before
 *  two values are compared. The name comparison, the name writers and the display escapes all ask this
 *  predicate. The shape fires on a C0 bound and a DELETE test in one statement, in either order, and
 *  on a lower and an upper bound of the C1 range in one statement, in each spelling of the bounds. */
// @enforced-by guard-shape-reinlined
// @guard-shape (?:<\s*(?:0x20|32)|<=\s*(?:0x1[fF]|31))\b[^;\n]*?(?:0x7[fF]|127)\b|(?:0x7[fF]|127)\b[^;\n]*?(?:<\s*(?:0x20|32)|<=\s*(?:0x1[fF]|31))\b|(?:>=\s*(?:0x7[fF]|0x80|127|128)|>\s*(?:0x7[eEfF]|126|127))\b[^;\n]*?(?:<=\s*(?:0x9[fF]|159)|<\s*(?:0x[aA]0|160))\b|(?:0x7[fF]|0x80|127|128)\s*<=[^;\n]*?<=\s*(?:0x9[fF]|159)\b
function isControlCode(c) {
  return (c < 0x20 && c !== 0x09) || (c >= 0x7f && c <= 0x9f);
}

// @enforced-by behavioral -- the control-byte reject has no rename-proof code
function assertNoControlBytes(str, E, code, label) {
  /** @internal A PRIMITIVE string, required rather than assumed. Every lib caller passes one, but this
   * is exported, and on anything else the scan reads a `length` and a character through hooks that can
   * answer differently on each of the two reads per position: a scan that is handed an allowed
   * character at each position it tests never examines one stable value. A primitive's length and
   * characters cannot change, which is what makes every read below the same read. */
  if (typeof str !== "string") throw E(code, label + " must be a string to be scanned for control bytes");
  for (var i = 0; i < str.length; i++) {
    if (isControlCode(_charCodeAt(str, i))) {
      throw E(code, label + " contains an embedded control byte (CVE-2009-2408)");
    }
  }
  return str;
}

/** @internal The universal string types whose content is read as text before it is scanned: UTF8String,
 *  UniversalString and BMPString carry a character in more than one octet. */
var _MULTI_OCTET_TEXT = _create(null);
_MULTI_OCTET_TEXT[12] = true; _MULTI_OCTET_TEXT[28] = true; _MULTI_OCTET_TEXT[30] = true;
/** @internal The universal string types scanned one octet at a time: ObjectDescriptor, NumericString,
 *  PrintableString, TeletexString, VideotexString, IA5String, GraphicString, VisibleString and
 *  GeneralString. Each octet below 0xA0 is the character of the same code in each of them. */
var _SINGLE_OCTET_TEXT = _create(null);
_forEachCode([7, 18, 19, 20, 21, 22, 25, 26, 27], function (t) { _SINGLE_OCTET_TEXT[t] = true; });
function _forEachCode(list, fn) { for (var i = 0; i < list.length; i++) fn(list[i]); }

function _controlRefusal(E, code, label, c) {
  var hex = _toUpperCase(_numToString(c, 16));
  while (hex.length < 4) hex = "0" + hex;
  return E(code, label + " carries the control character U+" + hex + "; a name is refused " +
    "when it holds NUL, a C0 control other than TAB, DELETE or a C1 control (CVE-2009-2408)");
}

/** @internal The universal types whose content octets are a number, a bit string, an identifier, a time
 *  or nothing: BOOLEAN, INTEGER, BIT STRING, NULL, OBJECT IDENTIFIER, REAL, ENUMERATED, RELATIVE-OID,
 *  UTCTime and GeneralizedTime. */
var _NOT_TEXT = _create(null);
_forEachCode([1, 2, 3, 5, 6, 9, 10, 13, 23, 24], function (t) { _NOT_TEXT[t] = true; });

/** @internal Which leaves `_scanValueText` reads. `_UNIVERSAL_TEXT` reads the universal character
 *  strings alone. `_TAGGED_LEAVES` also reads every primitive carried under a context, application or
 *  private tag, which is how an IMPLICIT-tagged string is encoded; it is used where the syntax says
 *  every such primitive is a string, as in an ORAddress. `_EVERY_LEAF` also reads a universal OCTET
 *  STRING and every other universal type not in `_NOT_TEXT`; it is used for the value of an attribute
 *  type whose standard syntax is text. */
var _UNIVERSAL_TEXT = 0, _TAGGED_LEAVES = 1, _EVERY_LEAF = 2;

/** @internal Every character string inside one value, at any depth, scanned for a control character.
 *  The extra leaves `leaves` names are scanned one octet at a time, refusing an octet below 0x80 that is
 *  a control character: a relying party copies those octets as text whatever the tag says, and the
 *  encoding of the octets above 0x7F is not declared. A Name attribute value is scanned with the
 *  leaves `_atvLeaves` picks for its attribute type. */
function _scanValueText(node, E, code, label, leaves) {
  var kids = node.children;
  if (kids) {
    for (var i = 0; i < kids.length; i++) _scanValueText(kids[i], E, code, label, leaves);
    return;
  }
  var t = node.tagClass === "universal" ? node.tagNumber : -1;
  if ((leaves === _EVERY_LEAF || (leaves === _TAGGED_LEAVES && t === -1)) &&
      _MULTI_OCTET_TEXT[t] !== true && _SINGLE_OCTET_TEXT[t] !== true && _NOT_TEXT[t] !== true) {
    var raw = node.content, rn = intrinsic.sizeOf(raw);
    for (var r = 0; r < rn; r++) {
      var ro = raw[r];
      if (ro < 0x80 && isControlCode(ro)) throw _controlRefusal(E, code, label, ro);
    }
    return;
  }
  if (_MULTI_OCTET_TEXT[t] === true) {
    var text;
    try { text = _codec().read.string(node); }
    catch (e) { throw E(code, label + " carries a character string that is not valid for its type", e); }
    for (var j = 0; j < text.length; j++) {
      var c = _charCodeAt(text, j);
      if (isControlCode(c)) throw _controlRefusal(E, code, label, c);
    }
    return;
  }
  if (_SINGLE_OCTET_TEXT[t] === true) {
    var buf = node.content, n = intrinsic.sizeOf(buf);
    for (var k = 0; k < n; k++) {
      var o = buf[k];
      if (isControlCode(o)) throw _controlRefusal(E, code, label, o);
    }
  }
}

/** @internal Whether a decoded node has the shape of an X.501 Name: a SEQUENCE OF SET OF
 *  AttributeTypeAndValue, each a SEQUENCE of an OBJECT IDENTIFIER and one value. */
function _isNameNode(node) {
  var engine = _engine();
  if (!engine.isUniversal(node, 16) || !node.children) return false;
  for (var i = 0; i < node.children.length; i++) {
    var rdn = node.children[i];
    if (!engine.isUniversal(rdn, 17) || !_isAtvList(rdn.children, true)) return false;
  }
  return true;
}

/** @internal Whether a list of decoded nodes is a run of AttributeTypeAndValue, each a SEQUENCE of an
 *  OBJECT IDENTIFIER and one value. An empty run is one only with `allowEmpty`. */
function _isAtvList(list, allowEmpty) {
  var engine = _engine();
  if (!list || (list.length === 0 && allowEmpty !== true)) return false;
  for (var j = 0; j < list.length; j++) {
    var atv = list[j];
    if (!engine.isUniversal(atv, 16) || !atv.children || atv.children.length !== 2) return false;
    if (!engine.isUniversal(atv.children[0], 6) || atv.children[0].children) return false;
  }
  return true;
}

/** @internal The schema engine's tag predicates, loaded on first use. */
var _schemaEngine = null;
function _engine() {
  if (_schemaEngine === null) _schemaEngine = require("./schema-engine");   // allow:inline-require -- circular load: schema-engine -> asn1-der -> guard-all -> this module
  return _schemaEngine;
}

function _scanNameNode(node, E, code, label) {
  for (var i = 0; i < node.children.length; i++) _scanAtvList(node.children[i].children, E, code, label);
}

/** @internal The attribute-syntax reader and the OID registry, loaded on first use. */
var _pkix = null, _oidRegistry = null;
/** @internal Which leaves of one AttributeTypeAndValue value are scanned. An attribute type whose
 *  standard syntax is a character string, by `pkix.dnValueSyntax` (a row of `pkix.DN_VALUE_TAG`, or
 *  another attribute `C.NAMES.DN_SHORT` publishes as a DirectoryString), is scanned at every leaf: a
 *  relying party such as OpenSSL's X509_NAME_get_text_by_NID copies the octets of a commonName as a C
 *  string whatever the tag says, so an OCTET STRING or a context-tagged commonName holding NUL is
 *  refused. An attribute type under a standard attribute arc (`pkix.isStandardAttributeArcOid`: X.520
 *  2.5.4, PKCS #9, COSINE) is scanned at every leaf whether or not the toolkit registers it, so a
 *  description, telephoneNumber or unstructuredName OCTET STRING holding NUL is refused too. Any other
 *  attribute type, a private one, has a syntax the toolkit does not know, and only its universal
 *  character strings are scanned, so a binary OCTET STRING, BIT STRING or INTEGER value is written as
 *  given. */
function _loadPkix() {
  if (_pkix === null) {
    _pkix = require("./schema-pkix");   // allow:inline-require -- circular load: schema-pkix -> asn1-der -> guard-all -> this module
    _oidRegistry = require("./oid");   // allow:inline-require -- circular load: oid -> guard-all -> this module
  }
}

/** @internal The universal tag an attribute type's registered syntax names (`pkix.DN_VALUE_TAG`:
 *  NumericString for x121Address, IA5String for emailAddress), or null for a DirectoryString type and
 *  any type the toolkit does not register. Only a registered typed attribute is cached, a finite set,
 *  so a name carrying arbitrary private OIDs leaves nothing behind. */
var _typedTagCache = _create(null);
function _typedTextTag(type) {
  if (typeof type !== "string") return null;
  if (_hasOwn(_typedTagCache, type)) return _typedTagCache[type];
  _loadPkix();
  var r = _pkix.dnValueSyntax(_oidRegistry, type);
  if (r.syntax !== "typed") return null;
  _typedTagCache[type] = r.tag;
  return r.tag;
}

function _atvLeaves(typeNode, E, code, label) {
  _loadPkix();
  var typeOid;
  try { typeOid = _codec().read.oid(typeNode); }
  catch (e) { throw E(code, label + " carries an attribute type that is not a valid OBJECT IDENTIFIER", e); }
  var syntax = _pkix.dnValueSyntax(_oidRegistry, typeOid).syntax;
  if (syntax === "typed" || syntax === "directoryString" || _pkix.isStandardAttributeArcOid(typeOid)) return _EVERY_LEAF;
  return _UNIVERSAL_TEXT;
}

function _scanAtvList(list, E, code, label) {
  for (var j = 0; j < list.length; j++) {
    var atv = list[j].children;
    _scanValueText(atv[1], E, code, label, _atvLeaves(atv[0], E, code, label));
  }
}

function _decodeForScan(der, E, code, label) {
  // allow:bare-decode a Name the caller is about to write, already held to the writer's own DER check.
  try { return _codec().decode(der); }
  catch (e) { throw E(code, label + " is not valid DER", e); }
}

/** @internal The write-side door for a Name a builder is about to emit. Every character string inside
 *  every attribute value is read as text and refused when it carries a control character, so a
 *  relying party that compares names as C strings cannot be handed a truncated name. A value of an
 *  attribute type whose standard syntax is text is also refused for a control octet below 0x80 in a
 *  leaf of any other type; a value of any other attribute type has only its character strings read
 *  (`_atvLeaves`). Returns the bytes.
 *
 * @enforced-by behavioral -- an attribute-value walk has no rename-proof code shape; the guard is the
 * vector set driving every builder's Name and directoryName with NUL, DELETE and C1 in each string type */
function assertIssuableName(nameDer, E, code, label) {
  var node = _decodeForScan(nameDer, E, code, label);
  if (!_isNameNode(node)) throw E(code, label + " is not an X.501 Name (a SEQUENCE OF RelativeDistinguishedName)");
  _scanNameNode(node, E, code, label);
  return nameDer;
}

/** @internal The names of the GeneralName forms by context tag, for the refusal text. */
var _GN_FORM = ["otherName", "rfc822Name", "dNSName", "x400Address", "directoryName", "ediPartyName",
  "uniformResourceIdentifier", "iPAddress", "registeredID"];

/** @internal The write-side door for the content octets of an IA5String that names something: an
 *  rfc822Name, dNSName or URI, a CPS pointer, a PDS url or a CRL url. A control character is refused as
 *  in a Name, TAB is refused because none of these carries one, and an octet above 0x7F is not IA5.
 *  Returns the bytes.
 *
 * @enforced-by behavioral -- the byte rule is the `isControlCode` predicate plus two literal octets; the
 * guard is the vector set driving each IA5String field of a pre-encoded extension with NUL and TAB */
function assertIssuableIa5(buf, E, code, label) {
  var n = intrinsic.sizeOf(buf);
  for (var i = 0; i < n; i++) {
    var o = buf[i];
    if (o === 0x09) throw E(code, label + " carries a TAB, which this field does not carry (CVE-2009-2408)");
    if (isControlCode(o)) throw _controlRefusal(E, code, label, o);
    if (o > 0x7f) throw E(code, label + " carries the octet 0x" + _toUpperCase(_numToString(o, 16)) + ", which an IA5String does not");
  }
  return buf;
}

/** @internal The write-side door for one GeneralName a builder is about to emit from encoded bytes, such
 *  as one read out of a pre-encoded extension value, held to the rule each form's writer applies: an
 *  rfc822Name, dNSName or URI is refused for a control character, TAB or an octet above 0x7F; a
 *  directoryName is scanned as `assertIssuableName` scans a Name; the character strings of an otherName
 *  value and an ediPartyName are scanned as `assertControlFreeStrings` scans them; every string of an
 *  x400Address is scanned, IMPLICIT-tagged strings included, the INTEGER type of each of its extension
 *  attributes excepted. An iPAddress and a registeredID carry no text. Bytes that are not a GeneralName of the shape its tag
 *  names are refused. Returns the bytes.
 *
 * @enforced-by behavioral -- a per-form dispatch on a context tag has no rename-proof code shape; the
 * guard is the vector set driving every GeneralName form with NUL, DELETE, TAB and C1 through each
 * signer's pre-encoded extensions */
function assertIssuableGeneralName(der, E, code, label) {
  var node = _decodeForScan(der, E, code, label);
  var engine = _engine();
  var t = node.tagNumber, kids = node.children;
  if (!engine.isContextInRange(node, 0, 8)) throw E(code, label + " is not a GeneralName (context tag [0] to [8])");
  var where = label + " " + _GN_FORM[t];
  if (t === 1 || t === 2 || t === 6) {
    if (kids) throw E(code, where + " must be a primitive IA5String");
    assertIssuableIa5(node.content, E, code, where);
  } else if (t === 4) {
    if (!kids || kids.length !== 1 || !_isNameNode(kids[0])) throw E(code, where + " must wrap exactly one Name");
    _scanNameNode(kids[0], E, code, where);
  } else if (t === 0) {
    if (!kids || kids.length !== 2 || !engine.isContext(kids[1], 0) || !kids[1].children || kids[1].children.length !== 1) {
      throw E(code, where + " must be a SEQUENCE { type-id, value [0] EXPLICIT }");
    }
    _scanValueText(kids[1].children[0], E, code, where, _UNIVERSAL_TEXT);
  } else if (t === 5) {
    if (!kids) throw E(code, where + " must be constructed");
    _scanValueText(node, E, code, where, _UNIVERSAL_TEXT);
  } else if (t === 3) {
    _scanOrAddress(node, E, code, where);
  }
  return der;
}

/** @internal An ORAddress (X.411, RFC 5280 sec. 4.2.1.6): a SEQUENCE of built-in standard attributes,
 *  optional built-in domain-defined attributes, and an optional SET OF ExtensionAttribute. Every string
 *  in it is read, including those under IMPLICIT context tags. The extension-attribute-type of an
 *  ExtensionAttribute is a [0] IMPLICIT INTEGER and is not read; its value [1] is. */
function _scanOrAddress(node, E, code, where) {
  var engine = _engine(), kids = node.children;
  if (!kids || !kids.length || !engine.isUniversal(kids[0], 16) || !kids[0].children) {
    throw E(code, where + " must be an ORAddress beginning with its built-in standard attributes");
  }
  for (var i = 0; i < kids.length; i++) {
    var part = kids[i];
    if (!engine.isUniversal(part, 17)) { _scanValueText(part, E, code, where, _TAGGED_LEAVES); continue; }
    var list = part.children || [];
    for (var j = 0; j < list.length; j++) {
      var ea = list[j].children;
      if (!engine.isUniversal(list[j], 16) || !ea || ea.length !== 2 || !engine.isContext(ea[0], 0) || ea[0].children ||
          !engine.isContext(ea[1], 1) || !ea[1].children) {
        throw E(code, where + " extension attribute " + j + " must be a SEQUENCE { type [0], value [1] }");
      }
      _scanValueText(ea[1], E, code, where, _TAGGED_LEAVES);
    }
  }
}

/** @internal The write-side door for a RelativeDistinguishedName carried under its own tag, such as the
 *  [1] IMPLICIT nameRelativeToCRLIssuer of a DistributionPointName (RFC 5280 sec. 4.2.1.13), which a
 *  relying party appends to the CRL issuer's Name: every AttributeTypeAndValue is scanned as one RDN of
 *  a Name is. An empty or non-AttributeTypeAndValue member is refused. Returns the bytes.
 *
 * @enforced-by behavioral -- an RDN walk has no rename-proof code shape; the guard is the vector set
 * handing each builder a pre-encoded nameRelativeToCRLIssuer whose value holds a control character */
function assertIssuableRdn(der, E, code, label) {
  var node = _decodeForScan(der, E, code, label);
  if (!_isAtvList(node.children, false)) throw E(code, label + " must be a non-empty SET OF AttributeTypeAndValue");
  _scanAtvList(node.children, E, code, label);
  return der;
}

/** @internal The write-side door for the character strings inside an encoded value whose other leaves
 *  are not text, such as the value of an otherName GeneralName: every universal character string at
 *  any depth is refused when it carries a control character. An OCTET STRING, any other universal
 *  type and any primitive under a context, application or private tag are not read, since the syntax
 *  of the value is not known here and such a primitive can be an IMPLICIT OBJECT IDENTIFIER or INTEGER.
 *  Returns the bytes.
 *
 * @enforced-by behavioral -- a string-leaf walk has no rename-proof code shape; the guard is the vector
 * set handing the GeneralName writer an otherName whose UTF8String holds NUL beside one whose OCTET
 * STRING or IMPLICIT-tagged INTEGER holds binary octets */
function assertControlFreeStrings(der, E, code, label) {
  _scanValueText(_decodeForScan(der, E, code, label), E, code, label, _UNIVERSAL_TEXT);
  return der;
}

// @enforced-by behavioral -- the printable-IA5 byte-range reject has no rename-proof
function assertPrintableIa5(buf, E, code, label) {
  var n = intrinsic.sizeOf(buf);
  for (var i = 0; i < n; i++) {
    /** @internal ONE read per position. Written `buf[i] < 0x20 || buf[i] > 0x7e` the byte was read
     * twice whenever the first test was false, so two answers could pass both tests although neither
     * is printable: a high answer clears the low bound and a low answer clears the high one. */
    var byte = buf[i];
    if (byte < 0x20 || byte > 0x7e) {
      throw E(code, label + " must be a printable IA5String (no control bytes)");
    }
  }
  return buf;
}

function _isSpace(c) { return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d; }
/** @internal The attribute types whose EQUALITY rule is not case-ignoring, resolved once to their
 *  object identifiers. An equality rule belongs to the attribute, and folding case on one whose rule
 *  is case-exact makes two distinct names compare as one name: measured through `pki.x509.parseDn`,
 *  `challengePassword=Secret` and `challengePassword=secret` encode differently and compared EQUAL,
 *  as did `localKeyId=AB` against `ab` and a `role` URI against its lowercase form.
 *
 *  Only the exceptions are listed. caseIgnoreMatch under the RFC 4518 preparation is the correct
 *  rule for every attribute RFC 5280 sec. 4.1.2.4 requires support for, so a conforming PKIX name
 *  compares as it did and an attribute the registry does not name keeps that default rather than
 *  being given a rule nothing states.
 *
 *  The identifiers are resolved rather than written, since a dotted-decimal literal is never the
 *  identity a module carries. */
/** @internal RFC 2985 sec. 5.4.1 gives challengePassword caseExactMatch, sec. 5.5.2 gives localKeyId
 *  octetStringMatch, and RFC 5755 sec. 4.4.5 makes a role a URI. */
var _CASE_EXACT_NAMES = ["challengePassword", "localKeyId", "role"];
/** @internal X.520 gives x121Address and internationalISDNNumber numericStringMatch, and RFC 4518
 *  sec. 2.6.2 removes every space from a value prepared for that rule. */
var _NUMERIC_MATCH_NAMES = ["x121Address", "internationalISDNNumber"];
var _caseExactOids = null;
var _numericMatchOids = null;
function _resolveTypes(names) {
  var oid = require("./oid");   // allow:inline-require -- circular load: oid -> guard-all -> this module
  var out = _create(null);
  for (var i = 0; i < names.length; i++) {
    var o = oid.byName(names[i]);
    if (typeof o === "string") out[o] = true;
  }
  return out;
}
function _isCaseExactType(type) {
  if (typeof type !== "string") return false;
  if (_caseExactOids === null) _caseExactOids = _resolveTypes(_CASE_EXACT_NAMES);
  return _caseExactOids[type] === true;
}
function _isNumericMatchType(type) {
  if (typeof type !== "string") return false;
  if (_numericMatchOids === null) _numericMatchOids = _resolveTypes(_NUMERIC_MATCH_NAMES);
  return _numericMatchOids[type] === true;
}

/** @internal The registry's own reading of a dotted-decimal object identifier, taken from there
 *  rather than re-derived: `numericoid` is RFC 4512's production and one definition of it decides
 *  both what the registry resolves and what opens a distinguished name. */
var _isDottedOid = null;
function _opensAsNumericOid(run) {
  if (_isDottedOid === null) {
    var oid = require("./oid");   // allow:inline-require -- circular load: oid -> guard-all -> this module
    _isDottedOid = oid.isDottedDecimal;
  }
  return _isDottedOid(run) === true;
}

/** @internal The RFC 4518 insignificant-space preparation, which every equality rule here applies.
 *  Sec. 2.6.1 collapses each inner run of spaces to one and drops the leading and trailing ones;
 *  `dropAll` applies sec. 2.6.2 instead, for numericStringMatch, which removes every space. The case
 *  fold is the caller's to add, because that step is the one the attribute's rule decides. */
function _prepAttrValue(v, E, code, label, dropAll) {
  if (typeof v !== "string") return v;
  assertNoControlBytes(v, E, code, label);
  var out = "", lastWasSpace = true;
  for (var i = 0; i < v.length; i++) {
    if (_isSpace(_charCodeAt(v, i))) { lastWasSpace = true; continue; }
    if (lastWasSpace && out.length && dropAll !== true) out += " ";
    lastWasSpace = false;
    out += _charAt(v, i);
  }
  return out;
}

/** @internal The codec, loaded on first use. */
var _asn1 = null;
function _codec() {
  if (_asn1 === null) _asn1 = require("./asn1-der");   // allow:inline-require -- circular load: asn1-der -> guard-all -> this module
  return _asn1;
}

/** @internal The bytes of an RFC 4514 sec. 2.4 `#hex` run, or null when the run is empty, odd or
 *  holds a character that is not a hex digit. */
function _hexRunBytes(v) {
  var n = v.length - 1;
  if (n <= 0 || n % 2 !== 0) return null;
  var out = [];
  for (var i = 1; i < v.length; i += 2) {
    var hi = _hexNibble(_charCodeAt(v, i)), lo = _hexNibble(_charCodeAt(v, i + 1));
    if (hi < 0 || lo < 0) return null;
    _append(out, hi * 16 + lo);
  }
  return _bufferFrom(out);
}

/** @internal The text of a `#hex` value that encodes one DER character string (X.680 sec. 41), or
 *  null for any other value. RFC 4518 sec. 2.1 transcodes a character string to Unicode before the
 *  comparison, so a value the parsed Name gives as `#hex` compares on its text, and a value of any
 *  other type compares on its encoding. A codec refusal leaves the value to that encoding comparison;
 *  any other throw is not a verdict on the value and propagates. */
/** @internal RFC 5280 sec. 4.1.2.4 compares an attribute value outside DirectoryString as its binary
 *  encoding. A `#hex` value is therefore read as text when its tag is a DirectoryString alternative
 *  (TeletexString, PrintableString, UniversalString, UTF8String, BMPString), or when it is the tag the
 *  attribute type's own registered syntax names (`typedTag`: NumericString for x121Address, IA5String
 *  for emailAddress); any other value, a NumericString or IA5String under an unfamiliar type among
 *  them, stays its encoding and compares byte for byte. */
var _DIRECTORY_STRING_TAGS = _create(null);
_DIRECTORY_STRING_TAGS[20] = true; _DIRECTORY_STRING_TAGS[19] = true; _DIRECTORY_STRING_TAGS[28] = true;
_DIRECTORY_STRING_TAGS[12] = true; _DIRECTORY_STRING_TAGS[30] = true;
/** @internal The single-octet string types the codec's text reader does not read. */
var _UNREAD_SINGLE_OCTET = _create(null);
_UNREAD_SINGLE_OCTET[7] = true; _UNREAD_SINGLE_OCTET[21] = true; _UNREAD_SINGLE_OCTET[25] = true;
_UNREAD_SINGLE_OCTET[27] = true;
function _hexRunText(bytes, typedTag) {
  var asn1 = _codec();
  try {
    var node = asn1.decode(bytes);
    if (node.tagClass !== "universal") return null;
    var tag = node.tagNumber;
    var text;
    if (tag === asn1.TAGS.NUMERIC_STRING) {
      /** @internal A NumericString whose content is not its repertoire is a malformed character string,
       *  refused rather than compared as bytes. */
      try { text = asn1.read.numericString(node); }
      catch (e2) {
        var c2 = e2 && typeof e2.code === "string" ? e2.code : "";
        if (_strSlice(c2, 0, 5) !== "asn1/") throw e2;
        return { malformed: true };
      }
    } else if (_SINGLE_OCTET_TEXT[tag] === true && _UNREAD_SINGLE_OCTET[tag] === true && !node.constructed) {
      /** @internal A GeneralString, GraphicString, ObjectDescriptor or VideotexString has no text
       *  reader; its octets are taken one character each, so the value is still read for control
       *  characters (a GeneralString carries C0 and DELETE in its repertoire). It compares on its
       *  encoding. */
      var raw = node.content, rn = intrinsic.sizeOf(raw);
      text = "";
      for (var i = 0; i < rn; i++) text += _fromCharCode(raw[i]);
      return { text: text, asText: false };
    } else {
      text = asn1.read.string(node);
    }
    return { text: text, asText: _DIRECTORY_STRING_TAGS[tag] === true || tag === typedTag };
  } catch (e) {
    var c = e && typeof e.code === "string" ? e.code : "";
    if (_strSlice(c, 0, 5) !== "asn1/") throw e;
    return null;
  }
}

/** @internal The comparand of one attribute value. A string value is the text the parsed Name gives,
 *  where a leading backslash escapes a `#` or a backslash that opens the text, and kind "text"; a
 *  `#hex` value is the text of the character string it encodes, kind "text", or else its lowercase
 *  hex, kind "encoding". A non-string value is itself, kind "other". `prep` is the text after the
 *  RFC 4518 space preparation, `numeric` selecting sec. 2.6.2. Two values compare only within one
 *  kind, so text never equals the hex of a value that is not a character string. */
function _attrComparand(v, E, code, label, numeric, typedTag) {
  if (typeof v !== "string") return { kind: "other", prep: v };
  var text = v;
  if (_charAt(v, 0) === "\\") {
    text = _strSlice(v, 1);
  } else if (_charAt(v, 0) === "#") {
    var bytes = _hexRunBytes(v);
    var decoded = bytes === null ? null : _hexRunText(bytes, typedTag);
    if (decoded === null) return { kind: "encoding", prep: _toLowerCase(v) };
    if (decoded.malformed === true) throw E(code, label + " carries a NumericString holding a character outside its repertoire");
    /** @internal A character string compared on its encoding is still read for control characters,
     *  as a string compared as text is, so two names cannot chain on a value that carries one. */
    if (!decoded.asText) {
      assertNoControlBytes(decoded.text, E, code, label);
      return { kind: "encoding", prep: _toLowerCase(v) };
    }
    text = decoded.text;
  }
  return { kind: "text", prep: _prepAttrValue(text, E, code, label, numeric) };
}

/** @internal Both lengths are NARROWED where they are taken, and every test and walk below asks the
 * local. `Array.isArray` is true for a Proxy whose target is an array and a `get` trap answers `length`
 * afresh on each read, so the equality test and the walk that follows it could see two different counts:
 * a length answering equal to its partner and then shorter had two names that differ in a later element
 * compare EQUAL, and this comparison is what chains a certificate to its issuer, matches a CRL to its
 * scope and applies a name constraint. Returned as a pair so the caller holds one count per side. */
function _assertSequence(a, b, E, code, label, what) {
  if (!_isArray(a) || !_isArray(b)) {
    throw E(code, "cannot compare " + label + ": " + what + " comparison requires the RDN sequence on both sides (pass name.rdns, not the parsed Name)");
  }
  var na = guardList.countCapped(a, "name comparison", E, code, "cannot compare " + label);
  var nb = guardList.countCapped(b, "name comparison", E, code, "cannot compare " + label);
  if (_hasHole(a, na) || _hasHole(b, nb)) {
    throw E(code, "cannot compare " + label + ": " + what + " comparison requires a dense sequence on both sides");
  }
  return { a: na, b: nb };
}

function _hasHole(arr, n) {
  for (var i = 0; i < n; i++) { if (!_hasOwn(arr, i)) return true; }
  return false;
}
// @enforced-by guard-shape-reinlined  (shares the canonicalization shape declared on dnEqual)
function rdnEqual(a, b, E, code, label) {
  var n = _assertSequence(a, b, E, code, label, "an RDN");
  if (n.a !== n.b) return false;
  var used = _create(null);
  /** @internal Each right-hand element, its type and its value are read ONCE, here, and each value is
   *  prepared (a `#hex` value decoded and parsed) at most once, the first time a left-hand value of the
   *  same type tries it. The prepared form is kept by index, so a multi-valued RDN costs one decode per
   *  value however many candidates are compared, and an element answering differently per read cannot
   *  give the type test and the value test two different attributes. */
  var typesB = [], valuesB = [], compsB = [];
  for (var bi = 0; bi < n.b; bi++) {
    var eb0 = b[bi];
    _append(typesB, eb0 == null ? undefined : eb0.type);
    _append(valuesB, eb0 == null ? undefined : eb0.value);
    _append(compsB, null);
  }
  for (var i = 0; i < n.a; i++) {
    /** @internal ONE read of the element, and one of each field, into locals the comparison then asks.
     *  Written `a[i].type === b[j].type && canon(a[i].value) === canon(b[j].value)` the element was read
     *  TWICE per side, so a Proxy answering a different attribute on each index read had the type come
     *  from one attribute and the value from another: measured, an RDN whose first read answered
     *  `{2.5.4.3, "evil"}` and whose second answered `{2.5.4.10, "good"}` compared EQUAL to
     *  `{2.5.4.3, "good"}`, matching neither. A name that equals a name it does not hold is this
     *  comparison's one unacceptable answer, since it is what chains a certificate to its issuer. */
    var ea = a[i];
    var typeA = ea == null ? undefined : ea.type;
    /** @internal Prepared once without the fold, and folded once, so the attribute's own rule picks
     *  between them without reading the element again. */
    var numericA = _isNumericMatchType(typeA);
    var typedTagA = _typedTextTag(typeA);
    var compA = _attrComparand(ea == null ? undefined : ea.value, E, code, label, numericA, typedTagA);
    var prepA = compA.prep;
    var foldedA = compA.kind === "text" ? _toLowerCase(prepA) : prepA;
    var exactA = _isCaseExactType(typeA);
    var found = false;
    for (var j = 0; j < n.b; j++) {
      if (used[j]) continue;
      var typeB = typesB[j];
      if (typeA !== typeB) continue;
      /** @internal Prepared under A's rule. The types already matched, so the two rules agree, and the
       *  cached form prepared for an earlier candidate of the same type is the same form. */
      var compB = compsB[j];
      if (compB === null) {
        compB = _attrComparand(valuesB[j], E, code, label, numericA, typedTagA);
        compsB[j] = compB;
      }
      if (compB.kind !== compA.kind) continue;
      var prepB = compB.prep;
      /** @internal Either side naming a case-exact attribute decides it. The types already matched,
       *  so the two can disagree only through an object answering differently per read, and the
       *  exact comparison is the one that cannot make two distinct names equal. The case fold
       *  applies to text only. */
      var same = exactA || _isCaseExactType(typeB) || compA.kind !== "text"
        ? prepA === prepB
        : foldedA === _toLowerCase(prepB);
      if (same) {
        used[j] = true; found = true; break;
      }
    }
    if (!found) return false;
  }
  return true;
}
// @enforced-by guard-shape-reinlined
// @guard-shape replace\(/\\s\+/g,
function dnEqual(rdnsA, rdnsB, E, code, label) {
  var n = _assertSequence(rdnsA, rdnsB, E, code, label, "a distinguished-name");
  if (n.a !== n.b) return false;
  for (var i = 0; i < n.a; i++) {
    if (!rdnEqual(rdnsA[i], rdnsB[i], E, code, label)) return false;
  }
  return true;
}

// @enforced-by behavioral -- the rule's identity is carried by the kind strings, which the
function dpnCorresponds(a, b, E, code, label) {
  var x = _reduceDpn(a, E, code, label), y = _reduceDpn(b, E, code, label);
  if (x.kind !== y.kind) return false;
  if (x.kind === "rdn") return _bufferEquals(x.bytes, y.bytes);
  for (var i = 0; i < x.names.length; i++) {
    for (var j = 0; j < y.names.length; j++) {
      if (_bufferEquals(x.names[i], y.names[j])) return true;
    }
  }
  return false;
}

function _reduceDpn(d, E, code, label) {
  function refuse(why) { return E(code, "cannot compare " + label + ": " + why); }
  function ownValue(o, k) {
    var desc = _getOwnPropertyDescriptor(o, k);
    if (!desc || !_hasOwn(desc, "value")) throw refuse("a distribution-point comparison requires " + k + " to be the comparand's own value (RFC 5280 sec. 6.3.3 compares decoded names)");
    return desc.value;
  }
  if (!d || typeof d !== "object") {
    throw refuse("a distribution-point comparison requires the decoded DistributionPointName on both sides (kind fullName or rdn)");
  }
  var kind = ownValue(d, "kind");
  if (kind !== "fullName" && kind !== "rdn") throw refuse("a DistributionPointName is fullName or nameRelativeToCRLIssuer, and this is neither");
  if (kind === "rdn") {
    var bytes = ownValue(d, "bytes");
    if (!_isBuffer(bytes)) throw refuse("a nameRelativeToCRLIssuer distribution point must carry its encoded bytes");
    return { kind: kind, bytes: bytes };
  }
  var names = ownValue(d, "names");
  if (!_isArray(names)) throw refuse("a fullName distribution point must carry a sequence of encoded GeneralNames");
  var len = names.length;
  var taken = [];
  for (var i = 0; i < len; i++) {
    var n = ownValue(names, i);
    if (!_isBuffer(n)) throw refuse("every fullName GeneralName must be its encoded bytes");
    _append(taken, n);
  }
  return { kind: kind, names: taken };
}

/** @internal Every control character `isControlCode` names, and TAB, becomes `\xHH` of its code, so a
 *  displayed value cannot carry a raw line break, terminal control sequence or NUL.
 *
 * @enforced-by behavioral -- its control-character test is the `isControlCode` shape, which fires on a
 * re-inlined C0, DELETE or C1 range test anywhere in lib; the escaping itself is guarded by the vectors
 * escaping NUL, LF, TAB, DELETE, U+0085 and U+009B */
function escapeControlBytes(str) {
  var s = _String(str), out = "";
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    out += (c === 0x09 || isControlCode(c))
      ? "\\x" + (c < 16 ? "0" : "") + _toUpperCase(_numToString(c, 16))
      : _charAt(s, i);
  }
  return out;
}

var DN_SPECIAL = intrinsic.assign(intrinsic.create(null), { 0x2c: 1, 0x2b: 1, 0x22: 1, 0x5c: 1, 0x3c: 1, 0x3e: 1, 0x3b: 1 });

var _hexNibble = require("./guard-encoding").hexNibble;
var _isAsciiText = require("./guard-encoding").isAsciiText;
function _isAttrTypeStart(c) { return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a); }
function _isAttrTypeChar(c) { return _isAttrTypeStart(c) || (c >= 0x30 && c <= 0x39) || c === 0x2d; }
function _isDigit(c) { return c >= 0x30 && c <= 0x39; }

// @enforced-by behavioral -- the descriptor grammar has no rename-proof shape distinct
function isAttributeDescriptor(name) {
  if (typeof name !== "string" || name.length === 0) return false;
  if (!_isAttrTypeStart(_charCodeAt(name, 0))) return false;
  for (var i = 1; i < name.length; i++) {
    if (!_isAttrTypeChar(_charCodeAt(name, i))) return false;
  }
  return true;
}

/**
 * @internal
 * Whether a string opens with the prefix RFC 4514 sec. 3 requires of a distinguished name: an
 * attribute type, a descriptor or a dotted-decimal OID, immediately followed by `=`. It answers one
 * question, whether a caller who passed a bare string meant a distinguished name rather than the
 * single value the shorthand reads it as, and it is deliberately narrower than parsing: a value that
 * CONTAINS an `=` further along, `Example CA (v=2)`, opens with no attribute type and is not
 * a distinguished name.
 *
 * `attributeType` is `descr / numericoid`, and a `numericoid` carries at least one dot, so a numeric
 * run without one is not an attribute type: `1=1` is a value no reader reads as a distinguished
 * name, and refusing it would name a remedy that does not apply. The leading whitespace sec. 3
 * admits nowhere is the same case from the other side: ` CN=Example` opens with no attribute type
 * and is the value it says it is.
 */
// @enforced-by behavioral -- an opening-prefix test has no rename-proof shape distinct from
function opensAsDnString(str) {
  if (typeof str !== "string" || str.length === 0) return false;
  var i = 0, n = str.length, first = _charCodeAt(str, 0);
  if (_isDigit(first)) {
    while (i < n && (_isDigit(_charCodeAt(str, i)) || _charCodeAt(str, i) === 0x2e)) i++;
    if (!_opensAsNumericOid(_strSlice(str, 0, i))) return false;
  } else if (_isAttrTypeStart(first)) {
    while (i < n && _isAttrTypeChar(_charCodeAt(str, i))) i++;
  } else {
    return false;
  }
  return i > 0 && i < n && _charCodeAt(str, i) === 0x3d;
}

// @enforced-by behavioral -- the inverse of escapeDnValue has no rename-proof shape distinct
function parseDnString(str, E, code, label) {
  if (typeof str !== "string") throw E(code, label + " must be a string");
  var rdns = [], atvs = [], i = 0, n = str.length;
  if (n === 0) return rdns;
  for (;;) {
    var typeStart = i;
    var first = _charCodeAt(str, i);
    if (_isDigit(first)) {
      while (i < n && (_isDigit(_charCodeAt(str, i)) || _charCodeAt(str, i) === 0x2e)) i++;
    } else if (_isAttrTypeStart(first)) {
      while (i < n && _isAttrTypeChar(_charCodeAt(str, i))) i++;
    }
    if (i === typeStart) throw E(code, label + " has a component with no attribute type");
    var type = _strSlice(str, typeStart, i);
    if (i >= n || _charCodeAt(str, i) !== 0x3d) throw E(code, label + " component " + type + " has no '=' after its attribute type");
    i++;

    var value = "", hex = null, pending = [];
    function flushPending() {
      if (pending.length === 0) return;
      var decoded;
      try { decoded = _decodeUtf8(_utf8Fatal, _bufferFrom(pending)); }
      catch (e) { throw E(code, label + " has a run of '\\' hex escapes that is not valid UTF-8 (RFC 4514 sec. 3)", e); }
      value += decoded;
      pending = [];
    }
    if (i < n && _charCodeAt(str, i) === 0x23) {
      i++;
      var hexStart = i;
      while (i < n && _hexNibble(_charCodeAt(str, i)) >= 0) i++;
      var span = i - hexStart;
      if (span === 0 || (span & 1) === 1) throw E(code, label + " has a '#' value that is not an even number of hex digits");
      hex = _strSlice(str, hexStart, i);
    } else {
      var valueStart = i, lastWasBareSpace = false;
      for (; i < n; i++) {
        var c = _charCodeAt(str, i);
        if (c === 0x2c || c === 0x2b) break;
        if (c !== 0x5c) {
          if (c === 0x00 || c === 0x22 || c === 0x3b || c === 0x3c || c === 0x3e) {
            throw E(code, label + " has an unescaped character RFC 4514 sec. 3 requires to be escaped");
          }
          if (c === 0x20 && i === valueStart) {
            throw E(code, label + " has an unescaped leading space, which RFC 4514 sec. 3 requires to be escaped");
          }
          lastWasBareSpace = c === 0x20;
        } else {
          lastWasBareSpace = false;
        }
        if (c === 0x5c) {
          i++;
          if (i >= n) throw E(code, label + " ends with a trailing '\\' that escapes nothing");
          var e1 = _charCodeAt(str, i);
          var h1 = _hexNibble(e1);
          if (h1 >= 0) {
            if (i + 1 >= n) throw E(code, label + " has a '\\' hex escape with only one digit");
            var h2 = _hexNibble(_charCodeAt(str, i + 1));
            if (h2 < 0) throw E(code, label + " has a '\\' hex escape whose second digit is not hex");
            _append(pending, h1 * 16 + h2);
            i++;
            continue;
          }
          if (e1 !== 0x20 && e1 !== 0x23 && e1 !== 0x3d && DN_SPECIAL[e1] !== 1) {
            throw E(code, label + " escapes a character RFC 4514 sec. 2.4 does not give a meaning to");
          }
          flushPending();
          value += _charAt(str, i);
          continue;
        }
        flushPending();
        value += _charAt(str, i);
      }
      flushPending();
      if (lastWasBareSpace) {
        throw E(code, label + " has an unescaped trailing space, which RFC 4514 sec. 3 requires to be escaped");
      }
    }
    _append(atvs, { type: type, value: hex === null ? value : null, hex: hex });

    if (i >= n) { _append(rdns, atvs); return rdns; }
    var sep = _charCodeAt(str, i);
    if (sep !== 0x2c && sep !== 0x2b) {
      throw E(code, label + " has a component followed by a character that is not a separator");
    }
    i++;
    if (sep === 0x2b) {
      if (i >= n) throw E(code, label + " ends with a '+' that joins nothing");
    } else {
      _append(rdns, atvs);
      atvs = [];
      if (i >= n) throw E(code, label + " ends with a separator that joins nothing");
      while (i < n && _charCodeAt(str, i) === 0x20) i++;
      if (i >= n) throw E(code, label + " ends with a separator that joins nothing");
    }
  }
}
// @enforced-by behavioral -- the escaping has no rename-proof code shape distinct
function escapeDnValue(v) {
  var s = _String(v), out = "";
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    /** @internal RFC 4514 sec. 2.4 escapes a character as the hex of its UTF-8 octets, so a C1
     *  control U+0080 to U+009F is the two escapes `\C2\HH`. */
    if (c >= 0x80 && isControlCode(c)) out += "\\C2\\" + _toUpperCase(_numToString(c, 16));
    else if (c === 0x09 || isControlCode(c)) out += "\\" + (c < 16 ? "0" : "") + _toUpperCase(_numToString(c, 16));
    else if (DN_SPECIAL[c] === 1) out += "\\" + _charAt(s, i);
    else out += _charAt(s, i);
  }
  if (out.length && _charAt(out, out.length - 1) === " ") out = _strSlice(out, 0, -1) + "\\ ";
  if (_charAt(out, 0) === "#" || _charAt(out, 0) === " ") out = "\\" + out;
  return out;
}

// @enforced-by behavioral -- a shape naming the separator cannot fire, since the walk strips string literals before applying one, and the split has no other form that separates it from the authority scans in this tree; the vectors are the guard, where a local part differing in case alone is a different mailbox and a host part that does is the same one
function emailEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return "not-comparable";
  var ai = _lastIndexOf(a, "@"), bi = _lastIndexOf(b, "@");
  if (ai <= 0 || bi <= 0 || ai === a.length - 1 || bi === b.length - 1) return "not-comparable";
  var aLocal = _strSlice(a, 0, ai), bLocal = _strSlice(b, 0, bi);
  var aHost = _strSlice(a, ai + 1), bHost = _strSlice(b, bi + 1);
  if (!_asciiHost(aHost) || !_asciiHost(bHost)) return "not-comparable";
  if (aLocal !== bLocal) return "no-match";
  return lowerAscii(aHost) === lowerAscii(bHost) ? "match" : "no-match";
}

/** @internal An all-ASCII host, asked of the one place that scans for a byte above 0x7f, with the
 *  non-empty requirement kept here because a host part is not optional and `isAsciiText` answers
 *  `true` of the empty string. */
// @guard-via guard.encoding.isAsciiText
function _asciiHost(h) {
  return h.length > 0 && _isAsciiText(h);
}

// @enforced-by guard-shape-reinlined
// @guard-shape 0x41\s*&&\s*[A-Za-z_$][\w$]*\s*<=\s*0x5[aA]\s*\)\s*\?[^:]*\+\s*(?:32|0x20)\s*\)
function lowerAscii(s) {
  var out = "";
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    out += (c >= 0x41 && c <= 0x5a) ? _fromCharCode(c + 32) : _charAt(s, i);
  }
  return out;
}

function _charTable(chars) {
  var t = _create(null);
  for (var i = 0; i < chars.length; i++) t[_charCodeAt(chars, i)] = true;
  return t;
}

/** @internal The one trailing dot a host name may be written with, removed before it is compared.
 *
 * @enforced-by behavioral -- reading the last character and slicing it off is the shape of any string
 * trim; the guard is the vector that a base written with the dot and a name written without it reach the
 * same verdict, and that a name of one dot alone does not become the empty string */
function stripTrailingDot(s) { return _charAt(s, s.length - 1) === "." ? _strSlice(s, 0, -1) : s; }

/** @internal Whether `s` opens with `scheme` followed by a colon, the scheme compared without
 * regard to ASCII case (RFC 3986 sec. 3.1). `scheme` is given in lower case. */
// @enforced-by behavioral -- a scheme comparison has no rename-proof code shape; the vectors refusing a location under the wrong scheme are the guard
function uriSchemeIs(s, scheme) {
  if (typeof s !== "string" || s.length <= scheme.length) return false;
  if (_charCodeAt(s, scheme.length) !== 0x3a) return false;
  return lowerAscii(_strSlice(s, 0, scheme.length)) === scheme;
}

/** @internal A host name that is not an address, which is the form a URI name constraint is
 * compared by (RFC 5280 sec. 4.2.1.10). The clause holds a URI constraint to "a fully qualified
 * domain name" and names in the same sentence what that excludes: a URI with no authority
 * component, and one whose authority names an IP address. It states no label count, so a single
 * label is a host like any other and `com` constrains a top-level domain. The host is read by its
 * labels rather than by which characters it holds: a character test admits an empty label and a
 * hyphen at a label edge, and the suffix comparison below would then match a base against a name
 * that is not a name.
 *
 * @enforced-by behavioral -- the rule is which strings are host names and which are addresses, which no
 * code shape states; the guard is the vector set driving a dotted-quad, a single label, an empty label and
 * a hyphen at a label edge through a URI name constraint */
function isFqdnHost(host) {
  if (typeof host !== "string") return false;
  var h = stripTrailingDot(host);
  if (!_isHostName(h)) return false;
  if (_ipUtils.endsInANumber(h)) return false;
  return true;
}

var _LDH_ALNUM = _charTable("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
var MAX_LABEL = 63;
var MAX_HOST = 253;
var MAX_LOCAL_PART = 64;

/** @internal One label of a host name (RFC 1034 sec. 3.5, RFC 1123 sec. 2.1): letters, digits and
 * hyphens, with a hyphen at neither edge, and 63 characters at most. */
function _isHostLabel(s, from, to) {
  var n = to - from;
  if (n === 0 || n > MAX_LABEL) return false;
  if (!_LDH_ALNUM[_charCodeAt(s, from)] || !_LDH_ALNUM[_charCodeAt(s, to - 1)]) return false;
  for (var i = from + 1; i < to - 1; i++) {
    var c = _charCodeAt(s, i);
    if (!_LDH_ALNUM[c] && c !== 0x2d) return false;
  }
  return true;
}

/** @internal A host name written as labels separated by dots, carrying no trailing dot: the caller
 * strips the one dot the comparison strips, so a second one is an empty label and is refused. */
function _isHostName(s) {
  if (s.length === 0 || s.length > MAX_HOST) return false;
  var start = 0;
  for (var i = 0; i <= s.length; i++) {
    if (i === s.length || _charCodeAt(s, i) === 0x2e) {
      if (!_isHostLabel(s, start, i)) return false;
      start = i + 1;
    }
  }
  return true;
}

/** @internal A host name written as labels separated by dots (RFC 1034 sec. 3.5, RFC 1123 sec. 2.1),
 * with no trailing dot: the caller strips the one dot a comparison strips, so a second one is an
 * empty label and is refused. */
// @enforced-by behavioral -- an LDH label walk has no rename-proof shape that separates it from any other per-character scan; the vectors refusing an empty label, a hyphen at a label edge and a name past 253 octets are the guard
function isHostName(s) { return typeof s === "string" && _isHostName(s); }

/** @internal Whether a character code can appear in a host name a caller hands the toolkit: a letter,
 * a digit, a hyphen, a dot or an underscore. A percent escape is decoded by WHATWG URL, so
 * `127.0.0.%31` reaches 127.0.0.1, and a colon or a bracket spells an IPv6 address; neither is a
 * host name. */
// @enforced-by behavioral -- a character-class test has no rename-proof shape; the vectors refusing a percent escape, a colon and a bracket in a reference identity and in a TLS servername are the guard
function isHostNameChar(c) { return _LDH_ALNUM[c] === true || c === 0x2d || c === 0x2e || c === 0x5f; }

/** @internal The labels of `s`, in order, with no trailing-dot handling of its own: the caller
 * normalizes the dot through `stripTrailingDot` so both sides of a comparison are normalized by
 * one symbol. A name carrying an empty label yields an empty string at that position, which a
 * label test then refuses, rather than being dropped. */
// @enforced-by behavioral -- splitting on a dot has no rename-proof shape; the vectors counting the labels of a name carrying an empty one are the guard
function hostLabels(s) {
  var out = [], start = 0;
  for (var i = 0; i <= s.length; i++) {
    if (i === s.length || _charCodeAt(s, i) === 0x2e) {
      _append(out, _strSlice(s, start, i));
      start = i + 1;
    }
  }
  return out;
}

function _isAlnumLower(c) { return (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39); }

/** @internal Whether `l` is a well-formed A-label (RFC 5890 sec. 2.3.2.1): the `xn--` prefix
 * followed by groups of lower-case alphanumerics separated by single hyphens, each group non-empty.
 * The label is not decoded, because RFC 5891 sec. 3.1 rule 2 compares a pair of A-labels as
 * case-insensitive ASCII without validating either. */
// @enforced-by behavioral -- an `xn--` prefix scan has no rename-proof shape; the vectors refusing `xn--`, a trailing hyphen and an empty group are the guard
function isXnLabel(l) {
  if (typeof l !== "string") return false;
  var n = l.length;
  if (!(n >= 4 && _charCodeAt(l, 0) === 0x78 && _charCodeAt(l, 1) === 0x6e &&
        _charCodeAt(l, 2) === 0x2d && _charCodeAt(l, 3) === 0x2d)) return false;
  var i = 4, g = 0;
  while (i < n && _isAlnumLower(_charCodeAt(l, i))) { i++; g++; }
  if (g < 1) return false;
  while (i < n) {
    if (_charCodeAt(l, i) !== 0x2d) return false;
    i++;
    var g2 = 0;
    while (i < n && _isAlnumLower(_charCodeAt(l, i))) { i++; g2++; }
    if (g2 < 1) return false;
  }
  return true;
}

var _SCHEME_TABLE = _charTable("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-");

/** @internal The scheme and the host of a URI, read to RFC 3986 sec. 3: the scheme up to its colon,
 * and, when `//` follows that colon, the authority up to the first `/`, `?` or `#`, with userinfo
 * and port removed and an IPv6 literal's brackets stripped. `hasAuthority` is false for a URI
 * written without `//`, which RFC 3986 sec. 3.3 permits and which therefore has no host; a caller
 * that needs a host decides what to do with that rather than being handed a guess. `host` is null
 * when the authority carries none, and `bracketed` says the host arrived inside `[]`, which is the
 * only place an IPv6 literal may appear. Percent-escapes are left as written, so a caller comparing
 * the host decides whether to accept one. `authStart` and `authEnd` bound the authority as written,
 * userinfo and port included, and are equal on a URI that carries none, so a caller reading the rest
 * of the URI reads it from the same walk rather than scanning again. */
// @enforced-by behavioral -- a URI walk has no rename-proof shape that separates it from any other character scan; the vectors reading a scheme, refusing two userinfo separators and stripping a port are the guard
function uriParts(uri) {
  if (typeof uri !== "string") return null;
  var n = uri.length;
  if (n === 0) return null;
  var c0 = _charCodeAt(uri, 0);
  if (!((c0 >= 0x41 && c0 <= 0x5a) || (c0 >= 0x61 && c0 <= 0x7a))) return null;
  var p = 1;
  while (p < n && _SCHEME_TABLE[_charCodeAt(uri, p)]) p += 1;
  if (_charCodeAt(uri, p) !== 0x3a) return null;
  var scheme = _strSlice(uri, 0, p);
  if (_charCodeAt(uri, p + 1) !== 0x2f || _charCodeAt(uri, p + 2) !== 0x2f) {
    return { scheme: scheme, hasAuthority: false, host: null, bracketed: false,
      authStart: p + 1, authEnd: p + 1 };
  }
  p += 3;
  var authStart = p;
  while (p < n) {
    var d = _charCodeAt(uri, p);
    if (d === 0x2f || d === 0x3f || d === 0x23) break;
    p += 1;
  }
  var authority = _strSlice(uri, authStart, p);
  var firstAt = _indexOf(authority, "@");
  if (firstAt !== _lastIndexOf(authority, "@")) return null;
  if (firstAt !== -1) authority = _strSlice(authority, firstAt + 1);
  var host = _strSlice(authority, 0, _portStripIndex(authority));
  if (host === "") {
    return { scheme: scheme, hasAuthority: true, host: null, bracketed: false,
      authStart: authStart, authEnd: p };
  }
  var hn = host.length;
  if (hn >= 2 && _charCodeAt(host, 0) === 0x5b && _charCodeAt(host, hn - 1) === 0x5d) {
    return { scheme: scheme, hasAuthority: true, host: _strSlice(host, 1, hn - 1), bracketed: true,
      authStart: authStart, authEnd: p };
  }
  return { scheme: scheme, hasAuthority: true, host: host, bracketed: false,
    authStart: authStart, authEnd: p };
}

/** @internal Where a `:port` suffix starts, or the length when there is none. RFC 3986 sec. 3.2.3
 * writes `port = *DIGIT`, so a colon with nothing after it is a port too, and leaving that colon on
 * the host would make the authority compare as a name carrying a character no name carries. A
 * bracketed IPv6 literal has colons of its own, so the scan reads digits back from the end and
 * requires the colon immediately before them; the closing bracket is what stops it. */
function _portStripIndex(s) {
  var i = s.length;
  while (i > 0) {
    var c = _charCodeAt(s, i - 1);
    if (c >= 0x30 && c <= 0x39) i -= 1;
    else break;
  }
  return (i > 0 && _charCodeAt(s, i - 1) === 0x3a) ? i - 1 : s.length;
}

var _UNRESERVED_TABLE = _charTable("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~");
var _HEXUP = "0123456789ABCDEF";

/** @internal Percent-encoding normalization (RFC 3986 sec. 6.2.2.2, which RFC 3987 sec. 5.3.2.3
 * carries): a triplet encoding an unreserved character is decoded to that character, and the hex
 * digits of every triplet that remains are written in uppercase. A `%` that does not introduce two
 * hex digits is left as written, since a value this cannot read is one the comparison must not
 * rewrite. */
function _pctNormalize(s) {
  var out = "", i = 0, n = s.length;
  while (i < n) {
    var c = _charCodeAt(s, i);
    if (c !== 0x25 || i + 2 >= n) { out += _charAt(s, i); i += 1; continue; }
    var hi = _hexNibble(_charCodeAt(s, i + 1)), lo = _hexNibble(_charCodeAt(s, i + 2));
    if (hi < 0 || lo < 0) { out += _charAt(s, i); i += 1; continue; }
    var v = hi * 16 + lo;
    out += _UNRESERVED_TABLE[v] ? _fromCharCode(v)
      : "%" + _charAt(_HEXUP, hi) + _charAt(_HEXUP, lo);
    i += 3;
  }
  return out;
}

/** @internal Path segment normalization (RFC 3986 sec. 5.2.4's remove_dot_segments, which RFC 3987
 * sec. 5.3.2.4 carries). The document writes the algorithm as repeated removal from the front of the
 * input and appending to an output buffer; both are done here with an index and a list of the segments
 * kept, because rewriting the remaining input on each step costs a copy of it per segment, and a path
 * of many `a/../` segments then costs time in the square of its length. A certificate can carry a URI
 * of any length the encoding allows, and this runs on one while an operator waits, so the walk reads
 * each character once.
 * A segment is read with the `/` that introduces it, so the kept list holds whole `/segment` units and
 * removing "the last segment" is removing the last of them. A `.` or `..` that opens a relative path
 * takes its following `/` with it, which is what sec. 5.2.4 step 2A does. */
function _removeDotSegments(path) {
  var kept = [], i = 0, n = path.length;
  while (i < n) {
    var lead = _charCodeAt(path, i) === 0x2f;
    if (lead) i += 1;
    var segStart = i;
    while (i < n && _charCodeAt(path, i) !== 0x2f) i += 1;
    var seg = _strSlice(path, segStart, i);
    if (seg === "." || seg === "..") {
      if (!lead) {
        if (i < n) i += 1;
        continue;
      }
      if (seg === ".." && kept.length) kept.length -= 1;
      /** @internal The last segment of the input being `.` or `..` leaves the path ending in a
       * separator, which steps 2B and 2C write as replacing it with `/`. */
      if (i >= n) _append(kept, "/");
      continue;
    }
    _append(kept, lead ? "/" + seg : seg);
  }
  return intrinsic.join(kept, "");
}

/** @internal The port each scheme RFC 5280 sec. 7.4 names leaves out when it is the default one
 * (RFC 3986 sec. 6.2.3). The clause requires scheme-based normalization for exactly these four and
 * says to omit step 5 for any other scheme, so a scheme absent from this table keeps its port. */
var _SCHEME_DEFAULT_PORT = intrinsic.assign(_create(null),
  { http: "80", https: "443", ftp: "21", ldap: "389" });

/** @internal A digit string with its leading zeros removed, and "0" for one that is all zeros, so a
 * port written with them is read as the number RFC 3986 sec. 3.2.3 says it is. */
function _dropLeadingZeros(digits) {
  var i = 0;
  while (i < digits.length - 1 && _charCodeAt(digits, i) === 0x30) i += 1;
  return _strSlice(digits, i);
}

/** @internal A URI prepared for comparison as RFC 5280 sec. 7.4 requires, or null for a value that
 * is not a URI. The clause's step 1 converts an internationalized name to ASCII Compatible Encoding;
 * a `uniformResourceIdentifier` is an IA5String, so a value read out of a certificate is already
 * ASCII and that step has nothing to do, and a caller handing this a non-ASCII string gets it back
 * unconverted rather than guessed at. Step 2 lowercases the scheme and the host, step 3 normalizes
 * percent-encoding, step 4 normalizes path segments, and step 5 drops a default port and writes an
 * empty path as `/` for the four schemes the clause names. Everything else keeps its case, which is
 * what makes the exact match the clause then calls for answer correctly. The steps run in the order
 * the clause numbers them, so a host is lowercased before its percent-encoding is read and a triplet
 * standing for an unreserved character contributes that character's own case. */
function _uriPrepare(uri) {
  var p = uriParts(uri);
  if (p === null) return null;
  var scheme = lowerAscii(p.scheme);
  var rest = _pctNormalize(_strSlice(uri, p.authEnd));
  var authority = "";
  if (p.hasAuthority) {
    var auth = _strSlice(uri, p.authStart, p.authEnd);
    var at = _lastIndexOf(auth, "@");
    var userinfo = at === -1 ? "" : _pctNormalize(_strSlice(auth, 0, at + 1));
    var hostPort = _strSlice(auth, at + 1);
    var cut = _portStripIndex(hostPort);
    var host = _pctNormalize(lowerAscii(_strSlice(hostPort, 0, cut)));
    var port = _strSlice(hostPort, cut);
    /** @internal RFC 3986 sec. 6.2.3, which step 5 runs for the four schemes the clause names: an
     * explicit `:port` whose port is empty, or is that scheme's default, is the same URI as one
     * written without it. sec. 3.2.3 writes `port = *DIGIT`, so the port is a number and `:080` on
     * http is the default one; the digits are read as a number rather than compared as text, which is
     * what the clause's own purpose, reducing false negatives, asks for. A scheme the clause does not
     * name keeps the port as written, since step 5 is omitted for it, and no step removes a trailing
     * dot from a host, so one is kept too. */
    if (_hasOwn(_SCHEME_DEFAULT_PORT, scheme) &&
      (port === ":" || _dropLeadingZeros(_strSlice(port, 1)) === _SCHEME_DEFAULT_PORT[scheme])) {
      port = "";
    }
    authority = "//" + userinfo + host + port;
  }
  var pathEnd = rest.length;
  for (var i = 0; i < rest.length; i++) {
    var c = _charCodeAt(rest, i);
    if (c === 0x3f || c === 0x23) { pathEnd = i; break; }
  }
  var path = _removeDotSegments(_strSlice(rest, 0, pathEnd));
  if (path === "" && p.hasAuthority && _hasOwn(_SCHEME_DEFAULT_PORT, scheme)) path = "/";
  return scheme + ":" + authority + path + _strSlice(rest, pathEnd);
}

/** @internal The normal form `uriEqual` compares a URI in, or null for a value that is not a URI: two
 *  URIs name the same resource exactly when their normal forms are equal, so a caller that keys a
 *  table by URI keys it by this.
 *
 * @enforced-by behavioral -- a wrapper over the preparation `uriEqual` reads; the vectors that drive
 * each normalization step through a caller's duplicate check are the guard */
function uriNormalForm(uri) { return typeof uri === "string" ? _uriPrepare(uri) : null; }

/** @internal Whether two URIs name the same resource, under the preparation RFC 5280 sec. 7.4
 * requires before the "case-sensitive exact match" it then calls for. Folding case over the whole
 * value instead reads two URIs differing only in a path or a userinfo as one name, and comparing the
 * values as written reads two differing only in the case of a scheme or a host as two. Returns
 * "not-comparable" for a value that is not a URI, which leaves the caller to say that rather than
 * report a verdict this did not reach. */
// @enforced-by behavioral -- the preparation is five character scans with no shape that separates it from any other; the vectors driving each step, and the pair that differs only in a path, are the guard
function uriEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return "not-comparable";
  var pa = _uriPrepare(a), pb = _uriPrepare(b);
  if (pa === null || pb === null) return "not-comparable";
  return pa === pb ? "match" : "no-match";
}

/** @internal Whether two dNSName values name the same host. RFC 4343 makes DNS comparison
 * case-insensitive, and RFC 5280 sec. 4.2.1.6 puts a dNSName in the preferred name syntax, so the value
 * is ASCII and folding its case is the whole comparison. A value carrying a byte above 0x7f is not that
 * syntax and is "not-comparable" rather than compared as written.
 *
 * Case is the only thing folded. A trailing dot is a different encoded value and stays one here, unlike in
 * the name-constraint readers, where `stripTrailingDot` removes the dot an operator writes a base with:
 * this compares what two artifacts encode, and folding the dot would report a match their bytes do not
 * support.
 *
 * @enforced-by behavioral -- the case fold is `lowerAscii`, whose own shape detector catches a re-inlined
 * 0x41..0x5a arithmetic anywhere in lib/; what this adds is applying it to a whole dNSName, which no shape
 * separates from any other string comparison, and the guard is the pair differing only in case that
 * matches beside the pair differing in a label that does not */
function dnsNameEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return "not-comparable";
  if (!_asciiHost(a) || !_asciiHost(b)) return "not-comparable";
  return lowerAscii(a) === lowerAscii(b) ? "match" : "no-match";
}

/** @internal Whether two decoded GeneralName entries name the same thing, each form under its own rule.
 * Takes the entries `pki.schema.x509.decodeExtensions` puts in a subjectAltName's `names`, keyed by the
 * context tag number RFC 5280 sec. 4.2.1.6 assigns the form.
 *
 * Rendering every form to a string and comparing the renderings reads two names as different that name
 * one entity, and two as the same that do not. A dNSName is case-insensitive, an rfc822Name is
 * case-insensitive in its host and case-sensitive in its local part, a URI needs the sec. 7.4 preparation
 * before an exact match, a directoryName needs the sec. 7.1 attribute-by-attribute comparison, and an
 * iPAddress is bytes. Comparing renderings answers all five the same way, so `EXAMPLE.com` and
 * `example.com` read as two hosts while a re-encoded but equivalent DN reads as two names.
 *
 * Returns "match", "no-match", or "not-comparable" for a form whose values this cannot hold to its rule,
 * which the caller reports rather than resolving either way. A form with no comparison rule of its own,
 * including otherName, compares by its encoded bytes: two such entries are equal when they are the same
 * bytes and otherwise unequal, which is the only verdict available without knowing the form's semantics.
 *
 * `E`, `code` and `label` are the caller's, for the directoryName arm, which holds a malformed rdns
 * sequence to the caller's own domain.
 *
 * @enforced-by behavioral -- a switch over GeneralName tag numbers is the shape of every reader of the
 * type, so a pattern matching it cannot tell a comparison from a decode; the guard is the matrix of
 * thirteen vectors, one pair per form in each direction, where the pair differing only where its rule folds
 * MATCHES and the pair differing where its rule is exact does NOT. A single arm would pass for a
 * comparison that folded case everywhere, which is the opposite defect.
 */
function generalNameEqual(a, b, E, code, label) {
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return "not-comparable";
  /** @internal Each member is read ONCE, and the tag, the dispatch and every comparison below ask the
   *  local. Read again per arm, the tag that was MATCHED need not be the tag that was DISPATCHED on: a
   *  getter reporting 8 to the equality test and 2 to the switch had two otherName values compared under
   *  the case-insensitive dNSName rule, which is looser than the rule their own tag names. The same
   *  shape sat on `value` and `bytes` in four arms, where the form check and the comparison were two
   *  reads: the check saw a Buffer and the comparison got whatever answered next. This verb decides
   *  whether a name matches a name constraint, so a match it reports is a subtree a certificate is
   *  allowed to speak for. */
  var tagA = a.tagNumber, tagB = b.tagNumber;
  if (tagA !== tagB) return "no-match";
  var valueA = a.value, valueB = b.value;
  switch (tagA) {
    case 1: return emailEqual(valueA, valueB);
    case 2: return dnsNameEqual(valueA, valueB);
    case 4: {
      var ra = valueA == null ? undefined : valueA.rdns;
      var rb = valueB == null ? undefined : valueB.rdns;
      if (!_isArray(ra) || !_isArray(rb)) return "not-comparable";
      return dnEqual(ra, rb, E, code, label) ? "match" : "no-match";
    }
    case 6: return uriEqual(valueA, valueB);
    case 7:
      if (!_isBuffer(valueA) || !_isBuffer(valueB)) return "not-comparable";
      return _bufferEquals(valueA, valueB) ? "match" : "no-match";
    case 8:
      if (typeof valueA !== "string" || typeof valueB !== "string") return "not-comparable";
      return valueA === valueB ? "match" : "no-match";
    default: {
      var bytesA = a.bytes, bytesB = b.bytes;
      if (!_isBuffer(bytesA) || !_isBuffer(bytesB)) return "not-comparable";
      return _bufferEquals(bytesA, bytesB) ? "match" : "no-match";
    }
  }
}

var _ATEXT_TABLE = _charTable("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-/=?^_`{|}~");

/** @internal A quoted local part (RFC 5321 sec. 4.1.2 Quoted-string): printable ASCII between
 * quotes, where a backslash escapes the character after it. */
function _isQuotedLocal(s) {
  var n = s.length;
  if (n < 2 || _charCodeAt(s, n - 1) !== 0x22) return false;
  for (var i = 1; i < n - 1; i++) {
    var c = _charCodeAt(s, i);
    if (c === 0x5c) {
      i += 1;
      if (i >= n - 1) return false;
      var e = _charCodeAt(s, i);
      if (e < 0x20 || e > 0x7e) return false;
      continue;
    }
    if (c < 0x20 || c > 0x7e || c === 0x22) return false;
  }
  return true;
}

/** @internal The local part of a mailbox (RFC 5321 sec. 4.1.2): either a quoted string, or atoms
 * separated by dots, which is the form a certificate's mailbox is compared against. */
function _isMailboxLocal(s) {
  if (s.length === 0 || s.length > MAX_LOCAL_PART) return false;
  if (_charCodeAt(s, 0) === 0x22) return _isQuotedLocal(s);
  var pieceLen = 0;
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    if (c === 0x2e) {
      if (pieceLen === 0) return false;
      pieceLen = 0;
      continue;
    }
    if (!_ATEXT_TABLE[c]) return false;
    pieceLen += 1;
  }
  return pieceLen > 0;
}

var _IPV6_TAG = "ipv6:";
/** @internal An address literal (RFC 5321 sec. 4.1.3), the other form a mailbox may name its domain
 * in: an IPv4 address in brackets, or an IPv6 address behind the tag that introduces one. The
 * comparison holds a mailbox constraint's domain to an exact match, so a literal is a domain it can
 * reach a verdict on. */
function _isAddressLiteral(s) {
  var n = s.length;
  if (n < 3 || _charCodeAt(s, 0) !== 0x5b || _charCodeAt(s, n - 1) !== 0x5d) return false;
  var inner = _strSlice(s, 1, n - 1);
  if (_toLowerCase(_strSlice(inner, 0, _IPV6_TAG.length)) === _IPV6_TAG) {
    return _expandIpv6Hex(_strSlice(inner, _IPV6_TAG.length)) !== null;
  }
  return _isIPv4(inner);
}

/** @internal The two halves of a mailbox, `null` when it carries no separator and the string
 * "ambiguous" when it carries more than one. This is the split the rfc822Name comparison runs, so a
 * constraint the comparison cannot separate is one this answers the same way.
 *
 * @enforced-by behavioral -- splitting on a separator has no shape distinct from any other split; the
 * guard is the vector that an address carrying two at-signs answers "ambiguous" rather than splitting on
 * one of them, which is what a boundary using `indexOf` alone would do */
function splitMailbox(addr) {
  var first = _indexOf(addr, "@");
  if (first === -1) return null;
  if (first !== _lastIndexOf(addr, "@")) return "ambiguous";
  return [_strSlice(addr, 0, first), _strSlice(addr, first + 1)];
}

/** @internal A host name, optionally written as a subtree with a leading dot, and with the one
 * trailing dot the comparison strips. */
function _hostConstraintBody(s) {
  var h = stripTrailingDot(s);
  return _charAt(h, 0) === "." ? _strSlice(h, 1) : h;
}

/** @internal A label with nothing in it, which is what makes a subtree base unmatchable. The
 * comparisons in lib/path-validate.js compare a base against a name by suffix, so a base carrying an
 * empty label asks for a name carrying one, and a name that carries one is not a name. */
function _hasEmptyLabel(s) {
  if (s.length === 0) return true;
  if (_charAt(s, 0) === "." || _charAt(s, s.length - 1) === ".") return true;
  return _indexOf(s, "..") !== -1;
}

/** @internal Whether the comparison can read a constraint base at all, which is a narrower question
 * than whether a caller may state one. The door holds a caller to a well-formed host name; the
 * comparison asks only whether an empty label leaves the base matching no name, and answers such a
 * base with no verdict rather than with no match, since an excluded subtree that matches nothing
 * excludes nothing. The two differ in both directions. A label carrying an underscore or edged with a
 * hyphen is not a host name the door accepts, and the suffix comparison still applies it to exactly
 * the names it names, so it stays enforced. The reduction here is the comparison's own, so the two
 * cannot part company over a base like "..", whose body is empty only once a leading dot the
 * comparison keeps has been taken off.
 *
 * The rule follows the comparison's own branches rather than the tag alone, since one tag can be
 * compared two ways. An rfc822Name base carrying an at-sign is matched exactly and is read as a
 * mailbox; one without an at-sign constrains the host and is read as a subtree, as a dNSName base is.
 *
 * A base that reduces to nothing is read by tag, because the comparisons do not agree on it. For
 * dNSName it names the root of the namespace and `hostConstraintMatch` matches every name, so it is
 * readable. For rfc822Name the same reduction leaves no domain to compare and `emailMatch` matches no
 * mailbox, and for uniformResourceIdentifier `uriMatch` reads no host, so both are unreadable.
 * @enforced-by behavioral -- the rule has no rename-proof code shape, and the RED vectors in
 * path-validate.test.js driving a CA's own nameConstraints extension are the guard. */
function constraintBaseUnreadable(tag, base) {
  if (typeof base !== "string") return true;
  /** @internal A base carrying an at-sign names one mailbox, and `emailMatch` compares it to a name
   * exactly, local part and domain alike, rather than as a subtree. Each half is therefore read on
   * its own terms: the local part by the RFC 5321 sec. 4.1.2 Dot-string or Quoted-string rule, which
   * admits an underscore and refuses an empty atom, and the domain by the empty-label rule. A
   * bracketed address literal carries no empty label in either accepted form, so the domain rule
   * passes it through to the comparison, which reads it whole. */
  if (tag === 1 && _lastIndexOf(base, "@") !== -1) {
    var mb = splitMailbox(base);
    if (mb === null || mb === "ambiguous") return true;
    if (!_isMailboxLocal(mb[0])) return true;
    return _hasEmptyLabel(stripTrailingDot(mb[1]));
  }
  var body = stripTrailingDot(base);
  if (body === "") return tag !== 2;
  if (_charAt(body, 0) === ".") body = _strSlice(body, 1);
  return _hasEmptyLabel(body);
}

/** @internal Why a name-constraint base cannot be enforced, or null when it can. A base outside the
 * form its tag names is not a narrower namespace: an empty dNSName base matches every name, and a
 * base holding characters no host name can hold matches none, so the same value that reads as a
 * restriction either lifts one or applies to nothing. The comparisons this mirrors are in
 * lib/path-validate.js, and a base refused here is one they would answer with no verdict.
 *
 * @enforced-by behavioral -- a per-tag switch over name forms is the shape of every GeneralName reader in
 * the toolkit, so no pattern tells a refusal from a decode; the guard is the vector set proving each tag's
 * unenforceable base is refused where an anchor is built, an empty dNSName base among them */
function constraintBaseRefusal(tag, base) {
  if (typeof base !== "string") return "must be a string for tag " + tag;
  if (tag === 1) {
    var mb = splitMailbox(base);
    if (mb === null) {
      if (_isAddressLiteral(base)) return null;
      return _isHostName(_hostConstraintBody(base)) ? null
        : "must be a mailbox, a host name, or a host name written as a subtree with a leading dot";
    }
    if (mb === "ambiguous") {
      return "carries more than one at-sign, so the comparison cannot tell which one separates the mailbox";
    }
    if (!_isMailboxLocal(mb[0])) return "must carry the local part of a mailbox before its at-sign";
    if (_isAddressLiteral(mb[1])) return null;
    return _isHostName(stripTrailingDot(mb[1])) ? null
      : "must end in the host name or bracketed address literal of a mailbox";
  }
  if (tag === 2) {
    return _isHostName(_hostConstraintBody(base)) ? null
      : "must be a host name, optionally written as a subtree with a leading dot";
  }
  /** @internal RFC 5280 sec. 4.2.1.10 says of a URI constraint: "The constraint MUST be specified as
   * a fully qualified domain name and MAY specify a host or a domain", and the same sentence names
   * what that excludes: a URI with no authority component, and one whose authority names an IP
   * address. Its dNSName paragraph states no such requirement, so an address is a valid dNSName base
   * and is not a valid URI base. Neither paragraph states a label count. A caller meets this rule at
   * the door, whether through `pki.trust.anchor` or through the validator's subtree seeds. A base a
   * certificate carries in its own extension never reaches a door, and `uriMatch` holds it to the
   * same `isFqdnHost` this calls, so the door and the comparison cannot answer differently. */
  if (tag === 6) {
    /** @internal Only the leading dot comes off here. `isFqdnHost` takes a host as a URI carries
     * it and strips the one trailing dot that makes a name absolute, so stripping it here too
     * would let a base ending in two dots through as one ending in none. */
    var uriBody = _toLowerCase(base);
    if (_charAt(uriBody, 0) === ".") uriBody = _strSlice(uriBody, 1);
    if (isFqdnHost(uriBody)) return null;
    return _ipUtils.endsInANumber(uriBody)
      ? "must be a domain name rather than an address, RFC 5280 sec. 4.2.1.10 naming an address in a URI's authority as what a URI constraint cannot be compared against"
      : "must be a domain name, which RFC 5280 sec. 4.2.1.10 requires of a URI constraint, optionally written as a subtree with a leading dot";
  }
  return null;
}

var _ATV_KEYS = ["type", "value", "name"];

/** @internal A distinguished name a caller supplied, copied into fresh plain objects by reading
 * descriptors only. A Proxy answers its own reads and an accessor runs caller code, so either one
 * at any level is refused before anything is copied: a name that decides what it says while it is
 * being read can show a narrow value to a check and a wide one to the use, and where the name is a
 * namespace restriction that is the difference between a certificate being refused and admitted.
 *
 * @enforced-by behavioral -- `getOwnPropertyDescriptor` is read legitimately across lib/, so a shape built
 * on it would fire on every honest reader; the guard is the vector set handing an anchor builder a name
 * whose attribute is an accessor, one inheriting from a Proxy, and one carrying an index hole, each refused
 * before a value is copied */
function copyDnRdns(rdns, E, code, who) {
  assertPlainDnRdns(rdns, E, code, who);
  /** @internal A name of no relative names is a prefix of every name, so as a constraint it reaches
   * the same verdict on all of them. */
  if (rdns.length === 0) throw E(code, who + " must name at least one relative distinguished name");
  var out = [];
  for (var i = 0; i < rdns.length; i++) {
    var rd = intrinsic.getOwnPropertyDescriptor(rdns, i);
    if (rd === undefined) throw E(code, who + " index " + i + " is a hole or is inherited; every entry must be its own");
    var rdn = rd.value;
    if (!_isArray(rdn)) throw E(code, who + "[" + i + "] must be an array of attributes");
    if (rdn.length === 0) throw E(code, who + "[" + i + "] must carry at least one attribute");
    var rdnOut = [];
    for (var j = 0; j < rdn.length; j++) {
      var ad = intrinsic.getOwnPropertyDescriptor(rdn, j);
      if (ad === undefined) throw E(code, who + "[" + i + "] index " + j + " is a hole or is inherited; every entry must be its own");
      var atv = ad.value;
      if (atv === null || typeof atv !== "object") throw E(code, who + "[" + i + "][" + j + "] must be an attribute object carrying a type and a value");
      var atvOut = {};
      for (var k = 0; k < _ATV_KEYS.length; k++) {
        var fd = intrinsic.getOwnPropertyDescriptor(atv, _ATV_KEYS[k]);
        if (fd === undefined) continue;
        intrinsic.defineProperty(atvOut, _ATV_KEYS[k], { value: fd.value, enumerable: true, configurable: true, writable: true });
      }
      if (!_hasOwn(atvOut, "type") || !_hasOwn(atvOut, "value")) {
        throw E(code, who + "[" + i + "][" + j + "] must carry its type and value as own data properties");
      }
      /** @internal Every attribute a certificate's name is compared against is a string compared to
       * a string, so an attribute holding anything else is equal to nothing it will ever meet, and
       * NaN is not even equal to itself. A name built out of those is not a narrower namespace. */
      _assertCanonicalOid(atvOut.type, E, code, who + "[" + i + "][" + j + "].type");
      if (typeof atvOut.value !== "string") {
        throw E(code, who + "[" + i + "][" + j + "].value must be a string, the form a name is compared in");
      }
      assertNoControlBytes(atvOut.value, E, code, who + "[" + i + "][" + j + "].value");
      _append(rdnOut, atvOut);
    }
    _append(out, rdnOut);
  }
  return out;
}

/** @internal The shape check the copy above relies on. */
function assertPlainDnRdns(rdns, E, code, who) {
  if (intrinsic.types.isProxy(rdns)) throw E(code, who + " must be a plain array, not a Proxy");
  /** @internal An ARRAY, and its count narrowed where it is taken. The Proxy refusal above covers a
   * Proxy; a plain object carrying a `length` GETTER is neither a Proxy nor an array, and it answered
   * one count to this validation pass and another to the copy that follows, so the two passes covered
   * different elements and the copy carried what was never checked. */
  if (!_isArray(rdns)) throw E(code, who + " must be an array of relative distinguished names");
  var n = guardList.countCapped(rdns, "assertPlainDnRdns", E, code, who);
  for (var i = 0; i < n; i++) {
    var rd = intrinsic.getOwnPropertyDescriptor(rdns, i);
    if (rd === undefined) continue;
    if (!_hasOwn(rd, "value")) throw E(code, who + " entry " + i + " must be a data property, not an accessor");
    var rdn = rd.value;
    if (!_isArray(rdn)) continue;
    if (intrinsic.types.isProxy(rdn)) throw E(code, who + "[" + i + "] must be a plain array, not a Proxy");
    for (var j = 0; j < rdn.length; j++) {
      var ad = intrinsic.getOwnPropertyDescriptor(rdn, j);
      if (ad === undefined) continue;
      if (!_hasOwn(ad, "value")) throw E(code, who + "[" + i + "] entry " + j + " must be a data property, not an accessor");
      var atv = ad.value;
      if (atv === null || typeof atv !== "object") continue;
      if (intrinsic.types.isProxy(atv)) throw E(code, who + "[" + i + "][" + j + "] must not be a Proxy");
      if (_isArray(atv)) throw E(code, who + "[" + i + "][" + j + "] must be an attribute object, not an array");
      for (var k = 0; k < _ATV_KEYS.length; k++) {
        var fd = intrinsic.getOwnPropertyDescriptor(atv, _ATV_KEYS[k]);
        if (fd !== undefined && !_hasOwn(fd, "value")) {
          throw E(code, who + "[" + i + "][" + j + "]." + _ATV_KEYS[k] + " must be a data property, not an accessor");
        }
      }
    }
  }
}

/** @internal The `rdns` of a directoryName base, captured the same way. An inherited Proxy answers
 * `in` through its has trap, which is caller code running inside a read meant to be getter-free, so
 * the prototype chain is walked before the property is asked for at all. Returns undefined when the
 * base carries no rdns array, which the caller reads as "not a directoryName base".
 *
 * @enforced-by behavioral -- walking a prototype chain before a read has no shape distinct from any other
 * chain walk; the guard is the vector that a base inheriting from a Proxy is refused rather than having its
 * has trap answer the `in` test, which is the read this ordering exists to keep getter-free */
function capturedRdns(base, E, code, who) {
  if (intrinsic.types.isProxy(base)) throw E(code, who + " must not be a Proxy");
  var baseProto = intrinsic.getPrototypeOf(base);
  while (baseProto !== null) {
    if (intrinsic.types.isProxy(baseProto)) throw E(code, who + " must not inherit from a Proxy");
    baseProto = intrinsic.getPrototypeOf(baseProto);
  }
  var d = intrinsic.getOwnPropertyDescriptor(base, "rdns");
  if (d === undefined) {
    if ("rdns" in base) throw E(code, who + " rdns must be an own data property, not inherited");
    return undefined;
  }
  if (!_hasOwn(d, "value")) throw E(code, who + " rdns must be a data property, not an accessor");
  if (!_isArray(d.value)) return undefined;
  return copyDnRdns(d.value, E, code, who + " rdns");
}

module.exports = intrinsic.freeze({
  capturedRdns: capturedRdns, copyDnRdns: copyDnRdns,
  isControlCode: isControlCode, assertNoControlBytes: assertNoControlBytes, assertPrintableIa5: assertPrintableIa5,
  assertIssuableName: assertIssuableName, assertIssuableGeneralName: assertIssuableGeneralName,
  assertIssuableRdn: assertIssuableRdn, assertIssuableIa5: assertIssuableIa5,
  assertControlFreeStrings: assertControlFreeStrings,
  dnEqual: dnEqual, rdnEqual: rdnEqual, emailEqual: emailEqual, dpnCorresponds: dpnCorresponds,
  escapeControlBytes: escapeControlBytes, escapeDnValue: escapeDnValue, parseDnString: parseDnString,
  opensAsDnString: opensAsDnString,
  isAttributeDescriptor: isAttributeDescriptor,
  lowerAscii: lowerAscii, uriSchemeIs: uriSchemeIs,
  stripTrailingDot: stripTrailingDot, isFqdnHost: isFqdnHost, splitMailbox: splitMailbox,
  isHostName: isHostName, isHostNameChar: isHostNameChar, hostLabels: hostLabels, isXnLabel: isXnLabel, uriParts: uriParts,
  uriEqual: uriEqual, uriNormalForm: uriNormalForm, dnsNameEqual: dnsNameEqual, generalNameEqual: generalNameEqual,
  constraintBaseRefusal: constraintBaseRefusal,
  constraintBaseUnreadable: constraintBaseUnreadable,
});
