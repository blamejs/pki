// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Differential oracle: pki.schema.x509.parse against the node:crypto X509Certificate getters.
 *
 * `compare(der, opts)` reads one certificate with both readers and returns
 *
 *   { verdict, finding, divergences, witness, compared, code, causeCode, der, getterThrows,
 *     unexplainedGetter, getterOnly, nodeError }
 *
 * Verdicts:
 *
 *   AGREE  both readers accept and every compared field is equal.
 *   D1     both readers accept and a compared field differs. Always a finding.
 *   N1     Node accepts and the toolkit refuses. Expected when the strict-DER walker records a
 *          violation of a rule the toolkit's DER-family code names (DER_CODE_CLAUSES), or when the
 *          code is in PROFILE and its witness holds. Otherwise a finding.
 *   N2     both accept and a Node getter throws. Expected when GETTER_WITNESS explains the throw;
 *          the fields that getter covers are not compared.
 *   N3     Node refuses and the toolkit accepts. Expected when an AttributeValue in the issuer or
 *          subject has a tag outside OpenSSL's B_ASN1_PRINTABLE mask. Otherwise a finding.
 *   W1     the toolkit accepts an input the strict-DER walker rejects. The fields are still
 *          compared against Node when Node accepts. Always a finding.
 *   R      both refuse.
 *   SKIP   the input does not start with a SEQUENCE identifier (PEM text included).
 *
 * A Node getter that throws with no GETTER_WITNESS for the throw makes the result a finding
 * whatever the verdict, with `unexplainedGetter` set because it may be a Node defect.
 * `getterOnly` is set when that throw is the only reason the result is a finding.
 *
 * Every witness is computed from the input bytes through the walker below, or from Node's
 * snapshot, and never from the toolkit's output. The walker is a separate strict-DER reader: it
 * does not call the toolkit's codec, so the verdict does not share the code's assumptions.
 *
 * `opts.parse` replaces pki.schema.x509.parse and `opts.X509Certificate` replaces the Node
 * constructor; the vectors in x509-node-oracle.test.js use both to prove each class fires.
 *
 * Normative sources: X.690 (02/2021) 8.1, 8.3.2, 8.19.2, 10.1, 10.2, 11.1, 11.2.1, 11.6;
 * X.680 (02/2021) Tables 8, 9, 10; RFC 5280 sec. 4.1, 4.1.1.2, 4.1.2.1, 4.1.2.4, 4.1.2.5,
 * 4.1.2.5.2, 4.1.2.8, 4.1.2.9, 4.2; RFC 3279 sec. 2.2.2, 2.2.3; RFC 5758 sec. 3.1, 3.2;
 * RFC 8410 sec. 3; RFC 8702 sec. 2, 3.2; RFC 9881 sec. 3; RFC 9909 sec. 4, 6; RFC 9935 sec. 3;
 * OpenSSL 3.5.4 crypto/x509/x_name.c (X509_NAME_ENTRY value ASN1_PRINTABLE) and
 * crypto/asn1/tasn_dec.c (tag2bit).
 */

var nodeCrypto = require("node:crypto");
var isUtf8 = require("node:buffer").isUtf8;
var pki = require("../../index.js");
var pkix = require("../../lib/schema-pkix.js");

// The getters added to X509Certificate in Node.js 26.14.0.
var GETTERS = ["version", "tbs", "signature", "issuerName", "subjectName", "extensions"];
// Every Node property the oracle reads, each read exactly once into the snapshot.
var SNAPSHOT = GETTERS.concat(["serialNumber", "validFromDate", "validToDate"]);

function _findGetter(proto, name) {
  for (var o = proto; o; o = Object.getPrototypeOf(o)) {
    var d = Object.getOwnPropertyDescriptor(o, name);
    if (d) return typeof d.get === "function" ? d.get : null;
  }
  return null;
}

function assertGetters(Ctor) {
  var C = arguments.length === 0 || Ctor === undefined ? nodeCrypto.X509Certificate : Ctor;
  var proto = typeof C === "function" ? C.prototype : null;
  var missing = GETTERS.filter(function (g) { return !proto || _findGetter(proto, g) === null; });
  if (missing.length) {
    throw new Error("x509-node-oracle needs the X509Certificate getters added in Node.js 26.14.0 " +
      "(running " + process.version + "); missing: " + missing.join(", "));
  }
  return C;
}

// ---- the independent strict-DER walker ----

var CLAUSE = {
  STRUCTURE: "X.690 8.1",
  LENGTH: "X.690 10.1",
  CONSTRUCTED_STRING: "X.690 10.2",
  BOOLEAN: "X.690 11.1",
  BIT_PADDING: "X.690 11.2.1",
  SET_ORDER: "X.690 11.6",
  INTEGER: "X.690 8.3.2",
  OID: "X.690 8.19.2",
  TRAILING: "trailing-bytes",
  CAP: "cap",
};
var MAX_DEPTH = 64;
var MAX_NODES = 1 << 16;
var MAX_LENGTH_OCTETS = 4;
var MAX_TAG_OCTETS = 4;

// Universal types whose DER encoding is primitive: the string types (X.690 10.2, with UTCTime,
// GeneralizedTime and ObjectDescriptor defined on VisibleString / GraphicString by X.680), and the
// types X.690 8 requires to be primitive in every encoding.
var STRING_TAGS = { 3: 1, 4: 1, 7: 1, 12: 1, 18: 1, 19: 1, 20: 1, 21: 1, 22: 1, 23: 1, 24: 1, 25: 1, 26: 1, 27: 1, 28: 1, 30: 1 };
// X.690 8.2.1, 8.3.1, 8.4, 8.5.1, 8.8.1, 8.19.1, 8.20.1, 8.21.1, 8.22.1 and 8.26.1.1-8.26.5.1:
// BOOLEAN, INTEGER, NULL, OBJECT IDENTIFIER, REAL, ENUMERATED, RELATIVE-OID, TIME, DATE,
// TIME-OF-DAY, DATE-TIME, DURATION and the two OID-IRI types.
var PRIMITIVE_ONLY = { 1: 1, 2: 1, 5: 1, 6: 1, 9: 1, 10: 1, 13: 1, 14: 1, 31: 1, 32: 1, 33: 1, 34: 1, 35: 1, 36: 1 };
// SEQUENCE and SET (X.690 8.9.1, 8.11.1), and EMBEDDED PDV, EXTERNAL and CHARACTER STRING, whose
// encodings are the BER encoding of a SEQUENCE type (X.690 8.17.1, 8.18.1, 8.24.1).
var CONSTRUCTED_ONLY = { 8: 1, 11: 1, 16: 1, 17: 1, 29: 1 };

function DerReject(clause, detail, at) {
  this.clause = clause;
  this.detail = detail;
  this.at = at;
}

// A content-level violation: the TLV structure is still readable, so the walk records every such
// violation and continues, leaving a tree the witnesses can read. A structural violation
// (truncation, indefinite length, the depth, node or tag-number cap) throws, because no tree can be
// built past it. The node cap bounds the list: each node records at most five violations.
function _soft(state, clause, detail, at) {
  state.all.push(new DerReject(clause, detail, at));
}

function _violationsOut(list) {
  return list.map(function (v) { return { clause: v.clause, detail: v.detail, at: v.at }; });
}

function _checkUniversalPrimitive(buf, node, at, state) {
  var c = buf.subarray(node.contentStart, node.end);
  switch (node.tag) {
    case 1:
      if (c.length !== 1) _soft(state, CLAUSE.STRUCTURE, "BOOLEAN content is not one octet (X.690 8.2.1)", at);
      else if (c[0] !== 0x00 && c[0] !== 0xff) _soft(state, CLAUSE.BOOLEAN, "BOOLEAN TRUE is not 0xff", at);
      return;
    case 2:
    case 10:
      if (c.length === 0) _soft(state, CLAUSE.STRUCTURE, "INTEGER with no content octets (X.690 8.3.1)", at);
      else if (c.length > 1 && ((c[0] === 0x00 && (c[1] & 0x80) === 0) || (c[0] === 0xff && (c[1] & 0x80) !== 0))) {
        _soft(state, CLAUSE.INTEGER, "INTEGER is not in its minimal form", at);
      }
      return;
    case 3:
      if (c.length === 0) _soft(state, CLAUSE.STRUCTURE, "BIT STRING with no unused-bits octet (X.690 8.6.2)", at);
      else if (c[0] > 7) _soft(state, CLAUSE.STRUCTURE, "BIT STRING unused-bits octet above 7 (X.690 8.6.2.2)", at);
      else if (c.length === 1 && c[0] !== 0) _soft(state, CLAUSE.STRUCTURE, "empty BIT STRING with unused bits (X.690 8.6.2.3)", at);
      else if (c.length > 1 && (c[c.length - 1] & ((1 << c[0]) - 1)) !== 0) {
        _soft(state, CLAUSE.BIT_PADDING, "BIT STRING padding bits are not zero", at);
      }
      return;
    case 5:
      if (c.length !== 0) _soft(state, CLAUSE.STRUCTURE, "NULL with content octets (X.690 8.8.2)", at);
      return;
    case 6:
    case 13:
      if (c.length === 0) return _soft(state, CLAUSE.STRUCTURE, "object identifier with no content octets (X.690 8.19.1)", at);
      if ((c[c.length - 1] & 0x80) !== 0) return _soft(state, CLAUSE.STRUCTURE, "object identifier ends inside a subidentifier (X.690 8.19.2)", at);
      for (var i = 0; i < c.length; i++) {
        if (c[i] === 0x80 && (i === 0 || (c[i - 1] & 0x80) === 0)) return _soft(state, CLAUSE.OID, "subidentifier led by 0x80", at);
      }
      return;
    default:
      return;
  }
}

function _readNode(buf, pos, limit, depth, at, state) {
  state.nodes += 1;
  if (state.nodes > MAX_NODES) throw new DerReject(CLAUSE.CAP, "more than " + MAX_NODES + " nodes", at);
  if (depth > MAX_DEPTH) throw new DerReject(CLAUSE.CAP, "nesting deeper than " + MAX_DEPTH, at);
  // Every caller passes pos < limit: walkDer refuses an empty input and a constructed node reads
  // its next child only while one octet remains.
  var b0 = buf[pos];
  var p = pos + 1;
  var cls = b0 >> 6;
  var constructed = (b0 & 0x20) !== 0;
  var tag = b0 & 0x1f;
  if (tag === 0x1f) {
    if (p >= limit) throw new DerReject(CLAUSE.STRUCTURE, "truncated high tag number", at);
    if (buf[p] === 0x80) throw new DerReject(CLAUSE.STRUCTURE, "high tag number led by 0x80 (X.690 8.1.2.4.2)", at);
    tag = 0;
    for (var n = 0; ; n++) {
      if (p >= limit) throw new DerReject(CLAUSE.STRUCTURE, "truncated high tag number", at);
      if (n >= MAX_TAG_OCTETS) throw new DerReject(CLAUSE.CAP, "tag number longer than " + MAX_TAG_OCTETS + " octets", at);
      var t = buf[p++];
      tag = tag * 128 + (t & 0x7f);
      if ((t & 0x80) === 0) break;
    }
    if (tag < 31) throw new DerReject(CLAUSE.STRUCTURE, "tag number " + tag + " in the high-tag-number form (X.690 8.1.2.4)", at);
  }
  // The rules decided by the identifier octets alone are recorded before the length octets are
  // read, so a length that stops the walk does not hide them.
  var checkContent = false;
  if (cls === 0) {
    if (tag === 0 || tag === 15 || tag >= 37) _soft(state, CLAUSE.STRUCTURE, "universal tag " + tag + " is reserved (X.680 Table 1)", at);
    else if (constructed && STRING_TAGS[tag]) _soft(state, CLAUSE.CONSTRUCTED_STRING, "constructed encoding of universal type " + tag, at);
    else if (constructed && PRIMITIVE_ONLY[tag]) _soft(state, CLAUSE.STRUCTURE, "constructed encoding of primitive-only universal type " + tag, at);
    else if (!constructed && CONSTRUCTED_ONLY[tag]) {
      _soft(state, CLAUSE.STRUCTURE, "primitive encoding of constructed-only universal type " + tag + " (X.690 8.9.1, 8.11.1, 8.17.1, 8.18.1, 8.24.1)", at);
    }
    else checkContent = !constructed;
  }
  if (p >= limit) throw new DerReject(CLAUSE.STRUCTURE, "truncated length", at);
  var l0 = buf[p++];
  var len;
  if (l0 < 0x80) {
    len = l0;
  } else if (l0 === 0x80) {
    throw new DerReject(CLAUSE.LENGTH, "indefinite length", at);
  } else {
    // A length of more octets than the cap is recorded and still read, so the rules it breaks
    // (truncation, a leading zero, a value past its container) are recorded as well. 0xff is the
    // long form of 127 length octets, so it records the cap before its own rule.
    var nl = l0 & 0x7f;
    if (nl > MAX_LENGTH_OCTETS) _soft(state, CLAUSE.CAP, "length of more than " + MAX_LENGTH_OCTETS + " octets", at);
    if (l0 === 0xff) throw new DerReject(CLAUSE.STRUCTURE, "reserved length octet 0xff (X.690 8.1.3.5)", at);
    if (p + nl > limit) throw new DerReject(CLAUSE.STRUCTURE, "truncated length", at);
    if (buf[p] === 0) _soft(state, CLAUSE.LENGTH, "long-form length with a leading zero octet", at);
    len = 0;
    for (var k = 0; k < nl; k++) len = len * 256 + buf[p++];
    if (len < 128) _soft(state, CLAUSE.LENGTH, "long-form length below 128", at);
  }
  if (len > limit - p) throw new DerReject(CLAUSE.STRUCTURE, "value runs past its container", at);
  var node = { cls: cls, constructed: constructed, tag: tag, start: pos, contentStart: p, end: p + len, children: null };
  if (checkContent) _checkUniversalPrimitive(buf, node, at, state);
  if (constructed) {
    node.children = [];
    var q = node.contentStart;
    while (q < node.end) {
      var child = _readNode(buf, q, node.end, depth + 1, at + "." + node.children.length, state);
      node.children.push(child);
      q = child.end;
    }
    // X.690 11.6 compares the encodings with the shorter padded by zero octets. A complete TLV is
    // never a proper prefix of another (equal identifier and length octets fix the total length),
    // so the padding never decides and a plain octet comparison gives the same order.
    if (cls === 0 && tag === 17) {
      for (var i = 1; i < node.children.length; i++) {
        var prev = buf.subarray(node.children[i - 1].start, node.children[i - 1].end);
        var cur = buf.subarray(node.children[i].start, node.children[i].end);
        if (Buffer.compare(prev, cur) > 0) {
          _soft(state, CLAUSE.SET_ORDER, "SET OF elements are not in ascending order", at + "." + i);
          break;
        }
      }
    }
  }
  return node;
}

// walkDer(bytes) -> { ok: true, root, violations: [] }, or { ok: false, clause, detail, at, root,
// violations } where clause / detail / at name the first violation in walk order, `violations`
// lists every one, and `root` is the tree read past the content-level violations, or null when the
// structure itself is unreadable (the structural violation is then the last in the list).
function walkDer(input) {
  var buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  var state = { nodes: 0, all: [] };
  try {
    if (buf.length === 0) throw new DerReject(CLAUSE.STRUCTURE, "empty input", "0");
    var root = _readNode(buf, 0, buf.length, 0, "0", state);
    if (root.end !== buf.length) {
      _soft(state, CLAUSE.TRAILING, (buf.length - root.end) + " octets after the outermost value", "0");
    }
    var f = state.all[0];
    return f ? { ok: false, clause: f.clause, detail: f.detail, at: f.at, root: root, violations: _violationsOut(state.all) }
      : { ok: true, root: root, violations: [] };
  } catch (e) {
    if (e instanceof DerReject) {
      var all = _violationsOut(state.all.concat([e]));
      return { ok: false, clause: all[0].clause, detail: all[0].detail, at: all[0].at, root: null, violations: all };
    }
    // Not reached: the walk throws only DerReject, and the depth and node caps bound its recursion.
    // Any other throw is a defect in the walker and propagates as one.
    throw e;
  }
}

// ---- reading the walker's tree as a Certificate ----

function _isU(node, tag) { return !!node && node.cls === 0 && node.tag === tag; }
function _isCtx(node, tag) { return !!node && node.cls === 2 && node.tag === tag; }
function _bytes(buf, node) { return buf.subarray(node.start, node.end); }
function _content(buf, node) { return buf.subarray(node.contentStart, node.end); }
// A node's children; a primitive node (including a SEQUENCE the walker read past) has none.
function _kids(node) { return (node && node.children) || []; }
function _isSeq(node) { return _isU(node, 16) && !!node.children; }
function _isSet(node) { return _isU(node, 17) && !!node.children; }

// certView(buf, root) -> the Certificate's fields as walker nodes, or null when the tree does not
// have the Certificate shape (RFC 5280 sec. 4.1).
function certView(buf, root) {
  if (!_isSeq(root) || root.children.length !== 3) return null;
  var tbs = root.children[0];
  if (!_isSeq(tbs) || !_isSeq(root.children[1]) || !_isU(root.children[2], 3)) return null;
  var k = tbs.children;
  var i = 0;
  var v = { tbs: tbs, sigAlg: root.children[1], sigValue: root.children[2], version: null,
    issuerUID: null, subjectUID: null, extensions: null };
  if (_isCtx(k[0], 0) && k[0].constructed) v.version = k[i++];
  if (k.length < i + 6) return null;
  v.serial = k[i++];
  v.signature = k[i++];
  v.issuer = k[i++];
  v.validity = k[i++];
  v.subject = k[i++];
  v.spki = k[i++];
  for (; i < k.length; i++) {
    if (_isCtx(k[i], 1)) v.issuerUID = k[i];
    else if (_isCtx(k[i], 2)) v.subjectUID = k[i];
    else if (_isCtx(k[i], 3)) v.extensions = k[i];
  }
  return v;
}

// The rules a generic walk cannot apply because the type is hidden by an IMPLICIT tag:
// issuerUniqueID [1] and subjectUniqueID [2] are IMPLICIT BIT STRING (RFC 5280 sec. 4.1), so
// X.690 10.2 and the BIT STRING content rules hold for them. Returns every violation.
function _implicitViolations(buf, view) {
  var state = { nodes: 0, all: [] };
  [view.issuerUID, view.subjectUID].forEach(function (n) {
    if (!n) return;
    var at = "0.0." + view.tbs.children.indexOf(n);
    if (n.constructed) _soft(state, CLAUSE.CONSTRUCTED_STRING, "constructed IMPLICIT BIT STRING unique identifier", at);
    else _checkUniversalPrimitive(buf, { tag: 3, contentStart: n.contentStart, end: n.end }, at, state);
  });
  return _violationsOut(state.all);
}

// The encoded version value: 0 when the field is absent (DEFAULT v1), else the INTEGER content,
// or null when the field does not hold a small INTEGER.
function _versionValue(buf, v) {
  if (!v.version) return 0;
  var n = _kids(v.version)[0];
  if (!_isU(n, 2)) return null;
  var c = _content(buf, n);
  return c.length === 1 ? c[0] : null;
}

function _extensionList(v) {
  return v ? _kids(_kids(v.extensions)[0]) : [];
}

// Every AttributeTypeAndValue of one Name: { set, oid, value } walker nodes.
function _atvs(name) {
  var out = [];
  _kids(name).forEach(function (set) {
    _kids(set).forEach(function (atv) {
      if (_isSeq(atv) && atv.children.length === 2) out.push({ set: set, oid: atv.children[0], value: atv.children[1] });
    });
  });
  return out;
}

function _names(v) { return v ? [v.issuer, v.subject] : []; }

function oidText(content) {
  var arcs = [];
  var acc = BigInt(0);
  for (var i = 0; i < content.length; i++) {
    acc = acc * BigInt(128) + BigInt(content[i] & 0x7f);
    if ((content[i] & 0x80) === 0) {
      if (arcs.length === 0) {
        if (acc < BigInt(40)) arcs.push("0", String(acc));
        else if (acc < BigInt(80)) arcs.push("1", String(acc - BigInt(40)));
        else arcs.push("2", String(acc - BigInt(80)));
      } else {
        arcs.push(String(acc));
      }
      acc = BigInt(0);
    }
  }
  return arcs.join(".");
}

function _times(buf, v) {
  if (!v || !_isSeq(v.validity)) return [];
  return v.validity.children.map(function (n) { return { node: n, text: _content(buf, n).toString("latin1") }; });
}

// RFC 5280 sec. 4.1.2.5.1 (UTCTime YYMMDDHHMMSSZ) and 4.1.2.5.2 (GeneralizedTime
// YYYYMMDDHHMMSSZ, no fractional seconds).
function _timeSyntaxOk(t) {
  var n = _isU(t.node, 23) ? 13 : 15;
  if (t.text.length !== n || t.text.charAt(n - 1) !== "Z") return false;
  for (var i = 0; i < n - 1; i++) {
    var c = t.text.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return false;
  }
  return true;
}
function _timeRangeOk(t) {
  var s = _isU(t.node, 23) ? t.text : t.text.slice(2);
  var year = _isU(t.node, 23) ? Number(s.slice(0, 2)) : Number(t.text.slice(0, 4));
  if (_isU(t.node, 23)) year += year < 50 ? 2000 : 1900;
  var mo = Number(s.slice(2, 4));
  var d = Number(s.slice(4, 6));
  var last = new Date(0);
  last.setUTCFullYear(year, mo, 0);
  var dim = last.getUTCDate();
  return mo >= 1 && mo <= 12 && d >= 1 && d <= dim && Number(s.slice(6, 8)) <= 23 &&
    Number(s.slice(8, 10)) <= 59 && Number(s.slice(10, 12)) <= 59;
}
function _timeSyntaxWitness(ctx, tag) {
  var t = _times(ctx.buf, ctx.view);
  for (var i = 0; i < t.length; i++) {
    if (_isU(t[i].node, tag) && !_timeSyntaxOk(t[i])) {
      return tag === 23 ? "RFC 5280 sec. 4.1.2.5.1: UTCTime is not YYMMDDHHMMSSZ"
        : "RFC 5280 sec. 4.1.2.5.2: GeneralizedTime is not YYYYMMDDHHMMSSZ (fractional seconds, an offset, or a non-digit)";
    }
  }
  return null;
}

// ---- witness tables ----

// The algorithms whose AlgorithmIdentifier omits the parameters wherever it appears:
// id-dsa-with-sha1 and ecdsa-with-SHA1 (RFC 3279 sec. 2.2.2, 2.2.3); id-dsa-with-sha224/256
// (RFC 5758 sec. 3.1); ecdsa-with-SHA224/256/384/512 (RFC 5758 sec. 3.2); X25519, X448, Ed25519,
// Ed448 (RFC 8410 sec. 3); id-shake128/256 and id-RSASSA-PSS-SHAKE128/256 (RFC 8702 sec. 2, 3.2);
// ML-DSA-44/65/87 (RFC 9881 sec. 3); SLH-DSA and HashSLH-DSA (RFC 9909 sec. 4 and the public key
// in sec. 6); ML-KEM-512/768/1024 public keys (RFC 9935 sec. 3).
var NO_PARAMS = (function () {
  var s = {};
  ["1.2.840.10040.4.3", "1.2.840.10045.4.1", "2.16.840.1.101.3.4.3.1", "2.16.840.1.101.3.4.3.2",
    "1.2.840.10045.4.3.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",
    "1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113",
    "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.12", "1.3.6.1.5.5.7.6.30", "1.3.6.1.5.5.7.6.31",
    "2.16.840.1.101.3.4.4.1", "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.4.3"].forEach(function (o) { s[o] = 1; });
  for (var a = 17; a <= 31; a++) s["2.16.840.1.101.3.4.3." + a] = 1;
  for (var b = 35; b <= 46; b++) s["2.16.840.1.101.3.4.3." + b] = 1;
  return s;
}());

// X.680 Table 10 (PrintableString), Table 9 (NumericString), Table 8 (IA5String: registers 1 and
// 6 plus SPACE and DELETE, that is 0x00-0x7f).
function _printableOk(c) {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) ||
    c === 0x20 || c === 0x27 || c === 0x28 || c === 0x29 || c === 0x2b || c === 0x2c ||
    c === 0x2d || c === 0x2e || c === 0x2f || c === 0x3a || c === 0x3d || c === 0x3f;
}
function _numericOk(c) { return (c >= 0x30 && c <= 0x39) || c === 0x20; }
function _ia5Ok(c) { return c <= 0x7f; }
// ObjectDescriptor, GraphicString and GeneralString start with ASCII as G0 (X.690 sec. 8.23.5.2
// Table 3); the toolkit accepts all three only in octets 0x20 to 0x7E, the subset that is
// canonical under X.690 sec. 11.4 without the International Register. GeneralString has the C0
// controls and DELETE in its repertoire (X.680 Table 8), and the toolkit refuses them because a
// control byte in a name is the CVE-2009-2408 class.
function _g0GraphicOk(c) { return c >= 0x20 && c <= 0x7e; }
var CHARSET = { 18: ["NumericString", _numericOk, "X.680 Table 9"],
  19: ["PrintableString", _printableOk, "X.680 Table 10"],
  22: ["IA5String", _ia5Ok, "X.680 Table 8"],
  26: ["VisibleString", _g0GraphicOk, "X.680 Table 8"],
  7: ["ObjectDescriptor ASCII G0 subset", _g0GraphicOk, "X.690 sec. 8.23.5.2 Table 3, 11.4"],
  25: ["GraphicString ASCII G0 subset", _g0GraphicOk, "X.690 sec. 8.23.5.2 Table 3, 11.4"],
  27: ["GeneralString ASCII G0 subset", _g0GraphicOk, "X.690 sec. 8.23.5.2 Table 3, 11.4"] };

// OpenSSL types X509_NAME_ENTRY.value as ASN1_PRINTABLE; ASN1_tag2bit maps a universal tag to its
// B_ASN1_* bit and B_ASN1_PRINTABLE accepts the bits below (UNKNOWN covers 7-9, 11, 13-15, 29).
var PRINTABLE_MASK_TAGS = { 3: 1, 7: 1, 8: 1, 9: 1, 11: 1, 12: 1, 13: 1, 14: 1, 15: 1, 16: 1, 18: 1, 19: 1, 20: 1, 22: 1, 28: 1, 29: 1, 30: 1 };

// PROFILE: a toolkit refusal code, with the witness that the certificate breaks the rule the code
// names. A witness reads the walker's tree, which on non-DER input is the tree read past the
// content-level violations. Each witness returns a reason string or null.
var PROFILE = {
  "x509/bad-extensions": function (ctx) {
    var e = ctx.view && ctx.view.extensions;
    if (_kids(e).length === 1 && _isSeq(e.children[0]) && e.children[0].children.length === 0) {
      return "RFC 5280 sec. 4.1: Extensions ::= SEQUENCE SIZE (1..MAX), and [3] holds an empty SEQUENCE";
    }
    return null;
  },
  "x509/duplicate-extension": function (ctx) {
    var seen = {};
    var list = _extensionList(ctx.view);
    for (var i = 0; i < list.length; i++) {
      var o = _kids(list[i])[0];
      if (!_isU(o, 6)) continue;
      var key = _content(ctx.buf, o).toString("hex");
      if (seen[key]) return "RFC 5280 sec. 4.2: extension " + oidText(_content(ctx.buf, o)) + " appears more than once";
      seen[key] = 1;
    }
    return null;
  },
  "x509/bad-version": function (ctx) {
    var v = ctx.view;
    if (ctx.getterThrows.version) return "the Node version getter threw: the version is not v1, v2 or v3";
    if (!v) return null;
    var ver = _versionValue(ctx.buf, v);
    if (v.version && ver === 0) return "X.690 11.5: version v1 is the DEFAULT and is encoded";
    if (ver === null || ver > 2) return "RFC 5280 sec. 4.1: the version is not v1, v2 or v3";
    if (v.extensions && ver !== 2) return "RFC 5280 sec. 4.1.2.9: extensions appear and the version is not v3";
    if ((v.issuerUID || v.subjectUID) && ver === 0) return "RFC 5280 sec. 4.1.2.8: a unique identifier appears in a v1 certificate";
    return null;
  },
  "x509/bad-extension": function (ctx) {
    var list = _extensionList(ctx.view);
    for (var i = 0; i < list.length; i++) {
      var kids = _kids(list[i]);
      for (var j = 0; j < kids.length; j++) {
        if (_isU(kids[j], 1) && _content(ctx.buf, kids[j])[0] === 0x00) {
          return "X.690 11.5: critical is encoded with its DEFAULT value FALSE";
        }
      }
    }
    return null;
  },
  "x509/bad-signature-algorithm": function (ctx) {
    var v = ctx.view;
    if (v && !_bytes(ctx.buf, v.signature).equals(_bytes(ctx.buf, v.sigAlg))) {
      return "RFC 5280 sec. 4.1.1.2: signatureAlgorithm differs from the TBSCertificate signature field";
    }
    return null;
  },
  "x509/bad-algorithm-parameters": function (ctx) {
    var v = ctx.view;
    var algs = v ? [v.sigAlg, v.signature, _kids(v.spki)[0]] : [];
    for (var i = 0; i < algs.length; i++) {
      var k = _kids(algs[i]);
      if (!_isU(k[0], 6)) continue;
      var oid = oidText(_content(ctx.buf, k[0]));
      if (NO_PARAMS[oid] && k.length > 1) return "RFC 3279 / 5758 / 8410 / 8702 / 9881 / 9909 / 9935: parameters present for " + oid;
    }
    return v ? _openValueWitness(ctx, _algorithmParameterNodes(v), function (at, view) {
      return _inSignatureParameters(at, view) || _inSpkiParameters(at, view);
    }) : null;
  },
  "x509/bad-issuer": function (ctx) {
    var v = ctx.view;
    if (v && _isSeq(v.issuer) && v.issuer.children.length === 0) return "RFC 5280 sec. 4.1.2.4: the issuer DN is empty";
    return null;
  },
  "x509/bad-rdn": function (ctx) {
    var names = _names(ctx.view);
    for (var i = 0; i < names.length; i++) {
      var kids = _kids(names[i]);
      for (var j = 0; j < kids.length; j++) {
        if (_isSet(kids[j]) && kids[j].children.length === 0) {
          return "RFC 5280 sec. 4.1.2.4: RelativeDistinguishedName ::= SET SIZE (1..MAX), and one is empty";
        }
      }
    }
    return null;
  },
  "x509/bad-time": function (ctx) {
    var t = _times(ctx.buf, ctx.view);
    for (var i = 0; i < t.length; i++) {
      if (_isU(t[i].node, 24) && Number(t[i].text.slice(0, 4)) < 2050) {
        return "RFC 5280 sec. 4.1.2.5: a validity date through 2049 is encoded as GeneralizedTime";
      }
    }
    return null;
  },
  "x509/bad-validity": function (ctx) {
    var v = ctx.view;
    if (!v) return null;
    var k = _kids(v.validity);
    if (!_isSeq(v.validity) || k.length !== 2 || !k.every(function (n) { return _isU(n, 23) || _isU(n, 24); })) {
      return "RFC 5280 sec. 4.1: Validity is not SEQUENCE { notBefore Time, notAfter Time }";
    }
    return null;
  },
  "asn1/bad-utctime": function (ctx) { return _timeSyntaxWitness(ctx, 23); },
  "asn1/bad-generalizedtime": function (ctx) { return _timeSyntaxWitness(ctx, 24); },
  "asn1/bad-time": function (ctx) {
    var t = _times(ctx.buf, ctx.view);
    for (var i = 0; i < t.length; i++) {
      if (_timeSyntaxOk(t[i]) && !_timeRangeOk(t[i])) return "RFC 5280 sec. 4.1.2.5: a validity time names no calendar instant";
    }
    return null;
  },
  "x509/bad-atv": function (ctx) {
    var names = _names(ctx.view);
    for (var i = 0; i < names.length; i++) {
      var atvs = _atvs(names[i]);
      for (var j = 0; j < atvs.length; j++) {
        var val = atvs[j].value;
        var rule = val.cls === 0 && CHARSET[val.tag];
        if (!rule) continue;
        var c = _content(ctx.buf, val);
        for (var k = 0; k < c.length; k++) {
          if (!rule[1](c[k])) return rule[2] + ": 0x" + c[k].toString(16) + " is not in the " + rule[0] + " repertoire";
        }
      }
    }
    return ctx.view ? _openValueWitness(ctx, _attributeValueNodes(ctx.view), _inAttributeValue) : null;
  },
};

// The fields each Node getter covers, and the witness that explains a throw from it.
var GETTER_WITNESS = {
  signature: function (ctx) {
    var v = ctx.view;
    if (v && _content(ctx.buf, v.sigValue)[0] !== 0) return "the signatureValue BIT STRING has unused bits";
    return null;
  },
  version: function (ctx) {
    var v = ctx.view;
    var ver = v ? _versionValue(ctx.buf, v) : null;
    if (v && (ver === null || ver > 2)) return "the version INTEGER is not 0, 1 or 2";
    return null;
  },
  subjectName: function (ctx) { return _emptyRdnIn(ctx, "subject"); },
  issuerName: function (ctx) { return _emptyRdnIn(ctx, "issuer"); },
};
function _emptyRdnIn(ctx, which) {
  var name = ctx.view && ctx.view[which];
  var kids = _kids(name);
  for (var i = 0; i < kids.length; i++) {
    if (_isSet(kids[i]) && kids[i].children.length === 0) return "the " + which + " has an empty RDN SET";
  }
  return null;
}

// The DER-family refusal codes, each with the walker clauses that explain it. A refusal under one
// of these codes is explained only when the walker records a violation under one of its clauses.
// x509/bad-der wraps a codec error that is read from the refusal's cause; without a cause in this
// table it is explained by nothing.
var DER_CODE_CLAUSES = (function () {
  var t = {};
  function add(codes, clauses) { codes.forEach(function (c) { t[c] = clauses; }); }
  add(["asn1/non-minimal-length", "asn1/indefinite-length"], [CLAUSE.LENGTH]);
  add(["asn1/truncated", "asn1/bad-tlv", "asn1/reserved-tag", "asn1/non-minimal-tag", "asn1/bad-null",
    "asn1/bad-integer"], [CLAUSE.STRUCTURE]);
  add(["asn1/constructed-primitive-type", "asn1/expected-primitive", "asn1/bad-constructed-string"],
    [CLAUSE.CONSTRUCTED_STRING, CLAUSE.STRUCTURE]);
  add(["asn1/bad-boolean"], [CLAUSE.BOOLEAN, CLAUSE.STRUCTURE]);
  add(["asn1/non-minimal-integer"], [CLAUSE.INTEGER]);
  add(["asn1/bad-bit-string"], [CLAUSE.BIT_PADDING, CLAUSE.STRUCTURE]);
  add(["asn1/trailing-bytes"], [CLAUSE.TRAILING]);
  add(["asn1/too-large", "asn1/too-deep", "asn1/too-many-items", "asn1/tag-too-large", "asn1/length-too-large"], [CLAUSE.CAP]);
  add(["oid/non-minimal"], [CLAUSE.OID]);
  add(["oid/truncated"], [CLAUSE.STRUCTURE]);
  add(["x509/bad-rdn"], [CLAUSE.SET_ORDER]);
  return t;
}());

// The walker violation that explains a DER-family refusal, or null.
function _derWitness(res, violations) {
  var code = res.code === "x509/bad-der" ? res.causeCode : res.code;
  var clauses = Object.prototype.hasOwnProperty.call(DER_CODE_CLAUSES, code) ? DER_CODE_CLAUSES[code] : null;
  if (!clauses) return null;
  for (var i = 0; i < violations.length; i++) {
    if (clauses.indexOf(violations[i].clause) !== -1) return violations[i];
  }
  return null;
}

// N3: Node refused a certificate whose AttributeValue tag OpenSSL does not decode.
function _printableMaskWitness(ctx) {
  var names = _names(ctx.view);
  for (var i = 0; i < names.length; i++) {
    var atvs = _atvs(names[i]);
    for (var j = 0; j < atvs.length; j++) {
      var val = atvs[j].value;
      if (val.cls !== 0) return "an AttributeValue has a non-universal tag, which OpenSSL's ASN1_PRINTABLE does not decode";
      if (!PRINTABLE_MASK_TAGS[val.tag]) return "an AttributeValue has universal tag " + val.tag + ", outside OpenSSL's B_ASN1_PRINTABLE";
    }
  }
  return null;
}

// The walker path of a TBSCertificate field node ("0.0.<index>").
function _pathOf(view, node) { return "0.0." + view.tbs.children.indexOf(node); }
// True when a walker path is `prefix` or lies inside it.
function _under(at, prefix) {
  return at === prefix || at.indexOf(prefix + ".") === 0;
}
// True when a violation lies inside the parameters of signatureAlgorithm or of the
// TBSCertificate signature field.
function _inSignatureParameters(at, view) {
  return _under(at, "0.1.1") || _under(at, _pathOf(view, view.signature) + ".1");
}
// True when a violation lies inside the SubjectPublicKeyInfo algorithm parameters.
function _inSpkiParameters(at, view) {
  return _under(at, _pathOf(view, view.spki) + ".0.1");
}
// True when a violation lies inside an AttributeValue of the issuer or subject:
// "<name>.<rdn>.<atv>.1", or deeper.
function _inAttributeValue(at, view) {
  return [view.issuer, view.subject].some(function (name) {
    var prefix = _pathOf(view, name);
    if (at.indexOf(prefix + ".") !== 0) return false;
    var rest = at.slice(prefix.length + 1).split(".");
    return rest.length >= 3 && rest[2] === "1";
  });
}
// The open-type values the toolkit holds to DER: the parameters of the three AlgorithmIdentifiers
// (RFC 5280 sec. 4.1.1.2) and every issuer and subject AttributeValue (sec. 4.1.2.4).
function _algorithmParameterNodes(view) {
  return [view.sigAlg, view.signature, _kids(view.spki)[0]].map(function (a) { return _kids(a)[1]; })
    .filter(function (n) { return !!n; });
}
function _attributeValueNodes(view) {
  var out = [];
  _names(view).forEach(function (name) {
    _atvs(name).forEach(function (a) { if (a.value) out.push(a.value); });
  });
  return out;
}
// Universal types whose content the toolkit's strict element check validates (BOOLEAN, INTEGER,
// BIT STRING, OCTET STRING, NULL, OBJECT IDENTIFIER, ENUMERATED, UTF8String, SEQUENCE, SET,
// NumericString, PrintableString, TeletexString, IA5String, UTCTime, GeneralizedTime,
// VisibleString, UniversalString, BMPString, and ObjectDescriptor, GraphicString and GeneralString
// in their ASCII G0 subset). The element check also holds EXTERNAL, REAL, EMBEDDED PDV, RELATIVE-OID,
// CHARACTER STRING, DATE, TIME-OF-DAY, DATE-TIME and DURATION to X.690 rules this oracle does not
// reproduce (UNMIRRORED_RULE_TAGS), and refuses TIME, VideotexString, OID-IRI and RELATIVE-OID-IRI,
// for which it holds no content check (NO_CONTENT_CHECK_TAGS).
var STRICT_CONTENT_TAGS = { 1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1, 10: 1, 12: 1, 16: 1, 17: 1, 18: 1, 19: 1,
  20: 1, 22: 1, 23: 1, 24: 1, 25: 1, 26: 1, 27: 1, 28: 1, 30: 1 };
var UNMIRRORED_RULE_TAGS = { 8: 1, 9: 1, 11: 1, 13: 1, 29: 1, 31: 1, 32: 1, 33: 1, 34: 1 };
var NO_CONTENT_CHECK_TAGS = { 14: 1, 21: 1, 35: 1, 36: 1 };
// The reason an open value is not DER, read from the walker's tree and violations, or null: a
// walker violation inside it, a time that is not a UTCTime or GeneralizedTime of a calendar
// instant, a character outside a restricted string's repertoire, a member more than
// VALUE_MAX_DEPTH levels below the open value, or a universal type whose rule the oracle does not
// reproduce, so a refusal of it is not taken as a finding.
var VALUE_MAX_DEPTH = MAX_DEPTH - 16;
function _openValueWitness(ctx, nodes, inScope) {
  for (var i = 0; i < ctx.violations.length; i++) {
    var v = ctx.violations[i];
    if (v.clause !== CLAUSE.CAP && inScope(v.at, ctx.view)) return v.clause + ": " + v.detail;
  }
  var stack = nodes.map(function (root) { return [root, 0]; });
  while (stack.length) {
    var top = stack.pop(), n = top[0];
    if (top[1] > VALUE_MAX_DEPTH) {
      return "an open value nests deeper than " + VALUE_MAX_DEPTH + " levels below itself, the cap the toolkit reads and writes a value under";
    }
    if (n.children) { for (var ci = 0; ci < n.children.length; ci++) stack.push([n.children[ci], top[1] + 1]); }
    if (n.cls !== 0) continue;
    if (UNMIRRORED_RULE_TAGS[n.tag]) return "universal type " + n.tag + " carries an X.690 content or structure rule the oracle does not reproduce";
    if (NO_CONTENT_CHECK_TAGS[n.tag]) return "universal type " + n.tag + " has no DER content check in the toolkit, which refuses it";
    if (!STRICT_CONTENT_TAGS[n.tag]) continue;
    if (n.children) continue;
    if (n.tag === 23 || n.tag === 24) {
      var t = { node: n, text: _content(ctx.buf, n).toString("latin1") };
      if (!_timeSyntaxOk(t) || !_timeRangeOk(t)) return "X.690 11.7 / 11.8: a time inside an open value is not a DER time of a calendar instant";
    }
    var rule = CHARSET[n.tag];
    if (rule) {
      var c = _content(ctx.buf, n);
      for (var k = 0; k < c.length; k++) {
        if (!rule[1](c[k])) return rule[2] + ": 0x" + c[k].toString(16) + " is not in the " + rule[0] + " repertoire";
      }
    }
    if (n.tag === 12 && !isUtf8(_content(ctx.buf, n))) return "X.690 sec. 8.23, RFC 3629: a UTF8String is not UTF-8";
    if (n.tag === 28 && !_codePointsOk(_content(ctx.buf, n), 4)) return "X.690 sec. 8.23: a UniversalString is not four octets for each ISO/IEC 10646 character";
    if (n.tag === 30 && !_codePointsOk(_content(ctx.buf, n), 2)) return "X.690 sec. 8.23: a BMPString is not two octets for each Basic Multilingual Plane character";
  }
  return null;
}
// Whether `c` is big-endian code points of `width` octets each, none a surrogate and none past U+10FFFF.
function _codePointsOk(c, width) {
  if (c.length % width !== 0) return false;
  for (var i = 0; i < c.length; i += width) {
    var cp = c.readUIntBE(i, width);
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
  }
  return true;
}

// ---- the Node snapshot ----

function _errText(e) { return e instanceof Error ? e.code || e.message : String(e); }

function _snapshot(cert) {
  var snap = {};
  var throws = {};
  SNAPSHOT.forEach(function (name) {
    try { snap[name] = cert[name]; } catch (e) { throws[name] = _errText(e); }
  });
  return { snap: snap, throws: throws };
}

function _toBuffer(x) { return Buffer.isBuffer(x) ? x : Buffer.from(x.buffer, x.byteOffset, x.byteLength); }
function _bufEq(a, b) {
  if (a === null || a === undefined || b === null || b === undefined) return false;
  return Buffer.from(_toBuffer(a)).equals(_toBuffer(b));
}

function _nodeSerial(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  var neg = text.charAt(0) === "-";
  var digits = neg ? text.slice(1) : text;
  for (var i = 0; i < digits.length; i++) {
    var c = digits.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66))) return null;
  }
  if (digits.length === 0) return null;
  var v = BigInt("0x" + digits);
  return neg ? -v : v;
}

// The toolkit's RDN value text with exactly one leading RFC 4514 escape removed.
function _unescapeLead(s) { return s.charAt(0) === "\\" ? s.slice(1) : s; }

function _compareFields(ctx, p, out) {
  var s = ctx.snap;
  var th = ctx.getterThrows;
  function field(name, ok, detail, where) {
    out.compared += 1;
    if (!ok) out.divergences.push(Object.assign({ field: name, detail: detail || "" }, where));
  }
  if (!th.version) field("version", s.version === p.version, "node " + s.version + " / toolkit " + p.version);
  if (!th.tbs) {
    field("tbs", _bufEq(s.tbs, p.tbsBytes));
    field("tbs.slice", !!ctx.view && _bufEq(s.tbs, _bytes(ctx.buf, ctx.view.tbs)), "Node's tbs is not the input's TBSCertificate");
  }
  if (!th.signature) {
    var alg = s.signature.algorithm;
    var sa = p.signatureAlgorithm || {};
    field("signatureAlgorithm.oid", alg.oid === sa.oid, "node " + alg.oid + " / toolkit " + sa.oid);
    var np = alg.parameters;
    var pp = sa.parameters;
    field("signatureAlgorithm.parameters", np === undefined ? (pp === null || pp === undefined) : _bufEq(np, pp));
    var sv = p.signatureValue || {};
    if (sv.unusedBits === 0) field("signatureValue", _bufEq(s.signature.value, sv.bytes));
    else field("signatureValue.unusedBits", false, "toolkit reports " + sv.unusedBits + " unused bits and Node exposed the signature");
  }
  _compareName(field, "issuerName", th.issuerName ? null : s.issuerName, p.issuer);
  _compareName(field, "subjectName", th.subjectName ? null : s.subjectName, p.subject);
  if (!th.extensions) {
    var ne = s.extensions;
    var pe = p.extensions || [];
    field("extensions.length", ne.length === pe.length, "node " + ne.length + " / toolkit " + pe.length);
    if (ne.length === pe.length) {
      for (var i = 0; i < ne.length; i++) {
        field("extensions[" + i + "].oid", ne[i].oid === pe[i].oid, "node " + ne[i].oid + " / toolkit " + pe[i].oid);
        field("extensions[" + i + "].critical", ne[i].critical === pe[i].critical);
        field("extensions[" + i + "].value", _bufEq(ne[i].value, pe[i].value));
      }
    }
  }
  if (!th.serialNumber) {
    var ns = _nodeSerial(s.serialNumber);
    field("serialNumber", ns !== null && typeof p.serialNumber === "bigint" && ns === p.serialNumber,
      "node " + s.serialNumber + " / toolkit " + String(p.serialNumber));
  }
  var val = p.validity || {};
  if (!th.validFromDate) field("validity.notBefore", val.notBefore instanceof Date && s.validFromDate.getTime() === val.notBefore.getTime());
  if (!th.validToDate) field("validity.notAfter", val.notAfter instanceof Date && s.validToDate.getTime() === val.notAfter.getTime());
}

// The text of the universal character string a "#hex" value encodes, or null when the toolkit gives
// that value as text (so a #hex rendering of it is a defect) or the bytes are not a character string.
// The toolkit keeps #hex only for an attribute type of `opaque` or `foreign` syntax.
function _hexStringText(type, v) {
  var syntax = pkix.dnValueSyntax(pki.oid, type).syntax;
  if (syntax !== "opaque" && syntax !== "foreign") return null;
  var buf = Buffer.from(v.slice(1), "hex");
  var w = walkDer(buf);
  if (!w.ok || w.root.cls !== 0 || w.root.constructed) return null;
  var tag = w.root.tag;
  var body = buf.subarray(w.root.contentStart, w.root.end);
  // OpenSSL renders a TeletexString as Latin-1.
  if (tag === 0x12 || tag === 0x13 || tag === 0x14 || tag === 0x16 || tag === 0x1a) return body.toString("latin1");
  if (tag === 0x1c && _codePointsOk(body, 4)) {
    var text = "";
    for (var i = 0; i < body.length; i += 4) text += String.fromCodePoint(body.readUInt32BE(i));
    return text;
  }
  if (tag === 0x0c) return body.toString("utf8");
  if (tag === 0x1e && body.length % 2 === 0) return Buffer.from(body).swap16().toString("utf16le");
  return null;
}

function _compareName(field, label, nn, pn) {
  if (!nn) return;
  pn = pn || {};
  field(label + ".raw", _bufEq(nn.raw, pn.bytes));
  var nr = nn.rdns;
  var pr = pn.rdns || [];
  field(label + ".rdns.length", nr.length === pr.length, "node " + nr.length + " / toolkit " + pr.length);
  if (nr.length !== pr.length) return;
  for (var i = 0; i < nr.length; i++) {
    var at = label + ".rdns[" + i + "]";
    field(at + ".length", nr[i].length === pr[i].length, "node " + nr[i].length + " / toolkit " + pr[i].length);
    if (nr[i].length !== pr[i].length) continue;
    for (var j = 0; j < nr[i].length; j++) {
      var a = nr[i][j];
      var b = pr[i][j];
      field(at + "[" + j + "].type", a.oid === b.type, "node " + a.oid + " / toolkit " + b.type);
      if (!Object.prototype.hasOwnProperty.call(a, "value")) continue;
      var pv = b.value;
      if (typeof pv !== "string") {
        field(at + "[" + j + "].value", false, "Node rendered text and the toolkit value is not a string");
      } else if (pv.charAt(0) === "#") {
        // The toolkit keeps a value whose string type it writes back unchanged (a NumericString or
        // IA5String under a private attribute, for one) as #hex of its encoding. When that encoding is
        // a character string, its text is what Node rendered.
        var hexText = _hexStringText(b.type, pv);
        field(at + "[" + j + "].value", hexText !== null && hexText === a.value,
          hexText === null ? "Node rendered text and the toolkit rendered #hex that is not a character string"
            : "node " + JSON.stringify(a.value) + " / toolkit #hex text " + JSON.stringify(hexText));
      } else {
        field(at + "[" + j + "].value", _unescapeLead(pv) === a.value,
          "node " + JSON.stringify(a.value) + " / toolkit " + JSON.stringify(pv));
      }
    }
  }
}

// The toolkit's TBSCertificate against the input's, read by the walker. This holds whether or
// not Node accepts the input.
function _compareInput(ctx, p, out) {
  out.compared += 1;
  if (!_bufEq(p.tbsBytes, _bytes(ctx.buf, ctx.view.tbs))) {
    out.divergences.push({ field: "tbs.input", detail: "the toolkit's tbsBytes are not the input's TBSCertificate" });
  }
}

function compare(input, opts) {
  opts = opts || {};
  var Ctor = assertGetters(opts.X509Certificate);
  var parse = opts.parse || function (d) { return pki.schema.x509.parse(d); };
  var buf = _toBuffer(input);
  var res = { verdict: null, finding: false, divergences: [], witness: null, compared: 0, code: null, causeCode: null,
    der: null, getterThrows: {}, unexplainedGetter: false, getterOnly: false, nodeError: null };
  if (buf.length === 0 || buf[0] !== 0x30) {
    res.verdict = "SKIP";
    res.witness = "the input does not start with a SEQUENCE identifier; PEM text is outside the oracle's input policy";
    return res;
  }
  var walked = walkDer(buf);
  var view = walked.root ? certView(buf, walked.root) : null;
  var violations = walked.violations.concat(view ? _implicitViolations(buf, view) : []);
  res.der = violations.length
    ? { ok: false, clause: violations[0].clause, detail: violations[0].detail, at: violations[0].at, violations: violations }
    : { ok: true, violations: [] };

  var p = null;
  try { p = parse(buf); } catch (e) {
    if (!(e instanceof pki.errors.PkiError)) throw e;
    res.code = e.code;
    res.causeCode = e.cause && typeof e.cause.code === "string" ? e.cause.code : null;
  }
  var cert = null;
  try { cert = new Ctor(buf); } catch (e) { res.nodeError = _errText(e); }
  var shot = cert ? _snapshot(cert) : { snap: {}, throws: {} };
  res.getterThrows = shot.throws;
  var ctx = { buf: buf, view: view, snap: shot.snap, getterThrows: shot.throws, violations: violations, p: p };

  if (!p) {
    if (!cert) {
      res.verdict = "R";
      return res;
    }
    res.verdict = "N1";
    var dw = _derWitness(res, violations);
    var w = dw ? dw.clause + ": " + dw.detail : (PROFILE[res.code] ? PROFILE[res.code](ctx) : null);
    if (w) res.witness = w;
    else res.finding = true;
    return res;
  }

  // The toolkit accepted the input from here on.
  if (view) _compareInput(ctx, p, res);
  var rejected = violations.filter(function (v) { return v.clause !== CLAUSE.CAP; });
  if (!cert && !rejected.length) {
    res.verdict = "N3";
    res.witness = _printableMaskWitness(ctx);
    res.finding = !res.witness || res.divergences.length > 0;
    return res;
  }
  var explained = [];
  var unexplained = [];
  if (cert) {
    _compareFields(ctx, p, res);
    Object.keys(shot.throws).forEach(function (g) {
      var gw = GETTER_WITNESS[g] ? GETTER_WITNESS[g](ctx) : null;
      if (gw) explained.push(g + ": " + gw);
      else unexplained.push(g);
    });
  }
  if (rejected.length) {
    res.verdict = "W1";
    res.finding = true;
    res.witness = "the toolkit accepted an input the strict-DER walker rejects under " + rejected[0].clause +
      " (" + rejected[0].detail + ")";
  } else if (res.divergences.length) {
    res.verdict = "D1";
    res.finding = true;
  } else if (explained.length || unexplained.length) {
    res.verdict = "N2";
    if (explained.length) res.witness = explained.join("; ");
  } else {
    res.verdict = "AGREE";
  }
  if (unexplained.length) {
    res.unexplainedGetter = true;
    res.getterOnly = !res.finding;
    res.finding = true;
    var note = "no witness explains the throw from " + unexplained.join(", ");
    res.witness = res.witness ? res.witness + "; " + note : note;
  }
  return res;
}

// One line for an error message or a log.
function describe(res) {
  var parts = [res.verdict + (res.finding ? " finding" : "")];
  if (res.code) parts.push("toolkit " + res.code);
  if (res.nodeError) parts.push("node " + res.nodeError);
  if (res.der && !res.der.ok) parts.push("walker " + res.der.clause + " (" + res.der.detail + ")");
  if (res.divergences.length) {
    parts.push("fields " + res.divergences.map(function (d) { return d.field + (d.detail ? " [" + d.detail + "]" : ""); }).join(", "));
  }
  var g = Object.keys(res.getterThrows);
  if (g.length) parts.push("getters threw " + g.join(", "));
  if (res.witness) parts.push(res.witness);
  return parts.join(" | ");
}

module.exports = {
  compare: compare,
  describe: describe,
  walkDer: walkDer,
  certView: certView,
  oidText: oidText,
  assertGetters: assertGetters,
  PROFILE_CODES: Object.keys(PROFILE),
  CLAUSE: CLAUSE,
};
