// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal

var asn1 = require("./asn1-der");
var constants = require("./constants");
var schema = require("./schema-engine");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var frameworkError = require("./framework-error");
var oidModule = require("./oid");
var _hasOwn = intrinsic.hasOwn;
var _forEach = intrinsic.forEach;
/** @internal `mapList`, not the captured `map`. `Array.prototype.map` is specified to build its
 *  result through `ArraySpeciesCreate`, which reads the receiver's `constructor` and then that
 *  constructor's `Symbol.species`, so a getter installed on `Array.prototype.constructor` runs
 *  caller code with the list being mapped as its `this` on every call. Capturing the method closes
 *  which function runs, not the protocol it consults. Measured on a certificate parse: the
 *  extension-list build was reached that way. `mapList` defines each index on a plain array. */
var _map = intrinsic.mapList;
/** @internal `append`, not a captured `push`: a store at an index walks the prototype chain for a
 *  setter, so an accessor there takes the element being appended. The lists built here are the parsed
 *  members every format module reads its fields from. `append` defines the index. */
var _push = intrinsic.append;
var _join = intrinsic.join;
var _stringify = intrinsic.stringify;
var _String = intrinsic.String;
var _isBuffer = intrinsic.isBuffer;
var _bufferFrom = intrinsic.bufferFrom;
var _bufferConcat = intrinsic.bufferConcat;
var _assign = intrinsic.assign;
var _subarray = intrinsic.subarray;
var _strIndexOf = intrinsic.stringIndexOf;
var _bufToString = intrinsic.uncurry(Buffer.prototype.toString);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _charAt = intrinsic.uncurry(String.prototype.charAt);
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _split = intrinsic.uncurry(String.prototype.split);
var _create = intrinsic.create;
var _Number = intrinsic.Number;
var _append = guard.list.append;
var _isUint8Array = intrinsic.types.isUint8Array;
var _bigIntToString = intrinsic.bigIntToString;
var _weakGet = intrinsic.weakGet;
var _weakSet = intrinsic.weakSet;
var _WeakMapI = intrinsic.WeakMap;
var _arrayFrom = Array.from;
var _getUTCFullYear = intrinsic.uncurry(Date.prototype.getUTCFullYear);

function _isJsWhitespace(c) {
  return c === 0x09 || c === 0x0a || c === 0x0b || c === 0x0c || c === 0x0d || c === 0x20 ||
         c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 ||
         c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
}
function _hasWhitespace(s) {
  for (var i = 0; i < s.length; i++) { if (_isJsWhitespace(_charCodeAt(s, i))) return true; }
  return false;
}
function _hasNonWhitespace(s) {
  for (var i = 0; i < s.length; i++) { if (!_isJsWhitespace(_charCodeAt(s, i))) return true; }
  return false;
}
/** @internal The table has NO PROTOTYPE, because it is deliberately sparse: it holds an entry for
 *  each character it allows and nothing at the codes it does not, and `_allCharsIn` below reads it at
 *  the code of each character it is asked about. Built as an array literal, every code outside the
 *  allowed set was a hole, so a value installed at that index on `Array.prototype` answered the
 *  check: measured, `Array.prototype[47] = true` made `pki.acme.keyAuthorization` accept a challenge
 *  token containing `/`, which the base64url set does not allow, instead of refusing it with
 *  `acme/bad-token`. The same helper in lib/guard-name.js has always been written this way. */
function _charTable(chars) { var t = _create(null); for (var i = 0; i < chars.length; i++) t[_charCodeAt(chars, i)] = true; return t; }
function _allCharsIn(s, table) {
  if (s.length === 0) return false;
  for (var i = 0; i < s.length; i++) { if (!table[_charCodeAt(s, i)]) return false; }
  return true;
}
var ct = require("./ct");

var _PEM_BEGIN = "-----BEGIN ";
var _PEM_END = "-----END ";
var _PEM_DASHES = "-----";
var _BOM_LATIN1 = intrinsic.fromCharCode(0xef) + intrinsic.fromCharCode(0xbb) + intrinsic.fromCharCode(0xbf);
var _BOM_UTF16 = intrinsic.fromCharCode(0xfeff);

/** @internal How many characters of a byte-order mark open `text`. The mark reaches the scanner in
 * whichever form the caller's decode produced: the three characters EF BB BF from a latin1 read or
 * a Buffer, and the single U+FEFF from a UTF-8 one. Knowing one form and not the other means
 * walking past the first boundary line of a file written in the other, which drops its first
 * object without saying so. */
function _bomWidth(text) {
  if (_strSlice(text, 0, 3) === _BOM_LATIN1) return 3;
  return _charAt(text, 0) === _BOM_UTF16 ? 1 : 0;
}

/** @internal The offset just past the end of the line `at` sits on, and the offset of the next
 * line's first character. A boundary is recognized at a line start only, which is what keeps prose
 * quoting one mid-sentence from being read as a block (RFC 7468 sec. 2). */
function _lineEnd(text, at) {
  var i = at;
  while (i < text.length) {
    var c = _charCodeAt(text, i);
    if (c === 13 || c === 10) return i;
    i += 1;
  }
  return i;
}
function _nextLineStart(text, lineEnd) {
  if (lineEnd >= text.length) return text.length;
  if (_charCodeAt(text, lineEnd) === 13 && _charCodeAt(text, lineEnd + 1) === 10) return lineEnd + 2;
  return lineEnd + 1;
}

/** @internal RFC 7468 sec. 3: `labelchar = %x21-2C / %x2E-7E`, every printable character except
 * the space and the hyphen-minus, and `label = [ labelchar *( ["-" / SP] labelchar ) ]`. So a
 * label may be empty, may carry a hyphen or a space BETWEEN two of its characters, and may not
 * open or close with one or carry two in a row. Reading a narrower set makes a conforming file
 * look like it holds no blocks. */
function _isLabelChar(c) { return (c >= 0x21 && c <= 0x2c) || (c >= 0x2e && c <= 0x7e); }
function _isRfc7468Label(text, from, to) {
  if (from === to) return true;
  var prevWasChar = false;
  for (var i = from; i < to; i++) {
    var c = _charCodeAt(text, i);
    if (_isLabelChar(c)) { prevWasChar = true; continue; }
    if (c !== 0x2d && c !== 0x20) return false;
    if (!prevWasChar) return false;
    if (i + 1 === to) return false;
    prevWasChar = false;
  }
  return prevWasChar;
}

/** @internal A boundary line: the keyword, a label, five hyphens, and the end of the line. RFC 7468
 * sec. 3's parsing grammar ends a line with `W* eol`, so whitespace after the hyphens belongs to
 * the line ending. Every ASCII whitespace character is taken that way, space, tab, vertical tab and
 * form feed alike, because the cost of the two readings is not symmetric: treating one of them as
 * content makes the object behind that boundary invisible, so a reader of one object hands back the
 * first object of a file holding two and says nothing about the second. Anything that is not
 * whitespace after the hyphens is content, and the line is prose. The label is everything between
 * the keyword and the hyphens, because a label may itself carry a hyphen and only the line's end
 * says where it stops. */
function _boundaryLabel(text, start, end, keyword) {
  var p = start + keyword.length;
  if (p > end || _strSlice(text, start, p) !== keyword) return null;
  var lineEnd = end;
  while (lineEnd > p) {
    var w = _charCodeAt(text, lineEnd - 1);
    if (w !== 0x20 && w !== 0x09 && w !== 0x0b && w !== 0x0c) break;
    lineEnd -= 1;
  }
  var labelEnd = lineEnd - 5;
  if (labelEnd < p || _strSlice(text, labelEnd, lineEnd) !== _PEM_DASHES) return null;
  if (!_isRfc7468Label(text, p, labelEnd)) return null;
  return _strSlice(text, p, labelEnd);
}

/** @internal One forward pass over the lines from `from`. The END is matched as a boundary line in
 * its own right and its label is read off that line, rather than searching for the BEGIN label's
 * own marker: searching for it runs a block's body on to the next matching END, swallowing whatever
 * lies between, and rescanning from `bi + 1` after a miss walks the remainder of the file once per
 * BEGIN line, which is quadratic on text a parse door accepts from anywhere. */
function _findPemBlock(text, from) {
  var at = from;
  /** @internal A byte-order mark is not part of the first line's content, so a boundary on that
   * line is still at a line start. */
  if (at === 0) at = _bomWidth(text);
  while (at < text.length) {
    var end = _lineEnd(text, at);
    var label = _boundaryLabel(text, at, end, _PEM_BEGIN);
    if (label === null) { at = _nextLineStart(text, end); continue; }
    var bodyStart = _nextLineStart(text, end);
    var scan = bodyStart;
    while (scan < text.length) {
      var lineEnd = _lineEnd(text, scan);
      var endLabel = _boundaryLabel(text, scan, lineEnd, _PEM_END);
      if (endLabel !== null) {
        return { index: at, label: label, endLabel: endLabel,
          body: _strSlice(text, bodyStart, scan), end: _nextLineStart(text, lineEnd) };
      }
      scan = _nextLineStart(text, lineEnd);
    }
    return null;
  }
  return null;
}

function _stripB64Whitespace(s) {
  var out = "", runStart = 0, i;
  for (i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    if (c === 13 || c === 10 || c === 9 || c === 32) {
      if (i > runStart) out += _strSlice(s, runStart, i);
      runStart = i + 1;
    }
  }
  if (i > runStart) out += _strSlice(s, runStart, i);
  return out;
}

function _wrap64(s) {
  var out = "";
  for (var i = 0; i < s.length; i += 64) {
    if (i > 0) out += "\n";
    out += _strSlice(s, i, i + 64);
  }
  return out;
}


function pemDecode(text, label, PemError) {
  text = guard.text.decode(text, constants.LIMITS.PEM_MAX_BYTES, PemError, {
    charset: "latin1", tooLarge: "pem/too-large", badInput: "pem/bad-input", label: "PEM input",
  });
  var m = _findPemBlock(text, 0);
  if (!m) throw new PemError("pem/no-block", "no PEM block found");
  if (m.endLabel !== m.label) {
    throw new PemError("pem/label-mismatch", "a block opened as " + _stringify(m.label) + " is closed as " + _stringify(m.endLabel) + " (RFC 7468 sec. 2 requires the same label on both boundaries)");
  }
  /** @internal `null` opts out of the label check. The empty string is a LABEL, which RFC 7468
   * sec. 3 writes as `[ labelchar *( ... ) ]`, so a caller asking for it is asking for the empty
   * label and not asking for nothing. */
  if (label !== null && label !== undefined && m.label !== label) {
    throw new PemError("pem/label-mismatch", "expected " + _stringify(label) + " block, got " + _stringify(m.label));
  }
  var rest = _countBlocksFrom(text, m.end);
  if (rest.opened !== null) {
    throw new PemError("pem/unterminated-block", "a block opened as " + _stringify(rest.opened) +
      " after the first object is never closed, so what the input holds cannot be read; this verb reads one object");
  }
  if (rest.closed > 0) {
    throw new PemError("pem/multiple-blocks", "the input holds " + (rest.closed + 1) +
      " PEM blocks and this verb reads one object; read a file of several objects with pki.schema.pem.decodeBundle");
  }
  if (_hasLegacyHeaders(m.body)) {
    throw new PemError("pem/legacy-headers", "the block carries RFC 1421 Proc-Type and DEK-Info headers, so its " +
      "body is encrypted under a passphrase this reader does not take");
  }
  var b64 = _stripB64Whitespace(m.body);
  return guard.encoding.base64(b64, null, function (c, msg) { return new PemError(c, msg); }, "pem/bad-base64", "PEM base64 body");
}

/** @internal What follows `from`: how many further blocks close, capped at the bundle ceiling so
 * the count in a refusal is bounded, and the label of a block that opens and never closes. A
 * trailing boundary with no end is an object too, and reading past it would take the first block
 * and report nothing about what the rest of the file was trying to be. Each scan resumes where the
 * last block ended, so the walk over the remainder is linear in the text rather than per block. */
function _countBlocksFrom(text, from) {
  var n = 0, at = from, m;
  while (n < constants.LIMITS.PEM_MAX_BLOCKS) {
    m = _findPemBlockOrOpen(text, at);
    if (m === null) break;
    if (m.unterminated) return { closed: n, opened: m.label };
    n++;
    at = m.end;
  }
  return { closed: n, opened: null };
}

function pemDecodeAll(text, label, PemError) {
  label = label || "CERTIFICATE";
  text = guard.text.decode(text, constants.LIMITS.PEM_MAX_BYTES, PemError, {
    charset: "latin1", tooLarge: "pem/too-large", badInput: "pem/bad-input", label: "PEM input",
  });
  var blocks = [];
  var lastEnd = 0, m;
  while ((m = _findPemBlock(text, lastEnd)) !== null) {
    if (_hasNonWhitespace(_strSlice(text, lastEnd, m.index))) throw new PemError("pem/explanatory-text", "explanatory text is not permitted around PEM blocks (RFC 8555 sec. 9.1)");
    if (m.endLabel !== m.label) {
      throw new PemError("pem/label-mismatch", "a block opened as " + _stringify(m.label) + " is closed as " + _stringify(m.endLabel) + " (RFC 7468 sec. 2 requires the same label on both boundaries)");
    }
    if (m.label !== label) throw new PemError("pem/label-mismatch", "expected " + _stringify(label) + " block, got " + _stringify(m.label));
    var b64 = _stripB64Whitespace(m.body);
    _push(blocks, guard.encoding.base64(b64, null, function (c, msg) { return new PemError(c, msg); }, "pem/bad-base64", "PEM base64 body"));
    lastEnd = m.end;
  }
  if (blocks.length === 0) throw new PemError("pem/no-block", "no PEM block found");
  if (_hasNonWhitespace(_strSlice(text, lastEnd))) throw new PemError("pem/explanatory-text", "explanatory text is not permitted after the PEM chain (RFC 8555 sec. 9.1)");
  return blocks;
}

function _isPemLabel(s) {
  var n = s.length;
  if (n === 0) return false;
  for (var i = 0; i < n; i++) {
    var ch = _charAt(s, i);
    if (ch === " ") {
      if (i === 0 || i === n - 1 || _charAt(s, i - 1) === " ") return false;
    } else if (!((ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9"))) {
      return false;
    }
  }
  return true;
}

function pemEncode(der, label, PemError) {
  if (typeof label !== "string" || !_isPemLabel(label)) {
    throw new PemError("pem/bad-label", "pemEncode requires an uppercase A-Z0-9 label with single spaces");
  }
  if (label === "CERTIFICATE CHAIN") {
    throw new PemError("pem/bad-label", "the CERTIFICATE CHAIN label must not be generated (RFC 7468 sec. 8); " +
      "write CMS for a CMS structure, or one CERTIFICATE block per certificate");
  }
  var buf = guard.bytes.view(der, PemError, "pem/bad-input", "pemEncode DER input");
  var b64 = _wrap64(_bufToString(buf, "base64"));
  return "-----BEGIN " + label + "-----\n" + b64 + "\n-----END " + label + "-----\n";
}

/** @internal The RFC 1421 headers an OpenSSL traditional encrypted key carries between the
 * boundary and the body. They are not base64, so a reader that does not know them reports a
 * transfer fault and sends the operator looking for the wrong thing. */
function _hasLegacyHeaders(body) {
  var at = 0;
  while (at < body.length) {
    var end = _lineEnd(body, at);
    var line = _strSlice(body, at, end);
    if (_strSlice(line, 0, 10) === "Proc-Type:" || _strSlice(line, 0, 9) === "DEK-Info:") return true;
    if (line !== "" && _strIndexOf(line, ":") === -1) return false;
    at = _nextLineStart(body, end);
  }
  return false;
}

/** @internal A bound a caller may tighten and may not raise, which is how every other cap in this
 * file reads: the ceiling is the toolkit's and the floor is the caller's business. */
function _blockCap(given, ceiling, what, PemError) {
  if (given === undefined || given === null) return ceiling;
  if (typeof given !== "number" || !intrinsic.isSafeInteger(given) || given < 1) {
    throw new PemError("pem/bad-input", what + " must be a positive whole number");
  }
  if (given > ceiling) {
    throw new PemError("pem/bad-input", what + " may only tighten the " + ceiling + " this toolkit reads, not raise it");
  }
  return given;
}

/** @internal Reads every encapsulated block of one text (RFC 7468 sec. 2). Explanatory text before,
 * between and after the blocks is text, which is the difference between this and the sec. 9.1 chain
 * profile `pemDecodeAll` enforces. Each row carries the label that named the object, because the
 * label is the only thing separating a CERTIFICATE from a TRUSTED CERTIFICATE or a PRIVATE KEY, and
 * the byte offset it started at, so a fault in a file of hundreds names the one object it is about. */
function pemDecodeBundle(text, opts, PemError, detect) {
  opts = opts || _create(null);
  var maxBlocks = _blockCap(opts.maxBlocks, constants.LIMITS.PEM_MAX_BLOCKS, "maxBlocks", PemError);
  var maxDecoded = _blockCap(opts.maxDecodedBytes, constants.LIMITS.PEM_MAX_DECODED_BYTES, "maxDecodedBytes", PemError);
  var route = opts.route === true;
  text = guard.text.decode(text, constants.LIMITS.PEM_MAX_BYTES, PemError, {
    charset: "latin1", tooLarge: "pem/too-large", badInput: "pem/bad-input", label: "PEM input",
  });

  var rows = [], at = 0, decoded = 0;
  for (;;) {
    var m = _findPemBlockOrOpen(text, at);
    if (m === null) break;
    if (m.unterminated) {
      throw new PemError("pem/unterminated-block", "a block opened as " + _stringify(m.label) +
        " at byte " + m.index + " is never closed (RFC 7468 sec. 2)");
    }
    if (m.endLabel !== m.label) {
      throw new PemError("pem/end-mismatch", "the block at byte " + m.index + " is opened as " +
        _stringify(m.label) + " and closed as " + _stringify(m.endLabel) + " (RFC 7468 sec. 2)");
    }
    if (rows.length === maxBlocks) {
      throw new PemError("pem/too-many-blocks", "the file carries more than the " + maxBlocks + " objects this read admits");
    }
    if (_hasLegacyHeaders(m.body)) {
      throw new PemError("pem/legacy-headers", "the object at byte " + m.index +
        " carries RFC 1421 Proc-Type and DEK-Info headers, so its body is encrypted under a passphrase this reader does not take");
    }
    var b64 = _stripB64Whitespace(m.body);
    var der = guard.encoding.base64(b64, null, function (c, msg) {
      return new PemError(c, "object " + rows.length + " at byte " + m.index + ": " + msg);
    }, "pem/bad-base64", "PEM base64 body");
    decoded += der.length;
    if (decoded > maxDecoded) {
      throw new PemError("pem/too-large", "the objects of this file decode to more than the " +
        maxDecoded + " bytes this read admits");
    }
    var row = { index: rows.length, offset: m.index, label: m.label, der: der };
    if (route) {
      var name = detect(der, m.label);
      row.format = _labelFormat(m.label, name, m.index, PemError);
    }
    _push(rows, row);
    at = m.end;
  }
  if (rows.length === 0) throw new PemError("pem/no-block", "no PEM block found");
  return rows;
}

/** @internal What the label claims, against what the bytes are. Deciding silently is the case
 * RFC 7468 sec. 2's security considerations point at, so a disagreement is a verdict. The two
 * private-key structures RFC 5958 defines each have their own label (RFC 7468 sec. 10 and
 * sec. 11) and their own detector, so neither is read as the other. */
function _labelFormat(label, detected, offset, PemError) {
  var claimed = pemLabelFormat(label);
  if (claimed === null) return null;
  if (detected !== claimed) {
    throw new PemError("pem/label-structure-mismatch", "the object at byte " + offset + " is labeled " +
      _stringify(label) + ", which names the " + claimed + " structure, and its bytes are " +
      (detected === null ? "no structure this toolkit reads" : "the " + detected + " structure"));
  }
  return claimed;
}

/** @internal The RFC 7468 sec. 5 to sec. 13 labels this toolkit has a parser for. A label outside
 * it is a known object of an unknown kind, which is a row rather than a refusal. The legacy labels
 * sec. 5, sec. 6 and sec. 8 say a generator SHOULD NOT emit are deliberately absent. */
var PEM_LABEL_FORMAT = intrinsic.assign(intrinsic.create(null), {
  "CERTIFICATE": "x509",
  "X509 CRL": "crl",
  "CERTIFICATE REQUEST": "csr",
  "NEW CERTIFICATE REQUEST": "csr",
  "PRIVATE KEY": "pkcs8",
  "ENCRYPTED PRIVATE KEY": "pkcs8-encrypted",
  "RSA PRIVATE KEY": "pkcs1",
  "RSA PUBLIC KEY": "pkcs1-public",
  "EC PRIVATE KEY": "sec1",
  "CMS": "cms",
  "ATTRIBUTE CERTIFICATE": "attrcert",
  "PKCS12": "pkcs12",
});

/** @internal The format a label names among the labels `PEM_LABEL_FORMAT` lists, compared exactly,
 * or null for a label naming no parser. A writer that puts a label on bytes asks this, so the label
 * it writes is held to the claim `pemDecodeBundle` holds a label it reads to. */
function pemLabelFormat(label) {
  return typeof label === "string" && _hasOwn(PEM_LABEL_FORMAT, label) ? PEM_LABEL_FORMAT[label] : null;
}

/** @internal Labels that name a structure this toolkit reads but that `PEM_LABEL_FORMAT` routes no
 * parser by, with the structure each names: the legacy and OpenSSL certificate labels, the RFC 2315
 * PKCS #7 label, the OCSP labels, the public-key and timestamp labels, and the labels the CMP, CRMF and
 * trust anchor writers use. Every label a writer, a parser or a documented example in lib/ names is
 * in one of the two tables. */
var PEM_LABEL_KNOWN_ELSE = intrinsic.assign(intrinsic.create(null), {
  "X509 CERTIFICATE": "x509", "TRUSTED CERTIFICATE": "x509-trusted", "PKCS7": "cms", "OCSP REQUEST": "ocsp-request",
  "OCSP RESPONSE": "ocsp-response", "PUBLIC KEY": "spki", "TIMESTAMP RESPONSE": "tsp", "TIMESTAMP QUERY": "tsp-request",
  "TIMESTAMP REQUEST": "tsp-request", "CMP": "cmp", "CERTIFICATE REQUEST MESSAGE": "crmf", "CERT REQUEST MESSAGES": "crmf",
  "TRUST ANCHOR LIST": "trustanchor", "TRUST ANCHOR INFO": "trustanchor-info",
});

/** @internal The structure a label names: the format `pemLabelFormat` maps it to, or the one
 * `PEM_LABEL_KNOWN_ELSE` gives. Null for a label naming none, which is a caller's own. */
function pemLabelStructure(label) {
  var format = pemLabelFormat(label);
  if (format !== null) return format;
  return typeof label === "string" && _hasOwn(PEM_LABEL_KNOWN_ELSE, label) ? PEM_LABEL_KNOWN_ELSE[label] : null;
}

/** @internal Whether a label names a structure this toolkit reads. */
function pemLabelNamesFormat(label) { return pemLabelStructure(label) !== null; }

/** @internal One block, or the fact that one was opened and never closed. `_findPemBlock` answers
 * null for both "no more blocks" and "a block that does not end", and a reader of a whole file has
 * to tell those apart to name the fault. */
function _findPemBlockOrOpen(text, from) {
  var m = _findPemBlock(text, from);
  if (m !== null) return m;
  var at = from;
  if (at === 0) at = _bomWidth(text);
  while (at < text.length) {
    var end = _lineEnd(text, at);
    var label = _boundaryLabel(text, at, end, _PEM_BEGIN);
    if (label !== null) return { unterminated: true, index: at, label: label };
    at = _nextLineStart(text, end);
  }
  return null;
}

/** @internal Every label the text names on a BEGIN or an END boundary line, in order, read with the
 * boundary grammar the block readers use and without reading any body. A door that refuses an object
 * by its label asks this first, so a fault in a body, a block that never closes, a block closed under
 * another label, or a block past the count the door reads cannot answer with a reader code before the
 * label is seen. The text is decoded under the same cap and charset the block readers apply. */
function pemBoundaryLabels(text, PemError) {
  text = guard.text.decode(text, constants.LIMITS.PEM_MAX_BYTES, PemError, {
    charset: "latin1", tooLarge: "pem/too-large", badInput: "pem/bad-input", label: "PEM input",
  });
  var out = [];
  var at = _bomWidth(text);
  while (at < text.length) {
    var end = _lineEnd(text, at);
    var label = _boundaryLabel(text, at, end, _PEM_BEGIN);
    if (label === null) label = _boundaryLabel(text, at, end, _PEM_END);
    if (label !== null) _push(out, label);
    at = _nextLineStart(text, end);
  }
  return out;
}

/** @internal Writes an ordered list of objects to one text. Each label goes through the same
 * validation the single-object writer applies, so a label carrying a boundary cannot put a block
 * into the file that the caller never named. */
function pemEncodeBundle(objects, PemError) {
  if (!intrinsic.isArray(objects)) {
    throw new PemError("pem/bad-input", "encodeBundle takes an array of { label, der } objects");
  }
  var n = objects.length, out = "";
  if (n === 0) throw new PemError("pem/bad-input", "encodeBundle takes at least one object");
  if (n > constants.LIMITS.PEM_MAX_BLOCKS) {
    throw new PemError("pem/too-many-blocks", "more than the " + constants.LIMITS.PEM_MAX_BLOCKS + " objects this writer admits");
  }
  for (var i = 0; i < n; i++) {
    var o = objects[i];
    if (o === null || typeof o !== "object") {
      throw new PemError("pem/bad-input", "object " + i + " must be { label, der }");
    }
    out += pemEncode(o.der, o.label, PemError);
  }
  return out;
}

/** @internal The entity doors (a signer certificate, a TSA certificate, a CMS message given as PEM)
 * read through the same scanner every parse door reads through, so the two cannot disagree about
 * the same bytes. `null` means the file holds no block under `label`, which is what lets a caller
 * try a second label. Every other fault is the caller's own `E(code, message)`, so the verb keeps
 * its error code while the message names what the file actually is. */
function pemDecodeLenient(text, label, E, code) {
  try {
    return pemDecode(text, label, frameworkError.PemError);
  } catch (e) {
    if (e && (e.code === "pem/no-block" || e.code === "pem/label-mismatch")) return null;
    if (typeof E === "function") throw E(code, "the PEM input is not one " + label + " object: " + e.message);
    throw e;
  }
}

/** @internal Every refusal below is built from opts, so opts is checked before the first one can be
 * reached. A caller that misspells a key otherwise gets a working accept path and a set of refusal
 * paths that throw `undefined is not a constructor`: the input is still rejected, but as an untyped
 * runtime error carrying no reason, and the label check silently passes everything. */
function _requireCoerceOpts(opts) {
  if (!opts || typeof opts !== "object") throw new TypeError("coerceToDer requires an options object");
  if (typeof opts.PemError !== "function") throw new TypeError("coerceToDer requires opts.PemError, an error constructor");
  if (typeof opts.ErrorClass !== "function") throw new TypeError("coerceToDer requires opts.ErrorClass, an error constructor");
  if (typeof opts.prefix !== "string" || opts.prefix === "") throw new TypeError("coerceToDer requires opts.prefix, a non-empty error-code prefix");
  if (!(opts.pemLabel === null || typeof opts.pemLabel === "string")) {
    throw new TypeError("coerceToDer requires opts.pemLabel, a PEM label to enforce or null to accept any");
  }
}

/** @internal The largest input either arm of `coerceToDer` could go on to accept: PEM text for the
 * armored arm, DER for the other. Past it neither arm can succeed, so the size is decided first. */
var _COERCE_MAX_BYTES = constants.LIMITS.PEM_MAX_BYTES > constants.LIMITS.DER_MAX_BYTES
  ? constants.LIMITS.PEM_MAX_BYTES : constants.LIMITS.DER_MAX_BYTES;

function coerceToDer(input, opts) {
  _requireCoerceOpts(opts);
  if (typeof input === "string") return pemDecode(input, opts.pemLabel, opts.PemError);
  if (guard.bytes.isByteSource(input)) {
    var buf = guard.bytes.source(input, opts.ErrorClass, opts.prefix + "/bad-input", "parse");
    /** @internal The ceiling is applied before the armor probe rather than after it. The probe
     * walks until the first byte no text file carries, which on DER is its first byte and on
     * printable input is the whole of it, so a buffer past every cap either arm could accept
     * would otherwise be read end to end on the way to being refused for its size. */
    guard.limits.byteCap(buf, _COERCE_MAX_BYTES, function (c, m) { return new opts.ErrorClass(c, m); },
      opts.prefix + "/too-large", "parse input");
    if (!_isPemArmor(buf)) return buf;
    /** @internal A DER header short enough for the short form can be entirely text bytes, so the
     * probe alone cannot separate armor from a DER value carrying an armor line in its content: an
     * APPLICATION 3 primitive is identifier 0x43 and any content length from 32 to 126 is a
     * printable length octet. Bytes that do not decode as one complete DER value are armor, which is
     * the resolution `pki convert` takes and keeps every PEM file a caller reads into a Buffer on the
     * PEM path. The decode runs only where the probe already said armor, so DER input reaches its
     * parser without it. */
    if (!_isCompleteDer(buf)) return pemDecode(buf, opts.pemLabel, opts.PemError);
    /** @internal A primitive tag makes any content valid, so bytes can satisfy both readings at once
     * and no rule chooses between them: a caller handed the wrong one would be handed the other
     * reading's bytes, silently. The argument is what is ambiguous, not the file, so the message
     * names the two unambiguous ways to say which was meant. */
    if (_isPemBlock(buf, opts)) {
      throw new opts.ErrorClass(opts.prefix + "/bad-input",
        "parse input is both one complete DER value and a well-formed PEM block, so which was meant " +
        "cannot be read from the bytes: pass PEM as a string, or pass the DER value on its own");
    }
    return buf;
  }
  throw new opts.ErrorClass(opts.prefix + "/bad-input", "parse expects a DER BufferSource (Buffer, typed array, DataView, or ArrayBuffer) or a PEM string");
}

/** @internal Whether a buffer also holds a well-formed PEM block, asked only to detect that both
 * readings hold. The decoded bytes are discarded: the caller refuses rather than choosing one. */
function _isPemBlock(buf, opts) {
  try { pemDecode(buf, opts.pemLabel, opts.PemError); return true; }
  catch (_e) { return false; }
}

/** @internal Whether a buffer is exactly one complete DER value. Trailing bytes disqualify it, so a
 * PEM file whose leading text happened to decode cannot be taken for DER on that prefix alone. */
function _isCompleteDer(buf) {
  // allow:bare-decode classifies bytes AT the door, before a parse context exists to carry caps; the buffer is byte-capped above and the decode holds the codec's own caps.
  try { asn1.decode(buf); return true; }
  catch (_e) { return false; }
}

/** @internal Whether a buffer is armored text rather than DER. Read from a fixed window at the
 * front, the answer is wrong for a file whose explanatory text is longer than the window, and the
 * caller then hands PEM to the DER decoder and reports the DER as malformed. So the whole buffer is
 * walked, and it costs nothing on DER: the walk stops at the first byte no text file carries, which
 * for a DER SEQUENCE is its first byte. */
function _isPemArmor(buf) {
  var n = buf.length;
  for (var i = 0; i < n; i++) {
    var c = buf[i];
    /** @internal ASCII whitespace has six members and a text file carries all six, so the walk
     * passes tab, line feed, vertical tab, form feed, carriage return and space, plus the printable
     * range and the byte-order mark. Every other byte ends the walk: a boundary behind one means the
     * buffer is not text, and DER is binary. A PEM file that does carry one is passed as a string. */
    var textByte = (c >= 0x20 && c < 0x7f) || (c >= 0x09 && c <= 0x0d) ||
      c === 0xef || c === 0xbb || c === 0xbf;
    if (!textByte) return false;
    if (c === 0x2d && _bufToString(_subarray(buf, i, i + 10), "latin1") === "-----BEGIN") return true;
  }
  return false;
}

/** @internal Bytes a caller has already settled as DER, in a form `coerceToDer` reads one way. A small
 * DER value whose bytes before a PEM block are all text has two readings as a bare buffer and is
 * refused there; as PEM text it has one. Any other buffer is returned as it is. For a door whose entry
 * accepts any label. */
function settledDer(der) {
  return _isPemArmor(der) ? pemEncode(der, "DER") : der;
}

/** @internal The codec's resource refusals, as distinct from its malformed-input refusals. A
 *  caller who tightened a cap has to be able to tell "your bytes are wrong" from "your cap is
 *  too small", and only the second is answered by raising the cap. */
var _isResourceRefusal = schema.isResourceRefusal;

function decodeRoot(der, opts, caps, budget) {
  // allow:bare-decode the root decode a door performs, which is where the caller's caps enter.
  try { return asn1.decode(der, _decodeOptions(opts, caps)); }
  catch (e) {
    /** @internal `rawDecodeErrors` keeps the codec's own code for a malformed body, which some
     *  callers pin. A resource refusal is still translated, that code being new. */
    if (opts.rawDecodeErrors && !_isResourceRefusal(e)) throw e;
    if (_isResourceRefusal(e)) {
      if (budget) {
        try {
          budget.trip(opts.what || "the input");
        } catch (_b) {
          /* allow:swallow-unverified the latch is the point here; the refusal below carries the cause */
        }
      }
      throw new opts.ErrorClass(opts.prefix + "/too-large",
        (opts.what || "the input") + " exceeds the decode budget for this parse: " + (e.message || _String(e)), e);
    }
    throw new opts.ErrorClass(opts.prefix + "/bad-der", (opts.what || "input") + " DER did not decode: " + ((e && e.message) || _String(e)), e);
  }
}

/** @internal A fresh options object per decode. The strictness a format declares and the caps
 *  a caller asked for are combined here and nowhere else, so neither can be written onto the
 *  other's object and outlive this call. */
function _decodeOptions(opts, caps) {
  if (!caps) return opts.ber ? { ber: true } : undefined;
  var out = { maxBytes: caps.maxBytes, maxDepth: caps.maxDepth, maxItems: caps.maxItems };
  if (opts.ber) out.ber = true;
  return out;
}

/** @internal The decode caps a caller may name, each paired with the `C.LIMITS` default that
 *  is also its ceiling. A cap may tighten and may not loosen: the defaults are the resource
 *  the toolkit is willing to spend, and a caller raising one past them would be granting
 *  themselves more than the built-in refusal allows. */
var PARSE_CAPS = intrinsic.assign(intrinsic.create(null), {
  maxBytes: "DER_MAX_BYTES",
  maxDepth: "DER_MAX_DEPTH",
  maxItems: "DER_MAX_ITEMS",
});

/** @internal A format that reads something other than DER declares its own ceilings through
 *  `opts.capLimits`, so the bound a caller is held to is the one their parser actually uses. */
var CBOR_PARSE_CAPS = intrinsic.assign(intrinsic.create(null), {
  maxBytes: "CBOR_MAX_BYTES",
  maxDepth: "CBOR_MAX_DEPTH",
  maxItems: "CBOR_MAX_ITEMS",
});

var CBOR_RESOURCE_REFUSALS = intrinsic.assign(intrinsic.create(null), {
  "cbor/too-large": 1, "cbor/too-deep": 1, "cbor/too-many-items": 1,
});

function isCborResourceRefusal(e) {
  return !!(e && typeof e.code === "string" && CBOR_RESOURCE_REFUSALS[e.code] === 1);
}

function cborParseOpts(ErrorClass, prefix, what) {
  var out = intrinsic.create(null);
  out.ErrorClass = ErrorClass;
  out.prefix = prefix;
  out.what = what;
  out.capLimits = CBOR_PARSE_CAPS;
  return out;
}

/** @internal A parser door's options, held on a prototype-less object so a computed lookup on
 *  it answers from what the format declared. Every hand-rolled door builds its options here
 *  rather than as a literal in its own module. */
function parseOpts(spec) {
  var out = intrinsic.create(null);
  _forEach(intrinsic.keys(spec), function (k) { out[k] = spec[k]; });
  return out;
}

/** @internal Reads the caller's caps into a FRESH object. Nothing is written back onto what
 *  the caller passed, and nothing else is ever written onto the returned one, so a resource
 *  option cannot become a strictness flag on a shared object. */
function parseCaps(callerOpts, opts) {
  var E = function (message) { return new opts.ErrorClass(opts.prefix + "/bad-input", message); };
  if (callerOpts === undefined || callerOpts === null) callerOpts = _emptyOptions;
  if (typeof callerOpts !== "object" || intrinsic.isArray(callerOpts) || guard.bytes.isByteSource(callerOpts)) {
    throw E("parse options must be an object of decode caps");
  }
  var capLimits = opts.capLimits || PARSE_CAPS;
  guard.identifier.assertKnownKeys(callerOpts, capLimits,
    function (code, message) { return new opts.ErrorClass(code, message); },
    opts.prefix + "/bad-input", "parse does not take the option ");
  var caps = intrinsic.create(null);
  _forEach(intrinsic.keys(capLimits), function (key) {
    var ceiling = constants.LIMITS[capLimits[key]];
    var asked = callerOpts[key];
    if (asked === undefined) { caps[key] = ceiling; return; }
    if (!intrinsic.isInteger(asked) || asked < 0) {
      throw E(key + " must be a non-negative integer no greater than " + ceiling);
    }
    if (asked > ceiling) {
      throw E(key + " " + asked + " is above the built-in ceiling " + ceiling + "; a cap may only tighten");
    }
    caps[key] = asked;
  });
  return caps;
}
var _emptyOptions = intrinsic.freeze(intrinsic.create(null));

/** @internal The door every format parser opens, whether it composes the shared factory or
 *  hand-rolls its walk. `build(rootNode, ns)` does the format's own work; everything around it
 *  is the part that must not be re-implemented per parser, because each re-implementation is
 *  another place the caller's caps can go missing or the latch can go unread. */
function runParseWith(input, opts, callerOpts, build) {
  var caps = parseCaps(callerOpts, opts);
  var budget = guard.limits.budget({ maxBytes: caps.maxBytes });
  var ns = _nsWithBudget(opts.ns, budget, caps);
  if (ns && _hasOwn(opts, "ber") && opts.ber === true) ns = berContext(ns);
  var result;
  try {
    result = build(decodeRoot(coerceToDer(input, opts), opts, caps, budget), ns, caps, budget);
  } catch (e) {
    if (guard.limits.isBudgetExceeded(e)) throw _budgetRefusal(opts, e);
    /** @internal A refusal that is already this door's own resource verdict has been translated
     *  once and carries the codec's refusal as its cause; wrapping it again would put a copy of
     *  the verdict where a caller looks for the cap that was exceeded. */
    if (budget.exhausted() && !(e && e.code === opts.prefix + "/too-large")) {
      throw _budgetRefusal(opts, e);
    }
    throw e;
  }
  if (budget.exhausted()) throw _budgetRefusal(opts, null);
  return result;
}

function runParse(input, opts, callerOpts) {
  return runParseWith(input, opts, callerOpts, function (root, ns) {
    return schema.walk(opts.topSchema, root, ns).result;
  });
}

/** @internal The re-read at the door is what makes the latch worth having: a catch anywhere
 *  under the walk may absorb the exception or rewrap it as a domain error, and this still
 *  refuses. The rewrapped error is carried as the cause. */
function _budgetRefusal(opts, cause) {
  return new opts.ErrorClass(opts.prefix + "/too-large",
    (opts.what || "the input") + " exceeds the decode budget for this parse", cause || undefined);
}

function _nsWithBudget(ns, budget, caps) {
  return schema.withResources(ns, { budget: budget, caps: caps });
}

/** @internal The walk context a hand-rolled door builds for the structures it reads out of its
 *  own input, so the caller's caps reach them the way `runParseWith` makes them reach a factory
 *  parser's. The door re-reads `budget.exhausted()` before it returns a result. */
function nestedContext(ns, caps) {
  var budget = guard.limits.budget({ maxBytes: caps.maxBytes });
  return { ns: _nsWithBudget(ns, budget, caps), budget: budget };
}

/** @internal The decode a format performs on a value it has already read out of its input: an
 *  embedded OCTET STRING payload, an encapsulated protocol body. The engine owns it, because
 *  `schema.embeddedDer` performs the same decode from inside a walk and the two must apply the
 *  caller's caps and trip the parse budget the same way. This is the name format modules call. */
function decodeNested(bytes, ctx, label, opts) {
  return schema.decodeNested(bytes, ctx, label, opts);
}

var DN_SHORT = constants.NAMES.DN_SHORT;

function makeNS(prefix, ErrorClass, oidModule) {
  return { prefix: prefix, E: function (code, message, cause) { return new ErrorClass(code, message, cause); }, oid: oidModule };
}

function versionReader(ns, accept) {
  return schema.decode(function (n) {
    var key = _bigIntToString(asn1.read.integer(n));
    if (_hasOwn(accept, key)) return accept[key];
    throw ns.E(ns.prefix + "/bad-version", "unsupported version " + key);
  });
}

/** @internal A value of an open type (ANY DEFINED BY) read from a structure that is DER throughout,
 *  so the value is held to DER too: `guard.der.element` walks it and refuses any universal element
 *  whose content breaks X.690 sec. 8 and 10-11 (BOOLEAN, INTEGER, OBJECT IDENTIFIER, RELATIVE-OID,
 *  REAL, BIT STRING, NULL, the times, the string types, SET order). A GraphicString,
 *  ObjectDescriptor or GeneralString is accepted only in ASCII graphic characters and spaces, so a
 *  control character or DELETE in one is refused. A universal type the guard holds no content rule for
 *  (VideotexString, TIME, the IRI types) is refused, as is a value nesting more than 48 levels below
 *  itself, and a context, application or private-class primitive is accepted as its octets when the
 *  TLV is DER. The writer applies the same rules, so a value read here passes the DER check of
 *  `guard.der.tlvToWrite`. The node is returned as `schema.any()` returns it, and the value is
 *  encoded the same way. `reason` is the last segment of the refusal code, joined to the walk's own
 *  prefix. */
function strictOpenValue(reason, label) {
  return schema.decode(function (n, ctx) {
    openValueDer(n, ctx, ctx.E, ctx.prefix + "/" + reason, label);
    return n;
  }, function (v) { return _isBuffer(v) ? v : v.bytes; });
}

/** @internal The walk context of a structure whose encoding is BER (a PKCS#12 PFX under RFC 7292
 *  sec. 4, and the SignedData, EncryptedData and EnvelopedData it carries). An open-type value read
 *  under it follows the enclosing encoding, so `openValueDer` keeps a value the BER codec accepted
 *  as its octets. A copy is returned, and the flag is an own property, so a value inherited from a
 *  prototype does not turn it on. A rule the standard states in DER regardless of the envelope, such
 *  as the signed attributes of RFC 5652 sec. 5.3, is checked by its reader whatever this says. */
function berContext(ctx) {
  var out = intrinsic.create(null);
  _forEach(intrinsic.keys(ctx), function (k) { out[k] = ctx[k]; });
  out.berOpenValues = true;
  return out;
}

function isBerContext(ctx) {
  return !!ctx && typeof ctx === "object" && _hasOwn(ctx, "berOpenValues") && ctx.berOpenValues === true;
}

/** @internal The walk context of format `ns` for a structure another format's walk carries: the caps
 *  and budget of `ctx`, and the BER context when `ctx` is one. `schema.withResources` carries all
 *  three. */
function carriedContext(ns, ctx) {
  return schema.withResources(ns, ctx);
}

/** @internal The DER content check of an open-type value, `guard.der.element`, skipped under a
 *  `berContext`. */
function openValueDer(n, ctx, E, code, label) {
  if (isBerContext(ctx)) return;
  guard.der.element(n, E, code, label);
}

/** @internal AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY DEFINED
 *  BY algorithm OPTIONAL } (RFC 5280 sec. 4.1.1.2). The parameters are an open type and are held to
 *  DER through `strictOpenValue`, whatever the algorithm; a value refused there carries the codec's
 *  reason as its cause. */
function algorithmIdentifier(ns, opts) {
  opts = opts || _create(null);
  return schema.seq([
    schema.field("algorithm", schema.oidLeaf()),
    schema.optional("parameters", strictOpenValue("bad-algorithm-parameters", "the AlgorithmIdentifier parameters"),
      { whenAny: true }),
  ], {
    assert: opts.implicitTag != null ? "implicit" : "sequence", implicitTag: opts.implicitTag,
    arity: { min: 1 }, code: ns.prefix + "/bad-algorithm-identifier", what: "AlgorithmIdentifier",
    build: function (m, ctx) {
      var dotted = m.fields.algorithm.value;
      if (m.fields.parameters.present && ctx.oid.paramsMustBeAbsent(dotted)) {
        throw ctx.E(ctx.prefix + "/bad-algorithm-parameters",
          "the " + (ctx.oid.name(dotted) || dotted) + " AlgorithmIdentifier parameters field MUST be absent");
      }
      return { oid: dotted, name: ctx.oid.name(dotted) || null, parameters: m.fields.parameters.present ? m.fields.parameters.node.bytes : null };
    },
  });
}

/** @internal IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
 *  (RFC 5652 sec. 10.2.4). CMS names the type and RFC 9763 sec. 3.1 reuses it inside a CSR attribute,
 *  so the shape is defined once and each caller supplies its own code and name for the refusal. */
function issuerAndSerialNumber(ns, opts) {
  opts = opts || _create(null);
  return schema.seq([
    schema.field("issuer", name(ns)),
    schema.field("serialNumber", schema.integerLeaf()),
  ], {
    assert: "sequence", arity: { exact: 2 },
    code: opts.code || (ns.prefix + "/bad-issuer-and-serial"), what: opts.what || "IssuerAndSerialNumber",
    build: function (m) {
      return {
        issuer: m.fields.issuer.value.result,
        serialNumber: m.fields.serialNumber.value,
        serialNumberHex: _bufToString(m.fields.serialNumber.node.content, "hex"),
      };
    },
  });
}

/** @internal The digest a signature algorithm OID names, where it names one. RFC 9763 sec. 4.1 reads
 *  this relation directly ("a hash algorithm explicitly indicated by the related certificate's
 *  signature OID"), and an algorithm whose OID fixes no digest, such as Ed25519 or ML-DSA, is absent
 *  rather than mapped to a default. The value is the registry name, so a caller that needs its own
 *  spelling maps from one table instead of carrying a second copy of the relation. */
var SIG_OID_DIGEST_ROWS = [
  ["sha1WithRSAEncryption", "sha1"], ["sha256WithRSAEncryption", "sha256"],
  ["sha384WithRSAEncryption", "sha384"], ["sha512WithRSAEncryption", "sha512"],
  ["ecdsaWithSHA1", "sha1"], ["ecdsaWithSHA256", "sha256"],
  ["ecdsaWithSHA384", "sha384"], ["ecdsaWithSHA512", "sha512"],
  ["sha1", "sha1"], ["sha256", "sha256"], ["sha384", "sha384"], ["sha512", "sha512"],
  ["sha3-256", "sha3-256"], ["sha3-512", "sha3-512"],
  ["id-RSASSA-PSS-SHAKE128", "shake128"], ["id-RSASSA-PSS-SHAKE256", "shake256"],
];
/** @internal The digest output length in octets, for the readers that hold a hash value to the length
 *  of the algorithm named beside it. A SHAKE is absent: its output length is a parameter of the use,
 *  not of the algorithm, so there is no single length to hold a value to. */
var DIGEST_LENGTH_ROWS = [
  ["sha1", 20], ["sha256", 32], ["sha384", 48], ["sha512", 64],
  ["sha3-256", 32], ["sha3-512", 64],
];
function digestLengths() {
  var out = _create(null);
  _forEach(DIGEST_LENGTH_ROWS, function (r) { out[r[0]] = r[1]; });
  return out;
}
var DIGEST_LENGTHS = digestLengths();
/** @internal Keyed by dotted OID through the registry the caller passes, this module taking its
 *  registry as a parameter rather than requiring it. A row whose name the registry does not carry
 *  throws rather than being skipped: a skipped row is a digest the readers silently stop deriving,
 *  which reads as "this certificate names no hash" on a certificate that names one. */
function signatureDigestNames(oidRegistry) {
  var out = _create(null);
  _forEach(SIG_OID_DIGEST_ROWS, function (r) {
    var dotted = oidRegistry.byName(r[0]);
    if (!dotted) throw new Error("schema-pkix: the signature-digest table names " + r[0] + ", which the OID registry does not carry");
    out[dotted] = r[1];
  });
  return out;
}

function pbkdf2Params(ns) {
  return schema.seq([
    schema.field("salt", schema.octetString()),
    schema.field("iterationCount", schema.integerLeaf()),
    schema.optional("keyLength", schema.integerLeaf(), { whenUniversal: [asn1.TAGS.INTEGER] }),
    schema.optional("prf", algorithmIdentifier(ns), { whenUniversal: [asn1.TAGS.SEQUENCE] }),
  ], {
    assert: "sequence", code: ns.prefix + "/bad-mac-data", what: "PBKDF2-params",
    build: function (m, ctx) {
      var hmacSha1 = ctx.oid.byName("hmacWithSHA1");
      if (!m.fields.keyLength.present) {
        throw ctx.E(ctx.prefix + "/bad-mac-data", "PBMAC1 PBKDF2-params must carry keyLength (RFC 9579 sec. 5)");
      }
      var iterationCount = guard.range.positiveInt31(m.fields.iterationCount.value, ctx.E, ctx.prefix + "/bad-mac-data", "PBKDF2 iterationCount");
      var keyLength = guard.range.positiveInt31(m.fields.keyLength.value, ctx.E, ctx.prefix + "/bad-mac-data", "PBKDF2 keyLength");
      var prf = m.fields.prf.present ? m.fields.prf.value.result : null;
      var pp = prf ? prf.parameters : null;
      if (prf && prf.oid === hmacSha1 && pp !== null && guard.der.isNull(pp)) {
        throw ctx.E(ctx.prefix + "/bad-mac-data", "a PBKDF2 prf equal to its DEFAULT algid-hmacWithSHA1 must be omitted (X.690 sec. 11.5, RFC 8018 sec. 5.2)");
      }
      if (prf && pp !== null && !guard.der.isNull(pp)) {
        throw ctx.E(ctx.prefix + "/bad-mac-data", "the PBKDF2 prf parameters must be absent or NULL (RFC 8018 App. B.1)");
      }
      return {
        salt: m.fields.salt.value,
        iterationCount: iterationCount,
        keyLength: keyLength,
        prfOid: prf ? prf.oid : hmacSha1,
        prfName: prf ? prf.name : "hmacWithSHA1",
      };
    },
  });
}

function pbmac1Params(ns) {
  return schema.seq([
    schema.field("keyDerivationFunc", schema.seq([
      schema.field("algorithm", schema.oidLeaf()),
      schema.field("parameters", pbkdf2Params(ns)),
    ], { assert: "sequence", arity: { exact: 2 }, code: ns.prefix + "/bad-mac-data", what: "PBMAC1 keyDerivationFunc" })),
    schema.field("messageAuthScheme", algorithmIdentifier(ns)),
  ], {
    assert: "sequence", arity: { exact: 2 }, code: ns.prefix + "/bad-mac-data", what: "PBMAC1-params",
    build: function (m, ctx) {
      var kdf = m.fields.keyDerivationFunc.value;
      if (kdf.fields.algorithm.value !== ctx.oid.byName("pbkdf2")) {
        throw ctx.E(ctx.prefix + "/bad-mac-data", "PBMAC1 keyDerivationFunc must be PBKDF2 (RFC 9579 sec. 4)");
      }
      var scheme = m.fields.messageAuthScheme.value.result;
      var sp = scheme.parameters;
      if (sp !== null && !guard.der.isNull(sp)) {
        throw ctx.E(ctx.prefix + "/bad-mac-data", "the PBMAC1 messageAuthScheme parameters must be absent or NULL (RFC 8018 App. B.1)");
      }
      return {
        kdf: kdf.fields.parameters.value.result,
        schemeOid: scheme.oid,
        schemeName: scheme.name,
      };
    },
  });
}

/** @internal The distinguished-name attributes RFC 5280 App. A.1 and X.520 type as a string type
 *  other than DirectoryString, by attribute name, with the universal tag of that type. The builder
 *  writes a text value of one of these as that type and refuses a `#hex` value of any other. */
var DN_VALUE_TAG = _create(null);
_forEach([["x121Address", asn1.TAGS.NUMERIC_STRING], ["internationalISDNNumber", asn1.TAGS.NUMERIC_STRING],
  ["countryName", asn1.TAGS.PRINTABLE_STRING], ["jurisdictionCountryName", asn1.TAGS.PRINTABLE_STRING],
  ["distinguishedNameQualifier", asn1.TAGS.PRINTABLE_STRING], ["serialNumber", asn1.TAGS.PRINTABLE_STRING],
  ["emailAddress", asn1.TAGS.IA5_STRING], ["domainComponent", asn1.TAGS.IA5_STRING]], function (r) { DN_VALUE_TAG[r[0]] = r[1]; });
intrinsic.freeze(DN_VALUE_TAG);
var DN_KNOWN_NAMES = [];
_forEach(intrinsic.keys(DN_VALUE_TAG), function (n) { _push(DN_KNOWN_NAMES, n); });
_forEach(intrinsic.keys(DN_SHORT), function (n) { if (!_hasOwn(DN_VALUE_TAG, n)) _push(DN_KNOWN_NAMES, n); });
intrinsic.freeze(DN_KNOWN_NAMES);

/** @internal The toolkit's own OID assignments, taken when this module loads and before a caller can
 *  register anything. An OID the toolkit assigns is a distinguished-name attribute type when it lies
 *  under the X.520 attributeType arc 2.5.4, or when `C.NAMES.DN_SHORT` publishes it as a name
 *  attribute from another arc (emailAddress, domainComponent, userId, the jurisdiction attributes).
 *  Every other OID the toolkit assigns names an algorithm, an extension or another structure. An OID
 *  the toolkit does not assign is a private attribute type. */
var SEED_OID_NAME = oidModule.all();
var X520_ATTRIBUTE_ARC = "2.5.4.";
function isDnAttributeOid(dotted) {
  var seeded = SEED_OID_NAME[dotted];
  if (seeded === undefined) return true;
  var arcLen = X520_ATTRIBUTE_ARC.length;
  if (dotted.length > arcLen && _strSlice(dotted, 0, arcLen) === X520_ATTRIBUTE_ARC) return true;
  return _hasOwn(DN_SHORT, seeded);
}
/** @internal The arcs the standard directory attribute types are assigned under: X.520 attributeType
 *  (2.5.4), PKCS #9 (1.2.840.113549.1.9, RFC 2985) and the COSINE pilot attribute type arc
 *  (0.9.2342.19200300.100.1, RFC 4524). An OID under one of them names a standard attribute type
 *  whether or not the toolkit registers it. Each entry ends in "." so only a descendant matches. */
var STANDARD_ATTRIBUTE_ARCS = intrinsic.freeze([
  oidModule.fromArcs([2, 5, 4]) + ".",
  oidModule.fromArcs([1, 2, 840, 113549, 1, 9]) + ".",
  oidModule.fromArcs([0, 9, 2342, 19200300, 100, 1]) + ".",
]);
/** @internal Whether `dotted` lies under one of STANDARD_ATTRIBUTE_ARCS. */
function isStandardAttributeArcOid(dotted) {
  if (typeof dotted !== "string") return false;
  for (var i = 0; i < STANDARD_ATTRIBUTE_ARCS.length; i++) {
    var arc = STANDARD_ATTRIBUTE_ARCS[i];
    if (dotted.length > arc.length && _strSlice(dotted, 0, arc.length) === arc) return true;
  }
  return false;
}
/** @internal The name the toolkit assigns `dotted`, or undefined for an OID it does not assign. */
function seedOidName(dotted) { return SEED_OID_NAME[dotted]; }

/** @internal How the builder writes a value of the attribute type `typeOid`. The decision is made on
 *  the OID: a name below applies only when the registry's own OID for that name is `typeOid`, so a
 *  name a caller registers for another OID does not carry that attribute's rules to it. `syntax` is
 *  "typed" for a row of DN_VALUE_TAG, whose text is written as `tag`; "directoryString" for another
 *  attribute `C.NAMES.DN_SHORT` publishes, whose text is written as UTF8String and whose `#hex` value
 *  must be a DirectoryString member; "foreign" for an OID the toolkit assigns to something other than
 *  a distinguished-name attribute type, whose value is only written from `#hex`, unchanged; or
 *  "opaque" for an attribute type whose syntax the toolkit does not know, whose text is written as
 *  UTF8String and whose `#hex` value is written unchanged. */
function dnValueSyntax(oidRegistry, typeOid) {
  for (var i = 0; i < DN_KNOWN_NAMES.length; i++) {
    var n = DN_KNOWN_NAMES[i];
    if (oidRegistry.byName(n) !== typeOid) continue;
    if (_hasOwn(DN_VALUE_TAG, n)) return { name: n, syntax: "typed", tag: DN_VALUE_TAG[n] };
    return { name: n, syntax: "directoryString", tag: asn1.TAGS.UTF8_STRING };
  }
  if (!isDnAttributeOid(typeOid)) return { name: null, syntax: "foreign", tag: null };
  return { name: null, syntax: "opaque", tag: asn1.TAGS.UTF8_STRING };
}

function attrValueToString(ns) {
  return schema.decode(function (node, ctx) {
    var s;
    try { s = asn1.read.string(node); }
    catch (e) {
      if (!e || (e.code !== "asn1/expected-string" && e.code !== "asn1/expected-primitive")) {
        throw ns.E(ns.prefix + "/bad-atv", "malformed string in attribute value: " + ((e && e.message) || _String(e)));
      }
      /** @internal NumericString is a character string (X.680 sec. 41), the syntax X.520 gives
       *  x121Address and internationalISDNNumber, and is read as its text like every other string
       *  type read here. RFC 4518 sec. 2.1 transcodes every character string to Unicode before a
       *  comparison, so a name comparison reads this text, and `guard.name` applies the matching
       *  rule of the attribute type, including the sec. 2.6.2 space removal for numericStringMatch.
       *  `attributeTypeAndValue` replaces the text with `#hex` for an attribute type whose syntax
       *  the toolkit does not know. */
      if (node.tagClass === "universal" && node.tagNumber === asn1.TAGS.NUMERIC_STRING) {
        try { s = asn1.read.numericString(node); }
        catch (e2) { throw ns.E(ns.prefix + "/bad-atv", "malformed NumericString in attribute value: " + ((e2 && e2.message) || _String(e2))); }
        return s;
      }
      /** @internal Any other value is rendered as RFC 4514 sec. 2.4 `#hex` of its encoding, after the
       *  encoding is held to DER: the signed data is DER (RFC 5280 sec. 4.1), and the hex form is the
       *  value's identity in a name comparison. The value's type is not checked against the attribute
       *  type here. RFC 5280 sec. 4.1.2.4 states the encodings a conforming CA uses, and the encoding a
       *  certificate arrived in is a profile question for the linter rather than a parse refusal.
       *  A name inside a BER structure follows that encoding, under `berContext`. */
      openValueDer(node, ctx, ns.E, ns.prefix + "/bad-atv", "the attribute value");
      return "#" + _bufToString(node.bytes, "hex");
    }
    if (_charAt(s, 0) === "#" || _charAt(s, 0) === "\\") return "\\" + s;
    return s;
  }, function (value) {
    if (typeof value === "string" && _charAt(value, 0) === "\\") return asn1.build.utf8(_strSlice(value, 1));
    if (typeof value === "string" && _charAt(value, 0) === "#") {
      var hex = _strSlice(value, 1);
      if (hex.length === 0) {
        throw ns.E(ns.prefix + "/bad-atv", "a #hex attribute value must be a non-empty even run of hex digits (RFC 4514 sec. 2.4)");
      }
      var raw = guard.encoding.hex(hex, null, ns.E, ns.prefix + "/bad-atv", "a #hex attribute value");
      /** @internal Held to the DER rule the reader applies, so the writer emits no value the reader
       *  refuses, and the DER check accepts every value the reader returns as `#hex`. */
      return guard.der.tlvToWrite(raw, ns.E, ns.prefix + "/bad-atv", "a #hex attribute value");
    }
    return asn1.build.utf8(value);
  });
}

var _escapeDnValue = guard.name.escapeDnValue;

function _dnDisplayValue(v) {
  if (typeof v !== "string") return v;
  if (_charAt(v, 0) === "#") return v;
  return _escapeDnValue(_charAt(v, 0) === "\\" ? _strSlice(v, 1) : v);
}

function time(ns) {
  var base = schema.time(ns);
  return schema.decode(function (n, ctx) {
    var d = base.fn(n, ctx);
    if (n.tagNumber === asn1.TAGS.GENERALIZED_TIME) {
      var y = _getUTCFullYear(d);
      if (y >= 1950 && y < 2050) {
        throw ctx.E(ctx.prefix + "/bad-time", "a date through 2049 must be encoded as UTCTime, not GeneralizedTime (RFC 5280 sec. 4.1.2.5)");
      }
    }
    return d;
  }, base.write);
}

function attributeTypeAndValue(ns) {
  return schema.seq([
    schema.field("type", schema.oidLeaf()),
    schema.field("value", attrValueToString(ns)),
  ], {
    assert: "sequence", arity: { min: 2 }, code: ns.prefix + "/bad-atv", what: "AttributeTypeAndValue",
    build: function (m, ctx) {
      var typeOid = m.fields.type.value;
      var value = m.fields.value.value;
      /** @internal A string value is given as text when the builder writes that text back as the
       *  string type it was read from, or when the attribute type names its own string rules
       *  (`dnValueSyntax`). The builder writes the text of an attribute type whose syntax the toolkit
       *  does not know as UTF8String, so a value of that type in any other string type is given as
       *  RFC 4514 sec. 2.4 `#hex`, which the builder writes unchanged. A value of an OID the toolkit
       *  assigns to something other than an attribute type is given as `#hex` in every string type,
       *  the one form the builder writes under that type. A name comparison (`guard.name.rdnEqual`)
       *  reads the text a `#hex` character string encodes, so the string type does not decide it. */
      var valueNode = m.fields.value.node;
      var valueSyntax = _charAt(value, 0) === "#" ? null : dnValueSyntax(ctx.oid, typeOid).syntax;
      if (valueSyntax === "foreign" ||
          (valueSyntax === "opaque" && valueNode.tagNumber !== asn1.TAGS.UTF8_STRING)) {
        openValueDer(valueNode, ctx, ns.E, ns.prefix + "/bad-atv", "the attribute value");
        value = "#" + _bufToString(valueNode.bytes, "hex");
      }
      return { type: typeOid, name: ctx.oid.name(typeOid) || null, value: value };
    },
  });
}
function relativeDistinguishedName(ns) {
  return schema.setOf(attributeTypeAndValue(ns), { assert: "set", min: 1, code: ns.prefix + "/bad-rdn", what: "RelativeDistinguishedName" });
}
function name(ns, opts) {
  opts = opts || _create(null);
  function nameBuild(m) {
    var rdns = [], parts = [];
    _forEach(m.items, function (rdnItem) {
      var atvs = [], atvParts = [];
      _forEach(rdnItem.value.items, function (atvItem) {
        var a = atvItem.value.result;
        _push(atvs, a);
        var label = (a.name && _hasOwn(DN_SHORT, a.name) && DN_SHORT[a.name]) ||
          (guard.name.isAttributeDescriptor(a.name) ? a.name : a.type);
        _push(atvParts, label + "=" + _dnDisplayValue(a.value));
      });
      _push(rdns, atvs);
      _push(parts, _join(atvParts, "+"));
    });
    return { rdns: rdns, dn: _join(parts, ", "), bytes: opts.implicitTag != null ? asn1.sequenceTlv(m.node) : m.node.bytes };
  }
  if (opts.implicitTag != null) {
    return schema.implicitSeqOf(opts.implicitTag, relativeDistinguishedName(ns), {
      code: ns.prefix + "/bad-name", what: "Name", build: nameBuild });
  }
  return schema.seqOf(relativeDistinguishedName(ns), {
    assert: "sequence", code: ns.prefix + "/bad-name", what: "Name", build: nameBuild });
}

function generalizedTime(ns, opts) {
  opts = opts || _create(null);
  var code = opts.code || (ns.prefix + "/bad-time");
  var message = opts.message || "the time must be a GeneralizedTime";
  var readOpts = opts.allowFractional ? { allowFractional: true } : undefined;
  return schema.decode(function (n, ctx) {
    if (n.tagClass !== "universal" || n.tagNumber !== asn1.TAGS.GENERALIZED_TIME) {
      throw ctx.E(code, message);
    }
    return asn1.read.time(n, readOpts);
  });
}

function utf8Text(ns, opts) {
  opts = opts || _create(null);
  var code = opts.code || (ns.prefix + "/bad-freetext");
  var message = opts.message || "the element must be a UTF8String";
  return schema.decode(function (n, ctx) {
    if (n.tagClass !== "universal" || n.tagNumber !== asn1.TAGS.UTF8_STRING) {
      throw ctx.E(code, message);
    }
    return asn1.read.string(n);
  });
}

function rawNonEmptySequence(ns, opts) {
  opts = opts || _create(null);
  var code = opts.code || (ns.prefix + "/bad-sequence");
  var message = opts.message || "expected a non-empty universal SEQUENCE";
  return schema.decode(function (n, ctx) {
    if (!(n.tagClass === "universal" && n.tagNumber === asn1.TAGS.SEQUENCE && n.children && n.children.length >= 1)) {
      throw ctx.E(code, message);
    }
    return n.bytes;
  });
}

var CRL_REASON_NAMES = constants.NAMES.CRL_REASON;

/** @internal The criticality RFC 5280 (and RFC 6962 for the poison) fixes for a certificate
 *  extension, by extension name, each with its clause. One table for the two consumers that state
 *  the rule: the certificate signer refuses to write an extension against it, and the certificate
 *  lint profile reports one that arrived against it. Extensions whose criticality the CA chooses
 *  (basicConstraints, keyUsage, the alternative names) are absent. */
var CERT_FIXED_CRITICALITY_ROWS = [
  ["authorityKeyIdentifier", false, "RFC 5280 sec. 4.2.1.1"], ["subjectKeyIdentifier", false, "RFC 5280 sec. 4.2.1.2"],
  ["subjectDirectoryAttributes", false, "RFC 5280 sec. 4.2.1.8"], ["nameConstraints", true, "RFC 5280 sec. 4.2.1.10"],
  ["policyConstraints", true, "RFC 5280 sec. 4.2.1.11"], ["inhibitAnyPolicy", true, "RFC 5280 sec. 4.2.1.14"],
  ["freshestCRL", false, "RFC 5280 sec. 4.2.1.15"], ["authorityInfoAccess", false, "RFC 5280 sec. 4.2.2.1"],
  ["subjectInfoAccess", false, "RFC 5280 sec. 4.2.2.2"],
  ["precertificatePoison", true, "RFC 6962 sec. 3.1"],
  ["ipAddrBlocks", true, "RFC 3779 sec. 2.2.2"], ["autonomousSysIds", true, "RFC 3779 sec. 3.2.2"],
  ["ipAddrBlocksV2", true, "RFC 8360 sec. 4.2.2, RFC 3779 sec. 2.2.2"],
  ["autonomousSysIdsV2", true, "RFC 8360 sec. 4.2.2, RFC 3779 sec. 3.2.2"],
];
/** @internal The criticality RFC 5280 sec. 5.2 fixes for a CRL extension. issuerAltName is absent:
 *  sec. 5.2.2 states its criticality as a SHOULD, and carrying it in a table of MUSTs would promote
 *  the requirement level the clause states. */
var CRL_FIXED_CRITICALITY_ROWS = [
  ["authorityKeyIdentifier", false, "RFC 5280 sec. 5.2.1"], ["cRLNumber", false, "RFC 5280 sec. 5.2.3"],
  ["deltaCRLIndicator", true, "RFC 5280 sec. 5.2.4"], ["issuingDistributionPoint", true, "RFC 5280 sec. 5.2.5"],
  ["freshestCRL", false, "RFC 5280 sec. 5.2.6"], ["authorityInfoAccess", false, "RFC 5280 sec. 5.2.7"],
];

/** @internal The criticality RFC 5280 sec. 5.3 fixes for a CRL ENTRY extension. Three consumers read
 *  this one table: the CRL signer, the linter, and the OCSP signer, since RFC 6960 sec. 4.4.5
 *  carries the same extensions into a SingleResponse. */
var CRL_ENTRY_FIXED_CRITICALITY_ROWS = [
  ["reasonCode", false, "RFC 5280 sec. 5.3.1"], ["invalidityDate", false, "RFC 5280 sec. 5.3.2"],
  ["certificateIssuer", true, "RFC 5280 sec. 5.3.3"],
];

/** @internal A criticality table keyed by dotted OID through the registry the caller passes, since
 *  this module takes its registry as a parameter rather than requiring it. */
function _criticalityTable(rows, oidRegistry) {
  var table = _create(null);
  _forEach(rows, function (r) {
    table[oidRegistry.byName(r[0])] = { critical: r[1], citation: r[2] };
  });
  return table;
}
function certFixedCriticality(oidRegistry) { return _criticalityTable(CERT_FIXED_CRITICALITY_ROWS, oidRegistry); }
function crlFixedCriticality(oidRegistry) { return _criticalityTable(CRL_FIXED_CRITICALITY_ROWS, oidRegistry); }
function crlEntryFixedCriticality(oidRegistry) { return _criticalityTable(CRL_ENTRY_FIXED_CRITICALITY_ROWS, oidRegistry); }

var GN_CONSTRUCTED = _assign(_create(null), { 0: 1, 3: 1, 4: 1, 5: 1 });
var GN_IA5 = _assign(_create(null), { 1: 1, 2: 1, 6: 1 });
/** @internal DirectoryString ::= CHOICE { teletexString, printableString, universalString,
 * utf8String, bmpString } (RFC 5280 sec. 4.1.2.4). */
var DIRECTORY_STRING_TAGS = [asn1.TAGS.UTF8_STRING, asn1.TAGS.PRINTABLE_STRING, asn1.TAGS.TELETEX_STRING,
  asn1.TAGS.UNIVERSAL_STRING, asn1.TAGS.BMP_STRING];
function generalName(ns, opts) {
  opts = opts || _create(null);
  var code = opts.code || (ns.prefix + "/bad-general-name");
  var decodeValue = opts.decodeValue === true;
  var subtreeBase = opts.subtreeBase === true;
  var NAME = name(ns);
  return schema.decode(function (n, ctx) {
    if (n.tagClass !== "context" || n.tagNumber < 0 || n.tagNumber > 8) {
      throw ctx.E(code, "value must be a GeneralName (context tag [0]..[8]) (RFC 5280 sec. 4.2.1.6)");
    }
    var t = n.tagNumber;
    var constructed = !!n.children;
    var value;
    if (GN_CONSTRUCTED[t]) {
      if (!constructed || n.children.length < 1) throw ctx.E(code, "GeneralName [" + t + "] must be a non-empty constructed value (RFC 5280 sec. 4.2.1.6)");
      if (t === 0) {
        if (n.children.length !== 2) throw ctx.E(code, "GeneralName otherName [0] must be a SEQUENCE { type-id, value [0] }");
        var typeId;
        try { typeId = asn1.read.oid(n.children[0]); }
        catch (e) { throw ctx.E(code, "GeneralName otherName [0] must lead with a type-id OBJECT IDENTIFIER", e); }
        var ov = n.children[1];
        if (!(ov.tagClass === "context" && ov.tagNumber === 0 && ov.children && ov.children.length === 1)) {
          throw ctx.E(code, "GeneralName otherName [0] value must be a [0] EXPLICIT wrapper carrying exactly one value");
        }
        if (decodeValue) value = { typeId: typeId, valueBytes: ov.children[0].bytes };
      } else if (t === 4) {
        if (n.children.length !== 1) throw ctx.E(code, "GeneralName directoryName [4] must wrap exactly one Name");
        var dnMatch = schema.walk(NAME, n.children[0], ctx);
        if (decodeValue) value = dnMatch.result;
      } else if (t === 3) {
        /** @internal ORAddress opens with the BuiltInStandardAttributes SEQUENCE (X.411), so an arm
         * carrying its tag over some other value is not an address. What the components hold is an
         * X.400 structure this does not read, and every one of them is optional, so an address whose
         * components are all empty is still a conforming address and is not refused here. */
        if (!schema.isUniversal(n.children[0], asn1.TAGS.SEQUENCE)) {
          throw ctx.E(code, "GeneralName x400Address [3] must be an ORAddress opening with the BuiltInStandardAttributes SEQUENCE (X.411)");
        }
      } else if (t === 5) {
        /** @internal EDIPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
         * partyName [1] DirectoryString } (RFC 5280 sec. 4.2.1.6). partyName is not optional, the
         * two arms are ordered, and a DirectoryString is SIZE (1..MAX), so an empty one is not one. */
        var ediKids = n.children;
        if (ediKids.length > 2) throw ctx.E(code, "GeneralName ediPartyName [5] holds at most nameAssigner [0] and partyName [1] (RFC 5280 sec. 4.2.1.6)");
        for (var ei = 0; ei < ediKids.length; ei++) {
          var ediArm = ediKids[ei];
          if (!schema.isContextInRange(ediArm, 0, 1) || !ediArm.children || ediArm.children.length !== 1) {
            throw ctx.E(code, "GeneralName ediPartyName [5] arms must be [0] or [1] wrapping exactly one DirectoryString");
          }
          if (!schema.isUniversalOneOf(ediArm.children[0], DIRECTORY_STRING_TAGS)) {
            throw ctx.E(code, "GeneralName ediPartyName [5] arm must hold a DirectoryString");
          }
          var ediText;
          try { ediText = asn1.read.string(ediArm.children[0]); }
          catch (e) { throw ctx.E(code, "GeneralName ediPartyName [5] arm is not the string its tag claims", e); }
          if (ediText.length === 0) throw ctx.E(code, "GeneralName ediPartyName [5] DirectoryString must be SIZE (1..MAX)");
        }
        if (ediKids.length === 2) {
          if (ediKids[0].tagNumber !== 0 || ediKids[1].tagNumber !== 1) {
            throw ctx.E(code, "GeneralName ediPartyName [5] must order nameAssigner [0] before partyName [1]");
          }
        } else if (ediKids[0].tagNumber !== 1) {
          throw ctx.E(code, "GeneralName ediPartyName [5] requires partyName [1]; nameAssigner [0] alone is not a name");
        }
      }
    } else {
      if (constructed) throw ctx.E(code, "GeneralName [" + t + "] must be primitive (X.690 sec. 10.2)");
      if (GN_IA5[t]) {
        /** @internal RFC 5280 sec. 4.2.1.6 forbids a zero-length IA5String where a GeneralName names
         * something: "subjectAltName extensions with a dNSName of ' ' MUST NOT be used". Sec.
         * 4.2.1.10 places no length floor on a subtree BASE, where an empty one names every name of
         * that form, which is how a technically-constrained sub-CA excludes a whole form. Scoped on
         * subtreeBase the same way the iPAddress rule below it is, so the prohibition keeps holding
         * everywhere a GeneralName is a name. */
        if (!subtreeBase && n.content.length === 0) throw ctx.E(code, "GeneralName [" + t + "] must be a non-empty IA5String");
        guard.name.assertPrintableIa5(n.content, ctx.E, code, "GeneralName [" + t + "]");
        if (decodeValue) value = _bufToString(n.content, "latin1");
      } else if (t === 7) {
        if (subtreeBase) {
          if (n.content.length !== 8 && n.content.length !== 32) throw ctx.E(code, "GeneralName iPAddress [7] subtree base must be an 8- or 32-octet address+mask (RFC 5280 sec. 4.2.1.10)");
        } else if (n.content.length !== 4 && n.content.length !== 16) {
          throw ctx.E(code, "GeneralName iPAddress [7] must be a 4- or 16-octet address");
        }
        if (decodeValue) value = _bufferConcat([n.content]);
      } else if (t === 8) {
        var regId;
        try { regId = asn1.decodeOidContent(n.content); }
        catch (e) { throw ctx.E(code, "GeneralName registeredID [8] must be a valid OBJECT IDENTIFIER", e); }
        if (decodeValue) value = regId;
      }
    }
    var out = { bytes: n.bytes, tagClass: n.tagClass, tagNumber: n.tagNumber };
    if (decodeValue) out.value = value === undefined ? null : value;
    return out;
  });
}

function generalNames(ns, opts) {
  opts = opts || _create(null);
  var code = opts.code || (ns.prefix + "/bad-general-names");
  var gn = generalName(ns, { code: code, decodeValue: opts.decodeValue === true, subtreeBase: opts.subtreeBase === true });
  function build(m) { return { names: _map(m.items, function (it) { return it.value; }), bytes: m.node.bytes }; }
  if (opts.implicitTag != null) {
    return schema.implicitSeqOf(opts.implicitTag, gn, { min: 1, code: code, what: opts.what || "GeneralNames", build: build });
  }
  return schema.seqOf(gn, { assert: "sequence", min: 1, code: code, what: opts.what || "GeneralNames", build: build });
}

function distributionPointName(ns, node, code) {
  if (node && node.tagClass === "context" && node.tagNumber === 0) {
    var gns = schema.walk(generalNames(ns, { implicitTag: 0, code: code, what: "DistributionPointName fullName" }), node, ns).result;
    return { kind: "fullName", names: _map(gns.names, function (n) { return n.bytes; }) };
  }
  if (node && node.tagClass === "context" && node.tagNumber === 1) {
    schema.walk(schema.implicitSetOf(1, attributeTypeAndValue(ns), {
      min: 1, code: code, what: "DistributionPointName nameRelativeToCRLIssuer" }), node, ns);
    return { kind: "rdn", bytes: node.bytes };
  }
  throw ns.E(code, "DistributionPointName must be fullName [0] or nameRelativeToCRLIssuer [1] (RFC 5280 sec. 4.2.1.13)");
}

var _KU_DECODER = new _WeakMapI();
function keyUsageOf(ns, cert, E, code, label) {
  var exts = (cert && cert.extensions) || [];
  var want = ns.oid.byName("keyUsage");
  for (var i = 0; i < exts.length; i++) {
    if (exts[i].oid !== want || exts[i].value == null) continue;
    var dec = _weakGet(_KU_DECODER, ns);
    if (!dec) { dec = certExtensionDecoders(ns).byOid[want]; _weakSet(_KU_DECODER, ns, dec); }
    try { return dec(exts[i].value); }
    catch (e) { throw E(code, "the " + label + " keyUsage extension is malformed", e); }
  }
  return null;
}

/** @internal The extendedKeyUsage purposes a certificate asserts, or null when it carries no such
 * extension. A malformed extension throws through the caller's ErrorClass; it never reads as an
 * empty set. */
var _EKU_DECODER = new _WeakMapI();
function extKeyUsageOf(ns, cert, E, code, label) {
  var exts = (cert && cert.extensions) || [];
  var want = ns.oid.byName("extKeyUsage");
  for (var i = 0; i < exts.length; i++) {
    if (exts[i].oid !== want || exts[i].value == null) continue;
    var dec = _weakGet(_EKU_DECODER, ns);
    if (!dec) { dec = certExtensionDecoders(ns).byOid[want]; _weakSet(_EKU_DECODER, ns, dec); }
    try { return dec(exts[i].value); }
    catch (e) { throw E(code, "the " + label + " extendedKeyUsage extension is malformed", e); }
  }
  return null;
}

/**
 * @internal Whether a certificate ASSERTS a key purpose, for a rule that requires the assertion to be
 * present. RFC 5280 sec. 4.2.1.12 constrains a certificate only when the extension is there, so an
 * absent extendedKeyUsage permits every purpose and satisfies `pki.path.validate`'s `requiredEku`. A
 * profile that reads the purpose as an authorization statement (RFC 6960's id-kp-OCSPSigning
 * responder, RFC 9483 sec. 4.1.6's id-kp-cmKGA key generation authority) needs the opposite reading:
 * the certificate must say so. This returns false for an absent, empty, malformed, or
 * differently-purposed extension, and true only when the named purpose is listed.
 *
 * @enforced-by behavioral -- an absent extension answering an authorization question has no
 * rename-proof code shape; each consumer's RED conformance vector drives the shipped verb on a
 * certificate with no extendedKeyUsage and asserts the refusal.
 */
function assertsPurpose(ns, cert, purposeOid) {
  var purposes;
  try { purposes = extKeyUsageOf(ns, cert, ns.E, ns.prefix + "/bad-extension-value", "certificate"); }
  catch (_e) { return false; }
  if (!purposes) return false;
  return guard.list.contains(purposes, purposeOid);
}

function issuingDistributionPoint(code) {
  return schema.seq([
    schema.trailing([
      { tag: 0, name: "distributionPoint", schema: schema.any() },
      { tag: 1, name: "onlyContainsUserCerts", schema: schema.implicitBoolean(1) },
      { tag: 2, name: "onlyContainsCACerts", schema: schema.implicitBoolean(2) },
      { tag: 3, name: "onlySomeReasons", schema: schema.implicitBitString(3) },
      { tag: 4, name: "indirectCRL", schema: schema.implicitBoolean(4) },
      { tag: 5, name: "onlyContainsAttributeCerts", schema: schema.implicitBoolean(5) },
    ], { minTag: 0, maxTag: 5, unexpectedCode: code, orderCode: code }),
  ], { assert: "sequence", code: code, what: "IssuingDistributionPoint" });
}

/** @internal The STRUCTURAL read of an IssuingDistributionPoint value, shared so that certification
 * path validation and certificate-revocation-list linting cannot disagree about what a well-formed
 * one is. It lives here rather than being exported from a consumer, because this module is not on
 * the public surface and a decoder taking one module's internal shape should not become API.
 * Reports a fault as `malformed` rather than throwing, since both callers survey hostile input.
 * The reason-flags MASK is deliberately absent: it is a path-validation concern, and that caller
 * composes it on top of this. */
function decodeIssuingDistributionPointValue(ns, bytes, code) {
  var out = { malformed: false, hasDistributionPoint: false, distributionPoint: null,
    onlyUser: false, onlyCa: false, onlySomeReasonsPresent: false, onlySomeReasonsValue: null,
    indirect: false, onlyAttr: false, fields: null };
  var m;
  try {
    m = schema.walk(issuingDistributionPoint(code), schema.decodeNested(bytes, ns, "an IssuingDistributionPoint value"), ns);
    if (m.fields.distributionPoint.present) {
      var wrap = m.fields.distributionPoint.node;
      if (!wrap.children || wrap.children.length !== 1) {
        throw ns.E(code, "IssuingDistributionPoint distributionPoint [0] must wrap exactly one DistributionPointName");
      }
      out.distributionPoint = distributionPointName(ns, wrap.children[0], code);
    }
  } catch (_e) {
    out.malformed = true;
    return out;
  }
  function flag(f) {
    if (!f.present) return false;
    if (f.value !== true) { out.malformed = true; return false; }
    return true;
  }
  out.fields = m.fields;
  out.hasDistributionPoint = m.fields.distributionPoint.present;
  out.onlyUser = flag(m.fields.onlyContainsUserCerts);
  out.onlyCa = flag(m.fields.onlyContainsCACerts);
  out.onlySomeReasonsPresent = m.fields.onlySomeReasons.present;
  out.onlySomeReasonsValue = m.fields.onlySomeReasons.present ? m.fields.onlySomeReasons.value : null;
  /** @internal ReasonFlags is a NamedBitList, so DER requires the trailing zero bits be dropped.
   * That is an encoding rule rather than a path-validation policy, so it belongs to the structural
   * read both callers share: a value keeping its trailing zeros is malformed for either of them. */
  if (out.onlySomeReasonsPresent) {
    var bs = out.onlySomeReasonsValue;
    if (!bs || !bs.bytes) out.malformed = true;
    else {
      try { schema.assertMinimalNamedBits(bs.unusedBits, bs.bytes, function (msg) { throw ns.E(code, msg); }); }
      catch (_e) { out.malformed = true; } // allow:swallow-unverified the refusal IS the malformed flag this sets
    }
  }
  out.indirect = flag(m.fields.indirectCRL);
  out.onlyAttr = flag(m.fields.onlyContainsAttributeCerts);
  return out;
}

var _T = asn1.TAGS;

function assertPolicyQualifiers(qNode, fail) {
  if (qNode.tagClass !== "universal" || qNode.tagNumber !== _T.SEQUENCE || !qNode.children || !qNode.children.length) {
    fail("policyQualifiers must be a non-empty SEQUENCE (RFC 5280 sec. 4.2.1.4)");
  }
  _forEach(qNode.children, function (pq) {
    if (pq.tagClass !== "universal" || pq.tagNumber !== _T.SEQUENCE || !pq.children || pq.children.length !== 2) {
      fail("policyQualifiers element must be a PolicyQualifierInfo SEQUENCE { policyQualifierId, qualifier } (RFC 5280 sec. 4.2.1.4)");
    }
    try { asn1.read.oid(pq.children[0]); } catch (e) { fail("PolicyQualifierInfo must lead with a policyQualifierId OID", e); }
  });
}

var DISPLAY_TEXT_MAX = 200;
function displayTextChars(str) { return _arrayFrom(str).length; }

// @internal
var _DISPLAY_TEXT_TAGS = null;
function _isDisplayTextNode(n) {
  if (!_DISPLAY_TEXT_TAGS) {
    _DISPLAY_TEXT_TAGS = _create(null);
    _DISPLAY_TEXT_TAGS[_T.IA5_STRING] = 1; _DISPLAY_TEXT_TAGS[_T.VISIBLE_STRING] = 1;
    _DISPLAY_TEXT_TAGS[_T.BMP_STRING] = 1; _DISPLAY_TEXT_TAGS[_T.UTF8_STRING] = 1;
  }
  return !!n && n.tagClass === "universal" && _DISPLAY_TEXT_TAGS[n.tagNumber] === 1;
}
function _dtEntry(field, node) {
  var text;
  // allow:swallow-unverified an undecodable DisplayText keeps its tag and drops its text; the callers branch on text === null
  try { text = asn1.read.string(node); } catch (_e) { text = null; }
  return { field: field, tagNumber: node.tagNumber, text: text, chars: text === null ? null : displayTextChars(text) };
}
function _noticeNumbers(node) {
  if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children) return null;
  var nums = [], ok = true;
  _forEach(node.children, function (n) {
    // allow:swallow-unverified a non-INTEGER member makes the whole reference undecodable, and the caller falls back
    try { _push(nums, _String(asn1.read.integer(n))); } catch (_e) { ok = false; }
  });
  return ok ? nums : null;
}
function userNoticeTexts(qualifier) {
  if (!qualifier || qualifier.tagClass !== "universal" || qualifier.tagNumber !== _T.SEQUENCE || !qualifier.children) return [];
  var kids = qualifier.children;
  if (kids.length > 2) return [];
  var i = 0, out = [];
  if (i < kids.length && kids[i].tagClass === "universal" && kids[i].tagNumber === _T.SEQUENCE) {
    var nr = kids[i];
    if (!nr.children || nr.children.length !== 2 || !_isDisplayTextNode(nr.children[0])) return [];
    var org = _dtEntry("organization", nr.children[0]);
    org.noticeNumbers = _noticeNumbers(nr.children[1]);
    _push(out, org);
    i++;
  }
  if (i < kids.length) {
    if (!_isDisplayTextNode(kids[i])) return [];
    _push(out, _dtEntry("explicitText", kids[i]));
    i++;
  }
  return i === kids.length ? out : [];
}

/** @internal The readers an extension or attribute value is decoded through. `ctx` is the walk
 *  context of the parse that reached the value, when one did: the bytes here are an OCTET STRING
 *  payload the root decode stopped at, so this decode restarts depth and item counting and needs
 *  the caller's caps handed to it. A caller outside a parse passes none and takes the built-in
 *  ceilings, which is what `ns` carries. */
function _decodeHelpers(ns) {
  function decodeTop(buf, code, what, ctx) {
    var n;
    try { n = schema.decodeNested(buf, ctx || ns, what); }
    catch (e) { throw ns.E(code, "malformed " + what + " value: " + ((e && e.message) || _String(e)), e); }
    return n;
  }
  function seqChildren(buf, code, what, ctx) {
    var n = decodeTop(buf, code, what, ctx);
    if (n.tagClass !== "universal" || n.tagNumber !== _T.SEQUENCE || !n.children) {
      throw ns.E(code, what + " must be a SEQUENCE (RFC 5280 sec. 4.2.1)");
    }
    return n.children;
  }
  function readInt(node, code, what) {
    try { return asn1.read.integer(node); }
    catch (e) { throw ns.E(code, what + " must be an INTEGER", e); }
  }
  function O(nm) {
    var d = ns.oid.byName(nm);
    if (typeof d !== "string") throw new TypeError("pki.schema.pkix: " + _stringify(nm) + " is not a registered OID name");
    return d;
  }
  return { decodeTop: decodeTop, seqChildren: seqChildren, readInt: readInt, O: O };
}

/** @internal The extensions a CRL profiles, keyed by the scope that profiles them. RFC 5280
 * sec. 5.2 defines the extensions of the list and sec. 5.3 those of an entry, and the two sets are
 * disjoint: a `cRLNumber` sitting on an entry and a `reasonCode` sitting on the list are each an
 * OID nothing profiles THERE, so neither is decoded and neither is a fault. Reading one table at
 * both scopes is what made `lib/lint.js` apply the CERTIFICATE table at CRL scope.
 *
 * A caller that names no scope gets both tables, which is what an OCSP singleExtension needs:
 * RFC 6960 sec. 4.4.5 carries a CRL-entry extension in a response, where neither scope is the
 * whole answer. That agnostic reading is the shipped default and is why the tables are returned
 * separately rather than merged.
 *
 * Each decoder takes the extnValue and the parse context and returns the decoded value, throwing a
 * plain Error whose message the caller wraps in its own typed code, so a module keeps its own
 * `<prefix>/bad-extension-value` rather than inheriting one from here. */
function crlExtensionDecoders(ns) {
  var _h = _decodeHelpers(ns), O = _h.O;
  var byScope = _create(null);
  byScope.crl = _create(null);
  byScope.entry = _create(null);

  /** @internal RFC 5280 sec. 5.2.4 defines BaseCRLNumber AS a CRLNumber, so the two read alike and
   * the sec. 5.2.3 type's `INTEGER (0..MAX)` binds both. The width ceiling that section also
   * states is a PROFILE rule rather than a shape rule and stays with the linter, which could not
   * report on a CRL a parse had already refused. */
  function crlNumberValue(what) {
    return function (buf, ctx) {
      var v = asn1.read.integer(decodeNested(buf, ctx, "a " + what + " extension value"));
      if (v < 0n) throw new Error(what + " must be non-negative (INTEGER 0..MAX)");
      return v;
    };
  }
  byScope.crl[O("cRLNumber")] = crlNumberValue("cRLNumber");
  byScope.entry[O("reasonCode")] = function (buf, ctx) {
    var reason = asn1.read.enumerated(decodeNested(buf, ctx, "a reasonCode extension value"));
    /** @internal The decoded value is a BigInt and the table is keyed by its decimal text, so the
     * conversion is the captured one: a replaced `BigInt.prototype.toString` would otherwise
     * decide which reason codes this reader calls defined. */
    var key = _bigIntToString(reason);
    if (!_hasOwn(CRL_REASON_NAMES, key)) throw new Error("undefined CRLReason " + key);
    return _Number(reason);
  };
  byScope.entry[O("invalidityDate")] = function (buf, ctx) {
    var n = decodeNested(buf, ctx, "an invalidityDate extension value");
    if (n.tagClass !== "universal" || n.tagNumber !== asn1.TAGS.GENERALIZED_TIME) {
      throw new Error("invalidityDate must be a GeneralizedTime");
    }
    return asn1.read.time(n);
  };

  /** @internal The decoder for one OID at one scope, or null. `scope` of `undefined` means both,
   * in the order the list is read before its entries, which is the order the shipped agnostic
   * reading already resolved them in. */
  function at(extOid, scope) {
    if (scope !== "entry" && _hasOwn(byScope.crl, extOid)) return byScope.crl[extOid];
    if (scope !== "crl" && _hasOwn(byScope.entry, extOid)) return byScope.entry[extOid];
    return null;
  }

  /** @internal The wider tables the extension door reads: every extension RFC 5280 sec. 5.2 and
   * sec. 5.3 profile, including the ones whose syntax is a certificate extension's. They are NOT
   * `byScope`, because `byScope` is what the parse decodes in place and the linter can only report
   * a malformed extension the parse left opaque. */
  var doorScope = _create(null);
  doorScope.crl = _assign(_create(null), byScope.crl);
  doorScope.entry = _assign(_create(null), byScope.entry);
  /** @internal ITU-T X.509 (2019) clause 9.8 states altSignatureAlgorithm and altSignatureValue as CRL
   * extensions as well as certificate ones, and clause 7.10.3 gives the CRL the same procedure, so the
   * two share one decoder with the certificate scope. subjectAltPublicKeyInfo is absent: the NOTE in
   * clause 7.2.2 says it "is only used as a public-key certificate extension". */
  _forEach(["authorityKeyIdentifier", "issuerAltName", "authorityInfoAccess", "freshestCRL",
    "altSignatureAlgorithm", "altSignatureValue"], function (n) {
    doorScope.crl[O(n)] = scopedCertDecoder(ns, n);
  });
  doorScope.entry[O("certificateIssuer")] = _generalNamesDecoder(ns);
  /** @internal RFC 5280 sec. 5.2.4 defines BaseCRLNumber AS a CRLNumber, so the sec. 5.2.3 type
   * binds it and the non-negative rule is the same one. It is registered for the door and NOT in
   * `byScope`, because a parse that decoded it could no longer open a CRL whose delta indicator is
   * malformed, which is the object the linter's value-syntax rule exists to report on. */
  doorScope.crl[O("deltaCRLIndicator")] = crlNumberValue("baseCRLNumber");
  doorScope.crl[O("issuingDistributionPoint")] = _issuingDistributionPointDecoder(ns);

  return { byScope: byScope, at: at, doorScope: doorScope };
}

/** @internal The door's reading of an IssuingDistributionPoint. The shared structural read reports a
 *  fault rather than throwing, because path validation and linting both survey hostile input; the
 *  door needs a decoder, so this is the throwing form over the same read. */
function _issuingDistributionPointDecoder(ns) {
  var code = ns.prefix + "/bad-extension-value";
  return function (buf, ctx) {
    var read = decodeIssuingDistributionPointValue(ctx || ns, buf, code);
    if (read.malformed) {
      throw new Error("value is not a well-formed IssuingDistributionPoint (RFC 5280 sec. 5.2.5)");
    }
    return {
      distributionPoint: read.distributionPoint,
      onlyContainsUserCerts: read.onlyUser,
      onlyContainsCACerts: read.onlyCa,
      onlySomeReasons: read.onlySomeReasonsPresent ? read.onlySomeReasonsValue : null,
      indirectCRL: read.indirect,
      onlyContainsAttributeCerts: read.onlyAttr,
    };
  };
}

/** @internal A certificate extension's decoder, reached from another format's table. The
 *  certificate decoders close over the namespace they were built with, so a call that named caps
 *  gets its own table and every decode below reads the caller's figure. A caller outside a parse
 *  passes no context and reuses the module's table. */
function scopedCertDecoder(ns, name) {
  var key = ns.oid.byName(name);
  var fixed = null;
  return function (buf, ctx) {
    if (ctx && (ctx.caps != null || ctx.budget != null)) {
      return certExtensionDecoders(schema.withResources(ns, ctx)).byOid[key](buf);
    }
    if (fixed === null) fixed = certExtensionDecoders(ns).byOid;
    return fixed[key](buf);
  };
}

/** @internal certificateIssuer is a GeneralNames, which the CRL profile leaves raw at parse time
 *  and the door reads. */
function _generalNamesDecoder(ns) {
  var NAMES = generalNames(ns, { code: ns.prefix + "/bad-extension-value" });
  return function (buf, ctx) {
    return schema.walk(NAMES, decodeNested(buf, ctx || ns, "a certificateIssuer extension value"), ctx || ns).result;
  };
}

/** @internal One decoded extension, as the public door hands it back. Eleven own properties, every
 * one always present, so a caller reads the same shape whatever happened to the value.
 *
 * `state` is the discriminator and is read first: `"decoded"` when the decoder produced a value,
 * `"unrecognized"` when no decoder is registered for that OID at that scope, `"undecodable"` when
 * one is and the value did not read as the structure its identifier names. `decoded` carries the
 * value only in the first arm and is `null` in the other two, and nothing may test `decoded` for
 * truthiness to tell them apart: `ocspNoCheck` decodes VALIDLY to null.
 *
 * `value` is the raw extnValue octets in every arm, byte-identical to the certificate's, because a
 * caller that has to recompute a hash or compare an encoding needs the bytes and not a rendering
 * of them. `code` is the typed error the decoder threw in the undecodable arm and `null`
 * otherwise. `profile` carries the criticality the scope's RFC fixes for that OID, with the clause
 * that fixes it and whether the encoded flag deviates, and is `null` for an extension whose
 * criticality the issuer chooses.
 *
 * `index` is the position in the SEQUENCE the row came from and `containerIndex` the position of
 * that SEQUENCE's container within the object: the revoked-certificate entry at `crl-entry` scope,
 * the `extensionRequest` attribute at `csr-requested` scope, and `null` for a list the object
 * carries directly. `scope` names which of the two it is, so one field serves both. */
function _extensionRow(ext, opts, index, state, decoded, code, profile) {
  var row = _create(null);
  row.oid = ext.oid;
  row.name = ext.name === undefined ? null : ext.name;
  row.critical = ext.critical === true;
  row.value = ext.value;
  row.scope = opts.scope;
  row.index = index;
  row.containerIndex = opts.containerIndex == null ? null : opts.containerIndex;
  row.state = state;
  row.decoded = decoded;
  row.code = code;
  row.profile = profile;
  return row;
}

/** @internal The door itself, parameterized by the scope it reads at and the table that scope
 * profiles, so each format module wires its own rather than this file reaching into theirs. The
 * attribute-certificate table lives in `schema-attrcert.js`, and a registry here that reached for
 * it would invert the dependency.
 *
 * `opts.decoders` is the OID-keyed table, `opts.scope` the key each row carries, `opts.criticality`
 * the fixed-criticality table or null, and `opts.strict` turns the undecodable arm into a throw.
 * An unrecognized OID is never a throw, in any mode, at any scope: refusing one would make it
 * impossible to READ a certificate carrying a private critical extension, which is what
 * `pki.inspect` and `pki.lint` are for. RFC 5280 sec. 4.2's reject-on-critical rule is the
 * caller's to apply, and the two facts it needs, `critical` and `state`, are on the row. */
/** @internal RFC 5937 sec. 3.2: "If a basic constraints extension is associated with the trust
 *  anchor and contains a pathLenConstraint value, set the max_path_length state variable equal to
 *  the pathLenConstraint value from the basic constraints extension." A trust anchor associates
 *  one in three ways: the certificate it is supplied as, the `exts` of an RFC 5914
 *  `TrustAnchorInfo`, and that anchor's `certPath.pathLenConstraint`. The first two are an
 *  extension list, so both read it here and neither restates the decode. Returns null only where
 *  the list states no path length. An extension that does not decode is a refusal, not an absent
 *  limit: nothing validates the anchor's own certificate, so reading an unreadable constraint as
 *  "no constraint" would leave the anchor less restricted than the store that carries it says. */
function anchorPathLenFromExtensions(list, ns, label) {
  if (!intrinsic.isArray(list)) return null;
  var bcOid = ns.oid.byName("basicConstraints");
  var decode = certExtensionDecoders(ns).byOid[bcOid];
  if (typeof decode !== "function") return null;
  var found = null;
  _forEach(list, function (ext) {
    if (!ext || ext.oid !== bcOid || found !== null) return;
    var value;
    try { value = decode(ext.value); }
    catch (e) {
      throw ns.E(ns.prefix + "/bad-basic-constraints", (label || "the trust anchor") +
        " carries a basicConstraints extension that does not decode, so the path length it states " +
        "cannot be read; a trust anchor's constraints are never checked against a path above it, " +
        "so this is refused rather than read as no constraint", e);
    }
    if (value && intrinsic.isInteger(value.pathLenConstraint)) found = value.pathLenConstraint;
  });
  return found;
}

/** @internal The stricter of two path lengths an anchor states, which is the only direction
 *  RFC 5937 sec. 3.2 allows an anchor to move a validation. */
function lowerPathLen(a, b) {
  if (!intrinsic.isInteger(a)) return intrinsic.isInteger(b) ? b : null;
  if (!intrinsic.isInteger(b)) return a;
  return a < b ? a : b;
}

function decodeExtensionList(list, opts) {
  var out = [];
  for (var i = 0; i < list.length; i++) _append(out, decodeOneExtension(list[i], i, opts));
  return out;
}

/** @internal One row, so the single-extension verb and the table verb answer from one reader. */
function decodeOneExtension(ext, index, opts) {
  var decoders = opts.decoders || _create(null);
  var criticality = opts.criticality || null;
  var profile = null;
  if (criticality !== null && _hasOwn(criticality, ext.oid)) {
    var fixed = criticality[ext.oid];
    profile = _create(null);
    profile.criticalExpected = fixed.critical;
    profile.citation = fixed.citation;
    profile.deviates = (ext.critical === true) !== fixed.critical;
  }
  if (!_hasOwn(decoders, ext.oid)) {
    return _extensionRow(ext, opts, index, "unrecognized", null, null, profile);
  }
  /** @internal `failed` rather than a test on the caught value: a decoder that threw something
   * falsy would otherwise read as a decode that produced `undefined`, and the row would say
   * `decoded` for a value nothing decoded. */
  var decoded, thrown = null, failed = false;
  try { decoded = decoders[ext.oid](ext.value, opts.ctx); }
  catch (e) { thrown = e; failed = true; }
  if (failed) {
    /** @internal A table's decoders do not all throw typed errors: the ones a parse composes throw
     * a plain Error so the parse can wrap them in its own code. The row carries a code in every
     * arm, so an untyped throw becomes the format's own `bad-extension-value` here. */
    var carriesCode = thrown !== null && thrown !== undefined && typeof thrown.code === "string";
    var typed = carriesCode ? thrown : opts.wrap(ext, thrown);
    if (opts.strict === true) throw typed;
    return _extensionRow(ext, opts, index, "undecodable", null, typed.code, profile);
  }
  return _extensionRow(ext, opts, index, "decoded", decoded, null, profile);
}

/** @internal The caps a caller may tighten on an extension door, and the two flags it takes
 *  besides. `groups` is offered only by the door that has more than one list to group. */
var EXTENSION_DOOR_OPTS = _assign(_create(null), { maxBytes: 1, maxDepth: 1, maxItems: 1, strict: 1 });
var EXTENSION_DOOR_GROUP_OPTS = _assign(_create(null), _assign(_create(null), EXTENSION_DOOR_OPTS), { groups: 1 });
var EXTENSION_CAP_KEYS = ["maxBytes", "maxDepth", "maxItems"];

/** @internal The public door onto one object's decoded extensions, built once here and wired by each
 * format module with its own scopes, so the option handling, the caps, the budget latch and the row
 * shape are stated in one place and no format can answer differently from another.
 *
 * `spec.scopes` maps each scope key this format reads to `{ decoders, criticality }`.
 * The attribute-certificate table lives in `schema-attrcert.js` and is passed in rather than
 * reached for, or the dependency inverts. `spec.segments(parsed, read)` names the lists to read and
 * the scope and container index of each; `spec.defaultScope` is the scope the single-extension verb
 * reads at, and a format with more than one scope leaves it out and requires `opts.scope`.
 *
 * Caps bound the decoding THIS call performs. Handed bytes the door parses under them; handed a
 * parse result it reads that result, whose own caps the caller chose when they parsed. */
function extensionDoor(spec) {
  var ns = spec.ns;
  var prefix = ns.prefix;
  var badInput = prefix + "/bad-input";
  var knownOpts = spec.groups === true ? EXTENSION_DOOR_GROUP_OPTS : EXTENSION_DOOR_OPTS;
  var capOpts = parseOpts({ ErrorClass: spec.ErrorClass, prefix: prefix, what: spec.what });
  var scopeNames = intrinsic.keys(spec.scopes);
  function E(code, message, cause) { return new spec.ErrorClass(code, message, cause); }

  function readOpts(callerOpts, verb, wantsScope) {
    var checked = guard.identifier.optionsObject(callerOpts, E, badInput, verb + ": opts");
    var known = wantsScope ? _assign(_create(null), _assign(_create(null), knownOpts), { scope: 1 }) : knownOpts;
    guard.identifier.assertKnownKeys(checked, known, E, badInput,
      "pki.schema." + spec.key + "." + verb + " does not take the option ");
    var asked = _create(null);
    for (var i = 0; i < EXTENSION_CAP_KEYS.length; i++) {
      var k = EXTENSION_CAP_KEYS[i];
      if (checked[k] !== undefined) asked[k] = checked[k];
    }
    var read = _create(null);
    read.caps = parseCaps(asked, capOpts);
    read.strict = checked.strict === true;
    read.groups = checked.groups === true;
    read.scope = checked.scope;
    read.tables = _create(null);
    return read;
  }

  /** @internal The scope's tables plus this call's walk context, as one options object the row
   *  reader takes. A fresh context per call, so one call's budget cannot latch another's.
   *
   * `table.decoders` is a FUNCTION of the call's namespace rather than a table, because a decoder
   * built against the module's namespace carries the module's caps: the certificate decoders take
   * the value alone and reach their bounds through the namespace they were built with, so a table
   * held at module load would decode a caller's value under the built-in ceilings whatever caps
   * that caller named. Built once per call and reused across every segment, so a CRL's entries do
   * not rebuild it per entry. */
  function scopeOpts(key, read, containerIndex) {
    var table = spec.scopes[key];
    var out = _create(null);
    if (!_hasOwn(read.tables, key)) read.tables[key] = table.decoders(read.ctx.ns);
    out.decoders = read.tables[key];
    out.criticality = table.criticality === undefined ? null : table.criticality;
    out.scope = key;
    out.containerIndex = containerIndex;
    out.strict = read.strict;
    out.ctx = read.ctx.ns;
    out.wrap = wrapValueFault;
    return out;
  }

  var badValueCode = prefix + "/bad-extension-value";
  function wrapValueFault(ext, thrown) {
    return E(badValueCode, "malformed " + (ext.name || ext.oid) + " extension value: " +
      guard.text.describeThrown(thrown), thrown);
  }

  function decodeExtensions(input, callerOpts) {
    var read = readOpts(callerOpts, "decodeExtensions", false);
    /** @internal A parse result is re-derived from the bytes it recorded, to prove it is the
     * unmodified output of this format's parser. That re-derivation is not work this call asked
     * for, so the caps do not bound it: they bound the decoding, and a caller naming a cap smaller
     * than the whole object would otherwise be refused an extension value that fits inside it.
     * Caps DO bound the parse of bytes the caller handed in, which is work this call performs. */
    var fromBytes = typeof input === "string" || guard.bytes.isByteSource(input);
    var parsed = guard.parsed.acceptDerived(input, spec.kind, function (bytes) {
      return fromBytes ? spec.parse(bytes, read.caps) : spec.parse(bytes);
    }, E, badInput, spec.what);
    read.ctx = nestedContext(ns, read.caps);
    var segments = spec.segments(parsed, read);
    var out = [];
    for (var s = 0; s < segments.length; s++) {
      var seg = segments[s];
      var rows = decodeExtensionList(seg.list, scopeOpts(seg.scope, read, seg.containerIndex));
      for (var r = 0; r < rows.length; r++) _append(out, rows[r]);
    }
    if (read.ctx.budget.exhausted()) {
      throw E(prefix + "/too-large", spec.what + " exceeds the decode budget for this call");
    }
    return read.groups ? spec.group(out, segments) : out;
  }

  function decodeExtension(ext, callerOpts) {
    var read = readOpts(callerOpts, "decodeExtension", spec.defaultScope == null);
    var key = read.scope === undefined ? spec.defaultScope : read.scope;
    if (typeof key !== "string" || !_hasOwn(spec.scopes, key)) {
      throw E(badInput, "pki.schema." + spec.key + ".decodeExtension needs opts.scope naming which " +
        "scope to read at, one of " + _join(scopeNames, ", ") + "; got " + _String(key));
    }
    var record = _acceptExtensionRecord(ext, E, badInput, spec.key);
    read.ctx = nestedContext(ns, read.caps);
    var row = decodeOneExtension(record, 0, scopeOpts(key, read, undefined));
    if (read.ctx.budget.exhausted()) {
      throw E(prefix + "/too-large", "the extension value exceeds the decode budget for this call");
    }
    return row;
  }

  return { decodeExtensions: decodeExtensions, decodeExtension: decodeExtension };
}

/** @internal The single-extension verbs take the record `parse` puts in an object's extension list.
 *  The three fields the row is built from are read off a snapshot, so a caller object cannot answer
 *  one value to the check and another to the decode. */
function _acceptExtensionRecord(ext, E, code, key) {
  var checked = guard.identifier.optionsObject(ext, E, code,
    "pki.schema." + key + ".decodeExtension: the extension");
  if (typeof checked.oid !== "string" || checked.oid.length === 0) {
    throw E(code, "pki.schema." + key + ".decodeExtension takes one extension record from a parse " +
      "result, as { oid, name, critical, value }; its oid must be a dotted string");
  }
  if (!guard.bytes.isByteSource(checked.value)) {
    throw E(code, "pki.schema." + key + ".decodeExtension: the extension's value must be the raw " +
      "extnValue octets");
  }
  var record = _create(null);
  record.oid = checked.oid;
  record.name = typeof checked.name === "string" ? checked.name : null;
  record.critical = checked.critical === true;
  /** @internal Normalized to a byte view before it is copied. The check above admits what
   *  `guard.bytes.isByteSource` admits, which includes a DataView and an ArrayBuffer, and
   *  `guard.bytes.snapshot` takes neither: a value this verb had just called acceptable was then refused
   *  for being the wrong kind of container, so the two messages contradicted each other about one value.
   *  `snapshotSource` views and copies in one call, and the view shares the caller's store rather than
   *  copying it, so the copy is still the only allocation. */
  record.value = guard.bytes.snapshotSource(checked.value, E, code, "the extension value");
  return record;
}

/** @internal Whether a parsed certificate's keyUsage permits a named set of purposes, as one definition
 *  three verifiers share. RFC 5280 sec. 4.2.1.3 confines a key to the purposes a present keyUsage asserts,
 *  so a verifier checking a signature under a certificate's key owes this check: a certificate confined to
 *  `keyAgreement` does not authorize a signature. Absent keyUsage is unconfined and permits; a keyUsage that
 *  does not DECODE denies rather than permits, since an extension nothing could read has not been satisfied.
 *  `allowed` is the set each caller's own specification names, which is the only thing that differs between
 *  them: RFC 9483 sec. 3.2 requires `digitalSignature` alone, while a signature over content is also
 *  authorized by `contentCommitment` or `nonRepudiation`. */
function keyUsagePermits(ns, allowed) {
  var kuOid = ns.oid.byName("keyUsage");
  var decoders = certExtensionDecoders(ns).byOid;
  /** @internal `allowed` may be a FUNCTION of the certificate, for a caller whose permitted set
   *  depends on the subject key: an establishment bit authorizes nothing where the key's own family
   *  cannot perform that establishment mechanism, and the certificate is the only place that says
   *  which family it is. Every name the set names must be one the KeyUsage decoder defines, since
   *  the record it answers from inherits nothing. */
  var perCert = typeof allowed === "function";
  return function (parsedCert) {
    var exts = (parsedCert && parsedCert.extensions) || [];
    for (var i = 0; i < exts.length; i++) {
      if (exts[i].oid !== kuOid) continue;
      var ku;
      try { ku = decoders[kuOid](exts[i].value); }
      catch (e) { void e; return false; }
      var names = perCert ? allowed(parsedCert) : allowed;
      for (var a = 0; a < names.length; a++) if (ku[names[a]] === true) return true;
      return false;
    }
    return true;
  };
}

/** @internal Which key-establishment bit a subject key's own family can carry, as one table the
 *  callers that read an establishment usage share. The governing documents state it per family:
 *  RFC 3279 sec. 2.3.1 lists keyEncipherment for an RSA key and does not list keyAgreement; RFC 5480
 *  sec. 3 lists keyAgreement for id-ecPublicKey, id-ecDH and id-ecMQV, and RFC 8813 sec. 3 makes
 *  keyEncipherment and dataEncipherment a MUST NOT for all three; RFC 8410 sec. 5 makes keyAgreement
 *  a MUST for id-X25519 and id-X448; and RFC 9935 sec. 5 has an ML-KEM certificate assert
 *  keyEncipherment as its only usage.
 *
 *  A family in NEITHER column answers null, which is the refusing direction: an establishment bit
 *  then authorizes nothing, and a signature bit is what the certificate has to assert. */
var KEY_TRANSPORT_KEY_NAMES = ["rsaEncryption", "rsaesOaep"];
/** @internal The three FIPS 203 sets and the composite KEM arms, matched by the prefix the registry
 *  files them under rather than listed one at a time, so a set the registry gains later belongs to
 *  this rule without a second edit. */
var KEY_TRANSPORT_KEY_PREFIXES = ["id-ml-kem-", "id-MLKEM"];
var KEY_AGREEMENT_KEY_NAMES = ["ecPublicKey", "X25519", "X448", "dhpublicnumber"];

var _estabBitByNs = new _WeakMapI();

function keyEstablishmentBit(ns) {
  var table = _weakGet(_estabBitByNs, ns.oid);
  if (table === undefined) {
    table = _assign(_create(null), {});
    var put = function (bit) {
      return function (n) {
        var dotted = ns.oid.byName(n);
        if (dotted !== undefined && dotted !== null) table[dotted] = bit;
      };
    };
    _forEach(KEY_TRANSPORT_KEY_NAMES, put("keyEncipherment"));
    _forEach(KEY_AGREEMENT_KEY_NAMES, put("keyAgreement"));
    var registry = ns.oid.all();
    _forEach(intrinsic.keys(registry), function (dotted) {
      var n = registry[dotted];
      if (typeof n !== "string") return;
      _forEach(KEY_TRANSPORT_KEY_PREFIXES, function (p) {
        if (_strIndexOf(n, p) === 0) table[dotted] = "keyEncipherment";
      });
    });
    _weakSet(_estabBitByNs, ns.oid, table);
  }
  return function (dotted) {
    return typeof dotted === "string" && _hasOwn(table, dotted) ? table[dotted] : null;
  };
}

/** @internal The subject-key algorithms that can only ever SIGN, as one table the linter and the verifier
 *  share. RFC 9883 sec. 6 states "The privateKeyPossessionStatement attribute MUST NOT be used to obtain a
 *  signature certificate", and sec. 4 states the same requirement as a property of the request: "the
 *  subjectPKInfo MUST contain the public key for the key establishment algorithm". The mechanism exists
 *  because a key-establishment key cannot sign and so cannot prove possession the PKCS#10 way. A key that
 *  can only sign has no such problem, so a request to certify one through that attribute asks for the
 *  certificate those sentences forbid, whether or not the request names a key usage. Read off the requested
 *  usages alone, the rule missed every request that omitted the keyUsage extension; read off this table
 *  too, the two doors that apply it reach the same verdict on the same request.
 *
 *  Only the signature-ONLY families are here. RSA and EC can do either, so an RSA or EC subject key says
 *  nothing on its own and is left to the usages a request asks for. `rsassaPss` IS here and
 *  `rsaEncryption` is NOT, which is the distinction the rule turns on: a bare RSA key can do key
 *  transport, while an id-RSASSA-PSS SPKI is restricted to signing and can no more establish a key than
 *  an EdDSA one. `dsa` and the stateful hash-based algorithms sign by construction. */
var SIGNATURE_ONLY_KEY_NAMES = [
  "Ed25519", "Ed448", "rsassaPss", "dsa",
  "id-alg-hss-lms-hashsig", "id-alg-xmss-hashsig", "id-alg-xmssmt-hashsig",
];
/** @internal The families, matched by the prefix the registry files them under rather than listed one at a
 *  time: three ML-DSA sets, twelve SLH-DSA sets and eighteen composite ML-DSA arms, all of which sign and
 *  none of which establishes a key. Taking them by family means a set the registry gains later belongs to
 *  this rule without a second edit, which is what kept RSASSA-PSS out of an earlier hand-written list. */
var SIGNATURE_ONLY_KEY_PREFIXES = ["id-ml-dsa-", "id-slh-dsa-", "id-MLDSA"];

var _signatureOnlyByNs = new _WeakMapI();

/** @internal Whether a dotted subject-key algorithm OID names a signature-only family. Built once per
 *  OID registry and memoized on it, since the registry is enumerated to pick the families up by prefix. */
function signatureOnlyKeyOid(ns) {
  var table = _weakGet(_signatureOnlyByNs, ns.oid);
  if (table === undefined) {
    table = _assign(_create(null), {});
    _forEach(SIGNATURE_ONLY_KEY_NAMES, function (n) {
      var dotted = ns.oid.byName(n);
      if (dotted !== undefined && dotted !== null) table[dotted] = n;
    });
    var registry = ns.oid.all();
    _forEach(intrinsic.keys(registry), function (dotted) {
      var n = registry[dotted];
      if (typeof n !== "string") return;
      _forEach(SIGNATURE_ONLY_KEY_PREFIXES, function (p) {
        if (_strIndexOf(n, p) === 0) table[dotted] = n;
      });
    });
    _weakSet(_signatureOnlyByNs, ns.oid, table);
  }
  return function (dotted) {
    return typeof dotted === "string" && _hasOwn(table, dotted);
  };
}

function certExtensionDecoders(ns) {
  var GN_SUBTREE = generalName(ns, { decodeValue: true, subtreeBase: true, code: ns.prefix + "/bad-name-constraints" });
  var _h = _decodeHelpers(ns), decodeTop = _h.decodeTop, seqChildren = _h.seqChildren, readInt = _h.readInt, O = _h.O;

  function basicConstraints(buf) {
    var C = ns.prefix + "/bad-basic-constraints";
    var kids = seqChildren(buf, C, "BasicConstraints");
    var i = 0, cA = false, pathLen = null;
    if (kids[i] && kids[i].tagClass === "universal" && kids[i].tagNumber === _T.BOOLEAN) {
      var v;
      try { v = asn1.read.boolean(kids[i]); } catch (e) { throw ns.E(C, "BasicConstraints cA must be a BOOLEAN", e); }
      if (v !== true) throw ns.E(C, "BasicConstraints cA DEFAULT FALSE must be omitted, not an explicit FALSE (X.690 sec. 11.5)");
      cA = true; i++;
    }
    if (kids[i] && kids[i].tagClass === "universal" && kids[i].tagNumber === _T.INTEGER) {
      if (!cA) throw ns.E(C, "BasicConstraints pathLenConstraint is only permitted when cA is TRUE (RFC 5280 sec. 4.2.1.9)");
      var pl = readInt(kids[i], C, "pathLenConstraint");
      pathLen = guard.range.uint31(pl, ns.E, C, "BasicConstraints pathLenConstraint (RFC 5280 sec. 4.2.1.9)"); i++;
    }
    if (i !== kids.length) throw ns.E(C, "BasicConstraints has unexpected trailing fields");
    return { cA: cA, pathLenConstraint: pathLen };
  }

  var KU_BITS = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
    "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];
  function keyUsage(buf) {
    var C = ns.prefix + "/bad-key-usage";
    var n = decodeTop(buf, C, "KeyUsage");
    if (n.tagClass !== "universal" || n.tagNumber !== _T.BIT_STRING) throw ns.E(C, "KeyUsage must be a BIT STRING (RFC 5280 sec. 4.2.1.3)");
    var bs;
    try { bs = asn1.read.bitString(n); } catch (e) { throw ns.E(C, "KeyUsage must be a well-formed BIT STRING", e); }
    var anyBit = false;
    for (var z = 0; z < bs.bytes.length; z++) { if (bs.bytes[z] !== 0) { anyBit = true; break; } }
    if (!anyBit) throw ns.E(C, "KeyUsage must assert at least one bit (RFC 5280 sec. 4.2.1.3)");
    schema.assertMinimalNamedBits(bs.unusedBits, bs.bytes, function (m) { throw ns.E(C, m); });
    /** @internal The record inherits nothing. The exemption this carried rested on its keys being
     *  the fixed KU_BITS names, and `keyUsagePermits` is called with a name that is NOT one of them:
     *  `contentCommitment` is the X.509 spelling of the nonRepudiation bit and the BUILDER accepts
     *  it, so an authorization gate asked for a name this decoder never defines and whatever
     *  answered for it decided. Measured: a certificate confined to cRLSign went from maySign=false
     *  to maySign=true under one assignment to `Object.prototype.contentCommitment`. */
    var out = _create(null);
    _forEach(KU_BITS, function (nm, bit) {
      var byte = bit >> 3, mask = 0x80 >> (bit & 7);
      out[nm] = byte < bs.bytes.length && (bs.bytes[byte] & mask) !== 0;
    });
    var reserved = false;
    for (var bit2 = KU_BITS.length; bit2 < bs.bytes.length * 8 && !reserved; bit2++) {
      if ((bs.bytes[bit2 >> 3] & (0x80 >> (bit2 & 7))) !== 0) reserved = true;
    }
    out.reservedBitsSet = reserved;
    return out;
  }

  function subtreeList(node, C) {
    if (!node.children || node.children.length < 1) throw ns.E(C, "NameConstraints permittedSubtrees/excludedSubtrees must be a non-empty GeneralSubtrees (SIZE 1..MAX, RFC 5280 sec. 4.2.1.10)");
    return _map(node.children, function (st) {
      if (st.tagClass !== "universal" || st.tagNumber !== _T.SEQUENCE || !st.children || st.children.length < 1) {
        throw ns.E(C, "GeneralSubtree must be a SEQUENCE { base, minimum?, maximum? }");
      }
      var base = schema.walk(GN_SUBTREE, st.children[0], ns);
      for (var j = 1; j < st.children.length; j++) {
        var f = st.children[j];
        if (f.tagClass !== "context" || (f.tagNumber !== 0 && f.tagNumber !== 1)) throw ns.E(C, "GeneralSubtree has an unexpected field");
        if (f.tagNumber === 0) throw ns.E(C, "GeneralSubtree minimum DEFAULT 0 must be omitted (RFC 5280 sec. 4.2.1.10 requires minimum = 0)");
        if (f.tagNumber === 1) throw ns.E(C, "GeneralSubtree maximum is not permitted in the RFC 5280 profile (sec. 4.2.1.10)");
      }
      return { base: base };
    });
  }
  function nameConstraints(buf) {
    var C = ns.prefix + "/bad-name-constraints";
    var kids = seqChildren(buf, C, "NameConstraints");
    var permitted = [], excluded = [], sawP = false, sawE = false, ncLastTag = -1;
    _forEach(kids, function (k) {
      if (k.tagClass !== "context" || !k.children) throw ns.E(C, "NameConstraints fields are [0] permittedSubtrees / [1] excludedSubtrees");
      if (k.tagNumber <= ncLastTag) throw ns.E(C, "NameConstraints fields must be unique and in ascending order (DER)");
      ncLastTag = k.tagNumber;
      if (k.tagNumber === 0) { if (sawP) throw ns.E(C, "duplicate permittedSubtrees"); sawP = true; permitted = subtreeList(k, C); }
      else if (k.tagNumber === 1) { if (sawE) throw ns.E(C, "duplicate excludedSubtrees"); sawE = true; excluded = subtreeList(k, C); }
      else throw ns.E(C, "NameConstraints has an unexpected field [" + k.tagNumber + "]");
    });
    if (!sawP && !sawE) throw ns.E(C, "NameConstraints must contain permittedSubtrees or excludedSubtrees (RFC 5280 sec. 4.2.1.10)");
    return { permittedSubtrees: permitted, excludedSubtrees: excluded };
  }

  function certificatePolicies(buf) {
    var C = ns.prefix + "/bad-policy";
    var kids = seqChildren(buf, C, "CertificatePolicies");
    if (kids.length < 1) throw ns.E(C, "CertificatePolicies must contain at least one PolicyInformation (RFC 5280 sec. 4.2.1.4)");
    var seen = _create(null);
    return _map(kids, function (pi) {
      if (pi.tagClass !== "universal" || pi.tagNumber !== _T.SEQUENCE || !pi.children || pi.children.length < 1 || pi.children.length > 2) {
        throw ns.E(C, "PolicyInformation must be a SEQUENCE { policyIdentifier, policyQualifiers? }");
      }
      var pid;
      try { pid = asn1.read.oid(pi.children[0]); } catch (e) { throw ns.E(C, "PolicyInformation policyIdentifier must be an OBJECT IDENTIFIER", e); }
      if (seen[pid]) throw ns.E(C, "duplicate policy OID " + pid + " (RFC 5280 sec. 4.2.1.4)");
      seen[pid] = true;
      var qualifiers = null;
      if (pi.children.length > 1) {
        var q = pi.children[1];
        assertPolicyQualifiers(q, function (msg, cause) { throw ns.E(C, msg, cause); });
        qualifiers = q.bytes;
      }
      return { policyIdentifier: pid, qualifiersBytes: qualifiers };
    });
  }

  function policyMappings(buf) {
    var C = ns.prefix + "/bad-policy";
    var kids = seqChildren(buf, C, "PolicyMappings");
    if (kids.length < 1) throw ns.E(C, "PolicyMappings must contain at least one mapping (RFC 5280 sec. 4.2.1.5)");
    return _map(kids, function (mp) {
      if (mp.tagClass !== "universal" || mp.tagNumber !== _T.SEQUENCE || !mp.children || mp.children.length !== 2) {
        throw ns.E(C, "policy mapping must be a SEQUENCE { issuerDomainPolicy, subjectDomainPolicy }");
      }
      var idp, sdp;
      try { idp = asn1.read.oid(mp.children[0]); sdp = asn1.read.oid(mp.children[1]); }
      catch (e) { throw ns.E(C, "policy mapping members must be OBJECT IDENTIFIERs", e); }
      return { issuerDomainPolicy: idp, subjectDomainPolicy: sdp };
    });
  }

  function policyConstraints(buf) {
    var C = ns.prefix + "/bad-policy";
    var kids = seqChildren(buf, C, "PolicyConstraints");
    if (kids.length < 1) throw ns.E(C, "PolicyConstraints must contain at least one field (RFC 5280 sec. 4.2.1.11)");
    var rep = null, ipm = null, pcLastTag = -1;
    _forEach(kids, function (k) {
      if (k.tagClass !== "context") throw ns.E(C, "PolicyConstraints fields are context-tagged [0]/[1]");
      if (k.tagNumber <= pcLastTag) throw ns.E(C, "PolicyConstraints fields must be unique and in ascending order (DER)");
      pcLastTag = k.tagNumber;
      var v;
      try { v = asn1.read.integerImplicit(k, k.tagNumber); } catch (e) { throw ns.E(C, "PolicyConstraints field must be an INTEGER", e); }
      var skip = guard.range.uint31(v, ns.E, C, "PolicyConstraints skip count (RFC 5280 sec. 4.2.1.11)");
      if (k.tagNumber === 0) rep = skip;
      else if (k.tagNumber === 1) ipm = skip;
      else throw ns.E(C, "PolicyConstraints has an unexpected field [" + k.tagNumber + "]");
    });
    return { requireExplicitPolicy: rep, inhibitPolicyMapping: ipm };
  }

  function inhibitAnyPolicy(buf) {
    var C = ns.prefix + "/bad-policy";
    var n = decodeTop(buf, C, "InhibitAnyPolicy");
    if (n.tagClass !== "universal" || n.tagNumber !== _T.INTEGER) throw ns.E(C, "InhibitAnyPolicy must be an INTEGER (RFC 5280 sec. 4.2.1.14)");
    var v = readInt(n, C, "InhibitAnyPolicy");
    return guard.range.uint31(v, ns.E, C, "InhibitAnyPolicy skip count (RFC 5280 sec. 4.2.1.14)");
  }

  function altName(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "GeneralNames");
    return schema.walk(generalNames(ns, { decodeValue: true, code: C }), n, ns).result;
  }

  /** @internal Sec. 4.2.2.1 and sec. 4.2.2.2 define the same SEQUENCE SIZE (1..MAX) OF
   *  AccessDescription, so one reader serves both and takes the structure's own name and clause: a
   *  fault in a SubjectInfoAccess must not be reported against AuthorityInfoAccess. */
  function accessDescriptions(buf, what, clause) {
    var C = ns.prefix + "/bad-extension-value";
    var descs = seqChildren(buf, C, what);
    if (descs.length < 1) throw ns.E(C, what + " must contain at least one AccessDescription (" + clause + ", SIZE(1..MAX))");
    var GN = generalName(ns, { decodeValue: true, code: C });
    return _map(descs, function (d) {
      if (d.tagClass !== "universal" || d.tagNumber !== _T.SEQUENCE || !d.children || d.children.length !== 2) {
        throw ns.E(C, "AccessDescription must be a SEQUENCE { accessMethod, accessLocation } (" + clause + ")");
      }
      var method;
      try { method = asn1.read.oid(d.children[0]); }
      catch (e) { throw ns.E(C, "AccessDescription accessMethod must be an OBJECT IDENTIFIER", e); }
      var loc = schema.walk(GN, d.children[1], ns);
      return { accessMethod: method, accessLocation: { tag: loc.tagNumber, value: loc.value } };
    });
  }
  function authorityInfoAccess(buf) {
    return accessDescriptions(buf, "AuthorityInfoAccessSyntax", "RFC 5280 sec. 4.2.2.1");
  }
  function subjectInfoAccess(buf) {
    return accessDescriptions(buf, "SubjectInfoAccessSyntax", "RFC 5280 sec. 4.2.2.2");
  }

  /** @internal SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
   *  (RFC 5280 sec. 4.2.1.8), read through the shared Attribute sub-schema. */
  function subjectDirectoryAttributes(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var kids = seqChildren(buf, C, "SubjectDirectoryAttributes");
    if (kids.length < 1) throw ns.E(C, "SubjectDirectoryAttributes must contain at least one Attribute (RFC 5280 sec. 4.2.1.8, SIZE(1..MAX))");
    var A = attribute(ns);
    return _map(kids, function (k) {
      try { return schema.walk(A, k, ns).result; }
      catch (e) { throw ns.E(C, "SubjectDirectoryAttributes member must be an Attribute SEQUENCE { type, values } (RFC 5280 sec. 4.2.1.8)", e); }
    });
  }

  /** @internal RFC 6960 sec. 4.2.2.2.1: "The value of the extension SHALL be NULL." The extension is
   *  a marker, so a successful read carries no value and anything other than a bare NULL is refused. */
  function ocspNoCheck(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "OCSPNoCheck");
    if (n.tagClass !== "universal" || n.tagNumber !== _T.NULL || n.length !== 0) {
      throw ns.E(C, "the ocspNoCheck extension value SHALL be NULL (RFC 6960 sec. 4.2.2.2.1)");
    }
    return null;
  }

  /** @internal RelatedCertificate ::= SEQUENCE { hashAlgorithm DigestAlgorithmIdentifier,
   *  hashValue OCTET STRING } (RFC 9763 sec. 4.1), the digest of "the entire related certificate".
   *  The value is held to the length of the algorithm it names, since a hash of the wrong length for
   *  its own algorithm identifies no certificate and would otherwise be carried forward as an
   *  identity to compare against. */
  function relatedCertificate(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var kids = seqChildren(buf, C, "RelatedCertificate");
    if (kids.length !== 2) throw ns.E(C, "RelatedCertificate must be a SEQUENCE { hashAlgorithm, hashValue } (RFC 9763 sec. 4.1)");
    var alg;
    try { alg = schema.walk(algorithmIdentifier(ns), kids[0], ns).result; }
    catch (e) { throw ns.E(C, "RelatedCertificate hashAlgorithm must be a DigestAlgorithmIdentifier (RFC 9763 sec. 4.1)", e); }
    var value;
    try { value = _bufferFrom(asn1.read.octetString(kids[1])); }
    catch (e) { throw ns.E(C, "RelatedCertificate hashValue must be an OCTET STRING (RFC 9763 sec. 4.1)", e); }
    if (value.length === 0) throw ns.E(C, "RelatedCertificate hashValue must not be empty (RFC 9763 sec. 4.1)");
    var want = DIGEST_LENGTHS[alg.name];
    if (want !== undefined && value.length !== want) {
      throw ns.E(C, "RelatedCertificate hashValue is " + value.length + " octets, and " + alg.name + " produces " + want);
    }
    return { hashAlgorithm: alg.name, hashAlgorithmOid: alg.oid, hashValue: value };
  }

  /** @internal SubjectAltPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
   *  subjectAltPublicKey BIT STRING } (ITU-T X.509 (2019) clause 9.8.2). Those are the two components
   *  SubjectPublicKeyInfo has, in that order, and a field name is not encoded, so the two types share
   *  one encoding and this reads through the shared SPKI sub-schema. The whole value is surfaced as
   *  `bytes` because it IS an SPKI on the wire: an importer takes it unchanged. */
  function subjectAltPublicKeyInfo(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "SubjectAltPublicKeyInfo");
    var v;
    try { v = schema.walk(spki(ns), n, ns).result; }
    catch (e) { throw ns.E(C, "SubjectAltPublicKeyInfo must be a SEQUENCE { algorithm, subjectAltPublicKey BIT STRING } (ITU-T X.509 (2019) clause 9.8.2)", e); }
    if (v.publicKey.unusedBits !== 0) throw ns.E(C, "the subjectAltPublicKey BIT STRING must hold whole octets");
    if (v.publicKey.bytes.length === 0) throw ns.E(C, "the subjectAltPublicKey must not be empty");
    return { algorithm: v.algorithm, subjectAltPublicKey: v.publicKey.bytes, bytes: v.bytes };
  }

  /** @internal AltSignatureAlgorithm ::= AlgorithmIdentifier (clause 9.8.3). The extension value is the
   *  AlgorithmIdentifier itself, not a SEQUENCE wrapping one. */
  function altSignatureAlgorithm(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "AltSignatureAlgorithm");
    try { return schema.walk(algorithmIdentifier(ns), n, ns).result; }
    catch (e) { throw ns.E(C, "AltSignatureAlgorithm must be an AlgorithmIdentifier (ITU-T X.509 (2019) clause 9.8.3)", e); }
  }

  /** @internal AltSignatureValue ::= BIT STRING (clause 9.8.4). Held to whole octets, a signature being
   *  an octet string of bits and every algorithm here producing one. */
  function altSignatureValue(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "AltSignatureValue");
    var bs;
    try { bs = asn1.read.bitString(n); }
    catch (e) { throw ns.E(C, "AltSignatureValue must be a BIT STRING (ITU-T X.509 (2019) clause 9.8.4)", e); }
    if (bs.unusedBits !== 0) throw ns.E(C, "the AltSignatureValue BIT STRING must hold whole octets");
    if (bs.bytes.length === 0) throw ns.E(C, "the AltSignatureValue must not be empty");
    return { unusedBits: bs.unusedBits, bytes: _bufferFrom(bs.bytes) };
  }

  function extKeyUsage(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var kids = seqChildren(buf, C, "ExtKeyUsage");
    if (kids.length < 1) throw ns.E(C, "ExtKeyUsage must contain at least one KeyPurposeId (RFC 5280 sec. 4.2.1.12)");
    return _map(kids, function (k) {
      try { return asn1.read.oid(k); } catch (e) { throw ns.E(C, "ExtKeyUsage KeyPurposeId must be an OBJECT IDENTIFIER", e); }
    });
  }

  function authorityKeyIdentifier(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var kids = seqChildren(buf, C, "AuthorityKeyIdentifier");
    // allow:registry-table-inherits-object-prototype -- the decoded AuthorityKeyIdentifier record, read by the three field names the schema declares; the certificate supplies none of them
    var out = { keyIdentifier: null, authorityCertIssuer: null, authorityCertSerialNumber: null };
    var lastTag = -1;
    _forEach(kids, function (k) {
      if (k.tagClass !== "context") throw ns.E(C, "AuthorityKeyIdentifier fields are context-tagged");
      if (k.tagNumber <= lastTag) throw ns.E(C, "AuthorityKeyIdentifier fields must be unique and in ascending order (DER)");
      lastTag = k.tagNumber;
      if (k.tagNumber === 0) { try { out.keyIdentifier = _bufferFrom(asn1.read.octetStringImplicit(k, 0)); } catch (e) { throw ns.E(C, "AuthorityKeyIdentifier keyIdentifier [0] must be an IMPLICIT OCTET STRING", e); } }
      else if (k.tagNumber === 1) out.authorityCertIssuer = schema.walk(generalNames(ns, { implicitTag: 1, decodeValue: true, code: C }), k, ns).result;
      else if (k.tagNumber === 2) { try { out.authorityCertSerialNumber = asn1.read.integerImplicit(k, 2); } catch (e) { throw ns.E(C, "authorityCertSerialNumber must be an INTEGER", e); } }
      else throw ns.E(C, "AuthorityKeyIdentifier has an unexpected field [" + k.tagNumber + "]");
    });
    if ((out.authorityCertIssuer === null) !== (out.authorityCertSerialNumber === null)) {
      throw ns.E(C, "AuthorityKeyIdentifier authorityCertIssuer and authorityCertSerialNumber must both be present or both absent (RFC 5280 sec. 4.2.1.1)");
    }
    return out;
  }

  function subjectKeyIdentifier(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "SubjectKeyIdentifier");
    try { return _bufferConcat([asn1.read.octetString(n)]); }
    catch (e) { throw ns.E(C, "SubjectKeyIdentifier must be an OCTET STRING (RFC 5280 sec. 4.2.1.2)", e); }
  }

  function sctList(buf) {
    var C = ns.prefix + "/bad-extension-value";
    try { return ct.parseSctList(buf); }
    catch (e) { throw ns.E(C, "malformed signedCertificateTimestampList extension value (RFC 6962 sec. 3.3)", e); }
  }

  function precertPoison(buf) {
    var C = ns.prefix + "/bad-extension-value";
    var n = decodeTop(buf, C, "PrecertificatePoison");
    try { asn1.read.nullValue(n); }
    catch (e) { throw ns.E(C, "the precertificate poison extension value must be ASN.1 NULL (RFC 6962 sec. 3.1)", e); }
    return { poison: true };
  }

  function crlDistributionPoints(buf) {
    var C = ns.prefix + "/bad-crl-distribution-points";
    var kids = seqChildren(buf, C, "CRLDistributionPoints");
    if (kids.length < 1) throw ns.E(C, "CRLDistributionPoints must contain at least one DistributionPoint (RFC 5280 sec. 4.2.1.13)");
    return _map(kids, function (dp) {
      if (dp.tagClass !== "universal" || dp.tagNumber !== _T.SEQUENCE || !dp.children) {
        throw ns.E(C, "DistributionPoint must be a SEQUENCE { distributionPoint?, reasons?, cRLIssuer? }");
      }
      // allow:registry-table-inherits-object-prototype -- the decoded DistributionPoint record, read by the three field names the schema declares; the certificate supplies none of them
      var out = { distributionPoint: null, reasons: null, cRLIssuer: null };
      var lastTag = -1;
      _forEach(dp.children, function (f) {
        if (f.tagClass !== "context") throw ns.E(C, "DistributionPoint fields are context-tagged [0]/[1]/[2]");
        if (f.tagNumber <= lastTag) throw ns.E(C, "DistributionPoint fields must be unique and in ascending order (DER)");
        lastTag = f.tagNumber;
        if (f.tagNumber === 0) {
          if (!f.children || f.children.length !== 1) throw ns.E(C, "DistributionPoint distributionPoint [0] must wrap exactly one DistributionPointName");
          out.distributionPoint = distributionPointName(ns, f.children[0], C);
        } else if (f.tagNumber === 1) {
          var bs;
          try { bs = asn1.read.bitStringImplicit(f, 1); }
          catch (e) { throw ns.E(C, "DistributionPoint reasons [1] must be an IMPLICIT ReasonFlags BIT STRING", e); }
          schema.assertMinimalNamedBits(bs.unusedBits, bs.bytes, function (msg) { throw ns.E(C, "DistributionPoint reasons: " + msg); });
          out.reasons = { unusedBits: bs.unusedBits, bytes: bs.bytes };
        } else if (f.tagNumber === 2) {
          out.cRLIssuer = schema.walk(generalNames(ns, { implicitTag: 2, decodeValue: true, code: C, what: "DistributionPoint cRLIssuer" }), f, ns).result;
        } else {
          throw ns.E(C, "DistributionPoint has an unexpected field [" + f.tagNumber + "]");
        }
      });
      if (out.distributionPoint === null && out.cRLIssuer === null) {
        throw ns.E(C, "a DistributionPoint must include distributionPoint or cRLIssuer -- it MUST NOT consist of only the reasons field (RFC 5280 sec. 4.2.1.13)");
      }
      return out;
    });
  }

  function _qcStr(node, tag, C, what) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== tag) throw ns.E(C, what);
    try { return asn1.read.string(node); } catch (e) { throw ns.E(C, what, e); }
  }
  function _qcOidSeq(node, C, what) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || !node.children.length) throw ns.E(C, what + " must be a non-empty SEQUENCE OF OBJECT IDENTIFIER");
    return _map(node.children, function (c) {
      if (c.tagClass !== "universal" || c.tagNumber !== _T.OBJECT_IDENTIFIER) throw ns.E(C, what + " members must be OBJECT IDENTIFIERs");
      try { return asn1.read.oid(c); } catch (e) { throw ns.E(C, what + " member is not a valid OID", e); }
    });
  }
  function _qcPresenceOnly(nm) { return function (node, C) { if (node) throw ns.E(C, nm + " carries no statementInfo (ETSI EN 319 412-5)"); return null; }; }
  function _qcSemantics(node, C) {
    if (node === null) return null;
    if (node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || !node.children.length) throw ns.E(C, "SemanticsInformation must be a SEQUENCE with at least one field (RFC 3739 sec. 3.2.6.1)");
    var sid = null, i = 0;
    if (node.children[0].tagClass === "universal" && node.children[0].tagNumber === _T.OBJECT_IDENTIFIER) {
      try { sid = asn1.read.oid(node.children[0]); } catch (e) { throw ns.E(C, "SemanticsInformation semanticsIdentifier must be an OID", e); }
      i++;
    }
    var nras = [];
    if (node.children[i]) {
      nras = schema.walk(generalNames(ns, { decodeValue: true, code: C }), node.children[i], ns).result.names;
      i++;
    }
    if (i !== node.children.length) throw ns.E(C, "SemanticsInformation has unexpected trailing fields");
    /** @internal The identifier resolves to its registered name the way QcType's and
     * QcIdentMethod's values do, and stays null for one the registry does not name. */
    return { semanticsIdentifier: sid, semanticsIdentifierName: sid === null ? null : (ns.oid.name(sid) || null),
      nameRegistrationAuthorities: nras };
  }
  var qcInfoByOid = _create(null);
  qcInfoByOid[O("qcCompliance")] = _qcPresenceOnly("QcCompliance");
  qcInfoByOid[O("qcSSCD")] = _qcPresenceOnly("QcSSCD");
  qcInfoByOid[O("qcsPkixQCSyntaxV1")] = _qcSemantics;
  qcInfoByOid[O("qcsPkixQCSyntaxV2")] = _qcSemantics;
  qcInfoByOid[O("qcType")] = function (node, C) {
    var oids = _qcOidSeq(node, C, "QcType");
    return { types: oids, typeNames: _map(oids, function (d) { return ns.oid.name(d) || null; }) };
  };
  qcInfoByOid[O("qcRetentionPeriod")] = function (node, C) {
    if (!node) throw ns.E(C, "QcRetentionPeriod requires an INTEGER statementInfo");
    return { years: guard.range.uint31(readInt(node, C, "QcRetentionPeriod"), ns.E, C, "QcRetentionPeriod (years)") };
  };
  qcInfoByOid[O("qcLimitValue")] = function (node, C) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || node.children.length !== 3) throw ns.E(C, "QcLimitValue must be a MonetaryValue SEQUENCE { currency, amount, exponent }");
    var cur = node.children[0], currency;
    if (cur.tagClass === "universal" && cur.tagNumber === _T.PRINTABLE_STRING) {
      currency = _qcStr(cur, _T.PRINTABLE_STRING, C, "QcLimitValue alphabetic currency must be a PrintableString");
      if (currency.length !== 3) throw ns.E(C, "QcLimitValue alphabetic currency must be a 3-letter ISO 4217 code");
    } else if (cur.tagClass === "universal" && cur.tagNumber === _T.INTEGER) {
      currency = guard.range.int(readInt(cur, C, "QcLimitValue numeric currency"), 1n, 999n, ns.E, C, "QcLimitValue numeric currency (ISO 4217, 1..999)");
    } else throw ns.E(C, "QcLimitValue currency must be a PrintableString(3) or INTEGER(1..999)");
    return {
      currency: currency,
      amount: guard.range.int(readInt(node.children[1], C, "QcLimitValue amount"), 0n, 9007199254740991n, ns.E, C, "QcLimitValue amount"),
      exponent: guard.range.int(readInt(node.children[2], C, "QcLimitValue exponent"), -9007199254740991n, 9007199254740991n, ns.E, C, "QcLimitValue exponent"),
    };
  };
  qcInfoByOid[O("qcCClegislation")] = function (node, C) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || !node.children.length) throw ns.E(C, "QcCClegislation must be a non-empty SEQUENCE OF CountryName");
    return { countries: _map(node.children, function (c) { var v = _qcStr(c, _T.PRINTABLE_STRING, C, "QcCClegislation CountryName must be a PrintableString"); if (v.length !== 2) throw ns.E(C, "QcCClegislation CountryName must be a 2-letter ISO 3166-1 code"); return v; }) };
  };
  qcInfoByOid[O("qcPDS")] = function (node, C) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || !node.children.length) throw ns.E(C, "QcPDS must be a non-empty SEQUENCE OF PdsLocation");
    return { locations: _map(node.children, function (loc) {
      if (loc.tagClass !== "universal" || loc.tagNumber !== _T.SEQUENCE || !loc.children || loc.children.length !== 2) throw ns.E(C, "a QcPDS PdsLocation must be a SEQUENCE { url, language }");
      var lang = _qcStr(loc.children[1], _T.PRINTABLE_STRING, C, "a QcPDS language must be a PrintableString");
      if (lang.length !== 2) throw ns.E(C, "a QcPDS language must be a 2-letter ISO 639-1 code");
      return { url: _qcStr(loc.children[0], _T.IA5_STRING, C, "a QcPDS url must be an IA5String"), language: lang };
    }) };
  };
  qcInfoByOid[O("qcIdentMethod")] = function (node, C) {
    var oids = _qcOidSeq(node, C, "QcIdentMethod");
    return { methods: oids, methodNames: _map(oids, function (d) { return ns.oid.name(d) || null; }) };
  };
  qcInfoByOid[O("qcQSCDlegislation")] = function (node, C) {
    if (!node || node.tagClass !== "universal" || node.tagNumber !== _T.SEQUENCE || !node.children || !node.children.length) throw ns.E(C, "QcQSCDlegislation must be a non-empty SEQUENCE OF CountryName");
    return { countries: _map(node.children, function (c) { var v = _qcStr(c, _T.PRINTABLE_STRING, C, "QcQSCDlegislation CountryName must be a PrintableString"); if (v.length !== 2) throw ns.E(C, "QcQSCDlegislation CountryName must be a 2-letter ISO 3166-1 code"); return v; }) };
  };
  function qcStatements(buf) {
    var C = ns.prefix + "/bad-qc-statements", CS = ns.prefix + "/bad-qc-statement";
    var kids = seqChildren(buf, C, "QCStatements");
    if (!kids.length) throw ns.E(C, "QCStatements must contain at least one QCStatement (RFC 3739 sec. 3.2.6)");
    var out = [];
    for (var i = 0; i < kids.length; i++) {
      var st = kids[i];
      if (st.tagClass !== "universal" || st.tagNumber !== _T.SEQUENCE || !st.children || st.children.length < 1 || st.children.length > 2) {
        throw ns.E(CS, "each QCStatement must be a SEQUENCE of a statementId and an OPTIONAL statementInfo");
      }
      var id;
      try { id = asn1.read.oid(st.children[0]); } catch (e) { throw ns.E(CS, "a QCStatement statementId must be an OBJECT IDENTIFIER", e); }
      var infoNode = st.children.length === 2 ? st.children[1] : null;
      var decoder = qcInfoByOid[id];
      var info = decoder ? decoder(infoNode, CS) : { opaque: true, bytes: infoNode ? infoNode.bytes : null };
      _push(out, { statementId: id, name: ns.oid.name(id) || null, info: info });
    }
    return out;
  }

  function msCertificateTemplate(buf) {
    var C = ns.prefix + "/bad-ms-certificate-template";
    var kids = seqChildren(buf, C, "CertificateTemplate");
    if (!kids.length || kids.length > 3) throw ns.E(C, "CertificateTemplateOID must be a SEQUENCE of a templateID and up to two version INTEGERs");
    if (kids[0].tagClass !== "universal" || kids[0].tagNumber !== _T.OBJECT_IDENTIFIER) throw ns.E(C, "CertificateTemplateOID templateID must be an OBJECT IDENTIFIER");
    var id;
    try { id = asn1.read.oid(kids[0]); } catch (e) { throw ns.E(C, "CertificateTemplateOID templateID must be an OBJECT IDENTIFIER", e); }
    function ver(i, what) {
      if (!kids[i]) return null;
      if (kids[i].tagClass !== "universal" || kids[i].tagNumber !== _T.INTEGER) throw ns.E(C, what + " must be an INTEGER");
      return guard.range.int(readInt(kids[i], C, what), 0n, 4294967295n, ns.E, C, what);
    }
    return { templateID: id, name: ns.oid.name(id) || null, templateMajorVersion: ver(1, "templateMajorVersion"), templateMinorVersion: ver(2, "templateMinorVersion") };
  }

  function msEnrollCertType(buf) {
    var C = ns.prefix + "/bad-ms-enroll-cert-type";
    var n = decodeTop(buf, C, "EnrollCertType");
    if (n.tagClass !== "universal" || n.tagNumber !== _T.BMP_STRING) throw ns.E(C, "the enroll cert-type name must be a BMPString");
    try { return asn1.read.string(n); } catch (e) { throw ns.E(C, "the enroll cert-type name must be a well-formed BMPString", e); }
  }

  function msCaVersion(buf) {
    var C = ns.prefix + "/bad-ms-ca-version";
    var n = decodeTop(buf, C, "CACertVersion");
    if (n.tagClass !== "universal" || n.tagNumber !== _T.INTEGER) throw ns.E(C, "CACertVersion must be an INTEGER");
    var v = guard.range.int(readInt(n, C, "CACertVersion"), 0n, 4294967295n, ns.E, C, "CACertVersion (DWORD)");
    return { caVersion: v, caKeyIndex: v >>> 16, certIndex: v & 0xffff };
  }

  function msPreviousCertHash(buf) {
    var C = ns.prefix + "/bad-ms-previous-cert-hash";
    var n = decodeTop(buf, C, "CAPrevCertHash");
    var hash;
    try { hash = _bufferConcat([asn1.read.octetString(n)]); }
    catch (e) { throw ns.E(C, "CAPrevCertHash must be an OCTET STRING", e); }
    if (hash.length !== 20) throw ns.E(C, "CAPrevCertHash must be a 20-octet SHA-1 certificate thumbprint");
    return hash;
  }

  /** @internal RFC 7633 sec. 4: Features ::= SEQUENCE OF INTEGER, each an entry of the TLS
   *  ExtensionType registry. The type carries no range, so a feature is read as the INTEGER it is
   *  and a number outside the registry's 16-bit width is the caller's to judge. */
  function tlsFeature(buf) {
    var C = ns.prefix + "/bad-tls-feature";
    var kids = seqChildren(buf, C, "Features");
    return { features: _map(kids, function (n) {
      if (n.tagClass !== "universal" || n.tagNumber !== _T.INTEGER) throw ns.E(C, "a Features element must be an INTEGER (RFC 7633 sec. 4)");
      return readInt(n, C, "a feature");
    }) };
  }

  /** @internal RFC 3779 sec. 2.2.3. An IPAddress is a BIT STRING whose bits are the leading bits of
   *  the address, so a prefix is its length in bits and a range is a pair of them. The address
   *  family is the two-octet IANA AFI, with an optional third octet naming the SAFI. */
  function _ipAddress(n, C, what) {
    if (n.tagClass !== "universal" || n.tagNumber !== _T.BIT_STRING) throw ns.E(C, what + " must be a BIT STRING (RFC 3779 sec. 2.1.1)");
    var bs;
    try { bs = asn1.read.bitString(n); }
    catch (e) { throw ns.E(C, what + " must be a well-formed BIT STRING", e); }
    return { unusedBits: bs.unusedBits, bytes: bs.bytes, prefixLength: bs.bytes.length * 8 - bs.unusedBits };
  }
  function ipAddrBlocks(buf) {
    var C = ns.prefix + "/bad-ip-addr-blocks";
    var families = seqChildren(buf, C, "IPAddrBlocks");
    return { families: _map(families, function (f) {
      if (f.tagClass !== "universal" || f.tagNumber !== _T.SEQUENCE || !f.children || f.children.length !== 2) {
        throw ns.E(C, "an IPAddressFamily must be a SEQUENCE { addressFamily, ipAddressChoice } (RFC 3779 sec. 2.2.3)");
      }
      var afi;
      try { afi = _bufferConcat([asn1.read.octetString(f.children[0])]); }
      catch (e) { throw ns.E(C, "an IPAddressFamily addressFamily must be an OCTET STRING", e); }
      if (afi.length < 2 || afi.length > 3) throw ns.E(C, "an IPAddressFamily addressFamily must be 2 or 3 octets (RFC 3779 sec. 2.2.3.3)");
      var choice = f.children[1];
      var inherit = choice.tagClass === "universal" && choice.tagNumber === _T.NULL;
      if (inherit) {
        try { asn1.read.nullValue(choice); }
        catch (e) { throw ns.E(C, "an inherit IPAddressChoice must be a NULL carrying no content", e); }
      } else if (choice.tagClass !== "universal" || choice.tagNumber !== _T.SEQUENCE || !choice.children) {
        throw ns.E(C, "an IPAddressChoice must be an inherit NULL or a SEQUENCE OF IPAddressOrRange (RFC 3779 sec. 2.2.3.7)");
      }
      return {
        addressFamily: afi, afi: (afi[0] << 8) | afi[1], safi: afi.length === 3 ? afi[2] : null,
        inherit: inherit,
        addressesOrRanges: inherit ? null : _map(choice.children, function (r) {
          if (r.tagClass === "universal" && r.tagNumber === _T.BIT_STRING) {
            return { kind: "addressPrefix", addressPrefix: _ipAddress(r, C, "an addressPrefix") };
          }
          if (r.tagClass !== "universal" || r.tagNumber !== _T.SEQUENCE || !r.children || r.children.length !== 2) {
            throw ns.E(C, "an IPAddressOrRange must be an addressPrefix BIT STRING or an addressRange SEQUENCE { min, max } (RFC 3779 sec. 2.2.3.7)");
          }
          return { kind: "addressRange", min: _ipAddress(r.children[0], C, "an addressRange min"),
            max: _ipAddress(r.children[1], C, "an addressRange max") };
        }),
      };
    }) };
  }

  /** @internal RFC 3779 sec. 3.2.3. `ASId ::= INTEGER` carries no range, so an AS number is read as
   *  the INTEGER it is and one outside the 32 bits RFC 6793 sec. 2 gives the registry is the
   *  caller's to judge. Both arms of the SEQUENCE are EXPLICIT because ASIdentifierChoice is a
   *  CHOICE. */
  function _asIdChoice(wrap, C, what) {
    if (!wrap.children || wrap.children.length !== 1) throw ns.E(C, "an " + what + " [n] must wrap exactly one ASIdentifierChoice (RFC 3779 sec. 3.2.3)");
    var n = wrap.children[0];
    if (n.tagClass === "universal" && n.tagNumber === _T.NULL) {
      try { asn1.read.nullValue(n); }
      catch (e) { throw ns.E(C, "an inherit ASIdentifierChoice must be a NULL carrying no content", e); }
      return { inherit: true, asIdsOrRanges: null };
    }
    if (n.tagClass !== "universal" || n.tagNumber !== _T.SEQUENCE || !n.children) {
      throw ns.E(C, "an ASIdentifierChoice must be an inherit NULL or a SEQUENCE OF ASIdOrRange (RFC 3779 sec. 3.2.3)");
    }
    function asId(node, label) {
      if (node.tagClass !== "universal" || node.tagNumber !== _T.INTEGER) throw ns.E(C, label + " must be an INTEGER (RFC 3779 sec. 3.2.3)");
      return readInt(node, C, label);
    }
    return { inherit: false, asIdsOrRanges: _map(n.children, function (r) {
      if (r.tagClass === "universal" && r.tagNumber === _T.INTEGER) return { kind: "id", id: asId(r, "an ASId") };
      if (r.tagClass !== "universal" || r.tagNumber !== _T.SEQUENCE || !r.children || r.children.length !== 2) {
        throw ns.E(C, "an ASIdOrRange must be an ASId INTEGER or an ASRange SEQUENCE { min, max } (RFC 3779 sec. 3.2.3)");
      }
      return { kind: "range", min: asId(r.children[0], "an ASRange min"), max: asId(r.children[1], "an ASRange max") };
    }) };
  }
  function autonomousSysIds(buf) {
    var C = ns.prefix + "/bad-autonomous-sys-ids";
    var kids = seqChildren(buf, C, "ASIdentifiers");
    var asnum = null, rdi = null, seen = -1;
    for (var i = 0; i < kids.length; i++) {
      var k = kids[i];
      if (k.tagClass !== "context" || (k.tagNumber !== 0 && k.tagNumber !== 1)) {
        throw ns.E(C, "ASIdentifiers carries only asnum [0] and rdi [1] (RFC 3779 sec. 3.2.3)");
      }
      if (k.tagNumber <= seen) throw ns.E(C, "ASIdentifiers components must appear in tag order and at most once (RFC 3779 sec. 3.2.3)");
      seen = k.tagNumber;
      if (k.tagNumber === 0) asnum = _asIdChoice(k, C, "asnum");
      else rdi = _asIdChoice(k, C, "rdi");
    }
    return { asnum: asnum, rdi: rdi };
  }

  var byOid = _create(null);
  byOid[O("tlsFeature")] = tlsFeature;
  byOid[O("ipAddrBlocks")] = ipAddrBlocks;
  byOid[O("ipAddrBlocksV2")] = ipAddrBlocks;
  byOid[O("autonomousSysIds")] = autonomousSysIds;
  byOid[O("autonomousSysIdsV2")] = autonomousSysIds;
  byOid[O("qcStatements")] = qcStatements;
  byOid[O("basicConstraints")] = basicConstraints;
  byOid[O("keyUsage")] = keyUsage;
  byOid[O("nameConstraints")] = nameConstraints;
  byOid[O("certificatePolicies")] = certificatePolicies;
  byOid[O("policyMappings")] = policyMappings;
  byOid[O("policyConstraints")] = policyConstraints;
  byOid[O("inhibitAnyPolicy")] = inhibitAnyPolicy;
  byOid[O("subjectAltName")] = altName;
  byOid[O("issuerAltName")] = altName;
  byOid[O("extKeyUsage")] = extKeyUsage;
  byOid[O("authorityKeyIdentifier")] = authorityKeyIdentifier;
  byOid[O("subjectKeyIdentifier")] = subjectKeyIdentifier;
  byOid[O("signedCertificateTimestampList")] = sctList;
  byOid[O("precertificatePoison")] = precertPoison;
  byOid[O("cRLDistributionPoints")] = crlDistributionPoints;
  byOid[O("freshestCRL")] = crlDistributionPoints;
  byOid[O("authorityInfoAccess")] = authorityInfoAccess;
  byOid[O("subjectInfoAccess")] = subjectInfoAccess;
  byOid[O("subjectDirectoryAttributes")] = subjectDirectoryAttributes;
  byOid[O("ocspNoCheck")] = ocspNoCheck;
  byOid[O("relatedCertificate")] = relatedCertificate;
  byOid[O("subjectAltPublicKeyInfo")] = subjectAltPublicKeyInfo;
  byOid[O("altSignatureAlgorithm")] = altSignatureAlgorithm;
  byOid[O("altSignatureValue")] = altSignatureValue;
  byOid[O("msCertificateTemplate")] = msCertificateTemplate;
  byOid[O("msEnrollCertType")] = msEnrollCertType;
  byOid[O("msCaVersion")] = msCaVersion;
  byOid[O("msPreviousCertHash")] = msPreviousCertHash;
  byOid[O("msApplicationPolicies")] = certificatePolicies;
  return { byOid: byOid };
}

function extension(ns) {
  return schema.decode(function (ext) {
    if (!ext.children || ext.tagClass !== "universal" || ext.tagNumber !== asn1.TAGS.SEQUENCE ||
        ext.children.length < 2 || ext.children.length > 3) {
      throw ns.E(ns.prefix + "/bad-extension", "Extension must be a SEQUENCE of {extnID, critical?, extnValue}");
    }
    var extnID = asn1.read.oid(ext.children[0]);
    var critical = false, valueNode;
    if (ext.children.length === 3) {
      critical = asn1.read.boolean(ext.children[1]);
      if (critical === false) throw ns.E(ns.prefix + "/bad-extension", "an explicit critical FALSE must be omitted (BOOLEAN DEFAULT FALSE)");
      valueNode = ext.children[2];
    } else {
      valueNode = ext.children[1];
    }
    return { oid: extnID, name: ns.oid.name(extnID) || null, critical: critical, value: asn1.read.octetString(valueNode) };
  });
}
function extensions(ns, opts) {
  opts = opts || _create(null);
  var EXT = extension(ns);
  var extOpts = {
    min: 1, code: ns.prefix + "/bad-extensions", what: "Extensions",
    unique: function (it) { return it.value.oid; }, dupCode: ns.prefix + "/duplicate-extension",
    build: function (m) { return _map(m.items, function (it) { return it.value; }); },
  };
  if (opts.implicitTag != null) return schema.implicitSeqOf(opts.implicitTag, EXT, extOpts);
  return schema.seqOf(EXT, _assign({ assert: "sequence" }, extOpts));
}

function spki(ns, opts) {
  opts = opts || _create(null);
  return schema.seq([
    schema.field("algorithm", algorithmIdentifier(ns)),
    schema.field("subjectPublicKey", schema.bitString()),
  ], {
    assert: opts.implicitTag != null ? "implicit" : "sequence", implicitTag: opts.implicitTag,
    arity: { exact: 2 }, code: ns.prefix + "/bad-spki", what: "SubjectPublicKeyInfo",
    build: function (m) {
      return {
        algorithm: m.fields.algorithm.value.result,
        publicKey: { unusedBits: m.fields.subjectPublicKey.value.unusedBits, bytes: m.fields.subjectPublicKey.value.bytes },
        bytes: opts.implicitTag != null ? asn1.sequenceTlv(m.node) : m.node.bytes,
      };
    },
  });
}

function attribute(ns, opts) {
  opts = opts || _create(null);
  var minValues = opts.minValues == null ? 1 : opts.minValues;
  return schema.seq([
    schema.field("type", schema.oidLeaf()),
    schema.field("values", schema.setOf(strictOpenValue("bad-attribute-values", "an attribute value"), { assert: "set", min: minValues, max: constants.LIMITS.ATTRIBUTE_MAX_VALUES,
      code: ns.prefix + "/bad-attribute-values", what: "attribute values" })),
  ], {
    assert: "sequence", arity: { exact: 2 }, code: ns.prefix + "/bad-attribute", what: "Attribute",
    build: function (m, ctx) {
      var t = m.fields.type.value;
      return {
        type: t,
        name: ctx.oid.name(t) || null,
        values: _map(m.fields.values.value.items, function (it) { return it.node.bytes; }),
      };
    },
  });
}

function signedEnvelopeTbs(root) {
  if (!schema.isUniversal(root, asn1.TAGS.SEQUENCE)) return null;
  if (!root.children || root.children.length !== 3) return null;
  var tbs = root.children[0];
  if (!tbs.children || !schema.isUniversal(tbs, asn1.TAGS.SEQUENCE)) return null;
  return tbs;
}

function rootSequenceChildren(root, minLen, maxLen) {
  if (!schema.isUniversal(root, asn1.TAGS.SEQUENCE) || !root.children) return null;
  var n = root.children.length;
  if (n < (minLen || 0)) return null;
  if (maxLen != null && n > maxLen) return null;
  return root.children;
}

function makeParser(opts) {
  return function (input, callerOpts) { return runParse(input, opts, callerOpts); };
}

function makeRecordingParser(opts, kind) {
  return guard.parsed.recordingParser(kind, makeParser(opts), opts.ErrorClass,
    opts.prefix + "/bad-input", "a " + opts.what);
}

function signedEnvelope(ns, tbsSchema, opts) {
  return schema.seq([
    schema.field("toBeSigned", tbsSchema),
    schema.field("signatureAlgorithm", algorithmIdentifier(ns)),
    schema.field("signatureValue", schema.bitString()),
  ], {
    /** @internal Exactly three, with no trailing element. X.509 (2019) extended the SIGNED
     *  parameterized type with optional `altAlgorithmIdentifier` and `altSignature` components after
     *  the signature, and then forbade them for every structure it profiles: "only one digital
     *  signature shall be generated, i.e., the altAlgorithmIdentifier and the altSignature components
     *  shall be absent" (clauses 7.2.1, 7.10.2, 11.3 and 14.2). Declaring either as an optional field
     *  here would admit a second signature the text excludes, in every format that composes this. */
    assert: "sequence", arity: { exact: 3 }, code: opts.code, what: opts.what,
    build: function (m, ctx) {
      var tbsMatch = m.fields.toBeSigned.value;
      var sigBits = m.fields.signatureValue.value;
      return opts.build({
        tbsMatch: tbsMatch,
        tbsBytes: tbsMatch.node.bytes,
        outerSignatureAlgorithmBytes: m.fields.signatureAlgorithm.node.bytes,
        signatureAlgorithm: m.fields.signatureAlgorithm.value.result,
        signatureValue: { unusedBits: sigBits.unusedBits, bytes: sigBits.bytes },
      }, ctx);
    },
  });
}

function _isLdhLabel(s) {
  var n = s.length;
  if (n === 0) return false;
  for (var i = 0; i < n; i++) {
    var ch = _charAt(s, i);
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9")) continue;
    if (ch === "-") { if (i === 0 || i === n - 1) return false; } else return false;
  }
  return true;
}

function dnsNameProblem(s) {
  if (typeof s !== "string" || !s.length) return "empty";
  if (s.length > 253) return "exceeds 253 octets";
  if (_hasWhitespace(s)) return "whitespace";
  if (_charAt(s, 0) === "." || _charAt(s, s.length - 1) === ".") return "leading/trailing dot";
  if (_strIndexOf(s, "_") !== -1) return "underscore forbidden in dNSName";
  var labels = intrinsic.splitChar(s, 46);
  for (var i = 0; i < labels.length; i++) {
    var label = labels[i];
    if (label.length === 0) return "empty label";
    if (label.length > 63) return "label exceeds 63 octets";
    if (i === 0 && label === "*") {
      if (labels.length < 2) return "bare wildcard";
      continue;
    }
    if (!_isLdhLabel(label)) return "invalid label syntax";
  }
  return null;
}

module.exports = intrinsic.freeze({
  DN_VALUE_TAG: DN_VALUE_TAG,
  dnValueSyntax: dnValueSyntax,
  isDnAttributeOid: isDnAttributeOid,
  isStandardAttributeArcOid: isStandardAttributeArcOid,
  seedOidName: seedOidName,
  dnsNameProblem: dnsNameProblem,
  pemDecode: pemDecode,
  pemDecodeAll: pemDecodeAll,
  pemDecodeBundle: pemDecodeBundle,
  pemBoundaryLabels: pemBoundaryLabels,
  pemLabelFormat: pemLabelFormat,
  pemLabelStructure: pemLabelStructure,
  pemLabelNamesFormat: pemLabelNamesFormat,
  pemEncodeBundle: pemEncodeBundle,
  pemDecodeLenient: pemDecodeLenient,
  pemEncode: pemEncode,
  isJsWhitespace: _isJsWhitespace,
  stripBase64Whitespace: _stripB64Whitespace,
  charTable: _charTable,
  allCharsIn: _allCharsIn,
  coerceToDer: coerceToDer,
  isPemArmor: _isPemArmor,
  settledDer: settledDer,
  decodeRoot: decodeRoot,
  runParse: runParse,
  runParseWith: runParseWith,
  parseCaps: parseCaps,
  CBOR_PARSE_CAPS: CBOR_PARSE_CAPS,
  isCborResourceRefusal: isCborResourceRefusal,
  cborParseOpts: cborParseOpts,
  parseOpts: parseOpts,
  decodeNested: decodeNested,
  nestedContext: nestedContext,
  makeNS: makeNS,
  versionReader: versionReader,
  DN_SHORT: DN_SHORT,
  time: time,
  algorithmIdentifier: algorithmIdentifier,
  strictOpenValue: strictOpenValue,
  berContext: berContext,
  isBerContext: isBerContext,
  carriedContext: carriedContext,
  issuerAndSerialNumber: issuerAndSerialNumber,
  digestLengths: digestLengths,
  signatureDigestNames: signatureDigestNames,
  pbkdf2Params: pbkdf2Params,
  pbmac1Params: pbmac1Params,
  spki: spki,
  makeParser: makeParser,
  makeRecordingParser: makeRecordingParser,
  signedEnvelopeTbs: signedEnvelopeTbs,
  rootSequenceChildren: rootSequenceChildren,
  assertPolicyQualifiers: assertPolicyQualifiers,
  DISPLAY_TEXT_MAX: DISPLAY_TEXT_MAX,
  displayTextChars: displayTextChars,
  userNoticeTexts: userNoticeTexts,
  signedEnvelope: signedEnvelope,
  attrValueToString: attrValueToString,
  attributeTypeAndValue: attributeTypeAndValue,
  relativeDistinguishedName: relativeDistinguishedName,
  name: name,
  generalName: generalName,
  generalNames: generalNames,
  distributionPointName: distributionPointName,
  issuingDistributionPoint: issuingDistributionPoint,
  decodeIssuingDistributionPointValue: decodeIssuingDistributionPointValue,
  keyUsageOf: keyUsageOf,
  extKeyUsageOf: extKeyUsageOf,
  assertsPurpose: assertsPurpose,
  generalizedTime: generalizedTime,
  utf8Text: utf8Text,
  rawNonEmptySequence: rawNonEmptySequence,
  CRL_REASON_NAMES: CRL_REASON_NAMES,
  certFixedCriticality: certFixedCriticality,
  crlFixedCriticality: crlFixedCriticality,
  crlEntryFixedCriticality: crlEntryFixedCriticality,
  certExtensionDecoders: certExtensionDecoders,
  keyUsagePermits: keyUsagePermits,
  keyEstablishmentBit: keyEstablishmentBit,
  signatureOnlyKeyOid: signatureOnlyKeyOid,
  scopedCertDecoder: scopedCertDecoder,
  crlExtensionDecoders: crlExtensionDecoders,
  decodeExtensionList: decodeExtensionList,
  anchorPathLenFromExtensions: anchorPathLenFromExtensions,
  lowerPathLen: lowerPathLen,
  extensionDoor: extensionDoor,
  _decodeHelpers: _decodeHelpers,
  attribute: attribute,
  extension: extension,
  extensions: extensions,
});

