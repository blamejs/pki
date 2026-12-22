// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.cbor
 * @nav        Core
 * @title      CBOR (deterministic)
 * @fullname   Deterministic CBOR encoding and decoding (RFC 8949)
 * @order      35
 * @slug       cbor
 *
 * @intro
 *   A strict, fail-closed decoder for RFC 8949 Concise Binary Object
 *   Representation, restricted to the Core Deterministic Encoding profile
 *   (RFC 8949 sec. 4.2). It is the binary sibling of `pki.asn1`: an in-house
 *   codec that owns its stack, rejects every non-canonical shape before it
 *   returns a value, and bounds size and depth before it walks a byte.
 *
 *   A lenient CBOR reader tolerates a good deal this one refuses: an
 *   indefinite-length item, a non-minimal ("preferred") integer / length /
 *   tag argument, a non-shortest or non-canonical-NaN float, out-of-order or
 *   duplicate map keys, ill-formed UTF-8, trailing bytes. Every one of them
 *   is a permanent `CborError` here, because deterministic CBOR is a
 *   canonical encoding and a producer that violates it produced invalid
 *   bytes. There is no lenient mode.
 *
 *   `decode` returns a navigable node tree with zero-copy `bytes` / `content`
 *   views (the raw ranges an external verifier hashes); the `read.*` leaf
 *   readers turn a node into a JS value (a `BigInt` for every integer, a
 *   `Buffer` for a byte string, a `Date` for an epoch time, a dotted string
 *   for a tagged OID). It is the primitive the CBOR-encoded PKI surfaces
 *   (C509 certificates, COSE / CWT) will compose.
 *
 * @card
 *   `decode` (bounded, fail-closed, deterministic-only) + the `read.*` typed
 *   leaf readers over its node tree.
 */

/** @internal The record constructor, captured at load, for the reason the same capture in
 * `lib/inspect.js` gives: arming this module counts 66 live runtime reads. */
var _create = Object.create;
var constants = require("./constants");
var frameworkError = require("./framework-error");
var asn1 = require("./asn1-der");
var guard = require("./guard-all");
/** @internal The append every list in this module is built with. `push` STORES at the index, and a
 *  store walks the prototype chain for a setter, so an accessor inherited at an array index receives
 *  each element as it is appended and the index then reads back whatever its getter answers. The
 *  decoded children below are what every C509 field is read out of, so a replaced element there is a
 *  field this codec never decoded. */
var _push = guard.list.append;

var CborError = frameworkError.CborError;

var _fbuf = new ArrayBuffer(8);
var _fdv = new DataView(_fbuf);

var _utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

var _MAX_EPOCH_SECONDS = 8640000000000n;

function _asBuffer(input, who) {
  return guard.bytes.view(input, CborError, "cbor/not-buffer", who);
}

/** @internal A malformed decode option is configuration, refused with a TypeError like the caps. */
function _optionError(_c, m) { return new TypeError(m); }

function _profile(name) {
  var p = name === undefined ? "deterministic" : name;
  if (p === "deterministic") return { mapKeyCompare: guard.bytes.compare };
  throw new TypeError("decode: unknown profile " + JSON.stringify(p) + " (only \"deterministic\" is supported)");
}

function _assertUtf8(buf) {
  try {
    _utf8.decode(buf);
  } catch (_e) {
    throw new CborError("cbor/bad-utf8", "text string is not well-formed UTF-8");
  }
}

function _readFloatBits(argument, ai) {
  if (ai === 25) { _fdv.setUint16(0, Number(argument)); return _fdv.getFloat16(0); }
  if (ai === 26) { _fdv.setUint32(0, Number(argument)); return _fdv.getFloat32(0); }
  _fdv.setBigUint64(0, argument); return _fdv.getFloat64(0);
}

function _halfRoundtrips(d) {
  _fdv.setFloat16(0, d);
  return Object.is(_fdv.getFloat16(0), d);
}

function _singleRoundtrips(d) {
  return Object.is(Math.fround(d), d);
}

function _decodeItem(buf, start, limit, depth, maxD, rules, state) {
  if (depth > maxD) throw new CborError("cbor/too-deep", "nesting exceeds depth cap " + maxD);
  state.n += 1;
  if (state.n > state.max) throw new CborError("cbor/too-many-items", "decoded item count exceeds cap " + state.max);
  var p = start;
  if (p >= limit) throw new CborError("cbor/truncated", "expected an initial byte");
  var ib = buf[p]; p += 1;
  var mt = ib >> 5;
  var ai = ib & 0x1f;

  if (ib === 0xff) throw new CborError("cbor/unexpected-break", "stray break byte (0xff) at an item head");
  if (ai === 28 || ai === 29 || ai === 30) throw new CborError("cbor/reserved-ai", "reserved additional-info " + ai);
  if (ai === 31) {
    if (mt === 2 || mt === 3 || mt === 4 || mt === 5) {
      throw new CborError("cbor/indefinite-length", "indefinite-length items are not valid deterministic CBOR");
    }
    throw new CborError("cbor/reserved-ai", "additional-info 31 is undefined for major type " + mt);
  }

  var argument;
  var contentStart;
  if (ai <= 23) {
    argument = BigInt(ai);
    contentStart = p;
  } else {
    var nBytes = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : 8;
    if (p + nBytes > limit) throw new CborError("cbor/truncated", "truncated " + nBytes + "-byte argument");
    if (nBytes === 1) argument = BigInt(buf[p]);
    else if (nBytes === 2) argument = BigInt(buf.readUInt16BE(p));
    else if (nBytes === 4) argument = BigInt(buf.readUInt32BE(p));
    else argument = buf.readBigUInt64BE(p);
    p += nBytes;
    if (mt !== 7) {
      var minForWidth = nBytes === 1 ? 24n : nBytes === 2 ? 256n : nBytes === 4 ? 65536n : 4294967296n;
      if (argument < minForWidth) {
        throw new CborError("cbor/non-minimal-argument", "argument " + argument + " is not in the shortest head form");
      }
    }
    contentStart = p;
  }

  var content = null;
  var children = null;
  var end;

  if (mt === 0 || mt === 1) {
    end = contentStart;
  } else if (mt === 2 || mt === 3) {
    var len = Number(argument);
    if (contentStart + len > limit) throw new CborError("cbor/truncated", "string content overruns the buffer");
    content = buf.subarray(contentStart, contentStart + len);
    if (mt === 3) _assertUtf8(content);
    end = contentStart + len;
  } else if (mt === 4) {
    children = [];
    var cp = contentStart;
    for (var i = 0n; i < argument; i++) {
      var el = _decodeItem(buf, cp, limit, depth + 1, maxD, rules, state);
      _push(children, el.node);
      cp = el.end;
    }
    end = cp;
  } else if (mt === 5) {
    children = [];
    var mp = contentStart;
    for (var j = 0n; j < argument; j++) {
      var k = _decodeItem(buf, mp, limit, depth + 1, maxD, rules, state);
      mp = k.end;
      var v = _decodeItem(buf, mp, limit, depth + 1, maxD, rules, state);
      mp = v.end;
      if (children.length > 0) {
        var cmp = rules.mapKeyCompare(children[children.length - 1][0].bytes, k.node.bytes);
        if (cmp > 0) throw new CborError("cbor/unsorted-map-keys", "map keys are not in bytewise-ascending order");
        if (cmp === 0) throw new CborError("cbor/duplicate-map-key", "duplicate map key");
      }
      _push(children, [k.node, v.node]);
    }
    end = mp;
  } else if (mt === 6) {
    var inner = _decodeItem(buf, contentStart, limit, depth + 1, maxD, rules, state);
    children = [inner.node];
    end = inner.end;
  } else {
    if (ai <= 23) {
      end = contentStart;
    } else if (ai === 24) {
      if (argument < 32n) {
        throw new CborError("cbor/reserved-simple", "simple value " + argument + " must use the single-byte immediate form");
      }
      end = contentStart;
    } else {
      var d = _readFloatBits(argument, ai);
      if (Number.isNaN(d)) {
        if (!(ai === 25 && argument === 0x7e00n)) {
          throw new CborError("cbor/non-canonical-nan", "a NaN must be the canonical half float 0xf97e00");
        }
      } else if (ai === 26) {
        if (_halfRoundtrips(d)) throw new CborError("cbor/non-minimal-float", "a half-representable value must use the half form");
      } else if (ai === 27) {
        if (_halfRoundtrips(d) || _singleRoundtrips(d)) {
          throw new CborError("cbor/non-minimal-float", "a value representable in a narrower float must use it");
        }
      }
      end = contentStart;
    }
  }

  var node = {
    majorType: mt,
    ai: ai,
    argument: argument,
    content: content,
    children: children,
    header: { start: start, end: contentStart },
    contentStart: contentStart,
    contentEnd: end,
    length: end - contentStart,
    bytes: buf.subarray(start, end),
  };
  return { node: node, end: end };
}

/**
 * @primitive  pki.cbor.decode
 * @signature  pki.cbor.decode(bytes, opts?) -> node
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 4.2 (core deterministic encoding)
 *
 * Decode one Deterministically Encoded CBOR item into a navigable node tree.
 * Every non-canonical shape is refused: an indefinite length, a non-minimal
 * argument, unsorted or duplicate map keys, a non-shortest or non-canonical-
 * NaN float, ill-formed UTF-8, a reserved additional-info value, or (unless
 * `allowTrailing`) leftover bytes after the top-level item. Size, depth, and
 * total item count are bounded, so a high-fanout container fails closed rather
 * than exhausting memory. A node carries `majorType`, the `argument`
 * (a lossless BigInt), a zero-copy `content` / `bytes` view, and `children`
 * (array elements, map key/value pairs, or a tag's one inner item).
 *
 * @opts
 *   maxBytes:       number,   // default: C.LIMITS.CBOR_MAX_BYTES (16 MiB)
 *   maxDepth:       number,   // default: C.LIMITS.CBOR_MAX_DEPTH (64)
 *   maxItems:       number,   // default: C.LIMITS.CBOR_MAX_ITEMS (1,000,000 total decoded items)
 *   allowTrailing:  boolean,  // default: false; true returns the first item and permits bytes after it (CBOR Sequence)
 *   profile:        string,   // default: "deterministic" (the only value v1 accepts)
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("83010203", "hex"));
 *   node.majorType;                       // 4 (array)
 *   pki.cbor.read.uint(node.children[0]); // 1n
 */
function decode(input, opts) {
  opts = opts || _create(null);
  var buf = _asBuffer(input, "decode");
  var maxBytes = guard.limits.cap(opts.maxBytes, "maxBytes", constants.LIMITS.CBOR_MAX_BYTES);
  var maxDepth = guard.limits.depthCap(opts.maxDepth, "maxDepth", constants.LIMITS.CBOR_MAX_DEPTH);
  var maxItems = guard.limits.cap(opts.maxItems, "maxItems", constants.LIMITS.CBOR_MAX_ITEMS);
  var rules = _profile(opts.profile);
  /** @internal The switch is the boolean it documents; any other value is refused like a bad maxBytes. */
  var allowTrailing = guard.identifier.booleanOption(opts.allowTrailing, _optionError, "", "decode: allowTrailing");
  if (buf.length > maxBytes) throw new CborError("cbor/too-large", "input " + buf.length + " bytes exceeds cap " + maxBytes);
  var r = _decodeItem(buf, 0, buf.length, 0, maxDepth, rules, { n: 0, max: maxItems });
  if (!allowTrailing && r.end !== buf.length) {
    throw new CborError("cbor/trailing-bytes", (buf.length - r.end) + " trailing byte(s) after the top-level item");
  }
  return r.node;
}

function _expectMajor(node, mt, who) {
  if (!node || node.majorType !== mt) {
    throw new CborError("cbor/unexpected-major", who + ": expected major type " + mt);
  }
}

function _tagInner(node, tagNum, who) {
  if (!node || node.majorType !== 6 || node.argument !== BigInt(tagNum)) {
    throw new CborError("cbor/unexpected-tag", who + ": expected tag " + tagNum);
  }
  return node.children[0];
}

/**
 * @primitive  pki.cbor.read.uint
 * @signature  pki.cbor.read.uint(node) -> 0n
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 0)
 *
 * The unsigned integer value of a major-type-0 node, as a BigInt (uniform
 * for every magnitude, so the type never varies with the value). Throws
 * `cbor/unexpected-major` on any other major type.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("00", "hex"));
 *   pki.cbor.read.uint(node); // -> 0n
 */
function readUint(node) {
  _expectMajor(node, 0, "read.uint");
  return node.argument;
}

/**
 * @primitive  pki.cbor.read.nint
 * @signature  pki.cbor.read.nint(node) -> -1n
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 1)
 *
 * The negative integer value of a major-type-1 node, as a BigInt
 * (value = -1 - argument). Throws `cbor/unexpected-major` otherwise.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("20", "hex"));
 *   pki.cbor.read.nint(node); // -> -1n
 */
function readNint(node) {
  _expectMajor(node, 1, "read.nint");
  return -1n - node.argument;
}

/**
 * @primitive  pki.cbor.read.int
 * @signature  pki.cbor.read.int(node) -> -1n
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major types 0 and 1)
 *
 * The signed integer value of a major-type-0 or -1 node, as a BigInt. Throws
 * `cbor/unexpected-major` on any other major type.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("20", "hex"));
 *   pki.cbor.read.int(node); // -> -1n
 */
function readInt(node) {
  if (node && node.majorType === 0) return node.argument;
  if (node && node.majorType === 1) return -1n - node.argument;
  throw new CborError("cbor/unexpected-major", "read.int: expected major type 0 or 1");
}

/**
 * @primitive  pki.cbor.read.byteString
 * @signature  pki.cbor.read.byteString(node) -> Buffer
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 2)
 *
 * The zero-copy `Buffer` content of a major-type-2 byte string. Throws
 * `cbor/unexpected-major` otherwise.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("4401020304", "hex"));
 *   pki.cbor.read.byteString(node); // -> <Buffer 01 02 03 04>
 */
function readByteString(node) {
  _expectMajor(node, 2, "read.byteString");
  return node.content;
}

/**
 * @primitive  pki.cbor.read.textString
 * @signature  pki.cbor.read.textString(node) -> "text"
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 3)
 *
 * The string value of a major-type-3 text string (already validated as
 * well-formed UTF-8 at decode). Throws `cbor/unexpected-major` otherwise.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("6161", "hex"));
 *   pki.cbor.read.textString(node); // -> "a"
 */
function readTextString(node) {
  _expectMajor(node, 3, "read.textString");
  return node.content.toString("utf8");
}

/**
 * @primitive  pki.cbor.read.array
 * @signature  pki.cbor.read.array(node) -> [node, ...]
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 4)
 *
 * The element nodes of a major-type-4 array. Throws `cbor/unexpected-major`
 * otherwise.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("83010203", "hex"));
 *   pki.cbor.read.array(node); // -> [node, node, node]
 */
function readArray(node) {
  _expectMajor(node, 4, "read.array");
  return node.children;
}

/**
 * @primitive  pki.cbor.read.map
 * @signature  pki.cbor.read.map(node) -> [[keyNode, valueNode], ...]
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 5)
 *
 * The ordered key/value node pairs of a major-type-5 map (ordering and
 * uniqueness already enforced at decode). Throws `cbor/unexpected-major`
 * otherwise.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("a1616101", "hex")); // {"a": 1}
 *   pki.cbor.read.map(node); // -> [[keyNode, valueNode]]
 */
function readMap(node) {
  _expectMajor(node, 5, "read.map");
  return node.children;
}

/**
 * @primitive  pki.cbor.read.mapGet
 * @signature  pki.cbor.read.mapGet(node, key) -> valueNode | null
 * @since      0.2.20
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 5)
 *
 * The value node of the map entry whose key equals `key`, or null when the map
 * has no such entry. A key is a text string (matched against text-string keys)
 * or an integer (a safe-integer number or a BigInt, matched against integer
 * keys, as COSE labels are). Key matching never coerces across types: a text
 * key only matches a text-string key node, an integer key only an integer key
 * node. At most one entry can match, because decode already enforced key
 * uniqueness. This is the single keyed-lookup home over a decoded map. A
 * consumer composes it, or `read.map`; hand-walking `children` as pairs is what
 * lets a lookup pair-index a non-map's children (single nodes, whose pair index
 * reads undefined). Throws `cbor/unexpected-major` when `node` is not a map,
 * treating a lookup on a non-map as malformed input and never as an
 * absent-entry verdict, and a TypeError for a key that is neither a text string
 * nor an integer.
 *
 * @example
 *   // a WebAuthn-shaped map: {3: -7, "fmt": "packed"} in deterministic key order
 *   var node = pki.cbor.decode(Buffer.from("a2032663666d74667061636b6564", "hex"));
 *   pki.cbor.read.mapGet(node, "fmt"); // -> valueNode | null
 *   pki.cbor.read.mapGet(node, 3);     // a COSE alg label -> valueNode | null
 */
function readMapGet(node, key) {
  _expectMajor(node, 5, "read.mapGet");
  var wantText = typeof key === "string";
  if (!wantText) {
    if (typeof key === "number") {
      if (!Number.isSafeInteger(key)) throw new TypeError("read.mapGet: a numeric key must be a safe integer");
      key = BigInt(key);
    } else if (typeof key !== "bigint") {
      throw new TypeError("read.mapGet: key must be a text string or an integer");
    }
  }
  for (var i = 0; i < node.children.length; i++) {
    var k = node.children[i][0];
    if (wantText) {
      if (k.majorType === 3 && readTextString(k) === key) return node.children[i][1];
    } else if ((k.majorType === 0 || k.majorType === 1) && readInt(k) === key) {
      return node.children[i][1];
    }
  }
  return null;
}

/**
 * @primitive  pki.cbor.read.boolean
 * @signature  pki.cbor.read.boolean(node) -> false
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.3 (simple values 20 / 21)
 *
 * The boolean value of a simple-value node (false=20, true=21). Throws
 * `cbor/unexpected-major` on a non-simple node, `cbor/bad-simple` on any
 * other simple value.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("f5", "hex"));
 *   pki.cbor.read.boolean(node); // -> true
 */
function readBoolean(node) {
  _expectMajor(node, 7, "read.boolean");
  if (node.ai === 20) return false;
  if (node.ai === 21) return true;
  throw new CborError("cbor/bad-simple", "read.boolean: simple value " + node.ai + " is not a boolean");
}

/**
 * @primitive  pki.cbor.read.nullValue
 * @signature  pki.cbor.read.nullValue(node) -> null
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.3 (simple value 22)
 *
 * `null` for a simple-value-22 node. Throws `cbor/unexpected-major` on a
 * non-simple node, `cbor/bad-simple` on any other simple value.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("f6", "hex"));
 *   pki.cbor.read.nullValue(node); // -> null
 */
function readNull(node) {
  _expectMajor(node, 7, "read.nullValue");
  if (node.ai !== 22) throw new CborError("cbor/bad-simple", "read.nullValue: simple value " + node.ai + " is not null");
  return null;
}

/**
 * @primitive  pki.cbor.read.undefinedValue
 * @signature  pki.cbor.read.undefinedValue(node) -> undefined
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.3 (simple value 23)
 *
 * `undefined` for a simple-value-23 node. Throws `cbor/unexpected-major` on a
 * non-simple node, `cbor/bad-simple` on any other simple value.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("f7", "hex"));
 *   pki.cbor.read.undefinedValue(node); // -> undefined
 */
function readUndefined(node) {
  _expectMajor(node, 7, "read.undefinedValue");
  if (node.ai !== 23) throw new CborError("cbor/bad-simple", "read.undefinedValue: simple value " + node.ai + " is not undefined");
  return undefined;
}

/**
 * @primitive  pki.cbor.read.float
 * @signature  pki.cbor.read.float(node) -> 1.5
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.1 (major type 7 floats)
 *
 * The JS number (double) of a half / single / double float node (the
 * shortest-form and canonical-NaN rules already enforced at decode). Throws
 * `cbor/unexpected-major` on a non-major-7 node, `cbor/bad-simple` on a
 * simple value that is not a float.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("f93e00", "hex")); // half-precision 1.5
 *   pki.cbor.read.float(node); // -> 1.5
 */
function readFloat(node) {
  _expectMajor(node, 7, "read.float");
  if (node.ai !== 25 && node.ai !== 26 && node.ai !== 27) {
    throw new CborError("cbor/bad-simple", "read.float: node is a simple value, not a float");
  }
  return _readFloatBits(node.argument, node.ai);
}

/**
 * @primitive  pki.cbor.read.biguint
 * @signature  pki.cbor.read.biguint(node) -> 18446744073709551616n
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.4.3 (tag 2 unsigned bignum)
 *
 * The BigInt value of a tag-2 unsigned bignum (a big-endian magnitude byte
 * string, no sign octet). Enforces the byte cap
 * (`cbor/biguint-too-large`), the no-leading-zero and prefer-basic-int
 * minimality rules (`cbor/non-minimal-biguint`), and the wrapped content type
 * (`cbor/bad-tag-content`); a wrong / absent tag throws `cbor/unexpected-tag`.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("c249010000000000000000", "hex"));
 *   pki.cbor.read.biguint(node); // -> 18446744073709551616n
 */
function readBiguint(node) {
  var inner = _tagInner(node, 2, "read.biguint");
  if (inner.majorType !== 2) throw new CborError("cbor/bad-tag-content", "read.biguint: tag 2 must wrap a byte string");
  var c = inner.content;
  if (c.length > constants.LIMITS.CBOR_MAX_BIGUINT_BYTES) {
    throw new CborError("cbor/biguint-too-large", "bignum " + c.length + " bytes exceeds cap " + constants.LIMITS.CBOR_MAX_BIGUINT_BYTES);
  }
  if (c.length > 0 && c[0] === 0x00) throw new CborError("cbor/non-minimal-biguint", "bignum has a leading zero byte");
  if (c.length <= 8) throw new CborError("cbor/non-minimal-biguint", "a value that fits a basic integer must not use a bignum");
  return BigInt("0x" + c.toString("hex"));
}

/**
 * @primitive  pki.cbor.read.time
 * @signature  pki.cbor.read.time(node) -> Date
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 8949 sec. 3.4.2 (tag 1 epoch date/time)
 *
 * The `Date` of a tag-1 epoch time (seconds since 1970-01-01T00:00Z, integer).
 * Throws `cbor/unexpected-tag` on a wrong / absent tag, `cbor/bad-tag-content`
 * when tag 1 does not wrap an integer, `cbor/bad-time` on an out-of-range value.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("c11a514b67b0", "hex")); // tag 1, epoch seconds
 *   pki.cbor.read.time(node); // -> Date 2013-03-21T20:04:00.000Z
 */
function readTime(node) {
  var inner = _tagInner(node, 1, "read.time");
  if (inner.majorType !== 0 && inner.majorType !== 1) {
    throw new CborError("cbor/bad-tag-content", "read.time: tag 1 must wrap an integer");
  }
  var secs = inner.majorType === 0 ? inner.argument : (-1n - inner.argument);
  if (secs < -_MAX_EPOCH_SECONDS || secs > _MAX_EPOCH_SECONDS) {
    throw new CborError("cbor/bad-time", "epoch time out of range");
  }
  var ns = Number(secs);
  var d = new Date(ns < 0 ? -constants.TIME.seconds(-ns) : constants.TIME.seconds(ns));
  if (isNaN(guard.time.instantOf(d))) throw new CborError("cbor/bad-time", "epoch time out of range");
  return d;
}

/**
 * @primitive  pki.cbor.read.oid
 * @signature  pki.cbor.read.oid(node) -> "2.5.4.3"
 * @since      0.1.27
 * @status     stable
 * @spec       RFC 9090 (tag 111 CBOR OID)
 *
 * The dotted OID string of a tag-111 CBOR OID (a byte string carrying the BER
 * object-identifier content octets, decoded through the shared
 * `asn1.decodeOidContent`, so a malformed body surfaces the existing `oid/*`
 * codes). Throws `cbor/unexpected-tag` on a wrong / absent tag,
 * `cbor/bad-tag-content` when tag 111 does not wrap a byte string.
 *
 * @example
 *   var node = pki.cbor.decode(Buffer.from("d86f43550403", "hex")); // tag 111 (RFC 9090)
 *   pki.cbor.read.oid(node); // -> "2.5.4.3"
 */
function readOid(node) {
  var inner = _tagInner(node, 111, "read.oid");
  if (inner.majorType !== 2) throw new CborError("cbor/bad-tag-content", "read.oid: tag 111 must wrap a byte string");
  return asn1.decodeOidContent(inner.content);
}

function _cbItem(x, who) {
  if (!Buffer.isBuffer(x)) throw new CborError("cbor/not-buffer", who + ": expected a pre-encoded CBOR item Buffer");
  return x;
}
function _assertDecodes(out, who) {
  try { decode(out); } catch (e) { throw new CborError("cbor/bad-item", who + ": produced bytes the strict decoder rejects (" + (e && e.code) + ")", e); }
  return out;
}
function _capString(out, who) {
  if (out.length > constants.LIMITS.CBOR_MAX_BYTES) throw new CborError("cbor/too-large", who + ": encoded " + out.length + " bytes exceeds cap " + constants.LIMITS.CBOR_MAX_BYTES);
  return out;
}
/** @internal The content length of a string item, refused before the item is encoded or copied. */
function _capLength(contentBytes, who) {
  if (contentBytes > constants.LIMITS.CBOR_MAX_BYTES) {
    throw new CborError("cbor/too-large", who + ": " + contentBytes + " content bytes exceeds cap " + constants.LIMITS.CBOR_MAX_BYTES);
  }
}
function _cborErr(code, message, cause) { return new CborError(code, message, cause); }
/** @internal A text builder encodes the caller's text. Turning something else into text encodes a
 *  value the caller never named: an object arrives as its default string form and a list as its
 *  members joined with a comma. */
function _asText(s, who) {
  if (typeof s !== "string") {
    throw new CborError("cbor/bad-argument", who + ": the value must be a string, got " + (s === null ? "null" : "a " + typeof s));
  }
  return s;
}

/** @internal @guard-via guard\.text\.assertWellFormedUtf16\( */
function _assertWellFormedText(str, who) {
  return guard.text.assertWellFormedUtf16(str, CborError, "cbor/bad-utf8", who + ": the string");
}
/** @internal A builder's integer argument is authoring-tier input, so it is held to being an
 *  integer rather than converted into one. `BigInt(x)` accepts a string in any radix, a padded or
 *  empty string, and a boolean, each of which becomes a well-formed encoding of a number the caller
 *  never wrote; an empty string in particular encodes as zero. */
function _authoredInt(v, who) {
  return guard.range.authoredInteger(v, function (c, m) { return new CborError(c, m); },
    "cbor/bad-argument", who + ": the value");
}

function _head(mt, argument, who) {
  var a = _authoredInt(argument, who);
  if (a < 0n) throw new CborError("cbor/bad-argument", who + ": a CBOR head argument must be non-negative");
  if (a > 0xffffffffffffffffn) throw new CborError("cbor/bad-argument", who + ": a CBOR head argument exceeds 64 bits");
  var mtb = mt << 5, b;
  if (a <= 23n) return Buffer.from([mtb | Number(a)]);
  if (a < 256n) return Buffer.from([mtb | 24, Number(a)]);
  if (a < 65536n) { b = Buffer.alloc(3); b[0] = mtb | 25; b.writeUInt16BE(Number(a), 1); return b; }
  if (a < 4294967296n) { b = Buffer.alloc(5); b[0] = mtb | 26; b.writeUInt32BE(Number(a), 1); return b; }
  b = Buffer.alloc(9); b[0] = mtb | 27; b.writeBigUInt64BE(a, 1); return b;
}
/** @internal A builder's array argument, with its count taken once and refused above `max` before any
 *  entry is read, and each entry checked by `fn` as it is copied, so an invalid entry is refused before
 *  a later one is read. The decoder refuses more than `C.LIMITS.CBOR_MAX_ITEMS` items and counts the
 *  container as one of them, and each map pair is two items, so a larger count could only build output
 *  `_assertDecodes` refuses afterward. */
function _boundedItems(list, max, who, fn) {
  return guard.list.copyMap(list, fn, function (n) {
    if (n > max) throw new CborError("cbor/bad-argument", who + ": more than " + max + " entries, the most a decoded CBOR item may hold");
  }, _cborErr, "cbor/bad-argument", who);
}
/** @internal The most items a container's entries may add up to: the decoder's item cap less the one
 *  item the container itself counts as. */
var _CONTAINER_MAX_ENTRIES = constants.LIMITS.CBOR_MAX_ITEMS - 1;
var build = Object.assign(Object.create(null), {
  uint: function (n) { var a = _authoredInt(n, "build.uint"); if (a < 0n) throw new CborError("cbor/bad-argument", "build.uint: value must be non-negative"); return _head(0, a, "build.uint"); },
  nint: function (n) { var a = _authoredInt(n, "build.nint"); if (a >= 0n) throw new CborError("cbor/bad-argument", "build.nint: value must be negative"); return _head(1, -1n - a, "build.nint"); },
  int:  function (n) { var a = _authoredInt(n, "build.int"); return a >= 0n ? _head(0, a, "build.int") : _head(1, -1n - a, "build.int"); },
  byteString: function (buf) { var b = _asBuffer(buf, "build.byteString"); _capLength(b.length, "build.byteString"); return _capString(Buffer.concat([_head(2, b.length, "build.byteString"), b]), "build.byteString"); },
  textString: function (s) { var str = _asText(s, "build.textString"); _assertWellFormedText(str, "build.textString"); _capLength(Buffer.byteLength(str, "utf8"), "build.textString"); var b = Buffer.from(str, "utf8"); return _capString(Buffer.concat([_head(3, b.length, "build.textString"), b]), "build.textString"); },
  array: function (items) {
    if (!Array.isArray(items)) throw new CborError("cbor/bad-argument", "build.array: expected an array of pre-encoded items");
    var parts = _boundedItems(items, _CONTAINER_MAX_ENTRIES, "build.array", function (x, i) { return _cbItem(x, "build.array[" + i + "]"); });
    return _assertDecodes(Buffer.concat([_head(4, parts.length, "build.array")].concat(parts)), "build.array");
  },
  map: function (pairs) {
    if (!Array.isArray(pairs)) throw new CborError("cbor/bad-argument", "build.map: expected an array of [key, value] pairs");
    var enc = _boundedItems(pairs, (_CONTAINER_MAX_ENTRIES - _CONTAINER_MAX_ENTRIES % 2) / 2, "build.map", function (p, i) { if (!Array.isArray(p) || p.length !== 2) throw new CborError("cbor/bad-argument", "build.map[" + i + "]: each entry is a [key, value] pair"); return [_cbItem(p[0], "build.map key"), _cbItem(p[1], "build.map value")]; });
    /** @internal The map-key ordering and the duplicate test go through the captured comparator. A
     * deterministic encoding IS its key order, so whatever decides "before" decides the bytes, and the
     * duplicate test asked the same question: a replacement answering a fixed order would emit a map
     * this decoder refuses and would let two equal keys through. */
    enc = guard.list.sortedCopy(enc, function (a, b) { return guard.bytes.compare(a[0], b[0]); });
    for (var i = 1; i < enc.length; i++) { if (guard.bytes.compare(enc[i - 1][0], enc[i][0]) === 0) throw new CborError("cbor/duplicate-map-key", "build.map: duplicate map key"); }
    var flat = [_head(5, enc.length, "build.map")];
    for (var k = 0; k < enc.length; k++) { _push(flat, enc[k][0]); _push(flat, enc[k][1]); }
    return _assertDecodes(Buffer.concat(flat), "build.map");
  },
  tag: function (tagNum, inner) { return _assertDecodes(Buffer.concat([_head(6, tagNum, "build.tag"), _cbItem(inner, "build.tag content")]), "build.tag"); },
  boolean: function (v) { return Buffer.from([v ? 0xf5 : 0xf4]); },
  nullValue: function () { return Buffer.from([0xf6]); },
  raw: function (buf) { return _assertDecodes(_asBuffer(buf, "build.raw"), "build.raw"); },
  biguint: function (n) {
    var a = _authoredInt(n, "build.biguint");
    if (a < 0n) throw new CborError("cbor/bad-argument", "build.biguint: value must be non-negative");
    var hex = a.toString(16); if (hex.length % 2) hex = "0" + hex;
    var mag = a === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
    if (mag.length <= 8) throw new CborError("cbor/bad-argument", "build.biguint: a value that fits 8 bytes must use build.uint (RFC 8949 preferred serialization)");
    if (mag.length > constants.LIMITS.CBOR_MAX_BIGUINT_BYTES) throw new CborError("cbor/biguint-too-large", "build.biguint: " + mag.length + " bytes exceeds cap " + constants.LIMITS.CBOR_MAX_BIGUINT_BYTES);
    return build.tag(2, build.byteString(mag));
  },
  time: function (v) {
    var ms;
    if (guard.time.isDate(v)) {
      ms = guard.time.instantOf(v);
      if (Number.isNaN(ms)) throw new CborError("cbor/bad-time", "build.time: an Invalid Date has no epoch value");
      if (ms % 1000 !== 0) throw new CborError("cbor/bad-time", "build.time: a Date with sub-second precision cannot be a second-granularity CBOR epoch; round to whole seconds");
    }
    var secs = guard.time.isDate(v) ? BigInt(Math.floor(ms / 1000)) : _authoredInt(v, "build.time");
    if (secs < -_MAX_EPOCH_SECONDS || secs > _MAX_EPOCH_SECONDS) throw new CborError("cbor/bad-time", "build.time: epoch seconds " + secs + " are outside the representable Date range");
    return build.tag(1, build.int(secs));
  },
  oid: function (dotted) { return build.tag(111, build.byteString(asn1.encodeOidContent(dotted))); },
});

module.exports = {
  decode: decode,
  build: build,
  read: {
    uint:           readUint,
    nint:           readNint,
    int:            readInt,
    byteString:     readByteString,
    textString:     readTextString,
    array:          readArray,
    map:            readMap,
    mapGet:         readMapGet,
    boolean:        readBoolean,
    nullValue:      readNull,
    undefinedValue: readUndefined,
    float:          readFloat,
    biguint:        readBiguint,
    time:           readTime,
    oid:            readOid,
  },
};
