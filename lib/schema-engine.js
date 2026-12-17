// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.schema.engine
 * @nav        Schema
 * @title      Schema engine
 * @fullname   ASN.1 schema engine: one definition drives encode and decode
 * @order      60
 *
 * @intro
 *   L2 of the ASN.1 stack: a declarative structure-schema engine. A schema is
 *   plain data (`{kind, ...}` descriptors built by the combinators here) and
 *   `walk(schema, node, ctx)` interprets it against a decoded DER node. The
 *   engine is where every cross-cutting structural rule lives ONCE: the shape
 *   assertion (SEQUENCE / SET / bare-constructed), bounds-checked positional
 *   reads, optional and context-tagged fields in strictly-increasing tag order,
 *   SET-OF uniqueness, and fail-closed typed errors. A format module declares a
 *   schema and calls `walk` under an error namespace `ctx = { E, prefix, oid }`;
 *   it never hand-rolls `children[idx++]`, so the positional-read and
 *   duplicate-field bug classes are structurally retired. This is the shared
 *   base the certificate parser (and, later, CRL / CMS) composes.
 *
 * @card
 *   Declarative ASN.1 structure schemas plus one walk engine: the shared base the
 *   certificate / CRL / CMS parsers compose instead of hand-writing.
 */

var asn1 = require("./asn1-der.js");
var intrinsic = require("./guard-intrinsic");
/** @internal Just the list guard, not the whole family: this module sits below the format layer and
 *  takes the one primitive it needs. The copy-and-sort it provides reads `length` once and orders
 *  through operations captured at load, which is what a DER SET ordering rests on. */
var guardList = require("./guard-list");

var TAGS = asn1.TAGS;


function _fail(ctx, code, message) {
  throw ctx.E(code, message);
}


function _assertShape(schema, node, ctx) {
  var mode = schema.assert || "sequence";
  if (mode === "sequence") {
    if (node.tagClass !== "universal" || node.tagNumber !== TAGS.SEQUENCE || !node.children) {
      _fail(ctx, schema.code, (schema.what || "value") + " must be a SEQUENCE");
    }
  } else if (mode === "set") {
    if (node.tagClass !== "universal" || node.tagNumber !== TAGS.SET || !node.children) {
      _fail(ctx, schema.code, (schema.what || "value") + " must be a SET");
    }
  } else if (mode === "constructed") {
    if (!node.children) {
      _fail(ctx, schema.code, (schema.what || "value") + " must be a constructed value");
    }
  } else if (mode === "implicit") {
    if (node.tagClass !== "context" || node.tagNumber !== schema.implicitTag || !node.children) {
      _fail(ctx, schema.code, (schema.what || "value") + " must be an IMPLICIT [" + schema.implicitTag + "] constructed value");
    }
  } else {
    _fail(ctx, schema.code, "unknown assert mode " + JSON.stringify(mode));
  }
  return node.children;
}

function _assertArity(schema, kids, ctx) {
  var a = schema.arity;
  if (!a) return;
  if (a.exact != null && kids.length !== a.exact) {
    _fail(ctx, schema.code, (schema.what || "value") + " must have exactly " + a.exact + " elements");
  }
  if (a.min != null && kids.length < a.min) {
    _fail(ctx, schema.code, (schema.what || "value") + " must have at least " + a.min + " elements");
  }
  if (a.max != null && kids.length > a.max) {
    _fail(ctx, schema.code, (schema.what || "value") + " must have at most " + a.max + " elements");
  }
}


var RESOURCE_REFUSALS = Object.assign(Object.create(null), {
  "asn1/too-large": 1, "asn1/too-deep": 1, "asn1/too-many-items": 1,
});

/** @internal The codec's resource refusals, as distinct from its malformed-input refusals. A
 *  caller who tightened a cap has to be able to tell "your bytes are wrong" from "your cap is
 *  too small", and only the second is answered by raising the cap. */
function isResourceRefusal(e) {
  return !!(e && typeof e.code === "string" && RESOURCE_REFUSALS[e.code] === 1);
}

/** @internal Carries a parse's caps and budget onto another namespace. A format whose structure
 *  is carried inside another format walks it in its OWN namespace, so a refusal names the domain
 *  that owns the fault and keeps its own error class. The caps, the budget and the encoding cross
 *  the boundary: a structure carried inside a BER structure is BER, so an own `berOpenValues` of
 *  true (see `pkix.berContext`) is copied. Returns `ns` unchanged when there is nothing to carry. */
function withResources(ns, source) {
  var ber = !!source && typeof source === "object" && intrinsic.hasOwn(source, "berOpenValues") &&
    source.berOpenValues === true;
  if (!source || (source.caps == null && source.budget == null && !ber)) return ns;
  var out = Object.create(null);
  var keys = intrinsic.keys(ns);
  for (var i = 0; i < keys.length; i++) out[keys[i]] = ns[keys[i]];
  out.caps = source.caps;
  out.budget = source.budget;
  if (ber) out.berOpenValues = true;
  return out;
}

/** @internal The decode a parse performs on a value it has already read out of its input: an
 *  embedded OCTET STRING payload, an encapsulated protocol body. `ctx` is the walk context the
 *  door built, so the caps a caller named at the door hold at every level rather than at the
 *  root alone, and a resource refusal down here trips the parse budget before the original
 *  error is re-thrown. The error itself is re-thrown unchanged, because a format's existing
 *  code for a malformed embedded value is one callers pin.
 *
 *  `opts.ber` is read once into a local and carries the relaxed acceptance a format whose door
 *  is BER-tolerant already applies at the root. The decode options are built fresh per call. */
function decodeNested(bytes, ctx, label, opts) {
  var caps = ctx ? ctx.caps : null;
  var ber = !!(opts && opts.ber === true);
  var decodeOpts = Object.create(null);
  if (caps) {
    decodeOpts.maxBytes = caps.maxBytes;
    decodeOpts.maxDepth = caps.maxDepth;
    decodeOpts.maxItems = caps.maxItems;
  }
  if (ber) decodeOpts.ber = true;
  try {
    // allow:bare-decode this IS the primitive every other nested decode routes through.
    return asn1.decode(bytes, decodeOpts);
  } catch (e) {
    if (isResourceRefusal(e) && ctx && ctx.budget) {
      try {
        ctx.budget.trip(label || "an embedded value");
      } catch (_b) {
        /* allow:swallow-unverified the latch is the point; the original error is re-thrown below */
      }
    }
    throw e;
  }
}

// allow:bare-decode a round trip through the codec on an integer this module just encoded.
function _implicitIntContent(v) { return asn1.decode(asn1.build.integer(v)).content; }
function oidLeaf()        { return { kind: "leaf", read: asn1.read.oid, write: function (v) { return asn1.build.oid(v); } }; }
function integerLeaf()    { return { kind: "leaf", read: asn1.read.integer, write: function (v) { return asn1.build.integer(v); } }; }
function boolean()        { return { kind: "leaf", read: asn1.read.boolean, write: function (v) { return asn1.build.boolean(v); } }; }
function octetString()    { return { kind: "leaf", read: asn1.read.octetString, write: function (v) { return asn1.build.octetString(v); } }; }
function bitString()      { return { kind: "leaf", read: function (n) { var b = asn1.read.bitString(n); return { unusedBits: b.unusedBits, bytes: b.bytes }; }, write: function (v) { return asn1.build.bitString(v.bytes, v.unusedBits); } }; }
function implicitBitString(tag) { return { kind: "leaf", read: function (n) { var b = asn1.read.bitStringImplicit(n, tag); return { unusedBits: b.unusedBits, bytes: b.bytes }; }, write: function (v) { return asn1.build.contextPrimitive(tag, intrinsic.bufferConcat([intrinsic.bufferFrom([v.unusedBits]), v.bytes])); } }; }
function implicitOctetString(tag) { return { kind: "leaf", read: function (n) { return asn1.read.octetStringImplicit(n, tag); }, write: function (v) { return asn1.build.contextPrimitive(tag, v); } }; }
function implicitNull(tag) { return { kind: "leaf", read: function (n) { return asn1.read.nullImplicit(n, tag); }, write: function () { return asn1.build.contextPrimitive(tag, intrinsic.bufferAlloc(0)); } }; }
function implicitInteger(tag) { return { kind: "leaf", read: function (n) { return asn1.read.integerImplicit(n, tag); }, write: function (v) { return asn1.build.contextPrimitive(tag, _implicitIntContent(v)); } }; }
function implicitBoolean(tag) { return { kind: "leaf", read: function (n) { return asn1.read.booleanImplicit(n, tag); }, write: function (v) { return asn1.build.contextPrimitive(tag, intrinsic.bufferFrom([v ? 0xff : 0x00])); } }; }
function any()            { return { kind: "any" }; }
function decode(fn, write) { return { kind: "decode", fn: fn, write: write }; }

function time(ns) {
  return decode(function (n, ctx) {
    if (n.tagClass !== "universal" || (n.tagNumber !== TAGS.UTC_TIME && n.tagNumber !== TAGS.GENERALIZED_TIME)) {
      _fail(ctx, ns.prefix + "/bad-time", "time must be UTCTime or GeneralizedTime");
    }
    return asn1.read.time(n);
  }, function (date) {
    var y = date.getUTCFullYear();
    return (y >= 1950 && y < 2050) ? asn1.build.utcTime(date) : asn1.build.generalizedTime(date);
  });
}


function field(name, schema)          { return { fkind: "required", name: name, schema: schema }; }
function optional(name, schema, opts) {
  opts = opts || intrinsic.create(null);
  var match = opts.whenAny
    ? function () { return true; }
    : opts.whenUniversal
      ? function (n) { return isUniversalOneOf(n, opts.whenUniversal); }
      : opts.tags
        ? function (n) { return isContextOneOf(n, opts.tags); }
        : function (n) { return isContext(n, opts.tag); };
  return { fkind: "optional", name: name, schema: schema, tag: opts.tag, match: match,
           explicit: !!opts.explicit, emptyCode: opts.emptyCode, hasDefault: ("default" in opts), def: opts.default,
           defaultCode: opts.defaultCode };
}
function trailing(members, opts) {
  opts = opts || intrinsic.create(null);
  return { fkind: "trailing", members: members, minTag: opts.minTag, maxTag: opts.maxTag,
           unexpectedCode: opts.unexpectedCode, orderCode: opts.orderCode };
}


function seq(fields, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "seq", fields: fields, assert: opts.assert || "sequence", implicitTag: opts.implicitTag, arity: opts.arity,
           code: opts.code, what: opts.what, build: opts.build, checks: opts.checks || [] };
}

function explicit(tag, schema, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "explicit", tag: tag, schema: schema, emptyCode: opts.emptyCode, code: opts.code, what: opts.what };
}

function choice(alts, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "choice", alts: alts, code: opts.code, what: opts.what };
}

function seqOf(item, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "repeat", item: item, assert: opts.assert || "sequence", code: opts.code, what: opts.what,
           min: opts.min, max: opts.max, maxCode: opts.maxCode,
           unique: opts.unique, dupCode: opts.dupCode, build: opts.build };
}
function setOf(item, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "repeat", item: item, assert: opts.assert || "set", derSetOrder: true, code: opts.code, what: opts.what,
           min: opts.min, max: opts.max, maxCode: opts.maxCode,
           unique: opts.unique, dupCode: opts.dupCode, build: opts.build };
}
function setOfUnique(item, keyFn, opts) {
  return setOf(item, Object.assign({ unique: keyFn }, opts || intrinsic.create(null)));
}
function implicitSetOf(tag, item, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "repeat", item: item, assert: "implicit", implicitTag: tag, derSetOrder: true, code: opts.code, what: opts.what,
           min: opts.min, max: opts.max, maxCode: opts.maxCode,
           unique: opts.unique, dupCode: opts.dupCode, build: opts.build };
}
function implicitSeqOf(tag, item, opts) {
  opts = opts || intrinsic.create(null);
  return { kind: "repeat", item: item, assert: "implicit", implicitTag: tag, code: opts.code, what: opts.what,
           min: opts.min, max: opts.max, maxCode: opts.maxCode,
           unique: opts.unique, dupCode: opts.dupCode, build: opts.build };
}


/**
 * @primitive  pki.schema.engine.walk
 * @signature  pki.schema.engine.walk(schema, node, ctx) -> value
 * @since      0.1.7
 * @status     stable
 * @spec       X.690, X.680
 * @related    pki.asn1.decode, pki.schema.x509.parse
 *
 * Interpret a declarative schema against a decoded DER node, enforcing the
 * schema's structural rules (shape assertion, arity, optional / context-tagged
 * fields in increasing tag order, SET-OF uniqueness) and returning the built
 * value, or the match tree (`{ node, fields | items }`, with the build output
 * on `.result`) for a structure with no build fn. `ctx = { E, prefix, oid }`
 * supplies the typed-error constructor, the error-code family prefix, and the
 * OID registry a build fn resolves names through.
 *
 * The schema is assembled from the combinators this module exports: structural
 * (`seq` / `field` / `optional` / `explicit` / `trailing` / `seqOf` / `setOf` /
 * `setOfUnique` / `implicitSeqOf` / `implicitSetOf` / `choice`) and value
 * (`oidLeaf` / `integerLeaf` / `boolean` / `octetString` / `bitString` /
 * `implicitBitString` / `implicitOctetString` / `implicitNull` /
 * `implicitInteger` / `any` / `decode` / `time`).
 *
 * @example
 *   var S = pki.schema.engine;
 *   // `E` is an error FACTORY (called without `new`), so a domain can raise its own type
 *   var MyError = function (code, msg) { var e = new Error(msg); e.code = code; return e; };
 *   var der = pki.asn1.build.sequence([pki.asn1.build.oid("1.3.101.112")]);
 *   var ALGID = S.seq([S.field("algorithm", S.oidLeaf())],
 *     { assert: "sequence", arity: { min: 1 }, code: "app/bad-alg" });
 *   S.walk(ALGID, pki.asn1.decode(der), { prefix: "app", E: MyError, oid: pki.oid });
 */
function walk(schema, node, ctx) {
  switch (schema.kind) {
    case "leaf":   return schema.read(node);
    case "any":    return node;
    case "decode": return schema.fn(node, ctx);
    case "seq":    return _walkSeq(schema, node, ctx);
    case "explicit": return _walkExplicit(schema, node, ctx);
    case "repeat": return _walkRepeat(schema, node, ctx);
    case "choice": return _walkChoice(schema, node, ctx);
    default: _fail(ctx, (ctx.prefix || "schema") + "/bad-schema", "unknown schema kind " + JSON.stringify(schema.kind));
  }
  return undefined;
}

function _explicitInner(node, tag, ctx, code) {
  if (!node.children || node.children.length !== 1) {
    _fail(ctx, code, "EXPLICIT [" + tag + "] must wrap exactly one value");
  }
  return node.children[0];
}

function _walkExplicit(schema, node, ctx) {
  if (node.tagClass !== "context" || node.tagNumber !== schema.tag) {
    _fail(ctx, schema.emptyCode || schema.code, "expected an EXPLICIT [" + schema.tag + "] wrapper");
  }
  return walk(schema.schema, _explicitInner(node, schema.tag, ctx, schema.emptyCode || schema.code), ctx);
}

function _walkChoice(schema, node, ctx) {
  for (var i = 0; i < schema.alts.length; i++) {
    var w = schema.alts[i].when;
    if (node.tagClass === w.tagClass && node.tagNumber === w.tagNumber) {
      return walk(schema.alts[i].schema, node, ctx);
    }
  }
  _fail(ctx, schema.code, "no CHOICE alternative matched " + node.tagClass + "/" + node.tagNumber);
  return undefined;
}

function _walkRepeat(schema, node, ctx) {
  var kids = _assertShape(schema, node, ctx);
  if (schema.min != null && kids.length < schema.min) {
    _fail(ctx, schema.code, (schema.what || "value") + " must contain at least " + schema.min + " element(s)");
  }
  if (schema.max != null && kids.length > schema.max) {
    _fail(ctx, schema.maxCode || schema.code, (schema.what || "value") + " exceeds the element cap " + schema.max);
  }
  if (schema.derSetOrder) {
    for (var s = 1; s < kids.length; s++) {
      if (intrinsic.compare(kids[s - 1].bytes, kids[s].bytes) > 0) {
        _fail(ctx, schema.code, (schema.what || "value") + " components must be in ascending DER order (X.690 sec. 11.6)");
      }
    }
  }
  var items = [];
  var seen = schema.unique ? new Set() : null;
  for (var i = 0; i < kids.length; i++) {
    var item = { node: kids[i], value: walk(schema.item, kids[i], ctx) };
    if (seen) {
      var key = schema.unique(item);
      if (seen.has(key)) _fail(ctx, schema.dupCode || schema.code, "duplicate element " + key);
      seen.add(key);
    }
    /** @internal The element is APPENDED by defining its index. `push` stores, and a store walks the
     *  prototype chain for a setter, so an accessor at an array index received each element as the
     *  repeat was walked and left the list a hole that reads back whatever its getter answers.
     *  `m.items` is what every build() reads its elements out of, and a DN is a SEQUENCE OF RDN:
     *  measured, a certificate whose subject is `C=US, ST=California, O=blamejs pki, OU=Test,
     *  CN=pkijs.com` parsed with the accessor's value in place of its first RDN, and the parse threw
     *  a bare TypeError rather than a typed refusal. */
    intrinsic.append(items, item);
  }
  var match = { kind: "repeat", node: node, items: items };
  if (schema.build) match.result = schema.build(match, ctx);
  return match;
}

function _equalsDefault(value, def) {
  if (intrinsic.isBuffer(value) && intrinsic.isBuffer(def)) return intrinsic.bufferEquals(value, def);
  return value === def;
}

function _walkSeq(schema, node, ctx) {
  var kids = _assertShape(schema, node, ctx);
  _assertArity(schema, kids, ctx);

  /** @internal Prototype-less, so writing a field creates an own property instead of dispatching
   * through an accessor of the same name on Object.prototype. Every format parser's record is
   * built here, so a getter-only slot planted under any field name a schema declares would
   * otherwise throw out of an ordinary parse, and a setter would swallow the decoded value. The
   * absent-member test below reads it the same way. */
  var fields = intrinsic.create(null);
  var idx = 0;
  for (var f = 0; f < schema.fields.length; f++) {
    var fld = schema.fields[f];
    if (fld.fkind === "required") {
      if (idx >= kids.length) _fail(ctx, schema.code, "missing required field " + JSON.stringify(fld.name));
      var child = kids[idx++];
      fields[fld.name] = { node: child, value: walk(fld.schema, child, ctx) };
    } else if (fld.fkind === "optional") {
      var next = idx < kids.length ? kids[idx] : null;
      if (next && fld.match(next)) {
        idx++;
        var inner = next;
        if (fld.explicit) {
          inner = _explicitInner(next, fld.tag, ctx, fld.emptyCode || schema.code);
        }
        var val = walk(fld.schema, inner, ctx);
        if (fld.defaultCode != null && fld.hasDefault && _equalsDefault(val, fld.def)) {
          _fail(ctx, fld.defaultCode, "field " + JSON.stringify(fld.name) + " explicitly encodes its DEFAULT value (X.690 sec. 11.5)");
        }
        fields[fld.name] = { node: next, present: true, value: val };
      } else {
        fields[fld.name] = { present: false, value: fld.hasDefault ? fld.def : undefined };
      }
    } else if (fld.fkind === "trailing") {
      _consumeTrailing(fld, kids, idx, fields, ctx);
      idx = kids.length;
    } else {
      _fail(ctx, (ctx.prefix || "schema") + "/bad-schema", "unknown field kind " + JSON.stringify(fld && fld.fkind));
    }
  }

  if (idx < kids.length) {
    _fail(ctx, schema.code, (schema.what || "value") + " has an unexpected element after its last field");
  }

  var match = { kind: "seq", node: node, fields: fields };
  for (var c = 0; c < schema.checks.length; c++) schema.checks[c](match, ctx);
  if (schema.build) match.result = schema.build(match, ctx);
  return match;
}

function _consumeTrailing(fld, kids, start, fields, ctx) {
  var byTag = Object.create(null);
  for (var m = 0; m < fld.members.length; m++) byTag[fld.members[m].tag] = fld.members[m];
  var last = fld.minTag != null ? fld.minTag - 1 : -1;
  for (var i = start; i < kids.length; i++) {
    var t = kids[i];
    if (t.tagClass !== "context" || (fld.minTag != null && t.tagNumber < fld.minTag) || (fld.maxTag != null && t.tagNumber > fld.maxTag) || !byTag[t.tagNumber]) {
      _fail(ctx, fld.unexpectedCode, "unexpected trailing field [" + (t.tagClass === "context" ? t.tagNumber : t.tagClass) + "]");
    }
    if (t.tagNumber <= last) _fail(ctx, fld.orderCode, "trailing field [" + t.tagNumber + "] is repeated or out of order");
    last = t.tagNumber;
    var member = byTag[t.tagNumber];
    var inner = t;
    if (member.explicit) {
      inner = _explicitInner(t, t.tagNumber, ctx, member.emptyCode);
    }
    fields[member.name] = { node: t, present: true, value: walk(member.schema, inner, ctx) };
  }
  for (var n = 0; n < fld.members.length; n++) {
    if (!fields[fld.members[n].name]) fields[fld.members[n].name] = { present: false, value: undefined };
  }
}


function _encFail(message) { throw new Error("schema.encode: " + message); }

/**
 * @primitive  pki.schema.engine.encode
 * @signature  pki.schema.engine.encode(schema, value, ctx) -> Buffer
 * @since      0.1.17
 * @status     stable
 * @spec       X.690, X.680
 * @related    pki.schema.engine.walk
 *
 * Encode a structural value to canonical DER by interpreting the same schema
 * `walk` decodes, in the constructor direction. `value` mirrors the schema: a `seq`
 * takes `{ fieldName: value }`, a leaf its natural JS value (an OID string, a
 * BigInt, a `{ unusedBits, bytes }` BIT STRING, a `Date`), a `repeat` an array, a
 * `choice` `{ arm, value }`. EXPLICIT wrappers and IMPLICIT `[tag]` retagging are
 * applied by the engine, so `walk(schema, decode(encode(schema, v)))` round-trips.
 *
 * @example
 *   var S = pki.schema.engine;
 *   var der = S.encode(S.seq([S.field("n", S.integerLeaf())]), { n: 42n });
 */
function encode(schema, value, ctx) {
  switch (schema.kind) {
    case "leaf":     return schema.write(value);
    case "any":      return intrinsic.isBuffer(value) ? value : value.bytes;
    case "decode":
      if (typeof schema.write !== "function") _encFail("this decode leaf has no paired encoder (decode(fn, write))");
      return schema.write(value, ctx);
    case "seq":      return _encodeSeq(schema, value, ctx);
    case "explicit": return asn1.build.explicit(schema.tag, encode(schema.schema, value, ctx));
    case "repeat":   return _encodeRepeat(schema, value, ctx);
    case "choice":   return _encodeChoice(schema, value, ctx);
    default:         _encFail("cannot encode schema kind " + JSON.stringify(schema.kind));
  }
  return undefined;
}

function _wrapConstructed(schema, parts) {
  if (schema.implicitTag != null) return asn1.build.contextConstructed(schema.implicitTag, intrinsic.bufferConcat(parts));
  var mode = schema.assert || "sequence";
  if (mode === "set") return asn1.build.set(parts);
  if (mode === "sequence" || mode === "constructed") return asn1.build.sequence(parts);
  _encFail("cannot encode a seq/repeat with assert " + JSON.stringify(mode));
  return undefined;
}

function _present(v) { return v !== undefined && v !== null; }

function _encodeSeq(schema, value, ctx) {
  value = value || intrinsic.create(null);
  var parts = [];
  for (var f = 0; f < schema.fields.length; f++) {
    var fld = schema.fields[f];
    if (fld.fkind === "required") {
      /** @internal Each field is APPENDED by defining its index, for the reason the repeat walk is:
       *  `push` stores, a store consults a setter inherited at the index, and these parts are
       *  concatenated in order into the structure this encoder emits. Measured, an accessor at
       *  index 0 put its own TLV where the first field belongs. */
      intrinsic.append(parts, encode(fld.schema, value[fld.name], ctx));
    } else if (fld.fkind === "optional") {
      if (_present(value[fld.name])) {
        var enc = encode(fld.schema, value[fld.name], ctx);
        var isDefault = fld.hasDefault && fld.def !== undefined &&
          intrinsic.bufferEquals(enc, encode(fld.schema, fld.def, ctx));
        if (!isDefault) intrinsic.append(parts, fld.explicit ? asn1.build.explicit(fld.tag, enc) : enc);
      }
    } else if (fld.fkind === "trailing") {
      var members = guardList.sortedCopy(fld.members, function (a, b) { return a.tag - b.tag; });
      for (var i = 0; i < members.length; i++) {
        var mm = members[i];
        if (_present(value[mm.name])) {
          var menc = encode(mm.schema, value[mm.name], ctx);
          intrinsic.append(parts, mm.explicit ? asn1.build.explicit(mm.tag, menc) : menc);
        }
      }
    } else {
      _encFail("unknown field kind " + JSON.stringify(fld && fld.fkind));
    }
  }
  return _wrapConstructed(schema, parts);
}

function _encodeRepeat(schema, items, ctx) {
  if (!intrinsic.isArray(items)) _encFail("a repeat value must be an array");
  if (schema.min != null && items.length < schema.min) {
    _encFail("this repeat requires at least " + schema.min + " element(s) but got " + items.length);
  }
  if (schema.max != null && items.length > schema.max) {
    _encFail("this repeat caps at " + schema.max + " element(s) but got " + items.length);
  }
  /** @internal The elements are mapped through the captured operation, which builds its result by
   *  defining each index on a plain array. `Array.prototype.map` is replaceable and reads the
   *  receiver's `Symbol.species` to construct what it returns, so a caller's array could both
   *  choose the encoded elements and hand this encoder a result object of its own class. */
  var parts = intrinsic.mapList(items, function (it) { return encode(schema.item, it, ctx); });
  if (schema.unique) {
    var seen = new Set();
    intrinsic.forEach(parts, function (tlv) {
      // allow:bare-decode a round trip through the codec on a TLV this encoder just produced.
      var item = { node: asn1.decode(tlv) };
      item.value = walk(schema.item, item.node, ctx);
      var key = schema.unique(item);
      if (seen.has(key)) _encFail("this repeat requires unique elements but got a duplicate key: " + key);
      seen.add(key);
    });
  }
  /** @internal The comparator goes through the captured operation, as the copy and the sort do. This
   *  is the engine's own SET OF emission, so whatever decides "before" decides the bytes every schema
   *  built on it emits. */
  if (schema.derSetOrder) parts = guardList.sortedCopy(parts, intrinsic.compare);
  if (schema.implicitTag != null) return asn1.build.contextConstructed(schema.implicitTag, intrinsic.bufferConcat(parts));
  return schema.assert === "set" ? asn1.build.set(parts) : asn1.build.sequence(parts);
}

function _encodeChoice(schema, value, ctx) {
  if (!value || !Number.isInteger(value.arm) || value.arm < 0 || value.arm >= schema.alts.length) {
    _encFail("a choice value must be { arm: <index>, value: <arm value> }");
  }
  return encode(schema.alts[value.arm].schema, value.value, ctx);
}

/**
 * @primitive  pki.schema.engine.embeddedDer
 * @signature  pki.schema.engine.embeddedDer(schema, bytes, ctx, opts?) -> value
 * @since      0.1.18
 * @status     stable
 * @spec       X.690
 * @defends    ASN.1-parser-DoS (CWE-400)
 * @related    pki.schema.engine.walk, pki.asn1.decode
 *
 * Decode a fresh DER (or, with `ber: true`, BER) blob carried inside an
 * already-decoded value (an OCTET STRING whose content is itself an encoded
 * structure) and walk it against a schema. A codec failure is wrapped in the
 * caller's typed `code`; a schema rejection keeps its own code. This is the
 * one named form of the re-decode idiom, so the caps that a fresh
 * `pki.asn1.decode` would restart from zero can be carried across re-decode
 * boundaries: a shared `budget` (`{ remaining: n }`) decrements on every call
 * and fails with `budgetCode` at zero, bounding how many nested blobs one
 * parse may unwrap however deeply a container chains them.
 *
 * @opts
 *   code:       string,   // typed code wrapping a codec failure (required)
 *   what:       string,   // human label for the wrapped message
 *   ber:        boolean,  // default false; BER content region (RFC 7292 sec. 4.1)
 *   budget:     object,   // { remaining: n } shared across a parse's re-decodes
 *   budgetCode: string,   // typed code when the budget is exhausted
 *
 * @example
 *   var S = pki.schema.engine;
 *   var MyError = function (code, msg) { var e = new Error(msg); e.code = code; return e; };
 *   var INNER = S.seq([S.field("version", S.integerLeaf())], { code: "app/bad-inner" });
 *   var ns = { prefix: "app", E: MyError, oid: pki.oid };
 *   S.embeddedDer(INNER, pki.asn1.build.sequence([pki.asn1.build.integer(3n)]), ns,
 *     { code: "app/bad-der", what: "the embedded structure" });
 */
function embeddedDer(schema, bytes, ctx, opts) {
  opts = opts || intrinsic.create(null);
  if (opts.budget) {
    if (!(opts.budget.remaining > 0)) {
      throw ctx.E(opts.budgetCode || opts.code, (opts.what || "embedded DER") +
        ": the cross-decode budget is exhausted (nesting chained across too many re-decode boundaries)");
    }
    opts.budget.remaining -= 1;
  }
  var node;
  try {
    node = decodeNested(bytes, ctx, opts.what || "embedded DER", { ber: !!opts.ber });
  } catch (e) {
    throw ctx.E(opts.code, (opts.what || "embedded DER") + " did not decode: " + e.message, e);
  }
  return walk(schema, node, ctx);
}

function isUniversal(node, tagNumber) {
  return !!node && node.tagClass === "universal" && node.tagNumber === tagNumber;
}
function isContext(node, tagNumber) {
  return !!node && node.tagClass === "context" && node.tagNumber === tagNumber;
}
/** @internal Both read the OWN elements of the tag list. `indexOf` is specified in terms of
 *  HasProperty, so a list with a hole at an index answers from the array prototype, and the list
 *  here is an allow-list deciding whether a node's tag is one a schema accepts. */
function isUniversalOneOf(node, tagNumbers) {
  return !!node && node.tagClass === "universal" && intrinsic.ownIndexOf(tagNumbers, node.tagNumber) !== -1;
}
function isContextOneOf(node, tagNumbers) {
  return !!node && node.tagClass === "context" && intrinsic.ownIndexOf(tagNumbers, node.tagNumber) !== -1;
}
function isContextInRange(node, min, max) {
  return !!node && node.tagClass === "context" && node.tagNumber >= min && node.tagNumber <= max;
}

function assertMinimalNamedBits(unusedBits, bytes, fail) {
  if (bytes.length === 0) {
    if (unusedBits !== 0) fail("an empty NamedBitList must encode with 0 unused bits (X.690 sec. 11.2.2)");
    return;
  }
  var last = bytes[bytes.length - 1];
  if (last === 0) fail("a NamedBitList must not carry a trailing all-zero octet (X.690 sec. 11.2.2)");
  if (((last >> unusedBits) & 1) !== 1) fail("a NamedBitList must drop all trailing zero bits (X.690 sec. 11.2.2)");
}

module.exports = {
  seq: seq, field: field, optional: optional, explicit: explicit, trailing: trailing,
  seqOf: seqOf, setOf: setOf, setOfUnique: setOfUnique, implicitSetOf: implicitSetOf, implicitSeqOf: implicitSeqOf, choice: choice,
  oidLeaf: oidLeaf, integerLeaf: integerLeaf, boolean: boolean, octetString: octetString,
  bitString: bitString, implicitBitString: implicitBitString, implicitOctetString: implicitOctetString,
  implicitNull: implicitNull, implicitInteger: implicitInteger, implicitBoolean: implicitBoolean,
  any: any, decode: decode, time: time,
  walk: walk, encode: encode, embeddedDer: embeddedDer, decodeNested: decodeNested,
  isResourceRefusal: isResourceRefusal, withResources: withResources,
  assertMinimalNamedBits: assertMinimalNamedBits,
  isUniversal: isUniversal, isContext: isContext,
  isUniversalOneOf: isUniversalOneOf, isContextOneOf: isContextOneOf, isContextInRange: isContextInRange,
};
