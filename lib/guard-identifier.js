// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
var intrinsic = require("./guard-intrinsic");
var constants = require("./constants");
var util = intrinsic.assign(intrinsic.create(null), { types: intrinsic.types });
// @internal

var _isArray = intrinsic.isArray;
var _create = intrinsic.create;
var _getPrototypeOf = intrinsic.getPrototypeOf;
var _setPrototypeOf = intrinsic.setPrototypeOf;
var _getOwnPropertyDescriptor = intrinsic.getOwnPropertyDescriptor;
var _getOwnPropertyNames = intrinsic.getOwnPropertyNames;
var _defineProperty = intrinsic.defineProperty;
var _ownKeys = intrinsic.ownKeys;
var _isView = intrinsic.isView;
var _isInteger = intrinsic.isInteger;
var _stringify = intrinsic.stringify;
var _forEach = intrinsic.forEach;
var _map = intrinsic.map;
var _filter = intrinsic.filter;
var _every = intrinsic.every;
var _some = intrinsic.some;
var _indexOf = intrinsic.indexOf;
var _sort = intrinsic.sort;
var _setAdd = intrinsic.setAdd;
var _setHas = intrinsic.setHas;
var _mapGet = intrinsic.mapGet;
var _mapSet = intrinsic.mapSet;
var _mapHas = intrinsic.mapHas;
var _Set = intrinsic.Set;
var _Map = intrinsic.Map;
var _ObjectProto = intrinsic.ObjectProto;
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _strSplit = intrinsic.uncurry(String.prototype.split);
var _fnToString = intrinsic.uncurry(Function.prototype.toString);
var _hasOwn = intrinsic.hasOwn;
var _String = intrinsic.String;
var _Number = intrinsic.Number;
var _BigInt = intrinsic.BigInt;
var _Object = intrinsic.Object;
var _BufferProto = intrinsic.BufferProto;
var guardList = require("./guard-list");
var _append = guardList.append;

function _isDottedDecimal(str) {
  if (str.length === 0) return false;
  var arcs = 0, digits = 0, leadingZero = false;
  for (var i = 0; i < str.length; i++) {
    var c = _charCodeAt(str, i);
    if (c === 0x2e) {
      if (digits === 0 || leadingZero) return false;
      arcs++; digits = 0; leadingZero = false;
      continue;
    }
    if (c < 0x30 || c > 0x39) return false;
    if (digits === 1 && _charCodeAt(str, i - 1) === 0x30) leadingZero = true;
    digits++;
  }
  if (digits === 0 || leadingZero) return false;
  return arcs >= 1;
}

// @enforced-by behavioral -- string-form OID canonicalization has no rename-proof
function assertCanonicalOid(str, E, code, label, boundsCode, countCode) {
  var who = label || "OID";
  if (typeof str !== "string" || !_isDottedDecimal(str)) {
    throw E(code, who + " must be a canonical dotted-decimal OID string of two or more arcs with no leading-zero component");
  }
  if (boundsCode === null) return str;
  var bcode = boundsCode === undefined ? code : boundsCode;
  var parts = intrinsic.splitChar(str, 46);
  if (parts.length - 1 > constants.LIMITS.OID_MAX_SUBIDENTIFIERS) {
    throw E(countCode || bcode, who + " carries more than " + constants.LIMITS.OID_MAX_SUBIDENTIFIERS + " sub-identifiers");
  }
  var root = _BigInt(parts[0]);
  var second = _BigInt(parts[1]);
  if (root > 2n) throw E(bcode, who + " root arc must be 0, 1, or 2 (X.660)");
  if (root < 2n && second > 39n) throw E(bcode, who + " second arc must be 0..39 under roots 0 and 1 (X.660)");
  return str;
}

// @enforced-by behavioral -- an options-shape walk has no rename-proof code shape; the RED vectors
// @enforced-by guard-shape-reinlined
// @guard-shape Object\.keys\(\w+(?:\.\w+)*\)\.forEach\(function \((\w+)\) \{\s*if \(![\w.]+\[\1\]\) (?:\{\s*)?throw
function assertKnownKeys(obj, known, E, code, message) {
  _refuseUnenumerable(obj, E, code, "the options");
  var describe = typeof message === "function" ? message : function (k) { return message + _stringify(k); };
  _forEach(_readableNames(obj), function (k) {
    if (_hasOwn(known, k)) return;
    throw E(code, describe(typeof k === "symbol" ? _String(k) : k));
  });
}

/**
 * @internal
 * Whether `k` is `v`'s function machinery, owned or reached from its prototype chain. A check that
 * walks the chain asks this; a reader that copies one LEVEL at a time asks `isOwnMachineryName`.
 *
 * Which of the two a given name is depends on the function and the engine. A STRICT function, which
 * is every function in an ES module or a `"use strict"` file, owns neither `arguments` nor `caller`,
 * and `Function.prototype` carries both as the restricted accessors, so a chain walk finds them
 * there. On the Node 26.15.0 floor a non-strict function owns neither either, so the chain walk
 * finds both on `Function.prototype` for every callable. On Node 24 every non-strict function owned
 * both outright. Measured before this covered the inherited side: a plain strict callable
 * descriptor was refused for `arguments` by `pki.cms.sign` and `pki.cms.countersign`, while a
 * callable minted with own `arguments` and `caller` passed.
 */
// @enforced-by behavioral -- the vectors that drive a PLAIN callable and one minted with own
// @enforced-by behavioral -- `arguments` and `caller` through
// @enforced-by behavioral -- each door are the guard; the name set has no rename-proof code shape
function isMachineryName(v, k) {
  if (v === null || v === undefined) return false;
  if (isOwnMachineryName(v, k)) return true;
  if (typeof v !== "function" || !_CALLABLE_MACHINERY.has(k)) return false;
  /** @internal Not owned, so `readableNames` reached it through the prototype chain. A caller's own
   *  property of that name is theirs and stays refused by name, which `isOwnMachineryName` above
   *  decides; making one takes `defineProperty`, since assigning `fn.arguments` reaches the
   *  restricted setter and throws. */
  return _getOwnPropertyDescriptor(v, k) === undefined;
}

/**
 * @internal
 * `assertKnownKeys` for a bag a verb documents as acceptably CALLABLE, where the names a function
 * carries by construction are not fields the caller named. The exemption belongs at the door that
 * refuses, not only at a reader that copies: `pki.smime.sign` snapshots a descriptor before handing
 * it on, so excluding the machinery there left a caller going straight to `pki.cms.sign` with the
 * same callable refused for `length`.
 *
 * It is not `assertKnownKeys`'s own rule, because a bare function handed in where an OPTIONS BAG
 * belongs is refused for exactly those names, which is a contract of its own.
 */
// @enforced-by behavioral -- the vectors that drive a callable descriptor through each door are the
// @enforced-by behavioral -- guard; the exemption has no rename-proof code shape
function assertKnownDescriptorKeys(obj, known, E, code, message) {
  _refuseUnenumerable(obj, E, code, "the options");
  var describe = typeof message === "function" ? message : function (k) { return message + _stringify(k); };
  _forEach(_readableNames(obj), function (k) {
    if (_hasOwn(known, k) || isMachineryName(obj, k)) return;
    throw E(code, describe(typeof k === "symbol" ? _String(k) : k));
  });
}

// @enforced-by behavioral -- reading a property twice has no rename-proof code shape; the RED
// @enforced-by behavioral -- vectors that drive an accessor-backed option are the guard
function snapshotOptions(obj, known) {
  var out = _create(null);
  if (obj === null || obj === undefined) return out;
  _forEach(_getOwnPropertyNames(known), function (k) { out[k] = obj[k]; });
  return out;
}

/** @internal The same one-read capture, for a caller that tells an ABSENT option from one present
 *  and holding `undefined`. `snapshotOptions` materializes every declared name, which is correct for
 *  a caller testing `!== undefined` and wrong for one testing presence: an omitted option becomes an
 *  own key, and a presence-based guard then sees an option the caller never passed. Measured, a bag
 *  omitting `transport` is ACCEPTED by `assertCallableOption` and REFUSED after `snapshotOptions`,
 *  because the materialized `undefined` is a transport that is not callable.
 *
 *  Presence consults the prototype chain, because a caller supplying options through a defaults
 *  object is supplying them, and an enumeration omits an inherited FUNCTION member: that is how a
 *  copy once dropped a `transport` and fell through to opening a real connection where the caller
 *  had passed a fake one. The VALUE is still read once per name, which is what the snapshot is for.
 *  The two live side by side rather than behind a flag so a caller chooses between them knowingly. */
// @enforced-by guard-shape-reinlined
// @guard-shape if \(\w+ in \w+\) \w+\[\w+\] = \w+\[\w+\];
function snapshotPresentOptions(obj, known) {
  var out = _create(null);
  if (obj === null || obj === undefined) return out;
  var o = _Object(obj);
  _forEach(_getOwnPropertyNames(known), function (k) { if (k in o) out[k] = o[k]; });
  return out;
}

/** @internal A dictionary member of a caller's object, read once, own or inherited from the caller's
 *  own prototype chain, but not from Object.prototype or any object past it: a value found only there
 *  is not the caller's, and filling an omitted member from it would let a co-resident write choose an
 *  AES-GCM nonce, an RSA-PSS salt length or an RSA modulus size the caller never named. undefined
 *  when no object below Object.prototype carries the member. A chain longer than
 *  `intrinsic.PROTOTYPE_DEPTH_MAX` objects is refused with `E(code, ...)`. */
// @enforced-by behavioral -- a bounded prototype walk has no rename-proof shape of its own; the RED
// @enforced-by behavioral -- vectors that plant a member on Object.prototype are the guard
function memberBelowObjectPrototype(obj, key, E, code, label) {
  _requireFactory(E);
  if (obj === null || (typeof obj !== "object" && typeof obj !== "function")) return undefined;
  var depth = 0;
  for (var o = obj; o !== null && o !== _ObjectProto; o = _getPrototypeOf(o)) {
    if (++depth > intrinsic.PROTOTYPE_DEPTH_MAX) {
      throw E(code, label + ": its prototype chain is a cycle or longer than " + intrinsic.PROTOTYPE_DEPTH_MAX +
        " objects; pass a plain object");
    }
    if (_hasOwn(o, key)) return obj[key];
  }
  return undefined;
}

/** @internal The option names a bag carries, read the way assertKnownKeys read them: every own
 *  string key, whatever its descriptor says. Object.keys reports only the enumerable ones, so an
 *  option written with `enumerable: false` clears the door and then vanishes from the read.
 *  `known` narrows the result to the declared options. */
// @enforced-by option-bag-read-by-enumerable-key
function optionNames(obj, known) {
  if (obj === null || obj === undefined) return [];
  var out = [];
  var o = _Object(obj);
  _forEach(_ownKeys(o), function (k) {
    if (typeof k !== "string") return;
    var recognized = known !== null && known !== undefined && _hasOwn(known, k);
    if (known !== null && known !== undefined && !recognized) return;
    /** @internal The non-thenable mask is the object's machinery rather than one of its options, and a
     * caller building its list of named forms from this found one more form than the object carries.
     * A caller that RECOGNIZES the name means it as content, so the exemption stands aside: the whole
     * mechanism is about a name nothing asked for. */
    if (!recognized && _isOwnStructuralName(o, k, _getOwnPropertyDescriptor(o, k), false)) return;
    _append(out, k);
  });
  return out;
}

/** @internal The named settings of a caller's nested record, taken into a record with NO prototype.
 *  Each module declares its own `names`, because which settings a verb forwards is that verb's
 *  statement and a shared list would name settings for a verb that does not read them; what is shared
 *  is that the result cannot inherit. An absent record yields the same shape with every name
 *  undefined, where the empty object literal it replaces inherited from `Object.prototype`: MEASURED,
 *  a `useSystemStore` installed there was read as a caller's opt-in and the refusal of a server with
 *  no pinned anchor was skipped. A name is read off the record itself, so a caller's own defaults
 *  object on the chain still answers for it.
 *
 * @enforced-by behavioral -- a read into a fresh record has no rename-proof shape of its own; the
 * conformance vectors are each module's own refusal of an unpinned server under a polluted prototype.
 */
function pickSettings(record, names) {
  var out = _create(null);
  var src = record === null || record === undefined ? null : record;
  for (var i = 0; i < names.length; i++) {
    out[names[i]] = src === null ? undefined : src[names[i]];
  }
  return out;
}

/** @internal A caller's options bag copied onto a prototype-less object, keyed by every own string
 *  property, not the enumerable ones alone. Each is read once, so an accessor-backed option
 *  answers the copy and not the later reads. Inherited properties are left behind: the copy is
 *  what the decisions read, and a name reaching it from a prototype is not one the caller set. */
// @enforced-by option-bag-read-by-enumerable-key
function ownOptions(obj) {
  var out = _create(null);
  if (obj === null || obj === undefined) return out;
  var o = _Object(obj);
  _forEach(_ownKeys(o), function (k) {
    if (typeof k !== "string") return;
    /** @internal The copy has a null prototype, so there is no inherited `then` for a non-thenable
     * mask to stand in front of, and copying one in would turn a hidden name holding `undefined` into
     * a visible option the next door reports as unknown. */
    if (_isOwnStructuralName(o, k, _getOwnPropertyDescriptor(o, k), false)) return;
    out[k] = o[k];
  });
  return out;
}

/** @internal A JWK's own members, copied once through `ownOptions`, so every classification of the key
 *  and the import that follows read one record. A private member the JWK holds only by inheritance,
 *  `d`, or `priv` on an AKP key, is refused with `code` from `E`: the copy would drop it and the key a
 *  caller supplied with private material would import as its public half. The test for an inherited
 *  member uses `in`, which reads no value.
 *
 * @enforced-by behavioral -- a copy of a key record has no rename-proof shape that separates it from any
 * other option copy; the RED vectors are the kty accessor that answers a different key type on one read
 * (pki.key.import and subtle.importKey) and the RSA JWK whose `d` is inherited.
 */
function ownJwk(jwk, E, code, label) {
  if (typeof E !== "function" || typeof code !== "string" || typeof label !== "string") {
    throw new TypeError("guard.identifier.ownJwk: E must be an error factory, and code and label strings");
  }
  var out = ownOptions(jwk);
  var inheritedD = !_hasOwn(out, "d") && ("d" in jwk);
  var inheritedPriv = out.kty === "AKP" && !_hasOwn(out, "priv") && ("priv" in jwk);
  if (inheritedD || inheritedPriv) {
    throw E(code, label + " carries a private member (" + (inheritedD ? "d" : "priv") + ") that it inherits rather than holds as its own");
  }
  return out;
}

var _PRISTINE_OBJECT_PROTO = (function () {
  var s = _create(null);
  _forEach(["constructor", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString",
    "toString", "valueOf", "__defineGetter__", "__defineSetter__", "__lookupGetter__",
    "__lookupSetter__", "__proto__"], function (k) { s[k] = 1; });
  return s;
})();

function _looksBuiltIn(d) {
  return !!d && (!!d.get || !!d.set || typeof d.value === "function");
}

function _requireFactory(E) {
  if (typeof E !== "function") {
    throw new TypeError("guard.identifier needs an error factory called as E(code, message); " +
      "a class is not one, so adapt it at the call site");
  }
}

function _refuseUnenumerable(v, E, code, label) {
  _requireFactory(E);
  /** @internal A Proxy whose TARGET is a function reports `typeof "function"`, so a receiver tested for
   * `typeof !== "object"` was returned on unexamined: one hid an own `then` through its `ownKeys` trap
   * and the name walk above never saw it. A callable receiver is examined the same way; a plain
   * function is not a Proxy and still passes through. */
  if (v === null || (typeof v !== "object" && typeof v !== "function")) return;
  var visited = new _Set();
  for (var o = v; o && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    if (!util.types.isProxy(o)) continue;
    throw E(code, label + (o === v ? " is" : " inherits from") + " a Proxy, whose reported keys " +
      "need not match what it answers, so an option it holds cannot be found; pass a plain object");
  }
}

function _isMethodOf(from, k, fn) {
  var visited = new _Set();
  for (var o = from; o && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    var d = _getOwnPropertyDescriptor(o, k);
    if (!d) continue;
    return !d.get && !d.set && d.value === fn;
  }
  return false;
}

// @enforced-by behavioral -- a property-surface walk has no rename-proof code shape. The RED
function _isArrayIndex(k) {
  var n = _Number(k);
  return _isInteger(n) && n >= 0 && n < 4294967295 && _String(n) === k;
}

function _isIndexedKind(v) {
  return _isArray(v) || (_isView(v) && !util.types.isDataView(v));
}

var _ARRAY_PROTO_MEMBERS = ["length", Symbol.unscopables];
var _REGEXP_PROTO_MEMBERS = ["source", "flags", "global", "ignoreCase", "multiline",
  "dotAll", "unicode", "unicodeSets", "sticky", "hasIndices"];
var _SIZED_PROTO_MEMBERS = ["size", Symbol.toStringTag];
var _WEAK_PROTO_MEMBERS = [Symbol.toStringTag];
var _ARRAYBUFFER_PROTO_MEMBERS = ["byteLength", "maxByteLength", "resizable", "detached",
  Symbol.toStringTag];
var _SHARED_PROTO_MEMBERS = ["byteLength", "maxByteLength", "growable", Symbol.toStringTag];
var _DATAVIEW_PROTO_MEMBERS = ["buffer", "byteLength", "byteOffset", Symbol.toStringTag];
var _TYPED_PROTO_MEMBERS = ["buffer", "byteLength", "byteOffset", "length", Symbol.toStringTag];
var _CONCRETE_TYPED_MEMBERS = ["BYTES_PER_ELEMENT"];
var _BUFFER_PROTO_MEMBERS = ["parent", "offset"];

var _ARRAY_MEMBERS = _ARRAY_PROTO_MEMBERS;
var _REGEXP_MEMBERS = intrinsic.concatList(["lastIndex"], _REGEXP_PROTO_MEMBERS);
var _VIEW_MEMBERS = _TYPED_PROTO_MEMBERS.concat(_CONCRETE_TYPED_MEMBERS);
var _BUFFER_KIND_MEMBERS = _VIEW_MEMBERS.concat(_BUFFER_PROTO_MEMBERS);
var _DATAVIEW_MEMBERS = _DATAVIEW_PROTO_MEMBERS;
var _ARRAYBUFFER_MEMBERS = _ARRAYBUFFER_PROTO_MEMBERS;
var _SHARED_MEMBERS = _SHARED_PROTO_MEMBERS;

var _TYPED_ARRAY_PROTO = _getPrototypeOf(Uint8Array.prototype);
var _INTRINSIC_HOLDERS = (function () {
  var m = new _Map([[_TYPED_ARRAY_PROTO, _TYPED_PROTO_MEMBERS]]);
  function pair(ctor, members) { if (ctor && ctor.prototype) _mapSet(m, ctor.prototype, members); }
  /** @internal This map IS the record of what the real intrinsic prototypes were when the package
   *  loaded, so reading a global here is the capture rather than a call-time read of one: a
   *  replacement installed afterwards cannot change a map already built. */
  // allow:guard-reads-runtime-live -- module-init, see above
  pair(Array, _ARRAY_PROTO_MEMBERS);
  pair(RegExp, _REGEXP_PROTO_MEMBERS);
  _forEach([Map, Set], function (c) { pair(c, _SIZED_PROTO_MEMBERS); });
  _forEach([WeakMap, WeakSet], function (c) { pair(c, _WEAK_PROTO_MEMBERS); });
  pair(ArrayBuffer, _ARRAYBUFFER_PROTO_MEMBERS);
  pair(typeof SharedArrayBuffer === "function" ? SharedArrayBuffer : null, _SHARED_PROTO_MEMBERS);
  pair(DataView, _DATAVIEW_PROTO_MEMBERS);
  // allow:guard-reads-runtime-live -- module-init, see above
  pair(Buffer, _BUFFER_PROTO_MEMBERS);
  _forEach(_getOwnPropertyNames(globalThis), function (n) {
    var d = _getOwnPropertyDescriptor(globalThis, n);
    if (!d || typeof d.value !== "function") return;
    var C = d.value;
    if (typeof C.BYTES_PER_ELEMENT !== "number") return;
    if (!C.prototype || _getPrototypeOf(C.prototype) !== _TYPED_ARRAY_PROTO) return;
    _mapSet(m, C.prototype, _CONCRETE_TYPED_MEMBERS);
  });
  return m;
})();

function _holderMembers(o) {
  return _mapHas(_INTRINSIC_HOLDERS, o) ? _mapGet(_INTRINSIC_HOLDERS, o) : null;
}

function _isNodeBuffer(v) {
  if (!util.types.isUint8Array(v)) return false;
  var visited = new _Set();
  for (var o = v; o && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    if (o === _BufferProto) return true;
  }
  return false;
}

function _kindMembers(v) {
  if (v === null || v === undefined) return [];
  if (_isArray(v)) return _ARRAY_MEMBERS;
  if (_isNodeBuffer(v)) return _BUFFER_KIND_MEMBERS;
  if (util.types.isDataView(v)) return _DATAVIEW_MEMBERS;
  if (_isView(v)) return _VIEW_MEMBERS;
  if (util.types.isArrayBuffer(v)) return _ARRAYBUFFER_MEMBERS;
  if (util.types.isSharedArrayBuffer(v)) return _SHARED_MEMBERS;
  if (util.types.isRegExp(v)) return _REGEXP_MEMBERS;
  if (util.types.isWeakMap(v) || util.types.isWeakSet(v)) return _WEAK_PROTO_MEMBERS;
  if (util.types.isMap(v) || util.types.isSet(v)) return _SIZED_PROTO_MEMBERS;
  return [];
}

/** @internal The names a callable carries before a caller assigns a field, asked of the engine
 *  rather than listed here: a function's own names, plus `Function.prototype`'s, which is where the
 *  restricted `arguments` and `caller` accessors live. Which of them a given function makes OWN
 *  depends on the engine. Measured: on Node 26.15.0, the version `engines.node` floors at, no
 *  function owns `arguments` or `caller`, for a declaration, for `new Function`, or in a `vm`
 *  realm; on Node 24.22.1 every non-strict function owned both. A list written against one engine
 *  refuses a legitimate callable descriptor on the other, and a caller can still define both as
 *  own properties. */
var _CALLABLE_MACHINERY = (function () {
  var names = _create(null), symbols = new _Set();
  /** @internal One pristine probe per callable KIND, because the kinds do not share a prototype: an
   *  async function, a generator and an async generator each sit on their own intrinsic prototype
   *  carrying `Symbol.toStringTag`, which an ordinary function's chain never reaches. Measured
   *  before the probes were per-kind: `pki.cms.sign` refused all three for
   *  `Symbol(Symbol.toStringTag)` while an ordinary function passed. Symbol keys are collected too,
   *  since that is the name that was missing. */
  /** @internal Every kind, not the subset that happens to suffice: the four intrinsic prototypes
   *  carry the SAME well-known `Symbol.toStringTag` under different values, so dropping the async
   *  generator still passes today and would not if a kind ever carried a key of its own. */
  var probes = [function () {}, function* () {}, async function () {}, async function* () {}, class {}];
  _forEach(probes, function (p) {
    for (var o = p; o !== null && o !== _ObjectProto; o = _getPrototypeOf(o)) {
      _forEach(_ownKeys(o), function (k) {
        if (typeof k === "symbol") _setAdd(symbols, k); else names[k] = true;
      });
    }
  });
  return {
    has: function (k) { return typeof k === "symbol" ? _setHas(symbols, k) : names[k] === true; },
  };
})();

/**
 * @internal
 * Whether `k` is part of `v`'s own machinery rather than a field a caller named: a RegExp's
 * `lastIndex`, the non-thenable mask's `then`, and a callable's own function machinery, which is
 * non-enumerable where a field a caller assigned is enumerable.
 *
 * A reader that COPIES a descriptor's own keys asks this, so it copies what the caller wrote and
 * nothing else. The name checks do not: a bare function handed in where an options bag belongs is
 * refused for the names it carries, which is a contract of its own, so the callable rule lives here
 * rather than in `_isOwnStructuralName`.
 */
// @enforced-by behavioral -- a per-kind name set has no rename-proof code shape; the vectors
// @enforced-by behavioral -- that drive a callable descriptor through a copying door are the guard
function isOwnMachineryName(v, k) {
  if (v === null || v === undefined) return false;
  var d = _getOwnPropertyDescriptor(v, k);
  /** @internal A DATA property, because that is what the machinery is: measured on Node
   *  24.22.1 and 26.15.0, every one of these names a function owns is a non-enumerable data
   *  property. An accessor a caller installed under one of those names is therefore theirs, and it
   *  reaches the unknown-field refusal by its name rather than being exempted and ignored. Asking
   *  the descriptor rather than reading the property leaves the getter uninvoked either way. */
  if (typeof v === "function" && !!d && d.enumerable === false && _hasOwn(d, "value") &&
      _CALLABLE_MACHINERY.has(k)) return true;
  return _isOwnStructuralName(v, k, d, false);
}

function _isOwnStructuralName(v, k, d, inherited) {
  if (util.types.isRegExp(v) && k === "lastIndex") return true;
  /** @internal The non-thenable mask `guard.verdict.shield` leaves on a value the toolkit hands back:
   * a non-enumerable own `then` holding `undefined`. It is part of the object's machinery rather than
   * its content, and a name holding `undefined` answers nothing to a reader either way, so counting it
   * had the toolkit refuse its OWN output: `pki.jose.parseJson` returns a shielded object, and a
   * caller passing one as an options bag was told `then` was an unknown option while the same document
   * through `JSON.parse` was accepted. An own `then` holding a VALUE is content and is still counted,
   * so a document that really carries one is still reported. */
  /** @internal A DATA descriptor, asked for the way `shield` asks: a descriptor carrying no `value`
   * key is an accessor, and `{get: undefined, set: undefined}` is an accessor whose reads answer
   * `undefined`, which `!d.get && !d.set` alone mistook for data.
   * And a descriptor only means what it says when the object answering for it is a real one. A Proxy
   * reports whatever its trap returns, so one reporting the mask's shape for a `then` that reads 42
   * would have the name hidden and the value live. A Proxy is refused at every door that validates;
   * here it simply does not qualify. */
  return !inherited && k === "then" && !!d && _hasOwn(d, "value") &&
    d.enumerable === false && d.value === undefined && !util.types.isProxy(v);
}

function _looksIntrinsic(d) {
  return !!d && (!!d.get || !!d.set || typeof d.value === "function" ||
                 d.writable === false || d.configurable === false);
}

function _shadowsAnother(v, k, holder) {
  var visited = new _Set();
  var past = false;
  for (var o = v; o !== null && o !== undefined && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    if (o === holder) { past = true; continue; }
    if (past && _getOwnPropertyDescriptor(o, k)) return true;
  }
  return false;
}

function _readableNames(obj) {
  var seen = _create(null);
  var out = [];
  var o = (obj === null || obj === undefined) ? null : _Object(obj);
  var indexedSelf = _isIndexedKind(o);
  var members = _kindMembers(o);
  var visited = new _Set();
  while (o && !_setHas(visited, o)) {
    _setAdd(visited, o);
    var inherited = (o !== obj);
    var above = _getPrototypeOf(o);
    var atObjectProto = inherited && above === null;
    _forEach(_ownKeys(o), function (k) {
      if (seen[k]) return;
      if (indexedSelf && typeof k === "string" && _isArrayIndex(k)) return;
      if (indexedSelf && k === "length" && !inherited) return;
      var d = _getOwnPropertyDescriptor(o, k);
      if (_isOwnStructuralName(obj, k, d, inherited)) return;
      var here = _holderMembers(o);
      if (inherited && _looksIntrinsic(d) && !_shadowsAnother(obj, k, o) &&
          (here === null ? _indexOf(members, k) !== -1 : _indexOf(here, k) !== -1)) return;
      if (atObjectProto) {
        if (_PRISTINE_OBJECT_PROTO[k] && _looksBuiltIn(d)) return;
        seen[k] = 1;
        _append(out, k);
        return;
      }
      if (d && !d.get && !d.set && typeof d.value === "function" &&
          (inherited || _isMethodOf(above, k, d.value))) return;
      seen[k] = 1;
      _append(out, k);
    });
    o = above;
  }
  return out;
}

// @enforced-by behavioral -- a missing refusal has no rename-proof code shape; the RED vector
function readableNames(obj, E, code, label) {
  _refuseUnenumerable(obj, E, code, label);
  return _readableNames(obj);
}

// @enforced-by behavioral -- an enumeration gap has no rename-proof code shape; the RED vector
function readableIndices(obj, E, code, label) {
  _refuseUnenumerable(obj, E, code, label);
  if (!_isArray(obj)) return [];
  var own = _getOwnPropertyDescriptor(obj, "length");
  var limit = own ? own.value : 0;
  var seen = _create(null);
  var out = [];
  var visited = new _Set();
  for (var o = obj; o && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    _forEach(_ownKeys(o), function (k) {
      if (typeof k !== "string" || !_isArrayIndex(k) || seen[k]) return;
      if (_Number(k) >= limit) return;
      seen[k] = 1;
      _append(out, k);
    });
  }
  return _sort(out, function (a, b) { return _Number(a) - _Number(b); });
}

function _notAnOptionsBag(v) {
  if (util.types.isBoxedPrimitive(v)) return "a boxed primitive";
  if (util.types.isNativeError(v)) return "an Error";
  if (util.types.isPromise(v)) return "a Promise";
  if (util.types.isArgumentsObject(v)) return "an arguments object";
  return null;
}

function _isBuiltinExotic(v) {
  var t = util.types;
  return t.isDate(v) || t.isMap(v) || t.isSet(v) || t.isWeakMap(v) || t.isWeakSet(v) || t.isRegExp(v) ||
    t.isPromise(v) || t.isArrayBuffer(v) || t.isSharedArrayBuffer(v) || t.isArrayBufferView(v) ||
    t.isBoxedPrimitive(v) || t.isNativeError(v) || t.isArgumentsObject(v) || t.isGeneratorObject(v);
}

function _proxyInChain(v) {
  if (v === null || typeof v !== "object") return false;
  var visited = new _Set();
  for (var o = v; o && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    if (util.types.isProxy(o)) return true;
  }
  return false;
}
/** @internal The predicate form of `assertPlainRecord`, for a caller deciding rather than refusing.
 *
 *  @enforced-by behavioral -- a plain-record test has no single rename-proof shape that a legitimate
 *  `typeof v === "object"` does not also match; the vectors driving a Proxy, an array, a Buffer and a
 *  built-in exotic through it are the guard */
function isPlainRecord(v) {
  if (v === null || typeof v !== "object") return false;
  if (_proxyInChain(v)) return false;
  if (_isNodeBuffer(v) || _isArray(v)) return false;
  return !_isBuiltinExotic(v);
}
// @enforced-by behavioral -- a plain-record refusal has no single rename-proof code shape worth a
function assertPlainRecord(v, E, code, label) {
  _requireFactory(E);
  if (v === null || typeof v !== "object") throw E(code, label + " must be a plain object");
  _refuseUnenumerable(v, E, code, label);
  if (_isNodeBuffer(v) || _isArray(v)) throw E(code, label + " must be a plain object");
  if (_isBuiltinExotic(v)) throw E(code, label + " must be a plain object (a built-in exotic such as a Date or Map is refused)");
}

// @enforced-by behavioral -- the defect is an ordering, which has no rename-proof code shape; the
function optionsObject(opts, E, code, label) {
  if (opts === null || opts === undefined) return _create(null);
  if (typeof opts !== "object") throw E(code, label + " must be an object");
  _refuseUnenumerable(opts, E, code, label);
  if (_isNodeBuffer(opts)) throw E(code, label + " must be an object");
  var wrong = _notAnOptionsBag(opts);
  if (wrong) throw E(code, label + ": " + wrong + " is not an options bag; pass a plain object");
  return _settle(opts, E, code, label);
}

function _descriptorHolder(v, k) {
  var visited = new _Set();
  for (var o = v; o !== null && o !== undefined && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    var d = _getOwnPropertyDescriptor(o, k);
    if (d) return d;
  }
  return null;
}

// @enforced-by behavioral -- reading an accessor before it is refused has no rename-proof code
function refuseAccessorFields(obj, names, E, code, label) {
  /** @internal The count is narrowed where it is taken, as every walk in `guard.list` is. This is a
   * DOOR, and `i < names.length` asked a caller's list for its length on every comparison: a Proxy over
   * `["a", "secret"]` whose length coerced to 2 and then to 0 had this walk pass the accessor named
   * `secret` and return as though it had checked it. */
  var n = guardList.count(names, "refuseAccessorFields", E, code, label);
  for (var i = 0; i < n; i++) {
    var holder = _descriptorHolder(obj, names[i]);
    if (holder && (holder.get || holder.set)) {
      throw E(code, label + " supplies " +
        _stringify(typeof names[i] === "symbol" ? _String(names[i]) : names[i]) +
        " through an accessor, whose value can differ between the check and the read; pass an " +
        "object whose fields are plain values");
    }
  }
}

function _settle(opts, E, code, label) {
  function readAll(names) {
    for (var i = 0; i < names.length; i++) {
      try { void opts[names[i]]; }
      catch (_e) {
        throw E(code, label + ": reading " +
          _stringify(typeof names[i] === "symbol" ? _String(names[i]) : names[i]) + " threw");
      }
    }
  }
  var before = _readableNames(opts);
  refuseAccessorFields(opts, before, E, code, label);
  readAll(before);
  var after = _readableNames(opts);
  var same = after.length === before.length;
  for (var j = 0; same && j < after.length; j++) same = _indexOf(before, after[j]) !== -1;
  if (!same) {
    throw E(code, label + " changes which options it carries while they are read, so no set of " +
      "them can be checked; pass an object whose properties are plain values");
  }
  return _withoutPlantedFields(opts, before);
}

/** @internal A language prototype, as opposed to one the caller built. A defaults object the
 * caller put under their bag is theirs and sits below these in the chain. */
function _isLanguageProto(o) {
  return o === intrinsic.ObjectProto || o === intrinsic.ArrayProto ||
    o === intrinsic.BufferProto || o === intrinsic.FunctionProto;
}

function _holderOf(obj, k) {
  var visited = new _Set();
  for (var o = obj; o !== null && o !== undefined && !_setHas(visited, o); o = _getPrototypeOf(o)) {
    _setAdd(visited, o);
    if (_getOwnPropertyDescriptor(o, k)) return o;
  }
  return null;
}

/** @internal An option is something the caller supplied, and a name whose descriptor sits on a
 * language prototype was supplied by whoever wrote to that prototype. The verb reads its options
 * with `opts.name`, which walks the chain, so such a name answers as though it had been passed:
 * `historicalMode` treats a revocation as not yet in force and `softFail` waives an undetermined
 * one, each turning a revoked certificate into a valid path. The unknown-key check catches a
 * planted name that is not an option at all; one spelled like a real option passes it.
 *
 * What comes back reads `undefined` for those names and is otherwise the object that was passed:
 * the same prototype chain, the same own fields, and one own `undefined` masking each planted
 * name. So the caller's own field still wins, a defaults object under their bag still supplies its
 * options whatever their type, the reported set of names does not change, and a verb in a polluted
 * process still runs instead of failing on every call. With nothing planted the object is handed
 * back untouched, which is every call outside a process that has been written to.
 *
 * The own fields are carried as OWN fields rather than left to be inherited from the object that
 * was passed. A verb that forwards its options builds the forwarded set by copying own keys, and a
 * bag whose fields had all become inherited arrives at the inner call carrying none of them. */
function _withoutPlantedFields(obj, names) {
  var planted = null;
  for (var i = 0; i < names.length; i++) {
    if (!_isLanguageProto(_holderOf(obj, names[i]))) continue;
    if (planted === null) planted = [];
    _append(planted, names[i]);
  }
  if (planted === null) return obj;
  var shadow = _create(_getPrototypeOf(obj));
  var own = _ownKeys(obj);
  for (var k = 0; k < own.length; k++) {
    var d = _getOwnPropertyDescriptor(obj, own[k]);
    if (!d) continue;
    _defineProperty(shadow, own[k], d);
  }
  for (var j = 0; j < planted.length; j++) {
    if (_getOwnPropertyDescriptor(obj, planted[j])) continue;
    _defineProperty(shadow, planted[j], { value: undefined, writable: true, enumerable: false, configurable: true });
  }
  return shadow;
}

/** @internal An injectable callback option, refused unless it is callable. A value that is present
 * but not a function reaches the call site otherwise, where the operator gets a bare TypeError
 * naming no option; and one read as absent sends the caller to whatever default the boundary
 * installs, which for a transport is a real network client the caller was trying to replace. Take a
 * value only when it is known to be present; `assertCallableOption` decides presence.
 *
 * Callable is all this asks. A class constructor answers "function" to typeof and still throws when
 * called, but no test here separates one from an ordinary function: freezing a function leaves its
 * prototype non-writable exactly as a class's is, and reading the source text mistakes a method
 * named `class` for the keyword. The boundary that calls the value reports that throw as its own
 * typed error (`guard.async.invoked`), which covers a class however it is disguised, binding it
 * included, and rejects nothing a caller can legitimately pass. */
// @enforced-by behavioral -- the shape is a typeof test against a string literal, and the pattern
// @enforced-by behavioral -- scanner blanks every literal, so "function" cannot be told from
// @enforced-by behavioral -- "string" or "object"; a lexical rule would flag every type check in
// @enforced-by behavioral -- lib. The per-verb vectors across est, scep, acme, cmp and ct are the
// @enforced-by behavioral -- guard: each drives the shipped verb and asserts the typed refusal.
function assertCallable(value, E, code, label, shape) {
  var wanted = label + " must be a function" + (shape ? " " + shape : "");
  if (value === undefined) {
    throw E(code, wanted + ", got undefined");
  }
  if (typeof value !== "function") {
    throw E(code, wanted + ", got " + (value === null ? "null" : typeof value));
  }
  return value;
}

/** @internal The option form: an option counts as supplied when a name lookup finds the key, so a
 * merge that produced `{ transport: undefined }` is a value the caller set rather than an option it
 * left out. Presence is asked the way the boundary asks for the value, which is a plain lookup, so
 * an inherited option from a defaults bag is checked rather than skipped; testing own keys alone
 * would let an inherited null pass here and then be read as absent, selecting the default client.
 * Only a key no lookup finds falls through to that default. */
// @enforced-by behavioral -- the per-verb vectors across est, scep, acme, cmp, ct and path drive the
// @enforced-by behavioral -- shipped verb and assert the typed refusal for each unusable value
function assertCallableOption(opts, key, E, code, label, shape) {
  if (opts == null || !(key in _Object(opts))) return undefined;
  return assertCallable(opts[key], E, code, label, shape);
}

/** @internal How a switch is read: as the boolean it documents, with an absent value standing for
 * off and every other value refused. A switch that turns a requirement on is the case that decides
 * the shape. `requireRevocation: "true"` out of a config file is truthy to JavaScript and unequal
 * to `true`, so a boundary testing `=== true` runs without the requirement and says nothing, while
 * one testing truthiness turns the requirement on for `0` and `""` as well. The value is rendered
 * from its own type rather than coerced, so a caller value with a throwing `toString` reports the
 * typed refusal. A boundary that reads `null` as a value its caller supplied keeps its own check:
 * this one reads it as absence. */
// @enforced-by behavioral -- reading a caller switch has no rename-proof code shape; `=== true` is
// @enforced-by behavioral -- the correct read for a switch that turns a control OFF, so a lexical
// @enforced-by behavioral -- rule would flag the safe direction. The per-verb vectors are the
// @enforced-by behavioral -- guard: each drives the shipped verb with a non-boolean and asserts the
// @enforced-by behavioral -- typed refusal, and with false and absence to pin the two off forms.
function booleanOption(value, E, code, label) {
  return _switchValue(value, false, E, code, label);
}

/** @internal The same read for a switch whose absent form is ON: an option the caller turns OFF,
 * where the documented default is the state an omitted option selects. The two differ only in what
 * absence means, so the type rule is written once and each boundary names the default it documents.
 * A boundary comparing such an option to `false` answers for every other value as the default
 * state, which is how `certificates: "false"` embedded the certificate the caller asked to
 * withhold; once the value has been through here, that comparison reads a boolean.
 *
 * @enforced-by behavioral -- the per-verb vectors in coercion-safe-options.test.js drive each
 * @enforced-by behavioral -- shipped verb with a non-boolean and assert the typed refusal names the
 * @enforced-by behavioral -- option, and with true, false and absence to pin the three accepted
 * @enforced-by behavioral -- forms. The comparison this replaces has its own codebase-wide
 * @enforced-by behavioral -- detector, optout-switch-read-by-coercion.
 */
function booleanOptionDefaultOn(value, E, code, label) {
  return _switchValue(value, true, E, code, label);
}

/** @internal A switch is the boolean it documents, an absent one is the stated default, and every
 * other value is refused. The value is rendered from its own type rather than coerced, so a caller
 * value with a throwing `toString` reports the typed refusal. `null` is read as absence, the same
 * reading the rest of this module gives it. */
function _switchValue(value, whenAbsent, E, code, label) {
  if (value === undefined || value === null) return whenAbsent;
  if (value === true || value === false) return value;
  throw E(code, label + " must be true or false, got " + _showSwitch(value));
}

/** @internal The value's own type, for the message above. Nothing here calls into the value. */
function _showSwitch(value) {
  if (typeof value === "string") return _stringify(value);
  if (typeof value === "number" || typeof value === "bigint") return _String(value);
  return typeof value;
}

/** @internal Whether a caller's object says something about itself, as opposed to inheriting the
 * answer. A declaration is a promise the author of that object made, so it has to sit on the object
 * they wrote: reading the flag through the object finds a value on `Function.prototype` that every
 * function in the process carries, and a boundary reading it that way treats every caller as having
 * promised whatever was planted there. The value is read from the descriptor rather than through
 * the object, so an accessor further up the chain cannot answer either.
 *
 * @enforced-by guard-shape-reinlined
 * @guard-shape \.\s*blocksPrivateAddresses\s*===\s*true
 */
function declaresOwn(obj, name) {
  if (obj === null || obj === undefined) return false;
  var d;
  try { d = _getOwnPropertyDescriptor(_Object(obj), name); }
  catch (_e) { return false; }
  return !!d && !d.get && !d.set && d.value === true;
}

module.exports = intrinsic.freeze({
  assertCallable: assertCallable,
  booleanOption: booleanOption,
  booleanOptionDefaultOn: booleanOptionDefaultOn,
  declaresOwn: declaresOwn,
  assertCallableOption: assertCallableOption,
  assertCanonicalOid: assertCanonicalOid,
  assertKnownKeys: assertKnownKeys,
  assertPlainRecord: assertPlainRecord,
  isPlainRecord: isPlainRecord,
  optionsObject: optionsObject,
  refuseAccessorFields: refuseAccessorFields,
  snapshotOptions: snapshotOptions,
  snapshotPresentOptions: snapshotPresentOptions,
  optionNames: optionNames,
  isOwnMachineryName: isOwnMachineryName,
  isMachineryName: isMachineryName,
  assertKnownDescriptorKeys: assertKnownDescriptorKeys,
  ownOptions: ownOptions,
  ownJwk: ownJwk,
  pickSettings: pickSettings,
  memberBelowObjectPrototype: memberBelowObjectPrototype,
  readableNames: readableNames,
  readableIndices: readableIndices
});
