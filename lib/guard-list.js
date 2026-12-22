// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// @internal

var _freeze = require("./guard-intrinsic").freeze;
var _defineProperty = require("./guard-intrinsic").defineProperty;
var _isArray = require("./guard-intrinsic").isArray;
var _arrSort = require("./guard-intrinsic").sort;
var _isSafeInteger = require("./guard-intrinsic").isSafeInteger;
var _hasOwn = require("./guard-intrinsic").hasOwn;
var _getOwnPropertyDescriptor = require("./guard-intrinsic").getOwnPropertyDescriptor;
var _apply = require("./guard-intrinsic").apply;

var MAX_ARRAY_LENGTH = 4294967295;
var CALLER_LIST_MAX_ENTRIES = require("./constants").LIMITS.CALLER_LIST_MAX_ENTRIES;

/** @internal The count of a CALLER's list, refused above `CALLER_LIST_MAX_ENTRIES` before any element
 *  is read. A walk that copies one slot per index costs what the list's length reports, not what it
 *  holds, so a sparse array of length 2^32-1 runs four billion reads. A caller's list is the one passed
 *  with an error factory; a list the toolkit built, passed without one, is as long as the elements it
 *  holds.
 *
 * @enforced-by behavioral -- a count followed by a bound has no rename-proof shape that separates a
 * caller's list from one the toolkit built; the RED vectors are the 2^32-1 sparse list each consumer
 * is driven with and the counting Proxy that observes zero element reads above the cap. */
function _cappedCount(list, verb, E, code, label) {
  var n = _count(list, verb, E, code, label);
  _refuseAboveCeiling(n, E, code, label);
  return n;
}

function _refuseAboveCeiling(n, E, code, label) {
  if (E !== undefined && n > CALLER_LIST_MAX_ENTRIES) {
    throw E(code, label + " has " + n + " entries, more than the " + CALLER_LIST_MAX_ENTRIES + " a list may carry");
  }
}

function _assertErrorForm(verb, E, code, label) {
  if (E === undefined) return;
  if (typeof E !== "function" || typeof code !== "string" || typeof label !== "string") {
    throw new TypeError("guard.list." + verb + ": E must be an error factory, and code and label strings");
  }
}

function _notArray(verb, E, code, label) {
  if (E === undefined) return new TypeError("guard.list." + verb + ": the receiver must be an array");
  return E(code, label + " must be an array");
}

/** @internal The receiver's length, NARROWED to a number rather than merely captured. `Array.isArray`
 * is true for a Proxy whose target is an array, and a `get` trap can answer `length` with an OBJECT:
 * capturing an object captures no value, so every later use coerces it again and each coercion may
 * answer differently. MEASURED through `pki.merkle.root`, whose captured count was handed to the leaf
 * cap as 0 and then walked as 4, returning a four-leaf root the cap had approved as empty and clearing
 * `MERKLE_MAX_LEAVES` the same way. A length that is not already a non-negative safe integer describes
 * no array any of these walks can take, so it is refused rather than coerced. Every walk below takes
 * its count from here, so none of them can hold a value that changes between two reads.
 *
 * Exported, because the walks in `guard-bytes` and `guard-identifier` take a caller's list too, and one
 * of them is a DOOR: a Proxy over `["a", "secret"]` whose length coerced to 2 and then to 0 walked
 * `refuseAccessorFields` past the accessor named `secret` and returned as though it had checked it. A
 * door that can be walked past is not a door, so the three families share this one narrow.
 *
 * Every helper here takes an optional trailing `(E, code, label)`. A caller walking a list that came
 * from its own caller passes its domain's error factory, and a length that is not a non-negative safe
 * integer, or a length read that throws, is then `E(code, ...)`. Without it the refusal is a TypeError,
 * which is the form for a list the toolkit built itself.
 *
 * @enforced-by behavioral -- `x.length` has no rename-proof shape that separates a caller's list from
 * a local array, and the RED vectors are the shrinking and object-valued lengths each walk is driven
 * with.
 */
function _count(list, verb, E, code, label) {
  _assertErrorForm(verb, E, code, label);
  var n;
  if (E === undefined) {
    n = list.length;
  } else {
    try { n = list.length; }
    catch (e) { throw E(code, label + ": reading its length threw", e); }
  }
  if (typeof n !== "number" || !_isSafeInteger(n) || n < 0) {
    if (E !== undefined) throw E(code, label + " has a length that is not a non-negative integer");
    throw new TypeError("guard.list." + verb + ": the receiver's length is not a non-negative integer");
  }
  return n;
}

// @enforced-by guard-shape-reinlined
// @guard-shape defineProperty\(\s*\w+\s*,\s*\w+\.length\s*,\s*\{\s*value:
// @guard-via guard\.list\.append\(
function append(list, value, E, code, label) {
  _assertErrorForm("append", E, code, label);
  if (!_isArray(list)) throw _notArray("append", E, code, label);
  var n = _count(list, "append", E, code, label);
  if (n >= MAX_ARRAY_LENGTH) {
    if (E !== undefined) throw E(code, label + " is at its maximum length");
    throw new RangeError("guard.list.append: the array is at its maximum length");
  }
  _defineProperty(list, n, { value: value, writable: true, enumerable: true, configurable: true });
  return list;
}

// @enforced-by behavioral -- `.indexOf(x) !== -1` has no rename-proof form that separates a
function contains(list, value, E, code, label) {
  _assertErrorForm("contains", E, code, label);
  if (!list) return false;
  for (var i = 0, n = _count(list, "contains", E, code, label); i < n; i++) if (list[i] === value) return true;
  return false;
}

// @enforced-by behavioral -- the composition of contains() has no rename-proof shape of its own;
function containsAll(list, values, E, code, label) {
  _assertErrorForm("containsAll", E, code, label);
  if (!values) return true;
  for (var i = 0, n = _count(values, "containsAll", E, code, label); i < n; i++) {
    if (!contains(list, values[i], E, code, label)) return false;
  }
  return true;
}

// @enforced-by behavioral -- `.some(` has legitimate non-rule siblings (building a list, reporting
function anyMatches(list, predicate, E, code, label) {
  _assertErrorForm("anyMatches", E, code, label);
  if (!list) return false;
  for (var i = 0, n = _count(list, "anyMatches", E, code, label); i < n; i++) if (predicate(list[i], i)) return true;
  return false;
}

// @enforced-by behavioral -- see anyMatches; the RED vector (an untrusted signer keeps
function allMatch(list, predicate, E, code, label) {
  _assertErrorForm("allMatch", E, code, label);
  if (!list) return true;
  for (var i = 0, n = _count(list, "allMatch", E, code, label); i < n; i++) if (!predicate(list[i], i)) return false;
  return true;
}

/** @internal The first element a predicate selects, or null. Written as `list.filter(p)[0]`, the
 * selection is a fresh array that is empty when nothing matched, and reading index 0 of an empty
 * array answers from the array prototype: an accessor there becomes the selected element in a
 * selection that selected nothing, which reads at every call site as "found one". `filter` also
 * builds its result through the receiver's `Symbol.species`, so the array indexed is not necessarily
 * one this toolkit made. This walks the own indexes and returns null when nothing matched, so a
 * caller's `if (!found)` test answers for the list rather than for the prototype.
 *
 * @enforced-by behavioral -- `filter(...)[0]` has no rename-proof shape of its own beyond the method
 * name, which the captured-operation budget already counts; the RED vectors are the empty-selection
 * ones each consumer carries (a signedAttrs with no message-digest attribute, a certificate with no
 * subject key identifier).
 */
function firstMatch(list, predicate, E, code, label) {
  _assertErrorForm("firstMatch", E, code, label);
  if (!list) return null;
  for (var i = 0, n = _count(list, "firstMatch", E, code, label); i < n; i++) {
    if (!_hasOwn(list, i)) continue;
    /** @internal One read of the element, tested and returned. Read again after the predicate, an
     * own accessor at the index answers the test with one value and the caller with another, and a
     * getter that deletes its own slot leaves the second read falling through to the prototype. */
    var element = list[i];
    if (predicate(element, i)) return element;
  }
  return null;
}

/** @internal Remove the element at `index`, shifting the ones after it down by defining each slot
 * and then truncating through the array's own `length`. `splice` is the ordinary way to write this
 * and it is not usable here: it returns the removed elements, so it builds that result through
 * `ArraySpeciesCreate`, which reads the receiver's `constructor` and then its `Symbol.species`. A
 * getter installed on `Array.prototype.constructor` receives the real array as its `this`, which
 * hands caller code a reference to the list being edited and to every record in it, in the middle of
 * the edit. Nothing is returned here, so nothing is constructed.
 *
 * @enforced-by behavioral -- `splice(i, 1)` has no rename-proof shape beyond the method name, which
 * the captured-operation budget counts; the RED vector is the policy-node removal driven with a
 * `constructor` getter installed.
 */
function removeAt(list, index, E, code, label) {
  _assertErrorForm("removeAt", E, code, label);
  if (!_isArray(list)) throw _notArray("removeAt", E, code, label);
  var n = _count(list, "removeAt", E, code, label);
  if (!_isSafeInteger(index) || index < 0 || index >= n) {
    if (E !== undefined) throw E(code, label + " holds no element at position " + index);
    throw new RangeError("guard.list.removeAt: the index must be a position the array holds");
  }
  /** @internal A hole stays a hole, and is never read through. `splice` leaves an absent element
   * absent, so a shift that defined every slot would turn one into an own `undefined`; and reading
   * `list[i + 1]` at a hole answers from the prototype, which is the value this family exists to
   * keep out. Each source slot is tested for own-ness once and read once. */
  for (var i = index; i < n - 1; i++) {
    if (_hasOwn(list, i + 1)) {
      _defineProperty(list, i, { value: list[i + 1], writable: true, enumerable: true, configurable: true });
    } else if (_hasOwn(list, i)) {
      delete list[i];
    }
  }
  /** @internal `length` is an array's own writable property, so assigning it consults no prototype
   * and the assignment deletes the tail slot the shift left behind. */
  list.length = n - 1;
  return list;
}

// @enforced-by caller-array-copied-live
function snapshot(list, E, code, label) {
  _assertErrorForm("snapshot", E, code, label);
  if (!_isArray(list)) throw _notArray("snapshot", E, code, label);
  var n = _cappedCount(list, "snapshot", E, code, label);
  var out = [];
  for (var i = 0; i < n; i++) {
    _defineProperty(out, i, { value: _ownElement(list, i), writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** @internal One element of a caller's list, read as the list's own property, once: a hole reads as
 *  `undefined`, never as a value an inherited index supplies, and an own accessor's getter is called
 *  once. Every copy in this module reads its elements here. */
function _ownElement(list, i) {
  var d = _getOwnPropertyDescriptor(list, i);
  if (d === undefined) return undefined;
  if (_hasOwn(d, "value")) return d.value;
  return typeof d.get === "function" ? _apply(d.get, list, []) : undefined;
}

/** @internal A sorted COPY, taken and ordered through the captured operations. A DER SET OF is ordered
 *  by its encoded bytes, so the sort decides the bytes emitted and the comparison decides the order:
 *  MEASURED, replacing either `Array.prototype.slice` or `Array.prototype.sort` made a certification
 *  request's attribute set encode a member other than the one that had just been validated, on a path
 *  whose output is then signed. The snapshot comes first, so the caller's array is never reordered.
 *
 * @enforced-by behavioral -- `x.slice().sort(cmp)` has no rename-proof shape of its own beyond the two
 * method names, and the conformance vector is the SET-OF ordering one each format already carries.
 */
function sortedCopy(list, compare, E, code, label) {
  var out = snapshot(list, E, code, label);
  return _arrSort(out, compare);
}

/** @internal `onCount`, where a caller passes one, is handed the count this walk will use, before any
 *  slot is read. It is how a caller caps the length WITHOUT reading it a second time. A caller that read
 *  `list.length` itself to cap it and then called this had two reads of one quantity, and they can
 *  disagree: `Array.isArray` is true for a Proxy whose target is an array, and a `get` trap answers
 *  "length" afresh each time, so MEASURED, a cap that saw 0 passed while the walk below saw 1 and the
 *  caller committed to a one-element result the cap had approved as empty. The caller keeps its own typed
 *  error and its own message; only the number is the guard's to hand over.
 *
 *  `fn` runs on each element as soon as it is read and before the next slot is read. A list of caller
 *  RECORDS is validated and copied in `fn`, so an accessor on a later slot cannot change a record that
 *  was already checked. With `E`, an element read that throws is `code` from `E`, as in `copyUpTo`. */
// @enforced-by caller-array-copied-live
function copyMap(list, fn, onCount, E, code, label) {
  _assertErrorForm("copyMap", E, code, label);
  if (typeof fn !== "function") throw new TypeError("guard.list.copyMap: the second argument must be a function");
  if (onCount !== undefined && typeof onCount !== "function") {
    throw new TypeError("guard.list.copyMap: onCount must be a function when supplied");
  }
  if (!_isArray(list)) throw _notArray("copyMap", E, code, label);
  /** @internal The verb's own count rule is applied first, so a verb whose limit is above the shared
   *  ceiling reports its own code; the shared ceiling is applied after it, before any element is read. */
  var n = _count(list, "copyMap", E, code, label);
  if (onCount !== undefined) onCount(n);
  _refuseAboveCeiling(n, E, code, label);
  var out = [];
  for (var i = 0; i < n; i++) {
    var v;
    if (E === undefined) {
      v = _ownElement(list, i);
    } else {
      try { v = _ownElement(list, i); }
      catch (e) { throw E(code, label + ": reading member " + i + " threw", e); }
    }
    _defineProperty(out, i, { value: fn(v, i), writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** @internal A copy of a caller's list that is refused on its count. The length is read once; a
 *  count above `max` answers `null` before any element is read, so the caller refuses a list whose
 *  copy would run one property read per index (a sparse array of length 2^32-1 is four billion) and
 *  allocate the result. At most `max` elements are copied. Each element is read as an OWN property,
 *  once: a hole reads as `undefined` and never from the prototype, and an own accessor is called once.
 *  The caller throws its own typed error on `null`. A length that is not a non-negative safe integer,
 *  or a length read that throws, is `code` from `E`.
 *
 * @enforced-by behavioral -- a copy followed by a length test has no rename-proof shape that separates
 * a caller's list from one the toolkit built; the RED vectors are the counting Proxy (zero element
 * reads above the cap) and the 2^32-1 sparse list each consumer is driven with.
 */
function copyUpTo(list, max, E, code, label) {
  if (typeof E !== "function" || typeof code !== "string" || typeof label !== "string") {
    throw new TypeError("guard.list.copyUpTo: E must be an error factory, and code and label strings");
  }
  if (!_isArray(list)) throw E(code, label + " must be an array");
  if (typeof max !== "number" || !_isSafeInteger(max) || max < 0) {
    throw new TypeError("guard.list.copyUpTo: max must be a non-negative safe integer");
  }
  var n;
  try { n = list.length; }
  catch (e) { throw E(code, label + ": reading its length threw", e); }
  if (typeof n !== "number" || !_isSafeInteger(n) || n < 0) {
    throw E(code, label + " has a length that is not a non-negative integer");
  }
  if (n > max) return null;
  var out = [];
  for (var i = 0; i < n; i++) {
    var v;
    try {
      v = _ownElement(list, i);
    } catch (e) {
      throw E(code, label + ": reading member " + i + " threw", e);
    }
    _defineProperty(out, i, { value: v, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

module.exports = _freeze({
  count: _count,
  countCapped: _cappedCount,
  copyUpTo: copyUpTo,
  append: append,
  sortedCopy: sortedCopy,
  contains: contains,
  containsAll: containsAll,
  anyMatches: anyMatches,
  allMatch: allMatch,
  firstMatch: firstMatch,
  removeAt: removeAt,
  snapshot: snapshot,
  copyMap: copyMap,
});
