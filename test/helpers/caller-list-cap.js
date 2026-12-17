// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * test/helpers/caller-list-cap -- the vector for a caller's list that is counted before it is walked.
 *
 * `hugeSparseList()` is an array whose length is 2^32-1 and which holds no element. A walk that
 * visits one index at a time (`map`, `forEach`, `filter`, `some`, `every`, or a loop to `length`)
 * runs four billion steps over it. `checkRefusedOnCount(label, fn, code)` drives `fn` (which may
 * return a promise) and records one check: the call is refused with `code` in under a second, and
 * the refusal, or the error it wraps as its cause, names the shared caller-list ceiling, so it came
 * from the count and not from a later per-entry rule that happened to reach the first hole.
 */

var _check = require("./check").check;
var _monotonicNow = require("./wait").monotonicNow;
var CALLER_LIST_MAX_ENTRIES = require("../../lib/constants").LIMITS.CALLER_LIST_MAX_ENTRIES;

var MAX_ARRAY_LENGTH = 4294967295;
var BUDGET_MS = 1000;

function hugeSparseList() {
  var a = [];
  a.length = MAX_ARRAY_LENGTH;
  return a;
}

async function checkRefusedOnCount(label, fn, code) {
  var t0 = _monotonicNow(), got, onCount = false;
  try { await fn(); got = "NO-THROW"; } catch (e) {
    got = (e && (e.code || e.name)) || String(e);
    onCount = !!e && (String(e.message).indexOf(String(CALLER_LIST_MAX_ENTRIES)) !== -1 ||
      (!!e.cause && String(e.cause.message).indexOf(String(CALLER_LIST_MAX_ENTRIES)) !== -1));
  }
  var ms = Math.round(_monotonicNow() - t0);
  _check(label + " of length 2^32-1 is refused on its count in under a second (" + got + ", " + ms + " ms" +
    (onCount ? "" : ", the refusal does not name the " + CALLER_LIST_MAX_ENTRIES + "-entry ceiling") + ")",
    got === code && onCount && ms < BUDGET_MS);
}

module.exports = {
  hugeSparseList: hugeSparseList,
  checkRefusedOnCount: checkRefusedOnCount,
};
