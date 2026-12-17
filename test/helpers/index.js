// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * test/helpers — shared infrastructure for the per-file test layout.
 *
 * Each test file imports the named helpers it needs:
 *
 *   var helpers = require("../helpers");
 *   var check   = helpers.check;
 *   var pki     = helpers.pki;
 *
 * This index re-exports every named helper so the common case (a single
 * require) covers most files. Files needing specific helpers can import
 * per-module to make their dependencies obvious.
 */

var fs   = require("node:fs");
var os   = require("node:os");
var path = require("node:path");
var pki  = require("../../index.js");

var _check    = require("./check");
var _wait     = require("./wait");
var _vectors  = require("./vectors");
var _detached = require("./detached-bytes");
var _protoIdx = require("./proto-index-stores");
var _listCap  = require("./caller-list-cap");

module.exports = {
  // Toolkit binding + Node stdlib re-exports for ergonomics.
  pki:  pki,
  fs:   fs,
  os:   os,
  path: path,

  // Assertion + counter
  check:              _check.check,
  skip:               _check.skip,
  getChecks:          _check.getChecks,
  getSkips:           _check.getSkips,
  getSkipReasons:     _check.getSkipReasons,
  formatErr:          _check.formatErr,

  // Poll-until-condition — replaces fixed-budget setTimeout(r, N) sleeps.
  waitUntil:       _wait.waitUntil,
  waitUntilEqual:  _wait.waitUntilEqual,
  passiveObserve:  _wait.passiveObserve,
  withTestTimeout: _wait.withTestTimeout,
  monotonicNow:    _wait.monotonicNow,

  // Shared test vectors / fixtures (real certificates, known-answer OIDs).
  vectors: _vectors,

  // Byte inputs whose backing store has been transferred away -- they read as
  // zero-length, so a boundary that does not re-view them operates on nothing.
  detachedBuffer: _detached.detachedBuffer,
  detachedUint8:  _detached.detachedUint8,

  // Counts stores at Array.prototype indexes while an operation runs -- a store there runs a setter
  // the array inherits, which takes the element being appended.
  countIndexStores: _protoIdx.countIndexStores,
  substituteIndex: _protoIdx.substituteIndex,

  // A list of length 2^32-1 holding no element, and the check that a verb refuses one on its count,
  // with its bad-input code, before it walks it.
  hugeSparseList:      _listCap.hugeSparseList,
  checkRefusedOnCount: _listCap.checkRefusedOnCount,
};
