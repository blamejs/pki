// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Fuzz target: keys imported as bare bytes through pki.key.import with `raw-public`, `raw-private`
 * and `raw-seed`, and exported back through pki.key.export.
 *
 * The first input byte picks a format and an algorithm from the table below; the rest is the key.
 * The hostile surface is a key of any length and content under every family that has a raw form:
 * a point in the hybrid or an unnamed form, an elliptic-curve scalar of 0, n or above n, a seed of
 * the wrong size, an SLH-DSA key whose halves disagree.
 *
 * Contract: pki.key.import must, for ANY input, EITHER return a CryptoKey OR throw a typed
 * pki.errors.PkiError. A key that imports exports back to the bytes it was imported from, except a
 * compressed elliptic-curve point, which exports uncompressed, and then imports again to the same
 * key. Any other throw, or a round trip that changes the bytes, propagates for jazzer to record.
 */

var pki = require("..");

function isPki(e) { return e instanceof pki.errors.PkiError; }

var CASES = [
  ["raw-public", { name: "Ed25519" }], ["raw-private", { name: "Ed25519" }],
  ["raw-public", { name: "Ed448" }], ["raw-private", { name: "Ed448" }],
  ["raw-public", { name: "X25519" }], ["raw-private", { name: "X25519" }],
  ["raw-public", { name: "X448" }], ["raw-private", { name: "X448" }],
  ["raw-public", { name: "ECDSA", namedCurve: "P-256" }], ["raw-private", { name: "ECDSA", namedCurve: "P-256" }],
  ["raw-public", { name: "ECDH", namedCurve: "P-384" }], ["raw-private", { name: "ECDH", namedCurve: "P-521" }],
  ["raw-public", { name: "ML-DSA-44" }], ["raw-seed", { name: "ML-DSA-65" }],
  ["raw-public", { name: "ML-KEM-512" }], ["raw-seed", { name: "ML-KEM-768" }],
  ["raw-public", { name: "SLH-DSA-SHA2-128S" }], ["raw-private", { name: "SLH-DSA-SHAKE-128F" }],
  ["raw-seed", { name: "Ed25519" }], ["raw-private", { name: "ML-DSA-44" }],
  ["raw-public", { name: "RSA-PSS", hash: "SHA-256" }],
];

module.exports.fuzz = async function (data) {
  var d = Buffer.from(data);
  var c = CASES[d.length ? d[0] % CASES.length : 0];
  var bytes = d.subarray(d.length ? 1 : 0);
  var key;
  try {
    key = await pki.key.import(bytes, { format: c[0], algorithm: c[1], extractable: true });
  } catch (e) {
    if (isPki(e)) return;
    throw e;
  }
  var back = await pki.key.export(key, { format: c[0] });
  var compressed = c[1].namedCurve !== undefined && c[0] === "raw-public" && (bytes[0] === 0x02 || bytes[0] === 0x03);
  if (!compressed && !back.equals(bytes)) {
    throw new Error("key-import-raw fuzz: a " + c[0] + " " + c[1].name + " key exported to bytes other than it was imported from");
  }
  var again = await pki.key.import(back, { format: c[0], algorithm: c[1], extractable: true });
  if (!(await pki.key.export(again, { format: c[0] })).equals(back)) {
    throw new Error("key-import-raw fuzz: a " + c[0] + " " + c[1].name + " key did not survive a second round trip");
  }
};
