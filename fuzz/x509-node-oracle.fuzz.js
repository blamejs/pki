// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Fuzz target: pki.schema.x509.parse, differential against node:crypto X509Certificate.
 *
 * Runs under libFuzzer via jazzer.js; ClusterFuzzLite + OSS-Fuzz consume
 * module.exports.fuzz = function (data). Two contracts:
 *
 * 1. Throw contract. Hostile bytes either parse or throw a pki.errors.PkiError; any other
 *    throw from the toolkit propagates out of the oracle and is a finding.
 * 2. Differential oracle (test/helpers/x509-node-oracle.js). The toolkit and the Node getters
 *    added in Node.js 26.14.0 read the same bytes. A field that differs, a certificate one side
 *    refuses without a witness for the refusal, or an input the toolkit accepts while the
 *    oracle's own strict-DER walker rejects it, is thrown as a plain Error so the fuzzer records a
 *    reproducer.
 *
 * When a Node getter throws after the constructor succeeded, with no witness for the throw, and
 * that throw is the only reason the result is a finding, the harness writes it to stderr once
 * per getter and does not throw, because the defect may be in Node.
 *
 * Loading this harness on a Node.js without the 26.14.0 getters throws.
 */
var oracle = require("../test/helpers/x509-node-oracle");

oracle.assertGetters();

var reported = Object.create(null);

module.exports.fuzz = function (data) {
  var r = oracle.compare(data);
  if (!r.finding) return;
  if (r.getterOnly) {
    var key = Object.keys(r.getterThrows).sort().join(",");
    if (!reported[key]) {
      reported[key] = true;
      process.stderr.write("x509-node-oracle: Node getter threw without a witness: " + oracle.describe(r) + "\n");
    }
    return;
  }
  throw new Error("x509-node-oracle: " + oracle.describe(r));
};
