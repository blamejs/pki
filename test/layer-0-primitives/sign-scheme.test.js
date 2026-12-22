// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- sign-scheme.mldsaDigestSuitable: the RFC 9882 sec. 3.3 digest-strength
 * policy, asked as one question by both the signer and the CMS verifier so the two
 * cannot drift. Pins that the answer comes from the table's OWN entries: the gate
 * rejects on a falsy lookup, so a digest name planted on Object.prototype would
 * otherwise answer for every name a parameter set's row omits and a below-strength
 * digest would pass the strength check on both paths.
 *
 * The planted name is installed and removed inside each vector, never left on the
 * prototype across the suite.
 */

var helpers = require("../helpers");
var check = helpers.check;
var signScheme = require("../../lib/sign-scheme");

var suitable = signScheme.mldsaDigestSuitable;

// Install `name` on Object.prototype for the duration of `fn`, then remove it.
function withPlanted(name, fn) {
  Object.prototype[name] = true;
  try { return fn(); }
  finally { delete Object.prototype[name]; }
}

function run() {
  // ==== the policy itself (RFC 9882 sec. 3.3) ====
  check("1. ML-DSA-44 accepts sha256", suitable("ML-DSA-44", "sha256") === true);
  check("2. ML-DSA-65 refuses sha256 as below its strength", suitable("ML-DSA-65", "sha256") === false);
  check("3. ML-DSA-87 accepts sha512", suitable("ML-DSA-87", "sha512") === true);
  check("4. ML-DSA-87 refuses sha256 and sha384", suitable("ML-DSA-87", "sha256") === false && suitable("ML-DSA-87", "sha384") === false);
  check("5. an unknown parameter set is refused rather than defaulted", suitable("ML-DSA-99", "sha512") === false);
  check("6. an unknown digest name is refused", suitable("ML-DSA-44", "md5") === false);

  // ==== the defense: the answer comes from own entries, not the prototype chain ====
  check("7. a digest planted on Object.prototype does not become suitable for ML-DSA-87",
    withPlanted("sha256", function () { return suitable("ML-DSA-87", "sha256"); }) === false);
  check("8. ...nor for ML-DSA-65, whose row also omits it",
    withPlanted("sha256", function () { return suitable("ML-DSA-65", "sha256"); }) === false);
  check("9. a parameter set planted on Object.prototype does not become a known set",
    withPlanted("ML-DSA-99", function () { return suitable("ML-DSA-99", "sha512"); }) === false);
  check("10. a planted name does not disturb a genuine acceptance",
    withPlanted("sha256", function () { return suitable("ML-DSA-44", "sha256"); }) === true);

  return testSignerKindComesFromKeyMaterial().then(function () {
    console.log("CHECKS " + helpers.getChecks());
  });
}

async function testSignerKindComesFromKeyMaterial() {
  // A signer key must be private. The kind is taken from the key material, through the accessor
  // captured at load, never from a `type` getter the caller's object carries. Driven through
  // pki.csr.sign, which signs over the request through this module.
  var pki = helpers.pki;
  var nodeCrypto = require("node:crypto");
  function posing(key, kind, counter) {
    Object.defineProperty(key, "type", { get: function () { if (counter) counter.n++; return kind; }, configurable: true });
    return key;
  }
  async function outcome(p) {
    try { await p; return "NO-THROW"; } catch (e) { return (e && e.code) + ": " + (e && e.message); }
  }
  var ko = nodeCrypto.generateKeyPairSync("ed25519");
  var koSpki = ko.publicKey.export({ format: "der", type: "spki" });
  var koReads = { n: 0 };
  var koOut = await outcome(pki.csr.sign({ subject: "kind", subjectPublicKey: koSpki }, { key: posing(ko.privateKey, "public", koReads) }));
  check("11. a private KeyObject whose own type getter answers 'public' signs (" + koOut + ")", koOut === "NO-THROW");
  check("12. and its own type getter is not consulted (" + koReads.n + " read(s))", koReads.n === 0);
  var ko2 = nodeCrypto.generateKeyPairSync("ed25519");
  var ko2Out = await outcome(pki.csr.sign({ subject: "kind", subjectPublicKey: ko2.publicKey.export({ format: "der", type: "spki" }) },
    { key: posing(ko2.publicKey, "private") }));
  check("13. a public KeyObject whose own type getter answers 'private' is refused as public (" + ko2Out + ")",
    ko2Out.indexOf("of type \"public\"") > 0);
  var wc = await pki.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var wcSpki = Buffer.from(await pki.webcrypto.subtle.exportKey("spki", wc.publicKey));
  var wcOut = await outcome(pki.csr.sign({ subject: "kind", subjectPublicKey: wcSpki }, { key: posing(wc.privateKey, "public") }));
  check("14. a private CryptoKey whose own type getter answers 'public' signs (" + wcOut + ")", wcOut === "NO-THROW");
  var nat = await nodeCrypto.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var natSpki = Buffer.from(await nodeCrypto.webcrypto.subtle.exportKey("spki", nat.publicKey));
  var natOut = await outcome(pki.csr.sign({ subject: "kind", subjectPublicKey: natSpki }, { key: posing(nat.publicKey, "private") }));
  check("15. a native public CryptoKey whose own type getter answers 'private' is refused as public (" + natOut + ")",
    natOut.indexOf("of type \"public\"") > 0);
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(null, function (e) { console.error(e && e.stack || e); process.exit(1); });
}
