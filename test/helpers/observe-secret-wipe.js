// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// Observes, from OUTSIDE the toolkit, that a verb clears every copy of a secret it allocated.
//
// It runs as a child process because the observation has to be installed BEFORE the toolkit loads.
// The wipe goes through a fill captured at module load and the guard family freezes its exports, so
// nothing a caller does afterwards can see or divert it -- which is what both defenses are for, and
// the reason a test cannot reach in and wrap the guard. Patching the prototype method first makes
// the capture the toolkit takes the recording one, so every wipe reports the buffer it cleared and
// whether that buffer held anything to clear. It is also the attacker's own seam, which is what
// makes it the honest one to measure through.
//
// Input: a JSON payload on stdin -- { op, ...base64 fields }. Output: one JSON line on stdout,
// { code, wiped: [{ hadContent, allZeroAfter }], callerKeyIntact }. Exit 0 on a completed run.

var chunks = [];
process.stdin.on("data", function (c) { chunks.push(c); });
process.stdin.on("end", function () { run(Buffer.concat(chunks).toString("utf8")); });

var records = [];

function install() {
  // Uint8Array.prototype.fill, not Buffer's: that is the one the wipe captures, and Buffer
  // overrides fill with its own, so patching the subclass would record nothing.
  var realFill = Uint8Array.prototype.fill;
  Object.defineProperty(Uint8Array.prototype, "fill", {
    value: function (value) {
      var hadContent = false;
      for (var i = 0; i < this.length; i++) { if (this[i] !== 0) { hadContent = true; break; } }
      var before = Buffer.from(this);
      var out = realFill.apply(this, arguments);
      var allZeroAfter = true;
      for (var j = 0; j < this.length; j++) { if (this[j] !== 0) { allZeroAfter = false; break; } }
      // `before` lets a caller count how many DISTINCT copies of one secret were cleared. The
      // argument boundary deep-copies and clears its own copy, whose bytes are identical to a copy a
      // verb takes internally, so a boolean cannot tell the two apart and a count can.
      if (value === 0) records.push({ hadContent: hadContent, allZeroAfter: allZeroAfter, before: before.toString("base64") });
      return out;
    },
    writable: true, configurable: true,
  });
}

function b64(s) { return Buffer.from(s, "base64"); }

// Every buffer node's private-key export returns, recorded before the toolkit captures the method.
var privateExports = [];
function installExportRecorder() {
  var proto = Object.getPrototypeOf(require("node:crypto").generateKeyPairSync("ed25519").privateKey);
  var realExport = proto.export;
  Object.defineProperty(proto, "export", {
    value: function () {
      var out = realExport.apply(this, arguments);
      if (out instanceof Uint8Array) privateExports.push(out);
      return out;
    },
    writable: true, configurable: true,
  });
}

function run(input) {
  var p = JSON.parse(input);
  install();
  if (p.op === "key-export-raw") {
    // `pki.key.export` of a private key as raw-private or raw-seed. The engine's export is the first
    // copy of the secret; every buffer it returned is either the one the caller receives or cleared.
    installExportRecorder();
    var pkiX = require("../../index.js");
    var der = b64(p.key);
    pkiX.webcrypto.subtle.importKey("pkcs8", der, { name: p.algorithm }, true, ["sign"]).then(function (k) {
      privateExports.length = 0;
      return pkiX.key.export(k, { format: p.format });
    }).then(function (out) {
      var secret = Buffer.from(out);
      var leftover = 0, returnedIsEngineCopy = false;
      for (var i = 0; i < privateExports.length; i++) {
        var b = privateExports[i];
        if (b === out || (b.buffer === out.buffer && b.byteOffset === out.byteOffset)) { returnedIsEngineCopy = true; continue; }
        if (Buffer.compare(Buffer.from(b), secret) === 0) leftover++;
      }
      process.stdout.write(JSON.stringify({ code: "NO-THROW", exports: privateExports.length, leftover: leftover,
        returnedIsEngineCopy: returnedIsEngineCopy, wiped: records.length }) + "\n");
    }, function (e) {
      process.stdout.write(JSON.stringify({ code: (e && e.code) || ("RAW:" + (e && e.message)) }) + "\n");
    });
    return;
  }
  if (p.op === "private-export-leftover") {
    // A verb that exports a private key as PKCS#8 on its way to something else: `exportKey("pkcs8")`,
    // `wrapKey("pkcs8", ...)` accepted or refused, and `pki.ct.signSct`. Every buffer node's
    // private-key export returned during the verb is the toolkit's own copy, and each must be all
    // zero once the verb has settled, whether it returned or threw.
    installExportRecorder();
    var pkiE = require("../../index.js");
    var subtleE = pkiE.webcrypto.subtle;
    var keyDer = b64(p.key);
    var importAlg = p.algorithm === "ECDSA" ? { name: "ECDSA", namedCurve: "P-256" } : { name: p.algorithm };
    var usages = p.algorithm === "ECDSA" || p.algorithm.indexOf("ML-DSA") === 0 ? ["sign"] : ["deriveBits"];
    Promise.all([
      subtleE.importKey("pkcs8", keyDer, importAlg, true, usages),
      subtleE.generateKey({ name: "AES-GCM", length: 256 }, true, ["wrapKey"]),
      subtleE.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey"]),
    ]).then(function (ks) {
      privateExports.length = 0;
      if (p.verb === "export-pkcs8") return subtleE.exportKey("pkcs8", ks[0]);
      if (p.verb === "wrap-pkcs8") return subtleE.wrapKey("pkcs8", ks[0], ks[1], { name: "AES-GCM", iv: new Uint8Array(12) });
      if (p.verb === "wrap-pkcs8-refused-iv") return subtleE.wrapKey("pkcs8", ks[0], ks[1], { name: "AES-GCM", iv: new Uint8Array(0) });
      if (p.verb === "wrap-pkcs8-refused-kw") return subtleE.wrapKey("pkcs8", ks[0], ks[2], { name: "AES-KW" });
      if (p.verb === "ct-sign-sct") return pkiE.ct.signSct({ entryType: 0, leafCert: b64(p.cert) }, keyDer);
      if (p.verb === "ct-sign-sct-refused") {
        return pkiE.ct.signSct({ entryType: 0, leafCert: b64(p.cert) }, keyDer, { logId: Buffer.alloc(32) });
      }
      throw new Error("unknown verb " + p.verb);
    }).then(function () { return "NO-THROW"; }, function (e) { return (e && e.code) || ("RAW:" + (e && e.message)); })
      .then(function (outcome) {
        var live = 0;
        for (var i = 0; i < privateExports.length; i++) {
          var x = privateExports[i];
          for (var j = 0; j < x.length; j++) { if (x[j] !== 0) { live++; break; } }
        }
        process.stdout.write(JSON.stringify({ code: outcome, exports: privateExports.length, live: live }) + "\n");
      });
    return;
  }
  var pki = require("../../index.js");
  var callerKey = b64(p.key);
  var keyBefore = Buffer.from(callerKey);
  var work;
  if (p.op === "ocsp-sign-early-fail") {
    // A response list with no SingleResponse is refused long before signing -- the window a
    // cleanup attached to the signing call alone would miss.
    work = pki.ocsp.sign({ responderID: "byName", responses: [] }, { cert: b64(p.cert), key: callerKey });
  } else if (p.op === "cmc-build") {
    work = pki.cmc.build({ requests: [{ tcr: b64(p.csr) }] }, { cert: b64(p.cert), key: callerKey });
  } else if (p.op === "crmf-encryptedkey-sync-fail") {
    // An encryptedKey proof whose validation fails SYNCHRONOUSLY, after the arm has taken its own
    // plaintext copy of the private key. Cleanup attached only to the promise runs on none of these.
    work = pki.crmf.build({ certReqId: 1n, certTemplate: { subject: [{ commonName: "d" }], publicKey: b64(p.spki) },
      pop: { type: "keyEncipherment", method: "encryptedKey", privateKey: callerKey, identifier: "d",
        recipients: [], archive: true } });
  } else if (p.op === "cmc-verify-mac") {
    // A shared-secret recipient given as BYTES. The options snapshot copies it before anything is
    // parsed, so the copy exists on every exit -- including this one, where the response never
    // parses and the MAC is never reached.
    work = pki.cmc.verify(b64(p.csr), { recipient: { identifier: "cmc-client-17", secret: b64(p.secret) } });
  } else if (p.op === "cmc-verify-mac-detached") {
    // The response is a DETACHED ArrayBuffer, so the options snapshot copies the secret and the very
    // next step of the prologue throws. Cleanup attached to the verification promise runs on none of
    // this, because there is no promise yet.
    var ab = new ArrayBuffer(8);
    structuredClone(ab, { transfer: [ab] });
    work = pki.cmc.verify(ab, { recipient: { identifier: "cmc-client-17", secret: b64(p.secret) } });
  } else if (p.op === "cmc-verify-mac-late-throw") {
    // The LAST option the snapshot reads, throwing. The secret copy was taken several steps earlier,
    // so a cleanup guarding only the copying steps never runs.
    // The snapshot reads every own field once to copy it, and reads this one AGAIN at the end, so a
    // getter that answers the first read and throws on the second fails after the copy exists.
    var late = { recipient: { identifier: "cmc-client-17", secret: b64(p.secret) } };
    var lateReads = 0;
    Object.defineProperty(late, "allowUnbound", {
      enumerable: true,
      get: function () { lateReads += 1; if (lateReads > 1) throw new Error("caller getter"); return true; },
    });
    work = pki.cmc.verify(b64(p.csr), late);
  } else if (p.op === "cmc-build-mac-compare-reject") {
    // The comparison copies both secrets, then one input turns out unusable. The copy of the OTHER one
    // still exists and is the one an early return would leave behind.
    work = pki.cmc.build({ requests: [{ tcr: b64(p.csr) }], identityProof: { secret: String(b64(p.secret)) } },
      { mac: { identifier: "cmc-client-17" } });
  } else if (p.op === "cmc-pop-challenge") {
    // Answering a challenge decrypts a proof value and derives a MAC key from it. Both are the
    // toolkit's own copies and both are cleared once the answer is built.
    work = pki.cmc.build({ requests: [{ tcr: b64(p.csr) }],
      popChallenge: { challenge: b64(p.secret), recipient: { key: b64(p.identity), cert: b64(p.cert) } } },
    { cert: b64(p.cert), key: callerKey });
  } else if (p.op === "cmp-kem-protection") {
    // KEM-based protection decapsulates a shared secret, derives a key from it, and (for a PEM or
    // Uint8Array key) decodes the private key into a buffer of its own. All three are the toolkit's
    // copies and all three are cleared once the message is protected.
    work = pki.cmp.build({
      header: { sender: { directoryName: [{ commonName: "kem-client" }] },
        recipient: { directoryName: [{ commonName: "CA" }] },
        transactionID: Buffer.alloc(16, 7), senderNonce: Buffer.alloc(16, 5) },
      body: { genm: [{ infoType: "caCerts" }] },
    }, { kem: { key: new Uint8Array(b64(p.identity)), ciphertext: b64(p.secret),
      kemAlgorithm: "id-ml-kem-768" } });
  } else if (p.op === "cmp-kem-late-throw") {
    // The message is refused AFTER the protection is resolved, which is the window a cleanup attached
    // to the successful path alone would miss: nothing the builder decoded may be left behind.
    work = pki.cmp.build({
      header: { sender: { directoryName: [{ commonName: "kem-client" }] },
        recipient: { directoryName: [{ commonName: "CA" }] }, pvno: 99,
        transactionID: Buffer.alloc(16, 7), senderNonce: Buffer.alloc(16, 5) },
      body: { genm: [{ infoType: "caCerts" }] },
    }, { kem: { key: new Uint8Array(b64(p.identity)), ciphertext: b64(p.secret),
      kemAlgorithm: "id-ml-kem-768" } });
  } else if (p.op === "cmp-open-key-package") {
    // The shared secret that opens a password-technique key package is copied at the door, so it is
    // cleared whether the container opens or not. Here the container is refused for naming two
    // authorization rules, after the copy exists.
    work = pki.cmp.openKeyPackage(b64(p.csr),
      { password: b64(p.secret), trustAnchors: [b64(p.cert)], authorizedBySharedSecret: true });
  } else if (p.op === "composite-kem-decaps-late-reject") {
    // The EC component agreement produces a secret, and the point generation that follows rejects the
    // over-wide scalar OpenSSL accepted. The refusal therefore lands AFTER the secret exists, on a
    // path whose promise rejects rather than settles, so the module clears the secret itself.
    work = pki.kem.decapsulate(callerKey, b64(p.secret));
  } else if (p.op === "crmf-agree-mac") {
    // The RFC 2875 static DH proof allocates the agreed secret ZZ and the key K derived from it.
    // Neither reaches the caller, so both are the module's own to clear.
    work = pki.crmf.build({
      certReqId: 7, certTemplate: { subject: [{ commonName: "device" }], publicKey: b64(p.csr) },
      pop: { type: "keyAgreement", method: "agreeMAC", key: callerKey, caCert: b64(p.cert) },
    });
  } else if (p.op === "composite-kem-public-from-private") {
    // The derivation copies the caller's key and the key octets; the ML-KEM seed is imported as
    // `raw-seed` straight from the key octets, with no re-encoded copy of its own.
    work = pki.key.publicFromPrivate(callerKey);
  } else if (p.op === "cmc-build-mac") {
    work = pki.cmc.build({ requests: [{ tcr: b64(p.csr) }] },
      { mac: { identifier: "cmc-client-17", secret: b64(p.secret) } });
  } else if (p.op === "cmc-build-identity") {
    work = pki.cmc.build({ requests: [{ tcr: b64(p.csr) }],
      identityProof: { secret: b64(p.secret), identity: b64(p.identity) } },
    { cert: b64(p.cert), key: callerKey });
  } else {
    report("RAW:unknown op " + p.op, keyBefore, callerKey);
    return;
  }
  work.then(function () { report("NO-THROW", keyBefore, callerKey); })
    .catch(function (e) { report((e && e.code) || ("RAW:" + (e && e.message)), keyBefore, callerKey); });
}

function report(code, keyBefore, callerKey) {
  process.stdout.write(JSON.stringify({
    code: code, wiped: records, callerKeyIntact: Buffer.compare(keyBefore, callerKey) === 0,
  }) + "\n");
}
