// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.trust.systemAnchors({ systemStore: true }), the certificates Node.js loads from the
 * Windows or macOS store through `tls.getCACertificates("system")`.
 *
 * The toolkit binds `tls.getCACertificates` when it loads, so this file installs its own provider
 * BEFORE requiring the toolkit and decides per vector what that provider answers. Nothing here reads
 * the store of the host the test runs on. `process.platform` is set per vector with
 * `Object.defineProperty` and restored afterwards.
 *
 *   NS1-NS2   the result: source "node-system", one anchor per certificate, serverAuth only
 *   NS2b-NS2f what pki.path.validate and pki.trust.anchor do with a serverAuth-only anchor
 *   NS3-NS6   duplicates, expired entries, intermediates, distrusted and compromised keys
 *   NS7       an empty, throwing or malformed store is a refusal, never Node's bundled set
 *   NS8-NS9   the option: a boolean, not with opts.path, refused off Windows and macOS
 *   NS10-NS11 the provider is bound at load; the arrays are the caller's own
 *   NS12-NS13 a self-issued certificate that is not a CA; the documented store limits
 *   NS14      a self-issued certificate its own key did not sign (a CA key rollover certificate)
 *   NS15      a certificate whose notBefore has not arrived
 */

var tls = require("tls");

var _realGetCa = tls.getCACertificates;
var _provider = { kind: "list", pems: [] };
tls.getCACertificates = function (type) {
  if (type !== "system") return _realGetCa.call(tls, type);
  if (_provider.kind === "throw") throw new Error("the platform store could not be read");
  if (_provider.kind === "not-an-array") return "not a list";
  return _provider.pems;
};

var fs = require("fs");
var os = require("os");
var path = require("path");
var crypto = require("crypto");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var check = helpers.check;
var pki = helpers.pki;

function code(fn) {
  try { fn(); return "NO-THROW"; }
  catch (e) { return e && e.code ? e.code : (e && e.name); }
}

function onPlatform(platform, fn) {
  var saved = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: platform, configurable: true, enumerable: saved.enumerable, writable: false });
  try { return fn(); }
  finally { Object.defineProperty(process, "platform", saved); }
}

// The verb's result on `platform`, or, when it throws, an empty result carrying the thrown code and
// message, so a refusal fails the vector that expected an answer instead of ending the file.
function sa(platform, opts) {
  try { return onPlatform(platform, function () { return pki.trust.systemAnchors(opts); }); }
  catch (e) { return { anchors: [], intermediates: [], skipped: [], source: null, path: undefined, code: e && e.code, message: String(e && e.message) }; }
}
function saCode(platform, opts) { var r = sa(platform, opts); return r.code === undefined ? "NO-THROW" : r.code; }
function saMessage(platform, opts) { var r = sa(platform, opts); return r.message || ""; }

function provide(pems) { _provider = { kind: "list", pems: Object.freeze(pems.slice()) }; }

function failCodes(res) {
  var out = [];
  (res.results || []).forEach(function (r) {
    (r.checks || []).forEach(function (c) { if (!c.ok && c.code) out.push(c.code); });
  });
  return out;
}

function reasonOf(res, prefix) {
  return res.skipped.filter(function (s) { return String(s.reason).indexOf(prefix) === 0; });
}

function validate(certs, opts) {
  opts.time = new Date("2027-06-01T00:00:00Z");
  return pki.path.validate(certs, opts).then(function (r) { return r; },
    function (e) { return { valid: null, code: e.code, message: String(e.message) }; });
}

async function run() {
  var NB = new Date("2020-01-01Z"), NA = new Date("2040-01-01Z");
  var kp = await pki.key.generate("Ed25519");
  var priv = await pki.key.export(kp.privateKey);
  var pub = await pki.key.export(kp.publicKey);
  function pem(der) { return pki.schema.x509.pemEncode(der, "CERTIFICATE"); }

  var rootA = await pki.x509.sign({
    subject: "Native Root A", subjectPublicKey: pub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: priv });
  var leaf = await pki.x509.sign({
    subject: "leaf.example", subjectPublicKey: pub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: false }, keyUsage: ["digitalSignature"],
      extendedKeyUsage: ["serverAuth", "codeSigning", "emailProtection"] },
  }, { cert: rootA, key: priv });

  var ikp = await pki.key.generate("Ed25519");
  var ipub = await pki.key.export(ikp.publicKey);
  var inter = await pki.x509.sign({
    subject: "Native Cached Intermediate", subjectPublicKey: ipub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { cert: rootA, key: priv });
  var expiredInter = await pki.x509.sign({
    subject: "Native Expired Intermediate", subjectPublicKey: ipub, notBefore: new Date("2015-01-01Z"),
    notAfter: new Date("2021-01-01Z"), extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { cert: rootA, key: priv });

  var dkp = await pki.key.generate("Ed25519");
  var dpub = await pki.key.export(dkp.publicKey);
  var dpriv = await pki.key.export(dkp.privateKey);
  var rootD = await pki.x509.sign({
    subject: "Native Root D", subjectPublicKey: dpub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: dpriv });
  var expiredRoot = await pki.x509.sign({
    subject: "Native Expired Root", subjectPublicKey: dpub, notBefore: new Date("2010-01-01Z"),
    notAfter: new Date("2021-01-01Z"), extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: dpriv });

  // Built outside pki.x509.sign, which refuses to certify a compromised key and always writes the
  // basicConstraints these vectors need to omit or break. The classifier reads names and keys, not
  // signatures, so the signing key is incidental.
  var signer = crypto.generateKeyPairSync("ed25519").privateKey;
  var signerSpki = crypto.createPublicKey(signer).export({ type: "spki", format: "der" });
  var weak = signing.smallScalarKey("prime256v1", 1n);
  var compromisedRoot = signing.rawSignedCert({ subject: "Native Compromised Root", spki: weak.spki, issuerKey: signer, ca: true,
    notBefore: new Date("2024-01-01Z"), notAfter: new Date("2040-01-01Z") });
  var selfIssuedLeaf = signing.rawSignedCert({ subject: "Native Self-Issued Leaf", spki: signerSpki, issuerKey: signer,
    notBefore: new Date("2024-01-01Z"), notAfter: new Date("2040-01-01Z") });
  // Extension { basicConstraints, BasicConstraints {} }, which reads as cA FALSE; and one whose value
  // is SEQUENCE { NULL }, which does not decode.
  var bcEmpty = Buffer.from([0x30, 0x09,0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00]);
  var bcBroken = Buffer.from([0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x04, 0x30, 0x02, 0x05, 0x00]);
  var selfIssuedNotCa = signing.rawSignedCert({ subject: "Native Self-Issued Not CA", spki: signerSpki, issuerKey: signer,
    exts: [bcEmpty], notBefore: new Date("2024-01-01Z"), notAfter: new Date("2040-01-01Z") });
  var selfIssuedBadBc = signing.rawSignedCert({ subject: "Native Self-Issued Bad BC", spki: signerSpki, issuerKey: signer,
    exts: [bcBroken], notBefore: new Date("2024-01-01Z"), notAfter: new Date("2040-01-01Z") });

  // ---- NS1-NS2: the result --------------------------------------------------------------------
  provide([pem(rootA)]);
  var win = sa("win32", { systemStore: true });
  check("NS1. systemStore: true on win32 returns the store's self-issued CA as an anchor, labeled node-system (" + (win.code || win.source) + ")",
    win.anchors.length === 1 && win.source === "node-system" && win.path === null &&
    win.anchors[0].name.dn === "CN=Native Root A");
  var mac = sa("darwin", { systemStore: true });
  check("NS1b. ...and on darwin", mac.anchors.length === 1 && mac.source === "node-system" && mac.path === null);
  var p = win.anchors.length ? win.anchors[0].purposes : null;
  check("NS2. every anchor is trusted for TLS server authentication only",
    p !== null && typeof p === "object" && p.serverAuth === true && p.emailProtection === false &&
    p.codeSigning === false && Object.keys(p).length === 3);

  // ---- NS2b-NS2f: what pki.path.validate and pki.trust.anchor do with it -----------------------
  var noPurpose = await validate([leaf], { trustAnchors: win.anchors });
  check("NS2b. validating without opts.checkPurpose is refused (" + (noPurpose.code || noPurpose.valid) + ")",
    win.anchors.length === 1 && noPurpose.code === "path/bad-input" && noPurpose.message.indexOf("checkPurpose") !== -1);
  var tlsOk = await validate([leaf], { trustAnchors: win.anchors, checkPurpose: "serverAuth" });
  check("NS2c. checkPurpose: \"serverAuth\" validates (" + (tlsOk.code || failCodes(tlsOk).join(",")) + ")", tlsOk.valid === true);
  var cs = await validate([leaf], { trustAnchors: win.anchors, checkPurpose: "codeSigning" });
  check("NS2d. checkPurpose: \"codeSigning\" fails with path/purpose-not-trusted (" + (cs.code || failCodes(cs).join(",")) + ")",
    cs.valid === false && failCodes(cs).indexOf("path/purpose-not-trusted") !== -1);
  var em = await validate([leaf], { trustAnchors: win.anchors, checkPurpose: "emailProtection" });
  check("NS2e. checkPurpose: \"emailProtection\" fails with path/purpose-not-trusted (" + (em.code || failCodes(em).join(",")) + ")",
    em.valid === false && failCodes(em).indexOf("path/purpose-not-trusted") !== -1);
  var widened = win.anchors.length ? code(function () { pki.trust.anchor(win.anchors[0], { purpose: "codeSigning" }); }) : "NO-ANCHOR";
  check("NS2f. pki.trust.anchor does not admit the anchor for code signing (" + widened + ")",
    widened === "trust/purpose-not-trusted");

  // ---- NS3-NS6: what the store may carry ------------------------------------------------------
  provide([pem(rootA), pem(rootA), pem(rootD)]);
  var dup = sa("win32", { systemStore: true });
  check("NS3. a certificate the store lists twice is one anchor, and the copy is reported",
    dup.anchors.length === 2 && reasonOf(dup, "trust/duplicate").length === 1 &&
    reasonOf(dup, "trust/duplicate")[0].index === 1 && dup.skipped.length === 1);

  provide([pem(rootA), pem(expiredRoot), pem(expiredInter)]);
  var exp = sa("win32", { systemStore: true });
  check("NS4. an expired certificate is neither an anchor nor an intermediate, and is reported with its notAfter",
    exp.anchors.length === 1 && exp.intermediates.length === 0 && reasonOf(exp, "trust/expired").length === 2 &&
    String(reasonOf(exp, "trust/expired")[0].reason).indexOf("2021-01-01") !== -1);

  provide([pem(rootA), pem(inter)]);
  var withInter = sa("win32", { systemStore: true });
  check("NS5. a certificate that is not self-issued goes to intermediates",
    withInter.anchors.length === 1 && withInter.intermediates.length === 1 && withInter.intermediates[0].equals(inter) &&
    reasonOf(withInter, "trust/not-self-issued").length === 1);

  provide([pem(rootA), pem(rootD), pem(Buffer.from(compromisedRoot))]);
  var dk = sa("darwin", { systemStore: true, distrustedKeys: [pki.trust.spkiDigest(rootD)] });
  check("NS6. opts.distrustedKeys keeps a listed key out", dk.anchors.length === 1 &&
    reasonOf(dk, "trust/distrusted-key").length === 1);
  check("NS6b. a compromised key is skipped whether or not a list is given",
    reasonOf(dk, "trust/compromised-key").length === 1);

  // ---- NS7: a store with nothing usable is a refusal ------------------------------------------
  provide([]);
  check("NS7. an empty store is trust/no-readable-store", saCode("win32", { systemStore: true }) === "trust/no-readable-store");
  var fallback = sa("win32", { systemStore: true, allowNodeBundle: true });
  check("NS7a. ...and with allowNodeBundle the result is labeled node-bundled, never node-system",
    fallback.source === "node-bundled" && fallback.anchors.length + fallback.skipped.length === tls.rootCertificates.length);
  _provider = { kind: "throw" };
  check("NS7b. a store that cannot be read is refused like an empty one",
    saCode("win32", { systemStore: true }) === "trust/no-readable-store");
  _provider = { kind: "not-an-array" };
  check("NS7c. a store answer that is not a list is refused like an empty one",
    saCode("darwin", { systemStore: true }) === "trust/no-readable-store");
  provide([pem(inter)]);
  check("NS7d. a store with no anchor among its certificates is trust/no-anchors",
    saCode("win32", { systemStore: true }) === "trust/no-anchors");
  provide(["not a certificate", 7, pem(rootA)]);
  var junk = sa("win32", { systemStore: true });
  check("NS7e. an entry that is not a certificate is reported, not thrown", junk.anchors.length === 1 && junk.skipped.length === 2);

  // ---- NS8-NS9: the option ----------------------------------------------------------------------
  provide([pem(rootA)]);
  var bundle = path.join(os.tmpdir(), "pki-native-" + process.pid + ".pem");
  fs.writeFileSync(bundle, pem(rootA));
  try {
    check("NS8. systemStore with opts.path is trust/bad-input",
      saCode("win32", { systemStore: true, path: bundle }) === "trust/bad-input");
    check("NS8a. systemStore: false leaves opts.path read as before",
      sa("win32", { systemStore: false, path: bundle }).source === "ca-bundle");
  } finally { fs.rmSync(bundle, { force: true }); }
  check("NS8b. systemStore: \"true\" is refused", saCode("win32", { systemStore: "true" }) === "trust/bad-input");
  check("NS8c. systemStore: 1 is refused", saCode("win32", { systemStore: 1 }) === "trust/bad-input");
  check("NS8d. systemStore: null reads as omitted, so win32 keeps refusing",
    saCode("win32", { systemStore: null }) === "trust/no-readable-store");
  check("NS8e. with no option, win32 still refuses, and the refusal names systemStore",
    saCode("win32", undefined) === "trust/no-readable-store" && saMessage("win32", undefined).indexOf("systemStore") !== -1);
  check("NS8f. ...as does darwin",
    saCode("darwin", undefined) === "trust/no-readable-store" && saMessage("darwin", undefined).indexOf("systemStore") !== -1);
  check("NS9. systemStore: true on linux is trust/bad-input, naming the platform",
    saCode("linux", { systemStore: true }) === "trust/bad-input" &&
    saMessage("linux", { systemStore: true }).indexOf("\"linux\"") !== -1);

  // ---- NS10-NS11: binding and ownership ----------------------------------------------------------
  var installed = tls.getCACertificates;
  tls.getCACertificates = function () { return [pem(rootD)]; };
  var afterSwap;
  try { afterSwap = sa("win32", { systemStore: true }); }
  finally { tls.getCACertificates = installed; }
  check("NS10. a provider installed after load does not change the answer",
    afterSwap.anchors.length === 1 && afterSwap.anchors[0].name.dn === "CN=Native Root A");
  var first = sa("win32", { systemStore: true });
  first.anchors.length = 0;
  var second = sa("win32", { systemStore: true });
  check("NS11. a second call does not hand back the first call's emptied array", second.anchors.length === 1);
  if (second.anchors.length) second.anchors[0].purposes.codeSigning = true;
  var third = sa("win32", { systemStore: true });
  check("NS11b. ...and editing one result's purposes does not reach the next",
    third.anchors.length === 1 && third.anchors[0].purposes.codeSigning === false);

  // ---- NS12-NS13: self-issued but not a CA; what the store cannot tell us ----------------------
  provide([pem(rootA), pem(Buffer.from(selfIssuedLeaf)), pem(Buffer.from(selfIssuedNotCa)), pem(Buffer.from(selfIssuedBadBc))]);
  var nonCa = sa("win32", { systemStore: true });
  check("NS12. a self-issued certificate with no basicConstraints, or cA false, is not an anchor (" +
    JSON.stringify(nonCa.skipped.map(function (s) { return String(s.reason).split(":")[0]; })) + ")",
    nonCa.anchors.length === 1 && nonCa.intermediates.length === 0 && reasonOf(nonCa, "trust/not-a-ca").length === 2);
  check("NS12b. a self-issued certificate whose basicConstraints does not decode is reported, not thrown",
    nonCa.skipped.length === 3 && reasonOf(nonCa, "trust/bad-basic-constraints").length === 1);
  // The same entry in a CA bundle file is reported as well, and the bundle's other roots are returned.
  var badBundle = path.join(os.tmpdir(), "pki-native-badbc-" + process.pid + ".pem");
  fs.writeFileSync(badBundle, pem(rootA) + pem(Buffer.from(selfIssuedBadBc)));
  var badBc;
  try { badBc = sa("linux", { path: badBundle }); }
  finally { fs.rmSync(badBundle, { force: true }); }
  check("NS12c. a CA bundle entry whose basicConstraints does not decode is reported, and the bundle is still read (" +
    (badBc.code || badBc.source) + ")",
    badBc.source === "ca-bundle" && badBc.anchors.length === 1 && badBc.skipped.length === 1 &&
    reasonOf(badBc, "trust/bad-basic-constraints").length === 1 && badBc.intermediates.length === 0);

  // ---- NS14: self-issued is not self-signed -----------------------------------------------------
  // A CA key rollover certificate (RFC 4210 sec. 4.4) names the CA as both issuer and subject, carries
  // the CA's new key, and is signed by the old one. The Windows Intermediate Certification Authorities
  // store holds such certificates, and Node.js lists that store with the roots.
  var oldKp = await pki.key.generate("Ed25519");
  var oldPub = await pki.key.export(oldKp.publicKey), oldPriv = await pki.key.export(oldKp.privateKey);
  var newKp = await pki.key.generate("Ed25519");
  var newPub = await pki.key.export(newKp.publicKey), newPriv = await pki.key.export(newKp.privateKey);
  var oldRoot = await pki.x509.sign({
    subject: "Native Rollover CA", subjectPublicKey: oldPub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: oldPriv });
  var rollover = await pki.x509.sign({
    subject: "Native Rollover CA", subjectPublicKey: newPub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { cert: oldRoot, key: oldPriv });
  var rolloverParsed = pki.schema.x509.parse(rollover);
  var newWithNew = await pki.x509.sign({
    subject: "Native Rollover CA", subjectPublicKey: newPub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: newPriv });
  var rolloverLeaf = await pki.x509.sign({
    subject: "rollover.example", subjectPublicKey: newPub, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: false }, keyUsage: ["digitalSignature"], extendedKeyUsage: ["serverAuth"] },
  }, { cert: newWithNew, key: newPriv });
  check("NS14-fixture. the rollover certificate is self-issued and carries a key other than the one that signed it",
    rolloverParsed.subject.dn === rolloverParsed.issuer.dn &&
    pki.trust.spkiDigest(rollover) !== pki.trust.spkiDigest(oldRoot));
  provide([pem(rootA), pem(rollover)]);
  var ro = sa("win32", { systemStore: true });
  check("NS14. a self-issued certificate that its own key did not sign is not an anchor (" +
    JSON.stringify(ro.skipped.map(function (s) { return String(s.reason).split(":")[0]; })) + ")",
    ro.anchors.length === 1 && ro.anchors[0].name.dn === "CN=Native Root A" &&
    reasonOf(ro, "trust/not-self-signed").length === 1);
  check("NS14a. ...and it is returned in intermediates for chain building",
    ro.intermediates.length === 1 && ro.intermediates[0].equals(rollover));
  var viaRollover = await validate([rolloverLeaf], { trustAnchors: ro.anchors.length ? ro.anchors : [pem(rootA)], checkPurpose: "serverAuth" });
  check("NS14b. a chain that ends at the rollover certificate does not validate against the result (" +
    (viaRollover.code || failCodes(viaRollover).join(",") || viaRollover.valid) + ")",
    viaRollover.valid !== true);
  provide([pem(oldRoot), pem(rollover)]);
  var both = sa("darwin", { systemStore: true });
  check("NS14c. the self-signed root under the same name is still an anchor, and the rollover certificate is not",
    both.anchors.length === 1 &&
    Buffer.from(both.anchors[0].publicKey).equals(pki.schema.x509.parse(oldRoot).subjectPublicKeyInfo.bytes) &&
    both.intermediates.length === 1 && both.intermediates[0].equals(rollover));

  // ---- NS15: a certificate that is not valid yet -------------------------------------------------
  var fkp = await pki.key.generate("Ed25519");
  var fpub = await pki.key.export(fkp.publicKey), fpriv = await pki.key.export(fkp.privateKey);
  var futureRoot = await pki.x509.sign({
    subject: "Native Future Root", subjectPublicKey: fpub, notBefore: new Date("2090-01-01Z"), notAfter: new Date("2095-01-01Z"),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: fpriv });
  var futureInter = await pki.x509.sign({
    subject: "Native Future Intermediate", subjectPublicKey: ipub, notBefore: new Date("2090-01-01Z"), notAfter: new Date("2095-01-01Z"),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { cert: rootA, key: priv });
  provide([pem(rootA), pem(futureRoot), pem(futureInter)]);
  var fut = sa("win32", { systemStore: true });
  check("NS15. a certificate whose notBefore has not arrived is neither an anchor nor an intermediate, and is reported with its notBefore (" +
    JSON.stringify(fut.skipped.map(function (s) { return String(s.reason).split(":")[0]; })) + ")",
    fut.anchors.length === 1 && fut.anchors[0].name.dn === "CN=Native Root A" && fut.intermediates.length === 0 &&
    reasonOf(fut, "trust/not-yet-valid").length === 2 &&
    String(reasonOf(fut, "trust/not-yet-valid")[0].reason).indexOf("2090-01-01") !== -1);

  var src = fs.readFileSync(path.join(__dirname, "..", "..", "lib", "trust.js"), "latin1");
  check("NS13. the verb documents the store limits Node does not expose",
    src.indexOf("node-system") !== -1 && src.indexOf("Disallowed") !== -1 &&
    src.indexOf("system domain") !== -1 && src.indexOf("Intermediate Certification Authorities") !== -1);

  console.log("CHECKS " + helpers.getChecks());
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(null, function (e) { console.error(helpers.formatErr(e)); process.exit(1); });
}
