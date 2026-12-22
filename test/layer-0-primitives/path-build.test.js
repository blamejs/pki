// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.path.build: certification path BUILDING (RFC 4158 / RFC 5280 sec. 6).
 *
 * build discovers the ordered leaf->anchor path validate consumes, from an untrusted pool of
 * candidate CAs and a trust store, then hands it to the SHIPPED pki.path.validate for the
 * authoritative verdict. These vectors drive the SHIPPED consumer path pki.path.build(...) and
 * assert through pki.path.validate and/or err.code:
 *  - a pool builds + validates (the round-trip GREEN oracle);
 *  - a decoy same-name issuer is skipped by backtracking through validate (name chaining alone
 *    is insufficient -- signature drives selection);
 *  - a cross-cert cycle + a combinatorial blow-up TERMINATE within the DoS bound (never hang);
 *  - no-chain-to-any-anchor fails closed (path/no-path); bad opts throw path/bad-input;
 *  - self-issued key rollover does not consume a path-length unit;
 *  - AKI/SKI is a SORT hint, never a filter (a mismatched/absent KID still validates);
 *  - the pure-builder escape hatch (opts.validate:false) yields an order validate accepts.
 *
 * Certificates are REAL-signed (the issuer key signs the exact tbs), so chain verification through
 * validate genuinely runs. Each entity gets its OWN keypair (freshKeys), so a decoy sharing a
 * subject DN has a DISTINCT key that did NOT sign the child.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var path = require("path");
var spawnSync = require("child_process").spawnSync;
var b = pki.asn1.build;
var subtle = require("../../lib/webcrypto").webcrypto.subtle;

async function codeOf(promise) {
  try { await promise; return "NO-THROW"; }
  catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); }
}

async function messageOf(promise) {
  try { await promise; return "NO-THROW"; }
  catch (e) { return String(e && e.message); }
}

// ---- signature plumbing: Ed25519 workhorse + a P-256 arm; each entity a FRESH keypair ----
var ALG = {
  ed25519: { gen: { name: "Ed25519" }, sign: { name: "Ed25519" }, sigOid: "1.3.101.112", params: "omit" },
  p256: { gen: { name: "ECDSA", namedCurve: "P-256" }, sign: { name: "ECDSA", hash: "SHA-256" }, sigOid: "1.2.840.10045.4.3.2", params: "omit", p1363: 32 },
};
async function freshKeys(algName) {
  var a = ALG[algName || "ed25519"];
  var kp = await subtle.generateKey(a.gen, true, ["sign", "verify"]);
  var spki = Buffer.from(await subtle.exportKey("spki", kp.publicKey));
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, spki: spki, alg: a };
}
function algIdDer(a) {
  if (a.params === "null") return b.sequence([b.oid(a.sigOid), b.nullValue()]);
  return b.sequence([b.oid(a.sigOid)]);
}
function p1363ToDer(sig, width) {
  var r = BigInt("0x" + Buffer.from(sig.slice(0, width)).toString("hex"));
  var s = BigInt("0x" + Buffer.from(sig.slice(width)).toString("hex"));
  return b.sequence([b.integer(r), b.integer(s)]);
}

// ---- DER fixture builders ----
function atv(typeOid, value) { return b.sequence([b.oid(typeOid), b.utf8(value)]); }
// A name of one common name, or of several ordered relative names given as [[typeOid, value], ...].
function nameDer(cn) {
  if (Array.isArray(cn)) return b.sequence(cn.map(function (r) { return b.set([atv(r[0], r[1])]); }));
  return b.sequence([b.set([atv("2.5.4.3", cn)])]);
}
var C = "2.5.4.6", O = "2.5.4.10", OU = "2.5.4.11", CN = "2.5.4.3";
function validityDer(nb, na) { return b.sequence([b.utcTime(nb), b.utcTime(na)]); }
function ext(oidStr, critical, valueDer) {
  var kids = [b.oid(oidStr)];
  if (critical) kids.push(b.boolean(true));
  kids.push(b.octetString(valueDer));
  return b.sequence(kids);
}
function bcExt(cA) { return ext("2.5.29.19", true, b.sequence(cA ? [b.boolean(true)] : [])); }
function bcExtPathLen(n) { return ext("2.5.29.19", true, b.sequence([b.boolean(true), b.integer(BigInt(n))])); }
function kuExt(bits) {
  var maxBit = Math.max.apply(null, bits), n = (maxBit >> 3) + 1, buf = Buffer.alloc(n);
  bits.forEach(function (p) { buf[p >> 3] |= (0x80 >> (p & 7)); });
  return ext("2.5.29.15", true, b.bitString(buf, 7 - (maxBit & 7)));
}
function skiExt(keyId) { return ext("2.5.29.14", false, b.octetString(keyId)); }
function akiExt(keyId) { return ext("2.5.29.35", false, b.sequence([b.contextPrimitive(0, keyId)])); }
function sanExt(names) { return ext("2.5.29.17", false, b.sequence(names.map(function (nm) { return b.contextPrimitive(2, Buffer.from(nm, "ascii")); }))); }
// certificatePolicies (RFC 5280 sec. 4.2.1.4): SEQUENCE OF PolicyInformation { policyIdentifier OID }.
function policiesExt(oids) { return ext("2.5.29.32", false, b.sequence(oids.map(function (o) { return b.sequence([b.oid(o)]); }))); }
var KU_KEY_CERT_SIGN = 5;
var T = new Date("2027-06-01T00:00:00Z");
var NB = new Date("2026-01-01T00:00:00Z"), NA = new Date("2030-01-01T00:00:00Z");

var SERIAL = 0n;
// A REAL signed certificate. o.signer = the ISSUER keypair; o.subjectKp = the SUBJECT keypair.
async function mkCert(o) {
  var signer = o.signer, a = signer.alg;
  var tbsChildren = [
    b.explicit(0, b.integer(2n)),
    b.integer(o.serial !== undefined ? o.serial : (SERIAL += 1n)),
    algIdDer(a),
    nameDer(o.issuerName),
    validityDer(o.notBefore || NB, o.notAfter || NA),
    nameDer(o.subjectName),
    b.raw(o.subjectKp.spki),
  ];
  if (o.extensions && o.extensions.length) tbsChildren.push(b.explicit(3, b.sequence(o.extensions)));
  var tbs = b.sequence(tbsChildren);
  var sig = Buffer.from(await subtle.sign(a.sign, signer.privateKey, tbs));
  if (a.p1363) sig = p1363ToDer(sig, a.p1363);
  return b.sequence([tbs, algIdDer(a), b.bitString(sig, 0)]);
}
function caExts(extra) { return [bcExt(true), kuExt([KU_KEY_CERT_SIGN])].concat(extra || []); }
// authorityInfoAccess (RFC 5280 sec. 4.2.2.1): SEQUENCE OF AccessDescription { accessMethod, accessLocation }.
// Each entry is [methodOid, GeneralName]; a URI accessLocation is [6] IA5String. Non-critical (MUST).
function aiaExt(entries) {
  return ext("1.3.6.1.5.5.7.1.1", false, b.sequence(entries.map(function (e) {
    var gn = e.tag === 6 ? b.contextPrimitive(6, Buffer.from(e.value, "latin1"))
      : e.tag === 1 ? b.contextPrimitive(1, Buffer.from(e.value, "latin1"))
      : b.contextPrimitive(e.tag, Buffer.from(e.value, "latin1"));
    return b.sequence([b.oid(e.method || pki.oid.byName("caIssuers")), gn]);
  })));
}
function aiaCaIssuersUri(url) { return aiaExt([{ method: pki.oid.byName("caIssuers"), tag: 6, value: url }]); }
// A call-counting injectable transport. `handler(url) -> {status,headers,body}` or a thrown/rejected error.
// t.calls records every url requested (the SSRF/dedupe assertions read the count). It VOUCHES it filters resolved
// addresses (blocksPrivateAddresses) -- it is a test double that never opens a socket, so a DNS-name AIA host is
// safe to fetch through it; an UNGUARDED transport (for the fail-closed test) is built inline without this marker.
function mkTransport(handler) {
  var calls = [];
  var t = function (req) { calls.push(req.url); return Promise.resolve().then(function () { return handler(req.url, req); }); };
  t.calls = calls;
  t.blocksPrivateAddresses = true;
  return t;
}
function cert200(der, contentType) { return { status: 200, headers: { "content-type": contentType || "application/pkix-cert" }, body: der }; }
// A degenerate certs-only SignedData (RFC 5272 sec. 4.1): version 1, empty digestAlgorithms, id-data
// eContentInfo (no eContent), the [0] certificates field (DER-sorted, mirroring the SET-OF ordering), empty
// signerInfos -- the same shape the EST test builds, so pki.schema.cms.parseCertsOnly accepts it.
function certsOnlyCms(certDers) {
  var sd = [b.integer(1n), b.set([]), b.sequence([b.oid(pki.oid.byName("data"))])];
  if (certDers.length) sd.push(b.contextConstructed(0, Buffer.concat(certDers.slice().sort(Buffer.compare))));
  sd.push(b.set([]));
  return b.sequence([b.oid(pki.oid.byName("signedData")), b.explicit(0, b.sequence(sd))]);
}

// A caller's OWN `softFail: false` on a runtime whose Object.prototype carries `softFail = true`.
//
// build forwards each validate option to every internal validate call, and decides which names to
// forward by consulting a build-only table. A table read by truthiness answers for any inherited
// name, so the caller's own `softFail` looked build-only and was dropped from the forwarded set;
// that set was a plain `{}`, so the next pass over it re-read the planted `true` off its own
// prototype. An explicit refusal to waive an undetermined revocation result became a waiver.
//
// The plant has to precede the require, so it runs in a child. The child re-enters this same file
// to reuse its certificate fixtures, and runs only this vector.
async function pollutedOwnValueWins() {
  var anchorKp = await freshKeys(), leafKp = await freshKeys();
  var anchorCert = await mkCert({ signer: anchorKp, subjectKp: anchorKp, issuerName: "Anchor",
    subjectName: "Anchor", ca: true });
  var leaf = await mkCert({ signer: anchorKp, subjectKp: leafKp, issuerName: "Anchor",
    subjectName: "Leaf" });
  // A checker that runs and answers "unknown" leaves revocation UNDETERMINED, which is the state
  // softFail decides. (An absent checker is a different thing, and softFail does not waive it.)
  // The caller refuses the waiver, so the answer must be no.
  var unknownChecker = { check: function () { return Promise.resolve({ status: "unknown" }); } };
  var refused = await pki.path.build(leaf, {
    trustAnchors: [anchorCert], time: T, revocationChecker: unknownChecker, softFail: false
  });
  check("an own softFail:false wins over a planted Object.prototype softFail:true",
        refused.valid === false);
  // The mirror direction, which is what the build-only table decides. A name it reports as
  // build-only is not forwarded at all, and a table read by truthiness reports every inherited
  // name that way, so the caller's own `softFail: true` was dropped on the floor and the
  // internal validate fell back to its default of false. Both directions are the same defect
  // seen from each side, and only this one moves when the table lookup is the one at fault.
  var waived = await pki.path.build(leaf, {
    trustAnchors: [anchorCert], time: T, revocationChecker: unknownChecker, softFail: true
  });
  check("an own softFail:true reaches the internal validate rather than being dropped",
        waived.valid === true);
  // The bag the forwarded set is built in. `maxDepth` is build-only, so it is deliberately kept
  // out of that set. A bag with a prototype re-acquires it anyway, and the next pass reports it
  // and hands it to validate, which does not accept the name and refuses the whole call. A build
  // that works on a clean runtime must work on one carrying a build-only name too.
  var plain = await pki.path.build(leaf, { trustAnchors: [anchorCert], time: T });
  check("a build-only name on the prototype does not reach the internal validate",
        plain.valid === true);

  // A defaults-style bag, where the option lives on a shared prototype rather than on the bag.
  // The forwarded set is built from the contract rather than by enumerating the bag, so a known
  // option is taken whatever its value and wherever it sits. What this pins is the reachable
  // half: an option on a shared prototype reaches the internal validate.
  var seen = 0;
  var countingChecker = {
    check: function () { seen += 1; return Promise.resolve({ status: "unknown" }); }
  };
  var viaDefaults = Object.create({ revocationChecker: countingChecker, softFail: false });
  viaDefaults.trustAnchors = [anchorCert];
  viaDefaults.time = T;
  var inherited = await pki.path.build(leaf, viaDefaults);
  check("a revocation checker supplied on a prototype reaches the internal validate", seen > 0);
  check("and its undetermined answer is not waived", inherited.valid === false);
}

function testUnderPollutedPrototype() {
  var preload = path.resolve(__dirname, "../helpers/polluted-prototype-preload.js");
  var env = Object.assign({}, process.env, { PKI_POLLUTED_CHILD: "1" });
  var r = spawnSync(process.execPath, ["-r", preload, __filename], { encoding: "utf8", env: env });
  check("the polluted-prototype child ran", !r.error && /CHECKS/.test(r.stdout || ""));
  check("a caller's own option value wins over a planted one", r.status === 0);
  if (r.status !== 0) {
    console.error((r.stdout || "").split("\n").slice(-4).join("\n"));
    console.error((r.stderr || "").split("\n").slice(-4).join("\n"));
  }
}

async function run() {
  if (process.env.PKI_POLLUTED_CHILD === "1") {
    await pollutedOwnValueWins();
    console.log("CHECKS " + helpers.getChecks());
    return;
  }
  // ---- V-BUILD-1: a three-cert pool builds + validates ----
  var anchorKp = await freshKeys(), interAKp = await freshKeys(), interBKp = await freshKeys(), leafKp = await freshKeys();
  var anchorCert = await mkCert({ signer: anchorKp, subjectKp: anchorKp, issuerName: "Anchor", subjectName: "Anchor", extensions: caExts() });
  var interA = await mkCert({ signer: anchorKp, subjectKp: interAKp, issuerName: "Anchor", subjectName: "Inter", extensions: caExts() });
  var interBDecoySubj = await mkCert({ signer: anchorKp, subjectKp: interBKp, issuerName: "Anchor", subjectName: "Unrelated", extensions: caExts() });
  var leaf = await mkCert({ signer: interAKp, subjectKp: leafKp, issuerName: "Inter", subjectName: "Leaf" });

  var r1 = await pki.path.build(leaf, { candidates: [interBDecoySubj, interA], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-1 build returns valid:true for a buildable pool", r1.valid === true);
  check("V-BUILD-1 path is [interA, leaf] (anchor-proximal first, leaf last, anchor excluded)",
    r1.path.length === 2 && r1.path[1].subject.rdns && Buffer.from(r1.path[0].subjectPublicKeyInfo.bytes).equals(interAKp.spki));
  // GREEN oracle: the built path validates through the SHIPPED validate.
  var green = await pki.path.validate(r1.path, { time: T, trustAnchors: r1.trustAnchor });
  check("V-BUILD-1 the built path validates through pki.path.validate (round-trip GREEN oracle)", green.valid === true);

  // ---- V-BUILD-2: decoy same-name issuer -> backtrack past it via validate ----
  // interReal + interDecoy share subject DN "Inter" but have DIFFERENT keys; only interReal signed the leaf.
  var realKp = await freshKeys(), decoyKp = await freshKeys(), leaf2Kp = await freshKeys();
  var interReal = await mkCert({ signer: anchorKp, subjectKp: realKp, issuerName: "Anchor", subjectName: "Inter", extensions: caExts() });
  var interDecoy = await mkCert({ signer: anchorKp, subjectKp: decoyKp, issuerName: "Anchor", subjectName: "Inter", extensions: caExts() });
  var leaf2 = await mkCert({ signer: realKp, subjectKp: leaf2Kp, issuerName: "Inter", subjectName: "Leaf2" });
  var r2 = await pki.path.build(leaf2, { candidates: [interDecoy, interReal], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-2 decoy same-name issuer: build backtracks and validates", r2.valid === true);
  check("V-BUILD-2 the selected issuer is the REAL signer (not the decoy)",
    Buffer.from(r2.path[0].subjectPublicKeyInfo.bytes).equals(realKp.spki));

  // ---- V-BUILD-3: cross-cert cycle terminates within the bound, no anchor reachable ----
  var cycAKp = await freshKeys(), cycBKp = await freshKeys(), leaf3Kp = await freshKeys();
  var cycA = await mkCert({ signer: cycBKp, subjectKp: cycAKp, issuerName: "B", subjectName: "A", extensions: caExts() });
  var cycB = await mkCert({ signer: cycAKp, subjectKp: cycBKp, issuerName: "A", subjectName: "B", extensions: caExts() });
  var leaf3 = await mkCert({ signer: cycAKp, subjectKp: leaf3Kp, issuerName: "A", subjectName: "Leaf3" });
  var t3 = helpers.monotonicNow();
  var code3 = await codeOf(pki.path.build(leaf3, { candidates: [cycA, cycB], trustAnchors: [anchorCert], time: T }));
  check("V-BUILD-3 a cross-cert cycle terminates with a typed path/* verdict (no hang)",
    code3 === "path/no-path" || code3 === "path/build-limit");
  check("V-BUILD-3 the cycle search completed bounded (well under a wall-clock ceiling)", (helpers.monotonicNow() - t3) < 5000);

  // ---- V-BUILD-4: no chain to any anchor -> path/no-path ----
  var otherAnchorKp = await freshKeys();
  var otherAnchorCert = await mkCert({ signer: otherAnchorKp, subjectKp: otherAnchorKp, issuerName: "OtherAnchor", subjectName: "OtherAnchor", extensions: caExts() });
  var code4 = await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [otherAnchorCert], time: T }));
  check("V-BUILD-4 a pool that never reaches an anchor throws path/no-path", code4 === "path/no-path");

  // ---- V-BUILD-5: self-issued key rollover does not consume path length ----
  var rollOldKp = await freshKeys(), rollNewKp = await freshKeys(), leaf5Kp = await freshKeys();
  var interOld = await mkCert({ signer: anchorKp, subjectKp: rollOldKp, issuerName: "Anchor", subjectName: "Roll", extensions: caExts() });
  // interNew: self-issued (subject == issuer == "Roll"), signed by the OLD key, carrying the NEW key.
  var interNew = await mkCert({ signer: rollOldKp, subjectKp: rollNewKp, issuerName: "Roll", subjectName: "Roll", extensions: caExts() });
  var leaf5 = await mkCert({ signer: rollNewKp, subjectKp: leaf5Kp, issuerName: "Roll", subjectName: "Leaf5" });
  var r5 = await pki.path.build(leaf5, { candidates: [interOld, interNew], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-5 self-issued rollover chain builds + validates", r5.valid === true);

  // ---- V-BUILD-6: backtrack on a VALIDATION failure (a higher-priority candidate that validate rejects) ----
  // interKidBad carries an SKI matching leaf6's AKI, so it is prioritized FIRST -- but its key did NOT
  // sign leaf6, so validate rejects it. interGood6 (no KID hint, lower priority) DID sign leaf6. build
  // must try the KID-matched candidate first, see validate fail, and BACKTRACK to the real signer.
  var badKp = await freshKeys(), goodKp = await freshKeys(), leaf6Kp = await freshKeys();
  var kidX = Buffer.alloc(20, 0x66);
  var interKidBad = await mkCert({ signer: anchorKp, subjectKp: badKp, issuerName: "Anchor", subjectName: "Inter6", extensions: caExts([skiExt(kidX)]) });
  var interGood6 = await mkCert({ signer: anchorKp, subjectKp: goodKp, issuerName: "Anchor", subjectName: "Inter6", extensions: caExts() });
  var leaf6 = await mkCert({ signer: goodKp, subjectKp: leaf6Kp, issuerName: "Inter6", subjectName: "Leaf6", extensions: [akiExt(kidX)] });
  var r6 = await pki.path.build(leaf6, { candidates: [interGood6, interKidBad], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-6 backtracks off a higher-priority (KID-matched) candidate that validate rejects, to the real signer",
    r6.valid === true && Buffer.from(r6.path[0].subjectPublicKeyInfo.bytes).equals(goodKp.spki));

  // ---- V-BUILD-7: AKI/SKI prioritization + the fail-closed inversion (no SKI still validates) ----
  var kidReal = Buffer.alloc(20, 0xA1), kidDecoy = Buffer.alloc(20, 0xB2);
  var interKidReal = await mkCert({ signer: anchorKp, subjectKp: realKp, issuerName: "Anchor", subjectName: "Inter7", extensions: caExts([skiExt(kidReal)]) });
  var interKidDecoy = await mkCert({ signer: anchorKp, subjectKp: decoyKp, issuerName: "Anchor", subjectName: "Inter7", extensions: caExts([skiExt(kidDecoy)]) });
  var leaf7Kp = await freshKeys();
  var leaf7 = await mkCert({ signer: realKp, subjectKp: leaf7Kp, issuerName: "Inter7", subjectName: "Leaf7", extensions: [akiExt(kidReal)] });
  var r7 = await pki.path.build(leaf7, { candidates: [interKidDecoy, interKidReal], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-7 an SKI/AKI match selects + validates the right issuer", r7.valid === true &&
    Buffer.from(r7.path[0].subjectPublicKeyInfo.bytes).equals(realKp.spki));
  // Fail-closed inversion: the real issuer has NO SKI (or a mismatched one) -- build must STILL validate.
  var leaf7b = await mkCert({ signer: realKp, subjectKp: leaf7Kp, issuerName: "Inter", subjectName: "Leaf7b", extensions: [akiExt(Buffer.alloc(20, 0xCC))] });
  var r7b = await pki.path.build(leaf7b, { candidates: [interDecoy, interReal], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-7 a mismatched/absent KID still validates (KID is a hint, never a filter)", r7b.valid === true);

  // ---- V-BUILD-8: the DoS bound is a deterministic throw ----
  // Many same-name decoys with a low maxCandidatesConsidered -> path/build-limit.
  var decoys = [];
  for (var i = 0; i < 8; i++) { var dk = await freshKeys(); decoys.push(await mkCert({ signer: anchorKp, subjectKp: dk, issuerName: "Anchor", subjectName: "Inter", extensions: caExts() })); }
  var code8 = await codeOf(pki.path.build(leaf2, { candidates: decoys, trustAnchors: [anchorCert], time: T, maxCandidatesConsidered: 3 }));
  check("V-BUILD-8 a low candidate ceiling throws path/build-limit (the DoS terminator)", code8 === "path/build-limit");
  // A depth cap below the required chain length -> path/no-path (depth exhausted before an anchor).
  var midKp = await freshKeys(), leaf8Kp = await freshKeys();
  var interMid = await mkCert({ signer: interAKp, subjectKp: midKp, issuerName: "Inter", subjectName: "Mid", extensions: caExts() });
  var leaf8 = await mkCert({ signer: midKp, subjectKp: leaf8Kp, issuerName: "Mid", subjectName: "Leaf8" });
  var code8b = await codeOf(pki.path.build(leaf8, { candidates: [interA, interMid], trustAnchors: [anchorCert], time: T, maxDepth: 1 }));
  check("V-BUILD-8 a maxDepth below the required chain length throws path/no-path", code8b === "path/no-path");
  // A forwarded maxPathCerts bounds the chain length build hands to validate: the 2-intermediate
  // chain (path length 3) under maxPathCerts:2 must fail closed as path/no-path (build never
  // assembles an over-length path), NOT leak validate's path/bad-input.
  var code8c = await codeOf(pki.path.build(leaf8, { candidates: [interA, interMid], trustAnchors: [anchorCert], time: T, maxPathCerts: 2 }));
  check("V-BUILD-8 a chain longer than maxPathCerts fails as path/no-path (not validate's path/bad-input)", code8c === "path/no-path");

  // ---- V-BUILD-8d: a reached DEPTH bound is not a verdict about the chain ----
  // The bound stopping an expansion and the chain being bad are different outcomes, and the return
  // said only `valid:false` for both. A decoy named "Mid" issued straight by the anchor assembles at
  // hop 1 and FAILS (it is no CA), while the real chain leaf8 -> interMid -> interA -> Anchor needs
  // hop 2, so under maxDepth:1 the valid path is never assembled and the failing one is reported.
  // A caller cannot tell that from a chain that was fully explored and refused.
  var decoyMidKp = await freshKeys();
  var decoyMid = await mkCert({ signer: anchorKp, subjectKp: decoyMidKp, issuerName: "Anchor", subjectName: "Mid" });
  var depthPool = [decoyMid, interMid, interA];
  var r8d = await pki.path.build(leaf8, { candidates: depthPool, trustAnchors: [anchorCert], time: T, maxDepth: 1 });
  check("V-BUILD-8d a failing chain under a reached depth bound reports the bound (" +
    r8d.valid + ", depthLimited=" + r8d.depthLimited + ")",
    r8d.valid === false && r8d.depthLimited === true);
  // CONTROL the same pool with the bound raised finds the valid path, which proves the bound was
  // the only thing hiding it.
  var r8dOk = await pki.path.build(leaf8, { candidates: depthPool, trustAnchors: [anchorCert], time: T, maxDepth: 2 });
  check("V-BUILD-8d CONTROL the same pool at maxDepth:2 is valid, so the bound hid a real path",
    r8dOk.valid === true && r8dOk.depthLimited === undefined);
  // CONTROL a chain that is genuinely bad with the bound never reached says nothing about a bound.
  var badOnlyKp = await freshKeys(), leafBadKp = await freshKeys();
  var badOnly = await mkCert({ signer: anchorKp, subjectKp: badOnlyKp, issuerName: "Anchor", subjectName: "BadOnly" });
  var leafBad = await mkCert({ signer: badOnlyKp, subjectKp: leafBadKp, issuerName: "BadOnly", subjectName: "LeafBad" });
  var rBad = await pki.path.build(leafBad, { candidates: [badOnly], trustAnchors: [anchorCert], time: T, maxDepth: 6 });
  check("V-BUILD-8d CONTROL a fully explored bad chain carries no depth claim (" +
    rBad.valid + ", depthLimited=" + rBad.depthLimited + ")",
    rBad.valid === false && rBad.depthLimited === undefined);
  // And a chain that ENDS exactly at the bound is not a truncated search: the bound is only reported
  // when it actually stopped an expansion that had candidates waiting.
  var rExact = await pki.path.build(leaf8, { candidates: [interMid, interA], trustAnchors: [anchorCert], time: T, maxDepth: 2 });
  check("V-BUILD-8d CONTROL a chain ending exactly at the bound makes no depth claim",
    rExact.valid === true && rExact.depthLimited === undefined);
  // A candidate the CYCLE check would skip is not an expansion the bound stopped: it is already on
  // the chain, so raising maxDepth cannot reach anything through it. Counting it reported a truncated
  // search where the search was exhausted, which would turn a chain this toolkit refuses into one it
  // says it never finished looking at.
  var cycKp = await freshKeys(), leafCycKp = await freshKeys();
  var cycRoot = await mkCert({ signer: cycKp, subjectKp: cycKp, issuerName: "CycRoot", subjectName: "CycRoot", extensions: caExts() });
  var leafCyc = await mkCert({ signer: cycKp, subjectKp: leafCycKp, issuerName: "CycRoot", subjectName: "LeafCyc",
    notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2026-06-01T00:00:00Z") });
  var rCyc = await pki.path.build(leafCyc, { candidates: [cycRoot], trustAnchors: [cycRoot], time: T, maxDepth: 1 });
  check("V-BUILD-8d CONTROL a candidate the cycle check skips is no expansion the bound stopped (" +
    rCyc.valid + ", depthLimited=" + rCyc.depthLimited + ")",
    rCyc.valid === false && rCyc.depthLimited === undefined);

  // ---- V-BUILD-9: entry-point bad input ----
  check("V-BUILD-9 non-array candidates -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: "nope", trustAnchors: [anchorCert], time: T })) === "path/bad-input");
  check("V-BUILD-9 a malformed trustAnchors entry -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [{ not: "an anchor" }], time: T })) === "path/bad-input");
  check("V-BUILD-9 missing/invalid time -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorCert], time: new Date("nope") })) === "path/bad-input");
  check("V-BUILD-9 a fractional maxDepth -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorCert], time: T, maxDepth: 1.5 })) === "path/bad-input");
  check("V-BUILD-9 an empty trustAnchors array -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [], time: T })) === "path/bad-input");

  // ---- V-BUILD-10: build-only mode round-trip (the explicit GREEN oracle) ----
  var r10 = await pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorCert], time: T, validate: false });
  check("V-BUILD-10 build-only returns a path + trustAnchor without a validate result", r10.path.length === 2 && !!r10.trustAnchor && r10.result === undefined);
  // Build-only mode validates nothing, so it does not read the verifier it would hand validation: a
  // shared options object whose verifier's `verify` is a getter that throws still builds.
  var lazyVerifier = {};
  Object.defineProperty(lazyVerifier, "verify", { get: function () { throw new Error("verify was read"); } });
  var r10v = await pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorCert], time: T, validate: false, verifier: lazyVerifier })
    .then(function (r) { return r; }, function (e) { return e; });
  check("V-BUILD-10c build-only mode does not read opts.verifier.verify (" + (r10v instanceof Error ? r10v.message : "built") + ")",
    !(r10v instanceof Error) && r10v.path.length === 2);
  // A build-only result is a result a caller reads too, so it ends the prototype lookup for `then`
  // on itself. Otherwise resolving it hands an accessor the object as a receiver, which can rewrite
  // the path the caller is about to hand to validate, or answer with a different object entirely.
  check("V-BUILD-10b a build-only result owns then",
    Object.prototype.hasOwnProperty.call(r10, "then") && r10.then === undefined);
  var b10Held;
  var b10Pending = pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorCert], time: T, validate: false });
  Object.defineProperty(Object.prototype, "then", { configurable: true,
    get: function () { try { this.path = []; } catch (_e) { /* frozen */ } return undefined; } });
  try {
    var b10 = await b10Pending;
    b10Held = b10.path.length === 2 && Object.prototype.hasOwnProperty.call(b10, "then");
  } finally { delete Object.prototype.then; }
  check("V-BUILD-10c an inherited then accessor cannot rewrite the path a build-only result carries", b10Held);
  var green10 = await pki.path.validate(r10.path, { time: T, trustAnchors: r10.trustAnchor });
  check("V-BUILD-10 the build-only order validates through pki.path.validate", green10.valid === true);

  // ---- V-BUILD-11: multiple anchors selects the correct terminal ----
  var r11 = await pki.path.build(leaf, { candidates: [interA], trustAnchors: [otherAnchorCert, anchorCert], time: T });
  check("V-BUILD-11 with multiple anchors, the correct terminal anchor is selected", r11.valid === true &&
    Buffer.from(r11.trustAnchor.publicKey).equals(anchorKp.spki));

  // ---- V-BUILD-12: degenerate leaf directly under the anchor (empty pool) ----
  var directKp = await freshKeys();
  var direct = await mkCert({ signer: anchorKp, subjectKp: directKp, issuerName: "Anchor", subjectName: "Direct" });
  var r12 = await pki.path.build(direct, { candidates: [], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-12 a leaf directly under the anchor builds path == [leaf]", r12.valid === true && r12.path.length === 1);

  // ---- V-BUILD-13: a raw self-signed root as a store entry (already the default above) + tuple form ----
  var anchorParsed = pki.schema.x509.parse(anchorCert);
  var anchorTuple = { name: anchorParsed.subject, publicKey: anchorParsed.subjectPublicKeyInfo.bytes, algorithm: anchorParsed.subjectPublicKeyInfo.algorithm.oid, parameters: anchorParsed.subjectPublicKeyInfo.algorithm.parameters };
  var r13 = await pki.path.build(leaf, { candidates: [interA], trustAnchors: [anchorTuple], time: T });
  check("V-BUILD-13 a pre-extracted anchor tuple also builds + validates", r13.valid === true);

  // ---- V-BUILD-14: a self-signed pool cert is NOT trusted as an anchor ----
  // anchorCert sits in the POOL, not the store; the store has an unrelated anchor -> no path.
  var code14 = await codeOf(pki.path.build(leaf, { candidates: [interA, anchorCert], trustAnchors: [otherAnchorCert], time: T }));
  check("V-BUILD-14 a self-signed pool cert (not in trustAnchors) never terminates a path", code14 === "path/no-path");

  // ---- V-BUILD-15: cross-cert same-DN disambiguation (distinct keys, not pruned as a loop) ----
  // Two DISTINCT certs share subject DN "Inter" (interReal + interDecoy from V-BUILD-2); the (name,SAN,key)
  // visited-set must treat them as distinct so the real signer is reachable even with the decoy present.
  var r15 = await pki.path.build(leaf2, { candidates: [interReal, interDecoy, interDecoy], trustAnchors: [anchorCert], time: T });
  check("V-BUILD-15 cross-cert same-DN candidates are distinct (real signer selected, none wrongly pruned)",
    r15.valid === true && Buffer.from(r15.path[0].subjectPublicKeyInfo.bytes).equals(realKp.spki));

  // ---- input coercion + entry-point branch coverage ----
  var rParsed = await pki.path.build(pki.schema.x509.parse(leaf),
    { candidates: [pki.schema.x509.parse(interA)], trustAnchors: [pki.schema.x509.parse(anchorCert)], time: T });
  check("build accepts already-parsed leaf/candidate/anchor inputs", rParsed.valid === true);
  var rAlias = await pki.path.build(leaf, { intermediates: [interA], trustAnchors: [anchorCert], time: T });
  check("opts.intermediates is an alias for opts.candidates", rAlias.valid === true);
  var rNoPool = await pki.path.build(direct, { trustAnchors: [anchorCert], time: T });
  check("opts.candidates may be omitted (a leaf directly under the anchor)", rNoPool.valid === true);
  check("build with no opts -> path/bad-input", await codeOf(pki.path.build(leaf)) === "path/bad-input");
  check("non-object opts -> path/bad-input", await codeOf(pki.path.build(leaf, "nope")) === "path/bad-input");
  check("an unparseable leaf -> path/bad-input",
    await codeOf(pki.path.build(Buffer.from([1, 2, 3]), { candidates: [], trustAnchors: [anchorCert], time: T })) === "path/bad-input");
  check("an unparseable candidate -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [Buffer.from([1, 2, 3])], trustAnchors: [anchorCert], time: T })) === "path/bad-input");
  // A claimed-parsed object (truthy tbsBytes) must carry the COMPLETE parsed-certificate shape
  // build produces and hands to validate; ANY missing/mistyped field fails closed as a typed
  // path/bad-input, never a raw TypeError in the search or inside validate. `full` is the minimal
  // valid shape; each badShapes entry breaks exactly one field so that field's check is exercised.
  var Z = Buffer.alloc(0);
  var full = {
    tbsBytes: Z, serialNumberHex: "01", signatureAlgorithm: { oid: "1.2" }, signatureValue: { bytes: Z },
    validity: { notBefore: NB, notAfter: NA }, issuer: { rdns: [] }, subject: { rdns: [], bytes: Z },
    subjectPublicKeyInfo: { bytes: Z, algorithm: { oid: "1.2" }, publicKey: { bytes: Z, unusedBits: 0 } }, extensions: [],
  };
  function bad(over) { return Object.assign({}, full, over); }
  var badShapes = [
    bad({ tbsBytes: "x" }),                                             // tbsBytes not a Buffer
    bad({ serialNumberHex: 5 }),                                        // serialNumberHex not a string
    bad({ signatureAlgorithm: null }),                                 // missing signatureAlgorithm
    bad({ signatureAlgorithm: {} }),                                   // signatureAlgorithm.oid not a string
    bad({ signatureValue: null }),                                     // missing signatureValue
    bad({ signatureValue: {} }),                                       // signatureValue.bytes not a Buffer
    bad({ validity: null }),                                           // missing validity
    bad({ validity: { notAfter: NA } }),                               // validity.notBefore not a Date
    bad({ validity: { notBefore: NB } }),                              // validity.notAfter not a Date
    bad({ issuer: null }),                                             // missing issuer
    bad({ issuer: {} }),                                               // issuer.rdns not an array
    bad({ subject: null }),                                            // missing subject
    bad({ subject: { bytes: Z } }),                                    // subject.rdns not an array
    bad({ subject: { rdns: [] } }),                                    // subject.bytes not a Buffer
    bad({ subjectPublicKeyInfo: null }),                               // missing subjectPublicKeyInfo
    bad({ subjectPublicKeyInfo: {} }),                                 // spki.bytes not a Buffer
    bad({ subjectPublicKeyInfo: { bytes: Z } }),                       // missing spki.algorithm
    bad({ subjectPublicKeyInfo: { bytes: Z, algorithm: {} } }),        // spki.algorithm.oid not a string
    bad({ subjectPublicKeyInfo: { bytes: Z, algorithm: { oid: "1.2" } } }),                          // missing spki.publicKey
    bad({ subjectPublicKeyInfo: { bytes: Z, algorithm: { oid: "1.2" }, publicKey: {} } }),           // spki.publicKey.bytes not a Buffer
    bad({ subjectPublicKeyInfo: { bytes: Z, algorithm: { oid: "1.2" }, publicKey: { bytes: Z } } }), // spki.publicKey.unusedBits not a number
    bad({ extensions: "x" }),                                          // extensions not an array
    bad({ extensions: [null] }),                                       // extension entry not an object
    bad({ extensions: [{ value: Z }] }),                               // extension entry missing .oid
    bad({ extensions: [{ oid: "1.2" }] }),                             // extension entry missing a Buffer .value
  ];
  for (var bi = 0; bi < badShapes.length; bi++) {
    check("a claimed-parsed leaf with a malformed field (#" + bi + ") -> path/bad-input",
      await codeOf(pki.path.build(badShapes[bi], { candidates: [], trustAnchors: [anchorCert], time: T })) === "path/bad-input");
  }
  check("a malformed claimed-parsed candidate -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [bad({ subject: null })], trustAnchors: [anchorCert], time: T })) === "path/bad-input");
  check("a malformed certificate-form anchor -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [bad({ subject: null })], time: T })) === "path/bad-input");
  // The SAME shape at the SAME module's other door. `build` refused a partial claimed-parsed
  // certificate while `validate` -- which build hands its result to -- tested only for a truthy
  // tbsBytes and passed the object straight into the sec. 6.1 walk. One rule, two doors, and the
  // permissive one is the one an operator calls directly.
  check("validate refuses a partial claimed-parsed certificate, as build already did",
    await codeOf(pki.path.validate([bad({ subject: null })], { trustAnchors: anchorTuple, time: T })) === "path/bad-input");
  check("...for every field, not just the one build happened to be handed",
    await codeOf(pki.path.validate([bad({ extensions: [{ oid: "1.2" }] })], { trustAnchors: anchorTuple, time: T })) === "path/bad-input");
  // An object with NO tbsBytes at all is not claiming to be parsed, so it goes to the byte parser
  // and fails there -- still typed, and still not a raw TypeError from a missing field.
  check("an object that claims nothing is refused by the byte parser, not dereferenced",
    await codeOf(pki.path.validate([{ nope: 1 }], { trustAnchors: anchorTuple, time: T })) === "path/bad-input");

  // A ready anchor TUPLE is a caller option: a malformed tuple (bad name.rdns / publicKey / algorithm
  // types) fails closed at entry as path/bad-input, not a downstream no-path or soft valid:false.
  check("an anchor tuple with a non-array name.rdns -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [{ name: { rdns: "bad" }, publicKey: Z, algorithm: "1.2" }], time: T })) === "path/bad-input");
  check("an anchor tuple with a non-Buffer publicKey -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [{ name: { rdns: [] }, publicKey: "x", algorithm: "1.2" }], time: T })) === "path/bad-input");
  check("an anchor tuple with a non-string algorithm -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [{ name: { rdns: [] }, publicKey: Z, algorithm: 5 }], time: T })) === "path/bad-input");

  // maxPathCerts:1 permits exactly a leaf directly under an anchor (a zero-hop search): the bound
  // must not throw before the anchor is checked, whether maxDepth is omitted or explicitly 0.
  check("maxPathCerts:1 permits a leaf directly under the anchor (zero-hop)",
    (await pki.path.build(direct, { candidates: [], trustAnchors: [anchorCert], time: T, maxPathCerts: 1 })).valid === true);
  check("maxPathCerts:1 with an explicit maxDepth:0 also permits the zero-hop path",
    (await pki.path.build(direct, { candidates: [], trustAnchors: [anchorCert], time: T, maxPathCerts: 1, maxDepth: 0 })).valid === true);
  check("a tuple anchor whose name lacks .rdns -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: [interA], trustAnchors: [{ name: {}, publicKey: anchorKp.spki, algorithm: "1.3.101.112" }], time: T })) === "path/bad-input");
  check("an oversized candidate pool -> path/bad-input",
    await codeOf(pki.path.build(leaf, { candidates: new Array(pki.C.LIMITS.PATH_BUILD_MAX_CANDIDATES + 1).fill(interA), trustAnchors: [anchorCert], time: T })) === "path/bad-input");

  // The soft verdict: chains assemble to an anchor but none validate -> { valid:false } (not a throw),
  // carrying the failing validate result -- parity with validate. The sole issuer is EXPIRED at T.
  var soleExpKp = await freshKeys(), leafSoleKp = await freshKeys();
  var interSoleExpired = await mkCert({ signer: anchorKp, subjectKp: soleExpKp, issuerName: "Anchor", subjectName: "Sole", notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"), extensions: caExts() });
  var leafSole = await mkCert({ signer: soleExpKp, subjectKp: leafSoleKp, issuerName: "Sole", subjectName: "LeafSole" });
  var rSoft = await pki.path.build(leafSole, { candidates: [interSoleExpired], trustAnchors: [anchorCert], time: T });
  check("chains assemble but none validate -> { valid:false } with the failing result (not a throw)",
    rSoft.valid === false && !!rSoft.result && rSoft.result.valid === false);

  // Soft-degradation coverage: a SAN-bearing chain (identityKey's SAN arm), a decoy with a MALFORMED
  // keyUsage (softDecode degrades to no sort hint), and a decoy with a control-byte subject DN
  // (nameMatchSoft fails it closed to "not an issuer") -- the real path still builds through all three.
  var sanKp = await freshKeys(), leafSanKp = await freshKeys(), badKuKp = await freshKeys(), ctrlKp = await freshKeys();
  var interSan = await mkCert({ signer: anchorKp, subjectKp: sanKp, issuerName: "Anchor", subjectName: "InterSan", extensions: caExts([sanExt(["host.example"])]) });
  var interBadKu = await mkCert({ signer: anchorKp, subjectKp: badKuKp, issuerName: "Anchor", subjectName: "InterSan", extensions: [bcExt(true), ext("2.5.29.15", true, b.integer(5n))] });
  var interCtrl = await mkCert({ signer: anchorKp, subjectKp: ctrlKp, issuerName: "Anchor", subjectName: "Inter" + String.fromCharCode(1) + "San", extensions: caExts() });
  var leafSan = await mkCert({ signer: sanKp, subjectKp: leafSanKp, issuerName: "InterSan", subjectName: "LeafSan", extensions: [sanExt(["leaf.example"])] });
  var rDegrade = await pki.path.build(leafSan, { candidates: [interBadKu, interCtrl, interSan], trustAnchors: [anchorCert], time: T });
  check("a SAN-bearing cert + a malformed-keyUsage decoy + a control-byte-DN decoy: the real path still builds",
    rDegrade.valid === true && Buffer.from(rDegrade.path[0].subjectPublicKeyInfo.bytes).equals(sanKp.spki));

  // ==== AIA caIssuers network fetching (RFC 5280 sec. 4.2.2.1, opt-in over an INJECTED offline transport) ====
  var aRootKp = await freshKeys(), aInterKp = await freshKeys(), aLeafKp = await freshKeys();
  var aRoot = await mkCert({ signer: aRootKp, subjectKp: aRootKp, issuerName: "AiaRoot", subjectName: "AiaRoot", extensions: caExts() });
  var aInter = await mkCert({ signer: aRootKp, subjectKp: aInterKp, issuerName: "AiaRoot", subjectName: "AiaInter", extensions: caExts() });
  var AIA_URL = "https://ca.example/inter.der";
  var aLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaCaIssuersUri(AIA_URL)] });
  var aBase = { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true };

  // B1 DISCOVERY: an EMPTY pool builds via the AIA-fetched intermediate; it is accepted THROUGH validate.
  var b1t = mkTransport(function () { return cert200(aInter); });
  var b1 = await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b1t }));
  check("AIA B1: an empty pool builds via an AIA-fetched intermediate (valid:true, path length 2)", b1.valid === true && b1.path.length === 2);
  check("AIA B1: the fetched intermediate is on the built path (accepted through validate, not a raw insert)", Buffer.from(b1.path[0].subjectPublicKeyInfo.bytes).equals(aInterKp.spki));
  check("AIA B1: aiaFetches counts the single GET and only the caIssuers URL was fetched", b1.aiaFetches === 1 && b1t.calls.length === 1 && b1t.calls[0] === AIA_URL);
  check("AIA B1: WITHOUT fetchAia the same empty-pool build fails path/no-path (the fetch is load-bearing)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T }))) === "path/no-path");
  // A switch build FORWARDS to validate is typed at build's own door, because build reaches the
  // network first: a malformed one would otherwise ride along while AIA GETs go out, and a build
  // that assembles no chain never calls validate, so nothing would ever refuse it. Each is driven
  // with fetchAia on and a counting transport, so the vector asserts the refusal AND that it
  // happened before the socket.
  var fwdSwitches = ["requireRevocation", "initialExplicitPolicy", "initialAnyPolicyInhibit",
    "initialPolicyMappingInhibit", "validate"];
  var fwdBad = [];
  for (var fs = 0; fs < fwdSwitches.length; fs++) {
    var fwdT = mkTransport(function () { return cert200(aInter); });
    var fwdOpts = Object.assign({}, aBase, { transport: fwdT });
    fwdOpts[fwdSwitches[fs]] = "true";
    if ((await codeOf(pki.path.build(aLeaf, fwdOpts))) !== "path/bad-input") fwdBad.push(fwdSwitches[fs] + ":code");
    if (fwdT.calls.length !== 0) fwdBad.push(fwdSwitches[fs] + ":fetched");
  }
  check("AIA B1: a non-boolean forwarded switch is refused at build's door, before any GET (" +
    (fwdBad.join(",") || "all refused") + ")", fwdBad.length === 0);
  check("AIA B1: CONTROL the documented booleans still build through the fetch",
    (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return cert200(aInter); }), requireRevocation: false }))).valid === true &&
    (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return cert200(aInter); }), validate: false }))).path.length === 2);
  // Pure-builder mode runs no validation, so a requirement asked for beside it is a requirement
  // nothing applies. Returning the ordered path would answer the build and ignore the requirement
  // without saying so.
  var inertBad = [];
  var inertSwitches = ["requireRevocation", "initialExplicitPolicy", "initialAnyPolicyInhibit",
    "initialPolicyMappingInhibit"];
  for (var isw = 0; isw < inertSwitches.length; isw++) {
    var inertOpts = { candidates: [aInter], trustAnchors: [aRoot], time: T, validate: false };
    inertOpts[inertSwitches[isw]] = true;
    if ((await codeOf(pki.path.build(aLeaf, inertOpts))) !== "path/bad-input") inertBad.push(inertSwitches[isw]);
  }
  check("AIA B1: a requirement asked for with validate:false is refused, not silently inert (" +
    (inertBad.join(",") || "all refused") + ")", inertBad.length === 0);
  check("AIA B1: CONTROL pure building still works with the same switches off",
    (await pki.path.build(aLeaf, { candidates: [aInter], trustAnchors: [aRoot], time: T, validate: false, requireRevocation: false })).path.length === 2);
  // An option the caller did not pass is recorded as off at the door, and that recorded answer is
  // what reaches `validate`. Reading each anchor runs the caller's accessors, so an accessor that
  // ADDS one of these switches afterwards would otherwise impose a requirement this door never
  // typed: here it would make the same build fail for an undetermined revocation.
  var parsedARoot = pki.schema.x509.parse(aRoot);
  var addAnchor = { name: parsedARoot.subject, algorithm: pki.asn1.read.oid(pki.asn1.decode(parsedARoot.subjectPublicKeyInfo.bytes).children[0].children[0]) };
  var addOpts = { candidates: [aInter], time: T };
  var addReads = 0;
  Object.defineProperty(addAnchor, "publicKey", {
    get: function () { addReads += 1; addOpts.requireRevocation = true; return parsedARoot.subjectPublicKeyInfo.bytes; },
    enumerable: true, configurable: true,
  });
  addOpts.trustAnchors = [addAnchor];
  var addRes = await pki.path.build(aLeaf, addOpts);
  check("AIA B1: a switch an anchor accessor adds after the door does not reach validate",
    addReads > 0 && addRes.valid === true && addRes.path.length === 2);
  check("AIA B1: CONTROL the same build with the switch actually passed fails closed on revocation",
    (await pki.path.build(aLeaf, { candidates: [aInter], trustAnchors: [{ name: addAnchor.name, publicKey: parsedARoot.subjectPublicKeyInfo.bytes, algorithm: addAnchor.algorithm }], time: T, requireRevocation: true })).valid === false);
  // Every option is read once, at the door, before any caller code runs. A `tls` setting read through
  // an accessor is caller code: one that rewrites the caller's opts.aiaTimeout after it was checked
  // does not reach the transport, which is handed the value that passed the check.
  var swapTimeouts = [];
  var swapT = mkTransport(function (_url, req) { swapTimeouts.push(req.timeout); return cert200(aInter); });
  var swapBuildOpts = Object.assign({}, aBase, { transport: swapT, aiaTimeout: 5000 });
  var swapTls = {};
  Object.defineProperty(swapTls, "minVersion", { enumerable: true, configurable: true,
    get: function () { swapBuildOpts.aiaTimeout = -5; return undefined; } });
  swapBuildOpts.tls = swapTls;
  var swapBuild = await pki.path.build(aLeaf, swapBuildOpts);
  check("AIA B1: a tls accessor that rewrites opts.aiaTimeout after the door does not reach the transport (timeouts " +
    JSON.stringify(swapTimeouts) + ")", swapBuild.valid === true && swapTimeouts.length === 1 && swapTimeouts[0] === 5000);
  // AIA is a best-effort issuer source, so every fetch failure is skipped and the next URL tried.
  // A transport that THROWS is the same failure as one that REJECTS, reported differently, so both
  // leave the build reporting that it found no path rather than one of them ending it early. The
  // transport has to advertise the address guard for a DNS-name URL to be fetched at all, so these
  // carry that flag; otherwise the URL is skipped before anything is called.
  var boundClass = (class T {}).bind(null);
  boundClass.blocksPrivateAddresses = true;
  check("AIA B1: a transport that throws when called is skipped like any other failed fetch",
    (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: boundClass })))) === "path/no-path");
  var downT = mkTransport(function () { return Promise.reject(new Error("ECONNREFUSED")); });
  check("AIA B1: a transport that rejects is skipped the same way",
    (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: downT })))) === "path/no-path");
  // Supplying a transport that cannot be called is a wiring fault when it is written, so it is named
  // whether or not AIA fetching is on. Checking it only under fetchAia would leave the mistake
  // sitting until the day that option is turned on.
  for (var badT of [42, null, 0]) {
    check("AIA B1: an unusable transport is refused even with fetchAia off (" + String(badT) + ")",
      (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, transport: badT }))) === "path/bad-input");
  }
  // ...and it is named at the door, before any certificate is parsed, so the message points at the
  // option the caller got wrong rather than at whichever input happened to be looked at first.
  var bothWrong = await messageOf(pki.path.build(Buffer.from([0]), { candidates: [], trustAnchors: [aRoot], time: T, transport: null }));
  check("AIA B1: with both a bad transport and an unparseable leaf, the option is what is named",
    bothWrong.indexOf("opts.transport") !== -1);
  // B2 CERTS-ONLY CMS response supplies the intermediate.
  var b2t = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: certsOnlyCms([aInter]) }; });
  check("AIA B2: a certs-only CMS response supplies the intermediate (valid:true)", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b2t }))).valid === true);
  // B3 CONTENT-TYPE IS A HINT (RFC 5280 sec. 4.2.2.1): a mislabeled body still parses by structure, both ways.
  var b3a = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkix-cert" }, body: certsOnlyCms([aInter]) }; });
  check("AIA B3: a certs-only body mislabeled application/pkix-cert still parses (structure-sniff)", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b3a }))).valid === true);
  var b3b = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: aInter }; });
  check("AIA B3: a single DER cert mislabeled application/pkcs7-mime still parses", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b3b }))).valid === true);
  // B4 BYTE-SOURCE BODY: an injected transport may return the cert body as any BufferSource (Uint8Array /
  // ArrayBuffer), not only a Buffer. A String()-coercion turns a Uint8Array into "48,130,..." and corrupts
  // the DER, silently missing the AIA-discoverable intermediate; the body is re-viewed through the byte guard.
  var b4u = mkTransport(function () { var d = certsOnlyCms([aInter]); return { status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: new Uint8Array(d) }; });
  check("AIA B4: a Uint8Array certs-only response body is normalized, not String()-coerced (valid:true)", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b4u }))).valid === true);
  var b4a = mkTransport(function () { var d = aInter; var ab = new ArrayBuffer(d.length); new Uint8Array(ab).set(d); return { status: 200, headers: { "content-type": "application/pkix-cert" }, body: ab }; });
  check("AIA B4: a raw ArrayBuffer single-cert response body is normalized (the full BufferSource contract, valid:true)", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b4a }))).valid === true);
  // B5 STRING BODY: an injected transport may return the cert as a latin1 string (the isByteSource-false
  // fallback); Buffer.from(String(body), "latin1") reconstructs the DER, so it still parses.
  var b5s = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkix-cert" }, body: aInter.toString("latin1") }; });
  check("AIA B5: a latin1 string single-cert response body parses (the String fallback arm) -> valid", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b5s }))).valid === true);
  // B6 NULL BODY: a 200 with a null body reads as empty -> the fetch skips (path/no-path), never a crash.
  var b6n = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkix-cert" }, body: null }; });
  check("AIA B6: a null AIA response body is skipped -> path/no-path, not a crash", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b6n })))) === "path/no-path");
  // B7 FALSY RESPONSE: a transport that resolves a falsy value -> res = res || {} -> a non-200 (undefined)
  // status -> path/aia-status -> the fetch is a silent skip -> path/no-path.
  var b7t = mkTransport(function () { return null; });
  check("AIA B7: a falsy transport response is skipped -> path/no-path (res || {} arm)", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b7t })))) === "path/no-path");
  // B8 NO HEADERS: a 200 response with no headers field -> Object.keys(res.headers || {}) -> {} -> a missing
  // content-type is a hint, so a valid cert body still parses by structure.
  var b8t = mkTransport(function () { return { status: 200, body: aInter }; });
  check("AIA B8: a headerless AIA response still parses (res.headers || {} arm) -> valid", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: b8t }))).valid === true);

  // C1 SSRF SCHEME GATE: a non-https caIssuers URL is NEVER fetched (no socket); the verdict is the no-AIA case.
  var cHttpLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ tag: 6, value: "http://internal.example/inter.der" }, { tag: 6, value: "ldap://ca.example/cn=x" }, { tag: 6, value: "file:///etc/passwd" }])] });
  var c1t = mkTransport(function () { return cert200(aInter); });
  check("AIA C1: http/ldap/file caIssuers URLs are never fetched -> path/no-path, transport uncalled (no socket)", (await codeOf(pki.path.build(cHttpLeaf, Object.assign({}, aBase, { transport: c1t })))) === "path/no-path" && c1t.calls.length === 0);
  // C2 an id-ad-ocsp accessMethod is never fetched (only caIssuers).
  var cOcspLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ method: pki.oid.byName("ocsp"), tag: 6, value: "https://ocsp.example/x" }])] });
  var c2t = mkTransport(function () { return cert200(aInter); });
  check("AIA C2: an id-ad-ocsp accessMethod is never fetched (only id-ad-caIssuers)", (await codeOf(pki.path.build(cOcspLeaf, Object.assign({}, aBase, { transport: c2t })))) === "path/no-path" && c2t.calls.length === 0);
  // C3 an unparseable caIssuers URI (valid IA5String but not a WHATWG URL, e.g. no scheme) is skipped before any socket.
  var cBadUrlLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ tag: 6, value: "notaurl-no-scheme" }])] });
  var c3t = mkTransport(function () { return cert200(aInter); });
  check("AIA C3: an unparseable caIssuers URI is skipped -> path/no-path, transport uncalled", (await codeOf(pki.path.build(cBadUrlLeaf, Object.assign({}, aBase, { transport: c3t })))) === "path/no-path" && c3t.calls.length === 0);
  // C4 SSRF PRIVATE-ADDRESS BLOCK: an https caIssuers URL to a loopback / link-local / RFC1918 IP LITERAL is
  // never fetched (an untrusted cert must not drive an authenticated GET to an internal service / cloud metadata).
  var privHosts = ["127.0.0.1", "169.254.169.254", "10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "198.18.0.1", "192.0.2.1", "203.0.113.1", "[::1]", "[::]", "[fc00::1]", "[fe80::1]", "[fec0::1]", "[ff02::1]", "[2001:db8::1]", "[2002::1]", "[2001:2::1]", "[::ffff:127.0.0.1]"];
  var cPrivLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt(privHosts.map(function (h) { return { tag: 6, value: "https://" + h + "/i" }; }))] });
  var c4t = mkTransport(function () { return cert200(aInter); });
  check("AIA C4: private/loopback/link-local/reserved IP-literal caIssuers URLs (v4 + v6) are never fetched (SSRF, transport uncalled)", (await codeOf(pki.path.build(cPrivLeaf, Object.assign({}, aBase, { transport: c4t, maxAiaPerCert: 20 })))) === "path/no-path" && c4t.calls.length === 0);
  // C5 PUBLIC IP-literal destinations (v4 AND v6) ARE fetchable (the block is private-only) -- the guard is a scalpel.
  var cPubLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaCaIssuersUri("https://8.8.8.8/i.der")] });
  var c5t = mkTransport(function () { return cert200(aInter); });
  check("AIA C5: a public IPv4-literal caIssuers URL IS fetched (block is private-only) -> valid", (await pki.path.build(cPubLeaf, Object.assign({}, aBase, { transport: c5t }))).valid === true && c5t.calls.length === 1);
  var cPub6Leaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaCaIssuersUri("https://[2606:4700::1]/i.der")] });
  var c6t = mkTransport(function () { return cert200(aInter); });
  check("AIA C6: a global-unicast IPv6-literal caIssuers URL IS fetched (block is non-global-only) -> valid", (await pki.path.build(cPub6Leaf, Object.assign({}, aBase, { transport: c6t }))).valid === true && c6t.calls.length === 1);

  // D1 BUDGET is a SILENT CAP, not a throw: a chain needing more fetches than maxAiaFetches stops fetching at
  // the budget (never a throw that denies a buildable path). Here no path exists within a 1-fetch budget, so the
  // verdict is path/no-path and the transport is called at most maxAiaFetches times (bounded).
  var dRootKp = await freshKeys(), dBKp = await freshKeys(), dAKp = await freshKeys(), dLeafKp = await freshKeys();
  var dRoot = await mkCert({ signer: dRootKp, subjectKp: dRootKp, issuerName: "DRoot", subjectName: "DRoot", extensions: caExts() });
  var dB = await mkCert({ signer: dRootKp, subjectKp: dBKp, issuerName: "DRoot", subjectName: "DInterB", extensions: caExts() });
  var dA = await mkCert({ signer: dBKp, subjectKp: dAKp, issuerName: "DInterB", subjectName: "DInterA", extensions: caExts([aiaCaIssuersUri("https://ca.example/B.der")]) });
  var dLeaf = await mkCert({ signer: dAKp, subjectKp: dLeafKp, issuerName: "DInterA", subjectName: "DLeaf", extensions: [aiaCaIssuersUri("https://ca.example/A.der")] });
  var dt = mkTransport(function (url) { if (url.indexOf("A.der") >= 0) return cert200(dA); if (url.indexOf("B.der") >= 0) return cert200(dB); throw new Error("unknown"); });
  check("AIA D1: the total fetch budget is a SILENT cap -> path/no-path (never aborts a build), transport <= budget", (await codeOf(pki.path.build(dLeaf, { candidates: [], trustAnchors: [dRoot], time: T, fetchAia: true, transport: dt, maxAiaFetches: 1 }))) === "path/no-path" && dt.calls.length <= 1);
  // D0 LOCAL-BEFORE-REMOTE IS GLOBAL, NOT PER-BRANCH: a leaf with a valid pool path whose issuer also has many
  // same-DN decoys (each anchor-adjacent but unable to sign, each advertising a dead AIA URL) must build via the
  // static pool with ZERO fetches. Every decoy dead-ends locally, but its AIA fallback is DEFERRED until the whole
  // local search is exhausted -- and the valid static issuer (aInter) is found during that local search, so the
  // decoys' fallbacks never run. A fetch ahead of a still-unexplored static sibling would break the guarantee.
  var d0Decoys = [];
  for (var d0i = 0; d0i < 15; d0i++) { var d0kp = await freshKeys(); d0Decoys.push(await mkCert({ signer: aRootKp, subjectKp: d0kp, issuerName: "AiaRoot", subjectName: "AiaInter", extensions: caExts([aiaCaIssuersUri("https://ca.example/decoy" + d0i)]) })); }
  var d0Pool = [aInter].concat(d0Decoys);
  var d0t = mkTransport(function () { return { status: 404, headers: {}, body: Buffer.alloc(0) }; });
  var d0Offline = await pki.path.build(aLeaf, { candidates: d0Pool, trustAnchors: [aRoot], time: T });
  var d0Fetch = await pki.path.build(aLeaf, { candidates: d0Pool, trustAnchors: [aRoot], time: T, fetchAia: true, transport: d0t });
  check("AIA D0: fetchAia does NOT deny a valid static path amid budget-burning decoys (valid:true both ways)", d0Offline.valid === true && d0Fetch.valid === true);
  check("AIA D0: a pool-completable build makes ZERO fetches -- a dead-ending decoy never fetches ahead of the valid static sibling (local-before-remote is global)", d0t.calls.length === 0);
  // D7 STALE-POOL-CERT FALLBACK (RFC 4158 sec. 7.2 local-before-remote is LAZY, not skip-if-any-local-match): the
  // pool holds a DECOY whose subject == the leaf's issuer DN but with a different key -- it name-chains to the
  // anchor yet cannot sign the leaf. The local decoy branch is explored FIRST and dead-ends in validation; only
  // then is the leaf's AIA fetched as a fallback, and the real intermediate completes the path. A same-DN pool
  // cert must never STARVE the fetch (the pre-fix `scored.length === 0` gate did exactly that).
  var d7DecoyKp = await freshKeys();
  var d7Decoy = await mkCert({ signer: aRootKp, subjectKp: d7DecoyKp, issuerName: "AiaRoot", subjectName: "AiaInter", extensions: caExts() });
  var d7t = mkTransport(function () { return cert200(aInter); });
  var d7 = await pki.path.build(aLeaf, { candidates: [d7Decoy], trustAnchors: [aRoot], time: T, fetchAia: true, transport: d7t });
  check("AIA D7: a stale same-DN pool cert that fails validation no longer starves AIA fallback (valid via the fetched issuer)", d7.valid === true && d7.aiaFetches === 1 && Buffer.from(d7.path[0].subjectPublicKeyInfo.bytes).equals(aInterKp.spki));
  check("AIA D7: the local decoy branch is explored BEFORE the network fetch (one GET, local-before-remote)", d7t.calls.length === 1);
  // D8 ZERO PER-CERT CAP: maxAiaPerCert:0 (explicitly accepted by the option guard) must DISABLE per-certificate
  // fetching -- not fetch the first eligible URI and only then notice the cap. transport uncalled -> path/no-path.
  var d8t = mkTransport(function () { return cert200(aInter); });
  check("AIA D8: maxAiaPerCert:0 collects no URL -> no fetch at all (transport uncalled)", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: d8t, maxAiaPerCert: 0 })))) === "path/no-path" && d8t.calls.length === 0);
  // D9 CA-KEY-ROLLOVER FALLBACK (the fallback is gated on `success` being unset, NOT on the issuer name failing to
  // match an anchor): the leaf's issuer DN matches the anchor, but the anchor's NEW key does not validate the leaf
  // (the leaf was signed by the OLD key). The missing self-issued rollover intermediate -- same DN, the OLD key,
  // itself signed by the NEW (anchor) key -- is reachable only via AIA. Direct validation fails; the fallback then
  // fetches the rollover cert and the chain validates. A name match to an anchor must NOT suppress the fallback.
  var d9NewKp = await freshKeys(), d9OldKp = await freshKeys(), d9LeafKp = await freshKeys();
  var d9Anchor = await mkCert({ signer: d9NewKp, subjectKp: d9NewKp, issuerName: "RollRoot", subjectName: "RollRoot", extensions: caExts() });
  var d9Inter = await mkCert({ signer: d9NewKp, subjectKp: d9OldKp, issuerName: "RollRoot", subjectName: "RollRoot", extensions: caExts() });   // self-issued, OLD key, signed by NEW
  var d9Leaf = await mkCert({ signer: d9OldKp, subjectKp: d9LeafKp, issuerName: "RollRoot", subjectName: "RollLeaf", extensions: [aiaCaIssuersUri("https://ca.example/rollover.der")] });
  var d9t = mkTransport(function () { return cert200(d9Inter); });
  var d9 = await pki.path.build(d9Leaf, { candidates: [], trustAnchors: [d9Anchor], time: T, fetchAia: true, transport: d9t });
  check("AIA D9: a name match to an anchor whose key fails direct validation still falls back to AIA (rollover chain validates)", d9.valid === true && d9.aiaFetches === 1 && d9.path.length === 2);
  check("AIA D9: the fetched rollover intermediate carries the old key and is on the built path", Buffer.from(d9.path[0].subjectPublicKeyInfo.bytes).equals(d9OldKp.spki));
  // D10 DEEPEST-FIRST DRAIN: the pool supplies the leaf's DIRECT issuer (I1) but the higher intermediate (I2) is
  // missing. A FIFO drain would spend the only fetch re-retrieving the already-supplied I1 via the leaf's AIA and
  // exhaust the budget; deepest-first drains I1's fallback (the actual dead end) first, fetching the MISSING I2.
  var d10RootKp = await freshKeys(), d10I2Kp = await freshKeys(), d10I1Kp = await freshKeys(), d10LeafKp = await freshKeys();
  var d10Root = await mkCert({ signer: d10RootKp, subjectKp: d10RootKp, issuerName: "D10Root", subjectName: "D10Root", extensions: caExts() });
  var d10I2 = await mkCert({ signer: d10RootKp, subjectKp: d10I2Kp, issuerName: "D10Root", subjectName: "D10I2", extensions: caExts() });
  var d10I1 = await mkCert({ signer: d10I2Kp, subjectKp: d10I1Kp, issuerName: "D10I2", subjectName: "D10I1", extensions: caExts([aiaCaIssuersUri("https://ca.example/d10-i2.der")]) });
  var d10Leaf = await mkCert({ signer: d10I1Kp, subjectKp: d10LeafKp, issuerName: "D10I1", subjectName: "D10Leaf", extensions: [aiaCaIssuersUri("https://ca.example/d10-i1.der")] });
  var d10t = mkTransport(function (url) { if (url.indexOf("d10-i2") >= 0) return cert200(d10I2); if (url.indexOf("d10-i1") >= 0) return cert200(d10I1); throw new Error("unknown"); });
  var d10 = await pki.path.build(d10Leaf, { candidates: [d10I1], trustAnchors: [d10Root], time: T, fetchAia: true, transport: d10t, maxAiaFetches: 1 });
  check("AIA D10: deepest-first spends the single fetch on the MISSING higher hop, not the pool-supplied issuer (valid within budget 1)", d10.valid === true && d10.aiaFetches === 1);
  check("AIA D10: the fetch targeted the missing intermediate's AIA, not the leaf's already-supplied issuer", d10t.calls.length === 1 && d10t.calls[0].indexOf("d10-i2") >= 0);
  // D11 CONFIG-TIME AIA OPTION VALIDATION: a caller typo is a path/bad-input THROW (tier 1), not a swallowed fetch
  // fault that degrades to path/no-path (or, for an injected transport, an unvalidated timeout).
  check("AIA D11: a non-function opts.transport is rejected at config time (path/bad-input)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: true }))) === "path/bad-input");
  check("AIA D11: a negative opts.aiaTimeout is rejected at config time (path/bad-input)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: b1t, aiaTimeout: -5 }))) === "path/bad-input");
  check("AIA D11: a NaN opts.aiaTimeout is rejected at config time (path/bad-input)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: b1t, aiaTimeout: NaN }))) === "path/bad-input");
  check("AIA D11: a non-integer opts.aiaTimeout is rejected at config time (path/bad-input)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: b1t, aiaTimeout: 1.5 }))) === "path/bad-input");
  check("AIA D11: an over-ceiling opts.aiaTimeout is rejected at config time (path/bad-input)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: b1t, aiaTimeout: pki.C.TIME.seconds(600) + 1 }))) === "path/bad-input");
  // D12 SHARED-POOL RECHECK ON DRAIN: two deferred branches share the same missing issuer (X) reachable at ONE
  // (deduped) caIssuers URL. The branch drained first fetches X into the SHARED pool but fails validation; the
  // second branch's URL is then deduped and returns nothing, so it must reconsider X from the shared pool rather
  // than only its own (empty) fetch. leaf has two same-DN issuers both issued by X: Mid_fail (does not sign leaf)
  // and Mid_good (signs leaf). Mid_fail is placed last in the pool so it is explored -- and thus deferred + drained
  // -- first (the drain preserves DFS priority), making it the branch that does the fetch and fails.
  var d12RootKp = await freshKeys(), d12XKp = await freshKeys(), d12FailKp = await freshKeys(), d12GoodKp = await freshKeys(), d12LeafKp = await freshKeys();
  var d12Root = await mkCert({ signer: d12RootKp, subjectKp: d12RootKp, issuerName: "D12Root", subjectName: "D12Root", extensions: caExts() });
  var d12X = await mkCert({ signer: d12RootKp, subjectKp: d12XKp, issuerName: "D12Root", subjectName: "D12X", extensions: caExts() });
  var d12Good = await mkCert({ signer: d12XKp, subjectKp: d12GoodKp, issuerName: "D12X", subjectName: "D12Mid", extensions: caExts([aiaCaIssuersUri("https://ca.example/d12-x.der")]) });
  var d12Fail = await mkCert({ signer: d12XKp, subjectKp: d12FailKp, issuerName: "D12X", subjectName: "D12Mid", extensions: caExts([aiaCaIssuersUri("https://ca.example/d12-x.der")]) });
  var d12Leaf = await mkCert({ signer: d12GoodKp, subjectKp: d12LeafKp, issuerName: "D12Mid", subjectName: "D12Leaf" });
  var d12t = mkTransport(function (url) { if (url.indexOf("d12-x") >= 0) return cert200(d12X); throw new Error("unknown"); });
  var d12 = await pki.path.build(d12Leaf, { candidates: [d12Good, d12Fail], trustAnchors: [d12Root], time: T, fetchAia: true, transport: d12t });
  check("AIA D12: a sibling-fetched issuer in the shared pool is reconsidered when a deduped URL returns nothing (valid)", d12.valid === true && d12.aiaFetches === 1);
  check("AIA D12: the shared caIssuers URL was fetched exactly once (deduped across both branches)", d12t.calls.length === 1);
  // D13 UNGUARDED INJECTED TRANSPORT (SSRF): a transport that does NOT vouch it filters resolved addresses (a plain
  // fn(request), e.g. a fetch wrapper) cannot block a private-RESOLVING hostname, so a DNS-name AIA URL is fetched
  // ONLY through a guarded transport; through an unguarded one it is fail-closed (skipped, transport uncalled). An
  // IP-literal AIA URL (validated by the literal pre-check) is still fetched through an unguarded transport.
  var d13Calls = [];
  var d13Unguarded = function (req) { d13Calls.push(req.url); return Promise.resolve(cert200(aInter)); };   // no blocksPrivateAddresses marker
  check("AIA D13: a DNS-name AIA URL is NOT fetched through an unguarded injected transport (SSRF fail-closed)", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: d13Unguarded }))) === "path/no-path" && d13Calls.length === 0);
  var d13IpLeaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaCaIssuersUri("https://8.8.8.8/i.der")] });
  var d13Calls2 = [];
  var d13Unguarded2 = function (req) { d13Calls2.push(req.url); return Promise.resolve(cert200(aInter)); };
  check("AIA D13: an IP-literal AIA URL IS still fetched through an unguarded transport (literal pre-check validated it)", (await pki.path.build(d13IpLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true, transport: d13Unguarded2 })).valid === true && d13Calls2.length === 1);
  // D14 PRIORITY-PRESERVING DRAIN: two same-depth deferred candidates for the leaf's issuer, budget 1. The
  // higher-priority branch (a KID match) needs a fetch that COMPLETES the chain; the lower-priority stale branch
  // has a unique DEAD URL. A LIFO drain would fetch the dead URL first and exhaust the budget (-> path/no-path);
  // the priority-preserving drain fetches the preferred branch first and builds within the single-fetch budget.
  var d14RootKp = await freshKeys(), d14UpKp = await freshKeys(), d14HighKp = await freshKeys(), d14LowKp = await freshKeys(), d14LeafKp = await freshKeys();
  var d14Kid = Buffer.alloc(20, 0xE4);   // leaf.AKI == d14High.SKI (the real signer) -> d14High scored higher -> drained first
  var d14Root = await mkCert({ signer: d14RootKp, subjectKp: d14RootKp, issuerName: "D14Root", subjectName: "D14Root", extensions: caExts() });
  var d14Up = await mkCert({ signer: d14RootKp, subjectKp: d14UpKp, issuerName: "D14Root", subjectName: "D14Up", extensions: caExts() });
  var d14High = await mkCert({ signer: d14UpKp, subjectKp: d14HighKp, issuerName: "D14Up", subjectName: "D14Mid", extensions: caExts([skiExt(d14Kid), aiaCaIssuersUri("https://ca.example/d14-up.der")]) });
  var d14Low = await mkCert({ signer: d14RootKp, subjectKp: d14LowKp, issuerName: "D14LowUp", subjectName: "D14Mid", extensions: caExts([aiaCaIssuersUri("https://ca.example/d14-dead.der")]) });
  var d14Leaf = await mkCert({ signer: d14HighKp, subjectKp: d14LeafKp, issuerName: "D14Mid", subjectName: "D14Leaf", extensions: [akiExt(d14Kid)] });
  var d14t = mkTransport(function (url) { if (url.indexOf("d14-up") >= 0) return cert200(d14Up); return { status: 404, headers: {}, body: Buffer.alloc(0) }; });
  var d14 = await pki.path.build(d14Leaf, { candidates: [d14High, d14Low], trustAnchors: [d14Root], time: T, fetchAia: true, transport: d14t, maxAiaFetches: 1 });
  check("AIA D14: a tight budget is spent on the higher-priority branch, not a stale sibling's dead URL (valid within budget 1)", d14.valid === true && d14.aiaFetches === 1);
  // D15 DEDUP FETCHED ISSUERS: distinct mirror caIssuers URLs return the SAME issuer. Without dedup each copy is
  // appended and charges the candidate budget, so maxCandidatesConsidered:1 trips path/build-limit before the
  // issuer is evaluated; deduping by DER means the mirrored issuer is added once and the chain builds within it.
  var d15RootKp = await freshKeys(), d15MidKp = await freshKeys(), d15LeafKp = await freshKeys();
  var d15Root = await mkCert({ signer: d15RootKp, subjectKp: d15RootKp, issuerName: "D15Root", subjectName: "D15Root", extensions: caExts() });
  var d15Mid = await mkCert({ signer: d15RootKp, subjectKp: d15MidKp, issuerName: "D15Root", subjectName: "D15Mid", extensions: caExts() });
  var d15Leaf = await mkCert({ signer: d15MidKp, subjectKp: d15LeafKp, issuerName: "D15Mid", subjectName: "D15Leaf", extensions: [aiaExt([{ tag: 6, value: "https://ca.example/d15-m1.der" }, { tag: 6, value: "https://ca.example/d15-m2.der" }])] });
  var d15t = mkTransport(function () { return cert200(d15Mid); });   // every mirror URL returns the SAME issuer
  var d15 = await pki.path.build(d15Leaf, { candidates: [], trustAnchors: [d15Root], time: T, fetchAia: true, transport: d15t, maxCandidatesConsidered: 1 });
  check("AIA D15: mirrored caIssuers URLs returning the same issuer are deduped -> the chain builds within maxCandidatesConsidered:1", d15.valid === true);
  // D16 BACKWARD COMPLETION: a branch drained FIRST (its AIA URL is dead) must be re-explored after a LATER sibling
  // fetches the issuer it needed. leaf has two same-DN issuers both issued by SharedUp: MidA (signs leaf, dead AIA
  // URL, drained first) and MidB (does NOT sign leaf, its AIA returns SharedUp). MidA drains first and finds
  // nothing; MidB then fetches SharedUp (but MidB is an invalid signer); MidA -- kept eligible -- is re-explored
  // against the now-shared SharedUp and completes the chain. A one-shot drain would discard MidA and miss the path.
  var d16RootKp = await freshKeys(), d16UpKp = await freshKeys(), d16AKp = await freshKeys(), d16BKp = await freshKeys(), d16LeafKp = await freshKeys();
  var d16Root = await mkCert({ signer: d16RootKp, subjectKp: d16RootKp, issuerName: "D16Root", subjectName: "D16Root", extensions: caExts() });
  var d16Up = await mkCert({ signer: d16RootKp, subjectKp: d16UpKp, issuerName: "D16Root", subjectName: "D16Up", extensions: caExts() });
  var d16A = await mkCert({ signer: d16UpKp, subjectKp: d16AKp, issuerName: "D16Up", subjectName: "D16Mid", extensions: caExts([aiaCaIssuersUri("https://ca.example/d16-dead.der")]) });
  var d16B = await mkCert({ signer: d16UpKp, subjectKp: d16BKp, issuerName: "D16Up", subjectName: "D16Mid", extensions: caExts([aiaCaIssuersUri("https://ca.example/d16-up.der")]) });
  var d16Leaf = await mkCert({ signer: d16AKp, subjectKp: d16LeafKp, issuerName: "D16Mid", subjectName: "D16Leaf" });
  var d16t = mkTransport(function (url) { if (url.indexOf("d16-up") >= 0) return cert200(d16Up); return { status: 404, headers: {}, body: Buffer.alloc(0) }; });
  var d16 = await pki.path.build(d16Leaf, { candidates: [d16B, d16A], trustAnchors: [d16Root], time: T, fetchAia: true, transport: d16t });
  check("AIA D16: a branch drained early is re-explored after a later sibling fetches the issuer it needed (valid)", d16.valid === true);
  // D2 PER-CERT URL CAP: a leaf advertising 5 caIssuers URLs (all failing) fetches at most maxAiaPerCert.
  var d2Leaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([1, 2, 3, 4, 5].map(function (i) { return { tag: 6, value: "https://ca.example/u" + i }; }))] });
  var d2t = mkTransport(function () { throw new Error("all fail"); });
  await codeOf(pki.path.build(d2Leaf, Object.assign({}, aBase, { transport: d2t, maxAiaPerCert: 2 })));
  check("AIA D2: the per-cert URL cap (maxAiaPerCert) bounds GETs for one certificate", d2t.calls.length === 2);
  // D3 URL DEDUPE + NORMALIZATION: byte-identical AND normalization-equivalent (leading/trailing whitespace)
  // caIssuers URLs collapse to a SINGLE fetch, and the transport receives the NORMALIZED url it was validated against.
  var d3Leaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ tag: 6, value: "https://ca.example/same" }, { tag: 6, value: " https://ca.example/same " }, { tag: 6, value: "https://ca.example/same" }])] });
  var d3t = mkTransport(function () { throw new Error("fail"); });
  await codeOf(pki.path.build(d3Leaf, Object.assign({}, aBase, { transport: d3t })));
  check("AIA D3: byte-identical + whitespace-variant caIssuers URLs collapse to one fetch of the normalized URL", d3t.calls.length === 1 && d3t.calls[0] === "https://ca.example/same");
  // D4 CERTIFICATE-COUNT CAP: a huge certs-only bundle is bounded by COUNT (not only bytes) -- it still builds
  // via the capped fetched certs (a hostile TLS-trusted server cannot force O(bundle) certificate parses).
  var d4t = mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: certsOnlyCms(new Array(400).fill(aInter)) }; });
  check("AIA D4: a huge certs-only bundle still builds via the count-capped fetched certs (bounded parse work)", (await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: d4t }))).valid === true);
  // D5 DEDUPE BEFORE THE PER-CERT CAP: a duplicate-flood must not crowd out a usable LATER URL (the cap counts
  // DISTINCT urls). [dup x3, real] with maxAiaPerCert:3 -> the real URL is still tried -> valid.
  var d5Leaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ tag: 6, value: "https://ca.example/dup" }, { tag: 6, value: "https://ca.example/dup" }, { tag: 6, value: "https://ca.example/dup" }, { tag: 6, value: "https://ca.example/real" }])] });
  var d5t = mkTransport(function (url) { return url.indexOf("real") >= 0 ? cert200(aInter) : { status: 404, headers: {}, body: Buffer.alloc(0) }; });
  check("AIA D5: a duplicate-flood does not crowd out a usable later URL (per-cert cap counts distinct urls) -> valid", (await pki.path.build(d5Leaf, Object.assign({}, aBase, { transport: d5t, maxAiaPerCert: 3 }))).valid === true);
  // D6 FRAGMENT DEDUPE: fragment-only variants (never sent on the wire) collapse to ONE fetch of the fragment-free URL.
  var d6Leaf = await mkCert({ signer: aInterKp, subjectKp: aLeafKp, issuerName: "AiaInter", subjectName: "AiaLeaf", extensions: [aiaExt([{ tag: 6, value: "https://ca.example/i#one" }, { tag: 6, value: "https://ca.example/i#two" }])] });
  var d6t = mkTransport(function () { throw new Error("fail"); });
  await codeOf(pki.path.build(d6Leaf, Object.assign({}, aBase, { transport: d6t })));
  check("AIA D6: fragment-only URL variants collapse to a single fetch of the fragment-free URL", d6t.calls.length === 1 && d6t.calls[0] === "https://ca.example/i");

  // E FAIL-CLOSED SKIP: every fetch fault is a skip (the DFS continues), never a spurious/raw throw.
  check("AIA E1: a transport rejection is a skip -> path/no-path (never a raw throw)", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { throw new Error("network down"); }) })))) === "path/no-path");
  check("AIA E2: a non-200 status is a skip", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return { status: 404, headers: {}, body: aInter }; }) })))) === "path/no-path");
  check("AIA E3: an over-cap response body is a skip", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return { status: 200, headers: {}, body: Buffer.alloc(100) }; }), maxResponseBytes: 10 })))) === "path/no-path");
  check("AIA E4: a non-certificate body (neither DER cert nor certs-only CMS) is a skip", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return { status: 200, headers: {}, body: Buffer.from("not a certificate at all") }; }) })))) === "path/no-path");
  check("AIA E5: a certs-only CMS carrying no certificate is a skip", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return { status: 200, headers: { "content-type": "application/pkcs7-mime" }, body: certsOnlyCms([]) }; }) })))) === "path/no-path");

  // F NO TRUST BYPASS: a fetched cert is untrusted pool material -- it must pass validate, and is never an anchor.
  var fDecoyKp = await freshKeys();
  var fDecoyInter = await mkCert({ signer: aRootKp, subjectKp: fDecoyKp, issuerName: "AiaRoot", subjectName: "AiaInter", extensions: caExts() });   // same DN as the real inter, WRONG key (did not sign the leaf)
  var f1 = await pki.path.build(aLeaf, Object.assign({}, aBase, { transport: mkTransport(function () { return cert200(fDecoyInter); }) }));
  check("AIA F1: a fetched cert that fails validate is NOT accepted (valid:false via validate, not a raw insert)", f1.valid === false);

  // G OPT-OUT + TLS TRUST.
  var g1t = mkTransport(function () { throw new Error("MUST NOT be called when fetchAia is off"); });
  var g1 = await pki.path.build(aLeaf, { candidates: [aInter], trustAnchors: [aRoot], time: T, transport: g1t });   // fetchAia ABSENT
  check("AIA G1: fetchAia absent -> transport NEVER called, aiaFetches 0 (opt-out is byte-identical offline)", g1.valid === true && g1t.calls.length === 0 && g1.aiaFetches === 0);
  check("AIA G2: fetchAia:true with the DEFAULT transport + no tls trust -> fetch fails closed (no-trust-anchors), skipped", (await codeOf(pki.path.build(aLeaf, { candidates: [], trustAnchors: [aRoot], time: T, fetchAia: true }))) === "path/no-path");
  var g3t = mkTransport(function () { return cert200(aInter); });
  check("AIA G3: at the depth cap (maxDepth 0) no fetch is attempted (transport uncalled)", (await codeOf(pki.path.build(aLeaf, Object.assign({}, aBase, { transport: g3t, maxDepth: 0 })))) === "path/no-path" && g3t.calls.length === 0);

  testUnderPollutedPrototype();
  await testReverseBuild();
  await testPolicySelection();
  await testBridgeMeshOrdering();

  console.log("CHECKS " + helpers.getChecks());
}

// ---- multiple-anchor policy selection (RFC 4158 sec. 4): with userInitialPolicySet, build returns the
// best-policy valid path across all anchors, not the first accepted; the scorer ORDERS, validate still GATES.
async function testPolicySelection() {
  var P1 = "1.3.6.1.4.1.99999.7.1", P2 = "1.3.6.1.4.1.99999.7.2", ANYPOL = "2.5.29.32.0";
  var a1Kp = await freshKeys(), a2Kp = await freshKeys(), pInterKp = await freshKeys(), pLeafKp = await freshKeys();
  var a1 = await mkCert({ signer: a1Kp, subjectKp: a1Kp, issuerName: "PA1", subjectName: "PA1", extensions: caExts() });
  var a2 = await mkCert({ signer: a2Kp, subjectKp: a2Kp, issuerName: "PA2", subjectName: "PA2", extensions: caExts() });
  // A cross-certified intermediate "PInter" (SAME key) issued by A1 (policy P1) and by A2 (policy P2). The leaf
  // asserts anyPolicy, so BOTH root->inter->leaf paths validate; userInitialPolicySet then selects which one.
  var interViaA1 = await mkCert({ signer: a1Kp, subjectKp: pInterKp, issuerName: "PA1", subjectName: "PInter", extensions: caExts([policiesExt([P1])]) });
  var interViaA2 = await mkCert({ signer: a2Kp, subjectKp: pInterKp, issuerName: "PA2", subjectName: "PInter", extensions: caExts([policiesExt([P2])]) });
  var pLeaf = await mkCert({ signer: pInterKp, subjectKp: pLeafKp, issuerName: "PInter", subjectName: "PLeaf", extensions: [policiesExt([ANYPOL])] });
  var base = { candidates: [interViaA1, interViaA2], trustAnchors: [a1, a2], time: T };

  // PS-1/PS-2: the returned path's user-constrained policy set satisfies the requested policy. On the pre-feature
  // code build returns the same first-accepted path for both, so one of these fails; with selection each matches.
  var ps1 = await pki.path.build(pLeaf, Object.assign({}, base, { userInitialPolicySet: [P1] }));
  check("PS-1 policy selection returns the path satisfying userInitialPolicySet=[P1]",
    ps1.valid === true && ps1.result.userConstrainedPolicySet.indexOf(P1) !== -1);
  var ps2 = await pki.path.build(pLeaf, Object.assign({}, base, { userInitialPolicySet: [P2] }));
  check("PS-2 policy selection returns the path satisfying userInitialPolicySet=[P2]",
    ps2.valid === true && ps2.result.userConstrainedPolicySet.indexOf(P2) !== -1);
  // PS-3: no userInitialPolicySet -> unchanged default (the first accepted valid path).
  var ps3 = await pki.path.build(pLeaf, base);
  check("PS-3 no userInitialPolicySet: default first-accept behavior, a valid 2-cert path", ps3.valid === true && ps3.path.length === 2);
  // PS-4: policy selection also works in the reverse direction.
  var ps4 = await pki.path.build(pLeaf, Object.assign({}, base, { direction: "reverse", userInitialPolicySet: [P2] }));
  check("PS-4 reverse-direction policy selection returns the [P2] path",
    ps4.valid === true && ps4.result.userConstrainedPolicySet.indexOf(P2) !== -1);

  // PS-5: an early path matching EVERY requested policy is returned immediately, before a later fan-out branch
  // would exceed maxCandidatesConsidered. Without the maximal-match short-circuit build would throw path/build-limit
  // exploring the decoy 'PSInter' (issued by 'PSMid', which fans out to three 'PSMid' certs) after the optimal.
  var scRootKp = await freshKeys(), scI1Kp = await freshKeys(), scDxKp = await freshKeys(), scLeafKp = await freshKeys();
  var scM1Kp = await freshKeys(), scM2Kp = await freshKeys(), scM3Kp = await freshKeys();
  var scRoot = await mkCert({ signer: scRootKp, subjectKp: scRootKp, issuerName: "PSR", subjectName: "PSR", extensions: caExts() });
  var scI1 = await mkCert({ signer: scRootKp, subjectKp: scI1Kp, issuerName: "PSR", subjectName: "PSInter", extensions: caExts([policiesExt([P1])]) });
  var scLeaf = await mkCert({ signer: scI1Kp, subjectKp: scLeafKp, issuerName: "PSInter", subjectName: "PSLeaf", extensions: [policiesExt([ANYPOL])] });
  var scDx = await mkCert({ signer: scM1Kp, subjectKp: scDxKp, issuerName: "PSMid", subjectName: "PSInter", extensions: caExts() });
  var scM1 = await mkCert({ signer: scRootKp, subjectKp: scM1Kp, issuerName: "PSR", subjectName: "PSMid", extensions: caExts() });
  var scM2 = await mkCert({ signer: scRootKp, subjectKp: scM2Kp, issuerName: "PSR", subjectName: "PSMid", extensions: caExts() });
  var scM3 = await mkCert({ signer: scRootKp, subjectKp: scM3Kp, issuerName: "PSR", subjectName: "PSMid", extensions: caExts() });
  var ps5 = await pki.path.build(scLeaf, { candidates: [scI1, scDx, scM1, scM2, scM3], trustAnchors: [scRoot], time: T, userInitialPolicySet: [P1], maxCandidatesConsidered: 3 });
  check("PS-5 a maximal policy match is returned before a fan-out branch exceeds the work cap",
    ps5.valid === true && ps5.result.userConstrainedPolicySet.indexOf(P1) !== -1);

  // PS-6: the candidate cap means "stop looking", not "there was nothing" (issue #244). When ranking exceeds
  // maxCandidatesConsidered AFTER a valid path was already accepted, build finalizes the best accepted path rather
  // than discarding it and throwing. Here scLeaf->scI1->scRoot (policy P1, a partial match) is accepted, then the
  // scDx fan-out exceeds the cap; build returns the accepted path instead of path/build-limit.
  var P9 = "1.3.6.1.4.1.99999.7.9";
  var ps6 = await pki.path.build(scLeaf, { candidates: [scI1, scDx, scM1, scM2, scM3], trustAnchors: [scRoot], time: T, userInitialPolicySet: [P1, P9], maxCandidatesConsidered: 3 });
  check("PS-6 hitting the candidate cap after accepting a valid path returns that path, not path/build-limit (issue #244)",
    ps6.valid === true && ps6.result.userConstrainedPolicySet.indexOf(P1) !== -1 && ps6.candidatesConsidered >= 3);
  // PS-6b: throwing is still right when nothing has been accepted. With only the scDx decoy (whose key never signed
  // scLeaf) no path validates, and the fan-out exceeds the cap before any accept -> path/build-limit.
  check("PS-6b the cap still throws path/build-limit when no valid path was accepted before it",
    (await codeOf(pki.path.build(scLeaf, { candidates: [scDx, scM1, scM2, scM3], trustAnchors: [scRoot], time: T, userInitialPolicySet: [P1], maxCandidatesConsidered: 3 }))) === "path/build-limit");
  // PS-6c: the reverse search finalizes the best accepted path on the cap the same way (issue #244). RRoot->RInter
  // (P1)->RLeaf is accepted first, then RInter fans out to three decoys (issued-by RInter) that exceed the cap.
  var rRootKp = await freshKeys(), rInterKp = await freshKeys(), rLeafKp = await freshKeys();
  var rD1Kp = await freshKeys(), rD2Kp = await freshKeys(), rD3Kp = await freshKeys();
  var rRoot = await mkCert({ signer: rRootKp, subjectKp: rRootKp, issuerName: "RR", subjectName: "RR", extensions: caExts() });
  var rInter = await mkCert({ signer: rRootKp, subjectKp: rInterKp, issuerName: "RR", subjectName: "RInter", extensions: caExts([policiesExt([P1])]) });
  var rLeaf = await mkCert({ signer: rInterKp, subjectKp: rLeafKp, issuerName: "RInter", subjectName: "RLeaf", extensions: [policiesExt([ANYPOL])] });
  var rD1 = await mkCert({ signer: rRootKp, subjectKp: rD1Kp, issuerName: "RInter", subjectName: "RD1", extensions: caExts() });
  var rD2 = await mkCert({ signer: rRootKp, subjectKp: rD2Kp, issuerName: "RInter", subjectName: "RD2", extensions: caExts() });
  var rD3 = await mkCert({ signer: rRootKp, subjectKp: rD3Kp, issuerName: "RInter", subjectName: "RD3", extensions: caExts() });
  var ps6c = await pki.path.build(rLeaf, { candidates: [rInter, rD1, rD2, rD3], trustAnchors: [rRoot], time: T, direction: "reverse", userInitialPolicySet: [P1, P9], maxCandidatesConsidered: 3 });
  check("PS-6c reverse-direction: hitting the cap after an accepted path returns it, not path/build-limit",
    ps6c.valid === true && ps6c.result.userConstrainedPolicySet.indexOf(P1) !== -1);

  // PS-7: userInitialPolicySet containing anyPolicy is unconstrained, so ranking is disabled (first accept); a tight
  // cap that the ranking search would exhaust is not tripped, because anyPolicy short-circuits on the first path.
  var ps7 = await pki.path.build(scLeaf, { candidates: [scI1, scDx, scM1, scM2, scM3], trustAnchors: [scRoot], time: T, userInitialPolicySet: [ANYPOL], maxCandidatesConsidered: 3 });
  check("PS-7 anyPolicy in userInitialPolicySet is unconstrained: a valid path is returned under a tight cap", ps7.valid === true);
  // PS-8: duplicate userInitialPolicySet entries are set-deduplicated, so the full-match short-circuit still fires.
  var ps8 = await pki.path.build(scLeaf, { candidates: [scI1, scDx, scM1, scM2, scM3], trustAnchors: [scRoot], time: T, userInitialPolicySet: [P1, P1], maxCandidatesConsidered: 3 });
  check("PS-8 duplicate policy OIDs are deduplicated: a valid path is returned under a tight cap",
    ps8.valid === true && ps8.result.userConstrainedPolicySet.indexOf(P1) !== -1);
  // PS-9: a malformed userInitialPolicySet yields the typed path/bad-input (via validate), never a raw TypeError
  // out of the build-side policy setup.
  check("PS-9 a null userInitialPolicySet yields the typed path/bad-input, not a raw TypeError",
    (await codeOf(pki.path.build(pLeaf, Object.assign({}, base, { userInitialPolicySet: null })))) === "path/bad-input");
  // PS-10: a malformed userInitialPolicySet is rejected at build entry even under validate:false (pure-builder
  // mode never calls validate, so the check cannot be deferred to it).
  check("PS-10 malformed userInitialPolicySet with validate:false -> path/bad-input, not silently accepted",
    (await codeOf(pki.path.build(pLeaf, Object.assign({}, base, { validate: false, userInitialPolicySet: null })))) === "path/bad-input");
  // PS-11: a malformed userInitialPolicySet is rejected at build entry even when no path can be assembled (validate
  // is never reached), rather than surfacing as path/no-path.
  check("PS-11 malformed userInitialPolicySet with an unbuildable pool -> path/bad-input, not path/no-path",
    (await codeOf(pki.path.build(pLeaf, { candidates: [], trustAnchors: [a1], time: T, userInitialPolicySet: ["not a canonical oid"] }))) === "path/bad-input");

  // PS-12: build copies userInitialPolicySet before it reads any trust anchor. Reading an anchor runs
  // the caller's accessors, and one that rewrites the caller's policy array afterwards must not change
  // the set the paths are ranked by and validated against. RRoot->RInter(P1)->RLeaf with
  // initialExplicitPolicy fails for [P9] and passes for [P1].
  var parsedRRoot = pki.schema.x509.parse(rRoot);
  var rRootAlg = pki.asn1.read.oid(pki.asn1.decode(parsedRRoot.subjectPublicKeyInfo.bytes).children[0].children[0]);
  function rewritingAnchor(onRead) {
    var ta = { publicKey: parsedRRoot.subjectPublicKeyInfo.bytes, algorithm: rRootAlg };
    Object.defineProperty(ta, "name", { enumerable: true, configurable: true,
      get: function () { onRead(); return parsedRRoot.subject; } });
    return ta;
  }
  var ps12Base = { candidates: [rInter], time: T, initialExplicitPolicy: true };
  check("PS-12 CONTROL the accessor anchor with userInitialPolicySet=[P1] validates",
    (await pki.path.build(rLeaf, Object.assign({}, ps12Base, { trustAnchors: [rewritingAnchor(function () {})], userInitialPolicySet: [P1] }))).valid === true);
  check("PS-12 CONTROL the accessor anchor with userInitialPolicySet=[P9] does not validate",
    (await pki.path.build(rLeaf, Object.assign({}, ps12Base, { trustAnchors: [rewritingAnchor(function () {})], userInitialPolicySet: [P9] }))).valid === false);
  var ps12Set = [P9];
  var ps12Reads = 0;
  var ps12 = await pki.path.build(rLeaf, Object.assign({}, ps12Base, {
    trustAnchors: [rewritingAnchor(function () { ps12Reads += 1; ps12Set[0] = P1; })], userInitialPolicySet: ps12Set }));
  check("PS-12 an anchor accessor that rewrites userInitialPolicySet [P9]->[P1] does not flip the build verdict",
    ps12Reads > 0 && ps12.valid === false);
  var ps12bSet = [P1];
  var ps12b = await codeOf(pki.path.build(rLeaf, Object.assign({}, ps12Base, {
    trustAnchors: [rewritingAnchor(function () { ps12bSet.length = 0; })], userInitialPolicySet: ps12bSet })));
  check("PS-12 an anchor accessor that empties userInitialPolicySet after the copy is not seen by the check",
    ps12b !== "path/bad-input");

  // PS-13: build reads every option once, at the door, before a verifier's `verify` is read. A `verify`
  // accessor that replaces the caller's opts.verifier with a throwing accessor runs after that read,
  // and the build validates with the verifier it was handed.
  var ps13Opts = Object.assign({}, ps12Base, { trustAnchors: [rewritingAnchor(function () {})], userInitialPolicySet: [P1] });
  var ps13Verifier = {}, ps13Calls = 0;
  Object.defineProperty(ps13Verifier, "verify", {
    enumerable: true,
    get: function () {
      Object.defineProperty(ps13Opts, "verifier", { enumerable: true, configurable: true,
        get: function () { throw new Error("opts.verifier read a second time"); } });
      return function () { ps13Calls += 1; return Promise.resolve(true); };
    },
  });
  ps13Opts.verifier = ps13Verifier;
  var ps13 = null, ps13Err = null;
  try { ps13 = await pki.path.build(rLeaf, ps13Opts); }
  catch (e) { ps13Err = e && e.message; }
  check("PS-13 a verify accessor that replaces opts.verifier with a throwing accessor does not reach the build (" +
    (ps13Err || (ps13 && ps13.valid)) + ", " + ps13Calls + " verify calls)",
    ps13Err === null && ps13 !== null && ps13.valid === true && ps13Calls > 0);

  // PS-14: build reads the verifier's `verify` once per call, so every anchor attempt asks the same
  // function. A `verify` accessor that refuses on its first read and accepts on every later read must
  // leave a build over two matching anchors invalid, forward and reverse.
  var ps14Dirs = ["forward", "reverse"];
  for (var ps14i = 0; ps14i < ps14Dirs.length; ps14i++) {
    var ps14Reads = 0;
    var ps14Verifier = {};
    Object.defineProperty(ps14Verifier, "verify", {
      enumerable: true,
      get: function () {
        ps14Reads += 1;
        var answer = ps14Reads !== 1;
        return function () { return Promise.resolve(answer); };
      },
    });
    var ps14 = await pki.path.build(rLeaf, { candidates: [rInter], time: T, direction: ps14Dirs[ps14i],
      trustAnchors: [rRoot, rRoot], verifier: ps14Verifier });
    check("PS-14 " + ps14Dirs[ps14i] + ": a verify accessor that refuses on its first read and accepts later leaves " +
      "a build over two matching anchors invalid (valid=" + ps14.valid + ", " + ps14Reads + " verify reads)",
      ps14.valid === false && ps14Reads === 1);
  }
  var ps14Bad = await codeOf(pki.path.build(rLeaf, { candidates: [rInter], time: T, trustAnchors: [rRoot],
    verifier: { verify: "not a function" } }));
  check("PS-14 build refuses a verifier without a verify function at its door (" + ps14Bad + ")",
    ps14Bad === "path/bad-input");
}

// ---- reverse building (RFC 4158 sec. 3.1): search from the trust anchor DOWN to the leaf ----
async function testReverseBuild() {
  var rootKp = await freshKeys(), interKp = await freshKeys(), leafKp = await freshKeys();
  var root = await mkCert({ signer: rootKp, subjectKp: rootKp, issuerName: "RRoot", subjectName: "RRoot", extensions: caExts() });
  var inter = await mkCert({ signer: rootKp, subjectKp: interKp, issuerName: "RRoot", subjectName: "RInter", extensions: caExts() });
  var leaf = await mkCert({ signer: interKp, subjectKp: leafKp, issuerName: "RInter", subjectName: "RLeaf" });

  // RB-1: reverse finds the 2-level chain [inter, leaf] (anchor-proximal first, leaf last, anchor excluded).
  var rb1 = await pki.path.build(leaf, { direction: "reverse", candidates: [inter], trustAnchors: [root], time: T });
  check("RB-1 reverse builds [inter, leaf] valid, leaf last, anchor excluded",
    rb1.valid === true && rb1.path.length === 2 &&
    Buffer.from(rb1.path[0].subjectPublicKeyInfo.bytes).equals(interKp.spki) &&
    Buffer.from(rb1.path[1].subjectPublicKeyInfo.bytes).equals(leafKp.spki));
  var rb1g = await pki.path.validate(rb1.path, { time: T, trustAnchors: rb1.trustAnchor });
  check("RB-1 the reverse-built path validates through pki.path.validate (round-trip GREEN oracle)", rb1g.valid === true);

  // RB-2: reverse and forward return the same path on a plain chain (a search-order change, not a result change).
  var fwd = await pki.path.build(leaf, { direction: "forward", candidates: [inter], trustAnchors: [root], time: T });
  check("RB-2 reverse and forward return the same anchor-proximal issuer on a plain chain",
    fwd.valid === true && Buffer.from(fwd.path[0].subjectPublicKeyInfo.bytes).equals(Buffer.from(rb1.path[0].subjectPublicKeyInfo.bytes)));

  // RB-3: reverse direct -- the anchor issues the leaf, so the path is [leaf] (goal met at the seed, empty chain).
  var directLeafKp = await freshKeys();
  var directLeaf = await mkCert({ signer: rootKp, subjectKp: directLeafKp, issuerName: "RRoot", subjectName: "RDirect" });
  var rb3 = await pki.path.build(directLeaf, { direction: "reverse", trustAnchors: [root], time: T });
  check("RB-3 reverse direct: anchor issues the leaf -> path [leaf]",
    rb3.valid === true && rb3.path.length === 1 && Buffer.from(rb3.path[0].subjectPublicKeyInfo.bytes).equals(directLeafKp.spki));

  // RB-4: reverse with multiple anchors selects the one that actually issues the chain (a dead anchor's branch exhausts).
  var otherRootKp = await freshKeys();
  var otherRoot = await mkCert({ signer: otherRootKp, subjectKp: otherRootKp, issuerName: "ROther", subjectName: "ROther", extensions: caExts() });
  var rb4 = await pki.path.build(leaf, { direction: "reverse", candidates: [inter], trustAnchors: [otherRoot, root], time: T });
  check("RB-4 reverse multi-anchor selects the issuing anchor (only root validates)", rb4.valid === true);

  // RB-5: reverse through a cross-cert cycle finds the valid path and terminates (the visited-set dedupes A<->B).
  var mA = await freshKeys(), mB = await freshKeys(), mLeafKp = await freshKeys();
  var rootIssuesA = await mkCert({ signer: rootKp, subjectKp: mA, issuerName: "RRoot", subjectName: "MA", extensions: caExts() });
  var aIssuesB = await mkCert({ signer: mA, subjectKp: mB, issuerName: "MA", subjectName: "MB", extensions: caExts() });
  var bIssuesA = await mkCert({ signer: mB, subjectKp: mA, issuerName: "MB", subjectName: "MA", extensions: caExts() });
  var bIssuesLeaf = await mkCert({ signer: mB, subjectKp: mLeafKp, issuerName: "MB", subjectName: "MLeaf" });
  var t5 = helpers.monotonicNow();
  var rb5 = await pki.path.build(bIssuesLeaf, { direction: "reverse", candidates: [rootIssuesA, aIssuesB, bIssuesA], trustAnchors: [root], time: T });
  check("RB-5 reverse through a cross-cert cycle finds the valid path + terminates (no hang)",
    rb5.valid === true && (helpers.monotonicNow() - t5) < 5000);

  // RB-6: a reverse-assembled path that validate rejects -> {valid:false} with the failing result (discovery/gate split).
  var expInterKp = await freshKeys(), expLeafKp = await freshKeys();
  var expInter = await mkCert({ signer: rootKp, subjectKp: expInterKp, issuerName: "RRoot", subjectName: "RExp", extensions: caExts(), notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z") });
  var expLeaf = await mkCert({ signer: expInterKp, subjectKp: expLeafKp, issuerName: "RExp", subjectName: "RExpLeaf" });
  var rb6 = await pki.path.build(expLeaf, { direction: "reverse", candidates: [expInter], trustAnchors: [root], time: T });
  check("RB-6 reverse assembles a path validate rejects -> {valid:false} with the failing result",
    rb6.valid === false && rb6.result && rb6.result.valid === false);

  // RB-7: opts.validate:false returns the reverse-assembled path unvalidated (no verdict), exactly as forward.
  var rb7 = await pki.path.build(leaf, { direction: "reverse", candidates: [inter], trustAnchors: [root], time: T, validate: false });
  check("RB-7 reverse validate:false returns the ordered path without a verdict",
    rb7.valid === undefined && rb7.path.length === 2 && Buffer.from(rb7.path[1].subjectPublicKeyInfo.bytes).equals(leafKp.spki));

  // RB-8: an unsupported direction is a typed path/bad-input.
  check("RB-8 an unsupported direction -> path/bad-input",
    (await codeOf(pki.path.build(leaf, { direction: "sideways", candidates: [inter], trustAnchors: [root], time: T }))) === "path/bad-input");

  // RB-9: direction:'auto' picks a direction and finds the path.
  var rb9 = await pki.path.build(leaf, { direction: "auto", candidates: [inter], trustAnchors: [root], time: T });
  check("RB-9 direction:auto finds a valid path", rb9.valid === true && rb9.path.length === 2);

  // RB-10: reverse with no chain from any anchor to the leaf -> path/no-path.
  check("RB-10 reverse with no chain to the leaf -> path/no-path",
    (await codeOf(pki.path.build(leaf, { direction: "reverse", candidates: [], trustAnchors: [root], time: T }))) === "path/no-path");

  // RB-11: the self-signed anchor cert also present in an unordered candidate pool is NOT re-introduced into the
  // path. A 3-level chain where the anchor and the real first hop tie at the seed and the pool order lets the
  // anchor branch be explored first: without the anchor exclusion, reverse returns [root, I1, I2, leaf] (length 4);
  // the anchor is excluded, so the path is [I1, I2, leaf] (length 3, I1 first).
  var i1Kp = await freshKeys(), i2Kp = await freshKeys(), leaf11Kp = await freshKeys();
  var i1 = await mkCert({ signer: rootKp, subjectKp: i1Kp, issuerName: "RRoot", subjectName: "RI1", extensions: caExts() });
  var i2 = await mkCert({ signer: i1Kp, subjectKp: i2Kp, issuerName: "RI1", subjectName: "RI2", extensions: caExts() });
  var leaf11 = await mkCert({ signer: i2Kp, subjectKp: leaf11Kp, issuerName: "RI2", subjectName: "RLeaf11" });
  var rb11 = await pki.path.build(leaf11, { direction: "reverse", candidates: [i1, i2, root], trustAnchors: [root], time: T });
  check("RB-11 the anchor cert in the pool is excluded from the reverse path ([I1, I2, leaf], not [root, ...])",
    rb11.valid === true && rb11.path.length === 3 && Buffer.from(rb11.path[0].subjectPublicKeyInfo.bytes).equals(i1Kp.spki));

  // RB-12: a key-rollover intermediate whose subject DN equals the anchor name but whose key DIFFERS (the old-key
  // anchor signs a new-key cert with the same subject, which signs the leaf) is NOT the anchor and MUST be kept
  // (RFC 4158 sec. 5.4). The exclusion compares name AND key, not name alone.
  var rollOldKp = await freshKeys(), rollNewKp = await freshKeys(), rollLeafKp = await freshKeys();
  var rollRoot = await mkCert({ signer: rollOldKp, subjectKp: rollOldKp, issuerName: "RollRoot", subjectName: "RollRoot", extensions: caExts() });
  var rollNew = await mkCert({ signer: rollOldKp, subjectKp: rollNewKp, issuerName: "RollRoot", subjectName: "RollRoot", extensions: caExts() });
  var rollLeaf = await mkCert({ signer: rollNewKp, subjectKp: rollLeafKp, issuerName: "RollRoot", subjectName: "RollLeaf" });
  var rb12 = await pki.path.build(rollLeaf, { direction: "reverse", candidates: [rollNew], trustAnchors: [rollRoot], time: T });
  check("RB-12 a same-name key-rollover intermediate (different key) is kept, not pruned as the anchor",
    rb12.valid === true && rb12.path.length === 2 && Buffer.from(rb12.path[0].subjectPublicKeyInfo.bytes).equals(rollNewKp.spki));
}

// RFC 4158 sec. 3.5.16 / sec. 3.5.19 / sec. 3.5.7: in a mesh of cross-certified domains many candidates chain by
// name, and the order they are tried in decides how much of the mesh is walked before a path is found. Every rule
// here SORTS; none removes a candidate, so a path that exists is still found when the ordering is unhelpful.
async function testBridgeMeshOrdering() {
  var rootKp = await freshKeys(), policyKp = await freshKeys(), salesKp = await freshKeys(), leafKp = await freshKeys();
  var ROOT_DN = [[C, "US"], [O, "Example"], [CN, "Example Root"]];
  var POLICY_DN = [[C, "US"], [O, "Example"], [OU, "PKI"], [CN, "Example Policy CA"]];
  var SALES_DN = [[C, "US"], [O, "Example"], [OU, "Sales"], [CN, "Sales CA"]];

  var root = await mkCert({ signer: rootKp, subjectKp: rootKp, issuerName: ROOT_DN, subjectName: ROOT_DN, extensions: caExts() });
  var policy = await mkCert({ signer: rootKp, subjectKp: policyKp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: caExts() });
  var sales = await mkCert({ signer: policyKp, subjectKp: salesKp, issuerName: POLICY_DN, subjectName: SALES_DN, extensions: caExts() });
  var leaf = await mkCert({ signer: salesKp, subjectKp: leafKp, issuerName: SALES_DN, subjectName: [[C, "US"], [O, "Example"], [OU, "Sales"], [CN, "leaf.example.com"]] });

  // The mesh: eight foreign bridges each holding a certificate for the same Sales CA name, each in its own
  // country and organization, and each carrying one more certificate so its branch expands before it dies.
  var decoys = [], bridges = [];
  for (var d = 0; d < 8; d++) {
    var fKp = await freshKeys(), fCaKp = await freshKeys();
    var F_DN = [[C, "FR"], [O, "Foreign " + d], [CN, "Foreign Bridge " + d]];
    decoys.push(await mkCert({ signer: fKp, subjectKp: fCaKp, issuerName: F_DN, subjectName: SALES_DN, extensions: caExts() }));
    bridges.push(await mkCert({ signer: fKp, subjectKp: fKp, issuerName: [[C, "FR"], [O, "Foreign " + d], [CN, "Foreign Root " + d]], subjectName: F_DN, extensions: caExts() }));
  }
  // The certificate that completes the path sits FIRST, so pool order alone tries every foreign branch before it.
  var pool = [sales].concat(decoys, bridges, [policy]);

  // BM-1: the local-domain certificate is tried first, so the path is found inside a budget the foreign
  // branches alone would spend. RFC 4158 sec. 3.5.19: a candidate whose subject shares more relative names with
  // the target's issuer is in the target's own domain.
  var bm1 = await pki.path.build(leaf, { candidates: pool, trustAnchors: [root], time: T, maxCandidatesConsidered: 12 });
  check("BM-1 a mesh path is found within a budget the foreign branches alone would spend",
    bm1.valid === true && bm1.path.length === 3 &&
    Buffer.from(bm1.path[0].subjectPublicKeyInfo.bytes).equals(policyKp.spki) &&
    Buffer.from(bm1.path[1].subjectPublicKeyInfo.bytes).equals(salesKp.spki));
  var bm1g = await pki.path.validate(bm1.path, { time: T, trustAnchors: bm1.trustAnchor });
  check("BM-1 the mesh path validates through pki.path.validate", bm1g.valid === true);

  // BM-2: the ordering is a search-order change. With no budget at all the same path is returned, and the
  // count of candidates considered is the evidence the ordering did the work.
  var bm2 = await pki.path.build(leaf, { candidates: pool, trustAnchors: [root], time: T });
  check("BM-2 the same path is returned with no budget, and fewer candidates are considered than the mesh holds",
    bm2.valid === true && bm2.path.length === 3 && bm2.candidatesConsidered < pool.length);

  // BM-3: reverse building reads the same rule from the other end (RFC 4158 sec. 3.5.16 reverse method: a
  // candidate whose subject shares more relative names with the target's issuer has priority). The mesh is on
  // the anchor's side here: the root cross-certifies eight foreign bridges, each of which certifies one more.
  var revCross = [], revChildren = [];
  for (var x = 0; x < 8; x++) {
    var xKp = await freshKeys(), xcKp = await freshKeys();
    var X_DN = [[C, "FR"], [O, "Partner " + x], [CN, "Partner Bridge " + x]];
    revCross.push(await mkCert({ signer: rootKp, subjectKp: xKp, issuerName: ROOT_DN, subjectName: X_DN, extensions: caExts() }));
    revChildren.push(await mkCert({ signer: xKp, subjectKp: xcKp, issuerName: X_DN, subjectName: [[C, "FR"], [O, "Partner " + x], [CN, "Partner CA " + x]], extensions: caExts() }));
  }
  var revPool = [policy, sales].concat(revCross, revChildren);
  var rev = await pki.path.build(leaf, { direction: "reverse", candidates: revPool, trustAnchors: [root], time: T, maxCandidatesConsidered: 12 });
  check("BM-3 reverse building finds the mesh path within a budget the partner branches alone would spend",
    rev.valid === true && rev.path.length === 3 &&
    Buffer.from(rev.path[0].subjectPublicKeyInfo.bytes).equals(policyKp.spki));

  // BM-4: a certificate whose path length constraint cannot cover what is already below it is tried last
  // (RFC 4158 sec. 3.5.7). Both candidates carry the same name and the same issuer, so nothing but the
  // constraint separates them, and the branch that cannot complete is not walked first.
  var pl0Kp = await freshKeys();
  var pl0 = await mkCert({ signer: rootKp, subjectKp: pl0Kp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: [bcExtPathLen(0), kuExt([KU_KEY_CERT_SIGN])] });
  var rootNamed = [];
  for (var rn = 0; rn < 6; rn++) {
    var rnKp = await freshKeys(), rnSub = await freshKeys();
    rootNamed.push(await mkCert({ signer: rnKp, subjectKp: rnSub, issuerName: [[C, "FR"], [O, "Unrelated " + rn], [CN, "Unrelated CA " + rn]], subjectName: ROOT_DN, extensions: caExts() }));
  }
  var plPool = [sales, policy, pl0].concat(rootNamed);
  var bm4 = await pki.path.build(leaf, { candidates: plPool, trustAnchors: [root], time: T, maxCandidatesConsidered: 5 });
  check("BM-4 a candidate whose path length constraint cannot cover the certificates below it is tried last",
    bm4.valid === true && bm4.path.length === 3 &&
    Buffer.from(bm4.path[0].subjectPublicKeyInfo.bytes).equals(policyKp.spki));

  // BM-5: the ordering never removes a candidate. With the constraint-bearing certificate the only route, the
  // build still assembles it and reports the verdict validate reached, rather than claiming no path exists.
  var bm5 = await pki.path.build(leaf, { candidates: [pl0, sales], trustAnchors: [root], time: T });
  check("BM-5 a deprioritized candidate is still assembled and handed to validate",
    bm5.valid === false && bm5.path.length === 3);

  // BM-6: a path length constraint wide enough for what is below it costs the candidate nothing, and a
  // candidate carrying no basicConstraints at all is ranked on the rest.
  var pl2Kp = await freshKeys();
  var pl2 = await mkCert({ signer: rootKp, subjectKp: pl2Kp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: [bcExtPathLen(2), kuExt([KU_KEY_CERT_SIGN])] });
  var sales2 = await mkCert({ signer: pl2Kp, subjectKp: salesKp, issuerName: POLICY_DN, subjectName: SALES_DN, extensions: caExts() });
  var noBcKp = await freshKeys();
  var noBc = await mkCert({ signer: rootKp, subjectKp: noBcKp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: [kuExt([KU_KEY_CERT_SIGN])] });
  var bm6 = await pki.path.build(leaf, { candidates: [sales2, noBc, pl2], trustAnchors: [root], time: T });
  check("BM-6 a path length constraint that covers the certificates below it costs nothing",
    bm6.valid === true && Buffer.from(bm6.path[0].subjectPublicKeyInfo.bytes).equals(pl2Kp.spki));

  // BM-7: the name comparison the ordering runs is the RFC 5280 sec. 7.1 one, so an anchor whose name holds
  // something that is not a relative name ends the shared prefix instead of sinking the build.
  var anchorAlg = pki.schema.x509.parse(root).subjectPublicKeyInfo.algorithm.oid;
  var oddAnchor = { name: { rdns: ["not a relative name"] }, publicKey: Buffer.from(pki.schema.x509.parse(root).subjectPublicKeyInfo.bytes), algorithm: anchorAlg };
  var bm7 = await codeOf(pki.path.build(leaf, { candidates: [sales, policy], trustAnchors: [oddAnchor], time: T }));
  check("BM-7 an anchor name carrying something that is not a relative name yields a path verdict, not a crash",
    bm7 === "path/no-path");

  // BM-8: a candidate whose subject is a leading part of the target's issuer shares that whole name, which is
  // the sliding scale of RFC 4158 sec. 3.5.16 rather than the exact match beside it.
  var shortKp = await freshKeys();
  var SHORT_DN = [[C, "US"], [O, "Example"]];
  var shortCa = await mkCert({ signer: rootKp, subjectKp: shortKp, issuerName: ROOT_DN, subjectName: SHORT_DN, extensions: caExts() });
  var bm8 = await pki.path.build(leaf, { direction: "reverse", candidates: [shortCa, policy, sales], trustAnchors: [root], time: T });
  check("BM-8 a subject that is a leading part of the target's issuer is ranked on the whole shared name",
    bm8.valid === true && bm8.path.length === 3 && Buffer.from(bm8.path[0].subjectPublicKeyInfo.bytes).equals(policyKp.spki));

  // BM-9: "auto" reads the fan-out at the first hop and picks the narrower end. Here the anchor's side is one
  // certificate wide and the leaf's side is nine, so it builds in reverse.
  var wide = [];
  for (var w = 0; w < 8; w++) {
    var wKp = await freshKeys(), wSub = await freshKeys();
    wide.push(await mkCert({ signer: wKp, subjectKp: wSub, issuerName: [[C, "FR"], [O, "Wide " + w], [CN, "Wide CA " + w]], subjectName: SALES_DN, extensions: caExts() }));
  }
  var bm9 = await pki.path.build(leaf, { direction: "auto", candidates: [sales, policy].concat(wide), trustAnchors: [root], time: T });
  check("BM-9 auto picks the narrower end and still returns the path validate accepts",
    bm9.valid === true && bm9.path.length === 3);

  // BM-10: the options build forwards to validate reach it. An anchor namespace and the caller's own initial
  // subtrees both apply to a built path, and a leaf outside them is refused by validate, not by the search.
  var ncAnchor = { name: pki.schema.x509.parse(root).subject, publicKey: Buffer.from(pki.schema.x509.parse(root).subjectPublicKeyInfo.bytes), algorithm: anchorAlg,
    nameConstraints: { excluded: [{ tag: 2, base: "example.com" }] } };
  var bm10 = await pki.path.build(leaf, { candidates: [sales, policy], trustAnchors: [ncAnchor], time: T });
  check("BM-10 an anchor namespace applies to a built path", bm10.valid === true);
  var bm10b = await pki.path.build(leaf, { candidates: [sales, policy], trustAnchors: [root], time: T,
    initialPermittedSubtrees: [{ tag: 2, base: "nowhere.example" }], initialExcludedSubtrees: [{ tag: 2, base: "elsewhere.example" }] });
  check("BM-10 the caller's own initial subtrees are forwarded to validate", bm10b.valid === true);

  // BM-11: reverse building stops at the depth cap like forward building does.
  var bm11 = await codeOf(pki.path.build(leaf, { direction: "reverse", candidates: [sales, policy], trustAnchors: [root], time: T, maxDepth: 1 }));
  check("BM-11 reverse building stops at opts.maxDepth", bm11 === "path/no-path");

  // BM-13: the constraint counts the certificates the validator counts. A key-rollover certificate below the
  // candidate is self-issued, spends none of the issuer's budget (RFC 5280 sec. 6.1.4(m)), and must not push
  // a constrained issuer that can still complete the path behind a branch that cannot.
  var rpKp = await freshKeys(), rxKp = await freshKeys(), rx2Kp = await freshKeys(), rLeafKp = await freshKeys(), rdKp = await freshKeys();
  var OPS_DN = [[C, "US"], [O, "Example"], [OU, "Ops"], [CN, "Ops CA"]];
  var rp = await mkCert({ signer: rootKp, subjectKp: rpKp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: [bcExtPathLen(1), kuExt([KU_KEY_CERT_SIGN])] });
  var rx = await mkCert({ signer: rpKp, subjectKp: rxKp, issuerName: POLICY_DN, subjectName: OPS_DN, extensions: caExts() });
  var rx2 = await mkCert({ signer: rxKp, subjectKp: rx2Kp, issuerName: OPS_DN, subjectName: OPS_DN, extensions: caExts() });
  var rLeaf = await mkCert({ signer: rx2Kp, subjectKp: rLeafKp, issuerName: OPS_DN, subjectName: [[C, "US"], [O, "Example"], [OU, "Ops"], [CN, "ops.example.com"]] });
  var rDecoy = await mkCert({ signer: rdKp, subjectKp: rdKp, issuerName: ROOT_DN, subjectName: POLICY_DN, extensions: caExts() });
  var bm13 = await pki.path.build(rLeaf, { candidates: [rx, rx2, rDecoy, rp].concat(rootNamed), trustAnchors: [root], time: T, maxCandidatesConsidered: 8 });
  check("BM-13 a self-issued certificate below the candidate spends none of its path length budget",
    bm13.valid === true && bm13.path.length === 4 &&
    Buffer.from(bm13.path[0].subjectPublicKeyInfo.bytes).equals(rpKp.spki));

  // BM-14: the same count read at the frontier. A key-rollover certificate directly under the candidate is
  // self-issued, so an issuer constrained to no intermediates at all can still complete that path.
  var raKp = await freshKeys(), ra2Kp = await freshKeys(), raLeafKp = await freshKeys(), raDKp = await freshKeys();
  var ROLL_DN = [[C, "US"], [O, "Example"], [CN, "Rollover CA"]];
  var ra = await mkCert({ signer: rootKp, subjectKp: raKp, issuerName: ROOT_DN, subjectName: ROLL_DN, extensions: [bcExtPathLen(0), kuExt([KU_KEY_CERT_SIGN])] });
  var ra2 = await mkCert({ signer: raKp, subjectKp: ra2Kp, issuerName: ROLL_DN, subjectName: ROLL_DN, extensions: caExts() });
  var raLeaf = await mkCert({ signer: ra2Kp, subjectKp: raLeafKp, issuerName: ROLL_DN, subjectName: [[C, "US"], [O, "Example"], [CN, "roll.example.com"]] });
  var raDecoy = await mkCert({ signer: raDKp, subjectKp: raDKp, issuerName: ROOT_DN, subjectName: ROLL_DN, extensions: caExts() });
  var bm14 = await pki.path.build(raLeaf, { candidates: [ra2, raDecoy, ra].concat(rootNamed), trustAnchors: [root], time: T, maxCandidatesConsidered: 20 });
  check("BM-14 an issuer constrained to no intermediates still completes a path through its own rollover",
    bm14.valid === true && bm14.path.length === 3 &&
    Buffer.from(bm14.path[0].subjectPublicKeyInfo.bytes).equals(raKp.spki));

  // BM-15: the constraint outranks the other hints rather than competing with them. Here the candidate that
  // cannot complete the path is the one the key identifier and the anchor's own name both point at, and the
  // candidate that can needs one more certificate above it. It is still tried second.
  var eaKp = await freshKeys(), ebKp = await freshKeys(), ecKp = await freshKeys(), eLeafKp = await freshKeys();
  var MID_DN = [[C, "US"], [O, "Example"], [OU, "Mid"], [CN, "Mid CA"]];
  var UP_DN = [[C, "US"], [O, "Example"], [OU, "Up"], [CN, "Upper CA"]];
  var KID = Buffer.from("0102030405060708090a0b0c0d0e0f1011121314", "hex");
  // The certificate the hints favor: anchor-adjacent, and named by the child's authority key identifier.
  var eBad = await mkCert({ signer: rootKp, subjectKp: eaKp, issuerName: ROOT_DN, subjectName: MID_DN, extensions: [bcExtPathLen(0), kuExt([KU_KEY_CERT_SIGN]), skiExt(KID)] });
  // The certificate that can complete it: one more certificate above, and neither hint points at it.
  var eUpper = await mkCert({ signer: rootKp, subjectKp: ecKp, issuerName: ROOT_DN, subjectName: UP_DN, extensions: caExts() });
  var eGood = await mkCert({ signer: ecKp, subjectKp: ebKp, issuerName: UP_DN, subjectName: MID_DN, extensions: caExts() });
  var eInter = await mkCert({ signer: ebKp, subjectKp: eaKp, issuerName: MID_DN, subjectName: [[C, "US"], [O, "Example"], [OU, "Low"], [CN, "Low CA"]], extensions: caExts([akiExt(KID)]) });
  var eLeaf = await mkCert({ signer: eaKp, subjectKp: eLeafKp, issuerName: [[C, "US"], [O, "Example"], [OU, "Low"], [CN, "Low CA"]], subjectName: [[C, "US"], [O, "Example"], [OU, "Low"], [CN, "low.example.com"]] });
  var bm15 = await pki.path.build(eLeaf, { candidates: [eInter, eBad, eGood, eUpper].concat(rootNamed), trustAnchors: [root], time: T, maxCandidatesConsidered: 6 });
  check("BM-15 a candidate that cannot cover the path is tried after one that can, whatever the other hints say",
    bm15.valid === true && bm15.path.length === 4 &&
    Buffer.from(bm15.path[0].subjectPublicKeyInfo.bytes).equals(ecKp.spki));

  // BM-16: the shared-prefix rank is the weaker signal and stays under an exact match on the anchor's own
  // name, however long that name is. A name of many relative names would otherwise let a candidate that
  // merely leads with the anchor's name outrank the certificate the anchor actually issued.
  var LONG_ROOT = [];
  for (var q = 0; q < 24; q++) LONG_ROOT.push([OU, "Level " + q]);
  var LONG_CHILD = LONG_ROOT.concat([[CN, "Deep CA"]]);
  var lrKp = await freshKeys(), laKp = await freshKeys(), lbKp = await freshKeys(), lLeafKp = await freshKeys();
  var LEAF_ISSUER = [[C, "US"], [O, "Example"], [CN, "Issuing CA"]];
  var longRoot = await mkCert({ signer: lrKp, subjectKp: lrKp, issuerName: LONG_ROOT, subjectName: LONG_ROOT, extensions: caExts() });
  var exact = await mkCert({ signer: lrKp, subjectKp: laKp, issuerName: LONG_ROOT, subjectName: LEAF_ISSUER, extensions: caExts() });
  var deepKp = await freshKeys();
  var deep = await mkCert({ signer: deepKp, subjectKp: lbKp, issuerName: LONG_CHILD, subjectName: LEAF_ISSUER, extensions: caExts() });
  var longLeaf = await mkCert({ signer: laKp, subjectKp: lLeafKp, issuerName: LEAF_ISSUER, subjectName: [[C, "US"], [O, "Example"], [CN, "long.example.com"]] });
  var deepFill = [];
  for (var df = 0; df < 6; df++) {
    var dfKp = await freshKeys(), dfSub = await freshKeys();
    deepFill.push(await mkCert({ signer: dfKp, subjectKp: dfSub, issuerName: [[C, "FR"], [O, "Filler " + df], [CN, "Filler CA " + df]], subjectName: LONG_CHILD, extensions: caExts() }));
  }
  var bm16 = await pki.path.build(longLeaf, { candidates: [exact, deep].concat(deepFill), trustAnchors: [longRoot], time: T, maxCandidatesConsidered: 4 });
  check("BM-16 an exact match on the anchor's name outranks a candidate that merely leads with it",
    bm16.valid === true && bm16.path.length === 2 &&
    Buffer.from(bm16.path[0].subjectPublicKeyInfo.bytes).equals(laKp.spki));

  // BM-12: reverse building reads no network, so asking for both is a refusal rather than a silent forward.
  var bm12 = await codeOf(pki.path.build(leaf, { direction: "reverse", candidates: [sales], trustAnchors: [root], time: T, fetchAia: true }));
  check("BM-12 reverse building with fetchAia is refused", bm12 === "path/bad-input");
}

module.exports = { run: run };

if (require.main === module) run().then(function () {}, function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : e); process.exit(1); });
