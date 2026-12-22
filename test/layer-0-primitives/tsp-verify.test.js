// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- the RFC 3161 TSP request/response wrappers and the token verifier that complete
 * the pki.tsp surface (sign + token parsing already ship). Drives the shipped consumer path
 * pki.tsp.request / parseRequest / response / parseResponse / verify. This file covers the
 * request/response layer (build + parse round-trips + the DER DEFAULT-FALSE and status<->token
 * coupling rules); the token-verifier vectors (signature, imprint match, the out-of-path TSA-cert
 * validation, the ESSCertID binding, the critical single-timeStamping EKU, the nonce, and the
 * read-from-verified-eContent desync proof) are exercised alongside real cert-chain fixtures.
 *
 * RED baseline: pki.tsp.request / parseRequest / response / parseResponse are undefined until the
 * module lands, so every vector throws.
 */

var crypto = require("node:crypto");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;
// Named apart from this file's own makeTsa(ext, opts) below, which builds a self-signed TSA with a
// real anchor; this one is the shared helper narrowed to the { cert, key } pki.tsp.sign reads.
var makeTsaSigner = signing.makeTsa;
var b = pki.asn1.build;

var DATA = Buffer.from("the document the timestamp request covers");
function imprint(hashAlgorithm) {
  return { hashAlgorithm: hashAlgorithm, hashedMessage: crypto.createHash(hashAlgorithm).update(DATA).digest() };
}

// ---- request round-trip with every optional present ----
function testRequestRoundTrip() {
  var mi = imprint("sha256");
  var der = pki.tsp.request(mi, { reqPolicy: "1.2.3.4.1", nonce: 0x0102030405060708n, certReq: true });
  check("request returns a DER Buffer", Buffer.isBuffer(der));
  var req = pki.tsp.parseRequest(der);
  check("version is 1", req.version === 1);
  check("messageImprint hash round-trips", Buffer.compare(req.messageImprint.hashedMessage, mi.hashedMessage) === 0);
  check("reqPolicy round-trips", req.reqPolicy === "1.2.3.4.1");
  check("nonce lossless (BigInt + hex)", req.nonce === 0x0102030405060708n && req.nonceHex === "0102030405060708");
  check("certReq true round-trips", req.certReq === true);
  // the schema-namespace parser (pki.schema.tsp.parseRequest) is the same decoder the pki.tsp
  // delegate wraps -- exercise it directly so both public paths are covered.
  var schemaReq = pki.schema.tsp.parseRequest(der);
  check("pki.schema.tsp.parseRequest agrees", schemaReq.nonce === req.nonce && schemaReq.certReq === true);
  // the built DER is byte-stable (a second build of the same inputs is identical).
  check("request DER is byte-stable", Buffer.compare(pki.tsp.request(mi, { reqPolicy: "1.2.3.4.1", nonce: 0x0102030405060708n, certReq: true }), der) === 0);
}

// ---- minimal request -- DEFAULT FALSE certReq is OMITTED, optionals absent ----
function testRequestMinimal() {
  var der = pki.tsp.request(imprint("sha256"));
  var req = pki.tsp.parseRequest(der);
  check("certReq defaults false", req.certReq === false);
  check("nonce absent -> null", req.nonce === null);
  check("reqPolicy absent -> null", req.reqPolicy === null);
  // certReq DEFAULT FALSE must not be encoded: no BOOLEAN (tag 0x01) in the request body.
  check("DEFAULT-FALSE certReq omitted from the DER", der.indexOf(0x01, 2) === -1 || der.indexOf(Buffer.from([0x01, 0x01, 0x00])) === -1);
}

// ---- response round-trip (granted) wraps a real token ----
async function testResponseGranted() {
  var token = await pki.tsp.sign(imprint("sha256"), makeTsaSigner("ec-p256"), { policy: "1.2.3", serialNumber: 1, genTime: new Date("2027-01-01T00:00:00Z") });
  var der = pki.tsp.response(token, {});
  check("response returns a DER Buffer", Buffer.isBuffer(der));
  var resp = pki.tsp.parseResponse(der);
  check("status granted (0)", resp.status === 0);
  check("timeStampToken present + decoded", resp.timeStampToken && resp.timeStampToken.tstInfo.genTime instanceof Date);
  check("token genTime round-trips", resp.timeStampToken.tstInfo.genTime.toISOString() === "2027-01-01T00:00:00.000Z");
}

// ---- response rejection carries a PKIStatusInfo, no token ----
function testResponseRejection() {
  var der = pki.tsp.response(null, { status: 2, failInfo: ["badAlg"] });
  var resp = pki.tsp.parseResponse(der);
  check("status rejection (2)", resp.status === 2);
  check("failInfo decoded", resp.failInfo && resp.failInfo.bits.indexOf("badAlg") !== -1);
  check("no token on rejection", resp.timeStampToken === null);
}

// ---- a request encoding an explicit certReq FALSE is non-DER (DEFAULT must be omitted) ----
function testCertReqExplicitFalseRejected() {
  // hand-build a TimeStampReq whose certReq BOOLEAN FALSE is explicitly present.
  var mi = imprint("sha256");
  var reqDer = b.sequence([
    b.integer(1n),
    b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(mi.hashedMessage)]),
    b.boolean(false),   // certReq DEFAULT FALSE encoded explicitly -- non-canonical
  ]);
  rejectsSync("explicit certReq FALSE", function () { return pki.tsp.parseRequest(reqDer); }, "tsp/bad-request");
}

// ---- strict DER -- a non-minimal / trailing-byte request is refused ----
function testStrictDer() {
  var mi = imprint("sha256");
  var good = pki.tsp.request(mi);
  var trailing = Buffer.concat([good, Buffer.from([0x00])]);
  rejectsSync("trailing byte after TimeStampReq", function () { return pki.tsp.parseRequest(trailing); }, "tsp/bad-der");
}

// ---- the response orchestrator still routes a TimeStampResp to schema.tsp ----
async function testOrchestratorRouting() {
  var token = await pki.tsp.sign(imprint("sha256"), makeTsaSigner("ec-p256"), { policy: "1.2.3", serialNumber: 2 });
  var der = pki.tsp.response(token, {});
  // pki.schema.parse detects + routes; a TimeStampResp yields the tsp result (a tsp-specific
  // timeStampToken shape), proving it routed to schema.tsp and was not mis-detected.
  var routed = pki.schema.parse(der);
  check("TimeStampResp routes to the tsp parser", routed && routed.status === 0 && routed.timeStampToken && routed.timeStampToken.tstInfo.genTime instanceof Date);
}

function rejectsSync(label, fn, code) {
  var e = null;
  try { fn(); } catch (err) { e = err; }
  check(label + " throws", e !== null);
  check(label + " code=" + code, e && e.code === code);
}
async function rejects(label, fn, code) {
  var e = null;
  try { await fn(); } catch (err) { e = err; }
  check(label + " throws", e !== null);
  check(label + " code=" + code, e && e.code === code);
}

// ---- verifier fixtures: a REAL self-signed TSA cert (makeSigner's dummy signature would not
// pass path.validate). Modeled on path-validate.test.js's cert builders, self-contained here. ----
var TS_EKU = pki.oid.byName("timeStamping");
var CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";   // a non-timeStamping purpose (dotted is fine in a test)
function extDer(oidStr, critical, valueDer) {
  var ch = [b.oid(oidStr)];
  if (critical) ch.push(b.boolean(true));
  ch.push(b.octetString(valueDer));
  return b.sequence(ch);
}
function ekuExt(purposeOids, critical) { return extDer(pki.oid.byName("extKeyUsage"), critical, b.sequence(purposeOids.map(function (o) { return b.oid(o); }))); }
function certName(cn) { return b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8(cn)])])]); }

// makeTsa(ext, opts) -> { cert (DER), key (PKCS#8 DER), anchor } for a self-signed TSA with a REAL
// signature. `ext` is a single Extension DER or an array of them. opts: keyType ("ec"|"ed25519"),
// notBefore/notAfter (Date), name, serial.
function makeTsa(ext, opts) {
  opts = opts || {};
  var kp, algId, signFn;
  if (opts.keyType === "ed25519") {
    kp = crypto.generateKeyPairSync("ed25519");
    algId = b.sequence([b.oid(pki.oid.byName("Ed25519"))]);
    signFn = function (tbs) { return crypto.sign(null, tbs, kp.privateKey); };
  } else {
    kp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    algId = b.sequence([b.oid(pki.oid.byName("ecdsaWithSHA256"))]);
    signFn = function (tbs) { return crypto.sign("sha256", tbs, { key: kp.privateKey, dsaEncoding: "der" }); };
  }
  var name = opts.name || "TSA";
  var tbsCh = [
    b.contextConstructed(0, b.integer(2n)),   // version [0] EXPLICIT v3
    b.integer(BigInt(opts.serial == null ? 1 : opts.serial)),
    algId,
    certName(name),
    b.sequence([b.utcTime(opts.notBefore || new Date("2020-01-01T00:00:00Z")), b.utcTime(opts.notAfter || new Date("2035-01-01T00:00:00Z"))]),
    certName(name),
    b.raw(kp.publicKey.export({ format: "der", type: "spki" })),
  ];
  var extList = Array.isArray(ext) ? ext : (ext ? [ext] : []);
  if (extList.length) tbsCh.push(b.contextConstructed(3, b.sequence(extList)));
  var tbs = b.sequence(tbsCh);
  var cert = b.sequence([tbs, algId, b.bitString(signFn(tbs), 0)]);
  var parsed = pki.schema.x509.parse(cert);
  return {
    cert: cert, key: kp.privateKey.export({ format: "der", type: "pkcs8" }),
    anchor: { name: parsed.subject, publicKey: parsed.subjectPublicKeyInfo.bytes, algorithm: parsed.subjectPublicKeyInfo.algorithm.oid },
  };
}

var GENTIME = new Date("2027-01-01T00:00:00Z");
// The verifier is tested on tokens minted RAW (a TSTInfo built here, signed through pki.cms.sign
// with the ESSCertIDv2 binding), so a TSA certificate pki.tsp.sign refuses under RFC 3161
// sec. 2.3 still yields the token these vectors need the verifier to judge for itself.
function signToken(tsa, extra) {
  var o = Object.assign({ policy: "1.2.3.4.1", serialNumber: 7, genTime: GENTIME }, extra || {});
  var im = imprint("sha256");
  var fields = [b.integer(1n), b.oid(o.policy),
    b.sequence([b.sequence([b.oid(pki.oid.byName("sha256"))]), b.octetString(im.hashedMessage)]),
    b.integer(BigInt(o.serialNumber)), b.generalizedTime(o.genTime)];
  if (o.nonce != null) fields.push(b.integer(BigInt(o.nonce)));
  var tstInfo = b.sequence(fields);
  var certHash = crypto.createHash("sha256").update(tsa.cert).digest();
  var signingCertV2 = b.sequence([b.sequence([b.sequence([b.octetString(certHash)])])]);
  return pki.cms.sign(tstInfo, { cert: tsa.cert, key: tsa.key },
    { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [signingCertV2] }] });
}

// ---- accept with anchor, accept without anchor, precomputed imprint ----
async function testVerifyAccept() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));   // critical, exclusive id-kp-timeStamping
  var token = await signToken(tsa);
  var res = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor });
  check("valid with trust anchor", res.valid === true);
  // The anchors are taken when verify is called. An anchor tuple built with another key and given the
  // TSA's key while the signature check is pending does not anchor the TSA.
  var otherKey = Buffer.from(makeTsa(ekuExt([TS_EKU], true)).anchor.publicKey);
  var tsaKey = Buffer.from(tsa.anchor.publicKey);
  var swapTuple = { name: tsa.anchor.name, publicKey: Buffer.from(otherKey), algorithm: tsa.anchor.algorithm };
  var swapPending = pki.tsp.verify(token, DATA, { trustAnchors: swapTuple });
  tsaKey.copy(swapTuple.publicKey);
  var swapRes = await swapPending;
  check("an anchor tuple given the TSA's key after verify was called does not anchor the TSA", swapRes.trusted === false);
  var swapList = [{ name: tsa.anchor.name, publicKey: Buffer.from(otherKey), algorithm: tsa.anchor.algorithm }];
  var swapListPending = pki.tsp.verify(token, DATA, { trustAnchors: swapList });
  swapList[0] = tsa.anchor;
  check("an anchor list entry replaced after verify was called does not anchor the TSA", (await swapListPending).trusted === false);
  var anchorCertBytes = Buffer.from(tsa.cert);
  var zeroPending = pki.tsp.verify(token, DATA, { trustAnchors: [anchorCertBytes] });
  anchorCertBytes.fill(0);
  check("anchor certificate bytes overwritten after verify was called still anchor the TSA", (await zeroPending).trusted === true);
  // The verdict ends the prototype lookup for `then` on itself, so resolving it does not hand an
  // inherited accessor the verdict as a receiver. verdict-shield.test.js drives that behavior.
  check("the tsp verdict owns then", Object.prototype.hasOwnProperty.call(res, "then") && res.then === undefined);
  check("genTime from verified eContent", res.genTime instanceof Date && res.genTime.toISOString() === "2027-01-01T00:00:00.000Z");
  check("serialNumber surfaced (lossless)", res.serialNumber === 7n);
  check("policy surfaced", res.policy === "1.2.3.4.1");
  var res6 = await pki.tsp.verify(token, DATA, {});
  check("valid without anchor; TSA cert surfaced for the caller to anchor", res6.valid === true && res6.signer && Buffer.isBuffer(res6.signer.cert));

  // `valid` says the token's signature and its structural bindings hold. Whether the TSA is one this
  // caller trusts is a SECOND question, and the whole out-of-path validation that answers it runs
  // only when an anchor is supplied -- so a single boolean collapsed the two, and an archived
  // verdict could not be re-read years later to tell whether the timestamp authority was ever
  // trusted. `trusted` answers it definitely either way, the same shape pki.cms.verify returns.
  check("a token anchored to its TSA's root reports trusted", res.trusted === true);
  check("a token verified with no anchor reports trusted false -- a definite answer, not a missing one",
    res6.trusted === false && res6.valid === true);

  // `revocationChecked` is the THIRD question, for the same reason. The path validator runs its
  // revocation step only when a revocationChecker is supplied, so `trusted:true` alone reads the
  // same whether the TSA was established un-revoked or revocation was never consulted -- and the
  // latter is the default. It carries pki.path.validate's own four states rather than a boolean,
  // so "checked, good" stays distinguishable from "could not check, and you waived it".
  check("trusted with no revocationChecker reports revocationChecked false",
    res.trusted === true && res.revocationChecked === false);
  check("no anchor at all reports revocationChecked false", res6.revocationChecked === false);
  var goodChecker = { check: function () { return Promise.resolve({ status: "good" }); } };
  var revRes = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, revocationChecker: goodChecker });
  check("a revocationChecker that establishes the TSA reports revocationChecked determined",
    revRes.valid === true && revRes.trusted === true && revRes.revocationChecked === "determined");
  // A REFUSAL reports what the path established too. The case that matters is a TSA the checker
  // answered `revoked` for: that path DID check revocation and rejected on the answer, so a verdict
  // claiming nothing was checked would misdescribe the very reason the token was refused -- and it
  // is the archived-verdict question the field exists to answer.
  var revokedChecker = { check: function () { return Promise.resolve({ status: "revoked" }); } };
  var revokedRes = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, revocationChecker: revokedChecker });
  check("a TSA established REVOKED is untrusted", revokedRes.trusted === false && revokedRes.code === "tsp/untrusted-tsa");
  check("...and the refusal still reports that revocation WAS checked, not that it was not",
    revokedRes.revocationChecked === "determined");

  // Backtracking tries several chains for the same TSA certificate. A checker that answers for the
  // first candidate and then refuses to answer must not let the later, less-established attempt
  // erase the earlier one: what the verdict reports is the most any candidate established, not
  // whichever ran last. Driven through a checker whose answer changes between calls.
  // With several candidate chains the verb makes several validation attempts, and the refusal must
  // still report an established state rather than the `false` that means "nothing ran". A second
  // self-signed certificate carrying the SAME subject as the TSA is an issuer candidate for it, so
  // the chain builder enumerates more than one path; the premise is asserted rather than assumed.
  //
  // What this does NOT reach is an earlier attempt establishing strictly MORE than the last one:
  // pki.path.validate already takes the weakest outcome across the certificates within one path,
  // and the longest chain is attempted first, so with these fixtures every attempt reports the same
  // or less. The keep-the-strongest rule across attempts is therefore defensive here -- it exists
  // because the two loops (candidate chains, and the two endpoints of a fractional genTime) both
  // produce results that must not overwrite each other, and every result now reaches the
  // accumulator through one function so none can bypass it.
  var decoyIssuer = makeTsa(ekuExt([TS_EKU], true), { serial: 0x9d, name: "TSA" });
  var callN = 0;
  var fadingChecker = { check: function () { callN++; return Promise.resolve(callN === 1 ? { status: "revoked" } : { status: "unknown" }); } };
  var fadeRes = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, revocationChecker: fadingChecker, certs: [decoyIssuer.cert] });
  check("the multi-candidate premise holds: more than one attempt consulted the checker", callN > 1);
  check("a multi-candidate refusal reports an established state, never the false that means nothing ran",
    fadeRes.trusted === false && fadeRes.revocationChecked !== false);

  // An UNDETERMINED status fails the path rather than passing quietly, and there is no option to
  // waive it: this verb does not forward softFail, so "the responder could not be reached" cannot
  // become a trusted timestamp.
  var unknownChecker = { check: function () { return Promise.resolve({ status: "unknown" }); } };
  var unknownRes = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, revocationChecker: unknownChecker });
  check("an undetermined revocation status leaves the TSA untrusted, not trusted-unchecked",
    unknownRes.trusted === false && unknownRes.revocationChecked === "undetermined");
  var softFailCode = await (async function () {
    try { await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, revocationChecker: unknownChecker, softFail: true }); return null; }
    catch (e) { return e && e.code; }
  })();
  check("softFail is not an option here -- an undetermined status cannot be waived into trust",
    softFailCode === "tsp/bad-input");
  // The anchor's own constraints travel with the verdict rather than being computed and discarded.
  check("anchorConstraints is carried from the path result", "anchorConstraints" in res);
  var otherAnchorRes = await (async function () {
    try { return await pki.tsp.verify(token, DATA, { trustAnchors: makeTsa(ekuExt([TS_EKU], true)).anchor }); }
    catch (e) { return { threw: e && e.code }; }
  })();
  check("a token whose TSA does not chain to the supplied anchor is refused, not merely untrusted",
    otherAnchorRes.threw === "tsp/untrusted-tsa" || otherAnchorRes.valid === false);
  // An anchor carrying purpose-scoped trust metadata must be USABLE here. pki.path consults those
  // maps only when a purpose is named, and this verb validates timestamp tokens and nothing else --
  // so the purpose is not a caller choice, and requiring the caller to supply one through a verb
  // that has no such option would make the metadata unreachable rather than enforced.
  var taMeta = Object.assign({}, tsa.anchor, { purposes: { timeStamping: true } });
  check("an anchor whose trust metadata delegates timestamping verifies",
    (await pki.tsp.verify(token, DATA, { trustAnchors: taMeta })).trusted === true);
  // ...and the metadata now REACHES: an anchor not trusted for timestamping is refused, which is
  // the whole point of consulting it.
  var taNotTs = Object.assign({}, tsa.anchor, { purposes: { timeStamping: false } });
  var notTs = await pki.tsp.verify(token, DATA, { trustAnchors: taNotTs });
  check("an anchor NOT delegated for timestamping is refused", notTs.valid === false && notTs.trusted === false);
  // A refusal is a verdict too, so it carries the same shield the accepting one does.
  check("a refusing tsp verdict owns then", Object.prototype.hasOwnProperty.call(notTs, "then") && notTs.then === undefined);
  // ...and the refusal reports WHICH anchor checks ran. This case establishes anchor constraints
  // while establishing nothing about revocation -- no revocationChecker is configured -- so the two
  // fields have to travel independently. Reported together, the constraints went missing here.
  check("...and that refusal still reports the anchor constraints it was refused by",
    notTs.anchorConstraints != null && notTs.revocationChecked === false);
  // A distrustAfter for this purpose likewise applies rather than sitting inert. The fixture TSA's
  // notBefore is 2020-01-01, and the comparison is STRICTLY greater -- a certificate issued ON the
  // distrust date stays trusted -- so the date has to sit before it to distrust anything.
  var taDistrust = Object.assign({}, tsa.anchor, { distrustAfter: { timeStamping: new Date("2019-01-01T00:00:00Z") } });
  check("a timestamping distrust date older than the TSA certificate is refused",
    (await pki.tsp.verify(token, DATA, { trustAnchors: taDistrust })).valid === false);
  check("...and one on the TSA certificate's own notBefore keeps it trusted (the boundary day)",
    (await pki.tsp.verify(token, DATA, { trustAnchors: Object.assign({}, tsa.anchor, { distrustAfter: { timeStamping: new Date("2020-01-01T00:00:00Z") } }) })).trusted === true);

  // Every refusal answers the same question too. An `undefined` on the failure branch is the same
  // "cannot tell what was checked" the field exists to remove.
  var badImprint = await pki.tsp.verify(token, Buffer.alloc(32, 0xee), { trustAnchors: tsa.anchor });
  check("a refused token still answers the trusted question rather than leaving it undefined",
    badImprint.valid === false && badImprint.trusted === false);
  check("a refused token surfaces policyName like the success verdict, not undefined",
    Object.prototype.hasOwnProperty.call(badImprint, "policyName") && badImprint.policyName === res.policyName);

  // This verb spells its anchor option `trustAnchors` (a single anchor tuple, or a non-empty array of
  // them), the same spelling pki.cms.verify and pki.cmp.verify use. The removed singular is refused and
  // named, not silently ignored -- which would leave an unchained TSA certificate under valid: true.
  var singular = await (async function () {
    try { await pki.tsp.verify(token, DATA, { trustAnchor: tsa.anchor }); return "NO-THROW"; }
    catch (e) { return e && e.code; }
  })();
  check("the removed singular trustAnchor spelling is refused here, not silently ignored", singular === "tsp/bad-input");
  check("...and the plural one this verb now defines still works", res.valid === true);
  var res7 = await pki.tsp.verify(token, imprint("sha256"), {});
  check("precomputed imprint matches", res7.valid === true);
}

// ---- nonce echoed and required ----
async function testVerifyNonce() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var withNonce = await signToken(tsa, { nonce: 0x0102030405060708n });
  check("nonce match -> valid", (await pki.tsp.verify(withNonce, DATA, { nonce: 0x0102030405060708n })).valid === true);
  var r7 = await pki.tsp.verify(withNonce, DATA, { nonce: 0xdeadbeefn });
  check("nonce mismatch -> tsp/nonce-mismatch", r7.valid === false && r7.code === "tsp/nonce-mismatch");
  var noNonce = await signToken(tsa);
  var r7b = await pki.tsp.verify(noNonce, DATA, { nonce: 1n });
  check("nonce required but absent -> tsp/nonce-mismatch", r7b.valid === false && r7b.code === "tsp/nonce-mismatch");
}

// ---- algorithm-agnostic signer (the CMS layer carries any signer) ----
async function testVerifyAlgAgnostic() {
  var edTsa = makeTsa(ekuExt([TS_EKU], true), { keyType: "ed25519" });
  var token = await signToken(edTsa);
  check("Ed25519 TSA verifies", (await pki.tsp.verify(token, DATA, { trustAnchors: edTsa.anchor })).valid === true);
}

// ---- message-imprint mismatch ----
async function testVerifyImprintMismatch() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var token = await signToken(tsa);
  var r1 = await pki.tsp.verify(token, Buffer.from("a different document"), {});
  check("imprint mismatch -> tsp/imprint-mismatch", r1.valid === false && r1.code === "tsp/imprint-mismatch");
}

// ---- a CMS SignedData whose eContentType != id-ct-TSTInfo is not a token (throws) ----
async function testVerifyWrongEContentType() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var notAToken = await pki.cms.sign(Buffer.from("plain content"), { cert: tsa.cert, key: tsa.key });   // eContentType id-data
  await rejects("wrong eContentType", function () { return pki.tsp.verify(notAToken, DATA, {}); }, "tsp/wrong-econtent-type");
}

// ---- the RFC 3161 sec. 2.3 critical single-timeStamping EKU gate ----
async function testVerifyEkuGate() {
  var nonCrit = makeTsa(ekuExt([TS_EKU], false));   // present but NOT critical
  var r4 = await pki.tsp.verify(await signToken(nonCrit), DATA, {});
  check("non-critical EKU -> tsp/eku-not-critical", r4.valid === false && r4.code === "tsp/eku-not-critical");
  var extra = makeTsa(ekuExt([TS_EKU, CLIENT_AUTH], true));   // timeStamping + clientAuth
  var r5 = await pki.tsp.verify(await signToken(extra), DATA, {});
  check("extra EKU purpose -> tsp/eku-not-exclusive", r5.valid === false && r5.code === "tsp/eku-not-exclusive");
  var anyEku = makeTsa(ekuExt([pki.oid.byName("anyExtendedKeyUsage")], true));
  var r5any = await pki.tsp.verify(await signToken(anyEku), DATA, {});
  check("anyExtendedKeyUsage -> tsp/eku-not-exclusive", r5any.valid === false && r5any.code === "tsp/eku-not-exclusive");
  var noEku = makeTsa(null);   // extKeyUsage absent
  var r5b = await pki.tsp.verify(await signToken(noEku), DATA, {});
  check("absent EKU -> tsp/bad-eku (RFC 3161 sec. 2.3 requires it present+critical)", r5b.valid === false && r5b.code === "tsp/bad-eku");
}

// ---- genTime outside the TSA cert validity window (path.validate at time=genTime) ----
async function testVerifyExpired() {
  var expired = makeTsa(ekuExt([TS_EKU], true), { notBefore: new Date("2018-01-01T00:00:00Z"), notAfter: new Date("2019-01-01T00:00:00Z") });
  var token = await signToken(expired);   // genTime 2027 is outside 2018..2019
  var r6 = await pki.tsp.verify(token, DATA, { trustAnchors: expired.anchor });
  check("expired TSA at genTime -> tsp/untrusted-tsa", r6.valid === false && r6.code === "tsp/untrusted-tsa");
}

// ---- ESSCertID(V2) binding mismatch (a signed but WRONG certHash) ----
async function testVerifyBinding() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var mi = imprint("sha256");
  var tstInfo = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"),
    b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(mi.hashedMessage)]),
    b.integer(9n), b.generalizedTime(GENTIME)]);
  // a SigningCertificateV2 binding to a bogus (all-zeroes sha256) certHash, signed over the attrs.
  var bogusScv2 = b.sequence([b.sequence([b.sequence([b.octetString(Buffer.alloc(32))])])]);
  var badToken = await pki.cms.sign(tstInfo, { cert: tsa.cert, key: tsa.key },
    { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [bogusScv2] }] });
  var r8 = await pki.tsp.verify(badToken, DATA, {});
  check("ESSCertID binding mismatch -> tsp/cert-binding-mismatch", r8.valid === false && r8.code === "tsp/cert-binding-mismatch");
}

// ---- a well-formed, correctly-bound token whose TSA cert does not chain to the anchor ----
async function testVerifyUntrusted() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var other = makeTsa(ekuExt([TS_EKU], true), { name: "OtherRoot" });   // a different key
  var token = await signToken(tsa);
  var r9 = await pki.tsp.verify(token, DATA, { trustAnchors: other.anchor });
  check("TSA does not chain to the anchor -> tsp/untrusted-tsa", r9.valid === false && r9.code === "tsp/untrusted-tsa");
}

// ---- desync: verify reads from the authenticated eContent, ignoring a mutated parsed object ----
async function testVerifyDesync() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var token = await signToken(tsa, { nonce: 0x11223344n });
  var parsed = pki.schema.tsp.parseToken(token);
  parsed.tstInfo.messageImprint.hashedMessage = Buffer.alloc(32);   // mutate the parsed object
  parsed.tstInfo.nonce = 0x99n;
  // verify takes the TOKEN BYTES and re-decodes TSTInfo from the authenticated eContent, so the
  // mutation to the separate parsed object has no effect on the verdict.
  var res = await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, nonce: 0x11223344n });
  check("verify ignores a mutated parsed object (reads verified eContent)", res.valid === true);
}

// ---- branch coverage: the reachable edges of request/response/verify not hit above ----
async function testTspCoverage() {
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var token = await signToken(tsa);
  // _tokenDer: a PEM-string token (verify path), a Uint8Array token (response path), and the throw.
  var pemTok = pki.schema.tsp.pemEncode(token, "TIMESTAMP TOKEN");
  check("verify accepts a PEM token", (await pki.tsp.verify(pemTok, DATA, {})).valid !== undefined);
  check("response accepts a Uint8Array token", Buffer.isBuffer(pki.tsp.response(new Uint8Array(token), {})));
  rejectsSync("response with a non-DER/PEM token -> tsp/bad-input", function () { return pki.tsp.response(12345, {}); }, "tsp/bad-input");
  // request extensions ([0] IMPLICIT Extensions).
  var reqExt = pki.tsp.request(imprint("sha256"), { extensions: [extDer("1.2.3.4.5", false, Buffer.from([0x05, 0x00]))] });
  check("request with extensions parses", pki.tsp.parseRequest(reqExt).extensions !== null);
  // response statusString (PKIFreeText).
  var rej = pki.tsp.response(null, { status: 2, statusString: "policy not supported", failInfo: ["unacceptedPolicy"] });
  check("response statusString round-trips", pki.tsp.parseResponse(rej).statusString[0] === "policy not supported");
  // verify data config error -> throw tsp/bad-input.
  await rejects("verify with a non-Buffer/imprint data", function () { return pki.tsp.verify(token, 12345, {}); }, "tsp/bad-input");
  // verify reqPolicy match + mismatch (M15).
  check("verify reqPolicy match", (await pki.tsp.verify(token, DATA, { trustAnchors: tsa.anchor, reqPolicy: "1.2.3.4.1" })).valid === true);
  var pm = await pki.tsp.verify(token, DATA, { reqPolicy: "9.9.9" });
  check("verify reqPolicy mismatch -> tsp/policy-mismatch", pm.valid === false && pm.code === "tsp/policy-mismatch");
  // verify with no opts arg (opts defaults) + a bad opts type.
  check("verify with no opts arg completes", (await pki.tsp.verify(token, DATA)).valid !== undefined);
  await rejects("verify bad opts type -> tsp/bad-input", function () { return pki.tsp.verify(token, DATA, Buffer.from([1])); }, "tsp/bad-input");
  // a tampered signature -> cms.verify fails -> tsp/bad-signature verdict.
  var tampered = Buffer.from(token); tampered[tampered.length - 4] ^= 0xff;
  var ts = await pki.tsp.verify(tampered, DATA, {});
  check("tampered signature -> tsp/bad-signature", ts.valid === false && ts.code === "tsp/bad-signature");
  // reqPolicy as a registered OID NAME (the name-resolution arm of the policy comparison).
  var namedTok = await pki.tsp.sign(imprint("sha256"), { cert: tsa.cert, key: tsa.key }, { policy: "sha256", serialNumber: 3, genTime: GENTIME });
  check("verify reqPolicy by name", (await pki.tsp.verify(namedTok, DATA, { reqPolicy: "sha256" })).valid === true);
  // Q2: an unknown imprint hash OID cannot be recomputed -> fail closed, never an assumed match.
  var scv2 = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(tsa.cert).digest())])])]);
  var weirdTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"),
    b.sequence([b.sequence([b.oid("1.2.3.99")]), b.octetString(Buffer.alloc(32))]), b.integer(4n), b.generalizedTime(GENTIME)]);
  var weirdTok = await pki.cms.sign(weirdTst, { cert: tsa.cert, key: tsa.key },
    { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }] });
  var wr = await pki.tsp.verify(weirdTok, DATA, {});
  check("unknown imprint hash -> tsp/unsupported-algorithm (fail closed)", wr.valid === false && wr.code === "tsp/unsupported-algorithm");
  // a precomputed imprint under a DIFFERENT algorithm than the token's -> mismatch.
  var altImprint = { hashAlgorithm: "sha512", hashedMessage: crypto.createHash("sha512").update(DATA).digest() };
  var im2 = await pki.tsp.verify(token, altImprint, {});
  check("precomputed imprint under a different algorithm -> tsp/imprint-mismatch", im2.valid === false && im2.code === "tsp/imprint-mismatch");
  // a critical extKeyUsage whose value is not a decodable SEQUENCE OF KeyPurposeId -> fail closed.
  var badEkuTsa = makeTsa(extDer(pki.oid.byName("extKeyUsage"), true, Buffer.from([0xff, 0x01, 0x00])));
  var be = await pki.tsp.verify(await signToken(badEkuTsa), DATA, {});
  check("malformed critical EKU value -> tsp/bad-eku", be.valid === false && be.code === "tsp/bad-eku");
  // an EKU extnValue that is not decodable DER at all (a truncated TLV) -> the decode catch, fail closed.
  var truncEkuTsa = makeTsa(extDer(pki.oid.byName("extKeyUsage"), true, Buffer.from([0x30, 0x05])));
  check("non-DER EKU value -> tsp/bad-eku", (await pki.tsp.verify(await signToken(truncEkuTsa), DATA, {})).code === "tsp/bad-eku");
  // An EMPTY ExtKeyUsage is malformed: RFC 5280 sec. 4.2.1.12 has at least one KeyPurposeId. It
  // decodes as a SEQUENCE, so a reader that only checks the tag calls it well-formed and reports
  // it as the wrong purpose rather than as a bad extension -- a different code for the same class
  // of fault than every other consumer of this extension gives.
  var emptyEkuTsa = makeTsa(extDer(pki.oid.byName("extKeyUsage"), true, Buffer.from([0x30, 0x00])));
  check("empty EKU value -> tsp/bad-eku, not a purpose complaint",
    (await pki.tsp.verify(await signToken(emptyEkuTsa), DATA, {})).code === "tsp/bad-eku");
  // a keyUsage extension whose value is not a decodable BIT STRING -> the keyUsage decode catch.
  var badKuTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), false, Buffer.from([0x03, 0x05]))]);
  check("malformed keyUsage value -> tsp/bad-key-usage", (await pki.tsp.verify(await signToken(badKuTsa), DATA, {})).code === "tsp/bad-key-usage");
  // an ESSCertID(V2) using an unsupported hash algorithm cannot be recomputed -> fail closed.
  var goodImprint = b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]);
  var tst371 = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(5n), b.generalizedTime(GENTIME)]);
  var badHashScv2 = b.sequence([b.sequence([b.sequence([b.sequence([b.oid("1.2.3.99")]), b.octetString(Buffer.alloc(32))])])]);
  var tok371 = await pki.cms.sign(tst371, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [badHashScv2] }] });
  var r371 = await pki.tsp.verify(tok371, DATA, {});
  check("unsupported ESSCertID hash -> tsp/unsupported-algorithm", r371.valid === false && r371.code === "tsp/unsupported-algorithm");
  // a token whose messageImprint hashedMessage is not a full-length digest (empty here) must not
  // verify, even against a matching empty precomputed imprint -- an empty value is not a SHA-256 hash.
  var emptyMi = b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(Buffer.alloc(0))]);
  var emptyTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), emptyMi, b.integer(41n), b.generalizedTime(GENTIME)]);
  var emptyTok = await pki.cms.sign(emptyTst, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }] });
  check("empty token imprint + matching empty precomputed imprint -> tsp/imprint-length, the fault " +
    "being the length rather than the bytes covered (RFC 3161 sec. 2.4.2)",
  (await pki.tsp.verify(emptyTok, { hashAlgorithm: "sha256", hashedMessage: Buffer.alloc(0) }, {})).code === "tsp/imprint-length");
  // a caller precomputed imprint of the wrong length for its algorithm is a config error -> throw.
  await rejects("precomputed imprint wrong length -> tsp/bad-input", function () { return pki.tsp.verify(token, { hashAlgorithm: "sha256", hashedMessage: Buffer.alloc(16) }, {}); }, "tsp/bad-input");
  // a cert-less token (the TSA omits its certificate when certReq was false) fails without the cert,
  // and verifies when the caller supplies it out-of-band via opts.certs (RFC 3161 -- cert optional).
  var certlessTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(51n), b.generalizedTime(GENTIME)]);
  var certlessTok = await pki.cms.sign(certlessTst, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", certificates: false, additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }] });
  check("cert-less token without opts.certs -> tsp/bad-signature", (await pki.tsp.verify(certlessTok, DATA, {})).code === "tsp/bad-signature");
  check("cert-less token with out-of-band opts.certs verifies", (await pki.tsp.verify(certlessTok, DATA, { certs: [tsa.cert] })).valid === true);
  // Each certificate's bytes are copied before the next slot is read: an accessor at certs[1] that
  // zeroes the bytes of certs[0] leaves certs[0] supplying the TSA certificate as passed.
  var certsSlotZero = Buffer.from(tsa.cert);
  var certsAccessorList = [certsSlotZero];
  var unrelatedCert = makeTsa(ekuExt([TS_EKU], true)).cert;
  Object.defineProperty(certsAccessorList, 1, { enumerable: true, configurable: true,
    get: function () { certsSlotZero.fill(0); return unrelatedCert; } });
  var certsAccessorRes;
  try { certsAccessorRes = await pki.tsp.verify(certlessTok, DATA, { certs: certsAccessorList }); }
  catch (e) { certsAccessorRes = { valid: e.code || e.constructor.name }; }
  check("an accessor at opts.certs[1] that zeroes the bytes of opts.certs[0] leaves the token verifying (" +
    (certsAccessorRes.code || certsAccessorRes.valid) + ")", certsAccessorRes.valid === true);
  await rejects("opts.certs not an array -> tsp/bad-input", function () { return pki.tsp.verify(certlessTok, DATA, { certs: tsa.cert }); }, "tsp/bad-input");
  await rejects("opts.certs with a non-Buffer element -> tsp/bad-input (never silently dropped)", function () { return pki.tsp.verify(certlessTok, DATA, { certs: [42] }); }, "tsp/bad-input");
  // Each opts.certs and opts.trustAnchors entry is size-checked, copied and parsed before the next
  // slot is read, so a malformed or oversized first entry is refused before a later one is copied.
  function tspCountingList(first) {
    var reads = { n: 0 }, list = [first];
    for (var si = 1; si <= 4; si++) {
      Object.defineProperty(list, si, { enumerable: true, configurable: true,
        get: function () { reads.n += 1; return Buffer.alloc(1024 * 1024); } });
    }
    return { list: list, reads: reads };
  }
  async function tspOutcome(p) {
    try { var r = await p; return { code: r.valid === true ? "VALID" : r.code, message: String(r.reason) }; }
    catch (e) { return { code: e.code || e.constructor.name, message: String(e.message) }; }
  }
  var malformedCert = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]);
  var tcMal = tspCountingList(malformedCert);
  var tcMalRes = await tspOutcome(pki.tsp.verify(certlessTok, DATA, { certs: tcMal.list }));
  check("a malformed opts.certs[0] is refused before opts.certs[1] is read (" + tcMalRes.code + ", " + tcMal.reads.n + " later reads)",
    tcMalRes.code === "tsp/bad-input" && tcMal.reads.n === 0);
  var tcBig = tspCountingList(new Uint8Array(pki.C.LIMITS.DER_MAX_BYTES + 1));
  var tcBigRes = await tspOutcome(pki.tsp.verify(certlessTok, DATA, { certs: tcBig.list }));
  check("an oversized opts.certs[0] is refused on its size before opts.certs[1] is read (" + tcBigRes.code + ", " + tcBig.reads.n + " later reads)",
    tcBigRes.code === "tsp/bad-input" && tcBigRes.message.indexOf("byte cap") !== -1 && tcBig.reads.n === 0);
  var taMal = tspCountingList(malformedCert);
  var taMalRes = await tspOutcome(pki.tsp.verify(certlessTok, DATA, { certs: [tsa.cert], trustAnchors: taMal.list }));
  check("a malformed opts.trustAnchors[0] is refused before opts.trustAnchors[1] is read (" + taMalRes.code + ", " + taMal.reads.n + " later reads)",
    taMalRes.code === "tsp/untrusted-tsa" && taMal.reads.n === 0);
  var taBig = tspCountingList(new Uint8Array(pki.C.LIMITS.DER_MAX_BYTES + 1));
  var taBigRes = await tspOutcome(pki.tsp.verify(certlessTok, DATA, { certs: [tsa.cert], trustAnchors: taBig.list }));
  check("an oversized opts.trustAnchors[0] is refused on its size before opts.trustAnchors[1] is read (" + taBigRes.code + ", " + taBig.reads.n + " later reads)",
    taBigRes.code === "tsp/untrusted-tsa" && taBigRes.message.indexOf("byte cap") !== -1 && taBig.reads.n === 0);
  // a token carrying BOTH the legacy SigningCertificate (SHA-1) and the RFC 5816 SigningCertificateV2
  // (SHA-2) attributes must bind via the SHA-2 attribute -- the SHA-1 one sorts first but is refused.
  var v1scv = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha1").update(tsa.cert).digest())])])]);
  var dualTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(52n), b.generalizedTime(GENTIME)]);
  var dualTok = await pki.cms.sign(dualTst, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificate", values: [v1scv] }, { type: "signingCertificateV2", values: [scv2] }] });
  check("token with SigningCertificate (SHA-1) + V2 (SHA-2) -> prefers V2 -> verifies", (await pki.tsp.verify(dualTok, DATA, {})).valid === true);
  // a sub-millisecond genTime minted just after the TSA cert's notAfter must NOT validate: the path
  // time is the ceil of genTime, not the floor (else the token slips inside the expired window).
  var expTsa = makeTsa(ekuExt([TS_EKU], true), { notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2027-01-01T12:00:00Z") });
  var expScv2 = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(expTsa.cert).digest())])])]);
  var gtRaw = Buffer.concat([Buffer.from([0x18, 0x14]), Buffer.from("20270101120000.0001Z", "latin1")]);   // genTime 0.1ms past notAfter
  var fracTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(53n), gtRaw]);
  var fracTok = await pki.cms.sign(fracTst, { cert: expTsa.cert, key: expTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [expScv2] }] });
  check("sub-ms genTime just past cert expiry -> tsp/untrusted-tsa (ceil not floor)", (await pki.tsp.verify(fracTok, DATA, { trustAnchors: expTsa.anchor })).code === "tsp/untrusted-tsa");
  // symmetric boundary: a sub-ms genTime just BEFORE the cert's notBefore must not validate either --
  // the ceil rounding must not lift it into the window. notBefore 2027-01-01T12:00:00Z; genTime .9999s.
  var nbTsa = makeTsa(ekuExt([TS_EKU], true), { notBefore: new Date("2027-01-01T12:00:00Z"), notAfter: new Date("2035-01-01T00:00:00Z") });
  var nbScv2 = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(nbTsa.cert).digest())])])]);
  var nbRaw = Buffer.concat([Buffer.from([0x18, 0x14]), Buffer.from("20270101115959.9999Z", "latin1")]);   // 0.1ms before notBefore
  var nbTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(56n), nbRaw]);
  var nbTok = await pki.cms.sign(nbTst, { cert: nbTsa.cert, key: nbTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [nbScv2] }] });
  check("sub-ms genTime just before cert notBefore -> tsp/untrusted-tsa", (await pki.tsp.verify(nbTok, DATA, { trustAnchors: nbTsa.anchor })).code === "tsp/untrusted-tsa");
  // a v1-only SigningCertificate (SHA-1) binding falls back to the legacy attribute and is refused as
  // a collision-weak identity pin (the SHA-2-only binding, round-tripped from the v2 preference).
  var v1OnlyTst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(54n), b.generalizedTime(GENTIME)]);
  var v1OnlyTok = await pki.cms.sign(v1OnlyTst, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificate", values: [v1scv] }] });
  // The refusal is what this vector always asserted and it is unchanged; the CODE now says what the
  // comment above it already said. Nothing is unsupported here: a v1 ESSCertID omits the hashAlgorithm
  // field because the type fixes it at SHA-1, so the algorithm is known and the binding is weak.
  check("v1-only SigningCertificate (SHA-1) binding -> tsp/weak-digest", (await pki.tsp.verify(v1OnlyTok, DATA, {})).code === "tsp/weak-digest");
  // a genTime fraction that IS representable in milliseconds (.5) is not sub-millisecond, so no ceil
  // is applied and a token well within validity verifies normally.
  var gt5 = Buffer.concat([Buffer.from([0x18, 17]), Buffer.from("20270101000000.5Z", "latin1")]);
  var frac5Tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), goodImprint, b.integer(55n), gt5]);
  var frac5Tok = await pki.cms.sign(frac5Tst, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }] });
  check("millisecond-representable genTime fraction (.5) -> no ceil, verifies", (await pki.tsp.verify(frac5Tok, DATA, { trustAnchors: tsa.anchor })).valid === true);
  // response: failInfo goes with any status that carries no token, and an unknown PKIFailureInfo name fails closed.
  check("response failInfo on a tokenless status round-trips",
    [2, 3, 4, 5].every(function (st) { return pki.tsp.parseResponse(pki.tsp.response(null, { status: st, failInfo: ["badAlg"] })).failInfo.bits[0] === "badAlg"; }));
  rejectsSync("response failInfo on a granted status -> tsp/unexpected-failinfo", function () { return pki.tsp.response(Buffer.from([0x30, 0x00]), { status: 0, failInfo: ["badAlg"] }); }, "tsp/unexpected-failinfo");
  rejectsSync("response unknown failInfo name -> tsp/bad-input", function () { return pki.tsp.response(null, { status: 2, failInfo: ["notARealBit"] }); }, "tsp/bad-input");
  // verify accepts raw data as a Uint8Array (hashed under the imprint algorithm).
  check("verify hashes Uint8Array data", (await pki.tsp.verify(token, new Uint8Array(DATA), {})).valid !== undefined);
}

// ---- builder + input-validation branch coverage: reachable config-time throws, output forms,
// and the fail-closed binding rejects (a signed-but-malformed / empty ESS SigningCertificateV2) ----
async function testBuilderCoverage() {
  var mi = imprint("sha256");
  var tsa = makeTsa(ekuExt([TS_EKU], true));
  var token = await pki.tsp.sign(mi, makeTsaSigner("ec-p256"), { policy: "1.2.3", serialNumber: 10 });
  // request: PEM output + the config-time input validations.
  check("request pem:true -> PEM string", typeof pki.tsp.request(mi, { pem: true }) === "string");
  rejectsSync("request bad opts type -> tsp/bad-input", function () { return pki.tsp.request(mi, Buffer.from([1])); }, "tsp/bad-input");
  rejectsSync("request with no messageImprint -> tsp/unsupported-algorithm", function () { return pki.tsp.request(); }, "tsp/unsupported-algorithm");
  rejectsSync("request certReq non-boolean -> tsp/bad-input", function () { return pki.tsp.request(mi, { certReq: "yes" }); }, "tsp/bad-input");
  rejectsSync("request extensions not an array -> tsp/bad-input", function () { return pki.tsp.request(mi, { extensions: "x" }); }, "tsp/bad-input");
  rejectsSync("request extensions with a non-buffer element -> tsp/bad-input", function () { return pki.tsp.request(mi, { extensions: [123] }); }, "tsp/bad-input");
  rejectsSync("request bad imprint hash -> tsp/unsupported-algorithm", function () { return pki.tsp.request({ hashAlgorithm: "md5", hashedMessage: Buffer.alloc(16) }); }, "tsp/unsupported-algorithm");
  rejectsSync("request non-Buffer hashedMessage -> tsp/bad-input", function () { return pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: "x" }); }, "tsp/bad-input");
  rejectsSync("request imprint length mismatch -> tsp/bad-input", function () { return pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: Buffer.alloc(31) }); }, "tsp/bad-input");
  var extBuf = b.sequence([b.oid("1.2.3.4"), b.octetString(Buffer.from([0x05, 0x00]))]);
  check("request with a valid extension buffer round-trips", pki.tsp.parseRequest(pki.tsp.request(mi, { extensions: [extBuf] })).extensions !== null);
  // response: PEM output, statusString as an ARRAY, and the _tokenDer coercion forms.
  rejectsSync("response bad opts type -> tsp/bad-input", function () { return pki.tsp.response(token, Buffer.from([1])); }, "tsp/bad-input");
  check("response with no opts arg builds a granted response", Buffer.isBuffer(pki.tsp.response(token)));
  check("response pem:true -> PEM string", typeof pki.tsp.response(token, { pem: true }) === "string");
  check("response statusString array round-trips", pki.tsp.parseResponse(pki.tsp.response(null, { status: 2, statusString: ["a", "b"], failInfo: ["badAlg"] })).statusString.length === 2);
  rejectsSync("response empty statusString array -> tsp/bad-input (PKIFreeText SIZE 1..MAX)", function () { return pki.tsp.response(null, { status: 2, statusString: [], failInfo: ["badAlg"] }); }, "tsp/bad-input");
  check("response accepts a Uint8Array token", Buffer.isBuffer(pki.tsp.response(new Uint8Array(token), {})));
  var pemToken = await pki.tsp.sign(mi, makeTsaSigner("ec-p256"), { policy: "1.2.3", serialNumber: 11, pem: true });
  check("response accepts a PEM-string token", Buffer.isBuffer(pki.tsp.response(pemToken, {})));
  rejectsSync("response bad token type -> tsp/bad-input", function () { return pki.tsp.response(12345, {}); }, "tsp/bad-input");
  // response status + status<->token coupling throws (RFC 3161 sec. 2.4.2).
  rejectsSync("response status out of 0..5 -> tsp/bad-input", function () { return pki.tsp.response(null, { status: 9 }); }, "tsp/bad-input");
  rejectsSync("response granted with no token -> tsp/missing-token", function () { return pki.tsp.response(null, {}); }, "tsp/missing-token");
  rejectsSync("response non-granted with a token -> tsp/unexpected-token", function () { return pki.tsp.response(token, { status: 2 }); }, "tsp/unexpected-token");
  // _failInfoBits: non-array, empty array, and a high multi-byte bit (systemFailure = bit 25).
  rejectsSync("response non-array failInfo -> tsp/bad-input", function () { return pki.tsp.response(null, { status: 2, failInfo: "badAlg" }); }, "tsp/bad-input");
  check("response empty failInfo array builds", Buffer.isBuffer(pki.tsp.response(null, { status: 2, failInfo: [] })));
  check("response multi-byte failInfo (systemFailure) round-trips", pki.tsp.parseResponse(pki.tsp.response(null, { status: 2, failInfo: ["systemFailure"] })).failInfo.bits.indexOf("systemFailure") !== -1);
  // verify: a precomputed imprint whose hashedMessage is a Uint8Array (not a Buffer).
  var tsTok = await signToken(tsa);
  check("verify precomputed Uint8Array imprint matches", (await pki.tsp.verify(tsTok, { hashAlgorithm: "sha256", hashedMessage: new Uint8Array(imprint("sha256").hashedMessage) }, {})).valid === true);
  // verify binding: a signed-but-malformed ESS value, and an empty ESS certs list, both fail closed.
  var tstB = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(mi.hashedMessage)]), b.integer(20n), b.generalizedTime(GENTIME)]);
  function mkTok(scv2) { return pki.cms.sign(tstB, { cert: tsa.cert, key: tsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }] }); }
  var rMal = await pki.tsp.verify(await mkTok(b.integer(1n)), DATA, {});
  check("malformed ESS signingCertificate value -> tsp/bad-signing-certificate", rMal.valid === false && rMal.code === "tsp/bad-signing-certificate");
  var rEmpty = await pki.tsp.verify(await mkTok(b.sequence([b.sequence([])])), DATA, {});
  check("empty ESS certs list -> tsp/bad-signing-certificate", rEmpty.valid === false && rEmpty.code === "tsp/bad-signing-certificate");
  // verify: a malformed trustAnchor makes path.validate fault -> caught fail-closed as tsp/untrusted-tsa.
  var ba = await pki.tsp.verify(tsTok, DATA, { trustAnchors: { name: "x", publicKey: Buffer.from([1, 2, 3]), algorithm: "1.2.840.10045.4.3.2" } });
  check("malformed trustAnchor -> tsp/untrusted-tsa", ba.valid === false && ba.code === "tsp/untrusted-tsa");
  // M11 keyUsage (RFC 5280 sec. 4.2.1.3): a TSA cert whose keyUsage forbids signing (keyEncipherment
  // only, no digitalSignature / nonRepudiation) cannot mint a token, even with a correct EKU.
  var keyEncOnly = extDer(pki.oid.byName("keyUsage"), true, b.bitString(Buffer.from([0x20]), 5));   // keyEncipherment (bit 2) only
  var noSignTsa = makeTsa([ekuExt([TS_EKU], true), keyEncOnly]);
  var kur = await pki.tsp.verify(await signToken(noSignTsa), DATA, {});
  check("TSA keyUsage without a signing bit -> tsp/bad-key-usage", kur.valid === false && kur.code === "tsp/bad-key-usage");
  // the accept arm: a keyUsage asserting digitalSignature (bit 0) passes the signing-permitted gate.
  var signTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), true, b.bitString(Buffer.from([0x80]), 7))]);
  check("TSA keyUsage with digitalSignature verifies", (await pki.tsp.verify(await signToken(signTsa), DATA, {})).valid === true);
  // nonRepudiation (bit 1) alone also permits signing -> accept.
  var nrTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), true, b.bitString(Buffer.from([0x40]), 6))]);
  check("TSA keyUsage with nonRepudiation verifies", (await pki.tsp.verify(await signToken(nrTsa), DATA, {})).valid === true);
  // an empty keyUsage (no bits) permits nothing -> reject.
  var emptyKuTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), true, b.bitString(Buffer.alloc(0), 0))]);
  check("TSA empty keyUsage -> tsp/bad-key-usage", (await pki.tsp.verify(await signToken(emptyKuTsa), DATA, {})).code === "tsp/bad-key-usage");
  // a keyUsage value that is not a BIT STRING fails closed via the decode catch.
  var badKuTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), true, b.integer(5n))]);
  check("TSA malformed keyUsage value -> tsp/bad-key-usage", (await pki.tsp.verify(await signToken(badKuTsa), DATA, {})).code === "tsp/bad-key-usage");
  // keyUsage is a NamedBitList, so DER drops its trailing zero bits (X.690 sec. 11.2.2). Reading the
  // permission out of the bits without that rule accepts here a certificate the issuing side and
  // pki.path.validate both call malformed -- one extension with two readings, the permissive one
  // deciding whether a timestamp is trustworthy.
  var nonMinKuTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), true, b.bitString(Buffer.from([0x80, 0x00]), 7))]);
  check("TSA non-minimal NamedBitList keyUsage -> tsp/bad-key-usage, not read for digitalSignature",
    (await pki.tsp.verify(await signToken(nonMinKuTsa), DATA, {})).code === "tsp/bad-key-usage");
}

// An issuer-signed EC (P-256 / ecdsa-SHA256) certificate, for a multi-level chain.
function signedCert(subjectCN, issuerCN, subjectKp, issuerKp, exts, serial) {
  var algId = b.sequence([b.oid(pki.oid.byName("ecdsaWithSHA256"))]);
  var tbsCh = [
    b.contextConstructed(0, b.integer(2n)),
    b.integer(serial != null ? BigInt(serial) : BigInt(1 + Math.floor(Math.random() * 1e12))),
    algId, certName(issuerCN),
    b.sequence([b.utcTime(new Date("2020-01-01T00:00:00Z")), b.utcTime(new Date("2035-01-01T00:00:00Z"))]),
    certName(subjectCN),
    b.raw(subjectKp.publicKey.export({ format: "der", type: "spki" })),
  ];
  if (exts && exts.length) tbsCh.push(b.contextConstructed(3, b.sequence(exts)));
  var tbs = b.sequence(tbsCh);
  return b.sequence([tbs, algId, b.bitString(crypto.sign("sha256", tbs, { key: issuerKp.privateKey, dsaEncoding: "der" }), 0)]);
}
// Add an (unsigned) certificate to a token's SignedData certificates [0] SET -- the set is outside
// the signed content, so the signature stays valid; a verifier reads the fuller embedded chain.
function spliceCert(tokenDer, extraCertDer) {
  var ci = pki.asn1.decode(tokenDer);
  var sd = ci.children[1].children[0];   // [0] EXPLICIT -> SignedData
  var ch = sd.children, idx = -1;
  for (var i = 0; i < ch.length; i++) { if (ch[i].tagClass === "context" && ch[i].tagNumber === 0) { idx = i; break; } }
  var certs = ch[idx].children.map(function (c) { return c.bytes; });
  certs.push(extraCertDer); certs.sort(Buffer.compare);
  var newSd = b.sequence(ch.map(function (c, i) { return b.raw(i === idx ? b.contextConstructed(0, Buffer.concat(certs)) : c.bytes); }));
  return b.sequence([b.raw(ci.children[0].bytes), b.explicit(0, newSd)]);
}

// ---- embedded-chain path validation, EKU-wrapper strictness, the ESSCertID(V2) issuerSerial
// (serial + issuer) binding, the RFC 5816 sec. 2.2.2 tsa hint, the critical-extension gate, and
// the SHA-2-only certificate-binding pin ----
async function testChainAndBindings() {
  var bcCA = extDer(pki.oid.byName("basicConstraints"), true, b.sequence([b.boolean(true)]));
  var rootKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var interKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var leafKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var rootCert = signedCert("ChainRoot", "ChainRoot", rootKp, rootKp, [bcCA]);
  var interCert = signedCert("ChainInter", "ChainRoot", interKp, rootKp, [bcCA]);
  var leafCert = signedCert("ChainLeaf", "ChainInter", leafKp, interKp, [ekuExt([TS_EKU], true)]);
  var rootP = pki.schema.x509.parse(rootCert);
  var anchor = { name: rootP.subject, publicKey: rootP.subjectPublicKeyInfo.bytes, algorithm: rootP.subjectPublicKeyInfo.algorithm.oid };
  var chainTok = await pki.tsp.sign(imprint("sha256"), { cert: leafCert, key: leafKp.privateKey.export({ format: "der", type: "pkcs8" }) }, { policy: "1.2.3.4.1", serialNumber: 1, genTime: GENTIME });
  // #1: a TSA under an intermediate -- without the intermediate embedded, it cannot chain to the root.
  var noInter = await pki.tsp.verify(chainTok, DATA, { trustAnchors: anchor });
  check("TSA under an intermediate, chain NOT embedded -> tsp/untrusted-tsa", noInter.valid === false && noInter.code === "tsp/untrusted-tsa");
  // ...with the intermediate embedded, verify orders [leaf, inter] and validates to the root.
  var withInter = await pki.tsp.verify(spliceCert(chainTok, interCert), DATA, { trustAnchors: anchor });
  check("TSA under an intermediate, chain embedded -> valid", withInter.valid === true);

  // #2: the extKeyUsage extnValue MUST be a SEQUENCE OF -- a SET wrapper with the same OID child
  // must not slip through the children walk.
  var setEkuTsa = makeTsa(extDer(pki.oid.byName("extKeyUsage"), true, b.set([b.oid(TS_EKU)])));
  check("EKU wrapped in a SET (not SEQUENCE) -> tsp/bad-eku", (await pki.tsp.verify(await signToken(setEkuTsa), DATA, {})).code === "tsp/bad-eku");
  // ...and an EKU SEQUENCE whose element is not a KeyPurposeId OID fails the OID read -> tsp/bad-eku.
  var nonOidEkuTsa = makeTsa(extDer(pki.oid.byName("extKeyUsage"), true, b.sequence([b.integer(5n)])));
  check("EKU SEQUENCE with a non-OID element -> tsp/bad-eku", (await pki.tsp.verify(await signToken(nonOidEkuTsa), DATA, {})).code === "tsp/bad-eku");

  // #3: the ESSCertID(V2) issuerSerial, when present, MUST match the signer cert's serialNumber.
  var essTsa = makeTsa(ekuExt([TS_EKU], true));   // self-signed, serial 1, subject/issuer "TSA"
  var certHash = crypto.createHash("sha256").update(essTsa.cert).digest();
  function scv2(serial) {
    var is = b.sequence([b.sequence([b.contextConstructed(4, certName("TSA"))]), b.integer(BigInt(serial))]);
    return b.sequence([b.sequence([b.sequence([b.octetString(certHash), is])])]);
  }
  function essTok(serial) {
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"),
      b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]),
      b.integer(50n), b.generalizedTime(GENTIME)]);
    return pki.cms.sign(tst, { cert: essTsa.cert, key: essTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2(serial)] }] });
  }
  check("ESSCertID issuerSerial wrong serial -> tsp/cert-binding-mismatch", (await pki.tsp.verify(await essTok(999), DATA, {})).code === "tsp/cert-binding-mismatch");
  check("ESSCertID issuerSerial correct serial verifies", (await pki.tsp.verify(await essTok(1), DATA, {})).valid === true);

  // an intermediate that REUSES the leaf's serial number must still order + validate: a self-cert
  // is identified by issuer + serial, never the serial alone.
  var ssRootKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ssInterKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ssLeafKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ssRoot = signedCert("SSRoot", "SSRoot", ssRootKp, ssRootKp, [bcCA], 5);
  var ssInter = signedCert("SSInter", "SSRoot", ssInterKp, ssRootKp, [bcCA], 5);       // serial 5 -- same as the leaf
  var ssLeaf = signedCert("SSLeaf", "SSInter", ssLeafKp, ssInterKp, [ekuExt([TS_EKU], true)], 5);
  var ssRootP = pki.schema.x509.parse(ssRoot);
  var ssAnchor = { name: ssRootP.subject, publicKey: ssRootP.subjectPublicKeyInfo.bytes, algorithm: ssRootP.subjectPublicKeyInfo.algorithm.oid };
  var ssTok = await pki.tsp.sign(imprint("sha256"), { cert: ssLeaf, key: ssLeafKp.privateKey.export({ format: "der", type: "pkcs8" }) }, { policy: "1.2.3.4.1", serialNumber: 1, genTime: GENTIME });
  check("intermediate reusing the leaf serial still chains (issuer+serial identity)", (await pki.tsp.verify(spliceCert(ssTok, ssInter), DATA, { trustAnchors: ssAnchor })).valid === true);

  // #2b (RFC 5035): the ESSCertID issuerSerial issuer, when present, MUST equal the signer cert issuer.
  var isHash = crypto.createHash("sha256").update(essTsa.cert).digest();
  function essTokIssuer(issuerCN) {
    var is = b.sequence([b.sequence([b.contextConstructed(4, certName(issuerCN))]), b.integer(1n)]);
    var scv = b.sequence([b.sequence([b.sequence([b.octetString(isHash), is])])]);
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(60n), b.generalizedTime(GENTIME)]);
    return pki.cms.sign(tst, { cert: essTsa.cert, key: essTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv] }] });
  }
  check("issuerSerial issuer == signer issuer -> verifies", (await pki.tsp.verify(await essTokIssuer("TSA"), DATA, {})).valid === true);
  check("issuerSerial issuer mismatch -> tsp/cert-binding-mismatch", (await pki.tsp.verify(await essTokIssuer("WrongIssuer"), DATA, {})).code === "tsp/cert-binding-mismatch");

  // #3 (RFC 5816 sec. 2.2.2): a TSTInfo tsa field, when present, MUST name the signer certificate.
  function tsaTok(tsaCN) {
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(70n), b.generalizedTime(GENTIME), b.explicit(0, b.contextConstructed(4, certName(tsaCN)))]);
    return pki.cms.sign(tst, { cert: essTsa.cert, key: essTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2(1)] }] });
  }
  check("TSTInfo tsa naming the signer subject -> verifies", (await pki.tsp.verify(await tsaTok("TSA"), DATA, {})).valid === true);
  check("TSTInfo tsa naming a different subject -> tsp/tsa-mismatch", (await pki.tsp.verify(await tsaTok("NotTheTSA"), DATA, {})).code === "tsp/tsa-mismatch");

  // A CRITICAL extension in the TSTInfo is unrecognized (RFC 3161 defines none) and must fail closed;
  // a non-critical one is ignorable and accepted.
  function extTok(critical) {
    var exts = b.contextConstructed(1, extDer("1.2.3.99", critical, b.nullValue()));
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(90n), b.generalizedTime(GENTIME), exts]);
    return pki.cms.sign(tst, { cert: essTsa.cert, key: essTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2(1)] }] });
  }
  check("TSTInfo critical unknown extension -> tsp/unknown-critical-extension", (await pki.tsp.verify(await extTok(true), DATA, {})).code === "tsp/unknown-critical-extension");
  // The scan for a critical extension IS the gate, so it must not be reachable through the
  // prototype: `some` replaced after load answers false and the unusable token is accepted.
  var realSome = Array.prototype.some;
  Array.prototype.some = function () { return false; };
  var critSwapped;
  try { critSwapped = await pki.tsp.verify(await extTok(true), DATA, {}); }
  finally { Array.prototype.some = realSome; }
  check("TSTInfo ...and is still refused with Array.prototype.some replaced after load",
    critSwapped.code === "tsp/unknown-critical-extension");
  check("TSTInfo non-critical extension -> accepted", (await pki.tsp.verify(await extTok(false), DATA, {})).valid === true);

  // the ESSCertID(V2) certificate binding is an identity pin: a SHA-1 certHash (RFC 2634 ESSCertID)
  // is collision-weak and MUST be refused -- RFC 5816 moved the binding to the SHA-2 ESSCertIDv2.
  function sha1BindTok() {
    var h = crypto.createHash("sha1").update(essTsa.cert).digest();
    var scv = b.sequence([b.sequence([b.sequence([b.sequence([b.oid(pki.oid.byName("sha1"))]), b.octetString(h)])])]);
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(95n), b.generalizedTime(GENTIME)]);
    return pki.cms.sign(tst, { cert: essTsa.cert, key: essTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv] }] });
  }
  // The policy is unchanged, the identity pin must be SHA-2, and the code now says why rather than
  // claiming the algorithm is one this build cannot compute. SHA-1 is computable and is refused for
  // being collision-weak, whether an ESSCertIDv2 names it or a v1 ESSCertID leaves it to the type.
  check("ESSCertIDv2 SHA-1 certHash -> tsp/weak-digest (identity pin must be SHA-2)", (await pki.tsp.verify(await sha1BindTok(), DATA, {})).code === "tsp/weak-digest");

  // RFC 5816 sec. 2.2.2: the tsa hint MAY name a subjectAltName entry (matched byte-exact as a
  // GeneralName), not only the subject DN -- here the hint's DN differs from the subject, so the
  // match can only be satisfied through the SAN.
  var altGN = b.contextConstructed(4, certName("AltTSA"));
  var sanTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("subjectAltName"), false, b.sequence([altGN]))]);
  function sanTsaTok() {
    var scv = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(sanTsa.cert).digest())])])]);
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(72n), b.generalizedTime(GENTIME), b.explicit(0, b.contextConstructed(4, certName("AltTSA")))]);
    return pki.cms.sign(tst, { cert: sanTsa.cert, key: sanTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv] }] });
  }
  check("tsa hint matching a subjectAltName entry (not the subject DN) -> verifies", (await pki.tsp.verify(await sanTsaTok(), DATA, {})).valid === true);

  // a tsa hint that misses the subject DN and forces the subjectAltName path, where the SAN value is
  // not decodable DER -> the SAN decode fails closed to no-match (tsp/tsa-mismatch).
  var badSanTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("subjectAltName"), false, Buffer.from([0x30, 0x05]))]);
  function badSanTok() {
    var scv = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(badSanTsa.cert).digest())])])]);
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(73n), b.generalizedTime(GENTIME), b.explicit(0, b.contextConstructed(4, certName("Nope")))]);
    return pki.cms.sign(tst, { cert: badSanTsa.cert, key: badSanTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv] }] });
  }
  check("tsa hint with a malformed subjectAltName in the cert -> tsp/tsa-mismatch", (await pki.tsp.verify(await badSanTok(), DATA, {})).code === "tsp/tsa-mismatch");

  // same-subject issuer certificates (CA rollover / cross-certification): more than one certificate
  // carries the issuer's subject DN, one with the wrong key. A greedy first-match order commits to
  // the decoy and fails; enumerating candidate chains backtracks to the real issuer. The decoy is
  // placed BEFORE the real issuer in the pool so a greedy order would pick it.
  var btRootKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var btInterKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var btDecoyKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var btLeafKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var btRoot = signedCert("BTRoot", "BTRoot", btRootKp, btRootKp, [bcCA]);
  var btInter = signedCert("BTInter", "BTRoot", btInterKp, btRootKp, [bcCA]);        // the REAL issuer of the leaf
  var btDecoy = signedCert("BTInter", "BTRoot", btDecoyKp, btRootKp, [bcCA]);        // same subject DN, different key
  var btLeaf = signedCert("BTTSA", "BTInter", btLeafKp, btInterKp, [ekuExt([TS_EKU], true)]);
  var btRootP = pki.schema.x509.parse(btRoot);
  var btAnchor = { name: btRootP.subject, publicKey: btRootP.subjectPublicKeyInfo.bytes, algorithm: btRootP.subjectPublicKeyInfo.algorithm.oid };
  var btTok = await pki.tsp.sign(imprint("sha256"), { cert: btLeaf, key: btLeafKp.privateKey.export({ format: "der", type: "pkcs8" }) }, { policy: "1.2.3.4.1", serialNumber: 1, genTime: GENTIME });
  check("same-subject issuer certs -> backtracking finds the real issuer", (await pki.tsp.verify(btTok, DATA, { trustAnchors: btAnchor, certs: [btDecoy, btInter] })).valid === true);

  // MAX_TSA_CHAINS DoS bound (CWE-834): a hostile embed of interlinked same-subject certificates
  // (each a candidate issuer of the others) would explode the candidate-path search combinatorially.
  // The bound keeps verify terminating and returning a verdict rather than hanging.
  var dosCerts = [], dosKps = [];
  for (var di = 0; di < 6; di++) { var dk = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); dosKps.push(dk); dosCerts.push(signedCert("MInter", "MInter", dk, dk, [bcCA])); }
  var dosLeafKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var dosLeaf = signedCert("MTSA", "MInter", dosLeafKp, dosKps[0], [ekuExt([TS_EKU], true)]);
  var dosTok = await pki.tsp.sign(imprint("sha256"), { cert: dosLeaf, key: dosLeafKp.privateKey.export({ format: "der", type: "pkcs8" }) }, { policy: "1.2.3.4.1", serialNumber: 1, genTime: GENTIME });
  var dosAnchorKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var dosAnchorP = pki.schema.x509.parse(signedCert("MRoot", "MRoot", dosAnchorKp, dosAnchorKp, [bcCA]));
  var dosAnchor = { name: dosAnchorP.subject, publicKey: dosAnchorP.subjectPublicKeyInfo.bytes, algorithm: dosAnchorP.subjectPublicKeyInfo.algorithm.oid };
  check("interlinked same-subject certs stay bounded -> verdict (MAX_TSA_CHAINS)", (await pki.tsp.verify(dosTok, DATA, { trustAnchors: dosAnchor, certs: dosCerts })).valid === false);

  // a keyUsage asserting a signing bit but encoded as a NON-minimal NamedBitList (a trailing zero
  // byte) is malformed DER -- the X.690 sec. 11.2.2 minimal rule the shared decoder applies must not
  // be bypassed by the generic BIT STRING reader.
  var nonMinKuTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("keyUsage"), false, b.bitString(Buffer.from([0x80, 0x00]), 0))]);
  check("non-minimal keyUsage NamedBitList -> tsp/bad-key-usage", (await pki.tsp.verify(await signToken(nonMinKuTsa), DATA, {})).code === "tsp/bad-key-usage");

  // a subjectAltName encoded as a SET (not a SEQUENCE OF GeneralName) must not contribute a tsa
  // identity, even carrying a byte-equal GeneralName -- the wrapper must be a universal SEQUENCE.
  var setSanTsa = makeTsa([ekuExt([TS_EKU], true), extDer(pki.oid.byName("subjectAltName"), false, b.set([b.contextConstructed(4, certName("AltTSA"))]))]);
  function setSanTok() {
    var scv = b.sequence([b.sequence([b.sequence([b.octetString(crypto.createHash("sha256").update(setSanTsa.cert).digest())])])]);
    var tst = b.sequence([b.integer(1n), b.oid("1.2.3.4.1"), b.sequence([b.sequence([b.oid(pki.oid.byName("sha256")), b.nullValue()]), b.octetString(imprint("sha256").hashedMessage)]), b.integer(74n), b.generalizedTime(GENTIME), b.explicit(0, b.contextConstructed(4, certName("AltTSA")))]);
    return pki.cms.sign(tst, { cert: setSanTsa.cert, key: setSanTsa.key }, { eContentType: "tSTInfo", additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv] }] });
  }
  check("subjectAltName wrapped in a SET (not SEQUENCE) -> tsp/tsa-mismatch", (await pki.tsp.verify(await setSanTok(), DATA, {})).code === "tsp/tsa-mismatch");
}

// opts.certs is counted before it is walked: the type test over a sparse array of length 2^32-1 would
// otherwise read four billion indices.
async function testCertsCappedBeforeWalk() {
  await helpers.checkRefusedOnCount("LC1. pki.tsp.verify opts.certs",
    function () { return pki.tsp.verify(Buffer.alloc(8), DATA, { certs: helpers.hugeSparseList() }); }, "tsp/bad-input");
}

async function run() {
  await testCertsCappedBeforeWalk();
  testRequestRoundTrip();
  testRequestMinimal();
  await testResponseGranted();
  testResponseRejection();
  testCertReqExplicitFalseRejected();
  testStrictDer();
  await testOrchestratorRouting();
  await testVerifyAccept();
  await testVerifyNonce();
  await testVerifyAlgAgnostic();
  await testVerifyImprintMismatch();
  await testVerifyWrongEContentType();
  await testVerifyEkuGate();
  await testVerifyExpired();
  await testVerifyBinding();
  await testVerifyUntrusted();
  await testVerifyDesync();
  await testTspCoverage();
  await testBuilderCoverage();
  await testChainAndBindings();
  await testImprintDigestStrength();
  await testVerifyDistrustedKeys();
}

// ---- opts.distrustedKeys: a listed SubjectPublicKeyInfo digest anywhere on the TSA chain (the
// leaf, an intermediate, or the anchor) makes the TSA untrusted; a malformed list is
// tsp/bad-input, never the tsp/untrusted-tsa verdict the path step's throws are folded into ----
async function testVerifyDistrustedKeys() {
  var bcCA = extDer(pki.oid.byName("basicConstraints"), true, b.sequence([b.boolean(true)]));
  var rootKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var interKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var leafKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var otherKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var rootCert = signedCert("DkRoot", "DkRoot", rootKp, rootKp, [bcCA]);
  var interCert = signedCert("DkInter", "DkRoot", interKp, rootKp, [bcCA]);
  var leafCert = signedCert("DkLeaf", "DkInter", leafKp, interKp, [ekuExt([TS_EKU], true)]);
  var otherCert = signedCert("DkOther", "DkOther", otherKp, otherKp, [bcCA]);
  var rootP = pki.schema.x509.parse(rootCert);
  var anchor = { name: rootP.subject, publicKey: rootP.subjectPublicKeyInfo.bytes, algorithm: rootP.subjectPublicKeyInfo.algorithm.oid };
  var tok = spliceCert(await pki.tsp.sign(imprint("sha256"), { cert: leafCert, key: leafKp.privateKey.export({ format: "der", type: "pkcs8" }) },
    { policy: "1.2.3.4.1", serialNumber: 1, genTime: GENTIME }), interCert);

  var control = await pki.tsp.verify(tok, DATA, { trustAnchors: anchor });
  check("DK1. control: the chained TSA is valid and trusted with no distrust list",
    control.valid === true && control.trusted === true);
  async function settle(p) { try { return await p; } catch (e) { return { valid: "THREW " + e.code, trusted: "THREW" }; } }
  var unrelated = await settle(pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: [pki.trust.spkiDigest(otherCert)] }));
  check("DK2. a list naming a key off the path leaves the TSA trusted",
    unrelated.valid === true && unrelated.trusted === true);
  var byInter = await settle(pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: [pki.trust.spkiDigest(interCert)] }));
  check("DK3. a listed intermediate key makes the TSA untrusted",
    byInter.valid === false && byInter.trusted === false && byInter.code === "tsp/untrusted-tsa");
  var byAnchor = await settle(pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: [pki.trust.spkiDigest(rootCert)] }));
  check("DK4. a listed anchor key makes the TSA untrusted",
    byAnchor.valid === false && byAnchor.trusted === false && byAnchor.code === "tsp/untrusted-tsa");
  var byLeaf = await settle(pki.tsp.verify(tok, DATA, { trustAnchors: anchor,
    distrustedKeys: [Buffer.from(pki.trust.spkiDigest(leafCert), "hex")] }));
  check("DK5. a listed TSA key, given as 32 bytes, makes the TSA untrusted",
    byLeaf.valid === false && byLeaf.trusted === false && byLeaf.code === "tsp/untrusted-tsa");

  // The refusal names the option, so it is the typed list's own refusal and not the unknown-option one.
  async function refusesList(label, fn) {
    var e = null;
    try { await fn(); } catch (err) { e = err; }
    check(label + " -> tsp/bad-input naming opts.distrustedKeys",
      e !== null && e.code === "tsp/bad-input" && String(e.message).indexOf("opts.distrustedKeys") !== -1);
  }
  await refusesList("DK6. a malformed distrust list with anchors",
    function () { return pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: ["nope"] }); });
  await refusesList("DK7. a distrust list that is not an array",
    function () { return pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: pki.trust.spkiDigest(interCert) }); });
  await refusesList("DK8. a malformed distrust list with no anchors",
    function () { return pki.tsp.verify(tok, DATA, { distrustedKeys: [1] }); });
  var holed = [pki.trust.spkiDigest(otherCert)];
  holed[2] = pki.trust.spkiDigest(interCert);
  await refusesList("DK9. a distrust list with a hole",
    function () { return pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: holed }); });
  var nulled = await settle(pki.tsp.verify(tok, DATA, { trustAnchors: anchor, distrustedKeys: null }));
  check("DK10. a null distrust list is read as no list", nulled.valid === true && nulled.trusted === true);
}

// The imprint is the ONLY thing binding a token to the data it timestamps, so the digest that computes
// it carries the whole binding. `pki.tsp.sign` refuses SHA-1 and cannot produce the fixture, so the
// token is minted here: a CMS SignedData over a hand-built TSTInfo, carrying the ESS
// signingCertificateV2 attribute `pki.tsp.verify` requires and signed by a certificate with the one
// critical timeStamping purpose RFC 3161 sec. 2.3 asks for. Nothing in the suite built one before.
//
// No fetched clause forbids SHA-1 for an imprint: the one quoted algorithm prohibition is
// EN 319 122-1 clause 6.2.1 on MD5. Refusing it by default is this toolkit's posture, the same one
// `pki.cms.verify` already takes for a signature digest, and `allowWeakDigests` is the same opt-in.
async function testImprintDigestStrength() {
  var tsa = makeTsaSigner("ec-p256", { cn: "Imprint TSA" });
  var certHash = crypto.createHash("sha256").update(tsa.cert).digest();
  // ESS SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2 }, and ESSCertIDv2's
  // hashAlgorithm defaults to SHA-256, so an absent algorithm is the default and only certHash is sent.
  var scv2 = b.sequence([b.sequence([b.sequence([b.octetString(certHash)])])]);
  function tstFor(alg) {
    return b.sequence([
      b.integer(1n), b.oid("1.3.6.1.4.1.11129.2.4.100"),
      b.sequence([b.sequence([b.oid(pki.oid.byName(alg))]),
        b.octetString(crypto.createHash(alg).update(DATA).digest())]),
      b.integer(7n), b.generalizedTime(new Date("2027-01-01T00:00:00Z")),
    ]);
  }
  function mint(alg) {
    return pki.cms.sign(tstFor(alg), [{ cert: tsa.cert, key: tsa.key }], {
      eContentType: "tSTInfo",
      additionalSignedAttributes: [{ type: "signingCertificateV2", values: [scv2] }],
    });
  }

  // CONTROL: the same mint under SHA-256 verifies, so a refusal below is the digest and not the fixture.
  var strong = await pki.tsp.verify(await mint("sha256"), DATA, { certs: [tsa.cert] });
  check("ID1. CONTROL a minted token with a SHA-256 imprint verifies",
    strong.valid === true);

  var weak = await mint("sha1");
  var byDefault = await pki.tsp.verify(weak, DATA, { certs: [tsa.cert] });
  check("ID2. a SHA-1 imprint is refused by default, the imprint being the whole binding",
    byDefault.valid === false && byDefault.code === "tsp/weak-digest");
  var denied = await pki.tsp.verify(weak, DATA, { certs: [tsa.cert], allowWeakDigests: false });
  check("ID3. and allowWeakDigests false refuses it too, rather than being the absent-means-allow case",
    denied.valid === false && denied.code === "tsp/weak-digest");
  var allowed = await pki.tsp.verify(weak, DATA, { certs: [tsa.cert], allowWeakDigests: true });
  check("ID4. and allowWeakDigests true verifies it, which is the archived-token path",
    allowed.valid === true);
  // The option is an opt-in to a weak DIGEST, not to a wrong imprint: the bytes must still match.
  var otherData = Buffer.from("different data than the token covers");
  var mismatch = await pki.tsp.verify(weak, otherData, { certs: [tsa.cert], allowWeakDigests: true });
  check("ID5. and it is no license for a mismatched imprint",
    mismatch.valid === false && mismatch.code === "tsp/imprint-mismatch");

  // The certificate BINDING is the same question as the imprint and gets the same answer. An ESSCertID
  // v1 carries no hashAlgorithm field: it is SHA-1 by definition (RFC 2634), and EN 319 122-1 clause
  // 5.2.2.2 says the v1 attribute "shall be used if the SHA-1 hash algorithm is used", so these tokens
  // exist. It used to draw tsp/unsupported-algorithm, which named the wrong thing: the algorithm is
  // known and the binding is deliberately weak, which is a different refusal from one this build cannot
  // compute. SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, policies OPTIONAL } and
  // ESSCertID ::= SEQUENCE { certHash OCTET STRING, issuerSerial OPTIONAL }.
  var v1Hash = crypto.createHash("sha1").update(tsa.cert).digest();
  var scv1 = b.sequence([b.sequence([b.sequence([b.octetString(v1Hash)])])]);
  function mintV1(imprintAlg) {
    return pki.cms.sign(tstFor(imprintAlg), [{ cert: tsa.cert, key: tsa.key }], {
      eContentType: "tSTInfo",
      additionalSignedAttributes: [{ type: "signingCertificate", values: [scv1] }],
    });
  }
  var v1Token = await mintV1("sha256");
  var v1Default = await pki.tsp.verify(v1Token, DATA, { certs: [tsa.cert] });
  check("ID6. an ESSCertID v1 binding is refused as a weak digest, not as an unsupported algorithm",
    v1Default.valid === false && v1Default.code === "tsp/weak-digest");
  // The refusal is unconditional, unlike the imprint's. `allowWeakDigests` exists for an archived
  // SIGNATURE, and a certificate binding is a different question, so only the code changed here and
  // the behavior the suite already pinned is untouched.
  check("ID7. and that refusal does not bend to allowWeakDigests, which is not what a binding is",
    (await pki.tsp.verify(v1Token, DATA, { certs: [tsa.cert], allowWeakDigests: true })).code === "tsp/weak-digest");
  // The distinction that matters, and the one the first attempt at this got wrong: a v2 ESSCertIDv2
  // naming an algorithm this build does not know is genuinely unsupported and keeps that code. Absent
  // means the type's default; unrecognized means nothing can compute it.
  var unknownScv2 = b.sequence([b.sequence([b.sequence([
    b.sequence([b.oid("1.2.3.99")]), b.octetString(Buffer.alloc(32))])])]);
  var unknownTok = await pki.cms.sign(tstFor("sha256"), [{ cert: tsa.cert, key: tsa.key }], {
    eContentType: "tSTInfo",
    additionalSignedAttributes: [{ type: "signingCertificateV2", values: [unknownScv2] }],
  });
  check("ID8. an ESSCertIDv2 naming an unknown algorithm is still tsp/unsupported-algorithm",
    (await pki.tsp.verify(unknownTok, DATA, { certs: [tsa.cert] })).code === "tsp/unsupported-algorithm");

  // A v2 binding supersedes a v1 one, which is right, and it used to mean the v1 was not looked at. A
  // token carrying BOTH then attributed itself to two different certificates: the v2 pinned the real
  // signer and the v1 pinned another, both inside signedAttrs so the TSA signed the contradiction, and a
  // legacy verifier reading only v1 resolves a certificate this one never checked. One structure, two
  // incompatible claims about one fact, resolved silently in favor of whichever attribute a reader
  // prefers, which is the ambiguity this toolkit refuses rather than resolves.
  var otherTsa = makeTsaSigner("ec-p256", { cn: "Other TSA", serial: 0x88 });
  // `filler` adds further ESSCertID entries to the v1 attribute. They change nothing about which
  // certificate certs[0] names, and they grow the attribute's encoding, which is what decides where
  // it lands in the signedAttrs DER SET OF sort. See ID11.
  function bothBindings(v1CertDer, filler) {
    var ids = [b.sequence([b.octetString(crypto.createHash("sha1").update(v1CertDer).digest())])];
    for (var f = 0; f < (filler || 0); f++) {
      ids.push(b.sequence([b.octetString(crypto.createHash("sha1").update(
        Buffer.concat([v1CertDer, Buffer.from([f])])).digest())]));
    }
    return pki.cms.sign(tstFor("sha256"), [{ cert: tsa.cert, key: tsa.key }], {
      eContentType: "tSTInfo",
      additionalSignedAttributes: [
        { type: "signingCertificateV2", values: [scv2] },
        { type: "signingCertificate", values: [b.sequence([b.sequence(ids)])] },
      ],
    });
  }
  // CONTROL: both attributes naming the SAME certificate still verifies, so the refusal below is the
  // disagreement and not the mere presence of a v1 attribute. A CAdES token may carry both.
  check("ID9. CONTROL a v1 and a v2 binding naming the same certificate verify",
    (await pki.tsp.verify(await bothBindings(tsa.cert), DATA, { certs: [tsa.cert] })).valid === true);
  var disagree = await pki.tsp.verify(await bothBindings(otherTsa.cert), DATA, { certs: [tsa.cert] });
  check("ID10. a v1 and a v2 binding naming different certificates are refused, not resolved",
    disagree.valid === false && disagree.code === "tsp/cert-binding-mismatch");

  // signedAttrs is a DER SET OF, sorted by encoded value, and the two binding attributes are the same
  // length until one of them grows: one filler ESSCertID makes the v1 attribute the longer of the two
  // and the v2 sorts ahead of it. ID10's token happens to carry the v1 first, and a scan that stopped
  // at the v2 therefore caught the contradiction in that order and missed it in the other, which is an
  // ordering-dependent check and so no check at all: the producer of a hostile token chooses the
  // order. Both attributes are read whatever the order now.
  function bindingOrder(der) {
    var kinds = [];
    pki.schema.cms.parse(der).signerInfos[0].signedAttrs.forEach(function (a) {
      if (a.type === pki.oid.byName("signingCertificate")) kinds.push("v1");
      if (a.type === pki.oid.byName("signingCertificateV2")) kinds.push("v2");
    });
    return kinds.join(",");
  }
  var v1First = await bothBindings(otherTsa.cert, 0);
  var v2First = await bothBindings(otherTsa.cert, 1);
  check("ID11. the two orderings of the binding attributes are both reachable, so both are tested",
    bindingOrder(v1First) === "v1,v2" && bindingOrder(v2First) === "v2,v1");
  // CONTROL: the v2-first ordering with an AGREEING v1 verifies, so ID13 is the disagreement rather
  // than the filler entries or the order.
  check("ID12. CONTROL the v2-first ordering with an agreeing v1 verifies",
    (await pki.tsp.verify(await bothBindings(tsa.cert, 1), DATA, { certs: [tsa.cert] })).valid === true);
  var disagreeV2First = await pki.tsp.verify(v2First, DATA, { certs: [tsa.cert] });
  check("ID13. and the disagreement is refused with the v2 attribute sorted first as well",
    disagreeV2First.valid === false && disagreeV2First.code === "tsp/cert-binding-mismatch");

  // A superseded attribute that cannot be read is not a disagreement and not an agreement: it is a
  // binding claim this verifier cannot resolve, so it draws the same refusal a malformed deciding
  // attribute does rather than being passed over because the v2 beside it is sound.
  function withBadV1(v1Value) {
    return pki.cms.sign(tstFor("sha256"), [{ cert: tsa.cert, key: tsa.key }], {
      eContentType: "tSTInfo",
      additionalSignedAttributes: [
        { type: "signingCertificateV2", values: [scv2] },
        { type: "signingCertificate", values: [v1Value] },
      ],
    });
  }
  var notAStruct = await pki.tsp.verify(await withBadV1(b.integer(5)), DATA, { certs: [tsa.cert] });
  check("ID14. a superseded v1 attribute that is not a SigningCertificate is refused, not skipped",
    notAStruct.valid === false && notAStruct.code === "tsp/bad-signing-certificate");
  var noCerts = await pki.tsp.verify(await withBadV1(b.sequence([b.sequence([])])), DATA, { certs: [tsa.cert] });
  check("ID15. and one naming no certificate at all draws the same refusal",
    noCerts.valid === false && noCerts.code === "tsp/bad-signing-certificate");

  // An ESSCertID states the signer TWICE and independently: the certificate hash, and the optional
  // issuerSerial. Comparing a superseded attribute's hash and not its issuerSerial leaves the same
  // contradiction one field along, since a legacy verifier resolves a certificate by issuer and serial
  // without ever computing the hash. ESSCertID ::= SEQUENCE { certHash, issuerSerial IssuerSerial
  // OPTIONAL } and IssuerSerial ::= SEQUENCE { issuer GeneralNames, serial CertificateSerialNumber }.
  var tsaParsed = pki.schema.x509.parse(tsa.cert);
  var otherIssuerDn = b.sequence([b.set([b.sequence([
    b.oid(pki.oid.byName("commonName")), b.printable("Not The Issuer")])])]);
  function v1WithIssuerSerial(serial, issuerDn) {
    return b.sequence([b.sequence([b.sequence([
      b.octetString(crypto.createHash("sha1").update(tsa.cert).digest()),
      b.sequence([
        b.sequence([b.contextConstructed(4, issuerDn)]),
        b.integer(serial),
      ]),
    ])])]);
  }
  // CONTROL: the agreeing issuerSerial on the superseded attribute verifies, so the refusals below are
  // the disagreement rather than the presence of the field.
  var isOk = await pki.tsp.verify(
    await withBadV1(v1WithIssuerSerial(tsaParsed.serialNumber, tsaParsed.issuer.bytes)),
    DATA, { certs: [tsa.cert] });
  check("ID16. CONTROL a superseded v1 whose issuer and serial agree verifies",
    isOk.valid === true);
  var badSerial = await pki.tsp.verify(
    await withBadV1(v1WithIssuerSerial(tsaParsed.serialNumber + 1n, tsaParsed.issuer.bytes)),
    DATA, { certs: [tsa.cert] });
  check("ID17. a superseded v1 naming another serial is refused, its hash agreeing",
    badSerial.valid === false && badSerial.code === "tsp/cert-binding-mismatch");
  var badIssuer = await pki.tsp.verify(
    await withBadV1(v1WithIssuerSerial(tsaParsed.serialNumber, otherIssuerDn)),
    DATA, { certs: [tsa.cert] });
  check("ID18. and one naming another issuer is refused on the same ground",
    badIssuer.valid === false && badIssuer.code === "tsp/cert-binding-mismatch");
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
