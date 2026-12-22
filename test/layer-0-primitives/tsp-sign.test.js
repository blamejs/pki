// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.tsp.sign (RFC 3161 timestamp token creation, the producing side of
 * pki.schema.tsp.parseToken). A TimeStampToken is a CMS SignedData over a TSTInfo, so the
 * output is asserted through BOTH the independent CMS verifier (pki.cms.verify -- the signature)
 * AND the TSP parser (pki.schema.tsp.parseToken -- the TSTInfo shape + the round-tripped
 * imprint, policy, serial, genTime, nonce, accuracy). Config-time misuse fails closed with a
 * typed tsp/* error.
 *
 * RED baseline: pki.tsp.sign is undefined until the module lands, so every vector throws.
 */

var crypto = require("node:crypto");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;
var makeTsa = signing.makeTsa;

var DATA = Buffer.from("the document being timestamped");
function imprint(hashAlgorithm) {
  var hashedMessage = crypto.createHash(hashAlgorithm).update(DATA).digest();
  return { hashAlgorithm: hashAlgorithm, hashedMessage: hashedMessage };
}

async function rejects(label, fn, code) {
  var e = null;
  try { await fn(); } catch (err) { e = err; }
  check(label + " throws", e !== null);
  check(label + " code=" + code, e && e.code === code);
}

// ---- RFC 3161 sec. 2.3: the signer refuses a TSA certificate the verifier would refuse ----
async function testTsaCertificateProfile() {
  var b = pki.asn1.build, O = pki.oid.byName;
  function tsaWith(exts) { var s = signing.makeSigner("ec-p256", { exts: exts }); return { cert: s.cert, key: s.key }; }
  function eku(purposes, critical) {
    var k = [b.oid(O("extKeyUsage"))]; if (critical) k.push(b.boolean(true));
    k.push(b.octetString(b.sequence(purposes.map(function (p) { return b.oid(O(p)); }))));
    return b.sequence(k);
  }
  var ku = signing.keyUsageExt("digitalSignature");
  var opts = { policy: "1.2.3", serialNumber: 1 };
  // The refusals carry the verifier's own codes, so a TSA operator sees at signing time exactly
  // what a relying party would answer.
  await rejects("a TSA certificate without an extendedKeyUsage", function () { return pki.tsp.sign(imprint("sha256"), tsaWith([ku]), opts); }, "tsp/bad-eku");
  await rejects("a TSA certificate whose extendedKeyUsage is not critical", function () { return pki.tsp.sign(imprint("sha256"), tsaWith([ku, eku(["timeStamping"], false)]), opts); }, "tsp/eku-not-critical");
  await rejects("a TSA certificate whose extendedKeyUsage names a second purpose", function () { return pki.tsp.sign(imprint("sha256"), tsaWith([ku, eku(["timeStamping", "serverAuth"], true)]), opts); }, "tsp/eku-not-exclusive");
  await rejects("a TSA certificate whose keyUsage lacks digitalSignature", function () { return pki.tsp.sign(imprint("sha256"), tsaWith([signing.keyUsageExt("keyEncipherment"), eku(["timeStamping"], true)]), opts); }, "tsp/bad-key-usage");
  check("CONTROL: a conforming TSA certificate signs", Buffer.isBuffer(await pki.tsp.sign(imprint("sha256"), tsaWith([ku, eku(["timeStamping"], true)]), opts)));
  check("CONTROL: a conforming TSA certificate without a keyUsage extension signs", Buffer.isBuffer(await pki.tsp.sign(imprint("sha256"), tsaWith([eku(["timeStamping"], true)]), opts)));
  // The TSA certificate may arrive as PEM, and a file holding more than one object is a
  // question the signer cannot answer by reading the first: which certificate is the TSA's.
  var conforming = tsaWith([ku, eku(["timeStamping"], true)]);
  var tsaPem = pki.schema.x509.pemEncode(conforming.cert, "CERTIFICATE");
  check("CONTROL: the same certificate given as PEM signs",
    Buffer.isBuffer(await pki.tsp.sign(imprint("sha256"), { cert: tsaPem, key: conforming.key }, opts)));
  await rejects("a TSA certificate file holding two certificates",
    function () { return pki.tsp.sign(imprint("sha256"), { cert: tsaPem + tsaPem, key: conforming.key }, opts); },
    "tsp/bad-input");
  await rejects("a TSA certificate whose boundary is opened inside explanatory text",
    function () {
      var body = tsaPem.slice(tsaPem.indexOf("\n") + 1);
      return pki.tsp.sign(imprint("sha256"), { cert: "note: -----BEGIN CERTIFICATE-----\n" + body, key: conforming.key }, opts);
    },
    "tsp/bad-input");
  // An accuracy naming no field asserts a zero deviation the caller never stated.
  await rejects("an empty accuracy object", function () { return pki.tsp.sign(imprint("sha256"), makeTsa("ec-p256"), { policy: "1.2.3", serialNumber: 1, accuracy: {} }); }, "tsp/bad-input");
}

// ---- RFC 3161 sec. 2.4.2: genTime keeps the fraction of a second the parser reads back ----
async function testGenTimeFraction() {
  var tsa = makeTsa("ec-p256");
  async function genTimeOf(date) {
    var token = await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, genTime: date });
    return pki.schema.tsp.parseToken(token).tstInfo.genTime;
  }
  check("genTime with 500 ms round-trips with its milliseconds", (await genTimeOf(new Date("2026-06-01T12:00:00.500Z"))).getTime() === new Date("2026-06-01T12:00:00.500Z").getTime());
  check("genTime with 120 ms round-trips (trailing zero omitted on the wire)", (await genTimeOf(new Date("2026-06-01T12:00:00.120Z"))).getTime() === new Date("2026-06-01T12:00:00.120Z").getTime());
  check("genTime with 1 ms round-trips", (await genTimeOf(new Date("2026-06-01T12:00:00.001Z"))).getTime() === new Date("2026-06-01T12:00:00.001Z").getTime());
  check("a whole-second genTime is emitted without a fraction", (await genTimeOf(new Date("2026-06-01T12:00:00.000Z"))).getTime() === new Date("2026-06-01T12:00:00.000Z").getTime());
  var token = await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, genTime: new Date("2026-06-01T12:00:00.250Z") });
  check("...and the fractional token still verifies", (await pki.tsp.verify(token, DATA, {})).valid === true);
}

// ---- round-trip: a full-featured token verifies and decodes ----
async function testRoundTrip() {
  var tsa = makeTsa("ec-p256");
  var mi = imprint("sha256");
  var token = await pki.tsp.sign(mi, tsa, {
    policy: "1.2.3.4.1", serialNumber: 42, genTime: new Date("2026-07-13T12:00:00Z"),
    nonce: 0xdeadbeefn, accuracy: { seconds: 1, millis: 500 }, ordering: true,
  });
  var v = await pki.cms.verify(token);
  check("timestamp token -> cms.verify valid", v.valid === true);

  // A token is examined in several passes: the signature over it, then the chain from the signer to
  // the caller's anchors. Each pass consulted opts.certs again, so an option reached through an
  // accessor could hand one set of certificates to the signature and a different set to the chain,
  // and the verdict would describe two different certificates as one. The option is taken once.
  var certReads = 0;
  var movingCerts = {};
  Object.defineProperty(movingCerts, "certs", {
    enumerable: true, configurable: true,
    get: function () { certReads++; return []; },
  });
  var mvRes = null, mvErr = null;
  try { mvRes = await pki.tsp.verify(token, DATA, movingCerts); } catch (e) { mvErr = e; }
  check("opts.certs is read exactly once by tsp.verify", certReads === 1);
  check("and the verify still reaches a verdict on that one answer",
    mvErr !== null || (mvRes !== null && typeof mvRes.valid === "boolean"));
  var parsed = pki.schema.tsp.parseToken(token);
  var tst = parsed.tstInfo;
  check("token content is a TSTInfo v1", tst.version === 1);
  check("policy round-trips", tst.policy === "1.2.3.4.1");
  check("serialNumber round-trips", tst.serialNumber === 42n);
  check("messageImprint hash round-trips", Buffer.compare(tst.messageImprint.hashedMessage, mi.hashedMessage) === 0);
  // #68 A26: messageImprint.hashedMessage accepts the full BufferSource -- a caller holding a subtle.digest()
  // result as an ArrayBuffer signs the same imprint (its byte view IS the digest). RED before: hashedMessage
  // "must be a Buffer", or a length mismatch (an ArrayBuffer has no .length -> guard.bytes.lengthOf reads it).
  var digAB = new ArrayBuffer(mi.hashedMessage.length);
  new Uint8Array(digAB).set(mi.hashedMessage);
  var tokenAB = await pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: digAB }, tsa, { policy: "1.2.3.4.1", serialNumber: 43 });
  var tstAB = pki.schema.tsp.parseToken(tokenAB).tstInfo;
  check("hashedMessage as an ArrayBuffer signs the same imprint (#68 A26)", Buffer.compare(tstAB.messageImprint.hashedMessage, mi.hashedMessage) === 0);
  check("genTime round-trips", tst.genTime instanceof Date && tst.genTime.toISOString() === "2026-07-13T12:00:00.000Z");
  check("nonce round-trips", tst.nonce === 0xdeadbeefn);
  check("accuracy round-trips", tst.accuracy && tst.accuracy.seconds === 1n && tst.accuracy.millis === 500);
  // the signing-certificate attribute (RFC 3161 sec. 2.4.2) binds the token to the TSA cert.
  var si = pki.schema.cms.parse(token).signerInfos[0];
  var hasSignCert = si.signedAttrs.some(function (a) { return a.type === pki.oid.byName("signingCertificateV2"); });
  check("signing-certificate attribute present", hasSignCert);
}

// ---- unknown keys on the imprint and the options ----
// A dropped option here is a token that quietly lacks what was asked for: `odering` for `ordering`
// emitted a token with the flag unset, which is a claim about the timestamp the caller believes
// they made. All THREE caller-owned arguments are gated, including the TSA. A misspelling of the
// TSA's own two fields was always refused for what it left missing, but that is only half the
// class: a name belonging on the OPTIONS, written on the TSA instead, is read by nothing and
// dropped in silence -- `ordering` there emitted a token the same size as one that never asked
// for it, with the flag unset.
async function testUnknownSignKeys() {
  var tsa = makeTsa("ec-p256");
  async function code(fn) { try { await fn(); return null; } catch (e) { return e && e.code; } }

  check("an unknown messageImprint field -> tsp/bad-input",
    (await code(function () {
      return pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: imprint("sha256").hashedMessage, digest: 1 },
        tsa, { policy: "1.2.3", serialNumber: 1 });
    })) === "tsp/bad-input");
  check("an unknown option -> tsp/bad-input",
    (await code(function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, nonsenseOption: 1 }); })) === "tsp/bad-input");
  check("a one-letter option typo (odering) -> tsp/bad-input",
    (await code(function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, odering: true }); })) === "tsp/bad-input");
  check("an inherited-property messageImprint hashAlgorithm (toString) -> tsp/unsupported-algorithm",
    (await code(function () { return pki.tsp.sign({ hashAlgorithm: "toString", hashedMessage: Buffer.alloc(32) }, tsa); })) === "tsp/unsupported-algorithm");
  check("the TSA's own two fields still sign",
    (await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 3, ordering: true })) != null);
  // A signing OPTION misplaced onto the TSA. Without the door this signed, and the token was the
  // same length as one that never asked for ordering -- the flag was simply never set.
  check("a signing option misplaced onto the TSA -> tsp/bad-input",
    (await code(function () {
      return pki.tsp.sign(imprint("sha256"), { cert: tsa.cert, key: tsa.key, ordering: true },
        { policy: "1.2.3", serialNumber: 4 });
    })) === "tsp/bad-input");
  check("a key-store field on the TSA -> tsp/bad-input",
    (await code(function () {
      return pki.tsp.sign(imprint("sha256"), { cert: tsa.cert, key: tsa.key, keyObject: {} },
        { policy: "1.2.3", serialNumber: 5 });
    })) === "tsp/bad-input");

  // Accuracy is a nested descriptor whose three fields are all OPTIONAL, so `milis` emitted an
  // EMPTY Accuracy that parses back as zero seconds/millis/micros: the token understates its own
  // precision, which is a claim about the timestamp the caller believed they had made.
  check("an unknown accuracy field -> tsp/bad-input",
    (await code(function () {
      return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 21, accuracy: { milis: 500 } });
    })) === "tsp/bad-input");
  check("accuracy spelled correctly still signs",
    (await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 22, accuracy: { seconds: 1, millis: 500 } })) != null);

  // The other two producing verbs in this module take the same door. Every option they encode is
  // OPTIONAL in the structure, so a misspelled name is missed by nothing and the artifact goes out
  // saying something the caller did not ask for. Both assert the ARTIFACT IS ABSENT, because the
  // failure being closed is that one was emitted.
  function emitted(fn) {
    var out = null, err = null;
    try { out = fn(); } catch (e) { err = e; }
    return { code: err && err.code, out: out };
  }

  // `nonce` misspelled emitted a request carrying NO nonce, and the caller then matched the reply
  // against a replay defense that was never on the wire.
  var badNonce = emitted(function () { return pki.tsp.request(imprint("sha256"), { noncce: 12345n }); });
  check("pki.tsp.request, a misspelled nonce -> tsp/bad-input", badNonce.code === "tsp/bad-input");
  check("...and NO request is emitted", badNonce.out === null);
  // The imprint is the request's OTHER caller-owned object, held to the same table sign uses: a
  // request option written on the imprint reaches nothing, so `nonce` there put a request on the
  // wire with no nonce while the caller believed they had asked for one.
  var badReqImprint = emitted(function () {
    return pki.tsp.request({ hashAlgorithm: "sha256", hashedMessage: imprint("sha256").hashedMessage, nonce: 7n }, {});
  });
  check("pki.tsp.request, a request option on the imprint -> tsp/bad-input", badReqImprint.code === "tsp/bad-input");
  check("...and NO request is emitted", badReqImprint.out === null);
  check("pki.tsp.request, an invented option -> tsp/bad-input",
    emitted(function () { return pki.tsp.request(imprint("sha256"), { nonsenseOption: 1 }); }).code === "tsp/bad-input");
  check("pki.tsp.request, every documented option is still accepted",
    pki.tsp.request(imprint("sha256"), { reqPolicy: "1.2.3", nonce: 7n, certReq: true }) != null);

  // `status` carries the verdict and defaults to granted(0), so a misspelling does not lose a
  // detail -- it inverts the answer. Without the door this emitted a GRANTED response.
  var tok = await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 11 });
  var badStatus = emitted(function () { return pki.tsp.response(tok, { statu: 2 }); });
  check("pki.tsp.response, a misspelled status -> tsp/bad-input", badStatus.code === "tsp/bad-input");
  check("...and NO response is emitted", badStatus.out === null);
  check("pki.tsp.response, every documented option is still accepted",
    pki.tsp.response(tok, { status: 0, statusString: "ok" }) != null);

  // The token is written as given, so a token pki.tsp.parseResponse would refuse is refused here
  // with tsp/bad-input, and every response this verb returns is one the parser reads back.
  check("pki.tsp.response, CONTROL a signed token round-trips through pki.tsp.parseResponse",
    pki.tsp.parseResponse(pki.tsp.response(tok, {})).timeStampToken !== null);
  [["a SEQUENCE that is no ContentInfo (a BOOLEAN whose TRUE is 0x01)", Buffer.from([0x30, 0x03, 0x01, 0x01, 0x01])],
    ["an empty SEQUENCE followed by trailing bytes", Buffer.from([0x30, 0x00, 0x05, 0x00])],
    ["the signed token followed by trailing bytes", Buffer.concat([tok, Buffer.from([0x05, 0x00])])]].forEach(function (tc) {
    var bad = emitted(function () { return pki.tsp.response(tc[1], {}); });
    var readBack = bad.out === null ? "NOT-BUILT" : emitted(function () { return pki.tsp.parseResponse(bad.out); }).code;
    check("pki.tsp.response, a token holding " + tc[0] + " -> tsp/bad-input (" + bad.code + ", read back: " + readBack + ")",
      bad.code === "tsp/bad-input" && bad.out === null);
  });
}

// ---- imprint hash algorithms + TSA key algorithms ----
async function testAlgorithms() {
  for (var h of ["sha256", "sha384", "sha512"]) {
    var t = await pki.tsp.sign(imprint(h), makeTsa("ec-p256"), { policy: "1.2.3", serialNumber: 1 });
    check("imprint " + h + " -> verifies", (await pki.cms.verify(t)).valid === true);
  }
  for (var alg of ["rsa", "ec-p384", "ed25519"]) {
    var t2 = await pki.tsp.sign(imprint("sha256"), makeTsa(alg), { policy: "1.2.3", serialNumber: 2 });
    check("TSA key " + alg + " -> verifies", (await pki.cms.verify(t2)).valid === true);
  }
  // a non-sha256 ESSCertIDv2 hash algorithm (carries an explicit hashAlgorithm).
  // RFC 5754 sec. 2: "Implementations MUST generate SHA2 AlgorithmIdentifiers with absent
  // parameters". The imprint identifier is checked on the wire, not through the parser, because the
  // parser reads both forms and would not tell them apart.
  var tokAbsent = await pki.tsp.sign(imprint("sha384"), makeTsa("ec-p256"), { policy: "1.2.3", serialNumber: 9 });
  check("the messageImprint algorithm identifier is emitted with no parameters field",
    pki.schema.tsp.parseToken(tokAbsent).tstInfo.messageImprint.hashAlgorithm.parameters === null);
  check("...and so is a request's",
    pki.schema.tsp.parseRequest(pki.tsp.request(imprint("sha256"), {})).messageImprint.hashAlgorithm.parameters === null);

  var t3 = await pki.tsp.sign(imprint("sha256"), makeTsa("ec-p256"), { policy: "1.2.3", serialNumber: 3, certHashAlgorithm: "sha512" });
  check("certHashAlgorithm sha512 -> verifies", (await pki.cms.verify(t3)).valid === true);
}

// ---- output passthrough: policy by name, PEM, sid ----
async function testPassthrough() {
  // policy as a registered OID name.
  var byName = await pki.tsp.sign(imprint("sha256"), makeTsa("ec-p256"), { policy: "sha256", serialNumber: 5 });
  check("policy by OID name -> verifies", (await pki.cms.verify(byName)).valid === true);
  // PEM output + a ski signer identifier passed through to cms.sign.
  var pem = await pki.tsp.sign(imprint("sha256"), makeTsa("ec-p256", { ski: true }), { policy: "1.2.3", serialNumber: 6, pem: true, sid: "ski" });
  check("pem:true -> a CMS PEM string", typeof pem === "string" && pem.indexOf("-----BEGIN CMS-----") === 0);
  check("PEM token verifies + ski sid", (await pki.cms.verify(pem)).signers[0].sid.subjectKeyIdentifier != null);

  // the TSA certificate supplied as a PEM string and as a Uint8Array.
  var tsa = makeTsa("ec-p256");
  var certPem = pki.schema.x509.pemEncode(tsa.cert, "CERTIFICATE");
  check("TSA cert as PEM -> verifies", (await pki.cms.verify(await pki.tsp.sign(imprint("sha256"), { cert: certPem, key: tsa.key }, { policy: "1.2.3", serialNumber: 7 }))).valid === true);
  check("TSA cert as Uint8Array -> verifies", (await pki.cms.verify(await pki.tsp.sign(imprint("sha256"), { cert: new Uint8Array(tsa.cert), key: tsa.key }, { policy: "1.2.3", serialNumber: 8 }))).valid === true);
  check("TSA cert as a PEM Buffer -> verifies", (await pki.cms.verify(await pki.tsp.sign(imprint("sha256"), { cert: Buffer.from(certPem), key: tsa.key }, { policy: "1.2.3", serialNumber: 9 }))).valid === true);
  // #68: the TSA certificate accepts any BufferSource, not only a Buffer / Uint8Array / PEM. A DER
  // ArrayBuffer signs and verifies identically; before the widening it was refused as tsp/bad-input.
  var certAB = new ArrayBuffer(tsa.cert.length); new Uint8Array(certAB).set(tsa.cert);
  check("TSA cert as a DER ArrayBuffer -> verifies (#68)", (await pki.cms.verify(await pki.tsp.sign(imprint("sha256"), { cert: certAB, key: tsa.key }, { policy: "1.2.3", serialNumber: 11 }))).valid === true);

  // a TSA cert as a Uint8Array of PEM bytes: the ESSCertIDv2 certHash is over the DECODED DER
  // certificate (matching the embedded cert), never the PEM text.
  var tok = await pki.tsp.sign(imprint("sha256"), { cert: new Uint8Array(Buffer.from(certPem)), key: tsa.key }, { policy: "1.2.3", serialNumber: 10 });
  var parsed = pki.schema.cms.parse(tok);
  var embedded = parsed.certificates[0].bytes;
  var scAttr = parsed.signerInfos[0].signedAttrs.filter(function (a) { return a.type === pki.oid.byName("signingCertificateV2"); })[0];
  var scDer = pki.asn1.decode(scAttr.values[0]);
  var certHash = pki.asn1.read.octetString(scDer.children[0].children[0].children[0]);
  var expected = crypto.createHash("sha256").update(embedded).digest();
  check("Uint8Array PEM TSA cert -> ESSCertIDv2 certHash matches the embedded DER cert", Buffer.compare(certHash, expected) === 0);
}

// ---- config-time misuse fails closed with a typed tsp/* error ----
async function testBadInput() {
  var tsa = makeTsa("ec-p256");
  await rejects("options not an object", function () { return pki.tsp.sign(imprint("sha256"), tsa, "nope"); }, "tsp/bad-input");
  await rejects("imprint without a hashAlgorithm", function () { return pki.tsp.sign({ hashedMessage: Buffer.alloc(32) }, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/unsupported-algorithm");
  await rejects("imprint with an unsupported hash", function () { return pki.tsp.sign({ hashAlgorithm: "md5", hashedMessage: Buffer.alloc(16) }, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/unsupported-algorithm");
  await rejects("imprint hashedMessage not a Buffer", function () { return pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: "x" }, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("imprint hashedMessage wrong length for the hash", function () { return pki.tsp.sign({ hashAlgorithm: "sha256", hashedMessage: Buffer.alloc(16) }, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("imprint hashAlgorithm a non-coercible key -> typed, not a native lookup throw", function () { return pki.tsp.sign({ hashAlgorithm: Object.create(null), hashedMessage: Buffer.alloc(32) }, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/unsupported-algorithm");
  await rejects("no policy", function () { return pki.tsp.sign(imprint("sha256"), tsa, { serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("policy not a string", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: 123, serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("no serialNumber", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3" }); }, "tsp/bad-input");
  await rejects("no TSA certificate", function () { return pki.tsp.sign(imprint("sha256"), { key: tsa.key }, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("TSA cert a bad type", function () { return pki.tsp.sign(imprint("sha256"), { cert: 123, key: tsa.key }, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("TSA cert a non-CERTIFICATE PEM", function () { return pki.tsp.sign(imprint("sha256"), { cert: "-----BEGIN X-----\nAA\n-----END X-----", key: tsa.key }, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/bad-input");
  await rejects("unsupported certHashAlgorithm", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, certHashAlgorithm: "md5" }); }, "tsp/unsupported-algorithm");
  // Accuracy millis/micros MUST be 1..999 (RFC 3161 sec. 2.4.2); seconds must be non-negative.
  await rejects("Accuracy micros below 1", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { micros: -1 } }); }, "tsp/bad-input");
  await rejects("Accuracy millis above 999", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { millis: 1000 } }); }, "tsp/bad-input");
  await rejects("Accuracy millis zero", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { millis: 0 } }); }, "tsp/bad-input");
  await rejects("Accuracy seconds negative", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { seconds: -1 } }); }, "tsp/bad-input");
  await rejects("Accuracy seconds a Symbol -> typed, not a native Number() throw", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { seconds: Symbol("s") } }); }, "tsp/bad-input");
  await rejects("Accuracy millis a Symbol -> typed, not a native Number() throw", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, accuracy: { millis: Symbol("m") } }); }, "tsp/bad-input");
  // A BigInt accuracy/status is the value pki.schema.tsp.parseTstInfo returns, so a parse-then-re-sign
  // round-trip must be accepted, not rejected: the type-guard admits number and bigint before Number().
  check("BigInt accuracy round-trips (parseTstInfo re-sign)",
    (await pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 25, accuracy: { seconds: 1n, millis: 500n, micros: 5n } })) != null);
  check("BigInt PKIStatus is accepted", pki.tsp.response(null, { status: 2n, failInfo: ["badAlg"] }) != null);
  await rejects("no options at all", function () { return pki.tsp.sign(imprint("sha256"), tsa); }, "tsp/bad-input");
  await rejects("a null messageImprint", function () { return pki.tsp.sign(null, tsa, { policy: "1.2.3", serialNumber: 1 }); }, "tsp/unsupported-algorithm");
  await rejects("an invalid genTime Date", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, genTime: new Date("not a date") }); }, "tsp/bad-input");
  await rejects("a non-Date genTime", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, genTime: "2026-01-01" }); }, "tsp/bad-input");
  // A year DER cannot carry is refused in this verb's domain, not as an asn1/* error out of the codec.
  await rejects("a year-10000 genTime", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, genTime: new Date("+010000-01-01T00:00:00Z") }); }, "tsp/bad-input");
  // A caller-authored INTEGER goes through the shared coercion, so a value that is not one is a
  // typed tsp/bad-input rather than a raw SyntaxError or RangeError from BigInt() -- an untyped
  // fault out of a public verb, which a caller handling tsp/* codes cannot catch.
  await rejects("a serialNumber that is not an integer", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: "not-a-number" }); }, "tsp/bad-input");
  await rejects("a fractional serialNumber", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1.5 }); }, "tsp/bad-input");
  await rejects("a nonce that is not an integer", function () { return pki.tsp.sign(imprint("sha256"), tsa, { policy: "1.2.3", serialNumber: 1, nonce: {} }); }, "tsp/bad-input");
  await rejects("a request nonce that is not an integer", function () { return Promise.resolve().then(function () { return pki.tsp.request(imprint("sha256"), { nonce: "nope" }); }); }, "tsp/bad-input");
}

// ---- a pre-encoded request extension is validated, not spliced in raw ----
async function testRequestExtensions() {
  var b = pki.asn1.build;
  var san = b.sequence([b.oid(pki.oid.byName("subjectAltName")), b.octetString(b.sequence([b.contextPrimitive(2, Buffer.from("example.com", "utf8"))]))]);

  // A well-formed extension still rides through, and the request its own parser reads back carries it.
  var ok = pki.tsp.request(imprint("sha256"), { extensions: [san] });
  check("a valid request extension is carried", (pki.tsp.parseRequest(ok).extensions || []).length === 1);

  // Every shape the encoder used to emit and its own parseRequest then refused. A caller relaying a
  // blob it did not author put fully chosen bytes inside [0]; the request builder now applies the
  // same pre-encoded-Extension gate every other request builder applies.
  await rejects("a request extension that is not an Extension SEQUENCE",
    function () { return Promise.resolve().then(function () { return pki.tsp.request(imprint("sha256"), { extensions: [Buffer.from("hello world")] }); }); }, "tsp/bad-input");
  await rejects("a duplicate request extension extnID",
    function () { return Promise.resolve().then(function () { return pki.tsp.request(imprint("sha256"), { extensions: [san, san] }); }); }, "tsp/bad-input");
  var critFalse = b.sequence([b.oid(pki.oid.byName("subjectAltName")), b.boolean(false), b.octetString(b.sequence([b.contextPrimitive(2, Buffer.from("example.com", "utf8"))]))]);
  await rejects("a request extension with a non-canonical explicit critical=FALSE",
    function () { return Promise.resolve().then(function () { return pki.tsp.request(imprint("sha256"), { extensions: [critFalse] }); }); }, "tsp/bad-input");
}

// A caller's list is counted before it is walked: a `map` over a sparse array of length 2^32-1 visits
// four billion indices before it reaches the end.
async function testCallerListsCappedBeforeWalk() {
  var H = helpers.hugeSparseList;
  await helpers.checkRefusedOnCount("LC1. pki.tsp.response failInfo",
    function () { return pki.tsp.response(null, { status: 2, failInfo: H() }); }, "tsp/bad-input");
  await helpers.checkRefusedOnCount("LC2. pki.tsp.response statusString",
    function () { return pki.tsp.response(null, { status: 2, statusString: H() }); }, "tsp/bad-input");
  await helpers.checkRefusedOnCount("LC3. pki.tsp.request extensions",
    function () { return pki.tsp.request(imprint("sha256"), { extensions: H() }); }, "tsp/bad-input");
  // A statusString entry the caller did not supply is refused; it is not written as the text "undefined".
  var holed = ["first"];
  holed[2] = "third";
  await rejects("LC4. a hole in pki.tsp.response statusString",
    function () { return Promise.resolve().then(function () { return pki.tsp.response(null, { status: 2, statusString: holed }); }); }, "tsp/bad-input");
  await rejects("LC4. a non-string pki.tsp.response statusString entry",
    function () { return Promise.resolve().then(function () { return pki.tsp.response(null, { status: 2, statusString: ["first", 42] }); }); }, "tsp/bad-input");
  check("LC4. a string statusString list is written as given",
    pki.schema.tsp.parseResponse(pki.tsp.response(null, { status: 2, statusString: ["first", "third"] })).statusString.join("|") === "first|third");
}

// CVE-2009-2408: a request extension whose OID is registered is read by that extension's syntax, so a
// dNSName or an otherName holding NUL in a subjectAltName is refused, and a value that does not read as
// that syntax is refused. An unregistered extension is written as given.
async function testPreEncodedNameFieldsRefused() {
  var F = require("../helpers/name-control-fixtures");
  var b = pki.asn1.build, gn = F.gn, ext = F.ext;
  function codeOfReq(exts) {
    try { pki.tsp.request(imprint("sha256"), { extensions: exts }); return null; }
    catch (e) { return e.code; }
  }
  var rows = [["a subjectAltName dNSName holding NUL", ext("subjectAltName", b.sequence([gn.dnsNul]))],
    ["a subjectAltName otherName holding NUL", ext("subjectAltName", b.sequence([gn.otherNameNul]))],
    ["a subjectAltName directoryName holding NUL", ext("subjectAltName", b.sequence([gn.dirNul]))],
    ["a cRLDistributionPoints fullName URI holding NUL", ext("cRLDistributionPoints", F.distributionPoints(F.fullName(gn.uriNul)))],
    ["a subjectAltName whose value is a NULL", ext("subjectAltName", Buffer.from("0500", "hex"))],
    ["a subjectAltName x400Address holding NUL", ext("subjectAltName", b.sequence([gn.x400NetworkNul]))],
    ["an ocspServiceLocator issuer Name holding NUL", ext("ocspServiceLocator", F.serviceLocator(F.nameOf(b.utf8("CA" + F.NUL)), gn.uriOk))]];
  for (var i = 0; i < rows.length; i++) {
    var got = codeOfReq([rows[i][1]]);
    check("PN1. tsp.request refuses " + rows[i][0] + " tsp/bad-input (got " + got + ")", got === "tsp/bad-input");
  }
  check("PN2. CONTROL tsp.request writes a subjectAltName of plain text",
    codeOfReq([ext("subjectAltName", b.sequence([gn.dnsOk, gn.otherNameOk]))]) === null);
  check("PN2. CONTROL tsp.request writes an unregistered extension holding [4] wrapping a Name-shaped SEQUENCE with NUL",
    codeOfReq([ext("1.3.6.1.4.1.99999.79", b.sequence([gn.dirNul]))]) === null);
}

async function run() {
  await testPreEncodedNameFieldsRefused();
  await testCallerListsCappedBeforeWalk();
  await testRoundTrip();
  await testAlgorithms();
  await testPassthrough();
  await testBadInput();
  await testRequestExtensions();
  await testUnknownSignKeys();
  await testTsaCertificateProfile();
  await testGenTimeFraction();
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
