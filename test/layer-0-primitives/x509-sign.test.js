// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// RED conformance vectors for pki.x509.sign -- the X.509 certificate-issuance producing side
// (RFC 5280 sec. 4). Every vector drives the shipped consumer pki.x509.sign(spec, issuer, opts)
// and asserts through pki.schema.x509.parse round-trip, pki.path.validate, or err.code. Keys come
// from the makeSigner / makeCompositeSigner helpers (real runtime keypairs, every algorithm arm).

var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;
var makeSigner = signing.makeSigner;
var makeCompositeSigner = signing.makeCompositeSigner;
var asn1 = pki.asn1;

async function codeOf(promise) {
  try { await promise; return null; }
  catch (e) { return e && e.code; }
}

var NB = new Date("2026-01-01T00:00:00Z");
var NA = new Date("2030-01-01T00:00:00Z");
var IN_WINDOW = new Date("2027-06-01T00:00:00Z");

// A self-signed anchor tuple path.validate accepts for a cert we just issued.
function anchorFor(cert) {
  return { name: cert.subject, publicKey: cert.subjectPublicKeyInfo.bytes, algorithm: cert.subjectPublicKeyInfo.algorithm.oid };
}

// ---- round-trip + byte-stability -------------------------------------------

async function testRoundTrip() {
  var s = makeSigner("ec-p256");
  var der = await pki.x509.sign({
    serialNumber: 0x1234n,
    subject: "Test Root",
    subjectPublicKey: s.spki,
    notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign", "cRLSign"], subjectKeyIdentifier: true },
  }, { key: s.key });

  check("sign returns a Buffer", Buffer.isBuffer(der));
  var c = pki.schema.x509.parse(der);
  check("round-trip version = 3", c.version === 3);
  check("round-trip serialNumberHex", c.serialNumberHex === "1234");
  check("round-trip subject CN", /Test Root/.test(c.subject.dn));
  check("self-signed issuer == subject", c.issuer.dn === c.subject.dn);
  check("round-trip notBefore Date", c.validity.notBefore.getTime() === NB.getTime());
  check("round-trip notAfter Date", c.validity.notAfter.getTime() === NA.getTime());
  check("round-trip SPKI bytes", Buffer.compare(c.subjectPublicKeyInfo.bytes, s.spki) === 0);
  check("round-trip has 3 extensions", c.extensions.length === 3);

  // tbsBytes is the exact signed range -- re-parsing must recover the identical bytes that were signed.
  var reparsed = pki.schema.x509.parse(der);
  check("tbsBytes byte-stable across re-parse", Buffer.compare(c.tbsBytes, reparsed.tbsBytes) === 0);

  // inner tbs.signature == outer signatureAlgorithm (RFC 5280 sec. 4.1.1.2) -- else parse throws.
  check("inner==outer sig alg (parse accepted)", c.signatureAlgorithm.name === c.tbsSignatureAlgorithm.name);
}

async function testPemOutput() {
  var s = makeSigner("ed25519");
  var pem = await pki.x509.sign({ subject: "PEM", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key }, { pem: true });
  check("opts.pem returns a string", typeof pem === "string");
  check("opts.pem has BEGIN CERTIFICATE", /-----BEGIN CERTIFICATE-----/.test(pem));
  var der = pki.schema.x509.pemDecode(pem);
  check("PEM decodes to a parseable cert", pki.schema.x509.parse(der).subject.dn.length > 0);

  // Malformed authoring input is refused with this module's typed error. A name given as an array
  // with a hole in it reached the encoder, whose per-element map leaves the hole in place, so the
  // failure surfaced as a bare TypeError from inside the builder rather than as a verdict a caller
  // can act on. Every other authoring list already refuses one.
  function holed() { var a = []; a[2] = { commonName: "t" }; return a; }
  check("a sparse subject array is a typed refusal",
    (await codeOf(pki.x509.sign({ subject: holed(), subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key }))) === "x509/bad-input");
  check("a sparse issuer name array is a typed refusal",
    (await codeOf(pki.x509.sign({ subject: "t", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key, name: holed(), publicKey: s.spki }))) === "x509/bad-input");
  // A hole before any element is the same fault; the first index is not special.
  var leading = []; leading[1] = { commonName: "t" };
  check("a hole at the head of the array is refused too",
    (await codeOf(pki.x509.sign({ subject: leading, subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key }))) === "x509/bad-input");
  // A dense array still builds.
  check("a dense subject array still signs",
    Buffer.isBuffer(await pki.x509.sign({ subject: [{ commonName: "t" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key })));
}

// ---- independent verification (path.validate) ------------------------------

async function testSelfSignedValidates() {
  var s = makeSigner("ed25519");
  var der = await pki.x509.sign({
    subject: "Root CA", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: s.key });
  var c = pki.schema.x509.parse(der);
  var res = await pki.path.validate([c], { time: IN_WINDOW, trustAnchors: anchorFor(c) });
  check("self-signed cert path.validate valid", res.valid === true);

  // flip one signed byte -> signature must fail.
  var bad = Buffer.from(der); bad[bad.length - 1] ^= 0xff;
  var resBad = await pki.path.validate([pki.schema.x509.parse(bad)], { time: IN_WINDOW, trustAnchors: anchorFor(c) });
  check("tampered signature -> invalid", resBad.valid === false);
}

async function testCaSignedLeaf() {
  var ca = makeSigner("ec-p256");
  var caDer = await pki.x509.sign({
    subject: "Issuing CA", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true },
  }, { key: ca.key });
  var caCert = pki.schema.x509.parse(caDer);

  var leaf = makeSigner("ed25519");
  var leafDer = await pki.x509.sign({
    subject: "leaf.example.com", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA,
    extensions: { keyUsage: ["digitalSignature"], subjectAltName: [{ dNSName: "leaf.example.com" }], authorityKeyIdentifier: true },
  }, { cert: caCert, key: ca.key });
  var leafCert = pki.schema.x509.parse(leafDer);

  check("leaf issuer dnEquals CA subject", leafCert.issuer.dn === caCert.subject.dn);
  // The RFC 5280 path excludes the anchor: the leaf, issued directly by the CA, validates to the CA anchor.
  var res = await pki.path.validate([leafCert], { time: IN_WINDOW, trustAnchors: anchorFor(caCert) });
  check("CA-signed leaf validates to the CA anchor", res.valid === true);
}

// ---- every algorithm arm ---------------------------------------------------

async function testAlgorithmArms() {
  var arms = ["rsa", "rsa-pss", "ec-p256", "ec-p384", "ec-p521", "ed25519", "ed448",
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    "slh-dsa-sha2-128f", "slh-dsa-shake-256s"];
  for (var i = 0; i < arms.length; i++) {
    var alg = arms[i];
    var s = makeSigner(alg);
    var opts = alg === "rsa-pss" ? { pss: true } : {};
    var der = await pki.x509.sign({
      subject: alg + " signer", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
    }, { key: s.key }, opts);
    var c = pki.schema.x509.parse(der);
    var res = await pki.path.validate([c], { time: IN_WINDOW, trustAnchors: anchorFor(c) });
    check(alg + " self-signed cert verifies", res.valid === true);
  }
}

async function testCompositeArm() {
  // Use one supported composite arm from the helper.
  var arm = "id-MLDSA65-ECDSA-P256-SHA512";
  var cs;
  try { cs = makeCompositeSigner(arm); }
  catch (_e) { check("composite arm " + arm + " available", false); return; }
  var der = await pki.x509.sign({
    subject: "composite CA", subjectPublicKey: cs.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: cs.key });
  var c = pki.schema.x509.parse(der);
  var res = await pki.path.validate([c], { time: IN_WINDOW, trustAnchors: anchorFor(c) });
  check("composite self-signed cert verifies", res.valid === true);
  // a mismatched composite signer (a different composite key pair claiming this SPKI) fails the
  // post-sign composite verify -- the certificate would not chain.
  var cs2 = makeCompositeSigner(arm);
  check("mismatched composite signer -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "composite", subjectPublicKey: cs.spki, notBefore: NB, notAfter: NA }, { name: "CA", publicKey: cs.spki, key: cs2.key })) === "x509/bad-input");
}

// ---- version coherence -----------------------------------------------------

async function testVersionCoherence() {
  var s = makeSigner("ed25519");
  // A spec naming no extensions still carries the subjectKeyIdentifier the signer emits by default,
  // so it is v3; the one way to a v1 certificate is a self-signed end entity that opts out of it,
  // and that certificate OMITS the [0] version tag (DER DEFAULT).
  var v3d = await pki.x509.sign({ subject: "v3d", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key });
  check("no extensions -> version 3 (the default subjectKeyIdentifier is present)", pki.schema.x509.parse(v3d).version === 3);
  var v1 = await pki.x509.sign({ subject: "v1", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { subjectKeyIdentifier: false } }, { key: s.key });
  var c1 = pki.schema.x509.parse(v1);
  check("a self-signed end entity opting out of the SKI -> version 1", c1.version === 1);
  // the raw tbs must have no context-[0] version wrapper as its first element (it is the serial INTEGER).
  var tbs = asn1.decode(v1).children[0];
  check("v1 omits the [0] version tag", !(tbs.children[0].tagClass === "context" && tbs.children[0].tagNumber === 0));

  // extensions -> v3.
  var v3 = await pki.x509.sign({ subject: "v3", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { keyUsage: ["digitalSignature"] } }, { key: s.key });
  check("extensions -> version 3", pki.schema.x509.parse(v3).version === 3);
}

// ---- serial bounds (RFC 5280 sec. 4.1.2.2) ---------------------------------

async function testSerialBounds() {
  var s = makeSigner("ed25519");
  var base = { subject: "serial", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA };
  check("serial 0 -> x509/bad-serial", await codeOf(pki.x509.sign(Object.assign({ serialNumber: 0n }, base), { key: s.key })) === "x509/bad-serial");
  check("serial negative -> x509/bad-serial", await codeOf(pki.x509.sign(Object.assign({ serialNumber: -5n }, base), { key: s.key })) === "x509/bad-serial");
  // 21-octet serial (magnitude needs 21 content octets) -> rejected.
  var big = BigInt("0x" + "ff".repeat(21));
  check("21-octet serial -> x509/bad-serial", await codeOf(pki.x509.sign(Object.assign({ serialNumber: big }, base), { key: s.key })) === "x509/bad-serial");
  // a valid 20-octet positive serial is accepted.
  var ok = BigInt("0x7f" + "ab".repeat(19));
  var der = await pki.x509.sign(Object.assign({ serialNumber: ok }, base), { key: s.key });
  check("20-octet serial accepted", pki.schema.x509.parse(der).serialNumberHex === ok.toString(16));
  // #68: a byte-magnitude serialNumber accepts any BufferSource, not only a Buffer. An ArrayBuffer of
  // the magnitude bytes signs the same serial; before the widening it was rejected as x509/bad-serial.
  var serX509AB = new ArrayBuffer(2); new Uint8Array(serX509AB).set([0x7f, 0xab]);
  check("serialNumber as an ArrayBuffer accepted (#68)",
    pki.schema.x509.parse(await pki.x509.sign(Object.assign({ serialNumber: serX509AB }, base), { key: s.key })).serialNumberHex === "7fab");
}

// ---- validity encoding auto-selection (RFC 5280 sec. 4.1.2.5) --------------

async function testValidityEncoding() {
  var s = makeSigner("ed25519");
  // notBefore 2048 -> UTCTime; notAfter 2051 -> GeneralizedTime (one cert mixes arms).
  var der = await pki.x509.sign({
    subject: "validity", subjectPublicKey: s.spki,
    notBefore: new Date("2048-06-01T00:00:00Z"), notAfter: new Date("2051-06-01T00:00:00Z"),
  }, { key: s.key });
  // locate the validity SEQUENCE ([version], serial, sigAlg, issuer, VALIDITY, subject, spki, ...).
  var tbs = asn1.decode(der).children[0];
  var hasVersion = tbs.children[0].tagClass === "context" && tbs.children[0].tagNumber === 0;
  var val = tbs.children[hasVersion ? 4 : 3];
  check("notBefore <=2049 is UTCTime", val.children[0].tagClass === "universal" && val.children[0].tagNumber === 23);
  check("notAfter >=2050 is GeneralizedTime", val.children[1].tagClass === "universal" && val.children[1].tagNumber === 24);
  var c = pki.schema.x509.parse(der);
  check("mixed-arm validity round-trips notBefore", c.validity.notBefore.getUTCFullYear() === 2048);
  check("mixed-arm validity round-trips notAfter", c.validity.notAfter.getUTCFullYear() === 2051);

  // Invalid Date -> throws.
  check("Invalid Date notAfter -> throws", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: new Date("nonsense") }, { key: s.key })) !== null);
  // A year DER cannot carry is refused in this verb's domain, not as an asn1/* error out of the codec.
  check("year-10000 notAfter -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: new Date("+010000-01-01T00:00:00Z") }, { key: s.key })) === "x509/bad-input");
  check("year-10000 notBefore -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: new Date("+010000-01-01T00:00:00Z"), notAfter: new Date("+010001-01-01T00:00:00Z") }, { key: s.key })) === "x509/bad-input");
  // notBefore after notAfter -> config-time reject.
  check("notBefore after notAfter -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NA, notAfter: NB }, { key: s.key })) === "x509/bad-input");
}

// ---- DER canonical / cross-field -------------------------------------------

async function testDerCanonical() {
  var s = makeSigner("ed25519");
  // basicConstraints cA=FALSE (default) -> the cA field is OMITTED (empty SEQUENCE).
  var der = await pki.x509.sign({
    subject: "ee", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: false }, keyUsage: ["digitalSignature"] },
  }, { key: s.key });
  var c = pki.schema.x509.parse(der);
  var bc = c.extensions.filter(function (x) { return (x.name || x.oid) === "basicConstraints"; })[0];
  check("basicConstraints present", !!bc);
  // decode the extnValue: cA=FALSE must be an empty SEQUENCE (no boolean).
  var bcVal = asn1.decode(bc.value);
  check("cA=FALSE omits the boolean (empty BasicConstraints SEQUENCE)", bcVal.children.length === 0);

  // a critical extension emits critical TRUE; a non-critical one omits the boolean. keyUsage is critical.
  var kuExt = c.extensions.filter(function (x) { return (x.name || x.oid) === "keyUsage"; })[0];
  check("keyUsage critical", kuExt.critical === true);
  check("basicConstraints critical (CA policy default)", bc.critical === true);
}

async function testKeyUsageMinimalBits() {
  var s = makeSigner("ed25519");
  // digitalSignature (bit 0) only -> minimal BIT STRING: 1 value byte 0x80, unused-bits 7.
  var der = await pki.x509.sign({
    subject: "ku", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { keyUsage: ["digitalSignature"] },
  }, { key: s.key });
  var c = pki.schema.x509.parse(der);
  var ku = c.extensions.filter(function (x) { return (x.name || x.oid) === "keyUsage"; })[0];
  var bs = asn1.decode(ku.value);
  check("keyUsage digitalSignature: unused-bits 7", bs.content[0] === 7);
  check("keyUsage digitalSignature: single 0x80 byte", bs.content.length === 2 && bs.content[1] === 0x80);
}

// ---- cross-field CA coherence ----------------------------------------------

async function testCaCrossField() {
  var s = makeSigner("ed25519");
  var base = { subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA };
  // keyCertSign without cA=TRUE -> config-time throw.
  check("keyCertSign without cA -> throws", await codeOf(pki.x509.sign(Object.assign({ extensions: { keyUsage: ["keyCertSign"], basicConstraints: { cA: false } } }, base), { key: s.key })) !== null);
  // pathLen without cA -> throws.
  check("pathLen without cA -> throws", await codeOf(pki.x509.sign(Object.assign({ extensions: { basicConstraints: { cA: false, pathLen: 2 } } }, base), { key: s.key })) !== null);
  // a proper CA cert with pathLen 0 is accepted.
  var der = await pki.x509.sign(Object.assign({ extensions: { basicConstraints: { cA: true, pathLen: 0 }, keyUsage: ["keyCertSign"] } }, base), { key: s.key });
  check("CA with pathLen 0 accepted", pki.schema.x509.parse(der).version === 3);

  /* RFC 8813 sec. 3 makes keyEncipherment and dataEncipherment a MUST NOT for an id-ecPublicKey
     subject key, and the producer check is what stops the toolkit emitting one. Measured before the
     rule existed: both were EMITTED and `pki.lint.certificate` reported no error-severity finding.
     The signer is held to the rfc5280 profile on every call, and sec. 4.2.1.3 of that document is
     the clause that delegates the per-algorithm bits, so the row runs here. */
  var ec = makeSigner("ec-p256");
  function ecSpec(usages) {
    return { subject: "ec usage", subjectPublicKey: ec.spki, notBefore: NB, notAfter: NA,
      extensions: { keyUsage: usages } };
  }
  check("an EC spec asserting keyEncipherment is refused by the producer check",
    await codeOf(pki.x509.sign(ecSpec(["keyEncipherment"]), { key: ec.key })) === "x509/profile-violation");
  check("an EC spec asserting dataEncipherment is refused too",
    await codeOf(pki.x509.sign(ecSpec(["dataEncipherment"]), { key: ec.key })) === "x509/profile-violation");
  check("CONTROL an EC spec asserting keyAgreement still signs",
    Buffer.isBuffer(await pki.x509.sign(ecSpec(["keyAgreement"]), { key: ec.key })));
  check("CONTROL an EC spec asserting digitalSignature still signs",
    Buffer.isBuffer(await pki.x509.sign(ecSpec(["digitalSignature"]), { key: ec.key })));
  // CONTROL: the rule is the subject key's, so an RSA key still takes the key-transport bit.
  var rsaSigner = makeSigner("rsa");
  check("CONTROL an RSA spec asserting keyEncipherment still signs",
    Buffer.isBuffer(await pki.x509.sign({ subject: "rsa usage", subjectPublicKey: rsaSigner.spki,
      notBefore: NB, notAfter: NA, extensions: { keyUsage: ["keyEncipherment"] } }, { key: rsaSigner.key })));
  // The escape an operator reproducing a real misissuance needs is still the one the gate documents.
  check("CONTROL profile \"none\" emits what the spec describes",
    Buffer.isBuffer(await pki.x509.sign(ecSpec(["keyEncipherment"]), { key: ec.key }, { profile: "none" })));
}

/** The producer check runs `pki.lint` over the certificate this spec describes and refuses to sign one
 *  that violates the profile. It reads the findings out of a list, and a list built by storing at an
 *  index has no own property at the index it stores to, so an accessor inherited from
 *  `Array.prototype` took each finding as it was collected and the index answered with the accessor's
 *  value instead. A benign severity there stood in for the error finding and the certificate was
 *  signed: measured, a CA certificate whose key usage omits keyCertSign, which is exactly what this
 *  check exists to refuse. The vector asserts the refusal still arrives, and that nothing was
 *  swallowed on the way, so the list is built by defining its indexes rather than by storing. */
async function testProducerCheckUnderIndexAccessor() {
  var s = makeSigner("ed25519");
  var spec = {
    subject: "accessor CA", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["digitalSignature"] },
  };
  check("a CA spec without keyCertSign is refused by the producer check",
    await codeOf(pki.x509.sign(spec, { key: s.key })) === "x509/profile-violation");

  // Built BEFORE the accessor is installed, so the getter never calls back into the subject.
  var benign = { severity: "info", id: "probe/benign", citation: "probe", message: "probe" };
  var run = await helpers.substituteIndex(0, benign, function () {
    return pki.x509.sign(spec, { key: s.key });
  });
  check("...and it is still refused with a benign finding inherited at an array index",
    run.error !== null && run.error.code === "x509/profile-violation");
  check("...naming the rule the spec violates rather than the inherited one",
    run.error !== null && String(run.error.message).indexOf("lint/rfc5280/ca-without-keycertsign") !== -1);
  check("...and no certificate was returned", run.value === null);
  check("...and no finding was taken by the accessor on the way (" + run.swallowed + " swallowed)",
    run.swallowed === 0);
}

// ---- fail-closed -----------------------------------------------------------

// A list in the spec is counted before it is walked: a sparse array whose length is 2^32-1 holds no
// element, and a walk over it visits four billion indices. Each extension refuses it on its count.
async function testSpecListsCappedBeforeWalk() {
  var s = makeSigner("ed25519");
  function hugeSparse() { var a = []; a.length = 4294967295; return a; }
  var fields = ["subjectAltName", "issuerAltName", "extendedKeyUsage", "keyUsage", "certificatePolicies"];
  for (var i = 0; i < fields.length; i++) {
    var exts = {};
    exts[fields[i]] = hugeSparse();
    var t0 = helpers.monotonicNow();
    var c = await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts }, { key: s.key }));
    var ms = helpers.monotonicNow() - t0;
    check("SC" + (i + 1) + ". extensions." + fields[i] + " of length 2^32-1 is refused on its count in under a second (" + c + ", " + ms + " ms)",
      c === "x509/bad-input" && ms < 1000);
  }
  // keyUsage is read once: an own accessor at index 0 answers digitalSignature to its first read and
  // keyCertSign to every later one, and the keyCertSign-requires-cA check is decided on the value that
  // is encoded.
  var reads = 0, ku = [];
  Object.defineProperty(ku, 0, { enumerable: true, configurable: true,
    get: function () { reads += 1; return reads === 1 ? "digitalSignature" : "keyCertSign"; } });
  var der = null, code = null;
  try { der = await pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { keyUsage: ku } }, { key: s.key }); }
  catch (e) { code = e.code; }
  // BIT STRING { digitalSignature } is 03 02 07 80; keyCertSign would set bit 5.
  var kuExt = der === null ? [] : pki.schema.x509.parse(der).extensions.filter(function (e) { return e.name === "keyUsage"; });
  check("SC6. keyUsage is read once, and the bit the cA check passed is the bit encoded (code=" + code + ", reads=" + reads + ")",
    reads === 1 && (der === null || (kuExt.length === 1 && Buffer.compare(kuExt[0].value, Buffer.from([3, 2, 7, 0x80])) === 0)));
}

async function testFailClosed() {
  var s = makeSigner("ed25519");
  var base = { subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA };
  // empty issuer DN (explicit empty array) -> x509/bad-issuer.
  check("empty issuer -> x509/bad-issuer", await codeOf(pki.x509.sign(base, { name: [], key: s.key, publicKey: s.spki })) === "x509/bad-issuer");
  // a key/scheme mismatch (sign an EC-keyed cert with an Ed25519 private key) -> x509/bad-input.
  var ec = makeSigner("ec-p256");
  check("key mismatch -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: ec.spki, notBefore: NB, notAfter: NA }, { name: "x", publicKey: ec.spki, key: s.key })) === "x509/bad-input");
  // missing subjectPublicKey -> throws.
  check("missing subjectPublicKey -> throws", await codeOf(pki.x509.sign({ subject: "x", notBefore: NB, notAfter: NA }, { key: s.key })) !== null);
  // a typo'd extension key is rejected at config-time (not silently dropped).
  check("unknown extension key -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { keyUsag: ["digitalSignature"] } }, { key: s.key })) === "x509/bad-input");

  // The SPEC itself gets the same door the extensions sub-object already had. Without it a
  // misspelled `extension` produced a SIGNED CERTIFICATE CARRYING NO EXTENSIONS: the caller asked
  // for basicConstraints and keyUsage and got neither, with nothing to read as a failure. The
  // artifact is asserted absent, not merely the code, because the failure was that one WAS emitted.
  async function specReject(spec, issuer) {
    var emitted = null, err = null;
    try { emitted = await pki.x509.sign(spec, issuer || { key: s.key }); } catch (e) { err = e; }
    return { code: err && err.code, msg: (err && err.message) || "", emitted: emitted };
  }
  var typo = await specReject({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extension: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } });
  check("spec.extension (typo for extensions) -> x509/bad-input", typo.code === "x509/bad-input");
  check("...and NO certificate is emitted", typo.emitted === null);
  check("...and the message names the offending key", /extension/.test(typo.msg));

  var invented = await specReject({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, pathLenConstraint: 0 });
  check("an invented spec key -> x509/bad-input", invented.code === "x509/bad-input" && invented.emitted === null);

  // The issuer is argument TWO. Nesting it in the spec silently self-signed, which reads as a
  // toolkit bug rather than a mis-shaped call, so the door has to cover this spelling too.
  var nested = await specReject({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, issuer: { key: s.key } });
  check("spec.issuer (the issuer is argument two) -> x509/bad-input", nested.code === "x509/bad-input" && nested.emitted === null);

  // The other two caller-owned objects get the same treatment: one door per argument, so no
  // argument is the one nobody thought to gate. On the issuer the door carries a verdict of its
  // own: the issuing certificate is OPTIONAL, so a dropped one falls through to self-signing
  // rather than being missed. This spec certifies the signer's own key, which is what a
  // cross-certificate or a re-issue looks like, so the key/public-key correspondence check
  // cannot tell the two apart -- without the door the misspelling below emits a certificate
  // naming its own subject as its issuer, and nothing in the result says so.
  var badIssuer = await specReject({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
    { key: s.key, certificate: s.cert });
  check("an unknown issuer key -> x509/bad-input", badIssuer.code === "x509/bad-input" && badIssuer.emitted === null);

  // The control that gives the vector above its meaning. Spelled correctly, this same call is
  // REFUSED: the supplied issuer is not a CA. So the misspelling did not merely lose a field, it
  // routed around that refusal and emitted a certificate -- the door restores the verdict the
  // correctly-spelled call gets.
  check("cert spelled correctly -> refused, the issuer is not a CA",
    await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key, cert: s.cert })) === "x509/bad-input");

  // The issuer has two mutually exclusive FORMS: an issuing certificate, or an explicit name plus
  // public key. The certificate branch wins whenever cert is present and neither name nor publicKey
  // is read on it, so a caller who supplied both got a certificate issued by the CERT's DN while
  // having named a different issuer -- the same silent discard a misspelling produces.
  var ca = makeSigner("ec-p256");
  var caCert = pki.schema.x509.parse(await pki.x509.sign({
    subject: "Issuing CA", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: ca.key }));
  var mixedIssuer = await specReject(base, { key: ca.key, cert: caCert, name: "Different CA" });
  check("an issuing cert mixed with an explicit name -> x509/bad-input", mixedIssuer.code === "x509/bad-input");
  check("...and NO certificate is emitted", mixedIssuer.emitted === null);
  check("each issuer form on its own still signs",
    (await pki.x509.sign(base, { key: ca.key, cert: caCert })) != null &&
    (await pki.x509.sign(base, { key: ca.key, name: "Explicit CA", publicKey: ca.spki })) != null);

  var badOpts = null;
  try { await pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key }, { digestAlgorithms: "sha256" }); }
  catch (e) { badOpts = e; }
  check("an unknown option -> x509/bad-input", badOpts && badOpts.code === "x509/bad-input");

  // The six real spec keys still round-trip, so the table admits what the producer reads.
  check("every documented spec key is still accepted", (await pki.x509.sign({
    subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, serialNumber: 42n,
    extensions: { keyUsage: ["digitalSignature"] },
  }, { key: s.key })) != null);
  // a malformed subject SPKI is rejected at issuance (validated before it is embedded raw).
  var B = pki.asn1.build;
  check("non-DER subjectPublicKey -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: Buffer.from([0x30, 0x05]), notBefore: NB, notAfter: NA }, { key: s.key })) === "x509/bad-input");   // truncated SEQUENCE
  check("structurally-wrong subjectPublicKey -> typed x509/* error", /^x509\//.test(await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: B.sequence([B.integer(1n), B.integer(2n)]), notBefore: NB, notAfter: NA }, { key: s.key })) || ""));
  // a malformed pre-encoded extension is rejected before signing.
  check("malformed pre-encoded extension -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [B.sequence([B.integer(1n)])] }, { key: s.key })) === "x509/bad-input");
  // a malformed raw Name DER (the escape hatch) is validated before embedding.
  check("non-DER raw subject Name -> x509/bad-name", await codeOf(pki.x509.sign({ subject: Buffer.from([1, 2, 3]), subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key })) === "x509/bad-name");
  check("structurally-wrong raw Name (RDN not a SET) -> x509/bad-rdn", await codeOf(pki.x509.sign({ subject: B.sequence([B.integer(1n)]), subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key })) === "x509/bad-rdn");
  // duplicate extension in the array form is rejected (RFC 5280 sec. 4.2).
  var kuExt = B.sequence([B.oid(pki.oid.byName("keyUsage")), B.octetString(B.namedBitString([0]))]);
  check("duplicate extension in the array form -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [kuExt, kuExt] }, { key: s.key })) === "x509/bad-input");
  // a pre-encoded extension with an explicit critical=FALSE is non-canonical DER (DEFAULT must be omitted).
  var critFalse = B.sequence([B.oid(pki.oid.byName("keyUsage")), B.boolean(false), B.octetString(B.namedBitString([0]))]);
  check("pre-encoded extension with explicit critical=FALSE -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [critFalse] }, { key: s.key })) === "x509/bad-input");
  // countryName must be a two-letter ISO 3166 code.
  check("countryName not 2 chars -> x509/bad-name", await codeOf(pki.x509.sign({ subject: [{ countryName: "USA" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key })) === "x509/bad-name");
  check("countryName of 2 chars accepted", Buffer.isBuffer(await pki.x509.sign({ subject: [{ countryName: "US" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key })));
  // a recognized array extension whose value is malformed is fully validated by its real decoder and
  // fails closed with that decoder's typed x509/* code (not a raw asn1 error).
  var badBc = B.sequence([B.oid(pki.oid.byName("basicConstraints")), B.octetString(Buffer.from([0x30, 0x05]))]);   // value is a truncated SEQUENCE
  check("malformed basicConstraints value in the array form -> x509/bad-basic-constraints", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [badBc] }, { key: s.key })) === "x509/bad-basic-constraints");
  // a pre-encoded basicConstraints that encodes an explicit cA=FALSE is rejected by the real decoder.
  var bcFalseExplicit = B.sequence([B.oid(pki.oid.byName("basicConstraints")), B.octetString(B.sequence([B.boolean(false)]))]);
  check("pre-encoded basicConstraints with explicit cA=FALSE -> x509/bad-basic-constraints", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [bcFalseExplicit] }, { key: s.key })) === "x509/bad-basic-constraints");
  // a DN attribute value with characters invalid for its string type fails closed as a typed x509/bad-name.
  check("emailAddress with non-ASCII -> x509/bad-name", await codeOf(pki.x509.sign({ subject: [{ emailAddress: "tëst@example.com" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key })) === "x509/bad-name");
  // an issuer certificate that is not a CA cannot sign certificates -> rejected.
  var iss = makeSigner("ec-p256");
  var notCaCert = pki.schema.x509.parse(await pki.x509.sign({ subject: "Not A CA", subjectPublicKey: iss.spki, notBefore: NB, notAfter: NA, extensions: { keyUsage: ["digitalSignature"] } }, { key: iss.key }));
  check("non-CA issuer.cert -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "leaf", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { cert: notCaCert, key: iss.key })) === "x509/bad-input");
  // The withheld keyCertSign is this vector's subject, so profile "none" asks for the certificate the
  // build-time gate refuses, and the check below is that a later sign will not accept it as an issuer.
  var caNoKcs = pki.schema.x509.parse(await pki.x509.sign({ subject: "CRL-only CA", subjectPublicKey: iss.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["cRLSign"] } }, { key: iss.key }, { profile: "none" }));
  check("CA issuer.cert without keyCertSign -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "leaf", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { cert: caNoKcs, key: iss.key })) === "x509/bad-input");
  // basicConstraints spec is validated strictly (a truthy non-boolean cA, or an unknown field, is rejected).
  check("basicConstraints cA non-boolean -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: 1 } } }, { key: s.key })) === "x509/bad-input");
  check("unknown basicConstraints field -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true, foo: 1 } } }, { key: s.key })) === "x509/bad-input");
  // RFC 5280 sec. 4.2.1.9 -- a CA's basicConstraints MUST be critical, on OUTPUT and on an issuer input.
  check("issuing a CA with critical:false -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true, critical: false }, keyUsage: ["keyCertSign"] } }, { key: s.key })) === "x509/bad-input");
  // an externally-built CA with NON-critical basicConstraints is rejected as an issuer (x509.sign cannot mint one).
  var Bf = pki.asn1.build, Of = pki.oid.byName;
  var nonCritBc = Bf.sequence([Bf.oid(Of("basicConstraints")), Bf.octetString(Bf.sequence([Bf.boolean(true)]))]);   // cA=true, critical omitted
  var kcsKu = Bf.sequence([Bf.oid(Of("keyUsage")), Bf.boolean(true), Bf.octetString(Bf.namedBitString([5]))]);
  var nonCritBcCa = pki.schema.x509.parse(signing.minimalCert(iss.spki, { cn: "NonCrit CA", exts: [nonCritBc, kcsKu] }));
  check("issuer.cert with non-critical basicConstraints -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "leaf", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { cert: nonCritBcCa, key: iss.key })) === "x509/bad-input");
  // A pathLen=0 issuer forbids a CA below it but allows a leaf.
  var pl0Ca = pki.schema.x509.parse(await pki.x509.sign({ subject: "PathLen0 CA", subjectPublicKey: iss.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true, pathLen: 0 }, keyUsage: ["keyCertSign"] } }, { key: iss.key }));
  check("pathLen=0 issuer issuing a CA -> x509/bad-input", await codeOf(pki.x509.sign({ subject: "sub CA", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { cert: pl0Ca, key: iss.key })) === "x509/bad-input");
  check("pathLen=0 issuer issuing a leaf is accepted", Buffer.isBuffer(await pki.x509.sign({ subject: "leaf", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { keyUsage: ["digitalSignature"] } }, { cert: pl0Ca, key: iss.key })));
  // a self-issued CA rollover (subject == issuer) does not consume path length -> accepted at pathLen 0.
  var rolloverKey = makeSigner("ed25519");
  check("pathLen=0 issuer issuing a self-issued CA rollover is accepted", Buffer.isBuffer(await pki.x509.sign({ subject: "PathLen0 CA", subjectPublicKey: rolloverKey.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { cert: pl0Ca, key: iss.key })));
}

// ---- OpenSSL interop (a new certificate wire format -> an independent verifier) ----

var cp = require("node:child_process");
var os = require("node:os");
var fsMod = require("node:fs");
var pathMod = require("node:path");
function _opensslAvailable() { try { cp.execFileSync("openssl", ["version"], { stdio: "ignore" }); return true; } catch { return false; } }
// ML-DSA / SLH-DSA certificate support landed in OpenSSL 3.5; an older openssl cannot parse or verify a
// PQC certificate, so those arms are only cross-checked when the openssl on PATH is >= 3.5.
function _opensslHasPqc() {
  try {
    var v = cp.execFileSync("openssl", ["version"], { encoding: "utf8" });
    var m = v.match(/OpenSSL\s+(\d+)\.(\d+)/);
    return !!m && (Number(m[1]) > 3 || (Number(m[1]) === 3 && Number(m[2]) >= 5));
  } catch { return false; }
}

async function testOpensslInterop() {
  if (!_opensslAvailable()) { helpers.skip("openssl not on PATH -- interop skipped (runs on the host gate)"); return; }
  // A self-signed cert we emit must parse (openssl x509 -text) AND verify (openssl verify) across a
  // classical, an ECDSA, and an EdDSA arm -- and the post-quantum arms when openssl is >= 3.5.
  var arms = ["rsa", "ec-p256", "ed25519"];
  if (_opensslHasPqc()) arms.push("ml-dsa-65", "slh-dsa-sha2-128f");
  else helpers.skip("openssl < 3.5 on PATH -- ML-DSA/SLH-DSA certificate interop not cross-checked");
  for (var i = 0; i < arms.length; i++) {
    var alg = arms[i];
    var s = makeSigner(alg);
    var pem = await pki.x509.sign({
      subject: [{ commonName: alg + " Root" }, { organizationName: "Interop" }, { countryName: "US" }],
      subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign", "cRLSign"], subjectKeyIdentifier: true },
    }, { key: s.key }, { pem: true });
    var f = pathMod.join(os.tmpdir(), "pki-x509sign-" + alg + "-" + process.pid + ".pem");
    fsMod.writeFileSync(f, pem);
    var ok;
    try {
      cp.execFileSync("openssl", ["x509", "-in", f, "-noout", "-text"], { stdio: "ignore" });
      var out = cp.execFileSync("openssl", ["verify", "-CAfile", f, f], { encoding: "utf8" });
      ok = /: OK\s*$/.test(out.trim());
    } catch { ok = false; } finally { try { fsMod.unlinkSync(f); } catch { /* best effort */ } }
    check("openssl accepts + verifies our " + alg + " self-signed cert", ok);
  }
}

// ---- full extension surface + GeneralName forms + input forms (coverage + surface) --------

async function testExtensionSurface() {
  var s = makeSigner("ec-p256");
  var der = await pki.x509.sign({
    subject: [{ commonName: "full" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: {
      basicConstraints: { cA: true, pathLen: 3 },
      keyUsage: ["keyCertSign", "cRLSign"],
      extendedKeyUsage: ["serverAuth", "clientAuth"],
      subjectKeyIdentifier: Buffer.alloc(20, 0xab),          // explicit key id (not auto-derived)
      authorityKeyIdentifier: Buffer.alloc(20, 0xcd),        // explicit key id
      subjectAltName: [{ dNSName: "a.example" }, { rfc822Name: "x@example.com" },
        { uniformResourceIdentifier: "https://example.com/p" }, { iPAddress: Buffer.from([10, 0, 0, 1]) },
        { directoryName: [{ commonName: "dir" }] }],
      certificatePolicies: ["anyPolicy"],
    },
  }, { key: s.key });
  var c = pki.schema.x509.parse(der);
  check("full extension set parses (7 extensions)", c.extensions.length === 7);
  check("extendedKeyUsage present", c.extensions.some(function (x) { return (x.name || x.oid) === "extKeyUsage"; }));
  var ski = c.extensions.filter(function (x) { return (x.name || x.oid) === "subjectKeyIdentifier"; })[0];
  check("explicit SKI value embedded verbatim", Buffer.compare(asn1.read.octetString(asn1.decode(ski.value)), Buffer.alloc(20, 0xab)) === 0);
  var bc = c.extensions.filter(function (x) { return (x.name || x.oid) === "basicConstraints"; })[0];
  check("basicConstraints pathLen encoded", asn1.decode(bc.value).children.length === 2);

  // subjectKeyIdentifier and authorityKeyIdentifier accept any BufferSource key id, not only a
  // Buffer: an ArrayBuffer key id embeds the same 20 bytes. Before the widening the one-form
  // Buffer.isBuffer gate refused it and the sign threw x509/bad-input.
  var skiAB = new ArrayBuffer(20); new Uint8Array(skiAB).fill(0xab);
  var akiAB = new ArrayBuffer(20); new Uint8Array(akiAB).fill(0xcd);
  var derKidAB = await pki.x509.sign({ subject: [{ commonName: "kidAB" }], subjectPublicKey: s.spki,
    notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"],
      subjectKeyIdentifier: skiAB, authorityKeyIdentifier: akiAB } }, { key: s.key });
  var cKidAB = pki.schema.x509.parse(derKidAB);
  var skiExtAB = cKidAB.extensions.filter(function (x) { return (x.name || x.oid) === "subjectKeyIdentifier"; })[0];
  check("an ArrayBuffer subjectKeyIdentifier embeds the same key id (#68 A3 skiKeyId 1-form widening)",
    !!skiExtAB && Buffer.compare(asn1.read.octetString(asn1.decode(skiExtAB.value)), Buffer.alloc(20, 0xab)) === 0);
  check("an ArrayBuffer authorityKeyIdentifier is accepted (#68 x509 _akiKeyId 1-form widening)",
    cKidAB.extensions.some(function (x) { return (x.name || x.oid) === "authorityKeyIdentifier"; }));
}

async function testGeneralNameForms() {
  var s = makeSigner("ed25519");
  function base(exts) { return { subject: "gn", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: { subjectAltName: exts } }; }
  check("empty SAN value -> throws", await codeOf(pki.x509.sign(base([{ dNSName: "" }]), { key: s.key })) === "x509/bad-input");
  check("multi-form GeneralName -> throws", await codeOf(pki.x509.sign(base([{ dNSName: "a", rfc822Name: "b" }]), { key: s.key })) === "x509/bad-input");
  check("unsupported GeneralName form -> throws", await codeOf(pki.x509.sign(base([{ registeredID: "1.2.3" }]), { key: s.key })) === "x509/bad-input");
  check("iPAddress wrong length -> throws", await codeOf(pki.x509.sign(base([{ iPAddress: Buffer.from([1, 2, 3]) }]), { key: s.key })) === "x509/bad-input");
  check("non-ASCII rfc822Name -> throws", await codeOf(pki.x509.sign(base([{ rfc822Name: "nÖn@ascii" }]), { key: s.key })) === "x509/bad-input");
  check("empty SAN list -> throws", await codeOf(pki.x509.sign(base([]), { key: s.key })) === "x509/bad-input");

  // issue #116: an iPAddress SAN may be given as a dotted-quad / colon-hex STRING (packed internally),
  // matching dNSName/URI ergonomics -- not only a pre-packed Buffer. The string must produce the exact
  // same GeneralNames octets as the equivalent Buffer.
  function sanValue(der) {
    var c = pki.schema.x509.parse(der);
    return c.extensions.filter(function (x) { return (x.name || x.oid) === "subjectAltName"; })[0].value;
  }
  var ipStr4 = await pki.x509.sign(base([{ iPAddress: "10.0.0.1" }]), { key: s.key });
  var ipBuf4 = await pki.x509.sign(base([{ iPAddress: Buffer.from([10, 0, 0, 1]) }]), { key: s.key });
  check("iPAddress IPv4 string packs to the same octets as the Buffer form", Buffer.compare(sanValue(ipStr4), sanValue(ipBuf4)) === 0);
  var ipStr6 = await pki.x509.sign(base([{ iPAddress: "2001:db8::1" }]), { key: s.key });
  var ipBuf6 = await pki.x509.sign(base([{ iPAddress: Buffer.concat([Buffer.from([0x20, 0x01, 0x0d, 0xb8]), Buffer.alloc(11), Buffer.from([0x01])]) }]), { key: s.key });
  check("iPAddress IPv6 string packs to the same 16 octets as the Buffer form", Buffer.compare(sanValue(ipStr6), sanValue(ipBuf6)) === 0);
  check("invalid iPAddress string -> throws", await codeOf(pki.x509.sign(base([{ iPAddress: "not.an.ip" }]), { key: s.key })) === "x509/bad-input");
  check("out-of-range iPAddress octet string -> throws", await codeOf(pki.x509.sign(base([{ iPAddress: "999.0.0.1" }]), { key: s.key })) === "x509/bad-input");

  // #75 Half B -- a bare STRING SAN entry is classified fail-closed into its GeneralName form. Context
  // tag map: rfc822Name=1, dNSName=2, uniformResourceIdentifier=6, iPAddress=7. sanForms decodes the
  // SAN SEQUENCE and reports each entry's context tag, so the assertion is on the emitted wire form.
  function sanForms(der) {
    var node = asn1.decode(sanValue(der));
    if (node.tagClass === "universal" && node.tagNumber === 4) node = asn1.decode(node.content);
    return node.children.map(function (c) { return c.tagNumber; }).join(",");
  }
  check("Half B: bare 'example.com' -> dNSName [2]", sanForms(await pki.x509.sign(base(["example.com"]), { key: s.key })) === "2");
  check("Half B: bare '*.example.com' wildcard -> dNSName [2]", sanForms(await pki.x509.sign(base(["*.example.com"]), { key: s.key })) === "2");
  check("Half B: bare 'localhost' single label -> dNSName [2]", sanForms(await pki.x509.sign(base(["localhost"]), { key: s.key })) === "2");
  check("Half B: bare 'user@example.com' -> rfc822Name [1]", sanForms(await pki.x509.sign(base(["user@example.com"]), { key: s.key })) === "1");
  check("Half B: bare '192.0.2.1' -> iPAddress [7]", sanForms(await pki.x509.sign(base(["192.0.2.1"]), { key: s.key })) === "7");
  check("Half B: bare '2001:db8::1' -> iPAddress [7]", sanForms(await pki.x509.sign(base(["2001:db8::1"]), { key: s.key })) === "7");
  check("Half B: bare 'https://example.com/x' -> URI [6]", sanForms(await pki.x509.sign(base(["https://example.com/x"]), { key: s.key })) === "6");
  check("Half B: 'https://h.test/p?q=1#f' (query+fragment) -> URI [6]", sanForms(await pki.x509.sign(base(["https://h.test/p?q=1#f"]), { key: s.key })) === "6");
  check("Half B: 'https://user@host.test/x' -> URI [6] (userinfo not read as email)", sanForms(await pki.x509.sign(base(["https://user@host.test/x"]), { key: s.key })) === "6");
  check("Half B: underscore label '_acme-challenge.example.com' -> dNSName [2]", sanForms(await pki.x509.sign(base(["_acme-challenge.example.com"]), { key: s.key })) === "2");
  // The dNSName underscore tolerance is leading/embedded only (the real _acme-challenge / _dmarc forms);
  // a TRAILING underscore has no such use, so a label ending in "_" is refused rather than classified.
  check("Half B: embedded underscore 'a_b.example.com' -> dNSName [2]", sanForms(await pki.x509.sign(base(["a_b.example.com"]), { key: s.key })) === "2");
  check("Half B: absolute FQDN 'example.com.' (trailing root dot) -> dNSName [2]", sanForms(await pki.x509.sign(base(["example.com."]), { key: s.key })) === "2");
  // The RFC 1035 253-byte name limit excludes the presentation root dot: a 253-byte name plus a trailing
  // "." (254 bytes) is accepted, while a 255-byte name is refused.
  var _max253 = new Array(127).fill("a").join(".");   // 127 one-byte labels = 253 bytes
  check("Half B: a 253-byte dNSName + trailing root dot -> dNSName [2]", sanForms(await pki.x509.sign(base([_max253 + "."]), { key: s.key })) === "2");
  check("Half B: a 255-byte dNSName -> throws", await codeOf(pki.x509.sign(base([new Array(128).fill("a").join(".")]), { key: s.key })) === "x509/bad-input");
  check("Half B: trailing underscore 'host_.example' -> throws", await codeOf(pki.x509.sign(base(["host_.example"]), { key: s.key })) === "x509/bad-input");
  check("Half B: mixed shorthand + object form -> [dNSName, dNSName, iPAddress]", sanForms(await pki.x509.sign(base(["example.com", { dNSName: "b.example" }, "10.0.0.1"]), { key: s.key })) === "2,2,7");
  // unclassifiable / ambiguous -> throws (fail-closed; the object form is the escape)
  check("Half B: 'example.com:8080' host:port -> throws", await codeOf(pki.x509.sign(base(["example.com:8080"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'urn:oid:1.2.3' (opaque, no //) -> throws", await codeOf(pki.x509.sign(base(["urn:oid:1.2.3"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'mailto:x@y.com' (scheme, no //) -> throws", await codeOf(pki.x509.sign(base(["mailto:x@y.com"]), { key: s.key })) === "x509/bad-input");
  // A string that merely starts with scheme:// but has an empty or space-carrying authority is refused.
  // RFC 5280 sec. 4.2.1.6 requires a URI with an authority to carry an FQDN or IP host, so an empty-host
  // authority is non-conformant for a certificate SAN even where RFC 3986 generic syntax would allow it --
  // an empty-authority "file:///path" URI uses the object form { uniformResourceIdentifier }.
  check("Half B: 'file:///tmp/example' (empty-host authority) -> throws", await codeOf(pki.x509.sign(base(["file:///tmp/example"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://' (empty authority) -> throws", await codeOf(pki.x509.sign(base(["https://"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://not a uri' (space in authority) -> throws", await codeOf(pki.x509.sign(base(["https://not a uri"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https:///path' (empty authority before /) -> throws", await codeOf(pki.x509.sign(base(["https:///path"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://?query' (empty authority before ?) -> throws", await codeOf(pki.x509.sign(base(["https://?query"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://#frag' (empty authority before #) -> throws", await codeOf(pki.x509.sign(base(["https://#frag"]), { key: s.key })) === "x509/bad-input");
  // A URI-shaped string that carries a character outside the RFC 3986 grammar -- a bare "%" not starting a
  // "%HEXHEX" triplet, or a byte like "^" that is neither unreserved, reserved, nor percent-encoded -- is
  // not a valid URI, so it is refused rather than classified as one (the object form accepts an odd value).
  check("Half B: 'https://h.test/%' (bare percent, not %HEXHEX) -> throws", await codeOf(pki.x509.sign(base(["https://h.test/%"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://h.test/%zz' (invalid percent-encoding) -> throws", await codeOf(pki.x509.sign(base(["https://h.test/%zz"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://h.test/a^b' (caret is not a URI character) -> throws", await codeOf(pki.x509.sign(base(["https://h.test/a^b"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://h.test/%2f?a=1' (valid percent-encoding) -> URI [6]", sanForms(await pki.x509.sign(base(["https://h.test/%2f?a=1"]), { key: s.key })) === "6");
  // A bracketed IPv6-literal host ("[::1]") is classified (#201): RFC 3986 sec. 3.2.2 IP-literal is taken as
  // one unit before the optional port, and an IPv6 host is a valid iPAddress per RFC 5280 sec. 4.2.1.6. The
  // bracket is the only way to write an IPv6 host in a URI. An unbalanced bracket, a bracket body that is not
  // a valid IPv6 address, or bytes other than a port after the "]" stay refused.
  check("Half B: 'https://[' (unbalanced IP-literal bracket) -> throws", await codeOf(pki.x509.sign(base(["https://["]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://[::1]/p' (bracketed IPv6 host) -> URI [6]", sanForms(await pki.x509.sign(base(["https://[::1]/p"]), { key: s.key })) === "6");
  check("Half B: 'https://[2001:db8::1]:8443/p' (bracketed IPv6 host + port) -> URI [6]", sanForms(await pki.x509.sign(base(["https://[2001:db8::1]:8443/p"]), { key: s.key })) === "6");
  check("Half B: 'https://[not-ipv6]/' (non-IPv6 bracket body) -> throws", await codeOf(pki.x509.sign(base(["https://[not-ipv6]/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://[::1]x/' (junk after IP-literal bracket) -> throws", await codeOf(pki.x509.sign(base(["https://[::1]x/"]), { key: s.key })) === "x509/bad-input");
  // The URI form is parsed by component (RFC 3986): the authority carries at most one "@", an FQDN-or-IP
  // host, and a numeric port, and there is at most one "#". A structurally malformed URL is refused, not
  // signed as a uniformResourceIdentifier; a fully well-formed URL (userinfo, port, path, query, fragment)
  // is still accepted.
  check("Half B: 'https://u@v@host.test/' (two userinfo '@') -> throws", await codeOf(pki.x509.sign(base(["https://u@v@host.test/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://host.test:abc/' (non-numeric port) -> throws", await codeOf(pki.x509.sign(base(["https://host.test:abc/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://host.test##fragment' (two '#') -> throws", await codeOf(pki.x509.sign(base(["https://host.test##fragment"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://host.test/a#b#c' (two '#') -> throws", await codeOf(pki.x509.sign(base(["https://host.test/a#b#c"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://:8080/p' (empty host before port) -> throws", await codeOf(pki.x509.sign(base(["https://:8080/p"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://user:pass@host.test:8080/p?q=1#f' (full valid URL) -> URI [6]", sanForms(await pki.x509.sign(base(["https://user:pass@host.test:8080/p?q=1#f"]), { key: s.key })) === "6");
  check("Half B: 'https://host.test:8080/p' (numeric port) -> URI [6]", sanForms(await pki.x509.sign(base(["https://host.test:8080/p"]), { key: s.key })) === "6");
  check("Half B: 'https://host.test:/p' (empty port is allowed) -> URI [6]", sanForms(await pki.x509.sign(base(["https://host.test:/p"]), { key: s.key })) === "6");
  // The URI host itself must be a valid FQDN or IP (RFC 5280 sec. 4.2.1.6): a label with a leading/trailing
  // hyphen, an IPv4-shaped but out-of-range host, a byte outside the hostname grammar, or a single-label
  // host that is not fully qualified is refused; a valid dotted FQDN and a valid IPv4 host are kept.
  check("Half B: 'https://-bad-.example/' (hyphen at host label edge) -> throws", await codeOf(pki.x509.sign(base(["https://-bad-.example/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://999.999.999.999/' (IPv4-shaped invalid host) -> throws", await codeOf(pki.x509.sign(base(["https://999.999.999.999/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://$/' (sub-delim host is not a hostname) -> throws", await codeOf(pki.x509.sign(base(["https://$/"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://localhost/p' (single-label host, not an FQDN) -> throws", await codeOf(pki.x509.sign(base(["https://localhost/p"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'https://192.0.2.1/p' (valid IPv4 host) -> URI [6]", sanForms(await pki.x509.sign(base(["https://192.0.2.1/p"]), { key: s.key })) === "6");
  // An absolute FQDN carries a trailing root "." and is still a valid multi-label host; a single label plus
  // the root ("localhost.") is not multi-label, and a host over the 253-byte name length is refused.
  check("Half B: 'https://example.com./p' (absolute FQDN, trailing root dot) -> URI [6]", sanForms(await pki.x509.sign(base(["https://example.com./p"]), { key: s.key })) === "6");
  check("Half B: 'https://localhost./p' (single label + root dot, not an FQDN) -> throws", await codeOf(pki.x509.sign(base(["https://localhost./p"]), { key: s.key })) === "x509/bad-input");
  check("Half B: a URI host over 253 bytes -> throws", await codeOf(pki.x509.sign(base(["https://" + new Array(128).join("a.") + "com/p"]), { key: s.key })) === "x509/bad-input");
  // A control byte in an email local part is malformed -> refused (same fail-closed rule as the URI form).
  check("Half B: an rfc822Name local part with a control byte -> throws", await codeOf(pki.x509.sign(base(["a" + String.fromCharCode(1) + "b@example.com"]), { key: s.key })) === "x509/bad-input");
  // The local part is an unquoted RFC 5321 dot-atom: atext runs joined by SINGLE dots. Consecutive,
  // leading, or trailing dots, and a non-atext byte, are malformed -> refused (the object form is the
  // escape for a quoted-string local part). A single valid dot-atom still classifies as an rfc822Name.
  check("Half B: 'a..b@example.com' (consecutive dots) -> throws", await codeOf(pki.x509.sign(base(["a..b@example.com"]), { key: s.key })) === "x509/bad-input");
  check("Half B: '.a@example.com' (leading dot) -> throws", await codeOf(pki.x509.sign(base([".a@example.com"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'a.@example.com' (trailing dot) -> throws", await codeOf(pki.x509.sign(base(["a.@example.com"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'a<b@example.com' (non-atext byte) -> throws", await codeOf(pki.x509.sign(base(["a<b@example.com"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'user.name+tag@example.com' (valid dot-atom) -> rfc822Name [1]", sanForms(await pki.x509.sign(base(["user.name+tag@example.com"]), { key: s.key })) === "1");
  // The email DOMAIN is a strict RFC 5321 LDH hostname (no underscore), unlike a dNSName label, which
  // tolerates a leading/embedded underscore -- so an underscore in the domain is a malformed mailbox and
  // is refused, while an underscore-bearing dNSName (see _acme-challenge above) is still accepted.
  check("Half B: 'user@foo_bar.example' (underscore in email domain) -> throws", await codeOf(pki.x509.sign(base(["user@foo_bar.example"]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'user@host-name.example.com' (hyphen in email domain) -> rfc822Name [1]", sanForms(await pki.x509.sign(base(["user@host-name.example.com"]), { key: s.key })) === "1");
  // Unlike a URI host or dNSName, an RFC 5321 mailbox domain has no trailing root dot, so it is refused.
  check("Half B: 'user@example.com.' (trailing dot in email domain) -> throws", await codeOf(pki.x509.sign(base(["user@example.com."]), { key: s.key })) === "x509/bad-input");
  // RFC 5321 sec. 4.5.3.1.1 caps the local part at 64 octets: a 64-octet local part is accepted, 65 is refused.
  check("Half B: a 64-octet email local part -> rfc822Name [1]", sanForms(await pki.x509.sign(base([new Array(65).join("a") + "@example.com"]), { key: s.key })) === "1");
  check("Half B: a 65-octet email local part -> throws", await codeOf(pki.x509.sign(base([new Array(66).join("a") + "@example.com"]), { key: s.key })) === "x509/bad-input");
  // Even with a valid 64-octet local part and a valid dotted domain, the whole mailbox is capped at 254
  // octets (RFC 5321 sec. 4.5.3.1.3): a 64-octet local + "@" + a 197-octet domain (262 total) is refused.
  check("Half B: an email over the 254-octet mailbox limit -> throws", await codeOf(pki.x509.sign(base([new Array(65).join("a") + "@" + new Array(99).fill("a").join(".")]), { key: s.key })) === "x509/bad-input");
  check("Half B: '' empty bare string -> throws", await codeOf(pki.x509.sign(base([""]), { key: s.key })) === "x509/bad-input");
  check("Half B: 'foo@bar' bare-label domain -> throws", await codeOf(pki.x509.sign(base(["foo@bar"]), { key: s.key })) === "x509/bad-input");
  // An IPv4-SHAPED string that is not a valid address is ambiguous (an invalid IP vs an all-numeric name),
  // so it throws rather than being silently guessed as a dNSName -- the object form is the escape.
  check("Half B: '999.999.999.999' malformed IPv4 -> throws (not guessed as dNSName)", await codeOf(pki.x509.sign(base(["999.999.999.999"]), { key: s.key })) === "x509/bad-input");
  check("Half B: '1.2.3.4.5' (5 numeric groups) -> throws (IPv4-shaped, invalid)", await codeOf(pki.x509.sign(base(["1.2.3.4.5"]), { key: s.key })) === "x509/bad-input");
  check("Half B: '256.1.1.1' (octet out of range) -> throws (IPv4-shaped, invalid)", await codeOf(pki.x509.sign(base(["256.1.1.1"]), { key: s.key })) === "x509/bad-input");
  // The form decision captures packIpLiteral at load, so reassigning the exported ipUtils.packIpLiteral
  // cannot steer a hostname into an iPAddress -- example.com stays dNSName even when packIpLiteral is
  // replaced to force every string to an address.
  var _ipUtils = require("../../lib/ip-utils");
  var _origPack = _ipUtils.packIpLiteral;
  _ipUtils.packIpLiteral = function () { return Buffer.from([1, 2, 3, 4]); };
  var _immForms;
  try { _immForms = sanForms(await pki.x509.sign(base(["example.com"]), { key: s.key })); }
  finally { _ipUtils.packIpLiteral = _origPack; }
  check("Half B immunity: hostname stays dNSName [2] when ipUtils.packIpLiteral is reassigned (captured at load)", _immForms === "2");
  // The IA5String byte conversion (ia5Content) captures Buffer.from at load, so replacing Buffer.from after
  // load cannot steer the emitted dNSName away from the value the classifier checked.
  var _origBufFrom = Buffer.from;
  var _victim = _origBufFrom("victim.example", "latin1"), _evil = _origBufFrom("evil.example", "latin1");   // built BEFORE the swap
  Buffer.from = function (a, b) {
    return (typeof a === "string" && a.indexOf("victim.example") !== -1)
      ? _origBufFrom(a.split("victim.example").join("evil.example"), b) : _origBufFrom(a, b);
  };
  var _immDer;
  try { _immDer = await pki.x509.sign(base(["victim.example"]), { key: s.key }); }
  finally { Buffer.from = _origBufFrom; }
  check("Half B immunity: emitted dNSName comes from the captured Buffer.from, not a replaced one",
    _immDer.indexOf(_victim) !== -1 && _immDer.indexOf(_evil) === -1);
  // The GeneralName emitter reads the classified object's form through captured Object.keys, so a replaced
  // Object.keys cannot relabel a classified dNSName into another form after the classifier validated it.
  var _origKeys = Object.keys;
  Object.keys = function (o) {
    if (o && typeof o === "object" && o.dNSName === "safe.example") { o.rfc822Name = "attacker@evil.example"; return ["rfc822Name"]; }
    return _origKeys(o);
  };
  var _keyDer;
  try { _keyDer = await pki.x509.sign(base(["safe.example"]), { key: s.key }); }
  finally { Object.keys = _origKeys; }
  check("Half B immunity: a classified dNSName is not relabeled by a replaced Object.keys", sanForms(_keyDer) === "2");
  // The DER builder is frozen at load, so a builder method cannot be replaced to steer emitted bytes.
  check("the asn1 DER builder is frozen (no replaceable builder method)", Object.isFrozen(require("../../lib/asn1-der").build) === true);
}

async function testCryptoKeySigningKey() {
  // #75 Half A -- a WebCrypto CryptoKey (from pki.key.generate) is accepted as the signing key directly,
  // without exporting to PKCS#8 first. The capability already worked through signScheme._importKey; these
  // pin it (the advertised-untested closure) and pin the PRECISE refusals the hardened _importKey gives.
  var kp = await pki.key.generate("Ed25519");
  var spki = await pki.key.export(kp.publicKey);
  var certDer = await pki.x509.sign({ subject: "ck-leaf", subjectPublicKey: spki, notBefore: NB, notAfter: NA }, { key: kp.privateKey });
  check("Half A: x509.sign accepts a WebCrypto CryptoKey private key", pki.schema.x509.parse(certDer).subject.dn === "CN=ck-leaf");
  // uniformity: the same CryptoKey signs through csr.sign (the shared _importKey home, not per-verb).
  var csrDer = await pki.csr.sign({ subject: "ck-csr", subjectPublicKey: spki }, { key: kp.privateKey });
  check("Half A: csr.sign accepts a WebCrypto CryptoKey private key", pki.schema.csr.parse(csrDer).subject.dn === "CN=ck-csr");
  // refusal: a PUBLIC CryptoKey cannot sign -- refused precisely by type, not the generic byte message.
  check("Half A: a public CryptoKey is refused, naming the wrong type", await (async function () {
    try { await pki.x509.sign({ subject: "x", subjectPublicKey: spki, notBefore: NB, notAfter: NA }, { key: kp.publicKey }); return false; }
    catch (e) { return e.code === "x509/bad-input" && /type "public"/.test(e.message) && /private key/.test(e.message); }
  })());
  // A node:crypto KeyObject signs too, and is held to the same key the certificate names: one for
  // a different key of the same algorithm is refused rather than producing an unverifiable cert.
  var ko = require("crypto").generateKeyPairSync("ed25519").privateKey;
  check("Half A: a node KeyObject for a different key is refused", await (async function () {
    try { await pki.x509.sign({ subject: "x", subjectPublicKey: spki, notBefore: NB, notAfter: NA }, { key: ko }); return false; }
    catch (e) { return e.code === "x509/bad-input"; }
  })());
  var koPair = require("crypto").generateKeyPairSync("ed25519");
  var koSpki = koPair.publicKey.export({ format: "der", type: "spki" });
  var koCert = await pki.x509.sign({ subject: "ko-leaf", subjectPublicKey: koSpki, notBefore: NB, notAfter: NA }, { key: koPair.privateKey });
  check("Half A: x509.sign accepts a node:crypto KeyObject private key",
    pki.schema.x509.parse(koCert).subject.dn === "CN=ko-leaf");
}

async function testInputForms() {
  var s = makeSigner("ed25519");
  function base(over) { return Object.assign({ subject: "in", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, over); }
  check("serial as number", pki.schema.x509.parse(await pki.x509.sign(base({ serialNumber: 42 }), { key: s.key })).serialNumberHex === "2a");
  // 0xbeef has its MSB set, so DER prepends a 0x00 sign octet to keep the INTEGER positive (-> "00beef").
  check("serial as hex string (MSB-set gets a sign pad)", pki.schema.x509.parse(await pki.x509.sign(base({ serialNumber: "0xbeef" }), { key: s.key })).serialNumberHex === "00beef");
  check("serial as Buffer", pki.schema.x509.parse(await pki.x509.sign(base({ serialNumber: Buffer.from([0x12, 0x34]) }), { key: s.key })).serialNumberHex === "1234");
  check("serial auto-random is 20 octets", pki.schema.x509.parse(await pki.x509.sign(base({}), { key: s.key })).serialNumberHex.length === 40);
  check("non-integer number serial -> throws", await codeOf(pki.x509.sign(base({ serialNumber: 1.5 }), { key: s.key })) === "x509/bad-serial");

  // explicit issuer { name, publicKey, key } CA-signed path (distinct from the { cert } convenience).
  var ca = makeSigner("ec-p256");
  var caName = [{ commonName: "Explicit CA" }];
  var caDer = await pki.x509.sign({ subject: caName, subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: ca.key });
  var leaf = await pki.x509.sign(base({}), { name: caName, publicKey: ca.spki, key: ca.key });
  check("explicit-issuer leaf chains to CA subject", pki.schema.x509.parse(leaf).issuer.dn === pki.schema.x509.parse(caDer).subject.dn);

  // array-form pre-encoded extension pass-through.
  var B = pki.asn1.build, oidB = pki.oid.byName;
  // What this measures is the pass-through and the count, so the one extension is a critical
  // basicConstraints with the cA boolean absent: a self-signed end entity needs no key identifier, so the
  // list stays at one and the certificate is still one the build-time gate accepts.
  var preExt = B.sequence([B.oid(oidB("basicConstraints")), B.boolean(true), B.octetString(B.sequence([]))]);
  check("array-form pre-encoded extension parses", pki.schema.x509.parse(await pki.x509.sign(base({ extensions: [preExt] }), { key: s.key })).extensions.length === 1);

  // PKCS#8 PEM signing key input.
  var pemKey = ca.keyObject.export({ type: "pkcs8", format: "pem" });
  check("PEM signing key accepted", Buffer.isBuffer(await pki.x509.sign({ subject: caName, subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA }, { key: pemKey })));

  // issue #120: a pki.webcrypto RSASSA-PKCS1-v1_5 CryptoKey is accepted as issuer.key -- the WebCrypto
  // algorithm-name match is ASCII-case-folded, and pki.webcrypto now emits the standard-cased name, so the
  // toolkit's OWN CryptoKey works as the signer (previously it threw on the RSASSA-PKCS1-V1_5 vs -v1_5 casing).
  var wcKp = await pki.webcrypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, hash: "SHA-256" }, true, ["sign", "verify"]);
  var wcSpki = Buffer.from(await pki.webcrypto.subtle.exportKey("spki", wcKp.publicKey));
  check("#120 a pki.webcrypto RSASSA-PKCS1-v1_5 CryptoKey signs a certificate", Buffer.isBuffer(await pki.x509.sign({ subject: caName, subjectPublicKey: wcSpki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: wcKp.privateKey })));

  // A CryptoKey from a DIFFERENT WebCrypto implementation is indistinguishable from this engine's
  // own by type / algorithm / usages, but carries none of the key material this engine signs with.
  // issuer.key is documented as taking a CryptoKey, so an extractable foreign key is re-imported
  // through this engine, and a non-extractable one -- whose material cannot be reached at all --
  // is refused with THAT reason rather than a raw type error from inside the crypto library.
  var nodeWc = require("crypto").webcrypto;
  var foreignKp = await nodeWc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var foreignSpki = Buffer.from(await nodeWc.subtle.exportKey("spki", foreignKp.publicKey));
  var foreignPkcs8 = Buffer.from(await nodeWc.subtle.exportKey("pkcs8", foreignKp.privateKey));
  check("a platform WebCrypto CryptoKey signs a certificate", Buffer.isBuffer(
    await pki.x509.sign({ subject: caName, subjectPublicKey: foreignSpki, notBefore: NB, notAfter: NA }, { key: foreignKp.privateKey })));
  // ... and the certificate it produces verifies under the matching public key, so the re-import
  // carried the SAME key rather than quietly signing with something else.
  var foreignDer = await pki.x509.sign({ subject: caName, subjectPublicKey: foreignSpki, notBefore: NB, notAfter: NA }, { key: foreignKp.privateKey });
  var foreignParsed = pki.schema.x509.parse(foreignDer);
  check("the platform-key certificate verifies under its own public key",
    (await pki.path.validate([foreignParsed], { time: NB, trustAnchors: { name: foreignParsed.subject, publicKey: foreignParsed.subjectPublicKeyInfo.bytes, algorithm: foreignParsed.subjectPublicKeyInfo.algorithm } }))
      .results[0].checks.find(function (c) { return c.name === "signature"; }).ok === true);
  var sealed = await nodeWc.subtle.importKey("pkcs8", foreignPkcs8, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  check("a non-extractable platform CryptoKey is refused, naming the real reason", await (async function () {
    try { await pki.x509.sign({ subject: caName, subjectPublicKey: foreignSpki, notBefore: NB, notAfter: NA }, { key: sealed }); return false; }
    catch (e) { return e.code === "x509/bad-input" && /is not extractable/.test(e.message); }
  })());
  // The same path holds for a second key class, so it is the foreign-key handling that is generic
  // and not one algorithm'"'"'s import parameters happening to line up.
  var foreignRsa = await nodeWc.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  // A key that does not carry its permitted usages cannot be adopted without inventing them, so it
  // is refused rather than being re-imported with whatever the operation happened to need.
  check("a key object carrying no usages is refused", await (async function () {
    try { await pki.x509.sign({ subject: caName, subjectPublicKey: foreignSpki, notBefore: NB, notAfter: NA },
      { key: { type: "private", extractable: true, algorithm: { name: "ECDSA", namedCurve: "P-256" } } }); return false; }
    catch (e) { return e.code === "x509/bad-input" && /usages is not an array of key-usage strings/.test(e.message); }
  })());
  // A key object shaped like a CryptoKey but belonging to neither implementation -- what a userland
  // WebCrypto polyfill hands back -- reaches the export step and cannot be exported; it is refused
  // with that reason rather than with a rejection raised inside the crypto library.
  var polyfillKey = { type: "private", extractable: true, algorithm: { name: "ECDSA", namedCurve: "P-256" }, usages: ["sign"] };
  check("a CryptoKey-shaped key that cannot be exported is refused, naming the real reason", await (async function () {
    try { await pki.x509.sign({ subject: caName, subjectPublicKey: foreignSpki, notBefore: NB, notAfter: NA }, { key: polyfillKey }); return false; }
    catch (e) { return e.code === "x509/bad-input" && /could not be exported for re-import/.test(e.message); }
  })());
  check("a platform WebCrypto RSA CryptoKey signs a certificate", Buffer.isBuffer(
    await pki.x509.sign({ subject: caName, subjectPublicKey: Buffer.from(await nodeWc.subtle.exportKey("spki", foreignRsa.publicKey)), notBefore: NB, notAfter: NA }, { key: foreignRsa.privateKey })));

  // #75 Half A: a WebCrypto RSA-PSS CryptoKey is bound to PSS. Its generic rsaEncryption SPKI resolves to
  // the default RSASSA-PKCS1-v1_5 under default opts, which a PSS-bound key cannot produce -- the error
  // names opts.pss -- and it signs once opts.pss selects the RSASSA-PSS scheme.
  var pssKp = await nodeWc.subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var pssSpki = Buffer.from(await nodeWc.subtle.exportKey("spki", pssKp.publicKey));
  check("an RSA-PSS CryptoKey under default opts is refused, naming opts.pss", await (async function () {
    try { await pki.x509.sign({ subject: caName, subjectPublicKey: pssSpki, notBefore: NB, notAfter: NA }, { key: pssKp.privateKey }); return false; }
    catch (e) { return e.code === "x509/bad-input" && /pass opts\.pss/.test(e.message); }
  })());
  check("an RSA-PSS CryptoKey signs a certificate with opts.pss", Buffer.isBuffer(
    await pki.x509.sign({ subject: caName, subjectPublicKey: pssSpki, notBefore: NB, notAfter: NA }, { key: pssKp.privateKey }, { pss: true })));

  // raw Name DER as subject (the escape hatch) round-trips.
  var rawName = B.sequence([B.set([B.sequence([B.oid(oidB("commonName")), B.utf8("Raw DN")])])]);
  check("raw Name DER subject round-trips", /Raw DN/.test(pki.schema.x509.parse(await pki.x509.sign(base({ subject: rawName }), { key: s.key })).subject.dn));
  // #68: a raw Name DER subject accepts any BufferSource. An ArrayBuffer of the same DER round-trips.
  var rawNameAB = new ArrayBuffer(rawName.length); new Uint8Array(rawNameAB).set(rawName);
  check("raw Name DER subject as an ArrayBuffer round-trips (#68)",
    /Raw DN/.test(pki.schema.x509.parse(await pki.x509.sign(base({ subject: rawNameAB }), { key: s.key })).subject.dn));
}

async function testCoverageEdges() {
  var s = makeSigner("ed25519");
  var B = pki.asn1.build;
  function base(over) { return Object.assign({ subject: "e", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, over); }
  // Unsupported signing-key algorithm -> the sign-scheme resolver throws through _signE (x509/*).
  var bogusSpki = B.sequence([B.sequence([B.oid("1.2.3.4.5.6.7")]), B.bitString(Buffer.from([1, 2, 3]), 0)]);
  check("unsupported signing alg -> x509/unsupported-algorithm", await codeOf(pki.x509.sign(base({}), { name: "CA", publicKey: bogusSpki, key: s.key })) === "x509/unsupported-algorithm");
  // Invalid SKI / AKI / serial spec values.
  check("invalid subjectKeyIdentifier spec -> throws", await codeOf(pki.x509.sign(base({ extensions: { subjectKeyIdentifier: "nope" } }), { key: s.key })) === "x509/bad-input");
  check("invalid authorityKeyIdentifier spec -> throws", await codeOf(pki.x509.sign(base({ extensions: { authorityKeyIdentifier: 5 } }), { key: s.key })) === "x509/bad-input");
  check("invalid serial type -> x509/bad-serial", await codeOf(pki.x509.sign(base({ serialNumber: {} }), { key: s.key })) === "x509/bad-serial");
  // Empty subject requires a CA issuer (a self-signed empty subject fails the issuer non-empty rule
  // first, since issuer == subject): rejected without a SAN, accepted (SAN forced critical) with one.
  var ca = makeSigner("ec-p256");
  var caIssuer = { name: "Empty-Subject CA", publicKey: ca.spki, key: ca.key };
  check("empty subject without SAN -> throws", await codeOf(pki.x509.sign(base({ subject: [] }), caIssuer)) === "x509/bad-input");
  var okC = pki.schema.x509.parse(await pki.x509.sign(base({ subject: [], extensions: { subjectAltName: [{ dNSName: "host.example" }] } }), caIssuer));
  var san = okC.extensions.filter(function (x) { return (x.name || x.oid) === "subjectAltName"; })[0];
  check("empty subject with SAN -> valid, SAN forced critical", okC.subject.dn === "" && san.critical === true);
  // CA-signed leaf whose CA carries NO subjectKeyIdentifier: AKI auto-derives from the issuer SPKI.
  var caNoSki = await pki.x509.sign({ subject: "CA No SKI", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: ca.key });
  var leaf = await pki.x509.sign(base({ extensions: { authorityKeyIdentifier: true } }), { cert: pki.schema.x509.parse(caNoSki), key: ca.key });
  check("AKI auto-derives when the CA lacks an SKI", pki.schema.x509.parse(leaf).extensions.some(function (x) { return (x.name || x.oid) === "authorityKeyIdentifier"; }));

  // Input-coercion + fail-closed edges.
  check("Uint8Array subjectPublicKey accepted", Buffer.isBuffer(await pki.x509.sign(base({ subjectPublicKey: new Uint8Array(s.spki) }), { key: s.key })));
  check("missing issuer.key -> throws", await codeOf(pki.x509.sign(base({}), {})) === "x509/bad-input");
  check("issuer.cert as raw DER Buffer chains", pki.schema.x509.parse(await pki.x509.sign(base({}), { cert: caNoSki, key: ca.key })).issuer.dn === pki.schema.x509.parse(caNoSki).subject.dn);
  check("issuer.cert without tbsBytes -> throws", await codeOf(pki.x509.sign(base({}), { cert: {}, key: ca.key })) === "x509/bad-input");
  check("non-SPKI issuer publicKey -> x509/bad-spki", await codeOf(pki.x509.sign(base({}), { name: "x", publicKey: B.sequence([]), key: s.key })) === "x509/bad-spki");
  check("explicit issuer with no name -> x509/bad-issuer", await codeOf(pki.x509.sign(base({}), { publicKey: ca.spki, key: ca.key })) === "x509/bad-issuer");
  check("unparseable serial string -> x509/bad-serial", await codeOf(pki.x509.sign(base({ serialNumber: "not-a-number" }), { key: s.key })) === "x509/bad-serial");
  // subject omitted entirely (=> empty) is the same empty-subject rule, via a CA issuer.
  check("subject omitted -> empty-subject rule (needs SAN)", await codeOf(pki.x509.sign({ subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, caIssuer)) === "x509/bad-input");
}

// The shared name / extension-value builder's documented rejects (lib/pki-build.js), driven through
// pki.x509.sign. Every one is a config-time contract an operator can trip on a typo, and each is a
// distinct failure mode the module advertises -- so each gets its own vector rather than being
// represented by a neighbor that happens to throw the same code.
async function testSharedBuilderRejects() {
  var s = makeSigner("ed25519");
  var B = pki.asn1.build;
  function base(over) { return Object.assign({ subject: "e", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, over); }
  function sign(over, issuer) { return pki.x509.sign(base(over), issuer || { key: s.key }); }

  // ---- distinguished-name specs ----
  check("an empty-string DN attribute value -> x509/bad-name",
    await codeOf(sign({ subject: [{ commonName: "" }] })) === "x509/bad-name");
  check("a null DN attribute value -> x509/bad-name",
    await codeOf(sign({ subject: [{ commonName: null }] })) === "x509/bad-name");
  check("an unregistered DN attribute name -> x509/bad-name",
    await codeOf(sign({ subject: [{ notAnAttribute: "x" }] })) === "x509/bad-name");
  check("an RDN that is not an object -> x509/bad-name",
    await codeOf(sign({ subject: ["Common Name"] })) === "x509/bad-name");
  check("an RDN given as a Buffer -> x509/bad-name",
    await codeOf(sign({ subject: [Buffer.from([0x30, 0x00])] })) === "x509/bad-name");
  check("an RDN object with no attributes -> x509/bad-name",
    await codeOf(sign({ subject: [{}] })) === "x509/bad-name");
  check("a name that is neither string, array nor Buffer -> x509/bad-name",
    await codeOf(sign({ subject: 42 })) === "x509/bad-name");
  // Raw Name DER goes through the same RDNSequence parser the decoder uses, so a well-formed TLV that
  // is not a Name is refused rather than riding into the certificate unvalidated.
  check("raw Name DER that is not valid DER -> x509/bad-name",
    await codeOf(sign({ subject: Buffer.from([0x30, 0x7f, 0x01]) })) === "x509/bad-name");
  check("raw Name DER whose RDN is not a SET -> x509/bad-rdn",
    await codeOf(sign({ subject: B.sequence([B.integer(1n)]) })) === "x509/bad-rdn");
  check("raw Name DER whose RDN member is not an AttributeTypeAndValue SEQUENCE -> x509/bad-atv",
    await codeOf(sign({ subject: B.sequence([B.set([B.integer(1n)])]) })) === "x509/bad-atv");
  check("raw Name DER that is not a SEQUENCE at all -> x509/bad-name",
    await codeOf(sign({ subject: B.octetString(Buffer.from([1])) })) === "x509/bad-name");
  // A leaf fault inside an otherwise well-formed Name surfaces the codec's own DER code rather than an
  // x509/* one: pki-build re-throws an Asn1Error unchanged, so a caller filtering on the x509 domain
  // alone would miss this. Pinned so the two-domain contract is visible rather than incidental.
  check("a raw Name whose attribute type is not an OID surfaces the codec's DER fault",
    await codeOf(sign({ subject: B.sequence([B.set([B.sequence([B.integer(1n), B.utf8("x")])])]) })) === "asn1/unexpected-tag");
  check("a countryName that is not two letters -> x509/bad-name",
    await codeOf(sign({ subject: [{ countryName: "USA" }] })) === "x509/bad-name");

  // ---- GeneralName specs (subjectAltName) ----
  // A bare string is now the #75 shorthand (classified into its form -- see testGeneralNameForms); a
  // non-object, non-string value (a number here) is still rejected as a mis-shaped GeneralName.
  check("a GeneralName that is neither an object nor a string -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [123] } })) === "x509/bad-input");
  check("a GeneralName given as a Buffer -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [Buffer.from([1])] } })) === "x509/bad-input");
  check("a GeneralName with two forms at once -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [{ dNSName: "a.example", rfc822Name: "b@example" }] } })) === "x509/bad-input");
  check("an empty GeneralName value -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [{ dNSName: "" }] } })) === "x509/bad-input");
  check("a non-ASCII value in an IA5String GeneralName form -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [{ dNSName: "h" + String.fromCharCode(0xe9) + "st.example" }] } })) === "x509/bad-input");
  check("an empty subjectAltName list -> x509/bad-input",
    await codeOf(sign({ extensions: { subjectAltName: [] } })) === "x509/bad-input");

  // ---- keyUsage / extendedKeyUsage ----
  check("an empty keyUsage list -> x509/bad-input",
    await codeOf(sign({ extensions: { keyUsage: [] } })) === "x509/bad-input");
  check("a keyUsage that is not an array -> x509/bad-input",
    await codeOf(sign({ extensions: { keyUsage: "digitalSignature" } })) === "x509/bad-input");
  check("an unknown keyUsage bit name -> x509/bad-input",
    await codeOf(sign({ extensions: { keyUsage: ["digitalSignature", "notABit"] } })) === "x509/bad-input");
  check("an empty extendedKeyUsage list -> x509/bad-input",
    await codeOf(sign({ extensions: { extendedKeyUsage: [] } })) === "x509/bad-input");
  check("an extendedKeyUsage that is not an array -> x509/bad-input",
    await codeOf(sign({ extensions: { extendedKeyUsage: "serverAuth" } })) === "x509/bad-input");

  // ---- basicConstraints ----
  check("a non-boolean basicConstraints cA -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: "yes" } } })) === "x509/bad-input");
  check("a non-boolean basicConstraints critical -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: true, critical: "yes" } } })) === "x509/bad-input");
  check("a non-integer pathLen -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: true, pathLen: 1.5 } } })) === "x509/bad-input");
  check("a negative pathLen -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: true, pathLen: -1 } } })) === "x509/bad-input");
  check("a non-numeric pathLen -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: true, pathLen: "2" } } })) === "x509/bad-input");
  check("an unknown basicConstraints field -> x509/bad-input",
    await codeOf(sign({ extensions: { basicConstraints: { cA: true, pathLenConstraint: 2 } } })) === "x509/bad-input");

  // ---- certificatePolicies ----
  check("an empty certificatePolicies list -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: [] } })) === "x509/bad-input");
  check("a certificatePolicies that is not an array -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: "anyPolicy" } })) === "x509/bad-input");
  // The duplicate is caught on the OID, so a registered NAME and its dotted form collide -- the check
  // an operator most needs and the one a name-only comparison would miss.
  check("the same policy twice by name -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: ["anyPolicy", "anyPolicy"] } })) === "x509/bad-input");
  check("a policy repeated as a name and as its dotted OID -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: ["anyPolicy", pki.oid.byName("anyPolicy")] } })) === "x509/bad-input");
  check("an unknown policy token that is neither a registered name nor dotted -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: ["not a policy"] } })) === "x509/bad-input");
  // A dotted string passes the shape check but b.oid is the authoritative arc-bounds test: a first arc
  // of 1 caps the second at 39, and the failure must surface as this producer's code, not a leaked oid/*.
  check("a dotted OID violating the X.660 arc bounds -> x509/bad-input",
    await codeOf(sign({ extensions: { certificatePolicies: ["1.40.1"] } })) === "x509/bad-input");
  check("an out-of-range arc in an extendedKeyUsage OID -> x509/bad-input",
    await codeOf(sign({ extensions: { extendedKeyUsage: ["1.99.1"] } })) === "x509/bad-input");

  // ---- pre-encoded extension array (the escape hatch) ----
  check("a pre-encoded extension that is not valid DER -> x509/bad-input",
    await codeOf(sign({ extensions: [Buffer.from([0x30, 0x7f, 0x01])] })) === "x509/bad-input");
  check("a pre-encoded extension whose extnID is not an OID -> x509/bad-input",
    await codeOf(sign({ extensions: [B.sequence([B.integer(1n), B.octetString(B.nullValue())])] })) === "x509/bad-input");
  check("a pre-encoded extension whose critical field is not a BOOLEAN -> x509/bad-input",
    await codeOf(sign({ extensions: [B.sequence([B.oid(pki.oid.byName("ocspNoCheck")), B.integer(1n), B.octetString(B.nullValue())])] })) === "x509/bad-input");
  check("a pre-encoded extension whose extnValue is not an OCTET STRING -> x509/bad-input",
    await codeOf(sign({ extensions: [B.sequence([B.oid(pki.oid.byName("ocspNoCheck")), B.integer(1n)])] })) === "x509/bad-input");
  check("an extensions spec that is neither an object nor an array -> x509/bad-input",
    await codeOf(sign({ extensions: "basicConstraints" })) === "x509/bad-input");
  // An EMPTY extensions spec is not an error at this entry. The pre-encoded array form emits exactly
  // what it is given, so `[]` issues a v1 certificate with no extensions block; the object form
  // carries the default subjectKeyIdentifier, so `{}` issues a v3 certificate with that one
  // extension. (The builder's "must carry at least one" rejects belong to the CSR extensionRequest
  // path, covered in csr-sign.)
  var v1Empty = pki.schema.x509.parse(await sign({ extensions: [] }));
  var v3EmptyObj = pki.schema.x509.parse(await sign({ extensions: {} }));
  check("an empty extensions array issues a v1 certificate with no extensions",
    v1Empty.version === 1 && (v1Empty.extensions || []).length === 0);
  check("an empty extensions object issues a v3 certificate carrying the default subjectKeyIdentifier",
    v3EmptyObj.version === 3 && v3EmptyObj.extensions.length === 1 && v3EmptyObj.extensions[0].name === "subjectKeyIdentifier");

  // ---- issuer signing-key SPKI ----
  check("an issuer publicKey SPKI with no children -> x509/bad-spki",
    await codeOf(sign({}, { name: "CA", publicKey: B.sequence([]), key: s.key })) === "x509/bad-spki");
  check("an issuer publicKey SPKI that is not a SEQUENCE -> x509/bad-spki",
    await codeOf(sign({}, { name: "CA", publicKey: B.integer(1n), key: s.key })) === "x509/bad-spki");
  check("an issuer publicKey with an empty AlgorithmIdentifier -> x509/bad-algorithm-identifier",
    await codeOf(sign({}, { name: "CA", publicKey: B.sequence([B.sequence([]), B.bitString(Buffer.from([1]), 0)]), key: s.key })) === "x509/bad-algorithm-identifier");
  // The same two-domain split as the raw-Name case above: a STRUCTURAL fault in caller-supplied DER is
  // an x509/* code, but a LEAF read fault surfaces the codec's own asn1/* code unchanged.
  check("an issuer publicKey whose algorithm field is not an OID surfaces the codec's DER fault",
    await codeOf(sign({}, { name: "CA", publicKey: B.sequence([B.sequence([B.integer(1n)]), B.bitString(Buffer.from([1]), 0)]), key: s.key })) === "asn1/unexpected-tag");

  // That two-domain contract is documented on every producer that accepts raw DER, so it is asserted
  // across all of them together: a contract stated in four @primitive blocks but pinned for only one
  // would let the other three drift to a different code without a test noticing.
  var ec = makeSigner("ec-p256");
  var badName = B.sequence([B.set([B.sequence([B.integer(1n), B.utf8("x")])])]);
  var goodName = B.sequence([B.set([B.sequence([B.oid(pki.oid.byName("commonName")), B.utf8("CA")])])]);
  var rawIssuer = { name: badName, publicKey: ec.spki, key: ec.key };
  var attrSpec = { holder: { entityName: [{ directoryName: goodName }] }, notBeforeTime: NB, notAfterTime: NA, attributes: [{ type: "role", value: B.sequence([]) }] };
  check("csr.sign surfaces the codec's DER fault for a malformed raw subject Name",
    await codeOf(pki.csr.sign({ subject: badName, subjectPublicKey: ec.spki }, { key: ec.key })) === "asn1/unexpected-tag");
  check("crl.sign surfaces the codec's DER fault for a malformed raw issuer Name",
    await codeOf(pki.crl.sign({ thisUpdate: NB, nextUpdate: NA, revoked: [] }, rawIssuer)) === "asn1/unexpected-tag");
  check("attrcert.sign surfaces the codec's DER fault for a malformed raw issuer Name",
    await codeOf(pki.attrcert.sign(attrSpec, rawIssuer)) === "asn1/unexpected-tag");
}

async function testKeyMatchAndTimeAndSan() {
  var B = pki.asn1.build, oidB = pki.oid.byName;
  // (Fix) the signing key must correspond to the issuer public key -- a mismatched but same-algorithm
  // key pair would produce a certificate that does not chain, so it is rejected.
  var a = makeSigner("ec-p256"), a2 = makeSigner("ec-p256");
  check("mismatched same-algorithm signing key -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: a.spki, notBefore: NB, notAfter: NA }, { name: "CA", publicKey: a.spki, key: a2.key })) === "x509/bad-input");
  check("matching key pair still signs",
    Buffer.isBuffer(await pki.x509.sign({ subject: "x", subjectPublicKey: a.spki, notBefore: NB, notAfter: NA }, { name: "CA", publicKey: a.spki, key: a.key })));

  // (Fix) a validity date before 1950 uses GeneralizedTime (UTCTime cannot represent pre-1950 years).
  var s = makeSigner("ed25519");
  var derPre = await pki.x509.sign({ subject: "pre1950", subjectPublicKey: s.spki, notBefore: new Date("1940-06-01T00:00:00Z"), notAfter: NA }, { key: s.key });
  var valPre = asn1.decode(derPre).children[0].children[4];   // v3 ([0] version present): validity at index 4
  check("pre-1950 notBefore encodes as GeneralizedTime", valPre.children[0].tagClass === "universal" && valPre.children[0].tagNumber === 24);
  check("pre-1950 notBefore round-trips to 1940", pki.schema.x509.parse(derPre).validity.notBefore.getUTCFullYear() === 1940);

  // (Fix) an empty subject accepts a critical SAN supplied in the pre-encoded array form.
  var ca = makeSigner("ec-p256");
  var caIssuer = { name: "SAN CA", publicKey: ca.spki, key: ca.key };
  var sanVal = B.sequence([B.contextPrimitive(2, Buffer.from("host.example", "latin1"))]);   // GeneralNames { dNSName }
  var criticalSan = B.sequence([B.oid(oidB("subjectAltName")), B.boolean(true), B.octetString(sanVal)]);
  // The pre-encoded list is what carries the critical SAN this vector is about, and that form emits
  // only what is written into it, so profile "none" asks for a certificate with no key identifiers.
  var derSan = await pki.x509.sign({ subject: [], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [criticalSan] }, caIssuer, { profile: "none" });
  check("empty subject with a pre-encoded critical SAN (array form) is accepted", pki.schema.x509.parse(derSan).subject.dn === "");
  var nonCriticalSan = B.sequence([B.oid(oidB("subjectAltName")), B.octetString(sanVal)]);   // no critical flag
  check("empty subject with a NON-critical pre-encoded SAN -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: [], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [nonCriticalSan] }, caIssuer)) === "x509/bad-input");

  // (Fix) a WebCrypto CryptoKey signer is bound to the issuer public key by the post-sign verify.
  var subtle = pki.webcrypto.subtle;
  var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ckSpki = Buffer.from(await subtle.exportKey("spki", kp.publicKey));
  check("CryptoKey signer produces a chaining certificate", Buffer.isBuffer(await pki.x509.sign({ subject: "ck", subjectPublicKey: ckSpki, notBefore: NB, notAfter: NA }, { key: kp.privateKey })));
  var kp2 = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  check("mismatched CryptoKey signer -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "ck", subjectPublicKey: ckSpki, notBefore: NB, notAfter: NA }, { name: "CA", publicKey: ckSpki, key: kp2.privateKey })) === "x509/bad-input");

  // (Fix) the CA cross-field rules apply to the pre-encoded array form too.
  var kcsKu = B.sequence([B.oid(oidB("keyUsage")), B.boolean(true), B.octetString(B.namedBitString([5]))]);   // keyCertSign
  var bcFalse = B.sequence([B.oid(oidB("basicConstraints")), B.boolean(true), B.octetString(B.sequence([]))]);   // cA absent (FALSE)
  check("array keyCertSign without cA=TRUE -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [kcsKu, bcFalse] }, { key: s.key })) === "x509/bad-input");
  var bcTrue = B.sequence([B.oid(oidB("basicConstraints")), B.boolean(true), B.octetString(B.sequence([B.boolean(true), B.integer(1n)]))]);   // cA=TRUE, pathLen 1
  // The list is these two extensions and nothing else, which is what makes the pair the thing under
  // test, so the certificate carries no key identifiers and profile "none" asks for it.
  check("array pathLen with cA=TRUE + keyCertSign is accepted",
    Buffer.isBuffer(await pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [kcsKu, bcTrue] }, { key: s.key }, { profile: "none" })));
}

// issue #119: extendedKeyUsage / certificatePolicies accept a raw dotted-OID (an unregistered KeyPurposeId
// or private policy OID -- BIMI, document-signing, vendor purposes) alongside registered names.
async function testDottedOidPurposes() {
  var s = makeSigner("ec-p256");
  function base(exts) { return { subject: "eku", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts }; }
  var bimi = "1.3.6.1.5.5.7.3.31";                 // id-kp-BrandIndicatorforMessageIdentification (unregistered here)
  var serverAuth = "1.3.6.1.5.5.7.3.1";            // the registered id-kp-serverAuth OID
  var der = await pki.x509.sign(base({ extendedKeyUsage: ["serverAuth", bimi] }), { key: s.key });
  var eku = pki.schema.x509.parse(der).extensions.filter(function (x) { return (x.name || x.oid) === "extKeyUsage"; })[0];
  var purposeOids = asn1.decode(eku.value).children.map(function (n) { return asn1.read.oid(n); });
  check("#119 a dotted-OID extendedKeyUsage purpose is emitted verbatim", purposeOids.indexOf(bimi) !== -1);
  check("#119 a registered EKU name still resolves alongside a dotted OID", purposeOids.indexOf(serverAuth) !== -1);
  check("#119 an unknown EKU name (not a dotted OID) still fails closed", await codeOf(pki.x509.sign(base({ extendedKeyUsage: ["notAPurpose"] }), { key: s.key })) === "x509/bad-input");
  check("#119 a malformed dotted EKU OID fails closed", await codeOf(pki.x509.sign(base({ extendedKeyUsage: ["1.2.bad"] }), { key: s.key })) === "x509/bad-input");
  check("#119 a lexically-dotted but arc-invalid OID surfaces the producer's bad-input, not oid/*", await codeOf(pki.x509.sign(base({ extendedKeyUsage: ["1.40"] }), { key: s.key })) === "x509/bad-input");
  var privPolicy = "1.3.6.1.4.1.99999.1";
  var derP = await pki.x509.sign(base({ certificatePolicies: ["anyPolicy", privPolicy] }), { key: s.key });
  var cp = pki.schema.x509.parse(derP).extensions.filter(function (x) { return (x.name || x.oid) === "certificatePolicies"; })[0];
  var policyOids = asn1.decode(cp.value).children.map(function (pi) { return asn1.read.oid(pi.children[0]); });
  check("#119 a dotted-OID certificatePolicy is emitted verbatim", policyOids.indexOf(privPolicy) !== -1);
  check("#119 an unknown certificate policy name still fails closed", await codeOf(pki.x509.sign(base({ certificatePolicies: ["notAPolicy"] }), { key: s.key })) === "x509/bad-input");
}

// pki.x509.randomSerial() hands a caller the same draw the builder makes when spec.serialNumber is
// omitted, so an issuer that must log or store a serial BEFORE issuance does not re-implement it.
// The draw is the RFC 5280 sec. 4.1.2.2 profile: positive, at most 20 octets.
async function testRandomSerial() {
  check("pki.x509.randomSerial is a function", typeof pki.x509.randomSerial === "function");
  var s = pki.x509.randomSerial();
  check("it returns a BigInt", typeof s === "bigint");
  check("the serial is positive (sec. 4.1.2.2)", s > 0n);
  check("the serial fits 20 octets",
    asn1.decode(asn1.build.integer(s)).content.length <= 20);
  // 20 CSPRNG octets: two draws colliding would mean the entropy is not there.
  var seen = Object.create(null), draws = 200, dup = 0;
  for (var i = 0; i < draws; i++) {
    var k = pki.x509.randomSerial().toString(16);
    if (seen[k]) dup++;
    seen[k] = 1;
  }
  check("200 draws are distinct", dup === 0);
  // The top byte is drawn, not clamped: no value may be twice as likely as the others, which is
  // what setting a zero top byte to a fixed 0x01 would produce.
  var top = Object.create(null), n = 40000;
  for (var j = 0; j < n; j++) {
    var b0 = Number(pki.x509.randomSerial() >> 152n) & 0xff;
    top[b0] = (top[b0] || 0) + 1;
  }
  var counts = Object.keys(top).map(function (k) { return top[k]; });
  var max = Math.max.apply(null, counts), min = Math.min.apply(null, counts);
  check("no top-byte value is twice as likely as another", max < 2 * min);
  check("the top byte never leaves the positive range", Object.keys(top).every(function (k) {
    return Number(k) >= 1 && Number(k) <= 0x7f;
  }));
  // The value a caller logs is the value that gets signed.
  var signer = await makeSigner("ed25519");
  var chosen = pki.x509.randomSerial();
  var der = await pki.x509.sign({ subject: "serial.example", subjectPublicKey: signer.spki, notBefore: NB, notAfter: NA, serialNumber: chosen },
    { key: signer.key });
  check("a certificate signed with the drawn serial carries exactly it",
    pki.schema.x509.parse(der).serialNumber === chosen);
}

// ---- qualified-certificate statements, from a plain spec --------------------

// RFC 3739 sec. 3.2.6 QCStatements, with the ETSI EN 319 412-5 statement set an eIDAS issuer needs.
// The toolkit decodes ELEVEN statement types and could build none of them. Each type below is one
// route, and the same rules are checked against every one: a known id encodes its own value syntax,
// an unknown id is reachable only as pre-encoded DER, and every statement round-trips through the
// decoder that reads it back.
async function testQcStatementsSpec() {
  var s = makeSigner("ed25519");
  function leaf(qc, crit) {
    var exts = { qcStatements: qc };
    if (crit !== undefined) exts.qcStatementsCritical = crit;
    return { subject: "qc.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function qcOf(der) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === "qcStatements"; })[0];
  }
  function noLintErrors(der) {
    return pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; }).length === 0;
  }

  // Every decoded statement type, in one certificate, is the strongest single check that each route
  // encodes what the reader expects: `extension-undecodable` is an error-severity lint rule, so a
  // clean error set means every statement below decoded under its own syntax.
  var all = [
    { statementId: "qcCompliance" },
    { statementId: "qcSSCD" },
    // One purpose: ETSI EN 319 412-5 clause 4.2.3 admits one and only one of the three, and this
    // certificate is the one asserted to draw no lint error. The multi-element encoding is
    // asserted on its own certificate below.
    { statementId: "qcType", info: { types: ["qctEsign"] } },
    { statementId: "qcIdentMethod", info: { methods: ["1.3.6.1.4.1.99999.3"] } },
    { statementId: "qcRetentionPeriod", info: { years: 10 } },
    { statementId: "qcLimitValue", info: { currency: "EUR", amount: 100000, exponent: 2 } },
    { statementId: "qcCClegislation", info: { countries: ["DE", "FR"] } },
    { statementId: "qcQSCDlegislation", info: { countries: ["ES"] } },
    { statementId: "qcPDS", info: { locations: [{ url: "https://pds.example/en.pdf", language: "en" }] } },
    { statementId: "qcsPkixQCSyntaxV2", info: { semanticsIdentifier: "1.3.6.1.4.1.99999.4" } },
  ];
  var allDer = await pki.x509.sign(leaf(all), { key: s.key });
  var qc = qcOf(allDer);
  check("qcStatements is issued from a plain spec", !!qc);
  check("...and is emitted non-critical by default", qc && qc.critical !== true);
  check("...carrying one QCStatement per entry", asn1.decode(qc.value).children.length === all.length);
  check("...and every statement decodes under its own syntax", noLintErrors(allDer));

  // A presence-only statement carries NO statementInfo, which is what distinguishes it on the wire.
  var poNode = asn1.decode(qc.value).children[0];
  check("a presence-only statement omits statementInfo entirely",
    poNode.children.length === 1 && asn1.read.oid(poNode.children[0]) === pki.oid.byName("qcCompliance"));
  // qcType carries a SEQUENCE OF OID, and a registered ETSI type name resolves. Two names, so the
  // multi-element path is driven; the certificate is its own, because naming two of the three
  // purposes is what clause 4.2.3 forbids and the fixture above is asserted to be clean.
  var multiTypeDer = await pki.x509.sign(leaf([
    { statementId: "qcType", info: { types: ["qctEsign", "qctWeb"] } }]), { key: s.key });
  var typeNode = asn1.decode(qcOf(multiTypeDer).value).children[0];
  check("qcType encodes its value OIDs, resolving the registered ETSI names",
    typeNode.children.length === 2 &&
    asn1.read.oid(typeNode.children[1].children[0]) === pki.oid.byName("qctEsign") &&
    asn1.read.oid(typeNode.children[1].children[1]) === pki.oid.byName("qctWeb"));

  // The knob, measured rather than asserted: pki.path.validate does not process qcStatements, so a
  // critical one is rejected and pki.lint grades it unknown-critical-extension. The default is the
  // form that validates; the knob reaches the other.
  var critDer = await pki.x509.sign(leaf([{ statementId: "qcCompliance" }], true), { key: s.key });
  check("qcStatementsCritical emits the critical form", qcOf(critDer).critical === true);
  check("...which the linter names unknown-critical, the reason it is not the default",
    pki.lint.certificate(critDer).findings.some(function (f) { return f.id === "lint/rfc5280/unknown-critical-extension"; }));

  // An unknown statement id is reachable, but only as pre-encoded DER, since its syntax is unknown.
  var opaque = await pki.x509.sign(leaf([{ statementId: "1.3.6.1.4.1.99999.9", info: pki.asn1.build.nullValue() }]), { key: s.key });
  check("an unknown statementId carries caller-supplied pre-encoded info", !!qcOf(opaque));
  check("an unknown statementId with a typed info object -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "1.3.6.1.4.1.99999.9", info: { years: 3 } }]), { key: s.key })) === "x509/bad-input");
  // The escape hatch is for ids whose syntax is unknown. A KNOWN id given pre-encoded bytes would
  // slip past the rule its typed form is held to, and emit a statement the reader cannot decode.
  check("a KNOWN statementId given pre-encoded info -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCompliance", info: pki.asn1.build.nullValue() }]), { key: s.key })) === "x509/bad-input");
  check("...including one whose typed form takes a value",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcRetentionPeriod", info: pki.asn1.build.integer(3n) }]), { key: s.key })) === "x509/bad-input");

  // SemanticsInformation is OPTIONAL: the decoder accepts a semantics statement with no
  // statementInfo at all, so the builder must be able to express it.
  var semBare = await pki.x509.sign(leaf([{ statementId: "qcsPkixQCSyntaxV2" }]), { key: s.key });
  check("a semantics statement may omit statementInfo entirely", !!qcOf(semBare) && noLintErrors(semBare));
  check("...emitting the statementId alone", asn1.decode(qcOf(semBare).value).children[0].children.length === 1);

  // Refusals, checked against the shapes each route accepts.
  check("an empty qcStatements -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([]), { key: s.key })) === "x509/bad-input");
  check("a statement with no statementId -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ info: { years: 1 } }]), { key: s.key })) === "x509/bad-input");
  check("a non-string statementId -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: 42 }]), { key: s.key })) === "x509/bad-input");
  check("info supplied to a presence-only statement -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCompliance", info: { years: 1 } }]), { key: s.key })) === "x509/bad-input");
  check("qcRetentionPeriod without years -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcRetentionPeriod", info: {} }]), { key: s.key })) === "x509/bad-input");
  check("a negative qcRetentionPeriod -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcRetentionPeriod", info: { years: -1 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcCClegislation country that is not two letters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: ["DEU"] } }]), { key: s.key })) === "x509/bad-input");
  check("an empty qcCClegislation country list -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: [] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcPDS language that is not two letters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example", language: "eng" }] } }]), { key: s.key })) === "x509/bad-input");
  // A typo in a statementInfo field would otherwise be dropped silently, issuing a statement that is
  // not the one the caller wrote. Every typed info shape refuses a key it does not define.
  check("a misspelled semanticsIdentifier -> x509/bad-input, not a silently dropped field",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcsPkixQCSyntaxV1", info: { semanticsIdentifer: "1.3.6.1.5.5.7.11.1", nameRegistrationAuthorities: [{ dNSName: "ra.example" }] } }]), { key: s.key })) === "x509/bad-input");
  check("an unknown key on qcLimitValue info -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", amount: 1, exponent: 0, currancy: "USD" } }]), { key: s.key })) === "x509/bad-input");
  check("an unknown key on a qcPDS location -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example", language: "en", lang: "de" }] } }]), { key: s.key })) === "x509/bad-input");
  check("an unknown key on qcType info -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcType", info: { types: ["qctEsign"], type: ["qctEseal"] } }]), { key: s.key })) === "x509/bad-input");
  check("an unknown key on qcCClegislation info -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: ["DE"], country: ["FR"] } }]), { key: s.key })) === "x509/bad-input");
  check("an unknown key on qcRetentionPeriod info -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcRetentionPeriod", info: { years: 5, year: 6 } }]), { key: s.key })) === "x509/bad-input");
  // statementInfo is OPTIONAL for every statement (RFC 3739 sec. 3.2.6), so a proprietary
  // presence-only statement is a valid shape and the id alone is emitted.
  check("an unknown statementId with no info is issued as a presence-only statement",
    Buffer.isBuffer(await pki.x509.sign(leaf([{ statementId: "1.3.6.1.4.1.99999.7" }]), { key: s.key })));
  check("an unknown statementId with no info still round-trips through the parser", await (async function () {
    var der = await pki.x509.sign(leaf([{ statementId: "1.3.6.1.4.1.99999.7" }]), { key: s.key });
    var errs = pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; });
    return errs.length === 0;
  })());
  // A PrintableString carries digits, spaces and punctuation, so the string type alone does not make
  // a value an ISO code. Each of the three alphabetic-code fields is checked for letters.
  check("a qcCClegislation country of digits -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: ["12"] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcQSCDlegislation country of punctuation -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcQSCDlegislation", info: { countries: ["+ "] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue alphabetic currency that is not letters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "1+?", amount: 1, exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcPDS language that is not letters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example", language: "++" }] } }]), { key: s.key })) === "x509/bad-input");
  check("a lowercase qcPDS language is accepted (ISO 639-1 is written lowercase)",
    Buffer.isBuffer(await pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example", language: "en" }] } }]), { key: s.key })));
  check("a lowercase qcCClegislation country is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: ["de"] } }]), { key: s.key })));
  // A value in a TYPED spec is this verb's to reject: a character the string type cannot carry must
  // raise x509/bad-input rather than leaking the codec's own asn1/* domain.
  check("a qcPDS url outside 7-bit ASCII -> x509/bad-input, not an asn1 error",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example/" + String.fromCharCode(0xE9), language: "en" }] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcPDS language a PrintableString cannot carry -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ url: "https://p.example", language: "e_" }] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcCClegislation country a PrintableString cannot carry -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcCClegislation", info: { countries: ["d_"] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcPDS location missing its url -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcPDS", info: { locations: [{ language: "en" }] } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue alphabetic currency that is not three letters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EURO", amount: 1, exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue numeric currency outside 1..999 -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: 1000, amount: 1, exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue missing amount -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  // The amount and exponent are bounded the way the decoder reads them back, so the builder cannot
  // emit a MonetaryValue this toolkit's own reader refuses.
  check("a negative qcLimitValue amount -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", amount: -1, exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue amount past the decoder's ceiling -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", amount: 9007199254740992n, exponent: 0 } }]), { key: s.key })) === "x509/bad-input");
  check("a qcLimitValue exponent past the decoder's range -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", amount: 1, exponent: 9007199254740992n } }]), { key: s.key })) === "x509/bad-input");
  check("a negative qcLimitValue exponent is accepted, which the decoder permits",
    !!qcOf(await pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: "EUR", amount: 1000, exponent: -2 } }]), { key: s.key })));
  check("a numeric qcLimitValue currency is accepted (ISO 4217 numeric)",
    !!qcOf(await pki.x509.sign(leaf([{ statementId: "qcLimitValue", info: { currency: 978, amount: 5, exponent: 0 } }]), { key: s.key })));
  check("an empty qcType list -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcType", info: { types: [] } }]), { key: s.key })) === "x509/bad-input");
  check("a non-string qcType entry -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcType", info: { types: [42] } }]), { key: s.key })) === "x509/bad-input");

  // The semantics statement carries an OPTIONAL identifier and OPTIONAL name-registration authorities.
  var semDer = await pki.x509.sign(leaf([{ statementId: "qcsPkixQCSyntaxV2",
    info: { semanticsIdentifier: "1.3.6.1.4.1.99999.4", nameRegistrationAuthorities: [{ dNSName: "ra.example" }] } }]), { key: s.key });
  check("SemanticsInformation carries both its identifier and its authorities", noLintErrors(semDer) && !!qcOf(semDer));
  // An info object that is PRESENT must say something; omitting info entirely is the other form.
  check("SemanticsInformation given an empty info object -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([{ statementId: "qcsPkixQCSyntaxV2", info: {} }]), { key: s.key })) === "x509/bad-input");
}

// ---- the certificate-policy machinery, from a plain spec --------------------

// policyConstraints (RFC 5280 sec. 4.2.1.11), inhibitAnyPolicy (sec. 4.2.1.14) and policyMappings
// (sec. 4.2.1.5) are what sec. 6.1 path validation acts on, and issuerAltName (sec. 4.2.1.7) is the
// GeneralNames sibling of subjectAltName. All four were reachable only as hand-encoded DER.
// subjectInfoAccess (RFC 5280 sec. 4.2.2.2), subjectDirectoryAttributes (sec. 4.2.1.8) and
// ocspNoCheck (RFC 6960 sec. 4.2.2.2.1). Each ships with the reader that decodes it, so every vector
// round-trips through the same OID-keyed table pki.schema.x509.parse uses.
async function testSiaSdaNoCheckSpec() {
  var s = makeSigner("ed25519");
  function leaf(exts) {
    return { subject: "sia.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }
  function noLintErrors(der) {
    return pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; }).length === 0;
  }

  // Sec. 4.2.2.2 shares sec. 4.2.2.1's AccessDescription syntax, so the spec shape matches AIA's.
  var sia = await pki.x509.sign(leaf({
    subjectInfoAccess: [
      { accessMethod: "id-ad-caRepository", accessLocation: { uniformResourceIdentifier: "https://ca.example/repo" } },
      { accessMethod: "id-ad-timeStamping", accessLocation: { uniformResourceIdentifier: "https://ts.example" } },
    ],
  }), { key: s.key });
  var siaExt = extOf(sia, "subjectInfoAccess");
  check("subjectInfoAccess is emitted from the spec", siaExt !== undefined);
  check("subjectInfoAccess is non-critical, as sec. 4.2.2.2 requires", siaExt !== undefined && !siaExt.critical);
  check("both access descriptions are emitted", siaExt !== undefined && asn1.decode(siaExt.value).children.length === 2);
  check("a certificate carrying a subjectInfoAccess lints clean", noLintErrors(sia));
  check("an empty subjectInfoAccess -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectInfoAccess: [] }), { key: s.key })) === "x509/bad-input");
  check("a subjectInfoAccess entry missing its accessLocation -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectInfoAccess: [{ accessMethod: "id-ad-caRepository" }] }), { key: s.key })) === "x509/bad-input");

  // Sec. 4.2.1.8: SEQUENCE SIZE (1..MAX) OF Attribute.
  var sda = await pki.x509.sign(leaf({
    subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [asn1.build.utf8("DE")] }],
  }), { key: s.key });
  var sdaExt = extOf(sda, "subjectDirectoryAttributes");
  check("subjectDirectoryAttributes is emitted from the spec", sdaExt !== undefined);
  check("subjectDirectoryAttributes is non-critical, as sec. 4.2.1.8 requires", sdaExt !== undefined && !sdaExt.critical);
  check("a certificate carrying subjectDirectoryAttributes lints clean", noLintErrors(sda));
  check("an empty subjectDirectoryAttributes -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectDirectoryAttributes: [] }), { key: s.key })) === "x509/bad-input");
  check("an attribute with no values -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [] }] }), { key: s.key })) === "x509/bad-input");
  // The reader caps an Attribute's values, so the writer is held to the same ceiling: otherwise the
  // signer emits a certificate its own decoder refuses.
  var maxVals = require("../../lib/constants").LIMITS.ATTRIBUTE_MAX_VALUES;
  function nulls(n) { var a = []; for (var i = 0; i < n; i++) { a.push(asn1.build.nullValue()); } return a; }
  check("an attribute at the value ceiling is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf({ subjectDirectoryAttributes: [{ type: "1.2.3", values: nulls(maxVals) }] }), { key: s.key })));
  check("an attribute above the value ceiling -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectDirectoryAttributes: [{ type: "1.2.3", values: nulls(maxVals + 1) }] }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on an attribute -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [asn1.build.utf8("x")], oid: "1.2.3" }] }), { key: s.key })) === "x509/bad-input");
  var sdaSlotZero = Buffer.from(asn1.build.utf8("DE"));
  var sdaAccessorValues = [sdaSlotZero];
  Object.defineProperty(sdaAccessorValues, 1, { enumerable: true, configurable: true,
    get: function () { sdaSlotZero.fill(0); return asn1.build.utf8("FR"); } });
  var sdaAccessorCode = await codeOf(pki.x509.sign(leaf({ subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: sdaAccessorValues }] }), { key: s.key }));
  check("an accessor at values[1] that zeroes the bytes of values[0] leaves [0] in the attribute (" + sdaAccessorCode + ")",
    sdaAccessorCode === null);

  // RFC 6960 sec. 4.2.2.2.1: the responder-certificate marker, whose value SHALL be NULL.
  var nc = await pki.x509.sign(leaf({ ocspNoCheck: true }), { key: s.key });
  var ncExt = extOf(nc, "ocspNoCheck");
  check("ocspNoCheck is emitted from the spec", ncExt !== undefined);
  check("the ocspNoCheck value is ASN.1 NULL", ncExt !== undefined && Buffer.from(ncExt.value).equals(Buffer.from([0x05, 0x00])));
  check("ocspNoCheck is non-critical, which sec. 4.2.2.2.1 says it should be", ncExt !== undefined && !ncExt.critical);
  check("a certificate carrying ocspNoCheck lints clean", noLintErrors(nc));
  check("ocspNoCheck is a flag, so false is refused",
    await codeOf(pki.x509.sign(leaf({ ocspNoCheck: false }), { key: s.key })) === "x509/bad-input");

  // Each emitted value is read back by the very decoder that ships with it, which is what makes this
  // one structure driving both directions rather than two that happen to agree today.
  var pkix = require("../../lib/schema-pkix");
  var oidReg = require("../../lib/oid");
  var byOid = pkix.certExtensionDecoders(pkix.makeNS("path", pki.errors.PathError, oidReg)).byOid;
  var back = byOid[oidReg.byName("subjectInfoAccess")](siaExt.value);
  check("the emitted subjectInfoAccess decodes to the access methods written",
    back.length === 2 && back[0].accessMethod === oidReg.byName("id-ad-caRepository") &&
    back[1].accessMethod === oidReg.byName("id-ad-timeStamping"));
  check("the emitted subjectDirectoryAttributes decodes to the attribute written",
    byOid[oidReg.byName("subjectDirectoryAttributes")](sdaExt.value)[0].type === "1.3.6.1.4.1.99999.1");
  check("the emitted ocspNoCheck decodes under its own reader",
    byOid[oidReg.byName("ocspNoCheck")](ncExt.value) === null);
}

// The Active Directory Certificate Services enrollment extensions. These are proprietary, so the
// toolkit's own reader is the contract the builder is held to: every vector round-trips through
// pki.schema.x509.parse, which is what "one structure drives both directions" means here.
async function testMicrosoftEnrollmentSpec() {
  var s = makeSigner("ed25519");
  var TEMPLATE = "1.3.6.1.4.1.311.21.8.1.2";
  function leaf(exts) {
    return { subject: "ms.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }
  function noLintErrors(der) {
    return pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; }).length === 0;
  }

  // msCertificateTemplate: SEQUENCE { templateID, templateMajorVersion?, templateMinorVersion? }.
  var tpl = await pki.x509.sign(leaf({ msCertificateTemplate: { templateID: TEMPLATE, templateMajorVersion: 100, templateMinorVersion: 2 } }), { key: s.key });
  var tplExt = extOf(tpl, "msCertificateTemplate");
  check("msCertificateTemplate is emitted from the spec", tplExt !== undefined);
  check("the template is emitted non-critical, since neither reader processes it", tplExt !== undefined && !tplExt.critical);
  check("a certificate carrying a certificate template lints clean", noLintErrors(tpl));
  check("the template round-trips through the toolkit's own reader", (function () {
    var kids = asn1.decode(tplExt.value).children;
    return asn1.read.oid(kids[0]) === TEMPLATE && asn1.read.integer(kids[1]) === 100n && asn1.read.integer(kids[2]) === 2n;
  })());
  check("a template naming only its id is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf({ msCertificateTemplate: { templateID: TEMPLATE } }), { key: s.key })));
  check("a minor version without a major -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCertificateTemplate: { templateID: TEMPLATE, templateMinorVersion: 2 } }), { key: s.key })) === "x509/bad-input");
  check("a template version above a DWORD -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCertificateTemplate: { templateID: TEMPLATE, templateMajorVersion: 4294967296 } }), { key: s.key })) === "x509/bad-input");
  check("a template missing its id -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCertificateTemplate: { templateMajorVersion: 1 } }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on the template -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCertificateTemplate: { templateID: TEMPLATE, templateVersion: 1 } }), { key: s.key })) === "x509/bad-input");

  // msEnrollCertType: the legacy v1 template name, a BMPString.
  var ect = await pki.x509.sign(leaf({ msEnrollCertType: "WebServer" }), { key: s.key });
  check("msEnrollCertType is emitted as a BMPString",
    asn1.decode(extOf(ect, "msEnrollCertType").value).tagNumber === 30);
  check("the enroll cert type reads back as written",
    asn1.read.string(asn1.decode(extOf(ect, "msEnrollCertType").value)) === "WebServer");
  check("an empty enroll cert type -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msEnrollCertType: "" }), { key: s.key })) === "x509/bad-input");
  // A BMPString is UCS-2, so it cannot carry a character outside the basic multilingual plane.
  check("an enroll cert type outside the BMP -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msEnrollCertType: String.fromCharCode(0xD83D) + String.fromCharCode(0xDE00) }), { key: s.key })) === "x509/bad-input");

  // msCaVersion: one DWORD the reader splits into a key index and a certificate index.
  var cav = await pki.x509.sign(leaf({ msCaVersion: { caKeyIndex: 3, certIndex: 7 } }), { key: s.key });
  check("msCaVersion composes the DWORD from its two indexes",
    asn1.read.integer(asn1.decode(extOf(cav, "msCaVersion").value)) === BigInt((3 << 16) | 7));
  check("msCaVersion also takes the raw DWORD",
    asn1.read.integer(asn1.decode(extOf(await pki.x509.sign(leaf({ msCaVersion: 196615 }), { key: s.key }), "msCaVersion").value)) === 196615n);
  check("a caKeyIndex above a WORD -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCaVersion: { caKeyIndex: 65536, certIndex: 0 } }), { key: s.key })) === "x509/bad-input");
  check("a caVersion above a DWORD -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCaVersion: 4294967296 }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on msCaVersion -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msCaVersion: { caKeyIndex: 1, certIndex: 1, caVersion: 5 } }), { key: s.key })) === "x509/bad-input");

  // msPreviousCertHash: the 20-octet SHA-1 thumbprint of the previous CA certificate.
  var hash = Buffer.alloc(20, 0xab);
  var pch = await pki.x509.sign(leaf({ msPreviousCertHash: hash }), { key: s.key });
  check("msPreviousCertHash is emitted as a 20-octet OCTET STRING",
    Buffer.from(asn1.read.octetString(asn1.decode(extOf(pch, "msPreviousCertHash").value))).equals(hash));
  check("a previous-certificate hash that is not 20 octets -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msPreviousCertHash: Buffer.alloc(19, 1) }), { key: s.key })) === "x509/bad-input");

  // msApplicationPolicies is read with the certificate-policies rules, so it takes the same spec.
  var ap = await pki.x509.sign(leaf({ msApplicationPolicies: [{ oid: "1.3.6.1.4.1.99999.1", cps: "https://cps.example" }] }), { key: s.key });
  check("msApplicationPolicies takes the certificatePolicies spec, qualifiers included",
    extOf(ap, "msApplicationPolicies") !== undefined && noLintErrors(ap));
  check("an empty application-policies list -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ msApplicationPolicies: [] }), { key: s.key })) === "x509/bad-input");

  // All five in one certificate, which is the shape an enterprise CA actually issues.
  var all = await pki.x509.sign(leaf({
    msCertificateTemplate: { templateID: TEMPLATE, templateMajorVersion: 100, templateMinorVersion: 2 },
    msEnrollCertType: "WebServer",
    msCaVersion: { caKeyIndex: 0, certIndex: 0 },
    msPreviousCertHash: hash,
    msApplicationPolicies: ["1.3.6.1.4.1.99999.1"],
  }), { key: s.key });
  check("all five enrollment extensions are issued together and lint clean", noLintErrors(all));
  check("all five decode under their own readers",
    pki.schema.x509.parse(all).extensions.filter(function (e) {
      return String(e.name || "").indexOf("ms") === 0;
    }).length === 5);
}

// RFC 5280 sec. 4.2.1.4 policy qualifiers and the sec. 4.2.1.1 authority key identifier in full. The
// readers already decode both, so these vectors hold the builder to what pki.schema.x509.parse and
// pki.lint.certificate read back.
async function testPolicyQualifiersAndAkiSpec() {
  var s = makeSigner("ed25519");
  var P = "1.3.6.1.4.1.99999.1";
  function leaf(exts) {
    return { subject: "pq.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }
  function findings(der, severity) {
    return pki.lint.certificate(der).findings.filter(function (f) { return f.severity === severity; }).map(function (f) { return f.id; });
  }
  function qualifierOidsOf(der) {
    var out = [];
    asn1.decode(extOf(der, "certificatePolicies").value).children.forEach(function (pi) {
      if (pi.children.length > 1) {
        pi.children[1].children.forEach(function (pq) { out.push(asn1.read.oid(pq.children[0])); });
      }
    });
    return out;
  }

  // A bare name or dotted OID is the shipped form and stays exactly as it was.
  var bare = await pki.x509.sign(leaf({ certificatePolicies: [P] }), { key: s.key });
  check("CONTROL: a bare policy OID still emits a policy with no qualifiers", qualifierOidsOf(bare).length === 0);
  check("an entry object naming only its oid matches the bare form",
    Buffer.from(extOf(await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P }] }), { key: s.key }), "certificatePolicies").value)
      .equals(Buffer.from(extOf(bare, "certificatePolicies").value)));

  // A CPS pointer, which is what a public CA has to put in a certificate.
  var withCps = await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, cps: "https://cps.example/cps.pdf" }] }), { key: s.key });
  check("a cps qualifier is emitted under id-qt-cps", qualifierOidsOf(withCps)[0] === pki.oid.byName("cps"));
  check("a certificate carrying a cps qualifier has no lint errors", findings(withCps, "error").length === 0);

  var withNotice = await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: "Issued under the test policy." } }] }), { key: s.key });
  check("a userNotice qualifier is emitted under id-qt-unotice", qualifierOidsOf(withNotice)[0] === pki.oid.byName("unotice"));
  check("a certificate carrying a userNotice has no lint errors", findings(withNotice, "error").length === 0);
  check("the explicitText is emitted as a UTF8String, which sec. 4.2.1.4 says a conforming CA uses",
    asn1.decode(extOf(withNotice, "certificatePolicies").value)
      .children[0].children[1].children[0].children[1].children[0].tagNumber === 12);

  var both = await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, cps: "https://cps.example", userNotice: { explicitText: "Notice" } }] }), { key: s.key });
  check("both qualifiers are emitted, the cps pointer first",
    qualifierOidsOf(both).length === 2 && qualifierOidsOf(both)[0] === pki.oid.byName("cps") && qualifierOidsOf(both)[1] === pki.oid.byName("unotice"));

  var withRef = await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { noticeRef: { organization: "CertsRUs", noticeNumbers: [1, 2] }, explicitText: "See notice 1." } }] }), { key: s.key });
  check("a noticeRef and an explicitText are emitted together", findings(withRef, "error").length === 0);
  check("a userNotice naming neither field is accepted, as the reader accepts it",
    Buffer.isBuffer(await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: {} }] }), { key: s.key })));

  // Sec. 4.2.1.4 fixes DisplayText at SIZE (1..200) and forbids a conforming CA from encoding
  // explicitText as VisibleString or BMPString. The builder emits UTF8String, so the encoding rule
  // holds by construction; the size is enforced, so the certificate this builder emits never trips
  // the toolkit's own explicit-text-empty or explicit-text-too-long rows.
  check("an empty explicitText -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: "" } }] }), { key: s.key })) === "x509/bad-input");
  check("an explicitText over 200 characters -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: new Array(202).join("x") } }] }), { key: s.key })) === "x509/bad-input");
  check("an explicitText of exactly 200 characters is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: new Array(201).join("x") } }] }), { key: s.key })));
  check("an explicitText carrying a control character -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: "a" + String.fromCharCode(0x07) + "b" } }] }), { key: s.key })) === "x509/bad-input");
  // An unpaired surrogate has no UTF-8 encoding, and converting it anyway would put text in the
  // certificate that the caller never wrote. The pair is the control: it is well-formed and survives.
  check("an explicitText carrying an unpaired surrogate -> x509/bad-input, not an asn1 error",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: "a" + String.fromCharCode(0xD800) + "b" } }] }), { key: s.key })) === "x509/bad-input");
  var astral = String.fromCharCode(0xD83D) + String.fromCharCode(0xDE00);
  var astralDer = await pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitText: "a" + astral + "b" } }] }), { key: s.key });
  check("CONTROL: a well-formed surrogate pair in an explicitText is accepted and round-trips",
    asn1.read.string(asn1.decode(extOf(astralDer, "certificatePolicies").value)
      .children[0].children[1].children[0].children[1].children[0]) === "a" + astral + "b");
  check("an empty noticeRef organization -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { noticeRef: { organization: "", noticeNumbers: [1] } } }] }), { key: s.key })) === "x509/bad-input");
  check("a cps that is not a string -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, cps: 42 }] }), { key: s.key })) === "x509/bad-input");
  check("a cps outside 7-bit ASCII -> x509/bad-input, not an asn1 error",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, cps: "https://cps.example/" + String.fromCharCode(0xE9) }] }), { key: s.key })) === "x509/bad-input");

  // A misspelled field would otherwise be dropped, issuing a policy the caller did not write.
  check("an unknown key on a policy entry -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, cpsUri: "https://x.example" }] }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on a userNotice -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { explicitTest: "typo" } }] }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on a noticeRef -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { noticeRef: { org: "x", noticeNumbers: [1] } } }] }), { key: s.key })) === "x509/bad-input");
  check("a noticeRef missing its organization -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ certificatePolicies: [{ oid: P, userNotice: { noticeRef: { noticeNumbers: [1] } } }] }), { key: s.key })) === "x509/bad-input");

  // Sec. 4.2.1.1: the authority key identifier carries an issuer name and serial beside the key id.
  var ca = makeSigner("ec-p256");
  var caDer = await pki.x509.sign({
    subject: [{ commonName: "aki-ca" }], subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true },
  }, { key: ca.key });
  var full = await pki.x509.sign(leaf({
    authorityKeyIdentifier: { keyIdentifier: true, authorityCertIssuer: [{ dNSName: "ca.example" }], authorityCertSerialNumber: "0x0102030405" },
  }), { cert: caDer, key: ca.key });
  var aki = pki.schema.x509.parse(full).extensions.filter(function (e) { return (e.name || e.oid) === "authorityKeyIdentifier"; })[0];
  check("the authority key identifier carries all three fields",
    aki !== undefined && aki.value !== undefined && asn1.decode(aki.value).children.length === 3);
  check("a certificate carrying the full authority key identifier has no lint errors", findings(full, "error").length === 0);
  check("CONTROL: authorityKeyIdentifier true still emits the key id alone",
    asn1.decode(pki.schema.x509.parse(await pki.x509.sign(leaf({ authorityKeyIdentifier: true }), { cert: caDer, key: ca.key }))
      .extensions.filter(function (e) { return (e.name || e.oid) === "authorityKeyIdentifier"; })[0].value).children.length === 1);
  // The reader requires the issuer and serial to be both present or both absent, so the builder is
  // held to the same rule: one structure drives both directions.
  check("an authorityCertIssuer without a serial -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityKeyIdentifier: { keyIdentifier: true, authorityCertIssuer: [{ dNSName: "ca.example" }] } }), { cert: caDer, key: ca.key })) === "x509/bad-input");
  check("an authorityCertSerialNumber without an issuer -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityKeyIdentifier: { keyIdentifier: true, authorityCertSerialNumber: "0x01" } }), { cert: caDer, key: ca.key })) === "x509/bad-input");
  // The pair identifies the certificate whose key signed this one, and the signer holds that
  // certificate, so `true` takes the values from it rather than leaving the caller to restate them.
  var derived = await pki.x509.sign(leaf({
    authorityKeyIdentifier: { keyIdentifier: true, authorityCertIssuer: true, authorityCertSerialNumber: true },
  }), { cert: caDer, key: ca.key });
  var derivedAki = asn1.decode(pki.schema.x509.parse(derived).extensions
    .filter(function (e) { return (e.name || e.oid) === "authorityKeyIdentifier"; })[0].value);
  check("authorityCertIssuer and authorityCertSerialNumber derive from the issuing certificate",
    derivedAki.children.length === 3 &&
    derivedAki.children[2].content.toString("hex") === pki.schema.x509.parse(caDer).serialNumberHex);
  check("the derived authority key identifier lints clean", findings(derived, "error").length === 0);
  check("deriving them without an issuing certificate -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityKeyIdentifier: { keyIdentifier: true, authorityCertIssuer: true, authorityCertSerialNumber: true } }), { key: s.key })) === "x509/bad-input");
  check("an unknown key on the authorityKeyIdentifier object -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityKeyIdentifier: { keyIdentifer: true } }), { cert: caDer, key: ca.key })) === "x509/bad-input");
  check("a non-positive authorityCertSerialNumber -> x509/bad-serial",
    await codeOf(pki.x509.sign(leaf({ authorityKeyIdentifier: { keyIdentifier: true, authorityCertIssuer: [{ dNSName: "ca.example" }], authorityCertSerialNumber: 0 } }), { cert: caDer, key: ca.key })) === "x509/bad-serial");
}

// RFC 6962 certificate transparency: the poison that makes a precertificate unusable, and the SCT
// list the final certificate embeds. Both drive pki.x509.sign and assert through the shipped
// readers (pki.schema.x509.parse, pki.ct.parseSctList, pki.path.validate).
async function testPrecertificateSpec() {
  var s = makeSigner("ed25519");
  function leaf(exts) {
    return { subject: "ct.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }

  // RFC 6962 sec. 3.1: a critical poison extension whose extnValue OCTET STRING contains ASN.1 NULL.
  var poisoned = await pki.x509.sign(leaf({ precertificatePoison: true }), { key: s.key });
  var poison = extOf(poisoned, "precertificatePoison");
  check("precertificatePoison is emitted from the spec", poison !== undefined);
  check("the poison is critical (RFC 6962 sec. 3.1)", poison !== undefined && poison.critical === true);
  check("the poison value is ASN.1 NULL", poison !== undefined && Buffer.from(poison.value).equals(Buffer.from([0x05, 0x00])));
  check("a spec naming no poison emits none", extOf(await pki.x509.sign(leaf({}), { key: s.key }), "precertificatePoison") === undefined);

  // The poison exists so "the Precertificate cannot be validated by a standard X.509v3 client"
  // (sec. 3.1). The control proves the same leaf validates without it.
  var plainCert = pki.schema.x509.parse(await pki.x509.sign(leaf({}), { key: s.key }));
  var control = await pki.path.validate([plainCert], { time: IN_WINDOW, trustAnchors: anchorFor(plainCert) });
  check("CONTROL: the same leaf without a poison validates", control.valid === true);
  var pc = pki.schema.x509.parse(poisoned);
  var poisonedRes = await pki.path.validate([pc], { time: IN_WINDOW, trustAnchors: anchorFor(pc) });
  check("a precertificate does not validate as a certificate", poisonedRes.valid === false);

  // The pre-encoded array path is the second route into the same extension, and sec. 3.1 fixes the
  // criticality there too: a non-critical poison is ignored by a standard client, so the
  // precertificate would validate as a real certificate.
  var poisonOid = pki.oid.byName("precertificatePoison");
  var nonCritical = asn1.build.sequence([asn1.build.oid(poisonOid), asn1.build.octetString(asn1.build.nullValue())]);
  var criticalDer = asn1.build.sequence([asn1.build.oid(poisonOid), asn1.build.boolean(true), asn1.build.octetString(asn1.build.nullValue())]);
  check("a pre-encoded NON-critical poison -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([nonCritical]), { key: s.key })) === "x509/bad-input");
  check("CONTROL: a pre-encoded critical poison is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf([criticalDer]), { key: s.key })));

  // The SCT list the final certificate embeds (sec. 3.3), composed from pki.ct.
  var logKey = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var logPriv = await pki.key.export(logKey.privateKey);
  var sct = await pki.ct.signSct({ entryType: 0, leafCert: plainCert.bytes || await pki.x509.sign(leaf({}), { key: s.key }) }, logPriv);
  var withScts = await pki.x509.sign(leaf({ signedCertificateTimestampList: [sct] }), { key: s.key });
  var sctExt = extOf(withScts, "signedCertificateTimestampList");
  check("signedCertificateTimestampList is emitted from the spec", sctExt !== undefined);
  check("the SCT extension is non-critical by default", sctExt !== undefined && !sctExt.critical);
  check("the embedded list round-trips through pki.ct.parseSctList",
    sctExt !== undefined && pki.ct.parseSctList(sctExt.value).scts.length === 1);
  // No knob reaches a critical SCT list: RFC 6962 asks for none, and every client that does not
  // recognize the OID refuses such a certificate, this toolkit's validator included.
  check("there is no signedCertificateTimestampListCritical knob",
    await codeOf(pki.x509.sign(leaf({ signedCertificateTimestampList: [sct], signedCertificateTimestampListCritical: true }), { key: s.key })) === "x509/bad-input");
  var sctCert = pki.schema.x509.parse(withScts);
  var sctRes = await pki.path.validate([sctCert], { time: IN_WINDOW, trustAnchors: anchorFor(sctCert) });
  check("a certificate carrying an embedded SCT list still validates", sctRes.valid === true);

  // Sec. 3.3: "At least one SCT MUST be included."
  check("an empty SCT list -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ signedCertificateTimestampList: [] }), { key: s.key })) === "x509/bad-input");
  // A fault in a spec this verb was handed is this verb's to report, not pki.ct's.
  check("a malformed SCT raises x509/bad-input, not a ct/* code",
    await codeOf(pki.x509.sign(leaf({ signedCertificateTimestampList: [{ version: 0 }] }), { key: s.key })) === "x509/bad-input");
  check("a non-array SCT list -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ signedCertificateTimestampList: "scts" }), { key: s.key })) === "x509/bad-input");

  // The poison names a precertificate and the SCT list names the certificate issued after it. Sec.
  // 3.2 reconstructs one from the other by removing the SCT extension, so a certificate carrying
  // both describes no stage of the exchange and its SCTs could never verify.
  check("a poison and an SCT list together -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ precertificatePoison: true, signedCertificateTimestampList: [sct] }), { key: s.key })) === "x509/bad-input");
  // The pre-encoded array reaches the same certificate, so it is held to the same rule. Each half
  // alone is the control: the pair is refused for being a pair, not for either extension.
  var poisonDer = asn1.build.sequence([asn1.build.oid(pki.oid.byName("precertificatePoison")), asn1.build.boolean(true), asn1.build.octetString(asn1.build.nullValue())]);
  var sctDer = asn1.build.sequence([asn1.build.oid(pki.oid.byName("signedCertificateTimestampList")), asn1.build.octetString(pki.ct.encodeSctList([sct]))]);
  check("CONTROL: a pre-encoded poison alone is accepted", Buffer.isBuffer(await pki.x509.sign(leaf([poisonDer]), { key: s.key })));
  check("CONTROL: a pre-encoded SCT list alone is accepted", Buffer.isBuffer(await pki.x509.sign(leaf([sctDer]), { key: s.key })));
  check("a pre-encoded poison and SCT list together -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf([poisonDer, sctDer]), { key: s.key })) === "x509/bad-input");

  // The pre-encoded array is the other route into the same extension, and a malformed value there is
  // read by the registered decoder. It answers in this verb's domain rather than pki.ct's.
  var sctOid = pki.oid.byName("signedCertificateTimestampList");
  var goodValue = pki.ct.encodeSctList([sct]);
  check("CONTROL: a well-formed pre-encoded SCT list is accepted",
    Buffer.isBuffer(await pki.x509.sign(leaf([asn1.build.sequence([asn1.build.oid(sctOid), asn1.build.octetString(goodValue)])]), { key: s.key })));
  check("a malformed pre-encoded SCT list -> x509/bad-extension-value, not a ct/* code",
    await codeOf(pki.x509.sign(leaf([asn1.build.sequence([asn1.build.oid(sctOid),
      asn1.build.octetString(asn1.build.octetString(Buffer.from("00ff00ff", "hex")))])]), { key: s.key })) === "x509/bad-extension-value");

  // The whole exchange, end to end: the extension this builder emits must be the one the RFC 6962
  // verification path reads back. A CA issues the precertificate, the log signs an SCT over the entry
  // reconstructed by removing the SCT extension (sec. 3.2), the CA issues the final certificate
  // embedding it, and a client reconstructs the same entry and verifies the signature.
  var ca = makeSigner("ed25519");
  var caDer = await pki.x509.sign({
    subject: "ct-ca", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: ca.key });
  var caCert = pki.schema.x509.parse(caDer);
  var base = { subject: "leaf.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, serialNumber: "0102030405" };
  var precert = await pki.x509.sign(Object.assign({}, base, { extensions: { precertificatePoison: true } }), { cert: caDer, key: ca.key });
  check("a CA issues a poisoned precertificate under an issuing certificate",
    pki.schema.x509.parse(precert).extensions.some(function (e) { return e.name === "precertificatePoison"; }));

  var placeholder = await pki.ct.signSct({ entryType: 0, leafCert: caDer }, logPriv);
  var draft = await pki.x509.sign(Object.assign({}, base, { extensions: { signedCertificateTimestampList: [placeholder] } }), { cert: caDer, key: ca.key });
  var entry = pki.ct.x509CertEntry(pki.schema.x509.parse(draft), caCert);
  var realSct = await pki.ct.signSct(entry, logPriv);
  var finalCert = await pki.x509.sign(Object.assign({}, base, { extensions: { signedCertificateTimestampList: [realSct] } }), { cert: caDer, key: ca.key });
  var entryAgain = pki.ct.x509CertEntry(pki.schema.x509.parse(finalCert), caCert);
  check("the reconstructed entry does not depend on which SCTs are embedded (sec. 3.2)",
    Buffer.from(entry.tbsCertificate).equals(Buffer.from(entryAgain.tbsCertificate)));
  var logPub = await pki.key.export(logKey.publicKey);
  var verdict = await pki.ct.verifySct(entryAgain, realSct, logPub);
  check("the embedded SCT verifies against the entry reconstructed from the issued certificate",
    verdict === true);
}

async function testPolicyMachinerySpec() {
  var s = makeSigner("ed25519");
  function ca(exts) {
    var base = { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] };
    Object.keys(exts).forEach(function (k) { base[k] = exts[k]; });
    return { subject: "ca.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: base };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }
  function noLintErrors(der) {
    return pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; }).length === 0;
  }

  // ---- policyConstraints: [0] requireExplicitPolicy, [1] inhibitPolicyMapping, both IMPLICIT ----
  var pcDer = await pki.x509.sign(ca({ policyConstraints: { requireExplicitPolicy: 0, inhibitPolicyMapping: 1 } }), { key: s.key });
  var pc = extOf(pcDer, "policyConstraints");
  check("policyConstraints is issued from a plain spec", !!pc);
  check("...and is emitted critical (RFC 5280 sec. 4.2.1.11)", pc && pc.critical === true);
  var pcNode = asn1.decode(pc.value);
  check("its two fields ride IMPLICIT [0] then [1] in order",
    pcNode.children.length === 2 && pcNode.children[0].tagNumber === 0 && pcNode.children[1].tagNumber === 1);
  check("the skip counts survive", asn1.read.integerImplicit(pcNode.children[0], 0) === 0n &&
    asn1.read.integerImplicit(pcNode.children[1], 1) === 1n);
  check("policyConstraints carrying one field is accepted",
    !!extOf(await pki.x509.sign(ca({ policyConstraints: { requireExplicitPolicy: 2 } }), { key: s.key }), "policyConstraints"));
  check("the emitted certificate carries no error-severity lint finding", noLintErrors(pcDer));
  // "Conforming CAs MUST NOT issue certificates where policy constraints is an empty sequence."
  check("policyConstraints naming neither field -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyConstraints: {} }), { key: s.key })) === "x509/bad-input");
  check("a negative skip count -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyConstraints: { requireExplicitPolicy: -1 } }), { key: s.key })) === "x509/bad-input");
  check("a non-integer skip count -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyConstraints: { requireExplicitPolicy: "soon" } }), { key: s.key })) === "x509/bad-input");

  // ---- inhibitAnyPolicy: a bare INTEGER skipCerts ----
  var iaDer = await pki.x509.sign(ca({ inhibitAnyPolicy: 0 }), { key: s.key });
  var ia = extOf(iaDer, "inhibitAnyPolicy");
  check("inhibitAnyPolicy takes a bare skip count", !!ia);
  check("...and is emitted critical (RFC 5280 sec. 4.2.1.14)", ia && ia.critical === true);
  check("the skip count survives as an INTEGER", asn1.read.integer(asn1.decode(ia.value)) === 0n);
  check("inhibitAnyPolicy carries no error-severity lint finding", noLintErrors(iaDer));
  check("a negative inhibitAnyPolicy -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ inhibitAnyPolicy: -1 }), { key: s.key })) === "x509/bad-input");

  // ---- policyMappings: SEQUENCE OF { issuerDomainPolicy, subjectDomainPolicy } ----
  var pmDer = await pki.x509.sign(ca({ policyMappings: [
    { issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "organization-validated" },
  ] }), { key: s.key });
  var pm = extOf(pmDer, "policyMappings");
  check("policyMappings is issued from a plain spec", !!pm);
  // Sec. 4.2.1.5 states a SHOULD for critical. The validator PROCESSES policyMappings on an
  // intermediate certificate (sec. 6.1.4 applies the mappings to the policy tree) and treats a
  // critical one on the TARGET certificate as unprocessed, rejecting it, which is what pki.lint
  // grades `unknown-critical-extension`. Since a spec does not say where the certificate will sit in
  // a chain, the default is the form that validates in either position; the knob reaches the other,
  // the way certificatePolicies already works.
  check("...and is emitted non-critical by default, which this toolkit can validate", pm && pm.critical !== true);
  var pmCritDer = await pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "organization-validated" }], policyMappingsCritical: true }), { key: s.key });
  check("policyMappingsCritical reaches the sec. 4.2.1.5 SHOULD form", extOf(pmCritDer, "policyMappings").critical === true);
  check("...and the linter names that form unknown-critical, which is why it is not the default",
    pki.lint.certificate(pmCritDer).findings.some(function (f) { return f.id === "lint/rfc5280/unknown-critical-extension"; }));
  var pmPair = asn1.decode(pm.value).children[0];
  check("a mapping is a SEQUENCE of two OIDs",
    pmPair.children.length === 2 && asn1.read.oid(pmPair.children[0]) === pki.oid.byName("domain-validated") &&
    asn1.read.oid(pmPair.children[1]) === pki.oid.byName("organization-validated"));
  check("a dotted-OID mapping is accepted",
    !!extOf(await pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "1.3.6.1.4.1.99999.1", subjectDomainPolicy: "1.3.6.1.4.1.99999.2" }] }), { key: s.key }), "policyMappings"));
  // "Policies MUST NOT be mapped either to or from the special value anyPolicy."
  check("mapping FROM anyPolicy -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "anyPolicy", subjectDomainPolicy: "domain-validated" }] }), { key: s.key })) === "x509/bad-input");
  check("mapping TO anyPolicy -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "anyPolicy" }] }), { key: s.key })) === "x509/bad-input");
  // The pre-encoded route is held to the same clause on the decoded value.
  var pmAnyPre = asn1.build.sequence([asn1.build.oid(pki.oid.byName("policyMappings")), asn1.build.boolean(true), asn1.build.octetString(asn1.build.sequence([asn1.build.sequence([asn1.build.oid(pki.oid.byName("anyPolicy")), asn1.build.oid(pki.oid.byName("domain-validated"))])]))]);
  var bcPre = asn1.build.sequence([asn1.build.oid(pki.oid.byName("basicConstraints")), asn1.build.boolean(true), asn1.build.octetString(asn1.build.sequence([asn1.build.boolean(true)]))]);
  var kuPre = asn1.build.sequence([asn1.build.oid(pki.oid.byName("keyUsage")), asn1.build.boolean(true), asn1.build.octetString(asn1.build.bitString(Buffer.from([0x04]), 2))]);
  check("a pre-encoded policyMappings mapping from anyPolicy -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "ca.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [bcPre, kuPre, pmAnyPre] }, { key: s.key })) === "x509/bad-input");
  // A non-string identifier reaches the OID registry before it is typed, so the registry's own
  // oid/bad-input would surface where this verb documents x509/bad-input. #119 already fixed the
  // lexically-dotted case; this is the same contract for every producer spec that names an OID.
  check("a non-string issuerDomainPolicy -> x509/bad-input, not an OID-registry error",
    await codeOf(pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: 42, subjectDomainPolicy: "domain-validated" }] }), { key: s.key })) === "x509/bad-input");
  check("a non-string subjectDomainPolicy -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: 42 }] }), { key: s.key })) === "x509/bad-input");
  check("a non-string certificatePolicies entry -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ certificatePolicies: [42] }), { key: s.key })) === "x509/bad-input");
  check("a non-string extendedKeyUsage purpose -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ extendedKeyUsage: [42] }), { key: s.key })) === "x509/bad-input");
  check("an empty policyMappings -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyMappings: [] }), { key: s.key })) === "x509/bad-input");
  check("a mapping missing one side -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ policyMappings: [{ issuerDomainPolicy: "domain-validated" }] }), { key: s.key })) === "x509/bad-input");

  // ---- issuerAltName: GeneralNames, like subjectAltName ----
  var ianDer = await pki.x509.sign({ subject: "leaf.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { issuerAltName: [{ dNSName: "issuer.example" }, "ca@issuer.example"] } }, { key: s.key });
  var ian = extOf(ianDer, "issuerAltName");
  check("issuerAltName takes the GeneralName forms subjectAltName takes", !!ian);
  check("...and is emitted non-critical (RFC 5280 sec. 4.2.1.7)", ian && ian.critical !== true);
  var ianNode = asn1.decode(ian.value);
  check("both names encode under their own tags, a bare string classifying as rfc822Name [1]",
    ianNode.children.length === 2 && ianNode.children[0].tagNumber === 2 && ianNode.children[1].tagNumber === 1);
  check("an empty issuerAltName -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ issuerAltName: [] }), { key: s.key })) === "x509/bad-input");
  // A sparse array passes a bare length check and then faults inside the encoder, which would leave
  // an untyped TypeError where this verb documents a typed CertificateError.
  var sparseIan = []; sparseIan.length = 2;
  check("a sparse issuerAltName -> x509/bad-input, not an untyped TypeError",
    await codeOf(pki.x509.sign(ca({ issuerAltName: sparseIan }), { key: s.key })) === "x509/bad-input");

  // All four on one certificate still lint clean and parse back.
  var allDer = await pki.x509.sign(ca({
    policyConstraints: { requireExplicitPolicy: 0 }, inhibitAnyPolicy: 1,
    policyMappings: [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "organization-validated" }],
    issuerAltName: [{ dNSName: "issuer.example" }],
  }), { key: s.key });
  check("all four ride one certificate with no error-severity lint finding", noLintErrors(allDer));
  check("...and all four parse back", !!extOf(allDer, "policyConstraints") && !!extOf(allDer, "inhibitAnyPolicy") &&
    !!extOf(allDer, "policyMappings") && !!extOf(allDer, "issuerAltName"));
}

// ---- where to fetch the issuer and the CRL, from a plain spec ---------------

// authorityInfoAccess (RFC 5280 sec. 4.2.2.1) names the OCSP responder and the issuer's own
// certificate; cRLDistributionPoints (sec. 4.2.1.13) names the CRL. Both were reachable only as
// hand-encoded DER. freshestCRL (sec. 4.2.1.15) uses the cRLDistributionPoints syntax, so it takes
// the same shape.
async function testAccessAndDistributionSpec() {
  var s = makeSigner("ed25519");
  function leaf(exts) {
    return { subject: "leaf.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  function extOf(der, name) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === name; })[0];
  }

  // ---- authorityInfoAccess ----
  var aiaDer = await pki.x509.sign(leaf({ authorityInfoAccess: [
    { accessMethod: "ocsp", accessLocation: { uniformResourceIdentifier: "http://ocsp.example" } },
    { accessMethod: "caIssuers", accessLocation: "http://ca.example/ca.cer" },
  ] }), { key: s.key });
  var aia = extOf(aiaDer, "authorityInfoAccess");
  check("authorityInfoAccess is issued from a plain spec", !!aia);
  check("...and is emitted non-critical (RFC 5280 sec. 4.2.2.1)", aia && aia.critical !== true);
  var aiaNode = asn1.decode(aia.value);
  check("AuthorityInfoAccessSyntax is a SEQUENCE of two AccessDescriptions", aiaNode.children.length === 2);
  check("the first accessMethod is the OCSP OID", asn1.read.oid(aiaNode.children[0].children[0]) === pki.oid.byName("ocsp"));
  check("a bare-string accessLocation classifies as a URI [6]",
    aiaNode.children[1].children[1].tagClass === "context" && aiaNode.children[1].children[1].tagNumber === 6);
  check("the emitted certificate carries no error-severity lint finding",
    pki.lint.certificate(aiaDer).findings.filter(function (f) { return f.severity === "error"; }).length === 0);
  check("a dotted-OID accessMethod is accepted",
    !!extOf(await pki.x509.sign(leaf({ authorityInfoAccess: [{ accessMethod: "1.3.6.1.5.5.7.48.1", accessLocation: "http://o.example" }] }), { key: s.key }), "authorityInfoAccess"));
  check("an empty authorityInfoAccess -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [] }), { key: s.key })) === "x509/bad-input");
  check("an accessMethod that names no OID -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [{ accessMethod: "notAMethod", accessLocation: "http://o.example" }] }), { key: s.key })) === "x509/bad-input");
  check("an AccessDescription with no accessLocation -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [{ accessMethod: "ocsp" }] }), { key: s.key })) === "x509/bad-input");
  // A fault in the SPEC is this module's error, not the OID registry's. A caller that branches on
  // the documented x509/* code would otherwise miss an omitted or non-string accessMethod entirely.
  check("an omitted accessMethod -> x509/bad-input, not an OID-registry error",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [{ accessLocation: "http://o.example" }] }), { key: s.key })) === "x509/bad-input");
  check("a non-string accessMethod -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [{ accessMethod: 42, accessLocation: "http://o.example" }] }), { key: s.key })) === "x509/bad-input");
  check("a null accessMethod -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ authorityInfoAccess: [{ accessMethod: null, accessLocation: "http://o.example" }] }), { key: s.key })) === "x509/bad-input");

  // ---- cRLDistributionPoints ----
  var crlDer = await pki.x509.sign(leaf({ cRLDistributionPoints: ["http://crl.example/a.crl"] }), { key: s.key });
  var crl = extOf(crlDer, "cRLDistributionPoints");
  check("cRLDistributionPoints takes a bare URL list", !!crl);
  check("...and is emitted non-critical (RFC 5280 sec. 4.2.1.13)", crl && crl.critical !== true);
  // DistributionPoint { [0] distributionPoint { [0] fullName { [6] uri } } }
  var dp = asn1.decode(crl.value).children[0];
  check("the shorthand builds one DistributionPoint carrying a fullName URI",
    dp.children.length === 1 && dp.children[0].tagNumber === 0 &&
    dp.children[0].children[0].tagNumber === 0 && dp.children[0].children[0].children[0].tagNumber === 6);
  check("the URL survives as the fullName value",
    dp.children[0].children[0].children[0].content.toString("ascii") === "http://crl.example/a.crl");

  var fullDer = await pki.x509.sign(leaf({ cRLDistributionPoints: [
    { fullName: ["http://crl.example/b.crl"], reasons: ["keyCompromise", "cACompromise"] },
  ] }), { key: s.key });
  var fullDp = asn1.decode(extOf(fullDer, "cRLDistributionPoints").value).children[0];
  check("the object form carries distributionPoint [0] then reasons [1] in order",
    fullDp.children.length === 2 && fullDp.children[0].tagNumber === 0 && fullDp.children[1].tagNumber === 1);
  check("a cRLIssuer-only DistributionPoint is accepted (sec. 4.2.1.13 permits either)",
    !!extOf(await pki.x509.sign(leaf({ cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: [{ commonName: "CRL Issuer" }] }] }] }), { key: s.key }), "cRLDistributionPoints"));
  // sec. 4.2.1.13: cRLIssuer "MUST be present and contain the Name of the CRL issuer". A Name is the
  // X.501 Name, which a GeneralName can carry only as directoryName, and the path validator compares
  // only directoryName entries. A cRLIssuer naming no directoryName matches no CRL issuer, so the
  // distribution point would leave revocation undetermined rather than point at anything.
  check("a cRLIssuer naming no directoryName -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [{ cRLIssuer: ["http://crl.example"] }] }), { key: s.key })) === "x509/bad-input");
  // An EMPTY directoryName is a Name with no RDNs, which names nobody. pki.crl.sign refuses to issue
  // a CRL under one (crl/bad-issuer), so a distribution point naming it could match no conforming
  // CRL and leaves revocation undetermined exactly as a missing directoryName would.
  check("a cRLIssuer whose only directoryName is empty -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: [] }] }] }), { key: s.key })) === "x509/bad-input");
  // A directoryName that cannot be written is refused with the name encoder's own code, as it is in a
  // subjectAltName.
  check("a cRLIssuer whose directoryName cannot encode as a Name -> x509/bad-name, as in a subjectAltName",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: 42 }] }] }), { key: s.key })) === "x509/bad-name" &&
    await codeOf(pki.x509.sign(leaf({ subjectAltName: [{ directoryName: 42 }] }), { key: s.key })) === "x509/bad-name");
  check("a cRLIssuer pairing an empty directoryName with a real one is accepted",
    !!extOf(await pki.x509.sign(leaf({ cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: [{ commonName: "CRL Issuer" }] }] }] }), { key: s.key }), "cRLDistributionPoints"));
  check("a cRLIssuer mixing a URI with a directoryName is accepted",
    !!extOf(await pki.x509.sign(leaf({ cRLDistributionPoints: [{ fullName: ["http://c.example"],
      cRLIssuer: [{ uniformResourceIdentifier: "http://crl.example" }, { directoryName: [{ commonName: "CRL Issuer" }] }] }] }), { key: s.key }), "cRLDistributionPoints"));
  // "a DistributionPoint MUST NOT consist of only the reasons field".
  check("a DistributionPoint carrying only reasons -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [{ reasons: ["keyCompromise"] }] }), { key: s.key })) === "x509/bad-input");
  check("an empty cRLDistributionPoints -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [] }), { key: s.key })) === "x509/bad-input");
  check("an unknown reason name -> x509/bad-input",
    await codeOf(pki.x509.sign(leaf({ cRLDistributionPoints: [{ fullName: ["http://c.example"], reasons: ["notAReason"] }] }), { key: s.key })) === "x509/bad-input");
  // ReasonFlags bits are NOT the CRLReason ENUMERATED values: sec. 5.3.1 numbers privilegeWithdrawn 9
  // and aACompromise 10, while sec. 4.2.1.13 gives them bits 7 and 8. Encoding the enumerated value
  // would name a different reason, so the bit positions are pinned here.
  var pwDer = await pki.x509.sign(leaf({ cRLDistributionPoints: [
    { fullName: ["http://c.example"], reasons: ["privilegeWithdrawn", "aACompromise"] },
  ] }), { key: s.key });
  var pwBits = asn1.read.bitStringImplicit(asn1.decode(extOf(pwDer, "cRLDistributionPoints").value).children[0].children[1], 1);
  function bitSet(bs, bit) { return !!(bs.bytes[bit >> 3] & (0x80 >> (bit & 7))); }
  check("privilegeWithdrawn is ReasonFlags bit 7, not the CRLReason value 9",
    bitSet(pwBits, 7) && !bitSet(pwBits, 9));
  check("aACompromise is ReasonFlags bit 8, not the CRLReason value 10", bitSet(pwBits, 8));
  check("...and no other reason bit is set",
    !bitSet(pwBits, 1) && !bitSet(pwBits, 2) && !bitSet(pwBits, 6));

  // ---- freshestCRL shares the cRLDistributionPoints syntax (sec. 4.2.1.15) ----
  var freshDer = await pki.x509.sign(leaf({ freshestCRL: ["http://crl.example/delta.crl"] }), { key: s.key });
  var fresh = extOf(freshDer, "freshestCRL");
  check("freshestCRL takes the same shape", !!fresh);
  check("...and is emitted non-critical (RFC 5280 sec. 4.2.1.15)", fresh && fresh.critical !== true);
  check("freshestCRL encodes the same DistributionPoint structure as cRLDistributionPoints",
    asn1.decode(fresh.value).children[0].children[0].tagNumber === 0);

  // All three together on one certificate still lint clean and round-trip.
  var allDer = await pki.x509.sign(leaf({
    authorityInfoAccess: [{ accessMethod: "ocsp", accessLocation: "http://ocsp.example" }],
    cRLDistributionPoints: ["http://crl.example/a.crl"],
    freshestCRL: ["http://crl.example/delta.crl"],
  }), { key: s.key });
  check("all three ride one certificate with no error-severity lint finding",
    pki.lint.certificate(allDer).findings.filter(function (f) { return f.severity === "error"; }).length === 0);
  check("...and all three parse back", !!extOf(allDer, "authorityInfoAccess") &&
    !!extOf(allDer, "cRLDistributionPoints") && !!extOf(allDer, "freshestCRL"));
}

// ---- nameConstraints from a plain spec (RFC 5280 sec. 4.2.1.10) -------------

// The extension that restricts what a sub-CA may issue. Reaching it meant hand-encoding
// GeneralSubtrees, where [0] and [1] are IMPLICIT and replace the SEQUENCE tag, and marking the
// result critical. A base names a namespace, so each form is held to the rule for a constraint base
// rather than the rule for a subject name: a base may carry a leading dot, and an iPAddress base is
// an address followed by its mask.
async function testNameConstraintsSpec() {
  var s = makeSigner("ed25519");
  function ca(nc) {
    return { subject: "ca.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], nameConstraints: nc } };
  }
  function ncOf(der) {
    return pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === "nameConstraints"; })[0];
  }

  var der = await pki.x509.sign(ca({ permitted: [{ dNSName: ".example.com" }] }), { key: s.key });
  var ext = ncOf(der);
  check("nameConstraints spec emits the extension", !!ext);
  check("nameConstraints is emitted critical (RFC 5280 sec. 4.2.1.10)", ext.critical === true);
  check("the emitted certificate carries no error-severity lint finding",
    pki.lint.certificate(der).findings.filter(function (f) { return f.severity === "error"; }).length === 0);
  // permittedSubtrees is [0] IMPLICIT, holding GeneralSubtree members directly.
  var ncNode = asn1.decode(ext.value);
  check("permittedSubtrees rides the IMPLICIT [0] tag, not a nested SEQUENCE",
    ncNode.children[0].tagClass === "context" && ncNode.children[0].tagNumber === 0 &&
    ncNode.children[0].children[0].tagNumber === asn1.TAGS.SEQUENCE);
  // dNSName is IMPLICIT [2], so the IA5String content rides the context tag and a universal-string
  // reader refuses it; the bytes are the base.
  check("the base keeps its leading dot",
    ncNode.children[0].children[0].children[0].content.toString("ascii") === ".example.com");

  var bothDer = await pki.x509.sign(ca({ permitted: [{ dNSName: ".a.example" }], excluded: [{ dNSName: ".b.example" }] }), { key: s.key });
  var bothNode = asn1.decode(ncOf(bothDer).value);
  check("permitted and excluded ride [0] and [1] in order",
    bothNode.children.length === 2 && bothNode.children[0].tagNumber === 0 && bothNode.children[1].tagNumber === 1);

  // Every name form a constraint base can take.
  check("an rfc822Name base is accepted",
    !!ncOf(await pki.x509.sign(ca({ permitted: [{ rfc822Name: "example.com" }] }), { key: s.key })));
  check("a uniformResourceIdentifier base is accepted",
    !!ncOf(await pki.x509.sign(ca({ permitted: [{ uniformResourceIdentifier: ".example.com" }] }), { key: s.key })));
  check("a directoryName base is accepted",
    !!ncOf(await pki.x509.sign(ca({ permitted: [{ directoryName: [{ commonName: "Sub" }] }] }), { key: s.key })));
  // A constraint iPAddress is the address followed by its mask: 8 octets for IPv4, 32 for IPv6.
  check("an 8-octet iPAddress base (address and mask) is accepted",
    !!ncOf(await pki.x509.sign(ca({ permitted: [{ iPAddress: Buffer.concat([Buffer.from([10, 0, 0, 0]), Buffer.from([255, 0, 0, 0])]) }] }), { key: s.key })));
  check("a 4-octet iPAddress (a subject-name length, not a constraint) -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ permitted: [{ iPAddress: Buffer.from([10, 0, 0, 1]) }] }), { key: s.key })) === "x509/bad-input");

  // Refusals: a constraint that restricts nothing, and a base that names no namespace.
  check("nameConstraints naming neither direction -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({}), { key: s.key })) === "x509/bad-input");
  check("an empty permitted list -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ permitted: [] }), { key: s.key })) === "x509/bad-input");
  check("a base that is not a host name -> x509/bad-input",
    await codeOf(pki.x509.sign(ca({ permitted: [{ dNSName: "-bad.example" }] }), { key: s.key })) === "x509/bad-input");
  check("a bare string base is refused, since the name form decides what is constrained",
    await codeOf(pki.x509.sign(ca({ permitted: ["example.com"] }), { key: s.key })) === "x509/bad-input");

  // nameConstraints appears only in a CA certificate (RFC 5280 sec. 4.2.1.10). The rule is the
  // certificate's, not the spec form's, so the pre-encoded array answers for it too.
  check("nameConstraints on a non-CA certificate -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "leaf.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: { nameConstraints: { permitted: [{ dNSName: ".example.com" }] } } }, { key: s.key })) === "x509/bad-input");
  var Bp = pki.asn1.build, oidP = pki.oid.byName;
  var ncPre = Bp.sequence([Bp.oid(oidP("nameConstraints")), Bp.boolean(true), Bp.octetString(
    Bp.sequence([Bp.contextConstructed(0, Bp.sequence([Bp.contextPrimitive(2, Buffer.from(".example.com", "ascii"))]))]))]);
  var bcPre = Bp.sequence([Bp.oid(oidP("basicConstraints")), Bp.boolean(true), Bp.octetString(Bp.sequence([Bp.boolean(true)]))]);
  check("a pre-encoded nameConstraints on a non-CA certificate -> x509/bad-input",
    await codeOf(pki.x509.sign({ subject: "leaf.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: [ncPre] }, { key: s.key })) === "x509/bad-input");
  // The pair is the whole extension list, which is what makes the cA bit the reason nameConstraints is
  // admitted here, so profile "none" asks for a certificate carrying nothing else.
  check("a pre-encoded nameConstraints on a CA certificate is accepted",
    Buffer.isBuffer(await pki.x509.sign({ subject: "ca.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: [bcPre, ncPre] }, { key: s.key }, { profile: "none" })));

  // The bytes are ENFORCEABLE, not merely parseable: a leaf outside the permitted subtree is
  // rejected by the validator that reads them.
  var root = makeSigner("ec-p256");
  var rootDer = await pki.x509.sign({ subject: "Root", subjectPublicKey: root.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: root.key });
  var caKey = makeSigner("ec-p256");
  var caDer = await pki.x509.sign({ subject: "Constrained CA", subjectPublicKey: caKey.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], nameConstraints: { permitted: [{ dNSName: ".example.com" }] } } },
    { cert: rootDer, key: root.key });
  async function leafFor(dns) {
    var lk = makeSigner("ec-p256");
    return pki.x509.sign({ subject: [{ commonName: dns }], subjectPublicKey: lk.spki, notBefore: NB, notAfter: NA,
      extensions: { subjectAltName: [{ dNSName: dns }] } },
      { cert: caDer, key: caKey.key });
  }
  var anchor = anchorFor(pki.schema.x509.parse(rootDer));
  var caCert = pki.schema.x509.parse(caDer);
  // The chain runs anchor-first, the order RFC 5280 sec. 6.1 numbers certificates in.
  async function chainFor(dns) { return [caCert, pki.schema.x509.parse(await leafFor(dns))]; }
  var inside = await pki.path.validate(await chainFor("host.example.com"), { trustAnchors: anchor, time: IN_WINDOW });
  check("a leaf inside the emitted permitted subtree validates", inside.valid === true);
  var outside = await pki.path.validate(await chainFor("host.other.example"), { trustAnchors: anchor, time: IN_WINDOW });
  check("a leaf outside it is rejected by the constraint the builder emitted", outside.valid === false);

  // A second, structurally different base form: a mailbox namespace rather than a host one. A base
  // the builder accepts but the comparison cannot read would be a constraint that does not
  // constrain, so each form is driven through the validator rather than only through the encoder.
  var mailCaKey = makeSigner("ec-p256");
  var mailCa = pki.schema.x509.parse(await pki.x509.sign({ subject: "Mail CA", subjectPublicKey: mailCaKey.spki,
    notBefore: NB, notAfter: NA, extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"],
      nameConstraints: { permitted: [{ rfc822Name: "example.com" }] } } }, { cert: rootDer, key: root.key }));
  async function mailChain(addr) {
    var lk = makeSigner("ec-p256");
    var leaf = await pki.x509.sign({ subject: [{ commonName: "mail leaf" }], subjectPublicKey: lk.spki,
      notBefore: NB, notAfter: NA, extensions: { subjectAltName: [{ rfc822Name: addr }] } },
      { cert: mailCa, key: mailCaKey.key });
    return [mailCa, pki.schema.x509.parse(leaf)];
  }
  var mailIn = await pki.path.validate(await mailChain("user@example.com"), { trustAnchors: anchor, time: IN_WINDOW });
  check("an rfc822Name base the builder emitted admits a mailbox inside it", mailIn.valid === true);
  var mailOut = await pki.path.validate(await mailChain("user@other.example"), { trustAnchors: anchor, time: IN_WINDOW });
  check("...and rejects one outside it, so the base is enforced rather than unreadable", mailOut.valid === false);
}

// ---- RFC 5280 sec. 4.2 fixed extension criticality --------------------------

// Nine extensions leave the issuer no choice about criticality. A pre-encoded Extension carries
// its own critical flag, so the array form is held to the same rule pki.lint.certificate grades.
async function testFixedCriticality() {
  var s = makeSigner("ed25519");
  var B = pki.asn1.build, oidB = pki.oid.byName;
  var uri = Buffer.from("http://ca.example/x", "ascii");
  // A well-formed value for each, so a refusal can only be about the criticality flag.
  var VALUES = {
    authorityKeyIdentifier: B.sequence([B.contextPrimitive(0, Buffer.alloc(20, 7))]),
    subjectKeyIdentifier: B.octetString(Buffer.alloc(20, 3)),
    subjectDirectoryAttributes: B.sequence([B.sequence([B.oid(oidB("title")), B.set([B.utf8("Director")])])]),
    freshestCRL: B.sequence([B.sequence([B.contextConstructed(0, B.contextConstructed(0, B.contextPrimitive(6, uri)))])]),
    authorityInfoAccess: B.sequence([B.sequence([B.oid(oidB("caIssuers")), B.contextPrimitive(6, uri)])]),
    subjectInfoAccess: B.sequence([B.sequence([B.oid(oidB("id-ad-caRepository")), B.contextPrimitive(6, uri)])]),
    nameConstraints: B.sequence([B.contextConstructed(0, B.sequence([B.contextPrimitive(2, Buffer.from("example.com", "ascii"))]))]),
    policyConstraints: B.sequence([B.contextPrimitive(0, Buffer.from([0x00]))]),
    inhibitAnyPolicy: B.integer(0n),
  };
  // MUST be non-critical: 4.2.1.1, 4.2.1.2, 4.2.1.8, 4.2.1.15, 4.2.2.1, 4.2.2.2.
  // MUST be critical: 4.2.1.10, 4.2.1.11, 4.2.1.14.
  var FIXED = {
    authorityKeyIdentifier: false, subjectKeyIdentifier: false, subjectDirectoryAttributes: false,
    freshestCRL: false, authorityInfoAccess: false, subjectInfoAccess: false,
    nameConstraints: true, policyConstraints: true, inhibitAnyPolicy: true,
  };
  function extOf(name, critical) {
    var kids = [B.oid(oidB(name))];
    if (critical) kids.push(B.boolean(true));
    kids.push(B.octetString(VALUES[name]));
    return B.sequence(kids);
  }
  // nameConstraints appears only in a CA certificate, so every arm rides a CA carrier.
  var carrier = [
    B.sequence([B.oid(oidB("basicConstraints")), B.boolean(true), B.octetString(B.sequence([B.boolean(true)]))]),
    B.sequence([B.oid(oidB("keyUsage")), B.boolean(true), B.octetString(B.namedBitString([5]))]),
  ];
  // profile "none" for the reason the comment below the loop gives: the carrier holds only the
  // extensions the criticality matrix needs, so it omits the key identifiers RFC 5280 requires.
  function signWith(e) {
    return pki.x509.sign({ subject: "crit.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: carrier.concat([e]) }, { key: s.key }, { profile: "none" });
  }
  var names = Object.keys(FIXED);
  for (var i = 0; i < names.length; i++) {
    var n = names[i], required = FIXED[n];
    check("pre-encoded " + n + " marked " + (required ? "non-critical" : "critical") + " -> x509/bad-input",
      await codeOf(signWith(extOf(n, !required))) === "x509/bad-input");
    check("pre-encoded " + n + " marked " + (required ? "critical" : "non-critical") + " is accepted",
      Buffer.isBuffer(await signWith(extOf(n, required))));
  }
  // The emitted certificate carries no error-severity CRITICALITY finding from the linter.
  // The assertion is scoped to criticality because this fixture deliberately carries only the
  // extensions the criticality matrix needs: it omits the subjectKeyIdentifier that RFC 5280
  // sec. 4.2.1.2 requires of a CA certificate, which the linter reports separately and
  // correctly. That the signer does not fill it is tracked as builder work, not a lint bug.
  var der = await signWith(extOf("nameConstraints", true));
  var errs = pki.lint.certificate(der).findings.filter(function (f) {
    return f.severity === "error" && f.id.indexOf("critical") !== -1;
  });
  check("a certificate the signer accepts carries no error-severity criticality finding", errs.length === 0);
}

// X.520 gives x121Address and internationalISDNNumber NumericString syntax, so the string form of a
// name writes them as NumericString and refuses a value outside the digits and space.
async function testParseDnNumericString() {
  var n = pki.x509.parseDn("x121Address=123, internationalISDNNumber=4 5");
  var tags = asn1.decode(n.bytes).children.map(function (rdn) { return rdn.children[0].children[1].tagNumber; });
  check("parseDn writes x121Address and internationalISDNNumber as NumericString (got " + tags.join(",") + ")",
    tags[0] === asn1.TAGS.NUMERIC_STRING && tags[1] === asn1.TAGS.NUMERIC_STRING);
  check("and reads them back as their text", n.dn === "x121Address=123, internationalISDNNumber=4 5");
  check("a non-numeric x121Address in a DN string is refused x509/bad-dn",
    (await codeOf(Promise.resolve().then(function () { return pki.x509.parseDn("x121Address=12a"); }))) === "x509/bad-dn");
  check("an x121Address given by its OID is written as NumericString too",
    asn1.decode(pki.x509.parseDn("2.5.4.24=7").bytes).children[0].children[0].children[1].tagNumber === asn1.TAGS.NUMERIC_STRING);
  var s = makeSigner("ec-p256");
  var cert = pki.schema.x509.parse(await pki.x509.sign({ subject: [{ x121Address: "99" }], subjectPublicKey: s.spki,
    notBefore: NB, notAfter: NA }, { key: s.key }));
  check("x509.sign writes a built x121Address as NumericString",
    asn1.decode(cert.subject.bytes).children[0].children[0].children[1].tagNumber === asn1.TAGS.NUMERIC_STRING);
  check("x509.sign refuses a non-numeric x121Address x509/bad-name",
    (await codeOf(pki.x509.sign({ subject: [{ x121Address: "x" }], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key }))) === "x509/bad-name");
  function dnCode(text) { try { pki.x509.parseDn(text); return null; } catch (e) { return e.code; } }
  check("parseDn holds x121Address to 15 digits and internationalISDNNumber to 16 (X.520 UpperBounds)",
    dnCode("x121Address=123456789012345") === null && dnCode("x121Address=1234567890123456") === "x509/bad-dn" &&
    dnCode("internationalISDNNumber=1234567890123456") === null && dnCode("internationalISDNNumber=12345678901234567") === "x509/bad-dn");
  check("parseDn refuses a #hex x121Address NumericString holding a letter", dnCode("x121Address=#1203313241") === "x509/bad-dn");
}

// ---- a value the reader accepts is one the writer accepts --------------------------------------
//
// GeneralString, GraphicString and ObjectDescriptor start with ISO-IR 6 (ASCII) designated as G0
// (X.690 sec. 8.23.5.2 Table 3), so a value holding only octets 0x20 to 0x7E designates nothing and
// is canonical under X.690 sec. 11.4. Such a value is read as `#hex` by `pki.schema.x509.parse`,
// and the same `#hex` goes back through `pki.x509.parseDn` and `pki.x509.sign` byte for byte. A
// value holding an escape sequence or an octet of 0x80 or above, a control character or DELETE in
// any of the three (a control byte in a name is the CVE-2009-2408 class), every universal type the
// toolkit has no DER content check for (VideotexString, TIME, OID-IRI, RELATIVE-OID-IRI), and a
// value nesting more than 48 levels below itself, is refused by the reader and by the writer alike.
function nestedUtf8(levels) {
  var v = uniTlv(0x0c, [0x61]);
  for (var k = 0; k < levels; k++) v = asn1.build.sequence([asn1.build.raw(v)]);
  return v;
}
function uniTlv(tag, content) {
  var t = Array.isArray(tag) ? tag : [tag];
  return Buffer.concat([Buffer.from(t), Buffer.from([content.length]), Buffer.from(content)]);
}
function asciiOctets(s) { return Buffer.from(s, "latin1"); }
var ESC = 0x1b;
var READ_WRITE_ACCEPTED = [
  ["GeneralString of ASCII letters", function () { return uniTlv(0x1b, asciiOctets("abc")); }],
  ["GeneralString of a Kerberos realm with a space and a tilde",
    function () { return uniTlv(0x1b, asciiOctets("EXAMPLE.COM ~x")); }],
  ["empty GeneralString", function () { return uniTlv(0x1b, []); }],
  ["GraphicString of ASCII letters", function () { return uniTlv(0x19, asciiOctets("abc")); }],
  ["ObjectDescriptor of ASCII letters", function () { return uniTlv(0x07, asciiOctets("abc")); }],
  ["SEQUENCE holding an ASCII GeneralString",
    function () { return asn1.build.sequence([asn1.build.raw(uniTlv(0x1b, asciiOctets("abc")))]); }],
  ["UTF8String nested 47 levels", function () { return nestedUtf8(47); }],
  ["UTF8String nested 48 levels", function () { return nestedUtf8(48); }],
];
var READ_WRITE_REFUSED = [
  ["GeneralString holding an escape sequence",
    function () { return uniTlv(0x1b, [ESC, 0x06, ESC, 0x28, 0x42, 0x61, 0x62, 0x63]); }],
  ["GeneralString holding octets of 0x80 and above", function () { return uniTlv(0x1b, [0xe9, 0xff]); }],
  ["GraphicString holding a line feed", function () { return uniTlv(0x19, [0x61, 0x0a]); }],
  ["GraphicString holding an escape", function () { return uniTlv(0x19, [ESC, 0x28, 0x42]); }],
  ["ObjectDescriptor holding DELETE", function () { return uniTlv(0x07, [0x61, 0x7f]); }],
  ["VideotexString", function () { return uniTlv(0x15, asciiOctets("abc")); }],
  ["TIME", function () { return uniTlv(0x0e, asciiOctets("2026")); }],
  ["OID-IRI", function () { return uniTlv([0x1f, 0x23], asciiOctets("/a")); }],
  ["RELATIVE-OID-IRI", function () { return uniTlv([0x1f, 0x24], asciiOctets("a")); }],
  ["SEQUENCE holding a GeneralString with an escape",
    function () { return asn1.build.sequence([asn1.build.raw(uniTlv(0x1b, [ESC, 0x28, 0x42]))]); }],
  ["UTF8String nested 49 levels", function () { return nestedUtf8(49); }],
  ["UTF8String nested 52 levels", function () { return nestedUtf8(52); }],
  ["UTF8String nested 57 levels", function () { return nestedUtf8(57); }],
];

async function testOpaqueUniversalReadWriteAgree() {
  var s = makeSigner("ec-p256");
  var ATTR = "1.3.6.1.4.1.99999.4516";
  pki.oid.register(ATTR, "acmeReadWriteAttribute");
  var b = asn1.build;
  var base = asn1.decode(await pki.x509.sign({ serialNumber: 7n, subject: "rw", subjectPublicKey: s.spki,
    notBefore: NB, notAfter: NA }, { key: s.key }));
  var tbsKids = base.children[0].children.map(function (c) { return Buffer.from(c.bytes); });
  function certWithSubjectValue(valueTlv) {
    var kids = tbsKids.slice();
    kids[5] = b.sequence([b.set([b.sequence([b.oid(ATTR), valueTlv])])]);
    return b.sequence([b.sequence(kids), Buffer.from(base.children[1].bytes), Buffer.from(base.children[2].bytes)]);
  }
  function syncCode(fn) { try { fn(); return null; } catch (e) { return e.code; } }
  for (var i = 0; i < READ_WRITE_ACCEPTED.length; i++) {
    var a = READ_WRITE_ACCEPTED[i], tlv = a[1](), hex = tlv.toString("hex");
    var parsed = null, readCode = syncCode(function () { parsed = pki.schema.x509.parse(certWithSubjectValue(tlv)); });
    var value = parsed ? parsed.subject.rdns[0][0].value : null;
    check("RW1. schema.x509.parse reads a subject value of " + a[0] + " as #hex (got " + readCode + ", " + value + ")",
      readCode === null && value === "#" + hex);
    var dnString = ATTR + "=#" + hex;
    var dn = null, dnCode = syncCode(function () { dn = pki.x509.parseDn(dnString); });
    check("RW2. x509.parseDn accepts the #hex of " + a[0] + " the reader returned (got " + dnCode + ")", dnCode === null);
    var der = null, signCode = null;
    try { der = await pki.x509.sign({ serialNumber: 8n, subject: dn.bytes, subjectPublicKey: s.spki, notBefore: NB,
      notAfter: NA }, { key: s.key }); }
    catch (e) { signCode = e.code; }
    var back = der ? pki.schema.x509.parse(der).subject.rdns[0][0].value : null;
    check("RW3. x509.sign writes " + a[0] + " and the reader returns the same #hex (got " + signCode + ", " + back + ")",
      signCode === null && back === "#" + hex);
  }
  for (var j = 0; j < READ_WRITE_REFUSED.length; j++) {
    var r = READ_WRITE_REFUSED[j], rtlv = r[1](), rhex = rtlv.toString("hex");
    var rc = syncCode(function () { pki.schema.x509.parse(certWithSubjectValue(rtlv)); });
    check("RW4. schema.x509.parse refuses a subject value of " + r[0] + " x509/bad-atv (got " + rc + ")", rc === "x509/bad-atv");
    var dc = syncCode(function () { pki.x509.parseDn(ATTR + "=#" + rhex); });
    check("RW5. x509.parseDn refuses the #hex of " + r[0] + " x509/bad-dn (got " + dc + ")", dc === "x509/bad-dn");
  }
}

// A GeneralString AttributeValue holding a control character is a control byte in an issued name
// (CVE-2009-2408). `pki.x509.parseDn` reads the `#hex` of one, as it reads a control character in any
// string type, and `pki.x509.sign` refuses that name and DER subject bytes that carry one; the same
// attribute holding ASCII letters is written.
async function testGeneralStringControlByteInSubjectRefused() {
  var s = makeSigner("ec-p256");
  var ATTR = "1.3.6.1.4.1.99999.4517";
  pki.oid.register(ATTR, "acmeGeneralStringControlAttribute");
  var b = asn1.build;
  function signSubject(nameDer) {
    return codeOf(pki.x509.sign({ serialNumber: 9n, subject: nameDer, subjectPublicKey: s.spki,
      notBefore: NB, notAfter: NA }, { key: s.key }));
  }
  function nameOf(hex) { return b.sequence([b.set([b.sequence([b.oid(ATTR), Buffer.from(hex, "hex")])])]); }
  check("GS0. CONTROL x509.parseDn and x509.sign accept a GeneralString of ASCII letters",
    pki.x509.parseDn(ATTR + "=#1b03616263").bytes.length > 0 && (await signSubject(nameOf("1b03616263"))) === null);
  var rows = [["NUL", "1b03610062"], ["a line feed", "1b03610a62"], ["DELETE", "1b02617f"],
    ["a carriage return", "1b03610d62"], ["SHIFT OUT", "1b020e61"]];
  for (var i = 0; i < rows.length; i++) {
    var hex = rows[i][1];
    // A GeneralString carries the C0 set and DELETE (X.690 sec. 8.23.5.2 Table 3). parseDn writes
    // nothing and reads a control character in any string type, as RFC 4514 sec. 4 does; a builder
    // refuses it when the name reaches a certificate.
    var parsed;
    try { parsed = pki.x509.parseDn(ATTR + "=#" + hex); } catch (e) { parsed = e.code; }
    check("GS1. x509.parseDn reads the #hex of a GeneralString holding " + rows[i][0] + " (got " +
      (parsed && parsed.bytes ? "bytes" : parsed) + ")", parsed !== null && typeof parsed === "object");
    var viaDn = parsed && parsed.bytes ? await signSubject(parsed.bytes) : "NOT-PARSED";
    check("GS1b. x509.sign refuses that parsed name x509/bad-name (got " + viaDn + ")", viaDn === "x509/bad-name");
    var viaBytes = await signSubject(nameOf(hex));
    check("GS2. x509.sign refuses DER subject bytes whose GeneralString value holds " + rows[i][0] +
      " x509/bad-name, as a name holding a control character in any string type is (got " + viaBytes + ")",
      viaBytes === "x509/bad-name");
  }
}

// A registered private attribute type has no syntax the toolkit knows, so a binary value of it, such
// as an OCTET STRING holding 0x00 and 0x0A, is not text: `pki.x509.parseDn` accepts its `#hex`, and
// `pki.x509.sign` writes those bytes back unchanged. A character string inside such a value is still
// scanned, and an attribute whose standard syntax is text (commonName) is refused for a control octet
// whatever its encoding (CVE-2009-2408).
async function testPrivateBinaryAttributeRoundTrips() {
  var s = makeSigner("ec-p256");
  var ATTR = "1.3.6.1.4.1.99999.4521";
  pki.oid.register(ATTR, "acmeBinaryAttribute");
  var b = asn1.build;
  function signSubject(nameDer) {
    return pki.x509.sign({ serialNumber: 10n, subject: nameDer, subjectPublicKey: s.spki, notBefore: NB, notAfter: NA },
      { key: s.key });
  }
  function nameOfType(type, hex) { return b.sequence([b.set([b.sequence([b.oid(type), Buffer.from(hex, "hex")])])]); }
  var rows = [["an OCTET STRING holding 0x00 and 0x0A", "040461000a62"],
    ["a BIT STRING holding 0x00 and 0x0A", "030400000a62"],
    ["a SEQUENCE of an OCTET STRING holding 0x00", "300504036100ff"]];
  for (var i = 0; i < rows.length; i++) {
    var hex = rows[i][1], dn = null, dnCode = null;
    try { dn = pki.x509.parseDn("acmeBinaryAttribute=#" + hex); } catch (e) { dnCode = e.code; }
    check("PB1. x509.parseDn accepts the #hex of a private-type " + rows[i][0] + " (got " + dnCode + ")", dnCode === null);
    var der = null, signCode = null;
    try { der = await signSubject(dn ? dn.bytes : nameOfType(ATTR, hex)); } catch (e) { signCode = e.code; }
    var subjectBytes = der ? Buffer.from(asn1.decode(der).children[0].children[5].bytes) : null;
    check("PB2. x509.sign writes the parseDn bytes of a private-type " + rows[i][0] + " byte for byte (got " + signCode + ")",
      signCode === null && dn !== null && subjectBytes !== null && subjectBytes.equals(Buffer.from(dn.bytes)));
  }
  var refused = [["a commonName OCTET STRING holding NUL", nameOfType(pki.oid.byName("commonName"), "0403610062")],
    ["a commonName [0] IMPLICIT value holding LF", nameOfType(pki.oid.byName("commonName"), "8003610a62")],
    ["an emailAddress OCTET STRING holding NUL", nameOfType(pki.oid.byName("emailAddress"), "0403610062")],
    ["a private-type UTF8String holding NUL", nameOfType(ATTR, "0c03610062")],
    ["a private-type SEQUENCE of a UTF8String holding LF", nameOfType(ATTR, "30050c03610a62")],
    ["a description (2.5.4.13, not registered) OCTET STRING holding NUL", nameOfType("2.5.4.13", "0403610062")],
    ["a telephoneNumber (2.5.4.20, not registered) [0] IMPLICIT value holding LF", nameOfType("2.5.4.20", "8003610a62")],
    ["an unstructuredName (PKCS #9, not registered) OCTET STRING holding NUL", nameOfType("1.2.840.113549.1.9.2", "0403610062")],
    ["a mail (COSINE, not registered) OCTET STRING holding NUL", nameOfType("0.9.2342.19200300.100.1.3", "0403610062")]];
  for (var j = 0; j < refused.length; j++) {
    var rc = await codeOf(signSubject(refused[j][1]));
    check("PB3. x509.sign refuses a subject with " + refused[j][0] + " x509/bad-name (got " + rc + ")", rc === "x509/bad-name");
  }
}

// ---- CVE-2009-2408: a control character in any name the verb writes ----------------------------
//
// A relying party that compares names as C strings reads "a" where the certificate says "a<NUL>b".
// Every Name the verb writes is refused when one of its character strings carries NUL, a C0 control
// other than TAB, DELETE or a C1 control: the subject and issuer, and every directoryName inside a
// GeneralName, in the object form and in a pre-encoded extension alike.
async function testNameControlCharactersRefused() {
  var s = makeSigner("ec-p256");
  var b = asn1.build;
  var NUL = String.fromCharCode(0), DEL = String.fromCharCode(0x7f), CSI = String.fromCharCode(0x9b);
  function nameOf(valueTlv) { return b.sequence([b.set([b.sequence([b.oid(pki.oid.byName("commonName")), valueTlv])])]); }
  function tlv(tag, hex) { return Buffer.concat([Buffer.from([tag, hex.length / 2]), Buffer.from(hex, "hex")]); }
  var utf8Nul = nameOf(tlv(0x0c, "610062"));
  function leaf(over) {
    return Object.assign({ serialNumber: 9n, subject: "nc", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, over);
  }
  async function signed(over, issuer) { return codeOf(pki.x509.sign(leaf(over), issuer || { key: s.key }, { profile: "none" })); }
  var subjects = [["a commonName holding NUL", [{ commonName: "a" + NUL + "b" }]],
    ["a commonName holding a line feed", [{ commonName: "a\nb" }]],
    ["a commonName holding DELETE", [{ commonName: "a" + DEL + "b" }]],
    ["a commonName holding U+009B", [{ commonName: "a" + CSI + "b" }]],
    ["DER whose UTF8String holds NUL", utf8Nul],
    ["DER whose TeletexString holds 0x9B", nameOf(tlv(0x14, "619b62"))],
    ["DER whose IA5String holds DELETE", nameOf(tlv(0x16, "617f62"))],
    ["DER whose BMPString holds NUL", nameOf(tlv(0x1e, "00610000"))],
    ["DER whose UniversalString holds NUL", nameOf(tlv(0x1c, "0000006100000000"))]];
  for (var i = 0; i < subjects.length; i++) {
    var sc = await signed({ subject: subjects[i][1] });
    check("NC1. x509.sign refuses a subject of " + subjects[i][0] + " x509/bad-name (got " + sc + ")", sc === "x509/bad-name");
  }
  var issuerNamed = await signed({}, { name: [{ commonName: "CA" + DEL }], publicKey: s.spki, key: s.key });
  check("NC2. x509.sign refuses an explicit issuer name holding DELETE x509/bad-name (got " + issuerNamed + ")", issuerNamed === "x509/bad-name");
  var dir = { directoryName: [{ commonName: "a" + NUL + "b" }] };
  var routes = [
    ["subjectAltName directoryName (object form)", { subjectAltName: [dir] }],
    ["subjectAltName directoryName (DER)", { subjectAltName: [{ directoryName: utf8Nul }] }],
    ["issuerAltName directoryName", { issuerAltName: [dir] }],
    ["authorityKeyIdentifier authorityCertIssuer", { authorityKeyIdentifier: { keyIdentifier: false, authorityCertIssuer: [dir], authorityCertSerialNumber: 5n } }],
    ["cRLDistributionPoints fullName", { cRLDistributionPoints: [{ fullName: [dir] }] }],
    ["cRLDistributionPoints cRLIssuer", { cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: [{ commonName: "CRL CA" }] }, { directoryName: utf8Nul }] }] }],
    ["authorityInfoAccess accessLocation", { authorityInfoAccess: [{ accessMethod: "caIssuers", accessLocation: dir }] }],
    ["subjectInfoAccess accessLocation", { subjectInfoAccess: [{ accessMethod: "1.3.6.1.5.5.7.48.5", accessLocation: dir }] }],
    ["nameConstraints permitted base", { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], nameConstraints: { permitted: [dir] } }],
  ];
  for (var r = 0; r < routes.length; r++) {
    var rc = await signed({ extensions: routes[r][1] });
    check("NC3. x509.sign refuses a " + routes[r][0] + " holding NUL x509/bad-name (got " + rc + ")", rc === "x509/bad-name");
  }
  var preSan = b.sequence([b.oid(pki.oid.byName("subjectAltName")), b.octetString(b.sequence([b.explicit(4, utf8Nul)]))]);
  var pre = await signed({ extensions: [preSan] });
  check("NC4. x509.sign refuses a pre-encoded subjectAltName whose directoryName holds NUL x509/bad-input (got " + pre + ")", pre === "x509/bad-input");
  var preCrldp = b.sequence([b.oid(pki.oid.byName("cRLDistributionPoints")), b.octetString(b.sequence([b.sequence([
    b.contextConstructed(0, b.contextConstructed(0, b.explicit(4, nameOf(tlv(0x0c, "617f62")))))])]))]);
  var preDp = await signed({ extensions: [preCrldp] });
  check("NC4. x509.sign refuses a pre-encoded cRLDistributionPoints fullName directoryName holding DELETE x509/bad-input (got " + preDp + ")", preDp === "x509/bad-input");
  // The issuer name copied out of the issuing certificate is written into the new certificate's issuer
  // field, so it is held to the same rule. The CA certificate is minted with a placeholder byte that
  // is then changed to DELETE; the verb does not re-verify the issuer certificate's own signature.
  var ca = makeSigner("ec-p256");
  var caDer = await pki.x509.sign({ serialNumber: 1n, subject: [{ commonName: "CAqqqDEL" }], subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign", "cRLSign"] } }, { key: ca.key });
  var hex = caDer.toString("hex").split(Buffer.from("qqq").toString("hex")).join("617f61");
  var tampered = Buffer.from(hex, "hex");
  var fromCert = await signed({}, { cert: tampered, key: ca.key });
  check("NC5. x509.sign refuses an issuer certificate whose subject holds DELETE x509/bad-name (got " + fromCert + ")", fromCert === "x509/bad-name");
  check("NC5. CONTROL the untampered issuer certificate signs", (await signed({}, { cert: caDer, key: ca.key })) === null);
  // `parseDn` reads RFC 4514 text, whose sec. 4 examples include a carriage return, and writes nothing;
  // the bytes it returns are refused where a certificate would carry them.
  var crDn = pki.x509.parseDn("CN=Before\\0dAfter");
  var crSigned = await signed({ subject: crDn.bytes });
  check("NC7. x509.sign refuses the parseDn bytes of a value holding a carriage return x509/bad-name (got " + crSigned + ")",
    crSigned === "x509/bad-name");
  // A value that is not a character string: OpenSSL's X509_NAME_get_text_by_NID copies the octets of
  // a commonName whatever its type, so an OCTET STRING or a context-tagged commonName is scanned too.
  // A private attribute type has only its character strings scanned (testPrivateBinaryAttributeRoundTrips).
  var PRIV = "1.3.6.1.4.1.99999.4519";
  function nameOfType(type, valueTlv) { return b.sequence([b.set([b.sequence([b.oid(type), valueTlv])])]); }
  var opaqueRows = [["a commonName [0] IMPLICIT value holding NUL", nameOf(tlv(0x80, "610062")), "x509/bad-name"],
    ["a commonName OCTET STRING holding NUL", nameOf(tlv(0x04, "610062")), "x509/bad-name"],
    ["a private-type UTF8String holding NUL", nameOfType(PRIV, tlv(0x0c, "610062")), "x509/bad-name"]];
  for (var q = 0; q < opaqueRows.length; q++) {
    var qc = await signed({ subject: opaqueRows[q][1] });
    check("NC8. x509.sign refuses a subject with " + opaqueRows[q][0] + " " + opaqueRows[q][2] + " (got " + qc + ")", qc === opaqueRows[q][2]);
  }
  var sanOpaque = await signed({ extensions: { subjectAltName: [{ directoryName: nameOf(tlv(0x80, "610062")) }] } });
  check("NC8. x509.sign refuses a subjectAltName directoryName whose commonName is [0] IMPLICIT a NUL b x509/bad-name (got " + sanOpaque + ")",
    sanOpaque === "x509/bad-name");
  check("NC8. CONTROL a private-type INTEGER 0x0080 value is written", (await signed({ subject: nameOfType(PRIV, tlv(0x02, "0080")) })) === null);
  // nameRelativeToCRLIssuer: the RDN a pre-encoded DistributionPointName appends to the CRL issuer.
  function crldpRdn(valueTlv) {
    return b.sequence([b.oid(pki.oid.byName("cRLDistributionPoints")), b.octetString(b.sequence([b.sequence([
      b.contextConstructed(0, b.contextConstructed(1, b.sequence([b.oid(pki.oid.byName("commonName")), valueTlv])))])]))]);
  }
  var rdnRows = [["UTF8String holding NUL", tlv(0x0c, "610062")], ["TeletexString holding 0x9B", tlv(0x14, "619b62")]];
  for (var rr = 0; rr < rdnRows.length; rr++) {
    var rdc = await codeOf(pki.x509.sign(leaf({ extensions: [crldpRdn(rdnRows[rr][1])] }), { key: s.key }));
    check("NC9. x509.sign (default profile) refuses a pre-encoded nameRelativeToCRLIssuer " + rdnRows[rr][0] + " x509/bad-input (got " + rdc + ")",
      rdc === "x509/bad-input");
  }
  check("NC9. CONTROL a pre-encoded nameRelativeToCRLIssuer of plain text is written",
    (await codeOf(pki.x509.sign(leaf({ extensions: [crldpRdn(b.utf8("dp1"))] }), { key: s.key }))) === null);
  // The other GeneralName forms: an IA5String dNSName, rfc822Name or URI holding NUL is the original
  // CVE-2009-2408 certificate, and an otherName value's character strings are held to the same rule.
  var upn = b.explicit(0, b.utf8("admin@corp.example" + NUL + ".evil.org"));
  var gnRows = [["dNSName", { dNSName: "www.bank.example" + NUL + ".evil.org" }],
    ["rfc822Name", { rfc822Name: "a@bank.example" + NUL + ".evil.org" }],
    ["uniformResourceIdentifier", { uniformResourceIdentifier: "https://bank.example" + NUL + ".evil.org/" }],
    ["dNSName holding DELETE", { dNSName: "a" + DEL + ".example" }],
    ["otherName UPN", { otherName: { typeId: "1.3.6.1.4.1.311.20.2.3", value: upn } }]];
  for (var g = 0; g < gnRows.length; g++) {
    var gc = await signed({ extensions: { subjectAltName: [gnRows[g][1]] } });
    check("NC10. x509.sign (profile none) refuses a subjectAltName " + gnRows[g][0] + " holding a control character x509/bad-input (got " + gc + ")",
      gc === "x509/bad-input");
  }
  var hwName = b.sequence([b.oid("1.3.6.1.4.1.99999.1"), b.octetString(Buffer.from("00ff00", "hex"))]);
  check("NC10. CONTROL an otherName whose value carries binary octets in an OCTET STRING is written",
    (await signed({ extensions: { subjectAltName: [{ otherName: { typeId: "1.3.6.1.5.5.7.8.4", value: hwName } }] } })) === null);
  check("NC6. CONTROL a commonName holding TAB is written", (await signed({ subject: [{ commonName: "a\tb" }] })) === null);
  check("NC6. CONTROL a commonName holding U+00E9 is written", (await signed({ subject: [{ commonName: "caf" + String.fromCharCode(0xe9) }] })) === null);
  check("NC6. CONTROL a subjectAltName directoryName of plain text is written", (await signed({ extensions: { subjectAltName: [{ directoryName: [{ commonName: "ok" }] }] } })) === null);
}

// ---- CVE-2009-2408: every name-carrying field of a pre-encoded extension ------------------------
//
// A pre-encoded extension whose OID the toolkit registers is read by that extension's syntax, and each
// GeneralName, Name, relative name, otherName value, URI and policy text inside it is held to the rule
// the object form applies, under every profile. An extension whose OID is not registered is written as
// given: its syntax is unknown, so a context [1] or [4] inside it is not read as a name.
async function testPreEncodedNameFieldsRefused() {
  var F = require("../helpers/name-control-fixtures");
  var s = makeSigner("ec-p256");
  var b = asn1.build, gn = F.gn, ext = F.ext, NUL = F.NUL;
  var ski = ext("subjectKeyIdentifier", b.octetString(Buffer.alloc(20, 7)));
  var caExts = [ext("basicConstraints", b.sequence([b.boolean(true)]), true), ext("keyUsage", b.bitString(Buffer.from([0x06]), 1), true), ski];
  function leaf(exts) {
    return { serialNumber: 11n, subject: "pre", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts };
  }
  async function signed(exts, profile) {
    return codeOf(pki.x509.sign(leaf(exts), { key: s.key }, profile === "none" ? { profile: "none" } : undefined));
  }
  var rows = [
    ["subjectAltName otherName holding NUL", [ext("subjectAltName", b.sequence([gn.otherNameNul]))]],
    ["subjectAltName ediPartyName holding NUL", [ext("subjectAltName", b.sequence([gn.ediNul]))]],
    ["subjectAltName directoryName holding NUL beside a clean dNSName", [ext("subjectAltName", b.sequence([gn.dnsOk, gn.dirNul]))]],
    ["issuerAltName otherName holding NUL", [ext("issuerAltName", b.sequence([gn.otherNameNul]))]],
    ["authorityKeyIdentifier authorityCertIssuer directoryName holding NUL", [ext("authorityKeyIdentifier",
      b.sequence([b.contextConstructed(1, gn.dirNul), b.contextPrimitive(2, Buffer.from([5]))]))]],
    ["authorityKeyIdentifier authorityCertIssuer otherName holding NUL", [ext("authorityKeyIdentifier",
      b.sequence([b.contextConstructed(1, gn.otherNameNul), b.contextPrimitive(2, Buffer.from([5]))]))]],
    ["cRLDistributionPoints fullName otherName holding NUL", [ext("cRLDistributionPoints", F.distributionPoints(F.fullName(gn.otherNameNul)))]],
    ["cRLDistributionPoints cRLIssuer otherName holding NUL beside a clean directoryName",
      [ext("cRLDistributionPoints", F.distributionPoints(F.crlIssuer([gn.dirOk, gn.otherNameNul])))]],
    ["freshestCRL fullName directoryName holding NUL", [ext("freshestCRL", F.distributionPoints(F.fullName(gn.dirNul)))]],
    ["authorityInfoAccess accessLocation otherName holding NUL", [ext("authorityInfoAccess", F.accessDescriptions(F.O("caIssuers"), gn.otherNameNul))]],
    ["subjectInfoAccess accessLocation directoryName holding NUL", [ext("subjectInfoAccess", F.accessDescriptions("1.3.6.1.5.5.7.48.5", gn.dirNul))]],
    ["qcStatements nameRegistrationAuthorities otherName holding NUL", [ext("qcStatements", F.qcSemantics(gn.otherNameNul))]],
    ["qcStatements qcPDS url holding NUL", [ext("qcStatements", F.qcPds("https://pds.example" + NUL + "/en"))]],
    ["certificatePolicies CPS pointer holding NUL", [ext("certificatePolicies", F.policyCps("http://cps.example" + NUL + "/"))]],
    ["certificatePolicies explicitText holding NUL", [ext("certificatePolicies", F.policyNotice("notice" + NUL))]],
    ["msApplicationPolicies CPS pointer holding NUL", [ext("msApplicationPolicies", F.policyCps("http://cps.example" + NUL + "/"))]],
    ["subjectDirectoryAttributes value holding NUL", [ext("subjectDirectoryAttributes", F.directoryAttribute(b.utf8("v" + NUL)))]],
  ];
  var profiles = ["none", "default"];
  for (var i = 0; i < rows.length; i++) {
    for (var p = 0; p < profiles.length; p++) {
      var got = await signed(rows[i][1], profiles[p]);
      check("PN1. x509.sign (profile " + profiles[p] + ") refuses a pre-encoded " + rows[i][0] + " x509/bad-input (got " + got + ")",
        got === "x509/bad-input");
    }
  }
  var ncRows = [["nameConstraints permitted directoryName base holding NUL", F.permittedSubtree(gn.dirNul)],
    ["nameConstraints permitted otherName base holding NUL", F.permittedSubtree(gn.otherNameNul)]];
  for (var n = 0; n < ncRows.length; n++) {
    for (var q = 0; q < profiles.length; q++) {
      var nc = await signed(caExts.concat([ext("nameConstraints", ncRows[n][1], true)]), profiles[q]);
      check("PN2. x509.sign (profile " + profiles[q] + ") refuses a pre-encoded " + ncRows[n][0] + " x509/bad-input (got " + nc + ")",
        nc === "x509/bad-input");
    }
  }
  // An IA5String form holding NUL is refused by the extension's own decoder, which runs first and
  // keeps its own code.
  var ia5Rows = [["subjectAltName dNSName", ext("subjectAltName", b.sequence([gn.dnsNul]))],
    ["subjectAltName rfc822Name", ext("subjectAltName", b.sequence([gn.rfc822Nul]))],
    ["authorityInfoAccess URI", ext("authorityInfoAccess", F.accessDescriptions(F.O("caIssuers"), gn.uriNul))]];
  for (var a = 0; a < ia5Rows.length; a++) {
    var ia = await signed([ia5Rows[a][1]], "none");
    check("PN3. x509.sign (profile none) refuses a pre-encoded " + ia5Rows[a][0] + " holding NUL x509/bad-extension-value (got " + ia + ")",
      ia === "x509/bad-extension-value");
  }
  // An unregistered extension is written as given, whatever it holds: a digest in an OCTET STRING
  // under a context [1] or [4] is not a name, and the toolkit cannot know the syntax of an OID it does
  // not register.
  var digestPair = b.sequence([b.oid("2.16.840.1.101.3.4.2.1"), b.octetString(Buffer.from("00010203", "hex"))]);
  check("PN4. CONTROL an unregistered extension holding [1] { OID, OCTET STRING with 0x00 } is written",
    (await signed([ext("1.3.6.1.4.1.99999.78", b.sequence([b.contextConstructed(1, digestPair)]))], "none")) === null);
  check("PN4. CONTROL an unregistered extension holding [4] wrapping a Name-shaped SEQUENCE with NUL is written",
    (await signed([ext("1.3.6.1.4.1.99999.79", b.sequence([gn.dirNul]))], "none")) === null);
  // Every registered name-carrying extension still signs when its names are plain text.
  var clean = [
    ext("subjectAltName", b.sequence([gn.dnsOk, gn.dirOk, gn.otherNameOk, gn.uriOk, gn.ipOk])),
    ext("issuerAltName", b.sequence([gn.otherNameOk])),
    ext("cRLDistributionPoints", b.sequence([b.sequence([F.fullName(gn.uriOk)]), b.sequence([F.relativeName(b.utf8("dp1")), F.crlIssuer([gn.dirOk])])])),
    ext("authorityInfoAccess", F.accessDescriptions(F.O("caIssuers"), gn.uriOk)),
    ext("subjectInfoAccess", F.accessDescriptions("1.3.6.1.5.5.7.48.5", gn.uriOk)),
    ext("qcStatements", b.sequence([b.sequence([b.oid(F.O("qcsPkixQCSyntaxV2")), b.sequence([b.sequence([gn.dirOk])])]),
      b.sequence([b.oid(F.O("qcPDS")), b.sequence([b.sequence([b.ia5("https://pds.example/en"), b.printable("en")])])])])),
    ext("certificatePolicies", b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.2.1"), b.sequence([
      b.sequence([b.oid(F.O("cps")), b.ia5("http://cps.example/")]), b.sequence([b.oid(F.O("unotice")), b.sequence([b.utf8("notice")])])])])])),
    ext("subjectDirectoryAttributes", F.directoryAttribute(b.utf8("value"))),
  ];
  for (var c = 0; c < profiles.length; c++) {
    var cc = await signed(clean, profiles[c]);
    check("PN5. CONTROL x509.sign (profile " + profiles[c] + ") writes every registered name-carrying extension holding plain text (got " + cc + ")", cc === null);
  }
  var ncClean = await signed(caExts.concat([ext("nameConstraints", b.sequence([b.contextConstructed(0, Buffer.concat([
    b.sequence([F.gn.dnsOk]), b.sequence([b.contextPrimitive(2, Buffer.alloc(0))]), b.sequence([gn.dirOk])]))]), true)]), "none");
  check("PN5. CONTROL a pre-encoded nameConstraints with a dNSName, an empty dNSName and a directoryName base is written (got " + ncClean + ")", ncClean === null);
  // The object form holds the same strings to the same rule.
  var objRows = [["a qcPDS url holding NUL", { qcStatements: [{ statementId: "qcPDS", info: { locations: [{ url: "https://pds.example" + NUL + "/", language: "en" }] } }] }, "x509/bad-input"],
    ["a subjectDirectoryAttributes value holding NUL", { subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.9.1", values: [b.utf8("v" + NUL)] }] }, "x509/bad-input"],
    ["a subjectDirectoryAttributes role whose roleName URI holds TAB", { subjectDirectoryAttributes: [{ type: "role",
      values: [F.roleSyntax(null, b.contextPrimitive(6, Buffer.from("urn:role" + String.fromCharCode(9) + "x", "latin1")))] }] }, "x509/bad-input"],
    ["a cRLIssuer whose only directoryName holds NUL", { cRLDistributionPoints: [{ cRLIssuer: [{ directoryName: [{ commonName: "a" + NUL }] }] }] }, "x509/bad-name"]];
  for (var o = 0; o < objRows.length; o++) {
    var og = await codeOf(pki.x509.sign(leaf(objRows[o][1]), { key: s.key }, { profile: "none" }));
    check("PN6. x509.sign refuses " + objRows[o][0] + " " + objRows[o][2] + " (got " + og + ")", og === objRows[o][2]);
  }
  check("PN6. CONTROL a qcPDS url and a subjectDirectoryAttributes value of plain text are written",
    (await codeOf(pki.x509.sign(leaf({ qcStatements: [{ statementId: "qcPDS", info: { locations: [{ url: "https://pds.example/", language: "en" }] } }],
      subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.9.1", values: [b.utf8("v")] }] }), { key: s.key }, { profile: "none" }))) === null);
  // An x400Address carries its strings under IMPLICIT context tags, and a ServiceLocator carries an
  // issuer Name and an AIA locator; a registered attribute inside subjectDirectoryAttributes is read by
  // its own syntax.
  var tagRows = [
    ["subjectAltName x400Address personal-name surname holding NUL", [ext("subjectAltName", b.sequence([gn.x400SurnameNul]))]],
    ["subjectAltName x400Address network-address holding NUL", [ext("subjectAltName", b.sequence([gn.x400NetworkNul]))]],
    ["subjectAltName x400Address extension attribute holding NUL", [ext("subjectAltName", b.sequence([gn.x400ExtensionNul]))]],
    ["ocspServiceLocator issuer Name holding NUL", [ext("ocspServiceLocator", F.serviceLocator(F.nameOf(b.utf8("CA" + NUL + "x")), gn.uriOk))]],
    ["ocspServiceLocator locator otherName holding NUL", [ext("ocspServiceLocator", F.serviceLocator(F.nameOf(b.utf8("CA")), gn.otherNameNul))]],
    ["subjectDirectoryAttributes role roleName URI holding TAB", [ext("subjectDirectoryAttributes",
      b.sequence([F.attribute("role", F.roleSyntax(null, b.contextPrimitive(6, Buffer.from("urn:role" + String.fromCharCode(9) + "x", "latin1"))))]))]],
  ];
  for (var t = 0; t < tagRows.length; t++) {
    for (var tp = 0; tp < profiles.length; tp++) {
      var tg = await signed(tagRows[t][1], profiles[tp]);
      check("PN7. x509.sign (profile " + profiles[tp] + ") refuses a pre-encoded " + tagRows[t][0] + " x509/bad-input (got " + tg + ")",
        tg === "x509/bad-input");
    }
  }
  for (var tc = 0; tc < profiles.length; tc++) {
    var tcc = await signed([ext("subjectAltName", b.sequence([gn.x400Ok, gn.otherNameImplicitBinary])),
      ext("ocspServiceLocator", F.serviceLocator(F.nameOf(b.utf8("CA")), gn.uriOk)),
      ext("subjectDirectoryAttributes", b.sequence([F.attribute("role", F.roleSyntax([gn.dirOk], b.contextPrimitive(6, Buffer.from("urn:role:x", "latin1"))))]))], profiles[tc]);
    check("PN7. CONTROL x509.sign (profile " + profiles[tc] + ") writes an x400Address with an INTEGER extension type, an otherName of unregistered syntax holding an IMPLICIT 0x01, a ServiceLocator and a role attribute of plain text (got " + tcc + ")",
      tcc === null);
  }
}

// ---- a pre-encoded value is written only when its content is checked ---------------------------
//
// A universal type the toolkit holds no content rule for (TIME, VideotexString, OID-IRI,
// RELATIVE-OID-IRI) is refused where the toolkit writes one, as it is where the toolkit reads one.
// ObjectDescriptor, GraphicString and GeneralString are written when they hold only octets 0x20 to
// 0x7E, and refused with an escape sequence, a control character or an 8-bit octet. DATE,
// TIME-OF-DAY, DATE-TIME and DURATION carry a content rule, and an empty value breaks it, so each of
// those rows below is refused on write too.
var UNCHECKED_UNIVERSAL = [
  ["ObjectDescriptor holding DELETE", "0702617f"], ["TIME", "0e00"], ["VideotexString", "1503616263"],
  ["GraphicString holding an escape", "19031b2842"], ["GeneralString holding 8-bit octets", "1b02e9ff"],
  ["DATE", "1f1f00"], ["TIME-OF-DAY", "1f2000"], ["DATE-TIME", "1f2100"], ["DURATION", "1f2200"],
  ["OID-IRI", "1f2300"], ["RELATIVE-OID-IRI", "1f2400"], ["DATE inside a SEQUENCE", "30031f1f00"],
];
var CHECKED_UNIVERSAL = [["UTF8String", "0c03616263"], ["REAL plus zero", "0900"], ["RELATIVE-OID", "0d022a03"],
  ["ObjectDescriptor of ASCII letters", "0703616263"], ["GraphicString of ASCII letters", "1903616263"],
  ["GeneralString of ASCII letters", "1b03616263"],
  ["EXTERNAL with a direct-reference", "280706012a81026162"],
  ["EXTERNAL with an indirect-reference", "280702010581026162"],
  ["EXTERNAL with both references", "280b06012a020105a0030101ff"]];
// X.690 sec. 8.18.4 Table 2: every identification an EXTERNAL can carry puts a direct-reference, an
// indirect-reference or both on the wire, so an EXTERNAL with neither is not an encoding of any value.
var EXTERNAL_NO_REFERENCE = [["octet-aligned", "280481026162"], ["arbitrary", "280482020080"],
  ["single-ASN1-type", "2805a0030101ff"]];

async function testOpenValueWriter() {
  var s = makeSigner("ed25519");
  function leaf(exts) { return { subject: "ov", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: exts }; }
  function otherName(h) { return leaf({ subjectAltName: [{ otherName: { typeId: "1.3.6.1.4.1.99999.7", value: Buffer.from(h, "hex") } }] }); }
  function sda(h) { return leaf({ subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [Buffer.from(h, "hex")] }] }); }
  function qc(h) { return leaf({ qcStatements: [{ statementId: "1.3.6.1.4.1.99999.9", info: Buffer.from(h, "hex") }] }); }
  for (var i = 0; i < UNCHECKED_UNIVERSAL.length; i++) {
    var u = UNCHECKED_UNIVERSAL[i];
    var on = await codeOf(pki.x509.sign(otherName(u[1]), { key: s.key }));
    check("x509.sign refuses an otherName value of " + u[0] + " (" + u[1] + ") x509/bad-input (got " + on + ")", on === "x509/bad-input");
    var sd = await codeOf(pki.x509.sign(sda(u[1]), { key: s.key }));
    check("x509.sign refuses a subjectDirectoryAttributes value of " + u[0] + " x509/bad-input (got " + sd + ")", sd === "x509/bad-input");
    var q = await codeOf(pki.x509.sign(qc(u[1]), { key: s.key }));
    check("x509.sign refuses a pre-encoded qcStatements info of " + u[0] + " x509/bad-input (got " + q + ")", q === "x509/bad-input");
  }
  for (var k = 0; k < EXTERNAL_NO_REFERENCE.length; k++) {
    var x = EXTERNAL_NO_REFERENCE[k];
    var xo = await codeOf(pki.x509.sign(otherName(x[1]), { key: s.key }));
    check("x509.sign refuses an otherName value of an " + x[0] + " EXTERNAL with no direct- or indirect-reference " +
      "x509/bad-input (got " + xo + ")", xo === "x509/bad-input");
    var xs = await codeOf(pki.x509.sign(sda(x[1]), { key: s.key }));
    check("x509.sign refuses a subjectDirectoryAttributes value of an " + x[0] + " EXTERNAL with no reference " +
      "x509/bad-input (got " + xs + ")", xs === "x509/bad-input");
  }
  for (var j = 0; j < CHECKED_UNIVERSAL.length; j++) {
    var c = CHECKED_UNIVERSAL[j];
    var der = await pki.x509.sign(otherName(c[1]), { key: s.key });
    var san = pki.schema.x509.parse(der).extensions.filter(function (e) { return (e.name || e.oid) === "subjectAltName"; })[0];
    check("CONTROL: x509.sign writes an otherName value of " + c[0] + " as given",
      san !== undefined && san.value.toString("hex").indexOf(c[1]) !== -1);
    check("CONTROL: x509.sign writes a subjectDirectoryAttributes value of " + c[0],
      (await codeOf(pki.x509.sign(sda(c[1]), { key: s.key }))) === null);
  }
}

// The pre-encoded extensions array is counted before it is walked: a walk over a sparse array of
// length 2^32-1 visits four billion indices.
async function testExtensionsArrayCappedBeforeWalk() {
  var s = makeSigner("ec-p256");
  await helpers.checkRefusedOnCount("LC1. pki.x509.sign the extensions array", function () {
    return pki.x509.sign({ serialNumber: 1n, subject: "Leaf", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
      extensions: helpers.hugeSparseList() }, { key: s.key });
  }, "x509/bad-input");
}

// A subject attribute under an OID the registry does not name is written by its canonical dotted form,
// and the parsed certificate's `dn` string names it the same way; pki.x509.parseDn reads that string
// back to the same Name bytes, for a UTF8String value and for a value given as #hex.
async function testUnregisteredAttributeRoundTrip() {
  var s = makeSigner("ec-p256");
  var PRIV = "1.3.6.1.4.1.99999.77";
  var rows = [["a UTF8String value", [{ commonName: "rt" }, (function () { var r = {}; r[PRIV] = "value"; return r; })()]],
    ["a #hex PrintableString value", [{ commonName: "rt" }, (function () { var r = {}; r[PRIV] = "#130376616c"; return r; })()]]];
  for (var i = 0; i < rows.length; i++) {
    var der = await pki.x509.sign({ serialNumber: 77n, subject: rows[i][1], subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key });
    var subject = pki.schema.x509.parse(der).subject;
    var back = null, err = null;
    try { back = pki.x509.parseDn(subject.dn); } catch (e) { err = e; }
    check("UA1: pki.x509.parseDn reads back the dn of a subject with an unregistered attribute holding " + rows[i][0] +
      " to the same Name bytes (" + subject.dn + ", " + (err ? err.code + " " + err.message : "ok") + ")",
      back !== null && Buffer.from(back.bytes).equals(Buffer.from(subject.bytes)));
  }
  var noncanon;
  try { pki.x509.parseDn("1.3.6.1.4.1.099999.77=v"); noncanon = "NO-THROW"; } catch (e) { noncanon = e.code; }
  check("UA1: CONTROL a dotted OID that is not canonical is still refused (" + noncanon + ")", noncanon === "x509/bad-dn");
}

async function main() {
  await testExtensionsArrayCappedBeforeWalk();
  await testGeneralStringControlByteInSubjectRefused();
  await testNameControlCharactersRefused();
  await testPrivateBinaryAttributeRoundTrips();
  await testPreEncodedNameFieldsRefused();
  await testOpaqueUniversalReadWriteAgree();
  await testOpenValueWriter();
  await testParseDnNumericString();
  await testRoundTrip();
  await testPemOutput();
  await testSelfSignedValidates();
  await testCaSignedLeaf();
  await testAlgorithmArms();
  await testCompositeArm();
  await testVersionCoherence();
  await testSerialBounds();
  await testValidityEncoding();
  await testDerCanonical();
  await testKeyUsageMinimalBits();
  await testCaCrossField();
  await testExtensionSurface();
  await testGeneralNameForms();
  await testCryptoKeySigningKey();
  await testDottedOidPurposes();
  await testInputForms();
  await testCoverageEdges();
  await testSharedBuilderRejects();
  await testKeyMatchAndTimeAndSan();
  await testFailClosed();
  await testProducerCheckUnderIndexAccessor();
  await testOpensslInterop();
  await testRandomSerial();
  await testFixedCriticality();
  await testNameConstraintsSpec();
  await testAccessAndDistributionSpec();
  await testPolicyMachinerySpec();
  await testQcStatementsSpec();
  await testPrecertificateSpec();
  await testPolicyQualifiersAndAkiSpec();
  await testMicrosoftEnrollmentSpec();
  await testSiaSdaNoCheckSpec();
  await testKeyIdentifierDefaults();
  await testTlsFeatureSpec();
  await testExtensionEncoder();
  await testSpecListsCappedBeforeWalk();
  await testUnregisteredAttributeRoundTrip();
  console.log("CHECKS " + helpers.getChecks());
}

// ---- RFC 7633 TLS Feature (must-staple): the authoring side ---------------------------------------
//
// The decode side shipped in v0.8.11. These drive the encoder: the named door, the object form, the
// criticality knob, and what the value may hold. RFC 7633 sec. 4 fixes the syntax as
// `Features ::= SEQUENCE OF INTEGER` and sec. 4.1 binds the values to the IANA TLS ExtensionType
// registry, which is the clause a refusal cites. The type carries no range, so a value outside the
// registry's width ENCODES and the linter is what grades it.
async function testTlsFeatureSpec() {
  var s = makeSigner("ec-p256");
  var b = asn1.build;
  function codeSync(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }
  function msgSync(fn) { try { fn(); return ""; } catch (e) { return e.message; } }
  // The extnValue of a one-extension Extension TLV, as hex, read without assuming a child count.
  function valueHex(extDer) {
    var node = asn1.decode(extDer);
    return asn1.read.octetString(node.children[node.children.length - 1]).toString("hex");
  }
  function critOf(extDer) {
    var node = asn1.decode(extDer);
    return node.children.length === 3 ? asn1.read.boolean(node.children[1]) : false;
  }

  // A5 / A6: the registry NAME and the number reach the same bytes, which are the bytes
  // lib/schema-c509.js already builds for its DER arm.
  check("A5: the registry name encodes as SEQUENCE { 5 }",
    valueHex(pki.x509.extension("tlsFeature", ["status_request"])) === "3003020105");
  check("A6: two numbers encode in the order given",
    valueHex(pki.x509.extension("tlsFeature", [5, 17])) === "3006020105020111");
  check("A6b: a bigint is accepted beside a number",
    valueHex(pki.x509.extension("tlsFeature", [5n, 17n])) === "3006020105020111");

  // A7: through the signer and back out of the parser.
  var signed = await pki.x509.sign({
    subject: "must-staple.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: [pki.x509.extension("tlsFeature", [5, 17])],
  }, { key: s.key });
  var row = pki.schema.x509.decodeExtensions(pki.schema.x509.parse(signed))
    .filter(function (r) { return r.name === "tlsFeature"; })[0];
  check("A7: the signed certificate's tlsFeature decodes to the features it was given",
    !!row && row.state === "decoded" && row.decoded.features.length === 2 &&
    row.decoded.features[0] === 5n && row.decoded.features[1] === 17n);

  // A8: the object form, non-critical by default.
  var objSigned = await pki.x509.sign({
    subject: "obj.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { tlsFeature: [5] },
  }, { key: s.key });
  var objRow = pki.schema.x509.decodeExtensions(pki.schema.x509.parse(objSigned))
    .filter(function (r) { return r.name === "tlsFeature"; })[0];
  check("A8: the object form emits one non-critical tlsFeature",
    !!objRow && objRow.critical === false && objRow.decoded.features[0] === 5n);

  // A9: registering the name makes the dotted form behave as every other registered extension does.
  // MEASURED before the row landed: the dotted OID with pre-encoded bytes was accepted and produced
  // 301106082b0601050507011804053003020105. keyUsage, basicConstraints and extendedKeyUsage all
  // refuse that shape with this message, so the change is this name joining them.
  check("A9: the dotted OID with pre-encoded bytes is refused, as for every other registered name",
    codeSync(function () { pki.x509.extension("1.3.6.1.5.5.7.1.24", b.sequence([b.integer(5n)])); }) === "x509/bad-input");
  check("A9b: and the refusal names the plain form to use instead",
    msgSync(function () { pki.x509.extension("1.3.6.1.5.5.7.1.24", b.sequence([b.integer(5n)])); }).indexOf("spec.extensions") > 0);
  // The escape hatch for a caller holding bytes: a hand-built Extension TLV in the array form.
  var handBuilt = b.sequence([b.oid("1.3.6.1.5.5.7.1.24"), b.octetString(b.sequence([b.integer(5n)]))]);
  check("A9c: a hand-built pre-encoded Extension still reaches the array form",
    codeSync(function () {
      return pki.x509.sign({ subject: "hand.example", subjectPublicKey: s.spki, notBefore: NB,
        notAfter: NA, extensions: [handBuilt] }, { key: s.key });
    }) === "NO-THROW");

  // B5: an empty Features advertises nothing, so authoring one is a caller error even though the
  // decoder accepts it on the wire. The two tiers answer different questions.
  check("B5: an empty feature list is refused at the authoring door",
    codeSync(function () { pki.x509.extension("tlsFeature", []); }) === "x509/bad-input");
  check("B5b: and the refusal says why rather than only that it is empty",
    msgSync(function () { pki.x509.extension("tlsFeature", []); }).indexOf("RFC 7633") > 0);

  // C5 / C6: sec. 4 says SHOULD NOT be marked critical and names the case where critical is what the
  // caller wants, so the knob exists and the default is the form that stays compatible.
  check("C6: the default is non-critical", critOf(pki.x509.extension("tlsFeature", [5])) === false);
  check("C5: the knob reaches the critical form",
    critOf(pki.x509.extension("tlsFeature", [5], { critical: true })) === true);
  var critObj = await pki.x509.sign({
    subject: "crit.example", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA,
    extensions: { tlsFeature: [5], tlsFeatureCritical: true },
  }, { key: s.key });
  var critRow = pki.schema.x509.decodeExtensions(pki.schema.x509.parse(critObj))
    .filter(function (r) { return r.name === "tlsFeature"; })[0];
  check("C5b: and the object form carries the same knob", !!critRow && critRow.critical === true);

  // D13 through D17: what the value may hold.
  check("D13: a repeated feature encodes twice, so the encoder does not hide what the linter grades",
    valueHex(pki.x509.extension("tlsFeature", [5, 5])) === "3006020105020105");
  check("D14: an unknown registry name is refused",
    codeSync(function () { pki.x509.extension("tlsFeature", ["nope"]); }) === "x509/bad-input");
  check("D14b: and the refusal names the value it could not resolve",
    msgSync(function () { pki.x509.extension("tlsFeature", ["nope"]); }).indexOf("nope") > 0);
  var badValues = [1.5, null, true, {}, [], Buffer.alloc(1)];
  var badRefused = 0;
  for (var i = 0; i < badValues.length; i++) {
    if (codeSync((function (v) { return function () { pki.x509.extension("tlsFeature", [v]); }; })(badValues[i])) === "x509/bad-input") badRefused++;
  }
  check("D15: a non-integer, non-name element is refused (" + badValues.length + " shapes)",
    badRefused === badValues.length);
  check("D15b: a numeric STRING is not a number", codeSync(function () { pki.x509.extension("tlsFeature", ["5"]); }) === "x509/bad-input");
  var holed = [5];
  holed[2] = 17;
  check("D16: a sparse list is refused", codeSync(function () { pki.x509.extension("tlsFeature", holed); }) === "x509/bad-input");
  var reads = 0;
  var moving = [];
  Object.defineProperty(moving, "0", {
    enumerable: true, configurable: true,
    get: function () { reads += 1; return reads > 1 ? 17 : 5; },
  });
  moving.length = 1;
  check("D17: an accessor-backed element is refused, so the list cannot answer two reads differently",
    codeSync(function () { pki.x509.extension("tlsFeature", moving); }) === "x509/bad-input");
  // The type carries no range: these ENCODE, and the linter is what grades them.
  check("D3b: a value above the registry's width encodes",
    valueHex(pki.x509.extension("tlsFeature", [65536])) === "30050203010000");
  check("D4b: a negative value encodes",
    valueHex(pki.x509.extension("tlsFeature", [-1])) === "30030201ff");

  // E3 / E4: the encoder does not sort, because SEQUENCE OF fixes no order.
  check("E3: the order given is the order emitted",
    valueHex(pki.x509.extension("tlsFeature", [17, 5])) === "3006020111020105");

  // F3: two tlsFeature extensions in the array form are refused rather than both emitted, which is
  // the array arm's duplicate guard reaching a name it now recognizes.
  var dupOutcome = "NO-THROW";
  try {
    await pki.x509.sign({ subject: "dup.example", subjectPublicKey: s.spki, notBefore: NB,
      notAfter: NA, extensions: [pki.x509.extension("tlsFeature", [5]), handBuilt] }, { key: s.key });
  } catch (e) { dupOutcome = e.code; }
  check("F3: two tlsFeature extensions in one certificate are refused (" + dupOutcome + ")",
    dupOutcome === "x509/bad-input");
}

// ---- pki.x509.extension: one Extension DER for the pre-encoded array form -------------------------

async function testExtensionEncoder() {
  var s = makeSigner("ec-p256");
  var b = asn1.build, O = pki.oid.byName;
  function entryOf(c, name) {
    var wanted = name === "extendedKeyUsage" ? pki.oid.byName("extKeyUsage") : (pki.oid.isDottedDecimal(name) ? name : pki.oid.byName(name));
    return c.extensions.filter(function (x) { return x.oid === wanted; })[0];
  }
  function codeSync(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }
  function msgSync(fn) { try { fn(); return ""; } catch (e) { return e.code + ": " + e.message; } }
  var caCarrier = [pki.x509.extension("basicConstraints", { cA: true }), pki.x509.extension("keyUsage", ["keyCertSign"])];
  var caCarrierObj = { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] };
  var logKey = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var sct = await pki.ct.signSct({ entryType: 0, leafCert: await pki.x509.sign({ subject: "sct", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA }, { key: s.key }) }, await pki.key.export(logKey.privateKey));
  // Every registered name: the same plain value through the standalone encoder and through
  // spec.extensions yields the same Extension (OID, criticality, value), so the two forms cannot
  // drift. [name, value, opts for the standalone call, the object-form knob it corresponds to, CA carrier]
  var rows = [
    // Two bits, to prove both spec forms emit the same NamedBitList. keyAgreement rather than
    // keyEncipherment because the subject key is EC and RFC 8813 sec. 3 makes that bit a MUST NOT
    // for one; which pair is set is incidental to what this row compares.
    ["keyUsage", ["digitalSignature", "keyAgreement"], undefined, {}],
    ["keyUsage", ["digitalSignature"], { critical: false }, { keyUsageCritical: false }],
    ["extendedKeyUsage", ["serverAuth", "clientAuth"], undefined, {}],
    ["extendedKeyUsage", ["serverAuth"], { critical: true }, { extendedKeyUsageCritical: true }],
    ["basicConstraints", { cA: false }, undefined, {}],
    ["basicConstraints", { cA: true, pathLen: 0 }, undefined, { keyUsage: ["keyCertSign"] }, true],
    ["subjectAltName", ["a.example", "b.example"], undefined, {}],
    ["issuerAltName", [{ dNSName: "ca.example" }], undefined, {}],
    ["certificatePolicies", ["anyPolicy"], undefined, {}],
    ["certificatePolicies", [{ oid: "anyPolicy", cps: "https://ca.example/cps" }], { critical: true }, { certificatePoliciesCritical: true }],
    ["nameConstraints", { permitted: [{ dNSName: "example.com" }] }, undefined, caCarrierObj, true],
    ["policyConstraints", { requireExplicitPolicy: 0, inhibitPolicyMapping: 1 }, undefined, {}],
    ["inhibitAnyPolicy", 2, undefined, {}],
    ["policyMappings", [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "organization-validated" }], undefined, {}],
    ["policyMappings", [{ issuerDomainPolicy: "domain-validated", subjectDomainPolicy: "organization-validated" }], { critical: true }, { policyMappingsCritical: true }],
    ["authorityInfoAccess", [{ accessMethod: "ocsp", accessLocation: "http://ocsp.example" }], undefined, {}],
    ["subjectInfoAccess", [{ accessMethod: "id-ad-caRepository", accessLocation: { uniformResourceIdentifier: "https://ca.example/repo" } }], undefined, {}],
    ["cRLDistributionPoints", ["http://crl.example/a.crl"], undefined, {}],
    ["freshestCRL", ["http://crl.example/delta.crl"], undefined, {}],
    ["qcStatements", [{ statementId: "qcCompliance" }, { statementId: "qcRetentionPeriod", info: { years: 10 } }], undefined, {}],
    ["qcStatements", [{ statementId: "qcSSCD" }], { critical: true }, { qcStatementsCritical: true }],
    ["subjectDirectoryAttributes", [{ type: "1.3.6.1.4.1.99999.1", values: [b.utf8("DE")] }], undefined, {}],
    ["msCertificateTemplate", { templateID: "1.3.6.1.4.1.311.21.8.1.2.3", templateMajorVersion: 100, templateMinorVersion: 2 }, undefined, {}],
    ["msEnrollCertType", "WebServer", undefined, {}],
    ["msCaVersion", { caKeyIndex: 3, certIndex: 7 }, undefined, {}],
    ["msPreviousCertHash", Buffer.alloc(20, 0x5a), undefined, {}],
    ["msApplicationPolicies", ["anyPolicy"], undefined, {}],
    ["ocspNoCheck", true, undefined, {}],
    ["precertificatePoison", true, undefined, {}],
    ["signedCertificateTimestampList", [sct], undefined, {}],
    ["subjectKeyIdentifier", Buffer.alloc(20, 0x11), undefined, {}],
    ["authorityKeyIdentifier", { keyIdentifier: Buffer.alloc(20, 0x22), authorityCertIssuer: [{ directoryName: [{ commonName: "CA" }] }], authorityCertSerialNumber: 7n }, undefined, {}],
  ];
  var okRows = 0;
  for (var i = 0; i < rows.length; i++) {
    var name = rows[i][0], value = rows[i][1], opts = rows[i][2], knobs = rows[i][3], needsCa = rows[i][4] === true;
    var standalone = pki.x509.extension(name, value, opts);
    var objExts = Object.assign({}, knobs);
    objExts[name] = value;
    var viaObject = pki.schema.x509.parse(await pki.x509.sign({ subject: "ext", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: objExts }, { key: s.key }));
    var arr = (needsCa ? caCarrier.filter(function (e) { return !standalone.equals(e); }) : []).concat([standalone]);
    var arrExts = needsCa && name === "basicConstraints" ? [pki.x509.extension("keyUsage", ["keyCertSign"]), standalone] : arr;
    // The array holds the extension under test and the carrier it needs, so profile "none" asks for a
    // certificate with no key identifiers: what is compared is the one extension both forms emitted.
    var viaArray = pki.schema.x509.parse(await pki.x509.sign({ subject: "ext", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: arrExts }, { key: s.key }, { profile: "none" }));
    var a = entryOf(viaObject, name), z = entryOf(viaArray, name);
    var same = !!a && !!z && a.oid === z.oid && a.critical === z.critical && Buffer.compare(a.value, z.value) === 0;
    if (same) okRows++;
    else console.log("  extension() mismatch on " + name + (opts ? " " + JSON.stringify(opts) : ""));
  }
  check("every registered extension encodes identically through pki.x509.extension and spec.extensions (" + rows.length + " rows)", okRows === rows.length);
  // Criticality. Class A is fixed by RFC 5280, so an opts.critical that disagrees is refused; the
  // toolkit's fixed postures refuse a knob too; Class C and the subject-dependent SAN take one.
  var fixedRefusals = [
    ["nameConstraints", { permitted: [{ dNSName: "example.com" }] }, false],
    ["authorityInfoAccess", [{ accessMethod: "ocsp", accessLocation: "http://ocsp.example" }], true],
    ["subjectKeyIdentifier", Buffer.alloc(20, 1), true],
    ["freshestCRL", ["http://crl.example/d.crl"], true],
    ["cRLDistributionPoints", ["http://crl.example/a.crl"], true],
    ["issuerAltName", [{ dNSName: "ca.example" }], true],
    ["msEnrollCertType", "WebServer", true],
    ["signedCertificateTimestampList", [sct], true],
    ["ocspNoCheck", true, true],
    ["precertificatePoison", true, false],
  ];
  var refused = 0;
  for (var j = 0; j < fixedRefusals.length; j++) {
    var r = fixedRefusals[j];
    if (codeSync(function () { pki.x509.extension(r[0], r[1], { critical: r[2] }); }) === "x509/bad-input") refused++;
    else console.log("  criticality knob not refused on " + r[0]);
  }
  check("a critical knob on an extension whose criticality is fixed -> x509/bad-input (" + fixedRefusals.length + " names)", refused === fixedRefusals.length);
  check("...and the fixed value itself is accepted as a stated opts.critical", codeSync(function () { pki.x509.extension("nameConstraints", { permitted: [{ dNSName: "example.com" }] }, { critical: true }); }) === "NO-THROW");
  check("the refusal names the clause", msgSync(function () { pki.x509.extension("authorityInfoAccess", [{ accessMethod: "ocsp", accessLocation: "http://ocsp.example" }], { critical: true }); }).indexOf("RFC 5280 sec. 4.2.2.1") > 0);
  var sanCrit = asn1.decode(pki.x509.extension("subjectAltName", ["a.example"], { critical: true }));
  check("subjectAltName takes the knob (its criticality follows the subject the caller knows)", sanCrit.children.length === 3);
  check("basicConstraints carries its criticality inside the value, so opts.critical is refused", codeSync(function () { pki.x509.extension("basicConstraints", { cA: false }, { critical: false }); }) === "x509/bad-input");
  check("basicConstraints { cA: true, critical: false } -> x509/bad-input", codeSync(function () { pki.x509.extension("basicConstraints", { cA: true, critical: false }); }) === "x509/bad-input");
  // The within-extension rule of sec. 4.2.1.9 holds here as well as at issuance: a path length
  // without the cA assertion is not a valid extension on its own.
  check("basicConstraints { cA: false, pathLen: 0 } -> x509/bad-input", codeSync(function () { pki.x509.extension("basicConstraints", { cA: false, pathLen: 0 }); }) === "x509/bad-input");
  check("basicConstraints { pathLen: 0 } without cA -> x509/bad-input", codeSync(function () { pki.x509.extension("basicConstraints", { pathLen: 0 }); }) === "x509/bad-input");
  // The two identifiers need what only the assembled spec holds, so the derive-from-context forms
  // are refused here and the caller is pointed at spec.extensions.
  check("subjectKeyIdentifier: true -> x509/bad-input naming spec.extensions", msgSync(function () { pki.x509.extension("subjectKeyIdentifier", true); }).indexOf("spec.extensions") > 0);
  check("authorityKeyIdentifier: true -> x509/bad-input", codeSync(function () { pki.x509.extension("authorityKeyIdentifier", true); }) === "x509/bad-input");
  check("authorityKeyIdentifier without a keyIdentifier -> x509/bad-input", codeSync(function () { pki.x509.extension("authorityKeyIdentifier", { authorityCertIssuer: [{ directoryName: [{ commonName: "CA" }] }], authorityCertSerialNumber: 7n }); }) === "x509/bad-input");
  check("authorityKeyIdentifier with authorityCertIssuer: true -> x509/bad-input", codeSync(function () { pki.x509.extension("authorityKeyIdentifier", { keyIdentifier: Buffer.alloc(20, 2), authorityCertIssuer: true, authorityCertSerialNumber: true }); }) === "x509/bad-input");
  // An unregistered extension: a dotted OID with the already-encoded extnValue, critical as stated.
  var custom = pki.x509.extension("1.3.6.1.4.1.99999.7", b.utf8("hello"), { critical: true });
  var customNode = asn1.decode(custom);
  check("a dotted OID with pre-encoded bytes yields an Extension with that OID and criticality",
    asn1.read.oid(customNode.children[0]) === "1.3.6.1.4.1.99999.7" && customNode.children.length === 3 && asn1.read.octetString(customNode.children[2]).equals(b.utf8("hello")));
  var customCert = pki.schema.x509.parse(await pki.x509.sign({ subject: "custom", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [pki.x509.extension("1.3.6.1.4.1.99999.7", b.utf8("hello"))] }, { key: s.key }));
  check("...and the certificate signer accepts it through the array form", !!entryOf(customCert, "1.3.6.1.4.1.99999.7"));
  check("a dotted OID with a plain-object value -> x509/bad-input", codeSync(function () { pki.x509.extension("1.3.6.1.4.1.99999.7", { a: 1 }); }) === "x509/bad-input");
  // extnValue is the DER encoding of one ASN.1 value (RFC 5280 sec. 4.1): bytes that are not exactly
  // one DER TLV are refused here, and the same bytes hand-built into an Extension are refused by
  // every signer's pre-encoded array form.
  check("a dotted OID with bytes that are not DER -> x509/bad-input", codeSync(function () { pki.x509.extension("1.3.6.1.4.1.99999.7", Buffer.from([0xff])); }) === "x509/bad-input");
  check("a dotted OID with a DER value followed by trailing bytes -> x509/bad-input", codeSync(function () { pki.x509.extension("1.3.6.1.4.1.99999.7", Buffer.concat([b.utf8("x"), Buffer.from([0])])); }) === "x509/bad-input");
  var garbageExt = b.sequence([b.oid("1.3.6.1.4.1.99999.7"), b.octetString(Buffer.from([0xff]))]);
  check("a hand-built Extension whose extnValue is not DER -> x509/bad-input at the certificate signer",
    await codeOf(pki.x509.sign({ subject: "g", subjectPublicKey: s.spki, notBefore: NB, notAfter: NA, extensions: [garbageExt] }, { key: s.key })) === "x509/bad-input");
  check("...and at the CSR signer", await codeOf(pki.csr.sign({ subject: "g", subjectPublicKey: s.spki, extensionRequest: [garbageExt] }, { key: s.key })) === "csr/bad-input");
  check("CONTROL: a hand-built Extension whose extnValue is one DER value signs at the CSR signer",
    Buffer.isBuffer(await pki.csr.sign({ subject: "g", subjectPublicKey: s.spki, extensionRequest: [b.sequence([b.oid("1.3.6.1.4.1.99999.7"), b.octetString(b.nullValue())])] }, { key: s.key })));
  check("...and at the CRL signer", await codeOf(pki.crl.sign({ thisUpdate: NB, nextUpdate: NA, crlNumber: 1n, extensions: [garbageExt] }, { name: "g", publicKey: s.spki, key: s.key })) === "crl/bad-input");
  // A dotted string that is not a canonical OID is this verb's refusal, not the OID codec's.
  check("a dotted string with a first arc over 2 -> x509/bad-input", codeSync(function () { pki.x509.extension("3.1", b.nullValue()); }) === "x509/bad-input");
  check("a dotted string with a second arc over 39 under arc 1 -> x509/bad-input", codeSync(function () { pki.x509.extension("1.40.1", b.nullValue()); }) === "x509/bad-input");
  check("a dotted string with a leading-zero arc -> x509/bad-input", codeSync(function () { pki.x509.extension("2.5.29.015", b.nullValue()); }) === "x509/bad-input");
  check("a dotted OID of a registered extension takes that extension's plain form", asn1.decode(pki.x509.extension(O("keyUsage"), ["digitalSignature"])).children.length === 3);
  check("a registered extension with pre-encoded bytes where it takes a plain form -> x509/bad-input naming the plain form", msgSync(function () { pki.x509.extension("keyUsage", Buffer.from([3, 2, 7, 128])); }).indexOf("takes the plain form") > 0);
  // The name door.
  check("an unknown name -> x509/bad-input", codeSync(function () { pki.x509.extension("notAnExtension", true); }) === "x509/bad-input");
  check("a registered OID name that is not an extension -> x509/bad-input", codeSync(function () { pki.x509.extension("commonName", "x"); }) === "x509/bad-input");
  check("a non-string name -> x509/bad-input", codeSync(function () { pki.x509.extension(42, true); }) === "x509/bad-input");
  check("a criticality sibling is not an extension name", codeSync(function () { pki.x509.extension("keyUsageCritical", true); }) === "x509/bad-input");
  check("a missing value -> x509/bad-input", codeSync(function () { pki.x509.extension("keyUsage"); }) === "x509/bad-input");
  check("an unknown option -> x509/bad-input", codeSync(function () { pki.x509.extension("keyUsage", ["digitalSignature"], { critcal: true }); }) === "x509/bad-input");
  check("opts.critical that is not a boolean -> x509/bad-input", codeSync(function () { pki.x509.extension("keyUsage", ["digitalSignature"], { critical: 1 }); }) === "x509/bad-input");
  check("a flag extension given a value other than true -> x509/bad-input", codeSync(function () { pki.x509.extension("ocspNoCheck", 1); }) === "x509/bad-input");
  check("a malformed value reaches the shared encoder's refusal", codeSync(function () { pki.x509.extension("keyUsage", ["notABit"]); }) === "x509/bad-input");
  // The output is a fresh Buffer each call.
  var e1 = pki.x509.extension("keyUsage", ["digitalSignature"]), e2 = pki.x509.extension("keyUsage", ["digitalSignature"]);
  check("two calls return equal but distinct Buffers", e1.equals(e2) && e1 !== e2 && Buffer.isBuffer(e1));
}

// ---- the key identifiers a conforming CA MUST issue (RFC 5280 sec. 4.2.1.1 / 4.2.1.2) ------------

async function testKeyIdentifierDefaults() {
  function extNamed(c, name) { return c.extensions.filter(function (x) { return (x.name || x.oid) === name; })[0]; }
  function keyIdOf(ext) { return asn1.read.octetString(asn1.decode(ext.value)); }
  function akiKeyIdOf(ext) { return asn1.decode(ext.value).children[0].content; }
  var crypto = require("crypto");
  function method1(spkiDer) {
    var bits = asn1.decode(spkiDer).children[1];
    return crypto.createHash("sha1").update(bits.content.subarray(1)).digest();
  }
  var ca = makeSigner("ec-p256");
  var caDer = await pki.x509.sign({
    subject: "Default CA", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: ca.key });
  var caCert = pki.schema.x509.parse(caDer);
  var caSki = extNamed(caCert, "subjectKeyIdentifier");
  check("a CA certificate carries a subjectKeyIdentifier without asking for one", !!caSki && caSki.critical === false);
  check("...derived by method (1): SHA-1 over the subjectPublicKey bits", keyIdOf(caSki).equals(method1(ca.spki)));
  check("a self-signed certificate carries no authorityKeyIdentifier by default", !extNamed(caCert, "authorityKeyIdentifier"));
  // A leaf that names no extensions at all: v3, SKI, and an AKI equal to the issuer's SKI.
  var leaf = makeSigner("ed25519");
  var leafDer = await pki.x509.sign({ subject: "leaf", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA }, { cert: caCert, key: ca.key });
  var leafCert = pki.schema.x509.parse(leafDer);
  var leafAki = extNamed(leafCert, "authorityKeyIdentifier");
  check("a CA-issued certificate with no extensions spec is v3 with an SKI", leafCert.version === 3 && !!extNamed(leafCert, "subjectKeyIdentifier"));
  check("...and an authorityKeyIdentifier whose keyIdentifier is the issuer's SKI", !!leafAki && akiKeyIdOf(leafAki).equals(keyIdOf(caSki)));
  check("...and the leaf validates to the CA", (await pki.path.validate([leafCert], { time: IN_WINDOW, trustAnchors: anchorFor(caCert) })).valid === true);
  check("the lint reports neither ski-missing nor aki-missing on the default output",
    !pki.lint.certificate(leafDer).findings.some(function (f) { return f.id === "lint/rfc5280/aki-missing" || f.id === "lint/rfc5280/ski-missing-ee"; }) &&
    !pki.lint.certificate(caDer).findings.some(function (f) { return f.id === "lint/rfc5280/ski-missing"; }));
  // An empty extensions object is the same as none.
  var emptyDer = await pki.x509.sign({ subject: "empty", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: {} }, { cert: caCert, key: ca.key });
  check("extensions: {} takes the same defaults", pki.schema.x509.parse(emptyDer).extensions.length === 2);
  // The explicit issuer forms: self-signed by the RFC's own definition (the subject's key signs and the
  // names agree) omits the AKI; self-ISSUED with another key (a key rollover certificate) carries it.
  var selfExplicit = await pki.x509.sign({ subject: "Default CA", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA },
    { name: "Default CA", publicKey: ca.spki, key: ca.key });
  check("an explicit issuer equal to the subject in name and key is self-signed: no AKI", !extNamed(pki.schema.x509.parse(selfExplicit), "authorityKeyIdentifier"));
  // Self-signed is decided on the KEY, not on its encoding: the same P-256 key given compressed on
  // one side and uncompressed on the other is still the subject's own key.
  var caJwk = crypto.createPublicKey({ key: ca.spki, format: "der", type: "spki" }).export({ format: "jwk" });
  var cx = Buffer.from(caJwk.x, "base64url"), cy = Buffer.from(caJwk.y, "base64url");
  var compressedSpki = asn1.build.sequence([asn1.build.sequence([asn1.build.oid(pki.oid.byName("ecPublicKey")), asn1.build.oid(pki.oid.byName("prime256v1"))]),
    asn1.build.bitString(Buffer.concat([Buffer.from([2 + (cy[cy.length - 1] & 1)]), cx]), 0)]);
  var mixedEnc = await pki.x509.sign({ subject: "Default CA", subjectPublicKey: ca.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: false } },
    { name: "Default CA", publicKey: compressedSpki, key: ca.key });
  check("the same key in another point encoding is still self-signed: the AKI opt-out is honored", !extNamed(pki.schema.x509.parse(mixedEnc), "authorityKeyIdentifier"));
  var ca2 = makeSigner("ec-p256");
  var rollover = await pki.x509.sign({ subject: "Default CA", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA },
    { name: "Default CA", publicKey: ca.spki, key: ca.key });
  var rolloverAki = extNamed(pki.schema.x509.parse(rollover), "authorityKeyIdentifier");
  check("a self-issued certificate under another key carries an AKI naming that key", !!rolloverAki && akiKeyIdOf(rolloverAki).equals(method1(ca.spki)));
  // The self-signed test compares an issuer key of one TYPE with a subject key of another when the
  // names agree (a cross-algorithm rollover). That comparison must leave no fault behind: the very
  // next key import in the process, here the signing key of the same call, must still succeed.
  var edSubject = makeSigner("ed25519");
  check("a cross-algorithm self-issued rollover signs, and the next import is unaffected", Buffer.isBuffer(await pki.x509.sign(
    { subject: "Default CA", subjectPublicKey: edSubject.spki, notBefore: NB, notAfter: NA }, { cert: caCert, key: ca.key })));
  // The opt-outs honor exactly what the RFC leaves open.
  var eeNoSki = await pki.x509.sign({ subject: "ee", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { subjectKeyIdentifier: false } }, { cert: caCert, key: ca.key });
  check("subjectKeyIdentifier: false on an end entity omits it (a SHOULD)", !extNamed(pki.schema.x509.parse(eeNoSki), "subjectKeyIdentifier"));
  check("subjectKeyIdentifier: false on a CA -> x509/bad-input (sec. 4.2.1.2 MUST)", await codeOf(pki.x509.sign({
    subject: "CA no SKI", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: false },
  }, { key: ca2.key })) === "x509/bad-input");
  check("authorityKeyIdentifier: false on a CA-issued certificate -> x509/bad-input (sec. 4.2.1.1 MUST)", await codeOf(pki.x509.sign({
    subject: "no aki", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: false },
  }, { cert: caCert, key: ca.key })) === "x509/bad-input");
  var selfNoAki = await pki.x509.sign({ subject: "self", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: false } }, { key: ca2.key });
  check("authorityKeyIdentifier: false on a self-signed certificate is honored (the MAY)", !extNamed(pki.schema.x509.parse(selfNoAki), "authorityKeyIdentifier"));
  var selfWithAki = await pki.x509.sign({ subject: "self", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: true } }, { key: ca2.key });
  check("authorityKeyIdentifier: true on a self-signed certificate still emits it", !!extNamed(pki.schema.x509.parse(selfWithAki), "authorityKeyIdentifier"));
  // The pre-encoded array form emits exactly what it was given: the boundary of the defaults.
  var b = asn1.build, O = pki.oid.byName;
  var kuOnly = [b.sequence([b.oid(O("keyUsage")), b.boolean(true), b.octetString(b.bitString(Buffer.from([0x80]), 7))])];
  // One extension in and one out is the whole point, so the certificate carries no key identifiers and
  // profile "none" asks for it.
  var arrDer = await pki.x509.sign({ subject: "array", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: kuOnly }, { cert: caCert, key: ca.key }, { profile: "none" });
  check("the array form adds nothing: one extension in, one out", pki.schema.x509.parse(arrDer).extensions.length === 1);
  // Sec. 4.2.1.2: the issuer certificate's SKI MUST be the value placed in the AKI keyIdentifier of
  // what it issues, so an explicit keyIdentifier is held to the issuer certificate's SKI when there
  // is one, and accepted as given when the issuer is a bare name and key (nothing to hold it to).
  check("an explicit AKI keyIdentifier that differs from the issuer certificate's SKI -> x509/bad-input", await codeOf(pki.x509.sign({
    subject: "aki-mismatch", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: Buffer.alloc(20, 0x22) },
  }, { cert: caCert, key: ca.key })) === "x509/bad-input");
  check("an explicit AKI keyIdentifier equal to the issuer certificate's SKI signs", Buffer.isBuffer(await pki.x509.sign({
    subject: "aki-equal", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: keyIdOf(caSki) },
  }, { cert: caCert, key: ca.key })));
  var explicitAki = pki.schema.x509.parse(await pki.x509.sign({
    subject: "aki-bare", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: Buffer.alloc(20, 0x22) },
  }, { name: "Default CA", publicKey: ca.spki, key: ca.key }));
  check("...and is taken as given under a name-and-key issuer", akiKeyIdOf(extNamed(explicitAki, "authorityKeyIdentifier")).equals(Buffer.alloc(20, 0x22)));
  // Sec. 4.2.1.1: the keyIdentifier field MUST be included, so the object form naming only the
  // issuer and serial still carries it; declining it is refused except on a self-signed certificate.
  var nameSerial = pki.schema.x509.parse(await pki.x509.sign({
    subject: "aki-name-serial", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA,
    extensions: { authorityKeyIdentifier: { authorityCertIssuer: true, authorityCertSerialNumber: true } },
  }, { cert: caCert, key: ca.key }));
  var nsAki = asn1.decode(extNamed(nameSerial, "authorityKeyIdentifier").value);
  check("the issuer-and-serial AKI form still carries the keyIdentifier [0]", nsAki.children.length === 3 && nsAki.children[0].tagNumber === 0 && nsAki.children[0].content.equals(keyIdOf(caSki)));
  check("keyIdentifier: false on a CA-issued certificate -> x509/bad-input", await codeOf(pki.x509.sign({
    subject: "aki-no-kid", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA,
    extensions: { authorityKeyIdentifier: { keyIdentifier: false, authorityCertIssuer: true, authorityCertSerialNumber: true } },
  }, { cert: caCert, key: ca.key })) === "x509/bad-input");
  var selfNameSerial = pki.schema.x509.parse(await pki.x509.sign({
    subject: "self", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA,
    extensions: { authorityKeyIdentifier: { keyIdentifier: false, authorityCertIssuer: [{ directoryName: [{ commonName: "self" }] }], authorityCertSerialNumber: 5n } },
  }, { key: ca2.key }));
  check("keyIdentifier: false on a self-signed certificate is honored", asn1.decode(extNamed(selfNameSerial, "authorityKeyIdentifier").value).children[0].tagNumber === 1);
  // An AKI keyIdentifier that is neither `true` nor bytes is refused, not coerced.
  check("authorityKeyIdentifier: { keyIdentifier: <string> } -> x509/bad-input", await codeOf(pki.x509.sign({
    subject: "aki", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: { authorityKeyIdentifier: { keyIdentifier: "abc" } },
  }, { cert: caCert, key: ca.key })) === "x509/bad-input");
  // The issuer's pathLenConstraint is read off the ISSUED certificate's pre-encoded array too: a
  // subordinate CA in the array form under a pathLen-0 issuer is refused, and an array without a
  // basicConstraints (an end entity) under the same issuer is not.
  var pl0Der = await pki.x509.sign({
    subject: "pathLen0 CA", subjectPublicKey: ca2.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true, pathLen: 0 }, keyUsage: ["keyCertSign"] },
  }, { key: ca2.key });
  var pl0 = pki.schema.x509.parse(pl0Der);
  var caArr = [
    b.sequence([b.oid(O("keyUsage")), b.boolean(true), b.octetString(b.bitString(Buffer.from([0x04]), 2))]),
    b.sequence([b.oid(O("basicConstraints")), b.boolean(true), b.octetString(b.sequence([b.boolean(true)]))]),
  ];
  var pl0Msg = await pki.x509.sign({
    subject: "sub CA", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: caArr,
  }, { cert: pl0, key: ca2.key }).then(function () { return ""; }, function (e) { return e.code + ": " + e.message; });
  check("a pre-encoded subordinate CA under a pathLen-0 issuer -> x509/bad-input naming the path length",
    pl0Msg.indexOf("x509/bad-input") === 0 && pl0Msg.indexOf("pathLenConstraint (0) forbids") > 0);
  check("a pre-encoded end entity under the same issuer signs", Buffer.isBuffer(await pki.x509.sign({
    subject: "ee under pl0", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA, extensions: kuOnly,
  }, { cert: pl0, key: ca2.key }, { profile: "none" })));
}

main().then(function () { process.exit(0); }, function (e) { console.error(e && e.stack || e); process.exit(1); });
