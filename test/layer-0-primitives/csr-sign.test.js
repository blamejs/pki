// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// RED conformance vectors for pki.csr.sign -- the PKCS#10 certification-request producing side
// (RFC 2986 / RFC 2985). Every vector drives the shipped consumer pki.csr.sign(spec, key, opts) and
// asserts through pki.schema.csr.parse or err.code. Keys from the makeSigner / makeCompositeSigner
// helpers. A CSR is self-signed by the SUBJECT's own key (proof of possession) -- no issuer.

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

// ---- round-trip + byte-stability -------------------------------------------

async function testRoundTrip() {
  var s = makeSigner("ec-p256");
  var der = await pki.csr.sign({ subject: "req.example", subjectPublicKey: s.spki }, { key: s.key });
  check("sign returns a Buffer", Buffer.isBuffer(der));
  var c = pki.schema.csr.parse(der);
  check("round-trip subject CN", /req.example/.test(c.subject.dn));
  check("round-trip SPKI bytes", Buffer.compare(c.subjectPublicKeyInfo.bytes, s.spki) === 0);
  check("round-trip version v1", c.version === 1);
  check("round-trip has zero attributes", c.attributes.length === 0);

  // the signed region (certificationRequestInfoBytes) is embedded verbatim, byte-identical on re-parse.
  var reparsed = pki.schema.csr.parse(der);
  check("CRI bytes byte-stable across re-parse", Buffer.compare(c.certificationRequestInfoBytes, reparsed.certificationRequestInfoBytes) === 0);
}

async function testPemOutput() {
  var s = makeSigner("ed25519");
  var pem = await pki.csr.sign({ subject: "PEM", subjectPublicKey: s.spki }, { key: s.key }, { pem: true });
  check("opts.pem returns a string", typeof pem === "string");
  check("opts.pem has BEGIN CERTIFICATE REQUEST", /-----BEGIN CERTIFICATE REQUEST-----/.test(pem));
  check("PEM decodes to a parseable CSR", pki.schema.csr.parse(pki.schema.csr.pemDecode(pem)).subject.dn.length > 0);

  // The options this verb reads are the three its sibling pki.x509.sign reads, and that verb refuses
  // a name outside them. Here an unrecognized name was accepted and dropped, so asking for PEM and
  // misspelling the option returned DER with nothing reported.
  check("an unknown option is refused rather than dropped",
    (await codeOf(pki.csr.sign({ subject: "PEM", subjectPublicKey: s.spki }, { key: s.key }, { pemm: true })))
      === "csr/bad-input");
  // The `{ key }` wrapper reads one field, so a second one in it is a request that would never be carried out.
  check("an unknown field beside key in the { key } wrapper is refused",
    (await codeOf(pki.csr.sign({ subject: "PEM", subjectPublicKey: s.spki }, { key: s.key, pss: true })))
      === "csr/bad-input");
  check("a name every object inherits is not a recognized option",
    (await codeOf(pki.csr.sign({ subject: "PEM", subjectPublicKey: s.spki }, { key: s.key }, { toString: 1 })))
      === "csr/bad-input");
  // The three it does read still reach the signature.
  check("the recognized options are still accepted",
    typeof (await pki.csr.sign({ subject: "PEM", subjectPublicKey: s.spki }, { key: s.key },
      { pem: true, digestAlgorithm: "sha256" })) === "string");
}

// ---- version == 0 bare INTEGER (not the cert [0] EXPLICIT) ------------------

async function testVersionBareInteger() {
  var s = makeSigner("ed25519");
  var der = await pki.csr.sign({ subject: "v", subjectPublicKey: s.spki }, { key: s.key });
  var cri = asn1.decode(der).children[0];
  var v = cri.children[0];   // CRI: version, subject, spki, attributes
  check("CRI version is a universal INTEGER (not context [0])", v.tagClass === "universal" && v.tagNumber === 2);
  check("CRI version value is 0", asn1.read.integer(v) === 0n);
}

// ---- every algorithm arm ---------------------------------------------------

async function testAlgorithmArms() {
  var arms = ["rsa", "rsa-pss", "ec-p256", "ec-p384", "ec-p521", "ed25519", "ed448",
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128f", "slh-dsa-shake-256s"];
  for (var i = 0; i < arms.length; i++) {
    var alg = arms[i];
    var s = makeSigner(alg);
    var opts = alg === "rsa-pss" ? { pss: true } : {};
    var der = await pki.csr.sign({ subject: alg, subjectPublicKey: s.spki }, { key: s.key }, opts);
    var c = pki.schema.csr.parse(der);
    check(alg + " CSR parses + carries a signature algorithm", !!c.signatureAlgorithm.name && Buffer.compare(c.subjectPublicKeyInfo.bytes, s.spki) === 0);
  }
}

async function testCompositeArm() {
  var arm = "id-MLDSA65-ECDSA-P256-SHA512";
  var cs;
  try { cs = makeCompositeSigner(arm); }
  catch { check("composite arm " + arm + " available", false); return; }
  var der = await pki.csr.sign({ subject: "composite req", subjectPublicKey: cs.spki }, { key: cs.key });
  check("composite CSR parses", pki.schema.csr.parse(der).subject.dn.length > 0);
}

// ---- empty subject + empty attributes --------------------------------------

async function testEmptySubjectAndAttrs() {
  var s = makeSigner("ed25519");
  // The empty subject is this vector's subject, and a request carrying one names nothing to certify
  // unless it also requests a subjectAltName, so it asks for the artifact the build-time gate refuses.
  var der = await pki.csr.sign({ subject: [], subjectPublicKey: s.spki }, { key: s.key }, { profile: "none" });
  var c = pki.schema.csr.parse(der);
  check("empty subject accepted", c.subject.dn === "");
  // the CRI's 4th child is the [0] IMPLICIT SET OF attributes, emitted even when empty (A0 00).
  var attrs = asn1.decode(der).children[0].children[3];
  check("attributes is context [0] constructed", attrs.tagClass === "context" && attrs.tagNumber === 0);
  check("empty attributes -> zero members in [0]", (attrs.children || []).length === 0 && attrs.length === 0);   // A0 00
  // subject omitted entirely behaves the same, and names nothing to certify for the same reason.
  check("subject omitted -> empty subject", pki.schema.csr.parse(await pki.csr.sign({ subjectPublicKey: s.spki }, { key: s.key }, { profile: "none" })).subject.dn === "");
}

// ---- RFC 7633 TLS Feature in a certification request ----------------------
//
// sec. 4.2.1 lets a request state the features the server supports and sec. 4.3.2 asks a server to
// generate it, so the declaration is the requester's wish. sec. 4.2.1 names only "a CSR Attribute as
// defined in Section 4.1 of [RFC2986]" and never says extensionRequest, so the placement rests on
// what a real producer writes: OpenSSL's `req -addext "tlsfeature=status_request"` puts it in the
// RFC 2985 sec. 5.4.2 extensionRequest attribute, which is the form this writes.
async function testTlsFeatureRequest() {
  var s = makeSigner("ec-p256");
  function codeOf(fn) { return fn().then(function () { return "NO-THROW"; }, function (e) { return e.code; }); }
  function rowOf(der) {
    return pki.schema.csr.decodeExtensions(pki.schema.csr.parse(der))
      .filter(function (r) { return r.name === "tlsFeature"; })[0];
  }

  // H1 is the passing control: a name this table already took still works.
  var ctlDer = await pki.csr.sign({ subject: "ctl.example", subjectPublicKey: s.spki,
    extensionRequest: { keyUsage: ["digitalSignature"] } }, { key: s.key });
  check("H1 CONTROL: a name the request table already took still succeeds",
    pki.schema.csr.parse(ctlDer).attributes.length === 1);

  // H2: the named key reaches the extensionRequest attribute.
  var der = await pki.csr.sign({ subject: "staple.example", subjectPublicKey: s.spki,
    extensionRequest: { tlsFeature: ["status_request"] } }, { key: s.key });
  var parsed = pki.schema.csr.parse(der);
  check("H2: the request carries one extensionRequest attribute, type 1.2.840.113549.1.9.14",
    parsed.attributes.length === 1 && parsed.attributes[0].name === "extensionRequest" &&
    pki.oid.byName(parsed.attributes[0].name) === "1.2.840.113549.1.9.14");

  // H3: and it decodes as the requested extension it is.
  var r = rowOf(der);
  check("H3: the row is a requested tlsFeature with the feature it named",
    !!r && r.scope === "csr-requested" && r.state === "decoded" &&
    r.decoded.features.length === 1 && r.decoded.features[0] === 5n &&
    r.critical === false && r.profile === null);

  // The knob is here too, because the request carries the whole Extension shape.
  var critDer = await pki.csr.sign({ subject: "crit.example", subjectPublicKey: s.spki,
    extensionRequest: { tlsFeature: [5], tlsFeatureCritical: true } }, { key: s.key });
  check("H3b: a request may state the critical form", rowOf(critDer).critical === true);

  // H5: a pre-encoded value the decoder refuses is refused by the signer, under the csr namespace.
  var badDer = pki.asn1.build.sequence([
    pki.asn1.build.oid(pki.oid.byName("tlsFeature")),
    pki.asn1.build.octetString(pki.asn1.build.sequence([pki.asn1.build.utf8("five")])),
  ]);
  check("H5: a pre-encoded Features whose element is not an INTEGER is refused as csr/bad-tls-feature",
    (await codeOf(function () {
      return pki.csr.sign({ subject: "bad.example", subjectPublicKey: s.spki,
        extensionRequest: [badDer] }, { key: s.key });
    })) === "csr/bad-tls-feature");

  // H4: and the pre-encoded escape hatch stays open for a valid one.
  var okDer = pki.asn1.build.sequence([
    pki.asn1.build.oid(pki.oid.byName("tlsFeature")),
    pki.asn1.build.octetString(pki.asn1.build.sequence([pki.asn1.build.integer(5n)])),
  ]);
  check("H4: a valid pre-encoded tlsFeature still reaches the array form",
    (await codeOf(function () {
      return pki.csr.sign({ subject: "pre.example", subjectPublicKey: s.spki,
        extensionRequest: [okDer] }, { key: s.key });
    })) === "NO-THROW");

  // H9: the two doors agree. The named form's bytes equal the hand-built ones.
  var namedRow = rowOf(await pki.csr.sign({ subject: "eq.example", subjectPublicKey: s.spki,
    extensionRequest: { tlsFeature: [5] } }, { key: s.key }));
  check("H9: the named form emits the extnValue the hand-built one carries",
    namedRow.value.toString("hex") === pki.asn1.build.sequence([pki.asn1.build.integer(5n)]).toString("hex"));

  // H8: the independent producer. RFC 7633 sec. 4.2.1 says only "as a CSR Attribute as defined in
  // Section 4.1 of [RFC2986]" and never names extensionRequest, so where the extension goes rests on
  // what a real producer writes. OpenSSL's `-addext "tlsfeature=status_request"` puts it in the
  // RFC 2985 sec. 5.4.2 extensionRequest attribute, and the fixture pins those bytes with their
  // digest so a regenerated one cannot quietly become a different request.
  var fx = require("../fixtures/tls-feature-openssl-csr.json");
  var opensslDer = Buffer.from(fx.csrDerBase64, "base64");
  check("H8 the fixture is the bytes it claims",
    require("node:crypto").createHash("sha256").update(opensslDer).digest("hex") === fx.sha256);
  var opensslParsed = pki.schema.csr.parse(opensslDer);
  check("H8 OpenSSL carries it in the extensionRequest attribute",
    opensslParsed.attributes.length === 1 && opensslParsed.attributes[0].name === "extensionRequest");
  var opensslRow = pki.schema.csr.decodeExtensions(opensslParsed)
    .filter(function (r) { return r.name === "tlsFeature"; })[0];
  check("H8 and it decodes as a requested, non-critical status_request",
    !!opensslRow && opensslRow.scope === "csr-requested" && opensslRow.critical === false &&
    opensslRow.decoded.features.length === 1 && opensslRow.decoded.features[0] === 5n);
  check("H8 the extnValue OpenSSL wrote is the one this builds (" + fx.extnValueHex + ")",
    opensslRow.value.toString("hex") === fx.extnValueHex &&
    namedRow.value.toString("hex") === fx.extnValueHex);

  // The authoring refusals are the same ones the certificate door makes, through this door.
  check("an empty list is refused here too",
    (await codeOf(function () {
      return pki.csr.sign({ subject: "e.example", subjectPublicKey: s.spki,
        extensionRequest: { tlsFeature: [] } }, { key: s.key });
    })) === "csr/bad-input");
  check("an unknown feature name is refused here too",
    (await codeOf(function () {
      return pki.csr.sign({ subject: "u.example", subjectPublicKey: s.spki,
        extensionRequest: { tlsFeature: ["nope"] } }, { key: s.key });
    })) === "csr/bad-input");
}

// ---- extensionRequest carrying a SAN + a CA copying it ---------------------

async function testExtensionRequest() {
  var s = makeSigner("ec-p256");
  var der = await pki.csr.sign({
    subject: "leaf.example", subjectPublicKey: s.spki,
    extensionRequest: { subjectAltName: [{ dNSName: "leaf.example" }], keyUsage: ["digitalSignature"] },
  }, { key: s.key });
  var c = pki.schema.csr.parse(der);
  check("extensionRequest attribute present", c.attributes.length === 1);
  var er = c.attributes[0];
  check("extensionRequest decodes its extensions", Array.isArray(er.extensions) && er.extensions.some(function (e) { return (e.name || e.oid) === "subjectAltName"; }));

  // #75 Half B uniformity: the same bare-string SAN shorthand classifies through csr.sign's
  // extensionRequest, proving encodeGeneralName is the SHARED home (dNSName=2, iPAddress=7), not per-verb.
  var shDer = await pki.csr.sign({ subject: "sh.example", subjectPublicKey: s.spki,
    extensionRequest: { subjectAltName: ["sh.example", "10.0.0.1"] } }, { key: s.key });
  var shSan = pki.schema.csr.parse(shDer).attributes[0].extensions.filter(function (e) { return (e.name || e.oid) === "subjectAltName"; })[0].value;
  var shNode = pki.asn1.decode(shSan);
  if (shNode.tagClass === "universal" && shNode.tagNumber === 4) shNode = pki.asn1.decode(shNode.content);
  check("Half B uniformity: bare SAN shorthand classifies through csr.sign too", shNode.children.map(function (c) { return c.tagNumber; }).join(",") === "2,7");

  // #201: a bare-string URI SAN whose authority is a bracketed IPv6 literal (RFC 3986 sec. 3.2.2)
  // classifies as uniformResourceIdentifier (tag 6), not refused -- the bracket is the ONLY way to write
  // an IPv6 host in a URI, so the caller has no other shorthand spelling. An optional ":" port follows the
  // "]"; an unterminated "[", a bracket body that is not a valid IPv6 literal, or bytes other than a port
  // after the "]" stay refused (the object form is the escape for anything the shorthand won't classify).
  async function _bareUriTag(uri) {
    var der = await pki.csr.sign({ subject: "v6.example", subjectPublicKey: s.spki,
      extensionRequest: { subjectAltName: [uri] } }, { key: s.key });
    var san = pki.schema.csr.parse(der).attributes[0].extensions.filter(function (e) { return (e.name || e.oid) === "subjectAltName"; })[0].value;
    var node = pki.asn1.decode(san);
    if (node.tagClass === "universal" && node.tagNumber === 4) node = pki.asn1.decode(node.content);
    return node.children.map(function (c) { return c.tagNumber; }).join(",");
  }
  var v6Port = await _bareUriTag("https://[2001:db8::1]:443/p").then(function (t) { return t; }, function () { return "REFUSED"; });
  check("#201: a bare URI SAN with a bracketed IPv6 authority + port classifies as uniformResourceIdentifier", v6Port === "6");
  var v6NoPort = await _bareUriTag("https://[2001:db8::1]/").then(function (t) { return t; }, function () { return "REFUSED"; });
  check("#201: a bare URI SAN with a bracketed IPv6 authority, no port, classifies as URI", v6NoPort === "6");
  var v6Bad = ["https://[2001:db8/p", "https://[not-ipv6]/", "https://[2001:db8::1]x/"];
  for (var _bi = 0; _bi < v6Bad.length; _bi += 1) {
    var badRes = await _bareUriTag(v6Bad[_bi]).then(function () { return "CLASSIFIED"; }, function () { return "REFUSED"; });
    check("#201: a malformed bracketed-IPv6 URI SAN stays refused: " + v6Bad[_bi], badRes === "REFUSED");
  }

  // end-to-end: a CA copies the requested SAN into an issued cert via the pre-encoded array form.
  var sanExt = er.extensions.filter(function (e) { return (e.name || e.oid) === "subjectAltName"; })[0];
  var ca = makeSigner("ec-p256");
  var caCert = pki.schema.x509.parse(await pki.x509.sign({
    subject: "Issuing CA", subjectPublicKey: ca.spki, notBefore: new Date("2026-01-01Z"), notAfter: new Date("2030-01-01Z"),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] },
  }, { key: ca.key }));
  // rebuild the SAN extension DER (oid + extnValue) for the array form.
  var B = pki.asn1.build;
  var sanDer = B.sequence([B.oid(pki.oid.byName("subjectAltName")), B.octetString(sanExt.value)]);
  // The pre-encoded list is what carries the rebuilt SAN, and that form emits only what is written
  // into it, so this certificate holds no authorityKeyIdentifier and profile "none" asks for it.
  var leaf = pki.schema.x509.parse(await pki.x509.sign({
    subject: "leaf.example", subjectPublicKey: s.spki, notBefore: new Date("2026-01-01Z"), notAfter: new Date("2030-01-01Z"),
    extensions: [sanDer],
  }, { cert: caCert, key: ca.key }, { profile: "none" }));
  var res = await pki.path.validate([leaf], { time: new Date("2027-06-01Z"), trustAnchors: { name: caCert.subject, publicKey: caCert.subjectPublicKeyInfo.bytes, algorithm: caCert.subjectPublicKeyInfo.algorithm.oid } });
  check("a CA copies the requested SAN into a valid issued cert", res.valid === true && leaf.extensions.some(function (e) { return (e.name || e.oid) === "subjectAltName"; }));

  // The extensionRequest spec's own shape contract. Unlike an issued certificate's `extensions` -- where
  // an empty spec legitimately yields a v1 certificate -- a CSR's extensionRequest ATTRIBUTE only exists
  // to carry extensions, so an empty one is a request that asks for nothing and is refused rather than
  // emitting a meaningless attribute a CA would have to interpret.
  function req(extensionRequest) {
    return pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: extensionRequest }, { key: s.key });
  }
  check("an empty pre-encoded extensionRequest array -> csr/bad-input", await codeOf(req([])) === "csr/bad-input");
  check("an extensionRequest object requesting nothing -> csr/bad-input", await codeOf(req({})) === "csr/bad-input");
  check("an extensionRequest that is neither an object nor an array -> csr/bad-input", await codeOf(req("subjectAltName")) === "csr/bad-input");
  check("an extensionRequest given as a number -> csr/bad-input", await codeOf(req(7)) === "csr/bad-input");
  // basicConstraints in a REQUEST goes through the same spec validation as in an issued certificate, so
  // the field-level contract cannot diverge between the requesting and the issuing side.
  check("a non-boolean basicConstraints cA in a request -> csr/bad-input",
    await codeOf(req({ basicConstraints: { cA: "yes" } })) === "csr/bad-input");
  check("an unknown basicConstraints field in a request -> csr/bad-input",
    await codeOf(req({ basicConstraints: { cA: true, pathLenConstraint: 2 } })) === "csr/bad-input");
  var bcReq = pki.schema.csr.parse(await req({ basicConstraints: { cA: true, pathLen: 1 } }));
  check("a valid basicConstraints request round-trips",
    bcReq.attributes[0].extensions.some(function (e) { return (e.name || e.oid) === "basicConstraints"; }));
  // A pre-encoded requested extension whose OID the shared decoders KNOW is decoded at build time, so a
  // malformed value is refused here rather than riding into a signed request a CA would then reject. The
  // decoder's OWN typed code surfaces (not a generic bad-input), which is what names the offending field
  // to the operator -- and it is why the builder's generic-wrap fallback has no reachable input: every
  // shared decoder types its faults, so nothing untyped reaches it.
  function preEnc(name, valueDer) { return B.sequence([B.oid(pki.oid.byName(name)), B.octetString(valueDer)]); }
  check("a requested keyUsage whose value is not a BIT STRING -> csr/bad-key-usage",
    await codeOf(req([preEnc("keyUsage", B.integer(1n))])) === "csr/bad-key-usage");
  check("a requested basicConstraints whose value is not a SEQUENCE -> csr/bad-basic-constraints",
    await codeOf(req([preEnc("basicConstraints", B.integer(1n))])) === "csr/bad-basic-constraints");
  check("a requested subjectAltName whose value is not GeneralNames -> csr/bad-extension-value",
    await codeOf(req([preEnc("subjectAltName", B.integer(1n))])) === "csr/bad-extension-value");
  check("a requested certificatePolicies with a non-OID policy identifier -> csr/bad-policy",
    await codeOf(req([preEnc("certificatePolicies", B.sequence([B.sequence([B.integer(1n)])]))])) === "csr/bad-policy");
  // An extension OID the decoders do NOT know is passed through opaque -- the escape hatch works.
  var opaque = pki.schema.csr.parse(await req([B.sequence([B.oid("1.3.6.1.4.1.99999.7"), B.octetString(B.integer(1n))])]));
  check("an unrecognized requested extension OID rides through opaque",
    opaque.attributes[0].extensions.some(function (e) { return (e.oid || e.name) === "1.3.6.1.4.1.99999.7"; }));
  check("the same requested extension twice -> csr/bad-input",
    await codeOf(req([sanDer, sanDer])) === "csr/bad-input");
}

// ---- challengePassword -----------------------------------------------------

async function testChallengePassword() {
  var s = makeSigner("ed25519");
  var der = await pki.csr.sign({ subject: "cp", subjectPublicKey: s.spki, challengePassword: "secret" }, { key: s.key });
  var c = pki.schema.csr.parse(der);
  check("challengePassword attribute present", c.attributes.some(function (a) { return (a.name || a.type) === "challengePassword"; }));
  // boundary: >255 chars -> config-time reject; empty -> reject.
  check("256-char challengePassword -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, challengePassword: "a".repeat(256) }, { key: s.key })) === "csr/bad-input");
  check("empty challengePassword -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, challengePassword: "" }, { key: s.key })) === "csr/bad-input");
}

// ---- proof of possession: wrong key fails the post-sign verify -------------

async function testProofOfPossession() {
  var a = makeSigner("ec-p256"), b2 = makeSigner("ec-p256");
  check("wrong signing key (subject SPKI != key) -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "pop", subjectPublicKey: a.spki }, { key: b2.key })) === "csr/bad-input");
  var cs, cs2;
  try { cs = makeCompositeSigner("id-MLDSA65-ECDSA-P256-SHA512"); cs2 = makeCompositeSigner("id-MLDSA65-ECDSA-P256-SHA512"); }
  catch { check("composite POP arm available", false); return; }
  check("mismatched composite key -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "pop", subjectPublicKey: cs.spki }, { key: cs2.key })) === "csr/bad-input");
}

// ---- fail-closed on malformed inputs ---------------------------------------

async function testFailClosed() {
  var s = makeSigner("ed25519");
  var B = pki.asn1.build;
  check("unknown DN attribute -> csr/bad-name", await codeOf(pki.csr.sign({ subject: [{ notAnAttr: "x" }], subjectPublicKey: s.spki }, { key: s.key })) === "csr/bad-name");
  check("countryName not 2 chars -> csr/bad-name", await codeOf(pki.csr.sign({ subject: [{ countryName: "USA" }], subjectPublicKey: s.spki }, { key: s.key })) === "csr/bad-name");
  check("non-DER raw Name -> csr/bad-name", await codeOf(pki.csr.sign({ subject: Buffer.from([1, 2, 3]), subjectPublicKey: s.spki }, { key: s.key })) === "csr/bad-name");
  check("garbage subjectPublicKey -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: B.sequence([B.integer(1n), B.integer(2n)]) }, { key: s.key })) !== null);
  check("non-Buffer subjectPublicKey -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: 5 }, { key: s.key })) === "csr/bad-input");
  check("missing signing key -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki }, {})) === "csr/bad-input");
  check("empty SAN in extensionRequest -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { subjectAltName: [] } }, { key: s.key })) === "csr/bad-input");
  check("unknown extensionRequest key -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { notAnExt: 1 } }, { key: s.key })) === "csr/bad-input");
  check("unknown extendedKeyUsage purpose -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { extendedKeyUsage: ["notAPurpose"] } }, { key: s.key })) === "csr/bad-input");
  check("unknown certificate policy -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { certificatePolicies: ["notAPolicy"] } }, { key: s.key })) === "csr/bad-input");
  check("unknown top-level spec key -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, subjcet: "typo" }, { key: s.key })) === "csr/bad-input");
  // a pre-encoded extensionRequest extension is validated in shape AND value.
  var kuExt = B.sequence([B.oid(pki.oid.byName("keyUsage")), B.octetString(B.namedBitString([0]))]);
  check("duplicate extension in extensionRequest array -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: [kuExt, kuExt] }, { key: s.key })) === "csr/bad-input");
  var critFalse = B.sequence([B.oid(pki.oid.byName("keyUsage")), B.boolean(false), B.octetString(B.namedBitString([0]))]);
  check("pre-encoded extension with explicit critical=FALSE -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: [critFalse] }, { key: s.key })) === "csr/bad-input");
  var malformedBc = B.sequence([B.oid(pki.oid.byName("basicConstraints")), B.octetString(Buffer.from([0x30, 0x05]))]);   // truncated value
  check("malformed pre-encoded extension value -> typed csr/*", /^csr\//.test(await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: [malformedBc] }, { key: s.key })) || ""));
  // opaque spec.attributes: the escape hatch is for UNRECOGNIZED types with a non-empty value SET only.
  var okAttr = B.sequence([B.oid("1.2.3.4.5.6.7.8"), B.set([B.octetString(Buffer.from("v"))])]);   // custom type, one value
  var okDer = await pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, attributes: [okAttr] }, { key: s.key });
  check("valid unrecognized opaque attribute round-trips", pki.schema.csr.parse(okDer).attributes.length === 1);
  var emptySetAttr = B.sequence([B.oid("1.2.3.4.5.6.7.8"), B.set([])]);   // SET SIZE(1..MAX) violated
  check("opaque attribute with empty value SET -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, attributes: [emptySetAttr] }, { key: s.key })) === "csr/bad-input");
  var extReqOpaque = B.sequence([B.oid(pki.oid.byName("extensionRequest")), B.set([B.sequence([])])]);
  check("recognized extensionRequest via opaque attributes -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, attributes: [extReqOpaque] }, { key: s.key })) === "csr/bad-input");
  var cpOpaque = B.sequence([B.oid(pki.oid.byName("challengePassword")), B.set([B.utf8("pw")])]);
  check("recognized challengePassword via opaque attributes -> csr/bad-input", await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, attributes: [cpOpaque] }, { key: s.key })) === "csr/bad-input");
}

// ---- RFC 5280 sec. 4.2 fixed extension criticality in a request -------------

// A requested extension is a certificate extension, so the clauses that fix criticality apply to it
// on the requesting side as well. Two structurally different members: one the RFC requires critical,
// one it requires non-critical.
async function testRequestedCriticality() {
  var s = makeSigner("ec-p256");
  var B = pki.asn1.build, oidB = pki.oid.byName;
  var ncVal = B.sequence([B.contextConstructed(0, B.sequence([B.contextPrimitive(2, Buffer.from("example.com", "ascii"))]))]);
  var aiaVal = B.sequence([B.sequence([B.oid(oidB("caIssuers")), B.contextPrimitive(6, Buffer.from("http://ca.example/x", "ascii"))])]);
  function extOf(name, value, critical) {
    var kids = [B.oid(oidB(name))];
    if (critical) kids.push(B.boolean(true));
    kids.push(B.octetString(value));
    return B.sequence(kids);
  }
  function req(list) {
    return pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: list }, { key: s.key });
  }
  check("a requested non-critical nameConstraints -> csr/bad-input",
    await codeOf(req([extOf("nameConstraints", ncVal, false)])) === "csr/bad-input");
  check("a requested critical nameConstraints is accepted",
    Buffer.isBuffer(await req([extOf("nameConstraints", ncVal, true)])));
  check("a requested critical authorityInfoAccess -> csr/bad-input",
    await codeOf(req([extOf("authorityInfoAccess", aiaVal, true)])) === "csr/bad-input");
  check("a requested non-critical authorityInfoAccess is accepted",
    Buffer.isBuffer(await req([extOf("authorityInfoAccess", aiaVal, false)])));

  // The object form reaches nameConstraints too, and emits it critical as sec. 4.2.1.10 fixes it.
  var ncDer = await pki.csr.sign({ subject: "sub.example", subjectPublicKey: s.spki,
    extensionRequest: { basicConstraints: { cA: true }, nameConstraints: { permitted: [{ dNSName: ".example.com" }] } } },
    { key: s.key });
  var reqExts = pki.schema.csr.parse(ncDer).attributes[0].extensions;
  var ncReq = reqExts.filter(function (e) { return (e.name || e.oid) === "nameConstraints"; })[0];
  check("a requested nameConstraints is emitted from the object form", !!ncReq);
  check("...and is marked critical", ncReq && ncReq.critical === true);
  // The same three extensions the certificate side gained reach a request through one encoder.
  var accDer = await pki.csr.sign({ subject: "leaf.example", subjectPublicKey: s.spki,
    extensionRequest: { authorityInfoAccess: [{ accessMethod: "ocsp", accessLocation: "http://ocsp.example" }],
      cRLDistributionPoints: ["http://crl.example/a.crl"] } }, { key: s.key });
  var accExts = pki.schema.csr.parse(accDer).attributes[0].extensions;
  function reqExt(n) { return accExts.filter(function (e) { return (e.name || e.oid) === n; })[0]; }
  check("a requested authorityInfoAccess is emitted from the object form", !!reqExt("authorityInfoAccess"));
  check("...non-critical, as RFC 5280 sec. 4.2.2.1 requires", reqExt("authorityInfoAccess").critical !== true);
  check("a requested cRLDistributionPoints is emitted from the object form", !!reqExt("cRLDistributionPoints"));
  // Qualified-certificate statements reach a request through the same encoder.
  var qcDer = await pki.csr.sign({ subject: "qc.example", subjectPublicKey: s.spki,
    extensionRequest: { qcStatements: [{ statementId: "qcCompliance" },
      { statementId: "qcType", info: { types: ["qctEsign"] } }] } }, { key: s.key });
  var qcExts = pki.schema.csr.parse(qcDer).attributes[0].extensions;
  var qcReq = qcExts.filter(function (e) { return (e.name || e.oid) === "qcStatements"; })[0];
  check("a requested qcStatements is emitted from the object form", !!qcReq);
  check("...non-critical by default in the request too", qcReq && qcReq.critical !== true);
  check("a requested qcStatements with an unknown id and a typed info -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { qcStatements: [{ statementId: "1.3.6.1.4.1.99999.9", info: { years: 1 } }] } }, { key: s.key })) === "csr/bad-input");

  // RFC 2985 sec. 5.4.2: the attribute carries "certificate extensions the requester wishes to be
  // included". These five are the subject's own information, so a request can name them; each
  // reaches the request through the encoder pki.x509.sign uses, so the two are written the same way.
  var ownDer = await pki.csr.sign({ subject: "own.example", subjectPublicKey: s.spki, extensionRequest: {
    msCertificateTemplate: { templateID: "1.3.6.1.4.1.311.21.8.1.2", templateMajorVersion: 100, templateMinorVersion: 2 },
    msEnrollCertType: "WebServer",
    msApplicationPolicies: ["1.3.6.1.4.1.99999.1"],
    subjectInfoAccess: [{ accessMethod: "id-ad-caRepository", accessLocation: { uniformResourceIdentifier: "https://r.example" } }],
    subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [asn1.build.utf8("DE")] }],
  } }, { key: s.key });
  var ownExts = pki.schema.csr.parse(ownDer).attributes[0].extensions;
  function ownExt(n) { return ownExts.filter(function (e) { return (e.name || e.oid) === n; })[0]; }
  ["msCertificateTemplate", "msEnrollCertType", "msApplicationPolicies", "subjectInfoAccess", "subjectDirectoryAttributes"].forEach(function (n) {
    check("a requested " + n + " is emitted from the object form", !!ownExt(n));
    check("...and is non-critical in the request", !!ownExt(n) && ownExt(n).critical !== true);
  });
  // The rules the certificate encoder applies reach the request unchanged.
  check("a requested template with a minor version and no major -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { msCertificateTemplate: { templateID: "1.3.6.1.4.1.311.21.8.1.2", templateMinorVersion: 2 } } }, { key: s.key })) === "csr/bad-input");
  check("a requested enroll cert type outside the BMP -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { msEnrollCertType: String.fromCharCode(0xD83D) + String.fromCharCode(0xDE00) } }, { key: s.key })) === "csr/bad-input");
  check("a requested subjectInfoAccess with no entries -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { subjectInfoAccess: [] } }, { key: s.key })) === "csr/bad-input");
  check("a requested attribute above the value ceiling -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { subjectDirectoryAttributes: [{ type: "1.2.3", values: (function () { var a = []; for (var i = 0; i < 257; i++) { a.push(asn1.build.nullValue()); } return a; })() }] } }, { key: s.key })) === "csr/bad-input");
  // One encoder serves both verbs, so the same spec yields the same bytes and criticality in the
  // request and in the certificate.
  var NBx = new Date("2026-01-01T00:00:00Z"), NAx = new Date("2030-01-01T00:00:00Z");
  var ownSpec = {
    msCertificateTemplate: { templateID: "1.3.6.1.4.1.311.21.8.1.2", templateMajorVersion: 100, templateMinorVersion: 2 },
    msEnrollCertType: "WebServer", msApplicationPolicies: ["1.3.6.1.4.1.99999.1"],
    subjectInfoAccess: [{ accessMethod: "id-ad-caRepository", accessLocation: { uniformResourceIdentifier: "https://r.example" } }],
    subjectDirectoryAttributes: [{ type: "1.3.6.1.4.1.99999.1", values: [asn1.build.utf8("DE")] }],
  };
  var certExts = pki.schema.x509.parse(await pki.x509.sign({ subject: "x", subjectPublicKey: s.spki, notBefore: NBx, notAfter: NAx, extensions: ownSpec }, { key: s.key })).extensions;
  var reqExts2 = pki.schema.csr.parse(await pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: ownSpec }, { key: s.key })).attributes[0].extensions;
  check("each of the five encodes to identical bytes and criticality on the request and the certificate",
    Object.keys(ownSpec).every(function (n) {
      var a = certExts.filter(function (e) { return (e.name || e.oid) === n; })[0];
      var r = reqExts2.filter(function (e) { return (e.name || e.oid) === n; })[0];
      return !!a && !!r && Buffer.from(a.value).equals(Buffer.from(r.value)) && a.critical === r.critical;
    }));
  // What the issuing CA assigns is not a request. Each is refused by name rather than encoded and
  // ignored, so a caller learns which verb owns it.
  var caOwned = { authorityKeyIdentifier: true, precertificatePoison: true, signedCertificateTimestampList: [], msCaVersion: 1, msPreviousCertHash: Buffer.alloc(20), ocspNoCheck: true };
  for (var caKey in caOwned) {
    var one = {}; one[caKey] = caOwned[caKey];
    check("a requested " + caKey + " -> csr/bad-input (the issuing CA assigns it)",
      await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: one }, { key: s.key })) === "csr/bad-input");
  }

  // The policy machinery reaches a request through the same encoders.
  var polDer = await pki.csr.sign({ subject: "ca.example", subjectPublicKey: s.spki,
    extensionRequest: { basicConstraints: { cA: true }, policyConstraints: { requireExplicitPolicy: 0 },
      inhibitAnyPolicy: 1, issuerAltName: [{ dNSName: "issuer.example" }] } }, { key: s.key });
  var polExts = pki.schema.csr.parse(polDer).attributes[0].extensions;
  function polExt(n) { return polExts.filter(function (e) { return (e.name || e.oid) === n; })[0]; }
  check("a requested policyConstraints is emitted critical", !!polExt("policyConstraints") && polExt("policyConstraints").critical === true);
  check("a requested inhibitAnyPolicy is emitted critical", !!polExt("inhibitAnyPolicy") && polExt("inhibitAnyPolicy").critical === true);
  check("a requested issuerAltName is emitted non-critical", !!polExt("issuerAltName") && polExt("issuerAltName").critical !== true);
  check("a requested policyConstraints naming neither field -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { policyConstraints: {} } }, { key: s.key })) === "csr/bad-input");
  check("a requested policyMappings naming anyPolicy -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { policyMappings: [{ issuerDomainPolicy: "anyPolicy", subjectDomainPolicy: "domain-validated" }] } }, { key: s.key })) === "csr/bad-input");
  check("a requested DistributionPoint carrying only reasons -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki,
      extensionRequest: { cRLDistributionPoints: [{ reasons: ["keyCompromise"] }] } }, { key: s.key })) === "csr/bad-input");
  check("a requested nameConstraints naming neither direction -> csr/bad-input",
    await codeOf(pki.csr.sign({ subject: "x", subjectPublicKey: s.spki, extensionRequest: { nameConstraints: {} } }, { key: s.key })) === "csr/bad-input");
}

/** The same producer check the certificate signer runs, reached through `pki.csr.sign`. It reads its
 *  findings out of a list, and a store at an index runs a setter inherited from the prototype chain,
 *  so a benign finding installed on `Array.prototype` stood in for the error finding and the request
 *  was signed past the check. A request carrying no subject and no subjectAltName names nobody, which
 *  is what this refuses. */
async function testProducerCheckUnderIndexAccessor() {
  var s = makeSigner("ed25519");
  var spec = { subject: [], subjectPublicKey: s.spki };
  check("a request naming nobody is refused by the producer check",
    await codeOf(pki.csr.sign(spec, s.key)) === "csr/profile-violation");

  var benign = { severity: "info", id: "probe/benign", citation: "probe", message: "probe" };
  var run = await helpers.substituteIndex(0, benign, function () { return pki.csr.sign(spec, s.key); });
  check("...and it is still refused with a benign finding inherited at an array index",
    run.error !== null && run.error.code === "csr/profile-violation");
  check("...naming the rule the spec violates",
    run.error !== null && String(run.error.message).indexOf("lint/rfc2986/subject-empty-no-identity") !== -1);
  check("...and no request was returned", run.value === null);
  check("...and no finding was taken by the accessor on the way (" + run.swallowed + " swallowed)",
    run.swallowed === 0);
}

// ---- NumericString attributes: x121Address and internationalISDNNumber ------
// X.520 gives both attributes NumericString syntax. A name the builder writes from text carries a
// NumericString, a value outside the digits and space is refused, and a NumericString in a request
// reaches the issued certificate byte-exact, through the raw subject and through its string form.
function _atvValueTags(nameDer) {
  var out = [];
  asn1.decode(nameDer).children.forEach(function (rdn) {
    rdn.children.forEach(function (atv) { out.push(atv.children[1].tagNumber); });
  });
  return out;
}
async function testNumericStringAttributes() {
  var s = makeSigner("ec-p256");
  var NUM = asn1.TAGS.NUMERIC_STRING;
  var der = await pki.csr.sign({ subject: [{ commonName: "n" }, { x121Address: "12345" }, { internationalISDNNumber: "49 30 1" }],
    subjectPublicKey: s.spki }, { key: s.key });
  var req = pki.schema.csr.parse(der);
  var tags = _atvValueTags(req.subject.bytes);
  check("a built x121Address and internationalISDNNumber are NumericString (got " + tags.join(",") + ")",
    tags[1] === NUM && tags[2] === NUM);
  check("and the request reads them as their text", req.subject.dn === "CN=n, x121Address=12345, internationalISDNNumber=49 30 1");
  check("a non-numeric x121Address is refused csr/bad-name",
    (await codeOf(pki.csr.sign({ subject: [{ x121Address: "12a" }], subjectPublicKey: s.spki }, { key: s.key }))) === "csr/bad-name");
  check("a #hex x121Address that is not a NumericString is refused csr/bad-name",
    (await codeOf(pki.csr.sign({ subject: [{ x121Address: "#0c03313233" }], subjectPublicKey: s.spki }, { key: s.key }))) === "csr/bad-name");
  check("a #hex x121Address NumericString is written as given",
    _atvValueTags(pki.schema.csr.parse(await pki.csr.sign({ subject: [{ x121Address: "#1203313233" }], subjectPublicKey: s.spki },
      { key: s.key })).subject.bytes)[0] === NUM);
  // X.520 UpperBounds: X121Address is NumericString (SIZE (1..15)), InternationalISDNNumber is
  // NumericString (SIZE (1..16)). Both the text and the #hex routes hold the bound.
  async function nameCode(rdn) { return codeOf(pki.csr.sign({ subject: [rdn], subjectPublicKey: s.spki }, { key: s.key })); }
  check("NS1. a 15-digit x121Address builds", (await nameCode({ x121Address: "123456789012345" })) === null);
  check("NS2. a 16-digit x121Address is refused csr/bad-name", (await nameCode({ x121Address: "1234567890123456" })) === "csr/bad-name");
  check("NS3. a 16-digit internationalISDNNumber builds", (await nameCode({ internationalISDNNumber: "1234567890123456" })) === null);
  check("NS4. a 17-digit internationalISDNNumber is refused csr/bad-name",
    (await nameCode({ internationalISDNNumber: "12345678901234567" })) === "csr/bad-name");
  check("NS5. an empty #hex x121Address NumericString is refused csr/bad-name", (await nameCode({ x121Address: "#1200" })) === "csr/bad-name");
  check("NS6. a 16-digit #hex x121Address is refused csr/bad-name",
    (await nameCode({ x121Address: "#1210" + Buffer.from("1234567890123456").toString("hex") })) === "csr/bad-name");
  check("NS7. a #hex x121Address NumericString holding a letter is refused csr/bad-name",
    (await nameCode({ x121Address: "#1203313241" })) === "csr/bad-name");
  var ca = makeSigner("ec-p256");
  var notBefore = new Date("2026-01-01T00:00:00Z"), notAfter = new Date("2027-01-01T00:00:00Z");
  var issued = pki.schema.x509.parse(await pki.x509.sign({ subject: req.subject.bytes, subjectPublicKey: req.subjectPublicKeyInfo.bytes,
    notBefore: notBefore, notAfter: notAfter }, { name: "Example CA", publicKey: ca.spki, key: ca.key }));
  check("the issued subject is the requested Name byte-exact", Buffer.compare(issued.subject.bytes, req.subject.bytes) === 0);
  var viaText = pki.x509.parseDn(req.subject.dn);
  check("the request's string form re-encodes to the same Name byte-exact",
    Buffer.compare(viaText.bytes, req.subject.bytes) === 0);
  var issuedText = pki.schema.x509.parse(await pki.x509.sign({ subject: viaText.bytes, subjectPublicKey: req.subjectPublicKeyInfo.bytes,
    notBefore: notBefore, notAfter: notAfter }, { name: "Example CA", publicKey: ca.spki, key: ca.key }));
  check("and a certificate issued from it carries the requested Name byte-exact",
    Buffer.compare(issuedText.subject.bytes, req.subject.bytes) === 0);

  // A NumericString value of a private attribute type. The builder writes that type's text as
  // UTF8String, so the request gives the value as #hex and its string form re-encodes byte-exact.
  var PRIVATE = "1.3.6.1.4.1.99999.4520";
  pki.oid.register(PRIVATE, "acmeCsrNumericAttribute");
  var priv = pki.schema.csr.parse(await pki.csr.sign({ subject: [{ commonName: "n" }, { acmeCsrNumericAttribute: "#1203313233" }],
    subjectPublicKey: s.spki }, { key: s.key }));
  check("a private attribute's NumericString value is given as #hex (got " + priv.subject.dn + ")",
    priv.subject.dn === "CN=n, acmeCsrNumericAttribute=#1203313233");
  check("and the request's string form re-encodes to the same Name byte-exact",
    Buffer.compare(pki.x509.parseDn(priv.subject.dn).bytes, priv.subject.bytes) === 0);
}

// A requested otherName value is written as given only when its content is checked: a universal
// type with no content rule (here an empty DATE, and a DATE inside a SEQUENCE) is refused.
async function testOpenValueWriter() {
  var s = makeSigner("ed25519");
  function req(h) {
    return { subject: "ov.example", subjectPublicKey: s.spki,
      extensionRequest: { subjectAltName: [{ otherName: { typeId: "1.3.6.1.4.1.99999.7", value: Buffer.from(h, "hex") } }] } };
  }
  var date = await codeOf(pki.csr.sign(req("1f1f00"), { key: s.key }));
  check("csr.sign refuses an otherName value of an empty DATE csr/bad-input (got " + date + ")", date === "csr/bad-input");
  var nested = await codeOf(pki.csr.sign(req("30031f1f00"), { key: s.key }));
  check("csr.sign refuses an otherName value nesting a DATE csr/bad-input (got " + nested + ")", nested === "csr/bad-input");
  check("CONTROL: csr.sign writes an otherName value of a UTF8String",
    (await codeOf(pki.csr.sign(req("0c03616263"), { key: s.key }))) === null);
  var bb = pki.asn1.build;
  function attrReq(h) {
    return { subject: "ov.example", subjectPublicKey: s.spki,
      attributes: [bb.sequence([bb.oid("1.3.6.1.4.1.99999.5"), bb.set([bb.raw(Buffer.from(h, "hex"))])])] };
  }
  var cases = [["DATE", "1f1f00"], ["GeneralString holding an escape", "1b011b"],
    ["ObjectDescriptor holding DELETE", "07017f"], ["VideotexString", "150161"],
    ["DATE nested in a SEQUENCE", "30031f1f00"]];
  for (var i = 0; i < cases.length; i++) {
    var got = await codeOf(pki.csr.sign(attrReq(cases[i][1]), { key: s.key }));
    check("csr.sign refuses a pre-encoded attribute value of " + cases[i][0] + " csr/bad-input (got " + got + ")",
      got === "csr/bad-input");
  }
  check("CONTROL: csr.sign writes a pre-encoded attribute value of a UTF8String",
    (await codeOf(pki.csr.sign(attrReq("0c03616263"), { key: s.key }))) === null);
  // The value the writer refuses is the value the reader refuses: an ASCII GeneralString is written and
  // read back, and the same request with the content swapped for an escape sequence of equal length is
  // refused by pki.schema.csr.parse.
  function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }
  var gsDer = await pki.csr.sign(attrReq("1b03616263"), { key: s.key });
  check("CONTROL: csr.sign writes a pre-encoded attribute value of an ASCII GeneralString, and schema.csr.parse reads it",
    Buffer.isBuffer(gsDer) && code(function () { pki.schema.csr.parse(gsDer); }) === "NO-THROW");
  var at = gsDer.indexOf(Buffer.from("1b03616263", "hex"));
  var escDer = Buffer.from(gsDer);
  Buffer.from("1b031b2842", "hex").copy(escDer, at);
  var escRead = code(function () { pki.schema.csr.parse(escDer); });
  check("schema.csr.parse refuses an attribute value that is a GeneralString holding an escape (got " + escRead + ")",
    at > 0 && escRead === "csr/bad-attribute-values");
  // The nesting cap is counted from the value on write as on read: a pre-encoded attribute whose value
  // nests 48 levels is written and read back, and one nesting 49 is refused by the writer, as the
  // reader refuses an attribute value nesting 49.
  function nestedHex(levels) {
    var v = Buffer.from("0c0161", "hex");
    for (var k = 0; k < levels; k++) v = bb.sequence([bb.raw(v)]);
    return v.toString("hex");
  }
  var deepOk = null, deepOkCode = null;
  try { deepOk = await pki.csr.sign(attrReq(nestedHex(48)), { key: s.key }); } catch (e) { deepOkCode = e.code; }
  check("csr.sign writes a pre-encoded attribute whose value nests 48 levels, and schema.csr.parse reads it (got " +
    deepOkCode + ")", deepOk !== null && code(function () { pki.schema.csr.parse(deepOk); }) === "NO-THROW");
  var deepWrite = await codeOf(pki.csr.sign(attrReq(nestedHex(49)), { key: s.key }));
  check("csr.sign refuses a pre-encoded attribute whose value nests 49 levels csr/bad-input (got " + deepWrite + ")",
    deepWrite === "csr/bad-input");
  /* The written request with its attributes replaced by one whose value nests 49 levels. */
  var deepRead = code(function () {
    var outer = pki.asn1.decode(deepOk);
    var kids = outer.children[0].children.map(function (c) { return Buffer.from(c.bytes); });
    kids[3] = bb.contextConstructed(0, bb.sequence([bb.oid("1.3.6.1.4.1.99999.5"),
      bb.set([bb.raw(Buffer.from(nestedHex(49), "hex"))])]));
    pki.schema.csr.parse(bb.sequence([bb.sequence(kids), bb.raw(outer.children[1].bytes), bb.raw(outer.children[2].bytes)]));
  });
  check("schema.csr.parse refuses an attribute value nesting 49 levels csr/bad-attribute-values (got " + deepRead + ")",
    deepRead === "csr/bad-attribute-values");
}

// Every list the signer walks is counted first: a walk over a sparse array of length 2^32-1 visits
// four billion indices.
async function testCallerListsCappedBeforeWalk() {
  var s = makeSigner("ec-p256");
  var H = helpers.hugeSparseList;
  var held = pki.schema.x509.parse(makeSigner("ec-p256", { serial: 42 }).cert);
  var certID = { issuer: held.issuer.bytes, serialNumber: held.serialNumber };
  var cases = [
    ["spec.attributes", { attributes: H() }],
    ["relatedCertRequest locationInfo", { relatedCertRequest: { certID: certID, requestTime: 1800000000,
      signature: Buffer.alloc(8, 1), locationInfo: H() } }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var sp = Object.assign({ subject: "req.example", subjectPublicKey: s.spki }, cases[i][1]);
    await helpers.checkRefusedOnCount("LC" + (i + 1) + ". pki.csr.sign " + cases[i][0],
      function () { return pki.csr.sign(sp, { key: s.key }); }, "csr/bad-input");
  }
}

// CVE-2009-2408: a control character in the subject or in a requested directoryName is refused.
async function testNameControlCharactersRefused() {
  var s = makeSigner("ec-p256");
  var b = asn1.build;
  var NUL = String.fromCharCode(0), DEL = String.fromCharCode(0x7f), CSI = String.fromCharCode(0x9b);
  var utf8Nul = b.sequence([b.set([b.sequence([b.oid(pki.oid.byName("commonName")), Buffer.from("0c03610062", "hex")])])]);
  function req(over) { return codeOf(pki.csr.sign(Object.assign({ subject: "nc", subjectPublicKey: s.spki }, over), { key: s.key }, { profile: "none" })); }
  var rows = [["a subject commonName holding NUL", { subject: [{ commonName: "a" + NUL + "b" }] }, "csr/bad-name"],
    ["a subject commonName holding DELETE", { subject: [{ commonName: "a" + DEL }] }, "csr/bad-name"],
    ["a subject commonName holding U+009B", { subject: [{ commonName: "a" + CSI }] }, "csr/bad-name"],
    ["subject DER whose UTF8String holds NUL", { subject: utf8Nul }, "csr/bad-name"],
    ["a requested subjectAltName directoryName holding NUL", { extensionRequest: { subjectAltName: [{ directoryName: [{ commonName: "a" + NUL }] }] } }, "csr/bad-name"],
    ["a pre-encoded requested subjectAltName whose directoryName holds NUL", { extensionRequest: [
      b.sequence([b.oid(pki.oid.byName("subjectAltName")), b.octetString(b.sequence([b.explicit(4, utf8Nul)]))])] }, "csr/bad-input"],
    ["a subject commonName whose [0] IMPLICIT value holds NUL", { subject: b.sequence([b.set([b.sequence([
      b.oid(pki.oid.byName("commonName")), Buffer.from("8003610062", "hex")])])]) }, "csr/bad-name"],
    ["a requested subjectAltName dNSName holding NUL", { extensionRequest: { subjectAltName: [{ dNSName: "www.bank.example" + NUL + ".evil.org" }] } }, "csr/bad-input"],
    ["a pre-encoded requested cRLDistributionPoints nameRelativeToCRLIssuer holding NUL", { extensionRequest: [
      b.sequence([b.oid(pki.oid.byName("cRLDistributionPoints")), b.octetString(b.sequence([b.sequence([
        b.contextConstructed(0, b.contextConstructed(1, b.sequence([b.oid(pki.oid.byName("commonName")), Buffer.from("0c03610062", "hex")])))])]))])] }, "csr/bad-input"]];
  for (var i = 0; i < rows.length; i++) {
    var got = await req(rows[i][1]);
    check("NC1. csr.sign refuses " + rows[i][0] + " " + rows[i][2] + " (got " + got + ")", got === rows[i][2]);
  }
  check("NC2. CONTROL csr.sign writes a subject commonName holding TAB", (await req({ subject: [{ commonName: "a\tb" }] })) === null);
}

// CVE-2009-2408: a pre-encoded requested extension is read by its registered syntax, so an otherName,
// a nameRelativeToCRLIssuer or a URI inside it is held to the object form's rule under every profile,
// and an unregistered extension is written as given.
async function testPreEncodedNameFieldsRefused() {
  var F = require("../helpers/name-control-fixtures");
  var s = makeSigner("ec-p256");
  var b = asn1.build, gn = F.gn, ext = F.ext, NUL = F.NUL;
  function req(exts, profile) {
    return codeOf(pki.csr.sign({ subject: "pre", subjectPublicKey: s.spki, extensionRequest: exts }, { key: s.key },
      profile === "none" ? { profile: "none" } : undefined));
  }
  var rows = [["subjectAltName otherName holding NUL", ext("subjectAltName", b.sequence([gn.otherNameNul]))],
    ["cRLDistributionPoints fullName otherName holding NUL", ext("cRLDistributionPoints", F.distributionPoints(F.fullName(gn.otherNameNul)))],
    ["authorityInfoAccess accessLocation directoryName holding NUL", ext("authorityInfoAccess", F.accessDescriptions(F.O("caIssuers"), gn.dirNul))],
    ["certificatePolicies explicitText holding NUL", ext("certificatePolicies", F.policyNotice("n" + NUL))]];
  var profiles = ["none", "default"];
  for (var i = 0; i < rows.length; i++) {
    for (var p = 0; p < profiles.length; p++) {
      var got = await req([rows[i][1]], profiles[p]);
      check("PN1. csr.sign (profile " + profiles[p] + ") refuses a pre-encoded requested " + rows[i][0] + " csr/bad-input (got " + got + ")", got === "csr/bad-input");
    }
  }
  check("PN2. CONTROL csr.sign writes an unregistered requested extension holding [4] wrapping a Name-shaped SEQUENCE with NUL",
    (await req([ext("1.3.6.1.4.1.99999.79", b.sequence([gn.dirNul]))], "none")) === null);
  check("PN2. CONTROL csr.sign writes a pre-encoded requested subjectAltName of plain text",
    (await req([ext("subjectAltName", b.sequence([gn.dnsOk, gn.otherNameOk, gn.dirOk]))], "default")) === null);
}

/** CVE-2009-2408: a pre-encoded attribute value, a relatedCertRequest certID issuer and a possession
 *  statement's signer issuer are held to the rule the object form applies to the names in them. */
async function testPreEncodedAttributeNamesRefused() {
  var F = require("../helpers/name-control-fixtures"), b = asn1.build, nc = require("node:crypto");
  var s = makeSigner("ec-p256");
  var nulName = F.nameOf(b.utf8("a" + F.NUL + "b"));
  function sign(extra) { return codeOf(pki.csr.sign(Object.assign({ subject: "x", subjectPublicKey: s.spki }, extra), s.key)); }
  var rows = [
    ["an unregistered attribute whose value is a Name holding NUL", { attributes: [F.attribute("1.3.6.1.4.1.99999.9.1", nulName)] }],
    ["a role attribute whose roleName dNSName holds NUL", { attributes: [F.attribute("role", F.roleSyntax(null, F.gn.dnsNul))] }],
    ["a relatedCertRequest whose certID issuer holds NUL", { relatedCertRequest: { certID: { issuer: nulName, serialNumber: 1 },
      requestTime: new Date("2027-01-01T00:00:00Z"), locationInfo: ["http://x.example/c"], signature: Buffer.alloc(64, 1) } }],
  ];
  for (var i = 0; i < rows.length; i++) {
    var got = await sign(rows[i][1]);
    check("NC7." + (i + 1) + " csr.sign refuses " + rows[i][0] + " csr/bad-input (got " + got + ")", got === "csr/bad-input");
  }
  check("NC7.4 CONTROL the same attributes holding plain text sign",
    (await sign({ attributes: [F.attribute("1.3.6.1.4.1.99999.9.1", F.nameOf(b.utf8("ok"))), F.attribute("role", F.roleSyntax(null, F.gn.dnsOk))] })) === null);
  // The possession statement was refused already, as a signer that does not name the certificate; it is
  // now refused as the Name it is, before that comparison runs.
  var issuerKp = nc.generateKeyPairSync("ed25519");
  var leafKp = nc.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var nulIssuerCert = signing.rawSignedCert({ subject: "leaf", issuerName: nulName,
    spki: leafKp.publicKey.export({ format: "der", type: "spki" }), issuerKey: issuerKp.privateKey,
    exts: [signing.keyUsageExt("digitalSignature")] });
  var reqSpki = nc.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ format: "der", type: "spki" });
  var err = null;
  try {
    await pki.csr.sign({ subject: "x", subjectPublicKey: reqSpki,
      privateKeyPossessionStatement: { signer: { issuer: nulName, serialNumber: 1 }, certificate: nulIssuerCert } },
      leafKp.privateKey.export({ format: "der", type: "pkcs8" }));
  } catch (e) { err = e; }
  check("NC7.5 csr.sign refuses a possession statement signer.issuer holding NUL as a control character (got " +
    (err && err.code) + ": " + (err && err.message) + ")", err !== null && err.code === "csr/bad-input" && err.message.indexOf("control") >= 0);
}

async function main() {
  await testNameControlCharactersRefused();
  await testPreEncodedNameFieldsRefused();
  await testPreEncodedAttributeNamesRefused();
  await testCallerListsCappedBeforeWalk();
  await testOpenValueWriter();
  await testNumericStringAttributes();
  await testRoundTrip();
  await testPemOutput();
  await testVersionBareInteger();
  await testAlgorithmArms();
  await testCompositeArm();
  await testEmptySubjectAndAttrs();
  await testExtensionRequest();
  await testTlsFeatureRequest();
  await testChallengePassword();
  await testProofOfPossession();
  await testFailClosed();
  await testProducerCheckUnderIndexAccessor();
  await testRequestedCriticality();
  console.log("CHECKS " + helpers.getChecks());
}

main().then(function () { process.exit(0); }, function (e) { console.error(e && e.stack || e); process.exit(1); });
