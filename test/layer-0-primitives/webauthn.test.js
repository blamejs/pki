// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.webauthn: WebAuthn / passkey attestation trust evaluation.
 * KAT oracle: real attestation objects captured from duo-labs/py_webauthn (a
 * zero-external-dependency fixture -- test/fixtures/webauthn/py-webauthn-kat.json).
 * These drive the SHIPPED consumer path (pki.webauthn.parseAttestationObject /
 * .verify); the attestation CBOR is decoded by the strict pki.cbor codec, the
 * signature/chain by pki.webcrypto + pki.path.
 */

var pki = require("../../index.js");
var helpers = require("../helpers");
var check = helpers.check;
var crypto = require("crypto");
var fs = require("fs");
var path = require("path");

var KAT = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "webauthn", "py-webauthn-kat.json"), "utf8"));
// The W3C WebAuthn Level 3 official test-vector suite (spec sec. Test Vectors): every
// defined format + algorithm, incl. ES384/ES512, Ed25519 (-8) and Ed448 (fully-specified
// -53). clientDataHash = SHA-256(clientDataJSON).
var SPEC = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "fixtures", "webauthn", "webauthn-l3-spec-kat.json"), "utf8"));
function b64u(s) { var b = String(s).replace(/-/g, "+").replace(/_/g, "/"); while (b.length % 4) b += "="; return Buffer.from(b, "base64"); }
function attObj(fmt) { return b64u(KAT.formats[fmt].attestationObject); }
function clientHash(fmt) { return crypto.createHash("sha256").update(b64u(KAT.formats[fmt].clientDataJSON)).digest(); }
function codeOf(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }
async function codeOfAsync(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }

// ---- minimal deterministic (canonical) CBOR encoder, for forging malformed
// attestation objects the strict pki.cbor decoder still accepts as well-formed ----
function cHead(major, n) {
  n = Number(n);
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { var b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  var b4 = Buffer.alloc(5); b4[0] = (major << 5) | 26; b4.writeUInt32BE(n >>> 0, 1); return b4;
}
function cInt(n) { return n < 0 ? cHead(1, -1 - n) : cHead(0, n); }
function cBytes(buf) { return Buffer.concat([cHead(2, buf.length), buf]); }
function cText(s) { var x = Buffer.from(s, "utf8"); return Buffer.concat([cHead(3, x.length), x]); }
function cArr(items) { return Buffer.concat([cHead(4, items.length)].concat(items)); }
function cMap(pairs) {  // canonical: entries sorted by encoded-key bytes (RFC 8949 sec. 4.2.1)
  var e = pairs.slice().sort(function (a, b) { return Buffer.compare(a[0], b[0]); });
  var out = [cHead(5, pairs.length)];
  e.forEach(function (p) { out.push(p[0], p[1]); });
  return Buffer.concat(out);
}
// A COSE_Key EC2 map (kty 2) from a chosen set of entries -- callers build the exact
// (possibly malformed) key a vector needs; `cKV(label, valueBuf)` is one entry.
function cKV(label, valueBuf) { return [cInt(label), valueBuf]; }
function coseKey(entries) { return cMap(entries); }
// authenticatorData with a chosen flag set + attestedCredentialData (RFC WebAuthn 6.1).
function buildAuthData(o) {
  o = o || {};
  var flags = (o.at === false ? 0 : 0x40) | (o.ed ? 0x80 : 0) | (o.bs ? 0x10 : 0) | (o.be ? 0x08 : 0) | (o.rfu ? 0x02 : 0) | 0x01;   // UP always
  var parts = [Buffer.concat([Buffer.alloc(32, 1), Buffer.from([flags]), Buffer.alloc(4)])];
  if (o.at !== false) {
    var credId = o.credId || Buffer.alloc(16, 3);
    var clen = Buffer.alloc(2); clen.writeUInt16BE(credId.length);
    parts.push(o.aaguid || Buffer.alloc(16, 2), clen, credId, o.coseKey);
  }
  if (o.trailing) parts.push(o.trailing);
  return Buffer.concat(parts);
}
function attObjOf(fmt, attStmtPairs, authData) {
  return cMap([[cText("fmt"), cText(fmt)], [cText("attStmt"), cMap(attStmtPairs)], [cText("authData"), cBytes(authData)]]);
}

// ---- fixtures for the ceremony / assertion vectors --------------------------------------------
var nodeCrypto = require("crypto");
function _sha256(b) { return nodeCrypto.createHash("sha256").update(b).digest(); }
function _u16(n) { var b = Buffer.alloc(2); b.writeUInt16BE(n); return b; }
function _u32(n) { var b = Buffer.alloc(4); b.writeUInt32BE(n); return b; }
function _b64url(b) { return Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"); }
// One real P-256 keypair, and the COSE_Key that names its public half -- so an assertion vector
// signs with the key the credential declares rather than asserting over a fixture nobody can check.
var _EC_KP = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
var _EC_JWK = _EC_KP.publicKey.export({ format: "jwk" });
var _EC_COSE = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)),
  cKV(-2, cBytes(Buffer.from(_EC_JWK.x, "base64url"))), cKV(-3, cBytes(Buffer.from(_EC_JWK.y, "base64url")))]);
// A bare authenticatorData, the shape an ASSERTION returns: no attestedCredentialData, so the AT
// flag is clear and the buffer is exactly the 37-byte header.
function _assertAuthData(o) {
  o = o || {};
  var flags = (o.up === false ? 0 : 0x01) | (o.uv ? 0x04 : 0) | (o.ed ? 0x80 : 0);
  return Buffer.concat([_sha256(Buffer.from(o.rpId || "example.com", "utf8")),
    Buffer.from([flags]), _u32(o.signCount === undefined ? 9 : o.signCount)]);
}
function _clientDataJson(o) {
  o = o || {};
  var doc = { type: o.type || "webauthn.get", challenge: _b64url(o.challenge || Buffer.alloc(16, 4)),
    origin: o.origin || "https://example.com" };
  if (o.crossOrigin !== undefined) doc.crossOrigin = o.crossOrigin;
  return Buffer.from(JSON.stringify(doc), "utf8");
}
function _assertSig(authData, clientDataJSON) {
  return nodeCrypto.sign("sha256", Buffer.concat([authData, _sha256(clientDataJSON)]),
    { key: _EC_KP.privateKey, dsaEncoding: "der" });
}

async function run() {
  // --- parseAttestationObject: the structural entry over strict pki.cbor ---
  var p = pki.webauthn.parseAttestationObject(attObj("packed"));
  check("parse: fmt is 'packed'", p.fmt === "packed");
  check("parse: authData rpIdHash is 32 bytes", Buffer.isBuffer(p.authData.rpIdHash) && p.authData.rpIdHash.length === 32);
  check("parse: authData flags decoded (AT set for a registration)", p.authData.flags.at === true && typeof p.authData.flags.up === "boolean");
  check("parse: signCount is a number", typeof p.authData.signCount === "number");
  check("parse: attestedCredentialData present (aaguid 16 + credentialId + COSE key)",
    Buffer.isBuffer(p.authData.aaguid) && p.authData.aaguid.length === 16 &&
    Buffer.isBuffer(p.authData.credentialId) && p.authData.credentialPublicKey && typeof p.authData.credentialPublicKey === "object");
  check("parse: authDataBytes surfaced RAW (byte-identical, for the signed message)", Buffer.isBuffer(p.authDataBytes));

  // Every KAT format parses to its own fmt id.
  check("parse: tpm fmt", pki.webauthn.parseAttestationObject(attObj("tpm")).fmt === "tpm");
  check("parse: apple fmt", pki.webauthn.parseAttestationObject(attObj("apple")).fmt === "apple");
  check("parse: fido-u2f fmt", pki.webauthn.parseAttestationObject(attObj("fido_u2f")).fmt === "fido-u2f");
  check("parse: android-key fmt", pki.webauthn.parseAttestationObject(attObj("android_key")).fmt === "android-key");

  // COSE_Key: the credentialPublicKey decodes to a usable key (kty/alg/curve).
  check("parse: EC2 COSE key surfaces kty/alg/crv/x/y", (function () {
    var k = p.authData.credentialPublicKey;
    return k.kty != null && k.alg != null && (k.crv != null || k.n != null);
  })());

  // --- verify: the packed x5c attestation signature verifies over the KAT ---
  var v = await pki.webauthn.verify(attObj("packed"), clientHash("packed"), {});
  check("verify: packed KAT verifies (verified true)", v.attestationVerified === true);
  check("#78 valid aliases attestationVerified on the webauthn verdict", v.valid === true && v.valid === v.attestationVerified);
  // The verdict ends the prototype lookup for `then` on itself, so resolving it does not hand an
  // inherited accessor the verdict as a receiver. verdict-shield.test.js drives that behavior.
  check("the webauthn verdict owns then", Object.prototype.hasOwnProperty.call(v, "then") && v.then === undefined);
  check("verify: packed reports fmt + attestation type + trust path", v.fmt === "packed" && typeof v.attestationType === "string" && Array.isArray(v.trustPath));
  check("verify: packed surfaces the aaguid + credentialPublicKey", Buffer.isBuffer(v.aaguid) && v.credentialPublicKey);

  // Every defined attestation format verifies structurally + cryptographically
  // over its real KAT: the signature (or nonce/name binding) + the public-key ==
  // credentialPublicKey checks all hold against captured authenticator output.
  for (var fmt of ["tpm", "apple", "fido_u2f", "android_key"]) {
    var res = await pki.webauthn.verify(attObj(fmt), clientHash(fmt), {});
    check("verify: " + fmt + " KAT verifies (verified true)", res.attestationVerified === true);
    check("verify: " + fmt + " reports its attestation type", typeof res.attestationType === "string" && res.attestationType.length > 0);
    check("verify: " + fmt + " surfaces a non-empty trust path", Array.isArray(res.trustPath) && res.trustPath.length >= 1);
  }
  // trustPath is in pki.path.validate order (anchor-adjacent first, leaf last): the
  // tpm x5c is [AIK(empty subject), root], so the reversed trustPath ends with the
  // empty-subject AIK leaf.
  var tpmRes = await pki.webauthn.verify(attObj("tpm"), clientHash("tpm"), {});
  check("verify: tpm trustPath is anchor->leaf ordered (leaf/AIK last)",
    tpmRes.trustPath.length === 2 && tpmRes.trustPath[tpmRes.trustPath.length - 1].subject.rdns.length === 0 && tpmRes.trustPath[0].subject.rdns.length > 0);

  // A tpm attestation signed under a fully-specified ECDSA alg (RFC 9864 ESP256 = -9) must
  // reach the certInfo.extraData digest step: -9 needs a COSE_ALG_HASH mapping, or it is
  // wrongly rejected as webauthn/unsupported-algorithm before the signature is evaluated.
  // Rebuild the tpm KAT with alg -9 (its sig/certInfo no longer correspond, so it fails at
  // extraData -- but NOT as unsupported-algorithm, which is the regression this pins).
  var tpmDec = pki.cbor.decode(attObj("tpm"));
  var _ck = function (node, key) { for (var i = 0; i < node.children.length; i++) { var k = node.children[i][0]; if (k.majorType === 3 && pki.cbor.read.textString(k) === key) return node.children[i][1]; } return null; };
  var tpmAs = _ck(tpmDec, "attStmt");
  var tpmAlg9 = attObjOf("tpm", [
    [cText("ver"), cText("2.0")],
    [cText("alg"), cInt(-9)],
    [cText("sig"), cBytes(pki.cbor.read.byteString(_ck(tpmAs, "sig")))],
    [cText("certInfo"), cBytes(pki.cbor.read.byteString(_ck(tpmAs, "certInfo")))],
    [cText("pubArea"), cBytes(pki.cbor.read.byteString(_ck(tpmAs, "pubArea")))],
    [cText("x5c"), cArr(_ck(tpmAs, "x5c").children.map(function (c) { return cBytes(pki.cbor.read.byteString(c)); }))],
  ], pki.cbor.read.byteString(_ck(tpmDec, "authData")));
  var tpmCode9 = await codeOfAsync(function () { return pki.webauthn.verify(tpmAlg9, clientHash("tpm"), {}); });
  check("verify: a fully-specified ECDSA alg (-9) in a tpm attestation reaches the extraData step (not unsupported-algorithm)",
    tpmCode9 !== "webauthn/unsupported-algorithm" && /^webauthn\//.test(tpmCode9));

  // --- W3C WebAuthn Level 3 official test vectors ---------------------------------
  // Every spec-published vector verifies to its expected format + attestation type +
  // credential-key algorithm. This is the authoritative cross-implementation oracle:
  // it proves the full ES256/ES384/ES512/RS256/Ed25519 set AND Ed448 (fully-specified
  // COSE alg -53, the only WebAuthn path to Ed448) verify end-to-end over a real signature.
  for (var sv of SPEC.pass) {
    var cdh = crypto.createHash("sha256").update(Buffer.from(sv.clientDataJSON, "hex")).digest();
    var sr = await pki.webauthn.verify(Buffer.from(sv.attestationObject, "hex"), cdh, {});
    check("spec KAT: " + sv.name + " verifies (" + sv.expect.fmt + "/" + sv.expect.attestationType + "/alg " + sv.expect.alg + ")",
      sr.attestationVerified === true && sr.fmt === sv.expect.fmt && sr.attestationType === sv.expect.attestationType &&
      sr.credentialPublicKey.alg === sv.expect.alg);
  }
  // The spec's android-key vector carries EMPTY authorization lists, so it does not
  // satisfy WebAuthn 8.4.1's origin==GENERATED / purpose==SIGN MUSTs: a structural /
  // signature vector, correctly rejected by the full verifier (fail-closed, typed).
  for (var nv of SPEC.negative) {
    check("spec KAT (negative): " + nv.name + " -> " + nv.expectCode,
      (await codeOfAsync((function (o, c) { return function () { return pki.webauthn.verify(Buffer.from(o, "hex"), Buffer.from(c, "hex").length ? crypto.createHash("sha256").update(Buffer.from(c, "hex")).digest() : Buffer.alloc(32), {}); }; })(nv.attestationObject, nv.clientDataJSON))) === nv.expectCode);
  }

  // A tampered clientDataHash breaks every format's binding (signature or nonce).
  for (var bfmt of ["tpm", "apple", "fido_u2f", "android_key"]) {
    check("verify: " + bfmt + " with a wrong clientDataHash fails closed (typed webauthn/*)",
      /^webauthn\//.test(await codeOfAsync((function (f) { return function () { return pki.webauthn.verify(attObj(f), Buffer.alloc(32), {}); }; })(bfmt))));
  }

  // --- fail-closed negatives ---
  check("verify: a wrong clientDataHash fails the signature (typed, not a raw throw)",
    /^webauthn\//.test(await codeOfAsync(function () { return pki.webauthn.verify(attObj("packed"), Buffer.alloc(32), {}); })));
  check("parse: non-CBOR bytes -> webauthn/bad-attestation-object",
    codeOf(function () { pki.webauthn.parseAttestationObject(Buffer.from("not cbor")); }) === "webauthn/bad-attestation-object");
  check("parse: a truncated authData -> typed webauthn/* error", /^webauthn\//.test(codeOf(function () {
    // a valid attestation-object map whose authData is 10 bytes (< the 37-byte minimum)
    var b = pki.asn1; // reuse for nothing; build minimal CBOR by hand
    var cbor = Buffer.concat([
      Buffer.from("a3", "hex"),                                  // map(3)
      Buffer.from("63666d74", "hex"), Buffer.from("64", "hex"), Buffer.from("none", "latin1"),   // "fmt":"none"
      Buffer.from("67617474537461746d74", "hex"), Buffer.from("a0", "hex"),                        // "attStmt":{}
      Buffer.from("6861757468446174614a", "hex"), Buffer.alloc(10),                                // "authData":bytes(10)
    ]);
    void b; pki.webauthn.parseAttestationObject(cbor);
  })));

  // --- non-map attStmt: the attestation statement MUST be a CBOR map (WebAuthn 6.5.4) ---
  // A non-map attStmt is a structural malformation of the attestation OBJECT, rejected at
  // parse -- it must NEVER reach a format verifier. A CBOR array attStmt in particular has a
  // `children` array whose entries are single nodes, not {key,value} pairs: iterating them as
  // pairs read kv[0] as undefined and threw a raw TypeError, leaking a non-PkiError.
  var nmAuthData = pki.webauthn.parseAttestationObject(attObj("packed")).authDataBytes;
  function attObjRaw(fmt, attStmtBuf, authData) {
    return cMap([[cText("fmt"), cText(fmt)], [cText("attStmt"), attStmtBuf], [cText("authData"), cBytes(authData)]]);
  }
  // Every non-map CBOR type for attStmt is rejected at parse with the structural code.
  [["array", cArr([cInt(1), cInt(2)])], ["integer", cInt(7)], ["byte string", cBytes(Buffer.alloc(3))], ["text string", cText("x")]].forEach(function (t) {
    check("parse: a " + t[0] + " attStmt -> webauthn/bad-attestation-object (not a raw throw)",
      codeOf(function () { pki.webauthn.parseAttestationObject(attObjRaw("packed", t[1], nmAuthData)); }) === "webauthn/bad-attestation-object");
  });
  // verify() runs the same structural parse first: an ARRAY attStmt (the fuzz-found crash
  // input) in EVERY format fails closed with the typed structural error, never a raw throw.
  for (var nmFmt of ["packed", "apple", "fido-u2f", "android-key", "tpm", "none"]) {
    check("verify: an array attStmt (" + nmFmt + ") fails closed as webauthn/bad-attestation-object",
      (await codeOfAsync((function (f) { return function () { return pki.webauthn.verify(attObjRaw(f, cArr([cInt(1), cInt(2)]), nmAuthData), Buffer.alloc(32), {}); }; })(nmFmt))) === "webauthn/bad-attestation-object");
  }

  // --- adversarial-audit conformance vectors (each RED on the pre-fix tree) ---
  // Real KAT material reused: the packed leaf (v3, non-CA, OU=Authenticator
  // Attestation), a CA certificate (tpm chain root, cA=true), the apple leaf
  // (OU != Authenticator Attestation), and a real registration authData.
  function x5cDer(fmt, idx) {
    var att = pki.webauthn.parseAttestationObject(attObj(fmt));
    var x5cN = null;
    for (var i = 0; i < att.attStmt.children.length; i++) { var k = att.attStmt.children[i][0]; if (k.majorType === 3 && pki.cbor.read.textString(k) === "x5c") x5cN = att.attStmt.children[i][1]; }
    return pki.cbor.read.byteString(x5cN.children[idx]);
  }
  var packedLeaf = x5cDer("packed", 0), caCert = x5cDer("tpm", 1), appleLeaf = x5cDer("apple", 0), androidLeaf = x5cDer("android_key", 0), tpmAik = x5cDer("tpm", 0);
  var realAuthData = pki.webauthn.parseAttestationObject(attObj("packed")).authDataBytes;
  var credKey = pki.webauthn.parseAttestationObject(attObj("packed")).authData.credentialPublicKey;
  var packedHash = clientHash("packed");
  function packedWith(x5cList, sig, authData) {
    return attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(sig)], [cText("x5c"), cArr(x5cList.map(cBytes))]], authData);
  }

  // §8.2.1 -- a CA certificate MUST NOT be repurposed as the packed attestation leaf.
  check("verify: packed x5c leaf that is a CA cert -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([caCert], Buffer.alloc(8), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // §8.2.1 -- the packed leaf subject OU MUST be "Authenticator Attestation".
  check("verify: packed x5c leaf missing OU=Authenticator Attestation -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([appleLeaf], Buffer.alloc(8), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // §8.2.1 -- the packed leaf MUST carry a basicConstraints extension (the android
  // leaf omits it), so an attestation leaf without one is rejected.
  check("verify: packed x5c leaf with no basicConstraints -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([androidLeaf], Buffer.alloc(8), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // An all-zeroes Ed25519 attestation-cert key MUST NOT pass statement-signature
  // verification: node/OpenSSL imports it and verifies a trivial (all-zero) signature, so a
  // packed Ed attestation could otherwise pass without the attestation private key. The OKP
  // point is validated (RFC 8032 decode + cofactor) before verify, for the CERT key too.
  var _B = pki.asn1.build;
  function _atv(o, v) { return _B.set([_B.sequence([_B.oid(pki.oid.byName(o)), _B.utf8(v)])]); }
  function _dn(cn) { return _B.sequence([_atv("countryName", "US"), _atv("organizationName", "WA Test"), _atv("organizationalUnitName", "Authenticator Attestation"), _atv("commonName", cn)]); }
  var edZeroCert = _B.sequence([
    _B.sequence([_B.explicit(0, _B.integer(2n)), _B.integer(0x1234n), _B.sequence([_B.oid(pki.oid.byName("Ed25519"))]), _dn("I"),
      _B.sequence([_B.utcTime(new Date("2024-01-01T00:00:00Z")), _B.utcTime(new Date("2030-01-01T00:00:00Z"))]), _dn("L"),
      _B.sequence([_B.sequence([_B.oid(pki.oid.byName("Ed25519"))]), _B.bitString(Buffer.alloc(32))]),
      _B.explicit(3, _B.sequence([_B.sequence([_B.oid(pki.oid.byName("basicConstraints")), _B.boolean(true), _B.octetString(_B.sequence([]))])]))]),
    _B.sequence([_B.oid(pki.oid.byName("Ed25519"))]), _B.bitString(Buffer.alloc(64)),
  ]);
  var edZeroAtt = attObjOf("packed", [[cText("alg"), cInt(-8)], [cText("sig"), cBytes(Buffer.alloc(64))], [cText("x5c"), cArr([edZeroCert].map(cBytes))]], realAuthData);
  check("verify: packed x5c with an all-zeroes Ed25519 attestation-cert key -> webauthn/bad-signature",
    (await codeOfAsync(function () { return pki.webauthn.verify(edZeroAtt, packedHash); })) === "webauthn/bad-signature");
  // WebAuthn 8.6 -- a fido-u2f credential public key MUST be alg -7 (ES256); an ESP256 (-9)
  // key, though the same P-256 curve, is not a valid fido-u2f credential.
  var u2fEsp256 = attObjOf("fido-u2f", [[cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([x5cDer("fido_u2f", 0)].map(cBytes))]],
    buildAuthData({ coseKey: coseKey([cKV(1, cInt(2)), cKV(3, cInt(-9)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]) }));
  check("verify: fido-u2f with an ESP256 (-9) credential key -> webauthn/bad-att-stmt (must be -7)",
    (await codeOfAsync(function () { return pki.webauthn.verify(u2fEsp256, Buffer.alloc(32)); })) === "webauthn/bad-att-stmt");
  // §8.2.1 -- the packed leaf subject MUST set C/O/OU/CN (the tpm AIK is v3 + non-CA
  // but has an empty subject), so a leaf missing those fields is rejected.
  check("verify: packed x5c leaf with an empty subject (no C/O/CN) -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([tpmAik], Buffer.alloc(8), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // §8.2 -- a packed attStmt carrying a field outside its canonical {alg,sig,x5c} set is rejected.
  check("verify: packed attStmt with an unexpected field -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([packedLeaf].map(cBytes))], [cText("zz"), cInt(1)]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // §8.2 -- an attStmt with a non-text-string field key is rejected (not silently skipped).
  check("verify: packed attStmt with an integer key -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cInt(5), cInt(1)], [cText("alg"), cInt(-7)], [cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([packedLeaf].map(cBytes))]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // A malformed DER ECDSA signature (constructed r/s) must fail typed, not raw-throw.
  check("verify: packed with a constructed-child ECDSA sig -> webauthn/bad-signature",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([packedLeaf], Buffer.from("3004300030 00".replace(/ /g, ""), "hex"), realAuthData), packedHash); })) === "webauthn/bad-signature");
  // §6.1 -- an AT-clear authenticatorData (no attestedCredentialData) must fail closed typed.
  check("verify: AT-clear authData -> webauthn/bad-auth-data",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("none", [], buildAuthData({ at: false })), packedHash); })) === "webauthn/bad-auth-data");
  // §6.1 -- trailing bytes after attestedCredentialData with the ED flag clear.
  check("parse: authData trailing bytes with ED clear -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], Buffer.concat([realAuthData, Buffer.from([0x00])]))); }) === "webauthn/bad-auth-data");
  // §6.1 -- Backup State (BS) set without Backup Eligibility (BE) is an invalid flag combination.
  check("parse: authData BS set without BE -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ bs: true, be: false, coseKey: coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]) }))); }) === "webauthn/bad-auth-data");
  // §6.1 -- a set reserved (RFU) flag bit is rejected.
  check("parse: authData with a reserved flag bit set -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ rfu: true, coseKey: coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]) }))); }) === "webauthn/bad-auth-data");
  // §6.1 -- the ED flag set with no (or malformed) extensions map is rejected.
  check("parse: ED flag set with no extensions map -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ ed: true, coseKey: coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]) }))); }) === "webauthn/bad-auth-data");
  // §6.5.1 / COSE sec. 7 -- the credential COSE key MUST carry alg (label 3).
  var ec2NoAlg = coseKey([cKV(1, cInt(2)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]);
  check("parse: COSE credential key missing alg (label 3) -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2NoAlg }))); }) === "webauthn/bad-cose-key");
  // §6.5.1 -- an incomplete EC2 key (alg present, y omitted) is rejected at decode.
  var ec2NoY = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x))]);
  check("parse: incomplete EC2 COSE key (no y) -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2NoY }))); }) === "webauthn/bad-cose-key");
  // §6.5.1 -- an unknown kty is rejected at decode, not surfaced as a materialess key.
  var unknownKty = coseKey([cKV(1, cInt(9)), cKV(3, cInt(-7))]);
  check("parse: unknown COSE key kty -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: unknownKty }))); }) === "webauthn/bad-cose-key");
  // §6.5.1 -- a wrong-typed COSE label (x as an integer, kty as text) is a typed
  // webauthn/bad-cose-key, not a leaked cbor/* codec fault.
  var ec2IntX = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cInt(99)), cKV(-3, cBytes(credKey.y))]);
  check("parse: EC2 key with x as an integer -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2IntX }))); }) === "webauthn/bad-cose-key");
  var ktyText = coseKey([cKV(1, cText("two")), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]);
  check("parse: COSE key with a non-integer kty -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ktyText }))); }) === "webauthn/bad-cose-key");
  // WebAuthn alg identifier / RFC 9864 -- Ed448 is the fully-specified alg -53 (OKP crv 7,
  // 57-byte x); it is the ONLY WebAuthn path to Ed448 (-8 is Ed25519 only). A real Ed448
  // point is required: the OKP on-curve + full-order check rejects a bogus 57-byte string.
  var realEd448X = Buffer.from(crypto.generateKeyPairSync("ed448").publicKey.export({ format: "jwk" }).x, "base64url");
  var ed448 = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-53)), cKV(-1, cInt(7)), cKV(-2, cBytes(realEd448X))]);
  var ed448Parsed = pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ed448 })));
  check("parse: Ed448 (fully-specified alg -53, OKP crv 7, real point) credential key accepted",
    ed448Parsed.authData.credentialPublicKey.kty === 1 && ed448Parsed.authData.credentialPublicKey.crv === 7 && ed448Parsed.authData.credentialPublicKey.alg === -53);
  // OKP ON-CURVE: an OKP credential key whose point is not a valid, full-order Edwards point
  // (e.g. the all-zeroes low-order point, which node/OpenSSL imports and would even verify a
  // trivial signature) is rejected -- RFC 8032 decode + the cofactor check.
  var okpZero25519 = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-8)), cKV(-1, cInt(6)), cKV(-2, cBytes(Buffer.alloc(32)))]);
  check("parse: all-zeroes Ed25519 OKP credential key -> webauthn/bad-cose-key (low-order point)",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: okpZero25519 }))); }) === "webauthn/bad-cose-key");
  var okpZero448 = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-53)), cKV(-1, cInt(7)), cKV(-2, cBytes(Buffer.alloc(57)))]);
  check("parse: all-zeroes Ed448 OKP credential key -> webauthn/bad-cose-key (off-curve/low-order)",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: okpZero448 }))); }) === "webauthn/bad-cose-key");
  // an OKP key whose x length does not match its curve is rejected.
  var ed448Bad = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-53)), cKV(-1, cInt(7)), cKV(-2, cBytes(Buffer.alloc(32, 7)))]);
  check("parse: OKP crv 7 with a 32-byte x -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ed448Bad }))); }) === "webauthn/bad-cose-key");
  // WebAuthn alg identifier -- alg -8 (EdDSA) MUST specify crv 6 (Ed25519); an -8 key
  // claiming crv 7 (Ed448) is a profile violation (Ed448 must use -53).
  var eddsaCrv7 = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-8)), cKV(-1, cInt(7)), cKV(-2, cBytes(Buffer.alloc(57, 7)))]);
  check("parse: alg -8 with crv 7 (Ed448) -> webauthn/bad-cose-key (must be Ed25519)",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: eddsaCrv7 }))); }) === "webauthn/bad-cose-key");
  // ON-CURVE (WebAuthn sec. alg identifier) -- an EC2 credential key whose point is not
  // on its curve is rejected: the SPKI fails to import (OpenSSL validates the point).
  var offY = Buffer.from(credKey.y); offY[10] = offY[10] ^ 0xff;
  var ec2OffCurve = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(offY))]);
  check("parse: off-curve EC2 credential key -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2OffCurve }))); }) === "webauthn/bad-cose-key");
  // COMPRESSED (WebAuthn sec. alg identifier) -- an EC2 key with a boolean (sign-bit) y is
  // the compressed point form, forbidden for WebAuthn credential keys (CBOR true = 0xf5).
  var ec2Compressed = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, Buffer.from([0xf5]))]);
  check("parse: EC2 credential key with a compressed (boolean) y -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2Compressed }))); }) === "webauthn/bad-cose-key");
  // §6.5.1 -- a credential key with an extra (non-canonical) parameter is rejected.
  var ec2Extra = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y)), cKV(4, cInt(1))]);
  check("parse: EC2 key with an extra parameter -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2Extra }))); }) === "webauthn/bad-cose-key");
  // §6.5.1 -- the COSE profile: an EC2 key declaring an EdDSA alg is inconsistent.
  var ec2WrongAlg = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-8)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]);
  check("parse: EC2 key with an EdDSA alg (profile mismatch) -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2WrongAlg }))); }) === "webauthn/bad-cose-key");
  // A malformed attStmt field (alg not an integer) is a webauthn/bad-att-stmt, not a leaked cbor/*.
  check("verify: packed attStmt alg not an integer -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cText("nope")], [cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([packedLeaf].map(cBytes))]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // §6.5.1 -- an EC2 P-256 (crv 1) key whose x/y are not 32 bytes is malformed.
  var ec2ShortX = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(Buffer.alloc(5))), cKV(-3, cBytes(credKey.y))]);
  check("parse: EC2 P-256 key with a wrong-length x -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: ec2ShortX }))); }) === "webauthn/bad-cose-key");
  // §8.3 -- a tpm certInfo with trailing bytes past the attested structure is rejected.
  check("verify: tpm certInfo with trailing bytes -> webauthn/bad-tpm", (await codeOfAsync(function () {
    var att = pki.webauthn.parseAttestationObject(attObj("tpm"));
    function fld(k) { for (var i = 0; i < att.attStmt.children.length; i++) { var kv = att.attStmt.children[i]; if (pki.cbor.read.textString(kv[0]) === k) return kv[1]; } return null; }
    var x5c = fld("x5c").children.map(function (c) { return pki.cbor.read.byteString(c); });
    var attStmt = [
      [cText("ver"), cText(pki.cbor.read.textString(fld("ver")))],
      [cText("alg"), cInt(Number(pki.cbor.read.int(fld("alg"))))],
      [cText("sig"), cBytes(pki.cbor.read.byteString(fld("sig")))],
      [cText("certInfo"), cBytes(Buffer.concat([pki.cbor.read.byteString(fld("certInfo")), Buffer.from([0x00])]))],
      [cText("pubArea"), cBytes(pki.cbor.read.byteString(fld("pubArea")))],
      [cText("x5c"), cArr(x5c.map(cBytes))],
    ];
    return pki.webauthn.verify(attObjOf("tpm", attStmt, att.authDataBytes), clientHash("tpm"));
  })) === "webauthn/bad-tpm");
  // A zero-valued ECDSA signature integer is not a positive coordinate.
  check("verify: packed with a zero ECDSA signature integer -> webauthn/bad-signature",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([packedLeaf], Buffer.from("3006020100020101", "hex"), realAuthData), packedHash); })) === "webauthn/bad-signature");
  // §8.3 -- a tpm pubArea with trailing bytes past the unique field is rejected.
  check("verify: tpm pubArea with trailing bytes -> webauthn/bad-tpm", (await codeOfAsync(function () {
    var att = pki.webauthn.parseAttestationObject(attObj("tpm"));
    function fld(k) { for (var i = 0; i < att.attStmt.children.length; i++) { var kv = att.attStmt.children[i]; if (pki.cbor.read.textString(kv[0]) === k) return kv[1]; } return null; }
    var x5c = fld("x5c").children.map(function (c) { return pki.cbor.read.byteString(c); });
    var attStmt = [
      [cText("ver"), cText(pki.cbor.read.textString(fld("ver")))],
      [cText("alg"), cInt(Number(pki.cbor.read.int(fld("alg"))))],
      [cText("sig"), cBytes(pki.cbor.read.byteString(fld("sig")))],
      [cText("certInfo"), cBytes(pki.cbor.read.byteString(fld("certInfo")))],
      [cText("pubArea"), cBytes(Buffer.concat([pki.cbor.read.byteString(fld("pubArea")), Buffer.from([0x00])]))],
      [cText("x5c"), cArr(x5c.map(cBytes))],
    ];
    return pki.webauthn.verify(attObjOf("tpm", attStmt, att.authDataBytes), clientHash("tpm"));
  })) === "webauthn/bad-tpm");
  // §8.7 -- the none format verifies with no statement (attestationType "None").
  var noneRes = await pki.webauthn.verify(attObjOf("none", [], realAuthData), packedHash);
  check("verify: none attestation verifies (attestationType None, empty trust path)",
    noneRes.attestationVerified === true && noneRes.attestationType === "None" && noneRes.trustPath.length === 0);
  // §8.7 -- a non-empty none attStmt is rejected.
  check("verify: none attestation with a non-empty attStmt -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("none", [[cText("x"), cInt(1)]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // §6.5.4 -- a none attStmt that is not a map at all (here a uint) is a structural
  // malformation of the attestation OBJECT, rejected at parse before format dispatch.
  check("verify: none attestation with a non-map attStmt -> webauthn/bad-attestation-object",
    (await codeOfAsync(function () { return pki.webauthn.verify(cMap([[cText("fmt"), cText("none")], [cText("attStmt"), cInt(5)], [cText("authData"), cBytes(realAuthData)]]), packedHash); })) === "webauthn/bad-attestation-object");
  // §6.5.4 -- an attestation object with an extra top-level key (non-canonical envelope) is rejected.
  check("parse: attestation object with an extra top-level key -> webauthn/bad-attestation-object",
    codeOf(function () { pki.webauthn.parseAttestationObject(cMap([[cText("fmt"), cText("none")], [cText("attStmt"), cMap([])], [cText("authData"), cBytes(realAuthData)], [cText("zextra"), cInt(1)]])); }) === "webauthn/bad-attestation-object");
  // A DER-negative ECDSA signature integer is not a valid coordinate.
  check("verify: packed with a negative ECDSA signature integer -> webauthn/bad-signature",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([packedLeaf], Buffer.from("3006020180020101", "hex"), realAuthData), packedHash); })) === "webauthn/bad-signature");
  // §8.6 -- fido-u2f x5c MUST contain exactly one certificate.
  check("verify: fido-u2f x5c with two certificates -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("fido-u2f", [[cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([packedLeaf, appleLeaf].map(cBytes))]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // §8.2 self-attestation -- the statement alg MUST match the credential key's alg.
  check("verify: packed self-attestation alg != credential key alg -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-35)], [cText("sig"), cBytes(Buffer.alloc(8))]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");

  // ---- entry-point + envelope edge cases (verify / parseAttestationObject) --------
  // verify: clientDataHash MUST be a 32-byte SHA-256 digest (config-time reject).
  check("verify: a clientDataHash that is not 32 bytes -> webauthn/bad-input",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObj("packed"), Buffer.alloc(31)); })) === "webauthn/bad-input");
  check("verify: a clientDataHash that is not a Buffer -> webauthn/bad-input",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObj("packed"), "not-a-buffer"); })) === "webauthn/bad-input");
  // verify: a malformed attestationObject surfaces the parse error as a rejection.
  check("verify: a non-CBOR attestationObject -> webauthn/bad-attestation-object",
    (await codeOfAsync(function () { return pki.webauthn.verify(Buffer.from("not cbor"), Buffer.alloc(32)); })) === "webauthn/bad-attestation-object");
  // verify: an unknown fmt with valid attestedCredentialData -> unsupported-format.
  check("verify: an unsupported attestation format -> webauthn/unsupported-format",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("no-such-fmt", [], realAuthData), packedHash); })) === "webauthn/unsupported-format");
  // The format name is a CBOR text string the attestation supplies, and it selects the verifier
  // to run. The verifier table answers from its own entries alone, so a format naming an
  // Object.prototype member is unsupported rather than a function the table never registered.
  for (var inherited of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__"]) {
    check("verify: an attestation format naming Object.prototype." + inherited + " is unsupported",
      (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf(inherited, [], realAuthData), packedHash); })) === "webauthn/unsupported-format");
  }
  // sec. 6.5.4 -- the attestation object MUST be a CBOR map.
  check("parse: an attestation object that is not a CBOR map -> webauthn/bad-attestation-object",
    codeOf(function () { pki.webauthn.parseAttestationObject(cInt(5)); }) === "webauthn/bad-attestation-object");
  // sec. 6.5.4 -- fmt MUST be a text string; authData MUST be a byte string.
  check("parse: attestation object fmt that is not a text string -> webauthn/bad-attestation-object",
    codeOf(function () { pki.webauthn.parseAttestationObject(cMap([[cText("fmt"), cInt(5)], [cText("attStmt"), cMap([])], [cText("authData"), cBytes(realAuthData)]])); }) === "webauthn/bad-attestation-object");
  check("parse: attestation object authData that is not a byte string -> webauthn/bad-attestation-object",
    codeOf(function () { pki.webauthn.parseAttestationObject(cMap([[cText("fmt"), cText("none")], [cText("attStmt"), cMap([])], [cText("authData"), cInt(5)]])); }) === "webauthn/bad-attestation-object");

  // ---- authenticatorData bounded reader (WebAuthn sec. 6.1) ----------------------
  // AT flag set but the buffer ends before the aaguid + credentialId length.
  check("parse: AT-set authData truncated before the credentialId length -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], Buffer.concat([Buffer.alloc(32, 1), Buffer.from([0x41]), Buffer.alloc(4)]))); }) === "webauthn/bad-auth-data");
  // credentialIdLength MUST be 1..1023 (a zero length is rejected).
  check("parse: attestedCredentialData with a zero credentialId length -> webauthn/bad-credential-id",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], Buffer.concat([Buffer.alloc(32, 1), Buffer.from([0x41]), Buffer.alloc(4), Buffer.alloc(16, 2), Buffer.from([0, 0])]))); }) === "webauthn/bad-credential-id");
  // a credentialId length that runs past the end of authenticatorData.
  var _clen100 = Buffer.alloc(2); _clen100.writeUInt16BE(100);
  check("parse: credentialId length overruns authenticatorData -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], Buffer.concat([Buffer.alloc(32, 1), Buffer.from([0x41]), Buffer.alloc(4), Buffer.alloc(16, 2), _clen100, Buffer.alloc(3)]))); }) === "webauthn/bad-auth-data");
  // the credentialPublicKey slice is not well-formed CBOR.
  check("parse: a malformed COSE credential public key -> webauthn/bad-cose-key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: Buffer.from([0x9f]) }))); }) === "webauthn/bad-cose-key");
  // with the ED flag set the extensions remainder MUST be a single CBOR map (not a uint).
  var _validEc2 = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]);
  check("parse: ED flag set with a non-map extensions item -> webauthn/bad-auth-data",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ ed: true, coseKey: _validEc2, trailing: Buffer.from([0x05]) }))); }) === "webauthn/bad-auth-data");

  // ---- attStmt shape + x5c reader --------------------------------------------------
  function packedAlg(alg, sig, x5cList) { return attObjOf("packed", [[cText("alg"), cInt(alg)], [cText("sig"), cBytes(sig)], [cText("x5c"), cArr(x5cList.map(cBytes))]], realAuthData); }
  // an attStmt that is not a CBOR map is a structural malformation of the attestation
  // OBJECT, rejected at parse before format dispatch, not silently.
  check("verify: packed attStmt that is not a CBOR map -> webauthn/bad-attestation-object",
    (await codeOfAsync(function () { return pki.webauthn.verify(cMap([[cText("fmt"), cText("packed")], [cText("attStmt"), cInt(5)], [cText("authData"), cBytes(realAuthData)]]), packedHash); })) === "webauthn/bad-attestation-object");
  // x5c MUST be a non-empty array of byte-string certificates.
  check("verify: packed x5c that is an empty array -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([])]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  check("verify: packed x5c entry that is not a byte string -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(Buffer.alloc(8))], [cText("x5c"), cArr([cInt(5)])]], realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  check("verify: packed x5c entry that is not a well-formed certificate -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedWith([Buffer.from([1, 2, 3])], Buffer.alloc(8), realAuthData), packedHash); })) === "webauthn/bad-att-stmt");
  // an alg outside the COSE registry is refused before any signature is evaluated.
  check("verify: an unsupported COSE algorithm in a packed x5c statement -> webauthn/unsupported-algorithm",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedAlg(-999, Buffer.alloc(8), [packedLeaf]), packedHash); })) === "webauthn/unsupported-algorithm");
  // alg -8 (EdDSA) with a non-EdDSA (EC) leaf key: the SPKI curve OID is not an OKP curve.
  check("verify: packed alg -8 with a non-EdDSA (EC) x5c leaf -> webauthn/unsupported-algorithm",
    (await codeOfAsync(function () { return pki.webauthn.verify(packedAlg(-8, Buffer.alloc(64), [packedLeaf]), packedHash); })) === "webauthn/unsupported-algorithm");
  // packed self-attestation whose signature does not verify under the credential key.
  check("verify: packed self-attestation with a non-verifying signature -> webauthn/verify-failed",
    (await codeOfAsync(function () { return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(_B.sequence([_B.integer(1n), _B.integer(1n)]))]], realAuthData), packedHash); })) === "webauthn/verify-failed");
  // That refusal lives in a promise continuation, and `then` is read off the promise at the call. A
  // replacement settling the chain without running the callback skips the `if (!ok) throw` and the
  // statement verifies with a signature nothing checked. The replacement is narrowed to that one
  // callback by a phrase only it carries; applied to every continuation it breaks an earlier step and
  // never reaches this one. `consulted` must read false: the route no longer goes through the
  // prototype. The sibling formats share the verb, so one route proves the capture for all of them.
  var realThen = Object.getOwnPropertyDescriptor(Promise.prototype, "then");
  var selfAttCode, thenConsulted = false;
  try {
    Object.defineProperty(Promise.prototype, "then", {
      value: function (onOk, onFail) {
        if (typeof onOk === "function" && String(onOk).indexOf("packed self-attestation signature") !== -1) {
          thenConsulted = true;
          return realThen.value.call(Promise.resolve(true), onOk);
        }
        return realThen.value.call(this, onOk, onFail);
      },
      writable: true, configurable: true,
    });
    selfAttCode = await codeOfAsync(function () {
      return pki.webauthn.verify(attObjOf("packed", [[cText("alg"), cInt(-7)], [cText("sig"), cBytes(_B.sequence([_B.integer(1n), _B.integer(1n)]))]], realAuthData), packedHash);
    });
  } finally {
    Object.defineProperty(Promise.prototype, "then", realThen);
  }
  check("verify: a replaced promise continuation cannot carry a non-verifying signature past the refusal (" +
    selfAttCode + ", consulted=" + thenConsulted + ")",
  selfAttCode === "webauthn/verify-failed" && thenConsulted === false);

  // ---- tpm statement (WebAuthn 8.3) -----------------------------------------------
  // Rebuild the real tpm KAT with a single overridden field (ver / alg / sig).
  function tpmField(k) { var att = pki.webauthn.parseAttestationObject(attObj("tpm")); for (var i = 0; i < att.attStmt.children.length; i++) { var kv = att.attStmt.children[i]; if (pki.cbor.read.textString(kv[0]) === k) return kv[1]; } return null; }
  function tpmRebuild(over) {
    over = over || {};
    var att = pki.webauthn.parseAttestationObject(attObj("tpm"));
    var x5c = tpmField("x5c").children.map(function (c) { return pki.cbor.read.byteString(c); });
    return attObjOf("tpm", [
      [cText("ver"), cText(over.ver != null ? over.ver : "2.0")],
      [cText("alg"), cInt(over.alg != null ? over.alg : Number(pki.cbor.read.int(tpmField("alg"))))],
      [cText("sig"), cBytes(over.sig != null ? over.sig : pki.cbor.read.byteString(tpmField("sig")))],
      [cText("certInfo"), cBytes(pki.cbor.read.byteString(tpmField("certInfo")))],
      [cText("pubArea"), cBytes(pki.cbor.read.byteString(tpmField("pubArea")))],
      [cText("x5c"), cArr(x5c.map(cBytes))],
    ], att.authDataBytes);
  }
  // tpm 'ver' MUST be "2.0".
  check("verify: tpm attestation with ver != 2.0 -> webauthn/bad-att-stmt",
    (await codeOfAsync(function () { return pki.webauthn.verify(tpmRebuild({ ver: "1.0" }), clientHash("tpm")); })) === "webauthn/bad-att-stmt");
  // a TPM AIK never signs with EdDSA: alg -8 has no certInfo.extraData hash mapping, so
  // the extraData step refuses it as unsupported-algorithm (fail-closed, before the sig).
  check("verify: tpm attestation under an EdDSA alg (-8, no TPM hash) -> webauthn/unsupported-algorithm",
    (await codeOfAsync(function () { return pki.webauthn.verify(tpmRebuild({ alg: -8 }), clientHash("tpm")); })) === "webauthn/unsupported-algorithm");
  // the extraData + Name bindings still hold (real certInfo/pubArea) but the AIK signature
  // is replaced with zeroes: the statement fails at the signature, a false verdict.
  check("verify: tpm attestation with a non-verifying certInfo signature -> webauthn/verify-failed",
    (await codeOfAsync(function () { return pki.webauthn.verify(tpmRebuild({ sig: Buffer.alloc(pki.cbor.read.byteString(tpmField("sig")).length, 0) }), clientHash("tpm")); })) === "webauthn/verify-failed");

  // ---- apple statement: extension decode + certificate-key == credential-key -------
  // A v3 leaf carrying (or omitting) the apple anonymous-attestation extension. The nonce
  // is embedded correctly so the flow reaches the certificate-key comparison; the SPKI is
  // varied to drive each key-mismatch arm (WebAuthn 8.8 item 30).
  var _oidName = pki.oid.byName;
  function ecSpki(algInner, pt) { return _B.sequence([algInner, _B.bitString(pt)]); }
  function ecP256Spki(pt) { return ecSpki(_B.sequence([_B.oid(_oidName("ecPublicKey")), _B.oid(_oidName("prime256v1"))]), pt); }
  function appleCert(spkiNode, extValue) {
    var tail = extValue == null ? [] : [_B.explicit(3, _B.sequence([_B.sequence([_B.oid(_oidName("appleAnonymousAttestation")), _B.octetString(extValue)])]))];
    return _B.sequence([
      _B.sequence([_B.explicit(0, _B.integer(2n)), _B.integer(0x1234n), _B.sequence([_B.oid(_oidName("ecdsaWithSHA256"))]), _dn("I"),
        _B.sequence([_B.utcTime(new Date("2024-01-01T00:00:00Z")), _B.utcTime(new Date("2030-01-01T00:00:00Z"))]), _dn("L"),
        spkiNode].concat(tail)),
      _B.sequence([_B.oid(_oidName("ecdsaWithSHA256"))]), _B.bitString(Buffer.alloc(64))]);
  }
  function appleAtt(cert, authData) { return attObjOf("apple", [[cText("x5c"), cArr([cert].map(cBytes))]], authData); }
  function nonceExtFor(authData, cdh) { return _B.sequence([_B.explicit(1, _B.octetString(crypto.createHash("sha256").update(Buffer.concat([authData, cdh])).digest()))]); }
  var appleNonceExt = nonceExtFor(realAuthData, packedHash);
  var goodEcPoint = Buffer.concat([Buffer.from([0x04]), credKey.x, credKey.y]);
  // no anonymous-attestation extension (present-but-wrong leaf vs a no-extension leaf).
  check("verify: apple leaf missing the anonymous-attestation extension -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(packedLeaf, realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  check("verify: apple v3 leaf with no extensions -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint), null), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // That refusal rests on the extension SELECTION coming back empty, and index 0 of an empty array is
  // not absence: it reads through to `Array.prototype[0]`. A value installed there answers for an
  // extension the certificate does not carry, and the nonce the attestation is then compared against
  // was never in the signed certificate. The selection is only indexed once it holds something.
  var protoZeroCode;
  try {
    // A WELL-FORMED extension carrying the nonce this ceremony's authData and clientDataHash do hash
    // to, so the probe reaches the acceptance rather than stopping at a decode refusal: the injected
    // value has to be the one the check would have compared equal.
    Array.prototype[0] = { critical: false, oid: _oidName("appleAnonymousAttestation"),
      value: nonceExtFor(realAuthData, packedHash) };
    protoZeroCode = await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint), null), realAuthData), packedHash);
    });
  } finally {
    delete Array.prototype[0];
  }
  check("verify: an inherited array index cannot supply an extension the leaf does not carry",
    protoZeroCode === "webauthn/bad-att-cert");
  // A captured `filter` would not be enough either: it builds its result through ArraySpeciesCreate,
  // which reads a constructor off the receiver, and a species returning `{ length: 0 }` takes the
  // match as property 0 while the length stays zero, so a present extension reads ABSENT and the
  // hostname check falls back to the common name. The selection is an index loop for that reason.
  // The property is pinned on the primitive in guard-intrinsic.test.js rather than end to end,
  // because a global species replacement also breaks the modules on this path that still use a
  // species-backed selection, so an end-to-end probe measures one of those refusals instead.
  // the anonymous-attestation extension value must decode to SEQUENCE {[1] OCTET STRING}.
  check("verify: apple attestation extension that is not decodable -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint), Buffer.from([0x01])), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  check("verify: apple attestation extension not SEQUENCE {[1] ...} -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint), _B.sequence([_B.integer(1n)])), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  check("verify: apple attestation nonce that is not an OCTET STRING -> webauthn/bad-att-cert",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint), _B.sequence([_B.explicit(1, _B.integer(1n))])), realAuthData), packedHash); })) === "webauthn/bad-att-cert");
  // AppleAnonymousAttestation ::= SEQUENCE { nonce [1] EXPLICIT OCTET STRING } is a
  // one-field SEQUENCE wrapping exactly one value. Reading the first child and ignoring
  // the rest accepts a certificate carrying a second, unchecked value beside the nonce --
  // and the whole point of this extension is that its content is what the attestation
  // binds to. Arity is part of the declared shape, so it is enforced rather than skipped.
  var realNonce = crypto.createHash("sha256").update(Buffer.concat([realAuthData, packedHash])).digest();
  check("verify: apple extension with a trailing field beside the nonce is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint),
        _B.sequence([_B.explicit(1, _B.octetString(realNonce)), _B.integer(7n)])), realAuthData), packedHash);
    })) === "webauthn/bad-att-cert");
  check("verify: apple extension whose [1] wrapper holds a second value is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint),
        _B.sequence([_B.contextConstructed(1, Buffer.concat([_B.octetString(realNonce), _B.octetString(Buffer.alloc(4))]))])), realAuthData), packedHash);
    })) === "webauthn/bad-att-cert");
  check("verify: apple extension whose outer value is not a universal SEQUENCE is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(goodEcPoint),
        _B.set([_B.explicit(1, _B.octetString(realNonce))])), realAuthData), packedHash);
    })) === "webauthn/bad-att-cert");
  // the certificate EC key must equal the credential key: curve params present + valid,
  // the declared curve equal, the point uncompressed, and X/Y equal (WebAuthn 8.8 item 30).
  check("verify: apple leaf EC key with no named-curve parameters -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecSpki(_B.sequence([_B.oid(_oidName("ecPublicKey"))]), goodEcPoint), appleNonceExt), realAuthData), packedHash); })) === "webauthn/key-mismatch");
  check("verify: apple leaf EC key whose curve parameters are not an OID -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecSpki(_B.sequence([_B.oid(_oidName("ecPublicKey")), _B.integer(5n)]), goodEcPoint), appleNonceExt), realAuthData), packedHash); })) === "webauthn/key-mismatch");
  check("verify: apple leaf EC key on a different curve than the credential key -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecSpki(_B.sequence([_B.oid(_oidName("ecPublicKey")), _B.oid(_oidName("secp384r1"))]), goodEcPoint), appleNonceExt), realAuthData), packedHash); })) === "webauthn/key-mismatch");
  check("verify: apple leaf EC key that is not an uncompressed point -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(Buffer.concat([Buffer.from([0x02]), credKey.x])), appleNonceExt), realAuthData), packedHash); })) === "webauthn/key-mismatch");
  // The certificate's key ALGORITHM is part of the comparison, for every key type. An X25519
  // key-agreement key and an Ed25519 signing key are both 32 raw bytes, so on the Edwards curves
  // the material alone cannot tell them apart -- and apple is the format where this comparison IS
  // the binding, there being no attestation signature to fail afterwards. A leaf whose SPKI
  // declares X25519 over the credential key's own bytes is a different kind of key and is refused.
  var edX = Buffer.from(crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x, "base64url");
  var edCose = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-8)), cKV(-1, cInt(6)), cKV(-2, cBytes(edX))]);
  var edAuthData = buildAuthData({ coseKey: edCose });
  function okpSpki(algName, pt) { return _B.sequence([_B.sequence([_B.oid(_oidName(algName))]), _B.bitString(pt)]); }
  check("verify: an apple leaf whose Ed25519 key equals the credential key verifies",
    (await pki.webauthn.verify(appleAtt(appleCert(okpSpki("Ed25519", edX), nonceExtFor(edAuthData, packedHash)), edAuthData), packedHash)).attestationVerified === true);
  check("verify: ...but the same bytes declared X25519 are a different kind of key -> webauthn/key-mismatch",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(okpSpki("X25519", edX), nonceExtFor(edAuthData, packedHash)), edAuthData), packedHash);
    })) === "webauthn/key-mismatch");
  // The same rule on the EC2 branch, which had only asked about the curve: a certificate declaring
  // a key of an entirely different type over the credential point is refused before the
  // coordinates are read at all.
  check("verify: an apple leaf declaring a different key type over the credential point -> webauthn/key-mismatch",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(appleAtt(appleCert(okpSpki("Ed25519", goodEcPoint), appleNonceExt), realAuthData), packedHash);
    })) === "webauthn/key-mismatch");
  check("verify: apple leaf EC coordinates differ from the credential key -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(ecP256Spki(Buffer.concat([Buffer.from([0x04]), Buffer.alloc(32, 7), Buffer.alloc(32, 8)])), appleNonceExt), realAuthData), packedHash); })) === "webauthn/key-mismatch");
  // The certificate-key == credential-key comparison also covers RSA credential keys: an
  // apple leaf whose RSA SPKI equals the RSA credential key verifies; a different modulus
  // is a key-mismatch. (Forge the nonce for the RSA authData so the flow reaches item 30.)
  var _rsa1 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var _rsa1Jwk = _rsa1.publicKey.export({ format: "jwk" });
  var rsaCose = coseKey([cKV(1, cInt(3)), cKV(3, cInt(-257)), cKV(-1, cBytes(Buffer.from(_rsa1Jwk.n, "base64url"))), cKV(-2, cBytes(Buffer.from(_rsa1Jwk.e, "base64url")))]);

  // RSASSA-PSS at all three strengths. PS256 alone left PS384/PS512 refused at PARSE time on keys
  // that are perfectly well-formed -- the same bytes accepted under -37 -- so a relying party
  // holding credential rows written by another implementation had some it simply could not check,
  // and the refusal blamed the key rather than the algorithm.
  [-37, -38, -39].forEach(function (psAlg) {
    var psCose = coseKey([cKV(1, cInt(3)), cKV(3, cInt(psAlg)),
      cKV(-1, cBytes(Buffer.from(_rsa1Jwk.n, "base64url"))), cKV(-2, cBytes(Buffer.from(_rsa1Jwk.e, "base64url")))]);
    var parsedPs = pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: psCose })));
    check("parse: RSASSA-PSS alg " + psAlg + " is accepted, not refused as a malformed key",
      parsedPs.authData.credentialPublicKey.alg === psAlg && parsedPs.authData.credentialPublicKey.kty === 3);
  });
  // The REGISTRATION verdict hands back everything the caller must keep. Extension outputs arrive
  // at registration and nowhere else -- credProtect decides whether the credential is
  // user-verification-required for the rest of its life, credProps.rk whether it is discoverable
  // -- and `verifyAssertion` already returns both `extensions` and `rpIdHash`, so a registration
  // verdict that returned less made the two halves of one lifecycle disagree, and sent the caller
  // back to re-parse bytes this call had already decoded.
  var extMap = cMap([[cText("credProtect"), cInt(3)]]);   // extension keys are text, not COSE labels
  var extAuthData = Buffer.concat([buildAuthData({ ed: true, coseKey: _EC_COSE }), extMap]);
  var extReg = await pki.webauthn.verify(attObjOf("none", [], extAuthData), Buffer.alloc(32, 9), {});
  check("verify: the registration verdict carries the authenticator extension outputs",
    Buffer.isBuffer(extReg.extensions) && extReg.extensions.length === extMap.length &&
    extReg.extensions.equals(extMap));
  check("verify: ...and the RP ID hash, which a multi-tenant caller compares itself",
    Buffer.isBuffer(extReg.rpIdHash) && extReg.rpIdHash.length === 32);
  check("verify: a registration with no extensions reports none rather than omitting the field",
    (await pki.webauthn.verify(attObjOf("none", [], buildAuthData({ coseKey: _EC_COSE })), Buffer.alloc(32, 9), {})).extensions === null);

  // Both of verify's byte arguments accept the same forms. crypto.subtle.digest returns an
  // ArrayBuffer, so the natural way to produce a clientDataHash was refused while the attestation
  // object beside it took that form happily.
  var noneObj = attObjOf("none", [], buildAuthData({ coseKey: _EC_COSE }));
  function toAb(buf) { var u = new Uint8Array(buf.length); u.set(buf); return u.buffer; }
  check("verify: the attestation object and the clientDataHash both accept an ArrayBuffer",
    (await pki.webauthn.verify(toAb(noneObj), toAb(Buffer.alloc(32, 9)), {})).attestationVerified === true);
  check("verify: ...and both accept a DataView",
    (await pki.webauthn.verify(new DataView(toAb(noneObj)), new DataView(toAb(Buffer.alloc(32, 9))), {})).attestationVerified === true);
  check("verify: a clientDataHash of the wrong length is refused whatever form it arrived in",
    (await codeOfAsync(function () { return pki.webauthn.verify(noneObj, toAb(Buffer.alloc(31, 9)), {}); })) === "webauthn/bad-input");
  check("verify: an attestation object that is not bytes is refused by name",
    (await codeOfAsync(function () { return pki.webauthn.verify("not bytes", Buffer.alloc(32, 9), {}); })) === "webauthn/bad-input");

  // Registration can be handed the clientDataJSON, not only its digest. The ceremony-type rule is
  // the one this module calls non-negotiable -- which ceremony a response belongs to is fixed by
  // the specification, not chosen by a caller -- and without this door registration had no way to
  // apply it: the digest is opaque, so a login response replayed into a registration was a
  // comparison the caller was left to make against a value the attestation never bound.
  function cdJson(o) { return Buffer.from(JSON.stringify(o), "utf8"); }
  var regChallenge = Buffer.from([1, 2, 3, 4]);
  var createJson = cdJson({ type: "webauthn.create", challenge: "AQIDBA", origin: "https://example.com" });
  var getJson = cdJson({ type: "webauthn.get", challenge: "AQIDBA", origin: "https://example.com" });
  var regObj = attObjOf("none", [], buildAuthData({ coseKey: _EC_COSE }));
  function hashOf(b) { return crypto.createHash("sha256").update(b).digest(); }
  var reg = await pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedChallenge: regChallenge, expectedOrigin: "https://example.com" });
  check("verify: a registration takes the clientDataJSON and reports what it checked",
    reg.attestationVerified === true && reg.clientData.checked.type === true &&
    reg.clientData.checked.challenge === true && reg.clientData.checked.origin === true);
  check("verify: the ceremony type is checked whenever the JSON is supplied, unasked",
    (await codeOfAsync(function () { return pki.webauthn.verify(regObj, { clientDataJSON: getJson }); })) === "webauthn/client-data-mismatch");
  check("verify: a challenge the ceremony did not issue is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedChallenge: Buffer.from([9, 9, 9, 9]) });
    })) === "webauthn/client-data-mismatch");
  check("verify: an origin this relying party does not accept is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedOrigin: "https://example.com.attacker.tld" });
    })) === "webauthn/client-data-mismatch");
  // An allow-list the caller left EMPTY must admit nothing. A sparse array answers from the prototype
  // at the index it has a hole at, and a universal test over it skips the hole, so a one-element list
  // with no origin of its own passed the door and then matched an origin installed on
  // `Array.prototype`, with the origin reported as checked. The same holds for the top-origin list.
  var realIndexZero = Object.getOwnPropertyDescriptor(Array.prototype, "0");
  var sparseOriginCode, sparseTopCode;
  try {
    Array.prototype[0] = "https://example.com";
    sparseOriginCode = await codeOfAsync(function () {
      return pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedOrigin: new Array(1) });
    });
    sparseTopCode = await codeOfAsync(function () {
      return pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedTopOrigin: new Array(1) });
    });
  } finally {
    if (realIndexZero) Object.defineProperty(Array.prototype, "0", realIndexZero);
    else delete Array.prototype[0];
  }
  check("verify: a sparse expectedOrigin admits nothing, whatever sits on the array prototype (" +
    sparseOriginCode + ")", sparseOriginCode === "webauthn/bad-input");
  check("verify: and a sparse expectedTopOrigin is refused the same way (" + sparseTopCode + ")",
    sparseTopCode === "webauthn/bad-input");
  // The digest computed from the JSON is the one the attestation is bound to, so the two doors
  // agree on the same ceremony.
  check("verify: the digest form of the same clientData reaches the same verdict",
    (await pki.webauthn.verify(regObj, hashOf(createJson), {})).attestationVerified === true);
  check("verify: a verdict from the digest form says nothing was read, rather than implying it passed",
    (await pki.webauthn.verify(regObj, hashOf(createJson), {})).clientData === null);
  // Exactly one of the two, neither inferred from the other's absence.
  check("verify: supplying both the JSON and the digest is a config-time fault",
    (await codeOfAsync(function () { return pki.webauthn.verify(regObj, hashOf(createJson), { clientDataJSON: createJson }); })) === "webauthn/bad-input");
  check("verify: supplying neither is a config-time fault",
    (await codeOfAsync(function () { return pki.webauthn.verify(regObj, {}); })) === "webauthn/bad-input");
  check("verify: an expectation with only the digest is refused rather than left uncompared",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(regObj, hashOf(createJson), { expectedOrigin: "https://example.com" });
    })) === "webauthn/bad-input");
  check("verify: the framing expectation reaches registration too",
    (await pki.webauthn.verify(regObj, { clientDataJSON: createJson, expectedTopOrigin: null })).clientData.checked.topOrigin === true);

  // The value CHECKED must be the value USED. Every option is read once, into a copy, and every
  // gate below decides on that copy -- so a field that answers differently on a second read cannot
  // pass a check and then be acted on as something else. An accessor is the sharp version of a
  // problem any caller-owned object has, and the fix is the same one this verb already applied to
  // its byte inputs: take it once.
  function readsTwice(first, second) {
    var n = 0;
    var o = {};
    Object.defineProperty(o, "requireCtsProfileMatch", { enumerable: true, get: function () { return ++n === 1 ? first : second; } });
    o.clientDataJSON = createJson;
    return o;
  }
  check("verify: a demand that reads true once cannot be withdrawn on a second read",
    (await codeOfAsync(function () { return pki.webauthn.verify(regObj, readsTwice(true, false)); })) === "webauthn/safetynet-cts-profile");
  var jsonTwice = {};
  var jsonReads = 0;
  Object.defineProperty(jsonTwice, "clientDataJSON", {
    enumerable: true,
    get: function () { return ++jsonReads === 1 ? createJson : getJson; },
  });
  var swapped = await pki.webauthn.verify(regObj, jsonTwice);
  check("verify: the clientData that was checked is the clientData that was hashed",
    swapped.clientData.type === "webauthn.create" &&
    swapped.clientData.checked.type === true);

  // RSA credential-key MATERIAL is checked, not merely present. EC2 keys have their coordinate
  // lengths pinned to the curve and the point validated on it; OKP keys have an exact length. RSA
  // had neither, so a 1-byte modulus and an exponent of 1 were both accepted as conformant
  // credential public keys -- and both reach the WebCrypto import, so they reach real signature
  // verification. e=1 makes RSA the identity function: the "signature" is the message.
  function rsaCoseKey(n, e) {
    return coseKey([cKV(1, cInt(3)), cKV(3, cInt(-257)), cKV(-1, cBytes(n)), cKV(-2, cBytes(e))]);
  }
  function rsaCode(n, e) {
    return codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: rsaCoseKey(n, e) }))); });
  }
  var E65537 = Buffer.from([0x01, 0x00, 0x01]);
  var N2048 = Buffer.concat([Buffer.from([0xc0]), Buffer.alloc(255, 0xff)]);
  check("parse: an RSA credential key below the 2048-bit floor is refused",
    rsaCode(Buffer.from([0xff]), E65537) === "webauthn/bad-cose-key");
  // verifyAssertion takes the stored key as COSE BYTES or as the object pki.webauthn.verify
  // returned. The bytes went through every check here and the object went through none, so one
  // stored credential was refused in one form and imported for signature verification in the other
  // -- and which form a relying party stores is a question about their datastore, not about how
  // carefully their credential is checked. Both forms now end at the same rules about the KEY.
  async function assertObjCode(key) {
    try {
      await pki.webauthn.verifyAssertion({
        credentialPublicKey: key, authenticatorData: Buffer.alloc(37), signature: Buffer.alloc(64),
        clientDataHash: Buffer.alloc(32),
      });
      return "NO-THROW";
    } catch (e) { return e && e.code; }
  }
  check("assert: an RSA credential key OBJECT below the floor is refused, as its bytes are",
    (await assertObjCode({ kty: 3, alg: -257, n: Buffer.from([0xff]), e: E65537 })) === "webauthn/bad-cose-key");
  check("assert: an exponent of 1 in the OBJECT form is refused too",
    (await assertObjCode({ kty: 3, alg: -257, n: N2048, e: Buffer.from([0x01]) })) === "webauthn/bad-cose-key");
  check("assert: an EC2 object whose x/y do not match its curve is refused",
    (await assertObjCode({ kty: 2, alg: -7, crv: 1, x: Buffer.alloc(4), y: Buffer.alloc(4) })) === "webauthn/bad-cose-key");
  check("assert: an OKP object with a wrong-length x is refused",
    (await assertObjCode({ kty: 1, alg: -8, crv: 6, x: Buffer.alloc(4) })) === "webauthn/bad-cose-key");
  // kty and alg come straight off a caller-supplied object here, so their type is checked before
  // anything converts them: a Symbol or a missing field must be this module's typed error, not the
  // raw TypeError a conversion would throw.
  check("assert: an object with no kty is a typed fault, not a raw TypeError",
    (await assertObjCode({})) === "webauthn/bad-cose-key");
  check("assert: a non-integer kty is a typed fault",
    (await assertObjCode({ kty: Symbol("x"), alg: -7 })) === "webauthn/bad-cose-key");
  check("assert: a non-integer alg is a typed fault",
    (await assertObjCode({ kty: 2, alg: "ES256", crv: 1, x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  // The VALUE, not only the type: a fractional or non-finite number is a number, and BigInt()
  // refuses it with a raw RangeError. "It is a number" was the wrong question.
  check("assert: a fractional kty is a typed fault, not a raw RangeError",
    (await assertObjCode({ kty: 2.5, alg: -7 })) === "webauthn/bad-cose-key");
  check("assert: a non-finite kty likewise", (await assertObjCode({ kty: Infinity, alg: -7 })) === "webauthn/bad-cose-key");
  check("assert: a fractional alg likewise",
    (await assertObjCode({ kty: 2, alg: -7.5, crv: 1, x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  // EVERY integer label, not the two the dispatch needs first: crv indexes a lookup table, and a
  // Symbol thrown at a property read is the same raw fault as one thrown at a conversion.
  check("assert: a Symbol crv on an EC2 key is a typed fault",
    (await assertObjCode({ kty: 2, alg: -7, crv: Symbol("x"), x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  check("assert: a Symbol crv on an OKP key is a typed fault",
    (await assertObjCode({ kty: 1, alg: -8, crv: Symbol("x"), x: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  check("assert: a fractional crv is a typed fault",
    (await assertObjCode({ kty: 2, alg: -7, crv: 1.5, x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  // A caller-supplied object can define an ACCESSOR on any of these. One that throws turns the
  // validation into a raw fault; one that answers differently on successive reads makes the field
  // that was checked and the field that is used two different values. Each is read exactly once.
  var trapFields = ["kty", "alg", "crv", "x", "y", "n", "e"];
  for (var tf = 0; tf < trapFields.length; tf++) {
    var trapKey = { kty: 2, alg: -7, crv: 1, x: Buffer.alloc(32), y: Buffer.alloc(32) };
    Object.defineProperty(trapKey, trapFields[tf], { enumerable: true, get: function () { throw new RangeError("raw"); } });
    check("assert: a throwing accessor on " + trapFields[tf] + " is a typed fault",
      (await assertObjCode(trapKey)) === "webauthn/bad-cose-key");
  }
  // A label may arrive as a Number or a BigInt -- a CBOR reader hands out BigInt, a hand-built
  // object is likelier to hold Number -- and every comparison below is against a Number-keyed
  // table. Accepting both at the gate and comparing only one would make the verdict depend on how
  // the caller happened to spell the value.
  check("assert: a BigInt-labeled key is judged the same as a Number-labeled one",
    (await assertObjCode({ kty: 3n, alg: -257n, n: Buffer.from([0xff]), e: E65537 })) === "webauthn/bad-cose-key");
  check("assert: ...including on the profile comparison, not only the modulus rule",
    (await assertObjCode({ kty: 2n, alg: -257n, crv: 1n, x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  // A BigInt is bounded too: an unbounded one IS an integer, converts to Infinity, and throws a raw
  // RangeError at the next conversion -- the same defeat as a fractional number by another route.
  check("assert: a BigInt label too large to carry is a typed fault",
    (await assertObjCode({ kty: 10n ** 1000n, alg: -7 })) === "webauthn/bad-cose-key");
  check("assert: ...and a hugely negative one likewise",
    (await assertObjCode({ kty: 2, alg: -(10n ** 1000n), crv: 1, x: Buffer.alloc(32), y: Buffer.alloc(32) })) === "webauthn/bad-cose-key");
  // A field that answers differently each time cannot be checked as one value and used as another.
  var shiftyKey = { kty: 2, alg: -7, crv: 1, y: Buffer.alloc(32) };
  Object.defineProperty(shiftyKey, "x", { enumerable: true, get: (function () { var n = 0; return function () { return (n++ === 0) ? Buffer.alloc(32) : Buffer.alloc(4); }; })() });
  check("assert: a field read twice cannot answer twice",
    ["webauthn/bad-cose-key", "webauthn/bad-signature"].indexOf(await assertObjCode(shiftyKey)) !== -1);
  check("parse: ...and one a byte short of the floor likewise",
    rsaCode(Buffer.alloc(255, 0xff), E65537) === "webauthn/bad-cose-key");
  check("parse: an RSA exponent of 1 is refused -- it makes RSA the identity function",
    rsaCode(N2048, Buffer.from([0x01])) === "webauthn/bad-cose-key");
  check("parse: an even RSA exponent is refused", rsaCode(N2048, Buffer.from([0x04])) === "webauthn/bad-cose-key");
  check("parse: a non-minimally-encoded modulus (leading zero) is refused",
    rsaCode(Buffer.concat([Buffer.from([0x00]), N2048]), E65537) === "webauthn/bad-cose-key");
  // Minimal encoding is what makes every length-based judgement above a judgement about a
  // MAGNITUDE. Padded, `00 01` reads as a two-byte exponent, sails past the one-byte value check,
  // and delivers the identity exponent the check exists to refuse; padding likewise inflates a
  // short modulus over the floor. Both are the same defect, so both are pinned.
  check("parse: a non-minimally-encoded exponent (leading zero) is refused",
    rsaCode(N2048, Buffer.from([0x00, 0x01])) === "webauthn/bad-cose-key");
  check("parse: ...so e = 1 cannot be smuggled past the value check by padding it",
    rsaCode(N2048, Buffer.from([0x00, 0x00, 0x00, 0x01])) === "webauthn/bad-cose-key");
  check("parse: ...nor a short modulus over the floor by padding it",
    rsaCode(Buffer.concat([Buffer.alloc(250, 0x00), Buffer.from([0xc0]), Buffer.alloc(5, 0xff)]), E65537) === "webauthn/bad-cose-key");
  // The floor is 2048 BITS, and a byte count is not one: a minimally encoded 256-byte modulus whose
  // leading byte is 0x01 is 2041 bits, seven bits under the floor while clearing a byte-count test.
  check("parse: a 2041-bit modulus is refused by a floor stated in bits",
    rsaCode(Buffer.concat([Buffer.from([0x01]), Buffer.alloc(255, 0xff)]), E65537) === "webauthn/bad-cose-key");
  check("parse: ...and the smallest modulus that really is 2048 bits is accepted",
    rsaCode(Buffer.concat([Buffer.from([0x80]), Buffer.alloc(255, 0xff)]), E65537) === "NO-THROW");
  // ...and a conformant 2048-bit key with e=65537 still parses, so the floor did not close the door.
  var okRsa = pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: rsaCoseKey(N2048, E65537) })));
  check("parse: a conformant 2048-bit RSA credential key is still accepted",
    okRsa.authData.credentialPublicKey.kty === 3 && okRsa.authData.credentialPublicKey.n.length === 256);

  // An algorithm this verifier does not implement is not a malformed key: the key below is a
  // well-formed RSA COSE key and only its alg is unrecognized. Reporting bad-cose-key sends a
  // relying party looking for corruption in bytes that are correct, and withholds the one fact
  // that would tell them re-registering the credential cannot help.
  var unknownAlgCose = coseKey([cKV(1, cInt(3)), cKV(3, cInt(-1000)),
    cKV(-1, cBytes(Buffer.from(_rsa1Jwk.n, "base64url"))), cKV(-2, cBytes(Buffer.from(_rsa1Jwk.e, "base64url")))]);
  check("parse: an unimplemented algorithm on a well-formed key says so, rather than blaming the key",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ coseKey: unknownAlgCose }))); })
      === "webauthn/unsupported-algorithm");
  var rsaAuthData = buildAuthData({ coseKey: rsaCose });
  var rsaNonceExt = nonceExtFor(rsaAuthData, packedHash);
  var rsaMatchCert = appleCert(_B.raw(_rsa1.publicKey.export({ format: "der", type: "spki" })), rsaNonceExt);
  var rsaMatchRes = await pki.webauthn.verify(appleAtt(rsaMatchCert, rsaAuthData), packedHash);
  check("verify: apple leaf RSA key equal to an RSA credential key verifies (AnonCA)",
    rsaMatchRes.attestationVerified === true && rsaMatchRes.fmt === "apple" && rsaMatchRes.attestationType === "AnonCA");
  var _rsa2Spki = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" });
  check("verify: apple leaf RSA key different from the RSA credential key -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(_B.raw(_rsa2Spki), rsaNonceExt), rsaAuthData), packedHash); })) === "webauthn/key-mismatch");

  // ---- OKP self-attestation (valid Edwards point through the on-curve gate) --------
  // A valid Ed25519 self-attestation: the credential OKP point passes the full-order check
  // and the real signature verifies -- the attestation-type is "Self" (WebAuthn 8.2).
  var _ed = crypto.generateKeyPairSync("ed25519");
  var _edX = Buffer.from(_ed.publicKey.export({ format: "jwk" }).x, "base64url");
  var _edAuthData = buildAuthData({ coseKey: coseKey([cKV(1, cInt(1)), cKV(3, cInt(-8)), cKV(-1, cInt(6)), cKV(-2, cBytes(_edX))]) });
  var _edAtt = attObjOf("packed", [[cText("alg"), cInt(-8)], [cText("sig"), cBytes(crypto.sign(null, Buffer.concat([_edAuthData, packedHash]), _ed.privateKey))]], _edAuthData);
  var edRes = await pki.webauthn.verify(_edAtt, packedHash);
  check("verify: a valid Ed25519 self-attestation verifies (Self)",
    edRes.attestationVerified === true && edRes.fmt === "packed" && edRes.attestationType === "Self");
  // A valid Ed448 self-attestation (fully-specified alg -53) verifies the same way.
  var _ed4 = crypto.generateKeyPairSync("ed448");
  var _ed4X = Buffer.from(_ed4.publicKey.export({ format: "jwk" }).x, "base64url");
  var _ed4AuthData = buildAuthData({ coseKey: coseKey([cKV(1, cInt(1)), cKV(3, cInt(-53)), cKV(-1, cInt(7)), cKV(-2, cBytes(_ed4X))]) });
  var _ed4Att = attObjOf("packed", [[cText("alg"), cInt(-53)], [cText("sig"), cBytes(crypto.sign(null, Buffer.concat([_ed4AuthData, packedHash]), _ed4.privateKey))]], _ed4AuthData);
  var ed4Res = await pki.webauthn.verify(_ed4Att, packedHash);
  check("verify: a valid Ed448 self-attestation verifies (Self)",
    ed4Res.attestationVerified === true && ed4Res.fmt === "packed" && ed4Res.attestationType === "Self");

  // ---- authenticatorData bounded reader: the sub-37-byte + ED-happy paths -----------
  // sec. 6.1 -- a well-formed attestation object whose authData byte string is under the
  // 37-byte minimum is rejected by the bounded reader's length gate (a valid CBOR envelope,
  // so the length check -- not the CBOR decode -- is the rejecting step).
  check("parse: a <37-byte authData -> webauthn/bad-auth-data (minimum-length gate)",
    codeOf(function () { pki.webauthn.parseAttestationObject(attObjOf("none", [], Buffer.alloc(10))); }) === "webauthn/bad-auth-data");
  // sec. 6.1 -- with the ED flag set and the remainder a single well-formed CBOR map,
  // authenticatorData parses and surfaces the raw extensions bytes (an empty map 0xa0 is a
  // valid extensions block). This is the ED-set happy path (the reject arms are pinned above).
  var _edFlagCose = coseKey([cKV(1, cInt(2)), cKV(3, cInt(-7)), cKV(-1, cInt(1)), cKV(-2, cBytes(credKey.x)), cKV(-3, cBytes(credKey.y))]);
  var _edFlagParsed = pki.webauthn.parseAttestationObject(attObjOf("none", [], buildAuthData({ ed: true, coseKey: _edFlagCose, trailing: Buffer.from([0xa0]) })));
  check("parse: ED flag set with a valid CBOR-map extensions block surfaces the raw extensions",
    _edFlagParsed.authData.flags.ed === true && Buffer.isBuffer(_edFlagParsed.authData.extensions));

  // ---- apple leaf certificate-key comparison: RSA + OKP arms (WebAuthn 8.8 item 30) --
  // An RSA credential key + an apple leaf whose SPKI carries a MALFORMED RSAPublicKey drives
  // the RSA arm of the certificate-key == credential-key check: the leaf key material is
  // decoded (an undecodable body; a non-{INTEGER,INTEGER} SEQUENCE) and, either way, cannot
  // equal the credential key -> webauthn/key-mismatch (fail-closed, never a raw throw).
  var _rsaKp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var _rsaJwk = _rsaKp.publicKey.export({ format: "jwk" });
  var _rsaCose = coseKey([cKV(1, cInt(3)), cKV(3, cInt(-257)), cKV(-1, cBytes(Buffer.from(_rsaJwk.n, "base64url"))), cKV(-2, cBytes(Buffer.from(_rsaJwk.e, "base64url")))]);
  var _rsaAuth = buildAuthData({ coseKey: _rsaCose });
  var _rsaNonce = nonceExtFor(_rsaAuth, packedHash);
  function _rsaSpki(bodyNode) { return _B.sequence([_B.sequence([_B.oid(_oidName("rsaEncryption")), _B.nullValue()]), _B.bitString(bodyNode)]); }
  check("verify: apple leaf RSA key with an undecodable key body -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(_rsaSpki(Buffer.from([0x01])), _rsaNonce), _rsaAuth), packedHash); })) === "webauthn/key-mismatch");
  check("verify: apple leaf RSA key that is not SEQUENCE{modulus, exponent} -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(_rsaSpki(_B.sequence([_B.integer(5n)])), _rsaNonce), _rsaAuth), packedHash); })) === "webauthn/key-mismatch");
  // An OKP (Ed25519) credential key + an apple leaf carrying the SAME Ed25519 SPKI verifies
  // (AnonCA); a DIFFERENT Ed25519 leaf key is a key-mismatch. Drives the kty===1 (OKP) arm of
  // the certificate-key == credential-key comparison (a fixed-width byte-exact compare).
  var _okpKp = crypto.generateKeyPairSync("ed25519");
  var _okpX = Buffer.from(_okpKp.publicKey.export({ format: "jwk" }).x, "base64url");
  var _okpCose = coseKey([cKV(1, cInt(1)), cKV(3, cInt(-8)), cKV(-1, cInt(6)), cKV(-2, cBytes(_okpX))]);
  var _okpAuth = buildAuthData({ coseKey: _okpCose });
  var _okpNonce = nonceExtFor(_okpAuth, packedHash);
  var _okpMatch = await pki.webauthn.verify(appleAtt(appleCert(_B.raw(_okpKp.publicKey.export({ format: "der", type: "spki" })), _okpNonce), _okpAuth), packedHash);
  check("verify: apple leaf OKP key equal to the OKP credential key verifies (AnonCA)",
    _okpMatch.attestationVerified === true && _okpMatch.fmt === "apple" && _okpMatch.attestationType === "AnonCA");
  var _okpOtherSpki = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" });
  check("verify: apple leaf OKP key different from the OKP credential key -> webauthn/key-mismatch",
    (await codeOfAsync(function () { return pki.webauthn.verify(appleAtt(appleCert(_B.raw(_okpOtherSpki), _okpNonce), _okpAuth), packedHash); })) === "webauthn/key-mismatch");

  // ---- tpm pubArea nameAlg + the TPM Name binding (WebAuthn 8.3) ---------------------
  // Rebuild the real tpm KAT with ONLY the pubArea bytes altered. The AIK signs certInfo, not
  // pubArea, and the key material lives in `unique` (the pubArea tail), so these edits keep
  // the pubArea-key == credential-key binding and fail at the Name step instead.
  function _tpmWithPubArea(newPub) {
    var att = pki.webauthn.parseAttestationObject(attObj("tpm"));
    var x5c = tpmField("x5c").children.map(function (c) { return pki.cbor.read.byteString(c); });
    return attObjOf("tpm", [
      [cText("ver"), cText("2.0")],
      [cText("alg"), cInt(Number(pki.cbor.read.int(tpmField("alg"))))],
      [cText("sig"), cBytes(pki.cbor.read.byteString(tpmField("sig")))],
      [cText("certInfo"), cBytes(pki.cbor.read.byteString(tpmField("certInfo")))],
      [cText("pubArea"), cBytes(newPub)],
      [cText("x5c"), cArr(x5c.map(cBytes))],
    ], att.authDataBytes);
  }
  var _realPub = pki.cbor.read.byteString(tpmField("pubArea"));
  // pubArea nameAlg (bytes 2..4) set to TPM_ALG_NULL (0x0010), which carries no digest
  // mapping: the TPM Name step refuses it before hashing pubArea (WebAuthn 8.3).
  var _pubBadNameAlg = Buffer.from(_realPub); _pubBadNameAlg.writeUInt16BE(0x0010, 2);
  check("verify: tpm pubArea with an unsupported nameAlg -> webauthn/bad-tpm",
    (await codeOfAsync(function () { return pki.webauthn.verify(_tpmWithPubArea(_pubBadNameAlg), clientHash("tpm")); })) === "webauthn/bad-tpm");
  // Flip an objectAttributes byte: the key material (in `unique`) is unchanged so the pubArea
  // still binds to the credential key AND the certInfo.extraData check still holds, but
  // H(pubArea) changes, so the certInfo attested Name no longer equals nameAlg || H(pubArea)
  // (WebAuthn 8.3) -> webauthn/verify-failed.
  var _pubPerturbed = Buffer.from(_realPub); _pubPerturbed[4] = _pubPerturbed[4] ^ 0x01;
  check("verify: tpm certInfo attested Name != nameAlg||H(pubArea) -> webauthn/verify-failed",
    (await codeOfAsync(function () { return pki.webauthn.verify(_tpmWithPubArea(_pubPerturbed), clientHash("tpm")); })) === "webauthn/verify-failed");

  await testAndroidSafetyNet();
  await testCompoundAttestation();
  await testTpmObjectAttributePolicy();
  await testCeremonyBinding();
  await testClientData();
  await testAssertion();
  await testCallerAnchors();
}

// ---- caller-supplied attestation anchors (WebAuthn sec. 7.1 step 22-23) -----------------------
// The metadata route resolves an authenticator's roots from the catalogue that registered it, which
// is the stronger source -- but it reaches only the models the catalogue lists. Apple does not
// publish its authenticators to the FIDO Metadata Service and the Google hardware-attestation roots
// come from Google, so for those formats the catalogue resolves nothing and a trust path would come
// back unchecked with no parameter to pin it.
async function testCallerAnchors() {
  var u2f = await require("../helpers/mds-blob").mintU2fAttestation();
  var other = await require("../helpers/mds-blob").mintU2fAttestation();
  var T = new Date("2026-06-01T00:00:00Z");

  var unanchored = await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, { time: T });
  check("anchors: with neither route asked for, the verdict SAYS the path was not anchored",
    unanchored.attestationVerified === true && unanchored.anchoredTo === null);

  var pinned = await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { rootCertificates: [u2f.rootDer], time: T });
  check("anchors: a trust path that validates to a caller-supplied root is anchored, and says so",
    pinned.attestationVerified === true && pinned.anchoredTo === "rootCertificates");

  check("anchors: a root the path does not chain to is refused, not ignored",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
        { rootCertificates: [other.rootDer], time: T });
    })) !== "NO-THROW");

  // The pinned roots are read AFTER the attestation verifier resolves, so they stay
  // caller-owned across a promise turn. Both the array and each DER buffer are copied
  // synchronously at entry: without that, a caller recycling the array or overwriting a
  // certificate's bytes in the gap has the attestation anchored against the REPLACEMENT
  // roots while the verdict still reports anchoredTo: "rootCertificates". Mutate both,
  // the way a pooled buffer would, and the verdict must still describe the pin as given.
  var mutableRootBytes = Buffer.from(u2f.rootDer);
  var mutableRootArray = [mutableRootBytes];
  var racedPromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { rootCertificates: mutableRootArray, time: T });
  mutableRootArray[0] = other.rootDer;          // swap the array slot
  mutableRootArray.push(other.rootDer);         // and grow the array
  mutableRootBytes.fill(0);                     // and destroy the bytes it pointed at
  var raced = await racedPromise;
  check("anchors: pinned roots mutated after the call still anchor to what was passed (TOCTOU)",
    raced.attestationVerified === true && raced.anchoredTo === "rootCertificates");

  // Each root's bytes are copied before the next slot is read. An accessor at index 1 that zeroes the
  // bytes at index 0 runs after slot 0 was read; a walk that read every slot first and copied the bytes
  // afterward would copy zeros, and the path would anchor to nothing.
  var slotZeroBytes = Buffer.from(u2f.rootDer);
  var accessorRoots = [slotZeroBytes];
  Object.defineProperty(accessorRoots, 1, { enumerable: true, configurable: true,
    get: function () { slotZeroBytes.fill(0); return other.rootDer; } });
  var accessorRes;
  try {
    accessorRes = await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, { rootCertificates: accessorRoots, time: T });
  } catch (e) { accessorRes = e.code || e.constructor.name; }
  check("anchors: an accessor at rootCertificates[1] that zeroes the bytes of [0] leaves [0] anchoring as passed (" +
    (accessorRes && accessorRes.anchoredTo !== undefined ? accessorRes.anchoredTo : accessorRes) + ")",
    accessorRes && accessorRes.attestationVerified === true && accessorRes.anchoredTo === "rootCertificates");
  // Each root is size-checked, copied and parsed before the next slot is read, so a malformed or
  // oversized first root is refused before a later one is copied.
  function rootCountingList(first) {
    var reads = { n: 0 }, list = [first];
    for (var si = 1; si <= 4; si++) {
      Object.defineProperty(list, si, { enumerable: true, configurable: true,
        get: function () { reads.n += 1; return Buffer.alloc(1024 * 1024); } });
    }
    return { list: list, reads: reads };
  }
  async function rootOutcome(list) {
    try { await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, { rootCertificates: list, time: T }); return { code: "NO-THROW", message: "" }; }
    catch (e) { return { code: e.code || e.constructor.name, message: String(e.message) }; }
  }
  var rootMal = rootCountingList(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]));
  var rootMalRes = await rootOutcome(rootMal.list);
  check("anchors: a malformed rootCertificates[0] is refused before [1] is read (" + rootMalRes.code + ", " + rootMal.reads.n + " later reads)",
    rootMalRes.code === "webauthn/bad-input" && rootMal.reads.n === 0);
  var rootBig = rootCountingList(new Uint8Array(pki.C.LIMITS.DER_MAX_BYTES + 1));
  var rootBigRes = await rootOutcome(rootBig.list);
  check("anchors: an oversized rootCertificates[0] is refused on its size before [1] is read (" + rootBigRes.code + ", " + rootBig.reads.n + " later reads)",
    rootBigRes.code === "webauthn/bad-input" && rootBigRes.message.indexOf("byte cap") !== -1 && rootBig.reads.n === 0);

  // The two byte ARGUMENTS are caller-owned across the same gap. The attestation statement is not
  // evaluated until a later turn, and the parse surfaces its fields as views, so destroying either
  // buffer after the call must not change the verdict -- nor produce one at all if the bytes were
  // being read live. The clientDataHash is the binding to this ceremony: a signature checked
  // against a rewritten hash is a signature over a challenge and origin nobody agreed to.
  var mutableAtt = Buffer.from(u2f.attestationObject);
  var mutableCdh = Buffer.from(u2f.clientDataHash);
  var racedArgsPromise = pki.webauthn.verify(mutableAtt, mutableCdh,
    { rootCertificates: [u2f.rootDer], time: T });
  mutableAtt.fill(0);
  mutableCdh.fill(0);
  var racedArgs = await racedArgsPromise;
  check("anchors: an attestationObject destroyed after the call still verifies as passed (TOCTOU)",
    racedArgs.attestationVerified === true);
  check("anchors: a clientDataHash destroyed after the call still binds as passed (TOCTOU)",
    racedArgs.anchoredTo === "rootCertificates" &&
    Buffer.isBuffer(racedArgs.credentialId) && racedArgs.credentialId.length > 0);

  // The documented parsed-certificate form is caller-owned too, and the anchor comparison reads its
  // nested subject / subjectPublicKeyInfo buffers. Copying only the array would leave those aliased,
  // so rewriting the parsed object's key bytes after the call must not change what it anchors to.
  // Parsed from a PRIVATE copy of the root: the parser surfaces byte ranges as views into its
  // input, so mutating them below would otherwise corrupt the shared fixture for every later check.
  var parsedRoot = pki.schema.x509.parse(Buffer.from(u2f.rootDer));
  var parsedPromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { rootCertificates: [parsedRoot], time: T });
  if (parsedRoot.subjectPublicKeyInfo && Buffer.isBuffer(parsedRoot.subjectPublicKeyInfo.bytes)) {
    parsedRoot.subjectPublicKeyInfo.bytes.fill(0);
  }
  if (Buffer.isBuffer(parsedRoot.tbsBytes)) parsedRoot.tbsBytes.fill(0);
  var parsedRaced = await parsedPromise;
  check("anchors: a parsed root mutated after the call still anchors to what was passed (TOCTOU)",
    parsedRaced.attestationVerified === true && parsedRaced.anchoredTo === "rootCertificates");

  // The ROUTING is captured with the roots, not read live. Snapshotting the material while
  // still branching on `opts.rootCertificates` would leave the choice of trust policy aliased:
  // deleting the property after the call would take the "nobody asked to anchor" branch and
  // report anchoredTo null for a caller that DID pin roots -- an unanchored path described as
  // an intentional one. Which policy runs is fixed at the same instant as what it runs on.
  var routeOpts = { rootCertificates: [u2f.rootDer], time: T };
  var routePromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, routeOpts);
  delete routeOpts.rootCertificates;
  var routed = await routePromise;
  check("anchors: deleting rootCertificates after the call cannot downgrade the verdict to unanchored",
    routed.attestationVerified === true && routed.anchoredTo === "rootCertificates");

  // And the inverse: adding the option after the call must not select a pinned-roots policy
  // that had nothing captured to anchor against.
  var lateOpts = { time: T };
  var latePromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, lateOpts);
  lateOpts.rootCertificates = [other.rootDer];
  var lateRouted = await latePromise;
  check("anchors: adding rootCertificates after the call cannot select a policy that was never asked for",
    lateRouted.attestationVerified === true && lateRouted.anchoredTo === null);

  // The same capture covers the OTHER routing test and the validation instant, neither of
  // which had been reported: deleting opts.metadata after the call must not divert a
  // metadata-governed verification onto the pinned-roots branch, and moving opts.time must
  // not change the instant the trust path is judged at. Every field the deferred path reads
  // is captured together, so none of these is a separate repair.
  // The catalogue must genuinely GOVERN this authenticator, or the assertion cannot tell a
  // routing swap from the documented miss-fallback: both would land on rootCertificates. A
  // U2F authenticator declares no model identity, so it is listed by its attestation
  // certificate's key identifier, and its entry registers the root its path actually reaches.
  var u2fKid = require("../../lib/webauthn-mds.js").certKeyIdentifier(pki.schema.x509.parse(u2f.attCertDer));
  var govFixture = await require("../helpers/mds-blob").mint({ aaguid: null, keyIdentifiers: [u2fKid],
    anchors: [u2f.rootDer.toString("base64")] });
  var govVerified = await pki.webauthn.verifyMetadataBlob(govFixture.blob,
    { rootCertificates: [govFixture.rootDer], time: T });
  check("anchors: the catalogue governs this authenticator (so the next check can discriminate)",
    (await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
      { metadata: govVerified, time: T })).anchoredTo === "metadata");
  var swapOpts = { metadata: govVerified, rootCertificates: [u2f.rootDer], time: T };
  var swapPromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, swapOpts);
  delete swapOpts.metadata;                       // try to divert onto the pinned-roots branch
  var swapped = await swapPromise;
  check("anchors: deleting metadata after the call cannot divert off the catalogue branch",
    swapped.anchoredTo === "metadata");

  var timeOpts = { rootCertificates: [u2f.rootDer], time: new Date(T.getTime()) };
  var timePromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, timeOpts);
  timeOpts.time = new Date("1990-01-01T00:00:00Z");   // an instant the chain is not valid at
  var timeRouted = await timePromise;
  check("anchors: moving opts.time after the call cannot change the instant the path is judged at",
    timeRouted.attestationVerified === true && timeRouted.anchoredTo === "rootCertificates");

  // The reverse direction: a pin that should NOT chain cannot be rescued by swapping in a
  // good root after the call, either.
  var swapToGood = [Buffer.from(other.rootDer)];
  var badPromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { rootCertificates: swapToGood, time: T });
  swapToGood[0] = u2f.rootDer;
  check("anchors: swapping in a chaining root after the call does not rescue a bad pin",
    (await (async function () { try { await badPromise; return "NO-THROW"; } catch (e) { return e.code; } })()) !== "NO-THROW");

  // `none` and self-attestation carry no certificates. A caller who asked for anchoring is told it
  // could not be applied rather than handed a pass that reads as though it had been.
  // The KAT's own authenticatorData, so the `none` attestation is otherwise valid and
  // the verdict under test is the anchoring one rather than a key-decode failure.
  var realAuth = pki.webauthn.parseAttestationObject(attObj("packed")).authDataBytes;
  check("anchors: an attestation with no trust path reports that anchoring could not be applied",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(attObjOf("none", [], realAuth), clientHash("packed"),
        { rootCertificates: [u2f.rootDer] });
    })) === "webauthn/anchor-not-applicable");

  // Both routes together is the ordinary configuration for a relying party that accepts MDS-listed
  // authenticators AND Apple. The precedence is stated: metadata governs when it is present.
  var meta = await require("../helpers/mds-blob").mint({ aaguid: null,
    anchors: [u2f.rootDer.toString("base64")],
    keyIdentifiers: [require("../../lib/webauthn-mds").certKeyIdentifier(unanchored.trustPath[unanchored.trustPath.length - 1])] });
  var verifiedMeta = await pki.webauthn.verifyMetadataBlob(meta.blob, { rootCertificates: [meta.rootDer], time: T });
  var both = await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { metadata: verifiedMeta, rootCertificates: [other.rootDer], time: T });
  check("anchors: metadata governs when both routes are supplied, and the verdict names which ran",
    both.anchoredTo === "metadata" && !!both.metadata);

  // A compound element carrying no certificates makes no attestation claim, so it is
  // not a reason to refuse the statement -- but `anchoredTo` alone would then read as
  // "the whole statement is anchored" when one element was never covered. The
  // coverage is reported rather than left to be assumed.
  check("anchors: a single-format attestation reports 1 of 1 elements anchored",
    pinned.anchoredElements.total === 1 && pinned.anchoredElements.anchored === 1);

  // ...and the combined configuration has to WORK for the models it was added to
  // reach. Apple is in no catalogue, so a metadata MISS falling through to the
  // pinned roots is the whole point of supplying both.
  var otherMeta = await require("../helpers/mds-blob").mint({ aaguid: null,
    anchors: [other.rootDer.toString("base64")], keyIdentifiers: ["00".repeat(20)] });
  var verifiedOther = await pki.webauthn.verifyMetadataBlob(otherMeta.blob,
    { rootCertificates: [otherMeta.rootDer], time: T });
  var missed = await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { metadata: verifiedOther, rootCertificates: [u2f.rootDer], time: T });
  check("anchors: a model the catalogue does not list falls through to the pinned roots",
    missed.attestationVerified === true && missed.anchoredTo === "rootCertificates");

  check("anchors: ...but a catalogue MISS with no pinned roots is still a refusal",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
        { metadata: verifiedOther, time: T });
    })) === "webauthn/metadata-not-found");

  // A catalogue DENIAL is not a miss. If the model IS listed and its entry
  // disqualifies it, a static pin must not overrule the stronger source -- otherwise
  // supplying roots would quietly downgrade every revoked model to trusted.
  var revoked = await require("../helpers/mds-blob").mint({ aaguid: null,
    anchors: [u2f.rootDer.toString("base64")],
    keyIdentifiers: [require("../../lib/webauthn-mds").certKeyIdentifier(unanchored.trustPath[unanchored.trustPath.length - 1])],
    statusReports: [{ status: "REVOKED", effectiveDate: "2026-01-01" }] });
  var verifiedRevoked = await pki.webauthn.verifyMetadataBlob(revoked.blob,
    { rootCertificates: [revoked.rootDer], time: T });
  check("anchors: a LISTED but disqualified model does not fall through to pinned roots",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
        { metadata: verifiedRevoked, rootCertificates: [u2f.rootDer], time: T });
    })) === "webauthn/metadata-status");

  // A status report is judged AT the validation instant, not merely by existing. A revocation
  // scheduled for a date after the instant being verified has not taken effect yet, so it must
  // not deny -- and the same entry must deny once the instant reaches it. Both directions are
  // asserted because only the pair distinguishes a live effective-date comparison from one
  // reading an unset instant, which would filter nothing and revoke everything immediately.
  var scheduled = await require("../helpers/mds-blob").mint({ aaguid: null,
    anchors: [u2f.rootDer.toString("base64")],
    keyIdentifiers: [require("../../lib/webauthn-mds").certKeyIdentifier(unanchored.trustPath[unanchored.trustPath.length - 1])],
    statusReports: [{ status: "REVOKED", effectiveDate: "2027-01-01" }] });
  var verifiedScheduled = await pki.webauthn.verifyMetadataBlob(scheduled.blob,
    { rootCertificates: [scheduled.rootDer], time: T });
  check("anchors: a revocation dated after the validation instant has not taken effect",
    (await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
      { metadata: verifiedScheduled, time: T })).attestationVerified === true);
  check("anchors: the same entry denies once the validation instant reaches its effective date",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
        { metadata: verifiedScheduled, time: new Date("2027-06-01T00:00:00Z") });
    })) === "webauthn/metadata-status");

  // ---- opts.distrustedKeys refuses a listed key on every anchoring route ----
  // The u2f trust path is [attestation certificate] under the root, so the root key is the anchor's
  // and the attestation certificate key is the target's.
  var dRoot = pki.trust.spkiDigest(u2f.rootDer);
  var dAtt = pki.trust.spkiDigest(u2f.attCertDer);
  var dUnrelated = pki.trust.spkiDigest(other.rootDer);
  async function anchorCode(o) {
    try { return await pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash, o); }
    catch (e) { return e.code || e.constructor.name; }
  }
  var dControl = await anchorCode({ rootCertificates: [u2f.rootDer], time: T, distrustedKeys: [dUnrelated] });
  check("distrust: CONTROL a list naming no key on the path still anchors to the pinned root",
    dControl && dControl.anchoredTo === "rootCertificates");
  check("distrust: a listed root key refuses the rootCertificates route",
    (await anchorCode({ rootCertificates: [u2f.rootDer], time: T, distrustedKeys: [dRoot] })) === "webauthn/metadata-untrusted");
  check("distrust: a listed attestation certificate key refuses the rootCertificates route",
    (await anchorCode({ rootCertificates: [u2f.rootDer], time: T, distrustedKeys: [Buffer.from(dAtt, "hex")] })) === "webauthn/metadata-untrusted");
  var dMdControl = await anchorCode({ metadata: verifiedMeta, time: T, distrustedKeys: [dUnrelated] });
  check("distrust: CONTROL the metadata route still anchors with an unrelated key listed",
    dMdControl && dMdControl.anchoredTo === "metadata");
  check("distrust: a listed root key refuses the metadata route",
    (await anchorCode({ metadata: verifiedMeta, time: T, distrustedKeys: [dRoot] })) === "webauthn/metadata-untrusted");
  check("distrust: a listed attestation certificate key refuses the metadata route",
    (await anchorCode({ metadata: verifiedMeta, time: T, distrustedKeys: [dAtt] })) === "webauthn/metadata-untrusted");
  check("distrust: a listed key refuses the pinned roots a catalogue miss falls through to",
    (await anchorCode({ metadata: verifiedOther, rootCertificates: [u2f.rootDer], time: T, distrustedKeys: [dRoot] })) === "webauthn/metadata-untrusted");
  check("distrust: a malformed list is bad-input on the rootCertificates route",
    (await anchorCode({ rootCertificates: [u2f.rootDer], time: T, distrustedKeys: ["nope"] })) === "webauthn/bad-input");
  check("distrust: a malformed list is bad-input on the metadata route",
    (await anchorCode({ metadata: verifiedMeta, time: T, distrustedKeys: ["nope"] })) === "webauthn/bad-input");
  check("distrust: a malformed list is bad-input with no anchoring route asked for",
    (await anchorCode({ time: T, distrustedKeys: { length: 1, 0: dRoot } })) === "webauthn/bad-input");
  var dMoving = [dUnrelated];
  var dMovingPromise = pki.webauthn.verify(u2f.attestationObject, u2f.clientDataHash,
    { rootCertificates: [u2f.rootDer], time: T, distrustedKeys: dMoving });
  dMoving[0] = dRoot;
  check("distrust: the list is read at the call, so an edit while the verdict is pending changes nothing",
    (await dMovingPromise).anchoredTo === "rootCertificates");
}

// ---- the ceremony boundary (WebAuthn sec. 7.1) ------------------------------------------------
// An attestation statement being SOUND is not the same claim as a registration being ACCEPTABLE:
// the statement says nothing about which relying party asked for it, or whether a user was there.
// The verdict has to make that distinguishable, or a caller reading one boolean ships a passkey
// verifier with no phishing resistance at all.
async function testCeremonyBinding() {
  // The reported case: an attestation naming ANOTHER relying party, with User Present and User
  // Verified both clear. The statement is sound and the field says exactly that -- and no more.
  var otherRp = _sha256(Buffer.from("attacker.example", "utf8"));
  var hostile = Buffer.concat([otherRp, Buffer.from([0x40]), Buffer.alloc(4),
    Buffer.alloc(16, 2), _u16(16), Buffer.alloc(16, 3), _EC_COSE]);
  var hostileObj = attObjOf("none", [], hostile);
  var unbound = await pki.webauthn.verify(hostileObj, clientHash("packed"), {});
  check("binding: the verdict field is attestationVerified, never a bare `verified`",
    unbound.attestationVerified === true && unbound.verified === undefined);
  check("binding: with nothing asked for, every binding reports NOT checked",
    unbound.bindingChecked.rpId === false && unbound.bindingChecked.userPresence === false &&
    unbound.bindingChecked.userVerification === false && unbound.bindingChecked.algorithm === false);
  // bindingChecked is the field a relying party reads to learn which of its expectations were
  // actually enforced, and it is created with the verdict rather than written onto it, so a setter
  // installed while the attestation is being verified cannot swallow the write and report from its
  // own getter that a check ran when none did.
  var bindingHeld;
  var bindingPending = pki.webauthn.verify(hostileObj, clientHash("packed"), {});
  Object.defineProperty(Object.prototype, "bindingChecked", {
    configurable: true,
    get: function () { return { rpId: true, userPresence: true, userVerification: true, algorithm: true }; },
    set: function () {},
  });
  try {
    var polluted = await bindingPending;
    bindingHeld = Object.prototype.hasOwnProperty.call(polluted, "bindingChecked") &&
      polluted.bindingChecked.rpId === false && polluted.bindingChecked.algorithm === false;
  } finally { delete Object.prototype.bindingChecked; }
  check("binding: a polluted Object.prototype.bindingChecked cannot report a check that never ran", bindingHeld);

  check("binding: expectedRpId refuses an attestation made for another relying party",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(hostileObj, clientHash("packed"), { expectedRpId: "example.com" });
    })) === "webauthn/rp-id-mismatch");
  check("binding: requireUserPresence refuses a UP-clear response",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(hostileObj, clientHash("packed"), { requireUserPresence: true });
    })) === "webauthn/user-presence-required");
  check("binding: requireUserVerification refuses a UV-clear response",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(hostileObj, clientHash("packed"), { requireUserVerification: true });
    })) === "webauthn/user-verification-required");
  // COSE alg -65535 is RSASSA-PKCS1-v1_5 with SHA-1. Which algorithms are acceptable is the relying
  // party's own pubKeyCredParams policy, and nothing in the response says what was offered -- so it
  // is checked when the caller states the list, and reported when it was.
  check("binding: allowedAlgorithms refuses a credential key outside the list",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(hostileObj, clientHash("packed"), { allowedAlgorithms: [-8] });
    })) === "webauthn/algorithm-not-allowed");

  // The matching relying party, with the flags the caller demanded actually set.
  var good = Buffer.concat([_sha256(Buffer.from("example.com", "utf8")), Buffer.from([0x01 | 0x04 | 0x40]),
    Buffer.from([0, 0, 0, 5]), Buffer.alloc(16, 2), _u16(16), Buffer.alloc(16, 3), _EC_COSE]);
  var okRes = await pki.webauthn.verify(attObjOf("none", [], good), clientHash("packed"),
    { expectedRpId: "example.com", requireUserPresence: true, requireUserVerification: true, allowedAlgorithms: [-7] });
  check("binding: the bindings that ran are the ones reported",
    okRes.bindingChecked.rpId === true && okRes.bindingChecked.userPresence === true &&
    okRes.bindingChecked.userVerification === true && okRes.bindingChecked.algorithm === true);
  // Each caller list in the options is counted before it is walked: the membership test, and the root
  // copy, over a sparse array of length 2^32-1 visit four billion indices.
  var capObj = attObjOf("none", [], good);
  await helpers.checkRefusedOnCount("LC1. pki.webauthn.verify opts.allowedAlgorithms", function () {
    return pki.webauthn.verify(capObj, clientHash("packed"), { allowedAlgorithms: helpers.hugeSparseList() });
  }, "webauthn/bad-input");
  await helpers.checkRefusedOnCount("LC2. pki.webauthn.verify opts.rootCertificates", function () {
    return pki.webauthn.verify(capObj, clientHash("packed"), { rootCertificates: helpers.hugeSparseList() });
  }, "webauthn/bad-input");
  await helpers.checkRefusedOnCount("LC3. pki.webauthn.verify opts.safetyNetRoots", function () {
    return pki.webauthn.verify(capObj, clientHash("packed"), { safetyNetRoots: helpers.hugeSparseList() });
  }, "webauthn/bad-input");
  await helpers.checkRefusedOnCount("LC4. pki.webauthn.verify opts.tpmPolicy.authPolicy.allow", function () {
    return pki.webauthn.verify(attObj("tpm"), clientHash("tpm"), { tpmPolicy: { authPolicy: { allow: helpers.hugeSparseList() } } });
  }, "webauthn/bad-input");
  // Everything a relying party must STORE to run a later login comes back from the call that
  // verified the registration -- without them a login cannot be checked at all, and the caller
  // would have to parse the attestation object a second time for values already decoded here.
  check("binding: the verdict carries the credentialId, key and signCount a login needs",
    Buffer.isBuffer(okRes.credentialId) && okRes.credentialId.length === 16 &&
    okRes.signCount === 5 && okRes.flags.up === true && !!okRes.credentialPublicKey);
}

// ---- TPM object-attribute policy (TPM 2.0 Part 2 sec. 8.3, NOT WebAuthn sec. 8.3) ------------
// WebAuthn sec. 8.3 constrains only pubArea's `parameters` and `unique` fields -- `objectAttributes`
// and `authPolicy` appear nowhere in it. They are therefore SURFACED for relying-party policy and
// gated only when a caller asks by name. Every vector drives opts rather than a forged fixture:
// pubArea is hashed into certInfo.attested.name, so a mutated pubArea fails the Name check long
// before any policy code runs, and re-deriving certInfo would need the AIK private key.
async function testTpmObjectAttributePolicy() {
  var ATT = attObj("tpm"), CDH = clientHash("tpm");
  function withPolicy(p) { return pki.webauthn.verify(ATT, CDH, { tpmPolicy: p }); }
  async function codeFor(p) { try { await withPolicy(p); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }

  // Default off: with no tpmPolicy the verdict is what it was before this existed.
  var plain = await pki.webauthn.verify(ATT, CDH, {});
  check("tpm policy: absent, the attestation verifies exactly as before", plain.attestationVerified === true && plain.attestationType === "AttCA");
  // Surfacing is the load-bearing half -- an RP cannot apply policy to a field it never sees.
  check("tpm policy: the object attributes are surfaced as named booleans",
    plain.tpm.attributes.fixedTPM === true && plain.tpm.attributes.sign === true && plain.tpm.attributes.restricted === false);
  check("tpm policy: the raw objectAttributes word and authPolicy digest are surfaced",
    typeof plain.tpm.objectAttributes === "number" && Buffer.isBuffer(plain.tpm.authPolicy));

  // The one defined preset holds on real hardware -- that is why those six bits are the preset.
  check("tpm policy: the hardware-bound profile accepts a genuine attestation",
    (await withPolicy({ profile: "hardware-bound" })).attestationVerified === true);
  // A demanded bit the key does not have is refused, in both directions.
  check("tpm policy: a required-SET attribute the key lacks is refused",
    (await codeFor({ objectAttributes: { restricted: true } })) === "webauthn/tpm-policy");
  check("tpm policy: a required-CLEAR attribute the key sets is refused",
    (await codeFor({ objectAttributes: { decrypt: false } })) === "webauthn/tpm-policy");
  // An explicit map layers over the preset, so one bit can be overridden without losing the rest.
  check("tpm policy: an explicit attribute overrides the profile",
    (await codeFor({ profile: "hardware-bound", objectAttributes: { sign: false } })) === "webauthn/tpm-policy");

  // The trap: userWithAuth CLEAR is the STRICTER setting (Table 33 bit 6 -- CLEAR means only a
  // policy session may approve USER-role use). This statement has it SET, so demanding it CLEAR
  // must refuse; a caller who writes `userWithAuth: true` believing it hardens anything has it
  // backwards, and the vector records which direction is which.
  check("tpm policy: demanding userWithAuth CLEAR refuses a key that sets it",
    (await codeFor({ objectAttributes: { userWithAuth: false } })) === "webauthn/tpm-policy");

  // Config-time faults: a typo must never silently disable the check the caller thinks they set.
  check("tpm policy: a non-object policy is a config-time fault", (await codeFor("hardware-bound")) === "webauthn/bad-input");
  check("tpm policy: an unknown top-level key is a config-time fault",
    (await codeFor({ objectAttribute: {} })) === "webauthn/bad-input");
  check("tpm policy: an unknown profile is a config-time fault",
    (await codeFor({ profile: "maximum-security" })) === "webauthn/bad-input");
  check("tpm policy: an unknown attribute name is a config-time fault",
    (await codeFor({ objectAttributes: { fixedTpm: true } })) === "webauthn/bad-input");
  check("tpm policy: a non-boolean attribute value is a config-time fault",
    (await codeFor({ objectAttributes: { fixedTPM: "yes" } })) === "webauthn/bad-input");
  // sec. 8.3.3.5 NOTE 1: sensitiveDataOrigin asserts the TPM generated the key only when fixedTPM
  // is also SET. Demanding it alone asserts nothing, so it is refused at config time rather than
  // giving the caller a check that quietly means less than they think.
  check("tpm policy: sensitiveDataOrigin without fixedTPM is refused as meaningless",
    (await codeFor({ objectAttributes: { sensitiveDataOrigin: true } })) === "webauthn/bad-input");

  // Structural opt-ins, both satisfied by genuine hardware.
  check("tpm policy: the reserved-bit check passes on a genuine attestation",
    (await withPolicy({ reservedBitsClear: true })).attestationVerified === true);
  check("tpm policy: the consistency check passes on a genuine attestation",
    (await withPolicy({ consistency: true })).attestationVerified === true);

  // authPolicy: this statement carries a real 32-octet digest.
  check("tpm policy: requiring a non-Empty authPolicy passes when one is present",
    (await withPolicy({ authPolicy: { present: true } })).attestationVerified === true);
  check("tpm policy: an authPolicy allow-list containing the key's digest passes",
    (await withPolicy({ authPolicy: { allow: [plain.tpm.authPolicy] } })).attestationVerified === true);
  check("tpm policy: an allow-list the digest is absent from is refused",
    (await codeFor({ authPolicy: { allow: [Buffer.alloc(32, 7)] } })) === "webauthn/tpm-policy");
  check("tpm policy: an allow-list entry may be a hex string",
    (await withPolicy({ authPolicy: { allow: [plain.tpm.authPolicy.toString("hex")] } })).attestationVerified === true);
  check("tpm policy: a non-array allow-list is a config-time fault",
    (await codeFor({ authPolicy: { allow: "deadbeef" } })) === "webauthn/bad-input");
  // A misspelled NESTED key would leave the allow-list unset and the policy silently doing
  // nothing -- the same failure the top-level enumeration prevents, one level down.
  check("tpm policy: a misspelled authPolicy key is a config-time fault",
    (await codeFor({ authPolicy: { alow: [Buffer.alloc(32, 1)] } })) === "webauthn/bad-input");
  // Every one of these tables is indexed by a caller-supplied name. An inherited Object member
  // resolves to a truthy non-value, which in a "is this name known?" lookup reads as "known" and
  // leaves the policy applying nothing -- a fail-open, and the worst kind, because the caller
  // believes they selected a policy. All three tables are null-prototype; all three are pinned.
  var inherited = ["constructor", "toString", "__proto__", "valueOf", "hasOwnProperty"];
  var profileRefused = true, keyRefused = true, attrRefused = true;
  for (var pi = 0; pi < inherited.length; pi++) {
    // Built through JSON so `__proto__` is a real own property rather than a prototype assignment
    // -- which is exactly how a policy read from a config file or a request body arrives.
    var named = JSON.stringify(inherited[pi]);
    if ((await codeFor({ profile: inherited[pi] })) !== "webauthn/bad-input") profileRefused = false;
    if ((await codeFor(JSON.parse("{" + named + ": true}"))) !== "webauthn/bad-input") keyRefused = false;
    if ((await codeFor({ objectAttributes: JSON.parse("{" + named + ": true}") })) !== "webauthn/bad-input") attrRefused = false;
  }
  check("tpm policy: an inherited Object name is not a valid profile", profileRefused);
  check("tpm policy: an inherited Object name is not a valid policy key", keyRefused);
  check("tpm policy: an inherited Object name is not a valid attribute name", attrRefused);

  // The policy is checked inside the tpm arm, so an attestation in any other format would never
  // reach it. A caller who demanded a TPM-bound key must not therefore accept a `none` or `packed`
  // attestation that carries no TPM public area at all -- the requirement is refused at dispatch.
  var otherFormats = ["packed", "apple", "android_key", "fido_u2f"];
  var bypassRefused = true;
  for (var oi = 0; oi < otherFormats.length; oi++) {
    var got = await codeOfAsync((function (fmt) {
      return function () { return pki.webauthn.verify(attObj(fmt), clientHash(fmt), { tpmPolicy: { profile: "hardware-bound" } }); };
    })(otherFormats[oi]));
    if (got !== "webauthn/tpm-policy") bypassRefused = false;
  }
  // `none` is the sharpest case -- it always verifies and carries no key properties at all -- and
  // has no KAT fixture, so it is assembled from the packed statement's authenticatorData.
  var noneAuth = (function () {
    var m = pki.cbor.read.map(pki.cbor.decode(attObj("packed")));
    for (var i = 0; i < m.length; i++) if (pki.cbor.read.textString(m[i][0]) === "authData") return m[i][1].content;
    throw new Error("no authData in the KAT");
  })();
  if ((await codeOfAsync(function () {
    return pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { tpmPolicy: { profile: "hardware-bound" } });
  })) !== "webauthn/tpm-policy") bypassRefused = false;
  // ... and that same `none` attestation still verifies when no TPM policy was asked for.
  check("tpm policy: a none attestation still verifies when no policy is requested",
    (await pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), {})).attestationVerified === true);
  check("tpm policy: a non-TPM attestation cannot silently ignore a requested TPM policy", bypassRefused);
  // ... and the same policy on a genuine TPM attestation still verifies, so the dispatch gate
  // refuses the formats that cannot satisfy it without blocking the one that can.
  check("tpm policy: the gate does not block the format that can satisfy it",
    (await withPolicy({ profile: "hardware-bound" })).attestationVerified === true);

  // The SAME rule for the one other option that DEMANDS rather than supplies. ctsProfileMatch is an
  // android-safetynet device-integrity signal, so no other format's statement carries one to test,
  // and a caller who demanded a CTS-matching device would otherwise get a pass from an attestation
  // that was never asked the question. (That the gate does not block a genuine android-safetynet
  // attestation is pinned with the rest of that format's vectors, where a real one is minted.)
  var ctsBypassRefused = true;
  for (var ci = 0; ci < otherFormats.length; ci++) {
    var ctsGot = await codeOfAsync((function (fmt) {
      return function () { return pki.webauthn.verify(attObj(fmt), clientHash(fmt), { requireCtsProfileMatch: true }); };
    })(otherFormats[ci]));
    if (ctsGot !== "webauthn/safetynet-cts-profile") ctsBypassRefused = false;
  }
  if ((await codeOfAsync(function () {
    return pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { requireCtsProfileMatch: true });
  })) !== "webauthn/safetynet-cts-profile") ctsBypassRefused = false;
  check("cts policy: a non-safetynet attestation cannot silently ignore a requested CTS profile match", ctsBypassRefused);
  // `false` demands nothing, so it is not a reason to refuse anything.
  check("cts policy: requireCtsProfileMatch false demands nothing and blocks no format",
    (await pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { requireCtsProfileMatch: false })).attestationVerified === true);
  // A recognized key with an unusable value is the same caller mistake as an unrecognized key, and
  // is caught at the same boundary -- not inside the one arm that would have read it.
  check("cts policy: a mistyped requireCtsProfileMatch is a config fault on a non-safetynet format",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { requireCtsProfileMatch: "true" });
    })) === "webauthn/bad-input");
  // That refusal is reached by WALKING the format-scoped boolean options, so the walk decides it. A
  // walk that visits nothing leaves `"true"` in place, and the arm that reads it later wants exactly
  // `true`, so the mistyped value becomes an opt-in the caller never expressed.
  var realForEach = Array.prototype.forEach;
  var noWalkCode;
  try {
    Array.prototype.forEach = function () { return undefined; };
    noWalkCode = await codeOfAsync(function () {
      return pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { requireCtsProfileMatch: "true" });
    });
  } finally {
    Array.prototype.forEach = realForEach;
  }
  check("cts policy: a walk that visits nothing cannot admit a mistyped requireCtsProfileMatch",
    noWalkCode === "webauthn/bad-input");
  check("cts policy: ...and so is a mistyped verifySafetyNetJws",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(attObjOf("none", [], noneAuth), clientHash("packed"), { verifySafetyNetJws: "yes" });
    })) === "webauthn/bad-input");
  // Node's hex decoder stops at the first non-hex character and yields an empty buffer for a
  // non-string, so an unvalidated entry could decode into a digest the policy meant to exclude --
  // including the Empty Policy. Each entry is type- and shape-checked before it is decoded.
  var badEntries = [null, 42, {}, "", "abc", "zz", plain.tpm.authPolicy.toString("hex") + "zz"];
  var allRefused = true;
  for (var bi = 0; bi < badEntries.length; bi++) {
    if ((await codeFor({ authPolicy: { allow: [badEntries[bi]] } })) !== "webauthn/bad-input") allRefused = false;
  }
  check("tpm policy: an allow-list entry that is not a Buffer or canonical hex is refused", allRefused);
  // The specific danger: a digest followed by junk must not silently truncate back to that digest
  // and authorize the very key the caller wrote the allow-list to exclude.
  check("tpm policy: a hex entry with trailing junk does not truncate into a match",
    (await codeFor({ authPolicy: { allow: [plain.tpm.authPolicy.toString("hex") + "zz"] } })) === "webauthn/bad-input");
}

// ---- compound attestation (WebAuthn sec. 8.9) --------------------------------
// The attStmt is an ARRAY of nested statements, each verified over the SAME authenticatorData and
// clientDataHash. Built here from the real KAT statements, so each element is a genuine attestation
// rather than a shape that merely parses.
async function testCompoundAttestation() {
  // Lift the { fmt, attStmt } of a real KAT attestation, and its authData, so a compound can be
  // assembled from statements that actually verify.
  function partsOf(fmt) {
    var m = pki.cbor.read.map(pki.cbor.decode(attObj(fmt)));
    var out = {};
    m.forEach(function (kv) { out[pki.cbor.read.textString(kv[0])] = kv[1]; });
    return out;
  }
  var packed = partsOf("packed");
  var AUTH_DATA = packed.authData.content;
  // The local cText/cMap/cArr builders emit raw CBOR bytes, and a lifted KAT node's own bytes are
  // at .bytes -- one builder family throughout, so an element is byte-identical to the statement
  // it was lifted from.
  function el(fmtText, attStmtBytes) { return cMap([[cText("fmt"), cText(fmtText)], [cText("attStmt"), attStmtBytes]]); }
  function compoundOf(elements, authData) {
    return cMap([[cText("fmt"), cText("compound")], [cText("attStmt"), cArr(elements)],
      [cText("authData"), cBytes(authData || AUTH_DATA)]]);
  }
  var NONE = el("none", cMap([]));
  var PACKED = el("packed", packed.attStmt.bytes);

  // sec. 8.9 bullet 2: a compound whose elements all verify returns a combined result.
  var okRes = await pki.webauthn.verify(compoundOf([PACKED, NONE]), clientHash("packed"), {});
  check("compound: a statement whose elements all verify returns a combined result",
    okRes.attestationVerified === true && okRes.fmt === "compound" && okRes.attestationType === "Compound");
  check("compound: each element's own verdict is surfaced in order",
    okRes.compound.length === 2 && okRes.compound[0].fmt === "packed" &&
    okRes.compound[0].attestationType === "Basic" && okRes.compound[1].fmt === "none");
  // Two independent chains cannot form one ordered path, so the top-level trust path is empty and
  // each element carries its own.
  check("compound: the trust path is per-element, not merged",
    okRes.trustPath.length === 0 && okRes.compound[0].trustPath.length > 0);
  // The credential binding comes from the shared authenticatorData, as for every other format.
  check("compound: the credential binding comes from the shared authenticatorData",
    Buffer.isBuffer(okRes.aaguid) && !!okRes.credentialPublicKey);

  // Metadata enforcement reads the ELEMENTS' paths. The top-level path is empty by design here, so
  // treating that as "nothing to anchor" would refuse every compound attestation out of hand --
  // including ones whose certificate-bearing elements do chain to the model's registered roots.
  // The elements here chain to a vendor root this project does not hold, so the reachable
  // assertion is that the verdict is a real lookup outcome and NOT the not-applicable short circuit.
  var mdsHelper = require("../helpers/mds-blob");
  var mdsFixture = await mdsHelper.mint({});
  var compoundMd = await pki.webauthn.verifyMetadataBlob(mdsFixture.blob,
    { rootCertificates: [mdsFixture.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  var compoundVerdict = await codeOfAsync(function () {
    return pki.webauthn.verify(compoundOf([PACKED, NONE]), clientHash("packed"),
      { metadata: compoundMd, time: new Date("2026-06-01T00:00:00Z") });
  });
  check("compound: metadata is applied to the elements' paths, not refused as not applicable",
    compoundVerdict !== "webauthn/metadata-not-applicable" && /^webauthn\/metadata-/.test(compoundVerdict));
  // Which identifier may name an element's entry is decided by THAT element's format, not by the
  // statement as a whole. A mixed compound holding a fido-u2f element (whose AAGUID is unsigned)
  // alongside a packed element (whose AAGUID is signed) must not force the packed element down the
  // certificate-identifier path -- a conforming entry indexed only by its AAGUID would not be found
  // there. The packed element here is the one whose lookup is observable: the catalogue lists the
  // authenticator's AAGUID, so an AAGUID-keyed lookup reaches an entry and the verdict is about its
  // anchors, whereas a certificate-keyed lookup could only ever report the model as unlisted.
  var MIXED_AAGUID = "11111111-1111-1111-1111-111111111111";
  var mixed = await mdsHelper.mintMixedCompound(MIXED_AAGUID);
  var mixedVerified = await pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash, {});
  check("compound: the mixed fixture verifies, with a path on each element",
    mixedVerified.attestationVerified === true && mixedVerified.compound.length === 2 &&
    mixedVerified.compound[0].trustPath.length > 0 && mixedVerified.compound[1].trustPath.length > 0);
  // The catalogue lists the packed element's model by AAGUID and the u2f element's certificate by
  // key identifier -- each element under the identifier its own format actually signs. Both must
  // resolve, which only happens when the choice is made per element.
  var u2fKeyId = require("../../lib/webauthn-mds.js").certKeyIdentifier(pki.schema.x509.parse(mixed.u2fCertDer));
  var mixedBlob = await mdsHelper.mint({ entries: [
    { aaguid: MIXED_AAGUID, statusReports: [{ status: "FIDO_CERTIFIED_L2" }],
      metadataStatement: { attestationRootCertificates: [mixed.rootDer.toString("base64")] } },
    { attestationCertificateKeyIdentifiers: [u2fKeyId], statusReports: [{ status: "FIDO_CERTIFIED_L2" }],
      metadataStatement: { attestationRootCertificates: [mixed.rootDer.toString("base64")] } },
  ] });
  var mixedMd = await pki.webauthn.verifyMetadataBlob(mixedBlob.blob,
    { rootCertificates: [mixedBlob.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  var mixedBound = await pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash,
    { metadata: mixedMd, time: new Date("2026-06-01T00:00:00Z") });
  check("compound: each element is looked up by the identifier its own format signs",
    mixedBound.attestationVerified === true && mixedBound.metadata.entries.length === 2 &&
    mixedBound.metadata.entries[0].aaguid === MIXED_AAGUID &&
    mixedBound.metadata.entries[1].keyIdentifiers.indexOf(u2fKeyId) !== -1);

  // An UNLISTED element must not launder a REVOKED sibling. The two governance failures are not
  // equal: `metadata-not-found` is the one a caller may fall back to pinned roots on, and that
  // fallback covers the whole statement. So if governance stopped at the first failing element, an
  // element the catalogue does not list could raise the fallback error before a listed-but-revoked
  // sibling is ever consulted -- and a compound's element order is not signed, so an attacker picks
  // it. The denial must win from EITHER position, and it must win even when pinned roots that would
  // otherwise accept the statement are supplied.
  var pinnedFallback = { rootCertificates: [mixed.rootDer], time: new Date("2026-06-01T00:00:00Z") };
  var revokedU2fOnly = await mdsHelper.mint({ entries: [
    // the packed element's AAGUID is absent -> that element MISSES the catalogue
    { attestationCertificateKeyIdentifiers: [u2fKeyId], statusReports: [{ status: "REVOKED", effectiveDate: "2026-02-01" }],
      metadataStatement: { attestationRootCertificates: [mixed.rootDer.toString("base64")] } },
  ] });
  var revokedMd = await pki.webauthn.verifyMetadataBlob(revokedU2fOnly.blob,
    { rootCertificates: [revokedU2fOnly.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  check("compound: an unlisted element cannot launder a revoked sibling into a pinned-root pass",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash,
        Object.assign({ metadata: revokedMd }, pinnedFallback));
    })) === "webauthn/metadata-status");
  // The same catalogue without the pinned-root fallback: still the denial, never the miss.
  check("compound: the denial outranks the miss with no fallback offered either",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash,
        { metadata: revokedMd, time: new Date("2026-06-01T00:00:00Z") });
    })) === "webauthn/metadata-status");
  // Resolving an entry is only half of governance; the path must also VALIDATE to the roots that
  // entry registers. Here the u2f element IS listed and healthy, but its entry registers a root its
  // path does not reach, while the caller's pinned roots would accept it. If the miss on the packed
  // element were reported before that chain check ran, the listed element would ride out on the
  // fallback without ever satisfying its own catalogue anchors -- the same bypass one phase later.
  var wrongAnchor = await mdsHelper.mint({ entries: [
    { attestationCertificateKeyIdentifiers: [u2fKeyId], statusReports: [{ status: "FIDO_CERTIFIED_L2" }],
      metadataStatement: { attestationRootCertificates: [mdsFixture.rootDer.toString("base64")] } },
  ] });
  var wrongAnchorMd = await pki.webauthn.verifyMetadataBlob(wrongAnchor.blob,
    { rootCertificates: [wrongAnchor.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  check("compound: a listed element must reach ITS OWN registered roots before a sibling's miss falls back",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash,
        Object.assign({ metadata: wrongAnchorMd }, pinnedFallback));
    })) !== "NO-THROW");

  // The documented combined configuration -- MDS-listed authenticators AND a model the
  // catalogue does not cover -- must WORK for a compound, not merely fail closed. Here the
  // u2f element is listed and chains to the root its own entry registers, while the packed
  // element is unlisted and is covered by the caller's pin. Falling the WHOLE statement back
  // onto the pin would re-judge the listed element against roots that have nothing to do with
  // it and refuse a conforming compound; the fallback applies only to what actually missed.
  // The two elements must chain to DIFFERENT roots, or the assertion cannot discriminate: with
  // one shared root the caller's pin also satisfies the listed element and a whole-statement
  // fallback passes for the wrong reason. Here the u2f element chains to root2 (which its
  // metadata entry registers) and the packed element to root1 (the caller's pin).
  var split = await mdsHelper.mintMixedCompound(MIXED_AAGUID, true);
  var splitU2fKid = require("../../lib/webauthn-mds.js").certKeyIdentifier(pki.schema.x509.parse(split.u2fCertDer));
  var listedU2fOnly = await mdsHelper.mint({ aaguid: null, keyIdentifiers: [splitU2fKid],
    anchors: [split.root2Der.toString("base64")] });
  var listedU2fMd = await pki.webauthn.verifyMetadataBlob(listedU2fOnly.blob,
    { rootCertificates: [listedU2fOnly.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  var combined = await pki.webauthn.verify(split.attestationObject, split.clientDataHash,
    { metadata: listedU2fMd, rootCertificates: [split.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  check("compound: a listed element and an unlisted one can be anchored by their own routes",
    combined.attestationVerified === true);
  // And the coverage says so. Reporting only the fallback's own count would understate a
  // statement whose elements were both anchored by different routes, and a caller enforcing
  // anchored === total would reject exactly the configuration this supports.
  check("compound: mixed-route coverage reports every element as anchored, not just the fallback's",
    combined.anchoredElements.total === 2 && combined.anchoredElements.anchored === 2);
  // That coverage travels from the metadata attempt to the fallback on the error the attempt
  // throws, so it is the one number a caller enforcing anchored === total reads. An accessor
  // installed for its name supplies it to every options object the verification builds, and the
  // accessor-options gate refuses the attestation rather than reading a value that can differ
  // between the check and the read.
  var coverageCode;
  var coveragePending = pki.webauthn.verify(split.attestationObject, split.clientDataHash,
    { metadata: listedU2fMd, rootCertificates: [split.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  Object.defineProperty(Object.prototype, "anchoredElements", {
    configurable: true,
    get: function () { return { total: 99, anchored: 99 }; },
    set: function () {},
  });
  try {
    coverageCode = await coveragePending.then(function () { return "NO-THROW"; }, function (e) { return e && e.code; });
  } finally { delete Object.prototype.anchoredElements; }
  check("compound: an accessor named for the coverage field cannot get a forged one accepted",
    coverageCode === "webauthn/bad-input");
  // And the verdict names BOTH routes and keeps the governed entries. Reporting only
  // "rootCertificates" would attribute the whole evaluation to the weaker half and drop the
  // catalogue entry that governed the listed element -- the part an auditor most needs.
  check("compound: a mixed-route verdict names both routes",
    combined.anchoredTo === "metadata+rootCertificates");
  check("compound: a mixed-route verdict keeps the metadata entries that governed",
    !!combined.metadata && Array.isArray(combined.metadata.entries) && combined.metadata.entries.length === 1);

  // And a compound where EVERY element misses still reports the miss, so the documented
  // pinned-roots fallback for models the catalogue does not cover keeps working.
  var listsNeither = await mdsHelper.mint({ entries: [
    { aaguid: "99999999-9999-9999-9999-999999999999", statusReports: [{ status: "FIDO_CERTIFIED_L2" }],
      metadataStatement: { attestationRootCertificates: [] } },
  ] });
  var neitherMd = await pki.webauthn.verifyMetadataBlob(listsNeither.blob,
    { rootCertificates: [listsNeither.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  var allMissed = await pki.webauthn.verify(mixed.attestationObject, mixed.clientDataHash,
    Object.assign({ metadata: neitherMd }, pinnedFallback));
  check("compound: when no element is listed at all, the pinned-roots fallback still applies",
    allMissed.attestationVerified === true && allMissed.anchoredTo === "rootCertificates");

  // A compound whose elements carry no certificate at all genuinely has nothing to anchor, and
  // that IS the not-applicable case -- so the distinction is drawn on the elements, not on the
  // (always empty) top-level path.
  check("compound: a compound with no certificate-bearing element is not applicable",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([NONE, el("none", cMap([]))]), clientHash("packed"),
        { metadata: compoundMd, time: new Date("2026-06-01T00:00:00Z") });
    })) === "webauthn/metadata-not-applicable");

  // Fail-closed policy: sec. 8.9 leaves the threshold to the relying party, and this toolkit
  // requires every element. A compound must not launder a failed element behind a passing one.
  var badPacked = el("packed", partsOf("packed").attStmt.bytes);
  check("compound: one failing element fails the whole statement", (await codeOfAsync(function () {
    // the packed element verified against the WRONG clientDataHash cannot verify
    return pki.webauthn.verify(compoundOf([badPacked, NONE]), clientHash("tpm"), {});
  })) === "webauthn/compound-element-failed");
  // Most format arms do their structural checks SYNCHRONOUSLY, so an element that fails before the
  // first await must be reported with the same element context as one that fails after it -- a
  // `none` element carrying a non-empty statement throws on the spot.
  var syncFail = el("none", cMap([[cText("x"), cText("y")]]));
  check("compound: an element that fails synchronously carries the same element context",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([syncFail, NONE]), clientHash("packed"), {});
    })) === "webauthn/compound-element-failed");

  // sec. 8.9 syntax: 2* elements, each exactly { fmt, attStmt }, and none of them compound.
  check("compound: fewer than two elements is refused",
    (await codeOfAsync(function () { return pki.webauthn.verify(compoundOf([NONE]), clientHash("packed"), {}); })) === "webauthn/bad-att-stmt");
  check("compound: a nested compound is refused (the syntax forbids it)",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([el("compound", cArr([NONE, NONE])), NONE]), clientHash("packed"), {});
    })) === "webauthn/bad-att-stmt");
  check("compound: an element carrying an unexpected field is refused",
    (await codeOfAsync(function () {
      var extra = cMap([[cText("fmt"), cText("none")], [cText("attStmt"), cMap([])], [cText("x"), cText("y")]]);
      return pki.webauthn.verify(compoundOf([extra, NONE]), clientHash("packed"), {});
    })) === "webauthn/bad-att-stmt");
  check("compound: an element with an unknown format is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([el("not-a-format", cMap([])), NONE]), clientHash("packed"), {});
    })) === "webauthn/unsupported-format");
  // sec. 8.1: identifiers match case-sensitively, so "None" is not "none".
  check("compound: a format identifier is matched case-sensitively",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([el("None", cMap([])), NONE]), clientHash("packed"), {});
    })) === "webauthn/unsupported-format");
  // An element whose attStmt has the wrong CBOR shape for its format never reaches the walk.
  check("compound: an element whose attStmt is the wrong CBOR shape is refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(compoundOf([el("none", cArr([])), NONE]), clientHash("packed"), {});
    })) === "webauthn/bad-att-stmt");
  // Not a spec rule -- a resource bound. Each element costs a verify and possibly a path validation.
  var many = [];
  for (var i = 0; i < 17; i++) many.push(NONE);
  check("compound: more nested statements than the verify bound is refused",
    (await codeOfAsync(function () { return pki.webauthn.verify(compoundOf(many), clientHash("packed"), {}); })) === "webauthn/bad-att-stmt");

  // The envelope is registry-driven: an array attStmt is legal ONLY for compound, and a map
  // attStmt is still refused for compound. Neither format's contract leaks into the other.
  // The map-shaped `none` must still parse -- called directly, so a regression surfaces as its own
  // throw rather than as a bare false.
  pki.webauthn.parseAttestationObject(attObjOf("none", [], AUTH_DATA));
  check("compound: a non-compound format still refuses an array attStmt", (function () {
    var arrayNone = cMap([[cText("fmt"), cText("none")], [cText("attStmt"), cArr([])],
      [cText("authData"), cBytes(AUTH_DATA)]]);
    return codeOf(function () { return pki.webauthn.parseAttestationObject(arrayNone); }) === "webauthn/bad-attestation-object";
  })());
  check("compound: a compound with a map attStmt is refused",
    codeOf(function () {
      return pki.webauthn.parseAttestationObject(attObjOf("compound", [], packed.authData.content));
    }) === "webauthn/bad-attestation-object");
}

// ---- android-safetynet (WebAuthn sec. 8.5) ----------------------------------
// Google retired the SafetyNet Attestation API, so there is no live producer to capture a vector
// from and none will exist again -- the surviving use is a relying party re-checking attestations it
// stored years ago. The statements below are therefore minted here: this toolkit's own issuer builds
// the chain and signs the JWS, which exercises every sec. 8.5 bind on the SHIPPED consumer path.
async function testAndroidSafetyNet() {
  var SN_TIME = new Date("2026-06-01T00:00:00Z");
  function b64uEnc(buf) { return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }

  // One builder serves the accept vector and every reject vector, each breaking exactly one bind.
  async function mint(o) {
    o = o || {};
    var NB = o.notBefore || new Date("2026-01-01T00:00:00Z"), NA = o.notAfter || new Date("2027-01-01T00:00:00Z");
    var rsa = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
    var rootKp = await pki.webcrypto.subtle.generateKey(rsa, true, ["sign", "verify"]);
    var leafKp = await pki.webcrypto.subtle.generateKey(rsa, true, ["sign", "verify"]);
    var rootSpki = Buffer.from(await pki.webcrypto.subtle.exportKey("spki", rootKp.publicKey));
    var leafSpki = Buffer.from(await pki.webcrypto.subtle.exportKey("spki", leafKp.publicKey));
    var rootName = [{ commonName: "Test Google Internet Authority" }];
    var rootDer = await pki.x509.sign({
      subject: rootName, subjectPublicKey: rootSpki, serialNumber: Buffer.from([1]), notBefore: NB, notAfter: NA,
      extensions: { basicConstraints: { critical: true, cA: true }, keyUsage: ["keyCertSign", "cRLSign"] },
    }, { key: rootKp.privateKey, name: rootName, publicKey: rootSpki });
    // The SAN host and the commonName are settable SEPARATELY. Minting both from one name is the
    // config in which this bind cannot fail: the authoritative SAN and the fallback agree, so a
    // check reading neither correctly still answers right. The two must be able to disagree.
    var host = o.hostname || "attest.android.com";
    var sanHost = o.sanHost === undefined ? host : o.sanHost;
    // `cn` sets the commonName independently. It was accepted and IGNORED, so the vector below that
    // claims a SAN-only leaf verifies "even when the commonName differs" was minting both names from
    // one string and passing vacuously. That is why a check reading the SAN through a field shape the
    // decoder never produces went unnoticed: the fallback it silently relied on gave the right answer.
    var cnHost = o.cn === undefined ? host : o.cn;
    var leafExts = { keyUsage: ["digitalSignature"] };
    // `sanEntries` sets the SAN to arbitrary GeneralName forms, which is how the middle case is
    // reachable: a SAN that is PRESENT but carries no dNSName at all.
    if (o.sanEntries) leafExts.subjectAltName = o.sanEntries;
    else if (!o.noSan) leafExts.subjectAltName = [{ dNSName: sanHost }];
    var leafDer = await pki.x509.sign({
      subject: [{ commonName: cnHost }], subjectPublicKey: leafSpki, serialNumber: Buffer.from([2]), notBefore: NB, notAfter: NA,
      extensions: leafExts,
    }, { key: rootKp.privateKey, name: rootName, publicKey: rootSpki });

    // crossSign terminates the x5c in a CROSS-SIGNED form of this fixture's own root: the root's
    // subject and public key, issued by an unrelated CA, so it carries the anchor's identity while
    // not being self-issued. It is the shape a self-issued test cannot recognize as the anchor.
    var crossDer = null;
    if (o.crossSign) {
      var xKp = await pki.webcrypto.subtle.generateKey(rsa, true, ["sign", "verify"]);
      var xSpki = Buffer.from(await pki.webcrypto.subtle.exportKey("spki", xKp.publicKey));
      crossDer = await pki.x509.sign({
        subject: rootName, subjectPublicKey: rootSpki, serialNumber: Buffer.from([44]), notBefore: NB, notAfter: NA,
        extensions: { basicConstraints: { critical: true, cA: true }, keyUsage: ["keyCertSign", "cRLSign"] },
      }, { key: xKp.privateKey, name: [{ commonName: "Cross Signing CA" }], publicKey: xSpki });
    }

    var authData = (function () {
      var m = pki.cbor.read.map(pki.cbor.decode(attObj("packed")));
      for (var i = 0; i < m.length; i++) if (pki.cbor.read.textString(m[i][0]) === "authData") return m[i][1].content;
      throw new Error("no authData in the KAT");
    })();
    var cdh = clientHash("packed");
    // sec. 8.5 bullet 3: the nonce is STANDARD base64 (not base64url) of SHA-256(authData||cdh).
    var nonce = o.nonce !== undefined ? o.nonce
      : crypto.createHash("sha256").update(Buffer.concat([authData, cdh])).digest().toString("base64");
    var header = { alg: o.alg || "RS256",
      x5c: o.x5cRaw || (o.x5c || [leafDer, crossDer || rootDer]).map(function (d) { return d.toString("base64"); }) };
    var payload = Object.assign({ nonce: nonce, timestampMs: 1767225600000, ctsProfileMatch: true, basicIntegrity: true }, o.payloadExtra || {});
    (o.payloadOmit || []).forEach(function (k) { delete payload[k]; });
    var h64 = b64uEnc(Buffer.from(JSON.stringify(header), "utf8"));
    var p64 = b64uEnc(Buffer.from(JSON.stringify(payload), "utf8"));
    var sig = Buffer.from(await pki.webcrypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" },
      (o.signWithRoot ? rootKp : leafKp).privateKey, Buffer.from(h64 + "." + p64, "ascii")));
    var jws = h64 + "." + p64 + "." + b64uEnc(o.badSig ? Buffer.alloc(sig.length, 9) : sig);
    var pairs = o.attStmtPairs || [[cText("ver"), cText("214516005")], [cText("response"), cBytes(Buffer.from(jws, "utf8"))]];
    return { attObj: attObjOf("android-safetynet", pairs, authData), cdh: cdh, rootDer: rootDer };
  }
  async function codeFor(mintOpts, optsOverride) {
    var f = await mint(mintOpts || {});
    var opts = Object.assign({ verifySafetyNetJws: true, safetyNetRoots: [f.rootDer], time: SN_TIME }, optsOverride || {});
    try { return await pki.webauthn.verify(f.attObj, f.cdh, opts); } catch (e) { return e.code || e.constructor.name; }
  }

  // The format is OFF unless the caller opts in, so the verdict for a caller who has not is
  // byte-identical to the one this format gave before the arm existed.
  var offCase = await mint({});
  check("safetynet: with the opt off the format is still unsupported",
    (await codeOfAsync(function () { return pki.webauthn.verify(offCase.attObj, offCase.cdh, {}); })) === "webauthn/unsupported-format");
  check("safetynet: opting in without a root is refused (no bundled root, no TOFU)",
    (await codeOfAsync(function () { return pki.webauthn.verify(offCase.attObj, offCase.cdh, { verifySafetyNetJws: true, time: SN_TIME }); })) === "webauthn/safetynet-no-root");
  check("safetynet: an empty root list is refused", (await codeFor({}, { safetyNetRoots: [] })) === "webauthn/safetynet-no-root");
  check("safetynet: a non-boolean opt is a config-time fault", (await codeFor({}, { verifySafetyNetJws: "yes" })) === "webauthn/bad-input");

  // sec. 8.5 bullet 5: a statement that satisfies every bind returns Basic with the x5c trust path.
  var okRes = await codeFor({});
  check("safetynet: a well-formed statement verifies as Basic with the x5c trust path",
    okRes && okRes.attestationVerified === true && okRes.fmt === "android-safetynet" &&
    okRes.attestationType === "Basic" && okRes.trustPath.length === 2);

  // A stored response's service chain has usually expired by the time the registration is examined,
  // which is why the format judges it at the signed timestamp rather than the current clock. A
  // later check of that SAME path -- the metadata anchor check -- has to use the same instant, or it
  // refuses the very registration the format verifier just accepted.
  // The chain here is genuinely expired now and valid only at the signed timestamp, so the vector
  // discriminates: an anchor check that reset the instant to the current clock would refuse it.
  var snStored = await mint({
    notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"),
    payloadExtra: { timestampMs: Date.UTC(2020, 5, 1) },
  });
  var snRes = await pki.webauthn.verify(snStored.attObj, snStored.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [snStored.rootDer] });
  check("safetynet: the instant the chain was judged at is surfaced",
    snRes.chainValidatedAt instanceof Date && snRes.chainValidatedAt.getTime() === Date.UTC(2020, 5, 1));
  // This attestation's x5c chain WAS validated -- against opts.safetyNetRoots, which the format
  // requires -- so a verdict of `anchoredTo: null` would say the path went unchecked, and a caller
  // enforcing `anchoredTo !== null` would refuse an attestation that is in fact anchored.
  check("safetynet: the route that anchored the path is named, not reported as unchecked",
    snRes.anchoredTo === "safetyNetRoots");
  check("safetynet: coverage is reported for the route that ran",
    !!snRes.anchoredElements && snRes.anchoredElements.total === 1 && snRes.anchoredElements.anchored === 1);
  // android-safetynet binds the whole authenticatorData (the nonce is its digest), so the AAGUID is
  // signed and the entry is keyed by it.
  var snAaguid = snRes.aaguid.toString("hex").replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  var snBlob = await require("../helpers/mds-blob").mint({ aaguid: snAaguid,
    anchors: [snStored.rootDer.toString("base64")] });
  var snMd = await pki.webauthn.verifyMetadataBlob(snBlob.blob,
    { rootCertificates: [snBlob.rootDer], time: new Date("2026-06-01T00:00:00Z") });
  // No opts.time is given, so the anchor check must fall back to the instant the format established
  // from signed data rather than to "now" -- against which this chain expired years ago.
  check("safetynet: metadata binds a stored response at the instant its own format judged it",
    (await pki.webauthn.verify(snStored.attObj, snStored.cdh,
      { verifySafetyNetJws: true, safetyNetRoots: [snStored.rootDer], metadata: snMd })).attestationVerified === true);
  // A second route does not erase the first: both anchored this path, and both are named.
  check("safetynet: metadata does not displace the format's own anchoring route",
    (await pki.webauthn.verify(snStored.attObj, snStored.cdh,
      { verifySafetyNetJws: true, safetyNetRoots: [snStored.rootDer], metadata: snMd })).anchoredTo
      === "metadata+safetyNetRoots");

  // Each bind, broken one at a time.
  check("safetynet: a nonce not bound to this registration is refused (bullet 3)",
    (await codeFor({ nonce: Buffer.alloc(32, 7).toString("base64") })) === "webauthn/safetynet-nonce-mismatch");
  check("safetynet: the nonce is standard base64, not base64url (bullet 3)",
    (await codeFor({ nonce: "not-the-right-nonce" })) === "webauthn/safetynet-nonce-mismatch");
  // The nonce bind is what stops a correctly signed response being replayed against other
  // authenticatorData. The digest is taken with the captured hash and then ENCODED to text before
  // the comparison, so capturing the hash alone leaves the encoding deciding the operand. Narrow to
  // a 32-byte buffer asked for base64: that is the digest and nothing else on this path, and a wider
  // replacement breaks the x5c decode before the gate is reached.
  var SN_WRONG = Buffer.alloc(32, 7).toString("base64");
  var realBufToString = Buffer.prototype.toString;
  var nonceEncCode;
  try {
    Buffer.prototype.toString = function (enc) {
      if (enc === "base64" && this.length === 32) return SN_WRONG;
      return realBufToString.apply(this, arguments);
    };
    nonceEncCode = await codeFor({ nonce: SN_WRONG });
  } finally {
    Buffer.prototype.toString = realBufToString;
  }
  check("safetynet: a replaced digest ENCODING cannot satisfy the nonce bind (bullet 3)",
    nonceEncCode === "webauthn/safetynet-nonce-mismatch");
  // A suffix of the expected name must not pass -- the match is exact, never a suffix or wildcard.
  // The subjectAltName is AUTHORITATIVE and the commonName is only a fallback for a leaf that has
  // no SAN, so the two must be able to disagree and the SAN must win both ways. Minting both names
  // from one string hides a check that reads neither correctly: the decoder returns
  // `{ names, bytes }` with each entry carrying `tagNumber`, so a check looking for a bare array of
  // `{ type: "dNSName" }` selects nothing and every leaf falls through to the commonName.
  check("safetynet: a leaf whose SAN names another host is refused, whatever its commonName says",
    (await codeFor({ sanHost: "other.example" })) === "webauthn/safetynet-bad-hostname");
  check("safetynet: a leaf issued to another hostname is refused (bullet 4)",
    (await codeFor({ hostname: "attest.android.com.evil.test" })) === "webauthn/safetynet-bad-hostname");
  // The hostname check is an ADMISSION gate, and it folds the leaf's name through
  // String.prototype.toLowerCase before comparing. Read off the live prototype, a co-resident
  // replacement that answers with the wanted name admits ANY leaf: the direction that matters is
  // that this one opens rather than denies.
  var realLower = String.prototype.toLowerCase;
  var swappedCode;
  try {
    // Narrow to the leaf's own name: replacing the fold for every string breaks an earlier step
    // (header and algorithm names fold too) and the probe never reaches the gate it is measuring.
    String.prototype.toLowerCase = function () {
      var s = realLower.call(this);
      return s === "other.example" ? "attest.android.com" : s;
    };
    swappedCode = await codeFor({ hostname: "other.example" });
  } finally {
    String.prototype.toLowerCase = realLower;
  }
  check("safetynet: the hostname gate still refuses under a replaced toLowerCase (" +
    swappedCode + ")", swappedCode === "webauthn/safetynet-bad-hostname");
  // The fold is not the whole gate: the membership WALK reaches the same `true`. A replaced
  // Array.prototype.some answering true for the decoded dNSName list passes the requirement whatever
  // the names compare as, and a replaced filter that drops the dNSName entries sends it down the
  // commonName fallback instead.
  var realSome = Array.prototype.some;
  var someCode, someFired = 0;
  try {
    Array.prototype.some = function (fn, thisArg) {
      // Match on the serialized entry rather than a guessed field name, so the probe ARRIVES: a
      // condition keyed to the wrong shape never fires and the check passes while the hole is open.
      // Any membership walk that answers the hostname question. The commonName fallback walks the
      // leaf's RDNs, so an `noSan` fixture is the one that exercises it; the dNSName branch of the
      // same function is captured the same way.
      if (this.length && this[0] && (this[0].type === "dNSName" || Array.isArray(this[0]) ||
          (this[0].name !== undefined && this[0].value !== undefined))) {
        someFired += 1; return true;
      }
      return realSome.call(this, fn, thisArg);
    };
    someCode = await codeFor({ noSan: true, hostname: "other.example" });
  } finally {
    Array.prototype.some = realSome;
  }
  check("safetynet: no hostname walk consults a replaced some (fired=" + someFired + ")",
    someFired === 0);
  check("safetynet: and the hostname gate still refuses (" +
    someCode + ")", someCode === "webauthn/safetynet-bad-hostname");
  // The SAN is classified as an array before it is examined, and that classification runs first.
  // Answering false leaves the entry list empty, so the authoritative SAN is never read and the
  // commonName fallback decides: a leaf whose SAN names another host while its CN names the wanted
  // one is then accepted. This fixture is exactly that pair.
  // The array classification that guards this SAN read is also captured, and it has NO vector here.
  // Three narrowings were tried and none measured the gate: a condition keyed to the decoded record's
  // field names never fired, and answering false for every array refuses earlier with
  // webauthn/safetynet-no-root because the roots list is classified the same way. A probe that is
  // refused for the wrong reason is indistinguishable from one that found nothing, so no check is
  // asserted rather than one that would pass whatever the code did. The CONTROL below still pins the
  // pair this fixture builds: a SAN naming another host beside a commonName naming the wanted one is
  // refused on the SAN, which is the behavior the classification exists to preserve.
  check("safetynet: a SAN for another host is refused even when the CN names the wanted one",
    (await codeFor({ hostname: "other.example", cn: "attest.android.com" })) === "webauthn/safetynet-bad-hostname");
  check("safetynet: a signature that does not verify is refused (bullet 4)",
    (await codeFor({ badSig: true })) === "webauthn/verify-failed");
  check("safetynet: a signature by a key other than the x5c leaf is refused (bullet 4)",
    (await codeFor({ signWithRoot: true })) === "webauthn/verify-failed");
  // The alg is pinned rather than read from the token -- the JWS algorithm-confusion class.
  check("safetynet: a JWS alg other than RS256 is refused",
    (await codeFor({ alg: "HS256" })) === "webauthn/unsupported-algorithm");
  check("safetynet: a header with no x5c chain is refused",
    (await codeFor({ x5c: [] })) === "webauthn/bad-att-stmt");
  // The hostname alone proves nothing: the chain must reach the root the CALLER supplied.
  var unrelated = await mint({});
  var subject = await mint({});
  check("safetynet: a chain that does not reach the supplied root is refused (bullet 4)",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(subject.attObj, subject.cdh,
        { verifySafetyNetJws: true, safetyNetRoots: [unrelated.rootDer], time: SN_TIME });
    })) === "webauthn/safetynet-cert-untrusted");
  check("safetynet: a chain outside its validity window is refused",
    (await codeFor({}, { time: new Date("2030-01-01T00:00:00Z") })) === "webauthn/safetynet-cert-untrusted");
  check("safetynet: a supplied root that is not a certificate is a config-time fault",
    (await codeFor({}, { safetyNetRoots: [Buffer.from([1, 2, 3])] })) === "webauthn/bad-input");
  // sec. 8.5 syntax: attStmt is exactly {ver, response} -- an extra field is a non-canonical
  // statement, refused before any field is trusted.
  check("safetynet: an attStmt carrying an unexpected field is refused",
    (await codeFor({ attStmtPairs: [[cText("ver"), cText("1")], [cText("response"), cBytes(Buffer.from("a.b.c", "utf8"))], [cText("extra"), cText("x")]] })) === "webauthn/bad-att-stmt");

  // ---- the certificate chain is bounded by COUNT, not only by entry size ----
  // Capping each entry's bytes does not bound how many there are, and each one costs a DER parse
  // and, downstream, a path validation. A chain longer than any real attestation is refused.
  var many = [];
  for (var mc = 0; mc < 11; mc++) many.push("AA==");
  check("safetynet: an x5c chain longer than the parse bound is refused",
    (await codeFor({ x5cRaw: many })) === "webauthn/bad-att-stmt");

  // ---- a JWS segment must be a JSON OBJECT ----
  // null, a number, a string and an array are all valid JSON, so the parse succeeds and any later
  // field read would escape this module's typed contract as a raw TypeError.
  function rawJws(headerJson, payloadJson) {
    var h = b64uEnc(Buffer.from(headerJson, "utf8")), p = b64uEnc(Buffer.from(payloadJson, "utf8"));
    return { attStmtPairs: [[cText("ver"), cText("1")],
      [cText("response"), cBytes(Buffer.from(h + "." + p + "." + b64uEnc(Buffer.alloc(8)), "utf8"))]] };
  }
  var nonObject = ["null", "42", "\"text\"", "[1,2]"];
  for (var nj = 0; nj < nonObject.length; nj++) {
    var asHeader = await codeFor(rawJws(nonObject[nj], "{}"));
    var asPayload = await codeFor(rawJws(JSON.stringify({ alg: "RS256", x5c: ["AA=="] }), nonObject[nj]));
    check("safetynet: a JWS header that is JSON " + nonObject[nj] + " is refused typed",
      asHeader === "webauthn/bad-att-stmt");
    check("safetynet: a JWS payload that is JSON " + nonObject[nj] + " is refused typed",
      asPayload === "webauthn/bad-att-stmt" || asPayload === "webauthn/bad-att-cert");
  }

  // ---- when the chain is judged ----
  // These attestations are historical, so a leaf valid at signing time is routinely expired now.
  // The signed timestamp in the response is what the chain is judged against by default, and an
  // explicit opts.time overrides it.
  var past = await mint({
    notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"),
    payloadExtra: { timestampMs: Date.UTC(2020, 5, 1) },
  });
  var histRes = await pki.webauthn.verify(past.attObj, past.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [past.rootDer] });
  check("safetynet: a stored attestation whose chain has since expired still verifies at its signed time",
    histRes.attestationVerified === true);
  check("safetynet: an explicit opts.time overrides the signed timestamp and refuses out of window",
    (await codeOfAsync(function () {
      return pki.webauthn.verify(past.attObj, past.cdh,
        { verifySafetyNetJws: true, safetyNetRoots: [past.rootDer], time: new Date("2026-06-01T00:00:00Z") });
    })) === "webauthn/safetynet-cert-untrusted");

  // ---- device-integrity signals: surfaced, and enforced only on request ----
  // The sec. 8.5 verification procedure never mentions these, so the attestation verdict does not
  // turn on them -- but a relying party cannot apply its own policy to a signal it never sees, so
  // they are surfaced, and a caller that asks for enforcement gets it.
  var failedCts = await codeFor({ payloadExtra: { ctsProfileMatch: false, basicIntegrity: false } });
  check("safetynet: a device that failed the compatibility suite still verifies per sec. 8.5",
    failedCts && failedCts.attestationVerified === true);
  check("safetynet: ... and the failing signals are surfaced for relying-party policy",
    failedCts.safetyNet.ctsProfileMatch === false && failedCts.safetyNet.basicIntegrity === false);
  check("safetynet: a passing device surfaces its signals too",
    (await codeFor({})).safetyNet.ctsProfileMatch === true);
  check("safetynet: opts.requireCtsProfileMatch refuses a device that failed",
    (await codeFor({ payloadExtra: { ctsProfileMatch: false } }, { requireCtsProfileMatch: true })) === "webauthn/safetynet-cts-profile");
  check("safetynet: opts.requireCtsProfileMatch refuses a response that omits the signal",
    (await codeFor({ payloadOmit: ["ctsProfileMatch"] }, { requireCtsProfileMatch: true })) === "webauthn/safetynet-cts-profile");
  check("safetynet: opts.requireCtsProfileMatch accepts a device that passed",
    (await codeFor({}, { requireCtsProfileMatch: true })).attestationVerified === true);
  check("safetynet: a non-boolean requireCtsProfileMatch is a config-time fault",
    (await codeFor({}, { requireCtsProfileMatch: "yes" })) === "webauthn/bad-input");
  check("safetynet: the gate does not block the format that can satisfy it",
    (await codeFor({}, { requireCtsProfileMatch: true })).attestationVerified === true);

  // The service chain reaches its anchors through the namespace's ONE anchoring walk, so it gets
  // that walk's anchor-stripping rule: a terminal certificate carrying the anchor's subject name
  // AND public key IS the anchor, whoever signed it. A cross-signed root -- the ordinary shape
  // during a CA rotation -- carries exactly that identity without being self-issued, and would
  // otherwise be left in the path and then fail to verify under an anchor that never issued it.
  check("safetynet: an x5c ending in a cross-signed form of the anchor still chains",
    (await codeFor({ crossSign: true })).attestationVerified === true);

  // ---- the remaining x5c / anchor shapes ----
  // An x5c entry is standard base64 of one DER certificate; neither half may be assumed.
  check("safetynet: an x5c entry that is not canonical base64 is refused",
    (await codeFor({ x5cRaw: ["not!base64!"] })) === "webauthn/bad-att-stmt");
  check("safetynet: an x5c entry that is not a certificate is refused",
    (await codeFor({ x5cRaw: [Buffer.from([1, 2, 3, 4]).toString("base64")] })) === "webauthn/bad-att-cert");
  check("safetynet: an x5c entry that is not a string is refused",
    (await codeFor({ x5cRaw: [42] })) === "webauthn/bad-att-stmt");
  // The response must be a three-part JWS compact serialization (RFC 7515 sec. 3.1) before any
  // field inside it is read -- an empty, mis-segmented, or undecodable response never reaches the
  // signature or the nonce.
  function rawResponse(text) {
    return { attStmtPairs: [[cText("ver"), cText("1")], [cText("response"), cBytes(Buffer.from(text, "utf8"))]] };
  }
  check("safetynet: an empty response is refused", (await codeFor(rawResponse(""))) === "webauthn/bad-att-stmt");
  check("safetynet: a response that is not three segments is refused",
    (await codeFor(rawResponse("only.two"))) === "webauthn/bad-att-stmt");
  check("safetynet: a response whose segments do not decode is refused",
    (await codeFor(rawResponse("!!!.@@@.###"))) === "webauthn/bad-att-stmt");
  // A leaf with no subjectAltName at all falls back to the commonName, the way hostname matching
  // has been specified since RFC 6125 -- and it still has to be the right name.
  // When a SAN is present it is authoritative and the commonName is not consulted: a leaf naming the
  // host ONLY in its SAN must verify, and one naming it only in a commonName it contradicts must not.
  var sanOnly = await codeFor({ cn: "wrong.example" });
  check("safetynet: a leaf naming the host in its SAN verifies even when the commonName differs",
    sanOnly && sanOnly.attestationVerified === true);
  check("safetynet: a SAN that names another host is refused even when the commonName is right",
    (await codeFor({ hostname: "other.example", cn: "attest.android.com" })) === "webauthn/safetynet-bad-hostname");
  // The middle case between those two: a SAN that is PRESENT but carries no dNSName. A present SAN
  // is authoritative whichever forms it holds, so the commonName must not be consulted, and a leaf
  // whose only name form is a URI does not bind the required host however its commonName reads.
  check("safetynet: a SAN carrying no dNSName is still authoritative, so the commonName is not read",
    (await codeFor({ sanEntries: [{ uniformResourceIdentifier: "https://attest.android.com/" }], cn: "attest.android.com" }))
      === "webauthn/safetynet-bad-hostname");
  check("safetynet: nor is it read when the SAN holds only an address",
    (await codeFor({ sanEntries: [{ iPAddress: "10.0.0.1" }], cn: "attest.android.com" }))
      === "webauthn/safetynet-bad-hostname");
  var noSanOk = await codeFor({ noSan: true });
  check("safetynet: a leaf naming the host only in its commonName verifies",
    noSanOk && noSanOk.attestationVerified === true && noSanOk.attestationType === "Basic");
  check("safetynet: a leaf whose commonName is another host is refused",
    (await codeFor({ noSan: true, hostname: "other.example" })) === "webauthn/safetynet-bad-hostname");
  // opts.time is optional; omitted, the chain is checked against now rather than the check being
  // skipped. The refusal side of the same branch is pinned by the explicit-time vector above ("a
  // chain outside its validity window is refused"), so an absent time cannot mean "do not check".
  var noTime = await mint({});
  var noTimeRes = await pki.webauthn.verify(noTime.attObj, noTime.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [noTime.rootDer] });
  check("safetynet: with no opts.time a currently-valid chain verifies", noTimeRes.attestationVerified === true);
  // A root may be handed over already parsed, not only as DER.
  var parsedRoot = await mint({});
  var parsedRes = await pki.webauthn.verify(parsedRoot.attObj, parsedRoot.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [pki.schema.x509.parse(parsedRoot.rootDer)], time: SN_TIME });
  check("safetynet: a root supplied as a parsed certificate is accepted", parsedRes.attestationVerified === true);
  check("safetynet: a root that is neither DER nor a certificate is a config-time fault",
    (await codeFor({}, { safetyNetRoots: [{}] })) === "webauthn/bad-input");
  // Several anchors are tried in turn, so a caller holding a rotation set is not forced to guess
  // which one applies -- and the first that validates ends the search.
  var multi = await mint({});
  var spare = await mint({});
  var firstOk = await pki.webauthn.verify(multi.attObj, multi.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [multi.rootDer, spare.rootDer], time: SN_TIME });
  check("safetynet: the first matching root of several ends the search", firstOk.attestationVerified === true);
  var secondOk = await pki.webauthn.verify(multi.attObj, multi.cdh,
    { verifySafetyNetJws: true, safetyNetRoots: [spare.rootDer, multi.rootDer], time: SN_TIME });
  check("safetynet: a later root in the list still anchors the chain", secondOk.attestationVerified === true);
  // Each root's bytes are copied before the next slot is read, so an accessor at index 1 that zeroes
  // the bytes at index 0 does not change what index 0 anchors.
  var snAccessorMint = await mint({});
  var snAccessorZero = Buffer.from(snAccessorMint.rootDer);
  var snAccessorList = [snAccessorZero];
  Object.defineProperty(snAccessorList, 1, { enumerable: true, configurable: true,
    get: function () { snAccessorZero.fill(0); return spare.rootDer; } });
  var snAccessorRes;
  try {
    snAccessorRes = await pki.webauthn.verify(snAccessorMint.attObj, snAccessorMint.cdh,
      { verifySafetyNetJws: true, safetyNetRoots: snAccessorList, time: SN_TIME });
  } catch (e) { snAccessorRes = e.code || e.constructor.name; }
  check("safetynet: an accessor at safetyNetRoots[1] that zeroes the bytes of [0] leaves [0] anchoring as passed (" +
    (snAccessorRes && snAccessorRes.attestationVerified !== undefined ? snAccessorRes.attestationVerified : snAccessorRes) + ")",
    snAccessorRes && snAccessorRes.attestationVerified === true);

  // opts.distrustedKeys reaches the x5c chain this format anchors through safetyNetRoots.
  var snDistrust = await mint({});
  async function snCode(extra) {
    try {
      return await pki.webauthn.verify(snDistrust.attObj, snDistrust.cdh,
        Object.assign({ verifySafetyNetJws: true, safetyNetRoots: [snDistrust.rootDer], time: SN_TIME }, extra));
    } catch (e) { return e.code || e.constructor.name; }
  }
  var snControl = await snCode({ distrustedKeys: [pki.trust.spkiDigest(spare.rootDer)] });
  check("safetynet: CONTROL a distrust list naming no key on the chain still anchors it",
    snControl && snControl.attestationVerified === true && snControl.anchoredTo === "safetyNetRoots");
  check("safetynet: a listed root key refuses the x5c chain",
    (await snCode({ distrustedKeys: [pki.trust.spkiDigest(snDistrust.rootDer)] })) === "webauthn/safetynet-cert-untrusted");
  check("safetynet: a malformed distrust list is bad-input, not an untrusted chain",
    (await snCode({ distrustedKeys: ["nope"] })) === "webauthn/bad-input");
}

// ---- clientDataJSON (WebAuthn sec. 5.8.1 / 7.1 / 7.2) -----------------------------------------
// The half of a response the signature covers by DIGEST and no signature check ever looks inside.
// These are attacker-chosen bytes, so the parse is fail-closed; the comparisons are the relying
// party's own state, so they run when the caller supplies it and say so when they did.
// Each expected* option is read to decide WHETHER to compare and read again for the value COMPARED,
// and then checked.<field> records that the comparison ran. Those are separate reads of one caller
// value, so an accessor could enter the branch on the challenge the ceremony issued and be compared
// against the one the response carries, leaving checked.challenge true for a comparison that never
// ran against the caller's value. Each option is taken once at entry.
function testClientDataOptionsReadOnce() {
  var issued = Buffer.alloc(16, 9);                       // what this ceremony issued
  var carried = Buffer.alloc(16, 4);                      // what the response actually carries
  var cd = _clientDataJson({});                           // carries `carried`

  // Controls: comparing against the carried challenge passes, against the issued one it does not.
  check("clientData: the carried challenge compares equal",
    pki.webauthn.parseClientData(cd, { expectedChallenge: carried }).checked.challenge === true);
  check("clientData: a different expected challenge is refused",
    codeOf(function () { return pki.webauthn.parseClientData(cd, { expectedChallenge: issued }); }) === "webauthn/client-data-mismatch");

  var reads = 0, opts = {};
  Object.defineProperty(opts, "expectedChallenge", {
    enumerable: true, configurable: true,
    get: function () { reads++; return reads === 1 ? issued : carried; },   // enter on issued, compare the carried one
  });
  check("clientData: an accessor-backed expectedChallenge cannot enter the branch on one value and be compared against another",
    codeOf(function () { return pki.webauthn.parseClientData(cd, opts); }) === "webauthn/client-data-mismatch");
  check("clientData: expectedChallenge is read exactly once", reads === 1);

  var oReads = 0, oOpts = {};
  Object.defineProperty(oOpts, "expectedOrigin", {
    enumerable: true, configurable: true,
    get: function () { oReads++; return oReads === 1 ? "https://attacker.example" : "https://example.com"; },
  });
  check("clientData: an accessor-backed expectedOrigin is compared against the value it was gated on",
    codeOf(function () { return pki.webauthn.parseClientData(cd, oOpts); }) === "webauthn/client-data-mismatch");
  check("clientData: expectedOrigin is read exactly once", oReads === 1);
}

async function testClientData() {
  testClientDataOptionsReadOnce();
  var cd = _clientDataJson({});
  var parsed = pki.webauthn.parseClientData(cd);
  check("clientData: type / origin / crossOrigin come back as they were",
    parsed.type === "webauthn.get" && parsed.origin === "https://example.com" && parsed.crossOrigin === false);
  check("clientData: the challenge comes back DECODED, so a caller compares bytes not spellings",
    Buffer.isBuffer(parsed.challenge) && parsed.challenge.equals(Buffer.alloc(16, 4)));
  check("clientData: with nothing to compare against, no comparison claims to have run",
    parsed.checked.type === false && parsed.checked.challenge === false && parsed.checked.origin === false);

  var bound = pki.webauthn.parseClientData(cd, { expectedType: "webauthn.get",
    expectedChallenge: Buffer.alloc(16, 4), expectedOrigin: "https://example.com" });
  check("clientData: the comparisons that ran are the ones reported",
    bound.checked.type === true && bound.checked.challenge === true && bound.checked.origin === true);
  check("clientData: an array of acceptable origins is accepted",
    pki.webauthn.parseClientData(cd, { expectedOrigin: ["https://other.example", "https://example.com"] })
      .checked.origin === true);

  // A registration response replayed into a login. Which ceremony a response belongs to is fixed by
  // the spec, not negotiated, so this is a refusal rather than a policy knob.
  check("clientData: a webauthn.create response is refused where a login was expected",
    codeOf(function () { return pki.webauthn.parseClientData(_clientDataJson({ type: "webauthn.create" }), { expectedType: "webauthn.get" }); })
      === "webauthn/client-data-mismatch");
  check("clientData: a challenge that is not the one issued is refused",
    codeOf(function () { return pki.webauthn.parseClientData(cd, { expectedChallenge: Buffer.alloc(16, 5) }); })
      === "webauthn/client-data-mismatch");
  // The origin is compared WHOLE. A prefix or suffix test is how a look-alike host passes.
  check("clientData: a look-alike origin does not match by prefix",
    codeOf(function () { return pki.webauthn.parseClientData(_clientDataJson({ origin: "https://example.com.attacker.tld" }), { expectedOrigin: "https://example.com" }); })
      === "webauthn/client-data-mismatch");
  check("clientData: an unknown ceremony type is refused outright",
    codeOf(function () { return pki.webauthn.parseClientData(Buffer.from(JSON.stringify({ type: "webauthn.sign", challenge: "AQID", origin: "https://example.com" }), "utf8")); })
      === "webauthn/bad-client-data");
  check("clientData: a challenge that is not base64url is refused",
    codeOf(function () { return pki.webauthn.parseClientData(Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: "not base64!", origin: "https://example.com" }), "utf8")); })
      === "webauthn/bad-client-data");
  check("clientData: malformed JSON is refused, not guessed at",
    codeOf(function () { return pki.webauthn.parseClientData(Buffer.from("{\"type\":", "utf8")); }) === "webauthn/bad-client-data");
  // A present-but-malformed member must not arrive looking like an absent one: a
  // caller making a cross-origin policy decision on topOrigin would read "the sender
  // wrote something that is not an origin" as "the sender said nothing".
  check("clientData: a topOrigin that is not a string is refused, not reported as absent",
    codeOf(function () { return pki.webauthn.parseClientData(Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: "AQID", origin: "https://example.com", topOrigin: 7 }), "utf8")); })
      === "webauthn/bad-client-data");
  check("clientData: a real topOrigin comes back",
    pki.webauthn.parseClientData(Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: "AQID", origin: "https://inner.example", topOrigin: "https://example.com" }), "utf8")).topOrigin === "https://example.com");

  check("clientData: a parsed object is refused -- the RAW bytes are what the digest covers",
    codeOf(function () { return pki.webauthn.parseClientData({ type: "webauthn.get" }); }) === "webauthn/bad-input");

  // topOrigin is COMPARABLE, not merely readable. In a cross-origin ceremony `origin` is the
  // framed document's and topOrigin names the page that framed it, so that is the value a relying
  // party's framing policy is about -- and a field a caller can only read is a field nobody checks.
  function cdBytes(o) { return Buffer.from(JSON.stringify(o), "utf8"); }
  var framed = cdBytes({ type: "webauthn.get", challenge: "AQID", origin: "https://inner.example", crossOrigin: true, topOrigin: "https://example.com" });
  var unframed = cdBytes({ type: "webauthn.get", challenge: "AQID", origin: "https://example.com" });
  check("clientData: an accepted topOrigin reports the check as run",
    pki.webauthn.parseClientData(framed, { expectedTopOrigin: "https://example.com" }).checked.topOrigin === true);
  check("clientData: a list of acceptable top-level origins is accepted",
    pki.webauthn.parseClientData(framed, { expectedTopOrigin: ["https://other.example", "https://example.com"] }).checked.topOrigin === true);
  check("clientData: a topOrigin outside the list is refused",
    codeOf(function () { return pki.webauthn.parseClientData(framed, { expectedTopOrigin: "https://example.com.attacker.tld" }); }) === "webauthn/client-data-mismatch");
  // Compared WHOLE, like origin: a prefix must not pass for the value it is a prefix of.
  check("clientData: a topOrigin prefix does not match",
    codeOf(function () { return pki.webauthn.parseClientData(framed, { expectedTopOrigin: "https://example.co" }); }) === "webauthn/client-data-mismatch");
  // A response with no topOrigin is not framed at all, so an origin list has nothing to accept.
  check("clientData: an absent topOrigin does not satisfy a list of acceptable ones",
    codeOf(function () { return pki.webauthn.parseClientData(unframed, { expectedTopOrigin: "https://example.com" }); }) === "webauthn/client-data-mismatch");
  // null is the policy an origin list cannot express: this ceremony must not be framed.
  check("clientData: expectedTopOrigin null accepts an unframed ceremony",
    pki.webauthn.parseClientData(unframed, { expectedTopOrigin: null }).checked.topOrigin === true);
  check("clientData: expectedTopOrigin null refuses a framed one",
    codeOf(function () { return pki.webauthn.parseClientData(framed, { expectedTopOrigin: null }); }) === "webauthn/client-data-mismatch");
  check("clientData: a check that was not requested reports as not run",
    pki.webauthn.parseClientData(framed).checked.topOrigin === false);
  // Whether a ceremony was framed is stated by TWO fields, and reading one without the other lets a
  // response answer with the field it left out. A response declaring itself cross-origin while
  // omitting the origin must not satisfy "must not be framed".
  var framedNoOrigin = cdBytes({ type: "webauthn.get", challenge: "AQID", origin: "https://inner.example", crossOrigin: true });
  check("clientData: a cross-origin ceremony that names no top origin is still framed",
    codeOf(function () { return pki.webauthn.parseClientData(framedNoOrigin, { expectedTopOrigin: null }); }) === "webauthn/client-data-mismatch");
  // And the mirror: an allow-list of framing pages is a statement about a framed ceremony, so a
  // response that does not say it was framed has nothing for the list to accept.
  var topWithoutCross = cdBytes({ type: "webauthn.get", challenge: "AQID", origin: "https://inner.example", topOrigin: "https://example.com" });
  check("clientData: a topOrigin on a ceremony that does not declare itself cross-origin is refused",
    codeOf(function () { return pki.webauthn.parseClientData(topWithoutCross, { expectedTopOrigin: "https://example.com" }); }) === "webauthn/client-data-mismatch");
  check("clientData: an unusable expectedTopOrigin is a config-time fault",
    codeOf(function () { return pki.webauthn.parseClientData(framed, { expectedTopOrigin: [] }); }) === "webauthn/bad-input");
  check("clientData: ...and so is a non-string entry",
    codeOf(function () { return pki.webauthn.parseClientData(framed, { expectedTopOrigin: [7] }); }) === "webauthn/bad-input");
}

// ---- assertion verification (WebAuthn sec. 7.2) -----------------------------------------------
// The half of WebAuthn every login runs. The authenticator signs authenticatorData ||
// SHA-256(clientDataJSON) as RAW bytes -- no COSE_Sign1 wrapper -- with an ES256 signature in
// ASN.1 DER, so a COSE message verifier is the wrong tool and fails on structure first.
async function testAssertion() {
  var ad = _assertAuthData({ uv: true });
  var cd = _clientDataJson({});
  var sig = _assertSig(ad, cd);
  var stored = pki.webauthn.parseAuthenticatorData(
    Buffer.concat([_sha256(Buffer.from("example.com", "utf8")), Buffer.from([0x41]), _u32(5),
      Buffer.alloc(16, 2), _u16(16), Buffer.alloc(16, 3), _EC_COSE])).credentialPublicKey;

  check("assertion: a bare authenticatorData parses without an attestation-object wrapper",
    pki.webauthn.parseAuthenticatorData(ad).signCount === 9 &&
    pki.webauthn.parseAuthenticatorData(ad).flags.at === false);

  var res = await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
    signature: sig, credentialPublicKey: stored });
  check("assertion: a genuine signature over authenticatorData || SHA-256(clientDataJSON) verifies",
    res.signatureVerified === true && res.signCount === 9);
  check("#78 valid aliases signatureVerified on the webauthn assertion verdict", res.valid === true && res.valid === res.signatureVerified);
  // Each byte field the verdict is computed over is SNAPSHOTTED by a walk over their names, so a walk
  // that visits nothing leaves the caller's own buffers in place and they can be rewritten between
  // this call returning its promise and the verification running. Substituting authenticatorData with
  // a signature that matches it then verifies, so the verdict describes bytes the call never saw.
  var walkAd = Buffer.from(ad), walkSig = Buffer.from(sig);
  var otherAd = _assertAuthData({ signCount: 4096 });
  var otherSig = _assertSig(otherAd, cd);
  var realForEachA = Array.prototype.forEach;
  var swapped;
  try {
    Array.prototype.forEach = function () { return undefined; };
    var p = pki.webauthn.verifyAssertion({ authenticatorData: walkAd, clientDataJSON: cd,
      signature: walkSig, credentialPublicKey: stored });
    otherAd.copy(walkAd); otherSig.copy(walkSig);     // the window the snapshot exists to close
    swapped = await p;
  } catch (e) {
    swapped = e.code || e.constructor.name;
  } finally {
    Array.prototype.forEach = realForEachA;
  }
  check("assertion: a walk that visits nothing cannot leave the verified bytes rewritable",
    swapped && swapped.signCount === 9);
  // The verdict ends the prototype lookup for `then` on itself, so resolving it does not hand an
  // inherited accessor the verdict as a receiver. verdict-shield.test.js drives that behavior.
  check("the webauthn assertion verdict owns then", Object.prototype.hasOwnProperty.call(res, "then") && res.then === undefined);

  // The registration -> store -> login round trip. `verify` hands back a credential key, the relying
  // party persists it, and a login months later needs it again. Bytes are the durable form: the
  // returned object holds Buffers, so a JSON round trip through any datastore returns
  // {"type":"Buffer","data":[...]} rather than the object that went in. So the bare COSE key has to
  // be reachable both ways -- as a parser in its own right, and as an accepted input -- or a caller
  // has to fabricate an authenticatorData that never existed just to reach their own key.
  // The counter rule's THREE outcomes stay distinguishable. `signCountChecked` exists to tell a
  // relying party whether it has cloned-authenticator detection on this credential, and the 0/0
  // case -- an authenticator that implements no counter, which WebAuthn permits -- deliberately
  // skips the comparison. Reporting `true` there claims a detection that cannot happen, and a bare
  // `false` would be indistinguishable from "the caller never asked".
  var noCounter = await pki.webauthn.verifyAssertion({ authenticatorData: _assertAuthData({ signCount: 0 }),
    clientDataJSON: cd, signature: _assertSig(_assertAuthData({ signCount: 0 }), cd),
    credentialPublicKey: stored, previousSignCount: 0 });
  check("assertion: the 0/0 no-counter case reports the rule as waived, not as checked",
    noCounter.signCountChecked === "not-supported");
  check("assertion: no previousSignCount reports the rule as not requested", res.signCountChecked === false);
  var counted = await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
    signature: sig, credentialPublicKey: stored, previousSignCount: 5 });
  check("assertion: ...and an advancing counter reports it ran", counted.signCountChecked === true);

  var reparsed = pki.webauthn.parseCoseKey(_EC_COSE);
  check("assertion: a stored COSE key parses on its own, with no authenticatorData wrapper",
    reparsed && reparsed.kty === stored.kty && reparsed.alg === stored.alg &&
    Buffer.isBuffer(reparsed.x) && reparsed.x.equals(stored.x));
  var fromBytes = await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
    signature: sig, credentialPublicKey: _EC_COSE });
  check("assertion: the stored COSE key BYTES are accepted directly, not only the parsed object",
    fromBytes.signatureVerified === true);
  // Bytes that are not a COSE key are still refused, and as a typed verdict rather than a raw fault.
  check("assertion: bytes that are not a COSE key are refused",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
        signature: sig, credentialPublicKey: Buffer.from([1, 2, 3]) });
    })) === "webauthn/bad-cose-key");
  // ONE accepted set of byte forms across the namespace. A relying party computes the clientData
  // hash with crypto.subtle.digest, which yields an ArrayBuffer, and holds the response fields as
  // the ArrayBuffers WebAuthn hands it -- so a verb that took only a Buffer refused the natural
  // output of the API it exists to serve, while the argument beside it accepted the same form.
  // Exact-length copies: a Node Buffer's `.buffer` is the shared allocation pool, so reaching for
  // it would hand over thousands of unrelated bytes rather than these.
  function ab(buf) { var u = new Uint8Array(buf.length); u.set(buf); return u.buffer; }
  function dv(buf) { return new DataView(ab(buf)); }
  var asAb = await pki.webauthn.verifyAssertion({ authenticatorData: ab(ad), clientDataJSON: ab(cd),
    signature: ab(sig), credentialPublicKey: ab(_EC_COSE) });
  check("assertion: every byte field is accepted as an ArrayBuffer", asAb.signatureVerified === true);
  var asDv = await pki.webauthn.verifyAssertion({ authenticatorData: dv(ad), clientDataJSON: dv(cd),
    signature: dv(sig), credentialPublicKey: dv(_EC_COSE) });
  check("assertion: ...and as a DataView", asDv.signatureVerified === true);
  var hashOnly = await pki.webauthn.verifyAssertion({ authenticatorData: ab(ad),
    clientDataHash: ab(crypto.createHash("sha256").update(cd).digest()), signature: ab(sig), credentialPublicKey: stored });
  check("assertion: the clientDataHash form takes an ArrayBuffer, which is what subtle.digest returns",
    hashOnly.signatureVerified === true);
  check("assertion: a wrong-length hash is still refused whatever form it arrived in",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataHash: ab(Buffer.alloc(31, 1)),
        signature: sig, credentialPublicKey: stored });
    })) === "webauthn/bad-input");
  check("assertion: something that is not bytes at all is refused by name",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: "{\"type\":\"webauthn.get\"}",
        signature: sig, credentialPublicKey: stored });
    })) === "webauthn/bad-input");
  check("parse: parseAuthenticatorData takes an ArrayBuffer", pki.webauthn.parseAuthenticatorData(ab(ad)).signCount >= 0);
  check("parse: parseCoseKey takes a DataView", pki.webauthn.parseCoseKey(dv(_EC_COSE)).alg === -7);
  check("parse: parseClientData takes an ArrayBuffer", pki.webauthn.parseClientData(ab(cd)).type === "webauthn.get");

  // The framing expectation reaches through verifyAssertion, not only the reader it forwards to --
  // an expectation the assertion verb does not thread is one a relying party sets and never gets.
  check("assertion: expectedTopOrigin null is threaded to the clientData reader",
    (await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd, signature: sig,
      credentialPublicKey: stored, expectedTopOrigin: null })).clientData.checked.topOrigin === true);
  check("assertion: ...and refuses a response whose framing the caller did not accept",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd, signature: sig,
        credentialPublicKey: stored, expectedTopOrigin: "https://example.com" });
    })) === "webauthn/client-data-mismatch");
  // Without the JSON there is nothing to compare it against, so it is refused rather than ignored.
  check("assertion: expectedTopOrigin with only a clientDataHash is a config-time fault",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad,
        clientDataHash: crypto.createHash("sha256").update(cd).digest(), signature: sig,
        credentialPublicKey: stored, expectedTopOrigin: null });
    })) === "webauthn/bad-input");

  check("assertion: the field is signatureVerified, never a bare `verified`", res.verified === undefined);
  check("assertion: the ceremony type is checked whenever the JSON is supplied",
    res.clientData.checked.type === true && res.clientData.type === "webauthn.get");
  check("assertion: a counter not compared says so rather than implying it passed",
    res.signCountChecked === false);

  check("assertion: a signature over other bytes does not verify",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: _assertAuthData({ signCount: 10 }),
        clientDataJSON: cd, signature: sig, credentialPublicKey: stored });
    })) === "webauthn/bad-signature");

  // sec. 7.2 step 21: a counter that fails to advance is the signal of a cloned authenticator.
  check("assertion: previousSignCount refuses a counter that does not advance",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd, signature: sig,
        credentialPublicKey: stored, previousSignCount: 9 });
    })) === "webauthn/sign-count-not-advanced");
  // ... and only from an AUTHENTIC assertion. A counter that fails to advance means
  // two authenticators hold one credential -- an alarm a relying party acts on. If it
  // were judged before the signature, anyone could raise that alarm with arbitrary
  // bytes and have a credential revoked.
  check("assertion: a bad signature is reported as such, never as a cloned authenticator",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
        signature: Buffer.alloc(sig.length, 0x41), credentialPublicKey: stored, previousSignCount: 99 });
    })) === "webauthn/bad-signature");

  check("assertion: a counter that advances is accepted and reported as checked",
    (await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd, signature: sig,
      credentialPublicKey: stored, previousSignCount: 8 })).signCountChecked === true);
  // An authenticator that implements no counter reports 0 forever, which the spec permits.
  var zeroAd = _assertAuthData({ signCount: 0 });
  var zeroCd = _clientDataJson({});
  check("assertion: the 0/0 case an authenticator without a counter reports is accepted",
    (await pki.webauthn.verifyAssertion({ authenticatorData: zeroAd, clientDataJSON: zeroCd,
      signature: _assertSig(zeroAd, zeroCd), credentialPublicKey: stored, previousSignCount: 0 })).signCount === 0);

  check("assertion: expectedRpId refuses a response produced for another relying party",
    (await codeOfAsync(function () {
      var other = _assertAuthData({ rpId: "attacker.example" });
      return pki.webauthn.verifyAssertion({ authenticatorData: other, clientDataJSON: cd,
        signature: _assertSig(other, cd), credentialPublicKey: stored, expectedRpId: "example.com" });
    })) === "webauthn/rp-id-mismatch");
  check("assertion: requireUserVerification refuses a UV-clear response",
    (await codeOfAsync(function () {
      var noUv = _assertAuthData({});
      return pki.webauthn.verifyAssertion({ authenticatorData: noUv, clientDataJSON: cd,
        signature: _assertSig(noUv, cd), credentialPublicKey: stored, requireUserVerification: true });
    })) === "webauthn/user-verification-required");

  // A registration response replayed as a login, driven through the shipped verb.
  check("assertion: a webauthn.create clientData is refused as a login response",
    (await codeOfAsync(function () {
      var regCd = _clientDataJson({ type: "webauthn.create" });
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: regCd,
        signature: _assertSig(ad, regCd), credentialPublicKey: stored });
    })) === "webauthn/client-data-mismatch");

  // The digest form stays available for a caller that computed it -- but the checks that read the
  // JSON cannot be claimed over bytes this call never saw.
  check("assertion: the clientDataHash form still verifies",
    (await pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataHash: _sha256(cd),
      signature: sig, credentialPublicKey: stored })).signatureVerified === true);
  check("assertion: expectedChallenge without the JSON is refused rather than silently skipped",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataHash: _sha256(cd),
        signature: sig, credentialPublicKey: stored, expectedChallenge: Buffer.alloc(16, 4) });
    })) === "webauthn/bad-input");
  check("assertion: supplying BOTH clientDataJSON and clientDataHash is refused as ambiguous",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd,
        clientDataHash: _sha256(cd), signature: sig, credentialPublicKey: stored });
    })) === "webauthn/bad-input");
  // The descriptor and its buffers are the CALLER's memory, and verification runs a
  // microtask later. A caller that reuses or zeroizes them on the next line would
  // otherwise have the verification read what it wrote -- so an assertion that did
  // not verify could be swapped for one that does, after the call was made.
  var liveAd = Buffer.from(ad), liveCd = Buffer.from(cd), liveSig = Buffer.from(sig);
  var live = { authenticatorData: liveAd, clientDataJSON: liveCd, signature: liveSig,
    credentialPublicKey: stored };
  var livePromise = pki.webauthn.verifyAssertion(live);
  liveAd.fill(0); liveCd.fill(0); liveSig.fill(0);          // zeroized on the very next line
  live.credentialPublicKey = {};
  var liveRes = null, liveErr = null;
  try { liveRes = await livePromise; } catch (e) { liveErr = e; }
  check("assertion: buffers zeroized after the call do not change what was verified",
    liveErr === null && liveRes.signatureVerified === true && liveRes.signCount === 9);

  // ...and the same in the direction that matters: a FAILING assertion cannot be
  // rescued by writing a good one into the caller's buffers after the call.
  var badSig = Buffer.alloc(sig.length, 0x41);
  var swap = { authenticatorData: Buffer.from(ad), clientDataJSON: Buffer.from(cd),
    signature: badSig, credentialPublicKey: stored };
  var swapPromise = pki.webauthn.verifyAssertion(swap);
  sig.copy(badSig);                                         // the good signature, too late
  check("assertion: a good signature written in after the call does not rescue a bad one",
    (await codeOfAsync(function () { return swapPromise; })) === "webauthn/bad-signature");

  check("assertion: an unknown input key is refused rather than silently ignored",
    (await codeOfAsync(function () {
      return pki.webauthn.verifyAssertion({ authenticatorData: ad, clientDataJSON: cd, signature: sig,
        credentialPublicKey: stored, requireUserPrescence: true });
    })) === "webauthn/bad-input");
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
