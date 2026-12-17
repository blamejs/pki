// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.jose (RFC 7515 JWS / RFC 7518 JWA / RFC 7638 thumbprint).
 * RED-first: pki.jose is undefined until the module lands, so every vector
 * throws. Strict base64url + a duplicate-rejecting bounded JSON reader are the
 * two engine gaps; the alg registry, JWS sign/verify against the three profiles,
 * and JWK thumbprints compose on top.
 */

var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var C = require("../../lib/constants");
var subtle = require("../../lib/webcrypto").webcrypto.subtle;

function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }
async function acode(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }

var OUTER = { profile: "acme-outer" };
function outerHeader(o) { o = o || {}; var h = { alg: o.alg || "ES256", nonce: o.nonce !== undefined ? o.nonce : "AAAA", url: o.url !== undefined ? o.url : "https://ca.example/o" }; if (o.jwk) h.jwk = o.jwk; if (o.kid) h.kid = o.kid; if (o.extra) Object.keys(o.extra).forEach(function (k) { h[k] = o.extra[k]; }); return h; }

// ---- JWS sign/verify (jose, ACME outer profile) ----------------------
async function testJws() {
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ecJwk = await subtle.exportKey("jwk", ec.publicKey);
  var jws = await pki.jose.sign({ protected: outerHeader({ jwk: ecJwk }), payload: Buffer.from("{}"), key: ec.privateKey });
  // 25. a well-formed ES256 JWS verifies; one flipped signature byte fails.
  var v = await pki.jose.verify(jws, OUTER);
  check("25. ES256 JWS verify + payload", v.header.alg === "ES256" && v.payload.equals(Buffer.from("{}")));
  var flipped = Object.assign({}, jws, { signature: pki.jose.base64url.encode((function () { var b = Buffer.from(pki.jose.base64url.decode(jws.signature)); b[0] ^= 1; return b; })()) });
  check("25b. flipped signature fails", (await acode(function () { return pki.jose.verify(flipped, OUTER); })) === "jose/verify-failed");
  // `key` NAMES the key a message must be signed under and `profile` selects the header rules, so
  // both NARROW what verifies. A misspelling of either silently widens it back to the default: the
  // caller asked for something stricter and got the looser behavior, with nothing said.
  check("25c. an unknown verify option is refused, not swallowed",
    (await acode(function () { return pki.jose.verify(jws, { profile: "acme-outer", keys: ecJwk }); })) === "jose/bad-input");
  check("25d. ...and an unknown sign option likewise",
    (await acode(function () { return pki.jose.sign({ protected: outerHeader({ jwk: ecJwk }), payload: Buffer.from("{}"), key: ec.privateKey, profiel: "acme-outer" }); })) === "jose/bad-input");
  // The public JWK has two sources and the embedded one wins, so opts.jwk is read in kid mode
  // only. Supplied beside a header that embeds its own, it selected nothing: the signature
  // parameters came from the header's key while the caller had named a different one.
  var rsaPair = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var rsaPubJwk = await subtle.exportKey("jwk", rsaPair.publicKey);
  check("25e. opts.jwk beside a header that embeds one -> jose/bad-input",
    (await acode(function () { return pki.jose.sign({ protected: outerHeader({ jwk: ecJwk }), payload: Buffer.from("{}"), key: ec.privateKey, jwk: rsaPubJwk }); })) === "jose/bad-input");
  check("25f. opts.jwk in kid mode is still read",
    (await pki.jose.sign({ protected: outerHeader({ kid: "https://ca.example/acct/1" }), payload: Buffer.from("{}"), key: ec.privateKey, jwk: ecJwk })).signature != null);
  // The header is a caller-owned object, so a getter can answer each read differently. Serializing
  // it once and reading the snapshot means the header validated, the header embedded and the key
  // confirmed against the signature are the same values: below, a private JWK offered to the
  // serializer alone would otherwise be published in a header that passed the public-only check.
  var privJwk = await subtle.exportKey("jwk", ec.privateKey);
  function serializesAs(value, shipped) {
    var o = Object.assign({}, value);
    Object.defineProperty(o, "toJSON", { enumerable: false, value: function () { return shipped; } });
    return o;
  }
  // The public-only check reads own members; the serializer asks the object what to emit. Split
  // apart, the JWK that passed the check is not the JWK that ships.
  check("25g. a jwk that serializes its private half -> jose/private-key-material",
    (await acode(function () {
      return pki.jose.sign({ protected: outerHeader({ jwk: serializesAs(ecJwk, privJwk) }), payload: Buffer.from("{}"), key: ec.privateKey });
    })) === "jose/private-key-material");
  // Same split on the algorithm: validated as ES256, shipped as something the profile forbids.
  check("25h. a header that serializes a different alg is judged on what it ships",
    (await acode(function () {
      return pki.jose.sign({ protected: serializesAs(outerHeader({ jwk: ecJwk }), { alg: "none", nonce: "AAAA", url: "https://ca.example/o", jwk: ecJwk }), payload: Buffer.from("{}"), key: ec.privateKey });
    })) === "jose/bad-alg");
  // Serializing the header runs the caller's own code, and that code can reach the options bag it
  // is being checked against. The door runs first, so a misspelling cannot delete itself.
  var selfErasing = { alg: "ES256", nonce: "AAAA", url: "https://ca.example/o", jwk: ecJwk };
  var bag = { protected: selfErasing, payload: Buffer.from("{}"), key: ec.privateKey, profiel: "acme-outer" };
  Object.defineProperty(selfErasing, "toJSON", {
    enumerable: false,
    value: function () { delete bag.profiel; return { alg: "ES256", nonce: "AAAA", url: "https://ca.example/o", jwk: ecJwk }; },
  });
  check("25i. an option the header's own code deletes is still refused",
    (await acode(function () { return pki.jose.sign(bag); })) === "jose/bad-input");
  // A header that cannot be serialized is refused rather than reaching the signer.
  var circular = { alg: "ES256", nonce: "AAAA", url: "https://ca.example/o", jwk: ecJwk };
  circular.self = circular;
  check("25j. an unserializable protected header -> jose/bad-header",
    (await acode(function () { return pki.jose.sign({ protected: circular, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-header");

  // 25c-25f. A caller who supplies opts.key is naming the key the message must be signed under.
  // The acme-outer profile also permits an embedded jwk, and when both are present the message
  // chose one of them -- so preferring the embedded jwk lets the sender pick which key verifies
  // it, which is the whole question opts.key was asked to settle. The two must agree, compared as
  // RFC 7638 thumbprints so member order and any extra members cannot make equal keys look
  // different. The verdict names which key was used, so "checked against my key" is
  // distinguishable from "checked against the message's own".
  var other = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var otherJwk = await subtle.exportKey("jwk", other.publicKey);
  check("25c. a JWS whose embedded jwk disagrees with opts.key is refused",
    (await acode(function () { return pki.jose.verify(jws, Object.assign({}, OUTER, { key: otherJwk })); })) === "jose/key-mismatch");
  check("25d. ...and agreeing keys verify, naming opts.key as the one used",
    (await pki.jose.verify(jws, Object.assign({}, OUTER, { key: ecJwk }))).keySource === "opts.key");

  /* The JWS is the CALLER's object, and the same rule the module already applies to `opts` applies to it:
     a member reached through an accessor answers every read separately, so a field read more than once
     need not answer the same twice. `protected` decides the header the profile rules are applied to AND
     the signing input the signature is checked over; `signature` and `payload` likewise reach the
     verification. Read repeatedly, the rules can be applied to one message and the signature checked over
     another, and the verdict can describe a header that is not the one it verified.

     The observable is the READ COUNT, not a swapped value: asserting "the verdict names the original url"
     is satisfied both by a correct implementation and by one that verified the other message and reported
     the first header, so it cannot tell them apart. Counting reads can. */
  var counts = { protected: 0, signature: 0, payload: 0 };
  var probe = {};
  ["protected", "signature", "payload"].forEach(function (k) {
    Object.defineProperty(probe, k, {
      enumerable: true, get: function () { counts[k] += 1; return jws[k]; },
    });
  });
  var probed = await pki.jose.verify(probe, Object.assign({}, OUTER, { key: ecJwk }));
  check("25e. CONTROL the accessor-backed JWS still verifies, so the counts below are from a real run",
    probed.header.url === "https://ca.example/o");
  check("25f. each JWS member is read exactly once, so no accessor can answer two reads differently " +
    "(protected " + counts.protected + ", signature " + counts.signature + ", payload " + counts.payload + ")",
    counts.protected === 1 && counts.signature === 1 && counts.payload === 1);
  // Member order must not decide the outcome: the same key written differently still agrees.
  var reordered = { crv: ecJwk.crv, y: ecJwk.y, x: ecJwk.x, kty: ecJwk.kty };
  check("25e. ...compared canonically, so member order does not make an equal key disagree",
    (await pki.jose.verify(jws, Object.assign({}, OUTER, { key: reordered }))).keySource === "opts.key");
  check("25f. with no opts.key the embedded jwk is used and the verdict says so",
    (await pki.jose.verify(jws, OUTER)).keySource === "embedded-jwk");
  // The embedded jwk is the signer's PUBLIC key (RFC 7515 sec. 4.1.3). sign refuses to embed one
  // carrying private material (25g), and verify refuses to READ one: a JWS whose header.jwk carries
  // the private half is malformed, and accepting it would hand that private key back in the verdict
  // header for a caller to re-serialize or log. It is caught before the signature is even checked,
  // so a message that would verify under the public half is still refused.
  var b64u = pki.jose.base64url;
  function forgeEmbedded(headerJwk) {
    var hdr = { alg: "ES256", jwk: headerJwk, nonce: "AAAA", url: "https://ca.example/o" };
    var pb = b64u.encode(Buffer.from(JSON.stringify(hdr), "utf8")), yb = b64u.encode(Buffer.from("{}"));
    return { pb: pb, yb: yb, signingInput: Buffer.from(pb + "." + yb, "ascii") };
  }
  var fe = forgeEmbedded(privJwk);
  var feSig = Buffer.from(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ec.privateKey, fe.signingInput));
  check("25k. verify refuses a JWS whose embedded jwk carries private key material -> jose/private-key-material",
    (await acode(function () { return pki.jose.verify({ protected: fe.pb, payload: fe.yb, signature: b64u.encode(feSig) }, OUTER); })) === "jose/private-key-material");
  check("25l. ...even when opts.key names the matching public key (the private embed is refused first)",
    (await acode(function () { return pki.jose.verify({ protected: fe.pb, payload: fe.yb, signature: b64u.encode(feSig) }, Object.assign({}, OUTER, { key: ecJwk })); })) === "jose/private-key-material");
  var rsaFullPriv = await subtle.exportKey("jwk", rsaPair.privateKey);
  var rfe = forgeEmbedded(rsaFullPriv);
  var rfeSig = Buffer.from(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, rsaPair.privateKey, (function () { var h = { alg: "RS256", jwk: rsaFullPriv, nonce: "AAAA", url: "https://ca.example/o" }; var pb = b64u.encode(Buffer.from(JSON.stringify(h), "utf8")); rfe.pb = pb; return Buffer.from(pb + "." + rfe.yb, "ascii"); })()));
  check("25m. an embedded RSA jwk carrying the CRT private members is refused too",
    (await acode(function () { return pki.jose.verify({ protected: rfe.pb, payload: rfe.yb, signature: b64u.encode(rfeSig) }, OUTER); })) === "jose/private-key-material");
  // The RFC 7518 sec. 6.3.2.7 multi-prime "oth" member is private material of a public RSA key
  // never carries; a jwk carrying it alone is refused on either side.
  var othJwk = Object.assign({}, rsaPubJwk, { oth: [{ r: "AA", d: "AA", t: "AA" }] });
  check("25n. an embedded jwk carrying the multi-prime oth member is refused on verify",
    (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: b64u.encode(Buffer.from(JSON.stringify({ alg: "RS256", jwk: othJwk, nonce: "AAAA", url: "https://ca.example/o" }), "utf8")) }), OUTER); })) === "jose/private-key-material");
  check("25o. and refused on sign, and by assertPublicJwk directly",
    code(function () { return pki.jose.assertPublicJwk(othJwk); }) === "jose/private-key-material");
  // 25g. A key that was SUPPLIED but cannot be used is refused, never quietly read as absent.
  // Falling back to the embedded jwk would drop the caller's intent to pin a signer exactly when
  // it matters -- a key that came back null from a lookup would verify against whatever the
  // message carried, and the verdict would report it as though no key had been named.
  check("25g. a supplied-but-unusable opts.key is refused, not treated as absent",
    (await acode(function () { return pki.jose.verify(jws, Object.assign({}, OUTER, { key: null })); })) === "jose/bad-key");
  check("25h. ...and a non-object key likewise",
    (await acode(function () { return pki.jose.verify(jws, Object.assign({}, OUTER, { key: "" })); })) === "jose/bad-key");
  // 31/32. payload / header tamper fails verify (signing-input pin).
  check("31. payload tamper fails", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { payload: pki.jose.base64url.encode(Buffer.from("{ }")) }), OUTER); })) === "jose/verify-failed");
  check("32. header tamper fails", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, url: "https://ca.example/x" })))) }), OUTER); })) === "jose/verify-failed");
  // 9-11. alg none / MAC / unknown rejected.
  check("9. alg none rejected", (await acode(function () { return pki.jose.verify({ protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ alg: "none", jwk: ecJwk })))), payload: "", signature: "" }, OUTER); })) === "jose/bad-alg");
  check("10. HS256 on outer rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ alg: "HS256", jwk: ecJwk })))) }), OUTER); })) === "jose/bad-alg");
  check("11. unknown alg rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ alg: "ES256K", jwk: ecJwk })))) }), OUTER); })) === "jose/bad-alg");
  // 12. ES256 header with an RSA key rejected BEFORE crypto.
  var rsa = await subtle.generateKey({ name: "RSASSA-PKCS1-V1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var rsaJwk = await subtle.exportKey("jwk", rsa.publicKey);
  check("12. ES256/RSA-key confusion rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ alg: "ES256", jwk: rsaJwk })))) }), OUTER); })) === "jose/bad-alg");
  /* 12a. The SIGN side of the same confusion, through the caller's own options object. `opts.key` was read
     four times: once to test it is key-like, twice by the check that binds the key's hash to the header's
     `alg`, and once more to sign with. An accessor answers each read separately, so the check could see a
     SHA-256 key and the signature be made by a SHA-512 one, and the emitted JWS then declares RS256 while
     carrying a signature that was not made under it. The RSA arms are the exposure: the registry's fixed
     signature widths catch the HMAC and EC arms, and two 2048-bit RSA keys produce the same 256-byte
     signature, so the width pin cannot see the substitution.
     `opts.key` is read once now, before the key-like test, and the check and the signing both read that. */
  var sha256Key = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var sha512Key = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-512" }, true, ["sign", "verify"]);
  var keyReads = 0;
  var swapKeyOpts = {
    protected: { alg: "RS256", nonce: "AAAA", url: "https://ca.example/o",
      kid: "https://ca.example/acct/1" },
    payload: Buffer.from("{}"),
  };
  Object.defineProperty(swapKeyOpts, "key", {
    enumerable: true,
    get: function () { keyReads += 1; return keyReads >= 4 ? sha512Key.privateKey : sha256Key.privateKey; },
  });
  var swapOutcome = "NO-THROW";
  var swapJws = null;
  try { swapJws = await pki.jose.sign(swapKeyOpts, { profile: "acme-outer" }); }
  catch (e) { swapOutcome = (e && e.code) || "NO-CODE"; }
  /* If the substitution went through, the JWS says RS256 and its signature verifies under the SHA-512 key
     and not under the SHA-256 one the check approved. That is what makes it algorithm confusion rather
     than a mismatched-key error, so the vector asks the question that way. */
  var signedByWrongKey = false;
  if (swapJws !== null) {
    var si = Buffer.from(swapJws.protected + "." + swapJws.payload, "ascii");
    var sigBytes = Buffer.from(pki.jose.base64url.decode(swapJws.signature));
    signedByWrongKey =
      (await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, sha512Key.publicKey, sigBytes, si)) === true &&
      (await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, sha256Key.publicKey, sigBytes, si)) === false;
  }
  check("12a. an accessor-backed opts.key cannot pass the hash-to-alg check as one key and sign with " +
    "another (" + keyReads + " read(s), " + swapOutcome + ")",
    keyReads <= 1 && signedByWrongKey === false);
  /* CONTROL: an ordinary RS256 key still signs and the result verifies, and a key whose hash the
     algorithm forbids is still refused, so reading the option once changed neither verdict. */
  var honestRs = await pki.jose.sign({
    protected: { alg: "RS256", nonce: "AAAA", url: "https://ca.example/o", kid: "https://ca.example/acct/1" },
    payload: Buffer.from("{}"), key: sha256Key.privateKey,
  }, { profile: "acme-outer" });
  check("12b. CONTROL an RS256 key still signs, and a SHA-512 key under an RS256 header is still refused",
    typeof honestRs.signature === "string" &&
    (await acode(function () {
      return pki.jose.sign({
        protected: { alg: "RS256", nonce: "AAAA", url: "https://ca.example/o", kid: "https://ca.example/acct/1" },
        payload: Buffer.from("{}"), key: sha512Key.privateKey,
      }, { profile: "acme-outer" });
    })) === "jose/bad-key");
  // 13/14. both jwk+kid / neither rejected.
  check("13. both jwk+kid rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, kid: "https://ca.example/acct/1" })))) }), OUTER); })) === "jose/bad-header");
  check("14. neither jwk nor kid rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify({ alg: "ES256", nonce: "AAAA", url: "https://ca.example/o" }))) }), OUTER); })) === "jose/bad-header");
  // 15-18. missing nonce/url + bad nonce encoding rejected.
  check("15. missing nonce rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify({ alg: "ES256", url: "https://ca.example/o", jwk: ecJwk }))) }), OUTER); })) === "jose/bad-header");
  check("16. missing url rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify({ alg: "ES256", nonce: "AAAA", jwk: ecJwk }))) }), OUTER); })) === "jose/bad-header");
  check("18. bad nonce encoding rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, nonce: "ab==" })))) }), OUTER); })) === "jose/bad-header");
  // 19-21. unprotected header / multi-sig / b64 rejected.
  check("19. unprotected header rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { header: {} }), OUTER); })) === "jose/bad-jws");
  check("20. multi-signature rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { signatures: [] }), OUTER); })) === "jose/bad-jws");
  check("21. b64 header rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, extra: { b64: false } })))) }), OUTER); })) === "jose/bad-jws");
  // 22-24. crit variants rejected.
  check("22. crit unknown rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, extra: { crit: ["exp"] } })))) }), OUTER); })) === "jose/bad-crit");
  check("23. crit empty rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, extra: { crit: [] } })))) }), OUTER); })) === "jose/bad-crit");
  check("24. crit standard-name rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ jwk: ecJwk, extra: { crit: ["alg"] } })))) }), OUTER); })) === "jose/bad-crit");
  // 26/27. DER-encoded sig (wrong length) + all-zero sig rejected.
  check("26. DER-length ECDSA sig rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { signature: pki.jose.base64url.encode(Buffer.alloc(70)) }), OUTER); })) === "jose/bad-signature");
  check("27. all-zero ES256 sig fails (psychic canary)", (await acode(function () { return pki.jose.verify(Object.assign({}, jws, { signature: pki.jose.base64url.encode(Buffer.alloc(64)) }), OUTER); })) === "jose/verify-failed");
  // 28/29/30. EdDSA / ML-DSA / RS256 round-trip through the registry.
  var ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var edJwk = await subtle.exportKey("jwk", ed.publicKey);
  var edJws = await pki.jose.sign({ protected: outerHeader({ alg: "EdDSA", jwk: edJwk }), payload: Buffer.from("{}"), key: ed.privateKey });
  check("28. EdDSA round-trip", (await pki.jose.verify(edJws, OUTER)).header.alg === "EdDSA");
  // 28a. a low-order OKP jwk (the identity point) with a forged signature (R=identity, S=0) would
  // verify TRUE for every message against that bad key -- node imports the key without complaint.
  // The point MUST be rejected before verify, the same gate every EdDSA verify path applies.
  var idPoint = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);   // (0,1), a low-order Ed25519 point
  var loJwk = { kty: "OKP", crv: "Ed25519", x: pki.jose.base64url.encode(idPoint) };
  var loJws = {
    protected: pki.jose.base64url.encode(Buffer.from(JSON.stringify(outerHeader({ alg: "EdDSA", jwk: loJwk })))),
    payload: pki.jose.base64url.encode(Buffer.from("{}")),
    signature: pki.jose.base64url.encode(Buffer.concat([idPoint, Buffer.alloc(32)])),   // R=identity, S=0
  };
  check("28a. low-order OKP jwk rejected before verify", (await acode(function () { return pki.jose.verify(loJws, OUTER); })) === "jose/bad-key");
  /* 28a-i. The gate above decides WHICH curve to validate the point against by reading `jwk.crv`, and the
     caller's JWK is handed on to the import and to the algorithm selector unchanged, so `crv` was read
     EIGHT times on a successful verify. An accessor answers each read separately, so the FIRST read, the
     one the gate uses, can say Ed448 while the key that is imported and verified is Ed25519: the low-order
     point check then runs against the wrong curve's parameters while the forged-signature protection it
     exists for is what depends on it. Measured before the fix: `crv` answering Ed448 once and Ed25519
     after VERIFIED.
     The JWK is copied once at the door, so the gate, the import and the selector all read one value and a
     divergent answer cannot reach past the copy. */
  var crvReads = 0;
  var swapCrv = {};
  Object.keys(edJwk).forEach(function (k) {
    Object.defineProperty(swapCrv, k, {
      enumerable: true,
      get: function () {
        if (k !== "crv") return edJwk[k];
        crvReads += 1;
        return crvReads === 1 ? "Ed448" : edJwk.crv;
      },
    });
  });
  var swapCode = await acode(function () {
    return pki.jose.verify(edJws, { profile: "acme-outer", key: swapCrv });
  });
  check("28a-i. an accessor-backed crv cannot pick the curve the point is gated against and then be " +
    "imported as another (" + crvReads + " read(s), " + swapCode + ")",
    crvReads <= 1 && swapCode !== "NO-THROW");
  /* CONTROL: the honest JWK still verifies, so copying it did not break the ordinary path, and a jwk
     carrying a genuinely wrong curve is still refused rather than coerced. */
  check("28a-ii. CONTROL the honest EdDSA JWK still verifies, and a wrong curve is still refused",
    (await pki.jose.verify(edJws, { profile: "acme-outer", key: edJwk })).header.alg === "EdDSA" &&
    (await acode(function () {
      return pki.jose.verify(edJws, { profile: "acme-outer",
        key: { kty: "OKP", crv: "Ed448", x: edJwk.x } });
    })) !== "NO-THROW");
  /* 28a-iii. opts.key is copied with every own member, enumerable or not, and the JWK that is imported
     for verification is built from that copy, so a member defined non-enumerable still reaches the
     import. Measured before the fix: a non-enumerable `x` was dropped and the verify failed jose/bad-key. */
  var hiddenX = Object.assign({}, edJwk);
  Object.defineProperty(hiddenX, "x", { value: edJwk.x, enumerable: false });
  var hiddenCode = await acode(function () { return pki.jose.verify(edJws, { profile: "acme-outer", key: hiddenX }); });
  check("28a-iii. an Ed25519 opts.key whose x is non-enumerable verifies (" + hiddenCode + ")", hiddenCode === "NO-THROW");
  var hiddenOps = Object.assign({}, edJwk);
  Object.defineProperty(hiddenOps, "key_ops", { value: ["sign"], enumerable: false });
  Object.defineProperty(hiddenOps, "ext", { value: false, enumerable: false });
  Object.defineProperty(hiddenOps, "x", { value: edJwk.x, enumerable: false });
  var hiddenOpsCode = await acode(function () { return pki.jose.verify(edJws, { profile: "acme-outer", key: hiddenOps }); });
  check("28a-iv. a non-enumerable key_ops naming only sign, and ext false, are still left out of the imported JWK (" +
    hiddenOpsCode + ")", hiddenOpsCode === "NO-THROW");
  // 28b. an EdDSA kid-signed request (no embedded jwk) must still sign -- the curve
  // comes from the signing key, not the absent header jwk.
  var edKidJws = await pki.jose.sign({ protected: { alg: "EdDSA", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "https://ca.example/acct/1" }, payload: Buffer.from("{}"), key: ed.privateKey });
  check("28b. EdDSA kid-signed (no jwk) signs and verifies", typeof edKidJws.signature === "string" && (await pki.jose.verify(edKidJws, { profile: "acme-outer", key: edJwk })).header.kid === "https://ca.example/acct/1");
  // 28c. a non-string kid in the one-of (acme-outer) profile is rejected before serialization.
  check("28c. non-string kid rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "EdDSA", nonce: "aGVsbG8", url: "https://ca.example/o", kid: 123 }, payload: Buffer.from("{}"), key: ed.privateKey }); })) === "jose/bad-header");
  // 28d. a non-CryptoKey signing key fails closed (not a bare TypeError from subtle.sign).
  check("28d. non-CryptoKey key rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: Buffer.from("notakey") }); })) === "jose/bad-input");
  // 28e. a key whose curve does not match the alg produces the wrong signature length -> caught at sign.
  var ec384 = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  check("28e. wrong-curve signing key (P-384 under ES256) rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: ec384.privateKey }); })) === "jose/bad-key");
  // 28f. an embedded jwk must match the alg (verify enforces the same binding), so a
  // header advertising an RSA key while signing with an EC key is rejected.
  check("28f. embedded jwk not matching the alg rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", jwk: { kty: "RSA", e: "AQAB", n: "0vx7" } }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-alg");
  // 28g/h. a private JWK must never be embedded in a protected header (key leak).
  var ecPrivJwk = await subtle.exportKey("jwk", ec.privateKey);   // carries the private `d`
  check("28g. sign with a private embedded jwk rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", jwk: ecPrivJwk }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/private-key-material");
  check("28h. assertPublicJwk rejects private, accepts public", code(function () { pki.jose.assertPublicJwk(ecPrivJwk); }) === "jose/private-key-material" && pki.jose.assertPublicJwk(ecJwk) === ecJwk);
  // 28i. inherited (prototype) header fields are rejected -- JSON.stringify would drop them.
  check("28i. inherited header fields rejected", (await acode(function () { return pki.jose.sign({ protected: Object.create({ alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "https://ca.example/a" }), payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-header");
  // 28j. an embedded jwk from a DIFFERENT key of the same type is rejected (it cannot verify).
  var ecOther = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ecOtherJwk = await subtle.exportKey("jwk", ecOther.publicKey);
  check("28j. embedded jwk not matching the signing key rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", jwk: ecOtherJwk }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-key");
  // 28k-m. empty nonce / url / kid are each rejected (a Replay-Nonce / URL / account kid is non-empty).
  check("28k. empty nonce rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-header");
  check("28l. empty url rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-header");
  check("28m. empty kid rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "" }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-header");
  var md = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var mdJwk = await subtle.exportKey("jwk", md.publicKey);
  var mdJws = await pki.jose.sign({ protected: outerHeader({ alg: "ML-DSA-65", jwk: mdJwk }), payload: Buffer.from("{}"), key: md.privateKey });
  check("29. ML-DSA-65 round-trip + siglen 3309", pki.jose.base64url.decode(mdJws.signature).length === 3309 && (await pki.jose.verify(mdJws, OUTER)).header.alg === "ML-DSA-65");
  // 29b. an AKP jwk whose parameter set disagrees with the alg is rejected (an
  // ML-DSA-65 header must not embed an ML-DSA-44-labeled JWK).
  check("29b. AKP param-set mismatch rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ML-DSA-65", nonce: "aGVsbG8", url: "https://ca.example/o", jwk: Object.assign({}, mdJwk, { alg: "ML-DSA-44" }) }, payload: Buffer.from("{}"), key: md.privateKey }); })) === "jose/bad-alg");
  var rsJws = await pki.jose.sign({ protected: outerHeader({ alg: "RS256", jwk: rsaJwk }), payload: Buffer.from("{}"), key: rsa.privateKey });
  check("30. RS256 round-trip", (await pki.jose.verify(rsJws, OUTER)).header.alg === "RS256");
  // 30b. an RSA key whose bound hash disagrees with the alg is rejected at sign
  // (the modulus length is identical, so the length pin cannot catch it).
  var rsa512 = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-512" }, true, ["sign", "verify"]);
  check("30b. RSA SHA-512 key under RS256 rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "RS256", nonce: "aGVsbG8", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: rsa512.privateKey }); })) === "jose/bad-key");
  // 33. POST-as-GET payload is the empty string; challenge-response is b64u("{}").
  var getJws = await pki.jose.sign({ protected: outerHeader({ jwk: ecJwk }), payload: Buffer.alloc(0), key: ec.privateKey });
  check("33. POST-as-GET payload empty vs {}", getJws.payload === "" && jws.payload === pki.jose.base64url.encode(Buffer.from("{}")));
}

// ---- JWK thumbprint (RFC 7638 / RFC 8037 / RFC 9964) -----------------
async function testThumbprint() {
  // 34. RFC 7638 sec. 3.1 RSA known answer.
  var rsaJwk = { kty: "RSA", n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw", e: "AQAB" };
  check("34. RFC 7638 RSA thumbprint KAT", (await pki.jose.thumbprint(rsaJwk)) === "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
  // 35. RFC 8037 sec. A.3 OKP Ed25519 known answer.
  var okpJwk = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
  check("35. RFC 8037 OKP thumbprint KAT", (await pki.jose.thumbprint(okpJwk)) === "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
  // 36. optional members (alg/use/kid) never enter the hash.
  var withOpt = Object.assign({}, rsaJwk, { alg: "RS256", use: "sig", kid: "x" });
  check("36. thumbprint ignores optional members", (await pki.jose.thumbprint(withOpt)) === (await pki.jose.thumbprint(rsaJwk)));
  // 38. AKP (ML-DSA) thumbprint members per RFC 9964.
  var md = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var mdJwk = await subtle.exportKey("jwk", md.publicKey);
  check("38. AKP ML-DSA thumbprint", typeof (await pki.jose.thumbprint(mdJwk)) === "string" && (await pki.jose.thumbprint(mdJwk)).length > 0);
  // 38b. the AKP thumbprint includes alg (RFC 9964 sec. 6) -- required, and part of the digest.
  var tpA = await pki.jose.thumbprint({ kty: "AKP", alg: "ML-DSA-65", pub: "AQID" });
  var tpB = await pki.jose.thumbprint({ kty: "AKP", alg: "ML-DSA-44", pub: "AQID" });
  check("38b. AKP thumbprint requires and includes alg", tpA !== tpB && (await acode(function () { return pki.jose.thumbprint({ kty: "AKP", pub: "AQID" }); })) === "jose/bad-key");
  /* 38c. What this returns is an IDENTITY: RFC 7638 identifies a key by it, `pki.jose.verify` compares an
     embedded jwk against `opts.key` with it, and ACME uses it as the account identity inside a key
     authorization. Each member was read twice, the type check and then the value put into the hash, and
     `kty` four times. An accessor answers each read separately, so a member could be CHECKED as one value
     and HASHED as another, and the identifier returned would name a key that was never the one validated.
     Measured before the fix: an `x` diverging after its first read produced a different thumbprint. */
  var tpReads = 0;
  var sneaky = {};
  Object.keys(okpJwk).forEach(function (k) {
    Object.defineProperty(sneaky, k, {
      enumerable: true,
      get: function () {
        if (k !== "x") return okpJwk[k];
        tpReads += 1;
        return tpReads === 1 ? okpJwk.x : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
      },
    });
  });
  var sneakyTp = await acode(function () { return pki.jose.thumbprint(sneaky); });
  check("38c. an accessor-backed member cannot be checked as one value and hashed as another (" +
    tpReads + " read(s), " + sneakyTp + ")",
    tpReads <= 1 && sneakyTp !== "NO-THROW");
  /* CONTROL: the published known answers still hold, so copying the key did not change any identity the
     RFCs fix. Both KATs are re-asserted here rather than trusted from above, because a copy that dropped
     or reordered a member would still pass a self-comparison. */
  check("38d. CONTROL both published thumbprint known answers still hold after the copy",
    (await pki.jose.thumbprint(okpJwk)) === "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" &&
    (await pki.jose.thumbprint(rsaJwk)) === "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
}

// ---- base64url codec (RFC 7515 sec. 2 / RFC 8555 sec. 6.1) -----------
function testBase64url() {
  var b64u = pki.jose.base64url;
  // 4. encode/decode round-trip across all length classes (0..3 mod 4).
  var ok = true;
  for (var len = 0; len <= 12; len++) {
    var buf = Buffer.alloc(len); for (var k = 0; k < len; k++) buf[k] = (k * 37 + 11) & 0xff;
    if (!b64u.decode(b64u.encode(buf)).equals(buf)) ok = false;
  }
  check("4. base64url round-trip across lengths", ok && b64u.encode(Buffer.from([1, 2, 3])) === "AQID");
  // 1. trailing '=' padding rejected (RFC 8555 MUST-reject).
  check("1. base64url padding rejected", code(function () { b64u.decode("AQAB="); }) === "jose/bad-base64url");
  // 2. non-alphabet characters rejected (+, /, space, newline).
  check("2a. base64url '+' rejected", code(function () { b64u.decode("ab+d"); }) === "jose/bad-base64url");
  check("2b. base64url '/' rejected", code(function () { b64u.decode("ab/d"); }) === "jose/bad-base64url");
  check("2c. base64url space rejected", code(function () { b64u.decode("ab d"); }) === "jose/bad-base64url");
  check("2d. base64url newline rejected", code(function () { b64u.decode("ab\nd"); }) === "jose/bad-base64url");
  // 3. non-canonical final character (non-zero discarded bits) rejected.
  check("3. non-canonical base64url rejected", code(function () { b64u.decode("AB"); }) === "jose/bad-base64url");
  check("3b. canonical short value accepted", b64u.decode("AA").equals(Buffer.from([0])) && b64u.decode("AQ").equals(Buffer.from([1])));
}

// ---- strict bounded JSON reader --------------------------------------
function testJsonReader() {
  // 5. a duplicate member (top-level and nested) rejected -- JSON.parse would last-win.
  check("5a. duplicate top-level member rejected", code(function () { pki.jose.parseJson('{"a":1,"a":2}'); }) === "jose/duplicate-member");
  check("5b. duplicate nested member rejected", code(function () { pki.jose.parseJson('{"o":{"x":1,"x":2}}'); }) === "jose/duplicate-member");
  check("5c. distinct members parse", pki.jose.parseJson('{"a":1,"b":2}').b === 2);
  /* The parse result carries the own `then` that ends the lookup promise resolution performs, and a
     document that names `then` itself keeps the member it wrote: the sentinel is added, never
     substituted for data. An ACME order document is read through this parser. */
  var shielded = pki.jose.parseJson('{"status":"valid"}');
  check("5c1. a parsed document owns a non-enumerable then",
    Object.prototype.hasOwnProperty.call(shielded, "then") && shielded.then === undefined &&
    Object.keys(shielded).join(",") === "status");
  var carries = pki.jose.parseJson('{"then":42,"other":1}');
  check("5c2. a document that names then keeps that member and round-trips",
    carries.then === 42 && carries.other === 1 && JSON.stringify(carries) === '{"then":42,"other":1}');
  // A "__proto__" member must become an OWN property -- never mutate the returned
  // object's prototype (pollution) and never slip past the duplicate-member gate
  // (a primitive assignment to __proto__ creates no own property, so a naive
  // hasOwnProperty check would miss the repeat).
  check("5d. __proto__ member does not pollute the prototype", (function () {
    var r = pki.jose.parseJson('{"__proto__":{"polluted":1}}');
    return Object.getPrototypeOf(r) === Object.prototype && r.polluted === undefined && Object.prototype.hasOwnProperty.call(r, "__proto__");
  })());
  check("5e. duplicate __proto__ member rejected", code(function () { pki.jose.parseJson('{"__proto__":1,"__proto__":2}'); }) === "jose/duplicate-member");
  // 5f. a detached-backed Buffer reads as zero-length: fail closed typed here
  // (the text guard re-views through the byte guard), not decode as empty.
  check("5f. detached-backed Buffer rejected", code(function () {
    var ab = new ArrayBuffer(8); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] });
    pki.jose.parseJson(b);
  }) === "jose/bad-input");
  check("5f. duplicate __proto__ member at depth rejected", code(function () { pki.jose.parseJson('{"h":{"__proto__":1,"__proto__":2}}'); }) === "jose/duplicate-member");
  // 6. nesting one past the depth cap rejected.
  var deep = "[".repeat(C.LIMITS.JSON_MAX_DEPTH + 1) + "1" + "]".repeat(C.LIMITS.JSON_MAX_DEPTH + 1);
  check("6. depth cap enforced", code(function () { pki.jose.parseJson(deep); }) === "jose/too-deep");
  var atCap = "[".repeat(C.LIMITS.JSON_MAX_DEPTH) + "1" + "]".repeat(C.LIMITS.JSON_MAX_DEPTH);
  check("6b. depth at cap accepted", Array.isArray(pki.jose.parseJson(atCap)));
  // 7. a document over the byte cap rejected BEFORE parsing.
  var big = Buffer.concat([Buffer.from('"'), Buffer.alloc(C.LIMITS.JSON_MAX_BYTES, 0x61), Buffer.from('"')]);
  check("7. size cap enforced", code(function () { pki.jose.parseJson(big); }) === "jose/too-large");
  // 8. invalid UTF-8 in a decoded document rejected.
  check("8. invalid UTF-8 rejected", code(function () { pki.jose.parseJson(Buffer.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d])); }) === "jose/bad-json");
  // trailing content after the value rejected.
  check("8b. trailing content rejected", code(function () { pki.jose.parseJson('{"a":1} junk'); }) === "jose/bad-json");
  // 8c. malformed JSON numbers (RFC 8259 grammar) rejected -- a lenient Number()
  // would accept these, reintroducing a parser differential.
  ["01", "1.", "1.e1", "-", "1e", "1e+", "00", "-01", ".5", "+1"].forEach(function (bad) {
    check("8c. malformed number " + JSON.stringify(bad) + " rejected", code(function () { pki.jose.parseJson('{"n":' + bad + '}'); }) === "jose/bad-json");
  });
  // 8d. well-formed numbers still parse.
  check("8d. valid numbers parse", pki.jose.parseJson('{"a":0,"b":-1.5,"c":1e10,"d":-1.5E+3,"e":0.5}').d === -1500);
}

function detach() { var ab = new ArrayBuffer(8); var b = Buffer.from(ab); structuredClone(ab, { transfer: [ab] }); return b; }

async function testEncodeBoundaryGuards() {
  // The encode side must fail closed on a detached-backed Buffer (which reads as
  // zero-length) rather than silently encoding / signing an EMPTY value.
  check("base64url.encode rejects a detached Buffer", code(function () { pki.jose.base64url.encode(detach()); }) === "jose/bad-input");
  var kp = await pki.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var err = null;
  try { await pki.jose.sign({ protected: { alg: "ES256" }, payload: detach(), key: kp.privateKey }); }
  catch (e) { err = e; }
  check("sign rejects a detached payload (no silent empty POST-as-GET signature)", err && err.code === "jose/bad-input");
}

// ---- profile dispatch + fail-closed error branches -------------------
// Every path here is an adversarial / malformed input that must fail closed with
// a typed jose/* fault (or, for the EAB / keychange / PS256 rows, an alg the
// registry permits that must ROUND-TRIP), driving the shipped verify/sign path.
async function testProfileAndErrorBranches() {
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ecJwk = await subtle.exportKey("jwk", ec.publicKey);
  var enc = function (o) { return pki.jose.base64url.encode(Buffer.from(JSON.stringify(o))); };
  var good = await pki.jose.sign({ protected: outerHeader({ jwk: ecJwk }), payload: Buffer.from("{}"), key: ec.privateKey });

  // 40. an unknown JWS profile name fails closed -- never silently a default profile.
  check("40. unknown profile rejected", (await acode(function () { return pki.jose.verify(good, { profile: "no-such-profile", key: ecJwk }); })) === "jose/bad-input");
  // 41. a protected header that decodes to a non-object (array / number / null) rejected.
  check("41a. array protected header rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc([1, 2, 3]) }), OUTER); })) === "jose/bad-header");
  check("41b. numeric protected header rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(5) }), OUTER); })) === "jose/bad-header");
  check("41c. null protected header rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(null) }), OUTER); })) === "jose/bad-header");
  // 42. a jwk present but not a JSON object (a bare string) rejected.
  check("42. non-object jwk rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ jwk: "notanobject" })) }), OUTER); })) === "jose/bad-header");
  // 43. a jwk object lacking kty reaches the key-type gate and fails closed.
  check("43. jwk without kty rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ jwk: { foo: 1 } })) }), OUTER); })) === "jose/bad-key");
  // 44. an EC jwk whose curve disagrees with the alg (P-384 under ES256) rejected.
  check("44. EC curve mismatch rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ jwk: { kty: "EC", crv: "P-384", x: "AAAA", y: "AAAA" } })) }), OUTER); })) === "jose/bad-alg");
  // 45. an OKP jwk on an unsupported curve (X25519 under EdDSA) rejected.
  check("45. unsupported OKP curve rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ alg: "EdDSA", jwk: { kty: "OKP", crv: "X25519", x: "AAAA" } })) }), OUTER); })) === "jose/bad-alg");
  // 46. a crit entry that is not a string rejected.
  check("46. non-string crit entry rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ jwk: ecJwk, extra: { crit: [123] } })) }), OUTER); })) === "jose/bad-crit");
  // 47. an EC jwk with the right kty/curve but an unimportable point fails closed at import
  // (the length pin passes on a 64-byte sig; the invalid point throws inside importKey).
  check("47. unimportable EC point rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ jwk: { kty: "EC", crv: "P-256", x: "AAAA", y: "AAAA" } })), signature: pki.jose.base64url.encode(Buffer.alloc(64)) }), OUTER); })) === "jose/bad-key");
  // 47b. an RS256 jwk missing the modulus n: the signature-length pin cannot be
  // resolved (no modulus to measure and no signing key on the verify side), so it is
  // skipped and the malformed key fails closed at importKey -- never a length bypass.
  check("47b. RSA jwk without modulus n fails closed at import", (await acode(function () { return pki.jose.verify(Object.assign({}, good, { protected: enc(outerHeader({ alg: "RS256", jwk: { kty: "RSA", e: "AQAB" } })) }), OUTER); })) === "jose/bad-key");

  // 48. verify with NO opts at all still verifies an embedded-jwk JWS (opts defaulting).
  check("48. verify with no opts (embedded jwk) succeeds", (await pki.jose.verify(good)).header.alg === "ES256");
  // 49. a kid-mode JWS with no opts.key has no verification key and fails closed.
  var kidJws = await pki.jose.sign({ protected: { alg: "ES256", nonce: "AAAA", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: ec.privateKey });
  check("49. kid-mode JWS without opts.key rejected", (await acode(function () { return pki.jose.verify(kidJws, { profile: "acme-outer" }); })) === "jose/bad-key");
  // 50. a non-object / array / string JWS envelope rejected.
  check("50a. null JWS rejected", (await acode(function () { return pki.jose.verify(null, OUTER); })) === "jose/bad-jws");
  check("50b. array JWS rejected", (await acode(function () { return pki.jose.verify([], OUTER); })) === "jose/bad-jws");
  check("50c. string JWS rejected", (await acode(function () { return pki.jose.verify("nope", OUTER); })) === "jose/bad-jws");
  // 51. a non-string (detached) payload rejected -- payload is never detached here.
  check("51. non-string payload rejected", (await acode(function () { return pki.jose.verify({ protected: "x", signature: "y", payload: null }, OUTER); })) === "jose/bad-jws");
  // 51b. a string protected header with a NON-string signature rejected: the second
  // arm of the protected/signature type gate must fire independently of the first.
  check("51b. non-string signature rejected", (await acode(function () { return pki.jose.verify({ protected: "abc", signature: 123, payload: "x" }, OUTER); })) === "jose/bad-jws");

  // 52. an embedded jwk that passes the key-type + public-only gates but is an
  // unimportable point fails closed when sign confirms it matches the signing key.
  check("52. sign embedded unimportable jwk rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", nonce: "AAAA", url: "https://ca.example/o", jwk: { kty: "EC", crv: "P-256", x: "AAAA", y: "AAAA" } }, payload: Buffer.from("{}"), key: ec.privateKey }); })) === "jose/bad-key");
  // 53. sign with no opts / a non-Buffer payload fails closed (never a bare TypeError).
  check("53a. sign with no opts rejected", (await acode(function () { return pki.jose.sign(); })) === "jose/bad-input");
  check("53b. sign with a non-Buffer payload rejected", (await acode(function () { return pki.jose.sign({ protected: {}, payload: "notabuffer", key: {} }); })) === "jose/bad-input");

  // 54. the base64url encoder requires a Buffer.
  check("54. base64url.encode requires a Buffer", (code(function () { pki.jose.base64url.encode("notabuffer"); })) === "jose/bad-input");
  // 55. assertPublicJwk requires a JWK object (null / array rejected).
  check("55a. assertPublicJwk(null) rejected", (code(function () { pki.jose.assertPublicJwk(null); })) === "jose/bad-key");
  check("55b. assertPublicJwk([]) rejected", (code(function () { pki.jose.assertPublicJwk([1]); })) === "jose/bad-key");
  // 56. thumbprint requires a JWK object with a kty, and a known kty.
  check("56a. thumbprint(null) rejected", (await acode(function () { return pki.jose.thumbprint(null); })) === "jose/bad-key");
  check("56b. thumbprint without kty rejected", (await acode(function () { return pki.jose.thumbprint({ x: "a" }); })) === "jose/bad-key");
  check("56c. thumbprint unsupported kty rejected", (await acode(function () { return pki.jose.thumbprint({ kty: "XYZ", x: "a" }); })) === "jose/bad-key");
}

// ---- eab-inner (HS*) + keychange-inner (jwk) + PS256/RS256 profiles ---
// The EAB-inner profile is the ONLY place HS* is accepted (RFC 8555 sec. 7.3.4);
// its key-id rule is kid-only and a nonce is forbidden. keychange-inner is jwk-only.
async function testInnerProfilesAndRsaVariants() {
  // eab-inner: an HS256 MAC JWS round-trips through _importParams / _cryptoAlg (oct).
  var hmac = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]);
  var octJwk = await subtle.exportKey("jwk", hmac);
  var eab = await pki.jose.sign({ protected: { alg: "HS256", url: "https://ca.example/o", kid: "eab-kid" }, payload: Buffer.from("{}"), key: hmac, profile: "eab-inner" });
  check("57. eab-inner HS256 round-trip", (await pki.jose.verify(eab, { profile: "eab-inner", key: octJwk })).header.alg === "HS256");
  // 58. a nonce is forbidden in the eab-inner JWS.
  check("58. eab-inner nonce forbidden", (await acode(function () { return pki.jose.sign({ protected: { alg: "HS256", nonce: "AAAA", url: "https://ca.example/o", kid: "eab-kid" }, payload: Buffer.from("{}"), key: hmac, profile: "eab-inner" }); })) === "jose/bad-header");
  // 59. eab-inner identifies its key by kid, not jwk -- an embedded jwk is rejected.
  check("59. eab-inner jwk (not kid) rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "HS256", url: "https://ca.example/o", jwk: octJwk }, payload: Buffer.from("{}"), key: hmac, profile: "eab-inner" }); })) === "jose/bad-header");

  // keychange-inner: jwk-only. A kid is rejected; an embedded jwk round-trips.
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var ecJwk = await subtle.exportKey("jwk", ec.publicKey);
  check("60. keychange-inner kid (not jwk) rejected", (await acode(function () { return pki.jose.sign({ protected: { alg: "ES256", url: "https://ca.example/o", kid: "x" }, payload: Buffer.from("{}"), key: ec.privateKey, profile: "keychange-inner" }); })) === "jose/bad-header");
  var kc = await pki.jose.sign({ protected: { alg: "ES256", url: "https://ca.example/o", jwk: ecJwk }, payload: Buffer.from("{}"), key: ec.privateKey, profile: "keychange-inner" });
  check("61. keychange-inner jwk round-trip", (await pki.jose.verify(kc, { profile: "keychange-inner" })).header.alg === "ES256");

  // PS256 exercises the RSA-PSS arm of _cryptoAlg (the RS* rows take the PKCS1-v1_5 arm).
  var pss = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var pssJwk = await subtle.exportKey("jwk", pss.publicKey);
  var pj = await pki.jose.sign({ protected: outerHeader({ alg: "PS256", jwk: pssJwk }), payload: Buffer.from("{}"), key: pss.privateKey });
  check("62. PS256 (RSA-PSS) round-trip", (await pki.jose.verify(pj, OUTER)).header.alg === "PS256");

  // An RS256 kid-mode JWS derives its signature length from the signing key's
  // modulusLength (no embedded jwk to read the modulus from), and round-trips.
  var rsa = await subtle.generateKey({ name: "RSASSA-PKCS1-V1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var rsaJwk = await subtle.exportKey("jwk", rsa.publicKey);
  var rj = await pki.jose.sign({ protected: { alg: "RS256", nonce: "AAAA", url: "https://ca.example/o", kid: "https://ca.example/a" }, payload: Buffer.from("{}"), key: rsa.privateKey });
  check("63. RS256 kid-mode sign (modulus from key) round-trip", pki.jose.base64url.decode(rj.signature).length === 256 && (await pki.jose.verify(rj, { profile: "acme-outer", key: rsaJwk })).header.alg === "RS256");
  // 64. an RS256 signature of the wrong length is caught by the per-alg length pin.
  check("64. RS256 wrong-length signature rejected", (await acode(function () { return pki.jose.verify(Object.assign({}, rj, { signature: pki.jose.base64url.encode(Buffer.alloc(100)) }), { profile: "acme-outer", key: rsaJwk }); })) === "jose/bad-signature");
}

// opts.key is documented as a CryptoKey; one minted by a different WebCrypto implementation signs
// here too, and the JWS it produces verifies -- so the key was adopted, not merely accepted.
async function testForeignCryptoKeys() {
  var nodeWc = require("crypto").webcrypto;
  var ec = await nodeWc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var jwk = await nodeWc.subtle.exportKey("jwk", ec.publicKey);
  delete jwk.key_ops; delete jwk.ext;
  var hdr = { alg: "ES256", url: "https://e/x", nonce: "AAAA", jwk: jwk };
  var jws = await pki.jose.sign({ protected: hdr, payload: Buffer.from("{}"), key: ec.privateKey });
  check("a platform WebCrypto CryptoKey signs a JWS", !!jws && typeof jws.signature === "string");
  check("the JWS a platform key signed verifies", (await pki.jose.verify(jws, OUTER)).payload.equals(Buffer.from("{}")));
  // A secret key takes the raw export path rather than the PKCS#8 one, so it is exercised too.
  var mac = await nodeWc.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]);
  var inner = await pki.jose.sign({ protected: { alg: "HS256", url: "https://e/x", kid: "acct-1" },
    payload: Buffer.from("{}"), key: mac, profile: "eab-inner" });
  check("a platform WebCrypto secret CryptoKey signs an inner JWS", !!inner && typeof inner.signature === "string");
  // A key-shaped object whose type is none of private / public / secret names no export format at
  // all, so it is refused before any material is reached for.
  check("a CryptoKey-shaped key with an unusable type is refused", await (async function () {
    var odd = { type: "neither", extractable: true, algorithm: { name: "ECDSA", namedCurve: "P-256" }, usages: ["sign"] };
    // A type naming an inherited Object member must not resolve to a format either.
    var proto = { type: "constructor", extractable: true, algorithm: { name: "ECDSA", namedCurve: "P-256" }, usages: ["sign"] };
    try { await pki.jose.sign({ protected: hdr, payload: Buffer.from("{}"), key: proto }); return false; }
    catch (e2) { if (!/private, public, or secret type/.test(e2.message)) return false; }
    try { await pki.jose.sign({ protected: hdr, payload: Buffer.from("{}"), key: odd }); return false; }
    catch (e) { return e.code === "jose/bad-input" && /private, public, or secret type/.test(e.message); }
  })());
  // A key'"'"'s usages are a capability restriction it carries. Adopting one must not widen it: a key
  // marked verify-only must be refused here exactly as this engine'"'"'s own verify-only key is.
  var macVerifyOnly = await nodeWc.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["verify"]);
  check("a platform key whose usages exclude sign cannot sign", await (async function () {
    try { await pki.jose.sign({ protected: { alg: "HS256", url: "https://e/x", kid: "acct-1" },
      payload: Buffer.from("{}"), key: macVerifyOnly, profile: "eab-inner" }); return false; }
    catch (e) { return e.code === "jose/bad-input" && /not permitted for .sign./.test(e.message); }
  })());
  var sealed = await nodeWc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  check("a non-extractable platform CryptoKey is refused, naming the real reason",
    (await acode(function () { return pki.jose.sign({ protected: hdr, payload: Buffer.from("{}"), key: sealed.privateKey }); })) === "jose/bad-input");
}

// A key from another WebCrypto implementation is adopted for signing on one reading of its `usages`,
// bounded at 32 members before any member is read. A sparse list of 2^32-1 members took 36 s.
async function testAdoptedKeyUsagesReadOnce() {
  var wc = require("../../lib/webcrypto");
  function E(c, m) { var e = new Error(m); e.code = c; return e; }
  function posing(usagesGetter) {
    var o = { type: "private", extractable: true, algorithm: { name: "ECDSA", namedCurve: "P-256" } };
    Object.defineProperty(o, "usages", { get: usagesGetter, enumerable: true });
    return o;
  }
  var reads = 0;
  var verdict = await acode(function () { return wc.adoptKey(posing(function () { reads++; return ["sign"]; }), null, ["sign"], E, "x/bad"); });
  check("adoptKey reads a foreign key's usages once (" + reads + " reads, " + verdict + ")", reads === 1 && verdict === "x/bad");
  var many = [];
  for (var i = 0; i < 33; i++) many.push("sign");
  var msg = null;
  try { await wc.adoptKey(posing(function () { return many; }), null, ["sign"], E, "x/bad"); } catch (e) { msg = e.code + " " + e.message; }
  check("adoptKey refuses a foreign usages list of 33 members (" + msg + ")", msg !== null && msg.indexOf("x/bad") === 0 && msg.indexOf("more than 32") !== -1);
  var sparse = [];
  sparse.length = 4294967295;
  sparse[4294967294] = "sign";
  var t0 = helpers.monotonicNow();
  var sc = await acode(function () { return wc.adoptKey(posing(function () { return sparse; }), null, ["sign"], E, "x/bad"); });
  var ms = helpers.monotonicNow() - t0;
  check("adoptKey refuses a sparse usages list of 2^32-1 members before walking it (" + sc + ", " + ms + " ms)", sc === "x/bad" && ms < 1000);
  var odd = await acode(function () { return wc.adoptKey(posing(function () { return ["sign", "frobnicate"]; }), null, ["sign"], E, "x/bad"); });
  check("adoptKey refuses a foreign usages list naming something that is not a key usage", odd === "x/bad");
}

// ---- opts.key is read once -------------------------------------------------

// verify compares opts.key's RFC 7638 thumbprint against the jwk the JWS embeds, and then uses
// opts.key as the verification key. Those are separate reads of one caller value, so an accessor
// could satisfy the comparison with one key and hand a different one to the verification. The
// option is taken once at entry, so every later read sees the value the comparison ran on.
async function testOptionsReadOnce() {
  var kpA = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var kpB = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var jwkA = await subtle.exportKey("jwk", kpA.publicKey);
  var jwkB = await subtle.exportKey("jwk", kpB.publicKey);
  var hdr = { alg: "ES256", jwk: jwkB, url: "https://ca.example/acme/key-change" };
  var jws = await pki.jose.sign({ protected: hdr, payload: Buffer.from("{}"), key: kpB.privateKey, profile: "keychange-inner" });

  // Controls: the embedded jwk is B, so pinning B verifies and pinning A is a mismatch.
  var okB = await pki.jose.verify(jws, { key: jwkB, profile: "keychange-inner" });
  check("jose: pinning the embedded key verifies", okB.keySource === "opts.key");
  check("jose: pinning a different key is refused",
    await acode(function () { return pki.jose.verify(jws, { key: jwkA, profile: "keychange-inner" }); }) === "jose/key-mismatch");

  var reads = 0;
  var lying = { profile: "keychange-inner" };
  Object.defineProperty(lying, "key", {
    enumerable: true, configurable: true,
    get: function () { reads++; return reads === 1 ? jwkA : jwkB; },   // A to the gate, B to every later read
  });
  check("jose: an accessor-backed opts.key cannot answer the comparison and the verification differently",
    await acode(function () { return pki.jose.verify(jws, lying); }) === "jose/key-mismatch");
  check("jose: opts.key is read exactly once", reads === 1);
}

// `pki.jose.sign` takes its payload and its key off ONE caller object, and it reads them in that order:
// the payload first, then `opts.key`. Reading the key is caller code when it is an accessor, so over a
// view of the payload it runs between the payload being looked at and being encoded, and replaces what
// gets signed after the verb has accepted the payload it was handed. The JWS stays self-consistent, its
// signature covering the payload it carries, which is why the check is against the ORIGINAL bytes and
// not against the signature.
//
// The accessor is defined rather than written as a literal, because an object literal's getter would be
// invoked by any copy the test itself made, firing before the verb was called and proving nothing.
async function testPayloadIsTakenBeforeTheOptionsAreRead() {
  var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var jwk = await subtle.exportKey("jwk", kp.publicKey);
  var header = outerHeader({ jwk: jwk });
  var original = Buffer.from("{\"a\":\"the original jose payload value\"}");

  // CONTROL: a plain options object emits the payload it was given.
  var plain = await pki.jose.sign({ protected: header, payload: Buffer.from(original), key: kp.privateKey });
  check("PS1 CONTROL a plain options object emits the payload it was given",
    Buffer.from(plain.payload, "base64url").equals(original));

  var live = Buffer.from(original);
  var reads = 0;
  var hostile = { protected: header, payload: live };
  Object.defineProperty(hostile, "key", {
    get: function () { reads += 1; live.fill(0x42); return kp.privateKey; },
    enumerable: true, configurable: true,
  });
  var jws = await pki.jose.sign(hostile);
  check("PS2 CONTROL the key accessor ran during the call", reads > 0);
  check("PS3 the signed payload is the one handed over, not what the key accessor substituted",
    Buffer.from(jws.payload, "base64url").equals(original));

  // `opts.protected` is read and serialized BEFORE the payload, so it is the EARLIER route, and closing
  // the key route alone leaves it open. Serializing the header touches every field of it, so a getter on
  // the header object, on one of its fields, or a `toJSON` on it, all run before the payload is taken.
  var liveH = Buffer.from(original);
  var headerReads = 0;
  var hostileHeader = { protected: null, payload: liveH, key: kp.privateKey };
  Object.defineProperty(hostileHeader, "protected", {
    get: function () { headerReads += 1; liveH.fill(0x43); return header; },
    enumerable: true, configurable: true,
  });
  var jws2 = await pki.jose.sign(hostileHeader);
  check("PS5 CONTROL the protected-header accessor ran during the call", headerReads > 0);
  check("PS6 the payload survives an accessor on opts.protected, which is read before it",
    Buffer.from(jws2.payload, "base64url").equals(original));

  // The same through a field of the header, which JSON serialization reaches.
  var liveF = Buffer.from(original);
  var fieldReads = 0;
  var hdrWithGetter = { alg: header.alg, nonce: header.nonce, url: header.url };
  Object.defineProperty(hdrWithGetter, "jwk", {
    get: function () { fieldReads += 1; liveF.fill(0x44); return jwk; },
    enumerable: true, configurable: true,
  });
  var jws3 = await pki.jose.sign({ protected: hdrWithGetter, payload: liveF, key: kp.privateKey });
  check("PS7 CONTROL the header-field accessor ran during the call", fieldReads > 0);
  check("PS8 and the payload survives an accessor on a header field",
    Buffer.from(jws3.payload, "base64url").equals(original));
  // The JWS must still verify, so the fix did not simply desynchronize the signature from the payload.
  // The header embeds the JWK, so the verifier reads the key from the message itself, and `verify`
  // throws rather than reporting a boolean, so reaching the payload at all is the verdict.
  check("PS4 and the emitted JWS verifies, over the original payload",
    Buffer.from((await pki.jose.verify(jws, OUTER)).payload).equals(original));
}

// ---- the advisory JWK members do not decide a JWS verdict -----------------
// RFC 7517 sec. 4.3 makes `key_ops` and `ext` statements about the key's intended use. A public JWK
// taken from a private one by deleting `d` keeps `key_ops: ["sign"]`, and a public key imported with no
// usages exports `key_ops: []`; ACME servers verify both. The JWS alg and the key material decide.
async function testAdvisoryJwkMembers() {
  var nodeCrypto = require("crypto");
  var kp = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var priv = kp.privateKey.export({ format: "jwk" });
  function jwsWith(extra) {
    var jwk = Object.assign({}, priv, extra); delete jwk.d;
    var prot = Buffer.from(JSON.stringify(outerHeader({ jwk: jwk }))).toString("base64url");
    var pay = Buffer.from("{}").toString("base64url");
    var sig = nodeCrypto.sign("sha256", Buffer.from(prot + "." + pay), { key: kp.privateKey, dsaEncoding: "ieee-p1363" });
    return { protected: prot, payload: pay, signature: sig.toString("base64url") };
  }
  check("AJ1. an embedded jwk whose key_ops is [\"sign\"] verifies",
    (await acode(function () { return pki.jose.verify(jwsWith({ key_ops: ["sign"], ext: true }), OUTER); })) === "NO-THROW");
  check("AJ2. an embedded jwk whose key_ops is [] verifies",
    (await acode(function () { return pki.jose.verify(jwsWith({ key_ops: [] }), OUTER); })) === "NO-THROW");
  check("AJ3. an embedded jwk whose ext is false verifies",
    (await acode(function () { return pki.jose.verify(jwsWith({ ext: false }), OUTER); })) === "NO-THROW");
  var bad = jwsWith({ key_ops: ["sign"] });
  bad.signature = pki.jose.base64url.encode((function () { var b = Buffer.from(pki.jose.base64url.decode(bad.signature)); b[3] ^= 1; return b; })());
  check("AJ4. CONTROL such a jwk still refuses a signature it did not make",
    (await acode(function () { return pki.jose.verify(bad, OUTER); })) === "jose/verify-failed");
  check("AJ5. an embedded jwk whose use is enc is still refused for a signature",
    (await acode(function () { return pki.jose.verify(jwsWith({ use: "enc" }), OUTER); })) === "jose/bad-key");
  // The same JWKs as the key supplied to verify, and as the embedded key `sign` checks against the signer.
  var supplied = Object.assign({}, priv, { key_ops: ["sign"] }); delete supplied.d;
  var kidJws = (function () {
    var prot = Buffer.from(JSON.stringify({ alg: "ES256", kid: "https://ca.example/acct/1", nonce: "AAAA", url: "https://ca.example/o" })).toString("base64url");
    var pay = Buffer.from("{}").toString("base64url");
    var sig = nodeCrypto.sign("sha256", Buffer.from(prot + "." + pay), { key: kp.privateKey, dsaEncoding: "ieee-p1363" });
    return { protected: prot, payload: pay, signature: sig.toString("base64url") };
  })();
  check("AJ6. a supplied key whose key_ops is [\"sign\"] verifies",
    (await acode(function () { return pki.jose.verify(kidJws, { profile: "acme-outer", key: supplied }); })) === "NO-THROW");
  var signer = await subtle.importKey("jwk", priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  check("AJ7. sign embeds a jwk whose key_ops is [\"sign\"]",
    (await acode(function () { return pki.jose.sign({ protected: outerHeader({ jwk: supplied }), payload: Buffer.from("{}"), key: signer }); })) === "NO-THROW");

  // An ACME account registered with RS256 and later re-signed with PS256 (resignKeys) is identified by
  // kid; the verifier holds the registration JWK, which still says alg RS256. The JWS alg and the key
  // material decide the verification, as they did before JWK alg labels were checked on import.
  var rsaKp = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaReg = Object.assign(rsaKp.publicKey.export({ format: "jwk" }), { alg: "RS256" });
  function rsaKidJws(alg) {
    var prot = Buffer.from(JSON.stringify({ alg: alg, kid: "https://ca.example/acct/2", nonce: "AAAA", url: "https://ca.example/o" })).toString("base64url");
    var pay = Buffer.from("{}").toString("base64url");
    var input = Buffer.from(prot + "." + pay);
    var sig = alg === "PS256"
      ? nodeCrypto.sign("sha256", input, { key: rsaKp.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 })
      : nodeCrypto.sign("sha256", input, rsaKp.privateKey);
    return { protected: prot, payload: pay, signature: sig.toString("base64url") };
  }
  check("AJ8. a PS256 kid JWS verifies against the account's registration JWK labeled alg RS256",
    (await acode(function () { return pki.jose.verify(rsaKidJws("PS256"), { profile: "acme-outer", key: rsaReg }); })) === "NO-THROW");
  check("AJ9. CONTROL the RS256 JWS verifies against the same JWK",
    (await acode(function () { return pki.jose.verify(rsaKidJws("RS256"), { profile: "acme-outer", key: rsaReg }); })) === "NO-THROW");
  var badPss = rsaKidJws("PS256");
  badPss.signature = pki.jose.base64url.encode((function () { var b = Buffer.from(pki.jose.base64url.decode(badPss.signature)); b[5] ^= 1; return b; })());
  check("AJ10. CONTROL that JWK still refuses a PS256 signature it did not make",
    (await acode(function () { return pki.jose.verify(badPss, { profile: "acme-outer", key: rsaReg }); })) === "jose/verify-failed");
  var ecReg = Object.assign({}, priv, { alg: "ES384" }); delete ecReg.d;
  check("AJ11. an ES256 kid JWS verifies against a P-256 JWK whose alg label says ES384",
    (await acode(function () { return pki.jose.verify(kidJws, { profile: "acme-outer", key: ecReg }); })) === "NO-THROW");
}

async function run() {
  await testAdvisoryJwkMembers();
  testBase64url();
  testJsonReader();
  await testOptionsReadOnce();
  await testJws();
  await testThumbprint();
  await testEncodeBoundaryGuards();
  await testProfileAndErrorBranches();
  await testInnerProfilesAndRsaVariants();
  await testForeignCryptoKeys();
  await testAdoptedKeyUsagesReadOnce();
  await testPayloadIsTakenBeforeTheOptionsAreRead();
  console.log("CHECKS " + helpers.getChecks());
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () {},
    function (e) { console.error(e && e.stack || e); process.exit(1); }
  );
}
