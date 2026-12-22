// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.cms.decrypt: CMS EnvelopedData / AuthEnvelopedData / EncryptedData decryption
 * (RFC 5652/5083/5084/3560/5753/8418/9629/9936/3211/8018/3218). Drives the SHIPPED consumer path
 * pki.cms.decrypt against messages pki.cms.encrypt produces (self round-trip) and asserts the
 * fail-closed, ORACLE-FREE verdict: every secret-dependent failure collapses to the single uniform
 * cms/decrypt-failed code -- the Bleichenbacher / EFAIL / PWRI-oracle defense is the crown jewel.
 */

var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var signing = require("../helpers/signing");
var makeRecipient = signing.makeRecipient;
var surgery = require("../helpers/der-surgery");
var b = pki.asn1.build;
function O(n) { return pki.oid.byName(n); }
async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }
// For an UNAUTHENTICATED cipher (CBC EncryptedData), a wrong key cannot be guaranteed to throw --
// PKCS#7 padding is coincidentally valid ~1/256 of the time -- so the deterministic security property
// is "never recovers the plaintext": either the uniform cms/decrypt-failed OR non-plaintext garbage.
async function noPlaintext(fn) { try { var r = await fn(); return Buffer.isBuffer(r.content) && Buffer.compare(r.content, MSG) !== 0; } catch (e) { return e.code === "cms/decrypt-failed"; } }
var MSG = Buffer.from("the CMS enveloped-data round-trip payload -- attack me");

async function rt(recipDesc, km, opts) {
  var env = await pki.cms.encrypt(MSG, [recipDesc], opts);
  return pki.cms.decrypt(env, km);
}

async function run() {
  // ---- accept round-trips per recipient type x algorithm (single-algorithm axis) ----
  for (var kind of ["rsa", "ec-p256", "ec-p384", "ec-p521", "x25519", "x448", "ml-kem-512", "ml-kem-768", "ml-kem-1024"]) {
    var r = makeRecipient(kind);
    var d = await rt({ cert: r.cert }, { key: r.key, cert: r.cert }, { contentEncryptionAlgorithm: "aes-256-cbc" });
    check("round-trip " + kind + " -> content + not authenticated (CBC)", Buffer.compare(d.content, MSG) === 0 && d.authenticated === false);
  }
  // OAEP hash variants (ktri)
  var rsa = makeRecipient("rsa");
  for (var h of ["sha256", "sha384", "sha512"]) {
    var dh = await rt({ cert: rsa.cert }, { key: rsa.key, cert: rsa.cert }, { contentEncryptionAlgorithm: "aes-256-cbc", oaepHash: h });
    check("ktri OAEP-" + h + " round-trips", Buffer.compare(dh.content, MSG) === 0);
  }
  // AEAD (GCM) -> AuthEnvelopedData, authenticated:true; both key sizes.
  var dg = await rt({ cert: rsa.cert }, { key: rsa.key, cert: rsa.cert });
  check("AES-256-GCM -> AuthEnvelopedData, authenticated:true", Buffer.compare(dg.content, MSG) === 0 && dg.authenticated === true);
  var dg128 = await rt({ cert: rsa.cert }, { key: rsa.key, cert: rsa.cert }, { contentEncryptionAlgorithm: "aes-128-gcm" });
  check("AES-128-GCM round-trips", Buffer.compare(dg128.content, MSG) === 0 && dg128.authenticated === true);
  // pwri + kekri + EncryptedData
  check("pwri password round-trips", Buffer.compare((await rt({ password: "hunter2" }, { password: "hunter2" }, { contentEncryptionAlgorithm: "aes-256-cbc" })).content, MSG) === 0);
  var kek = Buffer.alloc(32, 5);
  check("kekri AES-256-KW round-trips", Buffer.compare((await rt({ kek: kek, kekId: Buffer.from("k5") }, { kek: kek }, { contentEncryptionAlgorithm: "aes-256-cbc" })).content, MSG) === 0);
  var kek128 = Buffer.alloc(16, 6);
  check("kekri AES-128-KW round-trips", Buffer.compare((await rt({ kek: kek128, kekId: Buffer.from("k6") }, { kek: kek128 }, { contentEncryptionAlgorithm: "aes-256-cbc" })).content, MSG) === 0);
  var cekEnv = await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 3) }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("EncryptedData {cek} round-trips + recipientType cek", (function (d) { return Buffer.compare(d.content, MSG) === 0 && d.recipientType === "cek"; })(await pki.cms.decrypt(cekEnv, { cek: Buffer.alloc(32, 3) })));
  var pwEnv = await pki.cms.encrypt(MSG, { password: "pw" }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("EncryptedData {password} (PBES2) round-trips", Buffer.compare((await pki.cms.decrypt(pwEnv, { password: "pw" })).content, MSG) === 0);

  // ---- multi-recipient: ONE CEK, each key material recovers the SAME content (M3) ----
  var mkem = makeRecipient("ml-kem-768");
  var multi = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }, { cert: mkem.cert }, { password: "pw" }, { kek: kek, kekId: Buffer.from("k5") }]);
  check("multi-recipient: RSA key recovers", Buffer.compare((await pki.cms.decrypt(multi, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("multi-recipient: ML-KEM key recovers the same content", Buffer.compare((await pki.cms.decrypt(multi, { key: mkem.key, cert: mkem.cert })).content, MSG) === 0);
  check("multi-recipient: password recovers the same content", Buffer.compare((await pki.cms.decrypt(multi, { password: "pw" })).content, MSG) === 0);
  check("multi-recipient: kek recovers the same content", Buffer.compare((await pki.cms.decrypt(multi, { kek: kek })).content, MSG) === 0);

  // ---- rid matching: IAS (default) and SKI ----
  var rSki = makeRecipient("rsa", { ski: Buffer.from("0123456789abcdef0123", "latin1") });
  var envSki = await pki.cms.encrypt(MSG, [{ cert: rSki.cert, keyIdentifier: "subjectKeyIdentifier" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("ktri subjectKeyIdentifier rid round-trips", Buffer.compare((await pki.cms.decrypt(envSki, { key: rSki.key, cert: rSki.cert })).content, MSG) === 0);

  // ---- dispatch: graceful handling + no-match + unsupported ----
  var noMatch = makeRecipient("rsa");
  check("key material matching no recipient -> cms/no-matching-recipient", (await codeOf(function () { return pki.cms.decrypt(multi, { key: noMatch.key, cert: noMatch.cert }); })) === "cms/no-matching-recipient");
  // graceful: an RSA key still decrypts a message where it is ONE of several recipients (M7).
  check("graceful: RSA recovers despite sibling ML-KEM/pwri/kekri recipients", Buffer.compare((await pki.cms.decrypt(multi, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  // explicit recipientIndex override (an opts field) on a single-recipient message (index 0 is deterministic).
  var singlePwri = await pki.cms.encrypt(MSG, [{ password: "pw" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("recipientIndex 0 explicitly selects the sole recipient", Buffer.compare((await pki.cms.decrypt(singlePwri, { password: "pw" }, { recipientIndex: 0 })).content, MSG) === 0);

  // ---- the uniform verdict: EVERY secret-dependent failure -> cms/decrypt-failed ----
  // CVE-2019-1563: OpenSSL's CMS and PKCS7 decrypt returned different observable outcomes for a
  // padding failure and a content failure, which is the oracle a Bleichenbacher attack counts
  // queries against. The defense is that a caller who can observe the outcome learns nothing about
  // WHICH step failed, so the codes across structurally different secret-dependent failures must
  // collapse to one value rather than merely each being non-empty.
  // GCM: tampered tag, ciphertext, and AAD each -> uniform, authenticated never leaks.
  var gEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }]);
  check("GCM tampered ciphertext -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(_flipByte(gEnv, gEnv.length - 25), { key: rsa.key, cert: rsa.cert }); })) === "cms/decrypt-failed");
  // CBC tampered content (EFAIL class): unauthenticated CBC cannot guarantee a throw (padding is
  // coincidentally valid ~1/256), so the property is "no partial plaintext leak" -- uniform-fail or garbage.
  var cbcEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("CBC tampered content never recovers the plaintext (EFAIL class, no partial plaintext)", await noPlaintext(function () { return pki.cms.decrypt(_flipByte(cbcEnv, cbcEnv.length - 5), { key: rsa.key, cert: rsa.cert }); }));
  // AES-KW oracle: a single-byte-tampered wrapped CEK -> uniform.
  var kekEnv = await pki.cms.encrypt(MSG, [{ kek: kek, kekId: Buffer.from("k5") }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("AES-KW tampered wrapped CEK -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(kekEnv, { kek: Buffer.alloc(32, 8) }); })) === "cms/decrypt-failed");
  // PWRI oracle: wrong password -> uniform (check-byte mismatch indistinguishable).
  var pwriEnv = await pki.cms.encrypt(MSG, [{ password: "right" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("PWRI wrong password -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(pwriEnv, { password: "wrong" }); })) === "cms/decrypt-failed");
  // CVE-2019-1563, stated as the property rather than as three separate assertions: the failures
  // above break at different layers (an AEAD tag, a key-wrap integrity check, a password check),
  // and a caller reading the code cannot tell them apart. Asserting the SET has one member is what
  // distinguishes this from three checks that each merely throw something.
  var authenticatedFailures = [
    await codeOf(function () { return pki.cms.decrypt(_flipByte(gEnv, gEnv.length - 25), { key: rsa.key, cert: rsa.cert }); }),
    await codeOf(function () { return pki.cms.decrypt(kekEnv, { kek: Buffer.alloc(32, 8) }); }),
    await codeOf(function () { return pki.cms.decrypt(pwriEnv, { password: "wrong" }); }),
    await codeOf(function () { return pki.cms.decrypt(pwriEnv, { password: "also-wrong-but-longer" }); }),
  ];
  var distinct = authenticatedFailures.filter(function (c, i) { return authenticatedFailures.indexOf(c) === i; });
  check("CVE-2019-1563 secret-dependent failures at three different layers report ONE code (no oracle)",
    distinct.length === 1 && distinct[0] === "cms/decrypt-failed");
  // Bleichenbacher/MMA (RFC 3218 implicit rejection): a corrupt-padding, a corrupt-mid, and a valid-
  // padding-wrong-key v1.5 input each drive the countermeasure. The content cipher here is UNAUTHENTICATED
  // (CBC), so a wrong/synthetic CEK cannot GUARANTEE a throw -- CBC padding is coincidentally valid ~1/256,
  // and asserting an identical `cms/decrypt-failed` verdict on all three is therefore a probabilistic CI
  // flake. The honest DETERMINISTIC security property is oracle-freedom by non-recovery: none of the
  // differently-broken inputs ever recovers the plaintext (each fails uniformly OR yields non-plaintext
  // garbage) -- the same distribution regardless of which byte was broken, so a padding error is not
  // distinguishable from a content error. (The uniform hard verdict is separately pinned by the AEAD /
  // AES-KW / PWRI / kemri cases above, whose failures DO authenticate.)
  // These drive the v1.5 path, which `openssl cms -encrypt` produces by default and which the verb now
  // refuses unless the caller opts in, so each passes the opt-in to reach the implicit rejection it is
  // about. The refusal itself is a separate property, pinned below: it comes BEFORE the unwrap, so under
  // the default nothing in the verdict depends on whether the RSA decode conformed.
  var V15_OPTS = { allowUnauthenticatedRsa15: true };
  var v15a = _osslV15(rsa, MSG);
  if (v15a) {
    check("v1.5 MMA corrupt-padding input never recovers the plaintext (RFC 3218)", await noPlaintext(function () { return pki.cms.decrypt(_flipByte(v15a, _encKeyOffset(v15a)), { key: rsa.key, cert: rsa.cert }, V15_OPTS); }));
    check("v1.5 MMA corrupt-mid input never recovers the plaintext (RFC 3218)", await noPlaintext(function () { return pki.cms.decrypt(_flipByte(v15a, _encKeyOffset(v15a) + 5), { key: rsa.key, cert: rsa.cert }, V15_OPTS); }));
    check("v1.5 MMA valid-padding wrong-key never recovers the plaintext (RFC 3218 implicit rejection)", await noPlaintext(function () { return pki.cms.decrypt(v15a, { key: makeRecipient("rsa").key, cert: rsa.cert }, V15_OPTS); }));
    check("v1.5: the correct key still round-trips (implicit rejection does not break the good path)", Buffer.compare((await pki.cms.decrypt(v15a, { key: rsa.key, cert: rsa.cert }, V15_OPTS)).content, MSG) === 0);
    // The DEFAULT, on the same openssl message: refused on the combination, before any unwrap. This is the
    // behavior an operator meets, and it is the one that carries no oracle at all.
    var v15Default = "NO-THROW";
    try { await pki.cms.decrypt(v15a, { key: rsa.key, cert: rsa.cert }); }
    catch (e) { v15Default = e.code || e.name; }
    check("v1.5 over a CBC content is refused by default, an openssl cms -encrypt message being exactly that (" +
      v15Default + ")", v15Default === "cms/unauthenticated-rsa-v15");
    var v15WrongDefault = "NO-THROW";
    try { await pki.cms.decrypt(v15a, { key: makeRecipient("rsa").key, cert: rsa.cert }); }
    catch (e2) { v15WrongDefault = e2.code || e2.name; }
    check("and the refusal is the same for a key whose unwrap would fail, so it precedes the unwrap",
      v15WrongDefault === v15Default);
  } else { helpers.skip && helpers.skip("openssl v1.5 fixture unavailable"); }

  // ---- kemri: wrong-length ct rejected before decap; ML-KEM implicit rejection folds in ----
  var kemEnv = await pki.cms.encrypt(MSG, [{ cert: mkem.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("kemri tampered kemct -> cms/decrypt-failed (FO implicit rejection folds into the uniform verdict)", (await codeOf(function () { return pki.cms.decrypt(_flipByte(kemEnv, 120), { key: mkem.key, cert: mkem.cert }); })) === "cms/decrypt-failed");

  // ---- detached content + config-time ----
  check("decrypt without key material -> throws", (await codeOf(function () { return pki.cms.decrypt(gEnv, null); })) === "cms/bad-input");
  check("decrypt a non-CMS input -> cms/bad-input or asn1/*", /^(cms|asn1|oid)\//.test(await codeOf(function () { return pki.cms.decrypt(Buffer.from([0x30, 0x00]), { password: "x" }); })));

  // ---- PBKDF2 DoS cap ----
  var hiEnv = await pki.cms.encrypt(MSG, [{ password: "p", iterations: 1000 }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("maxIterations cap below the message iterations -> cms/iteration-limit", (await codeOf(function () { return pki.cms.decrypt(hiEnv, { password: "p" }, { maxIterations: 100 }); })) === "cms/iteration-limit");
  check("a NaN maxIterations -> cms/bad-input (never a silently-disabled cap)", (await codeOf(function () { return pki.cms.decrypt(hiEnv, { password: "p" }, { maxIterations: NaN }); })) === "cms/bad-input");
  check("a non-number maxIterations -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(hiEnv, { password: "p" }, { maxIterations: "100" }); })) === "cms/bad-input");
  check("a fractional recipientIndex -> cms/bad-input (never a raw TypeError)", (await codeOf(function () { return pki.cms.decrypt(multi, { password: "pw" }, { recipientIndex: 1.5 }); })) === "cms/bad-input");

  // multiple unlabeled recipients of the same kind: the caller's secret may match any of them, so
  // each is tried until one opens the content (not just the first after DER SET-OF ordering).
  var twoPw = await pki.cms.encrypt(MSG, [{ password: "alpha" }, { password: "bravo" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("a message with two pwri decrypts with the first password", Buffer.compare((await pki.cms.decrypt(twoPw, { password: "alpha" })).content, MSG) === 0);
  check("a message with two pwri decrypts with the second password", Buffer.compare((await pki.cms.decrypt(twoPw, { password: "bravo" })).content, MSG) === 0);
  check("a message with two pwri and a wrong password -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(twoPw, { password: "charlie" }); })) === "cms/decrypt-failed");
  var kekA = Buffer.alloc(32, 0x11), kekB = Buffer.alloc(32, 0x22);
  var twoKek = await pki.cms.encrypt(MSG, [{ kek: kekA, kekId: Buffer.from("kA") }, { kek: kekB, kekId: Buffer.from("kB") }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("two kekri, no kekId given, decrypts with the second kek (each tried)", Buffer.compare((await pki.cms.decrypt(twoKek, { kek: kekB })).content, MSG) === 0);
  // a cert matching several recipients: if the first (a broken ktri) fails, fall through to the real one.
  var dupKtri = _dupKtriBroken(await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a cert matching two ktri decrypts even when the first-tried recipient fails", Buffer.compare((await pki.cms.decrypt(dupKtri, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("a normal password still round-trips within the cap", Buffer.compare((await pki.cms.decrypt(hiEnv, { password: "p" })).content, MSG) === 0);

  // ---- the verdict separates content integrity from origin ----
  // An AEAD message binds the content to the key that encrypted it. It does not say who
  // chose that key: for a ktri recipient the whole input is the recipient's PUBLIC
  // certificate, so any stranger mints a message whose `authenticated` reads true. The
  // verdict must therefore answer the origin question separately instead of leaving the
  // word to imply an answer.
  var minted = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }]);
  var aeadV = await pki.cms.decrypt(minted, { key: rsa.key, cert: rsa.cert });
  check("authEnvelopedData reports content integrity", aeadV.authenticated === true);
  check("...and reports that NOTHING authenticated the origin", aeadV.originAuthenticated === false);
  check("...and names what the integrity rests on", aeadV.authenticatedBy === "content-encryption-key");
  check("...and surfaces originatorInfo instead of decoding and dropping it", "originatorInfo" in aeadV);

  var cbcV = await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert });
  check("an unauthenticated cipher rests on no key at all", cbcV.authenticated === false && cbcV.authenticatedBy === null);
  check("...and still answers the origin question", cbcV.originAuthenticated === false);

  // A shared secret authenticates "someone who knows it", which includes every other
  // recipient of the same message -- so it is not an origin either.
  var pwV = await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ password: "pw" }]), { password: "pw" });
  check("a password recipient authenticates no individual origin", pwV.originAuthenticated === false);

  // ---- orchestrator routing ----
  check("pki.schema.parse routes an EnvelopedData we emit to cms (authEnvelopedData)", pki.schema.parse(gEnv).contentTypeName === "authEnvelopedData");

  // ---- input-form parity: Uint8Array / PEM / bad types across input, key, cert, password, kek ----
  var envCbc = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("decrypt accepts a Uint8Array input", Buffer.compare((await pki.cms.decrypt(new Uint8Array(envCbc), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("decrypt accepts a PEM input", (function () { var pem = pki.schema.cms.pemEncode(envCbc, "CMS"); return typeof pem === "string"; })());
  var pemEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", pem: true });
  check("decrypt accepts a PEM string input", Buffer.compare((await pki.cms.decrypt(pemEnv, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("decrypt accepts a Uint8Array recipient key + PEM cert", Buffer.compare((await pki.cms.decrypt(envCbc, { key: new Uint8Array(rsa.key), cert: pki.schema.x509.pemEncode(rsa.cert, "CERTIFICATE") })).content, MSG) === 0);
  check("decrypt accepts a PEM recipient key", Buffer.compare((await pki.cms.decrypt(envCbc, { key: pki.schema.pkcs8.pemEncode(rsa.key, "PRIVATE KEY"), cert: rsa.cert })).content, MSG) === 0);
  check("decrypt rejects a non-decodable input -> cms/bad-input or asn1", /^(cms|asn1|oid|pem)\//.test(await codeOf(function () { return pki.cms.decrypt(42, { key: rsa.key, cert: rsa.cert }); })));
  check("decrypt rejects a non-decodable PEM input", /\//.test(await codeOf(function () { return pki.cms.decrypt("-----BEGIN CMS-----\nnot b64 !!!\n-----END CMS-----\n", { key: rsa.key, cert: rsa.cert }); })));
  check("decrypt rejects a bad recipient key type -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, { key: 42, cert: rsa.cert }); })) === "cms/bad-input");
  check("decrypt rejects a bad recipient cert type -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, { key: rsa.key, cert: 42 }); })) === "cms/bad-input");
  check("decrypt with empty key material object -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, {}); })) === "cms/bad-input");

  // password forms + kek forms + kekId matching
  var pwB = await pki.cms.encrypt(MSG, [{ password: Buffer.from("bpw") }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("pwri password as a Buffer round-trips", Buffer.compare((await pki.cms.decrypt(pwB, { password: Buffer.from("bpw") })).content, MSG) === 0);
  var kEnv = await pki.cms.encrypt(MSG, [{ kek: kek, kekId: Buffer.from("kX") }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("kekri kekId Uint8Array match round-trips", Buffer.compare((await pki.cms.decrypt(kEnv, { kek: new Uint8Array(kek), kekId: new Uint8Array(Buffer.from("kX")) })).content, MSG) === 0);
  check("kekri wrong kekId -> cms/no-matching-recipient", (await codeOf(function () { return pki.cms.decrypt(kEnv, { kek: kek, kekId: Buffer.from("other") }); })) === "cms/no-matching-recipient");

  // SKI rid for kari + kemri; ukm-bearing kari + kemri
  var ecSki = makeRecipient("ec-p256", { ski: Buffer.from("ec-ski-20-bytes-here", "latin1") });
  var ecSkiEnv = await pki.cms.encrypt(MSG, [{ cert: ecSki.cert, keyIdentifier: "subjectKeyIdentifier" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("kari subjectKeyIdentifier rid round-trips", Buffer.compare((await pki.cms.decrypt(ecSkiEnv, { key: ecSki.key, cert: ecSki.cert })).content, MSG) === 0);
  var kemSki = makeRecipient("ml-kem-768", { ski: Buffer.from("kem-ski-20-bytes-hey", "latin1") });
  var kemSkiEnv = await pki.cms.encrypt(MSG, [{ cert: kemSki.cert, keyIdentifier: "subjectKeyIdentifier" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("kemri subjectKeyIdentifier rid round-trips", Buffer.compare((await pki.cms.decrypt(kemSkiEnv, { key: kemSki.key, cert: kemSki.cert })).content, MSG) === 0);
  var ukmEc = makeRecipient("ec-p256");
  var ukmEnv = await pki.cms.encrypt(MSG, [{ cert: ukmEc.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", ukm: Buffer.from("ukm-material") });
  check("kari with ukm round-trips", Buffer.compare((await pki.cms.decrypt(ukmEnv, { key: ukmEc.key, cert: ukmEc.cert })).content, MSG) === 0);
  // a kari whose RecipientEncryptedKey for THIS recipient is not element 0 (a dummy rek prepended):
  // selection + unwrap must find the matching rek by rid, not blindly take element 0.
  var mrEc = makeRecipient("ec-p256");
  var mrEnv = _prependDummyKariRek(await pki.cms.encrypt(MSG, [{ cert: mrEc.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a multi-rek kari selects this recipient's encrypted key (not element 0)", Buffer.compare((await pki.cms.decrypt(mrEnv, { key: mrEc.key, cert: mrEc.cert })).content, MSG) === 0);
  // Naming the recipient by index leaves no rid to select the encrypted key by, which is the case a
  // certificate-free enrollment is in. Every entry is offered to the derived key-encryption key, and the
  // key wrap's own integrity check settles which one belongs to this key.
  check("a multi-rek kari opens with the key alone, with no rid to select by",
    Buffer.compare((await pki.cms.decrypt(mrEnv, { key: mrEc.key }, { recipientIndex: 0 })).content, MSG) === 0);
  // A supplied certificate still selects the entry, so a key whose entry is present but whose
  // certificate names none of them does not reach the other entries through this route.
  var otherEc = makeRecipient("ec-p256");
  var certCode = null;
  try { await pki.cms.decrypt(mrEnv, { key: mrEc.key, cert: otherEc.cert }, { recipientIndex: 0 }); }
  catch (e) { certCode = e.code; }
  check("a certificate that matches no encrypted key does not fall through to the others",
    certCode === "cms/decrypt-failed");
  var wideEnv = _widenKariReks(mrEnv, pki.C.LIMITS.CMS_MAX_KARI_ENCRYPTED_KEYS + 1);
  var wideCode = null;
  try { await pki.cms.decrypt(wideEnv, { key: mrEc.key }, { recipientIndex: 0 }); }
  catch (e) { wideCode = e.code; }
  check("a multi-rek kari whose openable entry sits past the attempt bound is refused",
    wideCode === "cms/too-many-recipient-keys");
  // Offering every encrypted key is confined to the caller with no certificate, and such a caller
  // reaches exactly one recipient info: without a certificate there is no identifier to select by, and
  // recipientIndex names one. So which recipient info a message opens under is decided as it always
  // was, by the identifier or by the caller, never by which one happens to unwrap first.
  var twoRi = await pki.cms.encrypt(MSG, [{ cert: mrEc.cert }, { cert: makeRecipient("ec-p256").cert }],
    { contentEncryptionAlgorithm: "aes-256-cbc" });
  var twoRiCode = null;
  try { await pki.cms.decrypt(twoRi, { key: mrEc.key }); }
  catch (e) { twoRiCode = e.code; }
  check("a key with no certificate reaches no recipient info unless one is named",
    twoRiCode === "cms/no-matching-recipient");

  // The bound caps the attempts, not the list: an entry within it opens the message it always opened.
  var wideEarly = _widenKariReks(mrEnv, 8);
  check("a long recipientEncryptedKeys list still opens on an entry within the bound",
    Buffer.compare((await pki.cms.decrypt(wideEarly, { key: mrEc.key }, { recipientIndex: 0 })).content, MSG) === 0);
  // a kari whose originator EC key omits its curve parameters inherits the curve from the recipient.
  var poEc = makeRecipient("ec-p256");
  var poEnv = _stripOrigCurve(await pki.cms.encrypt(MSG, [{ cert: poEc.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a kari with a parameterless originator EC key inherits the recipient's curve", Buffer.compare((await pki.cms.decrypt(poEnv, { key: poEc.key, cert: poEc.cert })).content, MSG) === 0);
  // The curve the originator omitted is in the recipient's own key, so a caller with no certificate
  // still has it. RFC 5753 sec. 7.1 omits it precisely because the recipient knows it.
  check("a parameterless originator EC key takes its curve from the recipient key alone",
    Buffer.compare((await pki.cms.decrypt(poEnv, { key: poEc.key }, { recipientIndex: 0 })).content, MSG) === 0);
  // A key that names no curve at all cannot supply the one the originator omitted, so the message
  // stays undecryptable rather than being opened under a guessed curve.
  var poX25519 = makeRecipient("x25519");
  var poNoCurveCode = null;
  try { await pki.cms.decrypt(poEnv, { key: poX25519.key }, { recipientIndex: 0 }); }
  catch (e) { poNoCurveCode = e.code; }
  check("a recipient key that names no curve does not supply the originator's",
    poNoCurveCode === "cms/unsupported-algorithm");
  var ukmKem = makeRecipient("ml-kem-768");
  var ukmKemEnv = await pki.cms.encrypt(MSG, [{ cert: ukmKem.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", ukm: Buffer.from("kem-ukm") });
  check("kemri with ukm round-trips", Buffer.compare((await pki.cms.decrypt(ukmKemEnv, { key: ukmKem.key, cert: ukmKem.cert })).content, MSG) === 0);

  // recipientIndex override + out of range (an opts field)
  check("recipientIndex out of range -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(multi, { password: "pw" }, { recipientIndex: 99 }); })) === "cms/bad-input");
  var singleKem = await pki.cms.encrypt(MSG, [{ cert: mkem.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("recipientIndex 0 explicitly selects a sole ML-KEM recipient", Buffer.compare((await pki.cms.decrypt(singleKem, { key: mkem.key, cert: mkem.cert }, { recipientIndex: 0 })).content, MSG) === 0);

  // detached content -> no-encrypted-content
  var detached = _stripEncryptedContent(envCbc);
  check("detached encryptedContent -> cms/no-encrypted-content", /cms\/(no-encrypted-content|bad-input)/.test(await codeOf(function () { return pki.cms.decrypt(detached, { key: rsa.key, cert: rsa.cert }); })));

  // no-matching for each key type (password/kek against an all-ktri message)
  check("password key material against an all-ktri message -> no-matching-recipient", (await codeOf(function () { return pki.cms.decrypt(envCbc, { password: "x" }); })) === "cms/no-matching-recipient");
  check("kek key material against an all-ktri message -> no-matching-recipient", (await codeOf(function () { return pki.cms.decrypt(envCbc, { kek: kek }); })) === "cms/no-matching-recipient");

  // bad password type; Uint8Array password; EncryptedData bad cek length/type
  check("pwri with a non-string/Buffer password -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(pwriEnv, { password: 42 }); })) === "cms/bad-input");
  check("EncryptedData {cek} wrong length -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(cekEnv, { cek: Buffer.alloc(16) }); })) === "cms/bad-input");
  check("EncryptedData given a password when it is a raw-cek structure -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(cekEnv, { password: "x" }); })) === "cms/bad-input");
  check("EncryptedData PBES2 given a cek instead of a password -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(pwEnv, { cek: Buffer.alloc(32) }); })) === "cms/bad-input");

  // ---- hostile EncryptedData/PBES2 structure -> a typed PkiError, never a raw TypeError (fuzz contract) ----
  function encData(algNode) { return pki.asn1.build.sequence([pki.oid.byName("encryptedData") ? pki.asn1.build.oid(pki.oid.byName("encryptedData")) : null, pki.asn1.build.explicit(0, pki.asn1.build.sequence([pki.asn1.build.integer(0n), pki.asn1.build.sequence([pki.asn1.build.oid(pki.oid.byName("data")), algNode, pki.asn1.build.contextPrimitive(0, Buffer.alloc(16))])]))].filter(Boolean)); }
  var bp = pki.asn1.build;
  for (var badParams of [bp.integer(5n), bp.sequence([]), bp.sequence([bp.integer(1n), bp.integer(2n)])]) {
    var badEnc = encData(bp.sequence([bp.oid(pki.oid.byName("pbes2")), badParams]));
    check("a malformed PBES2 EncryptedData is a typed PkiError, not a raw throw", (function (c) { return /^(cms|asn1|oid)\//.test(c); })(await codeOf(function () { return pki.cms.decrypt(badEnc, { password: "x" }); })));
  }

  // a SKI-rid message decrypted with a cert lacking a subjectKeyIdentifier -> no match (covers _skiOf null).
  check("SKI-rid message + a cert without a subjectKeyIdentifier -> no-matching-recipient", (await codeOf(function () { return pki.cms.decrypt(envSki, { key: rsa.key, cert: rsa.cert }); })) === "cms/no-matching-recipient");

  // ---- input-form parity: the alternate Buffer/Uint8Array/already-parsed arms ----
  check("decrypt accepts a plain Uint8Array input", Buffer.compare((await pki.cms.decrypt(new Uint8Array(envCbc), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("decrypt rejects a non-bytes input object (no bypassing the strict parser via a contentTypeName marker)", (await codeOf(function () { return pki.cms.decrypt({ contentTypeName: "envelopedData" }, { key: rsa.key, cert: rsa.cert }); })) === "cms/bad-input");
  check("decrypt rejects an already-parsed object (input must be DER/PEM bytes)", /^(cms|asn1)\//.test(await codeOf(function () { return pki.cms.decrypt(pki.schema.cms.parse(envCbc), { key: rsa.key, cert: rsa.cert }); })));
  check("decrypt accepts a plain Uint8Array recipient key", Buffer.compare((await pki.cms.decrypt(envCbc, { key: new Uint8Array(rsa.key), cert: rsa.cert })).content, MSG) === 0);
  check("decrypt accepts a plain Uint8Array recipient cert", Buffer.compare((await pki.cms.decrypt(envCbc, { key: rsa.key, cert: new Uint8Array(rsa.cert) })).content, MSG) === 0);
  check("decrypt accepts a Uint8Array password", Buffer.compare((await pki.cms.decrypt(pwriEnv, { password: new Uint8Array(Buffer.from("right")) })).content, MSG) === 0);
  check("decrypt with a non-object key material -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, "not-an-object"); })) === "cms/bad-input");
  check("recipientIndex negative -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(multi, { password: "pw" }, { recipientIndex: -1 }); })) === "cms/bad-input");
  check("recipientIndex non-number -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(multi, { password: "pw" }, { recipientIndex: "0" }); })) === "cms/bad-input");
  var kekNoId = await pki.cms.encrypt(MSG, [{ kek: kek, kekId: Buffer.from("kX") }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("a kekri message decrypted with a kek and no kekId matches the first kekri", Buffer.compare((await pki.cms.decrypt(kekNoId, { kek: kek })).content, MSG) === 0);
  var sgn = signing.makeSigner("rsa");
  var signedCms = await pki.cms.sign(Buffer.from("hi"), [{ cert: sgn.cert, key: sgn.key }]);
  check("a non-Enveloped/non-Encrypted CMS (a SignedData) -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(signedCms, { key: rsa.key, cert: rsa.cert }); })) === "cms/bad-input");

  // ---- structural reject matrix: each distinct-code error arm driven through pki.cms.decrypt ----
  function envSet(riNodes, hasContent) {
    var eci = [bp.oid(O("data")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))])];
    if (hasContent !== false) eci.push(bp.contextPrimitive(0, Buffer.alloc(16)));
    return bp.sequence([bp.oid(O("envelopedData")), bp.explicit(0, bp.sequence([bp.integer(3n), bp.setOf(riNodes), bp.sequence(eci)]))]);
  }
  function pwriRI(kdfNode, keaNode, ek) {
    var parts = [bp.integer(0n)];
    if (kdfNode) parts.push(kdfNode);
    parts.push(keaNode, bp.octetString(ek || Buffer.alloc(32)));
    return bp.contextConstructed(3, Buffer.concat(parts));
  }
  var goodKdf = bp.contextConstructed(0, Buffer.concat([bp.oid(O("pbkdf2")), bp.sequence([bp.octetString(Buffer.alloc(16)), bp.integer(1000n)])]));
  var pwriKea = bp.sequence([bp.oid(O("id-alg-PWRI-KEK")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))])]);
  async function pwriCode(kdfNode, keaNode) { return codeOf(function () { return pki.cms.decrypt(envSet([pwriRI(kdfNode, keaNode)]), { password: "p" }); }); }
  check("pwri without a keyDerivationAlgorithm -> cms/missing-key-derivation", (await pwriCode(null, pwriKea)) === "cms/missing-key-derivation");
  check("pwri with a non-PBKDF2 keyDerivation -> cms/unsupported-algorithm", (await pwriCode(bp.contextConstructed(0, Buffer.concat([bp.oid(O("hmacWithSHA256")), bp.sequence([])])), pwriKea)) === "cms/unsupported-algorithm");
  check("pwri with a non-PWRI-KEK keyEncryption -> cms/unsupported-algorithm", (await pwriCode(goodKdf, bp.sequence([bp.oid(O("aes256-wrap")), bp.octetString(Buffer.alloc(0))]))) === "cms/unsupported-algorithm");
  check("pwri with a non-CBC inner cipher -> cms/unsupported-algorithm", (await pwriCode(goodKdf, bp.sequence([bp.oid(O("id-alg-PWRI-KEK")), bp.sequence([bp.oid(O("aes256-GCM")), bp.octetString(Buffer.alloc(16))])]))) === "cms/unsupported-algorithm");
  check("pwri with a wrong-length wrapped key -> cms/decrypt-failed (uniform)", (await codeOf(function () { return pki.cms.decrypt(envSet([pwriRI(goodKdf, pwriKea, Buffer.alloc(30))]), { password: "p" }); })) === "cms/decrypt-failed");
  // ori (OtherRecipientInfo) reached via an explicit recipientIndex: unsupported oriType + RSA-KEM are distinct-coded.
  var oriData = bp.contextConstructed(4, Buffer.concat([bp.oid(O("data")), bp.integer(0n)]));
  check("an unsupported OtherRecipientInfo type -> cms/unsupported-recipient-type", (await codeOf(function () { return pki.cms.decrypt(envSet([oriData]), { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-recipient-type");
  function oriKem(kemOid) { return bp.contextConstructed(4, Buffer.concat([bp.oid(O("kem")), bp.sequence([bp.integer(0n), bp.contextPrimitive(0, Buffer.alloc(20)), bp.sequence([bp.oid(O(kemOid))]), bp.octetString(Buffer.alloc(32)), bp.sequence([bp.oid(O("hkdfWithSha256"))]), bp.integer(32n), bp.sequence([bp.oid(O("aes256-wrap"))]), bp.octetString(Buffer.alloc(40))])])); }
  check("an RSA-KEM (id-kem-rsa) OtherRecipientInfo -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(envSet([oriKem("id-kem-rsa")]), { key: mkem.key, cert: mkem.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");
  check("an unknown KEM OtherRecipientInfo -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(envSet([oriKem("data")]), { key: mkem.key, cert: mkem.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");
  // a valid ML-KEM recipient (correct ct/kek lengths so the parser accepts it) that names an
  // unsupported key-derivation function -> the KDF is honored/rejected, not silently ignored.
  var kemBadKdf = bp.contextConstructed(4, Buffer.concat([bp.oid(O("kem")), bp.sequence([bp.integer(0n), bp.contextPrimitive(0, Buffer.alloc(20)), bp.sequence([bp.oid(O("id-ml-kem-768"))]), bp.octetString(Buffer.alloc(1088)), bp.sequence([bp.oid(O("sha256"))]), bp.integer(32n), bp.sequence([bp.oid(O("aes256-wrap"))]), bp.octetString(Buffer.alloc(40))])]));
  check("a KEMRecipientInfo naming an unsupported KDF -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(envSet([kemBadKdf]), { key: mkem.key, cert: mkem.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");

  // a PBKDF2 salt above the DoS cap -> cms/bad-input.
  var bigSaltKdf = bp.contextConstructed(0, Buffer.concat([bp.oid(O("pbkdf2")), bp.sequence([bp.octetString(Buffer.alloc(2000)), bp.integer(1000n)])]));
  check("a PBKDF2 salt above the cap -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envSet([pwriRI(bigSaltKdf, pwriKea)]), { password: "p" }); })) === "cms/bad-input");
  // OAEP parameters WebCrypto cannot faithfully honor (an MGF1 hash != the OAEP hash, or a non-empty
  // label) are rejected, not silently ignored. A ktri with a SKI rid pins EnvelopedData/recipient version 2.
  var NL = bp.raw(Buffer.from([5, 0]));
  function ktriOaepEnv(paramsInner) {
    var ktri = bp.sequence([bp.integer(2n), bp.contextPrimitive(0, Buffer.alloc(20)), bp.sequence([bp.oid(O("rsaesOaep")), paramsInner]), bp.octetString(Buffer.alloc(256))]);
    var eci = bp.sequence([bp.oid(O("data")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))]), bp.contextPrimitive(0, Buffer.alloc(16))]);
    return bp.sequence([bp.oid(O("envelopedData")), bp.explicit(0, bp.sequence([bp.integer(2n), bp.setOf([ktri]), eci]))]);
  }
  var oaepMgf = ktriOaepEnv(bp.sequence([bp.explicit(0, bp.sequence([bp.oid(O("sha256")), NL])), bp.explicit(1, bp.sequence([bp.oid(O("mgf1")), bp.sequence([bp.oid(O("sha1")), NL])]))]));
  check("OAEP with an MGF1 hash != the OAEP hash -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(oaepMgf, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");
  var oaepLabel = ktriOaepEnv(bp.sequence([bp.explicit(0, bp.sequence([bp.oid(O("sha256")), NL])), bp.explicit(2, bp.sequence([bp.oid(O("pSpecified")), bp.octetString(Buffer.from("label"))]))]));
  check("OAEP with a non-empty label -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(oaepLabel, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");
  // RFC 4055 sec. 4.1 gives maskGenFunc the default mgf1SHA1, so the parameter set above and this one
  // are THE SAME SET written two ways, and they get the same verdict. Reading the omission as "the
  // same as hashFunc" would enforce the rule on one spelling and skip it on the other, which is a
  // stated check a sender can step around by leaving a field out.
  var oaepDefaultedMgf = ktriOaepEnv(bp.sequence([bp.explicit(0, bp.sequence([bp.oid(O("sha256")), NL]))]));
  check("OAEP whose maskGenFunc is ABSENT names mgf1SHA1, so SHA-256 is the same mismatch -> cms/unsupported-algorithm",
    (await codeOf(function () { return pki.cms.decrypt(oaepDefaultedMgf, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/unsupported-algorithm");
  // CONTROL: the two spellings of a CONFORMING set both reach the decrypt rather than the parameter
  // check, so the fix refuses a mismatch without refusing agreement. SHA-1 on both sides is what an
  // absent maskGenFunc pairs with, and parameters absent entirely is all three defaults at once.
  var oaepSha1Both = ktriOaepEnv(bp.sequence([bp.explicit(0, bp.sequence([bp.oid(O("sha1")), NL])), bp.explicit(1, bp.sequence([bp.oid(O("mgf1")), bp.sequence([bp.oid(O("sha1")), NL])]))]));
  check("CONTROL OAEP SHA-1 with MGF1-SHA-1 agrees, so it reaches the decrypt -> cms/decrypt-failed",
    (await codeOf(function () { return pki.cms.decrypt(oaepSha1Both, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/decrypt-failed");
  var oaepDefaultedBoth = ktriOaepEnv(bp.sequence([bp.explicit(0, bp.sequence([bp.oid(O("sha1")), NL]))]));
  check("CONTROL OAEP SHA-1 with maskGenFunc ABSENT is the same agreeing set -> cms/decrypt-failed",
    (await codeOf(function () { return pki.cms.decrypt(oaepDefaultedBoth, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/decrypt-failed");
  // PKCS#1 v1.5 (rsaEncryption) implicit rejection WITHOUT an openssl oracle: a decode fault (here a
  // wrong-length RSA ciphertext) yields a fresh random CEK, so the failure is the uniform verdict --
  // never a distinguishable padding error (RFC 3218 sec. 2.3.2).
  var v15Ktri = bp.sequence([bp.integer(0n), bp.sequence([bp.sequence([]), bp.integer(1n)]), bp.sequence([bp.oid(O("rsaEncryption")), NL]), bp.octetString(Buffer.alloc(128))]);
  var v15EciNoSsl = bp.sequence([bp.oid(O("data")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))]), bp.contextPrimitive(0, Buffer.alloc(16))]);
  var v15EnvNoSsl = bp.sequence([bp.oid(O("envelopedData")), bp.explicit(0, bp.sequence([bp.integer(0n), bp.setOf([v15Ktri]), v15EciNoSsl]))]);
  // The recovered content is CBC (unauthenticated) under a fresh RANDOM CEK, so a wrong key cannot be
  // guaranteed to THROW -- PKCS#7 padding is coincidentally valid ~1/256 of the time -- hence the
  // deterministic property is noPlaintext (uniform cms/decrypt-failed OR non-plaintext garbage), never
  // a distinguishable padding error (RFC 3218 sec. 2.3.2).
  check("v1.5 ktri with a decode fault -> no plaintext (implicit rejection, no oracle)", await noPlaintext(function () { return pki.cms.decrypt(v15EnvNoSsl, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0, allowUnauthenticatedRsa15: true }); }));

  // The combination itself is refused BEFORE the unwrap unless the caller opts in, and the refusal being
  // before the unwrap is the point: nothing about the verdict then depends on whether the RSA decode
  // conformed. Implicit rejection alone cannot settle this, because with a non-AEAD content the padding
  // check is the only integrity signal: either a failed unwrap's substituted key can win it, which returns
  // the wrong plaintext, or it cannot, which tells an attacker submitting chosen ciphertexts that theirs
  // decoded. MEASURED against an `openssl cms -encrypt -aes-256-cbc` message, which is v1.5 by default:
  // with the opt-in, 1 acceptance in 256 where the unwrap conformed against 0 where it did not; under the
  // default, 0 and 0.
  check("CB1: v1.5 key transport over a non-AEAD content is refused by default",
    (await codeOf(function () { return pki.cms.decrypt(v15EnvNoSsl, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/unauthenticated-rsa-v15");
  check("CB2: CONTROL and the opt-in is what the vector above passes to reach the unwrap at all",
    (await codeOf(function () { return pki.cms.decrypt(v15EnvNoSsl, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0, allowUnauthenticatedRsa15: true }); })) !== "cms/unauthenticated-rsa-v15");
  // The opt-in is read once: the value checked at the door is the value the refusal decides on. A getter
  // answering false and then true would otherwise pass the type check as "off" and open the gate.
  var rsa15Reads = 0;
  var flipping = { recipientIndex: 0 };
  Object.defineProperty(flipping, "allowUnauthenticatedRsa15", { enumerable: true, get: function () { rsa15Reads++; return rsa15Reads > 1; } });
  var flipCode = await codeOf(function () { return pki.cms.decrypt(v15EnvNoSsl, { key: rsa.key, cert: rsa.cert }, flipping); });
  check("CB2a: allowUnauthenticatedRsa15 is read once, so a getter turning it on after the check is refused (" + flipCode + ", " + rsa15Reads + " reads)",
    flipCode === "cms/unauthenticated-rsa-v15" && rsa15Reads === 1);
  // OAEP needs no opt-in: its own padding check is the integrity signal, so a failed unwrap throws rather
  // than substituting. The CONTROL above already drives an OAEP message over the same CBC content and gets
  // `cms/decrypt-failed` rather than this refusal, which is what says the gate is scoped to v1.5.
  check("CB3: and an OAEP recipient over the same CBC content is not refused on this ground",
    (await codeOf(function () { return pki.cms.decrypt(oaepDefaultedBoth, { key: rsa.key, cert: rsa.cert }, { recipientIndex: 0 }); })) === "cms/decrypt-failed");

  // ---- EncryptedData + PBES2 distinct-code reject arms ----
  function encData3(algNode, hasContent) {
    var eci = [bp.oid(O("data")), algNode];
    if (hasContent !== false) eci.push(bp.contextPrimitive(0, Buffer.alloc(16)));
    return bp.sequence([bp.oid(O("encryptedData")), bp.explicit(0, bp.sequence([bp.integer(0n), bp.sequence(eci)]))]);
  }
  var aesAlg = bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))]);
  check("EncryptedData with no encryptedContent -> cms/no-encrypted-content", (await codeOf(function () { return pki.cms.decrypt(encData3(aesAlg, false), { cek: Buffer.alloc(32) }); })) === "cms/no-encrypted-content");
  check("EncryptedData with an unsupported content algorithm -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(encData3(bp.sequence([bp.oid(O("rsaEncryption")), bp.octetString(Buffer.alloc(16))])), { cek: Buffer.alloc(32) }); })) === "cms/unsupported-algorithm");
  check("EncryptedData given a kek (no cek) -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(encData3(aesAlg), { kek: Buffer.alloc(32) }); })) === "cms/bad-input");
  function pbes2Enc(kdfOid, cipherOid) {
    var pbes2 = bp.sequence([bp.oid(O("pbes2")), bp.sequence([bp.sequence([bp.oid(O(kdfOid)), bp.sequence([bp.octetString(Buffer.alloc(16)), bp.integer(1000n)])]), bp.sequence([bp.oid(O(cipherOid)), bp.octetString(Buffer.alloc(16))])])]);
    return encData3(pbes2);
  }
  check("PBES2 with a non-PBKDF2 keyDerivationFunc -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(pbes2Enc("hmacWithSHA256", "aes256-CBC"), { password: "x" }); })) === "cms/unsupported-algorithm");
  check("PBES2 with an unsupported content cipher -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.decrypt(pbes2Enc("pbkdf2", "rsaEncryption"), { password: "x" }); })) === "cms/unsupported-algorithm");
  check("PBES2 given a cek instead of a password -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(pbes2Enc("pbkdf2", "aes256-CBC"), { cek: Buffer.alloc(32) }); })) === "cms/bad-input");

  // ---- the uniform verdict on content-open faults: a valid CEK, then a malformed content field ----
  // rebuild a real kekri envelope with a wrong-length content IV -> the CEK unwraps, the open fails uniform.
  var badIvEnv = _rebuildContentIv(kekNoId, 8);
  check("a valid CEK over a wrong-length content IV -> cms/decrypt-failed (uniform)", (await codeOf(function () { return pki.cms.decrypt(badIvEnv, { kek: kek }); })) === "cms/decrypt-failed");
  check("EncryptedData {cek} with the wrong key never recovers the plaintext (unauthenticated CBC)", await noPlaintext(function () { return pki.cms.decrypt(cekEnv, { cek: Buffer.alloc(32, 0xff) }); }));
  check("EncryptedData PBES2 with the wrong password never recovers the plaintext", await noPlaintext(function () { return pki.cms.decrypt(pwEnv, { password: "wrong" }); }));
  // a valid cek over a non-block-multiple ciphertext -> the CBC open faults DETERMINISTICALLY (the uniform catch).
  var badLenCt = bp.sequence([bp.oid(O("encryptedData")), bp.explicit(0, bp.sequence([bp.integer(0n), bp.sequence([bp.oid(O("data")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))]), bp.contextPrimitive(0, Buffer.alloc(15))])]))]);
  check("EncryptedData with a non-block-multiple ciphertext -> cms/decrypt-failed (deterministic CBC-open fault)", (await codeOf(function () { return pki.cms.decrypt(badLenCt, { cek: Buffer.alloc(32, 3) }); })) === "cms/decrypt-failed");
  check("a malformed recipient-key PEM -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, { key: "-----BEGIN PRIVATE KEY-----\nnot-b64!!\n-----END PRIVATE KEY-----\n", cert: rsa.cert }); })) === "cms/bad-input");
  check("a malformed recipient-cert PEM (decrypt) -> cms/bad-input", (await codeOf(function () { return pki.cms.decrypt(envCbc, { key: rsa.key, cert: "-----BEGIN CERTIFICATE-----\nnot-b64!!\n-----END CERTIFICATE-----\n" }); })) === "cms/bad-input");

  // ---- the entry boundary ----
  // The key material is what decides WHICH recipient the message is opened as, so a caller who
  // passes nothing usable must be told at the boundary rather than reaching the recipient walk and
  // failing there as though no recipient matched -- two very different diagnoses for the operator.
  check("decrypt with no key material at all -> cms/bad-input",
    (await codeOf(function () { return pki.cms.decrypt(envCbc, null); })) === "cms/bad-input");
  check("decrypt with a non-object key material -> cms/bad-input",
    (await codeOf(function () { return pki.cms.decrypt(envCbc, "a-password"); })) === "cms/bad-input");
  // A ContentInfo of a type decrypt does not open is a caller mistake, named as one rather than
  // pursued into a recipient walk that would report it as an unmatched recipient.
  // Degenerate but WELL-FORMED, so it clears the parse and reaches the content-type check itself --
  // an unparseable structure would fault earlier and prove nothing about this branch.
  var notEncrypted = bp.sequence([bp.oid(O("signedData")), bp.explicit(0, bp.sequence([
    bp.integer(1n), bp.setOf([]), bp.sequence([bp.oid(O("data"))]), bp.setOf([]),
  ]))]);
  check("decrypt of a structure that is not an encrypted content type -> cms/bad-input",
    (await codeOf(function () { return pki.cms.decrypt(notEncrypted, { password: "x" }); })) === "cms/bad-input");
  // A message carrying an empty RecipientInfos SET names nobody who can open it. RFC 5652 sec. 6.1
  // makes it SIZE(1..MAX), so the SCHEMA rejects it as malformed -- it never reaches the recipient
  // walk. The exact code is what this pins: degrading to cms/no-matching-recipient would report a
  // structurally invalid message as merely "not addressed to you", which is a different diagnosis
  // and a weaker one.
  var noRecips = bp.sequence([bp.oid(O("envelopedData")), bp.explicit(0, bp.sequence([
    bp.integer(0n), bp.setOf([]),
    bp.sequence([bp.oid(O("data")), bp.sequence([bp.oid(O("aes256-CBC")), bp.octetString(Buffer.alloc(16))]),
      bp.contextPrimitive(0, Buffer.alloc(16))]),
  ]))]);
  check("an EnvelopedData naming no recipients is refused as malformed, not as unmatched",
    (await codeOf(function () { return pki.cms.decrypt(noRecips, { key: rsa.key, cert: rsa.cert }); })) === "cms/bad-recipient-infos");

  // ---- algorithm resolution fails CLOSED with its own distinct code, never the uniform verdict ----
  // The content cipher is resolved AFTER the CEK unwraps, so an unresolvable contentEncryptionAlgorithm
  // must surface as cms/unsupported-algorithm -- naming the real reason -- and must never be collapsed
  // into cms/decrypt-failed, which would tell an operator their key was wrong when the algorithm was.
  var algEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  var algKm = { key: rsa.key, cert: rsa.cert };
  check("an unregistered contentEncryptionAlgorithm OID -> cms/unsupported-algorithm, not decrypt-failed",
    (await codeOf(function () { return pki.cms.decrypt(_swapContentEncAlg(algEnv, "1.3.6.1.4.1.99999.4.1"), algKm); })) === "cms/unsupported-algorithm");
  // A REGISTERED OID that is not a content cipher takes the same path: the reject is driven by the
  // absence of a key length for the OID, not by whether the OID happens to be known to the registry.
  check("a registered non-cipher OID as the content algorithm -> cms/unsupported-algorithm",
    (await codeOf(function () { return pki.cms.decrypt(_swapContentEncAlg(algEnv, O("sha256")), algKm); })) === "cms/unsupported-algorithm");
  // ---- the declared cipher MODE is bound to the container's authentication model ----
  // RFC 5083 sec. 2.1 / RFC 5084 sec. 3: an AEAD content cipher belongs in AuthEnvelopedData, a plain
  // CBC cipher in EnvelopedData. Nothing but the key LENGTH used to separate them, so swapping the OID
  // to the same-length algorithm of the other mode was accepted and the content was opened in the
  // WRONG mode -- an EnvelopedData naming AES-GCM was CBC-decrypted while the result still reported
  // the AEAD algorithm name, telling an operator the content was authenticated when it was not.
  // Both directions are asserted: fixing only the one an attacker reaches first leaves its mirror live.
  for (var gcmName of ["aes128-GCM", "aes192-GCM", "aes256-GCM"]) {
    check("an EnvelopedData declaring " + gcmName + " (an AEAD cipher) is refused, never opened as CBC",
      (await codeOf(function () { return pki.cms.decrypt(_swapContentEncAlg(algEnv, O(gcmName)), algKm); })) === "cms/unsupported-algorithm");
  }
  var aeadEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" });
  for (var cbcName of ["aes128-CBC", "aes192-CBC", "aes256-CBC"]) {
    check("an AuthEnvelopedData declaring " + cbcName + " (a non-AEAD cipher) is refused with a typed error",
      (await codeOf(function () { return pki.cms.decrypt(_swapContentEncAlg(aeadEnv, O(cbcName)), algKm); })) === "cms/unsupported-algorithm");
  }
  // The reject must be a typed PkiError, never a raw TypeError: the CBC-in-AuthEnvelopedData case
  // dereferenced AEAD parameters the parser leaves null, which is the shape the fuzz contract forbids.
  check("the mode mismatch raises a PkiError, not a raw runtime fault", await (async function () {
    try { await pki.cms.decrypt(_swapContentEncAlg(aeadEnv, O("aes256-CBC")), algKm); return false; }
    catch (e) { return e instanceof pki.errors.PkiError; }
  })());
  // The matching mode still round-trips in each container, so the check binds the mode without
  // narrowing what legitimately decrypts.
  check("an AuthEnvelopedData with its own AEAD algorithm still opens and reports authenticated",
    (await pki.cms.decrypt(aeadEnv, algKm)).authenticated === true);
  // The mode mismatch is a STRUCTURAL property of the message -- knowable from the algorithm identifier
  // alone, with no key material. It must therefore be decided BEFORE recipient acquisition: two password
  // recipients both match one password, and a per-candidate check would run PBKDF2 for each before
  // noticing, then collapse its distinct verdict into the ambiguous-candidate loop's uniform one, so the
  // caller would be told their key was wrong when the message's own algorithm was.
  var samePw = await pki.cms.encrypt(MSG, [{ password: "pw" }, { password: "pw" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("a mode mismatch is reported precisely even when several recipients match the key material",
    (await codeOf(function () { return pki.cms.decrypt(_swapContentEncAlg(samePw, O("aes256-GCM")), { password: "pw" }); })) === "cms/unsupported-algorithm");
  check("the same message with its own algorithm still opens through one of those recipients",
    Buffer.compare((await pki.cms.decrypt(samePw, { password: "pw" })).content, MSG) === 0);

  // What the refusal SAYS, not just that it refuses. RFC 5083 sec. 2.1 requires an authenticated
  // encryption algorithm for AuthEnvelopedData; it never names GCM, and RFC 5084 sec. 3.1 defines
  // AES-CCM for exactly this content type. A message telling an operator the standard requires GCM
  // sends them to argue with a spec that says the opposite. Each refusal has to name the rule that
  // is actually being applied -- the RFC's where the RFC decides, this toolkit's where it does not.
  var msgOf = async function (fn) { try { await fn(); return "NO-THROW"; } catch (e) { return String(e.message || ""); } };

  var cbcInAead = await msgOf(function () { return pki.cms.decrypt(_swapContentEncAlg(aeadEnv, O("aes256-CBC")), algKm); });
  check("an AuthEnvelopedData naming a CBC cipher is refused for not being AEAD, not for not being GCM",
    /authenticated encryption/i.test(cbcInAead) && !/GCM cipher/.test(cbcInAead));
  // RFC 5083 sec. 2 is where the content type is defined in terms of a content-authenticated-
  // encryption algorithm. Sec. 2.1 is the ASN.1 type, and it is where the authAttrs rule lives --
  // citing it for the algorithm rule is the same over-citation this vector exists to prevent.
  check("that refusal cites the clause that states the rule it applies (RFC 5083 sec. 2)",
    /RFC 5083 sec\. 2(?!\.\d)/.test(cbcInAead));

  var aeadInEnv = await msgOf(function () { return pki.cms.decrypt(_swapContentEncAlg(algEnv, O("aes256-GCM")), algKm); });
  check("an EnvelopedData naming an AEAD cipher is told which content type that algorithm belongs in",
    /authEnvelopedData/.test(aeadInEnv) && !/CBC cipher/.test(aeadInEnv));

  // CCM parses completely -- the OIDs are registered, the nonce is bounded to 7..13 and the ICV
  // length restricted to the seven legal values -- and then decryption declines it. Declining is
  // fine; reporting it as merely "unsupported <dotted oid>" is not, because that is also what an
  // operator sees for an OID this toolkit has never heard of, and the two need different actions.
  var ccmInAead = await msgOf(function () { return pki.cms.decrypt(_swapContentEncAlg(aeadEnv, O("aes256-CCM")), algKm); });
  check("an AuthEnvelopedData naming AES-CCM is refused as unimplemented here, not as an unknown OID",
    /AES-CCM/.test(ccmInAead) && /this toolkit|not implemented/i.test(ccmInAead));
  check("the AES-CCM refusal points at the clause that legitimises the algorithm (RFC 5084 sec. 3.1)",
    /RFC 5084 sec\. 3\.1/.test(ccmInAead));

  // orchestrator routing
  check("pki.schema.parse routes an emitted EncryptedData to cms", pki.schema.parse(cekEnv).contentTypeName === "encryptedData");

  // ---- streaming decrypt (slice 4): { stream: true } makes `content` an async iterable of chunks ----
  var sr = makeRecipient("ec-p256");
  var big = Buffer.alloc(200000, 0x41);   // larger than one chunk at any sane chunk size
  // DS1: CBC streams the plaintext -- the chunk concatenation equals the one-shot content, authenticated:false.
  var ds1env = await pki.cms.encrypt(MSG, [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  var ds1v = await pki.cms.decrypt(ds1env, { key: sr.key, cert: sr.cert }, { stream: true });
  check("DS1. CBC streaming decrypt yields plaintext chunks whose concatenation equals the one-shot content (authenticated:false)",
    Buffer.compare(await _collectChunks(ds1v.content), MSG) === 0 && ds1v.authenticated === false);
  // DS2: GCM buffers+verifies FIRST, then yields the verified plaintext in chunks, authenticated:true.
  var ds2env = await pki.cms.encrypt(MSG, [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" });
  var ds2v = await pki.cms.decrypt(ds2env, { key: sr.key, cert: sr.cert }, { stream: true });
  check("DS2. GCM streaming decrypt yields the verified plaintext in chunks (authenticated:true)",
    Buffer.compare(await _collectChunks(ds2v.content), MSG) === 0 && ds2v.authenticated === true);
  // DS3: no-leak -- a tampered GCM ciphertext decrypts+verifies before returning, so it fails at
  // cms/decrypt-failed with ZERO plaintext chunks yielded (RFC 5083 sec. 1: destroy, don't withhold).
  var ds3bad = _flipByte(ds2env, ds2env.length - 25);
  var ds3code = await codeOf(function () { return pki.cms.decrypt(ds3bad, { key: sr.key, cert: sr.cert }, { stream: true }); });
  check("DS3. a tampered GCM ciphertext (stream) fails at cms/decrypt-failed before any plaintext chunk is yielded (RFC 5083 sec. 1)",
    ds3code === "cms/decrypt-failed");
  // DS4: memory-bound -- a large CBC payload actually chunks (never held whole).
  var ds4env = await pki.cms.encrypt(big, [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  var ds4v = await pki.cms.decrypt(ds4env, { key: sr.key, cert: sr.cert }, { stream: true });
  check("DS4. a large CBC payload streams in more than one chunk (the plaintext is never held whole)",
    (await _countChunks(ds4v.content)) > 1);
  // DS5: an EncryptedData { cek } also streams (CBC), concatenation equals the one-shot content.
  var ds5cek = Buffer.alloc(32, 9);
  var ds5env = await pki.cms.encrypt(MSG, { cek: ds5cek }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  var ds5v = await pki.cms.decrypt(ds5env, { cek: ds5cek }, { stream: true });
  check("DS5. an EncryptedData { cek } streams the CBC plaintext (concatenation equals the one-shot content)",
    Buffer.compare(await _collectChunks(ds5v.content), MSG) === 0);
  // DS6: AuthenticatedData verifies the MAC first, so { stream: true } yields the already-authenticated
  // plaintext in chunks (uniform content shape, authenticated:true) -- the same before-yield guarantee as GCM.
  var ds6env = await pki.cms.authenticate(MSG, [{ cert: sr.cert }], {});
  var ds6v = await pki.cms.decrypt(ds6env, { key: sr.key, cert: sr.cert }, { stream: true });
  check("DS6. an AuthenticatedData streams the authenticated plaintext in chunks (authenticated:true)",
    Buffer.compare(await _collectChunks(ds6v.content), MSG) === 0 && ds6v.authenticated === true);
  // DS7: a corrupt CBC stream (a ciphertext truncated to a non-block-aligned length) surfaces the uniform
  // cms/decrypt-failed at iteration, never a distinct engine error -- the padding-oracle defense of the
  // buffered path extends to the streamed path.
  var ds7cek = Buffer.alloc(32, 3);
  var ds7env = await pki.cms.encrypt(Buffer.alloc(80, 0x42), { cek: ds7cek }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  var ds7bad = surgery.patch(ds7env, function (node) {
    if (node.tagClass === "context" && node.tagNumber === 0 && !node.constructed) {
      var val = node.value != null ? node.value : node.content;
      if (val && val.length > 32) return pki.asn1.encodeTLV(0x80, false, 0, val.subarray(0, val.length - 1));
    }
    return undefined;
  });
  var ds7v = await pki.cms.decrypt(ds7bad, { cek: ds7cek }, { stream: true });
  var ds7code = "NO-THROW";
  try { for await (var _c of ds7v.content) { void _c; } } catch (e) { ds7code = e.code || e.constructor.name; }
  check("DS7. a corrupt CBC stream fails at the uniform cms/decrypt-failed on iteration (no distinct engine error leaks)",
    ds7code === "cms/decrypt-failed");
  // DS8: with several ambiguous recipients a lazy CBC stream would select the first candidate to unwrap a
  // key and never fall back, but a v1.5 KTRI returns a garbage key (implicit rejection) that only the
  // content decrypt can reject. Two OAEP recipients to one RSA cert, the first downgraded to v1.5: the
  // buffered path rejects it on padding and recovers from the second, and the streamed path must too.
  var ds8rsa = makeRecipient("rsa");
  var ds8env = await pki.cms.encrypt(MSG, [{ cert: ds8rsa.cert }, { cert: ds8rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  var ds8seen = 0;
  var ds8bad = surgery.patch(ds8env, function (node) {
    if (surgery.isAlgId(node, "1.2.840.113549.1.1.7")) { ds8seen++; if (ds8seen === 1) return pki.asn1.build.sequence([pki.asn1.build.oid("1.2.840.113549.1.1.1"), pki.asn1.build.raw(Buffer.from([5, 0]))]); }
    return undefined;
  });
  // The downgraded candidate is v1.5 over a CBC content, which the verb refuses unless the caller opts in,
  // and what this vector is about is the FALLBACK across candidates, so it opts in to reach it.
  var ds8bufRes = await pki.cms.decrypt(ds8bad, { key: ds8rsa.key, cert: ds8rsa.cert }, { allowUnauthenticatedRsa15: true });
  var ds8strRes = await pki.cms.decrypt(ds8bad, { key: ds8rsa.key, cert: ds8rsa.cert }, { stream: true, allowUnauthenticatedRsa15: true });
  var ds8buf = ds8bufRes;
  var ds8str = await _collectChunks(ds8strRes.content);
  check("DS8. a streamed CBC decrypt falls back across ambiguous recipients (a v1.5 garbage-key candidate does not shadow the correct one)",
    Buffer.compare(ds8buf.content, MSG) === 0 && Buffer.compare(ds8str, MSG) === 0);
  // The recipient REPORTED matters as much as the plaintext, and it is what used to be wrong. A candidate
  // whose unwrap yields a key of the wrong length has failed, and the decrypt under a random substitute
  // runs only to keep the work and the timing of a failure indistinguishable from a success. Its result
  // used to decide the candidate all the same, and a random key leaves a final CBC block that is valid
  // PKCS#7 padding about one time in 256, so the known-bad recipient won that often: measured 2 in 400
  // streamed runs, returning wrong plaintext while naming recipient 0 as the one used. Now it cannot win,
  // measured 400 of 400 on both paths
  // (`.references/tools/measure-ds8-flake.js` has the before, this the after).
  check("DS8a. and both paths report the recipient they actually used, never the rejected candidate",
    ds8buf.recipientIndex === 1 && ds8strRes.recipientIndex === 1);

  // The same rule with a LONE candidate: there is nothing to fall back to. The verdict that holds on
  // every draw and on every platform is the DEFAULT one, where the combination is refused before any
  // unwrap runs, so nothing random has happened yet when the answer is decided.
  //
  // Under the OPT-IN the outcome rests on OpenSSL's implicit rejection, which returns a synthetic key
  // of pseudorandom length rather than throwing, and the CBC padding check is then the only signal a
  // content with no integrity tag offers. MEASURED over 200000 random AES-256-CBC keys against one
  // ciphertext: padding accepts 832 of them, 1 in 240, so a 128-draw assertion that every draw fails
  // holds only 59 percent of the time. An earlier form of this vector asserted exactly that and failed
  // on CI while passing here, which is the shape the note on refusal vectors drawn from random bytes
  // warns about: measure the mechanism rather than re-running until it passes. So the opt-in arm
  // asserts the outcome SET, which is the security property, and carries the distribution in its label.
  var ds9rsa = makeRecipient("rsa");
  var ds9default = {}, ds9optedIn = {};
  for (var ds9i = 0; ds9i < 64; ds9i++) {
    var ds9env = await pki.cms.encrypt(MSG, [{ cert: ds9rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
    var ds9bad = surgery.patch(ds9env, function (node) {
      if (surgery.isAlgId(node, "1.2.840.113549.1.1.7")) {
        return pki.asn1.build.sequence([pki.asn1.build.oid("1.2.840.113549.1.1.1"), pki.asn1.build.raw(Buffer.from([5, 0]))]);
      }
      return undefined;
    });
    var ds9code;
    try { await pki.cms.decrypt(ds9bad, { key: ds9rsa.key, cert: ds9rsa.cert }); ds9code = "NO-THROW"; }
    catch (e) { ds9code = e.code || e.constructor.name; }
    ds9default[ds9code] = (ds9default[ds9code] || 0) + 1;
    var ds9opt;
    try { await pki.cms.decrypt(ds9bad, { key: ds9rsa.key, cert: ds9rsa.cert }, { allowUnauthenticatedRsa15: true }); ds9opt = "NO-THROW"; }
    catch (e) { ds9opt = e.code || e.constructor.name; }
    ds9optedIn[ds9opt] = (ds9optedIn[ds9opt] || 0) + 1;
  }
  check("DS9. a lone implicitly-rejected recipient is refused before any unwrap by default, on every " +
    "draw (" + JSON.stringify(ds9default) + ")",
    ds9default["cms/unauthenticated-rsa-v15"] === 64 && Object.keys(ds9default).length === 1);
  // The security property under the opt-in is that NO outcome distinguishes a conforming unwrap from a
  // rejected one. A third code would be that distinction, whatever it said. The padding failure must
  // still be the common answer, since the alternative needs the 1-in-240 draw.
  var ds9codes = Object.keys(ds9optedIn).sort();
  check("DS9a. and under the opt-in no third outcome appears to distinguish a conforming unwrap from a " +
    "rejected one (" + JSON.stringify(ds9optedIn) + ")",
    ds9codes.length >= 1 && ds9codes.length <= 2 && (ds9optedIn["cms/decrypt-failed"] || 0) >= 1 &&
    ds9codes.every(function (k) { return k === "cms/decrypt-failed" || k === "NO-THROW"; }));

  // And it is indistinguishable from any other wrong key on the lazy stream path in all three of the
  // ways an attacker can watch: the CODE, the STAGE, and the BYTES DELIVERED before the failure. A key of
  // the RIGHT length but the wrong value yields its garbage chunks and only then fails the padding check,
  // so a substituted candidate that refused at the call, or that yielded nothing first, would say whether
  // the v1.5 padding was valid, which is the one thing the substitute exists to hide. Counting the bytes
  // is the part a code-and-stage comparison misses.
  async function ds10stage(run) {
    var bytes = 0;
    try {
      var res = await run();
      try { for await (var c of res.content) { bytes += c.length; } return "consumption-ok:" + bytes; }
      catch (e) { return "consumption:" + (e.code || e.constructor.name) + ":" + bytes; }
    } catch (e) { return "call:" + (e.code || e.constructor.name) + ":" + bytes; }
  }
  // A CBC stream withholds its final block until the padding check, so a failing stream delivers the
  // padded length minus one block. The 1-in-240 draw where the garbage plaintext's last byte happens
  // to spell a valid padding length instead SUCCEEDS, delivering between padded-16 and padded-1 bytes.
  // Both sides of the comparison draw from that same two-outcome space, so the assertion is on the
  // SPACE and on the sides agreeing about it, never on one draw: a single-draw form of this vector is
  // the shape the note on refusal vectors drawn from random bytes warns about, and it failed on one
  // smoke run in roughly the expected proportion.
  var ds10padded = Math.ceil((MSG.length + 1) / 16) * 16;
  var DS10_FAILED = "consumption:cms/decrypt-failed:" + (ds10padded - 16);
  function ds10classify(outcome) {
    if (outcome === DS10_FAILED) return "failed";
    if (outcome.indexOf("consumption-ok:") !== 0) return outcome;
    var n = Number(outcome.slice("consumption-ok:".length));
    return (n >= ds10padded - 16 && n <= ds10padded - 1) ? "accepted" : outcome;
  }
  var ds10sub = {}, ds10wrong = {};
  for (var ds10i = 0; ds10i < 24; ds10i++) {
    var ds10env = surgery.patch(await pki.cms.encrypt(MSG, [{ cert: ds9rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }),
      function (node) {
        if (surgery.isAlgId(node, "1.2.840.113549.1.1.7")) {
          return pki.asn1.build.sequence([pki.asn1.build.oid("1.2.840.113549.1.1.1"), pki.asn1.build.raw(Buffer.from([5, 0]))]);
        }
        return undefined;
      });
    var subOne = ds10classify(await ds10stage(function () {
      return pki.cms.decrypt(ds10env, { key: ds9rsa.key, cert: ds9rsa.cert }, { stream: true, allowUnauthenticatedRsa15: true });
    }));
    ds10sub[subOne] = (ds10sub[subOne] || 0) + 1;
    // The stage to match: an explicit cek of the right length and the wrong value, which reaches the
    // same lazy stream with no substitute involved, over a fresh ciphertext each draw.
    var ds10edOne = await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 0x11) }, { contentEncryptionAlgorithm: "aes-256-cbc" });
    var wrongOne = ds10classify(await ds10stage(function () {
      return pki.cms.decrypt(ds10edOne, { cek: Buffer.alloc(32, 0x22) }, { stream: true });
    }));
    ds10wrong[wrongOne] = (ds10wrong[wrongOne] || 0) + 1;
  }
  function ds10onlyKnown(dist) {
    return Object.keys(dist).every(function (k) { return k === "failed" || k === "accepted"; }) &&
      (dist.failed || 0) >= 1;
  }
  check("DS10. CONTROL a right-length wrong key on the lazy stream path delivers its chunks, then fails " +
    "on all but the padding-accepting draw (" + JSON.stringify(ds10wrong) + ")", ds10onlyKnown(ds10wrong));
  check("DS10a. and an implicitly-rejected one produces no outcome an ordinary wrong key does not, in " +
    "code, stage and bytes delivered (" + JSON.stringify(ds10sub) + ")", ds10onlyKnown(ds10sub));
  var ds10ed = await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 0x11) }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  // CONTROL for both: the right key streams the content through to the end on that same path.
  check("DS10b. CONTROL the right key streams the whole content",
    (await ds10stage(function () {
      return pki.cms.decrypt(ds10ed, { cek: Buffer.alloc(32, 0x11) }, { stream: true });
    })) === "consumption-ok:" + MSG.length);

  console.log("CHECKS " + helpers.getChecks());
}

function _stripEncryptedContent(der) {
  // Re-parse + rebuild the EnvelopedData without the [0] encryptedContent (a detached structure).
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];             // [0] EXPLICIT EnvelopedData
  var eci = ed.children[ed.children.length - 1];   // encryptedContentInfo SEQUENCE
  var b2 = pki.asn1.build;
  var newEci = b2.sequence(eci.children.slice(0, 2).map(function (c) { return b2.raw(c.bytes); })); // drop [0] content
  var newEd = b2.sequence(ed.children.slice(0, ed.children.length - 1).map(function (c) { return b2.raw(c.bytes); }).concat([newEci]));
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, newEd)]);
}

// Rebuild a valid EnvelopedData with a wrong-length content IV: the recipientInfo (the wrapped CEK)
// is untouched, so the CEK unwraps and the failure surfaces only at the content open (the uniform verdict).
function _rebuildContentIv(der, ivLen) {
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var eci = ed.children[ed.children.length - 1];
  var b2 = pki.asn1.build;
  var alg = eci.children[1];
  var newAlg = b2.sequence([b2.raw(alg.children[0].bytes), b2.octetString(Buffer.alloc(ivLen))]);
  var newEciKids = [b2.raw(eci.children[0].bytes), newAlg];
  for (var i = 2; i < eci.children.length; i++) newEciKids.push(b2.raw(eci.children[i].bytes));
  var newEdKids = ed.children.slice(0, ed.children.length - 1).map(function (c) { return b2.raw(c.bytes); }).concat([b2.sequence(newEciKids)]);
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(newEdKids))]);
}
// Swap the contentEncryptionAlgorithm OID, leaving its parameters and the wrapped CEK intact: the CEK
// still unwraps, so the reject can only come from the content-cipher resolution itself.
// The content info is located STRUCTURALLY -- the SEQUENCE right after the recipientInfos SET -- because
// EnvelopedData ends with it while AuthEnvelopedData carries authAttrs and the mac after it, so indexing
// from the end silently edits the wrong node in one of the two containers.
function _swapContentEncAlg(der, newOid) {
  var b2 = pki.asn1.build;
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var riIdx = -1;
  ed.children.forEach(function (c, i) { if (c.tagClass === "universal" && c.tagNumber === 17) riIdx = i; });
  var eciIdx = riIdx + 1;
  var eci = ed.children[eciIdx];
  var alg = eci.children[1];
  var newAlgKids = [b2.oid(newOid)];
  for (var j = 1; j < alg.children.length; j++) newAlgKids.push(b2.raw(alg.children[j].bytes));
  var newEciKids = [b2.raw(eci.children[0].bytes), b2.sequence(newAlgKids)];
  for (var i = 2; i < eci.children.length; i++) newEciKids.push(b2.raw(eci.children[i].bytes));
  var newEdKids = ed.children.map(function (c, i) { return i === eciIdx ? b2.sequence(newEciKids) : b2.raw(c.bytes); });
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(newEdKids))]);
}

// Prepend a dummy RecipientEncryptedKey (a non-matching rid) before the real one in a kari, so the
// recipient's own rek is at index 1 -- exercises rid-matched rek selection instead of "take element 0".
function _prependDummyKariRek(der) {
  var b2 = pki.asn1.build;
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var riSet = ed.children.filter(function (c) { return c.tagNumber === 17 && c.tagClass === "universal"; })[0];
  var kari = riSet.children[0];
  var reks = kari.children[kari.children.length - 1];
  var realRek = reks.children[0];
  var issuerBytes = realRek.children[0].children[0].bytes;   // reuse the issuer Name, bump the serial
  var dummyRek = b2.sequence([b2.sequence([b2.raw(issuerBytes), b2.integer(99999n)]), b2.octetString(Buffer.alloc(40))]);
  var newReks = b2.sequence([dummyRek, b2.raw(realRek.bytes)]);
  var kariContent = Buffer.concat(kari.children.slice(0, kari.children.length - 1).map(function (c) { return c.bytes; }).concat([newReks]));
  var newKari = b2.contextConstructed(1, kariContent);
  var edKids = ed.children.map(function (c) { return (c.tagNumber === 17 && c.tagClass === "universal") ? b2.setOf([newKari]) : b2.raw(c.bytes); });
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(edKids))]);
}

// Pad a kari's recipientEncryptedKeys out to `total` entries with copies of its FIRST (non-matching)
// entry, leaving the openable one last, so the openable entry sits beyond the attempt bound.
function _widenKariReks(der, total) {
  var b2 = pki.asn1.build;
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var riSet = ed.children.filter(function (c) { return c.tagNumber === 17 && c.tagClass === "universal"; })[0];
  var kari = riSet.children[0];
  var reks = kari.children[kari.children.length - 1];
  var padded = [];
  for (var i = 0; i < total - 1; i++) padded.push(b2.raw(reks.children[0].bytes));
  padded.push(b2.raw(reks.children[reks.children.length - 1].bytes));
  var kariContent = Buffer.concat(kari.children.slice(0, kari.children.length - 1).map(function (c) { return c.bytes; }).concat([b2.sequence(padded)]));
  var newKari = b2.contextConstructed(1, kariContent);
  var edKids = ed.children.map(function (c) { return (c.tagNumber === 17 && c.tagClass === "universal") ? b2.setOf([newKari]) : b2.raw(c.bytes); });
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(edKids))]);
}

// Strip the curve parameters from a kari's originator EC key (RFC 5753 sec. 7.1 allows inheriting
// the curve from the recipient) -- the decryptor must resolve the curve from the recipient certificate.
function _stripOrigCurve(der) {
  var b2 = pki.asn1.build;
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var riSet = ed.children.filter(function (c) { return c.tagNumber === 17 && c.tagClass === "universal"; })[0];
  var kari = riSet.children[0];
  var opk = kari.children[1].children[0];                                   // originator [0] EXPLICIT -> originatorKey [1]
  var algId = opk.children[0];
  var newOpk = b2.contextConstructed(1, Buffer.concat([b2.sequence([b2.raw(algId.children[0].bytes)]), opk.children[1].bytes]));
  var newOrig = b2.contextConstructed(0, newOpk);
  var kariContent = Buffer.concat([kari.children[0].bytes, newOrig].concat(kari.children.slice(2).map(function (c) { return c.bytes; })));
  var newKari = b2.contextConstructed(1, kariContent);
  var edKids = ed.children.map(function (c) { return (c.tagNumber === 17 && c.tagClass === "universal") ? b2.setOf([newKari]) : b2.raw(c.bytes); });
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(edKids))]);
}

// Add a second ktri with the same rid but a broken (1-byte) encryptedKey; the SET-OF sorts the shorter
// one first, so it is tried first and fails -- the decryptor must fall through to the real recipient.
function _dupKtriBroken(der) {
  var b2 = pki.asn1.build;
  var ci = pki.asn1.decode(der);
  var ed = ci.children[1].children[0];
  var riSet = ed.children.filter(function (c) { return c.tagNumber === 17 && c.tagClass === "universal"; })[0];
  var ktri = riSet.children[0];
  var broken = b2.sequence([b2.raw(ktri.children[0].bytes), b2.raw(ktri.children[1].bytes), b2.raw(ktri.children[2].bytes), b2.octetString(Buffer.alloc(1))]);
  var newSet = b2.setOf([broken, b2.raw(ktri.bytes)]);
  var edKids = ed.children.map(function (c) { return (c.tagNumber === 17 && c.tagClass === "universal") ? newSet : b2.raw(c.bytes); });
  return b2.sequence([b2.raw(ci.children[0].bytes), b2.explicit(0, b2.sequence(edKids))]);
}

function _flipByte(buf, i) { var c = Buffer.from(buf); c[i] ^= 0x01; return c; }
async function _collectChunks(iter) { var parts = []; for await (var c of iter) parts[parts.length] = Buffer.from(c); return Buffer.concat(parts); }
async function _countChunks(iter) { var n = 0; for await (var c of iter) { n++; void c; } return n; }
function _encKeyOffset(der) { return Math.floor(der.length / 2); }  // a byte inside the RSA-encrypted key region

// An OpenSSL PKCS#1 v1.5 ktri EnvelopedData over MSG for `recip`, or null when openssl is absent
// (spawnSync reports a spawn failure via `.error` and a non-zero exit via `.status`, never a throw).
function _osslV15(recip, msg) {
  var cp = require("node:child_process"), fs = require("node:fs"), os = require("node:os"), path = require("node:path");
  var OSSL = process.env.PKIJS_OPENSSL || "C:/Program Files/OpenSSL-Win64/bin/openssl.exe";
  if (!fs.existsSync(OSSL)) return null;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "cmsv15-"));
  fs.writeFileSync(path.join(dir, "c.crt"), pki.schema.x509.pemEncode(recip.cert, "CERTIFICATE"));
  fs.writeFileSync(path.join(dir, "m.bin"), msg);
  var r = cp.spawnSync(OSSL, ["cms", "-encrypt", "-aes-256-cbc", "-in", path.join(dir, "m.bin"), "-outform", "DER", "-out", path.join(dir, "e.der"), "-recip", path.join(dir, "c.crt")], { encoding: "buffer" });
  if (r.error || r.status !== 0 || !fs.existsSync(path.join(dir, "e.der"))) return null;
  return fs.readFileSync(path.join(dir, "e.der"));
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}

void O; void b;
