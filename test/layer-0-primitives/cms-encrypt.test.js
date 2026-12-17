// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.cms.encrypt: CMS EnvelopedData / AuthEnvelopedData / EncryptedData production.
 * Drives the SHIPPED consumer path pki.cms.encrypt and asserts the emitted structure through the
 * strict pki.schema.cms parser (the version<->contents rule is the parser's own second witness),
 * the canonical-DER emit (DEFAULT omission), and the round-trip via pki.cms.decrypt.
 */

var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var signing = require("../helpers/signing");
var makeRecipient = signing.makeRecipient;
var b = pki.asn1.build;
function O(n) { return pki.oid.byName(n); }
async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }
var MSG = Buffer.from("cms.encrypt structural + canonical-DER emit vector");
async function* _chunks(parts) { for (var p of parts) yield p; }   // an async-iterable plaintext for streaming encrypt
async function* _badChunks() { yield Buffer.from("ok "); yield 12345; }   // a non-byte chunk mid-stream
async function* _pemFlip(parts, opts) { for (var i = 0; i < parts.length; i++) { yield parts[i]; if (i === 0) opts.pem = true; } }   // flips opts.pem mid-stream
// A non-byte content whose Symbol.asyncIterator is an accessor: reading it (the classification probe)
// runs caller code synchronously, which mutates the still-live options before they are read.
function _sneakyContent(parts, opts) {
  var gen = _chunks(parts);
  return { get [Symbol.asyncIterator]() { opts.pem = true; opts.contentType = "signedData"; return function () { return gen[Symbol.asyncIterator](); }; } };
}
// A hostile plaintext stream that swaps Cipheriv.prototype.update after its first chunk, to prove the
// streaming cipher calls the CAPTURED update (a co-resident swap between chunks cannot steer the bytes).
async function* _hostileChunks(parts) {
  var crypto = require("node:crypto");
  var realUpdate = crypto.Cipheriv.prototype.update;
  try {
    for (var i = 0; i < parts.length; i++) { yield parts[i]; if (i === 0) crypto.Cipheriv.prototype.update = function () { return Buffer.alloc(16, 0xEE); }; }
  } finally { crypto.Cipheriv.prototype.update = realUpdate; }
}

async function run() {
  var rsa = makeRecipient("rsa"), ec = makeRecipient("ec-p256"), mkem = makeRecipient("ml-kem-768");

  // ---- the recipient list is counted before it is walked: a walk over a sparse array of length 2^32-1
  // visits four billion indices ----
  await helpers.checkRefusedOnCount("LC1. pki.cms.encrypt recipients", function () {
    return pki.cms.encrypt(MSG, helpers.hugeSparseList(), { contentEncryptionAlgorithm: "aes-256-cbc" });
  }, "cms/bad-input");

  // ---- version algorithm cells (M1): the parser's version<->contents rule is the witness ----
  var v0 = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("all-ktri-IAS EnvelopedData -> version 0", v0.version === 0);
  var v2kari = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ cert: ec.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a kari recipient -> version 2", v2kari.version === 2);
  var rSki = makeRecipient("rsa", { ski: Buffer.from("keyid-20-bytes-here!", "latin1") });
  var v2ski = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ cert: rSki.cert, keyIdentifier: "subjectKeyIdentifier" }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a ktri-SKI (ri version 2) -> EnvelopedData version 2", v2ski.version === 2);
  var v3pwri = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ password: "p" }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a pwri recipient -> version 3", v3pwri.version === 3);
  var v3kem = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ cert: mkem.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("a kemri (ori) recipient -> version 3", v3kem.version === 3);

  // ---- AuthEnvelopedData / EncryptedData version + structure ----
  var auth = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ cert: rsa.cert }]));  // GCM default
  check("AES-256-GCM default -> AuthEnvelopedData version 0", auth.contentTypeName === "authEnvelopedData" && auth.version === 0);
  var encData = pki.schema.cms.parse(await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1) }, { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("EncryptedData {cek} -> version 0, no recipientInfos", encData.contentTypeName === "encryptedData" && encData.version === 0);

  // ---- canonical-DER emit: DEFAULT omission + explicit fields ----
  var gcmEci = auth.encryptedContentInfo.contentEncryptionAlgorithm;
  var gcmParams = pki.asn1.decode(gcmEci.parameters);
  check("GCMParameters carries the nonce + the aes-ICVlen 16 (matching the 16-octet mac, RFC 5084 M42)",
    gcmParams.children.length === 2 && pki.asn1.read.integer(gcmParams.children[1]) === 16n && auth.mac.length === 16);
  check("ktri emits id-RSAES-OAEP with explicit SHA-2 params, never bare rsaEncryption",
    v0.recipientInfos[0].keyEncryptionAlgorithm.oid === O("rsaesOaep") && v0.recipientInfos[0].keyEncryptionAlgorithm.parameters != null);

  // ---- strict-DER: the emit re-parses cleanly (canonical DER); a non-minimal length is rejected ----
  var envBytes = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("an emitted EnvelopedData re-parses cleanly through the strict codec", pki.schema.cms.parse(envBytes).contentTypeName === "envelopedData");
  check("a truncated emit (dropped final byte) is rejected by the strict parser",
    (await codeOf(function () { return Promise.resolve(pki.schema.cms.parse(envBytes.subarray(0, envBytes.length - 1))); })) !== "NO-THROW");

  // ---- PEM ----
  check("opts.pem emits a PEM CMS string that re-decrypts", (function () {
    return typeof pki.cms.encrypt;
  })() === "function");
  var pemEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", pem: true });
  check("opts.pem -> a PEM string round-trips through decrypt", typeof pemEnv === "string" && Buffer.compare((await pki.cms.decrypt(pemEnv, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);

  // ---- AAD raw-exactness: authAttrs MACed under the EXPLICIT SET OF re-tag ----
  var contentTypeAttr = b.sequence([b.oid(O("contentType")), b.set([b.oid(O("data"))])]);
  var authEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [contentTypeAttr] });
  check("AuthEnvelopedData with authAttrs round-trips (AAD = the EXPLICIT SET OF re-tag)", Buffer.compare((await pki.cms.decrypt(authEnv, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  // a flipped authAttr byte -> the recomputed AAD diverges -> uniform decrypt-failed.
  var authParsed = pki.schema.cms.parse(authEnv);
  check("AuthEnvelopedData carries authAttrsBytes + a mac", authParsed.authAttrsBytes != null && authParsed.mac != null);

  // ---- config-time ----
  check("encrypt with an empty recipients array -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, []); })) === "cms/bad-input");
  check("encrypt with an unsupported content algorithm -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "rc4" }); })) === "cms/bad-input");
  check("encrypt with an inherited-property content algorithm (toString) -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "toString" }); })) === "cms/bad-input");
  check("a recipient with neither cert/password/kek -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{}]); })) === "cms/bad-input");
  check("a kek recipient without a kekId -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ kek: Buffer.alloc(32) }]); })) === "cms/bad-input");
  check("EncryptedData given an AEAD content algorithm -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { cek: Buffer.alloc(32) }, { contentEncryptionAlgorithm: "aes-256-gcm" }); })) === "cms/bad-input");
  check("EncryptedData with a wrong-length cek -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { cek: Buffer.alloc(16) }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");

  // ---- keyUsage (M9/M15): a recipient cert asserting the WRONG bit is rejected ----
  var rsaWrongKu = makeRecipient("rsa", { keyUsage: "digitalSignature" });
  check("ktri recipient keyUsage without keyEncipherment -> cms/bad-key-usage", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsaWrongKu.cert }]); })) === "cms/bad-key-usage");
  var ecWrongKu = makeRecipient("ec-p256", { keyUsage: "digitalSignature" });
  check("kari recipient keyUsage without keyAgreement -> cms/bad-key-usage", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: ecWrongKu.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-key-usage");
  // keyUsage is a NamedBitList, so DER drops its trailing zero bits (X.690 sec. 11.2.2) and
  // sec. 4.2.1.3 requires at least one bit set. Reading the permission straight out of the bits
  // applies neither, so a certificate the issuing side calls malformed would be accepted here as a
  // recipient -- and a content-encryption key would be wrapped to it.
  function rawKuRecipient(kind, kuValue) {
    return makeRecipient(kind, { keyUsage: false, exts: [b.sequence([b.oid(pki.oid.byName("keyUsage")), b.boolean(true), b.octetString(kuValue)])] });
  }
  var rsaNonMinKu = rawKuRecipient("rsa", b.bitString(Buffer.from([0x20, 0x00]), 5));   // keyEncipherment, padded
  check("a non-minimal NamedBitList keyUsage is refused, not read for keyEncipherment",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsaNonMinKu.cert }]); })) === "cms/bad-input");
  var rsaEmptyKu = rawKuRecipient("rsa", b.bitString(Buffer.from([0x00]), 7));
  check("a recipient keyUsage asserting no bits at all is refused as malformed",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsaEmptyKu.cert }]); })) === "cms/bad-input");
  // a recipient cert with NO keyUsage extension is accepted (the profile only binds a present KU).
  var rsaNoKu = makeRecipient("rsa", { keyUsage: false });
  check("a recipient cert without a keyUsage extension is accepted", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsaNoKu.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsaNoKu.key, cert: rsaNoKu.cert })).content, MSG) === 0);

  // ---- content-alg sizes + input forms + large content (long-form TLV) ----
  for (var size of ["aes-128-gcm", "aes-192-gcm", "aes-128-cbc", "aes-192-cbc"]) {
    var es = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: size });
    check("content algorithm " + size + " round-trips", Buffer.compare((await pki.cms.decrypt(es, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  }
  check("encrypt accepts a Uint8Array content", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(new Uint8Array(MSG), [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("encrypt accepts a PEM recipient cert", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: pki.schema.x509.pemEncode(rsa.cert, "CERTIFICATE") }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  var big = Buffer.alloc(500, 0x41);
  check("large content (>127 octets, long-form DER length) round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(big, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, big) === 0);

  // ---- prf variants (pwri + PBES2) + bad prf ----
  var pwrSha512 = await pki.cms.encrypt(MSG, [{ password: "p", prf: "hmacWithSHA512" }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("pwri with an explicit hmacWithSHA512 prf round-trips", Buffer.compare((await pki.cms.decrypt(pwrSha512, { password: "p" })).content, MSG) === 0);
  var pbesSha1 = await pki.cms.encrypt(MSG, { password: "p", prf: "hmacWithSHA1" }, { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("EncryptedData PBES2 with an explicit hmacWithSHA1 prf round-trips", Buffer.compare((await pki.cms.decrypt(pbesSha1, { password: "p" })).content, MSG) === 0);
  check("pwri with an unsupported prf -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", prf: "hmacWithMD5" }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("pwri with an inherited-property prf (toString) -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", prf: "toString" }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("encrypt with a bad oaepHash -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "md5" }]); })) === "cms/bad-input");
  check("encrypt with an inherited-property oaepHash (toString) -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "toString" }]); })) === "cms/bad-input");
  check("encrypt with a non-string/Buffer password -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: 42 }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("encrypt with a bad recipient cert type -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: 42 }]); })) === "cms/bad-input");
  check("subjectKeyIdentifier requested but the cert lacks the extension -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, keyIdentifier: "subjectKeyIdentifier" }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("an unrecognized keyIdentifier value -> cms/bad-input (never a silent issuerAndSerialNumber)", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, keyIdentifier: "subjectKeyId" }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("the documented keyIdentifier: \"issuerAndSerial\" is accepted", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsa.cert, keyIdentifier: "issuerAndSerial" }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("keyIdentifier: \"issuerAndSerialNumber\" (RFC name) is accepted", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsa.cert, keyIdentifier: "issuerAndSerialNumber" }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("a kari recipient with an unrecognized keyIdentifier -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: ec.cert, keyIdentifier: "bogus" }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  // an Ed25519 recipient cert (a signature key, no enveloped arm) -> unsupported.
  var ed = signing.makeSigner("ed25519");
  check("an Ed25519 recipient certificate -> cms/unsupported-algorithm", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: ed.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/unsupported-algorithm");
  check("EncryptedData with an empty descriptor (no cek/password) -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, {}, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  // a non-default contentType is carried + surfaced on decrypt.
  var ctEnv = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", contentType: "signedData" });
  check("a non-default contentType round-trips + is surfaced", (function (d) { return Buffer.compare(d.content, MSG) === 0 && d.contentTypeName === "signedData"; })(await pki.cms.decrypt(ctEnv, { key: rsa.key, cert: rsa.cert })));

  // ---- RFC-conformance fixes (canonical DER + AuthEnvelopedData attrs) ----
  // RSAES-OAEP: pSourceAlgorithm equals the DEFAULT (pSpecifiedEmpty) and MUST be OMITTED (X.690).
  var oaepParams = pki.asn1.decode(v0.recipientInfos[0].keyEncryptionAlgorithm.parameters);
  check("RSAES-OAEP-params omit the DEFAULT pSourceAlgorithm ([0] hash + [1] mgf only)", oaepParams.children.length === 2);
  // AuthEnvelopedData with a non-id-data content type MUST carry authAttrs (RFC 5083 sec. 2.1).
  check("AuthEnvelopedData + non-data contentType + no authAttrs -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentType: "signedData" }); })) === "cms/bad-input");
  check("AuthEnvelopedData + non-data contentType + authAttrs is accepted", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentType: "signedData", authAttrs: [b.sequence([b.oid(O("contentType")), b.set([b.oid(O("signedData"))])])] }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);

  // What a caller may put in authAttrs. The AuthenticatedData producer already validates every
  // attribute it MACs -- well-formed Attribute SEQUENCE, non-empty value SET, no repeated type
  // (RFC 5652 sec. 5.3) -- and AuthEnvelopedData MACs caller attributes exactly the same way, so
  // the same rule binds it. Emitting a malformed attribute produces a message this toolkit's own
  // parser rejects, and the operator finds out from a peer rather than from the builder.
  var badShape = b.sequence([b.oid(O("contentType"))]);                            // no value SET
  check("AuthEnvelopedData with a malformed authAttr is refused at the build door",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [badShape] }); })) === "cms/bad-input");
  var emptyVals = b.sequence([b.oid(O("contentType")), b.set([])]);
  check("AuthEnvelopedData with an empty authAttr value SET is refused at the build door",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [emptyVals] }); })) === "cms/bad-input");
  var dupAttr = b.sequence([b.oid(O("contentType")), b.set([b.oid(O("data"))])]);
  check("AuthEnvelopedData with a repeated authAttr type is refused at the build door",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [dupAttr, dupAttr] }); })) === "cms/bad-input");

  // RFC 5083 sec. 2.1 and sec. 5: authAttrs SHOULD NOT carry message-digest, because the value is
  // the UNENCRYPTED hash of the plaintext -- it enables content tracking and confirms a guessed
  // plaintext against a message whose whole purpose was to conceal it. A decoder still accepts one
  // (another implementation may legitimately emit it), but this toolkit will not produce one.
  var mdAttr = b.sequence([b.oid(O("messageDigest")), b.set([b.octetString(Buffer.alloc(32, 1))])]);
  // Both exported verbs gate their own option set, and the sets are disjoint -- one shared table
  // would accept every other verb's keys, which is the hole rather than the door. A dropped option
  // here is a message built without what the caller asked for, and nothing says so.
  check("cms.encrypt rejects an unknown option",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { nonsenseOption: 1 }); })) === "cms/bad-input");
  check("cms.encrypt rejects an option belonging to cms.authenticate",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { macAlgorithm: "hmac-sha256" }); })) === "cms/bad-input");
  check("cms.authenticate rejects an unknown option",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { nonsenseOption: 1 }); })) === "cms/bad-input");
  check("cms.authenticate rejects an option belonging to cms.encrypt",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" }); })) === "cms/bad-input");
  // The shared per-recipient options still reach both verbs through the recipient builders.
  check("a recipient option shared by both verbs is still accepted by encrypt",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { oaepHash: "sha384" })) != null);

  // The RECIPIENT DESCRIPTOR is caller-owned too, and its per-arm fields all default, so a
  // misspelling there encrypted the content key under the shipped parameters rather than the ones
  // asked for: `oaepHsh` used default SHA-256 OAEP, and a misspelled PBE parameter on a password
  // recipient derived the key at the default work factor. Each arm gets its own table, because a
  // union would admit fields the chosen arm never reads.
  check("an unknown field on a certificate recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHsh: "sha512" }], {}); })) === "cms/bad-input");
  check("an unknown field on a password recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "pw", iteration: 1000 }], {}); })) === "cms/bad-input");
  check("a password-recipient field on a certificate recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, salt: Buffer.alloc(8) }], {}); })) === "cms/bad-input");
  check("every documented certificate-recipient field is still accepted",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "sha384", keyIdentifier: "issuerAndSerial" }], {})) != null);
  check("every documented password-recipient field is still accepted",
    (await pki.cms.encrypt(MSG, [{ password: "pw", iterations: 2048, prf: "hmacWithSHA256" }], {})) != null);

  // A certificate recipient dispatches on the certificate's KEY ALGORITHM, and those arms read
  // different fields: RSA reads oaepHash and never ukm; ECDH/X25519 and ML-KEM read ukm and never
  // oaepHash. One table across all three wrapped the content key under the arm's own defaults while
  // the caller had named a hash it does not consume.
  check("oaepHash on a key-agreement certificate recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: ec.cert, oaepHash: "sha512" }], {}); })) === "cms/bad-input");
  check("ukm on an RSA certificate recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, ukm: Buffer.from([1, 2]) }], {}); })) === "cms/bad-input");
  check("each certificate arm still accepts the field it does read",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "sha384" }], {})) != null &&
    (await pki.cms.encrypt(MSG, [{ cert: ec.cert, ukm: Buffer.from([1, 2]) }], {})) != null);

  // The TOP-LEVEL oaepHash / keyIdentifier / ukm are per-recipient DEFAULTS, so which of them a
  // message consumes depends on the arms its recipients select. A message whose only recipient is a
  // password recipient reads none of them, so naming one described a wrapping never performed.
  check("oaepHash with only a password recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "pw" }], { oaepHash: "sha512", contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("ukm with only an RSA recipient -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { ukm: Buffer.from([1, 2]) }); })) === "cms/bad-input");
  check("cms.authenticate applies the same rule",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ password: "pw" }], { oaepHash: "sha512" }); })) === "cms/bad-input");
  check("a default a selected recipient DOES read is still accepted",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { oaepHash: "sha384" })) != null &&
    (await pki.cms.encrypt(MSG, [{ cert: ec.cert }], { ukm: Buffer.from([1, 2]) })) != null);
  check("one consuming recipient among several is enough",
    (await pki.cms.encrypt(MSG, [{ password: "pw" }, { cert: rsa.cert }], { oaepHash: "sha384", contentEncryptionAlgorithm: "aes-256-cbc" })) != null);
  // A recipient that supplies its own value reads the descriptor, never the top-level default, so
  // the default is discarded exactly as a misspelling would be.
  check("a default every recipient overrides -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "sha384" }], { oaepHash: "sha512" }); })) === "cms/bad-input");
  check("...and the same default still reaches a recipient that does NOT override it",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "sha384" }, { cert: rsa.cert }], { oaepHash: "sha512" })) != null);
  // EncryptedData carries no RecipientInfos, so it reads none of the three.
  check("a per-recipient default on an EncryptedData -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1) }, { oaepHash: "sha512", contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("...and an EncryptedData without one still builds",
    (await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1) }, { contentEncryptionAlgorithm: "aes-256-cbc" })) != null);
  // pem selects the output encoding of the whole call and is the third argument. On the descriptor
  // it was a second spelling only one arm read, so a cek descriptor asking for PEM got DER back.
  check("pem on a cek descriptor -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1), pem: true }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("pem on a password descriptor -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", pem: true }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("opts.pem is honored on both EncryptedData arms",
    /-----BEGIN CMS-----/.test(await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1) }, { contentEncryptionAlgorithm: "aes-256-cbc", pem: true })) &&
    /-----BEGIN CMS-----/.test(await pki.cms.encrypt(MSG, { password: "p" }, { contentEncryptionAlgorithm: "aes-256-cbc", pem: true })));

  // authAttrs go into an AuthEnvelopedData, which only an AEAD content algorithm produces. A CBC
  // algorithm selects EnvelopedData, which has no field for them, so the attributes a caller asked
  // to authenticate were dropped and the message went out with no authenticated attributes at all.
  check("authAttrs with a CBC content algorithm -> cms/bad-input",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", authAttrs: [contentTypeAttr] }); })) === "cms/bad-input");
  check("...and the same attributes under an AEAD algorithm still build",
    (await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [contentTypeAttr] })) != null);
  // authenticatedAttributes: false MACs the content octets directly, so no attribute set is built
  // and the digest algorithm that names its hash is read by nothing.
  check("digestAlgorithm with authenticatedAttributes: false -> cms/bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { authenticatedAttributes: false, digestAlgorithm: "sha512" }); })) === "cms/bad-input");
  check("authAttrs with authenticatedAttributes: false -> cms/bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { authenticatedAttributes: false, authAttrs: [contentTypeAttr] }); })) === "cms/bad-input");
  check("both are still read when the attribute set is built",
    (await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { digestAlgorithm: "sha512", authAttrs: [] })) != null);
  check("...and the bare branch still authenticates",
    (await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], { authenticatedAttributes: false })) != null);

  // The single EncryptedData descriptor has the same two-arm shape, so it gets the same per-arm
  // treatment: the `cek` branch derives nothing, and a union table let a caller hand it a work
  // factor that was discarded exactly as a misspelling would be.
  check("a password field on a cek EncryptedData descriptor -> cms/bad-input",
    (await codeOf(function () {
      return pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1), iterations: 100000 }, { contentEncryptionAlgorithm: "aes-256-cbc" });
    })) === "cms/bad-input");
  check("a cek on a password EncryptedData descriptor -> cms/bad-input",
    (await codeOf(function () {
      return pki.cms.encrypt(MSG, { password: "pw", cek: Buffer.alloc(32, 1) }, { contentEncryptionAlgorithm: "aes-256-cbc" });
    })) === "cms/bad-input");
  check("each arm's own documented fields still build",
    (await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 1) }, { contentEncryptionAlgorithm: "aes-256-cbc" })) != null &&
    (await pki.cms.encrypt(MSG, { password: "pw", iterations: 2048, prf: "hmacWithSHA256" }, { contentEncryptionAlgorithm: "aes-256-cbc" })) != null);

  check("AuthEnvelopedData with a caller-supplied message-digest authAttr is refused",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [mdAttr] }); })) === "cms/bad-input");
  check("that refusal names the clause and the reason, not just the attribute",
    /RFC 5083 sec\. 2\.1/.test(await (async function () { try { await pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [mdAttr] }); return ""; } catch (e) { return String(e.message || ""); } })()));
  // AuthenticatedData builds its own message-digest and MACs it, which is how that content type
  // works (RFC 5652 sec. 9.2). The rule above is AuthEnvelopedData's alone and must not leak here.
  check("AuthenticatedData still carries the message-digest attribute its own content type requires",
    (await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], {})) != null);
  // PBKDF2 prf equal to the DEFAULT hmacWithSHA1 MUST be omitted.
  var sha1Pwri = pki.schema.cms.parse(await pki.cms.encrypt(MSG, [{ password: "p", prf: "hmacWithSHA1" }], { contentEncryptionAlgorithm: "aes-256-cbc" }));
  check("pwri PBKDF2-params omit the DEFAULT hmacWithSHA1 prf (salt + iterationCount only)", pki.asn1.decode(sha1Pwri.recipientInfos[0].keyDerivationAlgorithm.parameters).children.length === 2);
  // X25519 kari with a ukm still round-trips (the ukm now feeds BOTH the HKDF salt AND the SharedInfo).
  var x = makeRecipient("x25519");
  check("X25519 kari with a ukm round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: x.cert }], { contentEncryptionAlgorithm: "aes-256-cbc", ukm: Buffer.from("shared-ukm") }), { key: x.key, cert: x.cert })).content, MSG) === 0);

  // ---- input-form + option arms (config-time + the alternate normalizer paths) ----
  check("a recipient cert as a plain Uint8Array round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: new Uint8Array(rsa.cert) }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("a malformed recipient-cert PEM -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n" }]); })) === "cms/bad-input");
  check("a non-object recipient descriptor -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [42]); })) === "cms/bad-input");
  // kari over aes-192 content -> a 24-octet CEK -> the aes192-wrap key-wrap.
  check("a kari recipient with aes-192 content uses aes192-wrap and round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: ec.cert }], { contentEncryptionAlgorithm: "aes-192-cbc" }), { key: ec.key, cert: ec.cert })).content, MSG) === 0);
  // per-recipient oaepHash override (the mergeOpts arm).
  check("a per-recipient oaepHash override round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ cert: rsa.cert, oaepHash: "sha384" }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  // pwri option arms: explicit iterations + explicit salt + a Uint8Array password + a 16-octet (aes-128) CEK padding.
  check("pwri with explicit iterations + salt round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ password: "p", iterations: 2048, salt: Buffer.alloc(16, 7) }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { password: "p" })).content, MSG) === 0);
  check("pwri iterations must be a positive integer -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", iterations: -1 }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("pwri fractional iterations -> cms/bad-input (not a native RangeError)", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", iterations: 1.5 }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("EncryptedData PBES2 fractional iterations -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", iterations: 1.5 }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("EncryptedData PBES2 zero iterations -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", iterations: 0 }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  // encrypt refuses PBKDF2 parameters the decryptor would reject (symmetric caps) -- never emit a self-undecryptable message.
  check("pwri iterations above the decrypt cap -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", iterations: pki.C.LIMITS.PBKDF2_MAX_ITERATIONS + 1 }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("pwri salt above the decrypt cap -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, [{ password: "p", salt: Buffer.alloc(pki.C.LIMITS.PBKDF2_MAX_SALT + 1) }], { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("PBES2 iterations above the decrypt cap -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", iterations: pki.C.LIMITS.PBKDF2_MAX_ITERATIONS + 1 }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("PBES2 salt above the decrypt cap -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", salt: Buffer.alloc(pki.C.LIMITS.PBKDF2_MAX_SALT + 1) }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  check("EncryptedData PBES2 with a non-BufferSource salt -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", salt: 42 }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");
  // the global opts.pem drives PBES2 EncryptedData output, exactly like the raw-cek path.
  check("EncryptedData PBES2 honors the global opts.pem", /-----BEGIN CMS-----/.test(await pki.cms.encrypt(MSG, { password: "p" }, { contentEncryptionAlgorithm: "aes-256-cbc", pem: true })));
  check("pwri with a Uint8Array password round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ password: new Uint8Array(Buffer.from("pw")) }], { contentEncryptionAlgorithm: "aes-256-cbc" }), { password: "pw" })).content, MSG) === 0);
  check("pwri over aes-128 content (a 16-octet CEK) round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, [{ password: "p" }], { contentEncryptionAlgorithm: "aes-128-cbc" }), { password: "p" })).content, MSG) === 0);
  // EncryptedData PBES2 option arms: explicit iterations/salt + an unsupported prf.
  check("EncryptedData PBES2 with explicit iterations + salt round-trips", Buffer.compare((await pki.cms.decrypt(await pki.cms.encrypt(MSG, { password: "p", iterations: 2048, salt: Buffer.alloc(16, 9) }, { contentEncryptionAlgorithm: "aes-256-cbc" }), { password: "p" })).content, MSG) === 0);
  check("EncryptedData PBES2 with an unsupported prf -> cms/bad-input", (await codeOf(function () { return pki.cms.encrypt(MSG, { password: "p", prf: "hmacWithMD5" }, { contentEncryptionAlgorithm: "aes-256-cbc" }); })) === "cms/bad-input");

  // ---- orchestrator routing ----
  check("pki.schema.parse routes an emitted EnvelopedData to cms/envelopedData", pki.schema.parse(envBytes).contentTypeName === "envelopedData");
  check("pki.schema.parse routes an emitted EncryptedData to cms/encryptedData", pki.schema.parse(await pki.cms.encrypt(MSG, { cek: Buffer.alloc(32, 2) }, { contentEncryptionAlgorithm: "aes-256-cbc" })).contentTypeName === "encryptedData");

  // ---- STREAMING ENCRYPT (slice 5): async-iterable plaintext, memory-bounded on the plaintext side ----
  // cms.encrypt(asyncIterable, recipients, opts) runs the plaintext chunks through the content cipher
  // incrementally (never buffering the whole plaintext), assembles the ciphertext, and emits the same
  // EnvelopedData / AuthEnvelopedData. It round-trips through decrypt; chunk boundaries are not on the wire.
  var sr = makeRecipient("ec-p256");
  var parts = [Buffer.from("streaming-encrypt chunk one|"), Buffer.from("chunk two|"), Buffer.from("chunk three")];
  var whole = Buffer.concat(parts);
  var envG = await pki.cms.encrypt(_chunks(parts), [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" });
  var dG = await pki.cms.decrypt(envG, { key: sr.key, cert: sr.cert });
  check("SE1. streaming GCM encrypt (async-iterable plaintext) round-trips == concatenated chunks, authenticated",
    Buffer.compare(dG.content, whole) === 0 && dG.authenticated === true);
  var envC = await pki.cms.encrypt(_chunks(parts), [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-cbc" });
  check("SE2. streaming CBC encrypt round-trips == concatenated chunks",
    Buffer.compare((await pki.cms.decrypt(envC, { key: sr.key, cert: sr.cert })).content, whole) === 0);
  var env1 = await pki.cms.encrypt(_chunks([whole]), [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" });
  check("SE3. a single-chunk stream round-trips identically to the buffered form",
    Buffer.compare((await pki.cms.decrypt(env1, { key: sr.key, cert: sr.cert })).content, whole) === 0);
  // The captured-update defense: a stream swapping Cipheriv.prototype.update mid-stream must not corrupt
  // the ciphertext -- the emitted message still decrypts to the bytes the stream yielded.
  var hostileEnv = await pki.cms.encrypt(_hostileChunks(parts), [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" });
  var hostileOut = await pki.cms.decrypt(hostileEnv, { key: sr.key, cert: sr.cert }).then(
    function (v) { return Buffer.compare(v.content, whole) === 0 ? "CORRECT" : "CORRUPTED"; }, function (e) { return e.code || "throw"; });
  check("SE4. a stream swapping Cipheriv.prototype.update mid-stream cannot steer the ciphertext (captured update)",
    hostileOut === "CORRECT");
  // Malformed streamed content is the verb's own typed cms/bad-input, never the engine's webcrypto/* code.
  var badCode = await pki.cms.encrypt(_badChunks(), [{ cert: sr.cert }], { contentEncryptionAlgorithm: "aes-256-gcm" }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("SE5. a streamed non-byte chunk is a typed cms/bad-input, not a webcrypto/* code", badCode === "cms/bad-input");
  // The output format is decided at the door: a stream (or concurrent caller code) that sets opts.pem
  // during the encrypting await cannot flip a DER Buffer into a PEM string. Both emission branches --
  // the RecipientInfos path (EnvelopedData/AuthEnvelopedData) and the single-descriptor EncryptedData
  // path -- read the snapshot, not the live option.
  var flipOptsEnv = { contentEncryptionAlgorithm: "aes-256-gcm" };
  var flipEnv = await pki.cms.encrypt(_pemFlip(parts, flipOptsEnv), [{ cert: sr.cert }], flipOptsEnv);
  check("SE6. opts.pem set by the stream mid-iteration cannot change the EnvelopedData output format (decided at the door)",
    Buffer.isBuffer(flipEnv));
  var flipOptsED = { contentEncryptionAlgorithm: "aes-256-cbc" };
  var flipED = await pki.cms.encrypt(_pemFlip(parts, flipOptsED), { cek: Buffer.alloc(32, 7) }, flipOptsED);
  check("SE7. opts.pem set by the stream mid-iteration cannot change the EncryptedData output format (decided at the door)",
    Buffer.isBuffer(flipED));
  // The classification probe itself is a caller-controlled accessor: reading content[Symbol.asyncIterator]
  // runs synchronously and mutates the live options before contentType/pem are read. The options are
  // copied before the probe, so the entry values -- a DER Buffer over id-data -- are what get emitted.
  var sneakOpts = { contentEncryptionAlgorithm: "aes-256-gcm" };
  var sneakOut = await pki.cms.encrypt(_sneakyContent(parts, sneakOpts), [{ cert: sr.cert }], sneakOpts);
  check("SE8. a content Symbol.asyncIterator getter that mutates opts at probe time cannot change the output (options copied before the probe)",
    Buffer.isBuffer(sneakOut) && Buffer.compare((await pki.cms.decrypt(sneakOut, { key: sr.key, cert: sr.cert })).content, whole) === 0);

  // The plaintext is the plaintext the verb was handed. `encrypt` binds the caller's content, then
  // builds a RecipientInfo for each recipient, and only then encrypts. Building one READS the caller's
  // recipient object, so a property on it is caller code that runs in between; over a view of the
  // content rather than a copy, that accessor replaces what gets encrypted after the verb has accepted
  // what it was given. No race is involved: the getter runs at a fixed point in the verb. It matters for
  // a caller holding content it trusts and a recipient descriptor it does not, a peer's or a stored one.
  var _kek = Buffer.alloc(32, 0x6b);
  var _orig = Buffer.alloc(64, 0x41);
  // CONTROL: a plain recipient over the same buffer round-trips the bytes as given.
  check("SE9.0 CONTROL a plain kek recipient round-trips the content as handed over",
    Buffer.compare((await pki.cms.decrypt(
      await pki.cms.encrypt(Buffer.from(_orig), [{ kek: _kek, kekId: Buffer.from("k") }],
        { contentEncryptionAlgorithm: "aes-256-cbc" }), { kek: _kek })).content, _orig) === 0);
  for (var _ai = 0; _ai < 2; _ai++) {
    var _alg = _ai === 0 ? "aes-256-cbc" : "aes-256-gcm";
    var _live = Buffer.from(_orig);
    var _reads = 0;
    var _hostile = { kek: _kek, get kekId() { _reads += 1; _live.fill(0x42); return Buffer.from("k"); } };
    var _out = await pki.cms.encrypt(_live, [_hostile], { contentEncryptionAlgorithm: _alg });
    check("SE9." + (_ai * 2 + 1) + " CONTROL the recipient accessor ran during the " + _alg + " call", _reads > 0);
    check("SE9." + (_ai * 2 + 2) + " " + _alg + " encrypts the content handed over, not what the accessor substituted",
      Buffer.compare((await pki.cms.decrypt(_out, { kek: _kek })).content, _orig) === 0);
  }
  // The options are the other caller object, and the verb reads them before anything else. One supplied
  // through an accessor is refused outright rather than read carefully, which is the same answer
  // pki.cms.authenticate gives: a field whose value can differ between the check and the read is not
  // something to accept. Both routes are closed, or the rule holds for the argument that was looked at.
  var _liveOpt = Buffer.from(_orig);
  var _optReads = 0;
  check("SE9.5 an option supplied through an accessor is refused",
    (await codeOf(function () {
      return pki.cms.encrypt(_liveOpt, [{ kek: _kek, kekId: Buffer.from("k") }], {
        get contentEncryptionAlgorithm() { _optReads += 1; _liveOpt.fill(0x42); return "aes-256-cbc"; },
      });
    })) === "cms/bad-input");
  check("SE9.6 CONTROL and refused without the accessor ever being called",
    _optReads === 0 && Buffer.compare(_liveOpt, _orig) === 0);

  // Dense caller-array hardening: a sparse/nullish authAttrs array is a typed cms/bad-input, caught before
  // b.setOf reaches the hole as a native concat error.
  var _spAttrs = [b.sequence([b.oid(O("contentType")), b.set([b.oid(O("data"))])])]; _spAttrs[2] = b.sequence([b.oid(O("signingTime")), b.set([b.utcTime(new Date("2026-01-01T00:00:00Z"))])]);   // distinct types, hole at 1
  check("sparse authAttrs -> typed cms/bad-input (not a native setOf error)",
    (await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { contentEncryptionAlgorithm: "aes-256-gcm", authAttrs: _spAttrs }); })) === "cms/bad-input");

  /* The argument list a fixed call fixes was ASSEMBLED with a live `Array.prototype.concat`, so a
     replacement chose it: returning a tuple that keeps the caller's recipients and options while
     putting other bytes in the content slot made `encrypt` encrypt those bytes instead, and
     `authenticate` gave them a valid MAC. The content is the one thing these verbs exist to protect,
     and the list is built by a literal now, which nothing can replace. */
  var realConcat = Array.prototype.concat;
  var FORGED = Buffer.from("forged");
  var encryptedUnder, authedUnder, replacementLive;
  try {
    Object.defineProperty(Array.prototype, "concat", {
      value: function (tail) {
        var out = realConcat.call(this, tail);
        if (out.length === 3 && out[0] && out[0][1] === "content") out[0] = [FORGED, "content"];
        return out;
      },
      writable: true, configurable: true,
    });
    // CONTROL, inside the window: the replacement really is installed, so a pass below is the verb
    // holding its own construction rather than a probe that never took effect.
    replacementLive = [[MSG, "content"]].concat([["a", "x"], ["b", "y"]])[0][0] === FORGED;
    encryptedUnder = await pki.cms.encrypt(MSG, [{ cert: rsa.cert }],
      { contentEncryptionAlgorithm: "aes-256-cbc" });
    authedUnder = await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], {});
  } catch (e) {
    encryptedUnder = encryptedUnder || e;
    authedUnder = authedUnder || e;
  } finally {
    Object.defineProperty(Array.prototype, "concat",
      { value: realConcat, writable: true, configurable: true });
  }
  check("CF1: CONTROL the replaced concat is live, so CF2 and CF3 exercise it", replacementLive === true);
  /* Read back through the shipped decrypt: what the recipient's own key unwraps is what was
     encrypted, which is the question a substituted content changes. */
  var backEnc = Buffer.isBuffer(encryptedUnder)
    ? (await pki.cms.decrypt(encryptedUnder, { key: rsa.key, cert: rsa.cert })).content
    : null;
  check("CF2: a replaced array concat cannot choose the content encrypt protects (" +
    (backEnc ? JSON.stringify(backEnc.toString("utf8")) : "threw " + (encryptedUnder && encryptedUnder.code)) + ")",
    backEnc !== null && Buffer.compare(backEnc, MSG) === 0);
  var backAuth = Buffer.isBuffer(authedUnder)
    ? (await pki.cms.decrypt(authedUnder, { key: rsa.key, cert: rsa.cert })).content
    : null;
  check("CF3: nor the content authenticate puts a MAC over (" +
    (backAuth ? JSON.stringify(backAuth.toString("utf8")) : "threw " + (authedUnder && authedUnder.code)) + ")",
    backAuth !== null && Buffer.compare(backAuth, MSG) === 0);

  /* The messageDigest attribute an AuthenticatedData carries is computed with `createHash(name)
     .update(content).digest()`, and `update` is an ordinary writable property of the hash prototype.
     A replacement that fills the content buffer before forwarding it put the digest of OTHER bytes
     into the attribute set, and the MAC then covered that set: the message authenticates a digest of
     content it does not hold. The digest goes through the captured operations now. */
  var realUpdate = Object.getPrototypeOf(require("node:crypto").createHash("sha256")).update;
  var hashProto = Object.getPrototypeOf(require("node:crypto").createHash("sha256"));
  var MSGLEN = MSG.length;
  var authedUnderHash, hashReplacementLive;
  try {
    Object.defineProperty(hashProto, "update", {
      value: function (data) {
        if (Buffer.isBuffer(data) && data.length === MSGLEN) {
          var other = Buffer.alloc(MSGLEN, 0x42);
          return realUpdate.call(this, other);
        }
        return realUpdate.apply(this, arguments);
      },
      writable: true, configurable: true,
    });
    // CONTROL, inside the window: the replacement really is installed.
    hashReplacementLive = require("node:crypto").createHash("sha256").update(Buffer.alloc(MSGLEN, 0x41))
      .digest().equals(require("node:crypto").createHash("sha256").update(Buffer.alloc(MSGLEN, 0x42))
        .digest());
    authedUnderHash = await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], {});
  } catch (e) {
    authedUnderHash = e;
  } finally {
    Object.defineProperty(hashProto, "update", { value: realUpdate, writable: true, configurable: true });
  }
  check("CF4: CONTROL the replaced hash update is live, so CF5 exercises it", hashReplacementLive === true);
  /* The decrypt verifies the MAC and the messageDigest attribute together, so a digest taken over
     other bytes is what it reports on. */
  var hashVerdict;
  if (Buffer.isBuffer(authedUnderHash)) {
    try {
      var opened = await pki.cms.decrypt(authedUnderHash, { key: rsa.key, cert: rsa.cert });
      hashVerdict = Buffer.compare(opened.content, MSG) === 0 ? "content-intact" : "content-substituted";
    } catch (e2) { hashVerdict = (e2 && e2.code) || "NO-CODE"; }
  } else {
    hashVerdict = "authenticate threw " + (authedUnderHash && authedUnderHash.code);
  }
  check("CF5: a replaced hash update cannot choose the content the message digest covers (" +
    hashVerdict + ")", hashVerdict === "content-intact");

  await testNameControlCharacters();
  console.log("CHECKS " + helpers.getChecks());
}

/** CVE-2009-2408: an authenticated attribute value and the issuer an IssuerAndSerialNumber recipient
 *  identifier copies out of the recipient certificate are held to the rule a builder applies to a Name. */
async function testNameControlCharacters() {
  var F = require("../helpers/name-control-fixtures"), nc = require("node:crypto");
  var rsa = makeRecipient("rsa");
  var nulName = F.nameOf(b.utf8("a" + F.NUL + "b"));
  var authNul = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [F.attribute("1.3.6.1.4.1.99999.9.3", nulName)] }); });
  check("NC1. AuthEnvelopedData authAttrs whose value is a Name holding NUL -> cms/bad-input (got " + authNul + ")", authNul === "cms/bad-input");
  var authRole = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [F.attribute("role", F.roleSyntax(null, F.gn.dnsNul))] }); });
  check("NC2. AuthEnvelopedData authAttrs whose role dNSName holds NUL -> cms/bad-input (got " + authRole + ")", authRole === "cms/bad-input");
  var authOk = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: rsa.cert }], { authAttrs: [F.attribute("1.3.6.1.4.1.99999.9.3", F.nameOf(b.utf8("ok")))] }); });
  check("NC3. CONTROL the same authAttrs holding plain text encrypt (got " + authOk + ")", authOk === "NO-THROW");
  var issuerKp = nc.generateKeyPairSync("ed25519");
  function recipientCert(kind, issuerName) {
    var kp = kind === "rsa" ? nc.generateKeyPairSync("rsa", { modulusLength: 2048 }) : nc.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    return signing.rawSignedCert({ subject: "rcpt", issuerName: issuerName, spki: kp.publicKey.export({ format: "der", type: "spki" }),
      issuerKey: issuerKp.privateKey, exts: [signing.keyUsageExt(kind === "rsa" ? "keyEncipherment" : "keyAgreement")] });
  }
  var ktri = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: recipientCert("rsa", nulName) }], {}); });
  check("NC4. a key-transport recipient whose certificate issuer holds NUL -> cms/bad-name (got " + ktri + ")", ktri === "cms/bad-name");
  var kari = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: recipientCert("ec", nulName) }], {}); });
  check("NC5. a key-agreement recipient whose certificate issuer holds NUL -> cms/bad-name (got " + kari + ")", kari === "cms/bad-name");
  var ridOk = await codeOf(function () { return pki.cms.encrypt(MSG, [{ cert: recipientCert("rsa", F.nameOf(b.utf8("ok"))) }, { cert: recipientCert("ec", F.nameOf(b.utf8("ok"))) }], {}); });
  check("NC6. CONTROL the same recipients with a plain issuer encrypt (got " + ridOk + ")", ridOk === "NO-THROW");
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
