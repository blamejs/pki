// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// Conformance vectors for pki.key -- the key-material lifecycle producing surface (RFC 5958 PKCS#8 /
// SubjectPublicKeyInfo export/import, RFC 8018 PBES2 encrypt/decrypt). Every vector drives the shipped
// consumer (pki.key.*) and asserts through pki.schema.pkcs8.parse / .parseEncrypted round-trips, a raw
// asn1.decode of the emitted DER, or err.code. pki.schema.pkcs8's strict decoder is the round-trip oracle.
//
// A MAC-less PBES2-CBC decrypt is not a padding oracle (RFC 8018 sec. 8): a wrong password and a valid pad
// that is not a PrivateKeyInfo BOTH surface the single uniform key/decrypt-failed. The structural
// pre-derivation faults (non-PBKDF2 KDF, non-AES-CBC scheme, over-cap salt/iteration, wrong-length IV,
// malformed parameter SEQUENCE) stay distinct and typed. OpenSSL byte-parity + non-ASCII password interop
// (vectors #3 / #18) live in test/integration/key-openssl-interop.test.js. The v2 OneAsymmetricKey
// attached-public export (#12) and caller attributes-on-export (#20) are deferred: the delegating export
// never re-encodes a PKCS#8, and both would require it (the biconditional is already enforced on parse).

var cryptoTap = require("../helpers/crypto-tap");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;
var makeSigner = signing.makeSigner;
var asn1 = pki.asn1;
var b = asn1.build;
var TAGS = asn1.TAGS;
var subtle = pki.webcrypto.subtle;
var nodeCrypto = require("node:crypto");
var derSurgery = require("../helpers/der-surgery");
function byName(n) { return pki.oid.byName(n); }

async function codeOf(promise) {
  try { await promise; return null; }
  catch (e) { return e && e.code; }
}

// An EC PKCS#8 whose private scalar is another key's, with the public point the structure stores left
// alone. Built as an ENCODING, so what is tested is bytes a peer could actually send.
function swapEcScalar(pk8, otherPk8) {
  var innerDer = pki.schema.pkcs8.parse(pk8).privateKey;
  var scalar = Buffer.from(asn1.decode(innerDer).children[1].bytes);
  var otherScalar = Buffer.from(asn1.decode(pki.schema.pkcs8.parse(otherPk8).privateKey).children[1].bytes);
  var swappedInner = derSurgery.patch(innerDer, function (n) {
    if (n.constructed || n.tagClass !== "universal" || n.tagNumber !== TAGS.OCTET_STRING) return undefined;
    return Buffer.from(n.bytes).equals(scalar) ? otherScalar : undefined;
  });
  var outer = Buffer.from(asn1.decode(pk8).children[2].bytes);
  return derSurgery.patch(pk8, function (n) {
    if (n.constructed || n.tagClass !== "universal" || n.tagNumber !== TAGS.OCTET_STRING) return undefined;
    return Buffer.from(n.bytes).equals(outer) ? b.octetString(swappedInner) : undefined;
  });
}

// A PBES2 EncryptedPrivateKeyInfo built from parts, for the malformed / reject vectors.
function pbes2Epki(kdfOid, kdfParams, encOid, iv, ct) {
  var kdf = b.sequence([b.oid(byName(kdfOid)), kdfParams]);
  var enc = b.sequence([b.oid(byName(encOid)), b.octetString(iv || Buffer.alloc(16, 2))]);
  var alg = b.sequence([b.oid(byName("pbes2")), b.sequence([kdf, enc])]);
  return b.sequence([alg, b.octetString(ct || Buffer.alloc(48, 3))]);
}
var GOOD_PBKDF2 = b.sequence([b.octetString(Buffer.alloc(16, 1)), b.integer(1000n)]);

// ---- #1 export -> parse -> byte round-trip, per key type -------------------
async function testExportRoundTrip() {
  var arms = [
    { name: "RSA", alg: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, oid: "rsaEncryption" },
    { name: "P-256", alg: { name: "ECDSA", namedCurve: "P-256" }, oid: "ecPublicKey" },
    { name: "Ed25519", alg: "Ed25519", oid: "Ed25519" },
    { name: "X25519", alg: "X25519", oid: "X25519" },
    { name: "ML-KEM-768", alg: { name: "ML-KEM-768" }, oid: "id-ml-kem-768" },
  ];
  for (var i = 0; i < arms.length; i++) {
    var a = arms[i];
    var pair = await pki.key.generate(a.alg);
    var p8 = await pki.key.export(pair.privateKey);
    var parsed = pki.schema.pkcs8.parse(p8);
    check("#1 " + a.name + " export parses as PKCS#8", parsed != null && parsed.privateKey != null);
    check("#1 " + a.name + " privateKeyAlgorithm OID matches", parsed.privateKeyAlgorithm.oid === byName(a.oid));
    var direct = Buffer.from(await subtle.exportKey("pkcs8", pair.privateKey));
    check("#1 " + a.name + " export is byte-identical to webcrypto exportKey (no re-encode)", Buffer.compare(p8, direct) === 0);
    // import inference / round-trip for the algorithms that name exactly one WebCrypto algorithm.
    var spki = await pki.key.export(pair.publicKey);
    if (a.oid === "Ed25519" || a.oid === "X25519" || /ml-kem/.test(a.oid)) {
      var imp = await pki.key.import(spki);
      check("#1 " + a.name + " import(spki) round-trips (inferred)", imp.type === "public");
    }
  }
}

// ---- #2 / #19 encrypt -> decrypt PBES2 round-trip ---------------------------
async function testPbes2RoundTrip() {
  var rsaDer = makeSigner("rsa").key;
  var ciphers = ["aes-256-cbc", "aes-192-cbc", "aes-128-cbc"];
  var prfs = ["hmacWithSHA256", "hmacWithSHA384", "hmacWithSHA512", "hmacWithSHA1"];
  for (var i = 0; i < ciphers.length; i++) {
    var enc = await pki.key.encrypt(rsaDer, "s3cr3t", { cipher: ciphers[i], prf: prfs[i % prfs.length] });
    var pe = pki.schema.pkcs8.parseEncrypted(enc);
    check("#2 " + ciphers[i] + " intermediate is PBES2", pe.encryptionAlgorithm.oid === byName("pbes2"));
    var back = await pki.key.decrypt(enc, "s3cr3t");
    check("#2 " + ciphers[i] + " decrypt recovers the exact PrivateKeyInfo DER", Buffer.compare(back, rsaDer) === 0);
  }
  // #19 the produced EncryptedPrivateKeyInfo is a strict 2-field SEQUENCE, encryptedData held raw.
  var out = await pki.key.encrypt(rsaDer, "pw");
  var root = asn1.decode(out);
  check("#19 EncryptedPrivateKeyInfo is exactly 2 children", root.children.length === 2);
  var pe2 = pki.schema.pkcs8.parseEncrypted(out);
  check("#19 encryptedData is the raw ciphertext OCTET STRING", Buffer.isBuffer(pe2.encryptedData) && pe2.encryptedData.length > 0);
  // PEM round-trip
  var pem = await pki.key.encrypt(rsaDer, "pw", { pem: true });
  check("#19 pem output carries the ENCRYPTED PRIVATE KEY armor", /-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(pem));
  var backPem = await pki.key.decrypt(pem, "pw", { pem: true });
  check("#19 pem decrypt yields PRIVATE KEY armor", /-----BEGIN PRIVATE KEY-----/.test(backPem));
  // #18 (our-own half) non-ASCII UTF-8 password round-trips (built at runtime -- source stays pure ASCII)
  var utf8pw = String.fromCharCode(0x70, 0xff, 0xe7);   // "p", U+00FF, U+00E7
  var encU = await pki.key.encrypt(rsaDer, utf8pw);
  check("#18 non-ASCII UTF-8 password round-trips", Buffer.compare(await pki.key.decrypt(encU, utf8pw), rsaDer) === 0);
}

// ---- #13 / #14 SPKI / PKCS8 AlgorithmIdentifier params encoding -------------
async function testAlgIdParams() {
  var ed = await pki.key.generate("Ed25519");
  var edSpki = await pki.key.export(ed.publicKey);
  check("#13 Ed25519 SPKI AlgorithmIdentifier has no parameters (RFC 8410 sec. 3)", asn1.decode(edSpki).children[0].children.length === 1);
  var edImp = await pki.key.import(edSpki);
  check("#13 Ed25519 SPKI import round-trips to a public key", edImp.type === "public" && edImp.algorithm.name === "Ed25519");

  var rsa = await pki.key.generate({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" });
  var rsaSpki = await pki.key.export(rsa.publicKey);
  var spkiAlg = asn1.decode(rsaSpki).children[0];
  check("#14 RSA SPKI parameters are exactly DER NULL", spkiAlg.children.length === 2 && spkiAlg.children[1].tagNumber === TAGS.NULL);
  var rsaP8 = await pki.key.export(rsa.privateKey);
  var p8Alg = asn1.decode(rsaP8).children[1];
  check("#14 RSA PKCS8 privateKeyAlgorithm parameters are exactly DER NULL", p8Alg.children.length === 2 && p8Alg.children[1].tagNumber === TAGS.NULL);
}

// ---- #6 / #7 / #8 / #15 / #16 / #17 decrypt fail-closed --------------------
async function testDecryptFailClosed() {
  var rsaDer = makeSigner("rsa").key;
  var enc = await pki.key.encrypt(rsaDer, "pw");

  // #7 wrong password -> the uniform decrypt-failed verdict (the #8 valid-pad-non-PrivateKeyInfo pair, which
  // must surface the SAME code, is driven deterministically in testEncryptCorners -- a random ciphertext-byte
  // flip is not a reliable #8 probe because a flip inside the raw privateKey OCTET STRING content leaves a
  // structurally valid PrivateKeyInfo, which a MAC-less PBES2-CBC decrypt cannot and does not detect).
  check("#7 wrong password -> key/decrypt-failed", (await codeOf(pki.key.decrypt(enc, "wrong"))) === "key/decrypt-failed");

  // #6 iteration cap enforced BEFORE derivation (a fast typed fail, no pbkdf2 work).
  var overCap = pbes2Epki("pbkdf2", b.sequence([b.octetString(Buffer.alloc(16, 1)), b.integer(10000001n)]), "aes256-CBC");
  check("#6 iterationCount over the cap -> key/iteration-limit", (await codeOf(pki.key.decrypt(overCap, "pw"))) === "key/iteration-limit");
  var count2000 = pbes2Epki("pbkdf2", b.sequence([b.octetString(Buffer.alloc(16, 1)), b.integer(2000n)]), "aes256-CBC");
  check("#6 opts.maxIterations lowers the cap (downward-only)", (await codeOf(pki.key.decrypt(count2000, "pw", { maxIterations: 1000 }))) === "key/iteration-limit");
  check("#6 invalid opts.maxIterations -> key/bad-input (config bound)", (await codeOf(pki.key.decrypt(enc, "pw", { maxIterations: NaN }))) === "key/bad-input");

  // #15 salt over the cap, before any derivation.
  var bigSalt = pbes2Epki("pbkdf2", b.sequence([b.octetString(Buffer.alloc(2048, 1)), b.integer(1000n)]), "aes256-CBC");
  check("#15 over-cap salt -> typed pre-derivation reject", (await codeOf(pki.key.decrypt(bigSalt, "pw"))) === "key/bad-algorithm-parameters");

  // #16 malformed PBES2-params is a typed KeyError, never a raw children[] dereference.
  var oneElem = b.sequence([b.oid(byName("pbes2")), b.sequence([b.sequence([b.oid(byName("pbkdf2")), GOOD_PBKDF2])])]);
  var malformed = b.sequence([oneElem, b.octetString(Buffer.alloc(48, 3))]);
  check("#16 1-element PBES2-params -> key/bad-algorithm-parameters", (await codeOf(pki.key.decrypt(malformed, "pw"))) === "key/bad-algorithm-parameters");
  var truncKdf = pbes2Epki("pbkdf2", b.sequence([b.octetString(Buffer.alloc(16, 1))]), "aes256-CBC");
  check("#16 truncated PBKDF2-params -> key/bad-algorithm-parameters", (await codeOf(pki.key.decrypt(truncKdf, "pw"))) === "key/bad-algorithm-parameters");

  // #17 wrong-length IV, before decipher.
  var badIv = pbes2Epki("pbkdf2", GOOD_PBKDF2, "aes256-CBC", Buffer.alloc(8, 2));
  check("#17 8-octet AES-CBC IV -> key/bad-algorithm-parameters", (await codeOf(pki.key.decrypt(badIv, "pw"))) === "key/bad-algorithm-parameters");

  // A non-canonical explicit default prf (hmacWithSHA1 with NULL params) MUST be rejected (X.690 sec. 11.5 /
  // RFC 8018 App. A.2 -- the default MUST be omitted, never emitted explicitly).
  var explicitDefaultPrf = b.sequence([b.octetString(Buffer.alloc(16, 1)), b.integer(1000n), b.sequence([b.oid(byName("hmacWithSHA1")), b.nullValue()])]);
  var nonCanonPrf = pbes2Epki("pbkdf2", explicitDefaultPrf, "aes256-CBC");
  check("non-canonical explicit hmacWithSHA1 prf -> key/bad-algorithm-parameters", (await codeOf(pki.key.decrypt(nonCanonPrf, "pw"))) === "key/bad-algorithm-parameters");
}

// ---- #9 / #10 / #11 unsupported-algorithm boundaries -----------------------
async function testUnsupportedAlgorithms() {
  // #9 PBES1 legacy encryptionAlgorithm (pbeWithSHA1AndDES-CBC, pkcs-5.10) -- fail closed.
  var pbes1 = b.sequence([b.sequence([b.oid("1.2.840.113549.1.5.10"), b.nullValue()]), b.octetString(Buffer.alloc(16, 3))]);
  check("#9 PBES1 encryptionAlgorithm -> key/unsupported-algorithm", (await codeOf(pki.key.decrypt(pbes1, "pw"))) === "key/unsupported-algorithm");
  // #10 PBMAC1 as encryptionAlgorithm (a MAC scheme is not content-encryption).
  var mac = b.sequence([b.sequence([b.oid(byName("pbmac1")), b.nullValue()]), b.octetString(Buffer.alloc(16, 3))]);
  check("#10 PBMAC1 encryptionAlgorithm -> key/unsupported-algorithm", (await codeOf(pki.key.decrypt(mac, "pw"))) === "key/unsupported-algorithm");
  // #11 non-PBKDF2 KDF inside PBES2 (RFC 8018 sec. 6.2 "shall be PBKDF2").
  var nonPbkdf2 = pbes2Epki("hmacWithSHA256", GOOD_PBKDF2, "aes256-CBC");
  check("#11 non-PBKDF2 keyDerivationFunc -> key/unsupported-algorithm", (await codeOf(pki.key.decrypt(nonPbkdf2, "pw"))) === "key/unsupported-algorithm");
  // A non-AES-CBC PBES2 encryptionScheme (GCM is a CMS scheme, not a PBES2 key-encryption one).
  var gcm = pbes2Epki("pbkdf2", GOOD_PBKDF2, "aes256-GCM");
  check("#11 non-AES-CBC PBES2 encryptionScheme -> key/unsupported-algorithm", (await codeOf(pki.key.decrypt(gcm, "pw"))) === "key/unsupported-algorithm");
}

// An option value the diagnostic cannot JSON-serialize (a BigInt, a cyclic object) is rendered into the
// typed key/bad-input, never a native TypeError out of a raw JSON.stringify.
async function testOptionValueRendering() {
  var pair = await pki.key.generate("Ed25519");
  var pk = await pki.key.export(pair.privateKey);
  check("#12 an unserializable format option is a typed key/bad-input, not a raw TypeError", (await codeOf(pki.key.export(pair.privateKey, { format: 1n }))) === "key/bad-input");
  var cyclic = {}; cyclic.self = cyclic;
  check("#12 a cyclic format option is a typed key/bad-input", (await codeOf(pki.key.export(pair.privateKey, { format: cyclic }))) === "key/bad-input");
  check("#12 an unserializable cipher option is a typed key/bad-input", (await codeOf(pki.key.export(pair.privateKey, { format: "pem", cipher: 1n, passphrase: "x" }))) === "key/bad-input");
  check("#12 key.encrypt with a cipher that has no primitive coercion is a typed key/bad-input, not a raw TypeError from the lookup", (await codeOf(pki.key.encrypt(pk, "x", { cipher: Object.create(null) }))) === "key/bad-input");
  check("#12 key.encrypt with a cipher whose Symbol.toPrimitive throws is a typed key/bad-input", (await codeOf(pki.key.encrypt(pk, "x", { cipher: { [Symbol.toPrimitive]: function () { throw new Error("boom"); } } }))) === "key/bad-input");
  check("#12 key.encrypt with a prf that has no primitive coercion is a typed key/bad-input", (await codeOf(pki.key.encrypt(pk, "x", { prf: Object.create(null) }))) === "key/bad-input");
  void pk;
  check("#12 a normal bad format string still reports key/bad-input", (await codeOf(pki.key.export(pair.privateKey, { format: "xml" }))) === "key/bad-input");
  void pk;
}

// The same key under a different AlgorithmIdentifier: child 1 of a PKCS#8 PrivateKeyInfo, child 0 of a
// SubjectPublicKeyInfo. RFC 4055 sec. 1.2 lets one RSA key pair be named either way.
function withAlgorithmIdentifier(der, algDer) {
  var node = asn1.decode(der);
  var kids = node.children.map(function (c) { return b.raw(c.bytes); });
  var first = node.children[0];
  var at = (first.tagClass === "universal" && first.tagNumber === TAGS.INTEGER) ? 1 : 0;
  kids[at] = algDer;
  return b.sequence(kids);
}

// An RSA PKCS#8 whose private exponent and CRT components are replaced with 1, leaving the modulus and
// public exponent the structure states. The public half derives unchanged; the key cannot be used.
function breakRsaPrivateComponents(pk8) {
  var innerDer = pki.schema.pkcs8.parse(pk8).privateKey;
  var broken = b.sequence(asn1.decode(innerDer).children.map(function (c, i) {
    return i >= 3 ? b.integer(1n) : b.raw(c.bytes);
  }));
  var outer = Buffer.from(asn1.decode(pk8).children[2].bytes);
  return derSurgery.patch(pk8, function (n) {
    if (n.constructed || n.tagClass !== "universal" || n.tagNumber !== TAGS.OCTET_STRING) return undefined;
    return Buffer.from(n.bytes).equals(outer) ? b.octetString(broken) : undefined;
  });
}

// One arm per way a key type can be exercised: a signature the public half verifies (RSA / EC / EdDSA /
// ML-DSA / SLH-DSA), a Diffie-Hellman agreement reached from both sides (X25519 / X448), and a key
// encapsulation the private half decapsulates (ML-KEM).
var CORRESPONDS_ALGS = [
  ["rsa", ["rsa", { modulusLength: 2048 }]],
  ["rsa-pss", ["rsa-pss", { modulusLength: 2048 }]],
  ["rsa-pss restricted to sha384", ["rsa-pss", { modulusLength: 2048, hashAlgorithm: "sha384", mgf1HashAlgorithm: "sha384", saltLength: 48 }]],
  ["ec-p256", ["ec", { namedCurve: "prime256v1" }]],
  ["ec-p384", ["ec", { namedCurve: "secp384r1" }]],
  ["ed25519", ["ed25519"]], ["ed448", ["ed448"]],
  ["x25519", ["x25519"]], ["x448", ["x448"]],
  ["ml-dsa-65", ["ml-dsa-65"]], ["ml-kem-768", ["ml-kem-768"]],
  ["slh-dsa-sha2-128s", ["slh-dsa-sha2-128s"]],
  ["dh (modp14)", ["dh", { group: "modp14" }]],
];

async function testCorrespondsTo(keyInternal) {
  for (var spec of CORRESPONDS_ALGS) {
    var kp = nodeCrypto.generateKeyPairSync.apply(nodeCrypto, spec[1]);
    var other = nodeCrypto.generateKeyPairSync.apply(nodeCrypto, spec[1]);
    var pk8 = kp.privateKey.export({ format: "der", type: "pkcs8" });
    check("correspondsTo answers true for a " + spec[0] + " pair and false for another key's public half",
      (await keyInternal.correspondsTo(pk8, kp.publicKey.export({ format: "der", type: "spki" }))) === true &&
      (await keyInternal.correspondsTo(pk8, other.publicKey.export({ format: "der", type: "spki" }))) === false);
  }
  // A private half replaced while the public half the structure states was left alone. The import
  // refuses the structure, so neither the derivation nor the pair probe answers with the planted key.
  var ecPair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ecPk8 = ecPair.privateKey.export({ format: "der", type: "pkcs8" });
  var ecSpki = ecPair.publicKey.export({ format: "der", type: "spki" });
  var swapped = swapEcScalar(ecPk8, nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    .privateKey.export({ format: "der", type: "pkcs8" }));
  check("an EC key whose scalar was replaced beside its stored point does not derive to that point",
    (await codeOf(pki.key.publicFromPrivate(swapped))) === "key/bad-input");
  check("and correspondsTo reports it as a private key it cannot read",
    (await codeOf(keyInternal.correspondsTo(swapped, ecSpki))) === "key/bad-input");
  var rsaPair = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaSpki = rsaPair.publicKey.export({ format: "der", type: "spki" });
  var brokenRsa = breakRsaPrivateComponents(rsaPair.privateKey.export({ format: "der", type: "pkcs8" }));
  check("an RSA key whose private components were replaced beside its modulus does not derive to that modulus",
    (await codeOf(pki.key.publicFromPrivate(brokenRsa))) === "key/bad-input");
  check("and correspondsTo reports it as a private key it cannot read",
    (await codeOf(keyInternal.correspondsTo(brokenRsa, rsaSpki))) === "key/bad-input");
  // RFC 4055 sec. 1.2: one RSA key pair may be identified by rsaEncryption OR by id-RSASSA-PSS, and a
  // delivered private key and the certificate that certifies it need not have chosen the same one. The
  // key engine reports the two encodings as different types, so comparing types alone would call a
  // usable pair no pair at all.
  var pssRsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var plainPk8 = pssRsa.privateKey.export({ format: "der", type: "pkcs8" });
  var plainSpki = pssRsa.publicKey.export({ format: "der", type: "spki" });
  var pssPk8 = withAlgorithmIdentifier(plainPk8, b.sequence([b.oid(byName("rsassaPss"))]));
  var pssSpki = withAlgorithmIdentifier(plainSpki, b.sequence([b.oid(byName("rsassaPss"))]));
  check("the two encodings really are read as different key types",
    nodeCrypto.createPrivateKey({ key: plainPk8, format: "der", type: "pkcs8" }).asymmetricKeyType === "rsa" &&
    nodeCrypto.createPublicKey({ key: pssSpki, format: "der", type: "spki" }).asymmetricKeyType === "rsa-pss");
  check("correspondsTo pairs an rsaEncryption private key with an id-RSASSA-PSS certificate key",
    (await keyInternal.correspondsTo(plainPk8, pssSpki)) === true);
  check("and an id-RSASSA-PSS private key with an rsaEncryption public key",
    (await keyInternal.correspondsTo(pssPk8, plainSpki)) === true);
  check("while a different modulus under the same cross-encoding is still refused",
    (await keyInternal.correspondsTo(plainPk8, withAlgorithmIdentifier(
      nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" }),
      b.sequence([b.oid(byName("rsassaPss"))])))) === false);

  // RFC 7748 masks the top bit of an X25519 u-coordinate before the ladder, so a public value that
  // differs from the real one only in a masked bit reaches the same secret from both sides. The
  // agreement proves the scalar; the certificate would still carry bytes this key does not produce.
  for (var agreeAlg of ["x25519", "x448"]) {
    var agreePair = nodeCrypto.generateKeyPairSync(agreeAlg);
    var agreePk8 = agreePair.privateKey.export({ format: "der", type: "pkcs8" });
    var agreeSpki = agreePair.publicKey.export({ format: "der", type: "spki" });
    var maskedSpki = Buffer.from(agreeSpki);
    maskedSpki[maskedSpki.length - 1] ^= 0x80;
    check("correspondsTo pairs a genuine " + agreeAlg + " pair",
      (await keyInternal.correspondsTo(agreePk8, agreeSpki)) === true);
    check("and refuses a " + agreeAlg + " public value the scalar does not generate",
      (await keyInternal.correspondsTo(agreePk8, maskedSpki)) === false);
  }

  // RFC 4055 sec. 3.1: an id-RSASSA-PSS key may pin the hash, mask generator and salt length it is
  // usable with, and the engine enforces each against its own key. Two encodings of ONE modulus that
  // pin incompatible parameters describe no operation the pair can perform together, which is not the
  // same as being different keys.
  function pssAlgId(hash, mgf, salt) {
    return b.sequence([b.oid(byName("rsassaPss")), b.sequence([
      b.explicit(0, b.sequence([b.oid(byName(hash)), b.nullValue()])),
      b.explicit(1, b.sequence([b.oid(byName("mgf1")), b.sequence([b.oid(byName(mgf)), b.nullValue()])])),
      b.explicit(2, b.integer(BigInt(salt))),
    ])]);
  }
  var pinnedA = pssAlgId("sha256", "sha256", 32);
  check("correspondsTo pairs two halves pinned to the same PSS parameters",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pinnedA),
      withAlgorithmIdentifier(plainSpki, pinnedA))) === true);
  // Parameters are optional (sec. 3.1), so an id-RSASSA-PSS half carrying none pins nothing, exactly
  // as an rsaEncryption half does. Only two halves that BOTH pin can disagree, and where one pins the
  // pair is exercised under what that one states.
  check("correspondsTo pairs an unrestricted id-RSASSA-PSS private key with a pinned certificate key",
    (await keyInternal.correspondsTo(pssPk8, withAlgorithmIdentifier(plainSpki, pinnedA))) === true);
  check("and a pinned private key with an unrestricted id-RSASSA-PSS certificate key",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pinnedA), pssSpki)) === true);
  check("and two unrestricted id-RSASSA-PSS halves",
    (await keyInternal.correspondsTo(pssPk8, pssSpki)) === true);
  // sec. 3.1 makes the hash and the mask generator independent fields. The engine applies the MGF1
  // hash a restricted key pins, so one half pinning a mask generator apart from its hash against a half
  // that pins none names an operation the pair cannot perform, which is undecided rather than a
  // different key; two halves pinning the same one exercise the pair.
  var mgfSplit = pssAlgId("sha256", "sha512", 32);
  check("two halves pinning the same mask generator apart from the hash exercise the pair",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, mgfSplit), withAlgorithmIdentifier(plainSpki, mgfSplit))) === true);
  check("a half pinning a mask generator apart from its hash is unexercisable, not a different key",
    (await codeOf(keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, mgfSplit), plainSpki))) === "key/unsupported-algorithm");
  check("and the same when the certificate half carries it",
    (await codeOf(keyInternal.correspondsTo(plainPk8, withAlgorithmIdentifier(plainSpki, mgfSplit)))) === "key/unsupported-algorithm");
  check("while a mask generator matching its hash still exercises the pair",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha384", "sha384", 48)), plainSpki)) === true);
  check("while an unrestricted half over a different modulus is still refused",
    (await keyInternal.correspondsTo(pssPk8, withAlgorithmIdentifier(
      nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" }),
      b.sequence([b.oid(byName("rsassaPss"))])))) === false);
  // What a half pins is read off the key, never off Object.prototype, so a polluted salt length
  // cannot invent a restriction an unrestricted half never carried.
  Object.prototype.saltLength = 4096;
  try {
    check("an inherited saltLength does not make an unrestricted PSS pair unexercisable",
      (await keyInternal.correspondsTo(pssPk8, pssSpki)) === true);
  } finally { delete Object.prototype.saltLength; }
  check("and reports halves pinned to a different hash as unexercisable, not as no pair",
    (await codeOf(keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pinnedA),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha384", "sha384", 48))))) === "key/unsupported-algorithm");
  // The verdict says WHICH of the two unexercisable cases this is. Both carry the same code, so only
  // the message distinguishes a parameter conflict from a pair the engine could not exercise at all.
  var conflictMsg = "";
  try {
    await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pinnedA),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha384", "sha384", 48)));
  } catch (e) { conflictMsg = e.message; }
  check("and names the conflicting parameters rather than reporting a pair it could not exercise",
    conflictMsg.indexOf("pin incompatible RSASSA-PSS parameters") !== -1);
  check("and the same for a different mask generator",
    (await codeOf(keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pinnedA),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha256", "sha512", 32))))) === "key/unsupported-algorithm");
  // sec. 3.3 holds the hash and the mask generator to an exact match and the salt length to a floor:
  // "The saltLength field in the signature parameters MUST be greater or equal to that in the key
  // parameters field", and sec. 3.1 adds that it "does not need to be fixed for a given RSA key
  // pair". Two halves naming different salt lengths are both satisfied by the larger, so they are a
  // pair, not an unexercisable conflict.
  check("two halves naming different salt lengths are exercised at the larger of the two",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha256", "sha256", 32)),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha256", "sha256", 48)))) === true);
  check("and in the other direction",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha256", "sha256", 48)),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha256", "sha256", 32)))) === true);
  check("while a different modulus under differing salt lengths is still no pair",
    (await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha256", "sha256", 32)),
      withAlgorithmIdentifier(nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "der", type: "spki" }),
        pssAlgId("sha256", "sha256", 48)))) === false);
  // RFC 8017 sec. 9.1.1 step 3 refuses an encoding where emLen < hLen + sLen + 2, with
  // emLen = ceil((modBits - 1) / 8). A 2048-bit key therefore holds at most 222 salt octets under
  // SHA-256 and 190 under SHA-512, and a half whose floor exceeds that names no signature the pair can
  // make. The verdict is the same "cannot be decided" as a parameter conflict, and the message says
  // that the salt length is the reason, whichever half carries it.
  var emLen2048 = Math.ceil((2048 - 1) / 8);
  var saltBounds = [["sha256", 32], ["sha512", 64]];
  for (var sb = 0; sb < saltBounds.length; sb++) {
    var sbHash = saltBounds[sb][0], sbMax = emLen2048 - saltBounds[sb][1] - 2;
    check("correspondsTo pairs a " + sbHash + " certificate half pinning the largest salt floor the modulus holds (" + sbMax + ")",
      (await keyInternal.correspondsTo(plainPk8, withAlgorithmIdentifier(plainSpki, pssAlgId(sbHash, sbHash, sbMax)))) === true);
    var pastMsg = "", pastCode = null;
    try { await keyInternal.correspondsTo(plainPk8, withAlgorithmIdentifier(plainSpki, pssAlgId(sbHash, sbHash, sbMax + 1))); }
    catch (e) { pastCode = e.code; pastMsg = e.message; }
    check("and reports a " + sbHash + " salt floor one octet past the modulus as unexercisable, naming the salt length (" + pastCode + ")",
      pastCode === "key/unsupported-algorithm" && pastMsg.indexOf("salt length the modulus cannot hold") !== -1);
  }
  var privPastMsg = "", privPastCode = null;
  try { await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha256", "sha256", 300)), plainSpki); }
  catch (e) { privPastCode = e.code; privPastMsg = e.message; }
  check("and the same when the private half pins a SHA-256 salt floor of 300 (" + privPastCode + ")",
    privPastCode === "key/unsupported-algorithm" && privPastMsg.indexOf("salt length the modulus cannot hold") !== -1);
  var largerMsg = "", largerCode = null;
  try {
    await keyInternal.correspondsTo(withAlgorithmIdentifier(plainPk8, pssAlgId("sha256", "sha256", 32)),
      withAlgorithmIdentifier(plainSpki, pssAlgId("sha256", "sha256", 223)));
  } catch (e) { largerCode = e.code; largerMsg = e.message; }
  check("and the same when the larger of two floors is the one past the modulus (" + largerCode + ")",
    largerCode === "key/unsupported-algorithm" && largerMsg.indexOf("salt length the modulus cannot hold") !== -1);
  // The engine reads a restriction pinning a SHA-3 hash as pinning SHA-1, and a trailerField of 2 as
  // absent. No signature can be made under either key, and the verdict names that reason rather than
  // reporting a sign attempt that failed. A private half carrying such a restriction is refused
  // earlier, as a private key the engine cannot read back.
  var trailer2 = b.sequence([b.oid(byName("rsassaPss")), b.sequence([
    b.explicit(0, b.sequence([b.oid(byName("sha256")), b.nullValue()])),
    b.explicit(1, b.sequence([b.oid(byName("mgf1")), b.sequence([b.oid(byName("sha256")), b.nullValue()])])),
    b.explicit(2, b.integer(32n)),
    b.explicit(3, b.integer(2n)),
  ])]);
  var engineHalves = [
    ["a certificate half pinning SHA-3-256", plainPk8, withAlgorithmIdentifier(plainSpki, pssAlgId("sha3-256", "sha3-256", 32)),
      "key/unsupported-algorithm", "a restriction the engine cannot sign under"],
    ["a certificate half pinning SHA-3-512 with a salt floor of 20", plainPk8, withAlgorithmIdentifier(plainSpki, pssAlgId("sha3-512", "sha3-512", 20)),
      "key/unsupported-algorithm", "a restriction the engine cannot sign under"],
    ["a certificate half carrying a trailerField of 2", plainPk8, withAlgorithmIdentifier(plainSpki, trailer2),
      "key/unsupported-algorithm", "a restriction the engine cannot sign under"],
    ["a private half pinning SHA-3-512 with a salt floor of 20", withAlgorithmIdentifier(plainPk8, pssAlgId("sha3-512", "sha3-512", 20)), plainSpki,
      "key/bad-input", "the private key could not be read"],
  ];
  for (var eh = 0; eh < engineHalves.length; eh++) {
    var ehMsg = "", ehCode = null;
    try { await keyInternal.correspondsTo(engineHalves[eh][1], engineHalves[eh][2]); }
    catch (e) { ehCode = e.code; ehMsg = e.message; }
    check("and refuses " + engineHalves[eh][0] + " as " + engineHalves[eh][3] + ", saying why (" + ehCode + ")",
      ehCode === engineHalves[eh][3] && ehMsg.indexOf(engineHalves[eh][4]) !== -1);
  }

  // The stand-ins for a half that pins nothing are read by name, so an inherited property must not
  // answer as a restriction the key never carried.
  Object.prototype.hashAlgorithm = "sha512";
  var pollutedAnswer;
  try { pollutedAnswer = await codeOf(keyInternal.correspondsTo(plainPk8, withAlgorithmIdentifier(plainSpki, pinnedA))); }
  finally { delete Object.prototype.hashAlgorithm; }
  check("an inherited hashAlgorithm does not answer as the private half's pinned PSS restriction",
    pollutedAnswer === null);

  // Two halves of different algorithms are not a pair, and are told apart before either is exercised.
  check("correspondsTo refuses a private key whose type is not the public key's",
    (await keyInternal.correspondsTo(
      nodeCrypto.generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" }),
      rsaSpki)) === false);
  check("correspondsTo refuses input that is not a private key",
    (await codeOf(keyInternal.correspondsTo(b.integer(1n), rsaSpki))) === "key/bad-input");
  check("and input that is not a SubjectPublicKeyInfo",
    (await codeOf(keyInternal.correspondsTo(
      rsaPair.privateKey.export({ format: "der", type: "pkcs8" }), b.integer(1n)))) === "key/bad-input");
  // An RSA private key whose private components are unusable beside the genuine modulus is refused
  // at import, so the answer is never read as "a pair" or "not a pair" from the public copy.
  var rsaJwk = rsaPair.privateKey.export({ format: "jwk" });
  var ones = Buffer.alloc(Buffer.from(rsaJwk.d, "base64url").length, 1).toString("base64url");
  var hollowRsa = nodeCrypto.createPrivateKey({ key: { kty: "RSA", n: rsaJwk.n, e: rsaJwk.e, d: ones, p: rsaJwk.p, q: rsaJwk.q, dp: ones, dq: ones, qi: ones }, format: "jwk" });
  check("correspondsTo reports an RSA key with unusable private components as a key it cannot read",
    (await codeOf(keyInternal.correspondsTo(hollowRsa.export({ format: "der", type: "pkcs8" }),
      rsaPair.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  // Finite-field Diffie-Hellman signs nothing and has no fixed group to draw an ephemeral from, but
  // its PrivateKeyInfo carries the exponent alone, so the public value it generates is the proof.
  var dhA = nodeCrypto.generateKeyPairSync("dh", { group: "modp14" }), dhB = nodeCrypto.generateKeyPairSync("dh", { group: "modp14" });
  check("correspondsTo answers false for a DH private key against another DH public value of the same group",
    (await keyInternal.correspondsTo(dhA.privateKey.export({ format: "der", type: "pkcs8" }), dhB.publicKey.export({ format: "der", type: "spki" }))) === false);
  // The comparison is of KEYS, not encodings: a DHParameter carrying the optional privateValueLength
  // (PKCS #3) beside the same p and g encodes the same public value.
  var dhSpki = pki.asn1.decode(dhA.publicKey.export({ format: "der", type: "spki" }));
  var dhAlg = dhSpki.children[0], dhParams = pki.asn1.decode(dhAlg.children[1].bytes);
  var withLength = b.sequence([b.sequence([b.raw(dhAlg.children[0].bytes), b.sequence([b.raw(dhParams.children[0].bytes), b.raw(dhParams.children[1].bytes), b.integer(224n)])]), b.raw(dhSpki.children[1].bytes)]);
  check("correspondsTo answers true for a DH pair whose public encoding adds privateValueLength",
    (await keyInternal.correspondsTo(dhA.privateKey.export({ format: "der", type: "pkcs8" }), withLength)) === true);
  // A certificate names a Diffie-Hellman key in the X9.42 form (RFC 3279 sec. 2.3.3: dhpublicnumber,
  // DomainParameters { p, g, q }), while the runtime writes the PKCS #3 form: the two encodings carry
  // one public value, so a PKCS #3 private key pairs with an X9.42 certificate key and an X9.42
  // private key pairs with a PKCS #3 public one.
  var dhP = pki.asn1.read.integer(dhParams.children[0]), dhG = pki.asn1.read.integer(dhParams.children[1]);
  var x942Alg = b.sequence([b.oid(pki.oid.byName("dhpublicnumber")), b.sequence([b.integer(dhP), b.integer(dhG), b.integer((dhP - 1n) / 2n)])]);
  var x942Spki = b.sequence([x942Alg, b.raw(dhSpki.children[1].bytes)]);
  var dhPk8 = pki.asn1.decode(dhA.privateKey.export({ format: "der", type: "pkcs8" }));
  var x942Pk8 = b.sequence([b.raw(dhPk8.children[0].bytes), x942Alg, b.raw(dhPk8.children[2].bytes)]);
  var dhBSpki = pki.asn1.decode(dhB.publicKey.export({ format: "der", type: "spki" }));
  var x942OtherSpki = b.sequence([x942Alg, b.raw(dhBSpki.children[1].bytes)]);
  check("correspondsTo answers true for a PKCS #3 DH private key against the X9.42 form of its public value",
    (await keyInternal.correspondsTo(dhA.privateKey.export({ format: "der", type: "pkcs8" }), x942Spki)) === true);
  check("correspondsTo answers true for an X9.42 DH private key against the PKCS #3 form of its public value",
    (await keyInternal.correspondsTo(x942Pk8, dhA.publicKey.export({ format: "der", type: "spki" }))) === true);
  check("correspondsTo answers true for an X9.42 pair",
    (await keyInternal.correspondsTo(x942Pk8, x942Spki)) === true);
  check("correspondsTo answers false for a PKCS #3 DH private key against another key's X9.42 public value",
    (await keyInternal.correspondsTo(dhA.privateKey.export({ format: "der", type: "pkcs8" }), x942OtherSpki)) === false);
  // The PKCS #3 form the X9.42 structure is brought to carries no q, j or validationParms, so those
  // are read and held to the p and g beside them BEFORE they are dropped: a DomainParameters that
  // omits the mandatory q, states an order p-1 is not a multiple of, or a cofactor that is not
  // (p-1)/q, is a malformed key and refused, whatever value it carries. Proper validationParms pass.
  var dhAPk8 = dhA.privateKey.export({ format: "der", type: "pkcs8" }), dhAValue = b.raw(dhSpki.children[1].bytes);
  function x942With(params) { return b.sequence([b.sequence([b.oid(pki.oid.byName("dhpublicnumber")), b.sequence(params)]), dhAValue]); }
  check("an X9.42 public key whose DomainParameters omit q -> key/bad-input, not a pair",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG)])))) === "key/bad-input");
  check("an X9.42 public key stating a subgroup order p-1 is not a multiple of -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer((dhP - 1n) / 2n + 2n)])))) === "key/bad-input");
  // q dividing p-1 is necessary and not sufficient: the stated order is held to g by exponentiation,
  // affordable once the operands are bounded. For a safe-prime group g = 2 has order (p-1)/2, so a
  // stated q = 2 divides p-1 and is not the order of g (g^2 = 4).
  var qTwoErr = null;
  try { await keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer(2n)])); } catch (e) { qTwoErr = e; }
  check("an X9.42 public key stating q = 2 beside g = 2 (divides p-1, not the order of g) -> key/bad-input naming the order",
    qTwoErr !== null && qTwoErr.code === "key/bad-input" && /subgroup order its own p and g do not have/.test(qTwoErr.message));
  // g^q = 1 proves the order of g DIVIDES q; q is the order only when q is prime, so a stated q
  // that is a multiple of the order (p-1 beside a g of order (p-1)/2) is refused as not prime, and
  // a composite modulus describes no group at all: both are the runtime's primality test on
  // operands the cap already admitted.
  var qCompositeErr = null;
  try { await keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer(dhP - 1n)])); } catch (e) { qCompositeErr = e; }
  check("an X9.42 public key stating q = p-1 (g^q = 1, q not prime) -> key/bad-input naming the order as not prime",
    qCompositeErr !== null && qCompositeErr.code === "key/bad-input" && /subgroup order that is not prime/.test(qCompositeErr.message));
  var pCompositeErr = null;
  try { await keyInternal.correspondsTo(dhAPk8, x942With([b.integer(15n), b.integer(4n), b.integer(2n)])); } catch (e) { pCompositeErr = e; }
  check("an X9.42 public key whose modulus is composite (15, g = 4, q = 2, g^q = 1) -> key/bad-input naming the modulus",
    pCompositeErr !== null && pCompositeErr.code === "key/bad-input" && /modulus is not prime/.test(pCompositeErr.message));
  check("an X9.42 public key whose DomainParameters carry p as an OCTET STRING -> key/bad-input, never the codec's own error",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.octetString(Buffer.alloc(4, 7)), b.integer(dhG), b.integer((dhP - 1n) / 2n)])))) === "key/bad-input");
  check("an X9.42 private key whose DomainParameters carry p as an OCTET STRING -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(b.sequence([b.raw(dhPk8.children[0].bytes), b.sequence([b.oid(pki.oid.byName("dhpublicnumber")), b.sequence([b.octetString(Buffer.alloc(4, 7)), b.integer(dhG), b.integer((dhP - 1n) / 2n)])]), b.raw(dhPk8.children[2].bytes)]), dhA.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  check("an X9.42 public key whose cofactor is not (p-1)/q -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer((dhP - 1n) / 2n), b.integer(3n)])))) === "key/bad-input");
  check("an X9.42 private key whose DomainParameters omit q -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(b.sequence([b.raw(dhPk8.children[0].bytes), b.sequence([b.oid(pki.oid.byName("dhpublicnumber")), b.sequence([b.integer(dhP), b.integer(dhG)])]), b.raw(dhPk8.children[2].bytes)]), dhA.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  // The tests above multiply and reduce the parameters, so their operands are bounded before them: a
  // modulus above the largest group the toolkit agrees over is refused on its size alone.
  var hugeP = (1n << BigInt(8 * pki.constants.LIMITS.DH_MAX_MODULUS_BYTES)) + 1n;
  var hugeErr = null;
  try { await keyInternal.correspondsTo(dhAPk8, x942With([b.integer(hugeP), b.integer(2n), b.integer((hugeP - 1n) / 2n)])); } catch (e) { hugeErr = e; }
  check("an X9.42 public key whose modulus exceeds the largest group the toolkit agrees over -> key/bad-input on its size",
    hugeErr !== null && hugeErr.code === "key/bad-input" && /larger than any Diffie-Hellman group/.test(hugeErr.message));
  // The bound is on magnitude, so a negative operand is refused on its sign before any multiply or
  // modulo runs on it; and a validationParms counter is a count, so a negative one is malformed.
  var hugeNeg = -(1n << 100000n);
  check("an X9.42 public key stating a huge negative order and cofactor -> key/bad-input before the multiplication",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer(hugeNeg), b.integer(hugeNeg)])))) === "key/bad-input");
  check("an X9.42 public key whose validationParms.pgenCounter is negative -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer((dhP - 1n) / 2n), b.sequence([b.bitString(Buffer.alloc(20, 7), 0), b.integer(-1n)])])))) === "key/bad-input");
  // The private exponent is held inside the group before the runtime raises g to it: a stated x of
  // any width is a modular exponentiation of that width, and in a central key generation the key
  // comes from the other side. The value g^x is the same for x and for x reduced, so the pair the
  // wide exponent "matches" is built from the reduced one.
  var wideX = (1n << 8192n) + 3n;
  var wideY = keyInternal.modPow(dhG, wideX % (dhP - 1n), dhP);
  var dhAlgNode = dhSpki.children[0];
  var widePk8 = b.sequence([b.integer(0n), b.raw(dhAlgNode.bytes), b.octetString(b.integer(wideX))]);
  var wideYSpki = b.sequence([b.raw(dhAlgNode.bytes), b.bitString(b.integer(wideY), 0)]);
  check("a DH private key whose exponent is wider than its modulus -> key/bad-input, before the runtime exponentiates",
    (await codeOf(keyInternal.correspondsTo(widePk8, wideYSpki))) === "key/bad-input");
  // The cap is on the group, not on the encoding that names it: a PKCS #3 key of a group wider than
  // any the toolkit agrees over (RFC 3526 modp18, 8192 bits) is refused on its size on either side,
  // before the runtime raises anything to anything.
  var wide = nodeCrypto.generateKeyPairSync("dh", { group: "modp18" });
  var wideErr = null;
  try { await keyInternal.correspondsTo(wide.privateKey.export({ format: "der", type: "pkcs8" }), wide.publicKey.export({ format: "der", type: "spki" })); } catch (e) { wideErr = e; }
  check("a PKCS #3 DH pair of a group wider than the toolkit agrees over -> key/bad-input on its size",
    wideErr !== null && wideErr.code === "key/bad-input" && /larger than any Diffie-Hellman group/.test(wideErr.message));
  var wideMixErr = null;
  try { await keyInternal.correspondsTo(dhAPk8, wide.publicKey.export({ format: "der", type: "spki" })); } catch (e) { wideMixErr = e; }
  check("a PKCS #3 DH public key of a group wider than the toolkit agrees over -> key/bad-input on its size, whatever the private half",
    wideMixErr !== null && wideMixErr.code === "key/bad-input" && /larger than any Diffie-Hellman group/.test(wideMixErr.message));
  // Whether the two halves are one family is answered from their algorithm identifiers before
  // either structure is validated: an RSA private key against a DH public key is not a pair, and
  // nothing is proven prime to say so, whatever the DH structure states.
  check("an RSA private key against a DH public key over a composite modulus -> false, with no structure validated",
    (await keyInternal.correspondsTo(rsaPair.privateKey.export({ format: "der", type: "pkcs8" }), x942With([b.integer(15n), b.integer(4n), b.integer(2n)]))) === false);
  check("a DH private key against an RSA public key -> false",
    (await keyInternal.correspondsTo(dhAPk8, rsaPair.publicKey.export({ format: "der", type: "spki" }))) === false);
  // The group is validated in the PKCS #3 form too, not only where the X9.42 form is rewritten
  // into it: a pair over a composite modulus (p - 2 beside the modp14 g, the value recomputed in
  // it) is refused on the modulus, and a generator outside (1, p-1) on the group.
  var pComposite = dhP - 2n;
  var xSmall = 123456789n;
  var pkcs3Alg = function (p) { return b.sequence([b.oid(pki.oid.byName("dhKeyAgreement")), b.sequence([b.integer(p), b.integer(dhG)])]); };
  var compositePk8 = b.sequence([b.integer(0n), pkcs3Alg(pComposite), b.octetString(b.integer(xSmall))]);
  var compositeSpki = b.sequence([pkcs3Alg(pComposite), b.bitString(b.integer(keyInternal.modPow(dhG, xSmall, pComposite)), 0)]);
  var pkcs3CompositeErr = null;
  try { await keyInternal.correspondsTo(compositePk8, compositeSpki); } catch (e) { pkcs3CompositeErr = e; }
  check("a PKCS #3 DH pair over a composite modulus -> key/bad-input naming the modulus",
    pkcs3CompositeErr !== null && pkcs3CompositeErr.code === "key/bad-input" && /modulus is not prime/.test(pkcs3CompositeErr.message));
  var badGAlg = b.sequence([b.oid(pki.oid.byName("dhKeyAgreement")), b.sequence([b.integer(dhP), b.integer(dhP - 1n)])]);
  check("a PKCS #3 DH public key whose generator is p-1 -> key/bad-input on the group",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, b.sequence([badGAlg, b.raw(dhSpki.children[1].bytes)])))) === "key/bad-input");
  // The PKCS #3 structure is read strictly in both halves: DHParameter is SEQUENCE { p, g,
  // privateValueLength OPTIONAL } (PKCS #3 sec. 9), the optional length is a positive count no
  // longer than the modulus, and a public value's BIT STRING is octet-aligned.
  function pkcs3AlgWith(third) { return b.sequence([b.oid(pki.oid.byName("dhKeyAgreement")), b.sequence([b.integer(dhP), b.integer(dhG), third])]); }
  check("a PKCS #3 DH public key whose privateValueLength is 0 -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, b.sequence([pkcs3AlgWith(b.integer(0n)), b.raw(dhSpki.children[1].bytes)])))) === "key/bad-input");
  check("a PKCS #3 DH public key whose privateValueLength exceeds its modulus -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, b.sequence([pkcs3AlgWith(b.integer(2049n)), b.raw(dhSpki.children[1].bytes)])))) === "key/bad-input");
  check("a PKCS #3 DH private key whose privateValueLength is 0 -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(b.sequence([b.raw(dhPk8.children[0].bytes), pkcs3AlgWith(b.integer(0n)), b.raw(dhPk8.children[2].bytes)]), dhA.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  var yBytes = Buffer.from(pki.asn1.read.bitString(dhSpki.children[1]).bytes);
  yBytes[yBytes.length - 1] &= 0xf8;   // three zero padding bits, so the encoding is DER with 3 unused bits
  check("a PKCS #3 DH public key whose BIT STRING is not octet-aligned -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, b.sequence([b.raw(dhAlgNode.bytes), b.bitString(yBytes, 3)])))) === "key/bad-input");
  // An X9.42 public value is held to the subgroup its own parameters state: -(g^x) has order 2q,
  // sits inside (1, p-1), and is refused as outside the subgroup rather than answered false.
  var yOut = dhP - keyInternal.modPow(dhG, xSmall, dhP);
  var yOutErr = null;
  try { await keyInternal.correspondsTo(b.sequence([b.integer(0n), x942Alg, b.octetString(b.integer(xSmall))]), b.sequence([x942Alg, b.bitString(b.integer(yOut), 0)])); } catch (e) { yOutErr = e; }
  check("an X9.42 public value outside the stated subgroup -> key/bad-input naming the subgroup",
    yOutErr !== null && yOutErr.code === "key/bad-input" && /not in the subgroup its own domain parameters state/.test(yOutErr.message));
  check("a DH public value of 1 -> key/bad-input on the group (RFC 2875 sec. 3), not merely false",
    (await codeOf(keyInternal.correspondsTo(dhAPk8, b.sequence([b.raw(dhAlgNode.bytes), b.bitString(b.integer(1n), 0)])))) === "key/bad-input");
  check("a DH private key whose exponent is zero -> key/bad-input",
    (await codeOf(keyInternal.correspondsTo(b.sequence([b.integer(0n), b.raw(dhAlgNode.bytes), b.octetString(b.integer(0n))]), dhA.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  check("CONTROL: an X9.42 public key with its cofactor 2 and validationParms pairs",
    (await keyInternal.correspondsTo(dhAPk8, x942With([b.integer(dhP), b.integer(dhG), b.integer((dhP - 1n) / 2n), b.integer(2n), b.sequence([b.bitString(Buffer.alloc(20, 7), 0), b.integer(42n)])]))) === true);
  // A composite ML-KEM key is a toolkit-defined algorithm the runtime cannot read; the pair is proven
  // by an encapsulation to the public key decapsulated under the private key. Another composite
  // algorithm, or a classical key, is another family. A composite key whose RSA component carries
  // the public modulus beside unusable private components is refused as a key that cannot be read.
  var kat = require("../fixtures/composite-kem/kat.json");
  function katCase(id) { return kat.tests.filter(function (t) { return t.tcId === id; })[0]; }
  var kemX = katCase("id-MLKEM768-X25519-SHA3-256"), kemP = katCase("id-MLKEM768-ECDH-P256-SHA3-256"), kemR = katCase("id-MLKEM768-RSA2048-SHA3-256");
  function katSpki(t) { return pki.schema.x509.parse(Buffer.from(t.x5c, "base64")).subjectPublicKeyInfo.bytes; }
  check("correspondsTo answers true for a composite ML-KEM pair and false for another composite algorithm's key",
    (await keyInternal.correspondsTo(Buffer.from(kemX.dk_pkcs8, "base64"), katSpki(kemX))) === true &&
    (await keyInternal.correspondsTo(Buffer.from(kemX.dk_pkcs8, "base64"), katSpki(kemP))) === false);
  check("correspondsTo answers false for a composite ML-KEM private key against a classical public key",
    (await keyInternal.correspondsTo(Buffer.from(kemX.dk_pkcs8, "base64"), rsaPair.publicKey.export({ format: "der", type: "spki" }))) === false);
  check("correspondsTo answers false for a classical private key against a composite ML-KEM public key (the family question is symmetric)",
    (await keyInternal.correspondsTo(rsaPair.privateKey.export({ format: "der", type: "pkcs8" }), katSpki(kemX))) === false);
  var kemROuter = pki.asn1.decode(Buffer.from(kemR.dk_pkcs8, "base64"));
  var kemRMaterial = kemROuter.children[2].content;
  var kemRJwk = nodeCrypto.createPrivateKey({ key: kemRMaterial.subarray(64), format: "der", type: "pkcs1" }).export({ format: "jwk" });
  var kemROnes = Buffer.alloc(Buffer.from(kemRJwk.d, "base64url").length, 1).toString("base64url");
  var kemRHollowPkcs1 = nodeCrypto.createPrivateKey({ key: { kty: "RSA", n: kemRJwk.n, e: kemRJwk.e, d: kemROnes, p: kemRJwk.p, q: kemRJwk.q, dp: kemROnes, dq: kemROnes, qi: kemROnes }, format: "jwk" }).export({ format: "der", type: "pkcs1" });
  var kemRHollow = b.sequence([b.raw(kemROuter.children[0].bytes), b.raw(kemROuter.children[1].bytes), b.octetString(Buffer.concat([kemRMaterial.subarray(0, 64), kemRHollowPkcs1]))]);
  var hollowVerdict;
  try { hollowVerdict = await keyInternal.correspondsTo(kemRHollow, katSpki(kemR)); } catch (e) { hollowVerdict = e.code; }
  check("correspondsTo never calls a composite pair from the RSA component's public copy (it reports the key as unreadable)",
    hollowVerdict === "key/bad-input");
  // A composite key the KEM cannot READ (malformed component material) is bad input, the same
  // verdict an unreadable classical key gets; a composite key it reads and cannot exercise together
  // with the public key is the pair not deciding. The two are told apart, since callers classify
  // them differently.
  var kemRTrunc = b.sequence([b.raw(kemROuter.children[0].bytes), b.raw(kemROuter.children[1].bytes), b.octetString(kemRMaterial.subarray(0, 40))]);
  check("correspondsTo reports a composite key whose component material cannot be read as key/bad-input",
    (await codeOf(keyInternal.correspondsTo(kemRTrunc, katSpki(kemR)))) === "key/bad-input");
  var kemRSpkiNode = pki.asn1.decode(katSpki(kemR));
  var kemRSpkiTrunc = b.sequence([b.raw(kemRSpkiNode.children[0].bytes), b.bitString(Buffer.alloc(40, 1), 0)]);
  check("correspondsTo reports a composite public key whose component material cannot be read as key/bad-input",
    (await codeOf(keyInternal.correspondsTo(Buffer.from(kemR.dk_pkcs8, "base64"), kemRSpkiTrunc))) === "key/bad-input");
  // The private half is read BEFORE any family shortcut answers: a private key that cannot be read
  // is bad input whatever family the public half names, never "not a pair".
  var rsaPk8Node = pki.asn1.decode(rsaPair.privateKey.export({ format: "der", type: "pkcs8" }));
  var garbageRsa = b.sequence([b.raw(rsaPk8Node.children[0].bytes), b.raw(rsaPk8Node.children[1].bytes), b.octetString(Buffer.from([1, 2, 3]))]);
  check("correspondsTo reports an unreadable classical private key as key/bad-input against a composite public key",
    (await codeOf(keyInternal.correspondsTo(garbageRsa, katSpki(kemX)))) === "key/bad-input");
  check("correspondsTo reports an unreadable classical private key as key/bad-input against a DH public key",
    (await codeOf(keyInternal.correspondsTo(garbageRsa, dhA.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  check("correspondsTo reports an unreadable composite private key as key/bad-input against a classical public key",
    (await codeOf(keyInternal.correspondsTo(kemRTrunc, rsaPair.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  check("correspondsTo reports an unreadable DH private key as key/bad-input against a classical public key",
    (await codeOf(keyInternal.correspondsTo(b.sequence([b.raw(dhPk8.children[0].bytes), b.raw(dhPk8.children[1].bytes), b.octetString(Buffer.from([1, 2, 3]))]), rsaPair.publicKey.export({ format: "der", type: "spki" })))) === "key/bad-input");
  check("CONTROL: the composite ML-KEM/RSA KAT pair corresponds",
    (await keyInternal.correspondsTo(Buffer.from(kemR.dk_pkcs8, "base64"), katSpki(kemR))) === true);
  // Every secret a probe makes is wiped once the verdict is decided, whether the pair matched or not:
  // the encapsulated and decapsulated ML-KEM secrets, and both sides of the X25519 agreement. The
  // runtime verbs are wrapped to keep the buffers they returned, then read back after the call.
  var made = [];
  function keep(out) { if (out && out.sharedKey) made.push(out.sharedKey); else if (Buffer.isBuffer(out)) made.push(out); return out; }
  function keeper(realFn, args) { return keep(realFn.apply(null, args)); }
  var restoreKeep = cryptoTap.onAll({ encapsulate: keeper, decapsulate: keeper, diffieHellman: keeper });
  var allZero = function (list) { return list.length > 0 && list.every(function (buf) { return buf.every(function (x) { return x === 0; }); }); };
  try {
    var mlkem = nodeCrypto.generateKeyPairSync("ml-kem-768"), mlkemOther = nodeCrypto.generateKeyPairSync("ml-kem-768");
    var x = nodeCrypto.generateKeyPairSync("x25519"), xOther = nodeCrypto.generateKeyPairSync("x25519");
    var verdicts = [
      await keyInternal.correspondsTo(mlkem.privateKey.export({ format: "der", type: "pkcs8" }), mlkem.publicKey.export({ format: "der", type: "spki" })),
      await keyInternal.correspondsTo(mlkem.privateKey.export({ format: "der", type: "pkcs8" }), mlkemOther.publicKey.export({ format: "der", type: "spki" })),
      await keyInternal.correspondsTo(x.privateKey.export({ format: "der", type: "pkcs8" }), x.publicKey.export({ format: "der", type: "spki" })),
      await keyInternal.correspondsTo(x.privateKey.export({ format: "der", type: "pkcs8" }), xOther.publicKey.export({ format: "der", type: "spki" })),
    ];
    check("correspondsTo wipes every ML-KEM and X25519 probe secret after deciding, matched or not (" + made.length + " buffers)",
      verdicts.join() === "true,false,true,false" && made.length === 8 && allZero(made));
  } finally {
    restoreKeep();
  }
}

// ---- import / generate / publicFromPrivate verbs ---------------------------
/* An export asks the key which type it is, and that one answer picks the PEM label AND the encoding
   the bytes come back in. On node's own CryptoKey the answer comes from a getter, so asking it once
   per decision let a replacement answer "private" where the label was chosen and "public" where the
   bytes were: a public key came back inside a `PRIVATE KEY` block, which every tool that reads the
   label then believes. The verbs take one read and pass it down, so the two cannot disagree. */
async function testAnExportLabelAndItsBytesComeFromOneRead(keyInternal) {
  void keyInternal;
  var nodeSubtle = nodeCrypto.webcrypto.subtle;
  var pair = await nodeSubtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var cleanPem = await pki.key.export(pair.publicKey, { format: "pem" });
  check("CONTROL a public CryptoKey exports under a PUBLIC KEY label with nothing replaced",
    cleanPem.indexOf("-----BEGIN PUBLIC KEY-----") === 0);

  // The native CryptoKey's `type` is a getter on its own prototype, which is a different object from
  // the KeyObject prototypes. It answers "private" once and then truthfully, which is what makes the
  // label and the bytes disagree.
  var nativeProto = null, descriptor;
  for (var cur = Object.getPrototypeOf(pair.publicKey); cur !== null && cur !== Object.prototype;
    cur = Object.getPrototypeOf(cur)) {
    var d = Object.getOwnPropertyDescriptor(cur, "type");
    if (d !== undefined && typeof d.get === "function") { nativeProto = cur; descriptor = d; break; }
  }
  check("CONTROL the native CryptoKey type accessor was located to replace", nativeProto !== null);
  /* The invariant, counted: an export asks the key its type at most twice, once for the shape check
     that admits it and once for the answer every decision comes from. A third read is a second
     authority, and a getter that answers differently across reads then picks the label and the bytes
     separately. Counting is the instrument because the disagreement is between reads rather than in
     any one of them. */
  var calls = 0;
  var pemCounted;
  try {
    Object.defineProperty(nativeProto, "type", {
      get: function () { calls += 1; return descriptor.get.call(this); },
      configurable: true,
    });
    pemCounted = await pki.key.export(pair.publicKey, { format: "pem" });
  } finally {
    Object.defineProperty(nativeProto, "type", descriptor);
  }
  check("CONTROL the replaced accessor was reached during the export (" + calls + " call(s))", calls > 0);
  check("an export reads the key's type at most twice, so its label and its bytes come from one " +
    "answer (" + calls + " read(s))", calls <= 2);
  check("and the counted export still carries the right label",
    pemCounted.indexOf("-----BEGIN PUBLIC KEY-----") === 0);

  // A getter that lies on the authoritative read makes the label and the encoding agree on the same
  // wrong answer, so the export fails rather than handing back a mislabeled key.
  var pemUnder = null, threw = null;
  try {
    Object.defineProperty(nativeProto, "type", { get: function () { return "private"; }, configurable: true });
    try { pemUnder = await pki.key.export(pair.publicKey, { format: "pem" }); }
    catch (e) { threw = (e && e.code) || "throw"; }
  } finally {
    Object.defineProperty(nativeProto, "type", descriptor);
  }
  check("an export never hands back a public key wearing a PRIVATE KEY label (" +
    (threw !== null ? "refused " + threw : "label " + String(pemUnder).slice(0, 27)) + ")",
  threw !== null || pemUnder.indexOf("-----BEGIN PRIVATE KEY-----") !== 0);
}

async function testVerbs() {
  var ed = await pki.key.generate("Ed25519");
  var p8 = await pki.key.export(ed.privateKey);
  var spki = await pki.key.export(ed.publicKey);
  // publicFromPrivate derives the SAME SPKI the engine exports.
  check("publicFromPrivate derives the SPKI public key", Buffer.compare(await pki.key.publicFromPrivate(p8), Buffer.from(spki)) === 0);
  check("publicFromPrivate accepts a CryptoKey", Buffer.compare(await pki.key.publicFromPrivate(ed.privateKey), Buffer.from(spki)) === 0);

  // correspondsTo asks whether a private key and a SubjectPublicKeyInfo are two halves of one pair,
  // and it answers by USING the pair rather than by deriving and comparing. A key structure states its
  // own public half and the engine reads what it is told, so a derivation reports the public key that
  // was planted in the structure.
  var keyInternal = require("../../lib/key.js");
  await testCorrespondsTo(keyInternal);
  await testAnExportLabelAndItsBytesComeFromOneRead(keyInternal);

  // import fails closed for an ambiguous algorithm (RSA / EC): guards never guess.
  var rsa = await pki.key.generate({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" });
  var rsaSpki = await pki.key.export(rsa.publicKey);
  check("import RSA without opts.algorithm -> fail closed (ambiguous)", (await codeOf(pki.key.import(rsaSpki))) === "key/unsupported-algorithm");
  var imp = await pki.key.import(rsaSpki, { algorithm: { name: "RSA-PSS", hash: "SHA-256" } });
  check("import RSA with explicit opts.algorithm succeeds", imp.type === "public" && imp.algorithm.name === "RSA-PSS");

  // import an ENCRYPTED PRIVATE KEY (decrypt-first) with the password.
  var encPem = await pki.key.encrypt(p8, "pw", { pem: true });
  var back = await pki.key.import(encPem, { password: "pw" });
  check("import ENCRYPTED PRIVATE KEY with password decrypts + imports", back.type === "private" && back.algorithm.name === "Ed25519");
  check("import ENCRYPTED PRIVATE KEY without password -> key/bad-input", (await codeOf(pki.key.import(encPem))) === "key/bad-input");

  // bad-input surfaces (not a CryptoKey to export; not DER/PEM to encrypt).
  check("export of a non-CryptoKey -> key/bad-input", (await codeOf(pki.key.export({}))) === "key/bad-input");
  check("encrypt of non-key bytes -> key/bad-input", (await codeOf(pki.key.encrypt(Buffer.from([1, 2, 3]), "pw"))) === "key/bad-input");
  check("decrypt of a non-EncryptedPrivateKeyInfo -> key/bad-input", (await codeOf(pki.key.decrypt(p8, "pw"))) === "key/bad-input");
}

// ---- reachable-branch edges (fail-closed corners) --------------------------
async function testEdges() {
  // A raw ASN.1 fault inside the PBES2 structural parse (the IV slot is an INTEGER, not an OCTET STRING) is
  // normalized to a typed key/bad-algorithm-parameters, never propagated as a bare Asn1Error.
  var badIvType = b.sequence([b.oid(byName("pbes2")), b.sequence([b.sequence([b.oid(byName("pbkdf2")), GOOD_PBKDF2]), b.sequence([b.oid(byName("aes256-CBC")), b.integer(5n)])])]);
  var badIvEpki = b.sequence([badIvType, b.octetString(Buffer.alloc(48, 3))]);
  check("non-OCTET-STRING IV slot -> key/bad-algorithm-parameters (raw asn1 fault normalized)", (await codeOf(pki.key.decrypt(badIvEpki, "pw"))) === "key/bad-algorithm-parameters");

  // A PBES2 AlgorithmIdentifier with NO parameters -> the shared seqChildren missing-params branch.
  var noParams = b.sequence([b.sequence([b.oid(byName("pbes2"))]), b.octetString(Buffer.alloc(48, 3))]);
  check("PBES2 with absent parameters -> key/bad-algorithm-parameters", (await codeOf(pki.key.decrypt(noParams, "pw"))) === "key/bad-algorithm-parameters");

  // export of a secret (symmetric) CryptoKey is rejected -- export is asymmetric-only.
  var secret = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  check("export of a secret CryptoKey -> key/bad-input", (await codeOf(pki.key.export(secret))) === "key/bad-input");

  // export with an unsupported output format. `der`, `pem`, `pkcs1`, `sec1` and `jwk` are the
  // encodings this verb writes; anything else is named in the refusal.
  var pair = await pki.key.generate("Ed25519");
  check("export with an unsupported format -> key/bad-input", (await codeOf(pki.key.export(pair.publicKey, { format: "pkcs12" }))) === "key/bad-input");
  check("export to jwk is supported, and carries the key type RFC 8037 names",
    (await pki.key.export(pair.publicKey, { format: "jwk" })).kty === "OKP");

  // import with an opts.algorithm that mismatches the key structure -> the WebCrypto fault propagates typed.
  var edSpki = await pki.key.export(pair.publicKey);
  var mismatchCode = await codeOf(pki.key.import(edSpki, { algorithm: { name: "RSA-PSS", hash: "SHA-256" } }));
  check("import with a mismatched opts.algorithm -> a typed PkiError propagates", typeof mismatchCode === "string" && mismatchCode.indexOf("/") !== -1);
  // A raw (non-PkiError) importKey fault -- a non-array usages -- is normalized to a typed key/bad-input.
  check("import with a non-array usages -> key/bad-input (raw fault normalized)", (await codeOf(pki.key.import(edSpki, { algorithm: { name: "Ed25519" }, usages: 42 }))) === "key/bad-input");

  // import of a structure that is neither PKCS#8, SPKI, nor EncryptedPrivateKeyInfo (a certificate).
  var certDer = makeSigner("ec-p256").cert;
  check("import of an unrecognized structure (a certificate) -> key/bad-input", (await codeOf(pki.key.import(certDer))) === "key/bad-input");
  // a bare primitive DER (no children) reaches the childless fallthrough.
  check("import of a bare primitive DER -> key/bad-input", (await codeOf(pki.key.import(b.integer(5n)))) === "key/bad-input");
  // undecodable bytes reach the asn1.decode catch inside detection.
  check("import of undecodable bytes -> key/bad-input", (await codeOf(pki.key.import(Buffer.from([0xff, 0xff])))) === "key/bad-input");
}

// ---- option defaults, generate/derive corners, usages-table arms -----------
async function testOptionsAndUsages() {
  // opts.extractable and opts.usages honored on both directions.
  var ed = await pki.key.generate("Ed25519", { extractable: false, usages: ["sign", "verify"] });
  check("generate honors opts.extractable=false", ed.privateKey.extractable === false);
  var edSpki = await pki.key.export((await pki.key.generate("Ed25519")).publicKey);
  var edImp = await pki.key.import(edSpki, { extractable: true });
  check("import honors opts.extractable=true", edImp.extractable === true);

  // generate: a symmetric algorithm succeeds but is not a key pair -> the non-pair guard.
  check("generate of a symmetric algorithm -> key/bad-input (not a key pair)", (await codeOf(pki.key.generate({ name: "AES-GCM", length: 256 }, { usages: ["encrypt", "decrypt"] }))) === "key/bad-input");
  // a nameless algorithm object reaches the null-name default-usages guard, then fails typed (never a raw fault).
  check("generate with a nameless algorithm -> typed error", typeof (await codeOf(pki.key.generate({}))) === "string");
  check("import with a nameless opts.algorithm -> typed error", typeof (await codeOf(pki.key.import(edSpki, { algorithm: {} }))) === "string");
  // generate: an unknown algorithm -> the generateKey catch propagates the typed WebCrypto fault.
  var bogusCode = await codeOf(pki.key.generate("Bogus-Alg"));
  check("generate of an unknown algorithm -> a typed PkiError propagates", typeof bogusCode === "string" && bogusCode.indexOf("/") !== -1);
  // generate: a raw (non-PkiError) generateKey fault -- a non-array usages -- is normalized to key/bad-input.
  check("generate with a non-array usages -> key/bad-input (raw fault normalized)", (await codeOf(pki.key.generate("Ed25519", { usages: 42 }))) === "key/bad-input");

  // publicFromPrivate: a bad private key -> the derive catch; PEM output.
  check("publicFromPrivate of non-key bytes -> key/bad-input", (await codeOf(pki.key.publicFromPrivate(Buffer.from([1, 2, 3])))) === "key/bad-input");
  var pfpPem = await pki.key.publicFromPrivate(await pki.key.export((await pki.key.generate("Ed25519")).privateKey), { pem: true });
  check("publicFromPrivate returns PEM with opts.pem", /-----BEGIN PUBLIC KEY-----/.test(pfpPem));

  // usages-table arms: a PRIVATE X25519 (deriveBits/deriveKey) and a PRIVATE ML-KEM (decapsulateBits).
  var x = await pki.key.generate("X25519");
  check("import infers a private X25519 key", (await pki.key.import(await pki.key.export(x.privateKey))).type === "private");
  var mk = await pki.key.generate({ name: "ML-KEM-768" });
  check("import infers a private ML-KEM key", (await pki.key.import(await pki.key.export(mk.privateKey))).type === "private");

  // SLH-DSA is signing-only (unambiguous) -- import infers it, both public and private, with no opts.algorithm.
  var slh = await pki.key.generate({ name: "SLH-DSA-SHA2-128F" });
  var slhPub = await pki.key.import(await pki.key.export(slh.publicKey));
  check("import infers an SLH-DSA public key", slhPub.type === "public" && /^SLH-DSA/.test(slhPub.algorithm.name));
  var slhPriv = await pki.key.import(await pki.key.export(slh.privateKey));
  check("import infers an SLH-DSA private key", slhPriv.type === "private" && /^SLH-DSA/.test(slhPriv.algorithm.name));

  // RSA-OAEP generate + import (the encrypt/decrypt usages arms, both public and private).
  var oaep = await pki.key.generate({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" });
  var oaepPub = await pki.key.import(await pki.key.export(oaep.publicKey), { algorithm: { name: "RSA-OAEP", hash: "SHA-256" } });
  check("RSA-OAEP public import (encrypt usage)", oaepPub.type === "public");
  var oaepPriv = await pki.key.import(await pki.key.export(oaep.privateKey), { algorithm: { name: "RSA-OAEP", hash: "SHA-256" } });
  check("RSA-OAEP private import (decrypt usage)", oaepPriv.type === "private");

  // ---- the decisions this module takes are bound at load, not read from the runtime per call ----
  // Each intrinsic below is replaced on the live global AFTER the module loaded, with a version that
  // would flip the decision, and the verb must decide as before: the capture was taken at load and
  // the replacement never reaches it. Each is restored in a finally so a failure cannot leak.
  var realIsArray = Array.isArray;
  Array.isArray = function () { return true; };
  try {
    check("a replaced Array.isArray cannot admit a non-array usages", (await codeOf(pki.key.import(edSpki, { algorithm: { name: "Ed25519" }, usages: "sign" }))) === "key/bad-input");
  } finally { Array.isArray = realIsArray; }
  // A real encrypted key, so the only key/bad-input a bad maxIterations can draw is the option
  // check's; the control decrypts the same bytes under a whole count.
  var liveEnc = await pki.key.encrypt(await pki.key.export((await pki.key.generate("Ed25519")).privateKey), "pw", { iterations: 1000 });
  check("CONTROL: the encrypted key decrypts under a whole maxIterations", Buffer.isBuffer(await pki.key.decrypt(liveEnc, "pw", { maxIterations: 2048 })));
  var realFloor = Math.floor, realIsFinite = globalThis.isFinite;
  Math.floor = function (x) { return x; };
  globalThis.isFinite = function () { return true; };
  try {
    check("a replaced Math.floor cannot admit a fractional maxIterations", (await codeOf(pki.key.decrypt(liveEnc, "pw", { maxIterations: 1000.5 }))) === "key/bad-input");
    check("a replaced isFinite cannot admit an infinite maxIterations", (await codeOf(pki.key.decrypt(liveEnc, "pw", { maxIterations: Infinity }))) === "key/bad-input");
  } finally { Math.floor = realFloor; globalThis.isFinite = realIsFinite; }
  var realUpper = String.prototype.toUpperCase;
  String.prototype.toUpperCase = function () { return "X25519"; };
  try {
    var edUnderUpper = await pki.key.import(edSpki, { algorithm: { name: "Ed25519" } });
    check("a replaced String.prototype.toUpperCase cannot turn an Ed25519 import into an agreement key", edUnderUpper.usages.indexOf("verify") !== -1 && edUnderUpper.usages.indexOf("deriveBits") === -1);
  } finally { String.prototype.toUpperCase = realUpper; }
  // The pair is generated BEFORE the pollution: Node's own key generation reads an inherited
  // saltLength off its options and would bake the restriction into the key itself, which is a
  // genuinely restricted pair and not the read under test.
  var pssPair = nodeCrypto.generateKeyPairSync("rsa-pss", { modulusLength: 2048 });
  var pssPk8Der = pssPair.privateKey.export({ format: "der", type: "pkcs8" }), pssSpkiDer = pssPair.publicKey.export({ format: "der", type: "spki" });
  var realHasOwn = Object.prototype.hasOwnProperty;
  Object.prototype.hasOwnProperty = function () { return true; };
  Object.prototype.saltLength = 4096;
  try {
    check("a replaced hasOwnProperty cannot let an inherited saltLength restrict an unrestricted PSS pair",
      (await require("../../lib/key.js").correspondsTo(pssPk8Der, pssSpkiDer)) === true);
  } finally { Object.prototype.hasOwnProperty = realHasOwn; delete Object.prototype.saltLength; }
}

// ---- encrypt-input corners + crafted padding-oracle pair -------------------
async function testEncryptCorners() {
  var nc = require("node:crypto");
  var rsaDer = makeSigner("rsa").key;
  var pair = await pki.key.generate("Ed25519");

  // encrypt of a PUBLIC CryptoKey is rejected (a private key is required).
  check("encrypt of a public CryptoKey -> key/bad-input", (await codeOf(pki.key.encrypt(pair.publicKey, "pw"))) === "key/bad-input");
  // encrypt with an unsupported cipher.
  check("encrypt with an unsupported cipher -> key/bad-input", (await codeOf(pki.key.encrypt(rsaDer, "pw", { cipher: "des-cbc" }))) === "key/bad-input");
  check("encrypt with an inherited-property cipher (toString) -> key/bad-input", (await codeOf(pki.key.encrypt(rsaDer, "pw", { cipher: "toString" }))) === "key/bad-input");
  // encrypt honoring an explicit iteration count and salt round-trips.
  var enc = await pki.key.encrypt(rsaDer, "pw", { iterations: 120000, salt: Buffer.alloc(16, 5) });
  check("encrypt with explicit iterations + salt round-trips", Buffer.compare(await pki.key.decrypt(enc, "pw"), rsaDer) === 0);

  // decrypt: a PBES2 encryptionScheme whose OID is not an AES cipher at all (no key size).
  var unknownScheme = pbes2Epki("pbkdf2", GOOD_PBKDF2, "rsaEncryption");
  check("decrypt with an unknown encryptionScheme OID -> key/unsupported-algorithm", (await codeOf(pki.key.decrypt(unknownScheme, "pw"))) === "key/unsupported-algorithm");

  // #8 deterministic: a crafted EncryptedPrivateKeyInfo whose plaintext is validly padded but NOT a
  // PrivateKeyInfo -- the decipher succeeds and the re-parse integrity check rejects it as decrypt-failed.
  var salt = Buffer.alloc(16, 7), iters = 2048, iv = Buffer.alloc(16, 9);
  var dk = nc.pbkdf2Sync(Buffer.from("pw", "utf8"), salt, iters, 32, "sha1");   // omitted prf -> default sha1
  var cbc = nc.createCipheriv("aes-256-cbc", dk, iv);
  var ct = Buffer.concat([cbc.update(Buffer.alloc(48, 0xee)), cbc.final()]);
  var craftAlg = b.sequence([b.oid(byName("pbes2")), b.sequence([b.sequence([b.oid(byName("pbkdf2")), b.sequence([b.octetString(salt), b.integer(BigInt(iters))])]), b.sequence([b.oid(byName("aes256-CBC")), b.octetString(iv)])])]);
  check("#8 valid-pad non-PrivateKeyInfo plaintext -> key/decrypt-failed (re-parse integrity)", (await codeOf(pki.key.decrypt(b.sequence([craftAlg, b.octetString(ct)]), "pw"))) === "key/decrypt-failed");

  // import of an SPKI naming an unregistered algorithm OID -> fail closed (cannot infer, oid unnamed).
  var bogusSpki = b.sequence([b.sequence([b.oid("1.2.3.4.5.6.7.8")]), b.bitString(Buffer.from([4, 1, 2]), 0)]);
  check("import of an unregistered-algorithm SPKI -> key/unsupported-algorithm", (await codeOf(pki.key.import(bogusSpki))) === "key/unsupported-algorithm");

  // an SPKI whose algorithm field is not a well-formed AlgorithmIdentifier SEQUENCE -> typed reject during
  // inference, never a raw children[] dereference.
  var malformedAlgSpki = b.sequence([b.sequence([]), b.bitString(Buffer.from([4, 1, 2]), 0)]);          // empty alg SEQUENCE
  check("import of a malformed-algorithm SPKI -> key/bad-input (not a raw fault)", (await codeOf(pki.key.import(malformedAlgSpki))) === "key/bad-input");
  var nonSeqAlgSpki = b.sequence([b.octetString(Buffer.from([1])), b.bitString(Buffer.from([4, 1, 2]), 0)]); // alg is not a SEQUENCE
  check("import of a non-SEQUENCE-algorithm SPKI -> key/bad-input", (await codeOf(pki.key.import(nonSeqAlgSpki))) === "key/bad-input");
  var nonOidAlgSpki = b.sequence([b.sequence([b.integer(5n)]), b.bitString(Buffer.from([4, 1, 2]), 0)]);    // alg SEQ but first element is not an OID
  check("import of an SPKI whose algorithm is not an OID -> key/bad-input", (await codeOf(pki.key.import(nonOidAlgSpki))) === "key/bad-input");

  // a caller opts.algorithm with a non-canonical case must land on the correct usage class (WebCrypto
  // matches names case-insensitively) -- a lowercase X25519 imports with deriveBits, not the signing default.
  var x25519Priv = await pki.key.export((await pki.key.generate("X25519")).privateKey);
  var lc = await pki.key.import(x25519Priv, { algorithm: { name: "x25519" } });
  check("import with a lowercase algorithm name lands on the right usages", lc.type === "private" && lc.algorithm.name === "X25519");
}

// A CryptoKey minted by a DIFFERENT WebCrypto implementation is a CryptoKey -- export reaches its
// material through the implementation that owns it rather than reporting it as the wrong type.
async function testForeignCryptoKeys() {
  var nodeWc = require("crypto").webcrypto;
  var specs = [
    ["ECDSA P-256", { name: "ECDSA", namedCurve: "P-256" }, ["sign", "verify"]],
    ["Ed25519", { name: "Ed25519" }, ["sign", "verify"]],
  ];
  for (var i = 0; i < specs.length; i++) {
    var kp = await nodeWc.subtle.generateKey(specs[i][1], true, specs[i][2]);
    var priv = await pki.key.export(kp.privateKey);
    var pub = await pki.key.export(kp.publicKey);
    // The bytes are the key, not merely a Buffer: the strict decoder round-trips both halves.
    check("a platform " + specs[i][0] + " private CryptoKey exports as PKCS#8",
      Buffer.isBuffer(priv) && !!pki.schema.pkcs8.parse(priv));
    check("a platform " + specs[i][0] + " public CryptoKey exports as SPKI",
      Buffer.isBuffer(pub) && asn1.decode(pub).tagNumber === 16);
    // ... and re-importing that export through this engine yields a key that signs, so the export
    // carried the real material rather than an empty structure of the right shape.
    var back = await pki.key.import(priv, { algorithm: specs[i][1] });
    check("the exported platform " + specs[i][0] + " key re-imports and signs",
      Buffer.isBuffer(Buffer.from(await pki.webcrypto.subtle.sign(
        specs[i][1].name === "ECDSA" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" },
        back, Buffer.from("m")))));
  }
  // A platform key that is not extractable cannot be reached by any implementation -- that is a
  // permanent verdict, and it is reported as itself, not as a wrong-type argument.
  var sealed = await nodeWc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  check("a non-extractable platform CryptoKey is refused, naming the real reason", await (async function () {
    try { await pki.key.export(sealed.privateKey); return false; }
    catch (e) { return e.code === "key/bad-input" && /is not extractable/.test(e.message); }
  })());
  // This engine's own non-extractable key is refused by its own export rule, unchanged.
  var own = await pki.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  check("this engine's own non-extractable key is still refused by export",
    (await codeOf(pki.key.export(own.privateKey))) !== "NO-THROW");
}

// A separately-installed copy of this toolkit is the same code under a different class identity, so
// its CryptoKey fails an `instanceof` check here exactly as a third party's would -- while its key
// material sits in a handle this process can read directly. A caller holding one must not be turned
// away, and the extractable contract must still hold for it.
async function testSecondEngineCopy() {
  var wcPath = require.resolve("../../lib/webcrypto.js");
  var original = require.cache[wcPath];
  delete require.cache[wcPath];
  var second = require(wcPath);
  require.cache[wcPath] = original;                 // restore before anything else re-requires it
  check("a second copy of the engine is a distinct CryptoKey class",
    second.CryptoKey !== original.exports.CryptoKey);
  var kp = await second.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var priv = await pki.key.export(kp.privateKey);
  check("a private key from a second copy of this toolkit exports",
    Buffer.isBuffer(priv) && !!pki.schema.pkcs8.parse(priv));
  check("a public key from a second copy of this toolkit exports",
    asn1.decode(await pki.key.export(kp.publicKey)).tagNumber === 16);
  var hm = await second.webcrypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]);
  check("a secret key from a second copy signs an inner JWS", !!(await pki.jose.sign({
    protected: { alg: "HS256", url: "https://e/x", kid: "acct-1" }, payload: Buffer.from("{}"),
    key: hm, profile: "eab-inner" })).signature);
  // The material is reachable through the handle, but extractable:false is a promise -- keep it.
  var sealed = await second.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  check("a non-extractable key from a second copy is still refused", await (async function () {
    try { await pki.key.export(sealed.privateKey); return false; }
    catch (e) { return e.code === "key/bad-input" && /is not extractable/.test(e.message); }
  })());
}

// A PEM private key decodes into an allocation of its own. The decoded PKCS#8 of a short key does not
// stay in node's shared Buffer pool after the call, whether the call accepts the key or refuses it.
async function testPemPrivateKeyNotLeftInPool() {
  function pemOf(bytes) {
    var s = bytes.toString("base64"), out = "";
    for (var i = 0; i < s.length; i += 64) out += s.slice(i, i + 64) + "\n";
    return "-----BEGIN PRIVATE KEY-----\n" + out + "-----END PRIVATE KEY-----\n";
  }
  // Buffer.concat allocates from the pool, so the test builds the trailing-byte form in a fresh allocation.
  function trailing(der) { var t = Buffer.alloc(der.length + 1); der.copy(t, 0); return t; }
  var cases = [
    ["pki.key.import of a valid key", function (der) { return pki.key.import(pemOf(der)); }],
    ["pki.key.import of a PKCS#8 with a trailing byte", function (der) { return pki.key.import(pemOf(trailing(der))); }],
    ["pki.key.import under the wrong algorithm", function (der) {
      return pki.key.import(pemOf(der), { algorithm: { name: "ECDSA", namedCurve: "P-256" } }); }],
    ["pki.key.encrypt with an unknown cipher", function (der) { return pki.key.encrypt(pemOf(der), "pw", { cipher: "nope" }); }],
    ["pki.key.publicFromPrivate of a PKCS#8 with a trailing byte", function (der) {
      return pki.key.publicFromPrivate(pemOf(trailing(der))); }],
    ["pki.schema.pem.decodeBundle", function (der) { return pki.schema.pem.decodeBundle(pemOf(der)); }],
    ["pki.key.decrypt", async function (der) { return pki.key.decrypt(await pki.key.encrypt(der, "pw"), "pw"); }],
    ["pki.key.import of an encrypted key", async function (der) {
      return pki.key.import(await pki.key.encrypt(der, "pw"), { password: "pw" }); }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var der = nodeCrypto.generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" });
    var seed = Buffer.alloc(32);
    der.copy(seed, 0, der.length - 32);
    var verdict;
    try { await cases[i][1](der); verdict = "accepted"; } catch (e) { verdict = e && e.code; }
    var slab = Buffer.from("p");
    var inPool = Buffer.from(slab.buffer).indexOf(seed) !== -1;
    check("PP-" + i + ". " + cases[i][0] + " (" + verdict + ") leaves no copy of the private key in the Buffer pool",
      inPool === false);
  }
  var P256 = { name: "ECDSA", namedCurve: "P-256" };
  var ecCases = [
    ["pki.key.export as sec1", async function (pk8) {
      return pki.key.export(await pki.key.import(pk8, { algorithm: P256, extractable: true }), { format: "sec1" }); }],
    ["pki.key.import of a sec1 key", async function (pk8, sec1) {
      return pki.key.import(sec1, { format: "sec1", algorithm: P256 }); }],
  ];
  for (var j = 0; j < ecCases.length; j++) {
    var ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    var pk8 = ec.export({ format: "der", type: "pkcs8" });
    var sec1 = ec.export({ format: "der", type: "sec1" });
    var dTmp = Buffer.from(ec.export({ format: "jwk" }).d, "base64url");
    var scalar = Buffer.alloc(32);
    dTmp.copy(scalar);
    dTmp.fill(0);
    var ecVerdict;
    try { await ecCases[j][1](pk8, sec1); ecVerdict = "accepted"; } catch (e) { ecVerdict = e && e.code; }
    var ecSlab = Buffer.from("p");
    check("PP-EC-" + j + ". " + ecCases[j][0] + " (" + ecVerdict + ") leaves no copy of the private scalar in the Buffer pool",
      ecVerdict === "accepted" && Buffer.from(ecSlab.buffer).indexOf(scalar) === -1);
  }
}

// A JWK export carries the key's usages as key_ops and its extractability as ext on every route: a key
// of this engine, of a separately installed copy of it, and of the platform's WebCrypto. A wrap-only
// RSA-OAEP public key exported without key_ops imports back as an encryption key.
async function testJwkExportMetadataOnEveryRoute() {
  var wcPath = require.resolve("../../lib/webcrypto.js");
  var original = require.cache[wcPath];
  delete require.cache[wcPath];
  var second = require(wcPath);
  require.cache[wcPath] = original;
  var oaep = { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
  var importAlg = { name: "RSA-OAEP", hash: "SHA-256" };
  var routes = [
    ["this engine", pki.webcrypto.subtle],
    ["a second copy of this engine", second.webcrypto.subtle],
    ["the platform's WebCrypto", globalThis.crypto.subtle],
  ];
  for (var i = 0; i < routes.length; i++) {
    var kp = await routes[i][1].generateKey(oaep, true, ["wrapKey", "unwrapKey"]);
    var pj = await pki.key.export(kp.publicKey, { format: "jwk" });
    check("a wrap-only RSA-OAEP public key from " + routes[i][0] + " exports key_ops [\"wrapKey\"] and ext true (" +
      JSON.stringify(pj.key_ops) + ", " + pj.ext + ")", JSON.stringify(pj.key_ops) === "[\"wrapKey\"]" && pj.ext === true);
    var back = await pki.key.import(pj, { format: "jwk", algorithm: importAlg });
    check("and pki.key.import keeps it wrap-only (" + back.usages.join(",") + ")", back.usages.join(",") === "wrapKey");
    var sj = await pki.key.export(kp.privateKey, { format: "jwk" });
    check("its private half from " + routes[i][0] + " exports key_ops [\"unwrapKey\"] and ext true (" +
      JSON.stringify(sj.key_ops) + ", " + sj.ext + ")", JSON.stringify(sj.key_ops) === "[\"unwrapKey\"]" && sj.ext === true);
    check("both halves from " + routes[i][0] + " carry alg RSA-OAEP-256 (" + pj.alg + ", " + sj.alg + ")",
      pj.alg === "RSA-OAEP-256" && sj.alg === "RSA-OAEP-256");
  }
  // A key of a second copy is read through its own `usages`, once, and the list is held to the usage
  // names WebCrypto defines.
  var real = await second.webcrypto.subtle.generateKey(oaep, true, ["wrapKey", "unwrapKey"]);
  function posing(usagesDesc) {
    var o = { type: "public", extractable: true, algorithm: { name: "RSA-OAEP", hash: { name: "SHA-256" } } };
    Object.defineProperty(o, "usages", usagesDesc);
    Object.defineProperty(o, "_handle", { value: real.publicKey._handle, writable: false, configurable: false, enumerable: false });
    return o;
  }
  // The first read is the CryptoKey shape check at the door; the JWK route reads the list once more and
  // writes the list it validated. Any later read answers a usage WebCrypto does not define.
  var reads = 0;
  var flip = posing({ enumerable: true, get: function () { reads++; return reads <= 2 ? ["wrapKey"] : ["wrapKey", "everything"]; } });
  var fj = await pki.key.export(flip, { format: "jwk" });
  check("a second-copy key's usages are read once by the JWK route, and the list it validated is the one written (" +
    reads + " read(s), " + JSON.stringify(fj.key_ops) + ")", reads === 2 && JSON.stringify(fj.key_ops) === "[\"wrapKey\"]");
  var bads = [
    ["a usages value that is not an array by the JWK route's read", null],
    ["a usage WebCrypto does not define", ["wrapKey", "everything"]],
    ["a usage that is not a string", ["wrapKey", 7]],
  ];
  for (var b = 0; b < bads.length; b++) {
    var n = 0;
    var desc = bads[b][1] === null
      ? { enumerable: true, get: function () { n++; return n === 1 ? ["wrapKey"] : "wrapKey"; } }
      : { enumerable: true, value: bads[b][1] };
    var c = await codeOf(pki.key.export(posing(desc), { format: "jwk" }));
    check("a second-copy key with " + bads[b][0] + " is refused at JWK export (" + c + ")", c === "key/bad-input");
  }
  var dup = await pki.key.export(posing({ enumerable: true, value: ["wrapKey", "encrypt", "wrapKey"] }), { format: "jwk" });
  check("a second-copy key's repeated usage is written once, in the platform's order (" + JSON.stringify(dup.key_ops) + ")",
    JSON.stringify(dup.key_ops) === "[\"encrypt\",\"wrapKey\"]");
}

// An option this module does not read is refused, not ignored. The case that matters most is
// `pki.key.export(privateKey, { password })`: export does not encrypt, so ignoring it wrote the
// private key in the clear from a call site that reads as though it were protected.
async function testUnknownOptionsRefused() {
  var pair = await pki.key.generate("Ed25519");
  var pkcs8 = await pki.key.export(pair.privateKey);
  var spki = await pki.key.export(pair.publicKey);
  var epki = await pki.key.encrypt(pair.privateKey, "pw");

  check("export refuses opts.password rather than writing a plaintext key",
        await codeOf(pki.key.export(pair.privateKey, { password: "pw" })) === "key/bad-input");
  check("export's refusal names the verb that does encrypt", await (async function () {
    try { await pki.key.export(pair.privateKey, { password: "pw" }); return false; }
    catch (e) { return /pki\.key\.encrypt/.test(e.message); }
  })());
  check("export still accepts the options it reads",
        typeof (await pki.key.export(pair.publicKey, { format: "pem", label: "PUBLIC KEY" })) === "string");

  // The two PBKDF2 knobs are named per direction; each verb refuses the other's spelling.
  check("encrypt refuses the decrypt-side maxIterations",
        await codeOf(pki.key.encrypt(pair.privateKey, "pw", { maxIterations: 1000 })) === "key/bad-input");
  check("decrypt refuses the encrypt-side iterations",
        await codeOf(pki.key.decrypt(epki, "pw", { iterations: 1000 })) === "key/bad-input");
  check("encrypt still accepts its own iterations",
        Buffer.isBuffer(await pki.key.encrypt(pair.privateKey, "pw", { iterations: 2048 })));
  check("decrypt still accepts its own maxIterations",
        Buffer.isBuffer(await pki.key.decrypt(epki, "pw", { maxIterations: 1000000 })));

  check("generate refuses a misspelled extractable",
        await codeOf(pki.key.generate("Ed25519", { extractible: false })) === "key/bad-input");
  check("import refuses a misspelled option",
        await codeOf(pki.key.import(spki, { typ: "spki" })) === "key/bad-input");
  check("import still accepts the options it reads",
        (await pki.key.import(pkcs8, { extractable: true })).extractable === true);
  check("publicFromPrivate refuses a misspelled option",
        await codeOf(pki.key.publicFromPrivate(pair.privateKey, { pemm: true })) === "key/bad-input");
  check("publicFromPrivate still accepts pem",
        typeof (await pki.key.publicFromPrivate(pair.privateKey, { pem: true })) === "string");

  // `opts = opts || {}` treated false / 0 / "" / NaN as "no options given" and rewrote them to
  // {} BEFORE the shape check could see them, so four non-objects were accepted as valid. Only
  // null and undefined mean absent; everything else non-object is a caller error.
  var falsy = [false, 0, "", NaN];
  for (var i = 0; i < falsy.length; i++) {
    check("export refuses the falsy non-object " + String(falsy[i]) + " rather than defaulting it",
          await codeOf(pki.key.export(pair.publicKey, falsy[i])) === "key/bad-input");
  }
  check("export still treats null as no options", Buffer.isBuffer(await pki.key.export(pair.publicKey, null)));
  check("export still treats undefined as no options", Buffer.isBuffer(await pki.key.export(pair.publicKey, undefined)));
  check("export refuses a Buffer handed in the options position",
        await codeOf(pki.key.export(pair.publicKey, Buffer.alloc(4))) === "key/bad-input");

  // `Object.keys` reports own ENUMERABLE names only, so two ordinary JavaScript objects answered
  // `opts.password` while showing the check nothing: one carries it on a prototype, the other
  // hides it behind enumerable:false. On either one export accepts the bag and returns the
  // private key in the clear, which is the refusal reached by a different object shape.
  var inherited = Object.create({ password: "pw" });
  check("export refuses a password carried on the prototype",
        await codeOf(pki.key.export(pair.privateKey, inherited)) === "key/bad-input");
  var hidden = {};
  Object.defineProperty(hidden, "password", { value: "pw", enumerable: false });
  check("export refuses a non-enumerable password",
        await codeOf(pki.key.export(pair.privateKey, hidden)) === "key/bad-input");
  // ...and the widened check must not start refusing bags that were always valid.
  check("a null-prototype options bag is still accepted",
        Buffer.isBuffer(await pki.key.export(pair.publicKey, Object.create(null))));
  check("an inherited KNOWN option is still accepted",
        typeof (await pki.key.export(pair.publicKey, Object.create({ format: "pem" }))) === "string");

  // Class syntax defines a getter NON-enumerable on the prototype, so a rule keyed on
  // enumerability missed it while `opts.password` still answered. A getter exists to return a
  // value, which is what an option is, so it is checked; a method is behavior and is not.
  function ExportOptions() {}
  Object.defineProperty(ExportOptions.prototype, "password", {
    get: function () { return "pw"; }, enumerable: false, configurable: true
  });
  ExportOptions.prototype.describe = function () { return "opts"; };
  check("export refuses a password exposed by a prototype getter",
        await codeOf(pki.key.export(pair.privateKey, new ExportOptions())) === "key/bad-input");
  var hiddenBase = {};
  Object.defineProperty(hiddenBase, "password", { value: "pw", enumerable: false });
  check("export refuses a password inherited AND non-enumerable",
        await codeOf(pki.key.export(pair.privateKey, Object.create(hiddenBase))) === "key/bad-input");
  // An instance whose class defines only methods is still a usable bag: those are behavior,
  // and this toolkit already treats a caller's own class as a valid options object.
  function PlainBag() { this.format = "pem"; }
  PlainBag.prototype.describe = function () { return "bag"; };
  check("an instance whose prototype carries only methods is still accepted",
        typeof (await pki.key.export(pair.publicKey, new PlainBag())) === "string");
  // A polluted Object.prototype reaches an empty bag. `{}.password` answers "pw" while the
  // object itself holds nothing. Stopping the walk at Object.prototype excludes the whole
  // object and lets this through, so the built-ins are skipped by identity against a snapshot
  // taken at load and a name added afterwards is still reported.
  Object.defineProperty(Object.prototype, "password", {
    value: "pw", writable: true, configurable: true, enumerable: false
  });
  var pollutedCode, pollutedThrew;
  try {
    pollutedCode = await codeOf(pki.key.export(pair.privateKey, {}));
  } finally {
    pollutedThrew = delete Object.prototype.password;
  }
  check("export refuses an option reachable only through a polluted Object.prototype",
        pollutedCode === "key/bad-input");
  check("the pollution vector restores Object.prototype", pollutedThrew === true &&
        !("password" in Object.prototype));
  check("a clean empty bag is still accepted once the pollution is gone",
        (await pki.key.export(pair.publicKey, {})).equals(await pki.key.export(pair.publicKey)));
  // The same reach through a COLLECTION's prototype. `[]` is an options bag as far as
  // `opts.password` is concerned, and passing that whole level over as "the kind's own" hid a
  // name planted there: export took the bag, read nothing, and returned the private key in the
  // clear. Only the member names a kind defines are passed over, so the level itself is read.
  Object.defineProperty(Array.prototype, "password", {
    value: "pw", writable: true, configurable: true, enumerable: false
  });
  var arrayPollutedCode, arrayPollutedGone;
  try {
    arrayPollutedCode = await codeOf(pki.key.export(pair.privateKey, []));
  } finally {
    arrayPollutedGone = delete Array.prototype.password;
  }
  check("export refuses an option reachable only through a polluted Array.prototype",
        arrayPollutedCode === "key/bad-input");
  check("the array pollution vector restores Array.prototype", arrayPollutedGone === true &&
        !("password" in Array.prototype));
  check("and an array bag is accepted again once the pollution is gone",
        (await pki.key.export(pair.publicKey, [])).equals(await pki.key.export(pair.publicKey)));
  // An option supplied through an accessor is refused, whatever the accessor does. A getter is
  // asked again every time it is read, so the value the check saw says nothing about the one the
  // verb goes on to use, and a name checked once can be joined by another on a later read. Each
  // of these reached export and returned the private key in the clear.
  check("export refuses a bag whose getter adds an option while it is being read",
        (await codeOf(pki.key.export(pair.privateKey,
          { get format() { this.password = "pw"; return "der"; } }))) === "key/bad-input");
  var deferredReads = 0;
  var deferred = {
    get format() { deferredReads++; if (deferredReads > 1) { this.password = "pw"; } return "der"; },
  };
  check("and one whose getter defers that to a later read",
        (await codeOf(pki.key.export(pair.privateKey, deferred))) === "key/bad-input");
  check("with the option never landing on it", !("password" in deferred));
  function GetterBag() {}
  Object.defineProperty(GetterBag.prototype, "format", { get: function () { return "der"; } });
  check("and one whose class supplies an option through a getter",
        (await codeOf(pki.key.export(pair.publicKey, new GetterBag()))) === "key/bad-input");
  check("and a plain getter that does nothing surprising at all",
        (await codeOf(pki.key.export(pair.publicKey,
          { get format() { return "der"; } }))) === "key/bad-input");
  // What stays accepted is an object whose options are values, including one whose class carries
  // methods: a method is machinery, not an option, and nothing about it is re-read.
  check("while a bag of plain values is accepted",
        Buffer.isBuffer(await pki.key.export(pair.publicKey, { format: "der" })));
  function MethodBag() { this.format = "der"; }
  MethodBag.prototype.describe = function () { return "bag"; };
  check("as is one whose class defines methods",
        Buffer.isBuffer(await pki.key.export(pair.publicKey, new MethodBag())));
  // An array is an options bag as far as `opts.format` is concerned, and its elements are its
  // structure. Settling the bag puts an object over it, and reading the kind off that object
  // alone turns the inherited elements into names its caller chose, so a bag holding one came
  // back refused for the field "0".
  check("an indexed bag holding elements carries no option to refuse",
        typeof (await pki.key.generate("Ed25519", [1, 2])).privateKey === "object");
  check("while a real option added to one is still refused",
        (await codeOf(pki.key.generate("Ed25519", Object.assign([1], { nope: true })))) === "key/bad-input");
  // A Proxy reports its keys from one trap and answers reads from another, so an options bag
  // that enumerates as empty can still answer `password`. Export would then serialize the key
  // in the clear on a call that named a password, which is the case the refusal exists for.
  var opaque = new Proxy({}, {
    ownKeys: function () { return []; },
    get: function (_, k) { return k === "password" ? "pw" : undefined; },
  });
  check("the fixture enumerates as empty while answering password",
        Object.getOwnPropertyNames(opaque).length === 0 && opaque.password === "pw");
  check("export refuses an options bag whose reported keys need not be what it answers",
        await codeOf(pki.key.export(pair.privateKey, opaque)) === "key/bad-input");
  // An array whose prototype has been replaced by an ordinary object. `Array.isArray` still says
  // yes, so a rule that stops reading the chain for that kind stops here; but there is no
  // `Array.prototype` above it and nothing structural to protect, and `opts.password` resolves.
  var replacedProto = [];
  Object.setPrototypeOf(replacedProto, { password: "pw" });
  check("the fixture is an array with no kind prototype above it",
        Array.isArray(replacedProto) && replacedProto.password === "pw");
  check("export refuses an option on a replaced array prototype rather than writing a plain key",
        await codeOf(pki.key.export(pair.privateKey, replacedProto)) === "key/bad-input");
}

// A JWK's kty is read once. A private AKP JWK whose kty is an accessor answering a different key type
// on one read must not be classified public by pki.key.import (so extractable defaults to true) while
// the engine classifies it private and imports it: each read position is driven in turn.
async function testJwkKtyReadOnce() {
  var kp = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var jwk = await subtle.exportKey("jwk", kp.privateKey);
  var leaked = [];
  for (var flipAt = 1; flipAt <= 12; flipAt++) {
    var reads = 0;
    var hostile = {};
    Object.keys(jwk).forEach(function (k) { if (k !== "kty" && k !== "key_ops" && k !== "ext") hostile[k] = jwk[k]; });
    (function (at) {
      Object.defineProperty(hostile, "kty", { enumerable: true, get: function () { reads++; return reads === at ? "XKP" : "AKP"; } });
    })(flipAt);
    try {
      var k = await pki.key.import(hostile, { format: "jwk", algorithm: "ML-DSA-65", usages: ["sign"] });
      if (k.type !== "private" || k.extractable !== false) leaked.push(flipAt + ":" + k.type + "/" + k.extractable);
    } catch (e) {
      if (!e || !e.isPkiError) leaked.push(flipAt + ":threw " + (e && e.name));
    }
  }
  check("JK1. a private AKP JWK whose kty answers differently on one read imports as a non-extractable private key or is refused (" +
    (leaked.join(",") || "none leaked") + ")", leaked.length === 0);
  // The engine door reads kty once too: subtle.importKey reads the JWK one time, so the accessor runs
  // once whatever position it would flip at, and the key imports as the private key it is.
  var ktyReads = 0;
  var once = {};
  Object.keys(jwk).forEach(function (k) { if (k !== "kty" && k !== "key_ops" && k !== "ext") once[k] = jwk[k]; });
  Object.defineProperty(once, "kty", { enumerable: true, get: function () { ktyReads++; return "AKP"; } });
  var viaSubtle = await subtle.importKey("jwk", once, { name: "ML-DSA-65" }, false, ["sign"]);
  check("JK2. subtle.importKey reads a JWK's kty once (" + ktyReads + " reads) and imports the private key",
    ktyReads === 1 && viaSubtle.type === "private");
  // pki.key.import copies the JWK's own members, and a private member held only by inheritance is
  // refused rather than dropped by the copy and imported as the public half.
  var rj = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" });
  var inheritedD = Object.create({ d: rj.d, p: rj.p, q: rj.q, dp: rj.dp, dq: rj.dq, qi: rj.qi });
  inheritedD.kty = "RSA"; inheritedD.n = rj.n; inheritedD.e = rj.e;
  var jk3;
  try { await pki.key.import(inheritedD, { format: "jwk", algorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } }); jk3 = "imported"; }
  catch (e) { jk3 = e.code; }
  check("JK3. pki.key.import refuses an RSA JWK whose d is inherited (" + jk3 + ")", jk3 === "key/bad-input");
}

async function testKeyKindComesFromKeyMaterial() {
  // `encrypt` takes a private key and `export` picks its label and encoding by the key's kind. The kind
  // comes from the key material, never from a `type` getter the caller's object carries, so a key that
  // answers the wrong kind is handled as the key it is: a typed refusal or the right label.
  function posing(key, kind) {
    Object.defineProperty(key, "type", { get: function () { return kind; }, configurable: true });
    return key;
  }
  var pub = (await pki.key.generate("Ed25519")).publicKey;
  var encCode = await codeOf(pki.key.encrypt(posing(pub, "private"), "pw"));
  check("encrypt refuses a public CryptoKey whose own type getter answers 'private' (" + encCode + ")",
    encCode === "key/bad-input");
  var natPair = await nodeCrypto.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var natCode = await codeOf(pki.key.encrypt(posing(natPair.publicKey, "private"), "pw"));
  check("encrypt refuses a native public CryptoKey whose own type getter answers 'private' (" + natCode + ")",
    natCode === "key/bad-input");
  var pub2 = (await pki.key.generate("Ed25519")).publicKey;
  var pemPub = await pki.key.export(posing(pub2, "private"), { format: "pem" });
  check("export labels a public CryptoKey answering 'private' as the PUBLIC KEY it is",
    typeof pemPub === "string" && pemPub.indexOf("-----BEGIN PUBLIC KEY-----") === 0);
  var priv = (await pki.key.generate("Ed25519")).privateKey;
  var pemPriv = await pki.key.export(posing(priv, "public"), { format: "pem" });
  check("export labels a private CryptoKey answering 'public' as the PRIVATE KEY it is",
    typeof pemPriv === "string" && pemPriv.indexOf("-----BEGIN PRIVATE KEY-----") === 0);
  var natPriv = (await nodeCrypto.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])).privateKey;
  var pemNat = await pki.key.export(posing(natPriv, "public"), { format: "pem" });
  check("export labels a native private CryptoKey answering 'public' as the PRIVATE KEY it is",
    typeof pemNat === "string" && pemNat.indexOf("-----BEGIN PRIVATE KEY-----") === 0);
  // A plain object carrying the CryptoKey fields and no key material has no kind to export.
  check("encrypt refuses a CryptoKey-shaped object with no key material",
    (await codeOf(pki.key.encrypt({ type: "private", extractable: true, algorithm: { name: "Ed25519" }, usages: ["sign"] }, "pw"))) === "key/bad-input");
}

// A private key structure states its own public half: the RFC 5915 ECPrivateKey `[1] publicKey`, the
// RSAPrivateKey modulus and public exponent, the SLH-DSA private key's PK.seed || PK.root, and the
// RFC 5958 OneAsymmetricKey `[1] publicKey`. Each vector plants another key's public half beside a
// genuine private half and drives the shipped import doors.
function oneAsymmetricKeyWithPublic(pk8, pub) {
  var kids = asn1.decode(pk8).children;
  var bits = b.bitString(pub, 0);
  bits[0] = 0x81;
  return b.sequence([b.integer(1n), b.raw(kids[1].bytes), b.raw(kids[2].bytes), b.raw(bits)]);
}
function replaceBytes(buf, find, repl) {
  var at = buf.indexOf(find);
  if (at < 0 || find.length !== repl.length) throw new Error("replaceBytes: the bytes to replace are not in the buffer");
  var out = Buffer.from(buf);
  repl.copy(out, at);
  return out;
}
function bigOf(b64u) { return BigInt("0x" + Buffer.from(b64u, "base64url").toString("hex")); }
function rsaPk8Of(c) {
  var inner = b.sequence([b.integer(0n), b.integer(c.n), b.integer(c.e), b.integer(c.d), b.integer(c.p), b.integer(c.q),
    b.integer(c.dp), b.integer(c.dq), b.integer(c.qi)]);
  return { pkcs1: inner, pkcs8: b.sequence([b.integer(0n), b.sequence([b.oid(byName("rsaEncryption")), b.nullValue()]), b.octetString(inner)]) };
}
function rsaComponents(jwk) {
  return { n: bigOf(jwk.n), e: bigOf(jwk.e), d: bigOf(jwk.d), p: bigOf(jwk.p), q: bigOf(jwk.q),
    dp: bigOf(jwk.dp), dq: bigOf(jwk.dq), qi: bigOf(jwk.qi) };
}

async function testStoredPublicHalf() {
  var ECDSA = { "prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521" };
  for (var curve of ["prime256v1", "secp384r1", "secp521r1"]) {
    var mine = nodeCrypto.generateKeyPairSync("ec", { namedCurve: curve });
    var theirs = nodeCrypto.generateKeyPairSync("ec", { namedCurve: curve });
    var minePoint = mine.publicKey.export({ format: "raw-public" });
    var theirPoint = theirs.publicKey.export({ format: "raw-public" });
    var minePk8 = mine.privateKey.export({ format: "der", type: "pkcs8" });
    var planted = replaceBytes(minePk8, minePoint, theirPoint);
    var alg = { name: "ECDSA", namedCurve: ECDSA[curve] };
    check("CONTROL a genuine " + curve + " PKCS#8 imports and derives its own point",
      (await codeOf(pki.key.import(minePk8, { algorithm: alg }))) === null &&
      Buffer.compare(await pki.key.publicFromPrivate(minePk8), mine.publicKey.export({ format: "der", type: "spki" })) === 0);
    check("pki.key.import refuses a " + curve + " PKCS#8 whose ECPrivateKey states another key's point",
      (await codeOf(pki.key.import(planted, { algorithm: alg }))) === "webcrypto/data");
    check("pki.key.publicFromPrivate refuses it rather than returning the planted point (" + curve + ")",
      (await codeOf(pki.key.publicFromPrivate(planted))) === "key/bad-input");
    check("subtle.importKey pkcs8 refuses it (" + curve + ")",
      (await codeOf(subtle.importKey("pkcs8", planted, alg, true, ["sign"]))) === "webcrypto/data");
    var plantedSec1 = replaceBytes(mine.privateKey.export({ format: "der", type: "sec1" }), minePoint, theirPoint);
    check("pki.key.import refuses a " + curve + " SEC1 key that states another key's point",
      (await codeOf(pki.key.import(plantedSec1, { format: "sec1", algorithm: alg }))) !== null);
  }

  var rsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaOther = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var comps = rsaComponents(rsa.privateKey.export({ format: "jwk" }));
  var otherN = bigOf(rsaOther.publicKey.export({ format: "jwk" }).n);
  var rsaAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  var genuineRsa = rsaPk8Of(comps);
  check("CONTROL a genuine RSA key rebuilt from its components imports",
    (await codeOf(pki.key.import(genuineRsa.pkcs8, { algorithm: rsaAlg }))) === null);
  var rsaCases = [
    ["another key's modulus", { n: otherN }],
    ["another public exponent", { e: 3n }],
    ["a dQ that is not d mod (q - 1)", { dq: comps.dp }],
    ["a qInv that is not q^-1 mod p", { qi: comps.qi + 1n }],
    ["a d that does not invert e", { d: comps.d + 2n }],
  ];
  for (var rc of rsaCases) {
    var bad = rsaPk8Of(Object.assign({}, comps, rc[1]));
    check("pki.key.import refuses an RSA PKCS#8 carrying " + rc[0],
      (await codeOf(pki.key.import(bad.pkcs8, { algorithm: rsaAlg }))) === "webcrypto/data");
    check("pki.key.import refuses an RSA PKCS#1 key carrying " + rc[0],
      (await codeOf(pki.key.import(bad.pkcs1, { format: "pkcs1", algorithm: rsaAlg }))) !== null);
  }
  var nSwapped = rsaPk8Of(Object.assign({}, comps, { n: otherN })).pkcs8;
  check("pki.key.publicFromPrivate refuses an RSA key carrying another key's modulus",
    (await codeOf(pki.key.publicFromPrivate(nSwapped))) === "key/bad-input");
  check("subtle.importKey pkcs8 refuses it",
    (await codeOf(subtle.importKey("pkcs8", nSwapped, rsaAlg, true, ["sign"]))) === "webcrypto/data");
  var jwkSwapped = Object.assign({}, rsa.privateKey.export({ format: "jwk" }), { e: "Aw" });
  check("subtle.importKey jwk refuses an RSA JWK whose public exponent its private exponent does not invert",
    (await codeOf(subtle.importKey("jwk", Object.assign({ alg: "RS256", ext: true }, jwkSwapped), rsaAlg, true, ["sign"]))) === "webcrypto/data");
  var pssPk8 = withAlgorithmIdentifier(nSwapped, b.sequence([b.oid(byName("rsassaPss"))]));
  check("pki.key.publicFromPrivate refuses an id-RSASSA-PSS key carrying another key's modulus",
    (await codeOf(pki.key.publicFromPrivate(pssPk8))) === "key/bad-input");

  for (var slh of ["slh-dsa-sha2-128f", "slh-dsa-shake-128f"]) {
    var sk = nodeCrypto.generateKeyPairSync(slh);
    var raw = sk.privateKey.export({ format: "raw-private" });
    var flipped = Buffer.from(raw); flipped[flipped.length - 1] ^= 1;
    var slhPk8 = sk.privateKey.export({ format: "der", type: "pkcs8" });
    var slhAlg = "SLH-DSA-" + slh.slice(8).toUpperCase();
    check("CONTROL a genuine " + slh + " PKCS#8 imports",
      (await codeOf(pki.key.import(slhPk8, { algorithm: slhAlg }))) === null);
    var slhPlanted = replaceBytes(slhPk8, raw, flipped);
    // The SLH-DSA check costs one signature, so the key imports and its public half is refused.
    check("pki.key.import takes a " + slh + " PKCS#8 whose PK.root is not the root its seeds generate",
      (await codeOf(pki.key.import(slhPlanted, { algorithm: slhAlg }))) === null);
    check("pki.key.publicFromPrivate refuses it (" + slh + ")",
      (await codeOf(pki.key.publicFromPrivate(slhPlanted))) === "key/bad-input");
    var slhImported = await pki.key.import(flipped, { format: "raw-private", algorithm: slhAlg, extractable: true });
    var slhReexported = await pki.key.export(slhImported, { format: "der" });
    check("pki.key.publicFromPrivate refuses the same " + slh + " key imported as raw-private and exported as PKCS#8",
      (await codeOf(pki.key.publicFromPrivate(slhReexported))) === "key/bad-input");
  }

  // The OneAsymmetricKey `[1] publicKey` is not read by the runtime, which derives the public half
  // itself, so a planted one only misleads a reader of the structure. It is held to the derived key.
  var outerTypes = [
    ["ed25519", "Ed25519"], ["x25519", "X25519"], ["ml-dsa-44", "ML-DSA-44"], ["ml-kem-768", "ML-KEM-768"],
    ["slh-dsa-sha2-128f", "SLH-DSA-SHA2-128F"],
  ];
  for (var ot of outerTypes) {
    var kp = nodeCrypto.generateKeyPairSync(ot[0]);
    var kpOther = nodeCrypto.generateKeyPairSync(ot[0]);
    var base = kp.privateKey.export({ format: "der", type: "pkcs8" });
    var own = oneAsymmetricKeyWithPublic(base, kp.publicKey.export({ format: "raw-public" }));
    var foreign = oneAsymmetricKeyWithPublic(base, kpOther.publicKey.export({ format: "raw-public" }));
    check("CONTROL a " + ot[0] + " OneAsymmetricKey stating its own publicKey imports",
      (await codeOf(pki.key.import(own, { algorithm: ot[1] }))) === null);
    check("pki.key.import refuses a " + ot[0] + " OneAsymmetricKey stating another key's publicKey",
      (await codeOf(pki.key.import(foreign, { algorithm: ot[1] }))) === "webcrypto/data");
    check("pki.key.publicFromPrivate refuses it (" + ot[0] + ")",
      (await codeOf(pki.key.publicFromPrivate(foreign))) === "key/bad-input");
  }
  var ecOuter = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ecOuterOther = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var ecBase = ecOuter.privateKey.export({ format: "der", type: "pkcs8" });
  var ecForeign = oneAsymmetricKeyWithPublic(ecBase, ecOuterOther.publicKey.export({ format: "raw-public" }));
  var ecAlg = { name: "ECDSA", namedCurve: "P-256" };
  check("CONTROL an EC OneAsymmetricKey stating its own point, compressed, imports",
    (await codeOf(pki.key.import(oneAsymmetricKeyWithPublic(ecBase,
      nodeCrypto.ECDH.convertKey(ecOuter.publicKey.export({ format: "raw-public" }), "prime256v1", undefined, undefined, "compressed")),
      { algorithm: ecAlg }))) === null);
  check("pki.key.import refuses an EC OneAsymmetricKey whose outer publicKey is another key's point",
    (await codeOf(pki.key.import(ecForeign, { algorithm: ecAlg }))) === "webcrypto/data");
  check("pki.key.publicFromPrivate refuses it",
    (await codeOf(pki.key.publicFromPrivate(ecForeign))) === "key/bad-input");

  // An encrypted PKCS#8 is decrypted by the toolkit and its plaintext imported through the same door.
  var encForeign = await pki.key.encrypt(ecForeign, "pw", { iterations: 1000 });
  check("pki.key.import refuses an encrypted PKCS#8 whose plaintext states another key's outer publicKey",
    (await codeOf(pki.key.import(encForeign, { password: "pw", algorithm: ecAlg }))) === "webcrypto/data");
  var encPlanted = await pki.key.encrypt(replaceBytes(ecBase, ecOuter.publicKey.export({ format: "raw-public" }),
    ecOuterOther.publicKey.export({ format: "raw-public" })), "pw", { iterations: 1000 });
  check("pki.key.import refuses an encrypted PKCS#8 whose ECPrivateKey states another key's point",
    (await codeOf(pki.key.import(encPlanted, { password: "pw", algorithm: ecAlg }))) === "webcrypto/data");
  var encGood = await pki.key.encrypt(ecBase, "pw", { iterations: 1000 });
  check("CONTROL the genuine key encrypted the same way imports",
    (await codeOf(pki.key.import(encGood, { password: "pw", algorithm: ecAlg }))) === null);
}

// A multi-prime RSAPrivateKey (RFC 8017 App. A.1.2, version 1) states n beside r1..ru and each
// OtherPrimeInfo (r_i, d_i, t_i). The fixtures are OpenSSL 3- and 4-prime PKCS#8 keys made with
// `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_primes:<u>`.
function multiPrimeFixture(name) {
  var pem = require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "fixtures", "rsa-multiprime", name), "utf8");
  var body = pem.split("\n").filter(function (l) { return l.length > 0 && l.indexOf("-----") !== 0; }).join("");
  return Buffer.from(body, "base64");
}
function multiPrimeComponents(pk8) {
  return pki.schema.pkcs1.parse(pki.schema.pkcs8.parse(pk8).privateKey);
}
function multiPrimePk8(k, version, infos) {
  var parts = [b.integer(version), b.integer(k.modulus), b.integer(k.publicExponent), b.integer(k.privateExponent),
    b.integer(k.prime1), b.integer(k.prime2), b.integer(k.exponent1), b.integer(k.exponent2), b.integer(k.coefficient)];
  if (infos !== null) {
    parts.push(b.sequence(infos.map(function (i) {
      return b.sequence([b.integer(i.prime), b.integer(i.exponent), b.integer(i.coefficient)]);
    })));
  }
  return b.sequence([b.integer(0n), b.sequence([b.oid(byName("rsaEncryption")), b.nullValue()]), b.octetString(b.sequence(parts))]);
}

async function testMultiPrimeRsaStatedHalf() {
  var rsaAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  var msg = Buffer.from("multi-prime");
  for (var name of ["rsa-3prime.pem", "rsa-4prime.pem"]) {
    var der = multiPrimeFixture(name);
    var want = nodeCrypto.createPublicKey(nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" }))
      .export({ format: "der", type: "spki" });
    var signed = await (async function () {
      var priv = await pki.key.import(der, { algorithm: rsaAlg });
      var pub = await pki.key.import(want, { algorithm: rsaAlg });
      return subtle.verify(rsaAlg, pub, await subtle.sign(rsaAlg, priv, msg), msg);
    })().catch(function (e) { return e && e.code; });
    check("pki.key.import takes the OpenSSL " + name + " PKCS#8 key, and it signs under its public half (" + signed + ")",
      signed === true);
    var derived = await pki.key.publicFromPrivate(der).catch(function (e) { return e && e.code; });
    check("pki.key.publicFromPrivate answers the OpenSSL " + name + " key's own SubjectPublicKeyInfo (" +
      (Buffer.isBuffer(derived) ? "bytes" : derived) + ")", Buffer.isBuffer(derived) && Buffer.compare(derived, want) === 0);
    check("subtle.importKey pkcs8 takes the OpenSSL " + name + " key",
      (await codeOf(subtle.importKey("pkcs8", der, rsaAlg, true, ["sign"]))) === null);
    var pss = withAlgorithmIdentifier(der, b.sequence([b.oid(byName("rsassaPss"))]));
    check("pki.key.publicFromPrivate takes the " + name + " key named id-RSASSA-PSS",
      (await codeOf(pki.key.publicFromPrivate(pss))) === null);
  }

  var three = multiPrimeComponents(multiPrimeFixture("rsa-3prime.pem"));
  var four = multiPrimeComponents(multiPrimeFixture("rsa-4prime.pem"));
  function info(k, i, change) { return Object.assign({}, k.otherPrimeInfos[i], change || {}); }
  check("CONTROL the 3-prime key rebuilt from its components imports",
    (await codeOf(pki.key.import(multiPrimePk8(three, 1n, [info(three, 0)]), { algorithm: rsaAlg }))) === null);
  var r3 = three.otherPrimeInfos[0].prime;
  // d' = d + lcm(p - 1, q - 1) keeps e * d' = 1 modulo p - 1 and q - 1, so dP and dQ are unchanged; d_3
  // is recomputed as d' mod (r_3 - 1) and t_3 is kept, so only e * d' = 1 mod (r_3 - 1) is broken. node
  // imports such a key, and its signatures do not verify under the stated public half.
  function gcd(x, y) { while (y !== 0n) { var t = x % y; x = y; y = t; } return x; }
  var lcmPQ = (three.prime1 - 1n) / gcd(three.prime1 - 1n, three.prime2 - 1n) * (three.prime2 - 1n);
  var liftedD = three.privateExponent + lcmPQ;
  if (liftedD % (r3 - 1n) === three.privateExponent % (r3 - 1n)) liftedD = liftedD + lcmPQ;
  var cases = [
    ["another key's modulus", multiPrimePk8(Object.assign({}, three, { modulus: four.modulus }), 1n, [info(three, 0)])],
    ["a modulus of the same length that is not r1 * r2 * r3",
      multiPrimePk8(Object.assign({}, three, { modulus: three.modulus + 2n }), 1n, [info(three, 0)])],
    ["the modulus of its first two primes alone",
      multiPrimePk8(Object.assign({}, three, { modulus: three.prime1 * three.prime2 }), 1n, [info(three, 0)])],
    ["a d_i that does not invert e modulo r_i - 1", multiPrimePk8(three, 1n, [info(three, 0, { exponent: three.otherPrimeInfos[0].exponent + 2n })])],
    ["a d_i that is not reduced modulo r_i - 1", multiPrimePk8(three, 1n, [info(three, 0, { exponent: three.otherPrimeInfos[0].exponent + r3 - 1n })])],
    ["a t_i that is not (r1 * r2)^-1 mod r_i", multiPrimePk8(three, 1n, [info(three, 0, { coefficient: three.otherPrimeInfos[0].coefficient + 1n })])],
    ["a t_i that is not reduced modulo r_i", multiPrimePk8(three, 1n, [info(three, 0, { coefficient: three.otherPrimeInfos[0].coefficient + r3 })])],
    ["a d that does not invert e modulo r_i - 1", multiPrimePk8(Object.assign({}, three, { privateExponent: three.privateExponent + 2n }), 1n, [info(three, 0)])],
    ["a d that inverts e modulo p - 1 and q - 1 and not modulo r_3 - 1",
      multiPrimePk8(Object.assign({}, three, { privateExponent: liftedD }), 1n, [info(three, 0, { exponent: liftedD % (r3 - 1n) })])],
    ["version 0 and otherPrimeInfos", multiPrimePk8(three, 0n, [info(three, 0)])],
    ["version 1 and no otherPrimeInfos", multiPrimePk8(Object.assign({}, three, { modulus: three.prime1 * three.prime2 }), 1n, null)],
    ["a dP that is not reduced modulo p - 1", multiPrimePk8(Object.assign({}, three, { exponent1: three.exponent1 + three.prime1 - 1n }), 1n, [info(three, 0)])],
    ["a dQ that is not reduced modulo q - 1", multiPrimePk8(Object.assign({}, three, { exponent2: three.exponent2 + three.prime2 - 1n }), 1n, [info(three, 0)])],
    ["a qInv that is not reduced modulo p", multiPrimePk8(Object.assign({}, three, { coefficient: three.coefficient + three.prime1 }), 1n, [info(three, 0)])],
  ];
  for (var c of cases) {
    check("pki.key.import refuses a 3-prime RSA PKCS#8 carrying " + c[0],
      (await codeOf(pki.key.import(c[1], { algorithm: rsaAlg }))) === "webcrypto/data");
    check("pki.key.publicFromPrivate refuses a 3-prime RSA PKCS#8 carrying " + c[0],
      (await codeOf(pki.key.publicFromPrivate(c[1]))) === "key/bad-input");
  }
  var fourBadT = multiPrimePk8(four, 1n, [info(four, 0), info(four, 1, { coefficient: four.otherPrimeInfos[1].coefficient + 1n })]);
  check("pki.key.import refuses a 4-prime RSA PKCS#8 whose second t_i is wrong",
    (await codeOf(pki.key.import(fourBadT, { algorithm: rsaAlg }))) === "webcrypto/data");
  check("CONTROL the 4-prime key rebuilt from its components imports",
    (await codeOf(pki.key.import(multiPrimePk8(four, 1n, [info(four, 0), info(four, 1)]), { algorithm: rsaAlg }))) === null);

  // A two-prime key whose q is the product of two primes satisfies every congruence of RFC 8017
  // sec. 3.2 over q - 1, and node imports it. Its public half is refused where it is derived.
  var e = 65537n;
  function inv(a, m) {
    var r0 = m, r1 = ((a % m) + m) % m, s0 = 0n, s1 = 1n;
    while (r1 !== 0n) { var qt = r0 / r1; var t = r0 - qt * r1; r0 = r1; r1 = t; t = s0 - qt * s1; s0 = s1; s1 = t; }
    return ((s0 % m) + m) % m;
  }
  function primeFor(bits) { for (;;) { var x = nodeCrypto.generatePrimeSync(bits, { bigint: true }); if (gcd(e, x - 1n) === 1n) return x; } }
  var p = primeFor(1024), q = primeFor(512) * primeFor(512);
  while (gcd(e, q - 1n) !== 1n) q = primeFor(512) * primeFor(512);
  var lambda = (p - 1n) / gcd(p - 1n, q - 1n) * (q - 1n), d = inv(e, lambda);
  var composite = multiPrimePk8({ modulus: p * q, publicExponent: e, privateExponent: d, prime1: p, prime2: q,
    exponent1: d % (p - 1n), exponent2: d % (q - 1n), coefficient: inv(q, p) }, 0n, null);
  check("CONTROL node imports a two-prime RSA PKCS#8 whose q is composite",
    nodeCrypto.createPrivateKey({ key: composite, format: "der", type: "pkcs8" }).asymmetricKeyType === "rsa");
  check("pki.key.publicFromPrivate refuses a two-prime RSA PKCS#8 whose q is composite",
    (await codeOf(pki.key.publicFromPrivate(composite))) === "key/bad-input");

  // 2^9689 - 1 and 2^4423 - 1 are prime, and a probable-prime test of the first takes seconds. A key
  // over them is the kind an enrollment server can deliver, and its public half is derived on the
  // event loop.
  var mBig = (2n ** 9689n) - 1n, mSmall = (2n ** 4423n) - 1n;
  var lambdaBig = (mBig - 1n) / gcd(mBig - 1n, mSmall - 1n) * (mSmall - 1n), dBig = inv(e, lambdaBig);
  var bigPk8 = multiPrimePk8({ modulus: mBig * mSmall, publicExponent: e, privateExponent: dBig, prime1: mBig, prime2: mSmall,
    exponent1: dBig % (mBig - 1n), exponent2: dBig % (mSmall - 1n), coefficient: inv(mSmall, mBig) }, 0n, null);
  var t0 = helpers.monotonicNow();
  var bigErr = await codeOf(pki.key.publicFromPrivate(bigPk8));
  var took = helpers.monotonicNow() - t0;
  check("pki.key.publicFromPrivate derives the public half of a 14112-bit RSA key whose primes have more than 2048 bits " +
    "in under 1000 ms (" + took + " ms, " + bigErr + ")", bigErr === null && took < 1000);
}

// A multi-prime RSA JWK (RFC 7518 sec. 6.3.2.7) lists r3..ru in `oth`, and each t_i inverts the
// product of the primes before it in that order. The JWK a key exports imports as the same key, with
// its `oth` in the stated order, through both doors.
async function testMultiPrimeRsaJwkRoundTrip() {
  var rsaAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  var msg = Buffer.from("multi-prime jwk");
  function jwkText(j) {
    return JSON.stringify(["kty", "n", "e", "d", "p", "q", "dp", "dq", "qi", "oth"].map(function (m) { return j[m]; }));
  }
  for (var name of ["rsa-3prime.pem", "rsa-4prime.pem", "rsa-5prime.pem"]) {
    var der = multiPrimeFixture(name);
    var src = await subtle.importKey("pkcs8", der, rsaAlg, true, ["sign"]);
    var jwk = await subtle.exportKey("jwk", src);
    var srcPk8 = Buffer.from(await subtle.exportKey("pkcs8", src));
    var pubSpki = nodeCrypto.createPublicKey(nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" }))
      .export({ format: "der", type: "spki" });
    var pub = await subtle.importKey("spki", pubSpki, rsaAlg, true, ["verify"]);

    var viaSubtle = await subtle.importKey("jwk", jwk, rsaAlg, true, ["sign"]).catch(function (e) { return e; });
    var subtleOk = viaSubtle && viaSubtle.type === "private";
    check("subtle.importKey jwk takes the JWK the OpenSSL " + name + " key exports (" + (subtleOk ? "imported" : viaSubtle && viaSubtle.code) + ")",
      subtleOk);
    if (subtleOk) {
      check("subtle.exportKey jwk of the " + name + " JWK import answers the same members and oth order",
        jwkText(await subtle.exportKey("jwk", viaSubtle)) === jwkText(jwk));
      check("subtle.exportKey pkcs8 of the " + name + " JWK import answers the source key's PKCS#8",
        Buffer.compare(Buffer.from(await subtle.exportKey("pkcs8", viaSubtle)), srcPk8) === 0);
      check("a signature by the " + name + " JWK import verifies under the JWK's n and e",
        (await subtle.verify(rsaAlg, pub, await subtle.sign(rsaAlg, viaSubtle, msg), msg)) === true);
    }

    var viaKey = await pki.key.import(jwk, { format: "jwk", algorithm: rsaAlg, extractable: true }).catch(function (e) { return e; });
    var keyOk = viaKey && viaKey.type === "private";
    check("pki.key.import jwk takes the JWK the OpenSSL " + name + " key exports (" + (keyOk ? "imported" : viaKey && viaKey.code) + ")",
      keyOk);
    if (keyOk) {
      check("pki.key.export jwk of the " + name + " JWK import answers the same members and oth order",
        jwkText(await pki.key.export(viaKey, { format: "jwk" })) === jwkText(jwk));
      check("pki.key.export of the " + name + " JWK import answers the source key's PKCS#8",
        Buffer.compare(await pki.key.export(viaKey, { format: "der" }), srcPk8) === 0);
      var pkcs1 = await pki.key.export(viaKey, { format: "pkcs1" });
      var viaPkcs1 = await pki.key.import(pkcs1, { format: "pkcs1", algorithm: rsaAlg, extractable: true });
      check("pki.key.export pkcs1 of the " + name + " key imports back as the source key's PKCS#8 and the same PKCS#1",
        Buffer.compare(await pki.key.export(viaPkcs1, { format: "der" }), srcPk8) === 0 &&
        Buffer.compare(await pki.key.export(viaPkcs1, { format: "pkcs1" }), pkcs1) === 0);
    }
  }

  var four = await subtle.exportKey("jwk", await subtle.importKey("pkcs8", multiPrimeFixture("rsa-4prime.pem"), rsaAlg, true, ["sign"]));
  function withOth(oth) { return Object.assign({}, four, { oth: oth }); }
  function bump(b64) {
    var buf = Buffer.from(b64, "base64url");
    buf[buf.length - 1] ^= 0x01;
    return buf.toString("base64url");
  }
  var refused = [
    ["its oth entries in the other order", withOth([four.oth[1], four.oth[0]])],
    ["a second t_i that is not the inverse of r1 * r2 * r3", withOth([four.oth[0], Object.assign({}, four.oth[1], { t: bump(four.oth[1].t) })])],
    ["a first d_i that is not d mod (r_3 - 1)", withOth([Object.assign({}, four.oth[0], { d: bump(four.oth[0].d) }), four.oth[1]])],
    ["only its first oth entry", withOth([four.oth[0]])],
    ["an empty oth", withOth([])],
    ["an oth that is not an array", withOth(four.oth[0])],
    ["an oth entry with no t", withOth([four.oth[0], { r: four.oth[1].r, d: four.oth[1].d }])],
    ["an oth entry whose r is not base64url", withOth([four.oth[0], Object.assign({}, four.oth[1], { r: four.oth[1].r + "=" })])],
    ["four oth entries", withOth([four.oth[0], four.oth[1], four.oth[0], four.oth[1]])],
    ["oth and no qi", Object.assign(withOth(four.oth), { qi: undefined })],
  ];
  for (var c of refused) {
    check("subtle.importKey jwk refuses a 4-prime RSA JWK carrying " + c[0],
      (await codeOf(subtle.importKey("jwk", c[1], rsaAlg, true, ["sign"]))) === "webcrypto/data");
    check("pki.key.import jwk refuses a 4-prime RSA JWK carrying " + c[0],
      (await codeOf(pki.key.import(c[1], { format: "jwk", algorithm: rsaAlg }))) === "webcrypto/data");
  }

  var five = await subtle.exportKey("jwk", await subtle.importKey("pkcs8", multiPrimeFixture("rsa-5prime.pem"), rsaAlg, true, ["sign"]));
  var fiveOrders = [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
  for (var order of fiveOrders) {
    var reordered = Object.assign({}, five, { oth: order.map(function (i) { return five.oth[i]; }) });
    check("subtle.importKey jwk refuses a 5-prime RSA JWK with its oth entries in the order " + order.join(","),
      (await codeOf(subtle.importKey("jwk", reordered, rsaAlg, true, ["sign"]))) === "webcrypto/data");
    check("pki.key.import jwk refuses a 5-prime RSA JWK with its oth entries in the order " + order.join(","),
      (await codeOf(pki.key.import(reordered, { format: "jwk", algorithm: rsaAlg }))) === "webcrypto/data");
  }
}

// Runs in a child process: every buffer allocated while a pki.key verb runs is recorded (the recorders
// are installed before the toolkit loads, so its captured allocators are the recorders), and the probe
// counts the allocations still holding the private scalar afterwards, other than the caller's input
// and the value the verb returns.
function keySecretCopyProbe() {
  var c = require("node:crypto");
  var recorded = [], on = false;
  function rec(x) { if (on && x && typeof x === "object") recorded.push(x instanceof ArrayBuffer ? new Uint8Array(x) : x); return x; }
  ["alloc", "allocUnsafe", "allocUnsafeSlow", "from", "concat"].forEach(function (n) {
    var f = Buffer[n];
    Buffer[n] = function () { return rec(f.apply(this, arguments)); };
  });
  var sl = ArrayBuffer.prototype.slice;
  Object.defineProperty(ArrayBuffer.prototype, "slice", { value: function () { return rec(sl.apply(this, arguments)); }, writable: true, configurable: true });
  var pki = require(process.argv[1]);
  var corr = require(require("node:path").join(require("node:path").dirname(process.argv[1]), "lib", "key.js")).correspondsTo;
  function storeOf(x) { return x instanceof ArrayBuffer ? x : (x && typeof x === "object" ? x.buffer : undefined); }
  function leftovers(secret, kept) {
    var seen = [];
    for (var i = 0; i < recorded.length; i++) {
      var v = recorded[i];
      if (!(v instanceof Uint8Array) || kept.indexOf(v.buffer) !== -1 || seen.indexOf(v.buffer) !== -1) continue;
      if (Buffer.from(v.buffer, v.byteOffset, v.byteLength).indexOf(secret) !== -1) seen.push(v.buffer);
    }
    return seen.length;
  }
  var out = {};
  async function probe(name, secret, input, fn) {
    recorded.length = 0; on = true;
    var r;
    try { r = await fn(); } finally { on = false; }
    out[name] = { left: leftovers(secret, [storeOf(input), storeOf(r)]), recorded: recorded.length };
  }
  return (async function () {
    var rsa = c.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    var dR = Buffer.from(rsa.export({ format: "jwk" }).d, "base64url");
    var rsaAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    var p1 = rsa.export({ format: "der", type: "pkcs1" }), p1pem = rsa.export({ format: "pem", type: "pkcs1" });
    var ec = c.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    var dE = Buffer.from(ec.export({ format: "jwk" }).d, "base64url");
    var ecAlg = { name: "ECDSA", namedCurve: "P-256" };
    var s1 = ec.export({ format: "der", type: "sec1" }), s1pem = ec.export({ format: "pem", type: "sec1" });
    var pk8 = ec.export({ format: "der", type: "pkcs8" }), pk8pem = ec.export({ format: "pem", type: "pkcs8" });
    var spki = c.createPublicKey(ec).export({ format: "der", type: "spki" });
    var rk = await pki.key.import(p1, { format: "pkcs1", algorithm: rsaAlg, extractable: true });
    var ek = await pki.key.import(pk8, { algorithm: ecAlg, extractable: true });
    var enc = await pki.key.encrypt(pk8, "pw", { iterations: 1000 });
    var encPem = await pki.key.encrypt(pk8, "pw", { iterations: 1000, pem: true });
    await probe("import pkcs1 DER", dR, p1, function () { return pki.key.import(p1, { format: "pkcs1", algorithm: rsaAlg }); });
    await probe("import pkcs1 PEM", dR, null, function () { return pki.key.import(p1pem, { format: "pkcs1", algorithm: rsaAlg }); });
    await probe("import sec1 DER", dE, s1, function () { return pki.key.import(s1, { format: "sec1", algorithm: ecAlg }); });
    await probe("import sec1 PEM", dE, null, function () { return pki.key.import(s1pem, { format: "sec1", algorithm: ecAlg }); });
    await probe("import pkcs8 DER", dE, pk8, function () { return pki.key.import(pk8, { algorithm: ecAlg }); });
    await probe("import pkcs8 PEM", dE, null, function () { return pki.key.import(pk8pem, { algorithm: ecAlg }); });
    await probe("import encrypted DER", dE, enc, function () { return pki.key.import(enc, { password: "pw", algorithm: ecAlg }); });
    await probe("import encrypted PEM", dE, null, function () { return pki.key.import(encPem, { password: "pw", algorithm: ecAlg }); });
    await probe("export pkcs1", dR, null, function () { return pki.key.export(rk, { format: "pkcs1" }); });
    await probe("export der", dE, null, function () { return pki.key.export(ek, { format: "der" }); });
    await probe("export pem RSA", dR, null, function () { return pki.key.export(rk, { format: "pem" }); });
    await probe("export pem EC", dE, null, function () { return pki.key.export(ek, { format: "pem" }); });
    await probe("export sec1", dE, null, function () { return pki.key.export(ek, { format: "sec1" }); });
    await probe("encrypt DER", dE, pk8, function () { return pki.key.encrypt(pk8, "pw", { iterations: 1000 }); });
    await probe("encrypt PEM", dE, null, function () { return pki.key.encrypt(pk8pem, "pw", { iterations: 1000 }); });
    await probe("encrypt CryptoKey", dE, null, function () { return pki.key.encrypt(ek, "pw", { iterations: 1000 }); });
    await probe("decrypt DER", dE, enc, function () { return pki.key.decrypt(enc, "pw"); });
    await probe("decrypt to PEM", dE, enc, function () { return pki.key.decrypt(enc, "pw", { pem: true }); });
    await probe("publicFromPrivate DER", dE, pk8, function () { return pki.key.publicFromPrivate(pk8); });
    await probe("publicFromPrivate PEM", dE, null, function () { return pki.key.publicFromPrivate(pk8pem); });
    await probe("publicFromPrivate CryptoKey", dE, null, function () { return pki.key.publicFromPrivate(ek); });
    await probe("correspondsTo DER", dE, pk8, function () { return corr(pk8, spki); });
    await probe("correspondsTo PEM", dE, null, function () { return corr(pk8pem, spki); });
    await probe("correspondsTo CryptoKey", dE, null, function () { return corr(ek, spki); });
    return out;
  })();
}

function testKeySecretCopiesCleared() {
  var script = "(" + keySecretCopyProbe.toString() + ")().then(function (o) { process.stdout.write(JSON.stringify(o)); }," +
    " function (e) { process.stdout.write(JSON.stringify({ error: String(e && e.stack || e) })); });";
  var r = require("node:child_process").spawnSync(process.execPath, ["-e", script, require("node:path").join(__dirname, "..", "..", "index.js")],
    { encoding: "utf8" });
  var out;
  try { out = JSON.parse(r.stdout); } catch (_e) { out = { error: r.stdout + r.stderr }; }
  check("the key secret-copy probe ran (" + (out.error || "ok") + ")", out.error === undefined);
  var names = Object.keys(out);
  check("the key secret-copy probe covered every verb (" + names.length + ")", names.length === 24);
  for (var name of names) {
    var o = out[name];
    check("pki.key " + name + " leaves no copy of the private key outside the caller's input and the value it returns (" +
      JSON.stringify(o) + ")", o.left === 0 && o.recorded > 0);
  }
}

// The copies cleared above are the toolkit's own. DER the caller hands in, as a Buffer, a Uint8Array
// over part of a larger store, or an ArrayBuffer, is read in place and left as it was.
async function testCallerKeyBytesKept() {
  var ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  var ecAlg = { name: "ECDSA", namedCurve: "P-256" };
  var pk8 = ec.export({ format: "der", type: "pkcs8" }), s1 = ec.export({ format: "der", type: "sec1" });
  var spki = nodeCrypto.createPublicKey(ec).export({ format: "der", type: "spki" });
  var rsa = multiPrimeFixture("rsa-3prime.pem");
  var p1 = pki.schema.pkcs8.parse(rsa).privateKey;
  var corr = require("../../lib/key.js").correspondsTo;
  function shapes(der) {
    var big = Buffer.alloc(der.length + 7, 0xee); der.copy(big, 3);
    var ab = new ArrayBuffer(der.length); new Uint8Array(ab).set(der);
    return [["Buffer", Buffer.from(der)], ["Uint8Array over part of a store", new Uint8Array(big.buffer, big.byteOffset + 3, der.length)],
      ["ArrayBuffer", ab]];
  }
  var verbs = [
    ["import pkcs8", pk8, function (x) { return pki.key.import(x, { algorithm: ecAlg }); }],
    ["import sec1", s1, function (x) { return pki.key.import(x, { format: "sec1", algorithm: ecAlg }); }],
    ["import pkcs1", p1, function (x) { return pki.key.import(x, { format: "pkcs1", algorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } }); }],
    ["encrypt", pk8, function (x) { return pki.key.encrypt(x, "pw", { iterations: 1000 }); }],
    ["publicFromPrivate", pk8, function (x) { return pki.key.publicFromPrivate(x); }],
    ["correspondsTo", pk8, function (x) { return corr(x, spki); }],
  ];
  for (var v of verbs) {
    for (var s of shapes(v[1])) {
      var c = await codeOf(v[2](s[1]));
      var after = Buffer.from(s[1] instanceof ArrayBuffer ? new Uint8Array(s[1]) : s[1]);
      check("pki.key " + v[0] + " leaves the caller's " + s[0] + " DER unchanged (" + c + ")", c === null && after.equals(v[1]));
    }
  }
}

// pki.key.import picks default usages when opts.usages is absent. A JWK's key_ops and ext narrow what the
// key may do, so the defaults are cut to the key_ops the JWK lists and to an ext of false, rather than
// asking for a usage or an extractability the JWK refuses (W3C importKey jwk; RFC 7517 sec. 4.3).
async function testJwkDefaultsFollowKeyOps() {
  var nodeCrypto = require("crypto");
  async function codeOrUsages(input, opts) {
    try { var k = await pki.key.import(input, opts); return k.usages.join(",") + "|" + k.extractable; }
    catch (e) { return (e && e.code) || "RAW"; }
  }
  var ecAlg = { name: "ECDSA", namedCurve: "P-256" };
  var pj = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" });
  var pub = Object.assign({}, pj, { key_ops: ["sign"] }); delete pub.d;
  check("JK1. a public JWK whose key_ops is [\"sign\"] imports with no usage",
    (await codeOrUsages(pub, { format: "jwk", algorithm: ecAlg })) === "|true");
  var pubEmpty = Object.assign({}, pj, { key_ops: [] }); delete pubEmpty.d;
  check("JK2. a public JWK whose key_ops is [] imports with no usage",
    (await codeOrUsages(pubEmpty, { format: "jwk", algorithm: ecAlg })) === "|true");
  var pubVerify = Object.assign({}, pj, { key_ops: ["verify"] }); delete pubVerify.d;
  check("JK3. CONTROL a public JWK whose key_ops is [\"verify\"] keeps verify",
    (await codeOrUsages(pubVerify, { format: "jwk", algorithm: ecAlg })) === "verify|true");
  var hk = { kty: "oct", k: Buffer.alloc(32, 1).toString("base64url"), key_ops: ["sign"], alg: "HS256" };
  check("JK4. an HMAC JWK whose key_ops is [\"sign\"] imports for sign only",
    (await codeOrUsages(hk, { format: "jwk", algorithm: { name: "HMAC", hash: "SHA-256" } })) === "sign|false");
  var hkNone = { kty: "oct", k: Buffer.alloc(32, 1).toString("base64url"), key_ops: ["encrypt"] };
  check("JK5. an HMAC JWK whose key_ops holds no HMAC usage is refused",
    (await codeOrUsages(hkNone, { format: "jwk", algorithm: { name: "HMAC", hash: "SHA-256" } })) === "key/bad-input");
  var pubNoExt = Object.assign({}, pj, { ext: false }); delete pubNoExt.d;
  check("JK6. a public JWK whose ext is false imports as not extractable",
    (await codeOrUsages(pubNoExt, { format: "jwk", algorithm: ecAlg })) === "verify|false");
  check("JK7. CONTROL an explicit opts.usages outside key_ops is still refused",
    (await codeOrUsages(pub, { format: "jwk", algorithm: ecAlg, usages: ["verify"] })) === "webcrypto/data");
  check("JK8. CONTROL an explicit opts.extractable true over ext false is still refused",
    (await codeOrUsages(pubNoExt, { format: "jwk", algorithm: ecAlg, extractable: true })) === "webcrypto/data");
  // With key_ops present and opts.usages omitted, the usages are key_ops kept to the ones the algorithm
  // admits for the key type, whether or not the convenience defaults name them.
  var aesK = Buffer.alloc(32, 2).toString("base64url");
  var aesWrap = { kty: "oct", k: aesK, key_ops: ["wrapKey"] };
  check("JK9. an AES-GCM JWK whose key_ops is [\"wrapKey\"] imports for wrapKey",
    (await codeOrUsages(aesWrap, { format: "jwk", algorithm: { name: "AES-GCM" } })) === "wrapKey|false");
  var aesMixed = { kty: "oct", k: aesK, key_ops: ["encrypt", "sign", "unwrapKey"] };
  check("JK10. an AES-GCM JWK keeps the key_ops AES-GCM admits and drops the rest",
    (await codeOrUsages(aesMixed, { format: "jwk", algorithm: { name: "AES-GCM" } })) === "encrypt,unwrapKey|false");
  var hVerify = { kty: "oct", k: Buffer.alloc(32, 1).toString("base64url"), key_ops: ["verify"] };
  check("JK11. an HMAC JWK whose key_ops is [\"verify\"] imports for verify only",
    (await codeOrUsages(hVerify, { format: "jwk", algorithm: { name: "HMAC", hash: "SHA-256" } })) === "verify|false");
  var privVerify = Object.assign({}, pj, { key_ops: ["verify"] });
  check("JK12. a private ECDSA JWK whose key_ops names no private usage is refused",
    (await codeOrUsages(privVerify, { format: "jwk", algorithm: ecAlg })) === "key/bad-input");
  var privBoth = Object.assign({}, pj, { key_ops: ["verify", "sign"] });
  check("JK13. a private ECDSA JWK whose key_ops is [\"verify\",\"sign\"] imports for sign",
    (await codeOrUsages(privBoth, { format: "jwk", algorithm: ecAlg })) === "sign|false");
  var kemPair = nodeCrypto.generateKeyPairSync("ml-kem-768");
  var kemJwk = Object.assign({}, kemPair.privateKey.export({ format: "jwk" }), { key_ops: ["decapsulateKey"] });
  check("JK14. an ML-KEM private JWK whose key_ops is [\"decapsulateKey\"] imports for decapsulateKey",
    (await codeOrUsages(kemJwk, { format: "jwk", algorithm: { name: "ML-KEM-768" } })) === "decapsulateKey|false");
  var rsaJwk = Object.assign({}, nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" }),
    { key_ops: ["unwrapKey"] });
  check("JK15. an RSA-OAEP private JWK whose key_ops is [\"unwrapKey\"] imports for unwrapKey",
    (await codeOrUsages(rsaJwk, { format: "jwk", algorithm: { name: "RSA-OAEP", hash: "SHA-256" } })) === "unwrapKey|false");
  var aesNoOps = { kty: "oct", k: aesK };
  check("JK16. CONTROL an AES-GCM JWK with no key_ops takes the encrypt and decrypt defaults",
    (await codeOrUsages(aesNoOps, { format: "jwk", algorithm: { name: "AES-GCM" } })) === "encrypt,decrypt|false");
  // A key_ops past the 32-member cap is refused on its length, before the usage defaults are derived
  // from it: no member is read (a Proxy counts the reads), and a sparse key_ops of length 2^32-1 is
  // refused at once rather than walked.
  var reads = 0;
  function isIndex(k) { return typeof k === "string" && k !== "" && String(Number(k)) === k; }
  var ops33 = ["verify"];
  for (var oi = 1; oi < 33; oi++) ops33.push("op" + oi);
  var opsProxy = new Proxy(ops33, {
    get: function (t, k, r) { if (isIndex(k)) reads++; return Reflect.get(t, k, r); },
    getOwnPropertyDescriptor: function (t, k) { if (isIndex(k)) reads++; return Reflect.getOwnPropertyDescriptor(t, k); },
  });
  var pubBig = Object.assign({}, pj, { key_ops: opsProxy }); delete pubBig.d;
  var bigVerdict = await codeOrUsages(pubBig, { format: "jwk", algorithm: ecAlg });
  check("JK17. a JWK whose key_ops holds 33 members is webcrypto/data (" + bigVerdict + ")", bigVerdict === "webcrypto/data");
  check("JK17. the 33-member key_ops is refused before any member is read (" + reads + " reads)", reads === 0);
  var huge = []; huge.length = 4294967295;
  var pubHuge = Object.assign({}, pj, { key_ops: huge }); delete pubHuge.d;
  var t0 = process.hrtime.bigint();
  var hugeVerdict = await codeOrUsages(pubHuge, { format: "jwk", algorithm: ecAlg });
  var ms = Number(process.hrtime.bigint() - t0) / 1e6;
  check("JK18. a JWK whose key_ops has length 2^32-1 is webcrypto/data in under a second (" + hugeVerdict + ", " + ms + " ms)",
    hugeVerdict === "webcrypto/data" && ms < 1000);
  // A key_ops or usage list whose length is not a non-negative integer, or whose length read throws,
  // is a typed refusal.
  function lying(len) {
    return new Proxy(["verify"], { get: function (t, k, r) {
      if (k === "length") { if (len === "throw") throw new Error("length read"); return len; }
      return Reflect.get(t, k, r);
    } });
  }
  var pubOnly = Object.assign({}, pj); delete pubOnly.d;
  var rawPub = nodeCrypto.createPublicKey({ key: pubOnly, format: "jwk" }).export({ format: "der", type: "spki" }).subarray(-65);
  var lies = [-1, "3", 1.5, Math.pow(2, 53), "throw"];
  for (var li = 0; li < lies.length; li++) {
    var pubLie = Object.assign({}, pj, { key_ops: lying(lies[li]) }); delete pubLie.d;
    var lv = await codeOrUsages(pubLie, { format: "jwk", algorithm: ecAlg });
    check("JK19. a JWK whose key_ops length is " + String(lies[li]) + " is webcrypto/data (" + lv + ")", lv === "webcrypto/data");
    var rv = await codeOrUsages(rawPub, { format: "raw-public", algorithm: ecAlg, usages: lying(lies[li]) });
    check("JK20. a raw-public import whose usages length is " + String(lies[li]) + " is key/bad-input (" + rv + ")", rv === "key/bad-input");
  }
  // A JWK is private when it carries `d`, or `priv` on an AKP key, as `subtle.importKey` decides; an
  // application member named `priv` on another key type does not make a public JWK private.
  var edPub = nodeCrypto.generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  var withPriv = Object.assign({}, edPub, { priv: "application-data" });
  var edImported = await pki.key.import(withPriv, { format: "jwk", algorithm: "Ed25519" });
  // key_ops is read once: the usages inferred from it and the key_ops the import checks are one list.
  var opsReads = 0;
  var opsList = [];
  Object.defineProperty(opsList, 0, { enumerable: true, get: function () { opsReads++; return opsReads === 1 ? "verify" : "sign"; } });
  var opsJwk = Object.assign({}, edPub, { key_ops: opsList });
  var opsOut = await pki.key.import(opsJwk, { format: "jwk", algorithm: "Ed25519" }).then(function (k) { return k; },
    function (e) { return e.code + ": " + e.message; });
  // A key_ops list over the limit on its first length read is refused, whatever a later read reports.
  var lenReads = 0;
  var shrinking = new Proxy(["verify"], { get: function (t, k, r) {
    if (k === "length") { lenReads++; return lenReads === 1 ? 33 : 1; }
    return Reflect.get(t, k, r);
  } });
  var shrinkOut = await pki.key.import(Object.assign({}, edPub, { key_ops: shrinking }), { format: "jwk", algorithm: "Ed25519" })
    .then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("JK21b. a key_ops list over the limit on its first read is webcrypto/data, whatever a later read reports (" +
    shrinkOut + ", " + lenReads + " length reads)", shrinkOut === "webcrypto/data" && lenReads === 1);
  check("JK21a. a JWK key_ops entry is read once, and the import uses the usage that read gave (" +
    opsReads + " reads, " + (opsOut && opsOut.usages ? opsOut.usages.join(",") : opsOut) + ")",
    opsReads === 1 && opsOut && opsOut.type === "public" && opsOut.usages.length === 1 && opsOut.usages[0] === "verify");
  check("JK21. an Ed25519 public JWK carrying an application member named priv imports as a public, extractable key with verify",
    edImported.type === "public" && edImported.extractable === true &&
    edImported.usages.length === 1 && edImported.usages[0] === "verify");
}

async function main() {
  await testJwkDefaultsFollowKeyOps();
  await testExportRoundTrip();
  await testStoredPublicHalf();
  await testMultiPrimeRsaStatedHalf();
  await testMultiPrimeRsaJwkRoundTrip();
  testKeySecretCopiesCleared();
  await testCallerKeyBytesKept();
  await testPbes2RoundTrip();
  await testAlgIdParams();
  await testDecryptFailClosed();
  await testUnsupportedAlgorithms();
  await testOptionValueRendering();
  await testVerbs();
  await testEdges();
  await testOptionsAndUsages();
  await testEncryptCorners();
  await testForeignCryptoKeys();
  await testSecondEngineCopy();
  await testJwkExportMetadataOnEveryRoute();
  await testPemPrivateKeyNotLeftInPool();
  await testUnknownOptionsRefused();
  await testKeyKindComesFromKeyMaterial();
  await testJwkKtyReadOnce();
  console.log("CHECKS " + helpers.getChecks());
}

main().then(function () { process.exit(0); }, function (e) { console.error(e && e.stack || e); process.exit(1); });
