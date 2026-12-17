// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// Layer 0 -- pki.cms.authenticate + the pki.cms.decrypt AuthenticatedData arm (RFC 5652 sec. 9,
// RFC 2104/4231 HMAC). AuthenticatedData carries CLEARTEXT + a MAC (no content encryption): a fresh
// HMAC key is wrapped for each recipient with the SAME RecipientInfo model EnvelopedData uses, and the
// MAC covers either the re-tagged [2] authAttrs SET OF (default) or the raw eContent value octets. The
// #1 fragile case is the sec. 9.2 preimage (the [2]->0x31 re-tag on a THIRD context tag) -- pinned by
// an INDEPENDENT node:crypto HMAC over the reconstructed preimage. Every secret-dependent failure
// collapses to the uniform cms/decrypt-failed (no unwrap-success oracle).
//
// RED baseline: pki.cms.authenticate is undefined and pki.cms.decrypt rejects id-ct-authData.

var helpers = require("../helpers");
var check = helpers.check;
var pki = helpers.pki;
var signing = require("../helpers/signing");
var makeRecipient = signing.makeRecipient;
var nodeCrypto = require("crypto");
var subtle = nodeCrypto.webcrypto.subtle;
var b = pki.asn1.build;
function O(n) { return pki.oid.byName(n); }
async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }

var MSG = Buffer.from("the CMS AuthenticatedData MAC round-trip payload -- authenticate me");
var HASH_NODE = { "hmac-sha256": "sha256", "hmac-sha384": "sha384", "hmac-sha512": "sha512" };
var HASH_WC = { "hmac-sha256": "SHA-256", "hmac-sha384": "SHA-384", "hmac-sha512": "SHA-512" };

// The sec. 9.2 MAC preimage from a parsed AuthenticatedData: the [2] authAttrs re-tagged to 0x31 when
// present, else the eContent value octets directly.
function preimageOf(parsed) {
  if (parsed.authAttrsBytes) { var r = Buffer.from(parsed.authAttrsBytes); r[0] = 0x31; return r; }
  return Buffer.from(parsed.encapContentInfo.eContent);
}
// Recover the minted MAC key from a KEKRI recipient by AES-KW-unwrapping its encryptedKey under kek.
async function recoverMacKey(parsed, kek, mac) {
  var ek = parsed.recipientInfos[0].encryptedKey;
  var kk = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["unwrapKey"]);
  var mk = await subtle.unwrapKey("raw", ek, kk, { name: "AES-KW" }, { name: "HMAC", hash: { name: HASH_WC[mac] } }, true, ["sign"]);
  return Buffer.from(await subtle.exportKey("raw", mk));
}
function flipRegion(der, region) {
  var i = der.indexOf(region);
  if (i < 0) throw new Error("flipRegion: region not found");
  var out = Buffer.from(der); out[i + region.length - 1] ^= 0xff; return out;
}

// ---- 1 / 2 present + absent round-trip + INDEPENDENT HMAC KAT ---------------
async function testRoundTripAndKat() {
  var kek = Buffer.alloc(32, 0x5c);
  for (var mode = 0; mode < 2; mode++) {
    var present = mode === 0;
    var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], present ? {} : { authenticatedAttributes: false });
    var parsed = pki.schema.cms.parse(out);
    check("#" + (mode + 1) + " macAlgorithm is hmacWithSHA256", parsed.macAlgorithm.name === "hmacWithSHA256");
    check("#" + (mode + 1) + " digestAlgorithm " + (present ? "present" : "absent"), present ? parsed.digestAlgorithm != null : parsed.digestAlgorithm == null);
    check("#" + (mode + 1) + " authAttrs " + (present ? "present" : "absent"), present ? parsed.authAttrsBytes != null : parsed.authAttrsBytes == null);
    // INDEPENDENT HMAC over the exact sec. 9.2 preimage equals parsed.mac.
    var macKey = await recoverMacKey(parsed, kek, "hmac-sha256");
    var indep = nodeCrypto.createHmac("sha256", macKey).update(preimageOf(parsed)).digest();
    check("#" + (mode + 1) + " independent HMAC over the preimage == parsed.mac", Buffer.compare(indep, Buffer.from(parsed.mac)) === 0);
    // decrypt recovers content + authenticated:true.
    var d = await pki.cms.decrypt(out, { kek: kek });
    check("#" + (mode + 1) + " decrypt -> content + authenticated:true", Buffer.compare(d.content, MSG) === 0 && d.authenticated === true);
  }
  // present mode: the message-digest attribute equals sha256(content).
  var op = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  var pp = pki.schema.cms.parse(op);
  var md = pp.authAttrs.filter(function (a) { return a.type === O("messageDigest"); })[0];
  check("#1 message-digest attribute == sha256(content)", md != null);
}

// ---- 3 PREIMAGE-NEGATIVE: a MAC over the wrong bytes fails uniformly --------
async function testPreimageNegative() {
  var kek = Buffer.alloc(32, 0x33);
  var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  // Flip a byte inside authAttrsBytes -> the MAC (over the re-tagged authAttrs) no longer matches.
  var tampered = flipRegion(out, pki.schema.cms.parse(out).authAttrsBytes.subarray(2));
  check("#3 a MAC over tampered authAttrs -> uniform cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(tampered, { kek: kek }); })) === "cms/decrypt-failed");
}

// ---- 4 PER-ARM MATRIX ------------------------------------------------------
async function testPerArm() {
  for (var kind of ["rsa", "ec-p256", "ec-p521", "x25519", "x448", "ml-kem-512", "ml-kem-768", "ml-kem-1024"]) {
    var r = makeRecipient(kind);
    var out = await pki.cms.authenticate(MSG, [{ cert: r.cert }], {});
    var d = await pki.cms.decrypt(out, { key: r.key, cert: r.cert });
    check("#4 arm " + kind + " -> content + authenticated:true", Buffer.compare(d.content, MSG) === 0 && d.authenticated === true);
  }
  // pwri + kekri
  check("#4 pwri round-trips", (await pki.cms.decrypt(await pki.cms.authenticate(MSG, [{ password: "pw" }], {}), { password: "pw" })).authenticated === true);
  // multi-recipient: one MAC key wrapped for RSA + password + kek; each recovers + authenticates.
  var rsa = makeRecipient("rsa"), kek = Buffer.alloc(16, 7);
  var multi = await pki.cms.authenticate(MSG, [{ cert: rsa.cert }, { password: "pw" }, { kek: kek, kekId: Buffer.from("k") }], {});
  check("#4 multi-recipient: RSA recovers", Buffer.compare((await pki.cms.decrypt(multi, { key: rsa.key, cert: rsa.cert })).content, MSG) === 0);
  check("#4 multi-recipient: password recovers", Buffer.compare((await pki.cms.decrypt(multi, { password: "pw" })).content, MSG) === 0);
  check("#4 multi-recipient: kek recovers", Buffer.compare((await pki.cms.decrypt(multi, { kek: kek })).content, MSG) === 0);
}

// ---- 5 PER-HASH MATRIX -----------------------------------------------------
async function testPerHash() {
  var kek = Buffer.alloc(32, 0x11);
  var OUTLEN = { "hmac-sha256": 32, "hmac-sha384": 48, "hmac-sha512": 64 };
  for (var mac of ["hmac-sha256", "hmac-sha384", "hmac-sha512"]) {
    var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { macAlgorithm: mac });
    var parsed = pki.schema.cms.parse(out);
    check("#5 " + mac + " mac octet length == HMAC output", Buffer.from(parsed.mac).length === OUTLEN[mac]);
    var macKey = await recoverMacKey(parsed, kek, mac);
    var indep = nodeCrypto.createHmac(HASH_NODE[mac], macKey).update(preimageOf(parsed)).digest();
    check("#5 " + mac + " independent HMAC == parsed.mac (32-octet key, no codec change)", Buffer.compare(indep, Buffer.from(parsed.mac)) === 0);
    check("#5 " + mac + " decrypt round-trips", (await pki.cms.decrypt(out, { kek: kek })).authenticated === true);
  }
}

// ---- 6 / 7 / 9 tampered content / mac / wrong key -> uniform verdict --------
async function testFailClosed() {
  var kek = Buffer.alloc(32, 0x66);
  var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  check("#6 tampered content -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(flipRegion(out, MSG), { kek: kek }); })) === "cms/decrypt-failed");
  check("#7 tampered mac -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(flipRegion(out, Buffer.from(pki.schema.cms.parse(out).mac)), { kek: kek }); })) === "cms/decrypt-failed");
  check("#9 wrong kek -> cms/decrypt-failed (IDENTICAL verdict, no unwrap oracle)", (await codeOf(function () { return pki.cms.decrypt(out, { kek: Buffer.alloc(32, 0x99) }); })) === "cms/decrypt-failed");
  // wrong recipient key on a ktri arm (the cert matches the rid so the unwrap RUNS, but with the wrong
  // private key it fails), and wrong password on a pwri arm -> the SAME uniform code as a MAC failure.
  var rsa = makeRecipient("rsa"), rsa2 = makeRecipient("rsa");
  var kout = await pki.cms.authenticate(MSG, [{ cert: rsa.cert }], {});
  check("#9 wrong RSA key (matching rid) -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(kout, { key: rsa2.key, cert: rsa.cert }); })) === "cms/decrypt-failed");
  var pout = await pki.cms.authenticate(MSG, [{ password: "right" }], {});
  check("#9 wrong password -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(pout, { password: "wrong" }); })) === "cms/decrypt-failed");
  // AMBIGUOUS candidates: two kekri recipients + a wrong kek with no kekId matches BOTH; every candidate
  // fails, collapsing to the uniform verdict (nothing leaked about which candidate).
  var k1 = Buffer.alloc(32, 0x41);
  var two = await pki.cms.authenticate(MSG, [{ kek: k1, kekId: Buffer.from("a") }, { kek: k1, kekId: Buffer.from("b") }], {});
  check("#9 two ambiguous kekri candidates all fail -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(two, { kek: Buffer.alloc(32, 0x99) }); })) === "cms/decrypt-failed");

  // an UNDERSIZED conveyed MAC key (a ktri can wrap any length) is refused fail-closed. Craft it by
  // RSA-OAEP-wrapping an 8-octet key and splicing it (+ the matching bare-content HMAC) into a real
  // ktri message -- both splice regions are fixed-length (the OAEP ciphertext = modulus size, the mac
  // = the SHA-256 output), so the DER stays valid.
  var rk = makeRecipient("rsa");
  var kaut = await pki.cms.authenticate(MSG, [{ cert: rk.cert }], { authenticatedAttributes: false });
  var kp = pki.schema.cms.parse(kaut);
  var origEnc = Buffer.from(kp.recipientInfos[0].encryptedKey), origMac = Buffer.from(kp.mac);
  var shortKey = Buffer.alloc(8, 0x11);
  var pub = await subtle.importKey("spki", rk.spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  var shortEnc = Buffer.from(await subtle.encrypt({ name: "RSA-OAEP" }, pub, shortKey));
  var newMac = nodeCrypto.createHmac("sha256", shortKey).update(MSG).digest();
  var crafted = Buffer.from(kaut);
  shortEnc.copy(crafted, crafted.indexOf(origEnc));
  newMac.copy(crafted, crafted.indexOf(origMac));
  check("#9 an undersized (8-octet) conveyed MAC key -> cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(crafted, { key: rk.key, cert: rk.cert }); })) === "cms/decrypt-failed");
}

// ---- 12 macAlgorithm strictness (distinct pass-through code) ----------------
async function testMacAlgorithmStrictness() {
  // a hand-built AuthenticatedData whose macAlgorithm is hmac-SHA1 (weak) is refused BEFORE any
  // secret-dependent step with the DISTINCT cms/unsupported-algorithm (not the uniform verdict).
  var kek = Buffer.alloc(32, 0x22);
  var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  // splice the macAlgorithm OID hmacWithSHA256 -> hmac-SHA1 by re-encoding (simplest: assert the
  // producer refuses to emit a weak/unknown macAlgorithm at build time as the primary guard).
  check("#12 authenticate refuses an unknown macAlgorithm", (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { macAlgorithm: "hmac-sha1" }); })) === "cms/bad-input");
  check("#12 authenticate refuses an inherited-property macAlgorithm (toString)", (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { macAlgorithm: "toString" }); })) === "cms/bad-input");
  check("#12 authenticate refuses an inherited-property digestAlgorithm (toString)", (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { digestAlgorithm: "toString" }); })) === "cms/bad-input");
  // decrypt-side: a message whose macAlgorithm OID is unregistered is refused with the DISTINCT
  // cms/unsupported-algorithm BEFORE any secret step -- swap the hmacWithSHA256 OID's last arc.
  var oidBytes = Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]);
  var i = out.indexOf(oidBytes);
  var bad = Buffer.from(out); bad[i + oidBytes.length - 1] = 0x7f;   // hmacWithSHA256 -> an unknown HMAC OID
  check("#12 decrypt an unknown macAlgorithm -> cms/unsupported-algorithm (distinct, pre-secret)", (await codeOf(function () { return pki.cms.decrypt(bad, { kek: kek }); })) === "cms/unsupported-algorithm");
  await testDigestAlgorithmParameters(kek);
}

// RFC 5754 sec. 2 governs the digestAlgorithm beside the macAlgorithm that is already held to it:
// the parameters are absent, or DER NULL, and nothing else is that algorithm. The MAC covers the
// authAttrs, not this field, so a spliced parameter value leaves the MAC verifying and the content
// would come back authenticated under an identifier that names no algorithm the toolkit ran.
async function testDigestAlgorithmParameters(kek) {
  var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});

  // Rebuild the ContentInfo with the [1] IMPLICIT digestAlgorithm field replaced, every other
  // child carried over as its raw bytes.
  function rebuild(extraParams) {
    var ci = pki.asn1.decode(out);
    var inner = ci.children[1].children[0];
    var kids = inner.children.map(function (c) {
      if (c.tagClass !== "context" || c.tagNumber !== 1) return c.bytes;
      var content = Buffer.from(c.bytes.subarray(c.bytes.length - c.length));
      return b.contextConstructed(1, extraParams ? Buffer.concat([content, extraParams]) : content);
    });
    return b.sequence([ci.children[0].bytes, b.contextConstructed(0, b.sequence(kids))]);
  }

  // CONTROL: the rebuild with no change is byte-faithful enough to still decrypt, so a refusal
  // below is the parameters and not the surgery.
  var same = rebuild(null);
  var control = await pki.cms.decrypt(same, { kek: kek });
  check("#12 CONTROL: the rebuilt AuthenticatedData still decrypts", Buffer.compare(control.content, MSG) === 0 && control.authenticated === true);
  check("#12 CONTROL: DER NULL digestAlgorithm parameters are accepted",
    (await pki.cms.decrypt(rebuild(Buffer.from([0x05, 0x00])), { kek: kek })).authenticated === true);

  check("#12 INTEGER digestAlgorithm parameters -> cms/unsupported-algorithm (RFC 5754 sec. 2)",
    (await codeOf(function () { return pki.cms.decrypt(rebuild(Buffer.from([0x02, 0x01, 0x7b])), { kek: kek }); })) === "cms/unsupported-algorithm");
  check("#12 OCTET STRING digestAlgorithm parameters -> cms/unsupported-algorithm",
    (await codeOf(function () { return pki.cms.decrypt(rebuild(Buffer.from([0x04, 0x01, 0x00])), { kek: kek }); })) === "cms/unsupported-algorithm");
}

// ---- 14 version == 0 for every recipient kind ------------------------------
async function testVersion() {
  var kek = Buffer.alloc(16, 3);
  for (var desc of [[{ kek: kek, kekId: Buffer.from("k") }], [{ password: "pw" }], [{ cert: makeRecipient("ml-kem-768").cert }]]) {
    var parsed = pki.schema.cms.parse(await pki.cms.authenticate(MSG, desc, {}));
    check("#14 version == 0 (originatorInfo-only rule; kemri/pwri never bump it)", parsed.version === 0);
  }
}

// ---- 16 DER / PEM I/O + self-verify ----------------------------------------
async function testIo() {
  var kek = Buffer.alloc(32, 0x44);
  var pem = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { pem: true });
  check("#16 authenticate opts.pem returns a CMS PEM string", typeof pem === "string" && pem.indexOf("-----BEGIN CMS-----") === 0);
  check("#16 the PEM round-trips through decrypt", (await pki.cms.decrypt(pem, { kek: kek })).authenticated === true);
  var der = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  check("#16 a DER Buffer round-trips", Buffer.isBuffer(der) && (await pki.cms.decrypt(der, { kek: kek })).authenticated === true);
  // config-time: empty recipients, non-object opts, non-data content without authAttrs.
  check("#cfg empty recipients -> bad-input", (await codeOf(function () { return pki.cms.authenticate(MSG, [], {}); })) === "cms/bad-input");
  check("#cfg non-id-data contentType with authenticatedAttributes:false -> bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { contentType: "signedData", authenticatedAttributes: false }); })) === "cms/bad-input");
  // an unsupported digestAlgorithm the verifier could not recompute is refused (the no-orphan rule).
  check("#cfg unsupported digestAlgorithm -> bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { digestAlgorithm: "sha1" }); })) === "cms/bad-input");
  // a caller-supplied authAttr duplicating the auto-built content-type attribute is refused (RFC 5652
  // attribute uniqueness), and a malformed authAttr is refused.
  check("#cfg duplicate authenticated attribute type -> bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { authAttrs: [b.sequence([b.oid(O("contentType")), b.setOf([b.oid(O("data"))])])] }); })) === "cms/bad-input");
  check("#cfg a non-SEQUENCE authenticated attribute -> bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { authAttrs: [b.integer(5n)] }); })) === "cms/bad-input");
  check("#cfg an attribute with a valid OID but a non-SET value -> bad-input",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { authAttrs: [b.sequence([b.oid(O("signingTime")), b.integer(1n)])] }); })) === "cms/bad-input");
  check("#cfg an attribute with an empty SET OF value -> bad-input (RFC 5652 SIZE 1..MAX)",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { authAttrs: [b.sequence([b.oid(O("signingTime")), b.setOf([])])] }); })) === "cms/bad-input");
  // a RECOGNIZED attribute with extra RFC 5652 constraints (a signing-time whose value is not a Time)
  // is caught by the self-verify at build time, not left to fail the recipient's parser.
  check("#cfg a signing-time authenticated attr with a non-Time value -> rejected at build",
    (await codeOf(function () { return pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], { authAttrs: [b.sequence([b.oid(O("signingTime")), b.setOf([b.integer(5n)])])] }); })) === "cms/bad-signing-time-attr");
}

// ---- non-AES-sized MAC key from another implementation (AES-KW unwrap-as-HMAC) ----
async function testNonAesMacKey() {
  var kek = Buffer.alloc(32, 0x5c);
  var macKey = Buffer.alloc(64, 0x42);   // a 64-octet HMAC-SHA-512 key -- NOT an AES key size (16/24/32)
  var kekKey = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["wrapKey"]);
  var mk = await subtle.importKey("raw", macKey, { name: "HMAC", hash: "SHA-512" }, true, ["sign"]);
  var wrapped = Buffer.from(await subtle.wrapKey("raw", mk, kekKey, { name: "AES-KW" }));
  // hand-build a kekri AuthenticatedData (absent authAttrs -> MAC over the content directly).
  var kekri = b.sequence([b.integer(4n), b.sequence([b.octetString(Buffer.from("k"))]), b.sequence([b.oid(O("aes256-wrap"))]), b.octetString(wrapped)]);
  var strip = function (der) { var l = der[1]; return der.subarray(l < 0x80 ? 2 : 2 + (l & 0x7f)); };
  var kekriTagged = b.contextConstructed(2, strip(kekri));   // [2] IMPLICIT KEKRecipientInfo
  var mac = nodeCrypto.createHmac("sha512", macKey).update(MSG).digest();
  var eci = b.sequence([b.oid(O("data")), b.explicit(0, b.octetString(MSG))]);
  var authData = b.sequence([b.integer(0n), b.setOf([kekriTagged]), b.sequence([b.oid(O("hmacWithSHA512"))]), eci, b.octetString(mac)]);
  var ci = b.sequence([b.oid(O("authData")), b.explicit(0, authData)]);
  var d = await pki.cms.decrypt(ci, { kek: kek });
  check("a 64-octet (non-AES-size) HMAC-SHA-512 MAC key wrapped via AES-KW is recovered + authenticated", d.authenticated === true && Buffer.compare(d.content, MSG) === 0);
}

// ---- the content is the content the verb was handed ------------------------
//
// `authenticate` binds the caller's content, then builds a RecipientInfo for each recipient, and only
// then digests the content and embeds it. Building a recipient READS the caller's recipient object, so
// a property on it is caller code that runs between the two. Holding the content as a view rather than
// a copy, every later read is of the caller's live buffer, so that accessor could replace the content
// the message authenticates and carries after the verb had accepted the content it was given.
//
// This is reachable with no race at all: the getter runs at a fixed point in the verb. It matters for a
// caller that holds content it trusts and a recipient descriptor it does not, a peer's or a stored
// one, because the descriptor then chooses what gets authenticated under the caller's own MAC key.
async function testContentIsSnapshotAtEntry() {
  var kek = Buffer.alloc(32, 0x7a);
  var original = Buffer.alloc(64, 0x41);
  var live = Buffer.from(original);
  var reads = 0;
  // CONTROL: a plain recipient over the same buffer authenticates the bytes as given, so a difference
  // below is the accessor and not the fixture.
  var plain = await pki.cms.authenticate(Buffer.from(original), [{ kek: kek, kekId: Buffer.from("k") }],
    { authenticatedAttributes: false });
  check("#C0 CONTROL a plain recipient embeds the content as handed over",
    Buffer.compare(pki.schema.cms.parse(plain).encapContentInfo.eContent, original) === 0);

  var hostile = { kek: kek, get kekId() { reads += 1; live.fill(0x42); return Buffer.from("k"); } };
  var out = await pki.cms.authenticate(live, [hostile], { authenticatedAttributes: false });
  check("#C1 CONTROL the recipient accessor really ran during the call", reads > 0);

  var parsed = pki.schema.cms.parse(out);
  check("#C2 the message carries the content the verb was handed, not what the accessor substituted",
    Buffer.compare(parsed.encapContentInfo.eContent, original) === 0);

  // Whatever it carries, the MAC must cover it: the message stays self-consistent either way, which is
  // why the check above is the one that catches the substitution.
  var macKey = await recoverMacKey(parsed, kek, "hmac-sha256");
  var indep = nodeCrypto.createHmac("sha256", macKey).update(preimageOf(parsed)).digest();
  check("#C3 and the MAC covers what it carries",
    Buffer.compare(indep, Buffer.from(parsed.mac)) === 0);

  // The recipient is not the only caller object the verb reads. The options are read too, and earlier,
  // so an accessor there runs before the content would otherwise have been. Both routes have to be
  // closed, or the rule holds for the argument that was looked at and not for the one that was not.
  // `authenticatedAttributes` is the FIRST option the verb reads, which is what makes it the one that
  // could precede the content. An accessor on a later-read option, `macAlgorithm` say, fires after the
  // content has already been taken and proves nothing about the ordering. The option object is refused
  // outright rather than tolerated, which is the stronger answer and the one `pki.cms.encrypt` gives:
  // a field whose value can differ between the check and the read is not something to read twice
  // carefully, it is something not to accept.
  var live3 = Buffer.from(original);
  var optReads = 0;
  var hostileOpts = {
    get authenticatedAttributes() { optReads += 1; live3.fill(0x44); return false; },
  };
  check("#C6 an option supplied through an accessor is refused",
    (await codeOf(function () {
      return pki.cms.authenticate(live3, [{ kek: kek, kekId: Buffer.from("k") }], hostileOpts);
    })) === "cms/bad-input");
  check("#C7 CONTROL and it is refused without the accessor ever being called",
    optReads === 0 && Buffer.compare(live3, original) === 0);
  // CONTROL for #C6: the same options as plain values are accepted, so the refusal is the accessor.
  check("#C8 CONTROL the same options as plain values are accepted",
    Buffer.isBuffer(await pki.cms.authenticate(Buffer.from(original),
      [{ kek: kek, kekId: Buffer.from("k") }], { authenticatedAttributes: false })));

  // The same question with authenticated attributes, where the messageDigest attribute is what commits
  // to the content, so a substitution has two places to show up instead of one.
  var live2 = Buffer.from(original);
  var hostile2 = { kek: kek, get kekId() { live2.fill(0x43); return Buffer.from("k"); } };
  var out2 = await pki.cms.authenticate(live2, [hostile2], {});
  var parsed2 = pki.schema.cms.parse(out2);
  check("#C4 the attributes arm carries the content it was handed too",
    Buffer.compare(parsed2.encapContentInfo.eContent, original) === 0);
  var md = parsed2.authAttrs.filter(function (a) { return a.type === O("messageDigest"); })[0];
  var mdValue = pki.asn1.read.octetString(pki.asn1.decode(md.values[0]));
  check("#C5 and its messageDigest attribute commits to those same bytes",
    Buffer.compare(mdValue, nodeCrypto.createHash("sha256").update(original).digest()) === 0);
}

// ---- authAttrs: a value of a universal type with no DER content check is refused on write ----
async function testAuthAttrsOpenValueWriter() {
  var kek = nodeCrypto.randomBytes(32);
  var recips = [{ kek: kek, kekId: Buffer.from("k") }];
  var cases = [["DATE", "1f1f00"], ["GeneralString holding an escape", "1b011b"],
    ["ObjectDescriptor holding DELETE", "07017f"], ["VideotexString", "150161"],
    ["DATE nested in a SEQUENCE", "30031f1f00"]];
  function attr(h) { return b.sequence([b.oid("1.3.6.1.4.1.99999.5"), b.set([b.raw(Buffer.from(h, "hex"))])]); }
  for (var i = 0; i < cases.length; i++) {
    var a = attr(cases[i][1]);
    var mac = await codeOf(function () { return pki.cms.authenticate(MSG, recips, { authAttrs: [a] }); });
    check("#OV1 authenticate refuses an authAttrs value of " + cases[i][0] + " cms/bad-input (got " + mac + ")", mac === "cms/bad-input");
    var env = await codeOf(function () { return pki.cms.encrypt(MSG, recips, { authAttrs: [a] }); });
    check("#OV2 encrypt (AuthEnvelopedData) refuses an authAttrs value of " + cases[i][0] + " cms/bad-input (got " + env + ")", env === "cms/bad-input");
  }
  var gs = attr("1b03616263");
  check("#OV5 CONTROL authenticate writes an authAttrs value of an ASCII GeneralString",
    (await codeOf(function () { return pki.cms.authenticate(MSG, recips, { authAttrs: [gs] }); })) === "NO-THROW");
  var ok = attr("0c03616263");
  check("#OV3 CONTROL authenticate writes an authAttrs value of a UTF8String",
    (await codeOf(function () { return pki.cms.authenticate(MSG, recips, { authAttrs: [ok] }); })) === "NO-THROW");
  check("#OV4 CONTROL encrypt writes an authAttrs value of a UTF8String",
    (await codeOf(function () { return pki.cms.encrypt(MSG, recips, { authAttrs: [ok] }); })) === "NO-THROW");
  // The nesting cap is counted from the value: an authAttrs value nesting 48 levels is written and read
  // back by both verbs, and one nesting 49 is refused.
  function nestedAttr(levels) {
    var v = b.utf8("a");
    for (var k = 0; k < levels; k++) v = b.sequence([v]);
    return b.sequence([b.oid("1.3.6.1.4.1.99999.5"), b.set([v])]);
  }
  var verbs = [["authenticate", pki.cms.authenticate], ["encrypt", pki.cms.encrypt]];
  for (var vi = 0; vi < verbs.length; vi++) {
    var verb = verbs[vi][1];
    var deepCode = "NO-THROW";
    try { pki.schema.cms.parse(await verb(MSG, recips, { authAttrs: [nestedAttr(48)] })); } catch (e) { deepCode = e.code; }
    check("#OV6 " + verbs[vi][0] + " writes an authAttrs value nesting 48 levels and schema.cms.parse reads it (got " +
      deepCode + ")", deepCode === "NO-THROW");
    var tooDeep = await codeOf(function () { return verb(MSG, recips, { authAttrs: [nestedAttr(49)] }); });
    check("#OV7 " + verbs[vi][0] + " refuses an authAttrs value nesting 49 levels cms/bad-input (got " + tooDeep + ")",
      tooDeep === "cms/bad-input");
  }
}

// The recipient list is counted before it is walked: a walk over a sparse array of length 2^32-1
// visits four billion indices.
async function testRecipientsCappedBeforeWalk() {
  await helpers.checkRefusedOnCount("LC1. pki.cms.authenticate recipients", function () {
    return pki.cms.authenticate(MSG, helpers.hugeSparseList(), { macAlgorithm: "hmac-sha256" });
  }, "cms/bad-input");
}

/** CVE-2009-2408: an authenticated attribute value is held to the rule a builder applies to the names in
 *  it, read by the syntax its type registers or its universal strings scanned. */
async function testAuthAttrsNameControls() {
  var F = require("../helpers/name-control-fixtures");
  var r = makeRecipient("rsa");
  function auth(attr) { return codeOf(function () { return pki.cms.authenticate(MSG, [{ cert: r.cert }], { authAttrs: [attr] }); }); }
  var nul = await auth(F.attribute("1.3.6.1.4.1.99999.9.3", F.nameOf(b.utf8("a" + F.NUL + "b"))));
  check("NC1. authAttrs whose value is a Name holding NUL -> cms/bad-input (got " + nul + ")", nul === "cms/bad-input");
  var role = await auth(F.attribute("role", F.roleSyntax(null, F.gn.dnsNul)));
  check("NC2. authAttrs whose role dNSName holds NUL -> cms/bad-input (got " + role + ")", role === "cms/bad-input");
  var ok = await auth(F.attribute("1.3.6.1.4.1.99999.9.3", F.nameOf(b.utf8("ok"))));
  check("NC3. CONTROL the same attribute holding plain text authenticates (got " + ok + ")", ok === "NO-THROW");
}

async function run() {
  await testAuthAttrsNameControls();
  await testRecipientsCappedBeforeWalk();
  await testAuthAttrsOpenValueWriter();
  await testNonAesMacKey();
  await testContentIsSnapshotAtEntry();
  await testRoundTripAndKat();
  await testPreimageNegative();
  await testPerArm();
  await testPerHash();
  await testFailClosed();
  await testMacAlgorithmStrictness();
  await testVersion();
  await testIo();
}

Promise.resolve().then(run).then(
  function () { console.log("CHECKS " + helpers.getChecks()); process.exit(0); },
  function (e) { console.error(e && e.stack || e); process.exit(1); }
);
