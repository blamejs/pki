// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.hpke: RFC 9180 Hybrid Public Key Encryption.
 * Oracle: the CFRG RFC 9180 Appendix A known-answer vectors (test-vectors.json),
 * 128 vectors covering every classical DHKEM suite x KDF x AEAD x the four modes.
 * Each vector's fixed ephemeral drives setupS; the derived enc / shared_secret /
 * key / base_nonce / exporter_secret, every encryption (seq, aad, pt -> ct), and
 * every export (context, L -> value) must match byte-for-byte -- a single wrong
 * label byte / suite_id / I2OSP width fails these.
 */

var vectors = require("../fixtures/hpke/rfc9180-vectors.json");

// Required before pki: lib/guard-crypto.js captures the node:crypto operations it uses at load, so a
// wrapper installed afterwards is a property nothing in lib/ reads. See test/helpers/crypto-tap.js.
var cryptoTap = require("../helpers/crypto-tap");
var pki = require("../../index.js");
var helpers = require("../helpers");
var check = helpers.check;

function hx(s) { return Buffer.from(s || "", "hex"); }
function eq(a, b) { return Buffer.isBuffer(a) && a.toString("hex") === b; }

function testKat() {
  var fails = [], byMode = {}, n = 0;
  vectors.forEach(function (v) {
    var ids = { kem: v.kem_id, kdf: v.kdf_id, aead: v.aead_id };
    var mode = v.mode;
    var opts = {
      mode: mode, info: hx(v.info),
      psk: hx(v.psk), pskId: hx(v.psk_id),
      eph: { skm: hx(v.skEm), pkm: hx(v.pkEm) },
      senderKey: v.skSm ? { skm: hx(v.skSm), pkm: hx(v.pkSm) } : undefined,
    };
    var problems = [];
    try {
      var s = pki.hpke.setupS(ids, { pkm: hx(v.pkRm) }, opts);
      if (!eq(s.enc, v.enc)) problems.push("enc");
      if (!eq(s.sharedSecret, v.shared_secret)) problems.push("shared_secret");
      // Recipient side recovers the same context.
      var r = pki.hpke.setupR(ids, hx(v.enc), { skm: hx(v.skRm), pkm: hx(v.pkRm) },
        { mode: mode, info: hx(v.info), psk: hx(v.psk), pskId: hx(v.psk_id), senderPublicKey: v.pkSm ? { pkm: hx(v.pkSm) } : undefined });
      // Key-schedule outputs (exposed for the KAT via seal/open + export below).
      (v.encryptions || []).forEach(function (e) {
        var ct = s.context.seal(hx(e.aad), hx(e.pt));
        if (!eq(ct, e.ct)) problems.push("seal@seq" + s.context._seq);
        var pt = r.open(hx(e.aad), hx(e.ct));
        if (!eq(pt, e.pt)) problems.push("open");
      });
      (v.exports || []).forEach(function (x) {
        var val = s.context.export(hx(x.exporter_context), x.L);
        if (!eq(val, x.exported_value)) problems.push("export");
      });
    } catch (e) { problems.push("THREW:" + (e.code || e.message)); }
    var key = "mode" + mode + " kem" + v.kem_id.toString(16) + " kdf" + v.kdf_id + " aead" + v.aead_id;
    if (!byMode[key]) byMode[key] = 0;
    if (problems.length) { byMode[key]++; if (fails.length < 8) fails.push(key + ": " + problems.slice(0, 4).join(",")); }
    n++;
  });
  check("HPKE: all " + n + " RFC 9180 Appendix A vectors match" + (fails.length ? " -- " + fails.join("; ") : ""), fails.length === 0 && n === 128);
}

var S = pki.hpke.suites;
var IDS = { kem: S.KEM.DHKEM_X25519_HKDF_SHA256, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_256_GCM };
function codeOf(fn) { try { fn(); return "NO-THROW"; } catch (e) { return e.code; } }

function testRobustness() {
  var kp = require("crypto").generateKeyPairSync("x25519");
  // Generated-key round-trip (the non-KAT path: fresh ephemeral).
  var o = pki.hpke.seal(IDS, kp.publicKey, {}, Buffer.from("aad"), Buffer.from("hello"));
  check("generated-key round-trip", pki.hpke.open(IDS, o.enc, kp.privateKey, {}, Buffer.from("aad"), o.ct).toString() === "hello");

  /* Every BufferSource form these doors admit is read. Each door asked `guard.bytes.isByteSource`,
     which accepts an ArrayBuffer and a DataView, and the line after it measured or copied through a
     primitive wanting a Buffer or a Uint8Array: so the admitted set was wider than the handled one and
     a form the door had just accepted was refused a line later. `deriveKeyPair` said so out loud, its
     own refusal naming "Buffer / TypedArray / DataView / ArrayBuffer" while refusing the last two.
     Driven through the shipped verbs, with the plaintext round-tripping so the vector says the bytes
     were read correctly rather than only that the call returned. */
  function byteForms(n, fill) {
    var b = Buffer.alloc(n, fill);
    var ab = b.buffer.slice(b.byteOffset, b.byteOffset + n);
    return [["Buffer", b], ["Uint8Array", new Uint8Array(ab.slice(0))],
      ["ArrayBuffer", ab.slice(0)], ["DataView", new DataView(ab.slice(0))]];
  }
  var formGaps = [];
  byteForms(32, 0x41).forEach(function (pair) {
    try {
      var dk = pki.hpke.deriveKeyPair(IDS.kem, pair[1]);
      if (!dk || !dk.publicKey) formGaps.push("deriveKeyPair(" + pair[0] + ") returned no key");
    } catch (e) { formGaps.push("deriveKeyPair(" + pair[0] + ") -> " + (e.code || e.name)); }
  });
  byteForms(16, 0x61).forEach(function (pair) {
    try {
      var sealed = pki.hpke.seal(IDS, kp.publicKey, { info: pair[1] }, pair[1], Buffer.from("hello"));
      var opened = pki.hpke.open(IDS, sealed.enc, kp.privateKey, { info: pair[1] }, pair[1], sealed.ct);
      if (opened.toString() !== "hello") formGaps.push("seal/open(" + pair[0] + ") gave " + opened.toString());
    } catch (e2) { formGaps.push("seal/open(" + pair[0] + ") -> " + (e2.code || e2.name)); }
  });
  check("every BufferSource form the hpke doors admit is read by deriveKeyPair, seal and open: " +
    formGaps.join("; "), formGaps.length === 0);
  check("CONTROL a string, a number and a plain object are still refused by deriveKeyPair, typed",
    ["a string", 7, {}].every(function (bad) {
      return codeOf(function () { pki.hpke.deriveKeyPair(IDS.kem, bad); }) === "hpke/bad-input";
    }));
  /* A key is a fixed width, and the check enforcing that width ran on the COPY, so a value handed
     where a 32-byte key belongs was duplicated in full and only then refused. MEASURED by allocation,
     because the copy is fast enough that a time budget separating it from a passing run would be a few
     milliseconds wide; `arrayBuffers` counts exactly the pool a Buffer copy comes from. */
  var oversizeKey = Buffer.alloc(64 * 1024 * 1024, 0x41);
  var allocBefore = process.memoryUsage().arrayBuffers;
  var oversizeCode = codeOf(function () {
    pki.hpke.seal(IDS, oversizeKey, {}, Buffer.alloc(0), Buffer.from("x"));
  });
  var allocGrewMiB = (process.memoryUsage().arrayBuffers - allocBefore) / (1024 * 1024);
  check("a value far wider than a key is refused before it is copied (" + oversizeCode + ", " +
    allocGrewMiB.toFixed(1) + " MiB allocated)",
  oversizeCode === "hpke/bad-key" && allocGrewMiB < 1);
  /* CONTROL: the width check still refuses a key that is merely WRONG rather than enormous, which is
     the case the early bound must not swallow, and a right-width key still works. */
  check("CONTROL a wrong-width key is still refused, and a right-width one still seals",
    codeOf(function () { pki.hpke.seal(IDS, Buffer.alloc(31, 1), {}, Buffer.alloc(0), Buffer.from("x")); }) === "hpke/bad-key" &&
    codeOf(function () { pki.hpke.seal(IDS, Buffer.alloc(33, 1), {}, Buffer.alloc(0), Buffer.from("x")); }) === "hpke/bad-key" &&
    (function () {
      var ok = pki.hpke.seal(IDS, kp.publicKey, {}, Buffer.alloc(0), Buffer.from("hello"));
      return pki.hpke.open(IDS, ok.enc, kp.privateKey, {}, Buffer.alloc(0), ok.ct).toString() === "hello";
    })());
  /* An encapsulated key is a fixed width too, and the checks enforcing it read it off the COPY, so an
     oversized `enc` was duplicated before being refused. The setup path copied it a second time, which
     made two copies of one value and left the outer one unbounded. */
  var encBefore = process.memoryUsage().arrayBuffers;
  var oversizeEncCode = codeOf(function () {
    pki.hpke.open(IDS, oversizeKey, kp.privateKey, {}, Buffer.alloc(0), o.ct);
  });
  var encGrewMiB = (process.memoryUsage().arrayBuffers - encBefore) / (1024 * 1024);
  check("an oversized encapsulated key is refused before it is copied (" + oversizeEncCode + ", " +
    encGrewMiB.toFixed(1) + " MiB allocated)",
  oversizeEncCode === "hpke/bad-key" && encGrewMiB < 1);

  /* The SENDER's subject is its recipient key, and it has to be taken before the options bag is read,
     because reading that bag runs caller code. A getter on `opts.info` that copied another recipient's
     key over the buffer had the setup encapsulate to THAT recipient while the caller had named the
     first: measured, a sender naming A produced a message only B could open, and every width check
     passed because both keys are the same width. The verdict is not a refusal, it is a message for the
     wrong party, so the vector asks WHO can open it rather than whether the call threw. `setupR` takes
     its ciphertext first for the same reason; this is the sender side of one rule. */
  var recipA = require("crypto").generateKeyPairSync("x25519");
  var recipB = require("crypto").generateKeyPairSync("x25519");
  var pkRecipA = Buffer.from(recipA.publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  var pkRecipB = recipB.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  var swapOpts = { get info() { pkRecipB.copy(pkRecipA); return Buffer.alloc(0); } };
  var swapped = pki.hpke.setupS(IDS, pkRecipA, swapOpts);
  var swappedCt = swapped.context.seal(Buffer.alloc(0), Buffer.from("secret"));
  function opensFor(priv) {
    try {
      return pki.hpke.open(IDS, swapped.enc, priv, {}, Buffer.alloc(0), swappedCt).toString();
    } catch (e) { return e.code || e.name; }
  }
  check("an option getter cannot swap the recipient a sender setup encapsulates to",
    opensFor(recipA.privateKey) === "secret" && opensFor(recipB.privateKey) === "hpke/open-failed");

  /* A supplied `pkm` must match the `skm` beside it. That rule was applied to an OWN property only, so
     a key pair carrying `pkm` on its PROTOTYPE had the check skipped rather than applied: the field was
     read as absent. `skm` on the line above it was always read through the prototype, so the two fields
     disagreed about what counts as supplied. Both are now read the same way, once each. */
  var rawPair = require("crypto").generateKeyPairSync("x25519");
  var rawSk = rawPair.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
  var rawPk = rawPair.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  var sealedToRaw = pki.hpke.seal(IDS, rawPair.publicKey, {}, Buffer.alloc(0), Buffer.from("hello"));
  function openWith(sk) {
    try {
      return pki.hpke.open(IDS, sealedToRaw.enc, sk, {}, Buffer.alloc(0), sealedToRaw.ct).toString();
    } catch (e) { return e.code || e.name; }
  }
  function inheriting(pkm) { var o2 = Object.create({ pkm: pkm }); o2.skm = rawSk; return o2; }
  check("a mismatching pkm is refused whether it is the key pair's own property or inherited",
    openWith({ skm: rawSk, pkm: Buffer.alloc(32, 0xff) }) === "hpke/bad-key" &&
    openWith(inheriting(Buffer.alloc(32, 0xff))) === "hpke/bad-key");
  check("CONTROL a MATCHING pkm still opens either way, and a key pair carrying none still opens",
    openWith({ skm: rawSk, pkm: rawPk }) === "hello" &&
    openWith(inheriting(rawPk)) === "hello" &&
    openWith({ skm: rawSk }) === "hello");

  /* CONTROL: the copy is still a COPY, which is what the snapshot is for. A caller overwriting its own
     buffer after the call must not change what was sealed, and reading the form rather than the bytes
     would have made the view share memory with the caller. */
  var mutable = Buffer.alloc(16, 0x61);
  var sealedFromMutable = pki.hpke.seal(IDS, kp.publicKey, { info: mutable }, mutable, Buffer.from("hello"));
  mutable.fill(0x62);
  check("CONTROL overwriting the caller's buffer after the call does not change what was sealed",
    pki.hpke.open(IDS, sealedFromMutable.enc, kp.privateKey, { info: Buffer.alloc(16, 0x61) },
      Buffer.alloc(16, 0x61), sealedFromMutable.ct).toString() === "hello");
  // A flipped ciphertext byte -> hpke/open-failed (no plaintext).
  var bad = Buffer.from(o.ct); bad[0] ^= 1;
  check("flipped ciphertext -> hpke/open-failed", codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, {}, Buffer.from("aad"), bad); }) === "hpke/open-failed");
  // Every setup option narrows or authenticates. A misspelled `psk` leaves a psk-mode setup with no
  // pre-shared key and a misspelled `senderKey` leaves an auth-mode setup unauthenticated -- and
  // both then fail naming the field the caller believes they supplied, which is the least useful
  // thing to be told.
  check("an unknown seal option -> hpke/bad-input",
    codeOf(function () { pki.hpke.seal(IDS, kp.publicKey, { psks: Buffer.alloc(32) }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/bad-input");
  check("an unknown open option -> hpke/bad-input",
    codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, { senderPubKey: kp.publicKey }, Buffer.from("aad"), o.ct); }) === "hpke/bad-input");
  // The two ends read the same object from OPPOSITE sides, so each has its own table rather than
  // their union. A union recognizes every name at both ends and therefore accepts the one that can
  // do nothing where it was passed -- silently, which is the failure these tables exist to remove.
  // Handing the sender the recipient's option is usually a misdirected auth-mode setup: the caller
  // believes they authenticated, and a union would let them believe it.
  check("the RECIPIENT's senderPublicKey is refused at the sender end, not ignored",
    codeOf(function () { pki.hpke.seal(IDS, kp.publicKey, { mode: S.MODE.AUTH, senderPublicKey: kp.publicKey }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/bad-input");
  check("the SENDER's senderKey is refused at the recipient end, not ignored",
    codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, { senderKey: kp.privateKey }, Buffer.from("aad"), o.ct); }) === "hpke/bad-input");
  check("...and so is the sender-only test-vector seam `eph`",
    codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, { eph: kp }, Buffer.from("aad"), o.ct); }) === "hpke/bad-input");
  // An option that belongs to THIS end but to another mode is refused too, never left unused:
  // a senderKey in base mode is a caller who believes the exchange is authenticated.
  check("senderKey in base mode -> hpke/bad-input",
    codeOf(function () { pki.hpke.seal(IDS, kp.publicKey, { senderKey: kp.privateKey }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/bad-input");
  check("senderKey in psk mode -> hpke/bad-input",
    codeOf(function () { pki.hpke.seal(IDS, kp.publicKey, { mode: S.MODE.PSK, psk: Buffer.alloc(32, 1), pskId: Buffer.from("id"), senderKey: kp.privateKey }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/bad-input");
  check("senderPublicKey in base mode -> hpke/bad-input",
    codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, { senderPublicKey: kp.publicKey }, Buffer.from("aad"), o.ct); }) === "hpke/bad-input");
  check("senderKey: undefined and senderPublicKey: null in base mode are absent", (function () {
    var a = pki.hpke.setupS(IDS, kp.publicKey, { senderKey: undefined });
    var c = a.context.seal(Buffer.alloc(0), Buffer.from("absent"));
    return pki.hpke.setupR(IDS, a.enc, kp.privateKey, { senderPublicKey: null }).open(Buffer.alloc(0), c).toString() === "absent";
  })());
  // eph is { skm, pkm } or absent (undefined / null); a falsy junk value is not "absent".
  check("eph: 0 -> hpke/bad-input", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { eph: 0 }); }) === "hpke/bad-input");
  check("eph: \"\" -> hpke/bad-input", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { eph: "" }); }) === "hpke/bad-input");
  check("eph: null is absent (a fresh ephemeral is generated)", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { eph: null }); }) === "NO-THROW");
  // The message says where the option belongs, because "unknown option" about a real option name a
  // caller read in these docs is the least useful way to say it.
  var misdirected = (function () {
    try { pki.hpke.seal(IDS, kp.publicKey, { senderPublicKey: kp.publicKey }, Buffer.alloc(0), Buffer.alloc(1)); return ""; }
    catch (e) { return e.message; }
  })();
  check("...and the refusal says the option belongs to the other end",
    misdirected.indexOf("other end of the exchange") > 0);
  // Wrong AAD -> hpke/open-failed.
  check("wrong aad -> hpke/open-failed", codeOf(function () { pki.hpke.open(IDS, o.enc, kp.privateKey, {}, Buffer.from("other"), o.ct); }) === "hpke/open-failed");
  // PSK inconsistency (RFC 9180 sec. 5.1): psk without psk_id, and a PSK in base mode.
  check("psk without psk_id -> hpke/inconsistent-psk", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { mode: S.MODE.PSK, psk: Buffer.from("0123456789abcdef0123456789abcdef") }); }) === "hpke/inconsistent-psk");
  check("psk in base mode -> hpke/inconsistent-psk", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { psk: Buffer.from("x"), pskId: Buffer.from("id") }); }) === "hpke/inconsistent-psk");
  check("psk mode without a psk -> hpke/inconsistent-psk", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { mode: S.MODE.PSK }); }) === "hpke/inconsistent-psk");
  // Unknown suite id -> hpke/unknown-suite (no default fall-through).
  check("unknown KEM id -> hpke/unknown-suite", codeOf(function () { pki.hpke.setupS({ kem: 0x9999, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM }, kp.publicKey, {}); }) === "hpke/unknown-suite");
  check("unknown KDF id -> hpke/unknown-suite", codeOf(function () { pki.hpke.setupS({ kem: IDS.kem, kdf: 0x9999, aead: S.AEAD.AES_128_GCM }, kp.publicKey, {}); }) === "hpke/unknown-suite");
  // DHKEM(P-384) (0x0011) is offered now that a known-answer vector reaches it: draft-ietf-hpke-pq-05
  // A.8 pairs it with SHAKE256 and testAppendixAEverySuite drives that whole suite, which is what proves
  // the KEM's own ExtractAndExpand over HKDF-SHA384. The key schedule it is paired with here has its own
  // vectors (A.3 and the RFC 9180 set), so each half of the composition is covered.
  var p384 = { kem: S.KEM.DHKEM_P384_HKDF_SHA384, kdf: S.KDF.HKDF_SHA384, aead: S.AEAD.AES_256_GCM };
  var p384kp = pki.hpke.generateKeyPair(p384.kem);
  var o384p = pki.hpke.seal(p384, p384kp.publicKey, {}, Buffer.from("aad"), Buffer.from("p384"));
  check("DHKEM(P-384) 0x0011 round-trips, and its sizes are RFC 9180 Table 2's",
    S.KEM.DHKEM_P384_HKDF_SHA384 === 0x0011 &&
    p384kp.publicKey.length === 97 && p384kp.privateKey.length === 48 && o384p.enc.length === 97 &&
    pki.hpke.open(p384, o384p.enc, { skm: p384kp.privateKey }, {}, Buffer.from("aad"), o384p.ct).toString() === "p384");
  check("DHKEM(P-384) shared secret is Nsecret 48", pki.hpke.encap(p384.kem, p384kp.publicKey).sharedSecret.length === 48);
  var sha384 = { kem: IDS.kem, kdf: S.KDF.HKDF_SHA384, aead: S.AEAD.AES_128_GCM };
  var o384 = pki.hpke.seal(sha384, kp.publicKey, {}, Buffer.from("aad"), Buffer.from("sha384"));
  check("HKDF-SHA384 KDF 0x0002 round-trips on a DHKEM suite", S.KDF.HKDF_SHA384 === 0x0002 &&
    pki.hpke.open(sha384, o384.enc, kp.privateKey, {}, Buffer.from("aad"), o384.ct).toString() === "sha384");
  // The PQ/T hybrid KEMs of draft-ietf-hpke-pq-05 sec. 4 are now registered and proven against the
  // Appendix B known answers of draft-irtf-cfrg-concrete-hybrid-kems-04; hpke-hybrid.test.js holds those
  // vectors. What this asserts here is that they are reached as KEMs rather than refused, and that a
  // DHKEM public key is not accepted for one: the sizes differ by more than a kilobyte, so a caller
  // passing the wrong key gets a typed refusal rather than a combiner running over the wrong halves.
  [0x0050, 0x0051, 0x647a].forEach(function (id) {
    check("hybrid KEM 0x" + id.toString(16) + " is registered", codeOf(function () { pki.hpke.generateKeyPair(id); }) === "NO-THROW");
    check("hybrid KEM 0x" + id.toString(16) + " refuses a DHKEM public key",
      codeOf(function () { pki.hpke.setupS({ kem: id, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM }, kp.publicKey, {}); }) === "hpke/bad-key");
  });
  // SHAKE128 (0x0010) and SHAKE256 (0x0011) are key-scheduled through CombineSecrets_OneStage and driven
  // by Appendix A.7, A.8, A.11 and A.12. The TurboSHAKE rows of the same table are not offered, because
  // no released OpenSSL exposes the XOF; their code points must fail closed rather than be scheduled as
  // if they were HKDF.
  [0x0012, 0x0013].forEach(function (id) {
    check("TurboSHAKE KDF 0x" + id.toString(16) + " -> hpke/unknown-suite",
      codeOf(function () { pki.hpke.setupS({ kem: IDS.kem, kdf: id, aead: S.AEAD.AES_128_GCM }, kp.publicKey, {}); }) === "hpke/unknown-suite");
  });
  [0x0010, 0x0011].forEach(function (id) {
    check("single-stage KDF 0x" + id.toString(16) + " is key-scheduled, not refused",
      codeOf(function () { pki.hpke.setupS({ kem: IDS.kem, kdf: id, aead: S.AEAD.AES_128_GCM }, kp.publicKey, {}); }) === "NO-THROW");
  });
  // An unknown mode must be rejected, not silently key-scheduled with a bad mode
  // byte (RFC 9180 sec. 5.1 defines exactly base / psk / auth / auth-psk).
  check("unknown mode (setupS) -> hpke/unknown-mode", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { mode: 7 }); }) === "hpke/unknown-mode");
  check("unknown mode (setupR) -> hpke/unknown-mode", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), kp.privateKey, { mode: 7 }); }) === "hpke/unknown-mode");
  // The serialized private-key form is { skm, pkm }; a bare buffer must fail
  // closed as a typed error, never a raw node createPublicKey throw.
  check("raw private-key buffer -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), Buffer.alloc(32), {}); }) === "hpke/bad-key");
  // Auth modes require the sender's key; its absence must be a clear typed error
  // (RFC 9180 sec. 5.1.3), never a raw throw out of the key-import path.
  check("auth setupS without senderKey -> hpke/auth-key-required", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, { mode: S.MODE.AUTH }); }) === "hpke/auth-key-required");
  check("auth setupR without senderPublicKey -> hpke/auth-key-required", codeOf(function () { var o = pki.hpke.setupS(IDS, kp.publicKey, {}); return pki.hpke.setupR(IDS, o.enc, kp.privateKey, { mode: S.MODE.AUTH }); }) === "hpke/auth-key-required");
  // A missing / undefined recipient public key must fail closed as a typed error.
  check("undefined recipient public key -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(IDS, undefined, {}); }) === "hpke/bad-key");
  // A missing / non-object suiteIds must fail closed, not throw a raw TypeError.
  check("undefined suiteIds -> hpke/unknown-suite", codeOf(function () { pki.hpke.setupS(undefined, kp.publicKey, {}); }) === "hpke/unknown-suite");
  check("null suiteIds (setupR) -> hpke/unknown-suite", codeOf(function () { pki.hpke.setupR(null, Buffer.alloc(32, 0), kp.privateKey, {}); }) === "hpke/unknown-suite");
  // A suiteIds missing a member (undefined code point) must report unknown-suite,
  // not crash the error path formatting an undefined id.
  check("suiteIds missing aead -> hpke/unknown-suite", codeOf(function () { pki.hpke.setupS({ kem: IDS.kem, kdf: IDS.kdf }, kp.publicKey, {}); }) === "hpke/unknown-suite");
  // export length must be a non-negative integer: a negative / fractional / NaN
  // length must fail closed, never silently return empty or throw raw.
  check("export negative length -> hpke/export-length", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, {}).context.export(Buffer.alloc(0), -1); }) === "hpke/export-length");
  check("export fractional length -> hpke/export-length", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, {}).context.export(Buffer.alloc(0), 1.5); }) === "hpke/export-length");
  // Role separation (RFC 9180 sec. 5.2): a sender and recipient derive the SAME
  // key + base_nonce, so a recipient must never seal (it would reuse the sender's
  // nonce) and a sender must never open. ContextS.seal / ContextR.open only.
  var sCtx = pki.hpke.setupS(IDS, kp.publicKey, {});
  var rCtx = pki.hpke.setupR(IDS, sCtx.enc, kp.privateKey, {});
  check("recipient context seal -> hpke/wrong-role", codeOf(function () { rCtx.seal(Buffer.alloc(0), Buffer.from("x")); }) === "hpke/wrong-role");
  check("sender context open -> hpke/wrong-role", codeOf(function () { sCtx.context.open(Buffer.alloc(0), Buffer.alloc(20)); }) === "hpke/wrong-role");
  // Export-only AEAD 0xFFFF: seal throws, export works.
  var exp = pki.hpke.setupS({ kem: IDS.kem, kdf: IDS.kdf, aead: S.AEAD.EXPORT_ONLY }, kp.publicKey, {});
  check("export-only seal -> hpke/export-only", codeOf(function () { exp.context.seal(Buffer.alloc(0), Buffer.from("x")); }) === "hpke/export-only");
  check("export-only export works", Buffer.isBuffer(exp.context.export(Buffer.from("ctx"), 32)) && exp.context.export(Buffer.from("ctx"), 32).length === 32);
  // Message limit (RFC 9180 sec. 5.2): a context at the max seq throws on the next seal.
  var ctx = pki.hpke.setupS(IDS, kp.publicKey, {}).context;
  ctx._seq = (1n << 96n) - 1n;
  check("seq overflow -> hpke/message-limit", codeOf(function () { ctx.seal(Buffer.alloc(0), Buffer.from("x")); }) === "hpke/message-limit");
  // A malformed encapsulated key (wrong length) -> hpke/bad-key.
  check("bad enc length -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(8), { skm: Buffer.alloc(32), pkm: Buffer.alloc(32) }, {}); }) === "hpke/bad-key");
  // A well-formed-length but low-order / invalid encapsulated point: the KEM
  // Diffie-Hellman fails during derivation. It must surface as a typed
  // hpke/bad-key, never a raw node ERR_OSSL_FAILED_DURING_DERIVATION escaping
  // the decap path (RFC 9180 sec. 4.1: Decap raises an error on DH failure).
  check("low-order enc point -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), kp.privateKey, {}); }) === "hpke/bad-key");
}

function testAdversarialBranches() {
  var crypto = require("crypto");
  var kp = crypto.generateKeyPairSync("x25519");
  var ecKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var P256 = { kem: S.KEM.DHKEM_P256_HKDF_SHA256, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM };
  // Fresh-ephemeral EC path (no injected eph): DHKEM(P-256) key generation +
  // SerializePublicKey (0x04 || x || y) + on-curve import must round-trip, so a
  // KeyObject recipient (public for setupS, private for setupR) also serializes.
  var ecOut = pki.hpke.seal(P256, ecKp.publicKey, {}, Buffer.from("aad"), Buffer.from("p256-msg"));
  check("P-256 fresh-ephemeral round-trip", pki.hpke.open(P256, ecOut.enc, ecKp.privateKey, {}, Buffer.from("aad"), ecOut.ct).toString() === "p256-msg");
  // A serialized EC public key of the right length but not an uncompressed 0x04
  // point must fail closed (RFC 9180 sec. 7.1.4), never be imported.
  check("P-256 non-0x04 point -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(P256, Buffer.alloc(65), {}); }) === "hpke/bad-key");
  // A 0x04-tagged EC point whose coordinates are not on the curve: node's key
  // import raises a raw error that must be surfaced as a typed hpke/bad-key.
  var offCurve = Buffer.alloc(65); offCurve[0] = 0x04;
  check("P-256 off-curve 0x04 point -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(P256, offCurve, {}); }) === "hpke/bad-key");
  // A serialized private key whose scalar is the wrong length yields malformed
  // PKCS#8 DER: node's createPrivateKey raises a raw error that must surface typed.
  check("short X25519 private scalar -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), { skm: Buffer.alloc(16), pkm: Buffer.alloc(32) }, {}); }) === "hpke/bad-key");
  // A non-buffer, non-{skm,pkm} value handed as the recipient private key must
  // fail closed as a typed error, never let node's createPublicKey throw raw.
  check("plain-object private key -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), {}, {}); }) === "hpke/bad-key");
  check("null private key -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 0), null, {}); }) === "hpke/bad-key");
  // ...and likewise for a non-buffer, non-{pkm} recipient public key.
  check("plain-object public key -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(IDS, {}, {}); }) === "hpke/bad-key");
  // Export length is bounded by RFC 5869 (255*Nh); a request past it fails closed
  // BEFORE any allocation, never truncates or returns short output. Nh=32 (SHA256).
  var ctxE = pki.hpke.setupS(IDS, kp.publicKey, {}).context;
  check("export length > 255*Nh -> hpke/export-length", codeOf(function () { ctxE.export(Buffer.alloc(0), 255 * 32 + 1); }) === "hpke/export-length");
  // Past 65535 as well, where the labeled info's own two-byte length encoding is what first cannot hold
  // the request. The verdict is still the 255*Nh one: 8161 and 70000 are both too long for the same
  // reason, and 8161 alone leaves the encodable range untested.
  check("export length over 65535 still reports 255*Nh, not an encoding width",
    codeOf(function () { ctxE.export(Buffer.alloc(0), 70000); }) === "hpke/export-length");
  // A RECIPIENT context for an export-only AEAD must refuse open (role check first,
  // then export-only): the export-only guard must hold on the recipient side too.
  var expIds = { kem: IDS.kem, kdf: IDS.kdf, aead: S.AEAD.EXPORT_ONLY };
  var exS = pki.hpke.setupS(expIds, kp.publicKey, {});
  var exR = pki.hpke.setupR(expIds, exS.enc, kp.privateKey, {});
  check("export-only recipient open -> hpke/export-only", codeOf(function () { exR.open(Buffer.alloc(0), Buffer.alloc(20)); }) === "hpke/export-only");
  // A ciphertext shorter than the AEAD tag on a recipient context must fail closed
  // as hpke/open-failed, never index a negative-length tag subarray.
  var sc = pki.hpke.setupS(IDS, kp.publicKey, {});
  var rc = pki.hpke.setupR(IDS, sc.enc, kp.privateKey, {});
  check("recipient open ct shorter than tag -> hpke/open-failed", codeOf(function () { rc.open(Buffer.alloc(0), Buffer.alloc(5)); }) === "hpke/open-failed");
  // A node KeyObject on the WRONG curve for the suite (an X25519 key handed to a
  // P-256 suite): its JWK export lacks the coordinate the suite's
  // SerializePublicKey requires (an OKP key has no EC y), so the coordinate guard
  // raises a typed error. That HpkeError must be surfaced unchanged as
  // hpke/bad-key, never swallowed or re-wrapped as a raw node error.
  check("setupS curve-mismatched public KeyObject -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(P256, kp.publicKey, {}); }) === "hpke/bad-key");
  check("setupR curve-mismatched private KeyObject -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(P256, Buffer.alloc(65), kp.privateKey, {}); }) === "hpke/bad-key");
  // opts is optional (RFC 9180 base mode needs no info/psk/senderKey): omitting the
  // argument entirely on both setup calls must default cleanly and still round-trip.
  var sNo = pki.hpke.setupS(IDS, kp.publicKey);
  var rNo = pki.hpke.setupR(IDS, sNo.enc, kp.privateKey);
  check("setupS/setupR with opts omitted round-trip", rNo.open(Buffer.alloc(0), sNo.context.seal(Buffer.alloc(0), Buffer.from("no-opts"))).toString() === "no-opts");
}

var pqVectors = require("../fixtures/hpke/draft-hpke-pq-05-vectors.json");
var ML768 = { kem: S.KEM.ML_KEM_768, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM };

function testMlKemKat() {
  // draft-ietf-hpke-pq-05 Appendix A.1 / A.2 / A.3 (ML-KEM-512 / -768 / -1024). The recipient
  // side is a complete known answer: the vector's enc decapsulated under its 64-byte seed, the
  // key schedule, all ten opens and all five exports. node:crypto takes no encapsulation
  // randomness, so the sender side is proven by round trip against the same seed.
  // The fixture carries every Appendix A suite; this one is about the three pure-ML-KEM sections, whose
  // recipient shape (a 64-byte seed, pkm optional) and Nsecret of 32 are asserted below.
  // A.13 is also a pure ML-KEM suite but pairs it with TurboSHAKE256, so the KDF is part of the filter.
  var PURE_ML_KEM = [S.KEM.ML_KEM_512, S.KEM.ML_KEM_768, S.KEM.ML_KEM_1024];
  var HKDF = [S.KDF.HKDF_SHA256, S.KDF.HKDF_SHA384, S.KDF.HKDF_SHA512];
  var fails = [], n = 0;
  pqVectors.forEach(function (v) {
    if (PURE_ML_KEM.indexOf(v.kem_id) < 0 || HKDF.indexOf(v.kdf_id) < 0) return;
    var ids = { kem: v.kem_id, kdf: v.kdf_id, aead: v.aead_id };
    var problems = [];
    try {
      var r = pki.hpke.setupR(ids, hx(v.enc), { skm: hx(v.skRm), pkm: hx(v.pkRm) }, { info: hx(v.info) });
      v.encryptions.forEach(function (e) { if (!eq(r.open(hx(e.aad), hx(e.ct)), e.pt)) problems.push("open@" + e.seq); });
      v.exports.forEach(function (x) { if (!eq(r.export(hx(x.exporter_context), x.L), x.exported_value)) problems.push("export"); });
      var s = pki.hpke.setupS(ids, hx(v.pkRm), { info: hx(v.info) });
      if (s.enc.length !== hx(v.enc).length) problems.push("enc-length");
      if (s.sharedSecret.length !== 32) problems.push("Nsecret");
      // pkm is optional for an ML-KEM recipient: the seed alone determines the encapsulation key.
      var r2 = pki.hpke.setupR(ids, s.enc, { skm: hx(v.skRm) }, { info: hx(v.info) });
      if (r2.open(Buffer.from("a"), s.context.seal(Buffer.from("a"), Buffer.from("pq"))).toString() !== "pq") problems.push("round-trip");
    } catch (e) { problems.push("THREW:" + (e.code || e.message)); }
    if (problems.length) fails.push(v.section + ": " + problems.slice(0, 4).join(","));
    n++;
  });
  check("HPKE ML-KEM: all " + n + " draft-ietf-hpke-pq-05 Appendix A pure-ML-KEM vectors match" + (fails.length ? " -- " + fails.join("; ") : ""), fails.length === 0 && n === 3);
  check("the ML-KEM code points are the IANA ones", S.KEM.ML_KEM_512 === 0x0040 && S.KEM.ML_KEM_768 === 0x0041 && S.KEM.ML_KEM_1024 === 0x0042);
}

function testMlKemRobustness() {
  var crypto = require("crypto");
  var v = pqVectors[1], pkRm = hx(v.pkRm), skRm = hx(v.skRm);
  var kp = crypto.generateKeyPairSync("ml-kem-768"), kp512 = crypto.generateKeyPairSync("ml-kem-512");
  var x = crypto.generateKeyPairSync("x25519");
  var A = Buffer.from("aad"), M = Buffer.from("ml-kem");
  function roundTrip(ids, pk, sk, opts) {
    var o = pki.hpke.seal(ids, pk, opts || {}, A, M);
    return pki.hpke.open(ids, o.enc, sk, opts || {}, A, o.ct).toString() === "ml-kem";
  }
  // Every recipient shape: a public KeyObject, a private KeyObject (its public half is taken),
  // { pkm }, and the raw encapsulation key; { skm } with and without pkm, and a private KeyObject.
  check("ML-KEM-768 round trip: public KeyObject -> private KeyObject", roundTrip(ML768, kp.publicKey, kp.privateKey));
  check("ML-KEM-768 round trip: private KeyObject as the recipient public key", roundTrip(ML768, kp.privateKey, kp.privateKey));
  check("ML-KEM-768 round trip: { pkm } -> { skm, pkm }", roundTrip(ML768, { pkm: pkRm }, { skm: skRm, pkm: pkRm }));
  check("ML-KEM-768 round trip: raw pk -> { skm }", roundTrip(ML768, pkRm, { skm: skRm }));
  // The mode and KDF/AEAD axes are not single-config on the new KEM.
  var psk = { mode: S.MODE.PSK, psk: Buffer.from("0123456789abcdef0123456789abcdef"), pskId: Buffer.from("id") };
  check("ML-KEM-768 psk mode round trip", roundTrip(ML768, pkRm, { skm: skRm }, psk));
  var ml1024 = { kem: S.KEM.ML_KEM_1024, kdf: S.KDF.HKDF_SHA512, aead: S.AEAD.CHACHA20_POLY1305 };
  check("ML-KEM-1024 / HKDF-SHA512 / ChaCha20Poly1305 round trip", roundTrip(ml1024, hx(pqVectors[2].pkRm), { skm: hx(pqVectors[2].skRm) }));
  var exportOnly = { kem: S.KEM.ML_KEM_512, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.EXPORT_ONLY };
  var exS = pki.hpke.setupS(exportOnly, hx(pqVectors[0].pkRm), {});
  var exR = pki.hpke.setupR(exportOnly, exS.enc, { skm: hx(pqVectors[0].skRm) }, {});
  check("ML-KEM-512 export-only: both ends export the same secret", exS.context.export(Buffer.from("c"), 48).equals(exR.export(Buffer.from("c"), 48)));
  // draft-ietf-hpke-pq-05 sec. 7.2: the ML-KEM KEMs define no AuthEncap / AuthDecap. Both
  // ends refuse the auth modes BEFORE asking for the key the mode would need, so the caller
  // learns the mode is unavailable rather than that a key is missing.
  check("auth setupS on ML-KEM -> hpke/auth-unsupported", codeOf(function () { pki.hpke.setupS(ML768, pkRm, { mode: S.MODE.AUTH }); }) === "hpke/auth-unsupported");
  check("auth-psk setupS on ML-KEM -> hpke/auth-unsupported", codeOf(function () { pki.hpke.setupS(ML768, pkRm, { mode: S.MODE.AUTH_PSK, senderKey: kp.privateKey }); }) === "hpke/auth-unsupported");
  var o = pki.hpke.setupS(ML768, pkRm, {});
  check("auth setupR on ML-KEM -> hpke/auth-unsupported", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: skRm }, { mode: S.MODE.AUTH }); }) === "hpke/auth-unsupported");
  check("auth-psk setupR on ML-KEM -> hpke/auth-unsupported", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: skRm }, { mode: S.MODE.AUTH_PSK, senderPublicKey: kp.publicKey }); }) === "hpke/auth-unsupported");
  // There is no fixed-ephemeral ML-KEM encapsulation: an `eph` on an ML-KEM suite is refused,
  // never ignored, so a caller cannot believe a vector drove the sender when the runtime did.
  check("eph on an ML-KEM suite -> hpke/bad-input", codeOf(function () { pki.hpke.setupS(ML768, pkRm, { eph: { skm: skRm, pkm: pkRm } }); }) === "hpke/bad-input");
  check("eph: 0 on an ML-KEM suite -> hpke/bad-input", codeOf(function () { pki.hpke.setupS(ML768, pkRm, { eph: 0 }); }) === "hpke/bad-input");
  check("eph: null on an ML-KEM suite is absent", codeOf(function () { pki.hpke.setupS(ML768, pkRm, { eph: null }); }) === "NO-THROW");
  // Encapsulation-key checks (FIPS 203 sec. 7.2): the length, the modulus (a coefficient equal
  // to q is not canonical), and a key of another parameter set.
  check("pkRm one byte short -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(ML768, pkRm.subarray(1), {}); }) === "hpke/bad-key");
  var q = Buffer.from(pkRm); q[0] = 0x01; q[1] = (q[1] & 0xf0) | 0x0d;
  check("pkRm with a coefficient equal to q -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(ML768, q, {}); }) === "hpke/bad-key");
  var qm1 = Buffer.from(pkRm); qm1[0] = 0x00; qm1[1] = (qm1[1] & 0xf0) | 0x0d;
  check("...while a coefficient of q-1 is canonical and accepted", codeOf(function () { pki.hpke.setupS(ML768, qm1, {}); }) === "NO-THROW");
  check("an ML-KEM-512 key under the ML-KEM-768 suite -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(ML768, hx(pqVectors[0].pkRm), {}); }) === "hpke/bad-key");
  check("an ML-KEM-512 KeyObject under the ML-KEM-768 suite -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(ML768, kp512.publicKey, {}); }) === "hpke/bad-key");
  check("an ML-KEM-512 private KeyObject under the ML-KEM-768 suite -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, kp512.privateKey, {}); }) === "hpke/bad-key");
  check("an X25519 KeyObject under an ML-KEM suite (sender) -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(ML768, x.publicKey, {}); }) === "hpke/bad-key");
  check("an X25519 KeyObject under an ML-KEM suite (recipient) -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, x.privateKey, {}); }) === "hpke/bad-key");
  check("an ML-KEM KeyObject under a DHKEM suite (sender) -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, {}); }) === "hpke/bad-key");
  check("an ML-KEM KeyObject under a DHKEM suite (recipient) -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, Buffer.alloc(32, 1), kp.privateKey, {}); }) === "hpke/bad-key");
  // Ciphertext check (FIPS 203 sec. 7.3): the length is refused typed; a right-length garbage
  // ciphertext is implicitly rejected into a wrong secret and the AEAD then refuses.
  check("enc one byte short -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc.subarray(1), { skm: skRm }, {}); }) === "hpke/bad-key");
  check("enc one byte long -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, Buffer.concat([o.enc, Buffer.alloc(1)]), { skm: skRm }, {}); }) === "hpke/bad-key");
  var ct = o.context.seal(A, M);
  check("right-length garbage enc -> hpke/open-failed", codeOf(function () { pki.hpke.open(ML768, Buffer.alloc(o.enc.length, 7), { skm: skRm }, {}, A, ct); }) === "hpke/open-failed");
  check("a flipped ML-KEM ciphertext byte -> hpke/open-failed", codeOf(function () { var bad = Buffer.from(o.enc); bad[100] ^= 1; pki.hpke.open(ML768, bad, { skm: skRm }, {}, A, ct); }) === "hpke/open-failed");
  // Seed checks: exactly 64 bytes, as a Buffer, inside { skm }.
  check("skm of 63 bytes -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: skRm.subarray(1) }, {}); }) === "hpke/bad-key");
  check("skm of 65 bytes -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: Buffer.concat([skRm, Buffer.alloc(1)]) }, {}); }) === "hpke/bad-key");
  check("skm as a hex string -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: v.skRm }, {}); }) === "hpke/bad-key");
  var otherPk = kp.publicKey.export({ format: "der", type: "spki" }).subarray(-pkRm.length);
  check("{ skm, pkm } with another ML-KEM-768 encapsulation key -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(ML768, o.enc, { skm: skRm, pkm: otherPk }, {}); }) === "hpke/bad-key");
  var bare = (function () { try { pki.hpke.setupR(ML768, o.enc, skRm, {}); return ""; } catch (e) { return e.code + " " + e.message; } })();
  check("a bare seed buffer -> hpke/bad-key naming the { skm } seed shape", bare.indexOf("hpke/bad-key") === 0 && bare.indexOf("seed") > 0);
}

function testSerializedPrivateKeyDoor() {
  // { skm, pkm } is one door for every KEM: skm is the scalar or seed of exactly Nsk bytes, the
  // public key is derived from it, and a supplied pkm must be that key. Before this door a DHKEM
  // recipient given { skm } alone escaped as a raw TypeError, and a wrong-length or foreign pkm
  // was fed straight into kem_context, keying a context that could open nothing.
  var crypto = require("crypto");
  var x = crypto.generateKeyPairSync("x25519"), x2 = crypto.generateKeyPairSync("x25519");
  var skm = Buffer.from(x.privateKey.export({ format: "jwk" }).d, "base64url");
  var pkm = Buffer.from(x.publicKey.export({ format: "jwk" }).x, "base64url");
  var pkm2 = Buffer.from(x2.publicKey.export({ format: "jwk" }).x, "base64url");
  var o = pki.hpke.setupS(IDS, pkm, {});
  var ct = o.context.seal(Buffer.alloc(0), Buffer.from("door"));
  check("X25519 { skm } without pkm derives the public key and opens", pki.hpke.setupR(IDS, o.enc, { skm: skm }, {}).open(Buffer.alloc(0), ct).toString() === "door");
  check("X25519 { skm, pkm } of another key -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, o.enc, { skm: skm, pkm: pkm2 }, {}); }) === "hpke/bad-key");
  check("X25519 { skm, pkm } with a 31-byte pkm -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, o.enc, { skm: skm, pkm: pkm.subarray(1) }, {}); }) === "hpke/bad-key");
  check("X25519 skm of 33 bytes -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(IDS, o.enc, { skm: Buffer.concat([skm, Buffer.alloc(1)]), pkm: pkm }, {}); }) === "hpke/bad-key");
  var ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), ec2 = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var P256 = { kem: S.KEM.DHKEM_P256_HKDF_SHA256, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM };
  var ecJwk = ec.privateKey.export({ format: "jwk" }), ec2Jwk = ec2.publicKey.export({ format: "jwk" });
  var d = Buffer.from(ecJwk.d, "base64url");
  var point = Buffer.concat([Buffer.from([4]), Buffer.from(ecJwk.x, "base64url"), Buffer.from(ecJwk.y, "base64url")]);
  var point2 = Buffer.concat([Buffer.from([4]), Buffer.from(ec2Jwk.x, "base64url"), Buffer.from(ec2Jwk.y, "base64url")]);
  var oe = pki.hpke.setupS(P256, point, {});
  var cte = oe.context.seal(Buffer.alloc(0), Buffer.from("p256"));
  check("P-256 { skm } without pkm derives the public point and opens", pki.hpke.setupR(P256, oe.enc, { skm: d }, {}).open(Buffer.alloc(0), cte).toString() === "p256");
  check("P-256 { skm, pkm } of another key -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(P256, oe.enc, { skm: d, pkm: point2 }, {}); }) === "hpke/bad-key");
  // The same door guards the sender-side seams: the fixed ephemeral and the auth-mode sender key.
  check("eph { skm, pkm } of another key -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(IDS, pkm, { eph: { skm: skm, pkm: pkm2 } }); }) === "hpke/bad-key");
  check("senderKey { skm, pkm } of another key -> hpke/bad-key", codeOf(function () { pki.hpke.setupS(IDS, pkm, { mode: S.MODE.AUTH, senderKey: { skm: skm, pkm: pkm2 } }); }) === "hpke/bad-key");
  check("senderKey { skm } alone authenticates", (function () {
    var a = pki.hpke.setupS(IDS, pkm, { mode: S.MODE.AUTH, senderKey: { skm: skm } });
    var c = a.context.seal(Buffer.alloc(0), Buffer.from("auth"));
    return pki.hpke.setupR(IDS, a.enc, { skm: skm }, { mode: S.MODE.AUTH, senderPublicKey: pkm }).open(Buffer.alloc(0), c).toString() === "auth";
  })());
  // An EC scalar is a key only in [1, n-1]: zero and the group order are refused at the door
  // (node imports both and would reduce the order to zero inside the DH), n-1 is admitted.
  var n = Buffer.from("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", "hex");
  var nm1 = Buffer.from(n); nm1[31] -= 1;
  check("P-256 zero scalar -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(P256, oe.enc, { skm: Buffer.alloc(32) }, {}); }) === "hpke/bad-key");
  check("P-256 scalar equal to n -> hpke/bad-key", codeOf(function () { pki.hpke.setupR(P256, oe.enc, { skm: n }, {}); }) === "hpke/bad-key");
  check("P-256 scalar n-1 is admitted", codeOf(function () { pki.hpke.setupR(P256, oe.enc, { skm: nm1 }, {}); }) === "NO-THROW");
  // The messages name what the door checked, so a refusal that node would also have produced
  // (a wrong-length key, a wrong-length ciphertext) still says which rule refused it.
  function msgOf(fn) { try { fn(); return ""; } catch (e) { return e.code + ": " + e.message; } }
  check("a wrong-length scalar names the byte count", msgOf(function () { pki.hpke.setupR(IDS, o.enc, { skm: skm.subarray(1) }, {}); }).indexOf("32-byte scalar") > 0);
  check("a wrong-length ML-KEM seed names the seed", msgOf(function () { pki.hpke.setupR(ML768, Buffer.alloc(1088), { skm: Buffer.alloc(63) }, {}); }).indexOf("64-byte seed") > 0);
  check("a wrong-length ML-KEM encapsulated key cites the FIPS 203 ciphertext check", msgOf(function () { pki.hpke.setupR(ML768, Buffer.alloc(1087), { skm: hx(pqVectors[1].skRm) }, {}); }).indexOf("FIPS 203 sec. 7.3") > 0);
  check("a wrong-length ML-KEM public key names the byte count", msgOf(function () { pki.hpke.setupS(ML768, Buffer.alloc(1183), {}); }).indexOf("1184 bytes") > 0);
  // A KeyObject is bound to the suite by what it is, not by what its export happens to yield:
  // a P-521 KeyObject under the P-256 suite and a public KeyObject where a private one is due.
  var p521 = crypto.generateKeyPairSync("ec", { namedCurve: "secp521r1" });
  check("a P-521 KeyObject under the P-256 suite (sender) names the mismatch", msgOf(function () { pki.hpke.setupS(P256, p521.publicKey, {}); }).indexOf("not a P-256 key") > 0);
  check("a P-521 KeyObject under the P-256 suite (recipient) names the mismatch", msgOf(function () { pki.hpke.setupR(P256, oe.enc, p521.privateKey, {}); }).indexOf("not a P-256 key") > 0);
  check("a public KeyObject as the DHKEM recipient private key -> hpke/bad-key naming the type", msgOf(function () { pki.hpke.setupR(IDS, o.enc, x.publicKey, {}); }).indexOf("public") > 0);
  var ml = crypto.generateKeyPairSync("ml-kem-768");
  check("a public KeyObject as the ML-KEM recipient private key -> hpke/bad-key naming the type", msgOf(function () { pki.hpke.setupR(ML768, Buffer.alloc(1088), ml.publicKey, {}); }).indexOf("public") > 0);
}

function testOptionsReadOnce() {
  // Every setup option is read once, into a snapshot, before anything decides on it. An accessor
  // that answers differently per read cannot pass one gate with one value and run with another.
  var crypto = require("crypto");
  var kp = crypto.generateKeyPairSync("x25519");
  var modeReads = 0;
  var flipping = {};
  Object.defineProperty(flipping, "mode", { enumerable: true, get: function () { modeReads++; return modeReads === 1 ? S.MODE.AUTH : S.MODE.BASE; } });
  check("a mode accessor answering auth then base is held to its first answer", codeOf(function () { pki.hpke.setupS(IDS, kp.publicKey, flipping); }) === "hpke/auth-key-required" && modeReads === 1);
  var keyReads = 0;
  var vanishing = { mode: S.MODE.AUTH };
  Object.defineProperty(vanishing, "senderKey", { enumerable: true, get: function () { keyReads++; return keyReads === 1 ? kp.privateKey : null; } });
  var a = pki.hpke.setupS(IDS, kp.publicKey, vanishing);
  var c = a.context.seal(Buffer.alloc(0), Buffer.from("once"));
  check("a senderKey accessor is read once and the exchange authenticates with it", keyReads === 1 &&
    pki.hpke.setupR(IDS, a.enc, kp.privateKey, { mode: S.MODE.AUTH, senderPublicKey: kp.publicKey }).open(Buffer.alloc(0), c).toString() === "once");
  // A private KeyObject handed where a public one is due yields its public half only.
  var o = pki.hpke.seal(IDS, kp.privateKey, {}, Buffer.alloc(0), Buffer.from("pub-half"));
  check("an X25519 private KeyObject as the recipient public key encrypts to its public half",
    pki.hpke.open(IDS, o.enc, kp.privateKey, {}, Buffer.alloc(0), o.ct).toString() === "pub-half");
  // The recipient KeyObject's kind is taken from the captured accessor, never from a `type` property
  // the caller's object answers. A private KeyObject carrying an own `type` of "public" is handled as
  // the private key it is, exactly as the unmodified one above.
  var forged = crypto.generateKeyPairSync("x25519");
  Object.defineProperty(forged.privateKey, "type", { value: "public" });
  var fo = null;
  var forgedCode = codeOf(function () { fo = pki.hpke.seal(IDS, forged.privateKey, {}, Buffer.alloc(0), Buffer.from("kind")); });
  check("a private KeyObject answering type 'public' encrypts to its public half (" + forgedCode + ")",
    forgedCode === "NO-THROW" && pki.hpke.open(IDS, fo.enc, forged.privateKey, {}, Buffer.alloc(0), fo.ct).toString() === "kind");
  // And a public KeyObject's own `type` getter is never run.
  var typeReads = 0;
  var counted = crypto.generateKeyPairSync("x25519");
  Object.defineProperty(counted.publicKey, "type", { get: function () { typeReads++; return "public"; } });
  var co = pki.hpke.seal(IDS, counted.publicKey, {}, Buffer.alloc(0), Buffer.from("unread"));
  check("a recipient public KeyObject's own type getter is not read (reads=" + typeReads + ")",
    typeReads === 0 && pki.hpke.open(IDS, co.enc, counted.privateKey, {}, Buffer.alloc(0), co.ct).toString() === "unread");
  // The recipient side asks the same accessor: a public KeyObject answering type "private" is
  // refused as the public key it is.
  var posing = crypto.generateKeyPairSync("x25519");
  Object.defineProperty(posing.publicKey, "type", { value: "private" });
  function msgOf(fn) { try { fn(); return ""; } catch (e) { return e.code + ": " + e.message; } }
  var posingMsg = msgOf(function () { pki.hpke.open(IDS, fo.enc, posing.publicKey, {}, Buffer.alloc(0), fo.ct); });
  check("a public KeyObject answering type 'private' is refused as a public key (" + posingMsg + ")",
    codeOf(function () { pki.hpke.open(IDS, fo.enc, posing.publicKey, {}, Buffer.alloc(0), fo.ct); }) === "hpke/bad-key" &&
    posingMsg.indexOf("\"public\" KeyObject") > 0);
  check("a value that is not a KeyObject as the recipient private key -> hpke/bad-key",
    codeOf(function () { pki.hpke.open(IDS, fo.enc, { type: "private" }, {}, Buffer.alloc(0), fo.ct); }) === "hpke/bad-key");
}

function testExpandFailurePathWipes() {
  // The KDF accumulator a failing export has already built is wiped on the failing path too. The
  // failure is injected at `Buffer.prototype.copy`, which the expand reads live where it trims the
  // accumulator to the requested length, after every block has been computed. The MAC operations
  // themselves are captured at load and a replacement no longer reaches them.
  var crypto = require("crypto");
  var kp = crypto.generateKeyPairSync("x25519");
  var ctx = pki.hpke.setupS(IDS, kp.publicKey, {}).context;
  var expCtx = Buffer.from("ctx");
  var realCopy = Buffer.prototype.copy, seen = [], threw = false, live = false;
  try {
    Object.defineProperty(Buffer.prototype, "copy", {
      value: function () { seen.push(this); throw new Error("injected engine failure"); },
      writable: true, configurable: true,
    });
    // CONTROL, inside the window: the replacement is reached, so the probe below exercises it.
    try { Buffer.alloc(1).copy(Buffer.alloc(1)); }
    catch (ce) { live = ce.message === "injected engine failure"; }
    try { ctx.export(expCtx, 64); }
    catch (e) { threw = e.message === "injected engine failure"; }
  } finally {
    Object.defineProperty(Buffer.prototype, "copy", { value: realCopy, writable: true, configurable: true });
  }
  // Two 32-byte blocks make the 64-byte accumulator, so the length pins that the examined buffer is
  // the accumulator the export built rather than the one-byte buffer the control touched.
  var held = seen.length ? seen[seen.length - 1] : null;
  var wiped = held !== null && held.length === 64 && held.every(function (b) { return b === 0; });
  check("CONTROL the replaced copy is reached, so the expand probe runs against it", live === true);
  check("the KDF accumulator a failing export had built is wiped (" +
    (held === null ? "never reached" : "len " + held.length) + ")", threw && wiped);
}

// The four standalone KEM verbs, asked of EVERY KEM the module registers rather than of a list written
// here. The set comes from pki.hpke.suites.KEM, so a KEM added later is covered by this vector on the
// commit that adds it, and a verb that answers for one family and not another is named here.
//
// The property is a closed loop through the shipped surface: generateKeyPair draws a key pair,
// deriveKeyPair must map that private key back to the same public key, and encap/decap must agree on a
// secret under it. A verb that returns the wrong bytes for the private key passes an "it returned a
// Buffer" check and fails this one.
function testStandaloneKemVerbsEveryKem() {
  var K = pki.hpke.suites.KEM;
  var names = Object.keys(K);
  check("the KEM registry exposes every family the module claims", names.length >= 10);
  names.forEach(function (n) {
    var id = K[n];
    var kp = pki.hpke.generateKeyPair(id);
    check("KV " + n + ": generateKeyPair returns raw public and private keys",
      Buffer.isBuffer(kp.publicKey) && Buffer.isBuffer(kp.privateKey) && kp.privateKey.length > 0);
    var again = pki.hpke.generateKeyPair(id);
    check("KV " + n + ": generateKeyPair draws a fresh key each call",
      !kp.publicKey.equals(again.publicKey));

    // deriveKeyPair takes an IKM, not a private key. It is the DeriveKeyPair of the KEM's own
    // specification: RFC 9180 sec. 7.1.3 for a DHKEM, draft-ietf-hpke-pq sec. 3 and 4 for the
    // post-quantum ones, each running the ikm through a KDF first. So the property here is that it is
    // deterministic in the ikm and that the pair it returns works as a key pair; the conformance of the
    // derivation itself is pinned against published ikm-to-key vectors in testDeriveKeyPairVectors,
    // which is the only check that can tell this function from any other.
    var ikm = Buffer.alloc(40);
    for (var z = 0; z < ikm.length; z++) ikm[z] = (z * 13 + 5) & 0xff;
    var derived = pki.hpke.deriveKeyPair(id, ikm);
    check("KV " + n + ": deriveKeyPair returns raw keys of the registered widths",
      derived.publicKey.length === kp.publicKey.length &&
      derived.privateKey.length === kp.privateKey.length);
    check("KV " + n + ": deriveKeyPair is deterministic in the ikm",
      pki.hpke.deriveKeyPair(id, ikm).publicKey.equals(derived.publicKey) &&
      pki.hpke.deriveKeyPair(id, ikm).privateKey.equals(derived.privateKey));
    var otherIkm = Buffer.from(ikm); otherIkm[0] ^= 0x01;
    check("KV " + n + ": a different ikm gives a different key pair",
      !pki.hpke.deriveKeyPair(id, otherIkm).publicKey.equals(derived.publicKey));
    check("KV " + n + ": and the derived pair is a working key pair",
      pki.hpke.decap(id, pki.hpke.encap(id, derived.publicKey).enc,
        { skm: derived.privateKey }).length > 0);

    var enc = pki.hpke.encap(id, kp.publicKey);
    check("KV " + n + ": encap and decap agree on the shared secret for a generated pair",
      pki.hpke.decap(id, enc.enc, { skm: kp.privateKey }).equals(enc.sharedSecret));
  });
}

// DeriveKeyPair, against the published ikm-to-key vectors. This is the check that distinguishes the
// specified function from any other function of the ikm: RFC 9180's vectors carry (ikmE, skEm, pkEm) and
// (ikmS, skSm, pkSm) for all four DHKEM suites, and draft-ietf-hpke-pq's carry (ikmR, skRm, pkRm) for the
// ML-KEM suites. A round trip through this module would pass for a verb that simply imported its input.
function testDeriveKeyPairVectors() {
  var seen = {};
  var checked = 0;
  function one(kemId, ikmHex, skHex, pkHex, label) {
    var ok = false, why = "";
    try {
      var got = pki.hpke.deriveKeyPair(kemId, Buffer.from(ikmHex, "hex"));
      ok = got.privateKey.equals(Buffer.from(skHex, "hex")) &&
        got.publicKey.equals(Buffer.from(pkHex, "hex"));
    } catch (e) { why = " -- " + (e.code || e.message); }
    if (!ok) check("DKP 0x" + kemId.toString(16) + " " + label + " matches the published key pair" + why, false);
    checked += 1;
    if (ok) seen[kemId] = (seen[kemId] || 0) + 1;
  }
  vectors.forEach(function (v) {
    if (v.ikmE && v.skEm && v.pkEm) one(v.kem_id, v.ikmE, v.skEm, v.pkEm, "ikmE");
    if (v.ikmS && v.skSm && v.pkSm) one(v.kem_id, v.ikmS, v.skSm, v.pkSm, "ikmS");
  });
  pqVectors.forEach(function (v) {
    if (v.ikmR && v.skRm && v.pkRm) one(v.kem_id, v.ikmR, v.skRm, v.pkRm, "ikmR");
  });
  // The set is taken from the registry rather than written down, so a KEM added without an ikm vector
  // fails here instead of leaving "the vectors pass" a statement about a suite nothing exercised.
  Object.keys(S.KEM).forEach(function (name) {
    check("DKP " + name + " is covered by at least one published ikm vector",
      (seen[S.KEM[name]] || 0) >= 1);
  });
  check("DKP every published ikm vector reproduces its key pair (" + checked + " vectors)", checked >= 190);

  // The P-521 bitmask is 0x01 rather than 0xFF (RFC 9180 sec. 7.1.3), which makes a candidate a 521-bit
  // value. The vectors above are what prove it; this pins the consequence so a change to 0xFF is named
  // here rather than only as a wall of vector mismatches.
  var p521 = pki.hpke.deriveKeyPair(0x0012, Buffer.from("00", "hex"));
  check("DKP a P-521 derived scalar has at most 521 bits, the top byte being masked to 0x01",
    p521.privateKey.length === 66 && p521.privateKey[0] <= 0x01);
}

// The KDF ids draft-ietf-hpke-pq-05 sec. 5 registers, and what each one needs from the runtime. A row
// with no `hash` in node:crypto cannot be driven, and the fixture carries its vectors regardless, so the
// suites that light up are decided here and the rest are named as skipped rather than dropped.
var SINGLE_STAGE = { 0x0010: "SHAKE128", 0x0011: "SHAKE256", 0x0012: "TurboSHAKE128", 0x0013: "TurboSHAKE256" };
function xofAvailable(name) {
  try { require("crypto").createHash(name, { outputLength: 8 }).update("x").digest(); return true; }
  catch (e) {
    // The one expected failure is the runtime not carrying the XOF, which node reports as
    // "Digest method not supported". Anything else is a real fault and must not read as absence.
    if (String(e.message).indexOf("not supported") >= 0) return false;
    throw e;
  }
}

// draft-ietf-hpke-pq-05 Appendix A, every suite. The recipient half is a complete known answer: the
// key pair derived from ikmR, the vector's enc decapsulated under it, then all ten opens and all five
// exports through the context. This is the oracle for the single-stage key schedule (A.7, A.8, A.11,
// A.12) and, for the HKDF suites A.4 to A.6, the first HPKE-level check of the hybrid KEMs -- until now
// those were covered only at the KEM level by the hybrid-kems Appendix B vectors.
function testAppendixAEverySuite() {
  var fails = [], ran = [], skipped = [];
  pqVectors.forEach(function (v) {
    var ids = { kem: v.kem_id, kdf: v.kdf_id, aead: v.aead_id };
    var xof = SINGLE_STAGE[v.kdf_id];
    if (xof && !xofAvailable(xof.toLowerCase())) { skipped.push(v.section + ":" + xof); return; }
    var problems = [];
    try {
      var kp = pki.hpke.deriveKeyPair(v.kem_id, hx(v.ikmR));
      if (!eq(kp.privateKey, v.skRm)) problems.push("skRm");
      if (!eq(kp.publicKey, v.pkRm)) problems.push("pkRm");
      var r = pki.hpke.setupR(ids, hx(v.enc), { skm: hx(v.skRm), pkm: hx(v.pkRm) }, { info: hx(v.info) });
      v.encryptions.forEach(function (e) {
        if (!eq(r.open(hx(e.aad), hx(e.ct)), e.pt)) problems.push("open@" + e.seq);
      });
      v.exports.forEach(function (x) {
        if (!eq(r.export(hx(x.exporter_context), x.L), x.exported_value)) problems.push("export");
      });
      // The shared secret is checked on its own route, because setupR folds it into the schedule.
      if (!eq(pki.hpke.decap(v.kem_id, hx(v.enc), { skm: hx(v.skRm), pkm: hx(v.pkRm) }), v.shared_secret)) {
        problems.push("shared_secret");
      }
    } catch (e) { problems.push("THREW:" + (e.code || e.message)); }
    if (problems.length) fails.push(v.section + ": " + problems.slice(0, 4).join(","));
    else ran.push(v.kdf_id);
  });
  check("HPKE Appendix A: all " + (ran.length + fails.length) + " drivable suites match" + (fails.length ? " -- " + fails.join("; ") : ""),
    fails.length === 0 && ran.length === 10);
  // Read off the suites that actually verified, so a KDF dropped from the run cannot pass as covered.
  check("HPKE Appendix A verified both single-stage KDFs and two HKDF sizes",
    ran.indexOf(0x0010) >= 0 && ran.indexOf(0x0011) >= 0 && ran.indexOf(0x0001) >= 0 && ran.indexOf(0x0002) >= 0);
  // The skip list is exact. A suite that silently stopped running would otherwise read as a pass.
  check("HPKE Appendix A skips exactly the TurboSHAKE suites, which no released OpenSSL exposes (" +
    (skipped.join(" ") || "none") + ")",
    skipped.length === 3 && skipped.join(" ") === "A.9:TurboSHAKE128 A.10:TurboSHAKE256 A.13:TurboSHAKE256");
}

// The rules that hold only for a single-stage KDF, none of which any Appendix A vector reaches.
function testSingleStageKdfContract() {
  var SS = { kem: S.KEM.DHKEM_X25519_HKDF_SHA256, kdf: S.KDF.SHAKE256, aead: S.AEAD.AES_128_GCM };
  var kp = pki.hpke.generateKeyPair(SS.kem);
  var big = Buffer.alloc(65536);

  check("the single-stage KDF code points are the draft's",
    S.KDF.SHAKE128 === 0x0010 && S.KDF.SHAKE256 === 0x0011);
  var sealed = pki.hpke.seal(SS, kp.publicKey, {}, Buffer.from("a"), Buffer.from("ss"));
  check("a single-stage KDF runs the whole seal / open round trip",
    pki.hpke.open(SS, sealed.enc, { skm: kp.privateKey }, {}, Buffer.from("a"), sealed.ct).toString() === "ss");
  check("a single-stage KDF still authenticates: the wrong aad does not open",
    codeOf(function () { return pki.hpke.open(SS, sealed.enc, { skm: kp.privateKey }, {}, Buffer.from("b"), sealed.ct); }) === "hpke/open-failed");

  // sec. 7.2.1: psk, psk_id and info are length-prefixed with two bytes, so 65,535 is the limit and
  // 65,536 cannot be encoded. Without the check I2OSP would silently truncate the length and the two
  // ends would derive different secrets from inputs they both consider valid.
  var psk = { mode: S.MODE.PSK, psk: big, pskId: Buffer.from("id") };
  check("sec. 7.2.1: a psk over 65,535 bytes is refused on a single-stage KDF",
    codeOf(function () { return pki.hpke.seal(SS, kp.publicKey, psk, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/input-length");
  check("sec. 7.2.1: a psk_id over 65,535 bytes is refused on a single-stage KDF",
    codeOf(function () { return pki.hpke.seal(SS, kp.publicKey, { mode: S.MODE.PSK, psk: Buffer.from("k"), pskId: big }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/input-length");
  check("sec. 7.2.1: an info over 65,535 bytes is refused on a single-stage KDF",
    codeOf(function () { return pki.hpke.seal(SS, kp.publicKey, { info: big }, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/input-length");
  // The control: one byte under the limit is accepted on all three, so the refusals above are the
  // length and not the option.
  check("sec. 7.2.1 control: 65,535 bytes of info is accepted",
    pki.hpke.seal(SS, kp.publicKey, { info: big.subarray(1) }, Buffer.alloc(0), Buffer.alloc(1)).ct.length === 17);
  check("sec. 7.2.1 control: 65,535 bytes of psk and psk_id are accepted",
    pki.hpke.seal(SS, kp.publicKey, { mode: S.MODE.PSK, psk: big.subarray(1), pskId: big.subarray(1) },
      Buffer.alloc(0), Buffer.alloc(1)).ct.length === 17);
  // A Buffer can carry an own `length` property that shadows the prototype's while `byteLength` still
  // reports its real size, so a limit read off `length` is not a limit on the bytes that get copied.
  // Every caller byte input is snapshotted through the guard, which re-views the source, so the length
  // checked is the length used.
  ["info", "psk", "pskId"].forEach(function (field) {
    var shadowed = Buffer.alloc(65536, 0x61);
    Object.defineProperty(shadowed, "length", { value: 1 });
    var o = { mode: field === "info" ? S.MODE.BASE : S.MODE.PSK };
    if (field !== "info") { o.psk = Buffer.from("k"); o.pskId = Buffer.from("id"); }
    o[field] = shadowed;
    check("sec. 7.2.1: an over-long " + field + " is refused even when it shadows its own length",
      codeOf(function () { return pki.hpke.seal(SS, kp.publicKey, o, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/input-length");
  });
  // The control: the same shadowing at a legal size is ACCEPTED, and the context derives from the REAL
  // bytes rather than the one byte `length` claims. Without this the refusals above would also hold for
  // an implementation that simply rejected any shadowed buffer, or that truncated to the false length.
  var honest = Buffer.alloc(100, 0x7a);
  var lying = Buffer.alloc(100, 0x7a);
  Object.defineProperty(lying, "length", { value: 1 });
  var fromHonest = pki.hpke.setupS(SS, kp.publicKey, { info: honest });
  var fromLying = pki.hpke.setupR(SS, fromHonest.enc, { skm: kp.privateKey }, { info: lying });
  check("a shadowed length at a legal size is accepted and the real bytes are the ones used",
    Buffer.compare(fromLying.export(Buffer.from("c"), 32), fromHonest.context.export(Buffer.from("c"), 32)) === 0);

  // And refused BEFORE the input is copied. Every caller byte input is snapshotted, so an oversized one
  // would otherwise be copied in full and only then refused for exceeding 65535. Measured on
  // `arrayBuffers`, where Buffer data lives, because `heapUsed` does not move for a large Buffer.
  var oversizeInfo = Buffer.alloc(128 * 1024 * 1024);
  var beforeAb = process.memoryUsage().arrayBuffers;
  var oversizeCode = codeOf(function () { return pki.hpke.seal(SS, kp.publicKey, { info: oversizeInfo }, Buffer.alloc(0), Buffer.alloc(1)); });
  var grewBy = process.memoryUsage().arrayBuffers - beforeAb;
  check("sec. 7.2.1: an over-long info is refused before it is copied (" + oversizeCode + ", " +
    Math.round(grewBy / 1024) + " KiB for a 131072 KiB input)",
    oversizeCode === "hpke/input-length" && grewBy < 16 * 1024 * 1024);

  // A two-stage KDF has its own, different limits and must not inherit this one.
  var TS = { kem: SS.kem, kdf: S.KDF.HKDF_SHA256, aead: SS.aead };
  check("the 65,535-byte limit is the single-stage one: a two-stage KDF still takes a larger info",
    pki.hpke.seal(TS, kp.publicKey, { info: big }, Buffer.alloc(0), Buffer.alloc(1)).ct.length === 17);

  // sec. 4.4 puts I2OSP(L, 2) in the derive input, so an export longer than 65,535 has no encoding.
  var ctx = pki.hpke.setupS(SS, kp.publicKey, {});
  check("an export of 65,535 bytes is produced", ctx.context.export(Buffer.from("c"), 65535).length === 65535);
  check("an export of 65,536 bytes is refused on a single-stage KDF",
    codeOf(function () { return ctx.context.export(Buffer.from("c"), 65536); }) === "hpke/export-length");
  check("an export of 0 bytes is empty on a single-stage KDF", ctx.context.export(Buffer.from("c"), 0).length === 0);

  // Export-only: Table 5 gives it Nk = 0 and Nn = 0, so the one derive yields exactly Nh bytes and
  // the whole of it is the exporter secret. No published vector combines export-only with a
  // single-stage KDF, so this is derived from the two tables.
  var EO = { kem: SS.kem, kdf: S.KDF.SHAKE128, aead: S.AEAD.EXPORT_ONLY };
  var eo = pki.hpke.setupS(EO, kp.publicKey, {});
  check("export-only over a single-stage KDF exports, and refuses to seal",
    eo.context.export(Buffer.from("c"), 32).length === 32 &&
    codeOf(function () { return eo.context.seal(Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/export-only");

  // The two registered TurboSHAKE rows are not offered, because no released OpenSSL has the XOF. A
  // row present but unusable would fail at the first derive with an opaque node error.
  check("the TurboSHAKE KDF ids are not offered while the runtime lacks the XOF",
    S.KDF.TURBOSHAKE128 === undefined && S.KDF.TURBOSHAKE256 === undefined &&
    codeOf(function () { return pki.hpke.seal({ kem: SS.kem, kdf: 0x0012, aead: SS.aead }, kp.publicKey, {}, Buffer.alloc(0), Buffer.alloc(1)); }) === "hpke/unknown-suite");

  // Nh is a property of the KDF definition for a single-stage KDF (sec. 4.2), not an Extract width.
  // The exporter secret is the tail of one derive, so its length is the only observable of Nh.
  var n128 = pki.hpke.setupS({ kem: SS.kem, kdf: S.KDF.SHAKE128, aead: S.AEAD.EXPORT_ONLY }, kp.publicKey, {});
  check("SHAKE128 has Nh 32 and SHAKE256 has Nh 64",
    n128.context._exporterSecret.length === 32 && eo.context._exporterSecret.length === 32 &&
    pki.hpke.setupS({ kem: SS.kem, kdf: S.KDF.SHAKE256, aead: S.AEAD.EXPORT_ONLY }, kp.publicKey, {})
      .context._exporterSecret.length === 64);
}

// The one-stage schedule feeds the psk and the KEM shared secret into one derive behind two-byte
// lengths. Every buffer it allocates that holds the psk must be wiped by the time the call returns, and a
// refused length must not leave one behind either. The observation point is `Buffer.concat`, which the
// module reads live: each result is recorded with whether it held the psk AT THE TIME, since a wiped
// buffer no longer matches on content.
function testOneStageScheduleWipesEveryCopy() {
  var SS = { kem: S.KEM.DHKEM_X25519_HKDF_SHA256, kdf: S.KDF.SHAKE256, aead: S.AEAD.AES_128_GCM };
  var kp = pki.hpke.generateKeyPair(SS.kem);
  var PSK = Buffer.from("5b7e2a1f0c94d6338ae5f21b47c0d98e6a3f15b2c8074e91da26b3f5081c7a4d", "hex");
  var PSK_ID = Buffer.from("one-stage-wipe");

  /* The module captures `Buffer.concat` at LOAD, so replacing the method afterwards reaches nothing,
     which is the property `hpke-hybrid.test.js` pins for the combiner. The observation point moves to
     the capture: a FRESH copy of the guard captures and of the module is taken with the spy already
     installed, this vector drives that copy, and the original modules are put back afterwards so
     nothing else in the process sees a second set of error classes. */
  var nodePath = require("node:path");
  var LIB_DIR = nodePath.resolve(__dirname, "..", "..", "lib");
  function _instrumented(k) {
    return k.indexOf(nodePath.join("lib", "guard-")) >= 0 || k.indexOf(nodePath.join("lib", "hpke.js")) >= 0;
  }
  function recordConcats(fn) {
    var real = Buffer.concat, seen = [];
    Buffer.concat = function (list, total) {
      var b = total === undefined ? real.call(Buffer, list) : real.call(Buffer, list, total);
      seen.push({ buf: b, heldPsk: b.indexOf(PSK) >= 0 });
      return b;
    };
    var saved = {};
    Object.keys(require.cache).forEach(function (k) {
      if (_instrumented(k)) { saved[k] = require.cache[k]; delete require.cache[k]; }
    });
    var code = "NO-THROW";
    try { fn(require(nodePath.join(LIB_DIR, "hpke.js"))); }
    catch (e) { code = e.code || e.message; }
    finally {
      Buffer.concat = real;
      Object.keys(require.cache).forEach(function (k) { if (_instrumented(k)) delete require.cache[k]; });
      Object.keys(saved).forEach(function (k) { require.cache[k] = saved[k]; });
    }
    return { seen: seen, code: code };
  }
  function allZero(b) { for (var i = 0; i < b.length; i += 1) if (b[i] !== 0) return false; return true; }
  function report(r) {
    var held = r.seen.filter(function (e) { return e.heldPsk; });
    return { code: r.code, held: held.length, live: held.filter(function (e) { return !allZero(e.buf); }).length };
  }

  var ok = recordConcats(function (hpke) {
    hpke.setupS(SS, kp.publicKey, { mode: S.MODE.PSK, psk: PSK, pskId: PSK_ID });
  });
  var okR = report(ok);
  check("a single-stage setup allocates buffers holding the psk, so this is not a vacuous check", okR.held >= 1);
  check("every buffer a single-stage setup allocated holding the psk is wiped on return (" +
    okR.live + " of " + okR.held + " left live)", okR.code === "NO-THROW" && okR.live === 0);

  // The refused path: an info over the two-byte limit. The psk is a valid length, so a schedule that
  // allocated before checking would leave its concatenation behind.
  var refused = recordConcats(function (hpke) {
    hpke.setupS(SS, kp.publicKey, { mode: S.MODE.PSK, psk: PSK, pskId: PSK_ID, info: Buffer.alloc(65536) });
  });
  var refR = report(refused);
  check("an input refused for its length leaves no live buffer holding the psk (" +
    refR.live + " of " + refR.held + " left live)", refR.code === "hpke/input-length" && refR.live === 0);
}

// The same shadowing at the KEY doors. A width check that reads `.length` on a caller's buffer is not a
// check on the bytes that get used, so every raw key, seed and encapsulated key is snapshotted through the
// guard before any width is read. Each refusal is paired with the honest form of the same call.
function testShadowedLengthAtEveryKeyDoor() {
  function shadow(buf, fake) {
    var b = Buffer.from(buf);
    Object.defineProperty(b, "length", { value: fake });
    return b;
  }
  function over(buf, extra) { return shadow(Buffer.concat([buf, Buffer.alloc(extra, 0x09)]), buf.length); }
  // The set is every registered KEM, read off the registry, so a KEM added later is held to this too.
  var names = Object.keys(S.KEM);
  var bad = [], controls = 0;
  names.forEach(function (name) {
    var kem = S.KEM[name];
    var kp = pki.hpke.generateKeyPair(kem);
    var e = pki.hpke.encap(kem, kp.publicKey);
    var honest = pki.hpke.decap(kem, e.enc, { skm: kp.privateKey });
    // Each door, each with the honest call as its own control.
    if (codeOf(function () { return pki.hpke.encap(kem, over(kp.publicKey, 32)); }) !== "hpke/bad-key") bad.push(name + ":publicKey");
    if (codeOf(function () { return pki.hpke.decap(kem, over(e.enc, 32), { skm: kp.privateKey }); }) !== "hpke/bad-key") bad.push(name + ":enc");
    if (codeOf(function () { return pki.hpke.decap(kem, e.enc, { skm: over(kp.privateKey, 32) }); }) !== "hpke/bad-key") bad.push(name + ":skm");
    if (honest.length < 32) bad.push(name + ":control-length");
    // A shadowed length EQUAL to the real width is accepted and the whole buffer used, which is what
    // separates a snapshot from a rule that rejects any shadowed buffer or truncates to the false length.
    var claimed = pki.hpke.decap(kem, shadow(e.enc, e.enc.length), { skm: kp.privateKey });
    if (Buffer.compare(claimed, honest) !== 0) bad.push(name + ":honest-width-differs");
    controls += 1;
  });
  check("every KEM refuses an over-long public key, encapsulated key and private key that shadow their " +
    "own length, and accepts the honest forms (" + controls + " KEMs" +
    (bad.length ? " -- " + bad.join(", ") : "") + ")", bad.length === 0 && controls === names.length);
}

// `opts.eph` fixes the sender's ephemeral key pair, which only a DHKEM suite can honor: ML-KEM and the
// hybrids take their encapsulation randomness from the runtime. Every KEM must therefore either USE the
// key or REFUSE it. Accepting one and generating a random encapsulation instead returns a success to a
// caller who believes the key it named was used, and the module's own documented promise is that an
// option belonging elsewhere is refused rather than left unused.
function testNoKemSilentlyIgnoresAFixedEphemeralKey() {
  var names = Object.keys(S.KEM);
  var ignored = [], honored = 0, refused = 0;
  names.forEach(function (name) {
    var kem = S.KEM[name];
    var ids = { kem: kem, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_128_GCM };
    var kp = pki.hpke.generateKeyPair(kem), fixed = pki.hpke.generateKeyPair(kem);
    var eph = { eph: { skm: fixed.privateKey, pkm: fixed.publicKey } };
    var out;
    try { out = pki.hpke.setupS(ids, kp.publicKey, eph); }
    catch (e) {
      if (e.code !== "hpke/bad-input") ignored.push(name + ":" + e.code);
      else refused += 1;
      return;
    }
    // Honored means the encapsulated key IS the fixed public key. Anything else was ignored.
    if (Buffer.compare(out.enc, fixed.publicKey) === 0) honored += 1;
    else ignored.push(name + ":accepted-but-ignored");
  });
  check("no KEM accepts a fixed ephemeral key and then ignores it (" + honored + " honored, " +
    refused + " refused" + (ignored.length ? " -- " + ignored.join(", ") : ") ").replace(/\)? $/, ")"),
    ignored.length === 0 && honored + refused === names.length);
  // Both outcomes must actually occur, or the claim holds for a tree that refused or honored everything.
  check("the eph sweep saw both outcomes: the DHKEM suites honor it and the ML-KEM and hybrid suites refuse it",
    honored === 5 && refused === 6);
}

// A hybrid encapsulation produces the ML-KEM shared secret before it generates the traditional half's
// ephemeral key. A fault in that generation must still wipe the secret already in hand.
function testHybridEncapWipesPqSecretOnAnEphemeralFault() {
  var kem = S.KEM.MLKEM768_X25519;
  var kp = pki.hpke.generateKeyPair(kem);
  var captured = [], threw = "";
  // One hook observes the ML-KEM secret, the other faults the traditional half's generation. Both
  // must come off in the finally, or every later x25519 key this file makes would fault too.
  var restore = cryptoTap.onAll({
    encapsulate: function (realFn, args) {
      var r = realFn.apply(null, args);
      captured.push(r.sharedKey);
      return r;
    },
    generateKeyPairSync: function (realFn, args) {
      if (args[0] === "x25519") throw new Error("injected key-generation failure");
      return realFn.apply(null, args);
    },
  });
  try { pki.hpke.encap(kem, kp.publicKey); }
  catch (e) { threw = e.message; }
  finally { restore(); }
  var wiped = captured.length === 1 && captured[0].every(function (b) { return b === 0; });
  check("the ML-KEM shared secret is wiped when the hybrid's ephemeral generation faults (" +
    captured.length + " captured, threw \"" + threw + "\")",
    threw.indexOf("injected key-generation failure") >= 0 && wiped);
}

function run() {
  testKat();
  testRobustness();
  testAdversarialBranches();
  testMlKemKat();
  testMlKemRobustness();
  testSerializedPrivateKeyDoor();
  testOptionsReadOnce();
  testExpandFailurePathWipes();
  testStandaloneKemVerbsEveryKem();
  testDeriveKeyPairVectors();
  testAppendixAEverySuite();
  testSingleStageKdfContract();
  testOneStageScheduleWipesEveryCopy();
  testShadowedLengthAtEveryKeyDoor();
  testNoKemSilentlyIgnoresAFixedEphemeralKey();
  testHybridEncapWipesPqSecretOnAnEphemeralFault();
  testEveryByteSourceRepresentation();
  testEncapsulationIsTakenBeforeTheKeyRecord();
}

/* The CIPHERTEXT is the subject, and reading the key record runs caller code: an `skm` accessor fires
   while the encapsulation is still the caller's buffer. One that copies a DIFFERENT encapsulation over
   it had the verb return the shared secret for the other ciphertext, which is the whole binding between
   a ciphertext and the secret it carries. Both routes are driven: the standalone `decap` and the
   `setupR` the AEAD verbs go through. */
function testEncapsulationIsTakenBeforeTheKeyRecord() {
  var kem = S.KEM.DHKEM_X25519_HKDF_SHA256;
  var kp = pki.hpke.generateKeyPair(kem);
  var first = pki.hpke.encap(kem, kp.publicKey);
  var second = pki.hpke.encap(kem, kp.publicKey);
  check("CONTROL the two encapsulations and their secrets differ",
    Buffer.compare(first.enc, second.enc) !== 0 &&
    Buffer.compare(first.sharedSecret, second.sharedSecret) !== 0);

  function swapper(live) {
    var rec = {};
    Object.defineProperty(rec, "skm", {
      enumerable: true, configurable: true,
      get: function () { second.enc.copy(live); return kp.privateKey; },
    });
    return rec;
  }

  var liveEnc = Buffer.from(first.enc);
  var got = pki.hpke.decap(kem, liveEnc, swapper(liveEnc));
  check("the standalone decap answers for the encapsulation it was given, not one an accessor " +
    "substituted (" + (got.equals(first.sharedSecret) ? "first" : "OTHER") + ")",
  got.equals(first.sharedSecret) === true);

  /* The same question through the setup the AEAD verbs use: the context derived has to be the one the
     supplied encapsulation produces, so sealing to `first` and opening it succeeds. */
  var ids = { kem: kem, kdf: S.KDF.HKDF_SHA256, aead: S.AEAD.AES_256_GCM };
  var sealed = pki.hpke.seal(ids, kp.publicKey, {}, Buffer.alloc(0), Buffer.from("subject"));
  var liveSealed = Buffer.from(sealed.enc);
  var opened = pki.hpke.open(ids, liveSealed, swapper(liveSealed), {}, Buffer.alloc(0), sealed.ct);
  check("and the recipient setup derives from the encapsulation it was given (" +
    opened.toString("utf8") + ")", opened.toString("utf8") === "subject");

  /* The PAYLOAD is a subject too. `seal` and `open` ran the whole setup, which reads the identifiers,
     the options bag and a key record, before copying the plaintext and the additional data, so a getter
     on any of those could overwrite what the verb went on to encrypt or to authenticate. */
  var livePt = Buffer.from("intended");
  var liveAad = Buffer.from("intended-aad");
  var sealOpts = {};
  Object.defineProperty(sealOpts, "info", {
    enumerable: true, configurable: true,
    get: function () { Buffer.from("SUBSTITUTE").copy(livePt); Buffer.from("SUBSTITUTED!").copy(liveAad); return undefined; },
  });
  var sealedPayload = pki.hpke.seal(ids, kp.publicKey, sealOpts, liveAad, livePt);
  var back = pki.hpke.open(ids, sealedPayload.enc, { skm: kp.privateKey }, {},
    Buffer.from("intended-aad"), sealedPayload.ct);
  check("seal encrypts the plaintext and authenticates the data it was given, not ones an options " +
    "getter substituted (" + back.toString("utf8") + ")", back.toString("utf8") === "intended");

  var openPt = pki.hpke.seal(ids, kp.publicKey, {}, Buffer.from("aad-here"), Buffer.from("payload"));
  var liveCt = Buffer.from(openPt.ct);
  var liveOpenAad = Buffer.from("aad-here");
  var openOpts = {};
  Object.defineProperty(openOpts, "info", {
    enumerable: true, configurable: true,
    get: function () { liveCt.fill(0); liveOpenAad.fill(0x41); return undefined; },
  });
  var openedBack = pki.hpke.open(ids, openPt.enc, { skm: kp.privateKey }, openOpts, liveOpenAad, liveCt);
  check("and open decrypts the ciphertext it was given under the data it was given (" +
    openedBack.toString("utf8") + ")", openedBack.toString("utf8") === "payload");

  /* And whether a key record carries `skm` is asked ONCE. Written as a presence test and a separate
     value read, an accessor answering differently chose a branch for one value and ran it on another. */
  var skmReads = 0;
  var counted = {};
  Object.defineProperty(counted, "skm", {
    enumerable: true, configurable: true,
    get: function () { skmReads++; return kp.privateKey; },
  });
  var withCounted = pki.hpke.decap(kem, Buffer.from(first.enc), counted);
  check("a private-key record's skm is read exactly once (" + skmReads + " read(s))",
    skmReads === 1 && withCounted.equals(first.sharedSecret) === true);
}

// Every byte door here admits what `guard.bytes.isByteSource` admits, and `deriveKeyPair` names that set
// in its own refusal: "ikm must be a byte source (Buffer / TypedArray / DataView / ArrayBuffer)". It then
// handed the input to `guard.bytes.snapshot`, which takes Buffer and Uint8Array only, so half the set the
// message promises was refused with the error that message belongs to. An ArrayBuffer is what
// `Response.arrayBuffer()` and `crypto.subtle.exportKey("raw", ...)` return, so the rejected half is the
// half a caller is most likely to be holding.
//
// The property is that the four representations of ONE byte string reach ONE result. Asserting equality of
// the DERIVED OUTPUT, not merely that the call succeeds, is what makes this catch a door that accepts the
// representation and then reads the wrong length or offset from it.
function testEveryByteSourceRepresentation() {
  // Four views of one backing store. The DataView and the ArrayBuffer carry a non-zero byteOffset case
  // too, since a view into the middle of a buffer is where an offset-unaware normalization goes wrong.
  function reps(bytes) {
    var ab = new ArrayBuffer(bytes.length);
    new Uint8Array(ab).set(bytes);
    // A second store with the same bytes at offset 8, so a view that ignores its offset reads padding.
    var padded = new ArrayBuffer(bytes.length + 8);
    new Uint8Array(padded).set(bytes, 8);
    return [
      ["Buffer", Buffer.from(bytes)],
      ["Uint8Array", new Uint8Array(ab)],
      ["DataView", new DataView(ab)],
      ["ArrayBuffer", ab],
      ["offset Uint8Array", new Uint8Array(padded, 8, bytes.length)],
      ["offset DataView", new DataView(padded, 8, bytes.length)],
    ];
  }
  function outcome(fn, v) {
    try {
      var r = fn(v);
      if (Buffer.isBuffer(r)) return "bytes:" + r.toString("hex");
      if (r && r.publicKey !== undefined) {
        return "kp:" + Buffer.from(r.publicKey).toString("hex") + "/" +
          Buffer.from(r.privateKey).toString("hex");
      }
      return "value:" + String(r);
    } catch (e) {
      if (!e || e.isPkiError !== true) return "UNTYPED:" + ((e && e.message) || String(e));
      return "throw:" + e.code;
    }
  }
  function agree(label, fn, bytes) {
    var rs = reps(bytes);
    var base = outcome(fn, rs[0][1]);
    var bad = [];
    for (var i = 1; i < rs.length; i++) {
      var got = outcome(fn, rs[i][1]);
      if (got !== base) bad.push(rs[i][0] + " -> " + got.slice(0, 40));
    }
    check("R-" + label + ": all six representations of one byte string agree (" + base.slice(0, 32) +
      (bad.length ? "; diverged: " + bad.join(" | ") : "") + ")",
      bad.length === 0 && base.indexOf("UNTYPED") !== 0 && base.indexOf("throw:") !== 0);
  }

  var s = pki.hpke.suites;
  var SUITE = s.KEM.DHKEM_X25519_HKDF_SHA256;
  var ikm = Buffer.alloc(32, 0x42);

  // deriveKeyPair: the verb whose message names the whole set. The derived PAIR must be identical, since
  // an ikm read at the wrong offset still derives A key, just not the caller's.
  agree("derive-ikm", function (v) { return pki.hpke.deriveKeyPair(SUITE, v); }, ikm);

  var kp = pki.hpke.deriveKeyPair(SUITE, ikm);
  var ids = { kem: SUITE, kdf: s.KDF.HKDF_SHA256, aead: s.AEAD.AES_128_GCM };
  var pt = Buffer.from("payload", "utf8");
  // A serialized X25519 private key is named as { skm, pkm } rather than as a bare buffer, which is the
  // door's own contract and not what is under test here.
  var sk = { skm: kp.privateKey, pkm: kp.publicKey };

  // opts.info: the recipient only opens what was sealed under the same info, so an info read differently
  // from one representation to the next is a message that cannot be opened. The sealed bytes are
  // randomized, so the comparison is on what the RECIPIENT reads back.
  agree("seal-info", function (v) {
    var out = pki.hpke.seal(ids, kp.publicKey, { info: v }, Buffer.alloc(0), pt);
    return pki.hpke.open(ids, out.enc, sk, { info: v }, Buffer.alloc(0), out.ct);
  }, Buffer.from("shared-context", "utf8"));

  // aad, the other caller-supplied byte input on the same path.
  agree("seal-aad", function (v) {
    var out = pki.hpke.seal(ids, kp.publicKey, {}, v, pt);
    return pki.hpke.open(ids, out.enc, sk, {}, v, out.ct);
  }, Buffer.from("authenticated", "utf8"));

  // The plaintext itself, which is the byte input every caller passes.
  agree("seal-pt", function (v) {
    var out = pki.hpke.seal(ids, kp.publicKey, {}, Buffer.alloc(0), v);
    return pki.hpke.open(ids, out.enc, sk, {}, Buffer.alloc(0), out.ct);
  }, Buffer.from("the message", "utf8"));

  // The KEY doors are deliberately NARROWER than the byte-input doors above, and this pins that rather
  // than widening it: a key is a node KeyObject, a Buffer, or the { pkm } / { skm } wrapper. A bare
  // TypedArray is not among them, because for a key the alternative to a Buffer is a KeyObject, and a
  // value that is neither has to be told apart from one that is. The refusal names the forms it takes.
  function keyCode(fn) {
    try { fn(); return "NO-THROW"; } catch (e) { return (e && e.isPkiError === true) ? e.code : "UNTYPED"; }
  }
  var KEY_REPS = [
    ["a Uint8Array", new Uint8Array(kp.publicKey)],
    ["a DataView", new DataView(new Uint8Array(kp.publicKey).buffer)],
    ["an ArrayBuffer", new Uint8Array(kp.publicKey).buffer],
  ];
  var keyRefused = 0, keyNamed = 0;
  for (var ki = 0; ki < KEY_REPS.length; ki++) {
    var kv = KEY_REPS[ki][1];
    var got = "NO-THROW", msg = "";
    try { pki.hpke.seal(ids, kv, {}, Buffer.alloc(0), pt); }
    catch (e) { got = (e && e.isPkiError === true) ? e.code : "UNTYPED"; msg = (e && e.message) || ""; }
    if (got === "hpke/bad-key") keyRefused++;
    if (msg.indexOf("Buffer") !== -1) keyNamed++;
  }
  check("R-key-narrow: a public key given as a bare byte view is refused with hpke/bad-key (" +
    keyRefused + "/" + KEY_REPS.length + ")", keyRefused === KEY_REPS.length);
  check("R-key-named: ...and the refusal names Buffer among the forms it takes (" +
    keyNamed + "/" + KEY_REPS.length + ")", keyNamed === KEY_REPS.length);
  check("R-key-control: a Buffer public key and a KeyObject-free { pkm } wrapper are both accepted",
    keyCode(function () { return pki.hpke.seal(ids, Buffer.from(kp.publicKey), {}, Buffer.alloc(0), pt); }) === "NO-THROW" &&
    keyCode(function () { return pki.hpke.seal(ids, { pkm: Buffer.from(kp.publicKey) }, {}, Buffer.alloc(0), pt); }) === "NO-THROW");

  // The export context. `setupS` draws a fresh ephemeral per call, so the context is built ONCE and only
  // the exporter-context bytes vary: six contexts would each derive a different exporter secret and the
  // comparison would report a divergence that is the ephemeral's, not the input's.
  var oneSender = pki.hpke.setupS(ids, kp.publicKey, {});
  var oneRecip = pki.hpke.setupR(ids, oneSender.enc, sk, {});
  agree("export-context", function (v) { return oneRecip.export(v, 32); },
    Buffer.from("exporter", "utf8"));

  // CONTROL: the cap still precedes the copy, and still reports the single-stage limit, for an
  // ArrayBuffer too. Normalizing cannot have moved the allocation ahead of the check.
  var oneStage = { kem: SUITE, kdf: s.KDF.SHAKE128, aead: s.AEAD.AES_128_GCM };
  var over = new ArrayBuffer(70000);
  var capCode = "NO-THROW";
  try { pki.hpke.seal(oneStage, kp.publicKey, { info: over }, Buffer.alloc(0), pt); }
  catch (e) { capCode = (e && e.code) || "NO-CODE"; }
  check("R-cap: an oversized ArrayBuffer info still reports the single-stage limit (" + capCode + ")",
    capCode === "hpke/input-length");

  /* The CONTEXT verbs, which the one-shot `seal`/`open` above are built on, read `aad.length` directly to
     decide whether to bind the AAD at all. A DataView and an ArrayBuffer have no `length`, so the test was
     falsy and `setAAD` was never called: the additional data was SILENTLY DROPPED and the tag
     authenticated nothing. It round-trips with itself, because both sides drop it, so a caller testing
     their own code sees it work while the binding they are relying on is absent.
     The vector that catches a dropped AAD is not "does it round-trip" but "does a DIFFERENT aad fail":
     if the AAD is bound, opening under another one must fail. */
  function bindsAad(convert) {
    var sender = pki.hpke.setupS(ids, kp.publicKey, {});
    var recip = pki.hpke.setupR(ids, sender.enc, sk, {});
    var aadBytes = Buffer.from("authenticated-data", "utf8");
    var ctx = sender.context.seal(convert(aadBytes), pt);
    // Opening under the SAME aad must work, and under a DIFFERENT one must not. Both halves are needed:
    // dropping the AAD passes the first and fails the second.
    var sameOk, differentRejected = false;
    try { sameOk = Buffer.compare(recip.open(convert(aadBytes), ctx), pt) === 0; }
    catch (e) { void e; sameOk = false; }
    var sender2 = pki.hpke.setupS(ids, kp.publicKey, {});
    var recip2 = pki.hpke.setupR(ids, sender2.enc, sk, {});
    var ct2 = sender2.context.seal(convert(aadBytes), pt);
    try { recip2.open(convert(Buffer.from("different-data!!!!", "utf8")), ct2); }
    catch (e) { void e; differentRejected = true; }
    return sameOk && differentRejected;
  }
  var aadBound = [
    ["Buffer", bindsAad(function (b) { return Buffer.from(b); })],
    ["Uint8Array", bindsAad(function (b) { return new Uint8Array(Buffer.from(b)); })],
    ["DataView", bindsAad(function (b) { var u = new Uint8Array(Buffer.from(b)); return new DataView(u.buffer); })],
    ["ArrayBuffer", bindsAad(function (b) { return new Uint8Array(Buffer.from(b)).buffer; })],
  ];
  var aadBad = aadBound.filter(function (r) { return r[1] !== true; });
  check("R-aad-bound: context seal/open bind the AAD whichever container holds it" +
    (aadBad.length ? " (not bound for: " + aadBad.map(function (r) { return r[0]; }).join(", ") + ")" : ""),
    aadBad.length === 0);
  /* CONTROL: an absent and an empty AAD still mean "no additional data", which is what RFC 9180 uses, so
     binding the AAD did not turn the empty case into a bound one. */
  var s3 = pki.hpke.setupS(ids, kp.publicKey, {});
  var r3 = pki.hpke.setupR(ids, s3.enc, sk, {});
  var ct3 = s3.context.seal(Buffer.alloc(0), pt);
  check("R-aad-empty: CONTROL an empty AAD opens under an absent one, both meaning no additional data",
    Buffer.compare(r3.open(undefined, ct3), pt) === 0);

  /* `update` and `digest` are ordinary writable properties of the hash and MAC prototypes, and a
     chained `createHash(name).update(b).digest()` reads them off the live prototype, so a replacement
     decides what a derivation covers. Measured: an `update` that returned its receiver without
     forwarding made two X25519/SHAKE128 setups with different encapsulations export the same secret,
     the encapsulation having dropped out of the key schedule entirely. Both operations are captured at
     load, so a replacement installed afterwards reaches nothing. */
  var nodeCryptoForProbe = require("crypto");
  var EMPTY_SHA256 = nodeCryptoForProbe.createHash("sha256").update(Buffer.alloc(0)).digest();
  var EMPTY_HMAC = nodeCryptoForProbe.createHmac("sha256", "probe-key").update(Buffer.alloc(0)).digest();
  var PROBE_A = Buffer.from("input one"), PROBE_B = Buffer.from("a different input");
  /* Each control answers two things from inside the window: the replacement is reached, and the
     chained form the guard replaces DOES collapse under it -- two different inputs derive the same
     bytes. The second half is the failure this capture prevents, demonstrated rather than asserted
     about the module. */
  function hashUpdateIsLive() {
    var collapses = nodeCryptoForProbe.createHash("shake128", { outputLength: 32 }).update(PROBE_A).digest()
      .equals(nodeCryptoForProbe.createHash("shake128", { outputLength: 32 }).update(PROBE_B).digest());
    return collapses &&
      nodeCryptoForProbe.createHash("sha256").update(Buffer.from("abc")).digest().equals(EMPTY_SHA256);
  }
  function hmacUpdateIsLive() {
    var collapses = nodeCryptoForProbe.createHmac("sha256", "probe-key").update(PROBE_A).digest()
      .equals(nodeCryptoForProbe.createHmac("sha256", "probe-key").update(PROBE_B).digest());
    return collapses &&
      nodeCryptoForProbe.createHmac("sha256", "probe-key").update(Buffer.from("abc")).digest().equals(EMPTY_HMAC);
  }
  function twoExports(ids) {
    var a = pki.hpke.setupS(ids, kp.publicKey, {});
    var b = pki.hpke.setupS(ids, kp.publicKey, {});
    return {
      differentEnc: Buffer.compare(Buffer.from(a.enc), Buffer.from(b.enc)) !== 0,
      sameExport: Buffer.compare(a.context.export(Buffer.from("probe"), 32),
        b.context.export(Buffer.from("probe"), 32)) === 0,
    };
  }
  function underReplacedUpdate(proto, isLive, ids) {
    var real = proto.update, out = { live: false, threw: null, r: null };
    try {
      Object.defineProperty(proto, "update", {
        value: function () { return this; }, writable: true, configurable: true,
      });
      // CONTROL, inside the window: a chained digest now covers nothing, so the probe exercises it.
      out.live = isLive();
      out.r = twoExports(ids);
    } catch (e) {
      out.threw = (e && e.code) || String(e);
    } finally {
      Object.defineProperty(proto, "update", { value: real, writable: true, configurable: true });
    }
    return out;
  }
  var shakeIds = { kem: S.KEM.DHKEM_X25519_HKDF_SHA256, kdf: S.KDF.SHAKE128, aead: S.AEAD.AES_256_GCM };
  var hashProto = Object.getPrototypeOf(nodeCryptoForProbe.createHash("sha256"));
  var hmacProto = Object.getPrototypeOf(nodeCryptoForProbe.createHmac("sha256", "x"));
  var xofProbe = underReplacedUpdate(hashProto, hashUpdateIsLive, shakeIds);
  check("R-xof-capture: CONTROL the replacement is reached and the chained XOF form collapses under it",
    xofProbe.live === true);
  check("R-xof-capture: two SHAKE128 setups still derive different exports (" +
    (xofProbe.threw || JSON.stringify(xofProbe.r)) + ")",
  xofProbe.threw === null && xofProbe.r.differentEnc === true && xofProbe.r.sameExport === false);
  var macProbe = underReplacedUpdate(hmacProto, hmacUpdateIsLive, IDS);
  check("R-hmac-capture: CONTROL the replacement is reached and the chained MAC form collapses under it",
    macProbe.live === true);
  check("R-hmac-capture: two HKDF-SHA256 setups still derive different exports (" +
    (macProbe.threw || JSON.stringify(macProbe.r)) + ")",
  macProbe.threw === null && macProbe.r.differentEnc === true && macProbe.r.sameExport === false);

  // CONTROL: shared memory is outside the admitted set and stays refused, typed.
  if (typeof SharedArrayBuffer === "function") {
    var sabCode = "NO-THROW";
    try { pki.hpke.deriveKeyPair(SUITE, new SharedArrayBuffer(32)); }
    catch (e) { sabCode = (e && e.isPkiError === true) ? e.code : "UNTYPED"; }
    check("R-shared: a SharedArrayBuffer ikm is refused with a typed error (" + sabCode + ")",
      sabCode === "hpke/bad-input");
  }
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
