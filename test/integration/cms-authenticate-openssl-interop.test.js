// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Integration -- CMS AuthenticatedData (pki.cms.authenticate) cross-implementation interop.
 *
 * OpenSSL's `cms` CLI has NO id-ct-authData (AuthenticatedData) produce or verify operation, so -- as
 * with the v0.3.13 countersignature Gate B -- the oracle is an INDEPENDENT HMAC recompute, not
 * `openssl cms`. For each HMAC-SHA-2 hash x { authenticated-attributes present, absent }:
 *   (a) recover the fresh MAC key by AES-KW-unwrapping a KEKRI recipient under the test KEK;
 *   (b) `openssl dgst -mac HMAC` over the EXACT sec. 9.2 preimage (the [2]->0x31 re-tagged authAttrs,
 *       or the raw eContent value octets) equals the transmitted `mac`;
 *   (c) pki.cms.decrypt verifies the MAC and returns the content with authenticated:true.
 * Negatives (independent): a flipped content byte -> our verify fails closed; a structural
 * `openssl asn1parse` confirms the ContentInfo / id-ct-authData framing.
 * KMAC128 / KMAC256: `openssl mac` reproduces the six NIST SP 800-185 samples through pki.webcrypto
 * and recomputes the mac of each KMAC AuthenticatedData, and `openssl cms -cmsout -print` names it.
 *
 * Runs under scripts/test-integration.js; the service-check gate confirms `openssl` first.
 */

var ctx = require("./_interop-ctx");
var pki = ctx.pki;
var check = ctx.check;
var nodeCrypto = require("node:crypto");
var subtle = nodeCrypto.webcrypto.subtle;

var MSG = Buffer.from("CMS AuthenticatedData interop content -- MAC me");
var HASH_WC = { "hmac-sha256": "SHA-256", "hmac-sha384": "SHA-384", "hmac-sha512": "SHA-512" };
var HASH_SSL = { "hmac-sha256": "sha256", "hmac-sha384": "sha384", "hmac-sha512": "sha512" };

async function codeOf(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code || e.constructor.name; } }
function preimageOf(parsed) {
  if (parsed.authAttrsBytes) { var r = Buffer.from(parsed.authAttrsBytes); r[0] = 0x31; return r; }
  return Buffer.from(parsed.encapContentInfo.eContent);
}
async function recoverMacKey(parsed, kek, mac) {
  var ek = parsed.recipientInfos[0].encryptedKey;
  var kk = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["unwrapKey"]);
  var mk = await subtle.unwrapKey("raw", ek, kk, { name: "AES-KW" }, { name: "HMAC", hash: { name: HASH_WC[mac] } }, true, ["sign"]);
  return Buffer.from(await subtle.exportKey("raw", mk));
}
function opensslHmac(mac, keyHex, preimage) {
  var pre = ctx.tmpFile(preimage, "preimage.bin");
  try {
    var out = ctx.runOpenssl(["dgst", "-" + HASH_SSL[mac], "-mac", "HMAC", "-macopt", "hexkey:" + keyHex, pre], { allowNonZero: true });
    var m = /=\s*([0-9a-fA-F]+)\s*$/.exec(out.stdout || "");
    return m ? m[1].toLowerCase() : null;
  } finally { try { ctx.fs.unlinkSync(pre); } catch (_e) { /* best-effort */ } }
}

async function run() {
  var kek = Buffer.alloc(32, 0x5c);
  var hashes = ["hmac-sha256", "hmac-sha384", "hmac-sha512"];
  for (var h = 0; h < hashes.length; h++) {
    var mac = hashes[h];
    for (var mode = 0; mode < 2; mode++) {
      var present = mode === 0;
      var out = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], present ? { macAlgorithm: mac } : { macAlgorithm: mac, authenticatedAttributes: false });
      var parsed = pki.schema.cms.parse(out);
      var macKey = await recoverMacKey(parsed, kek, mac);
      var hex = opensslHmac(mac, macKey.toString("hex"), preimageOf(parsed));
      check("openssl HMAC " + mac + " (" + (present ? "attrs" : "bare") + ") == the transmitted mac", hex != null && hex === Buffer.from(parsed.mac).toString("hex"));
      var d = await pki.cms.decrypt(out, { kek: kek });
      check("decrypt " + mac + " (" + (present ? "attrs" : "bare") + ") -> authenticated + content", d.authenticated === true && Buffer.compare(d.content, MSG) === 0);
    }
  }
  // NEGATIVE: a flipped content byte -> the message-digest recompute fails, uniform verdict.
  var base = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], {});
  var flipped = Buffer.from(base); var idx = flipped.indexOf(MSG); flipped[idx] ^= 0xff;
  check("a flipped content byte -> our verify cms/decrypt-failed", (await codeOf(function () { return pki.cms.decrypt(flipped, { kek: kek }); })) === "cms/decrypt-failed");
  // STRUCTURAL: openssl asn1parse confirms the ContentInfo / id-ct-authData framing.
  var ap = ctx.runOpenssl(["asn1parse", "-inform", "DER", "-in", ctx.tmpFile(base, "auth.der")], { allowNonZero: true });
  check("openssl asn1parse parses our AuthenticatedData structure", ap.code === 0);
  await runKmac(kek);
}

// KMAC (NIST SP 800-185, RFC 8702 sec. 3.4). `openssl mac ... KMAC128|KMAC256` is independent of
// node's binding: it reproduces the NIST samples through pki.webcrypto, and it recomputes the mac of
// every KMAC AuthenticatedData pki.cms.authenticate builds over the RFC 5652 sec. 9.2 preimage.
var K_SAMPLE = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
function opensslKmac(variant, keyHex, outBytes, custom, input) {
  var inFile = ctx.tmpFile(input, "kmac-in.bin");
  try {
    var args = ["mac", "-macopt", "hexkey:" + keyHex, "-macopt", "size:" + outBytes];
    if (custom && custom.length) args.push("-macopt", "hexcustom:" + custom.toString("hex"));
    args.push("-in", inFile, variant);
    var out = ctx.runOpenssl(args, { allowNonZero: true });
    var m = /^\s*([0-9A-Fa-f]+)\s*$/.exec(out.stdout || "");
    return out.code === 0 && m ? m[1].toLowerCase() : null;
  } finally { try { ctx.fs.unlinkSync(inFile); } catch (_e) { /* best-effort */ } }
}
async function unwrapMacKey(parsed, kek) {
  var ek = parsed.recipientInfos[0].encryptedKey;
  var kk = await subtle.importKey("raw", kek, { name: "AES-KW" }, false, ["unwrapKey"]);
  var mk = await subtle.unwrapKey("raw", ek, kk, { name: "AES-KW" }, { name: "HMAC", hash: { name: "SHA-256" } }, true, ["sign"]);
  return Buffer.from(await subtle.exportKey("raw", mk));
}
async function runKmac(kek) {
  if (opensslKmac("KMAC128", K_SAMPLE, 32, null, Buffer.from([0, 1, 2, 3])) === null) {
    ctx.skip("the openssl on PATH has no KMAC128 MAC (OpenSSL 3.0 or later carries it)");
    return;
  }
  var xLong = Buffer.alloc(200); for (var i = 0; i < 200; i++) xLong[i] = i;
  var tagged = Buffer.from("My Tagged Application", "ascii");
  var samples = [["KMAC128", Buffer.from([0, 1, 2, 3]), null, 256], ["KMAC128", Buffer.from([0, 1, 2, 3]), tagged, 256],
    ["KMAC128", xLong, tagged, 256], ["KMAC256", Buffer.from([0, 1, 2, 3]), tagged, 512],
    ["KMAC256", xLong, null, 512], ["KMAC256", xLong, tagged, 512]];
  for (var s = 0; s < samples.length; s++) {
    var v = samples[s];
    var key = await pki.webcrypto.subtle.importKey("raw-secret", Buffer.from(K_SAMPLE, "hex"), { name: v[0] }, false, ["sign"]);
    var params = { name: v[0], outputLength: v[3] };
    if (v[2]) params.customization = v[2];
    var ours = Buffer.from(await pki.webcrypto.subtle.sign(params, key, v[1])).toString("hex");
    check("SP 800-185 sample #" + (s + 1) + ": pki.webcrypto " + v[0] + " == openssl mac",
      ours === opensslKmac(v[0], K_SAMPLE, v[3] / 8, v[2], v[1]));
  }
  var cases = [
    { label: "kmac128 attrs", opts: { macAlgorithm: "kmac128" }, variant: "KMAC128", out: 32, custom: null },
    { label: "kmac128 bare", opts: { macAlgorithm: "kmac128", authenticatedAttributes: false }, variant: "KMAC128", out: 32, custom: null },
    { label: "kmac256 attrs", opts: { macAlgorithm: "kmac256" }, variant: "KMAC256", out: 64, custom: null },
    { label: "kmac256 bare",opts: { macAlgorithm: "kmac256", authenticatedAttributes: false }, variant: "KMAC256", out: 64, custom: null },
    { label: "kmac256 L=512 S=empty stated", opts: { macAlgorithm: "kmac256", kmacOutputLength: 512, kmacCustomization: "" }, variant: "KMAC256", out: 64, custom: null },
  ];
  for (var c = 0; c < cases.length; c++) {
    var cs = cases[c];
    var der = await pki.cms.authenticate(MSG, [{ kek: kek, kekId: Buffer.from("k") }], cs.opts);
    var parsed = pki.schema.cms.parse(der);
    var macKey = await unwrapMacKey(parsed, kek);
    check("openssl mac " + cs.variant + " (" + cs.label + ") == the transmitted mac",
      opensslKmac(cs.variant, macKey.toString("hex"), cs.out, cs.custom, preimageOf(parsed)) === Buffer.from(parsed.mac).toString("hex"));
    // OpenSSL 3.5's CMS reader refuses an AuthenticatedData with no digestAlgorithm, which is the
    // authenticatedAttributes: false shape for every MAC (HMAC included), so the print is checked on
    // the messages that carry one.
    if (!parsed.digestAlgorithm) continue;
    var printed = ctx.runOpenssl(["cms", "-cmsout", "-print", "-inform", "DER", "-in", ctx.tmpFile(der, "kmac.der")], { allowNonZero: true });
    check("openssl cms -cmsout -print names the KMAC algorithm (" + cs.label + ")",
      printed.code === 0 && (printed.stdout || "").toLowerCase().indexOf(cs.variant.toLowerCase()) !== -1);
  }
}

Promise.resolve().then(run).then(
  function () { console.log("CHECKS " + require("../helpers").getChecks()); console.log("SKIPS " + require("../helpers").getSkips()); },
  function (e) { console.error(require("../helpers").formatErr(e)); process.exit(1); }
);
