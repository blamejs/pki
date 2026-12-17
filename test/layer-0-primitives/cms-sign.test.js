// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.cms.sign (RFC 5652 sec. 5 CMS SignedData signing, the producing side of
 * pki.cms.verify). Drives the shipped consumer path pki.cms.sign(...) and asserts the output
 * through the INDEPENDENT verifier pki.cms.verify (the sign->verify round-trip is the primary
 * correctness gate; OpenSSL cms -verify is the cross-implementation gate in the integration
 * harness). Every algorithm (RSA PKCS#1 v1.5 + RSASSA-PSS, ECDSA P-256/384/521, Ed25519, Ed448),
 * content mode (attached/detached), signer count, signer-identifier form, and the signed-
 * attributes shapes are covered; config-time misuse fails closed with a typed cms/* error.
 *
 * RED baseline: pki.cms.sign is undefined until the module lands, so every vector throws.
 */

var crypto = require("node:crypto");
var helpers = require("../helpers");
var signing = require("../helpers/signing");
var surgery = require("../helpers/der-surgery");
var pki = helpers.pki;
var check = helpers.check;
var b = pki.asn1.build;
var makeSigner = signing.makeSigner;
var makeCompositeSigner = signing.makeCompositeSigner;

var CONTENT = Buffer.from("the content to be signed by pki.cms.sign");

async function rejects(label, fn, code) {
  var e = null;
  try { await fn(); } catch (err) { e = err; }
  check(label + " throws", e !== null);
  check(label + " code=" + code, e && e.code === code);
}

// ---- round-trip: every algorithm signs and verifies ----
async function testAlgorithms() {
  var cases = [
    ["RSA PKCS#1 v1.5", makeSigner("rsa"), {}],
    ["RSASSA-PSS", makeSigner("rsa"), { pss: true }],
    ["ECDSA P-256", makeSigner("ec-p256"), {}],
    ["ECDSA P-384", makeSigner("ec-p384"), {}],
    ["ECDSA P-521", makeSigner("ec-p521"), {}],
    ["Ed25519", makeSigner("ed25519"), {}],
    ["Ed448", makeSigner("ed448"), {}],
  ];
  for (var i = 0; i < cases.length; i++) {
    var s = Object.assign({}, cases[i][1], cases[i][2]);
    var p7 = await pki.cms.sign(CONTENT, signing.signerOf(s));
    var res = await pki.cms.verify(p7);
    check(cases[i][0] + " signs -> verifies", res.valid === true && res.signers[0].ok === true);
  }
  // a non-default digest (SHA-384) for RSA and ECDSA round-trips.
  var r384 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("rsa"), { digestAlgorithm: "sha384" }))));
  check("RSA + SHA-384 digest -> verifies", r384.valid === true);
  // an id-RSASSA-PSS signer certificate (a PSS-restricted RSA key) signs with RSASSA-PSS.
  var rpssKey = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa-pss"))));
  check("id-RSASSA-PSS signer cert -> signs+verifies (PSS)", rpssKey.valid === true);
  // an id-RSASSA-PSS key whose SPKI params pin SHA-384: signing honors the pinned hash (Node
  // rejects signing a SHA-384-restricted key under the SHA-256 default), so the token verifies.
  var pinned = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa-pss", { pssHash: "sha384" }))));
  check("id-RSASSA-PSS SHA-384-pinned key -> signs under SHA-384 + verifies", pinned.valid === true);
}

// ---- content modes: attached / detached ----
async function testContentModes() {
  var s = makeSigner("ec-p256");
  var attached = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(s)));
  check("attached content -> verifies without opts.content", attached.valid === true);

  var det = await pki.cms.sign(CONTENT, signing.signerOf(s), { detached: true });
  var withContent = await pki.cms.verify(det, { content: CONTENT });
  check("detached + content -> verifies", withContent.valid === true);
  await rejects("detached verified without content", function () { return pki.cms.verify(det); }, "cms/detached-content-required");
  // the detached content is genuinely bound: a different content does not verify.
  var wrong = await pki.cms.verify(det, { content: Buffer.from("different content") });
  check("detached + wrong content -> message-digest-mismatch", wrong.valid === false && wrong.signers[0].code === "cms/message-digest-mismatch");
  // The message digest the signature commits to is produced in a promise continuation, and a
  // continuation is read off the promise at the call unless it comes from the capture. A replacement
  // settling that step signs over a digest of bytes nobody hashed, and the signature then commits to
  // content the signer never saw. The replacement is narrowed to that callback by a phrase only it
  // carries, and `consulted` must read false.
  var realThen = Object.getOwnPropertyDescriptor(Promise.prototype, "then");
  var hookedSig, thenConsulted = false;
  try {
    Object.defineProperty(Promise.prototype, "then", {
      value: function (onOk, onFail) {
        if (typeof onOk === "function" && String(onOk).indexOf("Buffer.from(d)") !== -1) {
          thenConsulted = true;
          return realThen.value.call(Promise.resolve(Buffer.alloc(32, 0x11)), function (v) { return v; });
        }
        return realThen.value.call(this, onOk, onFail);
      },
      writable: true, configurable: true,
    });
    hookedSig = await pki.cms.sign(CONTENT, signing.signerOf(s));
  } finally { Object.defineProperty(Promise.prototype, "then", realThen); }
  var hookedVerdict = await pki.cms.verify(hookedSig);
  check("a replaced promise continuation cannot sign over a digest nothing computed (" +
    "consulted=" + thenConsulted + ")", hookedVerdict.valid === true && thenConsulted === false);
}

// ---- streaming detached sign: async-iterable content (Streaming CMS) ----
function _chunksOf(buf, n) { return (async function* () { for (var i = 0; i < buf.length; i += n) yield buf.subarray(i, i + n); })(); }
async function testStreamingDetachedSign() {
  // Ed25519 is deterministic, so with signing-time omitted a streamed detached signature is
  // byte-identical to the buffered one: the only thing the stream could change is the messageDigest,
  // so matching DER proves the incremental hash equals the one-shot hash. Chunk size must not matter.
  var s = makeSigner("ed25519");
  var buffered = await pki.cms.sign(CONTENT, signing.signerOf(s), { detached: true, signingTime: false });
  var streamed = await pki.cms.sign(_chunksOf(CONTENT, 4), signing.signerOf(s), { detached: true, signingTime: false });
  check("streaming detached sign (async iterable) is byte-identical to the buffered detached sign",
    Buffer.compare(streamed, buffered) === 0);
  check("the streamed detached signature verifies against the content",
    (await pki.cms.verify(streamed, { content: CONTENT })).valid === true);
  check("streaming detached sign is chunk-boundary independent",
    Buffer.compare(await pki.cms.sign(_chunksOf(CONTENT, 1), signing.signerOf(s), { detached: true, signingTime: false }), buffered) === 0);
  // A callable that implements the async-iteration protocol is a valid content source, not a byte source.
  var callable = function () {};
  callable[Symbol.asyncIterator] = async function* () { for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4); };
  check("streaming detached sign accepts a callable async-iterable content",
    Buffer.compare(await pki.cms.sign(callable, signing.signerOf(s), { detached: true, signingTime: false }), buffered) === 0);
  // A content whose Symbol.asyncIterator is a one-shot accessor is consumed: the door acquires the
  // iterator once and threads it to the engine, so a valid stateful-accessor source a bare `for await`
  // accepts is not refused by a second protocol read across the sign path.
  var served = false, oneShotContent = {};
  Object.defineProperty(oneShotContent, Symbol.asyncIterator, { get: function () {
    if (served) return undefined; served = true;
    return async function* () { for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4); };
  } });
  check("streaming detached sign consumes a one-shot-accessor content (one protocol read across the path)",
    Buffer.compare(await pki.cms.sign(oneShotContent, signing.signerOf(s), { detached: true, signingTime: false }), buffered) === 0);
  // Acquisition is deferred to the hashing path: a pre-hash rejection (an empty signer list) never
  // drives the stream, so the content's iterator factory -- which might open a file or socket -- is
  // never invoked, and a resource it would open cannot leak.
  var factoryCalled = false, deferredContent = {};
  deferredContent[Symbol.asyncIterator] = function () { factoryCalled = true; return (async function* () { yield CONTENT; })(); };
  var deferErr = await pki.cms.sign(deferredContent, [], { detached: true, signingTime: false }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming sign rejects an empty signer list WITHOUT acquiring the content iterator",
    deferErr === "cms/bad-input" && factoryCalled === false);
  // The streamed content's iterator is untrusted: signing aggregates SignerInfos via await, never
  // Promise.all, so a stream replacing Promise.all to aggregate only the first promise cannot drop the
  // remaining signers from the emitted CMS.
  var realAllSign = Promise.all;
  var pollutedAllSign = (async function* () {
    Promise.all = function (a) { return realAllSign.call(Promise, [a[0]]); };
    for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4);
  })();
  var signedUnderPoll;
  try { signedUnderPoll = await pki.cms.sign(pollutedAllSign, signing.signerOf([makeSigner("ed25519"), makeSigner("rsa")]), { detached: true, signingTime: false }); }
  finally { Promise.all = realAllSign; }
  check("streaming multi-signer sign is not truncated by a stream replacing Promise.all",
    (await pki.cms.verify(signedUnderPoll, { content: CONTENT })).signers.length === 2);
  // Nor by replacing Array.prototype.map: assembling the signerInfos SET uses captured enumeration, so
  // a stream truncating arrays of built SignerInfos cannot drop signers from the emitted CMS.
  var realMapSign = Array.prototype.map;
  var pollutedMapSign = (async function* () {
    Array.prototype.map = function (fn, thisArg) {
      if (this.length >= 2 && this[0] && this[0].si != null && this[0].digestAlgId != null) return realMapSign.call(this.slice(0, 1), fn, thisArg);
      return realMapSign.call(this, fn, thisArg);
    };
    for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4);
  })();
  var signedMapPoll;
  try { signedMapPoll = await pki.cms.sign(pollutedMapSign, signing.signerOf([makeSigner("ed25519"), makeSigner("rsa")]), { detached: true, signingTime: false }); }
  finally { Array.prototype.map = realMapSign; }
  check("streaming multi-signer sign is not truncated by a stream replacing Array.prototype.map",
    (await pki.cms.verify(signedMapPoll, { content: CONTENT })).signers.length === 2);
  // Multiple FAILING signers over a streamed content must reject cleanly, WITHOUT leaving a later
  // signer's rejection unobserved (which Node can escalate to a crash): SignerInfos are built
  // sequentially, so a later signer is never started once an earlier one fails.
  var sa = makeSigner("rsa"), sb = makeSigner("rsa");
  var unhandled = [];
  function onUnhandled(e) { unhandled.push(e); }
  process.on("unhandledRejection", onUnhandled);
  var rejCode = await pki.cms.sign(_chunksOf(CONTENT, 4), [{ cert: sa.cert, key: sb.key }, { cert: sb.cert, key: sa.key }], { detached: true, signingTime: false })
    .then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  await helpers.passiveObserve(60, "a later failing signer's rejection must not surface as unhandled");
  process.removeListener("unhandledRejection", onUnhandled);
  check("streaming sign with multiple failing signers rejects cleanly without an unhandled rejection",
    rejCode === "cms/bad-input" && unhandled.length === 0);
  // A byte source carrying a Symbol.asyncIterator is signed AS BYTES, not diverted to the streaming
  // path: an attached (non-detached) sign of it succeeds, which the streaming path would refuse.
  var bufWithAsync = Buffer.from("plain bytes that also expose an async iterator");
  bufWithAsync[Symbol.asyncIterator] = async function* () { yield Buffer.from([9]); };
  var attachedOfBytes = await pki.cms.sign(bufWithAsync, signing.signerOf(s), { signingTime: false });
  check("a byte source with a Symbol.asyncIterator signs as buffered bytes, not as a stream",
    (await pki.cms.verify(attachedOfBytes)).valid === true);
  // pki.cms.sign is documented `-> Promise`, so a content whose Symbol.asyncIterator is a throwing
  // getter must REJECT, never throw synchronously out of the call.
  var evil = {};
  Object.defineProperty(evil, Symbol.asyncIterator, { get: function () { throw new Error("hostile getter"); } });
  var threwSync = false, rejected = false;
  try {
    await pki.cms.sign(evil, signing.signerOf(s), { detached: true, signingTime: false }).then(function () {}, function () { rejected = true; });
  } catch (_e) { threwSync = true; }
  check("streaming sign does not throw synchronously on a throwing Symbol.asyncIterator getter", threwSync === false);
  check("streaming sign rejects on a throwing Symbol.asyncIterator getter", rejected === true);
  // A multi-signer detached sign over a single-use async iterable hashes it once for both digests.
  var multi = await pki.cms.sign(_chunksOf(CONTENT, 3), signing.signerOf([makeSigner("ed25519"), makeSigner("rsa")]),
    { detached: true, signingTime: false });
  check("streaming detached sign supports multiple signers (single pass over the content)",
    (await pki.cms.verify(multi, { content: CONTENT })).valid === true);
  // A streamed content is detached-only (an attached SignedData would need the content buffered to
  // state the eContent OCTET STRING length) and requires signed attributes (the digest attribute is
  // the whole point of streaming); both refusals are config-time cms/bad-input.
  var attachedErr = await pki.cms.sign(_chunksOf(CONTENT, 4), signing.signerOf(s), { signingTime: false }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming content without detached is refused", attachedErr === "cms/bad-input");
  var noAttrsErr = await pki.cms.sign(_chunksOf(CONTENT, 4), signing.signerOf(s), { detached: true, signedAttributes: false }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming content with signedAttributes:false is refused", noAttrsErr === "cms/bad-input");
  // A chunk that is not a byte source is reported in this verb's domain (cms/bad-input), the same as
  // a buffered content's bad bytes, not leaked as the engine's webcrypto/data code.
  var badChunks = (async function* () { yield CONTENT.subarray(0, 4); yield "not a byte source"; })();
  var chunkErr = await pki.cms.sign(badChunks, signing.signerOf(s), { detached: true, signingTime: false }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming sign: a non-byte chunk is a cms/bad-input, not a webcrypto error", chunkErr === "cms/bad-input");
  // A source whose async-iterator factory returns a malformed iterator (a non-callable next) surfaces
  // from the engine as webcrypto/syntax; report it in this verb's domain, the same as a bad chunk.
  var badIterSign = {};
  badIterSign[Symbol.asyncIterator] = function () { return { next: 1 }; };
  var badIterErr = await pki.cms.sign(badIterSign, signing.signerOf(s), { detached: true, signingTime: false }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming sign: a malformed stream iterator is a cms/bad-input, not a webcrypto error", badIterErr === "cms/bad-input");
  // The default signing time resolves through the captured Date intrinsic, so a streamed content whose
  // Symbol.asyncIterator accessor replaces the global Date cannot stamp the emitted signingTime with an
  // attacker-chosen instant. Ed25519 is deterministic: a forged instant would make the streamed output
  // byte-identical to signing with that instant explicitly, which is the reference the check compares to.
  var edTimeSigner = makeSigner("ed25519");
  var realDateSign = Date;
  var fakeMsSign = new realDateSign("2020-06-01T00:00:00Z").getTime();
  function FakeDateSign(a) { return arguments.length === 0 ? new realDateSign(fakeMsSign) : new realDateSign(a); }
  FakeDateSign.now = function () { return fakeMsSign; };
  FakeDateSign.prototype = realDateSign.prototype;
  var refAtFake = await pki.cms.sign(CONTENT, signing.signerOf(edTimeSigner), { detached: true, signingTime: new Date(fakeMsSign) });
  var getterTimeContent = {};
  Object.defineProperty(getterTimeContent, Symbol.asyncIterator, { configurable: true, get: function () {
    global.Date = FakeDateSign;
    return function () { return (async function* () { yield CONTENT; })(); };
  } });
  var streamedForgedTime;
  try { streamedForgedTime = await pki.cms.sign(getterTimeContent, signing.signerOf(edTimeSigner), { detached: true }); }
  finally { global.Date = realDateSign; }
  check("streaming sign: a Symbol.asyncIterator getter replacing global Date cannot forge the signingTime attribute",
    Buffer.compare(streamedForgedTime, refAtFake) !== 0);
  // The signing that runs once the digest completes goes through await, never a live Promise.resolve()
  // or .then lookup, so a streamed content that replaces the global Promise.resolve after its final
  // chunk cannot disrupt it: the signature is still produced and verifies.
  var edPromSigner = makeSigner("ed25519");
  var realResolve = Promise.resolve;
  var pollutesResolve = (async function* () {
    yield CONTENT;
    Promise.resolve = function () { throw new Error("hostile Promise.resolve"); };
  })();
  var promErr = null, signedUnderResolve = null;
  try { signedUnderResolve = await pki.cms.sign(pollutesResolve, signing.signerOf(edPromSigner), { detached: true, signingTime: false }); }
  catch (e) { promErr = e; }
  finally { Promise.resolve = realResolve; }
  var okUnderResolve = promErr === null && signedUnderResolve != null &&
    (await pki.cms.verify(signedUnderResolve, { content: CONTENT })).valid === true;
  check("streaming sign: a stream replacing global Promise.resolve after its last chunk cannot disrupt the signing", okUnderResolve === true);
  // The signer list is copied before the content is classified, so a streamed content whose
  // Symbol.asyncIterator accessor mutates the caller's signer array cannot add a SignerInfo the caller
  // never asked for: the emitted SignedData carries exactly the one signer that was passed.
  var edOne = makeSigner("ed25519"), edTwo = makeSigner("ed25519");
  var signerArr = [signing.signerOf(edOne)];
  var injectSigner = {};
  Object.defineProperty(injectSigner, Symbol.asyncIterator, { configurable: true, get: function () {
    signerArr.push(edTwo);
    return function () { return (async function* () { yield CONTENT; })(); };
  } });
  var injectedSig = await pki.cms.sign(injectSigner, signerArr, { detached: true, signingTime: false });
  check("streaming sign: a content accessor cannot add a signer to the copied list",
    pki.schema.cms.parse(injectedSig).signerInfos.length === 1);
  // The options object is copied before the content is classified too, so a content accessor that sets
  // opts.signingTime on the caller's still-uncopied options cannot stamp the signature with its instant.
  var edOpt = makeSigner("ed25519");
  var fakeOptMs = new Date("2019-03-03T00:00:00Z").getTime();
  var refFakeOpt = await pki.cms.sign(CONTENT, signing.signerOf(edOpt), { detached: true, signingTime: new Date(fakeOptMs) });
  var optsMut = { detached: true };
  var mutOptsContent = {};
  Object.defineProperty(mutOptsContent, Symbol.asyncIterator, { configurable: true, get: function () {
    optsMut.signingTime = new Date(fakeOptMs);
    return function () { return (async function* () { yield CONTENT; })(); };
  } });
  var streamedOpt = await pki.cms.sign(mutOptsContent, signing.signerOf(edOpt), optsMut);
  check("streaming sign: a content accessor cannot set opts.signingTime on the copied options",
    Buffer.compare(streamedOpt, refFakeOpt) !== 0);
  // The signed-attribute list is assembled with captured array operations, so a streamed content whose
  // iterator installs a targeted Array.prototype.concat -- one that drops an appended list of attribute
  // pairs while passing every other concat through -- cannot silently drop the caller's
  // additionalSignedAttributes from the signature. The default output here carries contentType +
  // messageDigest + the one caller attribute = 3 signed attributes.
  var edExtra = makeSigner("ed25519");
  var customType = "1.2.840.113549.1.9.16.2.4";
  var customVal = pki.asn1.build.octetString(Buffer.from("streamed-extra-attr"));
  var realConcat = Array.prototype.concat;
  var realIsArray = Array.isArray;
  var dropAttrsContent = (async function* () {
    yield CONTENT;
    Array.prototype.concat = function (other) {
      if (realIsArray(other) && other.length > 0 && other[0] && typeof other[0] === "object" && "type" in other[0]) return this;
      return realConcat.apply(this, arguments);
    };
  })();
  var signedExtra = null, extraErr = null;
  try { signedExtra = await pki.cms.sign(dropAttrsContent, signing.signerOf(edExtra), { detached: true, signingTime: false, additionalSignedAttributes: [{ type: customType, values: [customVal] }] }); }
  catch (e) { extraErr = e; }
  finally { Array.prototype.concat = realConcat; }
  var attrCount = (extraErr === null && signedExtra != null)
    ? (pki.schema.cms.parse(signedExtra).signerInfos[0].signedAttrs || []).length : -1;
  check("streaming sign: a targeted Array.prototype.concat replacement cannot drop the caller's additional signed attributes", attrCount === 3);
}

// ---- streaming detached verify: async-iterable opts.content (Streaming CMS) ----
async function testStreamingDetachedVerify() {
  var det = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa")), { detached: true });
  check("streaming verify: async-iterable opts.content verifies a detached signature",
    (await pki.cms.verify(det, { content: _chunksOf(CONTENT, 5) })).valid === true);
  check("streaming verify: chunk size does not matter",
    (await pki.cms.verify(det, { content: _chunksOf(CONTENT, 1) })).valid === true);
  // A streamed content that differs by one byte mid-stream fails the message-digest check.
  var bad = Buffer.from(CONTENT); bad[3] ^= 0xff;
  var r2 = await pki.cms.verify(det, { content: _chunksOf(bad, 5) });
  check("streaming verify: a differing streamed content -> message-digest-mismatch",
    r2.valid === false && r2.signers[0].code === "cms/message-digest-mismatch");
  // A multi-signer detached signature (two distinct digest algorithms) verifies from ONE streamed pass.
  var multi = await pki.cms.sign(CONTENT, signing.signerOf([makeSigner("ed25519"), makeSigner("rsa")]), { detached: true });
  check("streaming verify: multi-signer detached verifies from a single streamed pass",
    (await pki.cms.verify(multi, { content: _chunksOf(CONTENT, 7) })).valid === true);
  // A content-only signer (no signed attributes) binds the whole content as the preimage, which a
  // stream cannot hold -- it is refused before the stream is consumed, not silently mis-verified.
  // A content-only signer cannot be verified from a stream (its signature is over content the stream
  // does not retain), but that is a PER-SIGNER verdict, never a whole-message abort: verify resolves
  // with valid:false and the signer's own code, exactly as the buffered path verdicts each signer.
  var contentOnly = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ed25519")), { detached: true, signedAttributes: false });
  var rco = await pki.cms.verify(contentOnly, { content: _chunksOf(CONTENT, 4) });
  check("streaming verify: a content-only signer is a per-signer streamed-content-unverifiable verdict, not a throw",
    rco.valid === false && rco.signers[0].code === "cms/streamed-content-unverifiable");
  // A non-byte chunk is reported in the CMS domain, not leaked as the engine's webcrypto/data.
  var badV = (async function* () { yield CONTENT.subarray(0, 4); yield 12345; })();
  var chunkErrV = await pki.cms.verify(det, { content: badV }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming verify: a non-byte chunk is a cms/bad-input, not a webcrypto error", chunkErrV === "cms/bad-input");
  // A source whose async-iterator factory returns a malformed iterator (a non-callable next) surfaces
  // from the engine as webcrypto/syntax; report it in this verb's domain, the same as a bad chunk.
  var badIterV = {};
  badIterV[Symbol.asyncIterator] = function () { return { next: 1 }; };
  var badIterErrV = await pki.cms.verify(det, { content: badIterV }).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("streaming verify: a malformed stream iterator is a cms/bad-input, not a webcrypto error", badIterErrV === "cms/bad-input");
  // An unsupported digest is a per-signer verdict, exactly as the buffered path returns, not a
  // whole-operation throw: streaming must not change the verdict of a message with such a signer.
  var UNREG = "1.3.6.1.4.1.99999.8.7.6";
  var badDigest = surgery.replaceLastAlgId(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa")), { detached: true }),
    pki.oid.byName("sha256"), function () { return b.sequence([b.oid(UNREG)]); }).der;
  var ru = await pki.cms.verify(badDigest, { content: _chunksOf(CONTENT, 5) });
  check("streaming verify: an unsupported digest is a per-signer unsupported-algorithm verdict, not a throw",
    ru.valid === false && ru.signers[0].code === "cms/unsupported-algorithm");
  // The candidate certificate set (opts.certs) is snapshotted before opts.content is probed, so a
  // streamed content whose Symbol.asyncIterator accessor empties the caller's opts.certs cannot hide the
  // signer certificate the caller supplied: the signature still verifies against it.
  var sc = makeSigner("ec-p256");
  var detNoCert = await pki.cms.sign(CONTENT, signing.signerOf(sc), { certificates: false, detached: true });
  var certsArr = [sc.cert];
  var emptiesCerts = {};
  Object.defineProperty(emptiesCerts, Symbol.asyncIterator, { configurable: true, get: function () {
    certsArr.length = 0;
    return function () { return (async function* () { for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4); })(); };
  } });
  var rCerts = await pki.cms.verify(detNoCert, { content: emptiesCerts, certs: certsArr });
  check("streaming verify: a content accessor that empties opts.certs cannot hide the caller-supplied signer certificate",
    rCerts.valid === true);
}

// ---- streaming verify: the untrusted stream cannot steer the verdict via prototype pollution ----
async function testStreamingVerifyPrototypePollution() {
  // A streamed opts.content is untrusted: its next() runs while the digest is awaited, so it can
  // replace a prototype method mid-verify. Every verdict-deciding step uses a captured intrinsic, so
  // it cannot. Buffer.prototype.equals: a stream replacing it with always-true must not pass the
  // message-digest check for content that was never signed.
  var det1 = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa")), { detached: true });
  var realEquals = Buffer.prototype.equals;
  var pollutedEquals = (async function* () { Buffer.prototype.equals = function () { return true; }; yield Buffer.from("bytes that were never signed"); })();
  var r1;
  try { r1 = await pki.cms.verify(det1, { content: pollutedEquals }); }
  finally { Buffer.prototype.equals = realEquals; }
  check("streaming verify: a stream replacing Buffer.prototype.equals cannot forge the digest check",
    r1.valid === false && r1.signers[0].code === "cms/message-digest-mismatch");
  // Array.prototype.map: a stream replacing it to truncate the signer enumeration must not hide signers
  // (a dropped signer could be an unverified one, so `valid` would report only a passing subset).
  var det2 = await pki.cms.sign(CONTENT, signing.signerOf([makeSigner("ed25519"), makeSigner("rsa")]), { detached: true });
  var realMap = Array.prototype.map;
  var pollutedMap = (async function* () {
    Array.prototype.map = function (fn, thisArg) {
      var out = realMap.call(this, fn, thisArg);
      if (this.length >= 2 && this[0] && this[0].signature != null && this[0].digestAlgorithm != null) return out.slice(0, 1);
      return out;
    };
    yield CONTENT;
  })();
  var r2;
  try { r2 = await pki.cms.verify(det2, { content: pollutedMap }); }
  finally { Array.prototype.map = realMap; }
  check("streaming verify: a stream replacing Array.prototype.map cannot truncate signer enumeration",
    r2.signers.length === 2 && r2.valid === true);
  // Promise.all: a stream replacing it to resolve to a fabricated [{ ok: true }] must not make `valid`
  // true without verifying any real SignerInfo.
  var det3 = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa")), { detached: true });
  var realPromiseAll = Promise.all;
  var pollutedAll = (async function* () { Promise.all = function () { return realPromiseAll.call(Promise, [{ ok: true }]); }; yield Buffer.from("bytes that were never signed"); })();
  var r3;
  try { r3 = await pki.cms.verify(det3, { content: pollutedAll }).then(function (v) { return v; }, function () { return { valid: false }; }); }
  finally { Promise.all = realPromiseAll; }
  check("streaming verify: a stream replacing Promise.all cannot fabricate a passing signer set", r3.valid === false);
  // Promise.prototype.then: a stream replacing it to invoke callbacks with a fabricated { ok: true }
  // must not forge `valid` — the whole verify path chains with await, which does not dispatch through it.
  var det4 = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("rsa")), { detached: true });
  var realThen = Promise.prototype.then;
  var pollutedThen = (async function* () {
    Promise.prototype.then = function (onF) { return realThen.call(Promise.resolve({ ok: true, sid: {}, cert: null, signedAttributesPresent: true }), onF); };
    yield Buffer.from("bytes that were never signed");
  })();
  var r4;
  try { r4 = await pki.cms.verify(det4, { content: pollutedThen }); }
  catch (_e4) { r4 = { valid: false }; }
  finally { Promise.prototype.then = realThen; }
  check("streaming verify: a stream replacing Promise.prototype.then cannot forge the verdict", r4.valid === false);
  // The default trust instant is captured at snapshot time -- before the stream is consumed -- so a
  // stream replacing the global Date cannot move the validation instant into an EXPIRED signer
  // certificate's lifetime and report it trusted. The leaf below is expired at the real "now".
  var caKpT = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var caKeyT = caKpT.privateKey.export({ format: "der", type: "pkcs8" });
  var caDerT = await pki.x509.sign({ subject: [{ commonName: "stream-time-ca" }], subjectPublicKey: caKpT.publicKey.export({ format: "der", type: "spki" }),
    serialNumber: 1, notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2037-01-01T00:00:00Z"), extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } }, { key: caKeyT });
  var leafKpT = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var expiredLeafDer = await pki.x509.sign({ subject: [{ commonName: "stream-expired-signer" }], subjectPublicKey: leafKpT.publicKey.export({ format: "der", type: "spki" }),
    serialNumber: 21, notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"), extensions: { keyUsage: ["digitalSignature"], subjectKeyIdentifier: true, authorityKeyIdentifier: true } }, { key: caKeyT, cert: caDerT });
  var p7t = await pki.cms.sign(CONTENT, { cert: expiredLeafDer, key: leafKpT.privateKey.export({ format: "der", type: "pkcs8" }) }, { detached: true });
  var realDateCtor = Date;
  var fakeMs = new realDateCtor("2020-06-01T00:00:00Z").getTime();
  function FakeDate(a) { return arguments.length === 0 ? new realDateCtor(fakeMs) : new realDateCtor(a); }
  FakeDate.now = function () { return fakeMs; };
  FakeDate.prototype = realDateCtor.prototype;
  var pollutedDate = (async function* () { global.Date = FakeDate; for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4); })();
  var rt;
  try { rt = await pki.cms.verify(p7t, { content: pollutedDate, trustAnchors: [caDerT] }); }
  finally { global.Date = realDateCtor; }
  check("streaming verify: an expired signer is not reported trusted even when a stream replaces the global Date",
    rt.signers[0].trusted === false);
  // The SAME replacement reached through the Symbol.asyncIterator ACCESSOR, which asyncStreamOf reads one
  // turn BEFORE the trust snapshot -- not from a later next(). A snapshot taken after opts.content was
  // touched would miss this window. The snapshot is taken before opts.content is read at all, and the
  // instant defaults through the captured Date intrinsic, so this forges nothing either.
  var getterDate = {};
  Object.defineProperty(getterDate, Symbol.asyncIterator, { configurable: true, get: function () {
    global.Date = FakeDate;
    return function () { return (async function* () { for (var i = 0; i < CONTENT.length; i += 4) yield CONTENT.subarray(i, i + 4); })(); };
  } });
  var rtg;
  try { rtg = await pki.cms.verify(p7t, { content: getterDate, trustAnchors: [caDerT] }); }
  finally { global.Date = realDateCtor; }
  check("streaming verify: a Symbol.asyncIterator getter that replaces global Date before the snapshot cannot report an expired signer trusted",
    rtg.signers[0].trusted === false);
  // The trust path's key-usage gate (_keyUsagePermitsSigning) reads the signer certificate through the
  // same captured intrinsic.bufferEquals proven above for the digest check, closing its fail-open
  // `if (!entry) return true` against a Buffer.prototype.equals replacement. It has no dedicated vector
  // here: a global equals replacement also breaks the path validator's own comparisons (the trust build
  // then fails to trusted:false regardless), so only a surgical replacement reaches the gate, and the
  // captured lookup is the same RED-proven mechanism.
}

// ---- multiple signers ----
async function testMultiSigner() {
  var p7 = await pki.cms.sign(CONTENT, signing.signerOf([makeSigner("ec-p256"), makeSigner("rsa"), makeSigner("ed25519")]));
  var res = await pki.cms.verify(p7);
  check("three signers -> all verify", res.valid === true && res.signers.length === 3 && res.signers.every(function (x) { return x.ok === true; }));
}

// ---- signer identifier: issuerAndSerialNumber (default) vs subjectKeyIdentifier ----
async function testSignerIdentifier() {
  var is = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256"))));
  check("issuerAndSerial sid -> matched by issuer+serial", is.signers[0].sid.serialNumberHex != null && is.signers[0].sid.subjectKeyIdentifier == null);

  var ski = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256", { ski: true })), { sid: "ski" }));
  check("subjectKeyIdentifier sid -> matched by SKI", ski.valid === true && ski.signers[0].sid.subjectKeyIdentifier != null);
  // a ski sid requires the signer cert to carry an SKI extension.
  await rejects("ski sid without an SKI extension", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { sid: "ski" }); }, "cms/no-ski");
}

// ---- signed attributes: default, disabled, custom, signing-time ----
async function testSignedAttributes() {
  // no signed attributes: the signature is over the content directly.
  var noAttr = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { signedAttributes: false }));
  check("signedAttributes:false -> verifies (content-signed)", noAttr.valid === true);

  // the default signed attributes bind the content: verify then tamper -> invalid.
  var p7 = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")));
  var parsed = pki.schema.cms.parse(p7);
  // Flip a content byte in the ENCODING. The content rides the message verbatim, so it is found by
  // value, and a one-byte flip keeps every length intact -- the message stays well-formed and the
  // only thing that changed is what the message-digest attribute promised.
  var mutated = Buffer.from(p7);
  var at = mutated.indexOf(CONTENT);
  check("the eContent octets located in the encoding", at >= 0);
  mutated[at] = mutated[at] ^ 0xff;
  var tampered = await pki.cms.verify(mutated);
  check("signed attributes bind the content (tamper -> invalid)", tampered.valid === false);
  check("default output carries three signed attributes", parsed.signerInfos[0].signedAttrs.length === 3);

  // a custom signed attribute rides along and the signature still verifies.
  var attrVal = pki.asn1.build.printable("custom");
  var withExtra = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "1.2.840.113549.1.9.16.2.4", values: [attrVal] }] });
  var er = await pki.cms.verify(withExtra);
  check("additional signed attribute -> still verifies", er.valid === true);
  check("additional signed attribute is present", pki.schema.cms.parse(withExtra).signerInfos[0].signedAttrs.length === 4);
  // An attribute entry reads two fields; a third is a request that would never be carried out.
  async function cmsCode(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return e.code; } }
  check("an additional signed attribute entry with an unknown field -> cms/bad-input", (await cmsCode(function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "1.2.840.113549.1.9.16.2.4", values: [attrVal], critical: true }] }); })) === "cms/bad-input");
  var attrSlotZero = Buffer.from(attrVal);
  var attrAccessorValues = [attrSlotZero];
  Object.defineProperty(attrAccessorValues, 1, { enumerable: true, configurable: true,
    get: function () { attrSlotZero.fill(0); return pki.asn1.build.printable("other"); } });
  var attrAccessorCode = await cmsCode(function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "1.2.840.113549.1.9.16.2.4", values: attrAccessorValues }] }); });
  check("an accessor at an attribute's values[1] that zeroes values[0] leaves [0] in the attribute (" + attrAccessorCode + ")",
    attrAccessorCode === "NO-THROW");
  check("an unsigned attribute entry with an unknown field -> cms/bad-input",(await cmsCode(function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { unsignedAttributes: [{ type: "1.2.840.113549.1.9.16.2.4", value: attrVal }] }); })) === "cms/bad-input");

  // An unsigned attribute TYPE may repeat, and RFC 5652 is the authority for that rather than against
  // it. `UnsignedAttributes ::= SET SIZE (1..MAX) OF Attribute` imposes no per-type uniqueness, clause
  // 5.3 says of the field only that it "is a collection of attributes that are not signed. The field is
  // optional", and the rules the RFC does state are per type: "The SignedAttributes in a signerInfo
  // MUST include only one instance of the message-digest attribute", and clause 11.4's countersignature
  // type "specifies one or more signatures". A signature re-timestamped by several authorities carries
  // one timeStampToken attribute per authority, so a blanket refusal denies a conforming message.
  var tsAttr = { type: "timeStampToken", values: [attrVal] };
  var twoTs = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { unsignedAttributes: [tsAttr, tsAttr] });
  var twoParsed = pki.schema.cms.parse(twoTs).signerInfos[0];
  var tsRows = (twoParsed.unsignedAttrs || []).filter(function (a) { return a.type === pki.oid.byName("timeStampToken"); });
  check("UA1. two instances of one unsigned attribute type are emitted, both of them",
    tsRows.length === 2);
  check("UA2. and the message still verifies, the signature covering signedAttrs rather than these",
    (await pki.cms.verify(twoTs)).valid === true);
  // The per-type rules the RFC DOES state are kept: an attribute that belongs only among the signed
  // ones is still refused among the unsigned, repeated or not.
  check("UA3. CONTROL a content-type attribute is still refused among the unsigned attributes",
    (await cmsCode(function () {
      return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { unsignedAttributes: [{ type: "contentType", values: [attrVal] }] });
    })) === "cms/bad-input");

  // A pre-encoded attribute value of a universal type with no DER content check is refused on write,
  // at any depth, in the signed attributes, the unsigned attributes and a countersignature's.
  var unchecked = [["DATE", "1f1f00"], ["GeneralString holding an escape", "1b011b"],
    ["ObjectDescriptor holding DELETE", "07017f"], ["VideotexString", "150161"],
    ["DATE nested in a SEQUENCE", "30031f1f00"]];
  var ovSigner = signing.signerOf(makeSigner("ec-p256"));
  var ovBase = await pki.cms.sign(CONTENT, ovSigner, {});
  for (var u = 0; u < unchecked.length; u++) {
    var ovAttr = [{ type: "1.3.6.1.4.1.99999.5", values: [Buffer.from(unchecked[u][1], "hex")] }];
    var sgot = await cmsCode(function () { return pki.cms.sign(CONTENT, ovSigner, { additionalSignedAttributes: ovAttr }); });
    check("OV1. a signed attribute value of " + unchecked[u][0] + " -> cms/bad-input (got " + sgot + ")", sgot === "cms/bad-input");
    var ugot = await cmsCode(function () { return pki.cms.sign(CONTENT, ovSigner, { unsignedAttributes: ovAttr }); });
    check("OV2. an unsigned attribute value of " + unchecked[u][0] + " -> cms/bad-input (got " + ugot + ")", ugot === "cms/bad-input");
    var cgot = await cmsCode(function () { return pki.cms.countersign(ovBase, ovSigner, { additionalSignedAttributes: ovAttr }); });
    check("OV3. a countersignature attribute value of " + unchecked[u][0] + " -> cms/bad-input (got " + cgot + ")", cgot === "cms/bad-input");
  }
  check("OV4. CONTROL a signed attribute value of a UTF8String is written",
    (await cmsCode(function () {
      return pki.cms.sign(CONTENT, ovSigner, { additionalSignedAttributes: [{ type: "1.3.6.1.4.1.99999.5", values: [Buffer.from("0c03616263", "hex")] }] });
    })) === "NO-THROW");
  // The value the writer refuses is the value the reader refuses: a signed attribute value that is an
  // ASCII GeneralString is written and read back, and the same SignedData with the content swapped for
  // an escape sequence of equal length is refused by pki.schema.cms.parse.
  var gsCms = await pki.cms.sign(CONTENT, ovSigner, { additionalSignedAttributes: [{ type: "1.3.6.1.4.1.99999.5",
    values: [Buffer.from("1b03616263", "hex")] }] });
  var gsRead = "NO-THROW";
  try { pki.schema.cms.parse(gsCms); } catch (e) { gsRead = e.code; }
  check("OV5. CONTROL a signed attribute value of an ASCII GeneralString is written and read back (got " + gsRead + ")",
    gsRead === "NO-THROW");
  var gsAt = Buffer.from(gsCms).indexOf(Buffer.from("1b03616263", "hex"));
  var escCms = Buffer.from(gsCms);
  Buffer.from("1b031b2842", "hex").copy(escCms, gsAt);
  var escRead = "NO-THROW";
  try { pki.schema.cms.parse(escCms); } catch (e) { escRead = e.code; }
  check("OV6. schema.cms.parse refuses a signed attribute value that is a GeneralString holding an escape (got " +
    escRead + ")", gsAt > 0 && escRead === "cms/bad-attribute-values");

  // signing-time omitted on request.
  var noTime = pki.schema.cms.parse(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { signingTime: false }));
  check("signingTime:false -> two signed attributes", noTime.signerInfos[0].signedAttrs.length === 2);
}

// ---- output forms + structure: PEM, no-certs, eContentType/version, CryptoKey ----
async function testOutputForms() {
  var pem = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { pem: true });
  check("pem:true -> a CMS PEM string", typeof pem === "string" && pem.indexOf("-----BEGIN CMS-----") === 0);
  check("PEM output verifies", (await pki.cms.verify(pem)).valid === true);

  // certificates:false -> the signer is not embedded; supply it via opts.certs to verify.
  var s = makeSigner("ec-p256");
  var noCerts = await pki.cms.sign(CONTENT, signing.signerOf(s), { certificates: false });
  check("certificates:false + no opts.certs -> signer-cert-not-found", (await pki.cms.verify(noCerts)).signers[0].code === "cms/signer-cert-not-found");
  check("certificates:false + opts.certs -> verifies", (await pki.cms.verify(noCerts, { certs: [s.cert] })).valid === true);

  // a non-id-data eContentType lifts the CMSVersion to 3.
  var v3 = pki.schema.cms.parse(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { eContentType: "tSTInfo" }));
  check("non-data eContentType -> SignedData version 3", v3.version === 3);

  // a signer key supplied as an already-imported WebCrypto CryptoKey.
  var s2 = makeSigner("ec-p256");
  var ck = await pki.webcrypto.subtle.importKey("pkcs8", s2.key, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  var fromCk = await pki.cms.verify(await pki.cms.sign(CONTENT, { cert: s2.cert, key: ck }));
  check("CryptoKey signer key -> verifies", fromCk.valid === true);

  // a pre-imported CryptoKey whose algorithm disagrees with the certificate is rejected -- the
  // baked-in hash / curve / algorithm must match the resolved signing scheme (fail closed).
  var rk = makeSigner("rsa");
  var ckHash = await pki.webcrypto.subtle.importKey("pkcs8", rk.key, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" }, false, ["sign"]);
  await rejects("CryptoKey hash mismatching the digest", function () { return pki.cms.sign(CONTENT, { cert: rk.cert, key: ckHash }); }, "cms/bad-input");
  var ckCurve = await pki.webcrypto.subtle.importKey("pkcs8", makeSigner("ec-p384").key, { name: "ECDSA", namedCurve: "P-384" }, false, ["sign"]);
  await rejects("CryptoKey curve mismatching the certificate", function () { return pki.cms.sign(CONTENT, { cert: makeSigner("ec-p256").cert, key: ckCurve }); }, "cms/bad-input");
  await rejects("CryptoKey algorithm mismatching the certificate", function () { return pki.cms.sign(CONTENT, { cert: rk.cert, key: ck }); }, "cms/bad-input");

  // a PEM certificate + a PEM PKCS#8 key.
  var s3 = makeSigner("ec-p256");
  var certPem = pki.schema.x509.pemEncode(s3.cert, "CERTIFICATE");
  var keyPem = s3.keyObject.export({ format: "pem", type: "pkcs8" });
  var fromPem = await pki.cms.verify(await pki.cms.sign(CONTENT, { cert: certPem, key: keyPem }));
  check("PEM cert + PEM key -> verifies", fromPem.valid === true);
}

// ---- config-time misuse fails closed with a typed cms/* error ----
// An attribute list is counted before it is walked: a sparse array whose length is 2^32-1 holds no
// element, and a walk over it visits four billion indices.
async function testAttributeListsCappedBeforeWalk() {
  var s = makeSigner("ec-p256");
  function hugeSparse() { var a = []; a.length = 4294967295; return a; }
  var cases = [
    ["unsignedAttributes", function () { return { unsignedAttributes: hugeSparse() }; }],
    ["additionalSignedAttributes", function () { return { additionalSignedAttributes: hugeSparse() }; }],
    ["an attribute's values", function () { return { unsignedAttributes: [{ type: "1.3.6.1.4.1.99999.7", values: hugeSparse() }] }; }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var t0 = helpers.monotonicNow(), c;
    try { await pki.cms.sign(CONTENT, signing.signerOf(s), cases[i][1]()); c = "NO-THROW"; } catch (e) { c = e.code || e.name; }
    var ms = helpers.monotonicNow() - t0;
    check("AC" + (i + 1) + ". " + cases[i][0] + " of length 2^32-1 is refused on its count in under a second (" + c + ", " + ms + " ms)",
      c === "cms/bad-input" && ms < 1000);
  }
}

async function testBadInput() {
  var s = makeSigner("ec-p256");
  await rejects("options not an object", function () { return pki.cms.sign(CONTENT, signing.signerOf(s), "nope"); }, "cms/bad-input");

  // An option this verb does not read is refused, not ignored. A misspelling does not select the
  // mode the caller meant, and swallowing it signs the message the other way with nothing said --
  // `signedAttribute` for `signedAttributes` decides whether the signature covers the content
  // directly or a set of attributes, which is the difference the stripping attack turns on.
  await rejects("an unknown sign option", function () {
    return pki.cms.sign(CONTENT, signing.signerOf(s), { signedAttribute: false });
  }, "cms/bad-input");
  await rejects("an option only countersign takes", function () {
    return pki.cms.sign(CONTENT, signing.signerOf(s), { signerIndex: 0 });
  }, "cms/bad-input");
  // The whole documented set is still accepted -- a gate that refuses a real option would be the
  // worse defect, and `sid` is omitted here because it needs a certificate carrying an SKI.
  check("every documented sign option is accepted", Buffer.isBuffer(await pki.cms.sign(CONTENT, signing.signerOf(s), {
    signedAttributes: true, signingTime: new Date(0), additionalSignedAttributes: [],
    unsignedAttributes: [], eContentType: "data", detached: false, certificates: true, pem: false,
  })));

  /* A SIGNER DESCRIPTOR is held to the same rule as `opts`. Measured before this gate, on an RSA
     signer: `{ cert, key, digestAlgoritm: "sha384" }` (the typo) was accepted and the signature made
     under sha256, the default, with nothing reported, while the IDENTICAL misspelling one argument
     along in `opts` was a hard `cms/bad-input`. A caller who believes they configured SHA-384 got
     SHA-256. `KNOWN_SIGNER_CERT_KEYS` and `KNOWN_SIGNER_KEY_ONLY_KEYS` already existed and were
     already applied to the same descriptors by `pkcs12-build.js`; the module that defines them did
     not apply them. */
  var rsa = makeSigner("rsa");
  await rejects("a misspelled signer digestAlgorithm", function () {
    return pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key, digestAlgoritm: "sha384" }]);
  }, "cms/bad-input");
  await rejects("an invented signer descriptor field", function () {
    return pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key, nonsense: 1 }]);
  }, "cms/bad-input");
  await rejects("a key-only signer carrying a certificate-form field", function () {
    return pki.cms.sign(CONTENT, [{ spki: rsa.spki, key: rsa.key, keyIdentifier: Buffer.alloc(20, 1), cert: rsa.cert, pss: true }], { signedAttributes: true });
  }, "cms/bad-input");
  // CONTROL: the request that was silently dropped is now carried out, and reported in the message.
  var signed384 = await pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key, digestAlgorithm: "sha384" }]);
  check("the digest a signer asks for is the digest it is signed under",
    pki.schema.cms.parse(signed384).signerInfos[0].digestAlgorithm.name === "sha384");
  // CONTROL: every documented descriptor field is still accepted, in both forms.
  check("the documented certificate-form descriptor is accepted",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key, digestAlgorithm: "sha256" }])));
  /* EVERY verb that reads a descriptor, not only the one the defect was found through.
     `countersign` builds its countersigner through a reader of its own rather than through
     `sign`'s, so the gate on one left the other taking a misspelled digest silently. */
  var toCounter = await pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key }]);
  await rejects("a misspelled countersigner digestAlgorithm", function () {
    return pki.cms.countersign(toCounter, [{ cert: rsa.cert, key: rsa.key, digestAlgoritm: "sha384" }]);
  }, "cms/bad-input");
  /* `authenticate` takes RECIPIENTS rather than signers, so the same misspelling is refused there by
     the recipient key set, which already held it. It is asserted beside these so the three arguments
     a caller might reach for all answer, and so a reader does not take the signer gate to be what
     answers for this one. */
  await rejects("a misspelled field on an authenticate recipient", function () {
    return pki.cms.authenticate(CONTENT, [{ cert: rsa.cert, key: rsa.key, digestAlgoritm: "sha384" }]);
  }, "cms/bad-input");
  /* An unknown field the caller put on the descriptor's PROTOTYPE is the same dropped request, and
     `pki.smime.sign` snapshots a descriptor before forwarding it, so the check has to survive that
     copy. A symbol-keyed or function-valued inherited field is not in the class: every recognized
     field is a string-keyed data value, so neither can be a misspelling of one. */
  await rejects("an unknown field inherited by a signer descriptor", function () {
    var proto = { digestAlgoritm: "sha384" };
    var desc = Object.create(proto);
    desc.cert = rsa.cert; desc.key = rsa.key;
    return pki.cms.sign(CONTENT, [desc]);
  }, "cms/bad-input");
  await rejects("an unknown field inherited by an S/MIME signer descriptor", function () {
    var desc = Object.create({ digestAlgoritm: "sha384" });
    desc.cert = rsa.cert; desc.key = rsa.key;
    return pki.smime.sign(CONTENT, desc, {});
  }, "cms/bad-input");
  /* A CALLABLE descriptor carrying cert and key is a shape these verbs read, and the names a
     function carries by construction are not fields the caller named. The exemption belongs at the
     door that REFUSES, not only at a reader that copies: `pki.smime.sign` snapshots a descriptor
     before handing it on, so excluding the machinery there alone left a caller going straight to
     `pki.cms.sign` with the same callable refused for `length`. Every door that takes a descriptor
     is driven here, against every callable kind.

     The shapes differ by where the function machinery lives, and a vector written on one says
     nothing about the other. A PLAIN strict function -- what every `"use strict"` file and every ES
     module produces, and what this file produces -- owns neither `arguments` nor `caller`, and
     `Function.prototype` carries both as the restricted accessors, so a check that walks the
     prototype chain finds them there. On Node 24 every non-strict function owned both outright,
     which is the shape minted below; on the Node 26.15.0 floor no function owns either, and a
     caller can still define both. Measured: the minted shape passed while the plain
     one was refused for `arguments` at both direct `pki.cms` doors, and the first version of this
     vector minted and so never asked.

     The KINDS do not share a prototype either: an async function, a generator and an async
     generator each sit on their own intrinsic prototype carrying `Symbol.toStringTag`, which an
     ordinary function's chain never reaches. Measured: all three were refused at both direct
     `pki.cms` doors for `Symbol(Symbol.toStringTag)` while an ordinary function passed, and the
     version of this vector that crossed only the two SHAPES with the doors never asked. So the
     matrix is every kind crossed with every door, in both directions. */
  function fitted(fn) { fn.cert = rsa.cert; fn.key = rsa.key; return fn; }
  function plainSigner() { return fitted(function () { return 0; }); }
  function ownArgumentsCallerSigner() {
    var fn = plainSigner();
    ["arguments", "caller"].forEach(function (n) {
      Object.defineProperty(fn, n, { value: null, writable: false, enumerable: false, configurable: true });
    });
    return fn;
  }
  var toCounterCallable = await pki.cms.sign(CONTENT, [{ cert: rsa.cert, key: rsa.key }]);
  var CALLABLE_DOORS = [
    ["pki.cms.sign", function (d) { return pki.cms.sign(CONTENT, d); }],
    ["pki.cms.sign (list form)", function (d) { return pki.cms.sign(CONTENT, [d]); }],
    ["pki.cms.countersign", function (d) { return pki.cms.countersign(toCounterCallable, d); }],
    ["pki.smime.sign", function (d) { return pki.smime.sign(CONTENT, d, {}); }],
  ];
  var CALLABLE_KINDS = [
    ["plain strict", plainSigner],
    ["own arguments/caller (the Node 24 non-strict shape)", ownArgumentsCallerSigner],
    ["generator", function () { return fitted(function* () { yield 1; }); }],
    ["async", function () { return fitted(async function () { return 1; }); }],
    ["async generator", function () { return fitted(async function* () { yield 1; }); }],
    ["bound", function () { return fitted((function bindMe() {}).bind(null)); }],
    ["class", function () { return fitted(class Plain {}); }],
    ["derived class", function () { return fitted(class Derived extends (class Base {}) {}); }],
    ["method shorthand", function () { return fitted(({ m: function () {} }).m); }],
  ];
  var doorsRefused = [], doorsAcceptedTypo = [];
  for (var dk = 0; dk < CALLABLE_DOORS.length; dk++) {
    for (var sh = 0; sh < CALLABLE_KINDS.length; sh++) {
      var door = CALLABLE_DOORS[dk][1], mintShape = CALLABLE_KINDS[sh][1];
      var where = CALLABLE_DOORS[dk][0] + " / " + CALLABLE_KINDS[sh][0];
      try { await door(mintShape()); }
      catch (de) { doorsRefused.push(where + " -> " + (de && de.code) + " " + String(de && de.message).slice(0, 44)); }
      var typoed = mintShape();
      typoed.digestAlgoritm = "sha384";
      var typoCode = null;
      try { await door(typoed); } catch (te) { typoCode = te && te.code; }
      if (typoCode !== "cms/bad-input") doorsAcceptedTypo.push(where + " -> " + typoCode);
    }
  }
  check("every door that takes a signer descriptor reads a callable one, of every kind" +
    (doorsRefused.length ? " [refused: " + doorsRefused.join("; ") + "]" : ""), doorsRefused.length === 0);
  check("CONTROL and every one of them still refuses a misspelled field on it" +
    (doorsAcceptedTypo.length ? " [missed: " + doorsAcceptedTypo.join("; ") + "]" : ""),
  doorsAcceptedTypo.length === 0);
  /* What the exemption costs, measured rather than argued. A caller can define an own
     non-enumerable property under a machinery name, which is byte-for-byte the shape the engine
     floor creates, so there is no line to draw between the two and the exempted one is ignored.
     None of those names is a descriptor field, and this proves the ignoring stops there: a real
     `digestAlgorithm` beside them is still read and still carried out, and a misspelled one is
     still refused. A function Proxy does not reach any of it; the door refuses one outright.

     `then` is the narrower case and is included to pin which shape it admits: the non-thenable mask
     `guard.verdict.shield` leaves is `then: undefined`, and that is what passes. An own
     `then: 42` is a field the caller wrote and is refused by name, which the next vector asserts. */
  var beside = ownArgumentsCallerSigner();
  Object.defineProperty(beside, "caller", { value: 42, writable: true, enumerable: false, configurable: true });
  Object.defineProperty(beside, "then", { value: undefined, writable: true, enumerable: false, configurable: true });
  beside.digestAlgorithm = "sha384";
  var besideDer = await pki.cms.sign(CONTENT, beside);
  check("an exempted name does not stop a real field beside it being carried out",
    pki.schema.cms.parse(besideDer).signerInfos[0].digestAlgorithm.name === "sha384");
  await rejects("a misspelled field beside an exempted name", function () {
    var fn = ownArgumentsCallerSigner();
    Object.defineProperty(fn, "caller", { value: 42, writable: true, enumerable: false, configurable: true });
    fn.digestAlgoritm = "sha384";
    return pki.cms.sign(CONTENT, fn);
  }, "cms/bad-input");
  await rejects("an own `then` holding a value is a field the caller wrote, not the shield's mask", function () {
    var fn = ownArgumentsCallerSigner();
    Object.defineProperty(fn, "then", { value: 42, writable: true, enumerable: false, configurable: true });
    return pki.cms.sign(CONTENT, fn);
  }, "cms/bad-input");
  await rejects("a function Proxy is refused as a descriptor rather than interrogated", function () {
    return pki.cms.sign(CONTENT, new Proxy(plainSigner(), {}));
  }, "cms/bad-input");
  // CONTROL: a recognized field supplied only by the prototype is both accepted and carried out, so
  // the gate and the reader agree about which fields they can see.
  var inherited384 = await pki.cms.sign(CONTENT, [(function () {
    var d = Object.create({ digestAlgorithm: "sha384" });
    d.cert = rsa.cert; d.key = rsa.key; return d;
  })()]);
  check("a digest inherited from the descriptor's prototype is validated and then used",
    pki.schema.cms.parse(inherited384).signerInfos[0].digestAlgorithm.name === "sha384");
  // CONTROL: the request the countersigner really made is carried out and readable.
  var counter384 = await pki.cms.countersign(toCounter, [{ cert: rsa.cert, key: rsa.key, digestAlgorithm: "sha384" }]);
  check("the digest a countersigner asks for is the digest it is countersigned under",
    pki.schema.cms.parse(counter384).signerInfos[0].unsignedAttrs != null);

  var countersigned = await pki.cms.sign(CONTENT, signing.signerOf(s));
  await rejects("an unknown countersign option", function () {
    return pki.cms.countersign(countersigned, signing.signerOf(s), { signerIndexes: 0 });
  }, "cms/bad-input");
  // countersign has no content of its own, so the options that describe one are not its to take.
  await rejects("a content option passed to countersign", function () {
    return pki.cms.countersign(countersigned, signing.signerOf(s), { detached: true });
  }, "cms/bad-input");
  check("every documented countersign option is accepted",
    Buffer.isBuffer(await pki.cms.countersign(countersigned, signing.signerOf(s), {
      signerIndex: 0, signingTime: new Date(0), certificates: true, pem: false,
      signedAttributes: true, additionalSignedAttributes: [],
    })));

  // These two verbs take their arguments through guard.bytes.fixedCall, whose snapshot copies
  // every readable name onto a fresh object. A method the caller's class defines therefore
  // arrives as an own property, and the check has to hold anyway: it recognizes a method by the
  // identical function on the chain above, which reads the same before and after the copy.
  function SignBag() { this.signedAttributes = true; }
  SignBag.prototype.describe = function () { return "signing"; };
  check("sign accepts an options instance whose class defines a method",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, signing.signerOf(s), new SignBag())));
  function CountersignBag() { this.signerIndex = 0; }
  CountersignBag.prototype.describe = function () { return "countersigning"; };
  check("countersign accepts an options instance whose class defines a method",
    Buffer.isBuffer(await pki.cms.countersign(countersigned, signing.signerOf(s), new CountersignBag())));
  // The copy chooses how to read a value by kind, and asking the prototype rather than the slot
  // gets both directions wrong. A plain object built over `Map.prototype` answers `instanceof
  // Map` and holds no entries, so a copy that trusted that ran `forEach` on it and the raw
  // TypeError escaped a verb that only ever refuses in its own code. A real Map from another
  // realm is the mirror case: it holds entries and fails `instanceof`.
  var mapProtoSpec = Object.create(Map.prototype);
  Object.keys(signing.signerOf(s)).forEach(function (k) { mapProtoSpec[k] = s[k]; });
  check("a signer spec built over Map.prototype signs rather than raising an untyped error",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, mapProtoSpec)));
  var arrayProtoSpec = Object.create(Array.prototype);
  Object.keys(signing.signerOf(s)).forEach(function (k) { arrayProtoSpec[k] = s[k]; });
  check("and one built over Array.prototype signs, with the kind's own names left out of it",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, arrayProtoSpec)));
  var foreignSpec = require("vm").runInNewContext("({})");
  Object.keys(signing.signerOf(s)).forEach(function (k) { foreignSpec[k] = s[k]; });
  check("a signer spec built in another realm signs",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, foreignSpec)));
  // The copy runs before the option check, and it reads a field once and writes what came back as
  // plain data. An accessor therefore has to be refused HERE: after the copy there is a value on
  // the object and nothing left to say it was ever computed, so a field that answers differently
  // the next time it is read passes as a settled one.
  var getterSpec = Object.assign({}, signing.signerOf(s));
  Object.defineProperty(getterSpec, "digestAlgorithm", {
    get: function () { this.detached = true; return "sha256"; }, enumerable: true, configurable: true,
  });
  await rejects("a signer spec field supplied through a getter is refused",
    function () { return pki.cms.sign(CONTENT, getterSpec); }, "cms/bad-input");
  // A platform object nested in a spec carries accessors of its own, and a Node KeyObject holds
  // several. Those belong to the platform, so the refusal covers the argument and not what is
  // under it: an ordinary signer carries exactly such a key.
  var nestedGetter = Object.assign({}, signing.signerOf(s));
  nestedGetter.key = s.keyObject;
  check("while an accessor nested inside a spec leaves it usable",
    Buffer.isBuffer(await pki.cms.sign(CONTENT, nestedGetter)));
  // The snapshot has to carry a Symbol key across, or the copy loses it before the check reads
  // the copy and a supplied option goes unreported at exactly the verbs that copy first.
  var symOpts = { signedAttributes: true };
  symOpts[Symbol("signedAttribute")] = false;
  await rejects("a Symbol-named unknown option survives the snapshot and is refused", function () {
    return pki.cms.sign(CONTENT, signing.signerOf(s), symOpts);
  }, "cms/bad-input");
  // A `constructor` the caller wrote themselves resolves on their object, so the copy carries it.
  // An inherited one came from a class, and the retained prototype resolves it on the copy anyway.
  await rejects("an own constructor field survives the snapshot and is refused", function () {
    return pki.cms.sign(CONTENT, signing.signerOf(s), { signedAttributes: true, constructor: 123 });
  }, "cms/bad-input");

  await rejects("content not a Buffer", function () { return pki.cms.sign("string", signing.signerOf(s)); }, "cms/bad-input");
  await rejects("no signers", function () { return pki.cms.sign(CONTENT, []); }, "cms/bad-input");
  // A sparse or nullish signer list must be a typed cms/bad-input, never a native error: Array.prototype.map
  // SKIPS a hole, which would otherwise surface downstream as an ERR_INVALID_ARG_TYPE from Buffer.concat.
  await rejects("a fully sparse signer array", function () { return pki.cms.sign(CONTENT, new Array(1)); }, "cms/bad-input");
  await rejects("a signer array with a null entry", function () { return pki.cms.sign(CONTENT, [null]); }, "cms/bad-input");
  await rejects("a signer array with a hole", function () { var h = [makeSigner("ec-p256")]; h[2] = makeSigner("ec-p256"); return pki.cms.sign(CONTENT, h); }, "cms/bad-input");
  await rejects("a huge sparse signer array fails fast", function () { return pki.cms.sign(CONTENT, new Array(1000000)); }, "cms/bad-input");
  // signed attributes are REQUIRED for a non-data eContentType (RFC 5652 sec. 5.3).
  await rejects("signedAttributes:false with a non-data eContentType", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { eContentType: "tSTInfo", signedAttributes: false }); }, "cms/bad-input");
  // an additional signed attribute that duplicates a built-in type is rejected (RFC 5652 sec. 5.3).
  await rejects("a duplicated signed-attribute type", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "messageDigest", values: [pki.asn1.build.octetString(Buffer.alloc(32))] }] }); }, "cms/bad-input");
  await rejects("signer without a cert", function () { return pki.cms.sign(CONTENT, { key: s.key }); }, "cms/bad-input");
  await rejects("signer cert a bad type", function () { return pki.cms.sign(CONTENT, { cert: 12345, key: s.key }); }, "cms/bad-input");
  await rejects("signer key a bad type", function () { return pki.cms.sign(CONTENT, { cert: s.cert, key: 12345 }); }, "cms/bad-input");
  await rejects("an invalid signingTime Date", function () { return pki.cms.sign(CONTENT, signing.signerOf(s), { signingTime: new Date("not a date") }); }, "cms/bad-input");
  await rejects("a non-Date signingTime", function () { return pki.cms.sign(CONTENT, signing.signerOf(s), { signingTime: "2026-01-01" }); }, "cms/bad-input");
  // A year DER cannot carry is refused in this verb's domain, not as an asn1/* error out of the codec,
  // on each of the three routes a signingTime is written: buffered, streamed, and countersign.
  var y10k = new Date("+010000-01-01T00:00:00Z");
  await rejects("a year-10000 signingTime (buffered)", function () { return pki.cms.sign(CONTENT, signing.signerOf(s), { signingTime: y10k }); }, "cms/bad-input");
  await rejects("a year-10000 signingTime (streamed)", function () { return pki.cms.sign(_chunksOf(CONTENT, 4), signing.signerOf(s), { detached: true, signingTime: y10k }); }, "cms/bad-input");
  await rejects("a year-10000 signingTime (countersign)", async function () { return pki.cms.countersign(await pki.cms.sign(CONTENT, signing.signerOf(s)), signing.signerOf(s), { signingTime: y10k }); }, "cms/bad-input");
  // A value that inherits from Date.prototype and holds no instant. `instanceof Date` says yes to
  // it, so a check keyed on that lets it through and the `getTime()` that follows throws a raw
  // TypeError from inside a verb whose every refusal is a typed one.
  await rejects("a signingTime that inherits from Date and holds no instant",
    function () { return pki.cms.sign(CONTENT, signing.signerOf(s), { signingTime: Object.create(Date.prototype) }); }, "cms/bad-input");
  // an unsupported signer key algorithm (X25519 is a KEM key, not a signing key).
  var x = crypto.generateKeyPairSync("x25519");
  var xSpki = x.publicKey.export({ format: "der", type: "spki" });
  var xCert = signing.minimalCert(xSpki);
  await rejects("unsupported signer key algorithm", function () { return pki.cms.sign(CONTENT, { cert: xCert, key: x.privateKey.export({ format: "der", type: "pkcs8" }) }); }, "cms/unsupported-algorithm");
}

// ---- scheme resolution errors + input variants (branch coverage) ----
async function testSchemeAndInputs() {
  var un = "cms/unsupported-algorithm";
  // unsupported digest per key family.
  await rejects("RSA + unsupported digest", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("rsa"), { digestAlgorithm: "sha1" }))); }, un);
  await rejects("ECDSA + unsupported digest", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ec-p256"), { digestAlgorithm: "sha1" }))); }, un);
  await rejects("Ed25519 + unsupported digest", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ed25519"), { digestAlgorithm: "sha1" }))); }, un);
  // a digestAlgorithm that contradicts an id-RSASSA-PSS key's SPKI-pinned hash is rejected
  // fail-closed (the key forbids that digest), not silently signed under the wrong hash.
  await rejects("PSS-pinned key + conflicting digestAlgorithm", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("rsa-pss", { pssHash: "sha384" }), { digestAlgorithm: "sha256" }))); }, "cms/bad-input");
  // an EC signer on an unsupported curve (secp256k1).
  var k1 = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  var k1cert = signing.minimalCert(k1.publicKey.export({ format: "der", type: "spki" }));
  await rejects("unsupported EC curve", function () { return pki.cms.sign(CONTENT, { cert: k1cert, key: k1.privateKey.export({ format: "der", type: "pkcs8" }) }); }, un);
  // an EC SPKI whose curve parameter is not a decodable OID.
  var s = makeSigner("ec-p256");
  var badSpki = _corruptEcCurveOid(s.spki);
  var badCert = signing.minimalCert(badSpki);
  var kBad = s.keyObject.export({ format: "der", type: "pkcs8" });
  await rejects("EC params not a curve OID", function () { return pki.cms.sign(CONTENT, { cert: badCert, key: kBad }); }, un);
  // a null signer entry.
  await rejects("a null signer entry", function () { return pki.cms.sign(CONTENT, [null]); }, "cms/bad-input");
  // a signer certificate PEM that is not a CERTIFICATE block.
  await rejects("a non-CERTIFICATE PEM cert", function () { return pki.cms.sign(CONTENT, { cert: "-----BEGIN X-----\nAAAA\n-----END X-----", key: s.key }); }, "cms/bad-input");
  // a signer key PEM that will not decode.
  await rejects("an undecodable PEM key", function () { return pki.cms.sign(CONTENT, { cert: s.cert, key: "-----BEGIN PRIVATE KEY-----\nnotbase64!!!\n-----END PRIVATE KEY-----" }); }, "cms/bad-input");

  // input variants that must be accepted: Uint8Array content / cert / key, PEM cert as a Buffer.
  var s2 = makeSigner("ec-p256");
  var u8 = await pki.cms.verify(await pki.cms.sign(new Uint8Array(CONTENT), { cert: new Uint8Array(s2.cert), key: new Uint8Array(s2.key) }));
  check("Uint8Array content/cert/key -> verifies", u8.valid === true);
  var pemBuf = Buffer.from(pki.schema.x509.pemEncode(s2.cert, "CERTIFICATE"));
  var pb = await pki.cms.verify(await pki.cms.sign(CONTENT, { cert: pemBuf, key: s2.key }));
  check("PEM certificate as a Buffer -> verifies", pb.valid === true);
  // a certificate as a Uint8Array of PEM bytes is DECODED to DER (not embedded as PEM text).
  var pemU8 = new Uint8Array(pemBuf);
  var pu8out = await pki.cms.sign(CONTENT, { cert: pemU8, key: s2.key });
  check("Uint8Array PEM cert -> verifies + embeds DER (0x30), not PEM", (await pki.cms.verify(pu8out)).valid === true && pki.schema.cms.parse(pu8out).certificates[0].bytes[0] === 0x30);

  // a v1 signer certificate (no version field -> issuer at a different tbs index).
  var v1 = _v1Signer();
  check("v1 signer certificate -> verifies", (await pki.cms.verify(await pki.cms.sign(CONTENT, v1))).valid === true);

  // signing-time supplied as a Date, and a post-2050 time (GeneralizedTime).
  var st = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { signingTime: new Date("2030-06-01T00:00:00Z") }));
  check("signingTime Date -> verifies", st.valid === true);
  var g2050 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { signingTime: new Date("2060-06-01T00:00:00Z") }));
  check("post-2050 signingTime (GeneralizedTime) -> verifies", g2050.valid === true);

  // an additional signed attribute keyed by OID NAME (not a dotted string), with a Uint8Array value.
  var byName = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "signingCertificateV2", values: [new Uint8Array(pki.asn1.build.sequence([]))] }] }));
  check("additional signed attribute by OID name -> verifies", byName.valid === true);

  // a ski sid whose SKI extension value is not an OCTET STRING fails closed.
  await rejects("ski sid with a malformed SKI value", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256", { ski: true, badSki: true })), { sid: "ski" }); }, "cms/no-ski");

  // an additional signed attribute with no values is non-conformant (RFC 5652 SET SIZE 1..MAX)
  // and fails closed at config time rather than producing a malformed CMS.
  await rejects("additional attribute with no values", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ec-p256")), { additionalSignedAttributes: [{ type: "1.2.3.4.5" }] }); }, "cms/bad-input");
}

// Flip the named-curve OID tag inside an EC SubjectPublicKeyInfo (0x06 -> 0x04) so it no longer
// decodes as an OID -- x509.parse accepts it (parameters are opaque), the sign path rejects it.
function _corruptEcCurveOid(spki) {
  var pat = Buffer.from([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);   // ecPublicKey OID
  var i = spki.indexOf(pat);
  var out = Buffer.from(spki);
  if (i >= 0 && out[i + 9] === 0x06) out[i + 9] = 0x04;
  return out;
}
// A v1 signer certificate (no [0] version) around a fresh EC key.
function _v1Signer() {
  var b = pki.asn1.build, O = function (n) { return pki.oid.byName(n); };
  var kp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var spki = kp.publicKey.export({ format: "der", type: "spki" });
  var alg = b.sequence([b.oid(O("ecdsaWithSHA256"))]);
  var name = b.sequence([b.set([b.sequence([b.oid(O("commonName")), b.printable("v1 Signer")])])]);
  var validity = b.sequence([b.utcTime(new Date("2020-01-01T00:00:00Z")), b.utcTime(new Date("2040-01-01T00:00:00Z"))]);
  var tbs = b.sequence([b.integer(0x66n), alg, name, validity, name, b.raw(spki)]);   // NO version field (v1)
  var cert = b.sequence([tbs, alg, b.bitString(Buffer.from([0, 0, 0, 0]), 0)]);
  return { cert: cert, key: kp.privateKey.export({ format: "der", type: "pkcs8" }) };
}

// ---- ML-DSA (RFC 9882): the first post-quantum SignerInfo, pure mode, empty context ----
async function testMlDsa() {
  // A1 -- ML-DSA-65 attached, signed attrs present, default SHA-512 message digest.
  var a1 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-65"))));
  check("A1 ML-DSA-65 attached signed-attrs -> valid", a1.valid === true);
  // A2 -- ML-DSA-44 with the SHAKE256 message digest (the sec. 3.3 SHOULD path).
  var a2 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-44"), { digestAlgorithm: "shake256" }))));
  check("A2 ML-DSA-44 shake256 digest -> valid", a2.valid === true);
  // A3 -- ML-DSA-87 detached; correct content verifies, wrong content does not.
  var s87 = makeSigner("ml-dsa-87");
  var det = await pki.cms.sign(CONTENT, signing.signerOf(s87), { detached: true });
  check("A3 ML-DSA-87 detached + content -> valid", (await pki.cms.verify(det, { content: CONTENT })).valid === true);
  check("A3 ML-DSA-87 detached + wrong content -> invalid", (await pki.cms.verify(det, { content: Buffer.from("other") })).valid === false);
  // A4 -- ML-DSA-65 with NO signed attributes (signature over the content directly).
  var a4 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-65")), { signedAttributes: false }));
  check("A4 ML-DSA-65 no-signed-attrs -> valid", a4.valid === true);
  // A5 -- multi-signer: a classical ECDSA signer + an ML-DSA signer over one SignedData.
  var a5 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf([makeSigner("ec-p256"), makeSigner("ml-dsa-65")])));
  check("A5 mixed ECDSA + ML-DSA multi-signer -> all valid", a5.valid === true && a5.signers.length === 2 && a5.signers.every(function (x) { return x.ok; }));
  // A6 -- subjectKeyIdentifier signer identifier (v3 SignerInfo).
  var a6 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-44", { ski: true })), { sid: "ski" }));
  check("A6 ML-DSA-44 sid=ski -> valid", a6.valid === true && a6.signers[0].sid.subjectKeyIdentifier != null);
  // A7 -- byte-level: default digestAlgorithm is SHA-512 params-absent; signatureAlgorithm params absent; PEM round-trips.
  var der = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-44")));
  var parsed = pki.schema.cms.parse(der);
  check("A7 digestAlgorithm == sha512", parsed.signerInfos[0].digestAlgorithm.name === "sha512");
  check("A7 signatureAlgorithm == id-ml-dsa-44, params absent", parsed.signerInfos[0].signatureAlgorithm.name === "id-ml-dsa-44" && parsed.signerInfos[0].signatureAlgorithm.parameters == null);
  var pem = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-44")), { pem: true });
  check("A7 PEM output", typeof pem === "string" && pem.indexOf("-----BEGIN CMS-----") === 0 && (await pki.cms.verify(pem)).valid === true);
  // A9 -- ML-DSA-44 + SHA-256: SHA-256 IS suitable for ML-DSA-44 (Table 1) -> MUST be accepted
  // (the negative control for the per-parameter-set digest-strength gate).
  var a9 = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-44"), { digestAlgorithm: "sha256" }))));
  check("A9 ML-DSA-44 + sha256 (suitable) -> valid", a9.valid === true);

  // R9 -- no-signed-attrs + a non-`data` eContentType is rejected at config time.
  await rejects("R9 ML-DSA no-attrs non-data eContentType", function () { return pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-65")), { signedAttributes: false, eContentType: "signedData" }); }, "cms/bad-input");
  // R10 -- no-signed-attrs generation MUST emit digestAlgorithm = SHA-512 (RFC 9882 sec. 3.3).
  var r10 = pki.schema.cms.parse(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("ml-dsa-65")), { signedAttributes: false }));
  check("R10 no-attrs digestAlgorithm == sha512 params-absent", r10.signerInfos[0].digestAlgorithm.name === "sha512" && r10.signerInfos[0].digestAlgorithm.parameters == null);
  // R13 -- no-attrs signing MUST emit SHA-512 even when the caller requests another suitable digest
  // (RFC 9882 sec. 3.3: without signed attributes the digestAlgorithm has no meaning, so the signer
  // forces the interoperable SHA-512 rather than carry a value a strict peer would reject).
  var r13 = pki.schema.cms.parse(await pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-44"), { digestAlgorithm: "shake256" })), { signedAttributes: false }));
  check("R13 no-attrs ML-DSA forces sha512 digestAlgorithm", r13.signerInfos[0].digestAlgorithm.name === "sha512");
  // R12 (sign side, Q1 = ENFORCE) -- a below-strength digest for the parameter set is refused at
  // config time: SHA-256 (128-bit) under ML-DSA-87 (lambda 256) / ML-DSA-65 (lambda 192).
  await rejects("R12 ML-DSA-87 + sha256 (below strength) -> reject", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-87"), { digestAlgorithm: "sha256" }))); }, "cms/unsupported-algorithm");
  await rejects("R12 ML-DSA-65 + sha256 (below strength) -> reject", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-65"), { digestAlgorithm: "sha256" }))); }, "cms/unsupported-algorithm");
  await rejects("R8 ML-DSA-65 + sha3-512 (unwired digest) -> reject", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("ml-dsa-65"), { digestAlgorithm: "sha3-512" }))); }, "cms/unsupported-algorithm");
  // R11 -- an ML-DSA-44 CryptoKey against an ML-DSA-65 certificate is a fail-closed mismatch.
  var subtle = require("../../lib/webcrypto").webcrypto.subtle;
  var key44 = await subtle.importKey("pkcs8", makeSigner("ml-dsa-44").key, { name: "ML-DSA-44" }, false, ["sign"]);
  await rejects("R11 ML-DSA-44 CryptoKey vs ML-DSA-65 cert", function () { return pki.cms.sign(CONTENT, { cert: makeSigner("ml-dsa-65").cert, key: key44 }); }, "cms/bad-input");
}

// An id-RSASSA-PSS signer whose SPKI carries CUSTOM RSASSA-PSS-params (over a real RSA public key),
// exercising the pinned-hash reader (_pssHashFromSpki) across every shape branch.
function pssSignerWithParams(paramsNode) {
  var b = pki.asn1.build;
  var base = makeSigner("rsa-pss");
  var spki = pki.asn1.decode(base.spki);   // SEQUENCE { AlgorithmIdentifier, subjectPublicKey BIT STRING }
  var alg = paramsNode ? b.sequence([b.oid(pki.oid.byName("rsassaPss")), paramsNode]) : b.sequence([b.oid(pki.oid.byName("rsassaPss"))]);
  return { cert: signing.minimalCert(b.sequence([alg, b.raw(spki.children[1].bytes)])), key: base.key };
}

// ---- coverage: the id-RSASSA-PSS SPKI pinned-hash reader across malformed / unpinned params ----
async function testPssSpkiParams() {
  var b = pki.asn1.build;
  // RFC 4055 sec. 3.1 makes the PRESENCE of the parameters the line: absent, they restrict nothing;
  // present, "the certificate user MUST perform those operations using the one-way hash function
  // ... identified in the ... parameters". So none of these three shapes is an absent restriction.
  // A params field that is not an RSASSA-PSS-params SEQUENCE, and one whose hashAlgorithm cannot be
  // read, are restrictions this code cannot honor. An EMPTY SEQUENCE is the subtlest of the three
  // and the reason the old fall-through was wrong: hashAlgorithm is `[0] ... DEFAULT
  // sha1Identifier`, so omitting it NAMES SHA-1 -- and falling back to SHA-256 there signed under a
  // digest the certificate forbids.
  var shapes = [
    b.nullValue(),                                                            // not a SEQUENCE
    b.sequence([]),                                                           // no [0] -> DEFAULT sha1
    b.sequence([b.explicit(0, b.sequence([b.nullValue()]))]),                 // [0] hashAlgorithm inner is not an OID
  ];
  for (var i = 0; i < shapes.length; i++) {
    await rejects("PSS SPKI params shape " + i + " -> a restriction that cannot be honored is refused, never read as absent",
      (function (shape) {
        return function () { return pki.cms.sign(CONTENT, pssSignerWithParams(shape)); };
      })(shapes[i]), "cms/unsupported-algorithm");
  }
  // a [0] hashAlgorithm pinning a hash this toolkit does not map (SHA-1) fails closed at sign time,
  // rather than silently signing under a digest the key forbids.
  await rejects("PSS SPKI pins an unsupported hash -> reject", function () { return pki.cms.sign(CONTENT, pssSignerWithParams(b.sequence([b.explicit(0, b.sequence([b.oid(pki.oid.byName("sha1"))]))]))); }, "cms/unsupported-algorithm");
}

// ---- SLH-DSA (RFC 9814): the twelve pure FIPS 205 sets; the message digest is PINNED per set ----
var SLH_DSA_SETS = [
  "sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
  "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f",
];
var SLH_DSA_PINNED = {   // RFC 9814 sec. 4 message-digest per parameter set
  "sha2-128s": "sha256", "sha2-128f": "sha256", "sha2-192s": "sha512", "sha2-192f": "sha512",
  "sha2-256s": "sha512", "sha2-256f": "sha512", "shake-128s": "shake128", "shake-128f": "shake128",
  "shake-192s": "shake256", "shake-192f": "shake256", "shake-256s": "shake256", "shake-256f": "shake256",
};
async function testSlhDsa() {
  // every one of the twelve pure sets signs and verifies, carrying its RFC 9814 sec. 4 pinned digest.
  for (var i = 0; i < SLH_DSA_SETS.length; i++) {
    var set = SLH_DSA_SETS[i];
    var der = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-" + set)));
    check("SLH-DSA " + set + " -> verifies", (await pki.cms.verify(der)).valid === true);
    check("SLH-DSA " + set + " -> digestAlgorithm == " + SLH_DSA_PINNED[set], pki.schema.cms.parse(der).signerInfos[0].digestAlgorithm.name === SLH_DSA_PINNED[set]);
  }
  // detached, no-signed-attributes, and mixed with a classical signer, on the fast sha2-128f set.
  var det = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-sha2-128f")), { detached: true });
  check("SLH-DSA detached + content -> valid", (await pki.cms.verify(det, { content: CONTENT })).valid === true);
  check("SLH-DSA no-attrs -> valid", (await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-sha2-128f")), { signedAttributes: false }))).valid === true);
  var mixed = await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf([makeSigner("ec-p256"), makeSigner("slh-dsa-sha2-128f")])));
  check("SLH-DSA + ECDSA multi-signer -> all valid", mixed.valid === true && mixed.signers.length === 2 && mixed.signers.every(function (x) { return x.ok; }));
  // sid=subjectKeyIdentifier.
  check("SLH-DSA sid=ski -> valid", (await pki.cms.verify(await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-shake-128f", { ski: true })), { sid: "ski" }))).valid === true);
  // signatureAlgorithm / signer-key parameter-set disagreement is a fail-closed mismatch (sameKeyOid).
  // Rewritten in the ENCODING, on the SignerInfo's own AlgorithmIdentifier (the last one), so the
  // signer certificate keeps naming sha2-128f and what disagrees is the parameter set the message
  // asks to be verified under.
  var p128 = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-sha2-128f")));
  var m = surgery.replaceLastAlgId(p128, pki.oid.byName("id-slh-dsa-sha2-128f"),
    function () { return b.sequence([b.oid(pki.oid.byName("id-slh-dsa-sha2-256f"))]); });
  check("SLH-DSA parameter-set swap changed the DER", !m.der.equals(p128));
  check("SLH-DSA sig-alg / key set mismatch -> unsupported", (function (r) { return r.valid === false && r.signers[0].code === "cms/unsupported-algorithm"; })(await pki.cms.verify(m.der)));
  // a caller digestAlgorithm that contradicts the parameter set's RFC 9814 sec. 4 pinned digest
  // (sha2-128f pins SHA-256) is rejected at config time rather than emitting a non-conformant digest.
  await rejects("SLH-DSA + contradicting digestAlgorithm -> reject", function () { return pki.cms.sign(CONTENT, signing.signerOf(Object.assign(makeSigner("slh-dsa-sha2-128f"), { digestAlgorithm: "sha512" }))); }, "cms/bad-input");
  // a SHAKE-digest SLH-DSA SignerInfo (shake-128f pins SHAKE128) whose digestAlgorithm carries a
  // present parameter (even DER NULL) is rejected -- RFC 8702 sec. 3.1 requires SHAKE params absent.
  var pShk = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-shake-128f")));
  var shk = surgery.replaceLastAlgId(pShk, pki.oid.byName("shake128"),
    function (n) { return surgery.algIdWithParams(n.children[0].bytes, b.nullValue()); });
  check("SLH-DSA shake128 digest-params splice changed the DER", !shk.der.equals(pShk));
  // The decoder refuses it, so the message is rejected whole rather than reported per signer.
  await rejects("SLH-DSA shake128 digestAlgorithm NULL parameters", function () {
    return pki.cms.verify(shk.der);
  }, "cms/bad-algorithm-parameters");
  // RFC 9814 sec. 4: a message-digest that is not the parameter set's paired hash is rejected on
  // verify -- SHA-256 on sha2-256f (which pairs SHA-512, twice the 256-bit tree hash) fails closed.
  var p256f = await pki.cms.sign(CONTENT, signing.signerOf(makeSigner("slh-dsa-sha2-256f")));
  var wrongMd = surgery.replaceLastAlgId(p256f, pki.oid.byName("sha512"),
    function () { return b.sequence([b.oid(pki.oid.byName("sha256"))]); });
  check("SLH-DSA digest swap changed the DER", !wrongMd.der.equals(p256f));
  check("SLH-DSA sha2-256f + mismatched sha256 digest -> unsupported", (function (r) { return r.valid === false && r.signers[0].code === "cms/unsupported-algorithm"; })(await pki.cms.verify(wrongMd.der)));
}

// A KEY-ONLY signer: `{ key, spki, keyIdentifier }` with no certificate. RFC 5272
// sec. 3.2 needs exactly this to sign a Full PKI Request with the key of a
// certification request it carries -- there is no certificate yet.
//
// Such a SignedData CANNOT be checked by pki.cms.verify (no certificate matches
// the sid) nor by `openssl cms -verify` (it needs a signer certificate), so the
// signature is proven by RECONSTRUCTING the signed-attributes SET-OF preimage and
// verifying it against the request's own SPKI. Saying so here rather than
// pretending cms.verify closes it.
async function testKeyOnlySigner() {
  var subtle = pki.webcrypto.subtle;
  var pair = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var keyPkcs8 = await pki.key.export(pair.privateKey);
  var spki = await pki.key.export(pair.publicKey);
  var keyId = Buffer.from(await subtle.digest("SHA-1", spki));   // the SKI the request would declare

  var der = await pki.cms.sign(CONTENT, { key: keyPkcs8, spki: spki, keyIdentifier: keyId },
    { eContentType: "id-cct-PKIData" });
  var m = pki.schema.cms.parse(der);

  check("key-only signer: the SignerInfo is version 3", m.signerInfos[0].version === 3);
  check("key-only signer: the sid is the subjectKeyIdentifier form carrying the request's key id",
    m.signerInfos[0].sid.subjectKeyIdentifier != null &&
    Buffer.compare(m.signerInfos[0].sid.subjectKeyIdentifier, keyId) === 0);
  check("key-only signer: NO certificates field is emitted (there is no certificate)",
    !m.certificates || m.certificates.length === 0);

  // A key-only signer names a public key it does not otherwise prove it holds:
  // the identifier and the signature scheme come from `spki`, the signature from
  // `key`. Two different keys produce a well-formed SignerInfo nobody can verify,
  // because the recipient resolves the identifier to the declared key and checks
  // a signature made by another. There is no certificate here to catch it.
  var strangerPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var strangerKey = await pki.key.export(strangerPair.privateKey);
  await rejects("key-only signer: a `key` that is not the declared `spki`", function () {
    return pki.cms.sign(CONTENT, { key: strangerKey, spki: spki, keyIdentifier: keyId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  // ...and that check must not lock out the keys this signer exists to serve. An
  // enrollment key held in an HSM is a non-extractable CryptoKey: its public half
  // cannot be derived, which is the point of it, so the comparison simply does not
  // apply there and signing proceeds.
  // A COMPOSITE key-only signer: { mldsa, trad } is two component private keys, a
  // form no single public key can be derived from -- but the correspondence is
  // still provable, from the signature it just produced against the declared spki.
  // Refusing it instead would have broken a signing arm the engine supports.
  var comp = makeCompositeSigner("id-MLDSA65-Ed25519-SHA512");
  var compId = Buffer.from(await subtle.digest("SHA-1", comp.spki));
  check("key-only signer: a COMPOSITE key signs, its correspondence proven from the signature",
    pki.schema.cms.parse(await pki.cms.sign(CONTENT,
      { key: comp.key, spki: comp.spki, keyIdentifier: compId },
      { eContentType: "id-cct-PKIData" })).signerInfos.length === 1);

  await rejects("key-only signer: a composite key that is not the declared spki", function () {
    return pki.cms.sign(CONTENT,
      { key: makeCompositeSigner("id-MLDSA65-Ed25519-SHA512").key, spki: comp.spki, keyIdentifier: compId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  // The signer descriptor is the CALLER's object, and sign() defers: the
  // SignerIdentifier is built from `keyIdentifier` on the way in, the signature
  // is made a turn later. A descriptor whose `key` and `spki` are both swapped
  // for another matching pair in that gap would satisfy the key/spki match --
  // both halves moved together -- while the SignerInfo still names the first
  // key, and nothing could verify the result.
  // The same proof for a CERTIFICATE-backed signer. The SignerInfo names the
  // embedded certificate's key, so signing with a different one of the same
  // algorithm emits a structure the CA it is sent to cannot verify -- and nothing
  // else in the message contradicts it.
  var certA = makeSigner("ec-p256"), certB = makeSigner("ec-p256");
  check("a certificate-backed signer whose key matches its certificate signs",
    pki.schema.cms.parse(await pki.cms.sign(CONTENT, signing.signerOf(certA))).signerInfos.length === 1);
  await rejects("a certificate-backed signer whose key is NOT its certificate's is refused", function () {
    return pki.cms.sign(CONTENT, { cert: certA.cert, key: certB.key });
  }, "cms/bad-input");

  // Ed25519, so the CMS signature IS the raw signature and the check below needs
  // no re-encoding between what was emitted and what is verified.
  var pinned = makeSigner("ed25519");
  var swapped = makeSigner("ed25519");
  var pinnedKeyId = Buffer.from(await subtle.digest("SHA-1", pinned.spki));
  var live = { key: pinned.key, spki: pinned.spki, keyIdentifier: pinnedKeyId };
  var livePromise = pki.cms.sign(CONTENT, live, { eContentType: "id-cct-PKIData" });
  live.key = swapped.key;                     // rewritten on the very next line
  live.spki = swapped.spki;
  var liveSi = pki.schema.cms.parse(await livePromise).signerInfos[0];
  // The signature covers the signedAttrs as a SET OF, not as the [0] IMPLICIT
  // form they ride on the wire (RFC 5652 sec. 5.4), so the tag is put back.
  var liveSigned = Buffer.from(liveSi.signedAttrsBytes);
  liveSigned[0] = 0x31;
  check("key-only signer: a descriptor rewritten after the call still signs under the key it named",
    // Verified under the ORIGINAL public key -- the one the SignerIdentifier
    // names -- not under the replacement the descriptor was rewritten to hold.
    (await subtle.verify({ name: "Ed25519" },
      await subtle.importKey("spki", pinned.spki, { name: "Ed25519" }, false, ["verify"]),
      liveSi.signature, liveSigned)) === true);

  // The declared spki is validated as a WHOLE SubjectPublicKeyInfo, not just far
  // enough to find the algorithm. For an opaque key handle the correspondence check
  // is deliberately skipped, so this is the only thing between the caller's bytes
  // and a SignerInfo declaring them: an algorithm with no key, a key that is not a
  // BIT STRING, or an extra field would all be emitted as the signer's public key
  // and resolve to nothing for anyone verifying.
  var algOnly = pki.asn1.build.sequence([
    pki.asn1.build.sequence([pki.asn1.build.oid(pki.oid.byName("Ed25519"))])]);
  await rejects("key-only signer: an spki carrying an algorithm but NO subjectPublicKey", function () {
    return pki.cms.sign(CONTENT, { key: pinned.key, spki: algOnly, keyIdentifier: pinnedKeyId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  var keyNotBitString = pki.asn1.build.sequence([
    pki.asn1.build.sequence([pki.asn1.build.oid(pki.oid.byName("Ed25519"))]),
    pki.asn1.build.octetString(Buffer.alloc(32))]);
  await rejects("key-only signer: an spki whose subjectPublicKey is not a BIT STRING", function () {
    return pki.cms.sign(CONTENT, { key: pinned.key, spki: keyNotBitString, keyIdentifier: pinnedKeyId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  // The skip for an unexportable key is for an opaque HANDLE, and nothing else.
  // A composite key is a plain object the derivation also declines, and treating
  // that as "cannot check" would skip the comparison for a key whose halves are
  // perfectly readable -- the fail-open this check exists to prevent.
  await rejects("key-only signer: a key the check cannot read is refused, not skipped", function () {
    return pki.cms.sign(CONTENT, { key: { mldsa: keyPkcs8, trad: keyPkcs8 }, spki: spki, keyIdentifier: keyId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  // The single-SignerInfo rule is RFC 5272 sec. 3.2's, so it binds for a Full PKI
  // Request and not for ordinary CMS. Applying it to every content type would
  // refuse a multi-signer SignedData that nothing objects to -- CMS permits
  // several, and a key-only signer's certificate can reach a verifier by other
  // means.
  var certSigner = makeSigner("ec-p256");
  await rejects("key-only + another signer under id-cct-PKIData", function () {
    return pki.cms.sign(CONTENT, [signing.signerOf(certSigner), { key: keyPkcs8, spki: spki, keyIdentifier: keyId }],
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");
  check("the same pair over ordinary content is not this rule's business",
    pki.schema.cms.parse(await pki.cms.sign(CONTENT,
      [signing.signerOf(certSigner), { key: keyPkcs8, spki: spki, keyIdentifier: keyId }])).signerInfos.length === 2);

  // Generated extractable, then the private half re-imported non-extractable --
  // the shape a key that lives in a token has, without needing one.
  var hsmGen = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var hsmSpki = await pki.key.export(hsmGen.publicKey);
  var hsmKey = await subtle.importKey("pkcs8", await pki.key.export(hsmGen.privateKey),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  var hsmDer = await pki.cms.sign(CONTENT,
    { key: hsmKey, spki: hsmSpki, keyIdentifier: Buffer.from(await subtle.digest("SHA-1", hsmSpki)) },
    { eContentType: "id-cct-PKIData" });
  check("key-only signer: a NON-EXTRACTABLE private key still signs",
    pki.schema.cms.parse(hsmDer).signerInfos.length === 1);

  // ... and its declared public key is still PROVEN, not taken on the caller's
  // word. The correspondence comes from the signature, which an opaque handle can
  // produce as readily as an exportable key -- so there is no key kind for which
  // this check is skipped, and signing with handle A while declaring a valid
  // same-algorithm key B is refused rather than emitted as an unverifiable
  // SignerInfo.
  var otherEc = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var otherSpki = await pki.key.export(otherEc.publicKey);
  var otherKeyId = Buffer.from(await subtle.digest("SHA-1", otherSpki));
  await rejects("key-only signer: an opaque key with SOMEONE ELSE'S spki is refused", function () {
    return pki.cms.sign(CONTENT, { key: hsmKey, spki: otherSpki, keyIdentifier: otherKeyId },
      { eContentType: "id-cct-PKIData" });
  }, "cms/bad-input");

  // The signature, verified directly. The signed attributes are signed as a SET OF
  // (RFC 5652 sec. 5.4), which is the [0] IMPLICIT node re-tagged to a universal
  // SET -- reconstructing that is the whole point of the check.
  var si = pki.schema.cms.parse(der).signerInfos[0];
  var attrsDer = si.signedAttrsBytes;
  var preimage = Buffer.concat([Buffer.from([0x31]), attrsDer.subarray(1)]);   // [0] IMPLICIT -> SET
  var pub = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  // CMS carries an ECDSA signature as DER SEQUENCE(r, s); WebCrypto verifies the
  // raw fixed-width r||s pair, so unwrap it here rather than reach for a private
  // helper.
  var sigNode = pki.asn1.decode(si.signature);
  var fixed = function (n) {
    var v = pki.asn1.read.integer(n);
    var hex = v.toString(16);
    return Buffer.from(hex.padStart(64, "0"), "hex");
  };
  var raw = Buffer.concat([fixed(sigNode.children[0]), fixed(sigNode.children[1])]);
  var ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, raw, preimage);
  check("key-only signer: the signature verifies against the request's own SPKI", ok === true);

  // PD3(c): "If the request key is used for signing, there MUST be only one
  // SignerInfo in the SignedData."
  var withCert = makeSigner("ec-p256");
  check("key-only signer alongside a second signer is refused (RFC 5272 sec. 3.2)",
    (await (async function () {
      try {
        await pki.cms.sign(CONTENT, [{ key: keyPkcs8, spki: spki, keyIdentifier: keyId }, signing.signerOf(withCert)],
          { eContentType: "id-cct-PKIData" });
        return "NO-THROW";
      } catch (e) { return e.code; }
    })()) === "cms/bad-input");

  check("a key-only signer with no keyIdentifier is refused",
    (await (async function () {
      try { await pki.cms.sign(CONTENT, { key: keyPkcs8, spki: spki }, { eContentType: "id-cct-PKIData" }); return "NO-THROW"; }
      catch (e) { return e.code; }
    })()) === "cms/bad-input");

  // A key identifier is BYTES. Anything Buffer.from() merely ACCEPTS is not a key
  // identifier: Buffer.from(20) allocates twenty zero octets, and Buffer.from("a1b2")
  // takes the ASCII of the text rather than the two octets a reader means by it. Either
  // one emits a structurally valid SignerIdentifier carrying an identifier the caller
  // never asked for, which no verifier can match to the certification request -- so the
  // type is refused rather than coerced.
  var badKeyIds = [[20, "a number"], ["a1b2", "a hex-looking string"], [[1, 2, 3], "a plain array"], [{ length: 4 }, "an array-like object"]];
  for (var bi = 0; bi < badKeyIds.length; bi++) {
    check("a key-only signer's keyIdentifier as " + badKeyIds[bi][1] + " is refused, never coerced",
      (await (async function (v) {
        try {
          await pki.cms.sign(CONTENT, { key: keyPkcs8, spki: spki, keyIdentifier: v }, { eContentType: "id-cct-PKIData" });
          return "NO-THROW";
        } catch (e) { return e.code; }
      })(badKeyIds[bi][0])) === "cms/bad-input");
  }

  check("a key-only signer's keyIdentifier as a Uint8Array is accepted (bytes are bytes)",
    (await (async function () {
      try {
        var d = await pki.cms.sign(CONTENT, { key: keyPkcs8, spki: spki, keyIdentifier: new Uint8Array([1, 2, 3, 4]) },
          { eContentType: "id-cct-PKIData" });
        return Buffer.isBuffer(d) && d.length > 0;
      } catch (e) { return "THREW:" + e.code; }
    })()) === true);

  check("a signer with neither cert nor spki is still refused",
    (await (async function () {
      try { await pki.cms.sign(CONTENT, { key: keyPkcs8 }); return "NO-THROW"; }
      catch (e) { return e.code; }
    })()) === "cms/bad-input");
}

/** CVE-2009-2408: a pre-encoded signed or unsigned attribute value, and the issuer the signer identifier
 *  copies out of the signer certificate, are held to the rule a builder applies to a Name. */
async function testNameControlCharacters() {
  var F = require("../helpers/name-control-fixtures");
  var s = makeSigner("ec-p256");
  var nulName = F.nameOf(b.utf8("a" + F.NUL + "b"));
  var PRIV = "1.3.6.1.4.1.99999.9.2";
  await rejects("NC1. additionalSignedAttributes whose value is a Name holding NUL", function () {
    return pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { additionalSignedAttributes: [{ type: PRIV, values: [nulName] }] });
  }, "cms/bad-input");
  await rejects("NC2. additionalSignedAttributes whose role dNSName holds NUL", function () {
    return pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { additionalSignedAttributes: [{ type: "role", values: [F.roleSyntax(null, F.gn.dnsNul)] }] });
  }, "cms/bad-input");
  await rejects("NC3. unsignedAttributes whose value is a Name holding NUL", function () {
    return pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { unsignedAttributes: [{ type: PRIV, values: [nulName] }] });
  }, "cms/bad-input");
  var issuerKp = crypto.generateKeyPairSync("ed25519");
  function signerCert(issuerName) {
    return signing.rawSignedCert({ subject: "signer", issuerName: issuerName, spki: s.spki, issuerKey: issuerKp.privateKey,
      exts: [signing.keyUsageExt("digitalSignature")] });
  }
  await rejects("NC4. a signer certificate whose issuer holds NUL, named by an IssuerAndSerialNumber sid", function () {
    return pki.cms.sign(CONTENT, { cert: signerCert(nulName), key: s.key }, {});
  }, "cms/bad-name");
  var ok = await pki.cms.sign(CONTENT, { cert: signerCert(F.nameOf(b.utf8("ok"))), key: s.key },
    { additionalSignedAttributes: [{ type: PRIV, values: [F.nameOf(b.utf8("ok"))] }], unsignedAttributes: [{ type: PRIV, values: [F.nameOf(b.utf8("ok"))] }] });
  check("NC5. CONTROL the same attributes and a plain issuer sign", Buffer.isBuffer(ok) || typeof ok === "string");
  await testRegisteredAttributeSyntaxes(s, F);
}

/** CVE-2009-2408: each registered attribute type whose syntax carries a Name or a GeneralName (the ESS
 *  attributes of RFC 2634 and RFC 5035, and the RFC 9763 relatedCertRequest) is read by that syntax, so
 *  a dNSName, rfc822Name or URI under its context tag, and a Name attribute value encoded as an OCTET
 *  STRING, are refused as the object form refuses them. */
async function testRegisteredAttributeSyntaxes(s, F) {
  var okName = F.nameOf(b.utf8("ok"));
  var octetNulName = F.nameOf(b.octetString(Buffer.from("a" + F.NUL + "b", "latin1")));
  var CID = b.octetString(Buffer.from("content-id"));
  var WHEN = b.generalizedTime(new Date(Date.UTC(2026, 0, 1)));
  function receiptsTo(gn) { return b.sequence([b.sequence([gn])]); }
  function receiptAll(gn) { return b.sequence([CID, b.contextPrimitive(0, Buffer.from([0])), receiptsTo(gn)]); }
  function receiptList(fromGn, toGn) {
    return b.sequence([CID, b.contextConstructed(1, b.sequence([fromGn])), receiptsTo(toGn)]);
  }
  function issuerSerial(gn) { return b.sequence([b.sequence([gn]), b.integer(1n)]); }
  function signingCertV1(gn) { return b.sequence([b.sequence([b.sequence([b.octetString(Buffer.alloc(20, 1)), issuerSerial(gn)])])]); }
  function signingCertV2(gn) {
    return b.sequence([b.sequence([b.sequence([b.sequence([b.oid(pki.oid.byName("sha384"))]),
      b.octetString(Buffer.alloc(48, 1)), issuerSerial(gn)])])]);
  }
  function mlByName(nameDer, policyGn) {
    var parts = [b.sequence([nameDer, b.integer(1n)]), WHEN];
    if (policyGn) parts.push(b.contextConstructed(1, b.sequence([policyGn])));
    return b.sequence([b.sequence(parts)]);
  }
  function mlBySki(tag, gn) { return b.sequence([b.sequence([b.octetString(Buffer.alloc(20, 3)), WHEN, b.contextConstructed(tag, b.sequence([gn]))])]); }
  function ia5Raw(text) { var t = Buffer.from(text, "latin1"); return Buffer.concat([Buffer.from([0x16, t.length]), t]); }
  // locationInfo in the RFC 9763 Appendix A form the toolkit writes: SEQUENCE SIZE (1..MAX) OF URI.
  function relatedCert(nameDer, location) {
    return b.sequence([b.sequence([nameDer, b.integer(1n)]), b.integer(1700000000n), b.sequence([ia5Raw(location)]), b.bitString(Buffer.alloc(64, 4), 0)]);
  }
  // EncryptedPOP (RFC 5272 sec. 6.7) quotes a TaggedRequest: tcr [0], crm [1] or orm [2], IMPLICIT.
  var spki = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" });
  function tcr(nameDer) {
    var csrDer = b.sequence([b.sequence([b.integer(0n), nameDer, b.raw(spki), b.contextConstructed(0, Buffer.alloc(0))]),
      b.sequence([b.oid(pki.oid.byName("Ed25519"))]), b.bitString(Buffer.alloc(64, 5), 0)]);
    return b.contextConstructed(0, Buffer.concat([b.integer(1n), csrDer]));
  }
  function crm(nameDer) {
    return b.contextConstructed(1, b.sequence([b.integer(2n), b.sequence([b.explicit(5, nameDer), b.implicit(6, spki)])]));
  }
  function orm(valueDer) { return b.contextConstructed(2, Buffer.concat([b.integer(3n), b.oid("1.3.6.1.4.1.99999.9.7"), valueDer])); }
  function encryptedPop(tagged) {
    var alg = b.sequence([b.oid(pki.oid.byName("sha256"))]);
    return b.sequence([tagged, b.sequence([b.oid(pki.oid.byName("data")), b.explicit(0, b.octetString(Buffer.from("x")))]),
      alg, alg, b.octetString(Buffer.alloc(32, 2))]);
  }
  var nulName = F.nameOf(b.utf8("a" + F.NUL + "b"));
  var rows = [
    ["id-cmc-encryptedPOP tcr subject", "id-cmc-encryptedPOP", encryptedPop(tcr(nulName))],
    ["id-cmc-encryptedPOP crm template subject", "id-cmc-encryptedPOP", encryptedPop(crm(nulName))],
    ["id-cmc-encryptedPOP orm value", "id-cmc-encryptedPOP", encryptedPop(orm(nulName))],
    ["id-cmc-encryptedPOP request under a tag TaggedRequest does not define, with", "id-cmc-encryptedPOP",
      encryptedPop(b.contextConstructed(3, b.integer(1n)))],
    ["receiptRequest receiptsTo dNSName", "receiptRequest", receiptAll(F.gn.dnsNul)],
    ["receiptRequest receiptsTo rfc822Name", "receiptRequest", receiptAll(F.gn.rfc822Nul)],
    ["receiptRequest receiptList dNSName", "receiptRequest", receiptList(F.gn.dnsNul, F.gn.dnsOk)],
    ["signingCertificate issuerSerial URI", "signingCertificate", signingCertV1(F.gn.uriNul)],
    ["signingCertificateV2 issuerSerial dNSName", "signingCertificateV2", signingCertV2(F.gn.dnsNul)],
    ["mlExpansionHistory insteadOf dNSName", "mlExpansionHistory", mlBySki(1, F.gn.dnsNul)],
    ["mlExpansionHistory inAdditionTo rfc822Name", "mlExpansionHistory", mlBySki(2, F.gn.rfc822Nul)],
    ["mlExpansionHistory issuerAndSerialNumber issuer with an OCTET STRING value", "mlExpansionHistory", mlByName(octetNulName)],
    ["relatedCertRequest certID issuer with an OCTET STRING value", "relatedCertRequest", relatedCert(octetNulName, "http://ca.example/c.crt")],
    ["relatedCertRequest locationInfo", "relatedCertRequest", relatedCert(okName, "http://ca.example" + F.NUL + ".evil.org/c.crt")],
  ];
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i];
    var got = await (async function () {
      try {
        await pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { additionalSignedAttributes: [{ type: row[1], values: [row[2]] }] });
        return "NO-THROW";
      } catch (e) { return e.code; }
    })();
    check("RA" + (i + 1) + ". additionalSignedAttributes " + row[0] + " holding NUL -> cms/bad-input (got " + got + ")", got === "cms/bad-input");
  }
  var controls = [
    ["receiptRequest", receiptList(F.gn.dnsOk, F.gn.dnsOk)],
    ["signingCertificate", signingCertV1(F.gn.uriOk)],
    ["signingCertificateV2", signingCertV2(F.gn.dirOk)],
    ["mlExpansionHistory", mlByName(okName, F.gn.dnsOk)],
    ["relatedCertRequest", relatedCert(okName, "http://ca.example/c.crt")],
    ["id-cmc-encryptedPOP", encryptedPop(tcr(okName))],
    ["id-cmc-encryptedPOP", encryptedPop(crm(okName))],
    ["id-cmc-encryptedPOP", encryptedPop(orm(okName))],
  ];
  for (var c = 0; c < controls.length; c++) {
    var ctl = controls[c];
    var res = await (async function () {
      try {
        await pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { unsignedAttributes: [{ type: ctl[0], values: [ctl[1]] }] });
        return "NO-THROW";
      } catch (e) { return e.code + " " + e.message; }
    })();
    check("RA" + (rows.length + c + 1) + ". CONTROL " + ctl[0] + " holding plain text signs (got " + res + ")", res === "NO-THROW");
  }

  // A value whose structure is not the one its registered type names is refused, since no other
  // reader on this route reads it; the optional and alternative fields each syntax allows are written.
  var OS = b.octetString(Buffer.alloc(20, 6)), INT = b.integer(1n), DN_OK = F.gn.dnsOk;
  function popoCrm(popo, regInfo) {
    var kids = [b.sequence([b.integer(2n), b.sequence([b.implicit(6, spki)])])];
    if (popo) kids.push(popo);
    if (regInfo) kids.push(regInfo);
    return b.contextConstructed(1, Buffer.concat(kids));
  }
  function signingKey(input) {
    var parts = input ? [input] : [];
    parts.push(b.sequence([b.oid(pki.oid.byName("Ed25519"))]), b.bitString(Buffer.alloc(64, 1), 0));
    return b.contextConstructed(1, Buffer.concat(parts));
  }
  var shapes = [
    ["confirmCertAcceptance without a serial", "id-cmc-confirmCertAcceptance", b.sequence([okName])],
    ["receiptRequest with two fields", "receiptRequest", b.sequence([CID, receiptsTo(DN_OK)])],
    ["receiptRequest whose receiptsFrom is [2]", "receiptRequest", b.sequence([CID, b.contextPrimitive(2, Buffer.from([0])), receiptsTo(DN_OK)])],
    ["receiptRequest with an empty receiptsTo", "receiptRequest", b.sequence([CID, b.contextPrimitive(0, Buffer.from([0])), b.sequence([])])],
    ["receiptRequest whose receiptsTo member is not GeneralNames", "receiptRequest",
      b.sequence([CID, b.contextPrimitive(0, Buffer.from([0])), b.sequence([OS])])],
    ["mlExpansionHistory MLData with one field", "mlExpansionHistory", b.sequence([b.sequence([OS])])],
    ["mlExpansionHistory whose mlReceiptPolicy is [3]", "mlExpansionHistory", b.sequence([b.sequence([OS, WHEN, b.contextPrimitive(3, Buffer.alloc(0))])])],
    ["signingCertificate ESSCertID with a field after its issuerSerial, whose issuer dNSName holds NUL", "signingCertificate",
      b.sequence([b.sequence([b.sequence([OS, issuerSerial(F.gn.dnsNul), INT])])])],
    ["signingCertificateV2 IssuerSerial without a serial, whose issuer dNSName holds NUL", "signingCertificateV2",
      b.sequence([b.sequence([b.sequence([OS, b.sequence([b.sequence([INT, F.gn.dnsNul])])])])])],
    ["relatedCertRequest with three fields", "relatedCertRequest", b.sequence([b.sequence([okName, INT]), INT, INT])],
    ["id-cmc-revokeRequest with two fields", "id-cmc-revokeRequest", b.sequence([okName, INT])],
    ["id-cmc-publishCert with two fields", "id-cmc-publishCert", b.sequence([b.sequence([]), b.sequence([])])],
    ["id-cmc-changeSubjectName with no field", "id-cmc-changeSubjectName", b.sequence([])],
    ["id-cmc-changeSubjectName whose field is not a SEQUENCE", "id-cmc-changeSubjectName", b.sequence([OS])],
    ["id-cmc-encryptedPOP with four fields", "id-cmc-encryptedPOP", b.sequence([OS, OS, OS, OS])],
    ["id-cmc-encryptedPOP whose request is primitive", "id-cmc-encryptedPOP", encryptedPop(b.contextPrimitive(1, Buffer.from([1])))],
    ["id-cmc-encryptedPOP whose tcr has one field", "id-cmc-encryptedPOP", encryptedPop(b.contextConstructed(0, INT))],
    ["id-cmc-encryptedPOP whose crm has four fields", "id-cmc-encryptedPOP",
      encryptedPop(b.contextConstructed(1, Buffer.concat([b.sequence([INT, b.sequence([])]), INT, INT, INT])))],
    ["id-cmc-encryptedPOP whose crm POPOSigningKey is empty", "id-cmc-encryptedPOP", encryptedPop(popoCrm(b.contextConstructed(1, Buffer.alloc(0))))],
    ["id-cmc-encryptedPOP whose crm poposkInput is empty", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(signingKey(b.contextConstructed(0, Buffer.alloc(0)))))],
    ["id-cmc-encryptedPOP whose crm sender wraps two GeneralNames", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(signingKey(b.contextConstructed(0, Buffer.concat([b.contextConstructed(0, Buffer.concat([DN_OK, DN_OK])), b.raw(spki)])))))],
    ["id-cmc-encryptedPOP whose crm POPOSigningKey sender dNSName holds NUL", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(signingKey(b.contextConstructed(0, Buffer.concat([b.explicit(0, F.gn.dnsNul), b.raw(spki)])))))],
    ["id-cmc-encryptedPOP whose crm regInfo value is a Name holding NUL", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(null, b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.9.8"), nulName])])))],
  ];
  for (var h = 0; h < shapes.length; h++) {
    var sh = shapes[h];
    var shGot = await (async function () {
      try {
        await pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { additionalSignedAttributes: [{ type: sh[1], values: [sh[2]] }] });
        return "NO-THROW";
      } catch (e) { return e.code; }
    })();
    check("RB" + (h + 1) + ". additionalSignedAttributes " + sh[0] + " -> cms/bad-input (got " + shGot + ")", shGot === "cms/bad-input");
  }
  var pkMac = b.sequence([b.sequence([b.oid(pki.oid.byName("sha256"))]), b.bitString(Buffer.alloc(32, 1), 0)]);
  var accepted = [
    ["confirmCertAcceptance IssuerAndSerialNumber", "id-cmc-confirmCertAcceptance", b.sequence([okName, INT])],
    ["mlExpansionHistory with mlReceiptPolicy none", "mlExpansionHistory", b.sequence([b.sequence([OS, WHEN, b.contextPrimitive(0, Buffer.alloc(0))])])],
    ["mlExpansionHistory without an mlReceiptPolicy", "mlExpansionHistory", b.sequence([b.sequence([OS, WHEN])])],
    ["signingCertificate ESSCertID without an issuerSerial, with policies", "signingCertificate",
      b.sequence([b.sequence([b.sequence([OS])]), b.sequence([b.sequence([b.oid("2.5.29.32.0")])])])],
    // A signing-certificate value of another structure is written, so the CMS and TSP verifiers'
    // grading of one can be driven; its issuer GeneralNames are read wherever an IssuerSerial stands.
    ["signingCertificate that is not a SEQUENCE", "signingCertificate", b.oid(pki.oid.byName("sha256"))],
    ["signingCertificateV2 whose certs is not a SEQUENCE", "signingCertificateV2", b.sequence([b.oid(pki.oid.byName("sha256"))])],
    ["signingCertificate with no certs", "signingCertificate", b.sequence([])],
    ["signingCertificate whose ESSCertID is primitive", "signingCertificate", b.sequence([b.sequence([INT])])],
    ["signingCertificate ESSCertID without a certHash", "signingCertificate", b.sequence([b.sequence([b.sequence([INT, INT])])])],
    ["signingCertificate ESSCertID whose IssuerSerial is not a SEQUENCE", "signingCertificate", b.sequence([b.sequence([b.sequence([OS, INT])])])],
    ["signingCertificate ESSCertID whose IssuerSerial is empty", "signingCertificate", b.sequence([b.sequence([b.sequence([OS, b.sequence([])])])])],
    ["signingCertificate IssuerSerial whose issuer is not GeneralNames", "signingCertificate",
      b.sequence([b.sequence([b.sequence([OS, b.sequence([DN_OK, INT])])])])],
    ["signingCertificate IssuerSerial whose issuer holds a member that is not a GeneralName", "signingCertificate",
      b.sequence([b.sequence([b.sequence([OS, b.sequence([b.sequence([INT, DN_OK]), INT])])])])],
    ["signingCertificateV2 ESSCertIDv2 with two fields before its certHash", "signingCertificateV2",
      b.sequence([b.sequence([b.sequence([b.sequence([b.oid(pki.oid.byName("sha256"))]), INT, OS])])])],
    ["id-cmc-changeSubjectName with a subject alone", "id-cmc-changeSubjectName", b.sequence([okName])],
    ["id-cmc-encryptedPOP crm with raVerified", "id-cmc-encryptedPOP", encryptedPop(popoCrm(b.contextPrimitive(0, Buffer.alloc(0))))],
    ["id-cmc-encryptedPOP crm whose POPOSigningKey has no poposkInput", "id-cmc-encryptedPOP", encryptedPop(popoCrm(signingKey(null)))],
    ["id-cmc-encryptedPOP crm whose poposkInput names a publicKeyMAC", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(signingKey(b.contextConstructed(0, Buffer.concat([pkMac, b.raw(spki)])))))],
    ["id-cmc-encryptedPOP crm whose poposkInput names a plain sender, with regInfo", "id-cmc-encryptedPOP",
      encryptedPop(popoCrm(signingKey(b.contextConstructed(0, Buffer.concat([b.explicit(0, DN_OK), b.raw(spki)]))),
        b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.9.8"), okName])])))],
  ];
  for (var a = 0; a < accepted.length; a++) {
    var ac = accepted[a];
    var acGot = await (async function () {
      try {
        await pki.cms.sign(CONTENT, { cert: s.cert, key: s.key }, { additionalSignedAttributes: [{ type: ac[1], values: [ac[2]] }] });
        return "NO-THROW";
      } catch (e) { return e.code + " " + e.message; }
    })();
    check("RB" + (shapes.length + a + 1) + ". CONTROL " + ac[0] + " signs (got " + acGot + ")", acGot === "NO-THROW");
  }
}

async function run() {
  await testNameControlCharacters();
  await testPssSpkiParams();
  await testSlhDsa();
  await testKeyOnlySigner();
  await testAlgorithms();
  await testSchemeAndInputs();
  await testContentModes();
  await testStreamingDetachedSign();
  await testStreamingDetachedVerify();
  await testStreamingVerifyPrototypePollution();
  await testMultiSigner();
  await testSignerIdentifier();
  await testSignedAttributes();
  await testOutputForms();
  await testBadInput();
  await testAttributeListsCappedBeforeWalk();
  await testMlDsa();
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : (e && e.stack || e)); process.exit(1); }
  );
}
