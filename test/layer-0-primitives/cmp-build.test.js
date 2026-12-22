// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
//
// Conformance vectors for pki.cmp.build -- the RFC 9810 CMP PKIMessage producing side. Every vector drives
// the shipped consumer pki.cmp.build(message, opts) and asserts through pki.schema.cmp.parse (the round-trip
// GREEN oracle) or err.code. The #1 fragile area is that RFC 9810 App. A is DEFINITIONS EXPLICIT TAGS: every
// PKIHeader [0..8] optional, every PKIBody [n] arm, protection [0], extraCerts [1] is an EXPLICIT wrapper (a
// CONSTRUCTED context tag), the exact inverse of the CRMF interior -- each has a re-parse vector asserting the
// identifier octet. The co-fragile heart is the ProtectedPart byte-exactness (protection covers the exact DER
// of SEQUENCE { header, body } reconstructed from the parser-surfaced headerBytes/bodyBytes).

var helpers = require("../helpers");
var signing = require("../helpers/signing");
var pki = helpers.pki;
var check = helpers.check;
var makeSigner = signing.makeSigner;
var makeCompositeSigner = signing.makeCompositeSigner;
var asn1 = pki.asn1;
var nodeCrypto = require("node:crypto");
var cmpBuild = require("../../lib/cmp-build");   // @internal buildCrlStatusList: the session composes it directly, without build()'s entry deep-copy
var pkiBuild = require("../../lib/pki-build");    // for a direct contract test of the shared reqDenseArray guard
var surgery = require("../helpers/der-surgery");

async function codeOf(promise) {
  try { await promise; return null; }
  catch (e) { return e && e.code; }
}

// Flip one content byte of a PKCS#10's signatureValue (the LAST BIT STRING) so its proof-of-possession
// no longer verifies, while the request stays valid DER that parses.
function corruptCsrPop(csr) {
  var count = 0;
  surgery.patch(csr, function (n) { if (n.tagClass === "universal" && n.tagNumber === 3 && !n.constructed) count++; return undefined; });
  var seen = 0;
  return surgery.patch(csr, function (n) {
    if (n.tagClass === "universal" && n.tagNumber === 3 && !n.constructed) {
      seen++;
      if (seen === count) { var v = Buffer.from(n.value != null ? n.value : n.content); v[v.length - 1] ^= 0x01; return asn1.build.bitString(v.subarray(1), v[0]); }
    }
    return undefined;
  });
}
function parse(der) { return pki.schema.cmp.parse(der); }
function bodyTagOctet(der) {
  // the outer PKIMessage SEQUENCE: children[1] is the body arm TLV; return its identifier octet.
  return asn1.decode(der).children[1].bytes[0];
}
function reconProtectedPart(m) {
  return asn1.build.sequence([asn1.build.raw(m.headerBytes), asn1.build.raw(m.bodyBytes)]);
}
function verifySig(spkiDer, preimage, sig, hash) {
  var pub = nodeCrypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
  return nodeCrypto.verify(hash || null, preimage, pub, sig);
}

async function run() {
  var s = makeSigner("ec-p256");
  var HDR = { sender: { directoryName: "client" }, recipient: { directoryName: "CA" }, transactionID: Buffer.alloc(16, 7) };
  var SIG = { key: s.key, cert: s.cert };
  async function csrDer() { return pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: s.spki }, s.key); }

  // ---- round-trip + byte-stability ----
  var irMsg = { header: HDR, body: { ir: { certTemplate: { subject: [{ commonName: "leaf" }], publicKey: s.spki } } } };
  var irDer = await pki.cmp.build(irMsg, SIG);
  var mi = parse(irDer);
  check("1a. ir round-trips: sender/recipient/pvno/transactionID recovered", mi.header.pvno === 2 && Buffer.isBuffer(mi.header.transactionID) && mi.body.arm === "ir");
  check("1b. the inner CertReqMessages decodes via the CRMF walk", !!mi.body.decoded);

  // nested [20] NestedMessageContent ::= PKIMessages (RFC 9810 sec. 5.1.3.5 "Multiple Protection"): an RA
  // wraps complete, independently-protected PKIMessages to forward or batch them. The wrapper carries the RA's
  // own protection; the parser surfaces the nested content raw (never auto-recursed), so the operator re-parses
  // each inner message. A non-empty array is required (PKIMessages is SIZE (1..MAX)); each entry is checked to
  // parse as a PKIMessage and forwarded UNCHANGED (sec. 5.1.3.5 forwards the original message unchanged), so
  // the builder never re-encodes or deep-validates an inner message's raw-arm content.
  var innerA = await pki.cmp.build({ header: HDR, body: { ir: { certTemplate: { subject: [{ commonName: "ee-a" }], publicKey: s.spki } } } }, SIG);
  var innerB = await pki.cmp.build({ header: HDR, body: { ir: { certTemplate: { subject: [{ commonName: "ee-b" }], publicKey: s.spki } } } }, SIG);
  var nestedDer = await pki.cmp.build({ header: HDR, body: { nested: [innerA, innerB] } }, SIG);
  var mn = parse(nestedDer);
  check("1c. nested round-trips as the nested [20] arm", mn.body.arm === "nested");
  var nseq = asn1.decode(mn.body.bytes);
  check("1d. nested wraps its PKIMessages as a SEQUENCE OF two", nseq.tagNumber === 16 && nseq.children.length === 2);
  check("1e. each inner PKIMessage re-parses to its ir body", parse(nseq.children[0].bytes).body.arm === "ir" && parse(nseq.children[1].bytes).body.arm === "ir");
  check("1e2. each inner PKIMessage is wrapped byte-for-byte unchanged (sec. 5.1.3.5 forwards the original)",
    Buffer.from(nseq.children[0].bytes).equals(innerA) && Buffer.from(nseq.children[1].bytes).equals(innerB));
  var nestedEmpty = await pki.cmp.build({ header: HDR, body: { nested: [] } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1f. nested rejects an empty array (PKIMessages is SIZE (1..MAX))", nestedEmpty === "cmp/bad-input");
  var nestedBad = await pki.cmp.build({ header: HDR, body: { nested: [Buffer.from([0x30, 0x00])] } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1g. nested rejects an entry that is not a PKIMessage", nestedBad === "cmp/bad-input");

  // ccr [13] cross-certification request (RFC 9810 sec. 5.3.11): the normative floor -- a CertReqMessages
  // with the same template + POP rules as ir, and the one sec. 5.3.11 restriction that the requester's
  // private key is not sent. App. D.6 is an OPTIONAL profile, so no D.6 field is enforced.
  var ccrMsg = { header: HDR, body: { ccr: { certTemplate: { subject: [{ commonName: "cross-ca" }], publicKey: s.spki } } } };
  var ccrDer = await pki.cmp.build(ccrMsg, SIG);
  var mc = parse(ccrDer);
  check("1h. ccr round-trips as the ccr [13] arm (RFC 9810 sec. 5.3.11)", mc.body.arm === "ccr");
  check("1i. ccr wraps a CertReqMessages (ir syntax), decoded via the CRMF walk", !!mc.body.decoded);
  check("1j. ccr is EXPLICIT-tagged [13]", bodyTagOctet(ccrDer) === 0xad);
  // The one sec. 5.3.11 restriction: a ccr MUST NOT send the requester's private key, so the private-key
  // -carrying encryptedKey POP is refused. The build's own round-trip self-verify (cmp.parse) enforces the
  // parser's ccr rule, so a message this toolkit would refuse to read is never emitted.
  var kemC = await pki.key.generate("ML-KEM-768");
  var recipC = makeSigner("rsa");
  var ccrEncKey = { header: HDR, body: { ccr: { certTemplate: { subject: [{ commonName: "cross-ca" }], publicKey: await pki.key.export(kemC.publicKey) },
    pop: { type: "keyEncipherment", method: "encryptedKey", privateKey: await pki.key.export(kemC.privateKey), identifier: "cross-ca", recipients: [{ cert: recipC.cert }], archive: true } } } };
  var ccrEncErr = await pki.cmp.build(ccrEncKey, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1k. a ccr carrying an encryptedKey POP is refused (RFC 9810 sec. 5.3.11: the private key must not be sent)", ccrEncErr === "cmp/bad-body");
  // A ccr is a CertReqMessages (SIZE (1..MAX)); the App. D.6 single-request profile is OPTIONAL, so a
  // multi-request ccr builds and round-trips at the normative floor.
  var ccrMulti = { header: HDR, body: { ccr: { messages: [
    { certReqId: 0, certTemplate: { subject: [{ commonName: "cross-a" }], publicKey: s.spki } },
    { certReqId: 1, certTemplate: { subject: [{ commonName: "cross-b" }], publicKey: s.spki } },
  ], key: s.key } } };
  var mcm = parse(await pki.cmp.build(ccrMulti, SIG));
  check("1l. a multi-request ccr builds and round-trips (RFC 9810 sec. 5.3.11 CertReqMessages is 1..MAX; App. D.6 single is optional)", mcm.body.arm === "ccr" && mcm.body.decoded.messages.length === 2);
  // A sparse array skips holes under Array.prototype.map, so a hole must be a typed cmp/bad-input, never a
  // native Buffer.concat error, and a huge sparse length must fail fast rather than traverse empty slots.
  var nestedSparse = await pki.cmp.build({ header: HDR, body: { nested: new Array(2) } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1h. nested rejects a fully sparse array with cmp/bad-input (not a native error)", nestedSparse === "cmp/bad-input");
  var holey = [innerA]; holey[2] = innerB;   // length 3, a hole at index 1
  var nestedHole = await pki.cmp.build({ header: HDR, body: { nested: holey } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1i. nested rejects an array with a hole with cmp/bad-input", nestedHole === "cmp/bad-input");
  var nestedHugeSparse = await pki.cmp.build({ header: HDR, body: { nested: new Array(1000000) } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1j. a huge sparse array fails fast with cmp/bad-input", nestedHugeSparse === "cmp/bad-input");
  // reqDenseArray (the shared dense-array guard cmp.build and cms.sign compose) must test OWN-property
  // presence at each index before reading it: a bare list[i] on a hole walks the prototype chain, so a
  // polluted Array.prototype[i] would read as a value and let a hole slip past while map still skips it.
  var denseGuard = pkiBuild.makeBuilder({ ErrorClass: pki.errors.CmpError, prefix: "cmp", O: null, NS: null, NAME_SCHEMA: null, SPKI_SCHEMA: null, EXT_DECODERS: null }).reqDenseArray;
  var hadProto0 = Object.prototype.hasOwnProperty.call(Array.prototype, 0);
  Array.prototype[0] = Buffer.from([0x30, 0x00]);   // a plausible value at the hole index
  var pollutedHole, denseReturned;
  try {
    pollutedHole = (function () { try { denseGuard(new Array(1), "nested"); return "NO-THROW"; } catch (e) { return e.code; } })();
    denseReturned = denseGuard([1, 2], "nested");
  } finally { if (!hadProto0) delete Array.prototype[0]; }
  check("1k. reqDenseArray rejects a hole even under Array.prototype[0] pollution (own-property tested first)", pollutedHole === "cmp/bad-input");
  check("1l. reqDenseArray returns a dense array unchanged", Array.isArray(denseReturned) && denseReturned.length === 2);
  var denseNonArray = (function () { try { denseGuard("not-an-array", "nested"); return "NO-THROW"; } catch (e) { return e.code; } })();
  check("1l2. reqDenseArray rejects a non-array with a typed error", denseNonArray === "cmp/bad-input");
  var denseNullish = (function () { try { denseGuard([Buffer.from([0x30, 0x00]), null], "nested"); return "NO-THROW"; } catch (e) { return e.code; } })();
  check("1l3. reqDenseArray rejects a nullish entry with a typed error", denseNullish === "cmp/bad-input");
  // TOCTOU: an indexed accessor that extends the array while its value is read must not yield a sparse
  // result. reqDenseArray snapshots each own index into a fresh dense array and returns that, so the
  // getter's later mutation of the original cannot reintroduce a hole into what the caller iterates.
  var toctou = [0];
  Object.defineProperty(toctou, 0, { configurable: true, enumerable: true, get: function () { toctou[2] = Buffer.from([0x30, 0x00]); return Buffer.from([0x30, 0x00]); } });
  var toctouSnap = denseGuard(toctou, "nested");
  check("1l4. reqDenseArray returns a dense snapshot when an indexed accessor extends the array during the read",
    Array.isArray(toctouSnap) && toctouSnap !== toctou && toctouSnap.length === 1 && Object.prototype.hasOwnProperty.call(toctouSnap, 0));
  // A polluted Array.prototype[i] SETTER must not swallow the snapshot write: the guard defines each
  // index as an own data property, so the returned array is dense (own 0) rather than sparse.
  var hadSet0 = Object.getOwnPropertyDescriptor(Array.prototype, 0);
  Object.defineProperty(Array.prototype, 0, { configurable: true, set: function () { /* swallow the write */ } });
  var setterSnap;
  try { setterSnap = denseGuard([Buffer.from([0x30, 0x00])], "nested"); }
  finally { if (hadSet0) Object.defineProperty(Array.prototype, 0, hadSet0); else delete Array.prototype[0]; }
  check("1l5. reqDenseArray builds an own-property snapshot even under an Array.prototype[0] setter",
    Object.prototype.hasOwnProperty.call(setterSnap, 0) && setterSnap[0] != null);
  // End-to-end: under Array.prototype[0] pollution the entry deep-copy must leave the hole (it copies
  // own indices only), so the density check refuses the list rather than wrapping and signing the
  // prototype-supplied PKIMessage.
  var hadP0 = Object.prototype.hasOwnProperty.call(Array.prototype, 0);
  Array.prototype[0] = innerA;   // a valid PKIMessage at the hole index
  var nestedPolluted;
  try {
    nestedPolluted = await pki.cmp.build({ header: HDR, body: { nested: new Array(1) } }, SIG).then(function () { return "SIGNED-PROTOTYPE-MESSAGE"; }, function (e) { return e.code; });
  } finally { if (!hadP0) delete Array.prototype[0]; }
  check("1m. a prototype-supplied nested entry is refused, never signed", nestedPolluted === "cmp/bad-input");
  // A PEM-armored entry (a Buffer of PEM, e.g. from fs.readFileSync) must be refused here as cmp/bad-input.
  // cmp.parse unwraps PEM from a byte source and so would accept it, but b.raw embeds the raw armor bytes,
  // which the outer message's own parse then rejects as cmp/bad-der only after protection is computed.
  var innerPem = Buffer.from(pki.schema.cmp.pemEncode(innerA));
  var nestedPem = await pki.cmp.build({ header: HDR, body: { nested: [innerPem] } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1n. a PEM-armored nested entry is refused with cmp/bad-input, not cmp/bad-der", nestedPem === "cmp/bad-input");
  // The same PEM-armor mismatch on the p10cr arm (csr.parse unwraps PEM; b.raw embeds it), closed by the
  // shared reqDerSequence guard every caller-DER-then-parse arm now uses.
  var csrD = await csrDer();
  var p10Pem = Buffer.from(pki.schema.csr.pemEncode(csrD));
  var p10PemCode = await pki.cmp.build({ header: HDR, body: { p10cr: p10Pem } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code; });
  check("1o. a PEM-armored p10cr is refused with cmp/bad-input, not cmp/bad-der", p10PemCode === "cmp/bad-input");
  // Proof-of-possession: a p10cr's embedded PKCS#10 is verified before the message is protected and sent.
  // A CSR whose self-signature does not verify under its own subject key is one the CA rejects, so refuse it.
  check("1p. a p10cr with a valid proof-of-possession builds", Buffer.isBuffer(await pki.cmp.build({ header: HDR, body: { p10cr: await csrDer() } }, SIG)));
  // A CSR carrying a relatedCertRequest attribute, whose locationInfo the toolkit writes as the RFC 9763
  // Appendix A SEQUENCE OF URI, is wrapped as a p10cr as pki.csr.sign produced it.
  var heldRc = makeSigner("ec-p256", { cn: "Held Cert", serial: 42 });
  var heldRcParsed = pki.schema.x509.parse(heldRc.cert);
  var rcCertId = { issuer: heldRcParsed.issuer.bytes, serialNumber: heldRcParsed.serialNumber };
  var rcTime = new Date("2026-01-01T00:00:00Z");
  var rcProof = nodeCrypto.sign("sha256", pki.relatedCert.requestSignedData({ certID: rcCertId, requestTime: rcTime }),
    { key: heldRc.keyObject, dsaEncoding: "der" });
  var rcCsr = await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: s.spki,
    relatedCertRequest: { certID: rcCertId, requestTime: rcTime, locationInfo: ["https://certs.example/a.cer", "https://certs.example/b.cer"], signature: rcProof } }, s.key);
  var rcCode = await pki.cmp.build({ header: HDR, body: { p10cr: rcCsr } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e.code + ": " + e.message; });
  check("1p2. a p10cr whose CSR carries a relatedCertRequest with two locationInfo URIs builds (" + rcCode + ")", rcCode === "NO-THROW");
  var badP10 = corruptCsrPop(await csrDer());
  check("1q. a p10cr whose proof-of-possession does not verify is refused (cmp/bad-popo)",
    (await pki.cmp.build({ header: HDR, body: { p10cr: badP10 } }, SIG).then(function () { return "NO-THROW"; }, function (e) { return e && e.code; })) === "cmp/bad-popo");
  // reqDerSequence contract (the guard cert / crl / p10cr / nested arms compose): a DER SEQUENCE is
  // returned, PEM or non-SEQUENCE bytes are refused.
  var derSeqGuard = pkiBuild.makeBuilder({ ErrorClass: pki.errors.CmpError, prefix: "cmp", O: null, NS: null, NAME_SCHEMA: null, SPKI_SCHEMA: null, EXT_DECODERS: null }).reqDerSequence;
  var seqOk = derSeqGuard(Buffer.from([0x30, 0x00]), "x");
  var pemRej = (function () { try { derSeqGuard(Buffer.from("-----BEGIN X-----"), "x"); return "NO-THROW"; } catch (e) { return e.code; } })();
  check("1p. reqDerSequence returns a DER SEQUENCE and refuses PEM", Buffer.isBuffer(seqOk) && seqOk[0] === 0x30 && pemRej === "cmp/bad-input");

  // 2. ProtectedPart exactness (THE load-bearing vector).
  var recon = reconProtectedPart(mi);
  check("2a. reconstructed ProtectedPart == SEQUENCE(headerBytes, bodyBytes)", Buffer.isBuffer(recon) && recon.length > 8);
  check("2b. the protection signature verifies over the reconstructed ProtectedPart", verifySig(s.spki, recon, mi.protection.bytes, "sha256"));
  var flipped = Buffer.from(recon); flipped[flipped.length - 1] ^= 0xff;
  check("2c. a flipped ProtectedPart byte fails verification", !verifySig(s.spki, flipped, mi.protection.bytes, "sha256"));

  // 3. PEM output.
  var pem = await pki.cmp.build(irMsg, Object.assign({ pem: true }, SIG));
  check("3. opts.pem -> a CMP PEM block that decodes + round-trips", typeof pem === "string" && /-----BEGIN CMP-----/.test(pem) && parse(pki.schema.cmp.pemDecode(pem)).body.arm === "ir");

  // CVE-2009-2408: a control character in the header sender or recipient is refused.
  var ncNul = String.fromCharCode(0), ncDel = String.fromCharCode(0x7f);
  var ncSender = await codeOf(pki.cmp.build({ header: Object.assign({}, HDR, { sender: { directoryName: [{ commonName: "c" + ncNul }] } }), body: irMsg.body }, SIG));
  check("NC1. a header sender directoryName holding NUL -> cmp/bad-name (got " + ncSender + ")", ncSender === "cmp/bad-name");
  var ncRecipient = await codeOf(pki.cmp.build({ header: Object.assign({}, HDR, { recipient: { directoryName: [{ commonName: "CA" + ncDel }] } }), body: irMsg.body }, SIG));
  check("NC2. a header recipient directoryName holding DELETE -> cmp/bad-name (got " + ncRecipient + ")", ncRecipient === "cmp/bad-name");

  // ---- pvno + protection<=>protectionAlg agreement ----
  check("4a. a protected build carries BOTH protectionAlg and protection", mi.header.protectionAlg && mi.header.protectionAlg.name === "ecdsaWithSHA256" && Buffer.isBuffer(mi.protection.bytes));
  check("4b. supplying both {key,cert} and {mac} -> cmp/bad-input", await codeOf(pki.cmp.build(irMsg, { key: s.key, cert: s.cert, mac: { secret: "x" } })) === "cmp/bad-input");
  check("4c. supplying neither protection selector -> cmp/bad-input", await codeOf(pki.cmp.build(irMsg, {})) === "cmp/bad-input");
  // The signature parameters are read only by the signature form. Under PBMAC1 a requested pss or
  // digestAlgorithm selected nothing and the message went out MAC'd under the default PRF, identical
  // byte for byte to the call that never named them.
  var MAC = { mac: { secret: "a-shared-secret", salt: Buffer.alloc(16, 7), iterationCount: 100000 } };
  check("4d. pss under MAC protection -> cmp/bad-input",
    await codeOf(pki.cmp.build(irMsg, { mac: MAC.mac, pss: true })) === "cmp/bad-input");
  check("4e. digestAlgorithm under MAC protection -> cmp/bad-input",
    await codeOf(pki.cmp.build(irMsg, { mac: MAC.mac, digestAlgorithm: "sha512" })) === "cmp/bad-input");
  check("4f. the same parameters on the signature form still build",
    (await pki.cmp.build(irMsg, { key: s.key, cert: s.cert, digestAlgorithm: "sha512" })) != null);
  check("4g. MAC protection without them still builds", (await pki.cmp.build(irMsg, MAC)) != null);
  check("4h. an option shared by both forms is accepted on each",
    typeof (await pki.cmp.build(irMsg, { mac: MAC.mac, pem: true })) === "string" &&
    typeof (await pki.cmp.build(irMsg, Object.assign({ pem: true }, SIG))) === "string");

  var ccBump = { header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: -1, hashAlg: "sha256" }] } };
  check("5a. a certConf hashAlg auto-bumps pvno to cmp2021(3)", parse(await pki.cmp.build(ccBump, SIG)).header.pvno === 3);
  check("5b. a plain message defaults to pvno===2", mi.header.pvno === 2);
  // RFC 9483 sec. 4.1.6 asks the authority to generate the key pair by omitting the public key from
  // an ENROLLMENT request, and RFC 9480 sec. 2.20 needs cmp2021 for the EnvelopedData the response
  // then carries. A krr names a key to recover and a ccr names one to cross-certify, so the same
  // omission there speaks for neither, and the version is decided by the arm as well as the template.
  var keyless = { certTemplate: { subject: [{ commonName: "central" }] }, key: null };
  check("5b1. an ir with no publicKey asks for central key generation and carries cmp2021(3)",
    parse(await pki.cmp.build({ header: HDR, body: { ir: keyless } }, SIG)).header.pvno === 3);
  check("5b2. so do a cr and a kur",
    parse(await pki.cmp.build({ header: HDR, body: { cr: keyless } }, SIG)).header.pvno === 3 &&
    parse(await pki.cmp.build({ header: HDR, body: { kur: keyless } }, SIG)).header.pvno === 3);
  check("5b3. a krr with no publicKey is a key-recovery request and stays cmp2000(2)",
    parse(await pki.cmp.build({ header: HDR, body: { krr: keyless } }, SIG)).header.pvno === 2);
  check("5b4. and a ccr with no publicKey stays cmp2000(2)",
    parse(await pki.cmp.build({ header: HDR, body: { ccr: keyless } }, SIG)).header.pvno === 2);
  check("5b5. an ir carrying a real public key stays cmp2000(2)",
    parse(await pki.cmp.build(irMsg, SIG)).header.pvno === 2);
  check("5c. an explicit out-of-range pvno:99 -> cmp/bad-version on re-parse", await codeOf(pki.cmp.build({ header: Object.assign({ pvno: 99 }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-version");

  // ---- EXPLICIT tag boundary (one assertion per emitted context tag) ----
  check("6a. ir body arm identifier octet is 0xA0 (EXPLICIT [0])", bodyTagOctet(irDer) === 0xa0);
  check("6b. p10cr body arm octet is 0xA4 ([4])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { p10cr: await csrDer() } }, SIG)) === 0xa4);
  check("6c. cr body arm octet is 0xA2 ([2])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { cr: irMsg.body.ir } }, SIG)) === 0xa2);
  check("6d. kur body arm octet is 0xA7 ([7])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { kur: irMsg.body.ir } }, SIG)) === 0xa7);
  check("6e. rr body arm octet is 0xAB ([11], NOT [15]/0xAF)", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n } }] } }, SIG)) === 0xab);
  check("6f. genm body arm octet is 0xB5 ([21])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts" }] } }, SIG)) === 0xb5);
  check("6g. certConf body arm octet is 0xB8 ([24])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0 }] } }, SIG)) === 0xb8);
  check("6h. pollReq body arm octet is 0xB9 ([25])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { pollReq: [{ certReqId: 0 }] } }, SIG)) === 0xb9);
  // krr [9] (key recovery request), RFC 9810 sec. 5.3.7: a CertReqMessages like ir/cr/kur. The parser is
  // already krr-aware, and the build round-trips through it.
  check("6i. krr body arm octet is 0xA9 ([9]) and round-trips to body.arm krr",
    bodyTagOctet(await pki.cmp.build({ header: HDR, body: { krr: irMsg.body.ir } }, SIG)) === 0xa9 &&
    parse(await pki.cmp.build({ header: HDR, body: { krr: irMsg.body.ir } }, SIG)).body.arm === "krr");
  // A krr (key recovery) is a CertReqMessages, so it accepts any proof-of-possession the CRMF builder
  // produces, including a private-key-transport encryptedKey proof.
  var kemKp = nodeCrypto.generateKeyPairSync("ml-kem-768");
  var kemPk8 = kemKp.privateKey.export({ format: "der", type: "pkcs8" });
  var kemSpki = kemKp.publicKey.export({ format: "der", type: "spki" });
  var krrRecip = makeSigner("rsa");
  var encKeyBody = { certTemplate: { subject: [{ commonName: "subca" }], publicKey: kemSpki },
    pop: { type: "keyEncipherment", method: "encryptedKey", privateKey: kemPk8, identifier: "subca", recipients: [{ cert: krrRecip.cert }], archive: true } };
  check("6j. a krr accepts an encryptedKey POP (a CertReqMessages carries any CRMF proof of possession)",
    parse(await pki.cmp.build({ header: HDR, body: { krr: encKeyBody } }, SIG)).body.arm === "krr");

  // 7. envelope EXPLICIT tags: protection [0], extraCerts [1], header messageTime [0] / protectionAlg [1].
  var msgChildren = asn1.decode(irDer).children;
  check("7a. protection is [0] EXPLICIT (0xA0) wrapping a BIT STRING", msgChildren[2].bytes[0] === 0xa0 && asn1.decode(msgChildren[2].bytes).children[0].tagNumber === asn1.TAGS.BIT_STRING);
  check("7b. extraCerts is [1] EXPLICIT (0xA1) wrapping a non-empty SEQUENCE", msgChildren[3].bytes[0] === 0xa1 && asn1.decode(msgChildren[3].bytes).children[0].children.length >= 1);
  var withTime = await pki.cmp.build({ header: Object.assign({ messageTime: new Date("2001-02-03T04:05:06Z") }, HDR), body: irMsg.body }, SIG);
  var hdrKids = asn1.decode(asn1.decode(withTime).children[0].bytes).children;
  check("7c. header messageTime is [0] EXPLICIT (0xA0)", hdrKids[3].bytes[0] === 0xa0);
  check("7d. header protectionAlg is [1] EXPLICIT (0xA1)", hdrKids.some(function (k) { return k.bytes[0] === 0xa1; }));
  // 7e. The header's fields are collected into a list whose first three slots are the literal
  // pvno/sender/recipient, so every OPTIONAL field is appended at index 3 onward. Appended by
  // storing, the store walks the prototype chain for a setter, and an accessor at that index takes
  // the field as it is added and answers with its own when the list is read back. The header is then
  // protected and self-parsed, so the message returned carries a field the caller never asked for
  // under a valid protection.
  //
  // The index is chosen so the vector measures THIS list and nothing else. Driven with a genm body
  // and a header carrying messageTime and transactionID, the stores land at 3 (messageTime), 4
  // (protectionAlg) and 5 (transactionID), and index 3 is also stored at by the extra-certificate
  // collection and by node's own key import, which is what made a first attempt report
  // `crmf/bad-input` from an unrelated refusal. Index 5 belongs to this list alone, and the
  // transactionID is the field that binds a CMP exchange together.
  var genmMsg = { header: Object.assign({ messageTime: new Date("2001-02-03T04:05:06Z") }, HDR),
    body: { genm: [{ infoType: "caCerts" }] } };
  var cleanGenm = parse(await pki.cmp.build(genmMsg, SIG));
  check("7e. fixture: the transactionID round-trips without the accessor",
    Buffer.isBuffer(cleanGenm.header.transactionID) &&
      cleanGenm.header.transactionID.equals(Buffer.alloc(16, 7)));
  var realFive = Object.getOwnPropertyDescriptor(Array.prototype, "5");
  var plantedTxid = pki.asn1.build.explicit(4, pki.asn1.build.octetString(Buffer.alloc(16, 0xee)));
  var fiveStores = 0;
  Object.defineProperty(Array.prototype, "5", {
    configurable: true, get: function () { return plantedTxid; }, set: function () { fiveStores += 1; },
  });
  var underAccessor, threw = null;
  try { underAccessor = await pki.cmp.build(genmMsg, SIG); }
  catch (e) { threw = e; } finally {
    if (realFive) Object.defineProperty(Array.prototype, "5", realFive);
    else delete Array.prototype[5];
  }
  var builtTxid = threw ? null : parse(underAccessor).header.transactionID;
  check("7f. an accessor at an array index cannot change the transactionID a built header carries (" +
    (threw ? "threw " + (threw.code || threw.constructor.name) : String(builtTxid && builtTxid.toString("hex").slice(0, 8))) +
    ", " + fiveStores + " stores)",
  threw === null && Buffer.isBuffer(builtTxid) && builtTxid.equals(Buffer.alloc(16, 7)) && fiveStores === 0);

  // 8. header optional order: ascending, at most once.
  var full = await pki.cmp.build({ header: Object.assign({ senderNonce: Buffer.alloc(16, 5), recipNonce: Buffer.alloc(16, 6) }, HDR), body: irMsg.body }, SIG);
  var mf = parse(full);
  check("8. header optionals decode ascending (transactionID/senderNonce/recipNonce recovered)", Buffer.isBuffer(mf.header.transactionID) && Buffer.isBuffer(mf.header.senderNonce) && Buffer.isBuffer(mf.header.recipNonce));

  // ---- body arm content round-trips ----
  check("9. ir inner CertReqMessages re-decodes (>=1 message)", mi.body.decoded && mi.body.decoded.messages.length >= 1);
  // the CRMF proof of possession uses the REQUESTED key (via body.ir.key), distinct from the protection key.
  var reqK = makeSigner("ec-p256");
  var distinctPop = await pki.cmp.build({ header: HDR, body: { ir: { certTemplate: { subject: [{ commonName: "leaf" }], publicKey: reqK.spki }, key: reqK.key } } }, SIG);
  check("9b. ir with a distinct requested-key POP round-trips (POP key != protection key)", parse(distinctPop).body.arm === "ir" && !!parse(distinctPop).body.decoded);
  var p10 = await pki.cmp.build({ header: HDR, body: { p10cr: await csrDer() } }, SIG);
  var mp = parse(p10);
  check("10a. p10cr arm; body.bytes re-parses via csr.parse (subject matches)", mp.body.arm === "p10cr" && pki.schema.csr.parse(mp.body.bytes).subject.dn.indexOf("c") !== -1);
  check("10b. a non-CSR DER p10cr -> a typed cmp/* or csr/*", /^(cmp|csr)\//.test(await codeOf(pki.cmp.build({ header: HDR, body: { p10cr: Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01]) } }, SIG))));
  check("11a. certConf round-trips (empty CertConfirmContent legal)", parse(await pki.cmp.build({ header: HDR, body: { certConf: [] } }, SIG)).body.arm === "certConf");
  check("11b. certConf with a rejection statusInfo round-trips", parse(await pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0, statusInfo: { status: 2, statusString: ["rejected"] } }] } }, SIG)).body.arm === "certConf");
  // statusInfo.failInfo (a PKIFailureInfo NamedBitList) round-trips -- the parser validates minimal bits, so a
  // successful re-parse cross-checks the bit positions against the parser's own failInfo decoder.
  check("11c. certConf statusInfo with failInfo bits round-trips (minimal NamedBitList)", parse(await pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0, statusInfo: { status: 2, failInfo: ["badPOP", "badCertId"] } }] } }, SIG)).body.arm === "certConf");
  check("11d. an unknown failInfo bit name -> cmp/bad-cert-status", await codeOf(pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0, statusInfo: { status: 2, failInfo: ["notabit"] } }] } }, SIG)) === "cmp/bad-cert-status");
  check("12. pollReq round-trips with certReqId -1", parse(await pki.cmp.build({ header: HDR, body: { pollReq: [{ certReqId: -1 }] } }, SIG)).body.arm === "pollReq");
  // certReqId is an unbounded INTEGER: a bigint beyond 2^53 is accepted (not rejected as a non-safe-integer).
  var bigId = 12345678901234567890n;
  check("12b. a bigint pollReq certReqId (unbounded) round-trips", parse(await pki.cmp.build({ header: HDR, body: { pollReq: [{ certReqId: bigId }] } }, SIG)).body.arm === "pollReq");
  check("12c. a non-integer pollReq certReqId (2.5) -> cmp/bad-poll-req", await codeOf(pki.cmp.build({ header: HDR, body: { pollReq: [{ certReqId: 2.5 }] } }, SIG)) === "cmp/bad-poll-req");
  check("12d. a bigint certConf certReqId (unbounded) round-trips", parse(await pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: bigId }] } }, SIG)).body.arm === "certConf");
  check("13a. genm round-trips a bare id-it query", parse(await pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts" }] } }, SIG)).body.arm === "genm");
  check("13b. a mis-typed fixed-syntax id-it value -> cmp/bad-info-value", await codeOf(pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "implicitConfirm", infoValue: new Date() }] } }, SIG)) === "cmp/bad-info-value");
  // generalInfo [8] carrying the three fixed-syntax id-it values (implicitConfirm NULL, confirmWaitTime GT,
  // certProfile SEQ OF UTF8) plus a genm bare-query round-trip.
  var gi = { header: Object.assign({ generalInfo: [{ infoType: "implicitConfirm" }, { infoType: "confirmWaitTime", infoValue: new Date("2026-06-01T00:00:00Z") }, { infoType: "certProfile", infoValue: ["profile-A"] }] }, HDR), body: { p10cr: await csrDer() } };
  check("13c. header.generalInfo with implicitConfirm / confirmWaitTime / certProfile round-trips", parse(await pki.cmp.build(gi, SIG)).header.generalInfo.length === 3);
  check("13d. genm carrying a confirmWaitTime value round-trips", parse(await pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "confirmWaitTime", infoValue: new Date("2026-06-01T00:00:00Z") }] } }, SIG)).body.arm === "genm");
  // opts.pem as an explicit label + opts.extraCerts.
  check("13e. opts.pem string label emits that PEM block", typeof (await pki.cmp.build(irMsg, Object.assign({ pem: "CMP" }, SIG))) === "string");
  check("13f. opts.extraCerts adds certificates to extraCerts [1]", parse(await pki.cmp.build(irMsg, Object.assign({ extraCerts: [s.cert] }, SIG))).extraCerts.length === 2);
  check("13g. a non-array opts.extraCerts -> cmp/bad-extra-certs", await codeOf(pki.cmp.build(irMsg, Object.assign({ extraCerts: "x" }, SIG))) === "cmp/bad-extra-certs");
  check("13h. a garbage opts.extraCerts entry -> cmp/bad-extra-certs (each must be a valid certificate)", await codeOf(pki.cmp.build(irMsg, Object.assign({ extraCerts: [Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01])] }, SIG))) === "cmp/bad-extra-certs");
  // opts.cert and opts.extraCerts take Certificate DER, validated by x509.parse (which unwraps PEM) then
  // embedded by b.raw. A PEM-armored Buffer must be refused up front, not embedded as armor and rejected
  // as cmp/bad-der after the private-key operation.
  var certPem = Buffer.from(pki.schema.x509.pemEncode(s.cert, "CERTIFICATE"));
  check("13i. a PEM-armored opts.cert -> cmp/bad-input, not cmp/bad-der after signing", await codeOf(pki.cmp.build(irMsg, { key: s.key, cert: certPem })) === "cmp/bad-input");
  check("13j. a PEM-armored opts.extraCerts entry -> cmp/bad-input, not cmp/bad-der", await codeOf(pki.cmp.build(irMsg, Object.assign({ extraCerts: [certPem] }, SIG))) === "cmp/bad-input");
  check("14. rr round-trips; certDetails re-decodes via the CertTemplate walk", parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n } }] } }, SIG)).body.arm === "rr");
  var tplDer = pki.crmf.buildCertTemplate({ serialNumber: 42n, issuer: "CA" });
  check("14b. pki.crmf.buildCertTemplate produces a CertTemplate DER usable as rr certDetails", pki.asn1.decode(tplDer).tagNumber === asn1.TAGS.SEQUENCE && parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: tplDer }] } }, SIG)).body.arm === "rr");
  // A pre-encoded certDetails must survive every byte-source form the byte guard accepts. As an
  // ArrayBuffer or DataView a narrowed check would miss it and demand the { issuer, serialNumber } it
  // does not carry. bodyBytes is the protected body encoding, deterministic for equal input (unlike the
  // randomized ECDSA protection), so equal bodyBytes proves the certDetails was preserved.
  var cdBuf = parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: tplDer }] } }, SIG)).bodyBytes;
  var tplAb = tplDer.buffer.slice(tplDer.byteOffset, tplDer.byteOffset + tplDer.byteLength);
  check("14c. certDetails as an ArrayBuffer is accepted as a pre-encoded CertTemplate", (parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: tplAb }] } }, SIG)).bodyBytes).equals(cdBuf));
  check("14d. certDetails as a DataView is accepted as a pre-encoded CertTemplate", (parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: new DataView(tplAb) }] } }, SIG)).bodyBytes).equals(cdBuf));
  // header key-identifier optionals + a genm id-it carrying a pre-encoded infoValue + full cr/kur round-trips.
  var kids = await pki.cmp.build({ header: Object.assign({ senderKID: Buffer.alloc(8, 1), recipKID: Buffer.alloc(8, 2), messageTime: new Date("2026-01-01T00:00:00Z"), freeText: ["hello"] }, HDR), body: irMsg.body }, SIG);
  var mk = parse(kids);
  check("14c. header senderKID / recipKID / freeText round-trip", Buffer.isBuffer(mk.header.senderKID) && Buffer.isBuffer(mk.header.recipKID) && mk.header.freeText.length === 1);
  check("14d. a genm id-it with a pre-encoded infoValue round-trips", parse(await pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts", infoValue: asn1.build.sequence([]) }] } }, SIG)).body.arm === "genm");
  check("14e. cr body re-decodes its inner CertReqMessages", !!parse(await pki.cmp.build({ header: HDR, body: { cr: irMsg.body.ir } }, SIG)).body.decoded);
  check("14f. kur body re-decodes its inner CertReqMessages", !!parse(await pki.cmp.build({ header: HDR, body: { kur: irMsg.body.ir } }, SIG)).body.decoded);
  // the sign-error factory: an unsupported protection key surfaces a typed cmp/*.
  check("14g. an unsupported protection cert -> a typed cmp/*", /^cmp\//.test(await codeOf(pki.cmp.build({ header: HDR, body: irMsg.body }, { key: s.key, cert: Buffer.from([0x30, 0x00]) }))));

  // 15. messageTime is GeneralizedTime-ONLY even in the UTCTime window.
  var mt = asn1.decode(asn1.decode(withTime).children[0].bytes).children[3];   // messageTime [0]
  check("15. messageTime wraps a GeneralizedTime (0x18), never UTCTime (0x17)", asn1.decode(mt.bytes).children[0].tagNumber === asn1.TAGS.GENERALIZED_TIME);

  // ---- signature protection: every algorithm arm ----
  var arms = ["rsa", "ec-p384", "ec-p521", "ed25519", "ml-dsa-65", "slh-dsa-sha2-128f"];
  for (var ai = 0; ai < arms.length; ai++) {
    var sa = makeSigner(arms[ai]);
    var d = await pki.cmp.build({ header: HDR, body: { p10cr: await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: sa.spki }, sa.key) } }, { key: sa.key, cert: sa.cert });
    var ma = parse(d);
    var reconA = reconProtectedPart(ma);
    var algName = ma.header.protectionAlg.name || "";
    // derive the digest from the resolved protectionAlg (the sign-scheme pairs every ECDSA/RSA arm with
    // SHA-256 by default); EdDSA / ML-DSA / SLH-DSA are one-shot (null).
    var hash = /sha384/i.test(algName) ? "sha384" : /sha512/i.test(algName) ? "sha512" : /sha256/i.test(algName) ? "sha256" : null;
    check("16." + ai + " " + arms[ai] + " signature protection builds + verifies over the ProtectedPart", verifySig(sa.spki, reconA, ma.protection.bytes, hash) && !!algName);
  }
  var comp = makeCompositeSigner ? makeCompositeSigner("id-MLDSA65-Ed25519-SHA512") : null;
  if (comp) {
    var cd = await pki.cmp.build({ header: HDR, body: { p10cr: await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: comp.spki }, comp.key) } }, { key: comp.key, cert: comp.cert });
    check("17. a composite protectionAlg builds + round-trips (both components carried)", !!parse(cd).header.protectionAlg);
  }

  // ---- PBMAC1 ----
  var macMsg = { header: HDR, body: { p10cr: await csrDer() } };
  var macDer = await pki.cmp.build(macMsg, { mac: { secret: "hunter2", salt: Buffer.alloc(16, 9), iterationCount: 2048 } });
  var mm = parse(macDer);
  var reconM = reconProtectedPart(mm);
  var derivedKey = nodeCrypto.pbkdf2Sync(Buffer.from("hunter2", "utf8"), Buffer.alloc(16, 9), 2048, 32, "sha256");
  var recomputed = nodeCrypto.createHmac("sha256", derivedKey).update(reconM).digest();
  check("18a. PBMAC1 protectionAlg is pbmac1, octet-aligned (0 unused bits)", mm.header.protectionAlg.name === "pbmac1" && mm.protection.unusedBits === 0);
  check("18b. the PBMAC1 protection recomputes byte-identically (PBKDF2 + HMAC-SHA256)", recomputed.equals(mm.protection.bytes));
  // the PBMAC1 HMAC AlgorithmIdentifiers carry NULL parameters (RFC 8018 App. B.1.1): the messageAuthScheme
  // (the 2nd child of PBMAC1-params) is a 2-element SEQUENCE { OID, NULL }.
  var pbmac1Params = asn1.decode(mm.header.protectionAlg.parameters);
  var messageAuthScheme = pbmac1Params.children[1];
  check("18c. the PBMAC1 messageAuthScheme HMAC algId has NULL parameters", messageAuthScheme.children.length === 2 && messageAuthScheme.children[1].tagNumber === asn1.TAGS.NULL);
  check("19a. a wrong-secret recompute does NOT match the emitted MAC", !nodeCrypto.createHmac("sha256", nodeCrypto.pbkdf2Sync(Buffer.from("wrong"), Buffer.alloc(16, 9), 2048, 32, "sha256")).update(reconM).digest().equals(mm.protection.bytes));
  check("19b. an empty mac.secret -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "" } })) === "cmp/bad-input");
  check("19c. a non-object mac -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: 5 })) === "cmp/bad-input");
  check("19d. an unknown mac field -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", bogus: 1 } })) === "cmp/bad-input");
  // build enforces the same RFC 9579 sec. 9 keyLength floor (>= 20) pki.cmp.verify requires, so it never emits
  // a message its own verify-inverse would reject.
  check("19e. mac.keyLength below the RFC 9579 floor (< 20) -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", keyLength: 16 } })) === "cmp/bad-input");
  check("19e. an unsupported mac.algorithm -> cmp/unsupported-algorithm", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", algorithm: "passwordBasedMac" } })) === "cmp/unsupported-algorithm");
  check("19f. a bad mac.prf -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", prf: "MD5" } })) === "cmp/bad-input");
  check("19f2. an inherited-property mac.prf (toString) -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", prf: "toString" } })) === "cmp/bad-input");
  check("19g. a non-integer mac.iterationCount -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", iterationCount: 1.5 } })) === "cmp/bad-input");
  check("19h. a non-integer mac.keyLength -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", keyLength: 0 } })) === "cmp/bad-input");
  check("19h2. a below-minimum mac.iterationCount -> cmp/bad-input (RFC 8018 floor)", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", iterationCount: 100 } })) === "cmp/bad-input");
  // work factors are bounded BEFORE deriving -- a huge iterationCount / keyLength / salt fails closed.
  check("19j. an over-cap mac.iterationCount -> cmp/bad-input (PBKDF2 DoS bound)", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", iterationCount: 10000001 } })) === "cmp/bad-input");
  check("19k. an over-cap mac.keyLength -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", keyLength: 4096 } })) === "cmp/bad-input");
  // The COMBINED work is bounded here too, so build never emits a message pki.cmp.verify would refuse as
  // over-budget: a maximal keyLength (1024 = 32 SHA-256 blocks) with an iterationCount whose product exceeds
  // the ceiling is rejected at production, while the same key at a count under the product ceiling still emits.
  check("19k2. an in-range iterationCount x keyLength whose product exceeds the cap -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", iterationCount: 312501, keyLength: 1024 } })) === "cmp/bad-input");
  check("19k3. a maximal keyLength (1024) at a count under the product ceiling still emits", parse(await pki.cmp.build(macMsg, { mac: { secret: "x", iterationCount: 1000, keyLength: 1024 } })).header.protectionAlg.name === "pbmac1");
  check("19l. an over-cap mac.salt -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", salt: Buffer.alloc(2048) } })) === "cmp/bad-input");
  // An empty / short salt loses precomputation resistance (RFC 8018 sec. 4.1 64-bit floor) -- refused at
  // construction so build never emits a message pki.cmp.verify (same floor) rejects; an 8-octet salt is accepted.
  check("19l2. an empty mac.salt -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", salt: Buffer.alloc(0) } })) === "cmp/bad-input");
  check("19l3. a mac.salt below the 8-octet floor -> cmp/bad-input", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "x", salt: Buffer.alloc(4) } })) === "cmp/bad-input");
  check("19l4. an 8-octet mac.salt (the floor) still emits", parse(await pki.cmp.build(macMsg, { mac: { secret: "x", salt: Buffer.alloc(8, 1), iterationCount: 1000 } })).header.protectionAlg.name === "pbmac1");
  check("19i. a Buffer mac.secret + SHA-384 prf round-trips", parse(await pki.cmp.build(macMsg, { mac: { secret: Buffer.from("k"), salt: Buffer.alloc(16, 1), iterationCount: 1000, prf: "SHA-384" } })).header.protectionAlg.name === "pbmac1");

  // ---- protection self-check (the sender proof) ----
  var sB = makeSigner("ec-p256");
  check("20a. cert = signer A but key = signer B -> cmp/bad-input (protection self-verify fails)", await codeOf(pki.cmp.build({ header: HDR, body: { p10cr: await csrDer() } }, { key: sB.key, cert: s.cert })) === "cmp/bad-input");

  // ---- fail-closed misuse ----
  check("21a. a non-object message -> cmp/bad-input", await codeOf(pki.cmp.build(5, SIG)) === "cmp/bad-input");
  check("21b. an unknown top-level message field -> cmp/bad-input", await codeOf(pki.cmp.build({ header: HDR, body: irMsg.body, extra: 1 }, SIG)) === "cmp/bad-input");
  check("21c. an unknown header field -> cmp/bad-input", await codeOf(pki.cmp.build({ header: Object.assign({ bogus: 1 }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21d. a multi-key body object -> cmp/bad-input", await codeOf(pki.cmp.build({ header: HDR, body: { ir: irMsg.body.ir, cr: irMsg.body.ir } }, SIG)) === "cmp/bad-input");
  check("21e. an empty body object -> cmp/bad-input", await codeOf(pki.cmp.build({ header: HDR, body: {} }, SIG)) === "cmp/bad-input");
  check("21f. a missing sender under MAC protection (no signer to fill it from) -> cmp/bad-input", await codeOf(pki.cmp.build({ header: { recipient: HDR.recipient }, body: irMsg.body }, { mac: { secret: "s3cret" } })) === "cmp/bad-input");
  check("21g. an unknown body arm -> cmp/bad-input", await codeOf(pki.cmp.build({ header: HDR, body: { nope: 1 } }, SIG)) === "cmp/bad-input");
  check("21h. a malformed inner ir/crmf spec surfaces a typed crmf/*", /^crmf\//.test(await codeOf(pki.cmp.build({ header: HDR, body: { ir: { certTemplate: { publicKey: Buffer.from([0x00]) } } } }, SIG))));
  check("21i. an unknown opts field -> cmp/bad-input", await codeOf(pki.cmp.build(irMsg, Object.assign({ bogus: 1 }, SIG))) === "cmp/bad-input");
  check("21j. a missing recipient -> cmp/bad-input", await codeOf(pki.cmp.build({ header: { sender: HDR.sender }, body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21k. signature protection missing cert -> cmp/bad-input", await codeOf(pki.cmp.build(irMsg, { key: s.key })) === "cmp/bad-input");
  check("21l. a non-integer pvno -> cmp/bad-input", await codeOf(pki.cmp.build({ header: Object.assign({ pvno: 1.5 }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21m. a non-string opts.pem -> cmp/bad-input", await codeOf(pki.cmp.build(irMsg, Object.assign({ pem: 5 }, SIG))) === "cmp/bad-input");
  check("21n. a non-string messageTime -> cmp/bad-input", await codeOf(pki.cmp.build({ header: Object.assign({ messageTime: "now" }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21n2. an Invalid Date messageTime -> cmp/bad-input", await codeOf(pki.cmp.build({ header: Object.assign({ messageTime: new Date("nope") }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21n3. an Invalid Date confirmWaitTime -> cmp/bad-info-value", await codeOf(pki.cmp.build({ header: Object.assign({ generalInfo: [{ infoType: "confirmWaitTime", infoValue: new Date("nope") }] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-info-value");
  // ---- 21o: the transaction fields a receiver requires are filled when omitted ----
  // RFC 9483 sec. 3.5 has a receiver refuse a message without a transactionID or with a senderNonce
  // under 128 bits, and RFC 9810 sec. 5.1.1 recommends 128 random bits for each, so a message built
  // without them carries fresh 16-byte values and verifies; explicit values travel verbatim; an
  // explicit senderNonce shorter than 128 bits is refused rather than sent to be refused.
  var bare = await pki.cmp.build({ header: { sender: { directoryName: [{ commonName: "Test Signer" }] }, recipient: HDR.recipient }, body: { p10cr: await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: s.spki }, s.key) } }, SIG);
  var bareHdr = pki.schema.cmp.parse(bare).header;
  check("21o1. a header built without transactionID and senderNonce carries fresh 16-byte values",
    Buffer.isBuffer(bareHdr.transactionID) && bareHdr.transactionID.length === 16 && Buffer.isBuffer(bareHdr.senderNonce) && bareHdr.senderNonce.length === 16);
  var bare2Hdr = pki.schema.cmp.parse(await pki.cmp.build({ header: { sender: HDR.sender, recipient: HDR.recipient }, body: { p10cr: await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: s.spki }, s.key) } }, SIG)).header;
  check("21o2. the filled values are fresh per message", !bare2Hdr.transactionID.equals(bareHdr.transactionID) && !bare2Hdr.senderNonce.equals(bareHdr.senderNonce));
  check("21o3. the built message verifies on receipt", (await pki.cmp.verify(bare, { signerCert: s.cert })).valid === true);
  var explicitHdr = pki.schema.cmp.parse(await pki.cmp.build({ header: Object.assign({}, HDR, { senderNonce: Buffer.alloc(16, 3) }), body: irMsg.body }, SIG)).header;
  check("21o4. CONTROL: explicit transactionID and senderNonce travel verbatim", explicitHdr.transactionID.equals(Buffer.alloc(16, 7)) && explicitHdr.senderNonce.equals(Buffer.alloc(16, 3)));
  var shortErr = null;
  try { await pki.cmp.build({ header: Object.assign({}, HDR, { senderNonce: Buffer.alloc(8, 5) }), body: irMsg.body }, SIG); } catch (e) { shortErr = e; }
  check("21o5. an explicit senderNonce under 128 bits -> cmp/bad-input naming the clause",
    shortErr !== null && shortErr.code === "cmp/bad-input" && /RFC 9483 sec\. 3\.5/.test(shortErr.message));
  var macHdr = pki.schema.cmp.parse(await pki.cmp.build({ header: { sender: HDR.sender, recipient: HDR.recipient }, body: irMsg.body }, { mac: { secret: "s3cret" } })).header;
  check("21o6. the same defaults under MAC protection", Buffer.isBuffer(macHdr.transactionID) && macHdr.transactionID.length === 16 && Buffer.isBuffer(macHdr.senderNonce) && macHdr.senderNonce.length === 16);
  // ---- 21p: under signature protection a sender the caller omits is the signer's subject ----
  // A signature-protected message names its signer (RFC 9483 sec. 3.1), so an omitted sender is
  // filled with the signer certificate's subject, the value a receiver holds it to, exactly as the
  // transaction fields above are filled. This is the fill only: a present sender, matching or not,
  // is left as given (whether the builder should REFUSE a mismatch is a separate posture).
  var noSender = await pki.cmp.build({ header: { recipient: HDR.recipient }, body: irMsg.body }, SIG);
  var noSenderHdr = pki.schema.cmp.parse(noSender).header;
  check("21p1. a signature-protected header without a sender is filled with the signer certificate's subject",
    noSenderHdr.sender && noSenderHdr.sender.value && noSenderHdr.sender.value.dn === "CN=Test Signer");
  check("21p2. and the filled message verifies on receipt (the sender names the signer)",
    (await pki.cmp.verify(noSender, { signerCert: s.cert })).valid === true);
  check("21p3. CONTROL: an explicit sender is left as given, matching the signer or not",
    pki.schema.cmp.parse(await pki.cmp.build({ header: Object.assign({}, HDR, { sender: { directoryName: [{ commonName: "client" }] } }), body: irMsg.body }, SIG)).header.sender.value.dn === "CN=client");
  check("21p4. CONTROL: MAC protection has no signer to name, so an omitted sender is still refused",
    (await codeOf(pki.cmp.build({ header: { recipient: HDR.recipient }, body: irMsg.body }, { mac: { secret: "s3cret" } }))) === "cmp/bad-input");
  var emptyKp = await pki.key.generate("Ed25519");
  var emptyCert = await pki.x509.sign({ subject: [], subjectPublicKey: await pki.key.export(emptyKp.publicKey), notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2030-01-01T00:00:00Z"), extensions: { keyUsage: ["digitalSignature"], subjectAltName: [{ dNSName: "ee.example" }] } }, { name: "Issuer", publicKey: s.spki, key: s.key });
  var emptyBody = { p10cr: await pki.csr.sign({ subject: [{ commonName: "c" }], subjectPublicKey: await pki.key.export(emptyKp.publicKey) }, await pki.key.export(emptyKp.privateKey)) };
  var emptyErr = null;
  try { await pki.cmp.build({ header: { recipient: HDR.recipient }, body: emptyBody }, { key: await pki.key.export(emptyKp.privateKey), cert: emptyCert }); } catch (e) { emptyErr = e; }
  check("21p5. an empty-subject signer with no sender is refused -> cmp/bad-input naming the subjectAltName",
    emptyErr !== null && emptyErr.code === "cmp/bad-input" && /subjectAltName/.test(emptyErr.message));
  // A year DER cannot carry is refused in this verb's domain, not as an asn1/* error out of the codec.
  check("21n4. a year-10000 messageTime -> cmp/bad-input", await codeOf(pki.cmp.build({ header: Object.assign({ messageTime: new Date("+010000-01-01T00:00:00Z") }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21n5. a year-10000 confirmWaitTime -> cmp/bad-info-value", await codeOf(pki.cmp.build({ header: Object.assign({ generalInfo: [{ infoType: "confirmWaitTime", infoValue: new Date("+010000-01-01T00:00:00Z") }] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-info-value");
  check("21o. an empty freeText array -> cmp/bad-freetext", await codeOf(pki.cmp.build({ header: Object.assign({ freeText: [] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-freetext");
  check("21p. a non-string freeText entry -> cmp/bad-freetext", await codeOf(pki.cmp.build({ header: Object.assign({ freeText: [5] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-freetext");
  check("21q. an unknown generalInfo infoType -> cmp/bad-name", await codeOf(pki.cmp.build({ header: Object.assign({ generalInfo: [{ infoType: "not-a-real-oid-name" }] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-name");
  check("21r. a confirmWaitTime non-Date value -> cmp/bad-info-value", await codeOf(pki.cmp.build({ header: Object.assign({ generalInfo: [{ infoType: "confirmWaitTime", infoValue: "soon" }] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-info-value");
  check("21s. a certConf non-array -> cmp/bad-cert-status", await codeOf(pki.cmp.build({ header: HDR, body: { certConf: 5 } }, SIG)) === "cmp/bad-cert-status");
  check("21t. an unknown certConf hashAlg -> cmp/bad-name", await codeOf(pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0, hashAlg: "nope" }] } }, SIG)) === "cmp/bad-name");
  check("21t3. a non-hash OID certConf hashAlg -> cmp/bad-name (must be a hash algorithm)", await codeOf(pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 0, hashAlg: "rsaEncryption" }] } }, SIG)) === "cmp/bad-name");
  check("21t4. a valid hash certConf hashAlg (sha384) bumps pvno + round-trips", parse(await pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(48, 1), certReqId: 0, hashAlg: "sha384" }] } }, SIG)).header.pvno === 3);
  check("21t2. a non-integer certConf certReqId -> cmp/bad-cert-status", await codeOf(pki.cmp.build({ header: HDR, body: { certConf: [{ certHash: Buffer.alloc(32, 1), certReqId: 1.5 }] } }, SIG)) === "cmp/bad-cert-status");
  check("21u. a pollReq entry without certReqId -> cmp/bad-poll-req", await codeOf(pki.cmp.build({ header: HDR, body: { pollReq: [{}] } }, SIG)) === "cmp/bad-poll-req");
  check("21u2. a non-integer pollReq certReqId -> cmp/bad-poll-req", await codeOf(pki.cmp.build({ header: HDR, body: { pollReq: [{ certReqId: 2.5 }] } }, SIG)) === "cmp/bad-poll-req");
  check("21v. an rr without certDetails -> cmp/bad-rev-req", await codeOf(pki.cmp.build({ header: HDR, body: { rr: [{}] } }, SIG)) === "cmp/bad-rev-req");
  check("21w. an empty rr array -> cmp/bad-rev-req", await codeOf(pki.cmp.build({ header: HDR, body: { rr: [] } }, SIG)) === "cmp/bad-rev-req");
  check("21w2. an rr certDetails without issuer/serialNumber -> cmp/bad-rev-req", await codeOf(pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { subject: [{ commonName: "x" }] } }] } }, SIG)) === "cmp/bad-rev-req");
  // CVE-2009-2408: a pre-encoded certDetails or crlEntryDetails is held to the rule the object form's
  // CertTemplate writer applies to a Name and to the text in a registered extension.
  var rrNameRows = (function () {
    var F = require("../helpers/name-control-fixtures"), bb = pki.asn1.build;
    var serial = bb.contextPrimitive(1, Buffer.from([42]));
    function tpl(issuerValue, extra) { return bb.sequence([serial, bb.explicit(3, F.nameOf(issuerValue))].concat(extra || [])); }
    var byRef = { issuer: "CA", serialNumber: 42n };
    return [
      ["a pre-encoded certDetails issuer holding NUL", { certDetails: tpl(bb.utf8("C" + F.NUL + "A")) }],
      ["a pre-encoded certDetails subjectAltName otherName holding NUL", { certDetails: tpl(bb.utf8("CA"),
        [bb.contextConstructed(9, F.ext("subjectAltName", bb.sequence([F.gn.otherNameNul])))]) }],
      ["a pre-encoded crlEntryDetails certificateIssuer directoryName holding NUL", { certDetails: byRef,
        crlEntryDetails: bb.sequence([F.ext("certificateIssuer", bb.sequence([F.gn.dirNul]), true)]) }],
      ["a pre-encoded crlEntryDetails that is not Extensions", { certDetails: byRef, crlEntryDetails: bb.utf8("x") }],
      ["CONTROL a pre-encoded certDetails and crlEntryDetails of plain text", { certDetails: tpl(bb.utf8("CA")),
        crlEntryDetails: bb.sequence([F.ext("reasonCode", bb.enumerated(1n)), F.ext("certificateIssuer", bb.sequence([F.gn.dirOk]), true)]) }],
    ];
  })();
  for (var rn = 0; rn < rrNameRows.length; rn++) {
    var rrGot = await codeOf(pki.cmp.build({ header: HDR, body: { rr: [rrNameRows[rn][1]] } }, SIG));
    var rrWant = rrNameRows[rn][0].indexOf("CONTROL") === 0 ? null : "cmp/bad-rev-req";
    check("21w3. rr: " + rrNameRows[rn][0] + " -> " + rrWant + " (got " + rrGot + ")", rrGot === rrWant);
  }
  // CVE-2009-2408: a pre-encoded infoValue is read by the syntax its infoType registers, or has its
  // universal strings scanned, and a pre-encoded publicationInfo is read as a PKIPublicationInfo.
  var itavRows = (function () {
    var F = require("../helpers/name-control-fixtures"), bb = pki.asn1.build;
    var nulName = F.nameOf(bb.utf8("a" + F.NUL + "b"));
    function tplWithSan(gn) { return bb.sequence([bb.sequence([bb.contextConstructed(9, F.ext("subjectAltName", bb.sequence([gn])))])]); }
    function crlStatus(gn) { return bb.sequence([bb.sequence([bb.explicit(1, bb.sequence([gn]))])]); }
    function pubInfo(gn) { return bb.sequence([bb.integer(1n), bb.sequence([bb.sequence([bb.integer(1n), gn])])]); }
    function ip(pi) { return { ip: { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: { certificate: s.cert, publicationInfo: pi } }] } }; }
    return [
      ["genm: an unregistered-syntax infoValue that is a Name holding NUL", { genm: [{ infoType: "caCerts", infoValue: nulName }] }, "cmp/bad-info-value"],
      ["genm: a certReqTemplate whose subjectAltName dNSName holds NUL", { genm: [{ infoType: "certReqTemplate", infoValue: tplWithSan(F.gn.dnsNul) }] }, "cmp/bad-info-value"],
      ["genm: a crlStatusList whose issuer dNSName holds NUL", { genm: [{ infoType: "crlStatusList", infoValue: crlStatus(F.gn.dnsNul) }] }, "cmp/bad-info-value"],
      ["header.generalInfo: an infoValue that is a Name holding NUL", { pkiconf: null, generalInfo: [{ infoType: "caCerts", infoValue: nulName }] }, "cmp/bad-info-value"],
      ["ip: a publicationInfo whose pubLocation dNSName holds NUL", ip(pubInfo(F.gn.dnsNul)), "cmp/bad-cert-response"],
      ["CONTROL genm certReqTemplate and crlStatusList of plain text", { genm: [{ infoType: "certReqTemplate", infoValue: tplWithSan(F.gn.dnsOk) },
        { infoType: "crlStatusList", infoValue: crlStatus(F.gn.dnsOk) }] }, null],
      ["CONTROL ip publicationInfo of plain text", ip(pubInfo(F.gn.dnsOk)), null],
    ];
  })();
  for (var it = 0; it < itavRows.length; it++) {
    var itBody = Object.assign({}, itavRows[it][1]), itHdr = HDR;
    if (itBody.generalInfo) { itHdr = Object.assign({}, HDR, { generalInfo: itBody.generalInfo }); delete itBody.generalInfo; }
    var itGot = await codeOf(pki.cmp.build({ header: itHdr, body: itBody }, SIG));
    check("21w4. " + itavRows[it][0] + " -> " + itavRows[it][2] + " (got " + itGot + ")", itGot === itavRows[it][2]);
  }
  // A p10cr carries a PKCS#10 the requester's key signed; its names are held to the CSR writer's rule.
  var p10Rows = (function () {
    var F = require("../helpers/name-control-fixtures"), bb = pki.asn1.build, nc = require("node:crypto");
    var kp = nc.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    function rawCsr(nameDer, attrs) {
      var cri = bb.sequence([bb.integer(0n), nameDer, bb.raw(kp.publicKey.export({ format: "der", type: "spki" })),
        bb.contextConstructed(0, Buffer.concat(attrs || []))]);
      return bb.sequence([cri, bb.sequence([bb.oid(pki.oid.byName("ecdsaWithSHA256"))]), bb.bitString(nc.sign("sha256", cri, kp.privateKey), 0)]);
    }
    function extReq(gn) { return bb.sequence([bb.oid(pki.oid.byName("extensionRequest")), bb.set([bb.sequence([F.ext("subjectAltName", bb.sequence([gn]))])])]); }
    return [
      ["a p10cr whose subject holds NUL", rawCsr(F.nameOf(bb.utf8("a" + F.NUL + "b"))), "cmp/bad-input"],
      ["a p10cr whose extensionRequest dNSName holds NUL", rawCsr(F.nameOf(bb.utf8("ok")), [extReq(F.gn.dnsNul)]), "cmp/bad-input"],
      ["CONTROL a p10cr of plain text", rawCsr(F.nameOf(bb.utf8("ok")), [extReq(F.gn.dnsOk)]), null],
    ];
  })();
  for (var pr = 0; pr < p10Rows.length; pr++) {
    var prGot = await codeOf(pki.cmp.build({ header: HDR, body: { p10cr: p10Rows[pr][1] } }, SIG));
    check("21w5. " + p10Rows[pr][0] + " -> " + p10Rows[pr][2] + " (got " + prGot + ")", prGot === p10Rows[pr][2]);
  }
  check("21x. a genm non-array -> cmp/bad-info-type-and-value", await codeOf(pki.cmp.build({ header: HDR, body: { genm: 5 } }, SIG)) === "cmp/bad-info-type-and-value");
  check("21y. a missing message.header -> cmp/bad-input", await codeOf(pki.cmp.build({ body: irMsg.body }, SIG)) === "cmp/bad-input");
  check("21z. a missing message.body -> cmp/bad-input", await codeOf(pki.cmp.build({ header: HDR }, SIG)) === "cmp/bad-input");
  check("21aa. build without opts -> cmp/bad-input (protection required)", await codeOf(pki.cmp.build(irMsg)) === "cmp/bad-input");
  // an rr carrying crlEntryDetails (a pre-encoded Extensions DER) + a random-salt PBMAC1 (no salt supplied).
  var crlExts = asn1.build.sequence([asn1.build.sequence([asn1.build.oid("2.5.29.21"), asn1.build.octetString(Buffer.from("0a0101", "hex"))])]);   // Extensions { reasonCode keyCompromise }
  check("21bb. rr with crlEntryDetails round-trips", parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: crlExts }] } }, SIG)).body.arm === "rr");
  // The pre-encoded crlEntryDetails (reasonCode keyCompromise) must survive every byte-source form. As
  // an ArrayBuffer or DataView it would otherwise fall through as a { reason }-less object and be
  // silently replaced by a generated unspecified(0) reasonCode -- a different revocation reason than the
  // caller encoded. Equal bodyBytes proves the Extensions survived unchanged.
  var ceBuf = parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: crlExts }] } }, SIG)).bodyBytes;
  var crlExtsAb = crlExts.buffer.slice(crlExts.byteOffset, crlExts.byteOffset + crlExts.byteLength);
  check("21bb2. crlEntryDetails as an ArrayBuffer preserves the caller's Extensions, not a generated unspecified(0)", (parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: crlExtsAb }] } }, SIG)).bodyBytes).equals(ceBuf));
  check("21bb3. crlEntryDetails as a DataView preserves the caller's Extensions", (parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: new DataView(crlExtsAb) }] } }, SIG)).bodyBytes).equals(ceBuf));
  // A crlEntryDetails.reason getter cannot make the encoded reason differ from the validated one: build()
  // deep-copies the caller's message at entry, so a getter is invoked exactly once and its LATER values
  // never reach the encoder. This getter returns keyCompromise on the first read and cessationOfOperation
  // on every read after; the built message must still encode keyCompromise, matching a plain { reason }.
  var refReasonBody = parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: { reason: "keyCompromise" } }] } }, SIG)).bodyBytes;
  var reasonReads = 0, reasonSpec = {};
  Object.defineProperty(reasonSpec, "reason", { enumerable: true, get: function () { reasonReads += 1; return reasonReads === 1 ? "keyCompromise" : "cessationOfOperation"; } });
  var getterReasonBody = parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: reasonSpec }] } }, SIG)).bodyBytes;
  check("21bb5. a crlEntryDetails.reason getter's later values never reach the encoder (entry deep-copy)", getterReasonBody.equals(refReasonBody) && reasonReads === 1);
  // crlEntryDetails is { reason } | pre-encoded Extensions DER. A value outside that union that is neither a
  // byte source nor a plain record -- an empty array, or an exotic like a Date -- must be refused, not read
  // as a keyless record: the fallback would find no `reason` and emit a generated unspecified(0) reasonCode,
  // turning a malformed input into a real revocation request. An empty PLAIN record stays valid (unspecified).
  check("21bb7. an array crlEntryDetails is refused, not defaulted to unspecified(0)", await codeOf(pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: [] }] } }, SIG)) === "cmp/bad-rev-req");
  check("21bb8. a non-record (Date) crlEntryDetails is refused", await codeOf(pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: new Date() }] } }, SIG)) === "cmp/bad-rev-req");
  check("21bb9. an empty plain-record crlEntryDetails stays valid (unspecified(0))", parse(await pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: { issuer: "CA", serialNumber: 42n }, crlEntryDetails: {} }] } }, SIG)).body.arm === "rr");
  // buildCrlStatusList composes a crlUpdate genm body straight from the caller's request: pki.cmp.session
  // hands it the request with no entry deep-copy, so the issuer it puts on the wire and the issuer it binds
  // the response to (the returned issuerName) must come from ONE read of the caller's field. An issuer whose
  // attributes are accessors must be encoded once: re-encoding it for the wire could ship a CRLSource naming
  // one CA while the answer is held to another, so a CRL from the bound CA could satisfy a request the wire
  // named a different CA for. This RDN's commonName reads "CA-A" first and "CA-B" after; the on-wire source
  // must carry the same encoded Name as issuerName (CA-A), and the field must be read exactly once.
  var issuerReads = 0, getterRdn = {};
  Object.defineProperty(getterRdn, "commonName", { enumerable: true, get: function () { issuerReads += 1; return issuerReads === 1 ? "CA-A" : "CA-B"; } });
  var crlStatus = cmpBuild.buildCrlStatusList({ issuer: [getterRdn] });
  check("21bb6. a crlUpdate issuer getter's later value never reaches the wire (on-wire source == bound issuerName)", crlStatus.der.includes(crlStatus.issuerName) && issuerReads === 1);
  check("21cc. PBMAC1 with a random (unsupplied) salt round-trips", parse(await pki.cmp.build(macMsg, { mac: { secret: "pw", iterationCount: 1000 } })).header.protectionAlg.name === "pbmac1");
  // opts.mac.prf defaults only when absent. A supplied falsy value ("", false, 0) is not a PRF name and must
  // be refused, not silently encoded as HMAC-SHA-256: `m.prf || "SHA-256"` would have defaulted it. An
  // explicitly named PRF still round-trips.
  check("21cc2. an empty-string opts.mac.prf is refused, not defaulted to SHA-256", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "pw", prf: "", iterationCount: 1000 } })) === "cmp/bad-input");
  check("21cc3. a false opts.mac.prf is refused", await codeOf(pki.cmp.build(macMsg, { mac: { secret: "pw", prf: false, iterationCount: 1000 } })) === "cmp/bad-input");
  check("21cc4. an explicit SHA-384 opts.mac.prf round-trips", parse(await pki.cmp.build(macMsg, { mac: { secret: "pw", prf: "SHA-384", iterationCount: 1000 } })).header.protectionAlg.name === "pbmac1");

  // ---- CA / responder-side arms (RFC 9810 sec. 5.3) ----
  var CERT = s.cert;
  // 23. the response arm EXPLICIT identifier octets (ip 0xA1, cp 0xA3, kup 0xA8, ccp 0xAE, krp 0xAA, rp 0xAC,
  //     genp 0xB6, error 0xB7, pollRep 0xBA, pkiconf 0xB3) -- the CertOrEncCert [0] is the v0.3.3 EXPLICIT trap.
  var grantResp = { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: { certificate: CERT } }] };
  check("23a. ip body arm octet is 0xA1 ([1] CertRepMessage)", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { ip: grantResp } }, SIG)) === 0xa1);
  check("23b. cp body arm octet is 0xA3 ([3])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { cp: grantResp } }, SIG)) === 0xa3);
  check("23c. kup body arm octet is 0xA8 ([8])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { kup: grantResp } }, SIG)) === 0xa8);
  check("23d. ccp body arm octet is 0xAE ([14])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { ccp: grantResp } }, SIG)) === 0xae);
  check("23e. krp body arm octet is 0xAA ([10])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { krp: { status: { status: 0 }, newSigCert: CERT } } }, SIG)) === 0xaa);
  check("23f. rp body arm octet is 0xAC ([12])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { rp: { status: [{ status: 0 }] } } }, SIG)) === 0xac);
  check("23g. genp body arm octet is 0xB6 ([22])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { genp: [{ infoType: "caCerts" }] } }, SIG)) === 0xb6);
  check("23h. error body arm octet is 0xB7 ([23])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { error: { pKIStatusInfo: { status: 2 } } } }, SIG)) === 0xb7);
  check("23i. pollRep body arm octet is 0xBA ([26])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { pollRep: [{ certReqId: 0, checkAfter: 60 }] } }, SIG)) === 0xba);
  check("23j. pkiconf body arm octet is 0xB3 ([19])", bodyTagOctet(await pki.cmp.build({ header: HDR, body: { pkiconf: null } }, SIG)) === 0xb3);

  // 24. content round-trips through the parser.
  var mIp = parse(await pki.cmp.build({ header: HDR, body: { ip: { caPubs: [CERT], response: [{ certReqId: 0, status: { status: 0, statusString: ["ok"] }, certifiedKeyPair: { certificate: CERT }, rspInfo: Buffer.from([1, 2]) }] } } }, SIG));
  check("24a. ip CertRepMessage round-trips (caPubs + a granting CertResponse + certificate)", mIp.body.arm === "ip" && !!mIp.body.decoded);
  check("24b. rp RevRepContent round-trips (status + revCerts CertId)", parse(await pki.cmp.build({ header: HDR, body: { rp: { status: [{ status: 0 }], revCerts: [{ issuer: { directoryName: "CA" }, serialNumber: 42n }] } } }, SIG)).body.arm === "rp");
  check("24c. error ErrorMsgContent round-trips (status + errorCode + errorDetails + failInfo)", parse(await pki.cmp.build({ header: HDR, body: { error: { pKIStatusInfo: { status: 2, failInfo: ["badRequest"] }, errorCode: 7, errorDetails: ["denied"] } } }, SIG)).body.arm === "error");
  check("24d. pollRep round-trips (certReqId + checkAfter + reason)", parse(await pki.cmp.build({ header: HDR, body: { pollRep: [{ certReqId: 0, checkAfter: 120, reason: ["still working"] }] } }, SIG)).body.arm === "pollRep");
  check("24e. krp KeyRecRepContent round-trips (status + caCerts + keyPairHist)", parse(await pki.cmp.build({ header: HDR, body: { krp: { status: { status: 0 }, caCerts: [CERT], keyPairHist: [{ certificate: CERT }] } } }, SIG)).body.arm === "krp");
  check("24f. pkiconf accepts true (PKIConfirmContent NULL)", parse(await pki.cmp.build({ header: HDR, body: { pkiconf: true } }, SIG)).body.arm === "pkiconf");
  // encryptedCert [1] CHOICE + privateKey [0] + publicationInfo [1]. A deprecated EncryptedValue privateKey
  // (a universal SEQUENCE) stays cmp2000(2) -- only the EnvelopedData [0] form bumps pvno to cmp2021(3).
  var encVal = asn1.build.sequence([asn1.build.integer(1n), asn1.build.octetString(Buffer.from([2, 3]))]);   // a minimal EncryptedValue-shaped SEQUENCE
  check("24g. certifiedKeyPair encryptedCert + EncryptedValue privateKey + publicationInfo stays pvno 2", parse(await pki.cmp.build({ header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: { encryptedCert: encVal, privateKey: encVal, publicationInfo: asn1.build.sequence([asn1.build.integer(0n)]) } }] } } }, SIG)).header.pvno === 2);
  // Every caller-supplied DER value the builder emits as given is held to the write rule: a GeneralString
  // (tag 27) holding an escape sequence, whose content the toolkit cannot prove canonical, is refused at any
  // depth, under the code of the structure that carries it. The CONTROL beside each shows the same route
  // still accepts a checked type.
  var genStr = Buffer.from([0x1b, 0x01, 0x1b]);
  function ipWith(ckp) { return { header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: ckp }] } } }; }
  check("24g2. a genm infoValue carrying a GeneralString -> cmp/bad-info-value",
    await codeOf(pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts", infoValue: genStr }] } }, SIG)) === "cmp/bad-info-value" &&
    await codeOf(pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts", infoValue: asn1.build.sequence([genStr]) }] } }, SIG)) === "cmp/bad-info-value" &&
    await codeOf(pki.cmp.build({ header: Object.assign({ generalInfo: [{ infoType: "caCerts", infoValue: genStr }] }, HDR), body: irMsg.body }, SIG)) === "cmp/bad-info-value");
  check("24g3. CONTROL a genm infoValue of checked types still builds",
    await codeOf(pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts", infoValue: asn1.build.sequence([asn1.build.utf8("A")]) }] } }, SIG)) === null &&
    await codeOf(pki.cmp.build({ header: HDR, body: { genm: [{ infoType: "caCerts", infoValue: asn1.build.sequence([Buffer.from([0x1b, 0x01, 0x41])]) }] } }, SIG)) === null);
  check("24g4. publicationInfo / encryptedCert / privateKey carrying a GeneralString -> cmp/bad-cert-response",
    await codeOf(pki.cmp.build(ipWith({ certificate: CERT, publicationInfo: asn1.build.sequence([asn1.build.integer(0n), genStr]) }), SIG)) === "cmp/bad-cert-response" &&
    await codeOf(pki.cmp.build(ipWith({ encryptedCert: asn1.build.sequence([asn1.build.integer(1n), genStr]) }), SIG)) === "cmp/bad-cert-response" &&
    await codeOf(pki.cmp.build(ipWith({ encryptedCert: encVal, privateKey: asn1.build.sequence([asn1.build.integer(1n), genStr]) }), SIG)) === "cmp/bad-cert-response");
  // signingAlg [2] IMPLICIT AlgorithmIdentifier, inserted between serialNumber [1] and issuer [3], with a
  // GeneralString as its parameters.
  var tplKids = asn1.decode(pki.crmf.buildCertTemplate({ issuer: "CA", serialNumber: 42n })).children;
  var tplGs = asn1.build.sequence([asn1.build.raw(tplKids[0].bytes),
    asn1.build.contextConstructed(2, Buffer.concat([asn1.build.oid(pki.oid.byName("ecdsaWithSHA256")), genStr])),
    asn1.build.raw(tplKids[1].bytes)]);
  check("24g5. a pre-encoded rr certDetails carrying a GeneralString -> cmp/bad-rev-req",
    await codeOf(pki.cmp.build({ header: HDR, body: { rr: [{ certDetails: tplGs }] } }, SIG)) === "cmp/bad-rev-req");
  // an EnvelopedData [0] encryptedCert / privateKey IS a cmp2021 feature (pvno bump); the tag check mirrors the
  // EncryptedValue case above. Driving it end-to-end needs a parser-accepted EnvelopedData; the bump condition
  // (a context [0] top tag) is the identical detection on both the privateKey and encryptedCert CHOICE members.
  var minimalCrl = asn1.build.sequence([
    asn1.build.sequence([asn1.build.sequence([asn1.build.oid("1.2.840.10045.4.3.2")]), asn1.build.sequence([asn1.build.set([asn1.build.sequence([asn1.build.oid("2.5.4.3"), asn1.build.utf8("CA")])])]), asn1.build.utcTime(new Date("2026-01-01T00:00:00Z"))]),
    asn1.build.sequence([asn1.build.oid("1.2.840.10045.4.3.2")]), asn1.build.bitString(Buffer.from([0]), 0),
  ]);
  check("24h. rp with a valid crls entry round-trips", parse(await pki.cmp.build({ header: HDR, body: { rp: { status: [{ status: 0 }], crls: [minimalCrl] } } }, SIG)).body.arm === "rp");

  // 25. CertResponse fail-closed gates (RFC 9810 sec. 5.3.4) + fail-closed misuse.
  check("25a. certifiedKeyPair under a rejection status -> cmp/bad-cert-response", await codeOf(pki.cmp.build({ header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 2 }, certifiedKeyPair: { certificate: CERT } }] } } }, SIG)) === "cmp/bad-cert-response");
  check("25b. certifiedKeyPair together with a failInfo -> cmp/bad-cert-response", await codeOf(pki.cmp.build({ header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 0, failInfo: ["badPOP"] }, certifiedKeyPair: { certificate: CERT } }] } } }, SIG)) === "cmp/bad-cert-response");
  check("25c. a garbage certOrEncCert certificate -> cmp/bad-cert-response", await codeOf(pki.cmp.build({ header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: { certificate: Buffer.from([0x30, 0x00]) } }] } } }, SIG)) === "cmp/bad-cert-response");
  check("25c2. both certificate AND encryptedCert (the CHOICE) -> cmp/bad-cert-response", await codeOf(pki.cmp.build({ header: HDR, body: { ip: { response: [{ certReqId: 0, status: { status: 0 }, certifiedKeyPair: { certificate: CERT, encryptedCert: asn1.build.sequence([asn1.build.integer(1n)]) } }] } } }, SIG)) === "cmp/bad-cert-response");
  check("25d. a ccp with more than one CertResponse builds (CertRepMessage is 1..MAX; App. D.6 single is optional)", parse(await pki.cmp.build({ header: HDR, body: { ccp: { response: [{ certReqId: 0, status: { status: 0 } }, { certReqId: 1, status: { status: 0 } }] } } }, SIG)).body.decoded.response.length === 2);
  check("25e. an rp with an empty status array -> cmp/bad-rev-rep", await codeOf(pki.cmp.build({ header: HDR, body: { rp: { status: [] } } }, SIG)) === "cmp/bad-rev-rep");
  check("25e2. a garbage rp crls entry -> cmp/bad-rev-rep (each must be a valid CRL)", await codeOf(pki.cmp.build({ header: HDR, body: { rp: { status: [{ status: 0 }], crls: [asn1.build.sequence([asn1.build.integer(1n)])] } } }, SIG)) === "cmp/bad-rev-rep");
  check("25f. a negative pollRep checkAfter -> cmp/bad-poll-rep", await codeOf(pki.cmp.build({ header: HDR, body: { pollRep: [{ certReqId: 0, checkAfter: -1 }] } }, SIG)) === "cmp/bad-poll-rep");
  check("25g. an error without pKIStatusInfo -> cmp/bad-error", await codeOf(pki.cmp.build({ header: HDR, body: { error: {} } }, SIG)) === "cmp/bad-error");
  check("25g2. an out-of-range PKIStatus (7) -> cmp/bad-error", await codeOf(pki.cmp.build({ header: HDR, body: { error: { pKIStatusInfo: { status: 7 } } } }, SIG)) === "cmp/bad-error");
  check("25g3. an over-uint31 pollRep checkAfter -> cmp/bad-poll-rep", await codeOf(pki.cmp.build({ header: HDR, body: { pollRep: [{ certReqId: 0, checkAfter: 0x80000000 }] } }, SIG)) === "cmp/bad-poll-rep");
  check("25h. a certificate [0] EXPLICIT wrapper (the CHOICE tag) is 0xA0", (function () { var kp = asn1.decode(asn1.decode(mIp.bodyBytes).children[0].children[1].children[0].children[2].bytes); return kp.children[0].bytes[0] === 0xa0; })());

  // ---- every body arm rejects a malformed spec with its OWN code ----
  // These are config-time shapes, so the operator's diagnosis depends on the arm that faulted: a
  // shared or degraded code would send them to the wrong half of a message they are assembling.
  // Each case is asserted on the EXACT code, so a later refactor that collapses these onto one
  // generic cmp/bad-input is caught rather than silently accepted.
  var BAD_BODIES = [
    ["pollReq that is not an array", { pollReq: "x" }, "cmp/bad-poll-req"],
    ["a pollReq entry that is not an object", { pollReq: ["x"] }, "cmp/bad-poll-req"],
    ["a RevDetails that is not an object", { rr: ["x"] }, "cmp/bad-rev-req"],
    ["an ip arm that is not an object", { ip: "x" }, "cmp/bad-cert-rep"],
    ["an ip.response that is not an array", { ip: { response: "x" } }, "cmp/bad-cert-rep"],
    ["an ip.caPubs that is present but empty", { ip: { response: [], caPubs: [] } }, "cmp/bad-cert-rep"],
    ["a CertStatus that is not an object", { certConf: ["x"] }, "cmp/bad-cert-status"],
    ["a genm that is not an array", { genm: "x" }, "cmp/bad-info-type-and-value"],
  ];
  for (var bi = 0; bi < BAD_BODIES.length; bi++) {
    var bc = BAD_BODIES[bi];
    check("26" + String.fromCharCode(97 + bi) + ". " + bc[0] + " -> " + bc[2],
      (await codeOf(pki.cmp.build({ header: HDR, body: bc[1] }, SIG))) === bc[2]);
  }

  // ---- the KEM key's kind comes from its key material ----
  // A KEM-protected message needs the decapsulation (private) key. The kind is read from the key the
  // CryptoKey holds, never from a `type` getter the caller's object carries: a private key answering
  // "public" still protects the message, and a public key answering "private" is refused by name.
  var kwc = pki.webcrypto.subtle;
  var kemPair = await kwc.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  var kemEnc = await kwc.encapsulateBits({ name: "ML-KEM-768" }, kemPair.publicKey);
  var kemCt = Buffer.from(kemEnc.ciphertext);
  Object.defineProperty(kemPair.privateKey, "type", { get: function () { return "public"; } });
  var kemOkCode = await codeOf(pki.cmp.build(irMsg, { kem: { key: kemPair.privateKey, ciphertext: kemCt, kemAlgorithm: "id-ml-kem-768" } }));
  check("27a. a private KEM CryptoKey whose own type getter answers 'public' still protects the message (" + kemOkCode + ")",
    kemOkCode === null || kemOkCode === "NO-THROW");
  var kemPair2 = await kwc.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  Object.defineProperty(kemPair2.publicKey, "type", { get: function () { return "private"; } });
  var kemPubMsg = "";
  try { await pki.cmp.build(irMsg, { kem: { key: kemPair2.publicKey, ciphertext: kemCt, kemAlgorithm: "id-ml-kem-768" } }); }
  catch (e) { kemPubMsg = e.code + ": " + e.message; }
  check("27b. a public KEM CryptoKey whose own type getter answers 'private' is refused as public (" + kemPubMsg + ")",
    kemPubMsg.indexOf("cmp/bad-input") === 0 && kemPubMsg.indexOf("\"public\"") > 0);

  // ---- orchestrator dispatch ----
  check("22. pki.schema.parse detect-routes the built DER to cmp", pki.schema.parse(irDer).body.arm === "ir");

  // ---- every caller list is counted before it is walked ----
  // A `map` or `forEach` over a sparse array of length 2^32-1 visits four billion indices; each list a
  // message body, header or option carries is refused on its count with cmp/bad-input, by the copy
  // `pki.cmp.build` takes of its arguments before any entry is read.
  var H = helpers.hugeSparseList;
  function buildBody(body) { return function () { return pki.cmp.build({ header: HDR, body: body }, SIG); }; }
  var listCases = [
    ["certConf", buildBody({ certConf: H() }), "cmp/bad-cert-status"],
    ["pollReq", buildBody({ pollReq: H() }), "cmp/bad-poll-req"],
    ["genm", buildBody({ genm: H() }), "cmp/bad-info-type-and-value"],
    ["rr", buildBody({ rr: H() }), "cmp/bad-rev-req"],
    ["rp.status", buildBody({ rp: { status: H() } }), "cmp/bad-rev-rep"],
    ["rp.revCerts", buildBody({ rp: { status: [{ status: 0 }], revCerts: H() } }), "cmp/bad-rev-rep"],
    ["rp.crls", buildBody({ rp: { status: [{ status: 0 }], crls: H() } }), "cmp/bad-rev-rep"],
    ["pollRep", buildBody({ pollRep: H() }), "cmp/bad-poll-rep"],
    ["ip.response", buildBody({ ip: { response: H() } }), "cmp/bad-cert-rep"],
    ["ip.caPubs", buildBody({ ip: { caPubs: H(), response: [] } }), "cmp/bad-cert-rep"],
    ["krp.caCerts", buildBody({ krp: { status: { status: 0 }, caCerts: H() } }), "cmp/bad-key-rec-rep"],
    ["krp.keyPairHist", buildBody({ krp: { status: { status: 0 }, keyPairHist: H() } }), "cmp/bad-key-rec-rep"],
    ["error statusInfo failInfo", buildBody({ error: { pKIStatusInfo: { status: 2, failInfo: H() } } }), "cmp/bad-error"],
    ["error errorDetails", buildBody({ error: { pKIStatusInfo: { status: 2 }, errorDetails: H() } }), "cmp/bad-error"],
    ["header.freeText", function () { return pki.cmp.build({ header: Object.assign({}, HDR, { freeText: H() }), body: { pkiconf: null } }, SIG); }, "cmp/bad-freetext"],
    ["header.generalInfo", function () { return pki.cmp.build({ header: Object.assign({}, HDR, { generalInfo: H() }), body: { pkiconf: null } }, SIG); }, "cmp/bad-general-info"],
    ["opts.extraCerts", function () { return pki.cmp.build({ header: HDR, body: { pkiconf: null } }, { key: s.key, cert: s.cert, extraCerts: H() }); }, "cmp/bad-extra-certs"],
    ["a crlUpdate dpn fullName", function () { return cmpBuild.buildCrlStatusList({ issuer: [{ commonName: "CA" }], dpn: { fullName: H() } }); }, "cmp/bad-input"],
  ];
  for (var lci = 0; lci < listCases.length; lci++) {
    await helpers.checkRefusedOnCount("LC" + (lci + 1) + ". pki.cmp.build " + listCases[lci][0], listCases[lci][1], "cmp/bad-input");
  }

  console.log("CHECKS " + helpers.getChecks());
}

run().then(function () { }, function (e) { console.error(helpers.formatErr ? helpers.formatErr(e) : e); process.exit(1); });
