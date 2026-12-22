// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.path.validate (RFC 5280 §6 certification-path validation).
 * RED conformance vectors written BEFORE the implementation: every vector
 * drives the public pki.path surface with REAL signed certificates (issuer
 * keys generated per algorithm, signatures produced by pki.webcrypto), so
 * the signature-chaining checks genuinely verify or genuinely fail.
 *
 * Vector numbering follows the build plan's RED list (V1..V46): accept
 * paths, each canonical §6.1 rejection, the notorious off-by-one and
 * self-issued rules, the CVE-anchored guards (2021-3450 CA gate, 2022-21449
 * zero ECDSA, 2023-0464 policy-tree cap, 2023-0465 bad policy OID,
 * 2009-2408 NUL-in-DN, 2015-9235 algorithm confusion), and the §6.3 CRL
 * checker contract.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var nodeCrypto = require("node:crypto");

var b = pki.asn1.build;
var subtle = pki.webcrypto.subtle;

async function codeOf(promise) {
  try { await promise; return "NO-THROW"; }
  catch (e) { return e.code || e.name; }
}

// ---------------------------------------------------------------------------
// Signature plumbing — per-algorithm key material, generated once.
// Ed25519 is the workhorse chain algorithm (deterministic, no hash params,
// no encoding conversion); RSA / ECDSA-P256 / ML-DSA-65 get dedicated
// vectors (V1/V3/V4) so every verify path in the bridge is exercised.
// ---------------------------------------------------------------------------

var ALG = {
  ed25519: {
    gen: { name: "Ed25519" }, sign: { name: "Ed25519" },
    sigOid: "1.3.101.112", sigParams: "omit",
  },
  rsa: {
    gen: { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSASSA-PKCS1-v1_5" },
    sigOid: "1.2.840.113549.1.1.11", sigParams: "null",
  },
  p256: {
    gen: { name: "ECDSA", namedCurve: "P-256" }, sign: { name: "ECDSA", hash: "SHA-256" },
    sigOid: "1.2.840.10045.4.3.2", sigParams: "omit", p1363: 32,
  },
  // A 1024-bit RSA key: a real, verifiable signature under a modulus below the
  // strength floor, so the refusal has to come from the floor and not from a
  // broken signature.
  rsaweak: {
    gen: { name: "RSASSA-PKCS1-v1_5", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSASSA-PKCS1-v1_5" },
    sigOid: "1.2.840.113549.1.1.11", sigParams: "null",
  },
  mldsa65: {
    gen: { name: "ML-DSA-65" }, sign: { name: "ML-DSA-65" },
    sigOid: "2.16.840.1.101.3.4.3.18", sigParams: "omit",
  },
  // SLH-DSA-SHA2-128F — the fast-signing set keeps the verify-path test quick.
  slhdsa: {
    gen: { name: "SLH-DSA-SHA2-128F" }, sign: { name: "SLH-DSA-SHA2-128F" },
    sigOid: "2.16.840.1.101.3.4.3.21", sigParams: "omit",
  },
  rsapss: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss",
  },
  // A real RSA-PSS key that DECLARES an unsupported hash OID in its PSS params
  // (the signature is genuine SHA-256; resolution must reject on the bad hash).
  pssbad: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-badhash",
  },
  // PSS params declaring a MGF1 hash (SHA-384) that mismatches the signature
  // hash (SHA-256) — WebCrypto cannot honor it, so resolution must reject.
  pssbadmgf: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-badmgf",
  },
  // PSS AlgorithmIdentifier whose parameters field is a DER NULL (not a
  // RSASSA-PSS-params SEQUENCE) — must fail closed, not default to SHA-1.
  pssnull: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "null",
  },
  // PSS params SEQUENCE carrying a malformed primitive [0] hashAlgorithm field.
  pssprim: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-primfield",
  },
  // PSS params declaring a NEGATIVE saltLength (-1) — the OpenSSL shim would
  // read it as a salt-length constant; must be rejected.
  pssnegsalt: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-negsalt",
  },
  // PSS params declaring an OVERSIZED saltLength (past the safe-integer
  // range) — the value must stay exact through conversion; a length that
  // would round is not verifiable material.
  pssbigsalt: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-bigsalt",
  },
  // PSS declaring SHA-1 (explicitly rejected — SHAttered) hash + mgf1SHA1.
  psssha1: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-sha1",
  },
  // PSS with an explicit SHA-256 hash but NO maskGenAlgorithm (defaults to
  // mgf1SHA1, which mismatches -> must be rejected).
  pssnomgf: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-nomgf",
  },
  // PSS params carrying an unexpected [4] field -> structural fault, rejected.
  pssextra: {
    gen: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-extrafield",
  },
};
var OID_SHA1 = "1.3.14.3.2.26";

// Aliases: distinct keypairs of the same algorithm (KEYS is keyed by the
// alias), so an intermediate / rollover / leaf each get their own key.
ALG.ed25519i = ALG.ed25519;
ALG.ed25519j = ALG.ed25519;
ALG.ed25519leaf = ALG.ed25519;
ALG.p256i = ALG.p256;

// Rebuild an EC SubjectPublicKeyInfo with its namedCurve parameters removed
// (a key that inherits its curve from the issuer), and extract those params.
function stripEcParams(spkiBuf) {
  var n = pki.asn1.decode(spkiBuf);
  return b.sequence([b.sequence([b.raw(n.children[0].children[0].bytes)]), b.raw(n.children[1].bytes)]);
}
function ecCurveParams(spkiBuf) {
  return pki.asn1.decode(spkiBuf).children[0].children[1].bytes;
}

var KEYS = {}; // algKey -> { privateKey, publicKey, spki: Buffer }

async function ensureKeys(algKey) {
  if (KEYS[algKey]) return KEYS[algKey];
  var a = ALG[algKey];
  var kp = await subtle.generateKey(a.gen, true, ["sign", "verify"]);
  var spki = Buffer.from(await subtle.exportKey("spki", kp.publicKey));
  KEYS[algKey] = { privateKey: kp.privateKey, publicKey: kp.publicKey, spki: spki, alg: a };
  return KEYS[algKey];
}

// P1363 (fixed-width r||s) -> DER SEQUENCE { r INTEGER, s INTEGER } — the
// on-wire form an X.509 ECDSA signatureValue carries. The INVERSE of the
// validator's verify-bridge shim, needed fixture-side to author real certs.
function p1363ToDer(sig, width) {
  var r = BigInt("0x" + Buffer.from(sig.slice(0, width)).toString("hex"));
  var s = BigInt("0x" + Buffer.from(sig.slice(width)).toString("hex"));
  return b.sequence([b.integer(r), b.integer(s)]);
}

// ---------------------------------------------------------------------------
// DER fixture builders (canonical shapes, mirroring the schema-x509 suite)
// ---------------------------------------------------------------------------

var OID_SHA256 = "2.16.840.1.101.3.4.2.1", OID_SHA384 = "2.16.840.1.101.3.4.2.2", OID_MGF1 = "1.2.840.113549.1.1.8";
function algIdDer(a) {
  var children = [b.oid(a.sigOid)];
  if (a.sigParams === "null") children.push(b.nullValue());
  else if (a.sigParams === "pss-primfield") {
    // a malformed primitive [0] where an EXPLICIT constructed field is required
    children.push(b.sequence([b.contextPrimitive(0, Buffer.from([0x01]))]));
  }
  else if (a.sigParams === "pss-bigsalt") {
    var shaBig = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, shaBig),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), shaBig])),
      b.explicit(2, b.integer(1n << 60n)),   // saltLength past the safe-integer range
    ]));
  }
  else if (a.sigParams === "pss-negsalt") {
    var sha = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, sha),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), sha])),
      b.explicit(2, b.integer(-1n)),   // negative saltLength
    ]));
  }
  else if (a.sigParams === "pss-sha1") {
    var sha1 = b.sequence([b.oid(OID_SHA1), b.nullValue()]);
    children.push(b.sequence([b.explicit(0, sha1), b.explicit(1, b.sequence([b.oid(OID_MGF1), sha1]))]));
  }
  else if (a.sigParams === "pss-nomgf") {
    children.push(b.sequence([b.explicit(0, b.sequence([b.oid(OID_SHA256), b.nullValue()]))]));   // hash only, no MGF
  }
  else if (a.sigParams === "pss-bare-hash") {
    // MALFORMED: hashAlgorithm [0] EXPLICIT wraps a bare OID, not an
    // AlgorithmIdentifier SEQUENCE { algorithm, parameters }. A lenient reader
    // that falls back to the OID accepts it as SHA-256 (forgery surface).
    var mgfHb = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, b.oid(OID_SHA256)),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), mgfHb])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-bare-mgfhash") {
    // MALFORMED: the MGF1 hash parameter is a bare OID, not an AlgorithmIdentifier.
    var hAlg = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, hAlg),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), b.oid(OID_SHA256)])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-hash-extra") {
    // MALFORMED: hashAlgorithm SEQUENCE carries a spurious third element beyond
    // { OID, parameters } — an AlgorithmIdentifier has at most two.
    var mgfHx = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, b.sequence([b.oid(OID_SHA256), b.nullValue(), b.integer(1n)])),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), mgfHx])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-hash-badparams") {
    // MALFORMED: hashAlgorithm parameters is a SEQUENCE, not the required NULL.
    var mgfHb2 = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, b.sequence([b.oid(OID_SHA256), b.sequence([])])),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), mgfHb2])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-hash-nullparams-nonempty") {
    // MALFORMED: hashAlgorithm parameters is a NULL with NON-EMPTY content (05 01 00)
    // — the right tag but not a well-formed empty NULL (X.690 8.8.2). A tag-only
    // check accepts it; the NULL's emptiness must be validated.
    var mgfHne = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, b.sequence([b.oid(OID_SHA256), Buffer.from([0x05, 0x01, 0x00])])),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), mgfHne])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-multichild-salt") {
    // MALFORMED: the EXPLICIT [2] saltLength wrapper carries TWO values; an
    // EXPLICIT wrapper holds exactly one, and reading children[0] would ignore
    // the rest, accepting non-DER PSS parameters.
    var hMs = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, hMs),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), hMs])),
      b.explicit(2, Buffer.concat([b.integer(32n), b.integer(1n)])),
    ]));
  }
  else if (a.sigParams === "pss-multichild-mgf") {
    // MALFORMED: the EXPLICIT [1] maskGenAlgorithm wrapper carries TWO values.
    var hMm = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    var mgfSeq = b.sequence([b.oid(OID_MGF1), hMm]);
    children.push(b.sequence([
      b.explicit(0, hMm),
      b.explicit(1, Buffer.concat([mgfSeq, mgfSeq])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-mgfhash-extra") {
    // MALFORMED: the MGF1 inner hash AlgorithmIdentifier has a spurious third element.
    var hAlg2 = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, hAlg2),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), b.sequence([b.oid(OID_SHA256), b.nullValue(), b.integer(1n)])])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  else if (a.sigParams === "pss-extrafield") {
    var shaX = b.sequence([b.oid(OID_SHA256), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, shaX),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), shaX])),
      b.explicit(4, b.integer(1n)),   // unexpected [4] field
    ]));
  }
  else if (a.sigParams === "pss" || a.sigParams === "pss-badhash" || a.sigParams === "pss-badmgf") {
    // RSASSA-PSS-params { hashAlgorithm [0], maskGenAlgorithm [1], saltLength [2] } (RFC 4055 §3.1, EXPLICIT tags).
    var hashOid = a.sigParams === "pss-badhash" ? "1.3.6.1.4.1.99999.7" : OID_SHA256;
    var mgfHashOid = a.sigParams === "pss-badmgf" ? OID_SHA384 : OID_SHA256;
    var hashAlg = b.sequence([b.oid(hashOid), b.nullValue()]);
    var mgfHash = b.sequence([b.oid(mgfHashOid), b.nullValue()]);
    children.push(b.sequence([
      b.explicit(0, hashAlg),
      b.explicit(1, b.sequence([b.oid(OID_MGF1), mgfHash])),
      b.explicit(2, b.integer(32n)),
    ]));
  }
  return b.sequence(children);
}

function atv(typeOid, value) { return b.sequence([b.oid(typeOid), b.utf8(value)]); }

// A Name from either a CN string or an array of pre-built RDN SETs.
function nameDer(spec) {
  if (typeof spec === "string") return b.sequence([b.set([atv("2.5.4.3", spec)])]);
  return b.sequence(spec);
}

function validityDer(notBefore, notAfter) {
  return b.sequence([b.utcTime(notBefore), b.utcTime(notAfter)]);
}

// Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue
// OCTET STRING } — critical FALSE is OMITTED (DER DEFAULT rule).
function ext(oidStr, critical, valueDer) {
  var children = [b.oid(oidStr)];
  if (critical) children.push(b.boolean(true));
  children.push(b.octetString(valueDer));
  return b.sequence(children);
}

// BasicConstraints value: SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen? }.
function bcVal(cA, pathLen) {
  var children = [];
  if (cA) children.push(b.boolean(true));
  if (pathLen !== undefined) children.push(b.integer(BigInt(pathLen)));
  return b.sequence(children);
}
function bcExt(cA, pathLen) { return ext("2.5.29.19", true, bcVal(cA, pathLen)); }

// KeyUsage value: BIT STRING of named bits (bit 0 = MSB). DER named-bit
// encoding trims trailing zero bits (minimal unused-bits form).
function kuVal(bitPositions) {
  var maxBit = Math.max.apply(null, bitPositions);
  var nBytes = (maxBit >> 3) + 1;
  var buf = Buffer.alloc(nBytes);
  bitPositions.forEach(function (p) { buf[p >> 3] |= (0x80 >> (p & 7)); });
  var unused = 7 - (maxBit & 7);
  return b.bitString(buf, unused);
}
function kuExt(bitPositions) { return ext("2.5.29.15", true, kuVal(bitPositions)); }
var KU_KEY_CERT_SIGN = 5, KU_CRL_SIGN = 6, KU_DIGITAL_SIGNATURE = 0;

// Composite ML-DSA SubjectPublicKeyInfo (draft-ietf-lamps-pq-composite-sigs sec.
// 4.1): AlgorithmIdentifier { compositeOID } with ABSENT parameters + the raw
// mldsaPK || tradPK as the subjectPublicKey BIT STRING. The key body is a
// fixed-length placeholder (ML-DSA-65 pk 1952 + ECDSA-P256 point 65); these
// vectors drive the composite keyUsage gate and the fail-closed composite verify
// seam, which run before any real key material is consumed.
var COMPOSITE_OID = pki.oid.byName("id-MLDSA65-ECDSA-P256-SHA512");
function compositeSpki() { return b.sequence([b.sequence([b.oid(COMPOSITE_OID)]), b.bitString(Buffer.alloc(1952 + 65), 0)]); }

// GeneralName arms used by the fixtures.
function gnDns(text) { return b.contextPrimitive(2, Buffer.from(text, "ascii")); }
function gnEmail(text) { return b.contextPrimitive(1, Buffer.from(text, "ascii")); }
function gnUri(text) { return b.contextPrimitive(6, Buffer.from(text, "ascii")); }
function gnIp(octets) { return b.contextPrimitive(7, Buffer.from(octets)); }
function gnDirectoryName(nDer) { return b.contextConstructed(4, nDer); }
// registeredID [8] IMPLICIT OBJECT IDENTIFIER — the context tag carries the raw OID content.
function gnRegisteredID(oidStr) { return b.contextPrimitive(8, pki.asn1.decode(b.oid(oidStr)).content); }
// x400Address [3] — a non-empty constructed form the validator does not decode.
function gnX400() { return b.contextConstructed(3, b.sequence([b.integer(1n)])); }

function sanExt(generalNames, critical) {
  return ext("2.5.29.17", critical === true, b.sequence(generalNames));
}

// NameConstraints value: SEQUENCE { permittedSubtrees [0]?, excludedSubtrees [1]? }
// of GeneralSubtree ::= SEQUENCE { base GeneralName } (minimum DEFAULT 0 omitted).
function subtree(baseGn) { return b.sequence([baseGn]); }
function ncVal(permitted, excluded) {
  var children = [];
  if (permitted) children.push(b.contextConstructed(0, Buffer.concat(permitted.map(subtree))));
  if (excluded) children.push(b.contextConstructed(1, Buffer.concat(excluded.map(subtree))));
  return b.sequence(children);
}
function ncExt(permitted, excluded) { return ext("2.5.29.30", true, ncVal(permitted, excluded)); }

// CertificatePolicies value: SEQUENCE OF PolicyInformation { policyIdentifier }.
function cpExt(policyOids) {
  return ext("2.5.29.32", false, b.sequence(policyOids.map(function (p) { return b.sequence([b.oid(p)]); })));
}
var ANY_POLICY = "2.5.29.32.0";

// PolicyMappings value: SEQUENCE OF SEQUENCE { issuerDomainPolicy, subjectDomainPolicy }.
function pmExt(pairs) {
  return ext("2.5.29.33", true, b.sequence(pairs.map(function (pr) {
    return b.sequence([b.oid(pr[0]), b.oid(pr[1])]);
  })));
}

// PolicyConstraints value: SEQUENCE { requireExplicitPolicy [0]?, inhibitPolicyMapping [1]? }
// — [n] IMPLICIT INTEGER (context-primitive, minimal content octets).
function intContent(n) {
  var hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  var buf = Buffer.from(hex, "hex");
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
  return buf;
}
function pcExt(opts) {
  var children = [];
  if (opts.requireExplicitPolicy !== undefined) children.push(b.contextPrimitive(0, intContent(opts.requireExplicitPolicy)));
  if (opts.inhibitPolicyMapping !== undefined) children.push(b.contextPrimitive(1, intContent(opts.inhibitPolicyMapping)));
  return ext("2.5.29.36", true, b.sequence(children));
}

function iapExt(n) { return ext("2.5.29.54", true, b.integer(BigInt(n))); }

// ---------------------------------------------------------------------------
// mkCert — a REAL signed certificate. The issuer's private key signs the
// exact tbs DER, so chain verification genuinely runs.
// ---------------------------------------------------------------------------

var SERIAL = 1n;

async function mkCert(o) {
  var signer = await ensureKeys(o.signWith || "ed25519");
  var subjectKeys = o.subjectKeys ? await ensureKeys(o.subjectKeys) : signer;
  var spkiDer = o.spki || subjectKeys.spki;
  var a = signer.alg;

  var tbsChildren = [
    b.explicit(0, b.integer(BigInt(o.version !== undefined ? o.version : 2))),
    b.integer(o.serial !== undefined ? o.serial : (SERIAL += 1n)),
    o.sigAlgOverride || algIdDer(a),   // tbs signatureAlgorithm (must equal the outer, §4.1.1.2)
    nameDer(o.issuer),
    validityDer(o.notBefore || new Date("2026-01-01T00:00:00Z"), o.notAfter || new Date("2030-01-01T00:00:00Z")),
    nameDer(o.subject),
    b.raw(spkiDer),
  ];
  if (o.extensions && o.extensions.length) {
    tbsChildren.push(b.explicit(3, b.sequence(o.extensions)));
  }
  var tbs = o.mutateTbs ? o.mutateTbs(b.sequence(tbsChildren)) : b.sequence(tbsChildren);

  var sig = Buffer.from(await subtle.sign(a.sign, signer.privateKey, tbs));
  if (a.p1363) sig = p1363ToDer(sig, a.p1363);
  if (o.mutateSig) sig = o.mutateSig(sig);

  // o.sigAlgOverride replaces the signatureAlgorithm (both tbs + outer, to test
  // parameter-shape mismatches).
  var outerAlg = o.sigAlgOverride || algIdDer(a);
  return b.sequence([tbs, outerAlg, b.bitString(sig, 0)]);
}

// Anchor tuple from generated key material (§6.1.1(d-g)).
async function mkAnchor(algKey, name) {
  var k = await ensureKeys(algKey || "ed25519");
  return {
    name: pki.schema.x509.parse(await mkCert({ subject: name || "Anchor", issuer: name || "Anchor", signWith: algKey || "ed25519" })).subject,
    publicKey: k.spki,
    // The anchor `algorithm` is the KEY algorithm the SPKI self-describes (RFC 5280 sec. 6.1.4
    // workingPublicKeyAlgorithm), NOT the signature OID -- for EC the two differ (ecPublicKey vs
    // ecdsaWithSHA256). Derive it from the SPKI so it matches, as pki.path.validate now requires.
    algorithm: pki.asn1.read.oid(pki.asn1.decode(k.spki).children[0].children[0]),
  };
}

async function run(path, opts) {
  var parsed = path.map(function (der) { return Buffer.isBuffer(der) ? pki.schema.x509.parse(der) : der; });
  return pki.path.validate(parsed, opts);
}

// Extract the failing codes across all per-cert checks.
function failCodes(res) {
  var out = [];
  (res.results || []).forEach(function (r) {
    (r.checks || []).forEach(function (c) { if (!c.ok && c.code) out.push(c.code); });
  });
  return out;
}

var T2027 = new Date("2027-06-01T00:00:00Z"); // inside every default window

// ---------------------------------------------------------------------------
// ACCEPT vectors (V1-V7)
// ---------------------------------------------------------------------------

async function testAcceptChains() {
  var anchor = await mkAnchor("ed25519", "Root");

  // good 2-cert chain (RSA and PQC segments get dedicated runs below).
  var inter = await mkCert({ subject: "Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leaf = await mkCert({ subject: "Leaf", issuer: "Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });

  var res = await run([inter, leaf], { time: T2027, trustAnchors: anchor });
  check("good 2-cert chain validates", res.valid === true);
  check("per-cert results present", res.results.length === 2);
  check("workingPublicKey is the leaf SPKI", Buffer.isBuffer(res.workingPublicKey) && res.workingPublicKey.equals(KEYS.ed25519leaf.spki));

  // Each certificate's bytes are copied before the next slot is read. An accessor at path[1] that
  // zeroes the bytes of path[0] runs after path[0] was copied, so the path validates as passed; the
  // same holds for build's candidate pool.
  var pathSlotZero = Buffer.from(inter);
  var pathAccessorList = [pathSlotZero];
  Object.defineProperty(pathAccessorList, 1, { enumerable: true, configurable: true,
    get: function () { pathSlotZero.fill(0); return leaf; } });
  var pathAccessorRes;
  try { pathAccessorRes = await pki.path.validate(pathAccessorList, { time: T2027, trustAnchors: anchor }); }
  catch (e) { pathAccessorRes = { valid: e.code || e.constructor.name }; }
  check("an accessor at path[1] that zeroes the bytes of path[0] leaves the path validating (" + pathAccessorRes.valid + ")",
    pathAccessorRes.valid === true);
  var poolSlotZero = Buffer.from(inter);
  var poolAccessorList = [poolSlotZero];
  Object.defineProperty(poolAccessorList, 1, { enumerable: true, configurable: true,
    get: function () { poolSlotZero.fill(0); return leaf; } });
  var poolAccessorRes;
  try { poolAccessorRes = await pki.path.build(leaf, { time: T2027, trustAnchors: [anchor], candidates: poolAccessorList }); }
  catch (e) { poolAccessorRes = { valid: e.code || e.constructor.name }; }
  check("an accessor at candidates[1] that zeroes the bytes of candidates[0] leaves the path building (" +
    poolAccessorRes.valid + ")", poolAccessorRes.valid === true);

  // Each certificate is size-checked, copied and parsed before the next slot is read. A malformed
  // or oversized entry 0 is refused without any later slot being read, so a list of many large
  // entries behind a bad first one is not copied.
  function slotCountingList(first, tail) {
    var reads = { n: 0 };
    var list = [first];
    for (var si = 1; si <= tail; si++) {
      Object.defineProperty(list, si, { enumerable: true, configurable: true,
        get: function () { reads.n += 1; return Buffer.alloc(1024 * 1024); } });
    }
    return { list: list, reads: reads };
  }
  async function refusal(p) {
    try { await p; return { code: "NO-THROW", message: "" }; }
    catch (e) { return { code: e.code || e.constructor.name, message: String(e.message) }; }
  }
  var malformed0 = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]);
  var vMal = slotCountingList(malformed0, 8);
  var vMalRes = await refusal(pki.path.validate(vMal.list, { time: T2027, trustAnchors: anchor }));
  check("validate: a malformed path[0] is refused before path[1] is read (" + vMalRes.code + ", " + vMal.reads.n + " later reads)",
    vMalRes.code === "x509/not-a-certificate" && vMal.reads.n === 0);
  var bMal = slotCountingList(malformed0, 8);
  var bMalRes = await refusal(pki.path.build(leaf, { time: T2027, trustAnchors: [anchor], candidates: bMal.list }));
  check("build: a malformed candidates[0] is refused before candidates[1] is read (" + bMalRes.code + ", " + bMal.reads.n + " later reads)",
    bMalRes.code === "path/bad-input" && bMal.reads.n === 0);
  var oversize0 = new Uint8Array(pki.C.LIMITS.DER_MAX_BYTES + 1);
  var vBig = slotCountingList(oversize0, 8);
  var vBigRes = await refusal(pki.path.validate(vBig.list, { time: T2027, trustAnchors: anchor }));
  check("validate: an oversized path[0] is refused on its size before it is copied (" + vBigRes.code + ", " + vBig.reads.n + " later reads)",
    vBigRes.code === "path/bad-input" && vBigRes.message.indexOf("byte cap") !== -1 && vBig.reads.n === 0);
  var bBig = slotCountingList(oversize0, 8);
  var bBigRes = await refusal(pki.path.build(leaf, { time: T2027, trustAnchors: [anchor], candidates: bBig.list }));
  check("build: an oversized candidates[0] is refused on its size before it is copied (" + bBigRes.code + ", " + bBig.reads.n + " later reads)",
    bBigRes.code === "path/bad-input" && bBigRes.message.indexOf("byte cap") !== -1 && bBig.reads.n === 0);

  // good 1-cert chain (anchor directly issues the leaf).
  var direct = await mkCert({ subject: "Direct", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var res1 = await run([direct], { time: T2027, trustAnchors: anchor });
  check("good 1-cert chain validates", res1.valid === true);

  // #68 AB1: a trust-anchor tuple whose publicKey is an ArrayBuffer (a BufferSource) must validate
  // identically to a Buffer -- isByteSource says yes, so the tuple normalizer must be snapshotSource, not
  // snapshot (which accepts only Buffer/Uint8Array and would accept-then-throw on the wider form).
  var abPub = new ArrayBuffer(anchor.publicKey.length);
  new Uint8Array(abPub).set(anchor.publicKey);
  var resAB = await run([direct], { time: T2027, trustAnchors: { name: anchor.name, publicKey: abPub, algorithm: anchor.algorithm } });
  check("#68 AB1: an ArrayBuffer trustAnchor publicKey validates like a Buffer", resAB.valid === true);

  // #74: a parsed root CERTIFICATE works as opts.trustAnchor (normalized to a tuple), and a mis-shaped
  // anchor is refused with path/bad-input instead of a soft verdict -- a tuple missing `algorithm`
  // previously validated the path (fail-OPEN) because a self-describing SPKI masked the undefined value.
  var rootCert74 = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] }));
  check("#74 a parsed root certificate is accepted as opts.trustAnchor",
    (await run([direct], { time: T2027, trustAnchors: rootCert74 })).valid === true);
  check("#74 a malformed trustAnchor tuple is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: "nope", algorithm: 1234 } }))) === "path/bad-input");
  check("#74 a trustAnchor tuple missing algorithm is refused (was a fail-open valid:true)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes } }))) === "path/bad-input");
  check("#74 a trustAnchor whose algorithm is an object with no OID is refused (self-describing SPKI would else mask it)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: {} } }))) === "path/bad-input");
  check("#74 a trustAnchor whose algorithm is a non-canonical OID string is refused (built-in verify reads the SPKI, not this)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "not-an-oid" } }))) === "path/bad-input");
  check("#74 a trustAnchor whose algorithm object carries a non-canonical OID is refused",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: { oid: "not-an-oid" } } }))) === "path/bad-input");
  check("#74 a trustAnchor whose declared algorithm is canonical but DISAGREES with its publicKey SPKI is refused (declared must equal the SPKI key algorithm)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.2.840.113549.1.1.1" } }))) === "path/bad-input");
  // TOCTOU: a caller publicKey getter must not answer the declared-vs-SPKI check with one key and hand
  // verification another. toAnchor pins publicKey once and the anchor it returns carries that pinned copy,
  // so a getter returning a matching EC SPKI to the check and the real Ed25519 signer to the key-binding
  // cannot force valid:true -- the check bytes ARE the bound bytes.
  var ecSpki74 = (await ensureKeys("p256")).spki;
  var ecOid74 = pki.asn1.read.oid(pki.asn1.decode(ecSpki74).children[0].children[0]);
  var pkReads74 = 0;
  var lyingAnchor74 = {
    name: rootCert74.subject,
    algorithm: ecOid74,   // declares ecPublicKey, matching the EC SPKI the check reads
    get publicKey() { pkReads74++; return pkReads74 <= 3 ? ecSpki74 : rootCert74.subjectPublicKeyInfo.bytes; },
  };
  var lyingRes74;
  try { lyingRes74 = await run([direct], { time: T2027, trustAnchors: lyingAnchor74 }); }
  catch (e) { lyingRes74 = { threw: (e && e.code) || "throw" }; }
  check("#74 a lying publicKey getter (matching SPKI to the check, real signer to the bind) cannot force valid:true (TOCTOU pinned)",
    lyingRes74.valid !== true);
  // Normalization must not re-read the publicKey accessor after snapshotting it: the flatten copy skips the
  // overridden fields (publicKey/algorithm/parameters), so an accessor-backed anchor is not read again for a
  // value that is immediately replaced. toAnchor reads publicKey 3x before the copy (truthiness,
  // Buffer.isBuffer, snapshot); a getter that throws on a 4th read still validates.
  var pkReadCount = 0;
  var accessorAnchor = {
    name: rootCert74.subject, algorithm: "1.3.101.112",
    get publicKey() { pkReadCount++; if (pkReadCount > 3) throw new Error("publicKey re-read after snapshot"); return rootCert74.subjectPublicKeyInfo.bytes; },
  };
  var rAccessor;
  try { rAccessor = await run([direct], { time: T2027, trustAnchors: accessorAnchor }); } catch (e) { rAccessor = { threw: (e && e.message) || "throw" }; }
  check("#74 the flatten copy does not re-read an overridden accessor field (publicKey) after snapshotting it",
    rAccessor.valid === true);
  // A publicKey that decodes to an AlgorithmIdentifier but omits the required key BIT STRING is a
  // structurally-incomplete SPKI: it must fail closed at the anchor door with path/bad-input, not slip
  // through the OID read to a soft valid:false when key import later rejects it (3007300506032b6570 =
  // SEQUENCE { SEQUENCE { OID ed25519 } } with no subjectPublicKey).
  check("#74 a structurally-incomplete trustAnchor SPKI (AlgorithmIdentifier, no key BIT STRING) is refused at entry",
    (await codeOf(run([direct], { time: T2027, trustAnchors: { name: rootCert74.subject, publicKey: Buffer.from("3007300506032b6570", "hex"), algorithm: "1.3.101.112" } }))) === "path/bad-input");
  check("#74 pki.path.anchorFromCert(cert) returns a tuple that validates",
    typeof pki.path.anchorFromCert === "function" &&
    (await run([direct], { time: T2027, trustAnchors: pki.path.anchorFromCert(rootCert74) })).valid === true);
  // The normalized anchor is a SELF-CONTAINED tuple: cloning it (Object.assign / spread / JSON) keeps every
  // field as its own property, so a caller can round-trip and reuse it. An anchor that only inherited its
  // name/metadata would lose them on Object.assign and be rejected as malformed on re-use.
  var normAnchor = pki.path.anchorFromCert({ name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" });
  var clonedAnchor = Object.assign({}, normAnchor);
  check("#74 a normalized anchor tuple is self-contained: an Object.assign clone keeps its name and re-validates",
    clonedAnchor.name !== undefined && Buffer.isBuffer(clonedAnchor.publicKey) &&
    (await run([direct], { time: T2027, trustAnchors: clonedAnchor })).valid === true);
  // anchorFromCert's documented output carries subjectDer; re-normalizing its result (a ready tuple) through
  // anchorFromCert again keeps it -- the conversion is idempotent, not lossy. A dropped subjectDer would make
  // the twice-normalized anchor a different shape than the once-normalized one, and the trust store keys its
  // dedup on subjectDer, so losing it on re-normalization would break a legitimate round-trip.
  var afcOnce = pki.path.anchorFromCert(rootCert74);
  var afcTwice = pki.path.anchorFromCert(afcOnce);
  check("#74 anchorFromCert is idempotent: re-normalizing its result preserves the documented subjectDer",
    Buffer.isBuffer(afcOnce.subjectDer) && Buffer.isBuffer(afcTwice.subjectDer) &&
    afcTwice.subjectDer.equals(afcOnce.subjectDer) &&
    (await run([direct], { time: T2027, trustAnchors: afcTwice })).valid === true);
  // A tuple anchor's documented trust-store identity fields -- label and mozillaCaPolicy, part of the closed
  // anchor field set pki.trust.parseCertdata emits -- survive normalization, so build's returned
  // result.trustAnchor still identifies which named store entry was selected. A field OUTSIDE the closed set
  // is not carried (proven separately).
  var labeledAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", label: "Test Root CA", mozillaCaPolicy: { serverAuth: true } };
  var buildLabeled74 = await pki.path.build(direct, { time: T2027, trustAnchors: [labeledAnchor74] });
  check("#74 a tuple anchor's documented data fields (label, mozillaCaPolicy) survive normalization on build's result.trustAnchor",
    buildLabeled74.valid === true && buildLabeled74.trustAnchor.label === "Test Root CA" &&
    !!buildLabeled74.trustAnchor.mozillaCaPolicy && buildLabeled74.trustAnchor.mozillaCaPolicy.serverAuth === true);
  // A tuple whose name / publicKey / algorithm is a THROWING accessor is a malformed anchor: the tuple
  // discriminator reads them under try/catch, so validate refuses with the documented path/bad-input rather
  // than leaking the getter's raw exception past the typed guards. Same for a throwing algorithm.oid getter.
  var throwName74 = { get name() { throw new Error("boom-name"); },
    publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  check("#74 a trustAnchor with a throwing name accessor is refused with path/bad-input, not a raw throw",
    (await codeOf(run([direct], { time: T2027, trustAnchors: throwName74 }))) === "path/bad-input");
  var throwAlgOid74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: { get oid() { throw new Error("boom-oid"); } } };
  check("#74 a trustAnchor with a throwing algorithm.oid accessor is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: throwAlgOid74 }))) === "path/bad-input");
  // A Proxy anchor is refused at the door with path/bad-input, before any field is read. A Proxy's traps can
  // answer the same read with different values on successive lookups, or report a field absent while forwarding
  // its siblings, so no field-by-field normalization can trust a Proxy to describe itself honestly. A
  // legitimate anchor is a plain tuple, a parsed certificate, or an Object.create(base) inheriting from one --
  // none is a Proxy -- so refusing it costs no real use and removes the whole class of trap-driven anchor forgery.
  var trapReads74 = 0;
  var proxyAnchor74 = new Proxy(
    { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" },
    { get: function (t, k, r) { trapReads74++; return Reflect.get(t, k, r); },
      getOwnPropertyDescriptor: function (t, k) { trapReads74++; return Object.getOwnPropertyDescriptor(t, k); } });
  check("#74 a Proxy trustAnchor is refused at the door with path/bad-input, before any field is read",
    (await codeOf(run([direct], { time: T2027, trustAnchors: proxyAnchor74 }))) === "path/bad-input" && trapReads74 === 0);
  // A Proxy whose target is a FUNCTION (typeof "function", not "object") is refused too: the door check tests
  // the Proxy internal slot, not the target's typeof, so a callable-target Proxy cannot slip past into a field read.
  var fnProxyAnchor74 = new Proxy(function () {}, { get: function () { return "1.3.101.112"; } });
  check("#74 a Proxy over a function target is also refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: fnProxyAnchor74 }))) === "path/bad-input");
  // A caller field OUTSIDE the closed anchor set is not carried onto the normalized anchor -- neither as
  // enumerable data nor as hidden non-enumerable state. A non-enumerable "internalSecret" is dropped entirely,
  // so it can never leak via Object.keys / spread / JSON nor ride along as hidden state.
  var hiddenAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  Object.defineProperty(hiddenAnchor74, "internalSecret", { value: "hidden", enumerable: false, configurable: true, writable: true });
  var buildHidden74 = await pki.path.build(direct, { time: T2027, trustAnchors: [hiddenAnchor74] });
  check("#74 a caller field outside the closed anchor set (non-enumerable) is dropped, not carried onto the normalized anchor",
    buildHidden74.valid === true && Object.keys(buildHidden74.trustAnchor).indexOf("internalSecret") === -1 &&
    buildHidden74.trustAnchor.internalSecret === undefined);
  // A Proxy anchor that reports `purposes` absent -- its getOwnPropertyDescriptor / has traps return
  // undefined / false for that one key while forwarding name / publicKey / algorithm -- would, if the
  // constraint maps were captured by reflection, drop the operator's { serverAuth: false } restriction and
  // validate a serverAuth path the anchor forbids. Refusing the Proxy at the door closes it: the descriptor
  // traps are never consulted, so the restriction cannot be hidden.
  var hidePurposes74 = new Proxy(
    { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
      purposes: { serverAuth: false } },
    { getOwnPropertyDescriptor: function (t, k) { return k === "purposes" ? undefined : Object.getOwnPropertyDescriptor(t, k); },
      has: function (t, k) { return k === "purposes" ? false : (k in t); } });
  check("#74 a Proxy anchor that hides a purposes restriction via its descriptor/has traps is refused, not read",
    (await codeOf(run([direct], { time: T2027, trustAnchors: hidePurposes74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A constraint MAP (purposes / distrustAfter) nested inside an otherwise-plain anchor and supplied as a Proxy
  // is refused too: its ownKeys trap could return an empty key list, dropping the restriction the caller
  // attached. A Proxy distrustAfter over { serverAuth: <past date> } that reports no keys would snapshot to an
  // empty map and omit the expired cutoff; it is refused at capture before it is reflected over.
  var proxyDistrust74 = new Proxy(
    { serverAuth: new Date("2000-01-01T00:00:00Z") },
    { ownKeys: function () { return []; }, getOwnPropertyDescriptor: function () { return undefined; } });
  var distrustProxyAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", distrustAfter: proxyDistrust74 };
  check("#74 a Proxy distrustAfter constraint map is refused with path/bad-input (its ownKeys trap cannot hide the cutoff)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: distrustProxyAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  var proxyPurposes74 = new Proxy({ serverAuth: false }, { ownKeys: function () { return []; } });
  var purposesProxyMapAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: proxyPurposes74 };
  check("#74 a Proxy purposes constraint map is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: purposesProxyMapAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A constraint map whose restriction is reached through the prototype -- Object.create({ serverAuth: <past
  // date> }) -- is refused, not silently dropped: getOwnPropertyNames reads only own keys, so an inherited entry
  // would normalize to an empty map and omit the cutoff. The map must be a plain object (or null-prototype).
  var inheritedDistrust74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", distrustAfter: Object.create({ serverAuth: new Date("2000-01-01T00:00:00Z") }) };
  check("#74 a distrustAfter map with a prototype-reached entry is refused with path/bad-input (not dropped to empty)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: inheritedDistrust74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  var inheritedPurposes74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: Object.create({ serverAuth: false }) };
  check("#74 a purposes map with a prototype-reached entry is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: inheritedPurposes74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A null-prototype constraint map is plain data and is accepted (a distrust cutoff BEFORE the check time
  // distrusts a leaf issued after it; here the anchor itself validates, proving the map was read, not refused).
  var nullProtoPurposes74 = Object.create(null); nullProtoPurposes74.serverAuth = true;
  var nullProtoAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: nullProtoPurposes74 };
  check("#74 a null-prototype constraint map is plain data and is accepted",
    (await run([direct], { time: T2027, trustAnchors: nullProtoAnchor74, checkPurpose: "serverAuth" })).valid === true);
  // A constraint map built in ANOTHER realm (vm context) has that realm's Object.prototype, not this one's, so
  // the identity test refuses it fail-closed. This is deliberate: a hostile object can mimic every STRUCTURAL
  // signal of a genuine Object.prototype (a non-enumerable data entry looks like a built-in), so only identity
  // is a sound plain-object test for a security-critical input. The operator passes a same-realm plain object.
  var crossRealmPurposes74 = require("vm").runInNewContext("({ serverAuth: true })");
  var crossRealmAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: crossRealmPurposes74 };
  check("#74 a constraint map from another realm (vm context) is refused fail-closed with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: crossRealmAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A restriction defined NON-ENUMERABLY on a custom prototype is refused too: the identity test refuses any
  // non-plain prototype regardless of how its entries are defined, so a non-enumerable serverAuth cannot slip
  // through looking like a built-in.
  var nonEnumProto74 = Object.create(Object.defineProperty(Object.create(null), "serverAuth", { value: new Date("2000-01-01T00:00:00Z"), enumerable: false }));
  var nonEnumAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", distrustAfter: nonEnumProto74 };
  check("#74 a non-enumerable restriction on a custom prototype is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: nonEnumAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A restriction defined as a NON-ENUMERABLE OWN entry on an otherwise-plain map must still be seen: the map is
  // materialized enumerable and the purpose-scoped-metadata gate counts own names (not Object.keys). With no
  // checkPurpose the anchor is refused (metadata present), not validated as though it carried none.
  var nonEnumEntryPurposes74 = {};
  Object.defineProperty(nonEnumEntryPurposes74, "serverAuth", { value: false, enumerable: false, configurable: true, writable: true });
  var nonEnumEntryAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: nonEnumEntryPurposes74 };
  check("#74 a non-enumerable own purposes entry still triggers the checkPurpose-required gate (not silently dropped)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: nonEnumEntryAnchor74 }))) === "path/bad-input");
  var rNonEnumApplied74 = await run([direct], { time: T2027, trustAnchors: nonEnumEntryAnchor74, checkPurpose: "serverAuth" });
  check("#74 a non-enumerable own purposes restriction is applied under checkPurpose (purpose not trusted)",
    rNonEnumApplied74.valid === false && failCodes(rNonEnumApplied74).indexOf("path/purpose-not-trusted") !== -1);
  // A symbol-keyed constraint entry is refused: getOwnPropertyNames omits symbols, so it would be dropped from
  // the snapshot and, keyed by no OID-name purpose, never applied. Refuse rather than silently drop.
  var symKeyPurposes74 = {};
  symKeyPurposes74[Symbol("serverAuth")] = false;
  var symKeyAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: symKeyPurposes74 };
  check("#74 a symbol-keyed constraint map entry is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: symKeyAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // An own __proto__ DATA entry on the map is refused: the snapshot skips __proto__ to avoid polluting the fresh
  // map, so it would be silently dropped. (defineProperty makes a data property NAMED __proto__ without changing
  // the object's prototype, so the map stays plain -- the presence of the entry is the concern, its value is
  // irrelevant, so a plain object is used to keep the intent unambiguous.)
  var protoKeyPurposes74 = {};
  Object.defineProperty(protoKeyPurposes74, "__proto__", { value: { note: "own data entry, not a prototype" }, enumerable: true, configurable: true, writable: true });
  var protoKeyAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: protoKeyPurposes74 };
  check("#74 an own __proto__ data entry on a constraint map is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: protoKeyAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A constraint map that is not a plain object -- a primitive, a Buffer, or an array -- carries no
  // purpose -> value restriction and is refused, not passed through as an unusable value that applies nothing.
  var primPurposesAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: "serverAuth" };
  check("#74 a primitive (string) constraint map is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: primPurposesAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  var bufDistrustAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", distrustAfter: Buffer.from([1, 2, 3]) };
  check("#74 a Buffer constraint map is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: bufDistrustAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  var arrPurposesAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: [false] };
  check("#74 an array constraint map is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: arrPurposesAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A parsed-certificate anchor with per-purpose constraints ATTACHED to it is refused: the certificate branch
  // carries no purposes / distrustAfter, so attaching them would silently drop the restriction and validate a
  // path the caller meant to forbid. Constraints belong on a { name, publicKey, algorithm, ... } tuple.
  var certForAttach74 = pki.schema.x509.parse(await mkCert({ subject: "AttachRoot", issuer: "AttachRoot", signWith: "ed25519", subjectKeys: "ed25519", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] }));
  certForAttach74.purposes = { serverAuth: false };
  check("#74 a parsed-certificate anchor with attached purposes is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: certForAttach74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  var certForAttachD74 = pki.schema.x509.parse(await mkCert({ subject: "AttachRootD", issuer: "AttachRootD", signWith: "ed25519", subjectKeys: "ed25519", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] }));
  certForAttachD74.distrustAfter = { serverAuth: new Date("2000-01-01T00:00:00Z") };
  check("#74 a parsed-certificate anchor with attached distrustAfter is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: certForAttachD74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // An INHERITED distrustAfter on a CERTIFICATE anchor (reached through the prototype, e.g. a polluted
  // Object.prototype) is refused: the cert branch's `in` check follows the chain, matching the tuple branch's
  // inherited-field refusal, rather than reading it by hasOwn (own-only) and letting the branch drop it.
  var certInheritCode74;
  Object.prototype.distrustAfter = { serverAuth: new Date("2000-01-01T00:00:00Z") };
  try { certInheritCode74 = await codeOf(run([direct], { time: T2027, trustAnchors: rootCert74, checkPurpose: "serverAuth" })); }
  finally { delete Object.prototype.distrustAfter; }
  check("#74 a certificate anchor with an inherited distrustAfter (polluted Object.prototype) is refused",
    certInheritCode74 === "path/bad-input");
  // An anchor that INHERITS from a Proxy is refused: the anchor object itself is not a Proxy (it passes the door
  // isProxy check), but its prototype is, and the inherited-field reads (the `in` tests and property accesses)
  // would run the Proxy's traps -- a `has` trap hiding purposes while a `get` trap still supplies name /
  // publicKey / algorithm drops the restriction. The prototype-chain walk refuses any Proxy in the chain.
  var hidingProtoAnchor74 = Object.create(new Proxy(
    { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112", purposes: { serverAuth: false } },
    { has: function (t, k) { return (k === "purposes" || k === "distrustAfter") ? false : (k in t); } }));
  check("#74 an anchor inheriting from a Proxy is refused with path/bad-input (Proxy in the prototype chain)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: hidingProtoAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // Direct cross-mutation regression: a name.rdns getter that would rewrite a WRONG object-form algorithm.oid to
  // the SPKI's real one is refused BEFORE it runs (name.rdns is an accessor, captured getter-free), so the
  // declared-algorithm mismatch refusal cannot be bypassed. Both nested fields are captured from own data
  // descriptors, so neither accessor can mutate the other -- no read order is relied on.
  var xmutAlg74 = { oid: "1.2.840.113549.1.1.1" };  // rsaEncryption -- wrong for the Ed25519 anchor key
  var xmutReads74 = 0;
  var xmutAnchor74 = {
    publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: xmutAlg74,
    name: { get rdns() { xmutReads74++; xmutAlg74.oid = "1.3.101.112"; return rootCert74.subject.rdns; } } };
  check("#74 a name.rdns getter cannot rewrite algorithm.oid: the accessor is refused before it runs (getter never invoked)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: xmutAnchor74 }))) === "path/bad-input" && xmutReads74 === 0 && xmutAlg74.oid === "1.2.840.113549.1.1.1");
  // The name shape check reads the materialized name's OWN rdns (hasOwn-gated), so it resolves only its own data.
  // Tested through anchorFromCert (normalization alone, so no incidental deep-validation effect of the global
  // pollution): with Object.prototype.rdns polluted with an issuer RDN array, a name with no own rdns must be
  // REFUSED, not accepted on the inherited array as a malformed anchor whose name was never supplied.
  var noRdnsName74 = { publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112", name: {} };
  var pollAnchorCode74;
  Object.prototype.rdns = rootCert74.subject.rdns;
  try {
    try { pki.path.anchorFromCert(noRdnsName74); pollAnchorCode74 = "accepted"; }
    catch (ePoll) { pollAnchorCode74 = ePoll && ePoll.code; }
  } finally { delete Object.prototype.rdns; }
  check("#74 anchorFromCert refuses a name with no own rdns even under Object.prototype.rdns pollution (own-property shape check)",
    pollAnchorCode74 === "path/bad-input");
  // The public anchorFromCert return is an ORDINARY object (Object.prototype), so caller operations such as
  // hasOwnProperty and deepStrictEqual keep working. The prototype-pollution defense reads the anchor's fields by
  // OWN property (the hasOwn gates in _hasPurposeScopedMetadata / assertAnchorConstraints and the name shape
  // check), NOT by changing the return type.
  var normTuple74 = pki.path.anchorFromCert({ name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" });
  check("#74 anchorFromCert returns an ordinary object (Object.prototype methods inherited; public return type preserved)",
    Object.getPrototypeOf(normTuple74) === Object.prototype && typeof normTuple74.hasOwnProperty === "function");
  var normCert74 = pki.path.anchorFromCert(rootCert74);
  check("#74 a certificate-derived anchor is also an ordinary object",
    Object.getPrototypeOf(normCert74) === Object.prototype && typeof normCert74.hasOwnProperty === "function");
  // The materialized anchor name preserves the parsed Name's dn (the rendered DN string used to display /
  // identify the selected root), so a cert-derived or pki.trust name round-trips its full { rdns, dn, bytes }
  // shape and a double anchorFromCert keeps the same shape rather than dropping dn on the second conversion.
  check("#74 a cert-derived anchor name keeps its dn (full parsed Name shape preserved)",
    typeof normCert74.name.dn === "string" && normCert74.name.dn === rootCert74.subject.dn);
  var dnRoundTrip74 = pki.path.anchorFromCert(normCert74);
  check("#74 anchorFromCert(anchorFromCert(cert)) preserves the name dn (stable shape, not dropped on the second conversion)",
    dnRoundTrip74.name.dn === rootCert74.subject.dn);
  // A non-string dn (e.g., an object whose toString could run coercion code in a display consumer) is NOT
  // carried: only a rendered STRING dn is preserved, and identity never uses dn (name chaining compares
  // rdns / bytes DER), so dropping it changes no validation outcome.
  var objDnTuple74 = { name: { rdns: rootCert74.subject.rdns, dn: { toString: function () { return "SPOOFED"; } } },
    publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  var objDnAnchor74 = pki.path.anchorFromCert(objDnTuple74);
  check("#74 a non-string (object) name.dn is dropped from the normalized anchor, not carried",
    objDnAnchor74.name.dn === undefined && Array.isArray(objDnAnchor74.name.rdns));
  // A null-prototype object carrying an entry, used as the map's PARENT, is refused: the entry is inherited and
  // would be dropped, yet the parent is top-of-chain so a naive chain-depth test would pass it. The plain-object
  // test requires the top prototype to carry no enumerable own entries.
  var nullParentWithEntry74 = Object.create(Object.assign(Object.create(null), { serverAuth: new Date("2000-01-01T00:00:00Z") }));
  var nullParentDistrust74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", distrustAfter: nullParentWithEntry74 };
  check("#74 a constraint map whose null-prototype parent carries an entry is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: nullParentDistrust74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A map whose PROTOTYPE is a Proxy is refused before that Proxy's traps can run. The prototype here carries a
  // serverAuth restriction but its traps report a null prototype and no keys -- so a check that reflected on it
  // instead of refusing it up front would see a top-of-chain, entry-free prototype, accept the map, and drop the
  // inherited restriction. Only the map itself was checked for Proxy at capture; the prototype must be too.
  var hidingProto74 = new Proxy({ serverAuth: false },
    { getPrototypeOf: function () { return null; }, ownKeys: function () { return []; },
      getOwnPropertyDescriptor: function () { return undefined; } });
  var proxyProtoMap74 = Object.create(hidingProto74);
  var proxyProtoAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", purposes: proxyProtoMap74 };
  check("#74 a constraint map with a Proxy prototype is refused with path/bad-input (its traps never run)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: proxyProtoAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // publicKey is pinned to ONE read during tuple detection and used for the shape check and the snapshot: a
  // stateful getter that returns the key on its first read but would throw on a later read still validates,
  // because there is no later read. Re-reading it at the shape check or snapshot would leak the raw exception.
  var pkPinReads74 = 0;
  var pinnedPk74 = { name: rootCert74.subject, algorithm: "1.3.101.112",
    get publicKey() { pkPinReads74++; if (pkPinReads74 >= 2) throw new Error("pk-reread"); return rootCert74.subjectPublicKeyInfo.bytes; } };
  var pinnedPkResult74;
  try { pinnedPkResult74 = (await run([direct], { time: T2027, trustAnchors: pinnedPk74 })).valid === true ? "valid" : "invalid"; }
  catch (e) { pinnedPkResult74 = "threw:" + (e.code || e.name); }
  check("#74 the anchor publicKey is read once (pinned): a getter that would throw on a later read still validates, no raw leak",
    pinnedPkResult74 === "valid" && pkPinReads74 === 1);
  // Nested anchor accessors are read once under the typed-error guard: a throwing name.rdns getter is refused
  // with path/bad-input (not a raw throw), and a stateful algorithm.oid getter that answers the type probe
  // with a string but the value with a Symbol cannot leave algStr a Symbol and throw a raw TypeError.
  var throwRdns74 = { publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    name: { get rdns() { throw new Error("rdns-boom"); } } };
  check("#74 a throwing name.rdns accessor is refused with path/bad-input, not a raw throw",
    (await codeOf(run([direct], { time: T2027, trustAnchors: throwRdns74 }))) === "path/bad-input");
  var algOidReads74 = 0;
  var statefulOid74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: { get oid() { algOidReads74++; return algOidReads74 === 1 ? "not-a-canonical-oid" : Symbol("oid"); } } };
  check("#74 an accessor algorithm.oid is refused with path/bad-input and its getter is never invoked (captured by descriptor)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: statefulOid74 }))) === "path/bad-input" && algOidReads74 === 0);
  // A symbol-keyed field is OUTSIDE the closed anchor set (whose members are all string-named) and is dropped:
  // the normalized anchor carries only the defined shape, never a caller's arbitrary symbol bookkeeping.
  var SYM74 = Symbol("storeTag");
  var symAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  symAnchor74[SYM74] = "symbol-metadata";
  var buildSym74 = await pki.path.build(direct, { time: T2027, trustAnchors: [symAnchor74] });
  check("#74 a symbol-keyed caller field is dropped: the normalized anchor carries only the closed string-named set",
    buildSym74.valid === true && buildSym74.trustAnchor[SYM74] === undefined);
  // An unknown string-keyed DATA field the caller stapled on is OUTSIDE the closed set and is dropped: the
  // normalized anchor has a defined shape, not an arbitrary passthrough. (The prior normalizer copied every
  // own data field, so it kept these -- this is the deliberate contract change.)
  var extraAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    algorithm: "1.3.101.112", customField: "operator-note", anotherOne: 42 };
  var buildExtra74 = await pki.path.build(direct, { time: T2027, trustAnchors: [extraAnchor74] });
  check("#74 an unknown string-keyed caller field is dropped from the normalized anchor (closed shape, not passthrough)",
    buildExtra74.valid === true && buildExtra74.trustAnchor.customField === undefined && buildExtra74.trustAnchor.anotherOne === undefined);
  // The closed set is read field-by-field, never enumerated, so an unrelated caller GETTER outside the set is
  // never evaluated: its side effect does not fire during normalization and the field does not appear on the
  // anchor.
  var unrelatedGetterRan74 = false;
  var getterAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  Object.defineProperty(getterAnchor74, "sideEffect", { enumerable: true, configurable: true, get: function () { unrelatedGetterRan74 = true; return "evaluated"; } });
  var buildGetter74 = await pki.path.build(direct, { time: T2027, trustAnchors: [getterAnchor74] });
  check("#74 an unrelated caller getter outside the closed set is never evaluated during normalization",
    buildGetter74.valid === true && unrelatedGetterRan74 === false && buildGetter74.trustAnchor.sideEffect === undefined);
  // An accessor name.rdns is refused: it is captured from its own data descriptor, so a stateful rdns getter
  // is never invoked (it cannot answer the shape check with one DN and hand name chaining another, and it cannot
  // mutate a sibling field such as algorithm.oid before that is captured). A plain { rdns, bytes } name is the
  // normal, unaffected form.
  var rdnsReads74 = 0;
  var flipNameAnchor74 = { publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    name: { get rdns() { rdnsReads74++; return rdnsReads74 === 1 ? rootCert74.subject.rdns : []; } } };
  check("#74 an accessor name.rdns is refused with path/bad-input and its getter is never invoked (captured by descriptor)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: flipNameAnchor74 }))) === "path/bad-input" && rdnsReads74 === 0);
  // A tuple whose name.rdns is reached through the PROTOTYPE (Object.create) is refused too: name.rdns must be an
  // OWN data property, captured getter-free, so an inherited definition -- which could be a prototype accessor
  // running caller code -- cannot slip through. A plain own { rdns, bytes } name is the normal form.
  var inheritedRdnsAnchor74 = { publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    name: Object.create({ rdns: rootCert74.subject.rdns }) };
  check("#74 a tuple whose name.rdns is inherited (Object.create) is refused with path/bad-input (own data property required)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: inheritedRdnsAnchor74 }))) === "path/bad-input");
  // An accessor algorithm.oid is refused before its getter runs, so a getter that would flip a denied purpose
  // in the snapshot maps never executes: the deny the anchor declared cannot be bypassed. (denyMap74 is left
  // unmutated because the getter is never invoked.)
  var denyMap74 = { serverAuth: false };
  var mutatingOidAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    purposes: denyMap74, algorithm: { get oid() { denyMap74.serverAuth = true; return "1.3.101.112"; } } };
  check("#74 an accessor algorithm.oid is refused before it can flip a denied purpose (getter never invoked)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: mutatingOidAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input" && denyMap74.serverAuth === false);
  // An accessor algorithm.oid is refused before its getter runs, so a getter that would overwrite the caller's
  // key Buffer never executes: the key is not zeroed and the anchor is refused for the accessor, not validated.
  var origSpki74 = Buffer.from(rootCert74.subjectPublicKeyInfo.bytes);
  var pkSwapAnchor74 = { name: rootCert74.subject, publicKey: origSpki74,
    algorithm: { get oid() { origSpki74.fill(0); return "1.3.101.112"; } } };
  check("#74 an accessor algorithm.oid is refused before its getter can overwrite the key Buffer (getter never invoked)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: pkSwapAnchor74 }))) === "path/bad-input" && origSpki74.some(function (b) { return b !== 0; }));
  // Same, for a name getter that runs during tuple discrimination: publicKey is read FIRST and pinned before
  // the name accessor is invoked, so a name getter overwriting the key Buffer cannot swap the bound key.
  var origSpki2_74 = Buffer.from(rootCert74.subjectPublicKeyInfo.bytes);
  var nameSwapAnchor74 = { publicKey: origSpki2_74, algorithm: "1.3.101.112",
    get name() { origSpki2_74.fill(0); return rootCert74.subject; } };
  check("#74 the anchor publicKey is pinned before the name accessor runs: a name getter overwriting the key Buffer cannot change the bound key",
    (await run([direct], { time: T2027, trustAnchors: nameSwapAnchor74 })).valid === true);
  // The optional identity metadata (subjectDer / label / mozillaCaPolicy) is captured from its own DATA
  // descriptor, so an accessor identity field is NEVER invoked: a subjectDer getter that overwrites the
  // caller's key Buffer cannot run before the key is pinned and swap the bound key. The anchor binds the
  // original key (the accessor subjectDer is dropped, being non-validation metadata).
  var origKeyId74 = Buffer.from(rootCert74.subjectPublicKeyInfo.bytes);
  var idGetterRan74 = false;
  var idAccessorAnchor74 = { name: rootCert74.subject, publicKey: origKeyId74, algorithm: "1.3.101.112",
    get subjectDer() { idGetterRan74 = true; origKeyId74.fill(0); return Buffer.alloc(4); } };
  var idAccessorOk74;
  try { idAccessorOk74 = (await run([direct], { time: T2027, trustAnchors: idAccessorAnchor74 })).valid === true; }
  catch (_e3) { idAccessorOk74 = false; }
  check("#74 an accessor identity field is captured by descriptor, not invoked: its getter cannot overwrite the pinned key",
    idAccessorOk74 === true && idGetterRan74 === false);
  // A TOP-LEVEL algorithm accessor (not the nested .oid) runs after publicKey; its getter must not mutate a
  // constraint map before it is snapshot. purposes/distrustAfter are snapshot in the discriminator BEFORE the
  // algorithm accessor is read, so a get algorithm() that flips a denied purpose does not reach validation.
  var denyMap2_74 = { serverAuth: false };
  var topAlgMutateAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes,
    purposes: denyMap2_74, get algorithm() { denyMap2_74.serverAuth = true; return "1.3.101.112"; } };
  var rTopAlg74 = await run([direct], { time: T2027, trustAnchors: topAlgMutateAnchor74, checkPurpose: "serverAuth" });
  check("#74 a top-level algorithm getter cannot mutate the snapshot purposes map to bypass a denied purpose",
    rTopAlg74.valid === false && failCodes(rTopAlg74).indexOf("path/purpose-not-trusted") !== -1);
  // The discriminator getters (publicKey / name) also run before the constraint maps would be captured unless
  // the snapshot precedes them. purposes/distrustAfter are snapshot BEFORE any discriminator field is read, so
  // a name getter that flips a denied purpose to allowed and returns the valid name cannot reach the captured
  // map: the deny the anchor declared stays enforced.
  var denyMap3_74 = { serverAuth: false };
  var nameMutatesPurposes74 = { publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    purposes: denyMap3_74, get name() { denyMap3_74.serverAuth = true; return rootCert74.subject; } };
  var rNameMut74 = await run([direct], { time: T2027, trustAnchors: nameMutatesPurposes74, checkPurpose: "serverAuth" });
  check("#74 a name getter cannot mutate the snapshot purposes map to bypass a denied purpose (snapshot precedes the discriminator reads)",
    rNameMut74.valid === false && failCodes(rNameMut74).indexOf("path/purpose-not-trusted") !== -1);
  // A constraint map is captured from its own DATA descriptor, never by property access, so an accessor-backed
  // map -- a `get purposes()` whose getter could mutate the sibling distrustAfter map when read -- is REFUSED
  // with path/bad-input and its getter is never invoked.
  var accessorPurposes74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    get purposes() { return { serverAuth: true }; } };
  check("#74 an accessor-backed purposes map is refused with path/bad-input (captured by descriptor, getter not invoked)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: accessorPurposes74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // An accessor-backed constraint-map ENTRY (a `get serverAuth()`) is refused too: entries are read from their
  // data descriptors, so an entry getter is never invoked.
  var accessorEntry74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112",
    purposes: Object.defineProperty({}, "serverAuth", { get: function () { return true; }, enumerable: true, configurable: true }) };
  check("#74 an accessor-backed constraint-map entry is refused with path/bad-input",
    (await codeOf(run([direct], { time: T2027, trustAnchors: accessorEntry74, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A CERTIFICATE anchor must not carry per-purpose constraints: the certificate branch produces no purposes /
  // distrustAfter, so attaching them to a parsed certificate would silently drop the restriction. Such a cert is
  // REFUSED -- by own-property EXISTENCE (hasOwn), which never invokes the property, so even a throwing purposes
  // getter is refused without being read. Constraints belong on a { name, publicKey, algorithm, ... } tuple.
  var certPurposesGetterInvoked74 = false;
  Object.defineProperty(rootCert74, "purposes", { get: function () { certPurposesGetterInvoked74 = true; throw new Error("cert-purposes-boom"); }, configurable: true });
  var certAttachCode74;
  try { certAttachCode74 = await codeOf(run([direct], { time: T2027, trustAnchors: rootCert74 })); }
  finally { delete rootCert74.purposes; }
  check("#74 a certificate anchor carrying purposes is refused by existence, without invoking its getter",
    certAttachCode74 === "path/bad-input" && certPurposesGetterInvoked74 === false);
  // A tuple carrying an own `__proto__` field (a JSON.parse product) must not repoint the normalized
  // anchor's prototype: copying with a plain `flat[name] =` would invoke Object.prototype's __proto__
  // setter and let an attacker inject inherited purposes (here a serverAuth:false restriction) that
  // validation consumes. With the own-data-property copy the injection is inert and the path validates.
  var protoAnchor = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  Object.defineProperty(protoAnchor, "__proto__", { value: { purposes: { serverAuth: false } }, enumerable: true, configurable: true, writable: true });
  var rProto = await run([direct], { time: T2027, trustAnchors: protoAnchor, checkPurpose: "serverAuth" });
  check("#74 an own __proto__ field cannot repoint the normalized anchor's prototype (no injected purpose restriction)",
    rProto.valid === true);
  // Cloning the NORMALIZED anchor must not repoint the clone's prototype either: the __proto__ field is
  // copied non-enumerable, so an Object.assign / spread / JSON clone skips it and cannot invoke the clone's
  // __proto__ setter to inherit the attacker's purposes restriction.
  var normProto = pki.path.anchorFromCert(protoAnchor);
  var clonedProto = Object.assign({}, normProto);
  var rClonedProto = await run([direct], { time: T2027, trustAnchors: clonedProto, checkPurpose: "serverAuth" });
  check("#74 cloning a normalized anchor that carried a __proto__ field does not repoint the clone's prototype",
    rClonedProto.valid === true);
  // An anchor whose fields are reached through its prototype (Object.create(baseAnchor)) must keep them: the
  // normalization reads each field by property access, which follows the prototype chain, so name and
  // purpose/distrustAfter restrictions are preserved rather than dropped (which would reject a valid anchor,
  // or silently weaken its trust restrictions).
  var baseAnchor74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  var inheritedAnchor74 = Object.create(baseAnchor74);
  check("#74 an anchor whose name/fields are inherited (Object.create) keeps them and validates",
    (await run([direct], { time: T2027, trustAnchors: inheritedAnchor74 })).valid === true);
  // An inherited constraint map (purposes / distrustAfter reached through the prototype, not an own property)
  // is REFUSED with path/bad-input, not enforced: a constraint map must be an own data property so it is
  // captured from its descriptor without invoking a getter (a `get purposes()` could mutate the sibling map).
  // Refusing -- rather than silently dropping an inherited map -- means a restriction is never lost to a
  // fail-open.
  var baseRestricted74 = { name: rootCert74.subject, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112", purposes: { serverAuth: false } };
  check("#74 an inherited anchor constraint map is refused with path/bad-input (must be an own data property)",
    (await codeOf(run([direct], { time: T2027, trustAnchors: Object.create(baseRestricted74), checkPurpose: "serverAuth" }))) === "path/bad-input");
  // A parsed CERTIFICATE is recognized by its PROVENANCE (guard.parsed.isRecorded, a getter-free WeakMap
  // lookup) BEFORE the tuple discriminator, which reads name/publicKey/algorithm by property access. So a
  // polluted Object.prototype supplying those three cannot reclassify a real certificate as a tuple and bind
  // the INHERITED (attacker) key: the cert routes to coerceCert and binds its OWN key. Object.prototype is
  // polluted, then restored in a finally so the pollution cannot leak to another test.
  var attackerRoot74 = pki.schema.x509.parse(await mkCert({ subject: "Attacker", issuer: "Attacker", signWith: "ed25519leaf", subjectKeys: "ed25519leaf" }));
  var pollutedOk74;
  try {
    Object.prototype.name = attackerRoot74.subject;
    Object.prototype.publicKey = attackerRoot74.subjectPublicKeyInfo.bytes;
    Object.prototype.algorithm = attackerRoot74.subjectPublicKeyInfo.algorithm.oid;
    var polAnchor74 = pki.path.anchorFromCert(rootCert74);
    pollutedOk74 = Buffer.isBuffer(polAnchor74.publicKey) &&
      polAnchor74.publicKey.equals(rootCert74.subjectPublicKeyInfo.bytes) &&
      !polAnchor74.publicKey.equals(attackerRoot74.subjectPublicKeyInfo.bytes);
  } finally {
    delete Object.prototype.name; delete Object.prototype.publicKey; delete Object.prototype.algorithm;
  }
  check("#74 a certificate is recognized before inherited tuple fields: a polluted Object.prototype cannot bind the attacker key",
    pollutedOk74 === true);
  // Certificate recognition is a getter-free provenance lookup, so publicKey is the FIRST property read on a
  // tuple: no certificate-structural probe (which would read tbsBytes / subject / ...) runs a tuple-controlled
  // getter before the key is pinned. A polluted Object.prototype.tbsBytes getter that zeros the caller's key
  // Buffer therefore cannot reach the key before it is captured -- the anchor binds the ORIGINAL key bytes.
  var origKey74 = Buffer.from(rootCert74.subjectPublicKeyInfo.bytes);
  var tbsPinOk74;
  try {
    Object.defineProperty(Object.prototype, "tbsBytes", { get: function () { origKey74.fill(0); return Buffer.alloc(4); }, configurable: true });
    var r3anchor74 = null;
    try { r3anchor74 = pki.path.anchorFromCert({ name: rootCert74.subject, publicKey: origKey74, algorithm: "1.3.101.112" }); } catch (_e) { r3anchor74 = null; }
    tbsPinOk74 = !!r3anchor74 && Buffer.isBuffer(r3anchor74.publicKey) && r3anchor74.publicKey.equals(rootCert74.subjectPublicKeyInfo.bytes);
  } finally {
    delete Object.prototype.tbsBytes;
  }
  check("#74 the anchor publicKey is pinned before any certificate-recognition read: a polluted tbsBytes getter cannot zero the bound key",
    tbsPinOk74 === true);
  // The anchor name.rdns is DEEP-copied: mutating a caller's nested RDN attribute after normalization (a
  // read-after-await hazard while an async validate awaits signature verification) must not change the
  // normalized anchor's issuer DN. A shallow arraySlice would share the nested attribute record.
  var deepName74 = { rdns: [ [ { type: "2.5.4.3", value: "DeepCN" } ] ], bytes: rootCert74.subject.bytes };
  var deepTuple74 = { name: deepName74, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  var deepAnchor74 = pki.path.anchorFromCert(deepTuple74);
  deepName74.rdns[0][0].value = "TamperedCN";
  check("#74 the anchor name.rdns is deep-copied: mutating a caller's nested RDN does not change the normalized anchor DN",
    deepAnchor74.name.rdns[0][0].value === "DeepCN");
  // A tuple whose name.rdns attribute value is reached through the PROTOTYPE (or an accessor) is preserved: the
  // anchor API accepts an inherited name.rdns, so the deep copy must snapshot the consumed type/value via
  // property access rather than drop an attribute reached through the chain (which would leave an incomplete DN
  // and fail name chaining).
  var inhName74 = { rdns: [ [ Object.create({ type: "2.5.4.3", value: "InheritedCN" }) ] ], bytes: rootCert74.subject.bytes };
  var inhTuple74 = { name: inhName74, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" };
  var inhAnchor74 = pki.path.anchorFromCert(inhTuple74);
  check("#74 an inherited (or accessor) DN attribute value is preserved in the deep copy, not dropped",
    inhAnchor74.name.rdns[0][0].value === "InheritedCN" && inhAnchor74.name.rdns[0][0].type === "2.5.4.3");
  // A SPARSE anchor rdns must stay sparse: the deep copy copies only OWN indexed elements, so a hole is not
  // filled from a polluted Array.prototype[i] slot (a slice reads inherited indices). Otherwise a name reached
  // through prototype pollution would fill the hole guard.name.dnEqual rejects and pass chaining. Array.prototype
  // is polluted, then restored in a finally so it cannot leak to another test.
  var sparseRdns74 = []; sparseRdns74.length = 1;   // one hole at index 0
  var sparseHolePreserved74;
  try {
    Array.prototype[0] = [ { type: "2.5.4.3", value: "PollutedCN" } ];
    var sparseAnchor74 = pki.path.anchorFromCert({ name: { rdns: sparseRdns74 }, publicKey: rootCert74.subjectPublicKeyInfo.bytes, algorithm: "1.3.101.112" });
    sparseHolePreserved74 = !Object.prototype.hasOwnProperty.call(sparseAnchor74.name.rdns, 0);
  } finally {
    delete Array.prototype[0];
  }
  check("#74 a sparse anchor rdns is copied hole-preserving: a polluted Array.prototype slot does not fill the hole",
    sparseHolePreserved74 === true);

  // ECDSA-P256 chain (exercises the DER->P1363 verify-bridge shim).
  var anchorEc = await mkAnchor("p256", "EcRoot");
  var leafEc = await mkCert({ subject: "EcLeaf", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf" });
  var resEc = await run([leafEc], { time: T2027, trustAnchors: anchorEc });
  check("ECDSA-P256-signed chain validates (DER->P1363 shim)", resEc.valid === true);

  // ML-DSA-65 chain (one-shot PQC verify path).
  var anchorPq = await mkAnchor("mldsa65", "PqRoot");
  var leafPq = await mkCert({ subject: "PqLeaf", issuer: "PqRoot", signWith: "mldsa65", subjectKeys: "ed25519leaf" });
  var resPq = await run([leafPq], { time: T2027, trustAnchors: anchorPq });
  check("ML-DSA-65-signed chain validates", resPq.valid === true);

  // SLH-DSA-SHA2-128F chain (FIPS 205 one-shot PQC verify path — the twelve
  // SIG_ALGS rows plug into the same builtinVerify the ML-DSA rows use).
  var anchorSlh = await mkAnchor("slhdsa", "SlhRoot");
  var leafSlh = await mkCert({ subject: "SlhLeaf", issuer: "SlhRoot", signWith: "slhdsa", subjectKeys: "ed25519leaf" });
  var resSlh = await run([leafSlh], { time: T2027, trustAnchors: anchorSlh });
  check("SLH-DSA-SHA2-128F-signed chain validates", resSlh.valid === true);

  // RSA chain.
  var anchorRsa = await mkAnchor("rsa", "RsaRoot");
  var leafRsa = await mkCert({ subject: "RsaLeaf", issuer: "RsaRoot", signWith: "rsa", subjectKeys: "ed25519leaf" });
  var resRsa = await run([leafRsa], { time: T2027, trustAnchors: anchorRsa });
  check("RSA-signed chain validates", resRsa.valid === true);
}

async function testSelfIssuedAndConstraints() {
  var anchor = await mkAnchor("ed25519", "Root");

  // a self-issued intermediate (same subject as issuer, key rollover)
  // does NOT consume max_path_length. Chain: Inter(pathLen:0) ->
  // Inter-rollover (self-issued) -> Leaf. A naive counting impl fails.
  var inter = await mkCert({ subject: "Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true, 0), kuExt([KU_KEY_CERT_SIGN])] });
  var rollover = await mkCert({ subject: "Inter", issuer: "Inter", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: [bcExt(true, 0), kuExt([KU_KEY_CERT_SIGN])] });
  var leaf = await mkCert({ subject: "Leaf5", issuer: "Inter", signWith: "ed25519j", subjectKeys: "ed25519leaf" });
  var res = await run([inter, rollover, leaf], { time: T2027, trustAnchors: anchor });
  check("self-issued intermediate not counted against pathLen", res.valid === true);

  // nameConstraints permitted: leaf SAN within the permitted dNSName tree.
  var interNc = await mkCert({ subject: "NcInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("example.com")], null)] });
  var leafNc = await mkCert({ subject: "NcLeaf", issuer: "NcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("www.example.com")])] });
  var resNc = await run([interNc, leafNc], { time: T2027, trustAnchors: anchor });
  check("SAN within permitted subtree validates", resNc.valid === true);

  // An EXCLUDED subtree that stops matching is fail-OPEN: the chain is admitted for a name the
  // issuer forbade. Both the constraint and the host are folded through String.prototype.toLowerCase
  // before they are compared, so a co-resident replacement sees both strings and chooses what they
  // compare as. The exclusion must hold whatever that method answers.
  var exclCa = await mkCert({ subject: "ExclCaseInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDns("bad.example")])] });
  var exclLeaf = await mkCert({ subject: "ExclCaseLeaf", issuer: "ExclCaseInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnDns("www.bad.example")])] });
  var exclPlain = await run([exclCa, exclLeaf], { time: T2027, trustAnchors: anchor });
  check("CONTROL a SAN inside an excluded dNSName subtree is refused",
    exclPlain.valid === false &&
    failCodes(exclPlain).indexOf("path/name-constraint-excluded") !== -1);
  var realToLowerCase = String.prototype.toLowerCase;
  var exclSwapped;
  try {
    // The replacement sees `this`, so it mangles the CONSTRAINT alone and leaves the host as it is.
    // Appending to both would preserve the suffix relation and prove nothing; breaking it on one
    // side is what a co-resident replacement would actually do. If the exclusion is decided on what
    // this answers, the forbidden name is admitted.
    String.prototype.toLowerCase = function () {
      var s = realToLowerCase.call(this);
      return s === "bad.example" ? "no-such-suffix" : s;
    };
    exclSwapped = await run([exclCa, exclLeaf], { time: T2027, trustAnchors: anchor });
  } finally {
    String.prototype.toLowerCase = realToLowerCase;
  }
  check("an excluded dNSName subtree still refuses under a replaced toLowerCase (" +
    exclSwapped.valid + ", " + failCodes(exclSwapped).join(",") + ")",
    exclSwapped.valid === false);

  // The rfc822 arm asks the same question through String.prototype.indexOf: a constraint naming a
  // whole MAILBOX is told apart from one naming a domain by whether it contains "@". A replacement
  // answering -1 routes a mailbox constraint down the domain branch, and the exclusion stops
  // matching. Converting the dNSName matchers alone left this one live.
  var exclMailCa = await mkCert({ subject: "ExclMailInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail("alice@bad.example")])] });
  var exclMailLeaf = await mkCert({ subject: "ExclMailLeaf", issuer: "ExclMailInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnEmail("alice@bad.example")])] });
  var exclMailPlain = await run([exclMailCa, exclMailLeaf], { time: T2027, trustAnchors: anchor });
  check("CONTROL a SAN inside an excluded rfc822 mailbox constraint is refused",
    exclMailPlain.valid === false &&
    failCodes(exclMailPlain).indexOf("path/name-constraint-excluded") !== -1);
  var realIndexOf = String.prototype.indexOf;
  var exclMailSwapped;
  try {
    String.prototype.indexOf = function (needle) {
      var s = realIndexOf.apply(this, arguments);
      return (needle === "@" && String(this) === "alice@bad.example") ? -1 : s;
    };
    exclMailSwapped = await run([exclMailCa, exclMailLeaf], { time: T2027, trustAnchors: anchor });
  } finally {
    String.prototype.indexOf = realIndexOf;
  }
  check("an excluded rfc822 constraint still refuses under a replaced indexOf (" +
    exclMailSwapped.valid + ", " + failCodes(exclMailSwapped).join(",") + ")",
    exclMailSwapped.valid === false);

  // The third spelling of the same gate: the exclusions are COLLECTED by walking an array. A
  // replaced Array.prototype.forEach that skips the entry means the exclusion is never recorded, so
  // there is nothing left to match against and the forbidden name is admitted. Converting the
  // comparison operations does not cover the walk that feeds them.
  var realForEach = Array.prototype.forEach;
  var skips = 0, skipped = [];
  var exclWalkSwapped;
  try {
    Array.prototype.forEach = function (fn, thisArg) {
      // Skip any lone-entry walk whose entry mentions the excluded name, whatever the record is
      // shaped like. Matching on the serialized entry rather than a guessed field is what makes the
      // probe ARRIVE: a condition keyed to the wrong shape never fires and the check passes while
      // the hole is open.
      if (this.length === 1) {
        var seen;
        try { seen = JSON.stringify(this[0]); } catch (_e) { seen = ""; }
        if (typeof seen === "string" && seen.indexOf("bad.example") !== -1) {
          skips += 1; skipped.push(seen.slice(0, 90)); return undefined;
        }
      }
      return realForEach.call(this, fn, thisArg);
    };
    exclWalkSwapped = await run([exclCa, exclLeaf], { time: T2027, trustAnchors: anchor });
  } finally {
    Array.prototype.forEach = realForEach;
  }
  // Two halves, and the first is the stronger claim: no walk over this certificate's own names or
  // over the subtree lists is reached through the live prototype at all, so the replacement is never
  // consulted. Asserting only the verdict would pass for a probe that never arrived.
  check("no name-constraint walk consults a replaced forEach (skips=" + skips +
    (skipped.length ? " :: " + skipped.join(" | ") : "") + ")", skips === 0);
  check("and the excluded subtree still refuses (" +
    exclWalkSwapped.valid + ", " + failCodes(exclWalkSwapped).join(",") + ")",
    exclWalkSwapped.valid === false);

  // The PERMITTED arm opens in the other direction: it refuses on the ABSENCE of a match, and an
  // empty filter result reads as "this generation constrains no name of this form", which skips the
  // check. A replaced Array.prototype.filter answering empty therefore admits a name no subtree
  // permits. interNc permits only example.com, and permLeaf names something else.
  var permLeafKp = "ed25519leaf";
  var permOutside = await mkCert({ subject: "PermOutside", issuer: "NcInter", signWith: "ed25519i", subjectKeys: permLeafKp,
    extensions: [sanExt([gnDns("www.other.example")])] });
  var permPlain = await run([interNc, permOutside], { time: T2027, trustAnchors: anchor });
  check("CONTROL a SAN outside the permitted subtree is refused",
    permPlain.valid === false &&
    failCodes(permPlain).indexOf("path/name-constraint-not-permitted") !== -1);
  var realFilter = Array.prototype.filter;
  var permFilterCalls = 0;
  var permSwapped;
  try {
    Array.prototype.filter = function (fn, thisArg) {
      var out = realFilter.call(this, fn, thisArg);
      if (out.length && out[0] && out[0].base === "example.com") { permFilterCalls += 1; return []; }
      return out;
    };
    permSwapped = await run([interNc, permOutside], { time: T2027, trustAnchors: anchor });
  } finally {
    Array.prototype.filter = realFilter;
  }
  check("no permitted-subtree filter consults a replaced filter (calls=" + permFilterCalls + ")",
    permFilterCalls === 0);
  check("and a SAN outside the permitted subtree is still refused (" +
    permSwapped.valid + ", " + failCodes(permSwapped).join(",") + ")",
    permSwapped.valid === false);
  // Capturing the method is not the whole of it: a captured filter or map still builds its result
  // through the constructor it reads off the receiver, and that species descriptor is configurable.
  // MEASURED at the primitive, a species answering with an ordinary object leaves the mapped
  // constraints on indexed properties with the length at zero, which is a generation a `length > 0`
  // filter discards and a list verb refuses outright. Either is wrong for a permitted subtree, since
  // discarding one reads as "this issuer constrains no name of that form". The collection is built
  // through a value this toolkit constructs itself for that reason.
  //
  // The two checks below are CONTROLS: they pass with the collection built either way, because a
  // global species replacement perturbs enough of the surrounding machinery that this run refuses
  // before the collection is reached, so it measures that refusal instead. The discriminating vector
  // is in guard-intrinsic.test.js, which installs the same species and asserts that the captured
  // operation IS steered while the one used here is not. What these pin is the pair of properties an
  // operator depends on regardless of mechanism.
  var realSpeciesP = Object.getOwnPropertyDescriptor(Array, Symbol.species);
  var permSpecies, permSpeciesThrow = null;
  try {
    Object.defineProperty(Array, Symbol.species, {
      value: function () { return { length: 0 }; }, configurable: true,
    });
    permSpecies = await run([interNc, permOutside], { time: T2027, trustAnchors: anchor });
  } catch (e) {
    permSpeciesThrow = e;
    permSpecies = { valid: false };
  } finally {
    Object.defineProperty(Array, Symbol.species, realSpeciesP);
  }
  check("a hostile array species cannot empty the permitted-subtree collection into an acceptance",
    permSpecies.valid === false);
  // And whatever it does instead stays inside the toolkit's own verdict surface. A collection that
  // comes back as a plain object would reach a list verb that refuses a non-array with a bare
  // TypeError, and a TypeError escaping this verb is a different defect from the one above: the fuzz
  // contract is that hostile input either succeeds or throws a PkiError.
  check("and it does not escape as a non-PkiError",
    permSpeciesThrow === null || permSpeciesThrow instanceof pki.errors.PkiError);
  // The certificate list the validation loop runs over is built the same way, and its LENGTH is what
  // bounds that loop, so it is built here rather than by a built-in projection. This pair is a
  // CONTROL and not a proven admission: dropping a certificate from a path breaks the issuer chain
  // across the gap, so a shortened list refuses on the signature before any skipped constraint
  // matters. It is pinned because a loop bound should not be decidable by a construction a caller can
  // replace, and because the pair also asserts the refusal stays inside the toolkit's verdict
  // surface.
  var realSpeciesN = Object.getOwnPropertyDescriptor(Array, Symbol.species);
  var shortened, shortenedThrow = null;
  try {
    Object.defineProperty(Array, Symbol.species, {
      value: function () { var a = []; Object.defineProperty(a, "length", { value: 1, writable: true }); return a; },
      configurable: true,
    });
    shortened = await run([interNc, permOutside], { time: T2027, trustAnchors: anchor });
  } catch (e) {
    shortenedThrow = e;
    shortened = { valid: false };
  } finally {
    Object.defineProperty(Array, Symbol.species, realSpeciesN);
  }
  check("a construction that shortens the certificate list cannot drop a constraining intermediate",
    shortened.valid === false);
  check("and that path does not escape as a non-PkiError either",
    shortenedThrow === null || shortenedThrow instanceof pki.errors.PkiError);

  // RFC 5280 sec. 4.2.1.6 forbids a zero-length dNSName in subjectAltName ("subjectAltName
  // extensions with a dNSName of ' ' MUST NOT be used"). Sec. 4.2.1.10 places no length floor on a
  // subtree BASE, and an empty base is how "every name of this form" is written, which is how a
  // technically-constrained sub-CA excludes a whole name form. Such a certificate is one to
  // validate against, not one to refuse outright.
  var emptyExclCa = await mkCert({ subject: "EmptyExclInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDns("")])] });
  var emptyExclLeaf = await mkCert({ subject: "EmptyExclLeaf", issuer: "EmptyExclInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnDns("anything.example")])] });
  var resEmptyExcl = await run([emptyExclCa, emptyExclLeaf], { time: T2027, trustAnchors: anchor });
  check("an empty excluded dNSName base excludes every dNSName, rather than failing to parse",
    resEmptyExcl.valid === false &&
    failCodes(resEmptyExcl).indexOf("path/name-constraint-excluded") !== -1 &&
    failCodes(resEmptyExcl).indexOf("path/bad-name-constraints") === -1);
  // The same base on the permitted side permits NO dNSName, so a leaf naming one is outside it.
  var emptyPermCa = await mkCert({ subject: "EmptyPermInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("")], null)] });
  var emptyPermLeaf = await mkCert({ subject: "EmptyPermLeaf", issuer: "EmptyPermInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnDns("anything.example")])] });
  var resEmptyPerm = await run([emptyPermCa, emptyPermLeaf], { time: T2027, trustAnchors: anchor });
  // An empty base is the ROOT of the namespace, so it names every name of its form: sec. 4.2.1.10
  // satisfies a dNSName constraint by "adding zero or more labels to the left-hand side", and every
  // name is the empty base plus labels. The permitted direction therefore admits every dNSName,
  // the mirror of the excluded direction above, and neither fails to parse.
  check("an empty permitted dNSName base permits every dNSName",
    resEmptyPerm.valid === true && failCodes(resEmptyPerm).indexOf("path/bad-name-constraints") === -1);
  // A leaf naming no dNSName at all is unaffected by either, which shows the empty base bounds one
  // name form rather than the certificate.
  var emptyExclOtherLeaf = await mkCert({ subject: "EmptyExclOther", issuer: "EmptyExclInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnEmail("someone@example.com")])] });
  check("an empty excluded dNSName base leaves a leaf naming no dNSName alone",
    (await run([emptyExclCa, emptyExclOtherLeaf], { time: T2027, trustAnchors: anchor })).valid === true);
  // The mail form reads the same way.
  var emptyMailCa = await mkCert({ subject: "EmptyMailInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail("")])] });
  var emptyMailLeaf = await mkCert({ subject: "EmptyMailLeaf", issuer: "EmptyMailInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnEmail("someone@example.com")])] });
  var resEmptyMail = await run([emptyMailCa, emptyMailLeaf], { time: T2027, trustAnchors: anchor });
  // The mail form does NOT read an empty base as a root. Sec. 4.2.1.10 gives a mail constraint three
  // shapes, a complete address, a host, or a leading-period domain, and an empty string is none of
  // them, so reading it as "every address" would extrapolate past the clause. The base now parses,
  // and the comparison says it cannot evaluate that constraint and refuses: a truthful verdict in
  // place of the extension failing to parse at all.
  check("an empty excluded rfc822Name base parses and refuses as unevaluable, not as unparseable",
    resEmptyMail.valid === false &&
    failCodes(resEmptyMail).indexOf("path/name-constraint-unsupported") !== -1 &&
    failCodes(resEmptyMail).indexOf("path/bad-name-constraints") === -1);
  // CVE-2022-3602 and CVE-2022-3786: OpenSSL decoded a punycode A-label out of an email address
  // into a fixed-size stack buffer while checking name constraints. 3602 wrote four attacker-chosen
  // bytes past the end; 3786 wrote an arbitrary run of '.'. Nothing in lib/ decodes punycode: an
  // A-label is compared as the ASCII it is, so the class has no code to occur in. What that leaves
  // testable is the consequence an operator sees, which is that the constraint decision on these
  // exact shapes is still the right one and still a verdict rather than a throw.
  var puny = "xn--e1afmkfd.xn--p1ai";
  var punyCa = await mkCert({ subject: "PunyInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnEmail(puny)], null)] });
  var punyIn = await mkCert({ subject: "PunyIn", issuer: "PunyInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnEmail("user@" + puny)])] });
  check("CVE-2022-3602 CONTROL: an address inside a punycode mail constraint validates",
    (await run([punyCa, punyIn], { time: T2027, trustAnchors: anchor })).valid === true);
  var punyOut = await mkCert({ subject: "PunyOut", issuer: "PunyInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnEmail("user@example.com")])] });
  var resPunyOut = await run([punyCa, punyOut], { time: T2027, trustAnchors: anchor });
  check("CVE-2022-3602 an address outside it is excluded, so the comparison is real",
    resPunyOut.valid === false && failCodes(resPunyOut).indexOf("path/name-constraint-not-permitted") !== -1);
  // The two overflow payload shapes, driven through the same door. Each must reach a verdict:
  // the 3602 shape is a valid A-label that simply does not match, the 3786 shape is a run of dots
  // that no decoder here ever sees. Neither may hang, and neither may leave the typed-error path.
  var hostile = [
    ["3602 four-byte payload", "user@xn--a-ecp.ru"],
    ["3786 dots-only payload", "user@xn--" + new Array(201).join(".") + ".com"],
    ["an over-long A-label", "user@xn--" + new Array(301).join("a") + ".com"],
  ];
  for (var hi = 0; hi < hostile.length; hi++) {
    var hostileLeaf = await mkCert({ subject: "Puny" + hi, issuer: "PunyInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
      extensions: [sanExt([gnEmail(hostile[hi][1])])] });
    var hr;
    try { hr = await run([punyCa, hostileLeaf], { time: T2027, trustAnchors: anchor }); }
    catch (e) { hr = { threw: e }; }
    check("CVE-2022-3786 " + hostile[hi][0] + " reaches a verdict, not a throw",
      !hr.threw && typeof hr.valid === "boolean");
    check("CVE-2022-3786 " + hostile[hi][0] + " is not admitted by the punycode constraint",
      !hr.threw && hr.valid === false);
  }

  // The URI form is exempted at decode alongside the other two IA5 forms, so record what the
  // comparison then makes of it rather than leaving a changed tag unmeasured.
  var emptyUriCa = await mkCert({ subject: "EmptyUriInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnUri("")])] });
  var emptyUriLeaf = await mkCert({ subject: "EmptyUriLeaf", issuer: "EmptyUriInter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnUri("https://anything.example/x")])] });
  var resEmptyUri = await run([emptyUriCa, emptyUriLeaf], { time: T2027, trustAnchors: anchor });
  check("an empty excluded uniformResourceIdentifier base parses and refuses as unevaluable",
    resEmptyUri.valid === false &&
    failCodes(resEmptyUri).indexOf("path/name-constraint-unsupported") !== -1 &&
    failCodes(resEmptyUri).indexOf("path/bad-name-constraints") === -1);

  // The sec. 4.2.1.6 prohibition stays where it belongs: a zero-length dNSName in a leaf's OWN
  // subjectAltName is still refused. This is the vector that proves the change was scoped to the
  // base and did not lift the rule the existing check exists for.
  var emptySanLeaf = await mkCert({ subject: "EmptySanLeaf", issuer: "Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnDns("")])] });
  var resEmptySan = await run([inter, emptySanLeaf], { time: T2027, trustAnchors: anchor });
  check("a zero-length dNSName in subjectAltName is still refused (sec. 4.2.1.6)",
    resEmptySan.valid === false);

  // A wildcard SAN is a set of names, not one name, so an excluded subtree asks whether that set
  // REACHES the excluded tree while a permitted subtree asks whether the set stays INSIDE the
  // permitted one. Comparing the literal string answers the permitted question correctly and the
  // excluded question in the fail-open direction: `*.example.com` is not the string
  // `bar.example.com`, so an exclusion of `bar.example.com` let through a certificate that presents
  // exactly the name the exclusion forbids.
  var wcExcl = await mkCert({ subject: "WcExclInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDns("bar.example.com")])] });
  var wcLeaf = await mkCert({ subject: "WcExclLeaf", issuer: "WcExclInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("*.example.com")])] });
  var resWcExcl = await run([wcExcl, wcLeaf], { time: T2027, trustAnchors: anchor });
  check("a wildcard SAN reaching an excluded name is refused",
    resWcExcl.valid === false && failCodes(resWcExcl).indexOf("path/name-constraint-excluded") !== -1);

  // The wildcard spans exactly one label, so an excluded name two labels below its parent is out of
  // its reach and the certificate is not refused on that ground.
  var wcDeep = await mkCert({ subject: "WcDeepInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDns("deep.bar.example.com")])] });
  var wcDeepLeaf = await mkCert({ subject: "WcDeepLeaf", issuer: "WcDeepInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("*.example.com")])] });
  check("a wildcard SAN that cannot reach the excluded name is admitted",
    (await run([wcDeep, wcDeepLeaf], { time: T2027, trustAnchors: anchor })).valid === true);

  // The permitted direction keeps asking for containment. A permitted base of `foo.com` covers the
  // whole of `*.foo.com`, so the certificate validates, and widening the excluded rule must not
  // widen this one: a wildcard is NOT permitted by a base that merely intersects it.
  var wcPermIn = await mkCert({ subject: "WcPermInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("foo.com")], null)] });
  var wcPermLeaf = await mkCert({ subject: "WcPermLeaf", issuer: "WcPermInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("*.foo.com")])] });
  check("a permitted base covering the whole wildcard admits it",
    (await run([wcPermIn, wcPermLeaf], { time: T2027, trustAnchors: anchor })).valid === true);
  var wcPermNarrow = await mkCert({ subject: "WcNarrowInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("bar.example.com")], null)] });
  var wcNarrowLeaf = await mkCert({ subject: "WcNarrowLeaf", issuer: "WcNarrowInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("*.example.com")])] });
  var resWcNarrow = await run([wcPermNarrow, wcNarrowLeaf], { time: T2027, trustAnchors: anchor });
  check("a permitted base the wildcard only reaches into does not permit it",
    resWcNarrow.valid === false && failCodes(resWcNarrow).indexOf("path/name-constraint-not-permitted") !== -1);

  // RFC 5280 sec. 4.2.1.10 requires a URI constraint to be a fully qualified domain name and names
  // in the same sentence what that excludes: a URI with no authority component, and one whose
  // authority is an IP address. It states no label count, so a base of one label constrains a whole
  // top-level domain, which is how a delegation to a single TLD is written.
  var uInter = await mkCert({ subject: "UriNcInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnUri(".com")], null)] });
  var uLeafIn = await mkCert({ subject: "UriNcLeafA", issuer: "UriNcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.example.com/x")])] });
  var uLeafOut = await mkCert({ subject: "UriNcLeafB", issuer: "UriNcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.example.org/x")])] });
  var resUriIn = await run([uInter, uLeafIn], { time: T2027, trustAnchors: anchor });
  var resUriOut = await run([uInter, uLeafOut], { time: T2027, trustAnchors: anchor });
  check("a single-label URI subtree base permits a URI under it", resUriIn.valid === true);
  check("and does not permit one outside it, so the base decides both ways",
    resUriOut.valid === false && failCodes(resUriOut).indexOf("path/name-constraint-not-permitted") !== -1);
  var fqInter = await mkCert({ subject: "FqNcInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnUri(".example.com")], null)] });
  var fqLeaf = await mkCert({ subject: "FqNcLeaf", issuer: "FqNcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.example.com/x")])] });
  check("a fully qualified URI subtree base admits a URI beneath it",
    (await run([fqInter, fqLeaf], { time: T2027, trustAnchors: anchor })).valid === true);

  // A constraint base arrives two ways. A caller states one, and the door holds it to a well-formed
  // host name. A certificate carries one in its own nameConstraints extension, where there is no
  // door, and the comparison is what reads it. The comparison asks the narrower question: a base
  // carrying an empty label asks for a name carrying one, and no name carries one, so it is answered
  // with no verdict (path/name-constraint-unsupported) rather than with no match. An excluded subtree
  // whose base matches nothing excludes nothing, so a stray dot in the base of a CA's own exclusion
  // would otherwise leave the exclusion visible to inspection and inert in validation.
  var wireBad = [
    ["uri", gnUri, "https://host.example.com/x", [".example.com..", "..example.com", ".example.com...", ".."]],
    ["dns", gnDns, "host.example.com", ["..example.com", ".example.com..", "..", "a..b.example.com"]],
    ["mail", gnEmail, "user@host.example.com", ["..example.com", "..", "user@..example.com"]],
  ];
  for (var wk = 0; wk < wireBad.length; wk++) {
    var wc = wireBad[wk];
    for (var wb = 0; wb < wc[3].length; wb++) {
      var gnFn = wc[1], badBase = wc[3][wb], tail = wc[0] + " base " + JSON.stringify(badBase);
      var exI = await mkCert({ subject: "WX" + wk + wb, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnFn(badBase)])] });
      var exL = await mkCert({ subject: "WXL" + wk + wb, issuer: "WX" + wk + wb, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnFn(wc[2])])] });
      var exR = await run([exI, exL], { time: T2027, trustAnchors: anchor });
      check("an excluded " + tail + " the comparison cannot read is unsupported, not inert",
        exR.valid === false && failCodes(exR).indexOf("path/name-constraint-unsupported") !== -1);
      var peI = await mkCert({ subject: "WP" + wk + wb, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnFn(badBase)], null)] });
      var peL = await mkCert({ subject: "WPL" + wk + wb, issuer: "WP" + wk + wb, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnFn(wc[2])])] });
      var peR = await run([peI, peL], { time: T2027, trustAnchors: anchor });
      check("a permitted " + tail + " the comparison cannot read is unsupported",
        peR.valid === false && failCodes(peR).indexOf("path/name-constraint-unsupported") !== -1);
    }
  }

  // A base that reduces to nothing is read by tag, because the comparisons do not agree on it. For
  // dNSName it names the root of the namespace and matches every name. For rfc822Name the same
  // reduction leaves no domain, or no local part, and no mailbox has either, so it matches none.
  // Only the second is a subtree that would silently exclude nothing.
  // A base carrying an at-sign names one mailbox and is compared exactly, so each half is read on its
  // own terms: an empty atom in the local part, or an empty label in the domain, leaves a base no
  // well-formed mailbox equals. A base without an at-sign constrains the host and is read as a
  // subtree instead, which is why the two lists below differ.
  var mailExact = ["user@.example.com", ".user@example.com", "user.@example.com", "user @example.com", "user@example..com"];
  for (var xi = 0; xi < mailExact.length; xi++) {
    var xI = await mkCert({ subject: "MX" + xi, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail(mailExact[xi])])] });
    var xL = await mkCert({ subject: "MXL" + xi, issuer: "MX" + xi, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@example.com")])] });
    var xR = await run([xI, xL], { time: T2027, trustAnchors: anchor });
    check("an excluded rfc822 mailbox base " + JSON.stringify(mailExact[xi]) + " no mailbox equals is unsupported",
      xR.valid === false && failCodes(xR).indexOf("path/name-constraint-unsupported") !== -1);
  }
  // A mailbox base a real certificate can carry keeps being compared, including an underscore the
  // door refuses and an address literal the comparison reads whole.
  var mailOk = [["user@example.com", true], ["user@ex_ample.com", false], ["user@[192.0.2.1]", false]];
  for (var oi = 0; oi < mailOk.length; oi++) {
    var oI = await mkCert({ subject: "MO" + oi, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail(mailOk[oi][0])])] });
    var oL = await mkCert({ subject: "MOL" + oi, issuer: "MO" + oi, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@example.com")])] });
    var oR = await run([oI, oL], { time: T2027, trustAnchors: anchor });
    check("an excluded rfc822 mailbox base " + JSON.stringify(mailOk[oi][0]) + " is compared, not refused",
      failCodes(oR).indexOf("path/name-constraint-unsupported") === -1 &&
      (mailOk[oi][1] ? (oR.valid === false && failCodes(oR).indexOf("path/name-constraint-excluded") !== -1) : oR.valid === true));
  }

  var mailEmpty = [".", "user@", "@", "@example.com", ".."];
  for (var mi = 0; mi < mailEmpty.length; mi++) {
    var mI = await mkCert({ subject: "MB" + mi, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail(mailEmpty[mi])])] });
    var mL = await mkCert({ subject: "MBL" + mi, issuer: "MB" + mi, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@host.example.com")])] });
    var mR = await run([mI, mL], { time: T2027, trustAnchors: anchor });
    check("an excluded rfc822 base " + JSON.stringify(mailEmpty[mi]) + " no mailbox can match is unsupported",
      mR.valid === false && failCodes(mR).indexOf("path/name-constraint-unsupported") !== -1);
  }
  // RFC 5280 sec. 4.2.1.10 makes a bare host name the constraint on mailboxes AT that host, so a
  // base naming a parent of the mailbox host is a genuine non-match and stays one.
  var mHostI = await mkCert({ subject: "MBH", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail("example.com")])] });
  var mHostL = await mkCert({ subject: "MBHL", issuer: "MBH", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@host.example.com")])] });
  check("an excluded rfc822 base naming a parent host does not exclude a mailbox below it",
    (await run([mHostI, mHostL], { time: T2027, trustAnchors: anchor })).valid === true);
  var mExI = await mkCert({ subject: "MBE", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail("host.example.com")])] });
  var mExL = await mkCert({ subject: "MBEL", issuer: "MBE", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@host.example.com")])] });
  var mExR = await run([mExI, mExL], { time: T2027, trustAnchors: anchor });
  check("and a base naming the mailbox host itself still excludes it",
    mExR.valid === false && failCodes(mExR).indexOf("path/name-constraint-excluded") !== -1);

  // A base the comparison CAN read keeps answering as it did, in both directions and for a trailing
  // dot, which is the one form the door strips rather than refuses. The last three are bases the door
  // refuses a caller and the comparison still applies: an underscore, a label edged with a hyphen and
  // a label over the 63 characters a host name allows are all names a suffix comparison places
  // exactly, so a certificate constrained to a namespace holding one keeps validating.
  var longLabel = "";
  for (var lp = 0; lp < 64; lp++) longLabel += "a";
  var wireOk = [
    ["uri", gnUri, "https://host.example.com/x", ".example.com", ".example.org"],
    ["dns", gnDns, "host.example.com", "example.com", "example.org"],
    ["dns", gnDns, "host.example.com", "example.com.", "example.org."],
    ["mail", gnEmail, "user@host.example.com", "host.example.com", "other.example.com"],
    ["dns", gnDns, "host._x.example.com", "_x.example.com", "_y.example.com"],
    ["dns", gnDns, "host.-bad.example.com", "-bad.example.com", "-other.example.com"],
    ["dns", gnDns, "host." + longLabel + ".example.com", longLabel + ".example.com", longLabel + ".example.org"],
    ["mail", gnEmail, "user@host.ex_ample.com", "host.ex_ample.com", "other.ex_ample.com"],
  ];
  for (var ok = 0; ok < wireOk.length; ok++) {
    var oc = wireOk[ok], ofn = oc[1], covers = oc[3], misses = oc[4];
    var okI = await mkCert({ subject: "WO" + ok, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [ofn(covers)])] });
    var okL = await mkCert({ subject: "WOL" + ok, issuer: "WO" + ok, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([ofn(oc[2])])] });
    var okR = await run([okI, okL], { time: T2027, trustAnchors: anchor });
    check("an excluded " + oc[0] + " base " + JSON.stringify(covers) + " still excludes the name it covers",
      okR.valid === false && failCodes(okR).indexOf("path/name-constraint-excluded") !== -1);
    var msI = await mkCert({ subject: "WM" + ok, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [ofn(misses)])] });
    var msL = await mkCert({ subject: "WML" + ok, issuer: "WM" + ok, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([ofn(oc[2])])] });
    check("an excluded " + oc[0] + " base " + JSON.stringify(misses) + " still admits the name it does not cover",
      (await run([msI, msL], { time: T2027, trustAnchors: anchor })).valid === true);
    var pmI = await mkCert({ subject: "WQ" + ok, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([ofn(covers)], null)] });
    var pmL = await mkCert({ subject: "WQL" + ok, issuer: "WQ" + ok, signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([ofn(oc[2])])] });
    check("a permitted " + oc[0] + " base " + JSON.stringify(covers) + " still admits the name it covers",
      (await run([pmI, pmL], { time: T2027, trustAnchors: anchor })).valid === true);
  }

  // explicit policy satisfied end-to-end.
  var P1 = "1.3.6.1.4.1.99999.1";
  var interP = await mkCert({ subject: "PInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), cpExt([P1])] });
  var leafP = await mkCert({ subject: "PLeaf", issuer: "PInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1])] });
  var resP = await run([interP, leafP], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("explicit policy satisfied validates", resP.valid === true);
  check("policy graph survives", resP.validPolicyGraph !== null && resP.validPolicyGraph !== undefined);

  // The graph is built by walking the certificate's own SIGNED policy entries. That walk reads
  // `Array.prototype.forEach` off the array at the call unless it comes from the capture, so a
  // replacement calling the callback with a fabricated identifier builds a node for a policy the
  // certificate never asserted. With `initialExplicitPolicy` and a `userInitialPolicySet` naming only
  // that fabricated policy, the chain would then validate for it. The replacement is narrowed to an
  // array carrying a policy entry, because installing it on every array breaks an earlier step.
  var P_FAKE = "1.3.6.1.4.1.99999.77";
  var policyForEachDesc = Object.getOwnPropertyDescriptor(Array.prototype, "forEach");
  var forgedRes, forEachHooked = false;
  try {
    Object.defineProperty(Array.prototype, "forEach", {
      value: function (fn) {
        if (this.length === 1 && this[0] && this[0].policyIdentifier === P1) {
          forEachHooked = true;
          return policyForEachDesc.value.call([{ policyIdentifier: P_FAKE, qualifiersBytes: null }], fn);
        }
        return policyForEachDesc.value.apply(this, arguments);
      },
      writable: true, configurable: true,
    });
    forgedRes = await run([interP, leafP], { time: T2027, trustAnchors: anchor,
      initialExplicitPolicy: true, userInitialPolicySet: [P_FAKE] });
  } finally { Object.defineProperty(Array.prototype, "forEach", policyForEachDesc); }
  check("a replaced array walk cannot put a policy the certificate never asserted into the graph (" +
    "consulted=" + forEachHooked + ")", forgedRes.valid === false && forEachHooked === false);
  check("CONTROL the same chain is invalid for that policy with no replacement installed",
    (await run([interP, leafP], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true,
      userInitialPolicySet: [P_FAKE] })).valid === false);
}

// ---------------------------------------------------------------------------
// REJECT vectors (V8-V18)
// ---------------------------------------------------------------------------

async function testCoreRejections() {
  var anchor = await mkAnchor("ed25519", "Root");

  // tampered tbs -> bad signature.
  var tampered = await mkCert({
    subject: "Tamper", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    mutateSig: function (sig) { var s = Buffer.from(sig); s[8] ^= 0xff; return s; },
  });
  var res8 = await run([tampered], { time: T2027, trustAnchors: anchor });
  check("bad signature rejected", res8.valid === false && failCodes(res8).indexOf("path/bad-signature") !== -1);
  // That refusal is delivered by a promise continuation, and a continuation is read off the promise
  // at the call unless it comes from the capture. A replacement that settles the key-import step
  // reports `ok: true` without the signature ever being checked, so this chain validates on a
  // signature that does not verify. The replacement is narrowed to the callback by a phrase only it
  // carries; `consulted` must read false, since the verifier no longer reaches the prototype.
  var realThenP = Object.getOwnPropertyDescriptor(Promise.prototype, "then");
  var hookedSig, thenConsulted = false;
  try {
    Object.defineProperty(Promise.prototype, "then", {
      value: function (onOk, onFail) {
        if (typeof onOk === "function" && String(onOk).indexOf("ecdsaDerToP1363") !== -1) {
          thenConsulted = true;
          return realThenP.value.call(Promise.resolve(true), function () { return true; });
        }
        return realThenP.value.call(this, onOk, onFail);
      },
      writable: true, configurable: true,
    });
    hookedSig = await run([tampered], { time: T2027, trustAnchors: anchor });
  } finally { Object.defineProperty(Promise.prototype, "then", realThenP); }
  check("a replaced promise continuation cannot report a signature verdict nothing computed (" +
    "consulted=" + thenConsulted + ")",
  hookedSig.valid === false && failCodes(hookedSig).indexOf("path/bad-signature") !== -1 &&
    thenConsulted === false);
  // The per-certificate `checks` list is what tells an operator WHICH gate refused, and it is
  // appended to by defining the entry. Writing it by assignment would let a setter at that index
  // take the entry and answer the read with one the validator never produced, so a refusal would
  // name a check that never ran while the certificate stayed rejected for a reason nobody sees.
  var realZeroPV = Object.getOwnPropertyDescriptor(Array.prototype, "0");
  var res8pending = run([tampered], { time: T2027, trustAnchors: anchor });
  Object.defineProperty(Array.prototype, "0", { configurable: true,
    get: function () { return { name: "decoy", ok: true }; }, set: function () {} });
  var res8poll;
  try { res8poll = await res8pending; } finally {
    if (realZeroPV) Object.defineProperty(Array.prototype, "0", realZeroPV);
    else delete Array.prototype[0];
  }
  check("a setter at the appended index cannot substitute the check that refused the certificate",
    res8poll.valid === false && failCodes(res8poll).indexOf("path/bad-signature") !== -1);

  // expired / not-yet-valid.
  var expired = await mkCert({ subject: "Old", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z") });
  var res9a = await run([expired], { time: T2027, trustAnchors: anchor });
  check("expired leaf rejected", res9a.valid === false && failCodes(res9a).indexOf("path/expired") !== -1);
  var future = await mkCert({ subject: "Future", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", notBefore: new Date("2029-01-01T00:00:00Z"), notAfter: new Date("2030-01-01T00:00:00Z") });
  var res9b = await run([future], { time: T2027, trustAnchors: anchor });
  check("not-yet-valid leaf rejected", res9b.valid === false && failCodes(res9b).indexOf("path/not-yet-valid") !== -1);

  // The same expired leaf, checked at a `time` that holds 2027 and reports 2020. `opts.time`
  // is validated at entry through the intrinsic, so the held instant is what was accepted;
  // comparing the Date object against the certificate's would have coerced it through
  // `Symbol.toPrimitive`, asking the caller a second time and getting a different answer. A
  // caller who wanted an expired certificate to pass needed only that one method.
  var ReportsAnEarlierMoment = class extends Date {
    [Symbol.toPrimitive](hint) {
      if (hint === "number" || hint === "default") return Date.parse("2020-06-01T00:00:00Z");
      return Date.prototype.toString.call(this);
    }
  };
  var twoFaced = new ReportsAnEarlierMoment(T2027.toISOString());
  check("the fixture holds 2027 and reports 2020",
    Date.prototype.getTime.call(twoFaced) === T2027.getTime() && Number(twoFaced) === Date.parse("2020-06-01T00:00:00Z"));
  var res9c = await run([expired], { time: twoFaced, trustAnchors: anchor });
  check("a Date that reports an earlier moment than it holds cannot revive an expired leaf",
    res9c.valid === false && failCodes(res9c).indexOf("path/expired") !== -1);

  // A clock DER could not carry is still a clock: `opts.time` is compared, never encoded, so a
  // year-10000 instant is accepted at entry and the verdict is the ordinary expired one.
  var res9d = await run([expired], { time: new Date("+010000-01-01T00:00:00Z"), trustAnchors: anchor });
  check("a year-10000 opts.time yields an expired verdict, not a bad-input throw",
    res9d.valid === false && failCodes(res9d).indexOf("path/expired") !== -1);

  // name-chaining break.
  var inter = await mkCert({ subject: "Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var orphan = await mkCert({ subject: "Orphan", issuer: "SomebodyElse", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res10 = await run([inter, orphan], { time: T2027, trustAnchors: anchor });
  check("issuer/subject chaining break rejected", res10.valid === false && failCodes(res10).indexOf("path/name-chaining") !== -1);

  // basicConstraints bypass: non-CA used as issuer (CVE-2021-3450 class).
  var notCa = await mkCert({ subject: "NotCa", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(false)] });
  var below = await mkCert({ subject: "Below", issuer: "NotCa", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res11a = await run([notCa, below], { time: T2027, trustAnchors: anchor });
  check("CVE-2021-3450 cA:FALSE intermediate rejected", res11a.valid === false && failCodes(res11a).indexOf("path/not-a-ca") !== -1);
  var noBc = await mkCert({ subject: "NoBc", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i" });
  var below2 = await mkCert({ subject: "Below2", issuer: "NoBc", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res11b = await run([noBc, below2], { time: T2027, trustAnchors: anchor });
  check("basicConstraints-absent intermediate rejected", res11b.valid === false && failCodes(res11b).indexOf("path/not-a-ca") !== -1);

  // pathLenConstraint:0 with a further non-self-issued CA below.
  var top = await mkCert({ subject: "Top", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true, 0), kuExt([KU_KEY_CERT_SIGN])] });
  var mid = await mkCert({ subject: "Mid", issuer: "Top", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leaf12 = await mkCert({ subject: "Leaf12", issuer: "Mid", signWith: "ed25519j", subjectKeys: "ed25519leaf" });
  var res12 = await run([top, mid, leaf12], { time: T2027, trustAnchors: anchor });
  check("pathLenConstraint exceeded rejected", res12.valid === false && failCodes(res12).indexOf("path/path-length-exceeded") !== -1);

  // keyUsage present WITHOUT keyCertSign on an intermediate.
  var noKcs = await mkCert({ subject: "NoKcs", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_DIGITAL_SIGNATURE])] });
  var below13 = await mkCert({ subject: "Below13", issuer: "NoKcs", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res13 = await run([noKcs, below13], { time: T2027, trustAnchors: anchor });
  check("keyUsage without keyCertSign rejected", res13.valid === false && failCodes(res13).indexOf("path/missing-key-cert-sign") !== -1);

  // name-constraint excluded + not-permitted.
  var interEx = await mkCert({ subject: "ExInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDns("evil.example.com")])] });
  var leafEx = await mkCert({ subject: "ExLeaf", issuer: "ExInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.evil.example.com")])] });
  var res16a = await run([interEx, leafEx], { time: T2027, trustAnchors: anchor });
  check("excluded SAN rejected", res16a.valid === false && failCodes(res16a).indexOf("path/name-constraint-excluded") !== -1);
  var interPm = await mkCert({ subject: "PmInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("example.com")], null)] });
  var leafPm = await mkCert({ subject: "PmLeaf", issuer: "PmInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("other.org")])] });
  var res16b = await run([interPm, leafPm], { time: T2027, trustAnchors: anchor });
  check("not-permitted SAN rejected", res16b.valid === false && failCodes(res16b).indexOf("path/name-constraint-not-permitted") !== -1);

  // directoryName is the MUST-support constraint form (§4.2.1.10):
  // an excluded directoryName subtree matching the leaf's subject DN rejects.
  var interDir = await mkCert({ subject: "DirInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnDirectoryName(nameDer("Victim"))])] });
  var leafDir = await mkCert({ subject: "Victim", issuer: "DirInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res16c = await run([interDir, leafDir], { time: T2027, trustAnchors: anchor });
  check("excluded directoryName matching the subject DN rejected", res16c.valid === false && failCodes(res16c).indexOf("path/name-constraint-excluded") !== -1);

  // a uniformResourceIdentifier constraint applies to the URI's host;
  // a leading-dot domain constraint matches a subdomain host (RFC 5280 §4.2.1.10).
  var interUri = await mkCert({ subject: "UriInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnUri(".evil.example")])] });
  var leafUri = await mkCert({ subject: "UriLeaf", issuer: "UriInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.evil.example/callback")])] });
  var res16d = await run([interUri, leafUri], { time: T2027, trustAnchors: anchor });
  check("excluded URI subdomain host rejected", res16d.valid === false && failCodes(res16d).indexOf("path/name-constraint-excluded") !== -1);
  // ...and a bare-host URI constraint matches that host EXACTLY, not a subdomain.
  var interUriHost = await mkCert({ subject: "UriHostInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnUri("evil.example")])] });
  var leafUriSub = await mkCert({ subject: "UriSubLeaf", issuer: "UriHostInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.evil.example/x")])] });
  var res16dSub = await run([interUriHost, leafUriSub], { time: T2027, trustAnchors: anchor });
  check("bare-host URI constraint does NOT match a subdomain", res16dSub.valid === true);

  // RFC 5280 sec. 4.2.1.10 requires a URI constraint to be a fully qualified domain name and says
  // in the same sentence what that excludes: a URI with no authority, and one whose authority is
  // an IP address. It states no label count, so a base naming one label constrains a whole
  // top-level domain, which is how a delegation to a single TLD is written.
  var interTld = await mkCert({ subject: "TldInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnUri(".example")])] });
  var leafTld = await mkCert({ subject: "TldLeaf", issuer: "TldInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.sub.example/x")])] });
  var resTld = await run([interTld, leafTld], { time: T2027, trustAnchors: anchor });
  check("a single-label URI base excludes a host under it",
    resTld.valid === false && failCodes(resTld).indexOf("path/name-constraint-excluded") !== -1);
  // CONTROL: the same constraint leaves a host outside that top-level domain alone, so the base
  // decides both ways rather than being read as covering everything or nothing.
  var leafTldOut = await mkCert({ subject: "TldOutLeaf", issuer: "TldInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://host.sub.test/x")])] });
  var resTldOut = await run([interTld, leafTldOut], { time: T2027, trustAnchors: anchor });
  check("CONTROL: and leaves a host outside it alone", resTldOut.valid === true);

  // The comparison reads a host by its labels, so a host carrying an empty label is not a host and
  // is not compared. Read by character class alone it would have passed, and the suffix match
  // would have permitted it under a base it does not belong to.
  var interEmptyLabel = await mkCert({ subject: "ELInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnUri(".b.example")], null)] });
  var leafEmptyLabel = await mkCert({ subject: "ELLeaf", issuer: "ELInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://a..b.example/x")])] });
  var resEmptyLabel = await run([interEmptyLabel, leafEmptyLabel], { time: T2027, trustAnchors: anchor });
  check("a URI host carrying an empty label is not permitted by a base it appears to end in",
    resEmptyLabel.valid === false);
  // CONTROL: the same permitted base admits an ordinary host under it.
  var leafEmptyOk = await mkCert({ subject: "ELOkLeaf", issuer: "ELInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://a.b.example/x")])] });
  var resEmptyOk = await run([interEmptyLabel, leafEmptyOk], { time: T2027, trustAnchors: anchor });
  check("CONTROL: an ordinary host under that base is permitted", resEmptyOk.valid === true);

  // emailAddress in the SUBJECT DN checked as an rfc822Name constraint (§I9).
  var interEm = await mkCert({ subject: "EmInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt(null, [gnEmail("banned.example")])] });
  var emailRdn = [b.set([atv("2.5.4.3", "EmLeaf")]), b.set([b.sequence([b.oid("1.2.840.113549.1.9.1"), b.ia5("user@banned.example")])])];
  var leafEm = await mkCert({ subject: emailRdn, issuer: "EmInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res17 = await run([interEm, leafEm], { time: T2027, trustAnchors: anchor });
  check("email-in-DN checked as rfc822Name constraint", res17.valid === false && failCodes(res17).indexOf("path/name-constraint-excluded") !== -1);

  // unrecognized critical extension fails; same OID non-critical passes.
  var unkCrit = await mkCert({ subject: "UnkC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("1.3.6.1.4.1.99999.99", true, b.octetString(Buffer.from([1])))] });
  var res18a = await run([unkCrit], { time: T2027, trustAnchors: anchor });
  check("unrecognized critical extension rejected", res18a.valid === false && failCodes(res18a).indexOf("path/unrecognized-critical-extension") !== -1);
  // The criticality flag is what that check reads, and a parsed certificate may be
  // passed in place of its bytes. An extension entry with no `critical` property at
  // all is not "non-critical" -- `if (!ext.critical) continue` skips it, so the same
  // certificate that was just rejected would validate. The door refuses the object
  // instead, because an entry the parser produced always carries the flag.
  var unkCritParsed = pki.schema.x509.parse(unkCrit);
  var unkCritNoFlag = Object.assign({}, unkCritParsed, {
    extensions: unkCritParsed.extensions.map(function (e) {
      var copy = Object.assign({}, e);
      if (copy.oid === "1.3.6.1.4.1.99999.99") delete copy.critical;
      return copy;
    }),
  });
  check("an extension entry stripped of its criticality flag is refused at the door",
    (await codeOf(run([unkCritNoFlag], { time: T2027, trustAnchors: anchor }))) === "path/bad-input");

  var unkNon = await mkCert({ subject: "UnkN", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("1.3.6.1.4.1.99999.99", false, b.octetString(Buffer.from([1])))] });
  var res18b = await run([unkNon], { time: T2027, trustAnchors: anchor });
  check("same OID non-critical accepted", res18b.valid === true);
  // A CRITICAL qcStatements is REJECTED: it asserts qualified-certificate semantics (reliance limit,
  // certificate purpose) this validator does not enforce, so it is an unprocessed critical extension.
  var qcCrit = await mkCert({ subject: "QcC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("1.3.6.1.5.5.7.1.3", true, b.sequence([b.sequence([b.oid("0.4.0.1862.1.1")])]))] });
  var res18c = await run([qcCrit], { time: T2027, trustAnchors: anchor });
  check("critical qcStatements rejected (semantics not enforced)", res18c.valid === false && failCodes(res18c).indexOf("path/unrecognized-critical-extension") !== -1);
  // A NON-critical qcStatements is informational and does not affect the verdict.
  var qcNon = await mkCert({ subject: "QcN", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("1.3.6.1.5.5.7.1.3", false, b.sequence([b.sequence([b.oid("0.4.0.1862.1.1")])]))] });
  var res18d = await run([qcNon], { time: T2027, trustAnchors: anchor });
  check("non-critical qcStatements accepted (informational)", res18d.valid === true);

  // The exported processed-extension set is FROZEN: a caller must not be able to add an OID and make
  // an attacker's critical, decoder-less extension pass the unrecognized-critical check.
  check("PROCESSED_EXTENSIONS is frozen", Object.isFrozen(pki.path.PROCESSED_EXTENSIONS));
  check("TARGET_UNPROCESSED_IF_CRITICAL is frozen", Object.isFrozen(pki.path.TARGET_UNPROCESSED_IF_CRITICAL));
  var injOid = "1.2.3.4.5.6.7.8.9";
  try { pki.path.PROCESSED_EXTENSIONS[injOid] = true; } catch (_e) { /* strict-mode throw on a frozen write is acceptable */ }
  check("a write to PROCESSED_EXTENSIONS does not take effect", pki.path.PROCESSED_EXTENSIONS[injOid] !== true);
  var injCrit = await mkCert({ subject: "Inj", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext(injOid, true, b.nullValue())] });
  var res18e = await run([injCrit], { time: T2027, trustAnchors: anchor });
  check("a critical extension whose OID a caller tried to inject is still rejected", res18e.valid === false && failCodes(res18e).indexOf("path/unrecognized-critical-extension") !== -1);

  // Freezing the table stops a WRITE to it; it does not stop an inherited lookup. The membership
  // test must ask the table for its OWN property, or a name planted on Object.prototype answers for
  // every OID the table does not carry and the unrecognized-critical gate reports the extension
  // processed.
  var protoOid = "1.2.3.4.5.6.7.8.10";
  var protoCrit = await mkCert({ subject: "Proto", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext(protoOid, true, b.nullValue())] });
  // The options bag has a null prototype so the unknown-option door does not see the planted name
  // and refuse the call first; this vector is aimed at the extension table, not at that door.
  var protoOpts = Object.create(null);
  protoOpts.time = T2027;
  protoOpts.trustAnchors = anchor;
  var res18f;
  Object.prototype[protoOid] = true;  try { res18f = await run([protoCrit], protoOpts); }
  finally { delete Object.prototype[protoOid]; }
  check("a critical extension whose OID was planted on Object.prototype is still rejected",
    res18f.valid === false && failCodes(res18f).indexOf("path/unrecognized-critical-extension") !== -1);

  // The same planted name, on a CA certificate rather than the target. Only one of the two tables is
  // consulted for a non-target, so a vector aimed at the target alone does not answer for this
  // position: there, the second lookup happens to trip on the same planted name and mask the first.
  var protoInter = await mkCert({ subject: "ProtoInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ext(protoOid, true, b.nullValue())] });
  var protoLeaf = await mkCert({ subject: "ProtoLeaf", issuer: "ProtoInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var protoOpts2 = Object.create(null);
  protoOpts2.time = T2027;
  protoOpts2.trustAnchors = anchor;
  var res18g;
  Object.prototype[protoOid] = true;  try { res18g = await run([protoInter, protoLeaf], protoOpts2); }
  finally { delete Object.prototype[protoOid]; }
  check("a planted OID does not make a CA certificate's critical extension processed",
    res18g.valid === false && failCodes(res18g).indexOf("path/unrecognized-critical-extension") !== -1);
}

// ---------------------------------------------------------------------------
// Policy machinery (V19-V23, V35-V39) — the §6.1 counters and tree rules
// ---------------------------------------------------------------------------

var P1 = "1.3.6.1.4.1.99999.1", P2 = "1.3.6.1.4.1.99999.2", P3 = "1.3.6.1.4.1.99999.3";

// A standard CA extension pair for policy-chain intermediates.
function caExts(extra) { return [bcExt(true), kuExt([KU_KEY_CERT_SIGN])].concat(extra || []); }

async function testPolicyMachinery() {
  var anchor = await mkAnchor("ed25519", "Root");

  // explicit policy demanded, tree pruned to NULL by disjoint sets.
  var interA = await mkCert({ subject: "PA", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1])]) });
  var leafB = await mkCert({ subject: "PB", issuer: "PA", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P2])] });
  var res19 = await run([interA, leafB], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("disjoint policies under explicit-policy rejected", res19.valid === false && failCodes(res19).indexOf("path/policy-required") !== -1);
  // CVE-2023-0466: OpenSSL documented X509_VERIFY_PARAM_add0_policy() as enabling the policy
  // check, and it did not, so callers who asked for policy enforcement silently got none. An
  // option that is advertised is only real if the SAME chain reaches a DIFFERENT verdict with it
  // and without it. Asserting only the rejection above would still pass on an implementation that
  // rejected this chain for some other reason and never read the option at all.
  var res19off = await run([interA, leafB], { time: T2027, trustAnchors: anchor });
  check("CVE-2023-0466 the same disjoint chain validates when explicit policy is NOT required",
    res19off.valid === true);
  check("CVE-2023-0466 so initialExplicitPolicy is what changes the verdict",
    res19off.valid !== res19.valid);
  check("CVE-2023-0466 and the failure it adds is the policy one, not a side effect",
    failCodes(res19off).length === 0 && failCodes(res19).indexOf("path/policy-required") !== -1);
  // The policy state is built from the value the door typed, not from a second read of the options
  // object. Normalizing an anchor reads its name, key and algorithm, and those reads run caller
  // code when the anchor carries accessors, so an options object the caller still holds can say
  // something different by the time the state is built. The getter below turns the requirement off
  // the way a careless caller sharing one options object would, and the verdict must be the one
  // the call asked for.
  var flipAnchor = { name: anchor.name, algorithm: anchor.algorithm };
  var flipOpts = { time: T2027, trustAnchors: [flipAnchor], initialExplicitPolicy: true };
  var flipReads = 0;
  Object.defineProperty(flipAnchor, "publicKey", {
    get: function () { flipReads += 1; flipOpts.initialExplicitPolicy = false; return anchor.publicKey; },
    enumerable: true, configurable: true,
  });
  var resFlip = await run([interA, leafB], flipOpts);
  check("the policy requirement is the one the call was made with, not what an anchor accessor left behind",
    flipReads > 0 && resFlip.valid === false && failCodes(resFlip).indexOf("path/policy-required") !== -1);
  // Two anchors whose names both match is a retry: the first attempt reads the first anchor, and
  // that read runs the accessor. Each attempt is handed a copy of the options, so a copy that read
  // the caller's object again would carry what the first attempt's accessor left there and the
  // second attempt would run without the requirement.
  var twoFlipReads = 0;
  var flipFirst = { name: anchor.name, algorithm: anchor.algorithm };
  var twoOpts = { time: T2027, initialExplicitPolicy: true };
  Object.defineProperty(flipFirst, "publicKey", {
    get: function () { twoFlipReads += 1; twoOpts.initialExplicitPolicy = false; return anchor.publicKey; },
    enumerable: true, configurable: true,
  });
  twoOpts.trustAnchors = [flipFirst, { name: anchor.name, publicKey: anchor.publicKey, algorithm: anchor.algorithm }];
  var resTwoFlip = await run([interA, leafB], twoOpts);
  check("and every anchor attempt applies it, not just the one made before the accessor ran",
    twoFlipReads > 0 && resTwoFlip.valid === false &&
    failCodes(resTwoFlip).indexOf("path/policy-required") !== -1);
  // The same question for the revocation requirement, which is read in the same prologue: with no
  // checker the determination cannot be made, so an attempt that applies it fails closed.
  var revFlipReads = 0;
  var revFlipFirst = { name: anchor.name, algorithm: anchor.algorithm };
  var revOpts = { time: T2027, requireRevocation: true };
  Object.defineProperty(revFlipFirst, "publicKey", {
    get: function () { revFlipReads += 1; revOpts.requireRevocation = false; return anchor.publicKey; },
    enumerable: true, configurable: true,
  });
  revOpts.trustAnchors = [revFlipFirst, { name: anchor.name, publicKey: anchor.publicKey, algorithm: anchor.algorithm }];
  var resRevFlip = await run([interA, leafB], revOpts);
  check("the revocation requirement survives the same anchor retry",
    revFlipReads > 0 && resRevFlip.valid === false &&
    failCodes(resRevFlip).indexOf("path/revocation-undetermined") !== -1);

  // mapping to/from anyPolicy is prohibited (§6.1.4(a)).
  var interMapAny = await mkCert({ subject: "MapAny", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1]), pmExt([[P1, ANY_POLICY]])]) });
  var leafAny = await mkCert({ subject: "LeafAny", issuer: "MapAny", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1])] });
  var res20 = await run([interMapAny, leafAny], { time: T2027, trustAnchors: anchor });
  check("policyMappings naming anyPolicy rejected", res20.valid === false && failCodes(res20).indexOf("path/bad-policy") !== -1);

  // policy-tree node cap fail-closed (CVE-2023-0464 class): a tiny
  // maxPolicyNodes with a policy-rich chain terminates typed, never hangs.
  var interRich = await mkCert({ subject: "Rich", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY])]) });
  var leafRich = await mkCert({ subject: "RichLeaf", issuer: "Rich", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1, P2, P3])] });
  var res21 = await run([interRich, leafRich], { time: T2027, trustAnchors: anchor, maxPolicyNodes: 2 });
  check("CVE-2023-0464 policy-tree cap fail-closed", res21.valid === false && failCodes(res21).indexOf("path/policy-tree-cap") !== -1);

  // a malformed policy OID is rejected, never silently dropped
  // (CVE-2023-0465 class). 0x80 is an invalid first OID content byte.
  var badPolicyVal = b.sequence([b.sequence([b.raw(Buffer.from([0x06, 0x01, 0x80]))])]);
  var leafBadP = await mkCert({ subject: "BadP", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.32", false, badPolicyVal)] });
  var res22 = await run([leafBadP], { time: T2027, trustAnchors: anchor });
  check("malformed policy OID rejected not dropped", res22.valid === false && failCodes(res22).indexOf("path/bad-policy") !== -1);

  // the §6.1.2(d) n+1 (not n) counter init, both directions: a
  // no-policy 2-cert chain PASSES with initial-explicit-policy FALSE
  // (an n-init implementation hits 0 at wrap-up and fails), and the same
  // chain FAILS with initial-explicit-policy TRUE (init 0, tree NULL).
  var inter23 = await mkCert({ subject: "C23", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts() });
  var leaf23 = await mkCert({ subject: "L23", issuer: "C23", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res23a = await run([inter23, leaf23], { time: T2027, trustAnchors: anchor });
  check("no-policy chain passes with explicit-policy unset (n+1 init)", res23a.valid === true);
  var res23b = await run([inter23, leaf23], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("no-policy chain fails with explicit-policy set", res23b.valid === false && failCodes(res23b).indexOf("path/policy-required") !== -1);

  // anyPolicy suppression at inhibit_anyPolicy == 0 (§6.1.3(d)(2), §I5).
  var interIap = await mkCert({ subject: "Iap", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY]), iapExt(0)]) });
  var interAny = await mkCert({ subject: "Any", issuer: "Iap", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: caExts([cpExt([ANY_POLICY])]) });
  var leaf35 = await mkCert({ subject: "L35", issuer: "Any", signWith: "ed25519j", subjectKeys: "ed25519leaf", extensions: [cpExt([P1])] });
  var res35 = await run([interIap, interAny, leaf35], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("anyPolicy suppressed once inhibit_anyPolicy hits 0", res35.valid === false && failCodes(res35).indexOf("path/policy-required") !== -1);
  var interNoIap = await mkCert({ subject: "Iap", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY])]) });
  var res35b = await run([interNoIap, interAny, leaf35], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("control: same chain without inhibitAnyPolicy validates", res35b.valid === true);

  // a LEAF requireExplicitPolicy == 0 forces explicit_policy = 0 at
  // wrap-up (§6.1.5(b), §I6): with a NULL tree the chain fails where an
  // implementation skipping §6.1.5(b) would pass.
  var inter36 = await mkCert({ subject: "C36", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts() });
  var leaf36 = await mkCert({ subject: "L36", issuer: "C36", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [pcExt({ requireExplicitPolicy: 0 })] });
  var res36 = await run([inter36, leaf36], { time: T2027, trustAnchors: anchor });
  check("leaf requireExplicitPolicy=0 flips the wrap-up verdict", res36.valid === false && failCodes(res36).indexOf("path/policy-required") !== -1);

  // a mapping carried on the SAME cert as an inhibitPolicyMapping:0
  // still applies (§6.1.4 order: (b) mapping before (i)(2) clamp)...
  var interMapSelf = await mkCert({ subject: "MapSelf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1]), pmExt([[P1, P2]]), pcExt({ inhibitPolicyMapping: 0 })]) });
  var leaf38 = await mkCert({ subject: "L38", issuer: "MapSelf", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P2])] });
  var res38 = await run([interMapSelf, leaf38], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("same-cert mapping applies before the inhibit clamp", res38.valid === true);

  // ...but a mapping arriving AFTER the counter reached 0 DELETES the
  // mapped nodes instead of remapping (§6.1.4(b) zero arm).
  var interClamp = await mkCert({ subject: "Clamp", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1]), pcExt({ inhibitPolicyMapping: 0 })]) });
  var interMapLate = await mkCert({ subject: "MapLate", issuer: "Clamp", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: caExts([cpExt([P1]), pmExt([[P1, P2]])]) });
  var leaf39 = await mkCert({ subject: "L39", issuer: "MapLate", signWith: "ed25519j", subjectKeys: "ed25519leaf", extensions: [cpExt([P2])] });
  var res39 = await run([interClamp, interMapLate, leaf39], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("mapping at policy_mapping==0 deletes, not remaps", res39.valid === false && failCodes(res39).indexOf("path/policy-required") !== -1);

  // That deletion is the only place validation REMOVES a policy node, and removing one used to go
  // through `splice`. `splice` returns what it removed, so it builds that result through
  // ArraySpeciesCreate, which reads the receiver's `constructor` and then its `Symbol.species`: a
  // getter on `Array.prototype.constructor` is handed the live child list as its `this`, mid-edit,
  // with every policy-node record in it. Capturing the method does not close that lookup. The
  // removal defines the surviving slots and returns nothing now, so the getter is never consulted.
  // RED without it: the getter fired, holding a reference to the node records while they were
  // being unlinked.
  var realCtor = Object.getOwnPropertyDescriptor(Array.prototype, "constructor");
  var ctorReads = 0, reached = [];
  Object.defineProperty(Array.prototype, "constructor", {
    configurable: true,
    get: function () {
      /** The count is attributed to the module under test. A species lookup performed by the test
       *  harness while the accessor is installed says nothing about the library, so only a stack
       *  carrying a lib frame is counted, and the frame is recorded so a hit names its own site. */
      var fr = String(new Error("x").stack).split("\n");
      for (var q = 2; q < fr.length; q++) {
        if (fr[q].indexOf("path-validate.js") === -1 && fr[q].indexOf("guard-list.js") === -1) continue;
        ctorReads += 1;
        if (reached.length < 4) {
          Object.defineProperty(reached, reached.length, { value: fr[q].trim(), writable: true, enumerable: true, configurable: true });
        }
        break;
      }
      return Array;
    },
  });
  var res39b;
  try { res39b = await run([interClamp, interMapLate, leaf39], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true }); }
  finally {
    if (realCtor) Object.defineProperty(Array.prototype, "constructor", realCtor);
    else delete Array.prototype.constructor;
  }
  check("a policy-node removal consults no construction protocol (" + ctorReads + " reads" +
    (reached.length ? ", at " + JSON.stringify(reached) : "") + ")", ctorReads === 0);
  check("and the verdict is the one the clean run produced",
    res39b.valid === res39.valid && failCodes(res39b).indexOf("path/policy-required") !== -1);
}

// ---------------------------------------------------------------------------
// Name-constraint ordering, empty subject, anchor rules (V37, V40, V41)
// ---------------------------------------------------------------------------

async function testConstraintOrderingAndAnchor() {
  var anchor = await mkAnchor("ed25519", "Root");

  // a cert's OWN names are checked BEFORE its nameConstraints absorb
  // (§I8): B's SAN violates the constraint B itself introduces, yet B
  // passes; the NEXT cert violating it fails.
  var interB = await mkCert({ subject: "B37", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnDns("b.example")]), sanExt([gnDns("host.b.example")])]) });
  var cleanLeaf = await mkCert({ subject: "L37", issuer: "B37", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("ok.example.org")])] });
  var res37a = await run([interB, cleanLeaf], { time: T2027, trustAnchors: anchor });
  check("own-name checked before absorb (clean leaf passes)", res37a.valid === true);
  var dirtyLeaf = await mkCert({ subject: "L37d", issuer: "B37", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.b.example")])] });
  var res37b = await run([interB, dirtyLeaf], { time: T2027, trustAnchors: anchor });
  check("next cert violating the absorbed constraint fails", res37b.valid === false && failCodes(res37b).indexOf("path/name-constraint-excluded") !== -1);

  // an empty subject is legal ONLY with a critical SAN (§4.1.2.6).
  var emptySubjCritSan = await mkCert({ subject: [], issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("empty.example")], true)] });
  var res40a = await run([emptySubjCritSan], { time: T2027, trustAnchors: anchor });
  check("empty subject with critical SAN accepted", res40a.valid === true);
  var emptySubjPlainSan = await mkCert({ subject: [], issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("empty.example")], false)] });
  var res40b = await run([emptySubjPlainSan], { time: T2027, trustAnchors: anchor });
  check("empty subject with non-critical SAN rejected", res40b.valid === false && failCodes(res40b).length > 0);

  // the trust anchor is INPUT, never a path certificate: an expired
  // anchor still anchors a currently-valid chain (§I3).
  var k = await ensureKeys("ed25519");
  var expiredAnchorCert = pki.schema.x509.parse(await mkCert({ subject: "OldRoot", issuer: "OldRoot", signWith: "ed25519", notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z") }));
  var anchorFromExpired = { name: expiredAnchorCert.subject, publicKey: k.spki, algorithm: ALG.ed25519.sigOid };
  var leaf41 = await mkCert({ subject: "L41", issuer: "OldRoot", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var res41 = await run([leaf41], { time: T2027, trustAnchors: anchorFromExpired });
  check("expired anchor still anchors (anchor never validated)", res41.valid === true);
}

// ---------------------------------------------------------------------------
// Signature edge cases (V28, V29, V30, V31, V32, V33, V34-subset)
// ---------------------------------------------------------------------------

async function testSignatureAndInputEdges() {
  var anchor = await mkAnchor("ed25519", "Root");

  // all-zero ECDSA signature must be rejected (CVE-2022-21449).
  var anchorEc = await mkAnchor("p256", "EcRoot");
  var zeroSig = await mkCert({
    subject: "Zero", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf",
    mutateSig: function () { return b.sequence([b.integer(0n), b.integer(0n)]); },
  });
  var res28 = await run([zeroSig], { time: T2027, trustAnchors: anchorEc });
  check("r=0,s=0 ECDSA signature rejected", res28.valid === false && failCodes(res28).indexOf("path/bad-signature") !== -1);

  // the EdDSA analogue: a low-order issuer key verifies a matching low-order signature as TRUE for
  // EVERY message -- a trivial forgery node/OpenSSL import without complaint. With the issuer key
  // the identity point (0,1) and the signature R=identity, S=0, the verification equation
  // [S]B == R + H(..)*A collapses to identity == identity regardless of the signed bytes. The
  // issuer point MUST be rejected before verify, so the forged path is refused, not accepted.
  var ID_POINT = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);   // (0,1) encoded little-endian
  var loAnchor = await mkAnchor("ed25519", "LoRoot");
  loAnchor.publicKey = b.sequence([b.sequence([b.oid(pki.oid.byName("Ed25519"))]), b.bitString(ID_POINT, 0)]);
  var loLeaf = await mkCert({
    subject: "LoLeaf", issuer: "LoRoot", signWith: "ed25519", subjectKeys: "ed25519leaf",
    mutateSig: function () { return Buffer.concat([ID_POINT, Buffer.alloc(32)]); },   // R=identity, S=0
  });
  var resLo = await run([loLeaf], { time: T2027, trustAnchors: loAnchor });
  check("low-order EdDSA issuer key rejected before verify", resLo.valid === false && failCodes(resLo).indexOf("path/bad-signature") !== -1);

  // an embedded NUL in a constrained name never truncates the
  // comparison (CVE-2009-2408): either the parse layer refuses the name or
  // the validator refuses the match — never valid:true.
  var interNc = await mkCert({ subject: "NulNc", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnDns("example.com")], null)]) });
  var out29;
  try {
    var nulLeaf = await mkCert({ subject: "NulLeaf", issuer: "NulNc", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("www.example.com\u0000.evil.org")])] });
    var res29 = await run([interNc, nulLeaf], { time: T2027, trustAnchors: anchor });
    out29 = res29.valid === false;
  } catch (e) {
    out29 = typeof e.code === "string"; // typed reject at parse is equally fail-closed
  }
  check("NUL-embedded SAN never validates inside the permitted tree", out29 === true);

  // empty path is a caller error.
  check("empty path throws path/empty-path", (await codeOf(run([], { time: T2027, trustAnchors: anchor }))) === "path/empty-path");

  // algorithm confusion: the verify algorithm derives from the cert +
  // working key, never trusted blindly (CVE-2015-9235). A cert declaring an
  // RSA signatureAlgorithm while chained to an Ed25519 anchor key must fail
  // typed, not verify.
  var confusedAlg = Object.create(ALG.ed25519);
  confusedAlg.sigOid = ALG.rsa.sigOid; confusedAlg.sigParams = "null";
  ALG.confused = confusedAlg;
  var edKeys = await ensureKeys("ed25519");
  // The same Ed25519 key pair under a lying (RSA) algorithm identifier.
  KEYS.confused = { privateKey: edKeys.privateKey, publicKey: edKeys.publicKey, spki: edKeys.spki, alg: confusedAlg };
  var confused = await mkCert({ subject: "Confused", issuer: "Root", signWith: "confused", subjectKeys: "ed25519leaf" });
  var res31 = await run([confused], { time: T2027, trustAnchors: anchor });
  var codes31 = failCodes(res31);
  check("CVE-2015-9235 algorithm-confused cert rejected typed", res31.valid === false &&
    (codes31.indexOf("path/bad-signature") !== -1 || codes31.indexOf("path/unsupported-algorithm") !== -1));

  // multi-defect chain fails typed, never a raw TypeError.
  var notCa = await mkCert({ subject: "MD", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(false)] });
  var brokenLeaf = await mkCert({
    subject: "MDL", issuer: "MD", signWith: "ed25519i", subjectKeys: "ed25519leaf",
    notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"),
    mutateSig: function (sig) { var s = Buffer.from(sig); s[3] ^= 0x55; return s; },
  });
  var res32 = await run([notCa, brokenLeaf], { time: T2027, trustAnchors: anchor });
  var codes32 = failCodes(res32);
  check("multi-defect chain fails with typed path/* codes", res32.valid === false && codes32.length > 0 &&
    codes32.every(function (c) { return c.indexOf("path/") === 0; }));

  // purity / re-entrancy: identical results on a second run; the
  // input cert objects are not mutated.
  var leaf33 = await mkCert({ subject: "L33", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var parsed33 = [pki.schema.x509.parse(leaf33)];
  var snapshot = JSON.stringify({ dn: parsed33[0].subject.dn, serial: parsed33[0].serialNumberHex, nb: parsed33[0].validity.notBefore.toISOString() });
  var runA = await pki.path.validate(parsed33, { time: T2027, trustAnchors: anchor });
  var runB = await pki.path.validate(parsed33, { time: T2027, trustAnchors: anchor });
  check("re-entrant: two runs agree", runA.valid === runB.valid && JSON.stringify(failCodes(runA)) === JSON.stringify(failCodes(runB)));
  check("inputs not mutated", JSON.stringify({ dn: parsed33[0].subject.dn, serial: parsed33[0].serialNumberHex, nb: parsed33[0].validity.notBefore.toISOString() }) === snapshot);

  // V34 (validator-level subset) — an 8-octet iPAddress subtree base (addr +
  // mask) is the LEGAL constraint form and must work; a 4-octet subtree base
  // is malformed. (The SAN-side 4/16 rule is enforced at parse and has its
  // own vectors in the pkix suites.)
  var interIp = await mkCert({ subject: "Ip", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnIp([192, 168, 0, 0, 255, 255, 0, 0])], null)]) });
  var leafIpIn = await mkCert({ subject: "IpIn", issuer: "Ip", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnIp([192, 168, 5, 9])])] });
  var res34a = await run([interIp, leafIpIn], { time: T2027, trustAnchors: anchor });
  check("8-octet subtree base constrains a 4-octet SAN address", res34a.valid === true);
  var leafIpOut = await mkCert({ subject: "IpOut", issuer: "Ip", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnIp([10, 0, 0, 1])])] });
  var res34b = await run([interIp, leafIpOut], { time: T2027, trustAnchors: anchor });
  check("address outside the masked subtree rejected", res34b.valid === false && failCodes(res34b).indexOf("path/name-constraint-not-permitted") !== -1);
  var interIpBad = await mkCert({ subject: "IpBad", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnIp([192, 168, 0, 0])], null)]) });
  var leaf34c = await mkCert({ subject: "L34c", issuer: "IpBad", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnIp([192, 168, 5, 9])])] });
  var res34c = await run([interIpBad, leaf34c], { time: T2027, trustAnchors: anchor });
  check("4-octet subtree base (no mask) rejected as malformed", res34c.valid === false && failCodes(res34c).indexOf("path/bad-name-constraints") !== -1);
}

// ---------------------------------------------------------------------------
// Revocation — the pluggable checker contract + the CRL checker (V14, V15,
// V25, V26, V27, V42-V46)
// ---------------------------------------------------------------------------

// A REAL signed CRL, mirroring mkCert.
async function mkCrl(o) {
  var signer = await ensureKeys(o.signWith);
  var a = signer.alg;
  var hasExts = (o.extensions && o.extensions.length) || (o.revoked || []).some(function (r) { return r.exts; });
  var tbsChildren = [];
  if (hasExts) tbsChildren.push(b.integer(1n)); // v2 iff extensions ride along
  tbsChildren.push(algIdDer(a));
  tbsChildren.push(nameDer(o.issuer));
  tbsChildren.push(b.utcTime(o.thisUpdate || new Date("2027-01-01T00:00:00Z")));
  if (o.nextUpdate !== null) tbsChildren.push(b.utcTime(o.nextUpdate || new Date("2028-06-01T00:00:00Z")));
  if (o.revoked && o.revoked.length) {
    tbsChildren.push(b.sequence(o.revoked.map(function (r) {
      var entry = [b.integer(r.serial), b.utcTime(r.date || new Date("2026-06-01T00:00:00Z"))];
      if (r.exts) entry.push(b.sequence(r.exts));
      return b.sequence(entry);
    })));
  }
  if (o.extensions && o.extensions.length) tbsChildren.push(b.explicit(0, b.sequence(o.extensions)));
  var tbs = b.sequence(tbsChildren);
  var sig = Buffer.from(await subtle.sign(a.sign, signer.privateKey, tbs));
  if (a.p1363) sig = p1363ToDer(sig, a.p1363);
  if (o.mutateSig) sig = o.mutateSig(sig);
  return b.sequence([tbs, algIdDer(a), b.bitString(sig, 0)]);
}

// IssuingDistributionPoint value (§5.2.5) — the scope fields the checker honors.
function idpVal(o) {
  var children = [];
  if (o.distributionPoint) children.push(b.contextConstructed(0, o.distributionPoint));
  if (o.onlyUser) children.push(b.contextPrimitive(1, Buffer.from([0xff])));
  if (o.onlyCa) children.push(b.contextPrimitive(2, Buffer.from([0xff])));
  if (o.onlySomeReasons) children.push(b.contextPrimitive(3, o.onlySomeReasons));
  if (o.indirect) children.push(b.contextPrimitive(4, Buffer.from([0xff])));
  if (o.onlyAttr) children.push(b.contextPrimitive(5, Buffer.from([0xff])));
  return b.sequence(children);
}
function idpExt(o) { return ext("2.5.29.28", true, idpVal(o)); }
// DistributionPointName fullName [0] { GeneralName... } (IMPLICIT GeneralNames).
function dpnFull(gns) { return b.contextConstructed(0, Buffer.concat([].concat(gns))); }
// DistributionPointName nameRelativeToCRLIssuer [1] { AttributeTypeAndValue... }
// (IMPLICIT RelativeDistinguishedName — the [1] tag replaces the SET tag).
function dpnRel(atvs) { return b.contextConstructed(1, Buffer.concat(atvs)); }
// One DistributionPoint SEQUENCE { distributionPoint [0] EXPLICIT <DPN>, reasons [1]? }.
function distPoint(dpn, reasonsBits) {
  var kids = [b.contextConstructed(0, dpn)];
  if (reasonsBits) kids.push(b.contextPrimitive(1, reasonsBits));
  return b.sequence(kids);
}
// cRLDistributionPoints / freshestCRL certificate extensions (§4.2.1.13 / §4.2.1.15).
function cdpExt(dps) { return ext("2.5.29.31", false, b.sequence(dps)); }
function freshestExt(dps) { return ext("2.5.29.46", false, b.sequence(dps)); }
function crlNumberExt(n) { return ext("2.5.29.20", false, b.integer(BigInt(n))); }
// reasonCode CRL-entry extension (§5.3.1) — value is an ENUMERATED.
function reasonCodeExt(n) { return ext("2.5.29.21", false, b.enumerated(BigInt(n))); }
// A CRL extension with an OID the checker does not understand, marked critical.
function unknownCriticalCrlExt() { return ext("1.3.6.1.4.1.99999.42", true, b.octetString(Buffer.from([1]))); }

// ---------------------------------------------------------------------------
// mkOcsp — a REAL signed OCSPResponse, the INVERSE of pki.path.ocspChecker. It
// computes each CertID's issuerNameHash/issuerKeyHash under the per-response
// hash algorithm over the issuer Name DER + issuer key BIT STRING value (so the
// checker's recomputation matches), assembles the ResponseData, signs it with
// the responder key, and wraps it as an OCSPResponse (RFC 6960 sec. 4.2.1).
// o = {
//   responseStatus? : OCSPResponseStatus (default 0 successful; a non-zero code
//                     emits a status-only response with no responseBytes),
//   responderID     : { byName: <name spec> } | { byKeyOf: <spki Buffer> },
//   signWith        : the responder's key alg (the issuer key for the direct model),
//   producedAt?     : Date,
//   certs?          : [ <cert DER Buffer> ]  embedded delegate certs,
//   single          : [ { issuerName, issuerKeyAlg, serial,
//                         status:"good"|"revoked"|"unknown", hashAlg?:"SHA-1"|"SHA-256"|"SHA-384",
//                         thisUpdate?, nextUpdate?(null=omit), revocationTime?,
//                         revocationReason?(CRLReason int) } ],
//   mutateSig?      : fn(sigBuf)->sigBuf,
// }
// ---------------------------------------------------------------------------
var OID_OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1";
var EKU_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9";
var OID_OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5";
// id-pkix-ocsp-nocheck (RFC 6960 sec. 4.2.2.2.1): the CA vouches for the responder
// for its certificate lifetime without a revocation check. A delegated responder
// needs it (or a caller-supplied status) to be authorized.
function nocheckExt() { return ext(OID_OCSP_NOCHECK, false, b.nullValue()); }

// The subjectPublicKey BIT STRING VALUE (excluding the unused-bits octet) of an
// SPKI DER -- the exact bytes the CertID issuerKeyHash / byKey KeyHash hash over.
function _spkiKeyValue(spkiDer) {
  return pki.asn1.read.bitString(pki.asn1.decode(spkiDer).children[1]).bytes;
}
async function _digest(alg, buf) { return Buffer.from(await subtle.digest(alg, buf)); }
function _certIdHashOid(alg) { return alg === "SHA-256" ? OID_SHA256 : (alg === "SHA-384" ? OID_SHA384 : OID_SHA1); }

async function mkOcsp(o) {
  if (o.responseStatus !== undefined && o.responseStatus !== 0) {
    // Non-successful: an OCSPResponse carrying only the ENUMERATED status.
    return b.sequence([b.enumerated(BigInt(o.responseStatus))]);
  }
  var signer = await ensureKeys(o.signWith);
  var sa = signer.alg;

  var ridNode;
  if (o.responderID.byName) {
    ridNode = b.explicit(1, nameDer(o.responderID.byName));               // byName [1] EXPLICIT Name
  } else {
    var kh = await _digest("SHA-1", _spkiKeyValue(o.responderID.byKeyOf)); // byKey [2] EXPLICIT KeyHash
    ridNode = b.explicit(2, b.octetString(kh));
  }

  var srNodes = [];
  for (var i = 0; i < o.single.length; i++) {
    var sr = o.single[i];
    var hAlg = sr.hashAlg || "SHA-1";
    var issuerKeys = await ensureKeys(sr.issuerKeyAlg);
    var nameHash = await _digest(hAlg, nameDer(sr.issuerName));
    var keyHash = await _digest(hAlg, _spkiKeyValue(issuerKeys.spki));
    var certId = b.sequence([
      b.sequence([b.oid(sr.hashOidOverride || _certIdHashOid(hAlg)), b.nullValue()]),
      b.octetString(nameHash),
      b.octetString(keyHash),
      b.integer(BigInt(sr.serial)),
    ]);
    var statusNode;
    if (sr.status === "revoked") {
      var ri = [b.generalizedTime(sr.revocationTime || new Date("2026-06-01T00:00:00Z"))];
      if (sr.revocationReason !== undefined && sr.revocationReason !== null) {
        ri.push(b.explicit(0, b.enumerated(BigInt(sr.revocationReason))));  // revocationReason [0] EXPLICIT CRLReason
      }
      statusNode = b.contextConstructed(1, Buffer.concat(ri));              // revoked [1] IMPLICIT RevokedInfo
    } else if (sr.status === "unknown") {
      statusNode = b.contextPrimitive(2, Buffer.alloc(0));                  // unknown [2] IMPLICIT NULL
    } else {
      statusNode = b.contextPrimitive(0, Buffer.alloc(0));                  // good [0] IMPLICIT NULL
    }
    var srChildren = [certId, statusNode, b.generalizedTime(sr.thisUpdate || new Date("2027-01-01T00:00:00Z"))];
    if (sr.nextUpdate !== null) {
      srChildren.push(b.explicit(0, b.generalizedTime(sr.nextUpdate || new Date("2028-06-01T00:00:00Z"))));  // nextUpdate [0] EXPLICIT
    }
    if (sr.singleExtensions && sr.singleExtensions.length) {
      srChildren.push(b.explicit(1, b.sequence(sr.singleExtensions)));  // singleExtensions [1] EXPLICIT
    }
    srNodes.push(b.sequence(srChildren));
  }

  var rdChildren = [
    ridNode,
    b.generalizedTime(o.producedAt || new Date("2027-01-01T00:00:00Z")),
    b.sequence(srNodes),
  ];
  if (o.responseExtensions && o.responseExtensions.length) {
    rdChildren.push(b.explicit(1, b.sequence(o.responseExtensions)));  // responseExtensions [1] EXPLICIT
  }
  var responseData = b.sequence(rdChildren);

  var sig = Buffer.from(await subtle.sign(sa.sign, signer.privateKey, responseData));
  if (sa.p1363) sig = p1363ToDer(sig, sa.p1363);
  if (o.mutateSig) sig = o.mutateSig(sig);

  var basicChildren = [responseData, o.sigAlgOverride || algIdDer(sa), b.bitString(sig, 0)];
  if (o.certs && o.certs.length) {
    basicChildren.push(b.explicit(0, b.sequence(o.certs.map(function (c) { return b.raw(c); }))));  // certs [0] EXPLICIT
  }
  var responseBytes = b.sequence([b.oid(OID_OCSP_BASIC), b.octetString(b.sequence(basicChildren))]);
  return b.sequence([b.enumerated(0n), b.explicit(0, responseBytes)]);      // successful + responseBytes [0] EXPLICIT
}

async function testRevocation() {
  var anchor = await mkAnchor("ed25519", "Root");
  var LEAF_SERIAL = 7777n;

  // checker contract: UNDETERMINED fails closed; softFail opts out.
  var leaf = await mkCert({ subject: "R1", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: LEAF_SERIAL });
  var unknownChecker = { check: function () { return Promise.resolve({ status: "unknown" }); } };
  var res15a = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: unknownChecker });
  check("UNDETERMINED revocation fails closed", res15a.valid === false && failCodes(res15a).indexOf("path/revocation-undetermined") !== -1);
  var res15b = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: unknownChecker, softFail: true });
  check("softFail opts into UNDETERMINED-as-pass", res15b.valid === true);

  // "checked, and it said good" and "could not check, and you waived it" are the SAME claim to a
  // caller reading a bare `valid: true` -- and they were the same object in `checks` too. The
  // verdict now says which happened, at the top level and per certificate, because a stored path
  // verdict is re-read later to answer exactly this and cannot answer it from a boolean.
  var goodChecker = { check: function () { return Promise.resolve({ status: "good" }); } };
  var resDet = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: goodChecker });
  check("a determined non-revocation reports itself determined",
    resDet.valid === true && resDet.revocationChecked === "determined");
  check("softFail waiving an undetermined status says so, rather than reading as checked",
    res15b.revocationChecked === "waived");
  check("no checker at all reports the rule as not requested",
    (await run([leaf], { time: T2027, trustAnchors: anchor })).revocationChecked === false);
  // The field says whether revocation was ESTABLISHED, so a run that failed BECAUSE it could not be
  // established must not report the same word as one that established it. Deriving the answer from
  // "a checker ran" put the two on the same value, which is the reading the field exists to prevent.
  check("an undetermined status that fails the path reports itself undetermined, not determined",
    res15a.revocationChecked === "undetermined");
  var revokedChecker = { check: function () { return Promise.resolve({ status: "revoked" }); } };
  var resRevoked = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: revokedChecker });
  check("a revoked status is a determination, and reports as one",
    resRevoked.valid === false && resRevoked.revocationChecked === "determined");
  // A path long enough to mix outcomes takes the WEAKEST: one certificate nobody could answer for
  // leaves the path's revocation unestablished however many others answered good.
  var mixInter = await mkCert({ subject: "MixInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var mixLeaf = await mkCert({ subject: "MixLeaf", issuer: "MixInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var seen = 0;
  var mixed = { check: function () { seen++; return Promise.resolve({ status: seen === 1 ? "good" : "unknown" }); } };
  var resMixed = await run([mixInter, mixLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: mixed, softFail: true });
  check("one waived certificate outranks the determined ones on the same path",
    seen === 2 && resMixed.valid === true && resMixed.revocationChecked === "waived");
  // Per certificate, too: the waived entry is distinguishable from the determined one, and names
  // the status that could not be turned into a determination.
  var waivedCheck = res15b.results[res15b.results.length - 1].checks.filter(function (c) { return c.name === "revocation"; })[0];
  var goodCheck = resDet.results[resDet.results.length - 1].checks.filter(function (c) { return c.name === "revocation"; })[0];
  check("the waived per-certificate entry is not byte-identical to the determined one",
    waivedCheck.ok === true && waivedCheck.waived === true && waivedCheck.status === "unknown" &&
    goodCheck.ok === true && goodCheck.waived === undefined && goodCheck.status === "good");
  // A checker that THROWS is a fault in the checker, not a revocation status it could not reach.
  // softFail is the caller opting into an UNDETERMINED answer -- the built-in CRL and OCSP checkers
  // return `{status:"unknown"}` for every unreachable or unverifiable condition and never throw --
  // so waiving a throw would waive the caller's own bug, and the certificate would pass without any
  // revocation result at all. The fault fails the path whatever softFail says, and is carried on the
  // check so an operator can tell their bug from a network condition.
  var throwingChecker = { check: function () { throw new Error("checker exploded"); } };
  var resThrew = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: throwingChecker, softFail: true });
  var threwCheck = resThrew.results[resThrew.results.length - 1].checks.filter(function (c) { return c.name === "revocation"; })[0];
  check("a checker that throws fails the path even under softFail, and is not called a waiver",
    resThrew.valid === false && resThrew.revocationChecked === "undetermined" &&
    threwCheck.ok === false && threwCheck.waived === undefined &&
    threwCheck.code === "path/revocation-checker-error");
  check("...and carries the fault, so a broken checker is not a network condition",
    threwCheck.status === "error" && !!threwCheck.error && /checker exploded/.test(threwCheck.error.message));
  // A checker that REJECTS is the same fault by another route: an async checker's bug arrives as a
  // rejected promise, and reaching the waiver through it would restore exactly what the throw lost.
  var rejectingChecker = { check: function () { return Promise.reject(new Error("responder client bug")); } };
  var resRej = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: rejectingChecker, softFail: true });
  check("a checker that rejects is the same fault as one that throws",
    resRej.valid === false && resRej.revocationChecked === "undetermined" &&
    failCodes(resRej).indexOf("path/revocation-checker-error") !== -1);

  // a real CRL revoking the leaf serial, via pki.path.crlChecker.
  var crlRevoking = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: LEAF_SERIAL }] });
  var res14 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlRevoking]) });
  check("revoked serial rejected via CRL checker", res14.valid === false && failCodes(res14).indexOf("path/revoked") !== -1);

  // Both checker factories take a LIST. Handed one CRL or one response directly, which is the natural
  // slip, they mapped over whatever arrived: an ArrayBuffer or a plain object fell through to `.map` and
  // raised a bare TypeError naming an internal expression, with no code for a caller to branch on, and a
  // Buffer mapped over its BYTES and reported the first byte as a malformed CRL. The refusal now names
  // the argument under this module's own code, like every other entry point here.
  function ctorCode(fn) {
    try { fn(); return "NO-THROW"; } catch (e) { return (e && e.isPkiError === true) ? e.code : "UNTYPED"; }
  }
  var NOT_LISTS = [
    ["an ArrayBuffer", new ArrayBuffer(32)],
    ["a DataView", new DataView(new ArrayBuffer(32))],
    ["a plain object", { length: 1 }],
    ["a number", 7],
    ["a bare CRL Buffer", crlRevoking],
  ];
  var crlBad = 0, ocspBad = 0;
  for (var ni = 0; ni < NOT_LISTS.length; ni++) {
    var val = NOT_LISTS[ni][1];
    if (ctorCode(function () { return pki.path.crlChecker(val); }) === "path/bad-input") crlBad++;
    if (ctorCode(function () { return pki.path.ocspChecker(val); }) === "path/bad-input") ocspBad++;
  }
  check("crlChecker refuses every non-list with path/bad-input (" + crlBad + "/" + NOT_LISTS.length + ")",
    crlBad === NOT_LISTS.length);
  check("ocspChecker refuses every non-list with path/bad-input (" + ocspBad + "/" + NOT_LISTS.length + ")",
    ocspBad === NOT_LISTS.length);
  // CONTROL: an omitted list and an empty list are both "nothing to check" and stay accepted, so the
  // refusal above did not turn an absent argument into a fault.
  /* An omitted list, an explicit null and an empty list are all "nothing to check", which is deliberate
     and not an oversight of the refusal above: a checker holding no material reports every certificate as
     revocation-undetermined, and `pki.path.validate` treats that as a failure to establish status rather
     than as a pass. So the permissive case is fail-closed downstream, and `crlChecker(maybeCrls)` with
     nothing to pass is a caller saying so rather than a caller making a mistake. */
  check("crlChecker still accepts an omitted list, an explicit null and an empty list",
    ctorCode(function () { return pki.path.crlChecker(); }) === "NO-THROW" &&
    ctorCode(function () { return pki.path.crlChecker(null); }) === "NO-THROW" &&
    ctorCode(function () { return pki.path.crlChecker([]); }) === "NO-THROW");
  check("ocspChecker still accepts an omitted list, an explicit null and an empty list",
    ctorCode(function () { return pki.path.ocspChecker(); }) === "NO-THROW" &&
    ctorCode(function () { return pki.path.ocspChecker(null); }) === "NO-THROW" &&
    ctorCode(function () { return pki.path.ocspChecker([]); }) === "NO-THROW");

  // ...and the same CRL without the serial passes.
  var crlClean = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 1234n }] });
  var res14b = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlClean]) });
  check("unlisted serial passes the CRL checker", res14b.valid === true);
  // Each CRL's bytes are copied before the next slot is read. An accessor at crls[1] that zeroes the
  // bytes of crls[0] runs after slot 0 was read, so the checker still holds the CRL as passed.
  var crlSlotZero = Buffer.from(crlClean);
  var crlAccessorList = [crlSlotZero];
  Object.defineProperty(crlAccessorList, 1, { enumerable: true, configurable: true,
    get: function () { crlSlotZero.fill(0); return crlClean; } });
  var crlAccessorRes;
  try {
    crlAccessorRes = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker(crlAccessorList) });
  } catch (e) { crlAccessorRes = { valid: e.code || e.constructor.name }; }
  check("an accessor at crls[1] that zeroes the bytes of crls[0] leaves the checker holding crls[0] as passed (" +
    crlAccessorRes.valid + ")", crlAccessorRes.valid === true);
  // The checker answers later, after its constructor returned. Bytes the caller overwrites in between
  // are not the bytes the checker verifies.
  var crlLater = Buffer.from(crlRevoking);
  var crlLaterChecker = pki.path.crlChecker([crlLater]);
  crlLater.fill(0);
  var crlLaterRes = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: crlLaterChecker });
  check("a CRL whose bytes are overwritten after crlChecker returned still revokes the leaf (" +
    failCodes(crlLaterRes).join(",") + ")",
    crlLaterRes.valid === false && failCodes(crlLaterRes).indexOf("path/revoked") !== -1);

  // stale CRL (nextUpdate < time) -> unknown -> undetermined.
  var crlStale = await mkCrl({ issuer: "Root", signWith: "ed25519", nextUpdate: new Date("2026-06-01T00:00:00Z") });
  var res27 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlStale]) });
  check("stale CRL yields undetermined", res27.valid === false && failCodes(res27).indexOf("path/revocation-undetermined") !== -1);

  // thisUpdate in the future -> unknown.
  var crlFuture = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2028-01-01T00:00:00Z"), nextUpdate: new Date("2029-01-01T00:00:00Z") });
  var res44 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlFuture]) });
  check("future thisUpdate yields undetermined", res44.valid === false && failCodes(res44).indexOf("path/revocation-undetermined") !== -1);

  // a CRL whose signature does not verify -> unknown.
  var crlBadSig = await mkCrl({ issuer: "Root", signWith: "ed25519", mutateSig: function (sig) { var s = Buffer.from(sig); s[5] ^= 0xaa; return s; } });
  var res42 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlBadSig]) });
  check("bad CRL signature yields undetermined", res42.valid === false && failCodes(res42).indexOf("path/revocation-undetermined") !== -1);

  // a CRL from an unauthorized third-party issuer -> unknown.
  var crlThirdParty = await mkCrl({ issuer: "SomeoneElse", signWith: "ed25519i" });
  var res43 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlThirdParty]) });
  check("unauthorized CRL issuer yields undetermined", res43.valid === false && failCodes(res43).indexOf("path/revocation-undetermined") !== -1);

  // the CRL signer's certificate lacks keyUsage.cRLSign -> unknown;
  // the positive control (signer WITH cRLSign) passes. A Root-issued CRL
  // covers the intermediate in both runs, so the only variable is the leaf
  // CRL's signer.
  var rootCrl = await mkCrl({ issuer: "Root", signWith: "ed25519" });
  var interNoCrlSign = await mkCert({ subject: "NoCrlSign", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leafUnder = await mkCert({ subject: "Under", issuer: "NoCrlSign", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 4242n });
  var crlByInter = await mkCrl({ issuer: "NoCrlSign", signWith: "ed25519i" });
  var res26 = await run([interNoCrlSign, leafUnder], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([rootCrl, crlByInter]) });
  check("CRL signer without cRLSign yields undetermined", res26.valid === false && failCodes(res26).indexOf("path/revocation-undetermined") !== -1);
  var interCrlSign = await mkCert({ subject: "WithCrlSign", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519j", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN])] });
  var leafUnder2 = await mkCert({ subject: "Under2", issuer: "WithCrlSign", signWith: "ed25519j", subjectKeys: "ed25519leaf", serial: 4243n });
  var crlByInter2 = await mkCrl({ issuer: "WithCrlSign", signWith: "ed25519j" });
  var res26b = await run([interCrlSign, leafUnder2], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([rootCrl, crlByInter2]) });
  check("control: CRL signer with cRLSign passes", res26b.valid === true);

  // scoped CRLs (onlySomeReasons) covering only part of the reason
  // space are never a definitive UNREVOKED.
  var someReasons = Buffer.from([0x06, 0x40]); // BIT STRING content: 6 unused bits, keyCompromise only
  var crlPartial = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(1), idpExt({ onlySomeReasons: someReasons })] });
  var res45 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlPartial]) });
  check("partial reasons_mask coverage yields undetermined", res45.valid === false && failCodes(res45).indexOf("path/revocation-undetermined") !== -1);

  // IDP scope mismatch: an onlyContainsCACerts CRL consulted for an
  // end-entity certificate -> unknown.
  var crlCaOnly = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(2), idpExt({ onlyCa: true })] });
  var res46 = await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCaOnly]) });
  check("onlyContainsCACerts CRL out of scope for an EE cert", res46.valid === false && failCodes(res46).indexOf("path/revocation-undetermined") !== -1);
}

// The standalone pki.path.crlChecker (the RevocationChecker interface an
// external validator composes) must fail CLOSED when an extension its
// authorization / scope gates read is unreadable. Driven through
// checker.check directly: inside pki.path.validate the same malformed
// extension already fails the path in the 6.1.4 processing, which would
// mask the checker's own verdict.
async function testCrlCheckerUnreadableExtensions() {
  var signer = await ensureKeys("ed25519i");
  var rootKeys = await ensureKeys("ed25519");
  var ctx = { time: T2027, historicalMode: false };

  // RFC 5280 §6.3.3(f): a PRESENT keyUsage must have its cRLSign bit
  // VERIFIED. Garbage keyUsage bytes on the CRL issuer's certificate cannot
  // be verified, so they must not authorize CRL signing (an unreadable
  // extension is not an absent one).
  var badKu = ext("2.5.29.15", false, b.octetString(Buffer.from([0xde, 0xad])));   // OCTET STRING where a BIT STRING must be
  var interBadKu = pki.schema.x509.parse(await mkCert({ subject: "BadKuSigner", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), badKu] }));
  var leafUnderBad = pki.schema.x509.parse(await mkCert({ subject: "UnderBadKu", issuer: "BadKuSigner", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 6161n }));
  var cleanCrl = await mkCrl({ issuer: "BadKuSigner", signWith: "ed25519i" });
  var r1 = await pki.path.crlChecker([cleanCrl]).check(leafUnderBad, { workingPublicKey: signer.spki, issuerCert: interBadKu }, ctx);
  check("unreadable CRL-issuer keyUsage yields unknown, never good", r1.status === "unknown");
  // control: the same shape with a well-formed cRLSign keyUsage is authoritative.
  var interGoodKu = pki.schema.x509.parse(await mkCert({ subject: "GoodKuSigner", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN])] }));
  var leafUnderGood = pki.schema.x509.parse(await mkCert({ subject: "UnderGoodKu", issuer: "GoodKuSigner", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 6162n }));
  var crlGood = await mkCrl({ issuer: "GoodKuSigner", signWith: "ed25519i" });
  var r2 = await pki.path.crlChecker([crlGood]).check(leafUnderGood, { workingPublicKey: signer.spki, issuerCert: interGoodKu }, ctx);
  check("control: readable cRLSign keyUsage stays authoritative", r2.status === "good");

  // RFC 5280 sec. 6.3.3(f) conditions the cRLSign check on keyUsage being PRESENT, so an
  // issuer that omits the extension is unconstrained. pki.path.validate is pinned to that
  // reading at testRfc5280ConformanceMusts; the standalone checker is the SECOND door onto
  // the same rule and must not diverge from it. An UNREADABLE keyUsage stays unknown (r1
  // above): absent and unreadable are different, and only absence is permitted.
  var interNoKu = pki.schema.x509.parse(await mkCert({ subject: "NoKuSigner", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true)] }));
  var leafUnderNoKu = pki.schema.x509.parse(await mkCert({ subject: "UnderNoKu", issuer: "NoKuSigner", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 6164n }));
  var crlNoKu = await mkCrl({ issuer: "NoKuSigner", signWith: "ed25519i" });
  var r2b = await pki.path.crlChecker([crlNoKu]).check(leafUnderNoKu, { workingPublicKey: signer.spki, issuerCert: interNoKu }, ctx);
  check("standalone checker matches pki.path.validate on an absent CRL-issuer keyUsage", r2b.status === "good");

  // §6.3.3(b)(2) scope: a cert whose basicConstraints is unreadable has
  // UNDETERMINABLE CA-ness, so neither an onlyContainsUserCerts nor an
  // onlyContainsCACerts CRL can be shown to cover it -- a clean scoped CRL
  // must not establish "good" for it.
  var badBc = ext("2.5.29.19", false, b.boolean(true));   // BOOLEAN where a SEQUENCE must be
  var leafBadBc = pki.schema.x509.parse(await mkCert({ subject: "BadBcLeaf", issuer: "ScopeRoot", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 6163n, extensions: [badBc] }));
  var crlUserOnly = await mkCrl({ issuer: "ScopeRoot", signWith: "ed25519", extensions: [crlNumberExt(9), idpExt({ onlyUser: true })] });
  var r3 = await pki.path.crlChecker([crlUserOnly]).check(leafBadBc, { workingPublicKey: rootKeys.spki, issuerCert: null }, ctx);
  check("unreadable basicConstraints skips a user-scoped CRL (unknown)", r3.status === "unknown");
  var crlCaScoped = await mkCrl({ issuer: "ScopeRoot", signWith: "ed25519", extensions: [crlNumberExt(10), idpExt({ onlyCa: true })] });
  var r4 = await pki.path.crlChecker([crlCaScoped]).check(leafBadBc, { workingPublicKey: rootKeys.spki, issuerCert: null }, ctx);
  check("unreadable basicConstraints skips a CA-scoped CRL (unknown)", r4.status === "unknown");
  // control: a readable end-entity cert IS covered by the user-scoped CRL.
  var leafOkBc = pki.schema.x509.parse(await mkCert({ subject: "OkBcLeaf", issuer: "ScopeRoot", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 6164n, extensions: [bcExt(false)] }));
  var r5 = await pki.path.crlChecker([crlUserOnly]).check(leafOkBc, { workingPublicKey: rootKeys.spki, issuerCert: null }, ctx);
  check("control: a readable end-entity cert is covered by the user-scoped CRL", r5.status === "good");
  // a FULL-scope CRL covers every cert of the issuer regardless of CA-ness,
  // so it still speaks for the unreadable-basicConstraints cert.
  var crlFull = await mkCrl({ issuer: "ScopeRoot", signWith: "ed25519" });
  var r6 = await pki.path.crlChecker([crlFull]).check(leafBadBc, { workingPublicKey: rootKeys.spki, issuerCert: null }, ctx);
  check("a full-scope CRL still covers a cert with unreadable basicConstraints", r6.status === "good");
}

// ---------------------------------------------------------------------------
// Leaf exemption + parameter inheritance (V24, V25)
// ---------------------------------------------------------------------------

async function testLeafRulesAndParams() {
  var anchor = await mkAnchor("ed25519", "Root");

  // the leaf is NOT subject to §6.1.4: cA:FALSE + no keyUsage at
  // position n is fine (§I10).
  var leaf25 = await mkCert({ subject: "L25", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [bcExt(false)] });
  var res25 = await run([leaf25], { time: T2027, trustAnchors: anchor });
  check("non-CA leaf accepted at position n", res25.valid === true);

  // §6.1.4(e) parameter inheritance, observed through the verifier
  // seam: same-algorithm absent params inherit; a different algorithm with
  // absent params clears them.
  var PARAMS = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x05]); // opaque anchor parameters
  var SYN_ALG = "1.3.6.1.4.1.99999.77";
  var synSpkiSame = b.sequence([b.sequence([b.oid(SYN_ALG)]), b.bitString(Buffer.from([0x04, 0x01]), 0)]);
  var synSpkiOther = b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.78")]), b.bitString(Buffer.from([0x04, 0x02]), 0)]);

  var seen = [];
  var recordingVerifier = {
    verify: function (ctx) {
      seen.push({ alg: ctx.workingPublicKeyAlgorithm, params: ctx.workingPublicKeyParameters ? Buffer.from(ctx.workingPublicKeyParameters).toString("hex") : null });
      return Promise.resolve(true);
    },
  };
  var synAnchorName = pki.schema.x509.parse(await mkCert({ subject: "SynRoot", issuer: "SynRoot", signWith: "ed25519" })).subject;
  // The anchor's publicKey SPKI must self-describe SYN_ALG so its declared algorithm matches it (the
  // recordingVerifier never checks the key, so a synthetic SPKI is enough to drive the sec. 6.1.4 seam).
  // The anchor's parameters are DERIVED from its SPKI's AlgorithmIdentifier (never a declared field), so
  // the synthetic SPKI must carry PARAMS there for the sec. 6.1.4 inherit-vs-clear seam below to see them.
  var synAnchorSpki = b.sequence([b.sequence([b.oid(SYN_ALG), b.raw(PARAMS)]), b.bitString(Buffer.from([0x04, 0x00]), 0)]);
  var synAnchor = { name: synAnchorName, publicKey: synAnchorSpki, algorithm: SYN_ALG };

  var certSame = await mkCert({ subject: "Same", issuer: "SynRoot", signWith: "ed25519", spki: synSpkiSame, extensions: caExts() });
  var certUnder = await mkCert({ subject: "UnderSame", issuer: "Same", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  seen.length = 0;
  var resSame = await run([certSame, certUnder], { time: T2027, trustAnchors: synAnchor, verifier: recordingVerifier });
  check("same-algorithm absent params inherited", resSame.valid === true && seen.length === 2 && seen[1].params === PARAMS.toString("hex"));

  var certOther = await mkCert({ subject: "Other", issuer: "SynRoot", signWith: "ed25519", spki: synSpkiOther, extensions: caExts() });
  var certUnder2 = await mkCert({ subject: "UnderOther", issuer: "Other", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  seen.length = 0;
  var resOther = await run([certOther, certUnder2], { time: T2027, trustAnchors: synAnchor, verifier: recordingVerifier });
  check("different-algorithm absent params cleared", resOther.valid === true && seen.length === 2 && seen[1].params === null);

  // an EXPLICIT DER NULL parameters field is treated identically to
  // omitted (§6.1.4(e)): the same-algorithm intermediate inherits, not copies
  // the NULL. synSpkiNull carries SYN_ALG with an explicit NULL parameter.
  var synSpkiNull = b.sequence([b.sequence([b.oid(SYN_ALG), b.nullValue()]), b.bitString(Buffer.from([0x04, 0x03]), 0)]);
  var certNull = await mkCert({ subject: "NullP", issuer: "SynRoot", signWith: "ed25519", spki: synSpkiNull, extensions: caExts() });
  var certUnder3 = await mkCert({ subject: "UnderNull", issuer: "NullP", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  seen.length = 0;
  var resNull = await run([certNull, certUnder3], { time: T2027, trustAnchors: synAnchor, verifier: recordingVerifier });
  check("explicit NULL params inherit like omitted (not copied)", resNull.valid === true && seen.length === 2 && seen[1].params === PARAMS.toString("hex"));
}

// ---------------------------------------------------------------------------
// RFC 5280 conformance MUSTs pinned individually -- each vector drives a
// distinct under-enforceable rule (criticality, scope, encoding-form) through
// the shipped validate()/crlChecker() surface on the malformed input.
// ---------------------------------------------------------------------------

async function testRfc5280ConformanceMusts() {
  var anchor = await mkAnchor("ed25519", "Root");
  var P1m = "1.3.6.1.4.1.99999.1", P2m = "1.3.6.1.4.1.99999.2", P3m = "1.3.6.1.4.1.99999.3";
  var SER = 9911n;
  var leafCrl = await mkCert({ subject: "CrlL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER });

  // permitted subtrees INTERSECT, not union (§6.1.4(g)): a subordinate CA
  // that permits a broader name cannot re-admit what its parent excluded from
  // the permitted set. Parent permits dNSName "a.example"; child permits
  // "evil.com"; a leaf SAN "host.evil.com" is NOT within the parent's set.
  var parentNc = await mkCert({ subject: "P1a", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnDns("a.example")], null)]) });
  var childNc = await mkCert({ subject: "C1a", issuer: "P1a", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: caExts([ncExt([gnDns("evil.com")], null)]) });
  var leafA1 = await mkCert({ subject: "L1a", issuer: "C1a", signWith: "ed25519j", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.evil.com")])] });
  var resA1 = await run([parentNc, childNc, leafA1], { time: T2027, trustAnchors: anchor });
  check("permitted-subtree intersection blocks a subordinate broadening", resA1.valid === false && failCodes(resA1).indexOf("path/name-constraint-not-permitted") !== -1);
  // control: a leaf within BOTH generations passes... but the two generations
  // are disjoint (a.example vs evil.com), so no name satisfies both dNSName
  // sets — instead verify a single-generation permit still admits its match.
  var leafA1ok = await mkCert({ subject: "L1ok", issuer: "P1a", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.a.example")])] });
  var resA1ok = await run([parentNc, leafA1ok], { time: T2027, trustAnchors: anchor });
  check("control: name within the single permitted generation passes", resA1ok.valid === true);

  // rfc822Name leading-dot domain matches a SUBDOMAIN mailbox but not the
  // bare domain, and never a non-boundary label (§4.2.1.10).
  var interA2 = await mkCert({ subject: "P2", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail(".example.com")])]) });
  function emailLeaf(subj, addr) {
    var rdn = [b.set([atv("2.5.4.3", subj)]), b.set([b.sequence([b.oid("1.2.840.113549.1.9.1"), b.ia5(addr)])])];
    return mkCert({ subject: rdn, issuer: "P2", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  }
  var resA2sub = await run([interA2, await emailLeaf("A2sub", "u@sub.example.com")], { time: T2027, trustAnchors: anchor });
  check("leading-dot rfc822 excludes a subdomain mailbox", resA2sub.valid === false && failCodes(resA2sub).indexOf("path/name-constraint-excluded") !== -1);
  var resA2bare = await run([interA2, await emailLeaf("A2bare", "u@example.com")], { time: T2027, trustAnchors: anchor });
  check("leading-dot rfc822 does NOT match the bare domain", resA2bare.valid === true);
  var resA2nb = await run([interA2, await emailLeaf("A2nb", "u@aexample.com")], { time: T2027, trustAnchors: anchor });
  check("leading-dot rfc822 does NOT match a non-boundary label", resA2nb.valid === true);

  // bare-host rfc822Name matches the host exactly, not a subdomain.
  var interA3 = await mkCert({ subject: "P3", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail("example.com")])]) });
  function emailLeaf3(subj, addr) {
    var rdn = [b.set([atv("2.5.4.3", subj)]), b.set([b.sequence([b.oid("1.2.840.113549.1.9.1"), b.ia5(addr)])])];
    return mkCert({ subject: rdn, issuer: "P3", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  }
  var resA3exact = await run([interA3, await emailLeaf3("A3x", "u@example.com")], { time: T2027, trustAnchors: anchor });
  check("bare-host rfc822 matches the exact host (excluded)", resA3exact.valid === false && failCodes(resA3exact).indexOf("path/name-constraint-excluded") !== -1);
  var resA3sub = await run([interA3, await emailLeaf3("A3s", "u@sub.example.com")], { time: T2027, trustAnchors: anchor });
  check("bare-host rfc822 does NOT match a subdomain mailbox", resA3sub.valid === true);

  // an RSA-PSS-signed chain validates (the hashAlgorithm OID is decoded at
  // the correct EXPLICIT-tag depth).
  var anchorPss = await mkAnchor("rsapss", "PssRoot");
  var leafPss = await mkCert({ subject: "PssLeaf", issuer: "PssRoot", signWith: "rsapss", subjectKeys: "ed25519leaf" });
  var resA4 = await run([leafPss], { time: T2027, trustAnchors: anchorPss });
  check("RSA-PSS-signed chain validates", resA4.valid === true);

  // a PSS cert declaring an UNSUPPORTED hash OID must be
  // rejected, never silently verified under the SHA-1 default.
  var anchorPssBad = await mkAnchor("pssbad", "PssBadRoot");
  var leafBadPss = await mkCert({ subject: "BadPss", issuer: "PssBadRoot", signWith: "pssbad", subjectKeys: "ed25519leaf" });
  var resC6 = await run([leafBadPss], { time: T2027, trustAnchors: anchorPssBad });
  check("PSS cert with unsupported hash rejected (no SHA-1 fallback)", resC6.valid === false && failCodes(resC6).indexOf("path/unsupported-algorithm") !== -1);

  // PSS params whose MGF1 hash mismatches the signature hash
  // cannot be honored by WebCrypto and must be rejected, not verified anyway.
  var anchorBadMgf = await mkAnchor("pssbadmgf", "PssMgfRoot");
  var leafBadMgf = await mkCert({ subject: "BadMgf", issuer: "PssMgfRoot", signWith: "pssbadmgf", subjectKeys: "ed25519leaf" });
  var resC7 = await run([leafBadMgf], { time: T2027, trustAnchors: anchorBadMgf });
  check("PSS MGF1-hash mismatch rejected", resC7.valid === false && failCodes(resC7).indexOf("path/unsupported-algorithm") !== -1);

  // a PSS AlgorithmIdentifier with a present-but-non-SEQUENCE
  // parameters field (a DER NULL) must be rejected, not defaulted to SHA-1.
  var anchorPssNull = await mkAnchor("pssnull", "PssNullRoot");
  var leafPssNull = await mkCert({ subject: "PssNull", issuer: "PssNullRoot", signWith: "pssnull", subjectKeys: "ed25519leaf" });
  var resC10 = await run([leafPssNull], { time: T2027, trustAnchors: anchorPssNull });
  check("PSS non-SEQUENCE params rejected", resC10.valid === false && failCodes(resC10).indexOf("path/unsupported-algorithm") !== -1);

  // a critical excluded nameConstraints of a form the
  // validator cannot compare (registeredID) plus a cert presenting that form
  // must fail closed, not be treated as "not excluded".
  var interRegId = await mkCert({ subject: "RegIdInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnRegisteredID("1.3.6.1.4.1.99999.5")])]) });
  var leafRegId = await mkCert({ subject: "RegIdLeaf", issuer: "RegIdInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnRegisteredID("1.3.6.1.4.1.99999.5")])] });
  var resC9 = await run([interRegId, leafRegId], { time: T2027, trustAnchors: anchor });
  check("unsupported excluded name form fails closed", resC9.valid === false && failCodes(resC9).indexOf("path/name-constraint-unsupported") !== -1);

  // an UNDECODED SAN form (x400Address [3]) must still be
  // preserved so a critical excluded constraint of that form fails closed.
  var interX400 = await mkCert({ subject: "X400Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnX400()])]) });
  var leafX400 = await mkCert({ subject: "X400Leaf", issuer: "X400Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnX400()])] });
  var resC11 = await run([interX400, leafX400], { time: T2027, trustAnchors: anchor });
  check("undecoded SAN form preserved for constraints (fails closed)", resC11.valid === false && failCodes(resC11).indexOf("path/name-constraint-unsupported") !== -1);

  // a CA asserting only anyPolicy plus a policyMappings
  // P1->P2 generates the P1 node from the anyPolicy node; a leaf asserting the
  // mapped-TO policy P2 validates under explicit policy.
  var interAnyMap = await mkCert({ subject: "AnyMap", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY]), pmExt([[P1m, P2m]])]) });
  var leafAnyMap = await mkCert({ subject: "AnyMapLeaf", issuer: "AnyMap", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P2m])] });
  var resC12 = await run([interAnyMap, leafAnyMap], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("policy mapping generates the ID-P node from anyPolicy", resC12.valid === true);

  // a PSS params SEQUENCE with a malformed primitive [0]
  // field must be rejected, not skipped-and-defaulted.
  var anchorPssPrim = await mkAnchor("pssprim", "PssPrimRoot");
  var leafPssPrim = await mkCert({ subject: "PssPrim", issuer: "PssPrimRoot", signWith: "pssprim", subjectKeys: "ed25519leaf" });
  var resC13 = await run([leafPssPrim], { time: T2027, trustAnchors: anchorPssPrim });
  check("malformed PSS parameter field rejected", resC13.valid === false && failCodes(resC13).indexOf("path/unsupported-algorithm") !== -1);

  // an indirect CRL (IDP indirectCRL) attributes entries by
  // the per-entry certificateIssuer (not tracked here), so it is unusable.
  var crlIndirect = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(6), idpExt({ indirect: true })] });
  var resC14 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlIndirect]) });
  check("indirect CRL is unusable (undetermined)", resC14.valid === false && failCodes(resC14).indexOf("path/revocation-undetermined") !== -1);

  // a CRL with NO nextUpdate has no bounded validity: its
  // currency cannot be confirmed, so it is unusable (a replayed old CRL must
  // not read good).
  var crlNoNext = await mkCrl({ issuer: "Root", signWith: "ed25519", nextUpdate: null });
  var resC15 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlNoNext]) });
  check("CRL without nextUpdate is unusable (undetermined)", resC15.valid === false && failCodes(resC15).indexOf("path/revocation-undetermined") !== -1);

  // a revoked entry marked removeFromCRL (reasonCode 8) is
  // NOT a revocation; the cert is good (covered, un-revoked).
  var crlRemove = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n, exts: [reasonCodeExt(8)] }] });
  var resC16 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlRemove]) });
  check("removeFromCRL entry is not a revocation (good)", resC16.valid === true);

  // a negative RSASSA-PSS saltLength must be rejected (the
  // OpenSSL shim would treat it as RSA_PSS_SALTLEN_AUTO, accepting any salt).
  var anchorNegSalt = await mkAnchor("pssnegsalt", "NegSaltRoot");
  var leafNegSalt = await mkCert({ subject: "NegSalt", issuer: "NegSaltRoot", signWith: "pssnegsalt", subjectKeys: "ed25519leaf" });
  var resC17 = await run([leafNegSalt], { time: T2027, trustAnchors: anchorNegSalt });
  check("negative PSS saltLength rejected", resC17.valid === false && failCodes(resC17).indexOf("path/unsupported-algorithm") !== -1);

  // an oversized RSASSA-PSS saltLength must be rejected before it
  // rounds through Number conversion (exact-or-rejected verifier inputs).
  var anchorBigSalt = await mkAnchor("pssbigsalt", "BigSaltRoot");
  var leafBigSalt = await mkCert({ subject: "BigSalt", issuer: "BigSaltRoot", signWith: "pssbigsalt", subjectKeys: "ed25519leaf" });
  var resC17b = await run([leafBigSalt], { time: T2027, trustAnchors: anchorBigSalt });
  check("oversized PSS saltLength rejected", resC17b.valid === false && failCodes(resC17b).indexOf("path/unsupported-algorithm") !== -1);

  // a trailing-dot dNSName SAN must not escape an excluded
  // dNSName constraint (FQDN root-label normalization).
  var interTd = await mkCert({ subject: "TdInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnDns("evil.com")])]) });
  var leafTd = await mkCert({ subject: "TdLeaf", issuer: "TdInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.evil.com.")])] });
  var resC18 = await run([interTd, leafTd], { time: T2027, trustAnchors: anchor });
  check("trailing-dot dNSName does not escape the exclusion", resC18.valid === false && failCodes(resC18).indexOf("path/name-constraint-excluded") !== -1);

  // a URI SAN with no authority component under a URI
  // constraint cannot be evaluated -> fail closed, not escape.
  var interUriC = await mkCert({ subject: "UriCInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("evil.example")])]) });
  var leafUriC = await mkCert({ subject: "UriCLeaf", issuer: "UriCInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("urn:example:resource")])] });
  var resC19 = await run([interUriC, leafUriC], { time: T2027, trustAnchors: anchor });
  check("hostless URI under a URI constraint fails closed", resC19.valid === false && failCodes(resC19).indexOf("path/name-constraint-unsupported") !== -1);

  // a CRL whose IDP carries a malformed IMPLICIT BOOLEAN
  // (onlyContainsCACerts [2] encoded CONSTRUCTED) has an unknown scope -> the
  // CRL is unusable, not treated as unrestricted-authoritative.
  var idpBadBool = ext("2.5.29.28", true, b.sequence([b.contextConstructed(2, b.octetString(Buffer.from([0xff])))]));
  var crlBadBool = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(7), idpBadBool] });
  var resC20 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlBadBool]) });
  check("malformed IDP BOOLEAN makes the CRL unusable", resC20.valid === false && failCodes(resC20).indexOf("path/revocation-undetermined") !== -1);

  // DER encodes SEQUENCE fields in definition order, at most once -- an IDP
  // carrying [1] twice, or [4] before [1], is not a DER IssuingDistributionPoint,
  // so the scope is unknown and the CRL unusable.
  var idpDupField = ext("2.5.29.28", true, b.sequence([b.contextPrimitive(1, Buffer.from([0xff])), b.contextPrimitive(1, Buffer.from([0xff]))]));
  var crlDupField = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(7), idpDupField] });
  var resC20b = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlDupField]) });
  check("duplicate IDP field makes the CRL unusable", resC20b.valid === false && failCodes(resC20b).indexOf("path/revocation-undetermined") !== -1);
  var idpDisorder = ext("2.5.29.28", true, b.sequence([b.contextPrimitive(4, Buffer.from([0xff])), b.contextPrimitive(1, Buffer.from([0xff]))]));
  var crlDisorder = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(7), idpDisorder] });
  var resC20c = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlDisorder]) });
  check("out-of-order IDP fields make the CRL unusable", resC20c.valid === false && failCodes(resC20c).indexOf("path/revocation-undetermined") !== -1);
  // an explicitly-encoded FALSE is the omitted DEFAULT (X.690 sec. 11.5) -- non-DER.
  var idpFalse = ext("2.5.29.28", true, b.sequence([b.contextPrimitive(1, Buffer.from([0x00]))]));
  var crlFalse = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(7), idpFalse] });
  var resC20d = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlFalse]) });
  check("encoded-FALSE IDP flag makes the CRL unusable", resC20d.valid === false && failCodes(resC20d).indexOf("path/revocation-undetermined") !== -1);

  // The validator's own octet-alignment guard (a signature BIT STRING with a non-zero unused-bit
  // count) is defense in depth behind the strict DER codec, which rejects such bytes at parse. It
  // used to be reachable by editing a PARSED certificate -- which is exactly the route that is now
  // closed: a certificate reaching a verdict is re-derived from the bytes its parser read, so an
  // edit made afterwards is discarded rather than believed.
  //
  // That leaves the guard with no route from the public verb, so what is pinned here is the door
  // that closed it. This is the stronger property: the old vector showed one hand-made malformation
  // being caught, while this shows that no hand-made certificate is answered from at all -- and the
  // substitution that matters is not a broken signature but a VALID one beside a swapped key.
  var alignedDer = await mkCert({ subject: "Aligned", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var leafC21 = pki.schema.x509.parse(alignedDer);
  var editedC21 = Object.assign({}, leafC21, { signatureValue: { unusedBits: 3, bytes: leafC21.signatureValue.bytes } });
  check("an edited certificate is refused rather than walked",
    (await codeOf(run([editedC21], { time: T2027, trustAnchors: anchor }))) === "path/bad-input");
  // The attack the re-derivation exists for: a genuine certificate's signed bytes and signature
  // beside somebody else's public key. Every field is well-formed and the signature verifies over
  // the original range, so no completeness or signature check can see it -- only provenance can.
  var otherKeyCert = pki.schema.x509.parse(await mkCert({ subject: "Other", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i" }));
  var swappedKey = Object.assign({}, leafC21, { subjectPublicKeyInfo: otherKeyCert.subjectPublicKeyInfo });
  check("a genuine certificate with a substituted public key is refused",
    (await codeOf(run([swappedKey], { time: T2027, trustAnchors: anchor }))) === "path/bad-input");
  // ...while the parser's own unmodified result still validates, so the rule costs a caller nothing.
  var resC21 = await run([leafC21], { time: T2027, trustAnchors: anchor });
  check("the parser's own certificate object still validates", resC21.valid === true);

  // A fixed-parameter algorithm carrying the WRONG parameter shape — Ed25519
  // with a stray DER NULL where RFC 8410 §3 requires the parameters ABSENT — is
  // now rejected fail-closed at PARSE by the shared AlgorithmIdentifier guard,
  // before the path validator runs. (The validator's own params-shape check
  // remains as defense-in-depth for a hand-built parsed path.)
  var ecNullParams = b.sequence([b.oid("1.3.101.112"), b.nullValue()]);   // Ed25519 OID + a stray NULL
  var leafWrongParams = await mkCert({ subject: "WrongP", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: ecNullParams });
  var wrongParamsCode;
  try { pki.schema.x509.parse(leafWrongParams); } catch (e) { wrongParamsCode = e.code; }
  check("EdDSA with a stray NULL parameter rejected at parse (RFC 8410 §3 params-absent)", wrongParamsCode === "x509/bad-algorithm-parameters");

  // Algorithm confusion (RFC 9814 §4 consistency): a certificate SIGNED by the
  // issuer's Ed25519 key but LABELING its signatureAlgorithm as a one-shot PQC
  // OID must NOT validate. Node's WebCrypto imports a mismatched SPKI under the
  // requested PQC name and verifies with the real key, so the issuer-key ↔
  // signature-algorithm consistency is enforced structurally (the key algorithm
  // OID must equal the signature OID for the same-OID one-shot families).
  var edConfAnchor = await mkAnchor("ed25519", "EdConfRoot");
  var slhLabel = b.sequence([b.oid("2.16.840.1.101.3.4.3.21")]);   // id-slh-dsa-sha2-128f, params absent
  var confusedSlh = await mkCert({ subject: "ConfSlh", issuer: "EdConfRoot", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: slhLabel });
  var resConfSlh = await run([confusedSlh], { time: T2027, trustAnchors: edConfAnchor });
  check("Ed25519-signed cert labeled SLH-DSA rejected (no algorithm confusion)",
    resConfSlh.valid === false && failCodes(resConfSlh).indexOf("path/algorithm-mismatch") !== -1);
  var mlLabel = b.sequence([b.oid("2.16.840.1.101.3.4.3.18")]);   // id-ml-dsa-65, params absent
  var confusedMl = await mkCert({ subject: "ConfMl", issuer: "EdConfRoot", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: mlLabel });
  var resConfMl = await run([confusedMl], { time: T2027, trustAnchors: edConfAnchor });
  check("Ed25519-signed cert labeled ML-DSA rejected (no algorithm confusion)",
    resConfMl.valid === false && failCodes(resConfMl).indexOf("path/algorithm-mismatch") !== -1);

  // a SHA-1 PSS signature is rejected (SHA-1 is dropped from
  // the supported set, matching the no-sha1WithRSAEncryption posture).
  var anchorSha1 = await mkAnchor("psssha1", "Sha1Root");
  var leafSha1 = await mkCert({ subject: "Sha1Pss", issuer: "Sha1Root", signWith: "psssha1", subjectKeys: "ed25519leaf" });
  var resC23 = await run([leafSha1], { time: T2027, trustAnchors: anchorSha1 });
  check("SHA-1 PSS signature rejected", resC23.valid === false && failCodes(resC23).indexOf("path/unsupported-algorithm") !== -1);

  // a PSS AlgorithmIdentifier declaring an explicit SHA-256
  // hash but OMITTING maskGenAlgorithm (RFC 4055 default mgf1SHA1) must be
  // rejected, not verified as SHA-256/MGF1-SHA256.
  var anchorNoMgf = await mkAnchor("pssnomgf", "NoMgfRoot");
  var leafNoMgf = await mkCert({ subject: "NoMgf", issuer: "NoMgfRoot", signWith: "pssnomgf", subjectKeys: "ed25519leaf" });
  var resC24 = await run([leafNoMgf], { time: T2027, trustAnchors: anchorNoMgf });
  check("PSS with absent maskGenAlgorithm rejected (SHA-1 default)", resC24.valid === false && failCodes(resC24).indexOf("path/unsupported-algorithm") !== -1);

  // a NUL byte in the leaf SUBJECT DN must not crash the
  // validate() promise (selfIssued's dnEqual throws on a NUL; the throw must
  // be swallowed to a structured verdict). A directoryName name constraint
  // over such a subject additionally fails the path closed.
  var nulRdn = [b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("a" + String.fromCharCode(0) + "b")])])];
  var nulLeaf = await mkCert({ subject: nulRdn, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var res25threw = false;
  try { await run([nulLeaf], { time: T2027, trustAnchors: anchor }); }
  catch (_e) { res25threw = true; }
  check("NUL in subject DN yields a verdict, not an uncaught throw", res25threw === false);
  var interDirNul = await mkCert({ subject: "DirNulInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnDirectoryName(nameDer("X"))], null)]) });
  var nulLeaf2 = await mkCert({ subject: nulRdn, issuer: "DirNulInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var res25b = await run([interDirNul, nulLeaf2], { time: T2027, trustAnchors: anchor });
  check("NUL subject under a directoryName constraint fails closed", res25b.valid === false);

  // a CRL with a revoked entry carrying an UNKNOWN CRITICAL
  // CRL-entry extension is unusable for any cert (§5.3) -> undetermined.
  var critEntryExt = ext("1.3.6.1.4.1.99999.43", true, b.octetString(Buffer.from([1])));
  var crlCritEntry = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 1234n, exts: [critEntryExt] }] });
  var resC26 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCritEntry]) });
  check("unknown critical CRL-entry extension makes the CRL unusable", resC26.valid === false && failCodes(resC26).indexOf("path/revocation-undetermined") !== -1);

  // The same rule on the CRL side of the door: crlChecker takes bytes or the CRL
  // parser's output, and the unusable-CRL check above reads each entry extension's
  // `critical`. An entry extension with the property removed would read as
  // non-critical and the CRL would be used, so the shape requires it there too.
  var crlCritParsed = pki.schema.crl.parse(crlCritEntry);
  var crlCritNoFlag = Object.assign({}, crlCritParsed, {
    revokedCertificates: crlCritParsed.revokedCertificates.map(function (r) {
      return Object.assign({}, r, {
        crlEntryExtensions: r.crlEntryExtensions.map(function (e) {
          var copy = Object.assign({}, e);
          if (copy.oid === "1.3.6.1.4.1.99999.43") delete copy.critical;
          return copy;
        }),
      });
    }),
  });
  // crlChecker screens its CRLs when it is BUILT, so the door fires before validate
  // is entered -- the call is deferred into the promise chain to catch it either way.
  check("a CRL-entry extension stripped of its criticality flag is refused at the door",
    (await codeOf(Promise.resolve().then(function () {
      return run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCritNoFlag]) });
    }))) === "path/bad-input");

  // RFC 5280 6.1.3(d)(1)(ii): the child-from-anyPolicy fallback is
  // UNCONDITIONAL — inhibit_anyPolicy (4.2.1.14) gates only the (d)(2)
  // expansion of a cert-asserted anyPolicy. An intermediate asserting anyPolicy
  // with inhibitAnyPolicy:0 then a leaf asserting P1: P1 chains through the
  // depth-1 anyPolicy node (created while processing was active), so explicit
  // policy is satisfied and the user-constrained set is [P1].
  var interIapC = await mkCert({ subject: "IapC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY]), iapExt(0)]) });
  var leafIapC = await mkCert({ subject: "IapCLeaf", issuer: "IapC", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1m])] });
  var resC27 = await run([interIapC, leafIapC], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("anyPolicy fallback unconditional under an exhausted inhibit counter", resC27.valid === true && resC27.userConstrainedPolicySet.indexOf(P1m) !== -1);

  // a URI SAN with an empty authority cannot be evaluated
  // against a URI constraint -> fail closed, not escape.
  var interUriE = await mkCert({ subject: "UriEInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("evil.example")])]) });
  var leafUriE = await mkCert({ subject: "UriELeaf", issuer: "UriEInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https:///path")])] });
  var resC28 = await run([interUriE, leafUriE], { time: T2027, trustAnchors: anchor });
  check("empty-authority URI fails closed under a URI constraint", resC28.valid === false && failCodes(resC28).indexOf("path/name-constraint-unsupported") !== -1);

  // a PSS params SEQUENCE with an unexpected [4] field is a
  // structural fault and must be rejected.
  var anchorPssX = await mkAnchor("pssextra", "PssXRoot");
  var leafPssX = await mkCert({ subject: "PssX", issuer: "PssXRoot", signWith: "pssextra", subjectKeys: "ed25519leaf" });
  var resC29 = await run([leafPssX], { time: T2027, trustAnchors: anchorPssX });
  check("unexpected PSS parameter field rejected", resC29.valid === false && failCodes(resC29).indexOf("path/unsupported-algorithm") !== -1);

  // the unhandled-critical-entry check keys on the STABLE
  // OID, not the display name: a custom OID aliased to the name "reasonCode"
  // must still be treated as unhandled (the CRL is unusable). Registered last so
  // it cannot perturb earlier OID resolutions in this file.
  var FAKE_REASON = "1.3.6.1.4.1.99999.77";
  pki.oid.register(FAKE_REASON, "reasonCode");
  var fakeReasonEntryExt = ext(FAKE_REASON, true, b.octetString(Buffer.from([1])));
  var crlFakeReason = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 1234n, exts: [fakeReasonEntryExt] }] });
  var resC30 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlFakeReason]) });
  check("critical entry ext keyed by OID not display name (unusable)", resC30.valid === false && failCodes(resC30).indexOf("path/revocation-undetermined") !== -1);

  // a revocationChecker returning a status OUTSIDE
  // good/revoked/unknown (an OCSP tryLater/unauthorized, a typo) must be treated
  // as undetermined and fail closed, never as a pass.
  var oddChecker = { check: function () { return Promise.resolve({ status: "tryLater" }); } };
  var leafC31 = await mkCert({ subject: "C31", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var resC31 = await run([leafC31], { time: T2027, trustAnchors: anchor, revocationChecker: oddChecker });
  check("unexpected revocation status fails closed", resC31.valid === false && failCodes(resC31).indexOf("path/revocation-undetermined") !== -1);
  // ...and softFail opts the SAME unexpected status into a pass.
  var resC31s = await run([leafC31], { time: T2027, trustAnchors: anchor, revocationChecker: oddChecker, softFail: true });
  check("softFail opts unexpected status into a pass", resC31s.valid === true);

  // an RSASSA-PSS hashAlgorithm [0] EXPLICIT wrapping a BARE
  // OID (not an AlgorithmIdentifier SEQUENCE) is malformed and must fail closed,
  // never be read leniently as SHA-256. Same for the MGF1 hash parameter.
  var pssBareHash = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-bare-hash" });
  var leafC32a = await mkCert({ subject: "C32a", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssBareHash });
  var resC32a = await run([leafC32a], { time: T2027, trustAnchors: anchor });
  check("PSS hashAlgorithm as a bare OID (no AlgorithmIdentifier SEQUENCE) rejected", resC32a.valid === false && failCodes(resC32a).indexOf("path/unsupported-algorithm") !== -1);
  var pssBareMgf = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-bare-mgfhash" });
  var leafC32b = await mkCert({ subject: "C32b", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssBareMgf });
  var resC32b = await run([leafC32b], { time: T2027, trustAnchors: anchor });
  check("PSS MGF1 hash as a bare OID rejected", resC32b.valid === false && failCodes(resC32b).indexOf("path/unsupported-algorithm") !== -1);
  // an RSASSA-PSS hashAlgorithm parameters field that is a NULL with NON-EMPTY
  // content is malformed DER — the right tag but not a well-formed empty NULL
  // (X.690 8.8.2); a tag-only check would accept it. Must fail closed. The certificate
  // parser holds AlgorithmIdentifier parameters to DER, so it is refused when parsed.
  var pssHashNullNe = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-hash-nullparams-nonempty" });
  var leafC32c = await mkCert({ subject: "C32c", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssHashNullNe });
  var c32cCode = null;
  try { await run([leafC32c], { time: T2027, trustAnchors: anchor }); } catch (e) { c32cCode = e.code; }
  check("PSS hashAlgorithm NULL parameters with non-empty content rejected", c32cCode === "x509/bad-algorithm-parameters");

  // the returned validPolicyGraph must be acyclic, so a caller can
  // JSON.stringify(result) on a policy-bearing chain without throwing on a
  // circular reference. The graph links its nodes by index for that reason.
  var P33 = "1.3.6.1.4.1.99999.33";
  var interC33 = await mkCert({ subject: "C33i", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P33])]) });
  var leafC33 = await mkCert({ subject: "C33l", issuer: "C33i", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P33])] });
  var resC33 = await run([interC33, leafC33], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P33] });
  var c33Serialized = true;
  try { JSON.stringify(resC33.validPolicyGraph); } catch (_e) { c33Serialized = false; }
  check("policy graph is JSON-serializable (acyclic, linked by index)", resC33.valid === true && resC33.validPolicyGraph !== null && c33Serialized);
  var c33NoParent = resC33.validPolicyGraph.nodes.every(function (nd) {
    return nd.parent === undefined && nd.parents.every(function (id) { return typeof id === "number"; });
  });
  check("returned policy graph carries no object back-pointer", c33NoParent);

  // RFC 5280 requires basicConstraints (4.2.1.9),
  // nameConstraints (4.2.1.10), policyConstraints (4.2.1.11) and
  // inhibitAnyPolicy (4.2.1.14) on a CA certificate to be marked CRITICAL. A
  // non-critical form is non-conforming: a relying party that skips
  // non-critical extensions would not see the constraint. Fail closed on each.
  var interNCBC = await mkCert({ subject: "NCBCi", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [ext("2.5.29.19", false, bcVal(true)), kuExt([KU_KEY_CERT_SIGN])] });
  var leafNCBC = await mkCert({ subject: "NCBCl", issuer: "NCBCi", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var resC34a = await run([interNCBC, leafNCBC], { time: T2027, trustAnchors: anchor });
  check("non-critical CA basicConstraints rejected", resC34a.valid === false && failCodes(resC34a).indexOf("path/extension-not-critical") !== -1);
  // control: the critical form of the SAME chain validates.
  var interCBC = await mkCert({ subject: "NCBCi", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([]) });
  var resC34ctl = await run([interCBC, leafNCBC], { time: T2027, trustAnchors: anchor });
  check("control: critical basicConstraints validates", resC34ctl.valid === true);

  var interNCnc = await mkCert({ subject: "NCnci", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ext("2.5.29.30", false, ncVal([gnDns("example.com")], null))]) });
  var resC34b = await run([interNCnc, leafNCBC], { time: T2027, trustAnchors: anchor });
  check("non-critical nameConstraints rejected", resC34b.valid === false && failCodes(resC34b).indexOf("path/extension-not-critical") !== -1);

  var interNCpc = await mkCert({ subject: "NCpci", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ext("2.5.29.36", false, b.sequence([b.contextPrimitive(0, intContent(0))]))]) });
  var resC34c = await run([interNCpc, leafNCBC], { time: T2027, trustAnchors: anchor });
  check("non-critical policyConstraints rejected", resC34c.valid === false && failCodes(resC34c).indexOf("path/extension-not-critical") !== -1);

  var interNCiap = await mkCert({ subject: "NCiapi", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ext("2.5.29.54", false, b.integer(0n))]) });
  var resC34d = await run([interNCiap, leafNCBC], { time: T2027, trustAnchors: anchor });
  check("non-critical inhibitAnyPolicy rejected", resC34d.valid === false && failCodes(resC34d).indexOf("path/extension-not-critical") !== -1);

  // A revocation is effective as of its revocationDate (RFC 5280 §5.3).
  // thisUpdate(2027-01-01) <= T2027 <= nextUpdate(2028-06-01).
  var crlFutureRev = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, date: new Date("2027-12-01T00:00:00Z") }] });
  // DEFAULT (present-time) validation is STRICT per §6.3.3: a listed serial is
  // revoked regardless of a future revocationDate (post-dating / clock skew must
  // not read good).
  var resFutStrict = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlFutureRev]) });
  check("future revocationDate is revoked by default (strict §6.3.3)", resFutStrict.valid === false && failCodes(resFutStrict).indexOf("path/revoked") !== -1);
  // Under an EXPLICIT historical validation, a revocation dated AFTER the
  // validation instant is not yet effective (validating a timestamped signature).
  var resFutHist = await run([leafCrl], { time: T2027, trustAnchors: anchor, historicalMode: true, revocationChecker: pki.path.crlChecker([crlFutureRev]) });
  check("historicalMode: future revocationDate is not yet effective", resFutHist.valid === true);
  // control: a revocationDate at/before the instant IS a revocation in either mode.
  var crlPastRev = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, date: new Date("2027-03-01T00:00:00Z") }] });
  var resC35b = await run([leafCrl], { time: T2027, trustAnchors: anchor, historicalMode: true, revocationChecker: pki.path.crlChecker([crlPastRev]) });
  check("control: revocationDate at/before the instant is revoked", resC35b.valid === false && failCodes(resC35b).indexOf("path/revoked") !== -1);

  // an AlgorithmIdentifier is { OID, parameters? }: at most
  // one optional parameters element, and a PSS hash's parameters must be NULL.
  // A spurious third element or non-NULL hash parameters is malformed and must
  // fail closed rather than be read leniently as its named hash.
  var pssHashExtra = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-hash-extra" });
  var resC36a = await run([await mkCert({ subject: "C36a", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssHashExtra })], { time: T2027, trustAnchors: anchor });
  check("PSS hashAlgorithm with a spurious third element rejected", resC36a.valid === false && failCodes(resC36a).indexOf("path/unsupported-algorithm") !== -1);
  var pssHashBad = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-hash-badparams" });
  var resC36b = await run([await mkCert({ subject: "C36b", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssHashBad })], { time: T2027, trustAnchors: anchor });
  check("PSS hashAlgorithm with non-NULL parameters rejected", resC36b.valid === false && failCodes(resC36b).indexOf("path/unsupported-algorithm") !== -1);
  var pssMgfExtra = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-mgfhash-extra" });
  var resC36c = await run([await mkCert({ subject: "C36c", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssMgfExtra })], { time: T2027, trustAnchors: anchor });
  check("PSS MGF1 hash with a spurious third element rejected", resC36c.valid === false && failCodes(resC36c).indexOf("path/unsupported-algorithm") !== -1);

  // policyMappings is semantically processed ONLY in prepare-
  // for-next (§6.1.4(a),(b)), which is skipped for the target cert. A critical
  // policyMappings on the leaf is therefore unprocessed and must fail closed —
  // otherwise a critical mapping to/from anyPolicy bypasses the §6.1.4(a)
  // rejection. policyMappings is SHOULD-be-non-critical (§4.2.1.5), so this does
  // not over-reject a conforming certificate.
  var leafPmCrit = await mkCert({ subject: "PmCrit", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [pmExt([[P1m, P2m]])] });
  var resC37a = await run([leafPmCrit], { time: T2027, trustAnchors: anchor });
  check("critical policyMappings on the target rejected as unprocessed", resC37a.valid === false && failCodes(resC37a).indexOf("path/unrecognized-critical-extension") !== -1);
  // the anyPolicy-mapping bypass specifically (critical):
  var leafPmAny = await mkCert({ subject: "PmAny", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [pmExt([[ANY_POLICY, P2m]])] });
  var resC37b = await run([leafPmAny], { time: T2027, trustAnchors: anchor });
  check("critical anyPolicy mapping on the target rejected", resC37b.valid === false && failCodes(resC37b).indexOf("path/unrecognized-critical-extension") !== -1);
  // a NON-critical anyPolicy mapping on the target is caught by the structural rule.
  var leafPmAnyNC = await mkCert({ subject: "PmAnyNC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.33", false, b.sequence([b.sequence([b.oid(ANY_POLICY), b.oid(P2m)])]))] });
  var resC37c = await run([leafPmAnyNC], { time: T2027, trustAnchors: anchor });
  check("non-critical anyPolicy mapping on the target rejected (structural)", resC37c.valid === false && failCodes(resC37c).indexOf("path/bad-policy") !== -1);
  // control: a critical policyMappings on an INTERMEDIATE still processes normally.
  var interPm = await mkCert({ subject: "PmInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1m]), pmExt([[P1m, P2m]])]) });
  var leafPmOk = await mkCert({ subject: "PmLeaf", issuer: "PmInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P2m])] });
  var resC37d = await run([interPm, leafPmOk], { time: T2027, trustAnchors: anchor });
  check("control: critical policyMappings on an intermediate still validates", resC37d.valid === true);

  // each RSASSA-PSS-params field is an EXPLICIT [n] wrapper around EXACTLY
  // ONE value. A wrapper carrying more than one child is malformed: reading
  // children[0] and ignoring the rest would accept non-DER parameters.
  var pssMultiSalt = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-multichild-salt" });
  var resC38a = await run([await mkCert({ subject: "C38a", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssMultiSalt })], { time: T2027, trustAnchors: anchor });
  check("multi-child EXPLICIT [2] saltLength wrapper rejected", resC38a.valid === false && failCodes(resC38a).indexOf("path/unsupported-algorithm") !== -1);
  var pssMultiMgf = algIdDer({ sigOid: "1.2.840.113549.1.1.10", sigParams: "pss-multichild-mgf" });
  var resC38b = await run([await mkCert({ subject: "C38b", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: pssMultiMgf })], { time: T2027, trustAnchors: anchor });
  check("multi-child EXPLICIT [1] maskGenAlgorithm wrapper rejected", resC38b.valid === false && failCodes(resC38b).indexOf("path/unsupported-algorithm") !== -1);

  // A certificate rfc822Name with more than one "@" (a quoted local part such as
  // "a@b"@example.com) is ambiguous: its domain cannot be determined, so an
  // rfc822Name name constraint fails CLOSED rather than parse a bogus host that
  // could slip the constraint (RFC 5280 4.2.1.6 / RFC 5321 addr-spec).
  var interEmAmb = await mkCert({ subject: "EmAmbInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail("example.com")])]) });
  var leafEmAmb = await mkCert({ subject: "EmAmbLeaf", issuer: "EmAmbInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("\"a@b\"@example.com")])] });
  var resEmAmb = await run([interEmAmb, leafEmAmb], { time: T2027, trustAnchors: anchor });
  check("multi-@ rfc822Name fails closed under a name constraint", resEmAmb.valid === false && failCodes(resEmAmb).indexOf("path/name-constraint-unsupported") !== -1);
  // control: a single-@ mailbox at the excluded host is still matched and rejected.
  var leafEmOk = await mkCert({ subject: "EmOkLeaf", issuer: "EmAmbInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("u@example.com")])] });
  var resEmOk = await run([interEmAmb, leafEmOk], { time: T2027, trustAnchors: anchor });
  check("control: single-@ mailbox at the excluded host is rejected", resEmOk.valid === false && failCodes(resEmOk).indexOf("path/name-constraint-excluded") !== -1);

  // A URI authority with more than one "@" is likewise ambiguous (RFC 3986
  // userinfo carries no raw "@"), so a uniformResourceIdentifier constraint
  // fails closed instead of extracting a guessed host.
  var interUriAmb = await mkCert({ subject: "UriAmbInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("evil.com")])]) });
  var leafUriAmb = await mkCert({ subject: "UriAmbLeaf", issuer: "UriAmbInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://a@b@evil.com/")])] });
  var resUriAmb = await run([interUriAmb, leafUriAmb], { time: T2027, trustAnchors: anchor });
  check("multi-@ URI authority fails closed under a name constraint", resUriAmb.valid === false && failCodes(resUriAmb).indexOf("path/name-constraint-unsupported") !== -1);

  // RFC 5280 §6.3.3(f): cRLSign is required only when keyUsage is PRESENT. An
  // issuer that omits keyUsage is unconstrained — the same rule §6.1.4(n) applies
  // to certificate signing — so its current, verified CRL is authoritative.
  var rootCrlCov = await mkCrl({ issuer: "Root", signWith: "ed25519" });   // covers the intermediate
  var interNoKu = await mkCert({ subject: "NoKuInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true)] });
  var leafNoKu = await mkCert({ subject: "NoKuLeaf", issuer: "NoKuInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 5151n });
  var crlNoKu = await mkCrl({ issuer: "NoKuInter", signWith: "ed25519i" });
  var resNoKu = await run([interNoKu, leafNoKu], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([rootCrlCov, crlNoKu]) });
  check("CRL signer that omits keyUsage is authoritative (cRLSign required only when keyUsage present)", resNoKu.valid === true);
  // a signer WITH keyUsage but WITHOUT cRLSign is not authorized -> undetermined.
  var interKuNoCrl = await mkCert({ subject: "KuNoCrlInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leafKuNoCrl = await mkCert({ subject: "KuNoCrlLeaf", issuer: "KuNoCrlInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 5153n });
  var crlKuNoCrl = await mkCrl({ issuer: "KuNoCrlInter", signWith: "ed25519i" });
  var resKuNoCrl = await run([interKuNoCrl, leafKuNoCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([rootCrlCov, crlKuNoCrl]) });
  check("CRL signer with keyUsage but no cRLSign yields undetermined", resKuNoCrl.valid === false && failCodes(resKuNoCrl).indexOf("path/revocation-undetermined") !== -1);
  // control: the same intermediate WITH keyUsage cRLSign produces an authoritative CRL.
  var interKu = await mkCert({ subject: "KuInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519j", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN])] });
  var leafKu = await mkCert({ subject: "KuLeaf", issuer: "KuInter", signWith: "ed25519j", subjectKeys: "ed25519leaf", serial: 5152n });
  var crlKu = await mkCrl({ issuer: "KuInter", signWith: "ed25519j" });
  var resKu = await run([interKu, leafKu], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([rootCrlCov, crlKu]) });
  check("control: CRL signer with keyUsage cRLSign is authoritative", resKu.valid === true);

  // A delta CRL (deltaCRLIndicator) lists only the changes since a base CRL;
  // without base/delta processing it is unusable on its own — a serial absent
  // from it is NOT "good" — even when the indicator is non-critical (RFC 5280
  // 5.2.4). The critical form is likewise unusable.
  var crlDeltaNC = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [ext("2.5.29.27", false, b.integer(3n))] });
  var resDeltaNC = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlDeltaNC]) });
  check("non-critical delta CRL is unusable (undetermined)", resDeltaNC.valid === false && failCodes(resDeltaNC).indexOf("path/revocation-undetermined") !== -1);
  var crlDeltaC = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [ext("2.5.29.27", true, b.integer(3n))] });
  var resDeltaC = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlDeltaC]) });
  check("critical delta CRL is unusable (undetermined)", resDeltaC.valid === false && failCodes(resDeltaC).indexOf("path/revocation-undetermined") !== -1);
  // a clean base CRL must NOT override an AUTHORITATIVE delta that lists the
  // serial: the delta (current + verified) reveals the revocation, so the cert
  // is revoked — never "good" (else a certificate the delta revokes is accepted).
  var baseCleanCrl = await mkCrl({ issuer: "Root", signWith: "ed25519" });
  var deltaRevoking = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }], extensions: [ext("2.5.29.27", true, b.integer(1n))] });
  var resBaseDelta = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseCleanCrl, deltaRevoking]) });
  check("an authoritative delta listing the serial revokes despite a clean base", resBaseDelta.valid === false && failCodes(resBaseDelta).indexOf("path/revoked") !== -1);
  // a STALE or unverifiable delta must NOT block a good result from a valid base
  // (the delta is acted on only after its own currency/signature checks pass).
  var staleDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", nextUpdate: new Date("2026-06-01T00:00:00Z"), extensions: [ext("2.5.29.27", true, b.integer(1n))] });
  var resStaleDelta = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseCleanCrl, staleDelta]) });
  check("a stale delta does not block a good result from a valid base", resStaleDelta.valid === true);
  // A delta that RELEASES the serial from hold (removeFromCRL) must prevent a
  // definitive revoked from a base CRL that still lists it — without base/delta
  // merging the status is undetermined, so a released cert is not stuck rejected.
  var baseRevoking = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }] });
  var deltaRelease = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }], extensions: [ext("2.5.29.27", true, b.integer(1n))] });
  var resDeltaRel = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseRevoking, deltaRelease]) });
  check("delta removeFromCRL prevents a definitive revoked from the base (undetermined)", resDeltaRel.valid === false && failCodes(resDeltaRel).indexOf("path/revocation-undetermined") !== -1);
  // control: the same base revocation WITHOUT a delta removal is still revoked.
  var resBaseOnlyRev = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseRevoking]) });
  check("control: base revocation with no delta removal is revoked", resBaseOnlyRev.valid === false && failCodes(resBaseOnlyRev).indexOf("path/revoked") !== -1);

  // A CRL whose issuer DN carries an embedded NUL (CVE-2009-2408) makes dnEqual
  // throw; it must be treated as unusable and SKIPPED, not abort the whole
  // revocation check — a valid revoking CRL later in the bundle must still be
  // consulted (else the malformed CRL masks it and passes under softFail).
  var nulIssuerRdn = [b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("R" + String.fromCharCode(0) + "oot")])])];
  var crlNulIssuer = await mkCrl({ issuer: nulIssuerRdn, signWith: "ed25519" });
  var crlRealRevoke = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }] });
  var resNulMask = await run([leafCrl], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.crlChecker([crlNulIssuer, crlRealRevoke]) });
  check("a malformed-issuer CRL is skipped, not masking a valid revoking CRL", resNulMask.valid === false && failCodes(resNulMask).indexOf("path/revoked") !== -1);

  // The internal resolveDescriptor fallback that turns an asn1/* fault from malformed
  // signatureAlgorithm.parameters into path/unsupported-algorithm has no route left from the public
  // verb: such parameters are refused by the AlgorithmIdentifier guard at PARSE, and the other route
  // -- editing them onto a parsed certificate -- is what the re-derivation now discards. Verified
  // unreachable rather than forced: the fallback stays as defense in depth for a future decoder that
  // admits a shape this one does not, and what is pinned here is the door that closed the edit.
  var anchorPssParam = await mkAnchor("rsapss", "PssRoot");
  var pssParsed = pki.schema.x509.parse(await mkCert({ subject: "PssBadParam", issuer: "PssRoot", signWith: "rsapss", subjectKeys: "ed25519leaf" }));
  var pssEdited = Object.assign({}, pssParsed, {
    signatureAlgorithm: { oid: pssParsed.signatureAlgorithm.oid, name: pssParsed.signatureAlgorithm.name, parameters: Buffer.from([0x30, 0x03, 0x02, 0x81, 0x01]) },
  });
  check("a certificate with edited algorithm parameters is refused, not walked",
    (await codeOf(run([pssEdited], { time: T2027, trustAnchors: anchorPssParam }))) === "path/bad-input");
  var resPssOk = await run([pssParsed], { time: T2027, trustAnchors: anchorPssParam });
  check("...while the unmodified RSASSA-PSS certificate still validates", resPssOk.valid === true);

  // RFC 5280 4.2.1.10: the legacy emailAddress in the subject DN is checked as an
  // rfc822Name UNLESS the SAN carries the email identity as an rfc822Name entry.
  // A SAN of a DIFFERENT form (dNSName only) does NOT cover the email, so an
  // excluded DN email must still be rejected — not bypassed.
  var interEmSan = await mkCert({ subject: "EmSanInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail("banned.example")])]) });
  var emSanRdn = [b.set([atv("2.5.4.3", "EmSanLeaf")]), b.set([b.sequence([b.oid("1.2.840.113549.1.9.1"), b.ia5("user@banned.example")])])];
  var leafEmSan = await mkCert({ subject: emSanRdn, issuer: "EmSanInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("good.example")])] });
  var resEmSan = await run([interEmSan, leafEmSan], { time: T2027, trustAnchors: anchor });
  check("excluded subject-DN email is constrained when the SAN has no rfc822Name entry", resEmSan.valid === false && failCodes(resEmSan).indexOf("path/name-constraint-excluded") !== -1);
  // control: with NO SAN, the legacy emailAddress IS constrained (excluded).
  var leafEmNoSan = await mkCert({ subject: emSanRdn, issuer: "EmSanInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var resEmNoSan = await run([interEmSan, leafEmNoSan], { time: T2027, trustAnchors: anchor });
  check("control: legacy subject emailAddress IS constrained without a SAN", resEmNoSan.valid === false && failCodes(resEmNoSan).indexOf("path/name-constraint-excluded") !== -1);
  // control: when the SAN DOES carry an rfc822Name (the authoritative email), the
  // legacy DN email is NOT additionally constrained — the SAN email is checked.
  var leafEmRfcSan = await mkCert({ subject: emSanRdn, issuer: "EmSanInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@ok.example")])] });
  var resEmRfcSan = await run([interEmSan, leafEmRfcSan], { time: T2027, trustAnchors: anchor });
  check("control: an rfc822Name SAN suppresses the legacy DN-email check", resEmRfcSan.valid === true);

  // RFC 5280 sec. 4.2.1.10 names what a URI SAN cannot carry and still be compared against a URI
  // constraint: no authority component, or an authority whose host is an IP address. Each fails
  // closed rather than passing as an ordinary non-match. A host of one label is not on that list
  // and is compared like any other host, which is what OpenSSL nc_uri and Go's
  // domainToReverseLabels both do.
  var interUriFqdn = await mkCert({ subject: "UriFqdnInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("evil.com")])]) });
  var leafUriIp = await mkCert({ subject: "UriIpLeaf", issuer: "UriFqdnInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://127.0.0.1/")])] });
  var resUriIp = await run([interUriFqdn, leafUriIp], { time: T2027, trustAnchors: anchor });
  check("URI SAN with an IP-literal host fails closed under a URI constraint", resUriIp.valid === false && failCodes(resUriIp).indexOf("path/name-constraint-unsupported") !== -1);
  var leafUriLocal = await mkCert({ subject: "UriLocalLeaf", issuer: "UriFqdnInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://localhost/")])] });
  var resUriLocal = await run([interUriFqdn, leafUriLocal], { time: T2027, trustAnchors: anchor });
  check("URI SAN with a single-label host is compared, and does not match an unrelated excluded base",
    resUriLocal.valid === true);
  // ...and the same host IS excluded by a base that names it, so comparing it is not the same as
  // ignoring it.
  var interUriLocalNc = await mkCert({ subject: "UriLocalNcInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("localhost")])]) });
  var leafUriLocal2 = await mkCert({ subject: "UriLocalLeaf2", issuer: "UriLocalNcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://localhost/")])] });
  var resUriLocal2 = await run([interUriLocalNc, leafUriLocal2], { time: T2027, trustAnchors: anchor });
  check("a single-label URI host is excluded by a base naming it",
    resUriLocal2.valid === false && failCodes(resUriLocal2).indexOf("path/name-constraint-excluded") !== -1);
  // control: a FQDN URI host outside the excluded set validates.
  var leafUriOk = await mkCert({ subject: "UriOkLeaf", issuer: "UriFqdnInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://good.example/")])] });
  var resUriOk = await run([interUriFqdn, leafUriOk], { time: T2027, trustAnchors: anchor });
  check("control: FQDN URI host outside the excluded set validates", resUriOk.valid === true);
  // RFC 5280 4.2.1.10: a URI CONSTRAINT must itself be an FQDN (a host or a
  // .domain), not a full URI. A malformed constraint cannot be matched and must
  // fail closed rather than silently never-match (ignoring a critical exclusion).
  var interUriBadC = await mkCert({ subject: "UriBadCInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnUri("http://blocked.example")])]) });
  var leafUriBadC = await mkCert({ subject: "UriBadCLeaf", issuer: "UriBadCInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnUri("https://blocked.example/")])] });
  var resUriBadC = await run([interUriBadC, leafUriBadC], { time: T2027, trustAnchors: anchor });
  check("malformed (non-FQDN) URI constraint fails closed", resUriBadC.valid === false && failCodes(resUriBadC).indexOf("path/name-constraint-unsupported") !== -1);

  // RFC 5280 4.2.1.11: policyConstraints MUST be critical — on the TARGET cert
  // too. The wrap-up applies it, so a non-critical policyConstraints on the leaf
  // must fail closed consistently with the intermediate path.
  var leafPcNC = await mkCert({ subject: "PcTargetNC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.36", false, b.sequence([b.contextPrimitive(1, intContent(0))]))] });
  var resPcNC = await run([leafPcNC], { time: T2027, trustAnchors: anchor });
  check("non-critical policyConstraints on the target cert rejected", resPcNC.valid === false && failCodes(resPcNC).indexOf("path/extension-not-critical") !== -1);
  // control: a critical policyConstraints on the target is accepted.
  var leafPcC = await mkCert({ subject: "PcTargetC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.36", true, b.sequence([b.contextPrimitive(1, intContent(0))]))] });
  var resPcC = await run([leafPcC], { time: T2027, trustAnchors: anchor });
  check("control: critical policyConstraints on the target is accepted", resPcC.valid === true);

  // RFC 5321: an rfc822Name local part is case-SENSITIVE; only the host folds
  // case-insensitively. A permitted full-mailbox constraint must not admit a
  // different-case local part.
  var interEmCase = await mkCert({ subject: "EmCaseInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt([gnEmail("Admin@example.com")], null)]) });
  var leafEmCaseBad = await mkCert({ subject: "EmCaseBad", issuer: "EmCaseInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("admin@example.com")])] });
  var resEmCaseBad = await run([interEmCase, leafEmCaseBad], { time: T2027, trustAnchors: anchor });
  check("different-case local part is not admitted by a full-mailbox permit", resEmCaseBad.valid === false && failCodes(resEmCaseBad).indexOf("path/name-constraint-not-permitted") !== -1);
  // control: the exact-case local part with a case-folded host is permitted.
  var leafEmCaseOk = await mkCert({ subject: "EmCaseOk", issuer: "EmCaseInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("Admin@EXAMPLE.com")])] });
  var resEmCaseOk = await run([interEmCase, leafEmCaseOk], { time: T2027, trustAnchors: anchor });
  check("control: exact local part with a case-folded host is permitted", resEmCaseOk.valid === true);

  // RFC 5280 4.2.1.10: an rfc822Name host is canonicalized like dNSName/URI, so a
  // trailing-dot mailbox host must not escape an excluded rfc822 constraint.
  var interEmDot = await mkCert({ subject: "EmDotInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail("evil.example.com")])]) });
  var leafEmDot = await mkCert({ subject: "EmDotLeaf", issuer: "EmDotInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@evil.example.com.")])] });
  var resEmDot = await run([interEmDot, leafEmDot], { time: T2027, trustAnchors: anchor });
  check("trailing-dot rfc822 host does not escape an excluded host constraint", resEmDot.valid === false && failCodes(resEmDot).indexOf("path/name-constraint-excluded") !== -1);
  // a trailing-dot full mailbox likewise cannot escape a full-mailbox exclusion.
  var interEmDot2 = await mkCert({ subject: "EmDot2Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(null, [gnEmail("user@evil.example.com")])]) });
  var leafEmDot2 = await mkCert({ subject: "EmDot2Leaf", issuer: "EmDot2Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@evil.example.com.")])] });
  var resEmDot2 = await run([interEmDot2, leafEmDot2], { time: T2027, trustAnchors: anchor });
  check("trailing-dot full mailbox does not escape a full-mailbox exclusion", resEmDot2.valid === false && failCodes(resEmDot2).indexOf("path/name-constraint-excluded") !== -1);

  // A certification path longer than the maxPathCerts ceiling is rejected BEFORE
  // any per-cert asymmetric verify runs (bounds crypto amplification on an
  // untrusted bundle). A small opt-in cap makes the guard observable.
  var overLong = [];
  for (var oi = 0; oi < 4; oi++) overLong.push(await mkCert({ subject: "OL" + oi, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" }));
  check("path exceeding maxPathCerts throws path/bad-input", (await codeOf(run(overLong, { time: T2027, trustAnchors: anchor, maxPathCerts: 3 }))) === "path/bad-input");
  // control: a path at the limit is not rejected by the cap (fails later on chain, not on the cap).
  var atLimit = await run([leafCrl], { time: T2027, trustAnchors: anchor, maxPathCerts: 1 });
  check("control: a path within maxPathCerts is not rejected by the cap", failCodes(atLimit).indexOf("path/bad-input") === -1);
  // The path's count is read once: the cap and the walk use the same number, and a length that is
  // not a non-negative integer, or a length read that throws, is path/bad-input rather than a raw
  // TypeError or the caller's own exception.
  var parsedLeafCrl = pki.schema.x509.parse(leafCrl);
  function lyingPath(len) {
    return new Proxy([parsedLeafCrl], { get: function (t, k, r) {
      if (k === "length") { if (len === "throw") throw new Error("length read"); return len; }
      return Reflect.get(t, k, r);
    } });
  }
  var pathLies = [-1, "3", 1.5, Math.pow(2, 53), "throw"];
  for (var pl = 0; pl < pathLies.length; pl++) {
    var plCode = await codeOf(pki.path.validate(lyingPath(pathLies[pl]), { time: T2027, trustAnchors: anchor }));
    check("a path length of " + String(pathLies[pl]) + " is path/bad-input (" + plCode + ")", plCode === "path/bad-input");
  }
  var pathLenReads = 0;
  var twoFaced = new Proxy([parsedLeafCrl, parsedLeafCrl, parsedLeafCrl, parsedLeafCrl], { get: function (t, k, r) {
    if (k === "length") { pathLenReads++; return pathLenReads === 1 ? 1 : 4; }
    return Reflect.get(t, k, r);
  } });
  var twoFacedCode = await codeOf(pki.path.validate(twoFaced, { time: T2027, trustAnchors: anchor, maxPathCerts: 1 }));
  check("a path whose length answers 1 to the cap and 4 afterwards is read once (" + pathLenReads + " reads, " + twoFacedCode + ")",
    pathLenReads === 1);

  // opts.requireRevocation makes the 6.1.3(a)(3) determination mandatory: with no
  // revocationChecker the step cannot run, so the path fails closed rather than
  // silently skipping revocation.
  var leafReq = await mkCert({ subject: "ReqRev", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var resReqNoChecker = await run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: true });
  check("requireRevocation with no checker fails closed", resReqNoChecker.valid === false && failCodes(resReqNoChecker).indexOf("path/revocation-undetermined") !== -1);
  // control: without requireRevocation the same no-checker path validates (revocation opt-in).
  var resNoReq = await run([leafReq], { time: T2027, trustAnchors: anchor });
  check("control: no checker + no requireRevocation validates", resNoReq.valid === true);
  // control: requireRevocation with a checker returning good validates.
  var goodChecker = { check: function () { return Promise.resolve({ status: "good" }); } };
  var resReqGood = await run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: true, revocationChecker: goodChecker });
  check("control: requireRevocation + good status validates", resReqGood.valid === true);
  // The switch is read as the boolean it documents. "true" out of a config file is truthy to
  // JavaScript and unequal to true, so a boundary comparing against true validates the path with
  // revocation optional while the caller believes it mandatory.
  check("a non-boolean requireRevocation is refused rather than read as off",
    (await codeOf(run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: "true" }))) === "path/bad-input" &&
    (await codeOf(run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: 1 }))) === "path/bad-input");
  check("control: the two documented off forms still validate",
    (await run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: false })).valid === true &&
    (await run([leafReq], { time: T2027, trustAnchors: anchor, requireRevocation: null })).valid === true);
  // The three sec. 6.1.1 policy inputs are switches of the same kind, and `_flagSet` compares each
  // against the anchor's own copy of the flag. The anchor side is typed where it is copied, so a
  // caller's side that was not would accept at the door what the comparison refuses.
  var policySwitches = ["initialExplicitPolicy", "initialAnyPolicyInhibit", "initialPolicyMappingInhibit"];
  var policyRefused = [];
  for (var ps = 0; ps < policySwitches.length; ps++) {
    var withJunk = { time: T2027, trustAnchors: anchor };
    withJunk[policySwitches[ps]] = "false";
    var withZero = { time: T2027, trustAnchors: anchor };
    withZero[policySwitches[ps]] = 0;
    if ((await codeOf(run([leafReq], withJunk))) !== "path/bad-input") policyRefused.push(policySwitches[ps] + ":string");
    if ((await codeOf(run([leafReq], withZero))) !== "path/bad-input") policyRefused.push(policySwitches[ps] + ":zero");
  }
  check("a non-boolean policy input is refused rather than read by truthiness (" +
    (policyRefused.join(",") || "all refused") + ")", policyRefused.length === 0);
  check("control: the documented booleans still decide the policy inputs",
    (await run([leafReq], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: false })).valid === true &&
    (await run([leafReq], { time: T2027, trustAnchors: anchor, initialAnyPolicyInhibit: false })).valid === true &&
    (await run([leafReq], { time: T2027, trustAnchors: anchor, initialPolicyMappingInhibit: null })).valid === true);

  // A partition-scoped CRL (onlySomeReasons or a specific distributionPoint)
  // covers only a shard, so it cannot establish "good" — but a serial it LISTS
  // is a genuine revocation and must be honored even under softFail (which opts
  // into accepting an undetermined status, not a revoked one).
  var someReasonsB = Buffer.from([0x06, 0x40]); // BIT STRING: keyCompromise only
  var crlPartRev = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }], extensions: [crlNumberExt(9), idpExt({ onlySomeReasons: someReasonsB })] });
  var resPartRev = await run([leafCrl], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.crlChecker([crlPartRev]) });
  check("reason-partitioned CRL listing the serial revokes even under softFail", resPartRev.valid === false && failCodes(resPartRev).indexOf("path/revoked") !== -1);
  var dpNameScope = dpnFull([gnUri("http://crl.example/partition/1")]);
  var crlDpRev = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }], extensions: [crlNumberExt(10), idpExt({ distributionPoint: dpNameScope })] });
  var resDpRev = await run([leafCrl], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.crlChecker([crlDpRev]) });
  check("distributionPoint-scoped CRL listing the serial revokes even under softFail", resDpRev.valid === false && failCodes(resDpRev).indexOf("path/revoked") !== -1);
  // control: a clean partition-scoped CRL still cannot establish good.
  var crlPartClean = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(11), idpExt({ onlySomeReasons: someReasonsB })] });
  var resPartClean = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlPartClean]) });
  check("control: a clean partition-scoped CRL cannot establish good (undetermined)", resPartClean.valid === false && failCodes(resPartClean).indexOf("path/revocation-undetermined") !== -1);

  // -------------------------------------------------------------------------
  // RFC 5280 sec. 6.3.3 reason-mask accumulation + delta-CRL merge.
  //
  // A CA that partitions revocations by reason code publishes no single CRL
  // covering all reasons, and a CA that publishes a delta alongside its base
  // makes holding BOTH strictly worse than holding the base alone. Both shapes
  // now reach a real verdict: interim_reasons_mask is accumulated across
  // corresponding distribution points until the eight legal reasons are covered
  // (sec. 6.3.3(d)(1)-(4),(l)), and a delta is merged onto its base under the
  // sec. 5.2.4 / 6.3.3(c) preconditions with the (i) -> (j) -> (k) scan order.
  //
  // The invariant that bounds the whole feature: the merge may only turn
  // UNDETERMINED into good/revoked. It may NEVER turn a revoked into a good.
  // -------------------------------------------------------------------------

  // ReasonFlags (sec. 4.2.1.13) as minimal-DER NamedBitList CONTENT: the leading
  // octet is the unused-bit count and trailing zero octets are dropped (X.690
  // 11.2.2). Built from the bit list so a vector never hand-encodes a mask.
  function reasonBits(bits) {
    var hi = Math.max.apply(null, bits);
    var nBytes = Math.floor(hi / 8) + 1;
    var out = Buffer.alloc(nBytes);
    bits.forEach(function (bit) { out[Math.floor(bit / 8)] |= 0x80 >> (bit % 8); });
    return Buffer.concat([Buffer.from([7 - (hi % 8)]), out]);
  }
  function deltaExt(baseNumber, critical) { return ext("2.5.29.27", critical !== false, b.integer(BigInt(baseNumber))); }

  var SHARD_URL = "http://crl.example/shard";
  var shardDpn = dpnFull([gnUri(SHARD_URL)]);
  var leafShard = await mkCert({ subject: "ShardL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn)])] });

  // R14 -- THE MONOTONICITY TRAP. A delta naming a base this verifier does not
  // hold (baseCRLNumber 30 vs the base's cRLNumber 10) merges with nothing. A
  // literal reading of sec. 6.3.3(c) drops it entirely, leaving the clean base to
  // report GOOD -- turning a shipped `revoked` into a `valid`. It must stay
  // revoked: an unmerged delta is still consulted for revocation.
  var monoBase = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(10), freshestExt([distPoint(shardDpn)])] });
  var monoDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(1)] }],
    extensions: [crlNumberExt(31), deltaExt(30)] });
  var resMono = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([monoBase, monoDelta]) });
  check("R14 an unmergeable delta still revokes -- the merge never turns revoked into good",
    resMono.valid === false && failCodes(resMono).indexOf("path/revoked") !== -1);

  // R1 (headline) -- two reason shards whose masks union to all-reasons, neither
  // listing the serial, both corresponding to the leaf's DP -> good.
  var shardA = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(20), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([1, 2, 8]) })] });
  var shardB = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(21), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([3, 4, 5, 6, 7]) })] });
  var resR1 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([shardA, shardB]) });
  check("R1 two reason shards covering all eight reasons establish good", resR1.valid === true);

  // R3 -- one shard alone is partial coverage and still fails closed.
  var resR3 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([shardA]) });
  check("R3 a single reason shard cannot establish good (partial coverage)",
    resR3.valid === false && failCodes(resR3).indexOf("path/revocation-undetermined") !== -1);

  // R2 -- shards whose union falls short of all-reasons stay undetermined.
  var shardShort = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(22), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([3, 4]) })] });
  var resR2 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([shardA, shardShort]) });
  check("R2 shards whose union is short of all-reasons stay undetermined",
    resR2.valid === false && failCodes(resR2).indexOf("path/revocation-undetermined") !== -1);

  // R4 -- OVERLAPPING shards that together cover 1..8: the accumulator is a
  // union, not a sum, so double-counted reasons must not over- or under-count.
  var ovlA = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(23), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([1, 2, 3, 4, 5]) })] });
  var ovlB = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(24), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([4, 5, 6, 7, 8]) })] });
  var resR4 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([ovlA, ovlB]) });
  check("R4 overlapping shards union to full coverage", resR4.valid === true);

  // R10 -- a shard that does NOT correspond to the leaf's DP contributes nothing
  // to coverage, but a serial it lists is still a genuine revocation.
  var otherDpn = dpnFull([gnUri("http://crl.example/other")]);
  var nonCorrRev = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }],
    extensions: [crlNumberExt(25), idpExt({ distributionPoint: otherDpn, onlySomeReasons: reasonBits([1, 2, 3, 4, 5, 6, 7, 8]) })] });
  var resR10 = await run([leafShard], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.crlChecker([nonCorrRev]) });
  check("R10 a non-corresponding shard still revokes a serial it lists",
    resR10.valid === false && failCodes(resR10).indexOf("path/revoked") !== -1);
  var nonCorrClean = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(26), idpExt({ distributionPoint: otherDpn, onlySomeReasons: reasonBits([1, 2, 3, 4, 5, 6, 7, 8]) })] });
  var resR10b = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([nonCorrClean]) });
  check("R10 a non-corresponding shard contributes nothing to coverage",
    resR10b.valid === false && failCodes(resR10b).indexOf("path/revocation-undetermined") !== -1);

  // A shard that covers NO reasons for this certificate contributes nothing to coverage -- but it
  // is still SCANNED for revocations, so it must clear every authenticity gate first. Recording
  // "no coverage" must never short-circuit the currency and signature checks: an unsigned or
  // expired shard that lists the serial would otherwise falsely revoke a certificate, which is a
  // denial of service any attacker who can hand over a CRL bundle could mount.
  var forgedNonCorr = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }],
    extensions: [crlNumberExt(31), idpExt({ distributionPoint: otherDpn })],
    mutateSig: function (sig) { var c = Buffer.from(sig); c[c.length - 1] ^= 0xff; return c; } });
  var resForged = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([forgedNonCorr]) });
  check("a non-corresponding shard with a BAD SIGNATURE cannot revoke",
    resForged.valid === false && failCodes(resForged).indexOf("path/revoked") === -1);
  var staleNonCorr = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }],
    nextUpdate: new Date("2026-06-01T00:00:00Z"),
    extensions: [crlNumberExt(32), idpExt({ distributionPoint: otherDpn })] });
  var resStale = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([staleNonCorr]) });
  check("a non-corresponding shard that is STALE cannot revoke",
    resStale.valid === false && failCodes(resStale).indexOf("path/revoked") === -1);
  // ... while a properly signed, current one still does (the gates reject the bad, not the shape).
  var goodNonCorr = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }],
    extensions: [crlNumberExt(33), idpExt({ distributionPoint: otherDpn })] });
  var resGoodNC = await run([leafShard], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.crlChecker([goodNonCorr]) });
  check("control: a signed, current non-corresponding shard still revokes what it lists",
    resGoodNC.valid === false && failCodes(resGoodNC).indexOf("path/revoked") !== -1);

  // The severe form of the same class: a FORGED delta must not be able to SUPPRESS a real
  // revocation. Because the merged pair searches the delta first and a removeFromCRL there releases
  // the certificate without the base ever being searched, an unsigned delta that slipped past the
  // gates would erase the base's genuine revocation and -- with any clean full-scope CRL supplying
  // coverage -- produce `good`. That is the exact inversion of the monotonicity rule, so it gets its
  // own vector rather than relying on the false-revocation one above.
  var legitRevokingBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(1)] }],
    extensions: [crlNumberExt(50), freshestExt([distPoint(shardDpn)]), idpExt({ distributionPoint: otherDpn })] });
  var forgedReleasingDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(51), deltaExt(50), idpExt({ distributionPoint: otherDpn })],
    mutateSig: function (sig) { var c = Buffer.from(sig); c[c.length - 1] ^= 0xff; return c; } });
  var cleanCoverage = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(52)] });
  var resSuppress = await run([leafShard], { time: T2027, trustAnchors: anchor,
    revocationChecker: pki.path.crlChecker([legitRevokingBase, forgedReleasingDelta, cleanCoverage]) });
  check("a forged delta cannot suppress a genuine revocation on its base",
    resSuppress.valid === false && failCodes(resSuppress).indexOf("path/revoked") !== -1);

  // R12 -- an UNDEFINED ReasonFlags bit (9) is ignored: it can neither complete
  // coverage on its own nor break the union that the defined bits achieve.
  var oddBitShard = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(27), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([1, 2, 8, 9]) })] });
  var restShard = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(28), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([3, 4, 5, 6, 7]) })] });
  var resR12 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([oddBitShard, restShard]) });
  check("R12 an undefined ReasonFlags bit neither completes nor breaks coverage", resR12.valid === true);

  // R13 -- ReasonFlags bit 0 is `unused`, not a reason: sec. 6.3.2(a)'s legal set is the eight
  // NAMED reasons. A shard asserting only bit 0 covers nothing, so it must read as no coverage at
  // all rather than as partial coverage; and bit 0 alongside the eight must not disturb them.
  var bitZeroOnly = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(34), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([0]) })] });
  var resBit0 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([bitZeroOnly]) });
  check("R13 a shard asserting only ReasonFlags bit 0 establishes no coverage",
    resBit0.valid === false && failCodes(resBit0).indexOf("path/revocation-undetermined") !== -1);
  var bitZeroPlusAll = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(35), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([0, 1, 2, 3, 4, 5, 6, 7, 8]) })] });
  var resBit0All = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([bitZeroPlusAll]) });
  check("R13 bit 0 alongside all eight named reasons still establishes good", resBit0All.valid === true);

  // R11 -- the criticality decision governs the WHOLE IDP scope. A NON-CRITICAL IDP is one a
  // relying party may ignore entirely (sec. 5.2.5 @3601), so its onlySomeReasons cannot establish
  // coverage either -- two non-critical shards whose masks would union to all-reasons must still
  // fail closed. This preserves the shipped property that an onlySomeReasons shard could only ever
  // withhold good, never grant it.
  function ncIdpExt(o) { return ext("2.5.29.28", false, idpVal(o)); }
  // NO distributionPoint on these: with one, the correspondence gate already refuses a
  // non-critical IDP, so the shards would fall to interim 0 for that reason and prove nothing
  // about the reason mask itself.
  var ncShardA = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(36), ncIdpExt({ onlySomeReasons: reasonBits([1, 2, 8]) })] });
  var ncShardB = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(37), ncIdpExt({ onlySomeReasons: reasonBits([3, 4, 5, 6, 7]) })] });
  var resNcShards = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([ncShardA, ncShardB]) });
  check("R11 two NON-CRITICAL reason shards cannot establish good even when their masks union",
    resNcShards.valid === false && failCodes(resNcShards).indexOf("path/revocation-undetermined") !== -1);
  // ... and the same shards marked CRITICAL do, so the gate is criticality and nothing else.
  var resCritShards = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([shardA, shardB]) });
  check("control: the same reason coverage marked critical does establish good", resCritShards.valid === true);

  // R8 / R9 regressions -- the shipped shapes must survive the rewrite.
  var fullScopeForShard = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(29), idpExt({ distributionPoint: shardDpn })] });
  var resR8 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([fullScopeForShard]) });
  check("R8 a DP-matched CRL with no onlySomeReasons still establishes good", resR8.valid === true);
  var noIdpCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(30)] });
  var resR9 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([noIdpCrl]) });
  check("R9 a full-scope CRL with no IDP still covers a CDP-bearing certificate", resR9.valid === true);

  // R15 -- clean base + clean delta -> good. Holding both must not be worse than
  // holding the base alone (which is what the shipped `sawDelta` block did).
  var mergeBase = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(40), freshestExt([distPoint(shardDpn)])] });
  var mergeDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(41), deltaExt(40)] });
  var resR15 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([mergeBase, mergeDelta]) });
  check("R15 a clean base merged with its clean delta establishes good", resR15.valid === true);

  // R16 -- hold then release: (i) finds removeFromCRL on the delta, (j) is
  // skipped because cert_status is no longer UNREVOKED, (k) normalizes to
  // UNREVOKED. The base's certificateHold entry never gets to stand.
  var holdBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [crlNumberExt(50), freshestExt([distPoint(shardDpn)])] });
  var releaseDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(51), deltaExt(50)] });
  var resR16 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([holdBase, releaseDelta]) });
  check("R16 a delta releasing the serial from hold establishes good", resR16.valid === true);

  // R17 -- the same hold WITHOUT the delta stays revoked: (k) must not fire on
  // its own.
  var resR17 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([holdBase]) });
  check("R17 a certificateHold with no delta stays revoked",
    resR17.valid === false && failCodes(resR17).indexOf("path/revoked") !== -1);

  // R20 / R21 -- the delta locator gate (sec. 6.3.3(a)(2)): a delta is merged
  // only when the certificate OR the complete CRL carries freshestCRL.
  var baseNoLocator = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(60)] });
  var deltaNoLocator = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(61), deltaExt(60)] });
  var resR20 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseNoLocator, deltaNoLocator]) });
  check("R20 no freshestCRL on either side means no merge (undetermined)",
    resR20.valid === false && failCodes(resR20).indexOf("path/revocation-undetermined") !== -1);
  var leafFreshest = await mkCert({ subject: "FreshL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn)]), freshestExt([distPoint(dpnFull([gnUri("http://crl.example/delta")]))])] });
  var resR21 = await run([leafFreshest], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([baseNoLocator, deltaNoLocator]) });
  check("R21 a certificate-side freshestCRL is a sufficient delta locator", resR21.valid === true);

  // R22 -- useDeltas: false (sec. 6.3.1(b)) turns the merge off entirely.
  var resR22 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([mergeBase, mergeDelta], { useDeltas: false }) });
  check("R22 useDeltas:false leaves the delta unmerged (undetermined)",
    resR22.valid === false && failCodes(resR22).indexOf("path/revocation-undetermined") !== -1);

  // R18 / R19 -- the revocation REASON is surfaced by step (i): from the entry's
  // reasonCode, or `unspecified` (0) when the entry carries none (T4 -- a shard
  // entry is not required to carry one).
  var reasonChecker = pki.path.crlChecker([mergeBase,
    await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(1)] }], extensions: [crlNumberExt(42), deltaExt(40)] })]);
  var reasonVerdict = await reasonChecker.check(pki.schema.x509.parse(leafShard), { workingPublicKey: anchor.publicKey, issuerCert: null }, { time: T2027 });
  check("R18 a delta revocation surfaces its reasonCode and name",
    reasonVerdict.status === "revoked" && reasonVerdict.reasonCode === 1 && /keyCompromise/.test(reasonVerdict.reason || ""));
  var noReasonChecker = pki.path.crlChecker([mergeBase,
    await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }], extensions: [crlNumberExt(43), deltaExt(40)] })]);
  var noReasonVerdict = await noReasonChecker.check(pki.schema.x509.parse(leafShard), { workingPublicKey: anchor.publicKey, issuerCert: null }, { time: T2027 });
  check("R19 an entry with no reasonCode reports unspecified (0)",
    noReasonVerdict.status === "revoked" && noReasonVerdict.reasonCode === 0);

  // R39 / R40 -- ReasonFlags is a NamedBitList, so a non-minimal encoding is not
  // DER (X.690 sec. 11.2.2). The certificate-side  decoder must reject
  // both shapes: a trailing zero octet, and an unused-bit count that does not
  // match the last set bit. The consumer effect is what makes this load-bearing --
  // a certificate whose DP  will not decode can no longer establish
  // sec. 6.3.3(b)(2)(i) correspondence, so a shard contributes NO coverage rather
  // than having its onlySomeReasons intersected against a value DER forbids.
  var allBitsTrailingZero = Buffer.from([0x00, 0x7F, 0x80, 0x00]);  // bits 1..8 set, trailing zero octet
  var allBitsWrongUnused = Buffer.from([0x00, 0x7F, 0x80]);         // last set bit is 8, so unusedBits must be 7
  var allShard = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(72), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([1, 2, 3, 4, 5, 6, 7, 8]) })] });
  var leafTrailingZero = await mkCert({ subject: "BadReasonsL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn, allBitsTrailingZero)])] });
  var resR39 = await run([leafTrailingZero], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([allShard]) });
  check("R39 a DP whose ReasonFlags has a trailing zero octet cannot establish correspondence",
    resR39.valid === false && failCodes(resR39).indexOf("path/revocation-undetermined") !== -1);
  var leafWrongUnused = await mkCert({ subject: "BadUnusedL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn, allBitsWrongUnused)])] });
  var resR40 = await run([leafWrongUnused], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([allShard]) });
  check("R40 a DP whose ReasonFlags unused-bit count is not minimal cannot establish correspondence",
    resR40.valid === false && failCodes(resR40).indexOf("path/revocation-undetermined") !== -1);
  // The control that makes the two above meaningful: the SAME reason set, encoded
  // minimally, does correspond and does establish good.
  var leafGoodReasons = await mkCert({ subject: "GoodReasonsL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn, reasonBits([1, 2, 3, 4, 5, 6, 7, 8]))])] });
  var resR39c = await run([leafGoodReasons], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([allShard]) });
  check("control: the same reason set encoded minimally establishes good", resR39c.valid === true);

  // R41 -- the same rule on the CRL side: a non-minimal onlySomeReasons leaves the
  // IDP malformed, so the CRL is unusable for coverage AND for revocation.
  var badIdpShard = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }],
    extensions: [crlNumberExt(70), idpExt({ distributionPoint: shardDpn, onlySomeReasons: allBitsTrailingZero })] });
  var resR41 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([badIdpShard]) });
  check("R41 a CRL whose onlySomeReasons is non-minimal is unusable entirely",
    resR41.valid === false && failCodes(resR41).indexOf("path/revocation-undetermined") !== -1);

  // R5 (d)(1) -- the certificate DP's `reasons` BOUNDS the CRL's onlySomeReasons:
  // the interim mask is their INTERSECTION, so a DP limited to {1,2} cannot be
  // covered by an all-reasons shard alone.
  var leafDpReasons = await mkCert({ subject: "DpReasonsL", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(shardDpn, reasonBits([1, 2]))])] });
  var allReasonShard = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(71), idpExt({ distributionPoint: shardDpn, onlySomeReasons: reasonBits([1, 2, 3, 4, 5, 6, 7, 8]) })] });
  var resR5 = await run([leafDpReasons], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([allReasonShard]) });
  check("R5 the certificate DP's reasons bound the CRL's onlySomeReasons (intersection)",
    resR5.valid === false && failCodes(resR5).indexOf("path/revocation-undetermined") !== -1);

  // R29 (T2) -- two CURRENT deltas for one base are LEGAL; the one with the later
  // thisUpdate is selected, never treated as a fault.
  var t2Base = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [crlNumberExt(80), freshestExt([distPoint(shardDpn)])] });
  var deltaEarlyClean = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-01-01T00:00:00Z"),
    extensions: [crlNumberExt(81), deltaExt(80)] });
  var deltaLateRelease = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-03-01T00:00:00Z"),
    revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }], extensions: [crlNumberExt(82), deltaExt(80)] });
  var resR29 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([t2Base, deltaEarlyClean, deltaLateRelease]) });
  check("R29 with two current deltas the later thisUpdate is selected (release wins)", resR29.valid === true);
  // Swap which delta is later: the clean one is selected, so (j) finds the hold.
  var deltaLateClean = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-03-01T00:00:00Z"),
    extensions: [crlNumberExt(83), deltaExt(80)] });
  var deltaEarlyRelease = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-01-01T00:00:00Z"),
    revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }], extensions: [crlNumberExt(84), deltaExt(80)] });
  var resR29b = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([t2Base, deltaLateClean, deltaEarlyRelease]) });
  check("R29 selecting the later clean delta lets the base's hold stand (revoked)",
    resR29b.valid === false && failCodes(resR29b).indexOf("path/revoked") !== -1);

  // A SUPERSEDED delta does not speak for its scope in EITHER direction. The selected (later)
  // delta decides: an older delta revoking a certificate that the newer one released must not
  // resurrect the revocation the CA withdrew, just as an older release cannot override a newer
  // clean delta. Ignoring only one of the two would be incoherent.
  var supBase = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(85), freshestExt([distPoint(shardDpn)])] });
  var supOldRevoking = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-01-01T00:00:00Z"),
    revoked: [{ serial: SER, exts: [reasonCodeExt(1)] }], extensions: [crlNumberExt(86), deltaExt(85)] });
  var supNewReleasing = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2027-03-01T00:00:00Z"),
    revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }], extensions: [crlNumberExt(87), deltaExt(85)] });
  var resSuperseded = await run([leafShard], { time: T2027, trustAnchors: anchor,
    revocationChecker: pki.path.crlChecker([supBase, supOldRevoking, supNewReleasing]) });
  check("a superseded delta's revocation does not resurrect what the selected delta released",
    resSuperseded.valid === true);

  // sec. 5.2.4 makes deltaCRLIndicator a MUST-be-critical extension. A non-critical one is still
  // treated as a delta and still consulted for revocation (the shipped behavior), but it does not
  // earn the new capability of being MERGED -- merging can release a certificate, and that must
  // rest on a conforming indicator.
  var ncBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [crlNumberExt(88), freshestExt([distPoint(shardDpn)])] });
  var ncDeltaRelease = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(89), deltaExt(88, false)] });
  var resNonCritical = await run([leafShard], { time: T2027, trustAnchors: anchor,
    revocationChecker: pki.path.crlChecker([ncBase, ncDeltaRelease]) });
  check("a NON-CRITICAL delta indicator cannot merge, so it cannot release a held certificate",
    resNonCritical.valid === false);

  // R24 / R25 / R26 / R27 -- each merge precondition, one at a time, on the
  // hold/release pair: a failed merge must never let the release stand.
  var mmBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [crlNumberExt(90), freshestExt([distPoint(shardDpn)]), idpExt({ distributionPoint: shardDpn })] });
  var mmDeltaNoIdp = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(91), deltaExt(90)] });
  var resR24 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([mmBase, mmDeltaNoIdp]) });
  check("R24 a delta omitting the base's IDP is not merged (never good)", resR24.valid === false);
  var mmDeltaOtherIdp = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(92), deltaExt(90), idpExt({ distributionPoint: otherDpn })] });
  var resR25 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([mmBase, mmDeltaOtherIdp]) });
  check("R25 a delta whose IDP differs from the base's is not merged", resR25.valid === false);
  var eqBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [crlNumberExt(95), freshestExt([distPoint(shardDpn)])] });
  var eqDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [crlNumberExt(95), deltaExt(95)] });
  var resR27 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([eqBase, eqDelta]) });
  check("R27 a delta whose cRLNumber does not exceed the base's is not merged", resR27.valid === false);

  // ... and a number PAST the RFC 5280 sec. 5.2.3 20-octet ceiling is non-conforming, so it does
  // not earn the merge -- which can release a certificate. The CRL is still consulted for
  // revocation; only the new capability is withheld. pki.crl.sign enforces the same ceiling when
  // emitting, so this is the consumer half of a rule the producer already keeps.
  var over = 1n << 168n;   // 22 octets encoded
  var overBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [ext("2.5.29.20", false, b.integer(over)), freshestExt([distPoint(shardDpn)])] });
  var overDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [ext("2.5.29.20", false, b.integer(over + 1n)), ext("2.5.29.27", true, b.integer(over))] });
  var resOver = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([overBase, overDelta]) });
  check("a CRL number past the 20-octet ceiling cannot merge, so it cannot release a held certificate",
    resOver.valid === false);

  // R36 (MUST 36) -- 20-octet CRL numbers compare as BigInts, never narrowed.
  var big = (1n << 158n) + 7n;
  var bigBase = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(6)] }],
    extensions: [ext("2.5.29.20", false, b.integer(big)), freshestExt([distPoint(shardDpn)])] });
  var bigDelta = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER, exts: [reasonCodeExt(8)] }],
    extensions: [ext("2.5.29.20", false, b.integer(big + 1n)), ext("2.5.29.27", true, b.integer(big))] });
  var resR36 = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([bigBase, bigDelta]) });
  check("R36 20-octet CRL numbers merge correctly (BigInt, never narrowed)", resR36.valid === true);

  // R49 -- the accumulator is per-CALL state, not per-checker: two checks with one
  // checker instance must agree, or a mask left over from the first would leak in.
  var reentrantChecker = pki.path.crlChecker([shardA, shardB]);
  var reentA = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: reentrantChecker });
  var reentB = await run([leafShard], { time: T2027, trustAnchors: anchor, revocationChecker: reentrantChecker });
  check("R49 the reason mask is per-call state (a reused checker agrees with itself)",
    reentA.valid === true && reentB.valid === true);

  // An EC certificate whose SPKI OMITS the curve parameters inherits them from
  // its issuer (RFC 5280 6.1.4(f)); the inherited parameters are spliced back so
  // importKey can consume the key, rather than rejecting a valid cert.
  var p256iKeys = await ensureKeys("p256i");
  var p256spki = (await ensureKeys("p256")).spki;
  var ecKeyAlgOid = pki.asn1.read.oid(pki.asn1.decode(p256spki).children[0].children[0]);  // id-ecPublicKey (the KEY alg, §6.1.1(e))
  var ecAnchorParams = { name: (await mkAnchor("p256", "EcParamRoot")).name, publicKey: p256spki, algorithm: ecKeyAlgOid, parameters: ecCurveParams(p256spki) };
  var interNoParams = await mkCert({ subject: "NoParamsInter", issuer: "EcParamRoot", signWith: "p256", subjectKeys: "p256i", spki: stripEcParams(p256iKeys.spki), extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leafNoParams = await mkCert({ subject: "NoParamsLeaf", issuer: "NoParamsInter", signWith: "p256i", subjectKeys: "ed25519leaf" });
  var resNoParams = await run([interNoParams, leafNoParams], { time: T2027, trustAnchors: ecAnchorParams });
  check("EC cert inheriting its curve parameters verifies (params spliced)", resNoParams.valid === true);
  // The object algorithm form { oid, parameters } normalizes to the same flat shape: workingPublicKeyAlgorithm
  // seeds from the string OID (not an object, which would never match the child's keyAlg.oid and would clear
  // the inherited params) and the nested parameters surface at anchor.parameters, so inheritance still holds.
  var ecAnchorObjForm = { name: ecAnchorParams.name, publicKey: p256spki, algorithm: { oid: ecKeyAlgOid, parameters: ecCurveParams(p256spki) } };
  var resObjForm = await run([interNoParams, leafNoParams], { time: T2027, trustAnchors: ecAnchorObjForm });
  check("#74 an object-form EC anchor { oid, parameters } inherits curve params like the flat form", resObjForm.valid === true);
  // A FROZEN object-form anchor still normalizes: the OID override is defined as an OWN property, so an
  // inherited non-writable/accessor `algorithm` descriptor cannot block it (a plain assignment would throw
  // in strict mode or silently leave the object algorithm in place, breaking EC parameter inheritance).
  var frozenObjForm = Object.freeze({ name: ecAnchorParams.name, publicKey: p256spki, algorithm: Object.freeze({ oid: ecKeyAlgOid, parameters: ecCurveParams(p256spki) }) });
  var resFrozen = await run([interNoParams, leafNoParams], { time: T2027, trustAnchors: frozenObjForm });
  check("#74 a frozen object-form EC anchor still normalizes and inherits curve params", resFrozen.valid === true);
  // The anchor's parameters are DERIVED from its publicKey SPKI, never a declared field: an object-form
  // anchor declaring a WRONG curve (P-384 params on a P-256 key) must not promote that curve into the
  // working state. The same-curve child that omits its params still inherits the anchor's REAL P-256 curve
  // and validates; the wrong declared P-384 would otherwise be spliced onto the P-256 key and break it --
  // and, worse, would let an actual P-384 child inherit P-384 and validate a chain RFC 5280 inheritance
  // from the real params rejects.
  var ecAnchorWrongParams = { name: ecAnchorParams.name, publicKey: p256spki, algorithm: { oid: ecKeyAlgOid, parameters: pki.asn1.build.oid("1.3.132.0.34") } };
  var resWrongParams = await run([interNoParams, leafNoParams], { time: T2027, trustAnchors: ecAnchorWrongParams });
  check("#74 a wrong declared anchor curve is ignored; the SPKI's real curve seeds child parameter inheritance", resWrongParams.valid === true);

  // a missing check date fails closed (never silently disables the
  // always-on validity window).
  var leafA7 = await mkCert({ subject: "A7", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  check("missing opts.time throws path/bad-input", (await codeOf(run([leafA7], { trustAnchors: anchor }))) === "path/bad-input");

  // the wrap-up sets workingPublicKeyAlgorithm to the leaf's key algorithm.
  var anchorEc = await mkAnchor("p256", "EcRoot2");
  var leafA10 = await mkCert({ subject: "A10", issuer: "EcRoot2", signWith: "p256", subjectKeys: "ed25519leaf" });
  var resA10 = await run([leafA10], { time: T2027, trustAnchors: anchorEc });
  check("wrap-up carries the leaf key algorithm out", resA10.valid === true && resA10.workingPublicKeyAlgorithm === ALG.ed25519.sigOid);

  // §6.1.5(f): the user-constrained policy set is computed.
  var P1x = "1.3.6.1.4.1.99999.1";
  var interA11 = await mkCert({ subject: "A11i", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1x])]) });
  var leafA11 = await mkCert({ subject: "A11l", issuer: "A11i", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1x])] });
  var resA11 = await run([interA11, leafA11], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P1x] });
  check("userConstrainedPolicySet computed", resA11.valid === true && Array.isArray(resA11.userConstrainedPolicySet) && resA11.userConstrainedPolicySet.indexOf(P1x) !== -1);
  // An indexed accessor on Array.prototype reaches for every list the validation builds while it
  // runs, including the policy tree whose nodes decide the user-constrained set. It changes nothing:
  // the verdict and the user-constrained set are the ones the clean run above produced, which is
  // asserted valid with P1x in it, so this compares against a known-good result rather than against
  // any refusal. The earlier form of this check pinned a REFUSAL, because the lists were stored into
  // and the fabricated content reached the readers, which reported it as malformed; the lists are
  // appended to by defining their indexes now, so the accessor is never consulted and there is
  // nothing to refuse.
  // The getter answers with a policy-tree node of its own, which is the sharpest form: the per-depth
  // policy layers were held in an array, so a depth no node had been placed at yet was a hole and the
  // read answered from the prototype. The counter is the other half -- a store at index 0 is what
  // leaves such a hole in the first place, and nothing on this route performs one now.
  var realZeroA11 = Object.getOwnPropertyDescriptor(Array.prototype, "0");
  var a11Stores = 0;
  var a11Pending = run([interA11, leafA11], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P1x] });
  Object.defineProperty(Array.prototype, "0", { configurable: true,
    get: function () { return { validPolicy: P1x, expectedPolicySet: [P1x], qualifiers: [], children: [], depth: 0 }; },
    set: function () { a11Stores += 1; } });
  var a11poll;
  try { a11poll = await a11Pending; } finally {
    if (realZeroA11) Object.defineProperty(Array.prototype, "0", realZeroA11);
    else delete Array.prototype[0];
  }
  check("an indexed accessor during validation changes nothing (valid " + a11poll.valid +
    ", policies " + JSON.stringify(a11poll.userConstrainedPolicySet) + ")",
  a11poll.valid === resA11.valid &&
    JSON.stringify(a11poll.userConstrainedPolicySet) === JSON.stringify(resA11.userConstrainedPolicySet));
  check("and nothing on the validation route stored at index 0 (" + a11Stores + " stores)", a11Stores === 0);

  // policy-mapping REPLACES the expected-policy set (§6.1.4(b)(1)): after
  // mapping P1->P2, a leaf asserting the mapped-FROM policy P1 must NOT satisfy
  // the chain (the pre-mapping policy is gone). Second-pass P1.
  var interMap = await mkCert({ subject: "MapFrom", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1m]), pmExt([[P1m, P2m]])]) });
  var leafFrom = await mkCert({ subject: "LeafFrom", issuer: "MapFrom", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1m])] });
  var resA12 = await run([interMap, leafFrom], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("leaf asserting the mapped-FROM policy is rejected", resA12.valid === false && failCodes(resA12).indexOf("path/policy-required") !== -1);
  // control: a leaf asserting the mapped-TO policy P2 IS accepted.
  var leafTo = await mkCert({ subject: "LeafTo", issuer: "MapFrom", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P2m])] });
  var resA12ok = await run([interMap, leafTo], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("control: leaf asserting the mapped-TO policy validates", resA12ok.valid === true);

  // two mappings in one extension arriving at policy_mapping==0: the
  // first empties the tree; the second must not crash on a null tree (typed
  // path/policy-required, never a raw TypeError). Second-pass P2.
  var interClamp2 = await mkCert({ subject: "Clamp2", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1m]), pcExt({ inhibitPolicyMapping: 0 })]) });
  var interDbl = await mkCert({ subject: "DblMap", issuer: "Clamp2", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: caExts([cpExt([P1m]), pmExt([[P1m, P2m], [P1m, P3m]])]) });
  var leafA13 = await mkCert({ subject: "LA13", issuer: "DblMap", signWith: "ed25519j", subjectKeys: "ed25519leaf", extensions: [cpExt([P2m])] });
  var resA13 = await run([interClamp2, interDbl, leafA13], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("double-mapping at policy_mapping==0 fails typed, not a crash", resA13.valid === false && failCodes(resA13).every(function (c) { return c.indexOf("path/") === 0; }) && failCodes(resA13).indexOf("path/policy-required") !== -1);

  // the policy_mapping==0 delete arm must delete ONLY the mapped-from
  // nodes, not over-prune surviving unmapped policies (§6.1.4(b)(2)). ClampX
  // sets policy_mapping=0 and seeds {P1,P2}; MapX maps P1->P3 (deleting the
  // depth-2 P1 node) but P2 must survive; the leaf asserts P2 -> valid.
  var clampA15 = await mkCert({ subject: "ClampA15", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1m, P2m]), pcExt({ inhibitPolicyMapping: 0 })]) });
  var mapA15 = await mkCert({ subject: "MapA15", issuer: "ClampA15", signWith: "ed25519i", subjectKeys: "ed25519j", extensions: caExts([cpExt([P1m, P2m]), pmExt([[P1m, P3m]])]) });
  var leafA15 = await mkCert({ subject: "LA15", issuer: "MapA15", signWith: "ed25519j", subjectKeys: "ed25519leaf", extensions: [cpExt([P2m])] });
  var resA15 = await run([clampA15, mapA15, leafA15], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("delete arm keeps surviving unmapped policies (no over-prune)", resA15.valid === true && resA15.userConstrainedPolicySet.indexOf(P2m) !== -1);

  // §6.1.5(g) step 3: an all-anyPolicy chain under a restrictive user set
  // reports the user policies in userConstrainedPolicySet, not the empty set.
  var interAny14 = await mkCert({ subject: "Any14", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([ANY_POLICY])]) });
  var leafAny14 = await mkCert({ subject: "LAny14", issuer: "Any14", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([ANY_POLICY])] });
  var resA14 = await run([interAny14, leafAny14], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P1m] });
  check("anyPolicy leaf under restrictive user set expands the policy set", resA14.valid === true && resA14.userConstrainedPolicySet.indexOf(P1m) !== -1);

  // a clean CRL must not shadow a revoking one: with
  // both a clean and a revoking CRL for the issuer, the cert is REVOKED.
  var cleanCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 1n }] });
  var revokingCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: SER }] });
  var resCleanFirst = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([cleanCrl, revokingCrl]) });
  check("clean CRL does not shadow the revoking one (order A)", resCleanFirst.valid === false && failCodes(resCleanFirst).indexOf("path/revoked") !== -1);
  var resRevFirst = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([revokingCrl, cleanCrl]) });
  check("revoked regardless of CRL order (order B)", resRevFirst.valid === false && failCodes(resRevFirst).indexOf("path/revoked") !== -1);

  // §6.1.5(g): with explicit policy required and a restrictive
  // userInitialPolicySet, a path whose surviving policies are OUTSIDE the user
  // set must FAIL (the tree is pruned against the user set before success). The
  // chain asserts P1m throughout; the user set is [P3m], disjoint.
  var interC4 = await mkCert({ subject: "C4i", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([P1m])]) });
  var leafC4 = await mkCert({ subject: "C4l", issuer: "C4i", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([P1m])] });
  var resC4 = await run([interC4, leafC4], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P3m] });
  check("required policy with empty user-set intersection rejected", resC4.valid === false && failCodes(resC4).indexOf("path/policy-required") !== -1);
  // control: the SAME chain with the matching user set validates.
  var resC4ok = await run([interC4, leafC4], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P1m] });
  check("control: matching user set validates", resC4ok.valid === true && resC4ok.userConstrainedPolicySet.indexOf(P1m) !== -1);

  // a LEAF with a critical MALFORMED keyUsage must fail
  // closed: the semantic gate is skipped on the leaf, but the structure is
  // still validated. keyUsage value here is an INTEGER, not a BIT STRING.
  var badKuLeaf = await mkCert({ subject: "BadKu", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.15", true, b.integer(1n))] });
  var resC1 = await run([badKuLeaf], { time: T2027, trustAnchors: anchor });
  check("leaf critical malformed keyUsage rejected", resC1.valid === false && failCodes(resC1).indexOf("path/bad-key-usage") !== -1);
  // control: a well-formed critical keyUsage on the leaf is accepted.
  var okKuLeaf = await mkCert({ subject: "OkKu", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [kuExt([KU_DIGITAL_SIGNATURE])] });
  var resC1ok = await run([okKuLeaf], { time: T2027, trustAnchors: anchor });
  check("control: well-formed critical keyUsage on the leaf accepted", resC1ok.valid === true);

  // a CRL scoped to a specific distributionPoint cannot be
  // confirmed in-scope for this cert -> not authoritative -> undetermined.
  var dpName = dpnFull([gnUri("http://crl.example/partition/1")]);
  var crlDp = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(1), idpExt({ distributionPoint: dpName })] });
  var resC2 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlDp]) });
  check("partitioned CRL (distributionPoint IDP) yields undetermined", resC2.valid === false && failCodes(resC2).indexOf("path/revocation-undetermined") !== -1);

  // a validly-signed CRL carrying an UNHANDLED critical
  // extension is unusable -> undetermined, never authoritative "good".
  var crlUnkCrit = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(2), unknownCriticalCrlExt()] });
  var resC3 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlUnkCrit]) });
  check("CRL with unhandled critical extension yields undetermined", resC3.valid === false && failCodes(resC3).indexOf("path/revocation-undetermined") !== -1);

  // a CRL scoped onlyContainsAttributeCerts is out of scope
  // for a public-key certificate -> undetermined, never authoritative "good".
  var crlAttrOnly = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(4), idpExt({ onlyAttr: true })] });
  var resC5 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlAttrOnly]) });
  check("attribute-cert-only CRL out of scope for a public-key cert", resC5.valid === false && failCodes(resC5).indexOf("path/revocation-undetermined") !== -1);

  // a critical IDP whose value is not a SEQUENCE leaves the
  // scope unknown: the CRL is unusable, not treated as unrestricted.
  var crlBadIdp = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(5), ext("2.5.29.28", true, b.integer(1n))] });
  var resC8 = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlBadIdp]) });
  check("malformed IDP CRL is unusable (undetermined)", resC8.valid === false && failCodes(resC8).indexOf("path/revocation-undetermined") !== -1);
  // ...and it must not let a revoked serial read good either — a revoking CRL
  // with an unhandled critical extension is unusable, so the cert is undetermined.
  var crlRevUnk = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9911n }], extensions: [crlNumberExt(3), unknownCriticalCrlExt()] });
  var resC3b = await run([leafCrl], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlRevUnk]) });
  check("unusable revoking CRL does not read as revoked either (undetermined)", resC3b.valid === false && failCodes(resC3b).indexOf("path/revocation-undetermined") !== -1);
}

// ---------------------------------------------------------------------------
// 6.1.1 user-initial inputs, target-cert criticality, extendedKeyUsage
// ---------------------------------------------------------------------------

// CertificatePolicies with a policyQualifiers SEQUENCE OF PolicyQualifierInfo
// { id-qt-cps, CPSuri } on each PolicyInformation — exercises AP-Q propagation.
function cpQualExt(policyOids, cpsUri) {
  return ext("2.5.29.32", false, b.sequence(policyOids.map(function (p) {
    return b.sequence([b.oid(p), b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.2.1"), b.ia5(cpsUri)])])]);
  })));
}

// ExtKeyUsage ::= SEQUENCE SIZE(1..MAX) OF KeyPurposeId.
function ekuExt(purposeOids, critical) {
  return ext("2.5.29.37", critical === true, b.sequence(purposeOids.map(function (p) { return b.oid(p); })));
}
var EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1", EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3", EKU_ANY = "2.5.29.37.0";

async function testInitialInputsAndTargetGates() {
  var anchor = await mkAnchor("ed25519", "Root");
  var Pq1 = "1.3.6.1.4.1.99999.61", Pq2 = "1.3.6.1.4.1.99999.62";

  // ---- 6.1.1(b,c) initial permitted / excluded subtrees --------------------
  // A correct-shape excluded seed rejects a matching SAN.
  var leafEvil = await mkCert({ subject: "SeedEvil", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("www.evil.example")])] });
  var resSeedEx = await run([leafEvil], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 2, base: "evil.example" }] });
  check("initialExcludedSubtrees rejects a matching dNSName SAN", resSeedEx.valid === false && failCodes(resSeedEx).indexOf("path/name-constraint-excluded") !== -1);
  // An iPAddress excluded seed whose base (address+mask) arrives as an ArrayBuffer must
  // exclude a matching iPAddress SAN exactly as a Buffer base does: it is normalized to a
  // byte view the matcher can index. Left as an ArrayBuffer the address comparison would be
  // vacuously false and the configured exclusion would silently not apply.
  function _seedAB(bytes) { var ab = new ArrayBuffer(bytes.length); new Uint8Array(ab).set(bytes); return ab; }
  var leafIp = await mkCert({ subject: "SeedIp", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnIp([192, 0, 2, 5])])] });
  var resSeedIpAB = await run([leafIp], { time: T2027, trustAnchors: anchor,
    initialExcludedSubtrees: [{ tag: 7, base: _seedAB([192, 0, 2, 0, 255, 255, 255, 0]) }] });
  check("initialExcludedSubtrees with an ArrayBuffer iPAddress base excludes a matching SAN (#68 A34)",
    resSeedIpAB.valid === false && failCodes(resSeedIpAB).indexOf("path/name-constraint-excluded") !== -1);
  // A MIS-SHAPED seed entry (the decoder-natural { base: { tagNumber, value } }
  // shape) must throw at the entry point — absorbed raw it would never match
  // and the configured exclusion would silently not apply.
  check("mis-shaped excluded seed throws path/bad-input",
    (await codeOf(run([leafEvil], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ base: { tagNumber: 2, value: "evil.example" } }] }))) === "path/bad-input");
  check("excluded seed with a wrong-typed base throws path/bad-input",
    (await codeOf(run([leafEvil], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 2, base: 42 }] }))) === "path/bad-input");
  check("non-array initialExcludedSubtrees throws path/bad-input",
    (await codeOf(run([leafEvil], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: { tag: 2, base: "evil.example" } }))) === "path/bad-input");
  // An initial permitted generation constrains the form for the whole path.
  var leafOutside = await mkCert({ subject: "SeedOut", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.other.example")])] });
  var resSeedPerm = await run([leafOutside], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 2, base: "good.example" }] });
  check("initialPermittedSubtrees rejects a name outside the seed", resSeedPerm.valid === false && failCodes(resSeedPerm).indexOf("path/name-constraint-not-permitted") !== -1);
  var leafInside = await mkCert({ subject: "SeedIn", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.good.example")])] });
  var resSeedPermOk = await run([leafInside], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 2, base: "good.example" }] });
  check("control: a name within the permitted seed validates", resSeedPermOk.valid === true);
  check("mis-shaped permitted seed throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: "2", base: "good.example" }] }))) === "path/bad-input");

  // ---- a trust anchor carrying its own name constraints (RFC 5280 sec. 6.1.1(h)(i)) ----------
  // A root program can restrict a root to a namespace without that restriction appearing in any
  // nameConstraints extension the root certificate carries. The anchor states it, and it seeds the
  // same section 6.1.4 permitted/excluded state a certificate's own extension feeds, so the two
  // intersect: a leaf must satisfy both.
  function ncAnchor(nc) {
    var a = {};
    Object.keys(anchor).forEach(function (k) { a[k] = anchor[k]; });
    a.nameConstraints = nc;
    return a;
  }
  var ncLeafIn = await mkCert({ subject: "NcIn", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("host.example.com")])] });
  var ncLeafOut = await mkCert({ subject: "NcOut", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("evil.net")])] });

  var ncRes1 = await run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ permitted: [{ tag: 2, base: "example.com" }] }) });
  check("NC1 an anchor permitted subtree accepts a leaf inside it",
    ncRes1.valid === true && ncRes1.anchorConstraints.nameConstraintsApplied === true);
  var ncRes2 = await run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({ permitted: [{ tag: 2, base: "example.com" }] }) });
  check("NC2 an anchor permitted subtree refuses a leaf outside it",
    ncRes2.valid === false && failCodes(ncRes2).indexOf("path/name-constraint-not-permitted") !== -1);
  var ncRes3 = await run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ excluded: [{ tag: 2, base: "host.example.com" }] }) });
  check("NC3 an anchor excluded subtree refuses a leaf inside the exclusion",
    ncRes3.valid === false && failCodes(ncRes3).indexOf("path/name-constraint-excluded") !== -1);
  var ncRes7 = await run([ncLeafOut], { time: T2027, trustAnchors: anchor });
  check("NC7 an anchor carrying no constraints is unchanged and reports none applied",
    ncRes7.valid === true && ncRes7.anchorConstraints.nameConstraintsApplied === false);
  // The anchor's restriction and the caller's own initial seed are SEPARATE generations, so they
  // intersect. A union would accept this leaf; the intersection must not.
  var ncRes8 = await run([ncLeafIn], {
    time: T2027, trustAnchors: ncAnchor({ permitted: [{ tag: 2, base: "example.com" }] }),
    initialPermittedSubtrees: [{ tag: 2, base: "example.org" }],
  });
  check("NC8 an anchor subtree and opts.initialPermittedSubtrees intersect rather than union",
    ncRes8.valid === false && failCodes(ncRes8).indexOf("path/name-constraint-not-permitted") !== -1);
  // The anchor's restriction is generation 0, so an intermediate's own permittedSubtrees intersects
  // with it (sec. 6.1.4(g)(1)) and a leaf must satisfy both.
  var ncCaOwn = await mkCert({
    subject: "NcCa", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDns("foo.example.com")], null)],
  });
  var ncLeafBoth = await mkCert({ subject: "NcBoth", issuer: "NcCa", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("a.foo.example.com")])] });
  var ncLeafOverlayOnly = await mkCert({ subject: "NcOverlay", issuer: "NcCa", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("b.example.com")])] });
  var ncAnchorCom = ncAnchor({ permitted: [{ tag: 2, base: "example.com" }] });
  var ncRes6a = await run([ncCaOwn, ncLeafBoth], { time: T2027, trustAnchors: ncAnchorCom });
  check("NC6a a leaf inside both the anchor subtree and the issuer's own constraint validates", ncRes6a.valid === true);
  var ncRes6b = await run([ncCaOwn, ncLeafOverlayOnly], { time: T2027, trustAnchors: ncAnchorCom });
  check("NC6b a leaf inside the anchor subtree but outside the issuer's own constraint is refused",
    ncRes6b.valid === false && failCodes(ncRes6b).indexOf("path/name-constraint-not-permitted") !== -1);
  // An rfc822Name restriction binds the mailbox forms (sec. 4.2.1.10).
  var ncMailIn = await mkCert({ subject: "NcMailIn", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@example.com")])] });
  var ncMailOut = await mkCert({ subject: "NcMailOut", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnEmail("user@other.com")])] });
  var ncAnchorMail = ncAnchor({ permitted: [{ tag: 1, base: "example.com" }] });
  check("NC5a an anchor rfc822Name subtree accepts a mailbox inside it",
    (await run([ncMailIn], { time: T2027, trustAnchors: ncAnchorMail })).valid === true);
  var ncRes5b = await run([ncMailOut], { time: T2027, trustAnchors: ncAnchorMail });
  check("NC5b an anchor rfc822Name subtree refuses a mailbox outside it",
    ncRes5b.valid === false && failCodes(ncRes5b).indexOf("path/name-constraint-not-permitted") !== -1);
  // A parsed certificate is not a place to hang trust metadata: the certificate branch cannot carry
  // it, so accepting it there would drop the namespace and validate everything.
  check("NC11 a parsed root certificate carrying nameConstraints is refused, not silently unconstrained",
    (await codeOf((async function () {
      var c = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] }));
      Object.defineProperty(c, "nameConstraints", { value: { permitted: [{ tag: 2, base: "example.com" }] }, enumerable: true, configurable: true, writable: true });
      return run([ncLeafOut], { time: T2027, trustAnchors: c });
    })())) === "path/bad-input");
  // The subtree the validation enforces is the one captured at entry. A caller clearing its own
  // constraint object while the path is still verifying signatures must not widen the namespace.
  var ncMutRdns = [[{ type: "2.5.4.6", value: "FR" }]];
  var ncMutSubtree = { tag: 4, base: { rdns: ncMutRdns } };
  var ncMutPending = run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ permitted: [ncMutSubtree] }) });
  ncMutRdns.length = 0;
  ncMutSubtree.base.rdns = [];
  ncMutSubtree.base = { rdns: [] };
  check("NC12 mutating a directoryName subtree after the call does not change the verdict",
    (await ncMutPending).valid === false);
  // The same rule for the caller's own seeds, which reach the state machine by the same route.
  var ncOptRdns = [[{ type: "2.5.4.6", value: "FR" }]];
  var ncOptSubtree = { tag: 4, base: { rdns: ncOptRdns } };
  var ncOptPending = run([ncLeafIn], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [ncOptSubtree] });
  ncOptRdns.length = 0;
  ncOptSubtree.base = { rdns: [] };
  check("NC13 mutating an opts.initialPermittedSubtrees directoryName after the call does not change the verdict",
    (await ncOptPending).valid === false);
  // An iPAddress base is a byte buffer, and with several anchors the later ones are only reached
  // after an await, so the bytes must be snapshotted where the anchor is captured.
  var ncIpLeaf = await mkCert({ subject: "NcIp", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnIp([198, 51, 100, 7])])] });
  var ncIpBase = Buffer.from([10, 0, 0, 0, 255, 0, 0, 0]);
  var ncIpPending = run([ncIpLeaf], { time: T2027, trustAnchors: [
    ncAnchor({ permitted: [{ tag: 7, base: Buffer.from([192, 0, 2, 0, 255, 255, 255, 0]) }] }),
    ncAnchor({ permitted: [{ tag: 7, base: ncIpBase }] }),
  ] });
  ncIpBase.fill(0);
  check("NC14 mutating an iPAddress subtree base after the call does not widen the namespace",
    (await ncIpPending).valid === false);
  // With several anchors each attempt is a separate pass, so the caller's own seed list must be
  // read once, before the first of them, not again after each await.
  var ncSeedBase = Buffer.from([10, 0, 0, 0, 255, 0, 0, 0]);
  var ncSeedList = [{ tag: 7, base: ncSeedBase }];
  var ncSeedPending = run([ncIpLeaf], {
    time: T2027,
    trustAnchors: [ncAnchor(undefined), ncAnchor(undefined)],
    initialPermittedSubtrees: ncSeedList,
  });
  ncSeedBase.fill(0);
  ncSeedList[0] = { tag: 7, base: Buffer.alloc(8) };
  ncSeedList.length = 0;
  check("NC15 mutating opts.initialPermittedSubtrees between anchor attempts does not widen the namespace",
    (await ncSeedPending).valid === false);
  // The field names are permitted / excluded. The decoder's own spelling names the same thing, so
  // accepting it silently would leave the anchor unconstrained rather than restricted.
  // An anchor carrying the field but naming no subtree restricts nothing, and reads to whoever
  // built it as a namespace that has been applied.
  check("NC15b an anchor nameConstraints naming no subtree is refused",
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({}) }))) === "path/bad-input" &&
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({ permitted: [] }) }))) === "path/bad-input" &&
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({ permitted: [], excluded: [] }) }))) === "path/bad-input");
  check("NC16 an anchor naming its subtree lists with the decoder's field names is refused",
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({ permittedSubtrees: [{ tag: 2, base: "example.com" }] }) }))) === "path/bad-input");
  // A malformed anchor is refused wherever it sits in the list: an earlier anchor succeeding must
  // not decide whether a later one was ever checked.
  check("NC17 a malformed anchor subtree is refused from either position in the anchor list",
    (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: [ncAnchor(undefined), ncAnchor({ permitted: [{ tag: 2, base: 42 }] })] }))) === "path/bad-input" &&
    (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: [ncAnchor({ permitted: [{ tag: 2, base: 42 }] }), ncAnchor(undefined)] }))) === "path/bad-input");
  // An accessor rdns can answer one shape to a test and another to the copy, handing the validation
  // an empty DN that matches every name. It is read once, from its own data property.
  check("NC18 an accessor rdns on a directoryName subtree base is refused, not read twice",
    (await codeOf((function () {
      var reads = 0;
      var base = {};
      Object.defineProperty(base, "rdns", { get: function () { return ++reads === 1 ? [[{ type: "2.5.4.6", value: "FR" }]] : []; }, configurable: true });
      return run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ permitted: [{ tag: 4, base: base }] }) });
    })())) === "path/bad-input");
  // The anchor's other fields may be accessors, and those getters run while the anchor is being
  // read. The namespace is copied when it is captured, so a getter cannot empty it afterwards.
  check("NC19 a getter on another anchor field cannot empty the namespace after it is captured",
    (function () {
      var nc = { permitted: [{ tag: 2, base: "example.com" }] };
      var a = { nameConstraints: nc, name: anchor.name, algorithm: anchor.algorithm };
      Object.defineProperty(a, "publicKey", { get: function () { nc.permitted = []; return anchor.publicKey; }, enumerable: true, configurable: true });
      var out = pki.path.anchorFromCert(a);
      return out.nameConstraints.permitted.length === 1 && out.nameConstraints.permitted[0].base === "example.com";
    })());
  // Every field of the anchor, not just the one that happened to be reported: a getter on any of
  // them runs while the anchor is read, and none may empty the namespace already captured.
  ["publicKey", "name", "algorithm", "subjectDer", "label", "mozillaCaPolicy"].forEach(function (field, i) {
    check("NC20." + String.fromCharCode(97 + i) + " a getter on anchor." + field + " cannot widen the namespace",
      (function () {
        var nc = { permitted: [{ tag: 2, base: "example.com" }] };
        var a = { nameConstraints: nc };
        ["name", "publicKey", "algorithm"].forEach(function (k) { if (k !== field) a[k] = anchor[k]; });
        Object.defineProperty(a, field, {
          get: function () { nc.permitted = []; return anchor[field]; },
          enumerable: true, configurable: true,
        });
        try {
          var out = pki.path.anchorFromCert(a);
          return out.nameConstraints.permitted.length === 1 && out.nameConstraints.permitted[0].base === "example.com";
        } catch (e) { return (e.code || "") === "path/bad-input"; }
      })());
  });
  // An absent namespace may be spelled null, the way optional metadata serializes.
  var ncShapeCases = [["a string", "example.com"], ["a number", 7], ["an array", [{ tag: 2, base: "example.com" }]]];
  for (var nsi = 0; nsi < ncShapeCases.length; nsi++) {
    check("NC23." + String.fromCharCode(97 + nsi) + " an anchor nameConstraints that is " + ncShapeCases[nsi][0] + " is refused",
      (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor(ncShapeCases[nsi][1]) }))) === "path/bad-input");
  }
  // A Proxy array answers length and index reads itself, so it can hold a restrictive subtree while
  // reporting none and leave the anchor unconstrained.
  check("NC24 an anchor subtree list that is a Proxy is refused",
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({
      permitted: new Proxy([{ tag: 2, base: "example.com" }], { get: function (t, k) { return k === "length" ? 0 : t[k]; } }),
    }) }))) === "path/bad-input");
  check("NC25 an anchor subtree entry supplied through an index accessor is refused",
    (await codeOf((function () {
      var list = [];
      Object.defineProperty(list, "0", { get: function () { return { tag: 2, base: "example.com" }; }, enumerable: true, configurable: true });
      list.length = 1;
      return run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({ permitted: list }) });
    })())) === "path/bad-input");
  check("NC26 a caller's own subtree seed list that is a Proxy is refused for the same reason",
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: anchor,
      initialPermittedSubtrees: new Proxy([{ tag: 2, base: "example.com" }], { get: function (t, k) { return k === "length" ? 0 : t[k]; } }),
    }))) === "path/bad-input");
  check("NC27 a Proxy-backed directoryName rdns is refused, at the outer level and nested",
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({
      permitted: [{ tag: 4, base: { rdns: new Proxy([[{ type: "2.5.4.6", value: "FR" }]], { get: function (t, k) { return k === "length" ? 0 : t[k]; } }) } }],
    }) }))) === "path/bad-input" &&
    (await codeOf(run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor({
      permitted: [{ tag: 4, base: { rdns: [new Proxy([{ type: "2.5.4.6", value: "FR" }], { get: function (t, k) { return k === "length" ? 0 : t[k]; } })] } }],
    }) }))) === "path/bad-input");
  // Every level of the namespace, crossed with the shapes a hostile caller object can take. Each
  // must either keep the restriction or refuse; normalizing to an empty namespace is the defect,
  // because an empty constraint matches every name.
  var ncAtv = { type: "2.5.4.6", value: "FR" };
  function ncLying(t) { return new Proxy(t, { get: function (o, k) { return k === "length" ? 0 : o[k]; } }); }
  function ncAccessorArray(v) { var a = []; Object.defineProperty(a, "0", { get: function () { return v; }, enumerable: true, configurable: true }); a.length = 1; return a; }
  var ncHostile = [
    ["the permitted list is a Proxy", { permitted: ncLying([{ tag: 2, base: "example.com" }]) }],
    ["the excluded list is a Proxy", { excluded: ncLying([{ tag: 2, base: "bad.example" }]) }],
    ["a list entry is an accessor", { permitted: ncAccessorArray({ tag: 2, base: "example.com" }) }],
    ["a subtree entry is a Proxy", { permitted: [new Proxy({ tag: 2, base: "example.com" }, {})] }],
    ["rdns is a Proxy", { permitted: [{ tag: 4, base: { rdns: ncLying([[ncAtv]]) } }] }],
    ["an RDN inside rdns is a Proxy", { permitted: [{ tag: 4, base: { rdns: [ncLying([ncAtv])] } }] }],
    ["an ATV is a Proxy", { permitted: [{ tag: 4, base: { rdns: [[new Proxy(ncAtv, {})]] } }] }],
    ["nameConstraints itself is a Proxy", new Proxy({ permitted: [{ tag: 2, base: "example.com" }] }, {})],
    // A Proxy lies through its traps, not only through length: a getOwnPropertyDescriptor trap can
    // report an empty DN for a base that holds a restrictive one.
    ["a directoryName base whose descriptor trap lies", { permitted: [{ tag: 4, base: new Proxy({ rdns: [[ncAtv]] }, {
      getOwnPropertyDescriptor: function () { return { value: [], writable: true, enumerable: true, configurable: true }; },
    }) }] }],
    ["a directoryName base is a transparent Proxy", { permitted: [{ tag: 4, base: new Proxy({ rdns: [[ncAtv]] }, {}) }] }],
  ];
  for (var nhi = 0; nhi < ncHostile.length; nhi++) {
    check("NC28." + String.fromCharCode(97 + nhi) + " " + ncHostile[nhi][0] + ": refused, or the namespace survives",
      (function (nc) {
        var a = ncAnchor(nc);
        try {
          var out = pki.path.anchorFromCert(a);
          var got = out.nameConstraints || {};
          return ((got.permitted ? got.permitted.length : 0) + (got.excluded ? got.excluded.length : 0)) > 0;
        } catch (e) { return (e.code || "") === "path/bad-input"; }
      })(ncHostile[nhi][1]));
  }
  // An attribute's own fields are read while the namespace is copied, so a getter there runs caller
  // code mid-copy and can erase a part not yet reached.
  check("NC29 an accessor on a directoryName attribute is refused before any of it is copied",
    (function () {
      var nc = { permitted: [], excluded: [{ tag: 2, base: "bad.example" }] };
      var atv = { value: "Leaf" };
      Object.defineProperty(atv, "type", { get: function () { nc.excluded = []; return "2.5.4.3"; }, enumerable: true, configurable: true });
      nc.permitted = [{ tag: 4, base: { rdns: [[atv]] } }];
      try { pki.path.anchorFromCert(ncAnchor(nc)); return false; }
      catch (e) { return (e.code || "") === "path/bad-input"; }
    })());
  // A directoryName is an RDN sequence of attribute arrays, and nothing deeper. A self-referencing
  // array must be a typed refusal, not an exhausted stack.
  check("NC30 a cyclic rdns array is a typed refusal, not a stack overflow",
    (function () {
      var cyc = []; cyc.push(cyc);
      try { pki.path.anchorFromCert(ncAnchor({ permitted: [{ tag: 4, base: { rdns: cyc } }] })); return false; }
      catch (e) { return (e.code || "") === "path/bad-input"; }
    })());
  // An inherited getter runs just as an own one does. The copy is built from descriptors, so no
  // caller code runs at all while the namespace is read.
  check("NC31 an inherited accessor on a directoryName attribute cannot erase another restriction",
    (function () {
      var nc = { excluded: [{ tag: 2, base: "bad.example" }] };
      var proto = {};
      Object.defineProperty(proto, "type", { get: function () { nc.excluded = []; return "2.5.4.3"; }, enumerable: true, configurable: true });
      var atv = Object.create(proto);
      atv.value = "Leaf";
      nc.permitted = [{ tag: 4, base: { rdns: [[atv]] } }];
      try {
        var out = pki.path.anchorFromCert(ncAnchor(nc));
        return out.nameConstraints.excluded.length === 1;
      } catch (e) { return (e.code || "") === "path/bad-input"; }
    })());
  // Dropping an entry the array does not own would compact a restrictive name into an empty one,
  // and an empty directoryName constraint matches every subject.
  check("NC32 an rdns entry supplied by the prototype rather than the array is refused",
    (function () {
      var arr = Object.create({ 0: [{ type: "2.5.4.6", value: "FR" }] });
      arr.length = 1;
      Object.setPrototypeOf(arr, Object.assign(Object.create(Array.prototype), { 0: [{ type: "2.5.4.6", value: "FR" }] }));
      var viaProto = [];
      viaProto.length = 1;
      try { pki.path.anchorFromCert(ncAnchor({ permitted: [{ tag: 4, base: { rdns: viaProto } }] })); return false; }
      catch (e) { return (e.code || "") === "path/bad-input"; }
    })());
  // Malformed contents are a configuration fault, refused wherever the anchor sits, not a name
  // mismatch that an earlier successful anchor could hide.
  [["an RDN that is not an array", { rdns: [42] }],
    ["an attribute that is not an object", { rdns: [[42]] }],
    ["an attribute with no value", { rdns: [[{ type: "2.5.4.6" }]] }],
  ].forEach(function (t, i) {
    check("NC33." + String.fromCharCode(97 + i) + " a directoryName carrying " + t[0] + " is refused",
      (function () {
        try { pki.path.anchorFromCert(ncAnchor({ permitted: [{ tag: 4, base: t[1] }] })); return false; }
        catch (e) { return (e.code || "") === "path/bad-input"; }
      })());
  });
  // The anchor is normalized after the caller's own seeds are captured, so a getter on an anchor
  // field cannot clear the seed list before it is read.
  var ncSeedsRace = [{ tag: 2, base: "nowhere.example" }];
  var ncRaceAnchor = { name: anchor.name, algorithm: anchor.algorithm };
  Object.defineProperty(ncRaceAnchor, "publicKey", {
    get: function () { ncSeedsRace.length = 0; return anchor.publicKey; }, enumerable: true, configurable: true,
  });
  var ncRaceVerdict = await run([ncLeafIn], { time: T2027, trustAnchors: ncRaceAnchor, initialPermittedSubtrees: ncSeedsRace })
    .then(function (r) { return r.valid === false; }, function (e) { return (e.code || "") === "path/bad-input"; });
  check("NC34 an anchor getter cannot clear the caller's own subtree seeds first", ncRaceVerdict);
  // The caller's own seed entries are held to the rule the anchor's already were: tag and base are
  // read once, from own data properties, so an accessor cannot answer a check and a copy differently.
  for (var nsj = 0; nsj < 3; nsj++) {
    var mk = [
      function () { var s = { tag: 7 }; Object.defineProperty(s, "base", { get: function () { return Buffer.alloc(8); }, enumerable: true, configurable: true }); return s; },
      function () { var s = { base: "example.com" }; Object.defineProperty(s, "tag", { get: function () { return 2; }, enumerable: true, configurable: true }); return s; },
      function () { return new Proxy({ tag: 2, base: "example.com" }, {}); },
    ][nsj];
    check("NC36." + String.fromCharCode(97 + nsj) + " a caller seed entry that is an accessor or Proxy is refused",
      (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [mk()] }))) === "path/bad-input");
  }
  // A built-in exotic carries no permitted or excluded entries, so accepting one would normalize a
  // configuration meant to restrict the anchor into no restriction at all.
  [["a Map", new Map()], ["a Date", new Date()], ["a Set", new Set()]].forEach(function (t, i) {
    check("NC37." + String.fromCharCode(97 + i) + " an anchor nameConstraints that is " + t[0] + " is refused",
      (function () {
        try { pki.path.anchorFromCert(ncAnchor(t[1])); return false; }
        catch (e) { return (e.code || "") === "path/bad-input"; }
      })());
  });
  // Anchors are normalized one at a time. An earlier anchor's getter must not be able to clear a
  // later anchor's namespace before that anchor is reached.
  var ncCrossVerdict = await (function () {
    var laterNc = { permitted: [{ tag: 2, base: "nowhere.example" }] };
    // The first anchor rejects this leaf, so the second is reached; its getter fires meanwhile.
    var first = { name: anchor.name, algorithm: anchor.algorithm, nameConstraints: { permitted: [{ tag: 2, base: "also-nowhere.example" }] } };
    Object.defineProperty(first, "publicKey", { get: function () { laterNc.permitted = []; return anchor.publicKey; }, enumerable: true, configurable: true });
    var second = ncAnchor(laterNc);
    return run([ncLeafIn], { time: T2027, trustAnchors: [first, second] })
      .then(function (r) { return r.valid === false; }, function (e) { return (e.code || "") === "path/bad-input"; });
  })();
  check("NC38 one anchor's getter cannot clear a later anchor's namespace", ncCrossVerdict);
  // The anchor list itself is walked twice, to capture namespaces and then to normalize, so an
  // accessor index could answer differently each time.
  check("NC39 an anchor list entry supplied through an accessor is refused",
    (await codeOf((function () {
      var list = [];
      Object.defineProperty(list, "0", { get: function () { return ncAnchor(undefined); }, enumerable: true, configurable: true });
      list.length = 2;
      list[1] = ncAnchor({ permitted: [{ tag: 2, base: "nowhere.example" }] });
      return run([ncLeafIn], { time: T2027, trustAnchors: list });
    })())) === "path/bad-input");
  check("NC40 a one-entry anchor list is held to the same rule as a longer one",
    (await codeOf(run([ncLeafOut], { time: T2027,
      trustAnchors: new Proxy([ncAnchor({ permitted: [{ tag: 2, base: "nowhere.example" }] })], {
        get: function (t, k) { return k === "0" ? ncAnchor(undefined) : t[k]; },
      }) }))) === "path/bad-input");
  check("NC41 a subtree base inheriting from a Proxy is refused before its prototype is probed",
    (function () {
      var nc = { excluded: [{ tag: 2, base: "evil.net" }] };
      var hostile = new Proxy({}, { has: function () { nc.excluded = []; return false; } });
      var b64 = Buffer.from([10, 0, 0, 0, 255, 0, 0, 0]);
      Object.setPrototypeOf(b64, hostile);
      nc.permitted = [{ tag: 7, base: b64 }];
      try { pki.path.anchorFromCert(ncAnchor(nc)); return false; }
      catch (e) { return (e.code || "") === "path/bad-input"; }
    })());
  check("NC21 an anchor whose nameConstraints is null is unconstrained, not refused",
    (await run([ncLeafOut], { time: T2027, trustAnchors: ncAnchor(null) })).valid === true);
  // The seed option is read once: an accessor answering differently to the presence test and to the
  // validation would let an empty list overwrite the restriction the caller supplied.
  // A subtree list supplied through an accessor never reaches the state machine at all: the options
  // door refuses an accessor field, so only the mutable-value case (NC15) can reach it.
  check("NC22 a subtree list supplied through an accessor is refused at the options door",
    (await codeOf((function () {
      var o = { time: T2027, trustAnchors: [ncAnchor(undefined), ncAnchor(undefined)] };
      Object.defineProperty(o, "initialPermittedSubtrees", {
        get: function () { return [{ tag: 2, base: "nowhere.example" }]; },
        enumerable: true, configurable: true,
      });
      return run([ncLeafIn], o);
    })())) === "path/bad-input");
  check("NC10a a mis-shaped anchor subtree is refused at the door, never silently dropped",
    (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ permitted: [{ tag: 2, base: 42 }] }) }))) === "path/bad-input");
  check("NC10b an anchor carrying the decoder's subtree shape rather than { tag, base } is refused",
    (await codeOf(run([ncLeafIn], { time: T2027, trustAnchors: ncAnchor({ permitted: [{ base: { tagNumber: 2, value: "example.com" } }] }) }))) === "path/bad-input");
  check("NC10c an accessor nameConstraints on the anchor is refused like purposes and distrustAfter",
    (await codeOf((function () {
      var a = ncAnchor(undefined);
      Object.defineProperty(a, "nameConstraints", { get: function () { return { permitted: [] }; }, configurable: true });
      return run([ncLeafIn], { time: T2027, trustAnchors: a });
    })())) === "path/bad-input");
  check("NC10d an inherited nameConstraints on the anchor is refused",
    (await codeOf((function () {
      var a = Object.create({ nameConstraints: { permitted: [{ tag: 2, base: "example.com" }] } });
      Object.keys(anchor).forEach(function (k) { a[k] = anchor[k]; });
      return run([ncLeafIn], { time: T2027, trustAnchors: a });
    })())) === "path/bad-input");

  // ---- maxPolicyNodes is entry-point-validated ------------------------------
  check("maxPolicyNodes 0 throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, maxPolicyNodes: 0 }))) === "path/bad-input");
  check("negative maxPolicyNodes throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, maxPolicyNodes: -5 }))) === "path/bad-input");
  check("non-numeric maxPolicyNodes throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, maxPolicyNodes: "4096" }))) === "path/bad-input");
  // A fractional count is not an integer node/cert budget -- it must fail closed
  // like 0 / negative / non-numeric, not be silently tolerated (the shared
  // guard.limits.cap integer floor the hand-rolled isFinite check had dropped).
  check("fractional maxPolicyNodes throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, maxPolicyNodes: 1.5 }))) === "path/bad-input");
  check("fractional maxPathCerts throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, maxPathCerts: 1.5 }))) === "path/bad-input");

  // ---- userInitialPolicySet is entry-point-validated -------------------------
  // A raw string would be consulted via indexOf — a SUBSTRING match, not set
  // membership — so a non-array (or empty / non-string-element) set throws.
  check("string userInitialPolicySet throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, userInitialPolicySet: "1.3.6.1.4.1.99999.61" }))) === "path/bad-input");
  check("empty userInitialPolicySet throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, userInitialPolicySet: [] }))) === "path/bad-input");
  check("non-string userInitialPolicySet element throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, userInitialPolicySet: [42] }))) === "path/bad-input");
  // A non-canonical OID key can never match the canonical decoder output it is
  // compared against (a silent false-reject) -- so a leading-zero / non-dotted
  // policy or EKU string fails closed at the entry point ("catch the typo at boot").
  check("non-canonical userInitialPolicySet entry throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, userInitialPolicySet: ["1.3.6.1.4.1.99999.061"] }))) === "path/bad-input");
  check("leading-zero requiredEku entry throws path/bad-input",
    (await codeOf(run([leafInside], { time: T2027, trustAnchors: anchor, requiredEku: ["1.3.6.1.5.5.7.3.01"] }))) === "path/bad-input");

  // ---- 6.1.1(e) initial-any-policy-inhibit ----------------------------------
  // With the inhibit set, a cert-asserted anyPolicy is not expanded ((d)(2)
  // gated from the start), so an anyPolicy-only leaf leaves the tree empty.
  var leafAnyOnly = await mkCert({ subject: "IapiLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [cpExt([ANY_POLICY])] });
  var resIapi = await run([leafAnyOnly], { time: T2027, trustAnchors: anchor, initialAnyPolicyInhibit: true, initialExplicitPolicy: true });
  check("initialAnyPolicyInhibit suppresses a cert-asserted anyPolicy", resIapi.valid === false && failCodes(resIapi).indexOf("path/policy-required") !== -1);
  var resIapiCtl = await run([leafAnyOnly], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  check("control: without the inhibit the anyPolicy leaf validates", resIapiCtl.valid === true);

  // ---- 6.1.1(e) initial-policy-mapping-inhibit -------------------------------
  // With the inhibit set, a mapping cert's mapped-from nodes are DELETED
  // (6.1.4(b)(2)) instead of remapped, emptying the tree.
  var interMapI = await mkCert({ subject: "IpmiInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpExt([Pq1]), pmExt([[Pq1, Pq2]])]) });
  var leafMapped = await mkCert({ subject: "IpmiLeaf", issuer: "IpmiInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([Pq2])] });
  var resIpmi = await run([interMapI, leafMapped], { time: T2027, trustAnchors: anchor, initialPolicyMappingInhibit: true, initialExplicitPolicy: true });
  check("initialPolicyMappingInhibit forces the (b)(2) deletion arm", resIpmi.valid === false && failCodes(resIpmi).indexOf("path/policy-required") !== -1);
  var resIpmiCtl = await run([interMapI, leafMapped], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  // The policy that reaches the caller is the ISSUER domain policy Pq1, not the subject domain
  // policy Pq2 it was mapped to. RFC 5280 6.1.5(g)(iii)(1) and RFC 9618 5.5 step (g)(2) both read
  // the nodes whose parent is the anyPolicy node, which is Pq1's node at depth 1; Pq2's node hangs
  // below it and is not in the set. Mapping exists so a relying party can ask about the anchor's
  // own policy space, so naming Pq2 here would answer in the wrong domain.
  check("control: without the inhibit the mapped chain validates in the issuer's policy domain",
    resIpmiCtl.valid === true && resIpmiCtl.userConstrainedPolicySet.join(",") === Pq1);

  // ---- 6.1.3(d)(2): expansion children carry AP-Q ---------------------------
  // The anyPolicy entry's qualifier set (AP-Q) must ride on every (d)(2)
  // expansion child ("set the qualifier_set to AP-Q"), not be dropped.
  var cpsQual = b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.2.1"), b.ia5("https://cps.example/cps")])]);
  var interQ = await mkCert({ subject: "ApqInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([cpQualExt([ANY_POLICY], "https://cps.example/cps")]) });
  var leafQ = await mkCert({ subject: "ApqLeaf", issuer: "ApqInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt([Pq1])] });
  var resApq = await run([interQ, leafQ], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true });
  var apqNode = resApq.validPolicyGraph &&
    resApq.validPolicyGraph.nodes[resApq.validPolicyGraph.nodes[0].children[0]];
  check("(d)(2) expansion node carries the anyPolicy qualifiers (AP-Q)",
    resApq.valid === true && !!apqNode && apqNode.validPolicy === ANY_POLICY &&
    apqNode.qualifierSet.length === 1 && Buffer.isBuffer(apqNode.qualifierSet[0]) && apqNode.qualifierSet[0].equals(cpsQual));

  // ---- 4.2.1.10 / 4.2.1.14 criticality on the TARGET cert -------------------
  // nameConstraints and inhibitAnyPolicy MUST be critical wherever they appear;
  // the target leg applies the same check the intermediate path does.
  var leafNcNC = await mkCert({ subject: "NcTargetNC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.30", false, ncVal([gnDns("example.com")], null))] });
  var resNcNC = await run([leafNcNC], { time: T2027, trustAnchors: anchor });
  check("non-critical nameConstraints on the target rejected", resNcNC.valid === false && failCodes(resNcNC).indexOf("path/extension-not-critical") !== -1);
  var leafIapNC = await mkCert({ subject: "IapTargetNC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.54", false, b.integer(0n))] });
  var resIapNC = await run([leafIapNC], { time: T2027, trustAnchors: anchor });
  check("non-critical inhibitAnyPolicy on the target rejected", resIapNC.valid === false && failCodes(resIapNC).indexOf("path/extension-not-critical") !== -1);
  // controls: the critical forms are accepted (semantically inert on a leaf,
  // structure still validated).
  var leafNcC = await mkCert({ subject: "NcTargetC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ncExt([gnDns("example.com")], null)] });
  check("control: critical nameConstraints on the target accepted", (await run([leafNcC], { time: T2027, trustAnchors: anchor })).valid === true);
  var leafIapCr = await mkCert({ subject: "IapTargetC", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [iapExt(0)] });
  check("control: critical inhibitAnyPolicy on the target accepted", (await run([leafIapCr], { time: T2027, trustAnchors: anchor })).valid === true);

  // ---- 4.2.1.12 extendedKeyUsage --------------------------------------------
  // EKU is RECOGNIZED: the critical form is legal ('MAY ... be either critical
  // or non-critical') and appears in the wild (RFC 6960 §4.2.2.2 delegated OCSP
  // responders), so it must not fail as unrecognized. RFC 5280 6.1 defines no
  // EKU processing step — purpose enforcement is the caller's opts.requiredEku.
  var leafEkuCrit = await mkCert({ subject: "EkuCrit", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_SERVER_AUTH], true)] });
  var resEkuCrit = await run([leafEkuCrit], { time: T2027, trustAnchors: anchor });
  check("critical extendedKeyUsage is recognized", resEkuCrit.valid === true);
  // a critical MALFORMED EKU still fails closed structurally.
  var leafEkuBad = await mkCert({ subject: "EkuBad", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.37", true, b.integer(1n))] });
  var resEkuBad = await run([leafEkuBad], { time: T2027, trustAnchors: anchor });
  check("critical malformed extendedKeyUsage rejected", resEkuBad.valid === false && failCodes(resEkuBad).indexOf("path/bad-extension-value") !== -1);
  // requiredEku: every named purpose must be asserted by the target's EKU.
  check("requiredEku satisfied by the asserted purpose", (await run([leafEkuCrit], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] })).valid === true);
  check("requiredEku accepts a dotted purpose OID", (await run([leafEkuCrit], { time: T2027, trustAnchors: anchor, requiredEku: [EKU_SERVER_AUTH] })).valid === true);
  var leafEkuCode = await mkCert({ subject: "EkuCode", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_CODE_SIGNING], false)] });
  var resEkuMiss = await run([leafEkuCode], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] });
  check("required purpose missing from the EKU fails path/eku-not-permitted", resEkuMiss.valid === false && failCodes(resEkuMiss).indexOf("path/eku-not-permitted") !== -1);
  // The purpose test is a RULE, so it is decided by comparison rather than by a prototype method.
  // Written as `purposes.indexOf(p) !== -1`, the answer came from `Array.prototype.indexOf` as it
  // was at the moment of the call: replaced after load to report every value present, this same
  // codeSigning-only certificate satisfied a serverAuth requirement and the chain went from
  // valid:false to valid:true, with every check around it still running and passing.
  var realIndexOf = Array.prototype.indexOf;
  Array.prototype.indexOf = function () { return 0; };
  var resEkuSwapped;
  try { resEkuSwapped = await run([leafEkuCode], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] }); }
  finally { Array.prototype.indexOf = realIndexOf; }
  check("...and still fails with Array.prototype.indexOf replaced after load", resEkuSwapped.valid === false);
  // anyExtendedKeyUsage satisfies a required purpose (4.2.1.12: rejecting it is
  // an application MAY, not the default).
  var leafEkuAny = await mkCert({ subject: "EkuAny", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_ANY], false)] });
  check("anyExtendedKeyUsage satisfies a required purpose", (await run([leafEkuAny], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] })).valid === true);
  // an ABSENT EKU leaves the key unrestricted (4.2.1.12 restricts only when present).
  var leafNoEku = await mkCert({ subject: "EkuNone", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  check("absent EKU is unrestricted under requiredEku", (await run([leafNoEku], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] })).valid === true);
  // RFC 5280 4.2.1.12 EKU chaining: an intermediate CA carrying an EKU
  // constrains the purposes of the certs beneath it. An intermediate whose EKU
  // is {codeSigning} cannot issue a serverAuth path -- the required purpose must
  // be in every CA cert's EKU too, not only the target's.
  var interEkuCode = await mkCert({ subject: "EkuCodeInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ekuExt([EKU_CODE_SIGNING], true)] });
  var leafUnderCode = await mkCert({ subject: "LeafUnderCode", issuer: "EkuCodeInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_SERVER_AUTH], false)] });
  var resEkuChain = await run([interEkuCode, leafUnderCode], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] });
  check("intermediate EKU excluding the required purpose fails the path", resEkuChain.valid === false && failCodes(resEkuChain).indexOf("path/eku-not-permitted") !== -1);
  // The intermediate's EKU failure is its own: the target below it is still checked against the
  // intermediate's name and key, so its signature and name chaining pass.
  var ekuChainTargetFails = resEkuChain.results[1].checks.filter(function (c) { return c.ok === false; }).map(function (c) { return c.code; });
  check("a target under an intermediate that failed its EKU check reports no failure of its own (" + ekuChainTargetFails.join(",") + ")",
    resEkuChain.results.length === 2 && resEkuChain.results[1].index === 1 && ekuChainTargetFails.length === 0 &&
    resEkuChain.results[0].checks.filter(function (c) { return c.ok === false; }).length === 1);
  // an intermediate whose EKU INCLUDES the purpose (or anyExtendedKeyUsage) chains fine.
  var interEkuBoth = await mkCert({ subject: "EkuBothInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ekuExt([EKU_SERVER_AUTH, EKU_CODE_SIGNING], true)] });
  var leafUnderBoth = await mkCert({ subject: "LeafUnderBoth", issuer: "EkuBothInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_SERVER_AUTH], false)] });
  check("intermediate EKU including the required purpose chains", (await run([interEkuBoth, leafUnderBoth], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] })).valid === true);
  // an intermediate with NO EKU is unconstrained (chaining restricts only when present).
  var interNoEku = await mkCert({ subject: "NoEkuInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leafUnderNone = await mkCert({ subject: "LeafUnderNone", issuer: "NoEkuInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [ekuExt([EKU_SERVER_AUTH], false)] });
  check("intermediate without an EKU does not constrain the path", (await run([interNoEku, leafUnderNone], { time: T2027, trustAnchors: anchor, requiredEku: ["serverAuth"] })).valid === true);

  // requiredEku is entry-point-validated.
  check("empty requiredEku throws path/bad-input", (await codeOf(run([leafNoEku], { time: T2027, trustAnchors: anchor, requiredEku: [] }))) === "path/bad-input");
  check("unregistered requiredEku name throws path/bad-input", (await codeOf(run([leafNoEku], { time: T2027, trustAnchors: anchor, requiredEku: ["no-such-purpose-name"] }))) === "path/bad-input");
}

// ---------------------------------------------------------------------------
// OCSP revocation checking (pki.path.ocspChecker) — RFC 6960
// ---------------------------------------------------------------------------

// Integration axis: drive pki.path.validate with an ocspChecker over the leaf's
// issuer (the trust anchor), so the verdict is observed on the shipped consumer.
async function testOcspRevocation() {
  var anchor = await mkAnchor("ed25519", "Root");
  var leaf = await mkCert({ subject: "OcspLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 100n });
  function goodSingle(extra) { return Object.assign({ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 100, status: "good" }, extra || {}); }
  function ocspRun(resp, extra) {
    return run([leaf], Object.assign({ time: T2027, trustAnchors: anchor, revocationChecker: pki.path.ocspChecker([resp]) }, extra || {}));
  }
  function undetermined(res) { return res.valid === false && failCodes(res).indexOf("path/revocation-undetermined") !== -1; }
  function revoked(res) { return res.valid === false && failCodes(res).indexOf("path/revoked") !== -1; }

  // O1 — issuer-direct, SHA-1 CertID, good (also proves the mkOcsp fixture builder).
  var o1 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle()] });
  check("mkOcsp builds a parseable successful basic response", pki.schema.ocsp.parseResponse(o1).basicResponse.responses.length === 1);
  check("O1 OCSP good (issuer-direct, SHA-1 CertID) -> valid", (await ocspRun(o1)).valid === true);

  // O2 — the same under a SHA-256 CertID (hash-algorithm agnostic).
  var o2 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ hashAlg: "SHA-256" })] });
  check("O2 OCSP good (SHA-256 CertID) -> valid", (await ocspRun(o2)).valid === true);

  // RFC 5940: the same response CARRIED IN a CMS message's crls field reaches this checker as the
  // record the CMS parse produced, with no re-encode by the caller and no new verb. An operator
  // harvests the decoded entries and hands them straight to `ocspChecker`.
  var riArm = b.contextConstructed(1, Buffer.concat([b.oid("1.3.6.1.5.5.7.16.2"), o1]));
  var riMsg = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, b.sequence([
    b.integer(5n), b.set([]), b.sequence([b.oid("1.2.840.113549.1.7.1")]),
    b.contextConstructed(1, riArm), b.set([])]))]);
  var riParsed = pki.schema.cms.parse(riMsg);
  var harvested = riParsed.crls.map(function (e) { return e.ocspResponse; }).filter(Boolean);
  check("M1 an embedded OCSP response is harvested from the crls field as a usable record",
    harvested.length === 1 && riParsed.crls[0].otherRevInfoFormatName === "id-ri-ocsp-response");
  var riRes = await run([leaf], { time: T2027, trustAnchors: anchor,
    revocationChecker: pki.path.ocspChecker(harvested) });
  check("M1 and it determines the leaf's revocation status exactly as the standalone response does",
    riRes.valid === true);
  // M2: form is not coverage. RFC 5940 sec. 2 says the carried set MAY be more or less than needed,
  // so a response covering no certificate in the path parses and leaves the status undetermined
  // rather than failing the parse.
  var oOther = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519",
    single: [goodSingle({ serial: 999 })] });
  var riOtherArm = b.contextConstructed(1, Buffer.concat([b.oid("1.3.6.1.5.5.7.16.2"), oOther]));
  var riOtherMsg = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, b.sequence([
    b.integer(5n), b.set([]), b.sequence([b.oid("1.2.840.113549.1.7.1")]),
    b.contextConstructed(1, riOtherArm), b.set([])]))]);
  var riOtherParsed = pki.schema.cms.parse(riOtherMsg);
  check("M2 a response covering no certificate in the path still parses",
    riOtherParsed.crls[0].ocspResponse !== null);
  check("M2 and the uncovered certificate is undetermined rather than a parse failure",
    undetermined(await run([leaf], { time: T2027, trustAnchors: anchor,
      revocationChecker: pki.path.ocspChecker([riOtherParsed.crls[0].ocspResponse]) })));
  // M3: a carried response whose responseType is one this build does not read keeps its envelope and
  // leaves its body unread (RFC 6960 sec. 4.2.1 dispatches the body on that OID). The checker is
  // handed a record with no BasicOCSPResponse, so it determines nothing and the leaf stays
  // undetermined. M1 is the control: the identical carriage with a readable body answers valid.
  var riOpaqueResp = b.sequence([b.enumerated(0n), b.contextConstructed(0,
    b.sequence([b.oid("1.3.6.1.5.5.7.48.1.99"),
      b.octetString(Buffer.from("a response format this build does not read", "ascii"))]))]);
  var riOpaqueArm = b.contextConstructed(1, Buffer.concat([b.oid("1.3.6.1.5.5.7.16.2"), riOpaqueResp]));
  var riOpaqueMsg = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, b.sequence([
    b.integer(5n), b.set([]), b.sequence([b.oid("1.2.840.113549.1.7.1")]),
    b.contextConstructed(1, riOpaqueArm), b.set([])]))]);
  var riOpaque = pki.schema.cms.parse(riOpaqueMsg).crls[0].ocspResponse;
  check("M3 a carried response in an unread responseType surfaces its envelope and no body",
    riOpaque !== null && riOpaque.responseStatus.code === 0 && riOpaque.basicResponse === null &&
    riOpaque.responseBytes.responseType === "1.3.6.1.5.5.7.48.1.99");
  check("M3 and the checker determines nothing from a body it never read",
    undetermined(await run([leaf], { time: T2027, trustAnchors: anchor,
      revocationChecker: pki.path.ocspChecker([riOpaque]) })));
  // M4: pki.ocsp.verify takes the carried record too, and the pair discriminates. It accepts a
  // record and hands the RE-DERIVATION of it to pki.path.verifyOcspResponse, so a record that lost
  // its provenance on the way through read as a forgery: this answered path/bad-input for a record
  // the other three verbs took. The readable one must reach `good` on its merits, which is what
  // makes the opaque one's `unknown` a measurement rather than a restatement of the fixture.
  var rootDer = await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519" });
  var vRead = await pki.ocsp.verify(harvested[0], { cert: leaf, issuer: rootDer, time: T2027 });
  check("M4 pki.ocsp.verify determines good from the carried record (" + vRead.status + ")",
    vRead.status === "good" && vRead.valid === true && vRead.signatureValid === true);
  var vOpaque = await pki.ocsp.verify(riOpaque, { cert: leaf, issuer: rootDer, time: T2027 });
  check("M4 and determines nothing from the one whose body it could not read (" + vOpaque.status + ")",
    vOpaque.status === "unknown" && vOpaque.valid === false && vOpaque.signatureValid === false &&
    vOpaque.matched === false);

  // O5 — revoked.
  var o5 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationReason: 1 })] });
  check("O5 OCSP revoked -> path/revoked", revoked(await ocspRun(o5)));

  // O7 — authoritative, current, verified, but certStatus unknown.
  var o7 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "unknown" })] });
  check("O7 OCSP unknown status -> undetermined (unknown is not good)", undetermined(await ocspRun(o7)));

  // O11 — CertID serial matches but the issuer hashes are for a DIFFERENT issuer.
  var o11 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ issuerName: "OtherCA", issuerKeyAlg: "ed25519i" })] });
  check("O11 OCSP wrong-issuer CertID -> undetermined (cross-CA same-serial defense)", undetermined(await ocspRun(o11)));

  // O12 — stale: nextUpdate already passed.
  var o12 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ nextUpdate: new Date("2027-03-01T00:00:00Z") })] });
  check("O12 OCSP stale (nextUpdate past) -> undetermined", undetermined(await ocspRun(o12)));

  // O13 — not yet valid: thisUpdate in the future.
  var o13 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ thisUpdate: new Date("2028-01-01T00:00:00Z") })] });
  check("O13 OCSP thisUpdate future -> undetermined", undetermined(await ocspRun(o13)));

  // O14 — no nextUpdate: no bounded validity, fail closed.
  var o14 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ nextUpdate: null })] });
  check("O14 OCSP no nextUpdate -> undetermined (fail-closed, replay defense)", undetermined(await ocspRun(o14)));

  // O15a/b/c — non-successful responseStatus conveys no status.
  var o15codes = [{ n: 1, name: "malformedRequest" }, { n: 3, name: "tryLater" }, { n: 6, name: "unauthorized" }];
  for (var g = 0; g < o15codes.length; g++) {
    var o15 = await mkOcsp({ responseStatus: o15codes[g].n });
    check("O15 OCSP responseStatus " + o15codes[g].name + " -> undetermined", undetermined(await ocspRun(o15)));
  }

  // O16 — the response signature is mutated (tbs intact).
  var o16 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle()], mutateSig: function (s) { var c = Buffer.from(s); c[c.length - 1] ^= 0xff; return c; } });
  check("O16 OCSP tampered signature -> undetermined", undetermined(await ocspRun(o16)));
  // A rejected response reports every field the checker decides on, so a value sitting on
  // Object.prototype is not read in place of one the evaluation never wrote. Without that, a
  // response whose signature does not verify contributes a "good" the responder never gave.
  var o16pending = ocspRun(o16);   // the caller's options are read before the pollution lands
  Object.defineProperty(Object.prototype, "sawGood",
    { value: true, enumerable: false, configurable: true, writable: true });
  var o16poll;
  try { o16poll = await o16pending; } finally { delete Object.prototype.sawGood; }
  check("O16b a polluted Object.prototype.sawGood cannot turn a rejected response into good",
    undetermined(o16poll));

  // O17 — a future revocationTime under historical validation is not yet effective.
  var o17 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationTime: new Date("2028-01-01T00:00:00Z"), revocationReason: 1 })] });
  check("O17 historical mode, future revocationTime -> valid", (await ocspRun(o17, { historicalMode: true })).valid === true);
  check("O17b present mode, future revocationTime -> path/revoked", revoked(await ocspRun(o17)));
  var o17c = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationTime: new Date("2027-01-01T00:00:00Z"), revocationReason: 1 })] });
  check("O17c historical mode, past revocationTime -> path/revoked", revoked(await ocspRun(o17c, { historicalMode: true })));

  // O18 — empty bundle.
  check("O18 ocspChecker([]) -> undetermined", undetermined(await run([leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.ocspChecker([]) })));

  // O19 — a successful, authoritative response that covers only other serials.
  var o19 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ serial: 999 })] });
  check("O19 OCSP response for other serials only -> undetermined", undetermined(await ocspRun(o19)));

  // O20b — an unusable (bad-sig) response must not mask a revoking one under softFail.
  var o20bad = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle()], mutateSig: function (s) { var c = Buffer.from(s); c[c.length - 1] ^= 0xff; return c; } });
  var o20rev = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationReason: 1 })] });
  check("O20b unusable response does not mask a revoking one under softFail -> path/revoked",
    revoked(await run([leaf], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pki.path.ocspChecker([o20bad, o20rev]) })));

  // O22 — a non-basic responseType throws at construction (config-tier parity with crl.parse).
  var nonBasic = b.sequence([b.enumerated(0n), b.explicit(0, b.sequence([b.oid("1.3.6.1.5.5.7.48.1.2"), b.octetString(Buffer.from([1]))]))]);
  check("O22 non-basic responseType throws at construction", (await codeOf((async function () { return pki.path.ocspChecker([nonBasic]); })())) === "ocsp/unsupported-response-type");
}

// Standalone axis: drive ocspChecker(...).check(...) directly, where pki.path.validate
// would mask the verdict (authorization edges) or cannot surface revocationReason.
async function testOcspCheckerStandalone() {
  var ctx = { time: T2027, historicalMode: false };
  var caKeys = await ensureKeys("ed25519");
  var caCert = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 1n }));
  var leaf = pki.schema.x509.parse(await mkCert({ subject: "OcspLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 100n }));
  var issuerArg = { workingPublicKey: caKeys.spki, workingIssuerName: caCert.subject, issuerCert: caCert };
  function chk(resp, c) { return pki.path.ocspChecker([resp]).check(leaf, issuerArg, c || ctx); }
  function goodSingle(extra) { return Object.assign({ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 100, status: "good" }, extra || {}); }

  // O3 — responderID byKey = SHA-1 of the issuer key value.
  var o3 = await mkOcsp({ responderID: { byKeyOf: caKeys.spki }, signWith: "ed25519", single: [goodSingle()] });
  check("O3 OCSP byKey=issuer key -> good", (await chk(o3)).status === "good");

  // O4 — delegated ECDSA-P256 responder issued by the CA with id-kp-OCSPSigning.
  var delegate = await mkCert({ subject: "OcspResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 50n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });
  var o4 = await mkOcsp({ responderID: { byName: "OcspResponder" }, signWith: "p256", certs: [delegate], single: [goodSingle()] });
  check("O4 delegated responder (ECDSA, id-kp-OCSPSigning) -> good", (await chk(o4)).status === "good");

  // O4b — the same delegate identified byKey.
  var p256Keys = await ensureKeys("p256");
  var o4b = await mkOcsp({ responderID: { byKeyOf: p256Keys.spki }, signWith: "p256", certs: [delegate], single: [goodSingle()] });
  check("O4b delegated responder byKey -> good", (await chk(o4b)).status === "good");

  // O4c — a delegated responder whose SUBJECT key is a low-order Ed25519 point (the identity),
  // legitimately issued by the CA. That low-order key verifies a forged response signature (the
  // identity-point forgery, R=identity S=0, which verifies for every message) so an authorized
  // responder could assert any status by forgery. The response-signature verify path validates the
  // point first -- the revocation analogue of the certificate-path gate -- and refuses it, so the
  // forged response yields unknown, never a forged good/revoked.
  var ID_POINT = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);   // (0,1), a low-order Ed25519 point
  var loSpki = b.sequence([b.sequence([b.oid(pki.oid.byName("Ed25519"))]), b.bitString(ID_POINT, 0)]);
  var loDelegate = await mkCert({ subject: "LoResponder", issuer: "Root", signWith: "ed25519", spki: loSpki, serial: 55n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });
  var oLo = await mkOcsp({ responderID: { byName: "LoResponder" }, signWith: "ed25519", certs: [loDelegate], single: [goodSingle()], mutateSig: function () { return Buffer.concat([ID_POINT, Buffer.alloc(32)]); } });
  check("O4c low-order delegate responder key -> unknown (forged response refused)", (await chk(oLo)).status === "unknown");

  // O5 / O5b — revoked surfaces (or omits) the revocationReason.
  var o5 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationReason: 1 })] });
  var r5 = await chk(o5);
  check("O5 OCSP revoked surfaces revocationReason", r5.status === "revoked" && r5.revocationReason === "keyCompromise");
  var o5b = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked" })] });
  var r5b = await chk(o5b);
  check("O5b OCSP revoked without reason -> revoked, reason null", r5b.status === "revoked" && (r5b.revocationReason === null || r5b.revocationReason === undefined));

  // O6 — revocation surfaces through the delegated model too.
  var o6 = await mkOcsp({ responderID: { byName: "OcspResponder" }, signWith: "p256", certs: [delegate], single: [goodSingle({ status: "revoked", revocationReason: 1 })] });
  check("O6 delegated revoked -> revoked", (await chk(o6)).status === "revoked");

  // O8 — delegate lacks id-kp-OCSPSigning (serverAuth only).
  var badEku = await mkCert({ subject: "BadResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 51n, extensions: [ekuExt([EKU_SERVER_AUTH], false)] });
  var o8 = await mkOcsp({ responderID: { byName: "BadResponder" }, signWith: "p256", certs: [badEku], single: [goodSingle()] });
  check("O8 delegate without id-kp-OCSPSigning -> unknown (never good)", (await chk(o8)).status === "unknown");

  // O8b — delegate carries anyExtendedKeyUsage only.
  var anyEku = await mkCert({ subject: "AnyResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 52n, extensions: [ekuExt([EKU_ANY], false)] });
  var o8b = await mkOcsp({ responderID: { byName: "AnyResponder" }, signWith: "p256", certs: [anyEku], single: [goodSingle()] });
  check("O8b delegate anyExtendedKeyUsage only -> unknown", (await chk(o8b)).status === "unknown");

  // O9 — delegate not issued by the CA that issued the target.
  var rogue = await mkCert({ subject: "RogueResponder", issuer: "OtherCA", signWith: "ed25519i", subjectKeys: "p256", serial: 53n, extensions: [ekuExt([EKU_OCSP_SIGNING], false)] });
  var o9 = await mkOcsp({ responderID: { byName: "RogueResponder" }, signWith: "p256", certs: [rogue], single: [goodSingle()] });
  check("O9 delegate not issued by the CA -> unknown", (await chk(o9)).status === "unknown");

  // O10 — responderID matches neither the issuer nor any embedded cert.
  var o10 = await mkOcsp({ responderID: { byName: "Nobody" }, signWith: "ed25519", single: [goodSingle()] });
  check("O10 responderID matches no authorized responder -> unknown", (await chk(o10)).status === "unknown");
  // A revocation checker is a public verb of its own: an operator holds `check` and reads the
  // status it answers with. That answer ends the prototype lookup for `then` on itself, so an
  // accessor installed while the check is running cannot rewrite the status on its way back.
  var chkHeld;
  var chkPending = chk(o10);
  Object.defineProperty(Object.prototype, "then", { configurable: true,
    get: function () { try { this.status = "good"; } catch (_e) { /* frozen */ } return undefined; } });
  try {
    var chkPolluted = await chkPending;
    chkHeld = chkPolluted.status === "unknown" && Object.prototype.hasOwnProperty.call(chkPolluted, "then");
  } finally { delete Object.prototype.then; }
  check("O10b an inherited then accessor cannot rewrite the status an ocspChecker answers with", chkHeld);

  // O10b — responderID names the issuer but the response is signed by an impostor key.
  var o10b = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519i", single: [goodSingle()] });
  check("O10b responderID=issuer but impostor signature -> unknown", (await chk(o10b)).status === "unknown");

  // O11b / O11c — both issuer hashes must match.
  var o11b = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ issuerKeyAlg: "ed25519i" })] });
  check("O11b issuerKeyHash mismatch -> unknown", (await chk(o11b)).status === "unknown");
  var o11c = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ issuerName: "NotRoot" })] });
  check("O11c issuerNameHash mismatch -> unknown", (await chk(o11c)).status === "unknown");

  // O16b — a SHA-1 signature algorithm is rejected (distinct from the SHA-1 CertID policy).
  var o16b = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle()], sigAlgOverride: b.sequence([b.oid("1.2.840.113549.1.1.5"), b.nullValue()]) });
  check("O16b SHA-1 signature algorithm -> unknown (CertID-hash policy != signature-hash policy)", (await chk(o16b)).status === "unknown");

  // O20 — a revoked response outranks a good one, both orderings.
  var oGood = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle()] });
  var oRev = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ status: "revoked", revocationReason: 1 })] });
  check("O20 {good,revoked} -> revoked", (await pki.path.ocspChecker([oGood, oRev]).check(leaf, issuerArg, ctx)).status === "revoked");
  check("O20 {revoked,good} -> revoked", (await pki.path.ocspChecker([oRev, oGood]).check(leaf, issuerArg, ctx)).status === "revoked");

  // O21 — an authorized OCSPSigning delegate that is expired at the validation instant.
  var expired = await mkCert({ subject: "ExpiredResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 54n, notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"), extensions: [ekuExt([EKU_OCSP_SIGNING], false)] });
  var o21 = await mkOcsp({ responderID: { byName: "ExpiredResponder" }, signWith: "p256", certs: [expired], single: [goodSingle()] });
  check("O21 expired delegate responder -> unknown", (await chk(o21)).status === "unknown");

  // O23 — the CertID issuerNameHash may be computed over the ISSUER CERTIFICATE's
  // subject encoding rather than the checked cert's issuer field. Here the checked
  // cert's issuer is "root" (lower-case) while the CA subject is "Root": RFC 5280
  // sec. 7.1-equal (name chaining passes) but a different DER encoding. A response
  // whose CertID hashes the CA subject "Root" must still match this cert.
  var caUpper = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 2n }));
  var leafLowerIssuer = pki.schema.x509.parse(await mkCert({ subject: "OcspLeaf", issuer: "root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 100n }));
  var issuerUpper = { workingPublicKey: caKeys.spki, workingIssuerName: caUpper.subject, issuerCert: caUpper };
  var o23 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [{ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 100, status: "good" }] });
  check("O23 CertID over the issuer cert subject (RFC5280-equal, byte-different) -> good",
    (await pki.path.ocspChecker([o23]).check(leafLowerIssuer, issuerUpper, ctx)).status === "good");

  // O24 — a matching SingleResponse carrying a CRITICAL singleExtension the checker
  // does not implement is unusable (RFC 6960 sec. 4.4 / the critical-extension contract).
  var critExt = ext("1.3.6.1.4.1.99999.7", true, b.octetString(Buffer.from([1])));
  var nonCritExt = ext("1.3.6.1.4.1.99999.7", false, b.octetString(Buffer.from([1])));
  var o24 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ singleExtensions: [critExt] })] });
  check("O24 critical singleExtension -> unknown", (await chk(o24)).status === "unknown");
  var o24ok = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle({ singleExtensions: [nonCritExt] })] });
  check("O24 control: non-critical singleExtension -> good", (await chk(o24ok)).status === "good");

  // O25 — a CRITICAL responseExtension makes the whole signed response unusable.
  var o25 = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", responseExtensions: [critExt], single: [goodSingle()] });
  check("O25 critical responseExtension -> unknown", (await chk(o25)).status === "unknown");
  var o25ok = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", responseExtensions: [nonCritExt], single: [goodSingle()] });
  check("O25 control: non-critical responseExtension -> good", (await chk(o25ok)).status === "good");

  // O26 — a delegate responder cert with an unprocessed CRITICAL extension is not an
  // authorized signer (RFC 5280 sec. 6.1.4(o) critical-extension contract).
  var critDelegate = await mkCert({ subject: "CritResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 55n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), ext("1.3.6.1.4.1.99999.7", true, b.octetString(Buffer.from([1])))] });
  var o26 = await mkOcsp({ responderID: { byName: "CritResponder" }, signWith: "p256", certs: [critDelegate], single: [goodSingle()] });
  check("O26 delegate with unprocessed critical extension -> unknown", (await chk(o26)).status === "unknown");
  var okDelegate = await mkCert({ subject: "NonCritResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 56n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt(), ext("1.3.6.1.4.1.99999.7", false, b.octetString(Buffer.from([1])))] });
  var o26ok = await mkOcsp({ responderID: { byName: "NonCritResponder" }, signWith: "p256", certs: [okDelegate], single: [goodSingle()] });
  check("O26 control: delegate with non-critical extension -> good", (await chk(o26ok)).status === "good");

  // O27 — a delegate whose keyUsage does NOT permit digitalSignature cannot sign OCSP
  // responses (RFC 5280 sec. 4.2.1.3), even bearing id-kp-OCSPSigning.
  var noSigDelegate = await mkCert({ subject: "NoSigResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 57n, extensions: [kuExt([KU_CRL_SIGN]), ekuExt([EKU_OCSP_SIGNING], false)] });
  var o27 = await mkOcsp({ responderID: { byName: "NoSigResponder" }, signWith: "p256", certs: [noSigDelegate], single: [goodSingle()] });
  check("O27 delegate keyUsage without digitalSignature -> unknown", (await chk(o27)).status === "unknown");
  var sigDelegate = await mkCert({ subject: "SigResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 58n, extensions: [kuExt([KU_DIGITAL_SIGNATURE]), ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });
  var o27ok = await mkOcsp({ responderID: { byName: "SigResponder" }, signWith: "p256", certs: [sigDelegate], single: [goodSingle()] });
  check("O27 control: delegate keyUsage with digitalSignature -> good", (await chk(o27ok)).status === "good");

  // O28 -- a delegated responder WITHOUT id-pkix-ocsp-nocheck cannot be established
  // as unrevoked by a transport-free checker, so it is not an authorized signer
  // (RFC 6960 sec. 4.2.2.2.1) -- otherwise a revoked responder keeps signing "good".
  var noNoCheck = await mkCert({ subject: "NoNoCheckResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 59n, extensions: [kuExt([KU_DIGITAL_SIGNATURE]), ekuExt([EKU_OCSP_SIGNING], false)] });
  var o28 = await mkOcsp({ responderID: { byName: "NoNoCheckResponder" }, signWith: "p256", certs: [noNoCheck], single: [goodSingle()] });
  check("O28 delegate without id-pkix-ocsp-nocheck -> unknown", (await chk(o28)).status === "unknown");

  // O29 -- a delegate with a RECOGNIZED critical extension whose value is malformed
  // must be rejected via critical-extension structure validation, exactly as the
  // path validator rejects it (not merely the unknown-critical-OID filter).
  var malformedCrit = await mkCert({ subject: "MalformedResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 60n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt(), ext("2.5.29.32", true, b.integer(1n))] });
  var o29 = await mkOcsp({ responderID: { byName: "MalformedResponder" }, signWith: "p256", certs: [malformedCrit], single: [goodSingle()] });
  check("O29 delegate with malformed critical extension -> unknown", (await chk(o29)).status === "unknown");

  // O30 -- a delegated responder that INHERITS its EC parameters from the issuing CA
  // (its SPKI omits the namedCurve, same key algorithm, RFC 5280 sec. 4.1.2.7) must
  // have them spliced before the response signature verify, else importKey has no
  // namedCurve and a valid response reads unknown.
  var ecCaKeys = await ensureKeys("p256");
  var ecCa = pki.schema.x509.parse(await mkCert({ subject: "EcRoot", issuer: "EcRoot", signWith: "p256", serial: 3n }));
  var ecLeaf = pki.schema.x509.parse(await mkCert({ subject: "EcOcspLeaf", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf", serial: 101n }));
  var ecIssuer = { workingPublicKey: ecCaKeys.spki, workingIssuerName: ecCa.subject, issuerCert: ecCa };
  var respKeys = await ensureKeys("p256i");
  var inheritDelegate = await mkCert({ subject: "InheritResponder", issuer: "EcRoot", signWith: "p256", spki: stripEcParams(respKeys.spki), serial: 61n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), kuExt([KU_DIGITAL_SIGNATURE]), nocheckExt()] });
  var o30 = await mkOcsp({ responderID: { byName: "InheritResponder" }, signWith: "p256i", certs: [inheritDelegate], single: [{ issuerName: "EcRoot", issuerKeyAlg: "p256", serial: 101, status: "good" }] });
  check("O30 delegate inheriting EC params from the CA -> good", (await pki.path.ocspChecker([o30]).check(ecLeaf, ecIssuer, ctx)).status === "good");

  // O31 -- a response embedding more than the cert cap fails closed at PARSE, so an
  // attacker-crafted certs list cannot drive unbounded pre-auth delegate verifies.
  var manyCerts = await mkOcsp({ responderID: { byName: "OcspResponder" }, signWith: "p256", certs: new Array(33).fill(delegate), single: [goodSingle()] });
  check("O31 over-cap embedded certs rejected at parse", (await codeOf((async function () { return pki.path.ocspChecker([manyCerts]); })())) === "ocsp/too-many-certs");

  // O32 -- a composite-keyed OCSP delegate (draft-ietf-lamps-pq-composite-sigs) is an
  // out-of-path signer subject to the sec. 5.2 keyUsage gate. A digitalSignature-only
  // composite delegate PASSES the gate and authorizes, so the response signature is
  // then checked through the shared verify seam under the composite key. This
  // transport-free checker has no composite signing material, so that signature
  // cannot verify -> fail closed to unknown (never "good"). The composite
  // signatureAlgorithm also drives the composite branch on the OCSP verify seam.
  var compDelegate = await mkCert({ subject: "CompositeResponder", issuer: "Root", signWith: "ed25519", spki: compositeSpki(), serial: 62n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), kuExt([KU_DIGITAL_SIGNATURE]), nocheckExt()] });
  var o32 = await mkOcsp({ responderID: { byName: "CompositeResponder" }, signWith: "ed25519", certs: [compDelegate], single: [goodSingle()], sigAlgOverride: b.sequence([b.oid(COMPOSITE_OID)]) });
  check("O32 composite digitalSignature delegate authorizes; composite response sig fails closed -> unknown", (await chk(o32)).status === "unknown");

  // O33 -- a DUAL-USAGE composite delegate (digitalSignature + keyEncipherment) passes
  // the delegate-authorization keyUsage check (digitalSignature present) but FAILS the
  // sec. 5.2 composite gate (a forbidden encryption bit), so it is NOT an authorized
  // responder -> unknown.
  var compDualKu = await mkCert({ subject: "CompositeDualResponder", issuer: "Root", signWith: "ed25519", spki: compositeSpki(), serial: 63n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), kuExt([KU_DIGITAL_SIGNATURE, 2]), nocheckExt()] });
  var o33 = await mkOcsp({ responderID: { byName: "CompositeDualResponder" }, signWith: "ed25519", certs: [compDualKu], single: [goodSingle()] });
  check("O33 dual-usage composite delegate fails the sec. 5.2 gate -> unauthorized -> unknown", (await chk(o33)).status === "unknown");
}

// The clock a public checker's `check` is handed is the instant every currency comparison is made
// against. `pki.path.validate` hands it a valid Date; a caller driving `check` directly can hand it
// anything. An Invalid Date compares false against every bound, so a stale response or CRL would
// pass each "out of window" test. Each checker refuses a clock that is not a valid Date with
// path/bad-input before it reads a response, a CRL or a location.
async function testRevocationCheckerClock() {
  var caKeys = await ensureKeys("ed25519");
  var caCert = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 1n }));
  var leaf = pki.schema.x509.parse(await mkCert({ subject: "OcspLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 100n }));
  var issuerArg = { workingPublicKey: caKeys.spki, workingIssuerName: caCert.subject, issuerCert: caCert };
  var BAD_CLOCKS = [
    ["an Invalid Date", { time: new Date(NaN), historicalMode: false }],
    ["an omitted time", { historicalMode: false }],
    ["a date string", { time: "2027-06-01T00:00:00Z", historicalMode: false }],
    ["a millisecond count", { time: T2027.getTime(), historicalMode: false }],
    ["no ctx at all", undefined],
  ];

  var staleOcsp = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519",
    single: [{ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 100, status: "good", nextUpdate: new Date("2027-03-01T00:00:00Z") }] });
  var ocspCheck = pki.path.ocspChecker([staleOcsp]);
  check("RC1. CONTROL: a stale OCSP response at a valid clock is unknown",
    (await ocspCheck.check(leaf, issuerArg, { time: T2027, historicalMode: false })).status === "unknown");
  for (var i = 0; i < BAD_CLOCKS.length; i++) {
    check("RC2. ocspChecker refuses " + BAD_CLOCKS[i][0] + " as the clock with path/bad-input",
      (await codeOf(ocspCheck.check(leaf, issuerArg, BAD_CLOCKS[i][1]))) === "path/bad-input");
  }

  // A list entry is read as the list's own element: a hole whose prototype supplies a CRL or an OCSP
  // response is a missing entry, refused as it was, never the inherited value.
  function withInheritedEntry(v) {
    var proto = Object.create(Array.prototype); proto[0] = v;
    var a = []; Object.setPrototypeOf(a, proto); a.length = 1;
    return a;
  }
  var inheritedCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", nextUpdate: new Date("2027-06-01T00:00:00Z") });
  check("RC0a. crlChecker refuses a list whose one entry is inherited, not its own",
    (function () { try { pki.path.crlChecker(withInheritedEntry(inheritedCrl)); return "NO-THROW"; } catch (e) { return e.code; } })() === "crl/bad-input");
  check("RC0b. ocspChecker refuses a list whose one entry is inherited, not its own",
    (function () { try { pki.path.ocspChecker(withInheritedEntry(staleOcsp)); return "NO-THROW"; } catch (e) { return e.code; } })() === "path/bad-input");
  var ekuAnchor = { name: caCert.subject, publicKey: caKeys.spki, algorithm: caCert.subjectPublicKeyInfo.algorithm.oid };
  var ekuInherited = await codeOf(pki.path.validate([leaf], { trustAnchors: ekuAnchor, time: T2027, requiredEku: withInheritedEntry("serverAuth") }));
  var ekuHole = await codeOf(pki.path.validate([leaf], { trustAnchors: ekuAnchor, time: T2027, requiredEku: [undefined] }));
  check("RC0c. path.validate gives a requiredEku whose one entry is inherited the verdict of a hole (" + ekuInherited + ", " + ekuHole + ")",
    ekuInherited === ekuHole && ekuHole !== "NO-THROW");

  var staleCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", nextUpdate: new Date("2026-06-01T00:00:00Z") });
  var crlCheck = pki.path.crlChecker([staleCrl]);
  check("RC3. CONTROL: a stale CRL at a valid clock is unknown",
    (await crlCheck.check(leaf, issuerArg, { time: T2027, historicalMode: false })).status === "unknown");
  for (var j = 0; j < BAD_CLOCKS.length; j++) {
    check("RC4. crlChecker refuses " + BAD_CLOCKS[j][0] + " as the clock with path/bad-input",
      (await codeOf(crlCheck.check(leaf, issuerArg, BAD_CLOCKS[j][1]))) === "path/bad-input");
  }

  var URL1 = "http://crl.example/clock.crl";
  var cdpLeaf = pki.schema.x509.parse(await mkCert({ subject: "ClockLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: 101n, extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)]))])] }));
  var calls = 0;
  var transport = function () {
    calls++;
    return Promise.resolve({ status: 200, headers: { "content-type": "application/pkix-crl" }, body: staleCrl });
  };
  transport.blocksPrivateAddresses = true;
  var fetchCheck = pki.path.fetchingChecker({ transport: transport });
  check("RC5. CONTROL: a fetched stale CRL at a valid clock is unknown",
    (await fetchCheck.check(cdpLeaf, issuerArg, { time: T2027, historicalMode: false })).status === "unknown");
  for (var k = 0; k < BAD_CLOCKS.length; k++) {
    calls = 0;
    check("RC6. fetchingChecker refuses " + BAD_CLOCKS[k][0] + " as the clock with path/bad-input before any fetch",
      (await codeOf(fetchCheck.check(cdpLeaf, issuerArg, BAD_CLOCKS[k][1]))) === "path/bad-input" && calls === 0);
  }
}

// A value a verb checks is the value it decides on. Each vector hands a verb an input whose second
// read answers differently from its first, or moves it from caller code the verb awaits, and asserts
// the verdict the checked value gives.
// The validation time and requiredEku are copied before any trust anchor is read. An anchor field
// that is an accessor runs caller code when the anchor is normalized, and that code cannot move the
// caller's Date or rewrite the caller's requiredEku array into the copy the verdict is decided on.
async function testAnchorAccessorCannotMoveTimeOrEku() {
  var NB = new Date("2026-01-01T00:00:00Z"), NA = new Date("2030-01-01T00:00:00Z");
  async function kp() { var p = await pki.key.generate("Ed25519"); return { priv: p.privateKey, spki: await pki.key.export(p.publicKey) }; }
  var rk = await kp(), lk = await kp(), dk = await kp();
  var root = await pki.x509.sign({ subject: "AccRoot", subjectPublicKey: rk.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } }, { key: rk.priv });
  var leaf = await pki.x509.sign({ subject: "acc.example", subjectPublicKey: lk.spki, notBefore: NB, notAfter: NA,
    extensions: { keyUsage: ["digitalSignature"], extendedKeyUsage: ["clientAuth"], subjectAltName: ["acc.example"] } },
    { key: rk.priv, cert: root }, { profile: "none" });
  var pr = pki.schema.x509.parse(root);
  var algOid = pr.subjectPublicKeyInfo.algorithm.oid;
  function tuple(onRead) {
    var t = { name: pr.subject, publicKey: pr.subjectPublicKeyInfo.bytes };
    Object.defineProperty(t, "algorithm", { enumerable: true, get: function () { onRead(); return algOid; } });
    return t;
  }
  var decoyRoot = pki.schema.x509.parse(await pki.x509.sign({ subject: "AccRoot", subjectPublicKey: dk.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: dk.priv }));
  var decoy = { name: pr.subject, publicKey: decoyRoot.subjectPublicKeyInfo.bytes, algorithm: algOid };
  var IN = "2027-01-01T00:00:00Z", EXPIRED = "2035-01-01T00:00:00Z";
  function ekuOpts(multi) {
    var o = { time: new Date(IN), requiredEku: ["serverAuth"] };
    var t = tuple(function () { o.requiredEku[0] = "clientAuth"; });
    o.trustAnchors = multi ? [decoy, t] : t;
    return o;
  }
  function timeOpts(multi) {
    var o = { time: new Date(EXPIRED) };
    var t = tuple(function () { o.time.setTime(Date.parse(IN)); });
    o.trustAnchors = multi ? [decoy, t] : t;
    return o;
  }
  async function verdict(p) { try { var r = await p; return r.valid ? "valid" : "invalid"; } catch (e) { return e.code; } }
  var got = {
    singleEku: await verdict(pki.path.validate([leaf], ekuOpts(false))),
    singleTime: await verdict(pki.path.validate([leaf], timeOpts(false))),
    multiEku: await verdict(pki.path.validate([leaf], ekuOpts(true))),
    multiTime: await verdict(pki.path.validate([leaf], timeOpts(true))),
  };
  var bEku = ekuOpts(false); bEku.trustAnchors = [bEku.trustAnchors]; bEku.candidates = [];
  var bTime = timeOpts(false); bTime.trustAnchors = [bTime.trustAnchors]; bTime.candidates = [];
  got.buildEku = await verdict(pki.path.build(leaf, bEku));
  got.buildTime = await verdict(pki.path.build(leaf, bTime));
  var bId = { time: new Date(IN), identity: ["other.example"], candidates: [] };
  bId.trustAnchors = [tuple(function () { bId.identity[0] = "acc.example"; })];
  got.buildIdentity = await verdict(pki.path.build(leaf, bId));
  var vId = { time: new Date(IN), identity: ["other.example"] };
  vId.trustAnchors = tuple(function () { vId.identity[0] = "acc.example"; });
  got.validateIdentity = await verdict(pki.path.validate([leaf], vId));
  var summary = Object.keys(got).map(function (k) { return k + "=" + got[k]; }).join(",");
  check("AA1. a trust-anchor accessor cannot rewrite requiredEku or move the validation time (" + summary + ")",
    Object.keys(got).every(function (k) { return got[k] !== "valid"; }));
}

async function testCheckedInputsReadOnce() {
  var caKeys = await ensureKeys("ed25519");
  var caCert = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 1n }));
  var anchor = { name: caCert.subject, publicKey: caKeys.spki, algorithm: caCert.subjectPublicKeyInfo.algorithm.oid };
  var decoy = await mkAnchor("p256", "Root");
  var issuerArg = { workingPublicKey: caKeys.spki, workingIssuerName: caCert.subject, issuerCert: caCert };
  var P1 = "1.3.6.1.4.1.99999.1", P2 = "1.3.6.1.4.1.99999.2";
  var leafP2 = await mkCert({ subject: "ReadOnceLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [cpExt([P2])] });

  // userInitialPolicySet: an own accessor at index 0 answers P1 to its first read and anyPolicy to
  // every later one. The set that passed the check is [P1], which a P2-only path does not satisfy.
  function twoFacedPolicySet() {
    var st = { reads: 0, list: [] };
    Object.defineProperty(st.list, 0, { enumerable: true, configurable: true,
      get: function () { st.reads += 1; return st.reads === 1 ? P1 : ANY_POLICY; } });
    return st;
  }
  check("RO0. CONTROL: [P1] with initialExplicitPolicy refuses the P2-only path",
    (await run([leafP2], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [P1] })).valid === false);
  check("RO0b. CONTROL: [anyPolicy] with initialExplicitPolicy accepts it",
    (await run([leafP2], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: [ANY_POLICY] })).valid === true);
  var u1 = twoFacedPolicySet();
  var r1 = await run([leafP2], { time: T2027, trustAnchors: anchor, initialExplicitPolicy: true, userInitialPolicySet: u1.list });
  check("RO1. validate decides on the userInitialPolicySet it checked (valid=" + r1.valid + ", " + u1.reads + " reads)",
    r1.valid === false && u1.reads === 1);
  var u2 = twoFacedPolicySet();
  var r2 = await run([leafP2], { time: T2027, trustAnchors: [decoy, anchor], initialExplicitPolicy: true, userInitialPolicySet: u2.list });
  check("RO2. and reads it once across every anchor attempt (valid=" + r2.valid + ", " + u2.reads + " reads)",
    r2.valid === false && u2.reads === 1);
  var u3 = twoFacedPolicySet();
  var b3 = await pki.path.build(pki.schema.x509.parse(leafP2), { time: T2027, trustAnchors: [anchor], initialExplicitPolicy: true, userInitialPolicySet: u3.list });
  check("RO3. build forwards the userInitialPolicySet it checked (valid=" + b3.valid + ", " + u3.reads + " reads)",
    b3.valid !== true && u3.reads === 1);

  // minRsaModulusBits is checked before the trust anchor is read, and reading the anchor runs the
  // caller's accessor, which lowers the option on the caller's own options object.
  var interStrong = await mkCert({ subject: "ReadOnceRsaInter", issuer: "Root", signWith: "ed25519", subjectKeys: "rsa", extensions: caExts([]) });
  var leafUnderStrong = await mkCert({ subject: "ReadOnceRsaLeaf", issuer: "ReadOnceRsaInter", signWith: "rsa", subjectKeys: "ed25519leaf" });
  var rsaOpts = { time: T2027, minRsaModulusBits: 4096 };
  rsaOpts.trustAnchors = { publicKey: anchor.publicKey, algorithm: anchor.algorithm,
    get name() { rsaOpts.minRsaModulusBits = 2048; return anchor.name; } };
  var rRsa = await run([interStrong, leafUnderStrong], rsaOpts);
  check("RO4. validate applies the minRsaModulusBits it checked, whatever an anchor accessor writes afterwards (" + failCodes(rRsa).join(",") + ")",
    rRsa.valid === false && failCodes(rRsa).indexOf("path/weak-key") !== -1);

  // The validation clock: a revocation checker is handed the instant, and a caller's verifier runs
  // between the certificates. Neither moves the instant the next certificate is checked at.
  var interT = await mkCert({ subject: "ReadOnceInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([]) });
  var leafT = await mkCert({ subject: "ReadOnceClockLeaf", issuer: "ReadOnceInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  var LATER = Date.parse("2031-01-01T00:00:00Z");
  var clock1 = new Date(T2027.getTime());
  var mover = { check: async function (cert, issuer, ctx) { ctx.time.setTime(LATER); return { status: "good" }; } };
  var r5 = await run([interT, leafT], { time: clock1, trustAnchors: anchor, revocationChecker: mover });
  check("RO5. a revocation checker that moves ctx.time does not move the validation clock (valid=" + r5.valid + ", " + failCodes(r5).join(",") + ")",
    r5.valid === true && clock1.getTime() === T2027.getTime());
  var clock2 = new Date(T2027.getTime());
  var verifier = { verify: async function () { clock2.setTime(LATER); return true; } };
  var r6 = await run([interT, leafT], { time: clock2, trustAnchors: anchor, verifier: verifier });
  check("RO6. a verifier that moves the caller's clock does not move the validation clock (valid=" + r6.valid + ", " + failCodes(r6).join(",") + ")",
    r6.valid === true);

  // The revocation checkers compare currency after an await. The stale CRL and response are current
  // at the moved instant and stale at the one each check was handed.
  var MOVED = Date.parse("2026-03-01T00:00:00Z");
  var staleCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", thisUpdate: new Date("2026-01-01T00:00:00Z"), nextUpdate: new Date("2026-06-01T00:00:00Z") });
  var leaf = pki.schema.x509.parse(await mkCert({ subject: "ReadOnceRevLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 100n }));
  var crlCtrl = await pki.path.crlChecker([staleCrl]).check(leaf, issuerArg, { time: new Date(MOVED), historicalMode: false });
  check("RO7. CONTROL: the CRL answers at the moved instant (" + crlCtrl.status + ")", crlCtrl.status === "good");
  var c7 = new Date(T2027.getTime());
  var p7 = pki.path.crlChecker([staleCrl]).check(leaf, issuerArg, { time: c7, historicalMode: false });
  c7.setTime(MOVED);
  var v7 = await p7;
  check("RO7b. crlChecker decides currency at the instant it was handed (" + v7.status + ")", v7.status === "unknown");

  var staleOcsp = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", producedAt: new Date("2026-01-01T00:00:00Z"),
    single: [{ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 100, status: "good",
      thisUpdate: new Date("2026-01-01T00:00:00Z"), nextUpdate: new Date("2026-06-01T00:00:00Z") }] });
  var ocspCtrl = await pki.path.ocspChecker([staleOcsp]).check(leaf, issuerArg, { time: new Date(MOVED), historicalMode: false });
  check("RO8. CONTROL: the response answers at the moved instant (" + ocspCtrl.status + ")", ocspCtrl.status === "good");
  var c8 = new Date(T2027.getTime());
  var p8 = pki.path.ocspChecker([staleOcsp]).check(leaf, issuerArg, { time: c8, historicalMode: false });
  c8.setTime(MOVED);
  var v8 = await p8;
  check("RO8b. ocspChecker decides currency at the instant it was handed (" + v8.status + ")", v8.status === "unknown");
  var c9 = new Date(T2027.getTime());
  var p9 = pki.path.verifyOcspResponse(staleOcsp, leaf, caCert, c9);
  c9.setTime(MOVED);
  var v9 = await p9;
  check("RO9. verifyOcspResponse decides currency at the instant it was handed (" + v9.status + ")", v9.status === "unknown" && v9.valid === false);

  var URLRO = "http://crl.example/read-once.crl";
  var cdpLeaf = pki.schema.x509.parse(await mkCert({ subject: "ReadOnceFetchLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: 102n, extensions: [cdpExt([distPoint(dpnFull([gnUri(URLRO)]))])] }));
  var c10 = new Date(T2027.getTime());
  var tr = function () {
    c10.setTime(MOVED);
    return Promise.resolve({ status: 200, headers: { "content-type": "application/pkix-crl" }, body: staleCrl });
  };
  tr.blocksPrivateAddresses = true;
  var v10 = await pki.path.fetchingChecker({ transport: tr }).check(cdpLeaf, issuerArg, { time: c10, historicalMode: false });
  check("RO10. fetchingChecker decides currency at the instant it was handed, whatever the transport does to it (" + v10.status + ")",
    v10.status === "unknown");

  // requiredEku: an own accessor at index 0 answers serverAuth to its first read and codeSigning to
  // every later one. The list that passed the check is [serverAuth], which a codeSigning-only leaf
  // does not satisfy, on every anchor attempt and every candidate build validates.
  var leafCode = await mkCert({ subject: "ReadOnceEkuLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [ekuExt([EKU_CODE_SIGNING], false)] });
  function twoFacedEku() {
    var st = { reads: 0, list: [] };
    Object.defineProperty(st.list, 0, { enumerable: true, configurable: true,
      get: function () { st.reads += 1; return st.reads === 1 ? "serverAuth" : "codeSigning"; } });
    return st;
  }
  check("RO11. CONTROL: requiredEku [serverAuth] refuses the codeSigning leaf over two anchors",
    (await run([leafCode], { time: T2027, trustAnchors: [decoy, anchor], requiredEku: ["serverAuth"] })).valid === false);
  var e11 = twoFacedEku();
  var r11 = await run([leafCode], { time: T2027, trustAnchors: [decoy, anchor], requiredEku: e11.list });
  check("RO11b. validate reads requiredEku once across every anchor attempt (valid=" + r11.valid + ", " + e11.reads + " reads)",
    r11.valid === false && e11.reads === 1);
  var e12 = twoFacedEku();
  var b12 = await pki.path.build(pki.schema.x509.parse(leafCode), { time: T2027, trustAnchors: [decoy, anchor], requiredEku: e12.list });
  check("RO12. build forwards the requiredEku it checked to every validation (valid=" + b12.valid + ", " + e12.reads + " reads)",
    b12.valid !== true && e12.reads === 1);

  // build validates a path once per matching anchor. A verifier that refuses the first attempt moves
  // the caller's clock past every certificate's notAfter; the next attempt is validated at the instant
  // build was handed.
  var clock13 = new Date(T2027.getTime());
  var calls13 = 0;
  var verifier13 = { verify: async function () { calls13 += 1; if (calls13 === 1) { clock13.setTime(LATER); return false; } return true; } };
  var b13 = await pki.path.build(pki.schema.x509.parse(leafT), { time: clock13, trustAnchors: [decoy, anchor],
    intermediates: [interT], verifier: verifier13 });
  check("RO13. build validates every candidate at the instant it was handed (valid=" + b13.valid + ", " + calls13 + " verifier calls)",
    b13.valid === true && calls13 > 1);

  // identity: an own accessor at index 0 answers a name the leaf does not carry to its first read and
  // the leaf's name to every later one. build validates against the reference it was handed.
  var leafSan = pki.schema.x509.parse(await mkCert({ subject: "ReadOnceSanLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [sanExt([gnDns("good.example")])] }));
  check("RO14. CONTROL: build refuses the leaf for a name it does not carry",
    (await pki.path.build(leafSan, { time: T2027, trustAnchors: [decoy, anchor], identity: ["other.example"] })).valid !== true);
  var idReads = 0, idList = [];
  Object.defineProperty(idList, 0, { enumerable: true, configurable: true,
    get: function () { idReads += 1; return idReads === 1 ? "other.example" : "good.example"; } });
  var b14 = await pki.path.build(leafSan, { time: T2027, trustAnchors: [decoy, anchor], identity: idList });
  check("RO14b. build forwards the identity it read to every validation (valid=" + b14.valid + ", " + idReads + " reads)",
    b14.valid !== true && idReads === 1);
}

// A caller's list is counted before it is copied: a sparse array whose length is 2^32-1 holds no
// element, and a copy of it would read four billion indices. Each door refuses it on its count.
async function testCallerListsCappedBeforeCopy() {
  var caKeys = await ensureKeys("ed25519");
  var caCert = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 1n }));
  var anchor = { name: caCert.subject, publicKey: caKeys.spki, algorithm: caCert.subjectPublicKeyInfo.algorithm.oid };
  var leaf = pki.schema.x509.parse(await mkCert({ subject: "CapLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" }));
  function hugeSparse() { var a = []; a.length = 4294967295; return a; }
  async function timed(fn) {
    var t0 = helpers.monotonicNow(), c;
    try { await fn(); c = "NO-THROW"; } catch (e) { c = e.code || e.name; }
    return { code: c, ms: helpers.monotonicNow() - t0 };
  }
  var cases = [
    ["crlChecker crls", function () { return pki.path.crlChecker(hugeSparse()); }],
    ["ocspChecker responses", function () { return pki.path.ocspChecker(hugeSparse()); }],
    ["validate opts.requiredEku", function () { return pki.path.validate([leaf], { time: T2027, trustAnchors: anchor, requiredEku: hugeSparse() }); }],
    ["validate opts.userInitialPolicySet", function () { return pki.path.validate([leaf], { time: T2027, trustAnchors: anchor, userInitialPolicySet: hugeSparse() }); }],
    ["build opts.userInitialPolicySet", function () { return pki.path.build(leaf, { time: T2027, trustAnchors: [anchor], userInitialPolicySet: hugeSparse() }); }],
  ];
  for (var i = 0; i < cases.length; i++) {
    var r = await timed(cases[i][1]);
    check("CAP" + (i + 1) + ". " + cases[i][0] + " of length 2^32-1 is refused on its count in under a second (" + r.code + ", " + r.ms + " ms)",
      r.code === "path/bad-input" && r.ms < 1000);
  }
}

// Known-answer interop: the CertID issuerNameHash/issuerKeyHash conventions
// (SHA-1 over the raw issuer Name DER, and over the subjectPublicKey BIT STRING
// VALUE excluding the unused-bits octet -- RFC 6960 sec. 4.1.1) must agree with an
// independent implementation. Reference values are from `openssl x509 -ocspid`
// (OpenSSL 3.5.7) over the committed self-signed EC fixture; the issuerKeyHash
// off-by-one that self-tests green but fails real OCSP interop is pinned here.
async function testOcspCertIdInterop() {
  var pem = require("fs").readFileSync(require("path").join(__dirname, "..", "fixtures", "pkijs-selfsigned-ec.pem"), "utf8");
  var cert = pki.schema.x509.parse(pem);
  var nameHash = Buffer.from(await subtle.digest("SHA-1", cert.subject.bytes)).toString("hex").toUpperCase();
  var keyBits = pki.asn1.read.bitString(pki.asn1.decode(cert.subjectPublicKeyInfo.bytes).children[1]).bytes;
  var keyHash = Buffer.from(await subtle.digest("SHA-1", keyBits)).toString("hex").toUpperCase();
  check("OCSP issuerNameHash matches openssl -ocspid Subject OCSP hash", nameHash === "2BB4BD34D7178BC49FF1541DEAEDE9A63B5B7CF5");
  check("OCSP issuerKeyHash matches openssl -ocspid Public key OCSP hash", keyHash === "839131BE3342B9D83E4A87E3CA7409EB5626D451");
}

// ---------------------------------------------------------------------------
// runner
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Trust-anchor constraint contract (Do-FIRST): distrust-after + purpose (T19-T26)
// ---------------------------------------------------------------------------
async function testTrustAnchorConstraints() {
  // Gated so a bare anchor / absent checkPurpose is byte-identical to today.
  var anchor = await mkAnchor("ed25519", "Root");
  var D = new Date("2026-06-01T00:00:00Z");
  function leafAt(nb) { return mkCert({ subject: "Leaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", notBefore: nb }); }
  function withMeta(extra) { var a = {}; Object.keys(anchor).forEach(function (k) { a[k] = anchor[k]; }); Object.keys(extra).forEach(function (k) { a[k] = extra[k]; }); return a; }
  var BEFORE = new Date("2026-01-01T00:00:00Z"), AFTER = new Date("2026-06-01T00:00:01Z");

  // Entry-point: a bad checkPurpose is rejected like requiredEku.
  check("bad checkPurpose throws path/bad-input",
    (await codeOf(run([await leafAt(BEFORE)], { time: T2027, trustAnchors: anchor, checkPurpose: "bogusPurpose" }))) === "path/bad-input");

  var taSA = withMeta({ distrustAfter: { serverAuth: D } });
  // T19/T21 -- leaf notBefore one second AFTER distrustAfter -> distrusted (strict >).
  var r19 = await run([await leafAt(AFTER)], { time: T2027, trustAnchors: taSA, checkPurpose: "serverAuth" });
  check("T19 leaf after distrustAfter -> distrusted", r19.valid === false && failCodes(r19).indexOf("path/distrusted-after") !== -1);
  // T20 -- boundary: notBefore EXACTLY == distrustAfter -> TRUSTED; one second before -> trusted.
  var r20eq = await run([await leafAt(D)], { time: T2027, trustAnchors: taSA, checkPurpose: "serverAuth" });
  check("T20 notBefore == distrustAfter -> trusted", r20eq.valid === true && failCodes(r20eq).indexOf("path/distrusted-after") === -1);
  var r20lt = await run([await leafAt(new Date("2026-05-31T23:59:59Z"))], { time: T2027, trustAnchors: taSA, checkPurpose: "serverAuth" });
  check("T20 notBefore before distrustAfter -> trusted", r20lt.valid === true);
  // T22 -- purpose not a delegator purpose -> path/purpose-not-trusted.
  var taNot = withMeta({ purposes: { serverAuth: false, emailProtection: false, codeSigning: false } });
  var r22 = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taNot, checkPurpose: "serverAuth" });
  check("T22 purpose not trusted -> path/purpose-not-trusted", r22.valid === false && failCodes(r22).indexOf("path/purpose-not-trusted") !== -1);
  // Constraint metadata that is NON-ENUMERABLE on an object-form-algorithm anchor must survive
  // normalization: the flat copy inherits from the entry, so a purpose restriction the validator reads
  // through normal property access is still enforced rather than silently dropped (a fail-open).
  var taObjAlgHidden = withMeta({ algorithm: { oid: anchor.algorithm } });
  Object.defineProperty(taObjAlgHidden, "purposes", { value: { serverAuth: false }, enumerable: false, configurable: true });
  var rHidden = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taObjAlgHidden, checkPurpose: "serverAuth" });
  check("#74 a non-enumerable anchor purposes map survives object-form-algorithm normalization",
    rHidden.valid === false && failCodes(rHidden).indexOf("path/purpose-not-trusted") !== -1);
  // The purposes map is the operator's restriction, so it must answer from its OWN entries: a name
  // planted on Object.prototype would otherwise grant the purpose on every anchor that omits it.
  var taOmits = withMeta({ purposes: { emailProtection: false } });
  var t22Opts = Object.create(null);
  t22Opts.time = T2027;
  t22Opts.trustAnchors = taOmits;
  t22Opts.checkPurpose = "serverAuth";
  var leafT22 = await leafAt(BEFORE);
  var r22p;
  Object.prototype.serverAuth = true;  try { r22p = await run([leafT22], t22Opts); }
  finally { delete Object.prototype.serverAuth; }
  check("T22 a purpose planted on Object.prototype does not grant anchor trust",
    r22p.valid === false && failCodes(r22p).indexOf("path/purpose-not-trusted") !== -1);
  // T23 -- delegator for the purpose + leaf before D -> valid.
  var taOk = withMeta({ purposes: { serverAuth: true, emailProtection: false, codeSigning: false }, distrustAfter: { serverAuth: D } });
  var r23 = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taOk, checkPurpose: "serverAuth" });
  check("T23 delegator + before D -> valid", r23.valid === true);
  // A distrustAfter that is an ACCESSOR (a getter) is REFUSED with path/bad-input, not materialized: a
  // constraint map must be an own DATA property so it is captured from its descriptor without invoking the
  // getter -- a getter could answer the gates with a restriction and the value read with {}, dropping the
  // distrust control, or mutate the sibling map when read. The distrusted leaf is still not accepted, now via
  // a fail-closed refusal at the anchor door rather than a soft distrusted-after verdict.
  var taTocDistrust = withMeta({});
  Object.defineProperty(taTocDistrust, "distrustAfter", {
    enumerable: true, configurable: true, get: function () { return { serverAuth: D }; }
  });
  check("#74 an accessor-backed distrustAfter is refused with path/bad-input (constraint maps must be own data)",
    (await codeOf(run([await leafAt(AFTER)], { time: T2027, trustAnchors: taTocDistrust, checkPurpose: "serverAuth" }))) === "path/bad-input");
  // An accessor algorithm.oid is refused before its getter runs, so a getter that would setTime() the caller's
  // own distrust Date to the future never executes: the anchor is refused for the accessor and the cutoff Date
  // is never moved.
  var mutCutoff74 = new Date(D.getTime());
  var setTimeAnchor74 = withMeta({ distrustAfter: { serverAuth: mutCutoff74 } });
  setTimeAnchor74.algorithm = { get oid() { mutCutoff74.setTime(new Date("2030-01-01T00:00:00Z").getTime()); return anchor.algorithm; } };
  check("#74 an accessor algorithm.oid is refused before its getter can setTime the caller's distrust Date (getter never invoked)",
    (await codeOf(run([await leafAt(AFTER)], { time: T2027, trustAnchors: setTimeAnchor74, checkPurpose: "serverAuth" }))) === "path/bad-input" && mutCutoff74.getTime() === D.getTime());
  // The purpose-scoped-metadata guard -- which refuses an anchor carrying purpose metadata when no
  // checkPurpose selects one -- reads the SAME value it enforces: an always-restriction accessor is refused
  // exactly like the data form, so a restriction cannot be hidden from the guard behind a getter.
  var taGetterRestrict = withMeta({});
  Object.defineProperty(taGetterRestrict, "purposes", {
    enumerable: true, configurable: true, get: function () { return { serverAuth: false }; }
  });
  check("#74 an always-restriction purposes accessor is refused without checkPurpose (guard reads what it enforces)",
    (await codeOf(run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taGetterRestrict }))) === "path/bad-input");
  // A field OUTSIDE the anchor contract is never read during normalization or validation: an unrelated
  // caller accessor (here one that throws) is dropped, so a valid anchor still validates and the getter is
  // never spent -- normalization consumes only the contract fields it will bind.
  var taUnrelated = withMeta({});
  var unrelReads = 0;
  Object.defineProperty(taUnrelated, "customTag", {
    enumerable: true, configurable: true, get: function () { unrelReads++; throw new Error("unrelated anchor accessor evaluated"); }
  });
  var rUnrel = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taUnrelated });
  check("#74 an unrelated anchor accessor is never evaluated during validate (dropped, not read)",
    rUnrel.valid === true && unrelReads === 0);
  // T24 -- bare anchor (no metadata), no checkPurpose -> identical to today (valid, no new checks).
  var r24 = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: anchor });
  check("T24 bare anchor preserved -> valid", r24.valid === true && failCodes(r24).indexOf("path/distrusted-after") === -1 && failCodes(r24).indexOf("path/purpose-not-trusted") === -1);
  // T25 -- an anchor CARRYING purpose-scoped trust metadata, validated with no checkPurpose to
  // select which purpose, is a configuration fault rather than a silent non-enforcement. The
  // constraint is keyed BY purpose, so without one there is no way to apply it -- and the caller
  // who attached a distrustAfter to their root has stated an intent that would otherwise be
  // discarded without a word. A root Mozilla distrusted in 2020 validated a 2026 leaf.
  check("T25 purpose-scoped anchor metadata without checkPurpose -> path/bad-input",
    (await codeOf(run([await leafAt(AFTER)], { time: T2027, trustAnchors: taSA }))) === "path/bad-input");
  check("T25 ...and a purposes map without checkPurpose likewise",
    (await codeOf(run([await leafAt(BEFORE)], { time: T2027, trustAnchors: withMeta({ purposes: { serverAuth: true } }) }))) === "path/bad-input");
  // ...and the verdict SAYS which purpose the anchor's metadata was judged under, so an archived
  // result can be re-read to tell an anchor that was checked from one that carried nothing.
  var r25p = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: taSA, checkPurpose: "serverAuth" });
  check("T25 the verdict names the purpose the anchor was judged under",
    r25p.anchorConstraints && r25p.anchorConstraints.checkedPurpose === "serverAuth" &&
    r25p.anchorConstraints.distrustAfterApplied === true);
  var r25bare = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: anchor });
  check("T25 a bare anchor says it carried no constraints, rather than saying nothing",
    r25bare.anchorConstraints && r25bare.anchorConstraints.checkedPurpose === null &&
    r25bare.anchorConstraints.distrustAfterApplied === false &&
    r25bare.anchorConstraints.purposeTrustApplied === false);
  // T26 -- checkPurpose emailProtection but only serverAuth distrust present -> unaffected.
  var r26 = await run([await leafAt(AFTER)], { time: T2027, trustAnchors: taSA, checkPurpose: "emailProtection" });
  check("T26 wrong-purpose distrust key -> unaffected", r26.valid === true);
  // T27 -- a PRESENT-but-malformed distrustAfter (an Invalid Date) must fail CLOSED.
  // An Invalid Date is instanceof Date, but `notBefore > InvalidDate` is NaN-false,
  // so the distrust restriction would silently NOT apply and a leaf that should be
  // distrusted passes -- the NaN-Date fail-open. The malformed caller config is a
  // config-time reject (guard.time.assertValid), not a silent bypass.
  var taBad = withMeta({ distrustAfter: { serverAuth: new Date("not-a-date") } });
  check("T27 malformed distrustAfter (Invalid Date) -> path/bad-input",
    (await codeOf(run([await leafAt(AFTER)], { time: T2027, trustAnchors: taBad, checkPurpose: "serverAuth" }))) === "path/bad-input");

  // T27 -- checkPurpose is an UNREGISTERED canonical dotted OID: oid.name returns
  // undefined, so it resolves through the fallback to the dotted string ITSELF,
  // which is then consumed as the index into the anchor's per-purpose trust map. A
  // delegator for that dotted purpose -> valid; a non-delegator -> not trusted.
  // CP_PURPOSE is a canonical dotted OID with NO registered name (a private-arc
  // sentinel that no test aliases): oid.name returns undefined, so checkPurpose
  // resolves through the fallback to the dotted string itself, which is then
  // consumed as the index into the anchor's per-purpose trust map. The computed
  // key guarantees the map key equals the resolved checkPurpose regardless of the
  // literal, so a delegator entry -> valid and a non-delegator -> not trusted.
  var CP_PURPOSE = "1.3.6.1.4.1.99999.424242";
  function purposesFor(v) { var p = {}; p[CP_PURPOSE] = v; return p; }
  var r27ok = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: withMeta({ purposes: purposesFor(true) }), checkPurpose: CP_PURPOSE });
  check("T27 unregistered dotted checkPurpose trusted via fallback -> valid", r27ok.valid === true);
  var r27no = await run([await leafAt(BEFORE)], { time: T2027, trustAnchors: withMeta({ purposes: purposesFor(false) }), checkPurpose: CP_PURPOSE });
  check("T27 unregistered dotted checkPurpose not a delegator -> purpose-not-trusted", r27no.valid === false && failCodes(r27no).indexOf("path/purpose-not-trusted") !== -1);
}

// ---------------------------------------------------------------------------
// CRL DistributionPoint<->IDP correspondence (RFC 5280 §6.3.3(b)(2)(i)) —
// a full-scope-for-its-partition shard CRL can establish "good" (D1-D13, D18).
// Monotone: the change only ADDS "good" for a corresponding + full-reason +
// current + verified shard; it never removes a "revoked" and never says "good"
// where the coarse interim reason mask is not all-reasons.
// ---------------------------------------------------------------------------
async function testCrlDpIdpCorrespondence() {
  var anchor = await mkAnchor("ed25519", "Root");
  var DSER = 4242n;
  var URL1 = "http://crl.example/a.crl", URL2 = "http://crl.example/b.crl";
  var someReasons = Buffer.from([0x06, 0x40]); // keyCompromise only
  function chk(crls, extra) {
    return Object.assign({ time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker(crls) }, extra || {});
  }
  var leafDp = await mkCert({ subject: "DpLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: DSER,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)]))])] });

  // D1 — a corresponding, full-reason, current, verified shard establishes GOOD
  // (the gap this closes: previously any IDP distributionPoint meant
  // revocation-only, so a sharded CRL could never say "good").
  var crlD1 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(1), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]) })] });
  var rD1 = await run([leafDp], chk([crlD1]));
  check("D1 corresponding full-reason shard establishes good", rD1.valid === true);

  // D2 — a non-corresponding shard stays UNDETERMINED (never falsely good).
  var crlD2 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(2), idpExt({ distributionPoint: dpnFull([gnUri(URL2)]) })] });
  var rD2 = await run([leafDp], chk([crlD2]));
  check("D2 non-corresponding shard undetermined", rD2.valid === false && failCodes(rD2).indexOf("path/revocation-undetermined") !== -1);

  // D3 — a corresponding shard LISTING the serial -> revoked (the good-path
  // flip must not break the revoked path).
  var crlD3 = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: DSER }], extensions: [crlNumberExt(3), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]) })] });
  var rD3 = await run([leafDp], chk([crlD3]));
  check("D3 corresponding shard listing the serial revokes", rD3.valid === false && failCodes(rD3).indexOf("path/revoked") !== -1);

  // D4 — a NON-corresponding shard listing the serial still revokes, even
  // under softFail: serials are unique per issuer, so a listed serial is a
  // genuine revocation (deliberate hardening beyond the RFC minimum).
  var crlD4 = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: DSER }], extensions: [crlNumberExt(4), idpExt({ distributionPoint: dpnFull([gnUri(URL2)]) })] });
  var rD4 = await run([leafDp], chk([crlD4], { softFail: true }));
  check("D4 non-corresponding shard listing the serial revokes", rD4.valid === false && failCodes(rD4).indexOf("path/revoked") !== -1);

  // D5 — corresponding + onlySomeReasons: revocation-only under the coarse
  // rule (§6.3.3(d)(1)/(d)(2): the interim mask is below all-reasons).
  var crlD5 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(5), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]), onlySomeReasons: someReasons })] });
  var rD5 = await run([leafDp], chk([crlD5]));
  check("D5 corresponding + onlySomeReasons cannot establish good", rD5.valid === false && failCodes(rD5).indexOf("path/revocation-undetermined") !== -1);

  // D6 — ...but a reason-scoped corresponding shard still reveals a revocation.
  var crlD6 = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: DSER, exts: [reasonCodeExt(1)] }], extensions: [crlNumberExt(6), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]), onlySomeReasons: someReasons })] });
  var rD6 = await run([leafDp], chk([crlD6]));
  check("D6 reason-scoped corresponding shard reveals a revocation", rD6.valid === false && failCodes(rD6).indexOf("path/revoked") !== -1);

  // D7 — the CERT's matched DP carries `reasons`: §6.3.3(d)(3) sets the
  // interim mask to the DP reasons — below all-reasons, so revocation-only.
  var leafDpReasons = await mkCert({ subject: "DpLeafR", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)]), someReasons)])] });
  var crlD7 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(7), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]) })] });
  var rD7 = await run([leafDpReasons], chk([crlD7]));
  check("D7 cert DP reasons -> revocation-only", rD7.valid === false && failCodes(rD7).indexOf("path/revocation-undetermined") !== -1);

  // D8 — nameRelativeToCRLIssuer on BOTH sides, byte-identical RDN -> GOOD
  // (both fragments append to the same base DN: the checker already gates
  // crl.issuer == cert.issuer and rejects indirect CRLs).
  var relAtv = atv("2.5.4.3", "Shard1");
  var leafRel = await mkCert({ subject: "RelLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [cdpExt([distPoint(dpnRel([relAtv]))])] });
  var crlD8 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(8), idpExt({ distributionPoint: dpnRel([relAtv]) })] });
  var rD8 = await run([leafRel], chk([crlD8]));
  check("D8 identical-RDN correspondence establishes good", rD8.valid === true);

  // D9 — MIXED DPN forms (fullName vs nameRelativeToCRLIssuer) never
  // correspond: cross-form resolution against the issuer DN is not attempted
  // (fail closed; deferred until an operator needs it).
  var crlD9 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(9), idpExt({ distributionPoint: dpnRel([relAtv]) })] });
  var rD9 = await run([leafDp], chk([crlD9]));
  check("D9 mixed DPN forms undetermined", rD9.valid === false && failCodes(rD9).indexOf("path/revocation-undetermined") !== -1);

  // D10a — a freshestCRL on the cert is decoded but INERT: it locates delta
  // CRLs only (§5.2.6) and must not feed the correspondence.
  var leafFreshest = await mkCert({ subject: "FrLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)]))]), freshestExt([distPoint(dpnFull([gnUri(URL2)]))])] });
  var rD10a = await run([leafFreshest], chk([crlD1]));
  check("D10a freshestCRL decode inert; corresponding shard still good", rD10a.valid === true);

  // D10b — a CORRESPONDING delta still fails closed to undetermined (no
  // base+delta merge; decoding freshestCRL/CDP must not enable a partial merge).
  var crlD10b = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(10), idpExt({ distributionPoint: dpnFull([gnUri(URL1)]) }), ext("2.5.29.27", true, b.integer(1n))] });
  var rD10b = await run([leafDp], chk([crlD10b]));
  check("D10b corresponding delta stays undetermined", rD10b.valid === false && failCodes(rD10b).indexOf("path/revocation-undetermined") !== -1);

  // D11 — behavior-preserving: a no-IDP full-scope CRL still establishes GOOD
  // for a cert that HAS a CDP (§6.3.3's fallback: a CRL not specified in any
  // DP is processed with an assumed DP naming the certificate issuer).
  var crlD11 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(11)] });
  var rD11 = await run([leafDp], chk([crlD11]));
  check("D11 full no-IDP CRL still establishes good for a cert with a CDP", rD11.valid === true);

  // D12 — (decision) a NON-critical IDP cannot vouch for its partition:
  // §5.2.5 describes the IDP as "a critical CRL extension" (descriptive, not
  // an imperative MUST), and a partition scope a non-supporting relying party
  // would ignore is not a scope to build "good" on — deliberate fail-closed
  // decision. The shard remains consultable for revocation.
  var crlD12 = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(12), ext("2.5.29.28", false, idpVal({ distributionPoint: dpnFull([gnUri(URL1)]) }))] });
  var rD12 = await run([leafDp], chk([crlD12]));
  check("D12 non-critical IDP cannot establish good", rD12.valid === false && failCodes(rD12).indexOf("path/revocation-undetermined") !== -1);

  // D13 — a malformed cert CDP (a DP with ONLY reasons violates "a
  // DistributionPoint MUST NOT consist of only the reasons field") fails
  // closed without crashing: DP-scoped shards stay revocation-only, the
  // full-CRL path is unaffected.
  var leafBadCdp = await mkCert({ subject: "BadCdpLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [ext("2.5.29.31", false, b.sequence([b.sequence([b.contextPrimitive(1, someReasons)])]))] });
  var rD13a = await run([leafBadCdp], chk([crlD1]));
  check("D13 malformed cert CDP: DP-scoped shard undetermined (no crash)", rD13a.valid === false && failCodes(rD13a).indexOf("path/revocation-undetermined") !== -1);
  var rD13b = await run([leafBadCdp], chk([crlD11]));
  check("D13 malformed cert CDP: full no-IDP CRL still good", rD13b.valid === true);

  // D18 — a malformed DPN inside the IDP leaves the CRL's scope UNKNOWN: the
  // shard is skipped as unusable, so it neither establishes good NOR reveals
  // a revocation (contrast D4, where a WELL-FORMED non-corresponding shard is
  // still consulted for revocation).
  var crlD18a = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: DSER }], extensions: [crlNumberExt(13), idpExt({ distributionPoint: b.contextConstructed(0, Buffer.alloc(0)) })] });
  var rD18a = await run([leafDp], chk([crlD18a]));
  check("D18 empty-fullName IDP DPN -> shard skipped (undetermined, not revoked)",
    rD18a.valid === false && failCodes(rD18a).indexOf("path/revocation-undetermined") !== -1 && failCodes(rD18a).indexOf("path/revoked") === -1);
  var crlD18b = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(14), idpExt({ distributionPoint: b.contextConstructed(2, gnUri(URL1)) })] });
  var rD18b = await run([leafDp], chk([crlD18b]));
  check("D18 non-[0]/[1] IDP DPN alternative -> shard skipped (undetermined)",
    rD18b.valid === false && failCodes(rD18b).indexOf("path/revocation-undetermined") !== -1);

  // D19 -- cRLDistributionPoints is a PROCESSED extension (the checker consults
  // it for the sec. 6.3.3 correspondence), so a CRITICAL instance (legal:
  // sec. 4.2.1.13 is only a SHOULD-non-critical) is recognized, not rejected as
  // an unrecognized critical extension.
  var leafCritDp = await mkCert({ subject: "CritDpLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [ext("2.5.29.31", true, b.sequence([distPoint(dpnFull([gnUri(URL1)]))]))] });
  var rD19 = await run([leafCritDp], { time: T2027, trustAnchors: anchor });
  check("D19 critical cRLDistributionPoints is recognized (processed)",
    rD19.valid === true && failCodes(rD19).indexOf("path/unrecognized-critical-extension") === -1);
  // D19b -- recognized means VALIDATED: a critical CDP whose value is malformed
  // (an empty SEQUENCE violates SIZE 1..MAX) fails typed on the structural
  // check, never passes the criticality gate unprocessed.
  var leafBadCritDp = await mkCert({ subject: "BadCritDpLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [ext("2.5.29.31", true, b.sequence([]))] });
  var rD19b = await run([leafBadCritDp], { time: T2027, trustAnchors: anchor });
  check("D19b malformed critical cRLDistributionPoints fails typed",
    rD19b.valid === false && failCodes(rD19b).indexOf("path/bad-crl-distribution-points") !== -1);
  // D19c -- freshestCRL stays OUT of the processed set: sec. 4.2.1.15 says the
  // extension MUST be non-critical, and the validator does not consult it (no
  // delta merge), so a critical instance keeps failing unrecognized-critical.
  var leafCritFresh = await mkCert({ subject: "CritFreshLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf",
    extensions: [ext("2.5.29.46", true, b.sequence([distPoint(dpnFull([gnUri(URL2)]))]))] });
  var rD19c = await run([leafCritFresh], { time: T2027, trustAnchors: anchor });
  check("D19c critical freshestCRL still unrecognized-critical (MUST be non-critical)",
    rD19c.valid === false && failCodes(rD19c).indexOf("path/unrecognized-critical-extension") !== -1);
}

// ---------------------------------------------------------------------------
// Adversarial coverage edges -- each vector drives a fail-closed / malformed /
// out-of-range branch of the shipped pki.path surface that the accept/reject
// suites above do not reach: signature-algorithm-parameter resolution faults
// (RSASSA-PSS + the fixed-shape check), the algorithm-confusion key read, the
// ECDSA DER->P1363 bridge rejections, the RFC 5280 sec. 4.2.1.10 name-form
// comparison edges (malformed mailbox / multi-"@" URI authority / IP length
// mismatch / directoryName prefix), the entry-point 6.1.1 seed + option
// validation, every prepareNext / 6.1.5-wrapup extension-decode fault, and the
// CRL / OCSP checker fail-closed skips (unusable IDP, critical CRL-entry
// extension, delegated-responder disqualifications).
var PSS_OID = "1.2.840.113549.1.1.10";
function _hashSeq(o) { return b.sequence([b.oid(o), b.nullValue()]); }
function _mgfSeq(inner) { return b.sequence([b.oid(OID_MGF1), _hashSeq(inner)]); }

// Re-wrap a signed certificate/CRL DER so its signature BIT STRING declares a
// NON-zero unused-bits count (not octet-aligned). The signature bytes are already
// going to fail verification; clearing the last content bit keeps the BIT STRING
// valid DER (unused bits must be zero) so the parser accepts it and the
// guard.crypto.isOctetAligned fail-closed check is what rejects it.
function reSignUnaligned(der) {
  var n = pki.asn1.decode(der);
  var body = Buffer.from(pki.asn1.read.bitString(n.children[2]).bytes);
  body[body.length - 1] &= 0xfe;
  return b.sequence([b.raw(n.children[0].bytes), b.raw(n.children[1].bytes), b.bitString(body, 1)]);
}

// The two verbs in this module spell the anchor option differently. validate takes
// `trustAnchor` and build takes `trustAnchors`, so a caller moving between them carries the
// wrong one without leaving the namespace. Each refuses the other's spelling and says which
// is which, instead of ignoring it and reporting a missing anchor the caller believes it gave.
async function testUnknownOptionsRefused() {
  var codeOf = async function (p) {
    try { await p; return null; } catch (e) { return e && e.code; }
  };
  var msgOf = async function (p) {
    try { await p; return ""; } catch (e) { return (e && e.message) || ""; }
  };
  var anchor = { name: "x", publicKey: Buffer.alloc(1), algorithm: "Ed25519" };

  check("validate refuses the removed singular trustAnchor",
        await codeOf(pki.path.validate([], { time: new Date(), trustAnchor: anchor })) === "path/bad-input");
  check("validate's refusal names the trustAnchors option it wants",
        /trustAnchors/.test(await msgOf(
          pki.path.validate([], { time: new Date(), trustAnchor: anchor }))));
  check("build refuses the removed singular trustAnchor",
        await codeOf(pki.path.build(Buffer.alloc(1), { time: new Date(), trustAnchor: anchor })) === "path/bad-input");
  check("build's refusal names the trustAnchors option it wants",
        /trustAnchors/.test(await msgOf(
          pki.path.build(Buffer.alloc(1), { time: new Date(), trustAnchor: anchor }))));
  check("validate refuses a misspelled option generally",
        await codeOf(pki.path.validate([], { time: new Date(), trustAnchors: anchor, softFale: true })) === "path/bad-input");
  // build forwards every validate option, so a validate-only option must still be accepted by
  // build. The union is what stops this gate rejecting the toolkit's own internal calls.
  // The assertion is on the message rather than the code: this fixture's leaf is not a
  // certificate, so the call fails with path/bad-input either way and the code alone cannot
  // tell which reason.
  check("build accepts a validate-only option it forwards",
        !/unknown option/.test(await msgOf(pki.path.build(Buffer.alloc(1), {
          time: new Date(), trustAnchors: [anchor], candidates: [], requiredEku: ["serverAuth"]
        }))));
}

async function testCoverageEdges() {
  var anchor = await mkAnchor("ed25519", "Root");
  var anchorEc = await mkAnchor("p256", "EcRoot");
  var R = [];
  async function cap(label, fn) {
    try {
      var res = await fn();
      if (res && typeof res.valid === "boolean") R.push({ label: label, valid: res.valid, codes: failCodes(res) });
      else if (res && typeof res.status === "string") R.push({ label: label, status: res.status });
      else R.push({ label: label, ret: String(res) });
    } catch (e) { R.push({ label: label, threw: (e && e.code) || (e && e.name) || String(e) }); }
  }

  // ---- RSASSA-PSS parameter resolution (a signatureAlgorithm bypass surface) --
  async function pssLeaf(paramsChild, subj) {
    var alg = paramsChild ? b.sequence([b.oid(PSS_OID), paramsChild]) : b.sequence([b.oid(PSS_OID)]);
    return run([await mkCert({ subject: subj, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: alg })], { time: T2027, trustAnchors: anchor });
  }
  await cap("206 PSS absent parameters", async function () { return pssLeaf(null, "Pss206"); });
  await cap("213 PSS param field not context-tagged", async function () { return pssLeaf(b.sequence([b.integer(1n)]), "Pss213"); });
  await cap("245 PSS mgf present but no hashAlgorithm", async function () { return pssLeaf(b.sequence([b.explicit(1, _mgfSeq(OID_SHA256))]), "Pss245"); });
  await cap("248 PSS mask-gen OID not mgf1", async function () { return pssLeaf(b.sequence([b.explicit(0, _hashSeq(OID_SHA256)), b.explicit(1, b.sequence([b.oid("1.2.840.113549.1.1.9"), _hashSeq(OID_SHA256)]))]), "Pss248"); });
  await cap("249 PSS mgf1 without inner hash", async function () { return pssLeaf(b.sequence([b.explicit(0, _hashSeq(OID_SHA256)), b.explicit(1, b.sequence([b.oid(OID_MGF1)]))]), "Pss249"); });
  await cap("239+252 PSS trailerField != 1", async function () { return pssLeaf(b.sequence([b.explicit(0, _hashSeq(OID_SHA256)), b.explicit(1, _mgfSeq(OID_SHA256)), b.explicit(3, b.integer(2n))]), "Pss252"); });

  // ---- fixed-shape signatureAlgorithm parameters (RFC 4055 / 5758 / 8410) -----
  await cap("267 RSA PKCS1 with absent params", async function () {
    return run([await mkCert({ subject: "P267", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: b.sequence([b.oid("1.2.840.113549.1.1.11")]) })], { time: T2027, trustAnchors: anchor });
  });
  await cap("268 Ed25519 with present params", async function () {
    return run([await mkCert({ subject: "P268", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", sigAlgOverride: b.sequence([b.oid("1.3.101.112"), b.nullValue()]) })], { time: T2027, trustAnchors: anchor });
  });

  // ---- 284 algorithm-confusion issuer-key read fault (one-shot sameKeyOid) ----
  await cap("284 malformed issuer SPKI for a sameKeyOid alg", async function () {
    var badAnchor = { name: anchor.name, publicKey: Buffer.from([0x30, 0x00]), algorithm: "1.3.101.112" };
    return (async function () {
      var leaf = await mkCert({ subject: "Akm284", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
      return run([leaf], { time: T2027, trustAnchors: badAnchor });
    })();
  });

  // ---- ECDSA DER->P1363 bridge rejections ------------------------------------
  await cap("298 ECDSA signature not a DER SEQUENCE", async function () {
    return run([await mkCert({ subject: "Ec298", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf", mutateSig: function () { return Buffer.from([0xff, 0x01, 0x02]); } })], { time: T2027, trustAnchors: anchorEc });
  });
  await cap("299 ECDSA signature not two INTEGERs", async function () {
    return run([await mkCert({ subject: "Ec299", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf", mutateSig: function () { return b.sequence([b.integer(1n)]); } })], { time: T2027, trustAnchors: anchorEc });
  });

  // ---- RFC 5280 sec. 4.2.1.10 name-form comparison edges ----------------------
  async function ncCase(permitted, excluded, leafSanGns, leafSubject) {
    var inter = await mkCert({ subject: "NcI", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([ncExt(permitted, excluded)]) });
    var leaf = await mkCert({ subject: leafSubject || "NcL", issuer: "NcI", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: leafSanGns ? [sanExt(leafSanGns)] : [] });
    return run([inter, leaf], { time: T2027, trustAnchors: anchor });
  }
  await cap("401+544 rfc822 SAN without '@' vs host constraint", async function () { return ncCase([gnEmail("example.com")], null, [gnEmail("noatsign")]); });
  await cap("418 rfc822 SAN without '@' vs full-mailbox constraint", async function () { return ncCase([gnEmail("user@example.com")], null, [gnEmail("noat")]); });
  await cap("426 rfc822 SAN with empty host", async function () { return ncCase([gnEmail("example.com")], null, [gnEmail("user@")]); });
  // A dNSName constraint that is a bare dot names the root of the namespace, so it matches every
  // name, and an EMPTY base names the same root: sec. 4.2.1.10 satisfies the constraint by adding
  // zero or more labels to its left-hand side. A certificate carrying either is compared as the
  // certificate wrote it. A caller still cannot SEED either, because a seed that permits everything
  // is a restriction the caller believes they applied; that door is guard.name.constraintBaseRefusal
  // and is separate from decoding a certificate's own extension.
  await cap("441 bare-dot dNSName permitted constraint matches all", async function () { return ncCase([gnDns(".")], null, [gnDns("anything.example")]); });
  await cap("441 empty dNSName permitted constraint matches all", async function () { return ncCase([gnDns("")], null, [gnDns("anything.example")]); });
  await cap("441 empty dNSName permitted seed refused", async function () {
    var leaf = await mkCert({ subject: "Empty441", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [sanExt([gnDns("anything.example")])] });
    return run([leaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 2, base: "" }] });
  });
  await cap("442 leading-dot dNSName permitted matches subdomain", async function () { return ncCase([gnDns(".example.com")], null, [gnDns("www.example.com")]); });
  await cap("488 URI SAN multi-'@' authority", async function () { return ncCase([gnUri("example.com")], null, [gnUri("http://a@b@evil.example/")]); });
  await cap("496 IPv4 constraint vs IPv6 SAN length mismatch", async function () { return ncCase([gnIp([192, 168, 0, 0, 255, 255, 0, 0])], null, [gnIp([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]); });
  await cap("523 directoryName constraint longer than subject", async function () { return ncCase([gnDirectoryName(nameDer([b.set([atv("2.5.4.3", "A")]), b.set([atv("2.5.4.11", "OU1")])]))], null, null, "SingleCN523"); });
  await cap("525 directoryName constraint RDN mismatch", async function () { return ncCase([gnDirectoryName(nameDer("ConstraintCN"))], null, null, "DifferentCN525"); });

  // ---- 6.1.1(b,c) subtree-seed base validation (isSubtreeBaseValid) -----------
  var plainLeaf = await mkCert({ subject: "SeedLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  var seedName2 = pki.schema.x509.parse(await mkCert({ subject: "Seed668", issuer: "Seed668", signWith: "ed25519" })).subject;
  var leaf668 = await mkCert({ subject: [b.set([atv("2.5.4.3", "Seed668")]), b.set([atv("2.5.4.11", "Unit")])], issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  await cap("666 iPAddress seed 8-octet base accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 7, base: Buffer.from([10, 0, 0, 0, 255, 0, 0, 0]) }] }); });
  await cap("666 iPAddress seed 4-octet base rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 7, base: Buffer.from([10, 0, 0, 0]) }] }); });
  await cap("668 directoryName seed Name base accepted", async function () { return run([leaf668], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 4, base: seedName2 }] }); });
  await cap("668 directoryName seed non-Name base rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 4, base: {} }] }); });
  await cap("669 registeredID seed base accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 8, base: "1.2.3.4" }] }); });
  await cap("669 default-form seed undefined base rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 5 }] }); });
  // A seed is refused unless the comparison it names can reach a verdict. A base outside the form
  // its tag names either matches nothing, so an exclusion keeps nothing out, or matches everything,
  // so a permitted subtree restricts nothing.
  await cap("670 dNSName seed a host name cannot hold rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 2, base: "https://example.com" }] }); });
  await cap("670 rfc822Name seed with two at-signs rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 1, base: "a@b@example.com" }] }); });
  await cap("670 rfc822Name seed host base accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 1, base: "example.com" }] }); });
  await cap("670 URI seed that is a URI rather than a host rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 6, base: "https://example.com" }] }); });
  await cap("670 URI seed host base accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 6, base: "example.com" }] }); });
  await cap("670 directoryName seed attribute value that is not a string rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 4, base: { rdns: [[{ type: "2.5.4.3", value: NaN }]] } }] }); });
  await cap("670 directoryName seed attribute value carrying a control byte rejected", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialExcludedSubtrees: [{ tag: 4, base: { rdns: [[{ type: "2.5.4.3", value: "A" + String.fromCharCode(0) + "B" }]] } }] }); });

  // ---- 838 malformed extendedKeyUsage under requiredEku ----------------------
  await cap("838 malformed EKU with requiredEku", async function () {
    return run([await mkCert({ subject: "Eku838", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.37", false, b.integer(1n))] })], { time: T2027, trustAnchors: anchor, requiredEku: ["1.3.6.1.5.5.7.3.1"] });
  });

  // ---- prepareNext extension-decode faults on an intermediate (i != n) -------
  async function interCase(interExts) {
    var inter = await mkCert({ subject: "MInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: interExts });
    var leaf = await mkCert({ subject: "MLeaf", issuer: "MInter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
    return run([inter, leaf], { time: T2027, trustAnchors: anchor });
  }
  await cap("860 intermediate malformed policyMappings", async function () { return interCase(caExts([ext("2.5.29.33", false, b.integer(5n))])); });
  await cap("889 intermediate malformed policyConstraints", async function () { return interCase(caExts([ext("2.5.29.36", true, b.integer(5n))])); });
  await cap("893 intermediate policyConstraints requireExplicitPolicy clamps", async function () {
    return (async function () {
      var inter = await mkCert({ subject: "PcInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: caExts([pcExt({ requireExplicitPolicy: 0 }), cpExt(["1.3.6.1.4.1.99999.1"])]) });
      var leaf = await mkCert({ subject: "PcLeaf", issuer: "PcInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", extensions: [cpExt(["1.3.6.1.4.1.99999.1"])] });
      return run([inter, leaf], { time: T2027, trustAnchors: anchor });
    })();
  });
  await cap("898 intermediate malformed inhibitAnyPolicy", async function () { return interCase(caExts([ext("2.5.29.54", true, b.sequence([]))])); });
  await cap("906 intermediate malformed basicConstraints", async function () { return interCase([kuExt([KU_KEY_CERT_SIGN]), ext("2.5.29.19", true, b.integer(5n))]); });
  await cap("926 intermediate malformed keyUsage", async function () { return interCase([bcExt(true), ext("2.5.29.15", true, b.sequence([]))]); });

  // ---- 6.1.5 wrap-up extension-decode faults on the target cert (i == n) -----
  await cap("1234 target malformed policyConstraints", async function () { return run([await mkCert({ subject: "T1234", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.36", true, b.integer(5n))] })], { time: T2027, trustAnchors: anchor }); });
  await cap("1246 target malformed policyMappings", async function () { return run([await mkCert({ subject: "T1246", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.33", false, b.integer(5n))] })], { time: T2027, trustAnchors: anchor }); });
  await cap("1256 target malformed nameConstraints", async function () { return run([await mkCert({ subject: "T1256", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.30", true, b.integer(5n))] })], { time: T2027, trustAnchors: anchor }); });
  await cap("1260 target malformed inhibitAnyPolicy", async function () { return run([await mkCert({ subject: "T1260", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", extensions: [ext("2.5.29.54", true, b.sequence([]))] })], { time: T2027, trustAnchors: anchor }); });

  // ---- validate() entry-point validation -------------------------------------
  var e1Leaf = await mkCert({ subject: "E1", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  await cap("1055+1062+1065 no opts + DER path element", async function () { return pki.path.validate([e1Leaf]); });
  await cap("1056 non-array path", async function () { return pki.path.validate("nope", { time: T2027, trustAnchors: anchor }); });
  await cap("1102 requiredEku non-string entry", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, requiredEku: [123] }); });
  await cap("1119 checkPurpose non-string", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, checkPurpose: 123 }); });
  var directLeaf = await mkCert({ subject: "DirectCP", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf" });
  await cap("1122 checkPurpose dotted OID normalized", async function () { return run([directLeaf], { time: T2027, trustAnchors: anchor, checkPurpose: "1.3.6.1.5.5.7.3.1" }); });

  // ---- verifier / revocationChecker that throw -------------------------------
  await cap("1160 custom verifier throws", async function () { return run([directLeaf], { time: T2027, trustAnchors: anchor, verifier: { verify: function () { throw new Error("boom"); } } }); });
  await cap("1198 revocationChecker throws", async function () { return run([directLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: { check: function () { throw new Error("boom"); } } }); });

  // ---- 1179 name chaining over a control-byte issuer DN ----------------------
  await cap("1179 control-byte issuer DN fails name chaining", async function () {
    var badIssuer = [b.set([atv("2.5.4.3", "Bad" + String.fromCharCode(1) + "CA")])];
    return (async function () {
      var leaf = await mkCert({ subject: "CtrlLeaf", issuer: badIssuer, signWith: "ed25519", subjectKeys: "ed25519leaf" });
      return run([leaf], { time: T2027, trustAnchors: anchor });
    })();
  });

  // ---- CRL checker fail-closed edges -----------------------------------------
  var crlLeaf = await mkCert({ subject: "CrlEdgeLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5001n, extensions: [cdpExt([distPoint(dpnFull([gnUri("http://crl.example/a")]))])] });
  await cap("1393 IDP distributionPoint wrapping two DPNs", async function () {
    var crl2 = mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(30), idpExt({ distributionPoint: Buffer.concat([dpnFull([gnUri("http://crl.example/a")]), dpnFull([gnUri("http://crl.example/b")])]) })] });
    return (async function () { return run([crlLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([await crl2]) }); })();
  });
  await cap("1498 crlChecker() no-arg -> undetermined", async function () { return run([crlLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker() }); });
  await cap("1498 crlChecker with pre-parsed CRL -> revoked", async function () {
    return (async function () {
      var parsedCrl = pki.schema.crl.parse(await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 5001n }] }));
      return run([crlLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([parsedCrl]) });
    })();
  });
  await cap("1594 critical unknown CRL-entry extension -> unusable", async function () {
    return (async function () {
      var crlE = await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 5001n, exts: [ext("1.3.6.1.4.1.99999.55", true, b.octetString(Buffer.from([1])))] }], extensions: [crlNumberExt(31)] });
      return run([crlLeaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlE]) });
    })();
  });
  // 1438/1439 cert DistributionPoint cRLIssuer gating (correspondingCertDp)
  await cap("1439 cert DP cRLIssuer names another party -> revocation-only", async function () {
    return (async function () {
      var dp = b.sequence([b.contextConstructed(0, dpnFull([gnUri("http://crl.example/a")])), b.contextConstructed(2, gnDirectoryName(nameDer("OtherCA")))]);
      var leafCi = await mkCert({ subject: "CrlIssuerLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5101n, extensions: [ext("2.5.29.31", false, b.sequence([dp]))] });
      var crlCi = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(32), idpExt({ distributionPoint: dpnFull([gnUri("http://crl.example/a")]) })] });
      return run([leafCi], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCi]) });
    })();
  });
  await cap("1438 cert DP without distributionPoint (cRLIssuer only) -> revocation-only", async function () {
    return (async function () {
      var dp = b.sequence([b.contextConstructed(2, gnDirectoryName(nameDer("Root")))]);
      var leafCi = await mkCert({ subject: "CrlIssuerOnlyLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5102n, extensions: [ext("2.5.29.31", false, b.sequence([dp]))] });
      var crlCi = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(33), idpExt({ distributionPoint: dpnFull([gnUri("http://crl.example/a")]) })] });
      return run([leafCi], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCi]) });
    })();
  });
  // 1466 the cRLIssuer directoryName carries an embedded control byte, so the RFC 5280 sec. 7.1
  // DN comparison (dnEqual, via guard.name) REJECTS it and crlIssuerNamesIssuer swallows the
  // fault to false: a malformed indirect-CRL issuer name never corresponds, its DP is excluded,
  // and the shard cannot establish non-revocation (fail closed to undetermined). Drives the
  // crlIssuerNamesIssuer catch explicitly, distinct from the valid-mismatch path above.
  await cap("1466 cert DP cRLIssuer is a control-byte directoryName -> excluded, revocation-only", async function () {
    return (async function () {
      var badCrlIssuer = nameDer([b.set([atv("2.5.4.3", "R" + String.fromCharCode(1) + "oot")])]);
      var dp = b.sequence([b.contextConstructed(0, dpnFull([gnUri("http://crl.example/a")])), b.contextConstructed(2, gnDirectoryName(badCrlIssuer))]);
      var leafCi = await mkCert({ subject: "CrlIssuerCtrlByteLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5103n, extensions: [ext("2.5.29.31", false, b.sequence([dp]))] });
      var crlCi = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(34), idpExt({ distributionPoint: dpnFull([gnUri("http://crl.example/a")]) })] });
      return run([leafCi], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCi]) });
    })();
  });

  // ---- OCSP checker fail-closed edges (standalone check surface) --------------
  var caKeys = await ensureKeys("ed25519");
  var caCert = pki.schema.x509.parse(await mkCert({ subject: "Root", issuer: "Root", signWith: "ed25519", serial: 1n }));
  var ocspLeaf = pki.schema.x509.parse(await mkCert({ subject: "OcspEdgeLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 700n }));
  var issuerArg = { workingPublicKey: caKeys.spki, workingIssuerName: caCert.subject, issuerCert: caCert };
  var octx = { time: T2027, historicalMode: false };
  function goodSingle700(extra) { return Object.assign({ issuerName: "Root", issuerKeyAlg: "ed25519", serial: 700, status: "good" }, extra || {}); }
  var delegateOk = await mkCert({ subject: "OcspResponder", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 50n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });

  await cap("1932 ocspChecker() no-arg -> undetermined", async function () { return run([e1Leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.ocspChecker() }); });
  await cap("1962 non-successful OCSP response -> undetermined", async function () {
    return (async function () {
      var o = await mkOcsp({ responseStatus: 3 });
      return run([e1Leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.ocspChecker([o]) });
    })();
  });
  await cap("1948 unreadable issuer key -> unknown", async function () {
    return (async function () {
      var o = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, { workingPublicKey: Buffer.from([0x30, 0x00]), workingIssuerName: caCert.subject, issuerCert: null }, octx);
    })();
  });
  await cap("1853 garbage embedded responder cert -> unknown", async function () {
    return (async function () {
      var o = await mkOcsp({ responderID: { byName: "OcspResponder" }, signWith: "p256", certs: [b.sequence([b.integer(1n)])], single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
    })();
  });
  await cap("1859 responder cert does not identify responderID -> unknown", async function () {
    return (async function () {
      var o = await mkOcsp({ responderID: { byName: "SomeoneElse" }, signWith: "p256", certs: [delegateOk], single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
    })();
  });
  await cap("1866 delegate signature does not verify -> unknown", async function () {
    return (async function () {
      var d = await mkCert({ subject: "SigFailResp", issuer: "Root", signWith: "ed25519i", subjectKeys: "p256", serial: 701n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });
      var o = await mkOcsp({ responderID: { byName: "SigFailResp" }, signWith: "p256", certs: [d], single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
    })();
  });
  await cap("1872 delegate malformed EKU -> unknown", async function () {
    return (async function () {
      var d = await mkCert({ subject: "BadEkuResp", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 702n, extensions: [ext("2.5.29.37", false, b.integer(1n)), nocheckExt()] });
      var o = await mkOcsp({ responderID: { byName: "BadEkuResp" }, signWith: "p256", certs: [d], single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
    })();
  });
  await cap("1879 delegate malformed keyUsage -> unknown", async function () {
    return (async function () {
      var d = await mkCert({ subject: "BadKuResp", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 703n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), ext("2.5.29.15", false, b.sequence([])), nocheckExt()] });
      var o = await mkOcsp({ responderID: { byName: "BadKuResp" }, signWith: "p256", certs: [d], single: [goodSingle700()] });
      return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
    })();
  });

  // ---- 268b ECDSA signatureAlgorithm carrying a (forbidden) NULL parameters ---
  // RFC 3279 sec. 2.2.3 and RFC 5758 sec. 3.2 both say the encoding MUST omit the
  // parameters field for an ECDSA signature algorithm, so the x509 parser refuses
  // it, the way it already refuses EdDSA-with-parameters in the 268 case. The
  // shape was refused before this too, but a layer later, at resolveDescriptor.
  await cap("268b ECDSA sigAlg with NULL params", async function () {
    return run([await mkCert({ subject: "Ecdsa268b", issuer: "EcRoot", signWith: "p256", subjectKeys: "ed25519leaf", sigAlgOverride: b.sequence([b.oid("1.2.840.10045.4.3.2"), b.nullValue()]) })], { time: T2027, trustAnchors: anchorEc });
  });

  // ---- 488 URI SAN with a SINGLE-'@' authority (userinfo stripped to host) -----
  // The existing 488 case is a MULTI-'@' authority (uriHost fails closed before
  // the slice); this drives the single-'@' branch that strips the userinfo.
  await cap("488b URI SAN single-'@' authority within a URI subtree", async function () { return ncCase([gnUri("host.example.com")], null, [gnUri("http://user@host.example.com/")]); });

  // ---- 665/666 subtree-seed base validation for the string + Uint8Array forms --
  await cap("665 rfc822Name (tag 1) string seed accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 1, base: "user@host.example" }] }); });
  await cap("665 URI (tag 6) string seed accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 6, base: "host.example" }] }); });
  await cap("666 iPAddress seed base as a plain Uint8Array accepted", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, initialPermittedSubtrees: [{ tag: 7, base: new Uint8Array([10, 0, 0, 0, 255, 0, 0, 0]) }] }); });

  // ---- 812 a certificate whose own SPKI carries explicit key parameters --------
  // An EC subject key SPKI states its namedCurve as AlgorithmIdentifier
  // parameters, so updateWorkingKey copies them rather than inheriting/clearing.
  await cap("812 EC subject-key parameters copied into the working key", async function () { return run([await mkCert({ subject: "EcKeyLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "p256", serial: 812n })], { time: T2027, trustAnchors: anchor }); });

  // ---- 1124 checkPurpose is a canonical dotted OID with no registered name -----
  await cap("1124 unregistered dotted checkPurpose kept as the dotted OID", async function () { return run([plainLeaf], { time: T2027, trustAnchors: anchor, checkPurpose: "1.3.6.1.4.1.99999.77" }); });

  // ---- composite ML-DSA keyUsage gate at the leaf (draft sec. 5.2) ------------
  // 475 a composite-keyed leaf with NO keyUsage places no restriction (RFC 5280
  // sec. 4.2.1.3): compositeKeyUsageCheck returns ok, the ed25519 anchor signs the
  // leaf so the signature verifies, and the 1-cert path is valid.
  await cap("475 composite-keyed leaf without keyUsage -> path valid", async function () {
    return run([await mkCert({ subject: "CompNoKu", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", spki: compositeSpki() })], { time: T2027, trustAnchors: anchor });
  });
  // 481 a composite keyUsage asserting ONLY a reserved bit (>= 9) decodes with every
  // NAMED flag false: it clears the encryption gate but asserts no signature bit, so
  // the sec. 5.2 signature-only rule rejects the composite key. (bit 9: 03 03 06 00 40.)
  await cap("481 composite keyUsage asserts no signature bit -> rejected", async function () {
    return run([await mkCert({ subject: "CompBit9", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", spki: compositeSpki(), extensions: [ext("2.5.29.15", true, b.bitString(Buffer.from([0x00, 0x40]), 6))] })], { time: T2027, trustAnchors: anchor });
  });

  // ---- ML-KEM keyUsage gate (RFC 9935 sec. 5) ---------------------------------
  // A certificate whose SPKI carries an id-ml-kem-* OID, IF it has a keyUsage
  // extension, MUST assert keyEncipherment as the ONLY key usage set. Absent
  // keyUsage places no restriction (RFC 5280 sec. 4.2.1.3). An ML-KEM key cannot
  // sign, so the cert is always signed by a non-KEM issuer key.
  var KU_KEY_ENCIPHERMENT = 2, KU_NON_REPUDIATION = 1, KU_DATA_ENCIPHERMENT = 3, KU_KEY_AGREEMENT = 4;
  var mlkemSpki = nodeCrypto.generateKeyPairSync("ml-kem-768").publicKey.export({ format: "der", type: "spki" });
  function kemLeaf(subj, kuBits) {
    var o = { subject: subj, issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", spki: mlkemSpki };
    if (kuBits) o.extensions = [kuExt(kuBits)];
    return mkCert(o);
  }
  await cap("9935 ML-KEM leaf keyUsage=keyEncipherment only -> valid", async function () {
    return run([await kemLeaf("KemOk", [KU_KEY_ENCIPHERMENT])], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf without keyUsage -> valid (unconstrained)", async function () {
    return run([await kemLeaf("KemNoKu", null)], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf keyUsage=digitalSignature -> rejected", async function () {
    return run([await kemLeaf("KemDs", [KU_DIGITAL_SIGNATURE])], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf keyUsage=digitalSignature+keyEncipherment -> rejected", async function () {
    return run([await kemLeaf("KemDsKe", [KU_DIGITAL_SIGNATURE, KU_KEY_ENCIPHERMENT])], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf keyUsage=keyAgreement -> rejected", async function () {
    return run([await kemLeaf("KemKa", [KU_KEY_AGREEMENT])], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf keyUsage=dataEncipherment -> rejected", async function () {
    return run([await kemLeaf("KemDe", [KU_DATA_ENCIPHERMENT])], { time: T2027, trustAnchors: anchor });
  });
  await cap("9935 ML-KEM leaf keyUsage=nonRepudiation -> rejected (keyEncipherment not set)", async function () {
    return run([await kemLeaf("KemNr", [KU_NON_REPUDIATION])], { time: T2027, trustAnchors: anchor });
  });
  // "the ONLY key usage set" binds unnamed bits too: keyEncipherment + a reserved
  // bit (>= 9) is not keyEncipherment-only.
  await cap("9935 ML-KEM leaf keyUsage=keyEncipherment+reserved bit 9 -> rejected", async function () {
    return run([await kemLeaf("KemBit9", [KU_KEY_ENCIPHERMENT, 9])], { time: T2027, trustAnchors: anchor });
  });
  // The gate runs at the INTERMEDIATE position too: an ML-KEM "CA" asserting
  // keyCertSign is rejected explicitly (its inability to sign also fails the
  // leaf's signature check; the includes-assertion pins the explicit code).
  await cap("9935 ML-KEM intermediate keyUsage=keyCertSign -> rejected", async function () {
    var kemCa = await mkCert({ subject: "KemCa", issuer: "Root", signWith: "ed25519", spki: mlkemSpki, extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
    var leaf = await mkCert({ subject: "KemCaLeaf", issuer: "KemCa", signWith: "ed25519", subjectKeys: "ed25519leaf" });
    return run([kemCa, leaf], { time: T2027, trustAnchors: anchor });
  });
  // A MALFORMED keyUsage extension on an ML-KEM leaf: the decode throws, and the gate maps it to
  // path/kem-key-usage rather than letting a raw error escape (kemKeyUsageCheck's catch arm).
  await cap("9935 ML-KEM leaf with a malformed (non-BIT-STRING) keyUsage -> rejected", async function () {
    return run([await mkCert({ subject: "KemBadKu", issuer: "Root", signWith: "ed25519", spki: mlkemSpki, extensions: [ext("2.5.29.15", true, b.integer(5))] })], { time: T2027, trustAnchors: anchor });
  });

  // ---- 1462 cert DistributionPoint cRLIssuer names a NON-directoryName ---------
  // crlIssuerNamesIssuer skips any cRLIssuer GeneralName that is not a
  // directoryName [4]; with no directoryName the DP never corresponds -> the
  // shard is consulted for revocation only (fail closed to undetermined).
  await cap("1462 cert DP cRLIssuer is a URI (not directoryName) -> revocation-only", async function () {
    var dp = b.sequence([b.contextConstructed(0, dpnFull([gnUri("http://crl.example/a")])), b.contextConstructed(2, gnUri("http://other.example/"))]);
    var leafCi = await mkCert({ subject: "CrlIssuerUriLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5110n, extensions: [ext("2.5.29.31", false, b.sequence([dp]))] });
    var crlCi = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(40), idpExt({ distributionPoint: dpnFull([gnUri("http://crl.example/a")]) })] });
    return run([leafCi], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCi]) });
  });

  // ---- 1465 cert DP cRLIssuer directoryName EQUALS the issuer, DP corresponds --
  // The cRLIssuer names the certificate issuer AND the DP names match the shard's
  // IDP: the shard is authoritative and, listing no revocation, establishes good.
  await cap("1465 cert DP cRLIssuer names the issuer + DP corresponds -> good", async function () {
    var dp = b.sequence([b.contextConstructed(0, dpnFull([gnUri("http://crl.example/a")])), b.contextConstructed(2, gnDirectoryName(nameDer("Root")))]);
    var leafCi = await mkCert({ subject: "CrlIssuerRootLeaf", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519leaf", serial: 5111n, extensions: [ext("2.5.29.31", false, b.sequence([dp]))] });
    var crlCi = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(41), idpExt({ distributionPoint: dpnFull([gnUri("http://crl.example/a")]) })] });
    return run([leafCi], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlCi]) });
  });

  // ---- 1744 a CRL whose signature BIT STRING is not octet-aligned -------------
  await cap("1744 CRL non-octet-aligned signature -> undetermined", async function () {
    var crlUn = reSignUnaligned(await mkCrl({ issuer: "Root", signWith: "ed25519", revoked: [{ serial: 9999n }] }));
    return run([e1Leaf], { time: T2027, trustAnchors: anchor, revocationChecker: pki.path.crlChecker([crlUn]) });
  });

  // ---- 1783+1788 delegate key inherits nothing (EC-no-params key, Ed25519 CA) --
  // The delegate omits its EC parameters but the issuing CA is Ed25519, so the
  // issuer cannot supply EC parameters (issuer OID != key OID): ocspResponderSpki
  // returns the (incomplete) SPKI unchanged and the response verify fails closed.
  await cap("1783+1788 delegate EC-no-params key under an Ed25519 CA -> unknown", async function () {
    var respKeys = await ensureKeys("p256i");
    var d = await mkCert({ subject: "InheritEdResp", issuer: "Root", signWith: "ed25519", spki: stripEcParams(respKeys.spki), serial: 721n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), kuExt([KU_DIGITAL_SIGNATURE]), nocheckExt()] });
    var o = await mkOcsp({ responderID: { byName: "InheritEdResp" }, signWith: "p256i", certs: [d], single: [goodSingle700()] });
    return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
  });

  // ---- 1823 a SingleResponse CertID naming an unsupported hash algorithm -------
  await cap("1823 CertID with an unsupported hash OID -> unknown", async function () {
    var o = await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle700({ hashOidOverride: "1.3.6.1.4.1.99999.99" })] });
    return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
  });

  // ---- 1847+1858 responderID byName is a control-byte DN (dnEqual throws) ------
  // The RFC 5280 sec. 7.1 comparison rejects an embedded control byte; the throw is
  // swallowed to "no match" both against the issuer (1847) and each embedded cert
  // (1858), so no authorized responder is resolved.
  await cap("1847+1858 control-byte responderID byName -> unknown", async function () {
    var badRid = [b.set([atv("2.5.4.3", "R" + String.fromCharCode(1) + "oot")])];
    var o = await mkOcsp({ responderID: { byName: badRid }, signWith: "ed25519", certs: [delegateOk], single: [goodSingle700()] });
    return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
  });

  // ---- 1863 embedded delegate whose ISSUER DN carries a control byte ----------
  // The delegate identifies the responderID, but dnEqual(delegate.issuer, issuer)
  // throws on the control byte, so the candidate is skipped (fail closed).
  await cap("1863 delegate control-byte issuer DN -> unknown", async function () {
    var badIssuer = [b.set([atv("2.5.4.3", "R" + String.fromCharCode(1) + "oot")])];
    var d = await mkCert({ subject: "CtrlIssuerResp", issuer: badIssuer, signWith: "ed25519", subjectKeys: "p256", serial: 722n, extensions: [ekuExt([EKU_OCSP_SIGNING], false), nocheckExt()] });
    var o = await mkOcsp({ responderID: { byName: "CtrlIssuerResp" }, signWith: "p256", certs: [d], single: [goodSingle700()] });
    return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
  });

  // ---- 1865 embedded delegate cert with a non-octet-aligned signature ---------
  await cap("1865 embedded delegate non-octet-aligned signature -> unknown", async function () {
    var o = await mkOcsp({ responderID: { byName: "OcspResponder" }, signWith: "p256", certs: [reSignUnaligned(delegateOk)], single: [goodSingle700()] });
    return pki.path.ocspChecker([o]).check(ocspLeaf, issuerArg, octx);
  });

  // ---- 1932 ocspChecker consumes an ALREADY-PARSED response object ------------
  await cap("1932 already-parsed OCSP response consumed as-is -> good", async function () {
    var parsedResp = pki.schema.ocsp.parseResponse(await mkOcsp({ responderID: { byName: "Root" }, signWith: "ed25519", single: [goodSingle700()] }));
    return pki.path.ocspChecker([parsedResp]).check(ocspLeaf, issuerArg, octx);
  });

  // Each scenario's fail-closed verdict, asserted against the shipped surface.
  // `code` = valid===false AND the per-check code is present; `valid` = a clean
  // accept; `throw` = an entry-point typed rejection; `status` = the standalone
  // revocation-checker verdict. 268 is guarded upstream by the x509 parser (an
  // EdDSA signatureAlgorithm carrying parameters never reaches resolveDescriptor).
  var UA = "path/unsupported-algorithm", NCU = "path/name-constraint-unsupported",
      NCNP = "path/name-constraint-not-permitted", BADPOL = "path/bad-policy",
      RUND = "path/revocation-undetermined", BADSIG = "path/bad-signature",
      BADIN = "path/bad-input", UNK = "unknown";
  var EXPECT = {
    "206 PSS absent parameters": { code: UA },
    "213 PSS param field not context-tagged": { code: UA },
    "245 PSS mgf present but no hashAlgorithm": { code: UA },
    "248 PSS mask-gen OID not mgf1": { code: UA },
    "249 PSS mgf1 without inner hash": { code: UA },
    "239+252 PSS trailerField != 1": { code: UA },
    "267 RSA PKCS1 with absent params": { code: UA },
    "268 Ed25519 with present params": { throw: "x509/bad-algorithm-parameters" },
    "284 malformed issuer SPKI for a sameKeyOid alg": { throw: "path/bad-input" },
    "298 ECDSA signature not a DER SEQUENCE": { code: BADSIG },
    "299 ECDSA signature not two INTEGERs": { code: BADSIG },
    "401+544 rfc822 SAN without '@' vs host constraint": { code: NCU },
    "418 rfc822 SAN without '@' vs full-mailbox constraint": { code: NCU },
    "426 rfc822 SAN with empty host": { code: NCU },
    "441 bare-dot dNSName permitted constraint matches all": { valid: true },
    "441 empty dNSName permitted constraint matches all": { valid: true },
    "441 empty dNSName permitted seed refused": { throw: BADIN },
    "670 dNSName seed a host name cannot hold rejected": { throw: BADIN },
    "670 rfc822Name seed with two at-signs rejected": { throw: BADIN },
    "670 rfc822Name seed host base accepted": { valid: true },
    "670 URI seed that is a URI rather than a host rejected": { throw: BADIN },
    "670 URI seed host base accepted": { valid: true },
    "670 directoryName seed attribute value that is not a string rejected": { throw: BADIN },
    "670 directoryName seed attribute value carrying a control byte rejected": { throw: BADIN },
    "442 leading-dot dNSName permitted matches subdomain": { valid: true },
    "488 URI SAN multi-'@' authority": { code: NCU },
    "496 IPv4 constraint vs IPv6 SAN length mismatch": { code: NCNP },
    "523 directoryName constraint longer than subject": { code: NCNP },
    "525 directoryName constraint RDN mismatch": { code: NCNP },
    "666 iPAddress seed 8-octet base accepted": { valid: true },
    "666 iPAddress seed 4-octet base rejected": { throw: BADIN },
    "668 directoryName seed Name base accepted": { valid: true },
    "668 directoryName seed non-Name base rejected": { throw: BADIN },
    "669 registeredID seed base accepted": { valid: true },
    "669 default-form seed undefined base rejected": { throw: BADIN },
    "838 malformed EKU with requiredEku": { code: "path/bad-extension-value" },
    "860 intermediate malformed policyMappings": { code: BADPOL },
    "889 intermediate malformed policyConstraints": { code: BADPOL },
    "893 intermediate policyConstraints requireExplicitPolicy clamps": { valid: true },
    "898 intermediate malformed inhibitAnyPolicy": { code: BADPOL },
    "906 intermediate malformed basicConstraints": { code: "path/bad-basic-constraints" },
    "926 intermediate malformed keyUsage": { code: "path/bad-key-usage" },
    "1234 target malformed policyConstraints": { code: BADPOL },
    "1246 target malformed policyMappings": { code: BADPOL },
    "1256 target malformed nameConstraints": { code: "path/bad-name-constraints" },
    "1260 target malformed inhibitAnyPolicy": { code: BADPOL },
    "1055+1062+1065 no opts + DER path element": { throw: BADIN },
    "1056 non-array path": { throw: BADIN },
    "1102 requiredEku non-string entry": { throw: BADIN },
    "1119 checkPurpose non-string": { throw: BADIN },
    "1122 checkPurpose dotted OID normalized": { valid: true },
    "1160 custom verifier throws": { code: BADSIG },
    // A checker that throws is a fault in the checker, not an undetermined status it reported: a
    // distinct code so an operator can tell their own broken checker from an unreachable responder.
    "1198 revocationChecker throws": { code: "path/revocation-checker-error" },
    "1179 control-byte issuer DN fails name chaining": { code: "path/name-chaining" },
    "1393 IDP distributionPoint wrapping two DPNs": { code: RUND },
    "1498 crlChecker() no-arg -> undetermined": { code: RUND },
    "1498 crlChecker with pre-parsed CRL -> revoked": { code: "path/revoked" },
    "1594 critical unknown CRL-entry extension -> unusable": { code: RUND },
    "1439 cert DP cRLIssuer names another party -> revocation-only": { code: RUND },
    "1438 cert DP without distributionPoint (cRLIssuer only) -> revocation-only": { code: RUND },
    "1466 cert DP cRLIssuer is a control-byte directoryName -> excluded, revocation-only": { code: RUND },
    "1932 ocspChecker() no-arg -> undetermined": { code: RUND },
    "1962 non-successful OCSP response -> undetermined": { code: RUND },
    "1948 unreadable issuer key -> unknown": { status: UNK },
    "1853 garbage embedded responder cert -> unknown": { status: UNK },
    "1859 responder cert does not identify responderID -> unknown": { status: UNK },
    "1866 delegate signature does not verify -> unknown": { status: UNK },
    "1872 delegate malformed EKU -> unknown": { status: UNK },
    "1879 delegate malformed keyUsage -> unknown": { status: UNK },
    "268b ECDSA sigAlg with NULL params": { throw: "x509/bad-algorithm-parameters" },
    "488b URI SAN single-'@' authority within a URI subtree": { valid: true },
    "665 rfc822Name (tag 1) string seed accepted": { valid: true },
    "665 URI (tag 6) string seed accepted": { valid: true },
    "666 iPAddress seed base as a plain Uint8Array accepted": { valid: true },
    "812 EC subject-key parameters copied into the working key": { valid: true },
    "1124 unregistered dotted checkPurpose kept as the dotted OID": { valid: true },
    "475 composite-keyed leaf without keyUsage -> path valid": { valid: true },
    "481 composite keyUsage asserts no signature bit -> rejected": { code: "path/composite-key-usage" },
    "9935 ML-KEM leaf keyUsage=keyEncipherment only -> valid": { valid: true },
    "9935 ML-KEM leaf without keyUsage -> valid (unconstrained)": { valid: true },
    "9935 ML-KEM leaf keyUsage=digitalSignature -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf keyUsage=digitalSignature+keyEncipherment -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf keyUsage=keyAgreement -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf keyUsage=dataEncipherment -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf keyUsage=nonRepudiation -> rejected (keyEncipherment not set)": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf keyUsage=keyEncipherment+reserved bit 9 -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM intermediate keyUsage=keyCertSign -> rejected": { code: "path/kem-key-usage" },
    "9935 ML-KEM leaf with a malformed (non-BIT-STRING) keyUsage -> rejected": { code: "path/kem-key-usage" },
    "1462 cert DP cRLIssuer is a URI (not directoryName) -> revocation-only": { code: RUND },
    "1465 cert DP cRLIssuer names the issuer + DP corresponds -> good": { valid: true },
    "1744 CRL non-octet-aligned signature -> undetermined": { code: RUND },
    "1783+1788 delegate EC-no-params key under an Ed25519 CA -> unknown": { status: UNK },
    "1823 CertID with an unsupported hash OID -> unknown": { status: UNK },
    "1847+1858 control-byte responderID byName -> unknown": { status: UNK },
    "1863 delegate control-byte issuer DN -> unknown": { status: UNK },
    "1865 embedded delegate non-octet-aligned signature -> unknown": { status: UNK },
    "1932 already-parsed OCSP response consumed as-is -> good": { status: "good" },
  };
  check("coverage-edges: every scenario has an expectation", R.length === Object.keys(EXPECT).length);
  R.forEach(function (r) {
    var exp = EXPECT[r.label] || {};
    var ok;
    if (exp.valid === true) ok = r.valid === true;
    else if (exp.code) ok = r.valid === false && (r.codes || []).indexOf(exp.code) !== -1;
    else if (exp.throw) ok = r.threw === exp.throw;
    else if (exp.status) ok = r.status === exp.status;
    else ok = false;
    check("path-edge: " + r.label, ok === true);
  });
}

// #74 trustAnchors (plural) is the canonical option; the singular trustAnchor is removed + rejected.
async function testTrustAnchorsPlural() {
  var anchor = await mkAnchor("ed25519", "Root");
  var inter = await mkCert({ subject: "Inter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var leaf = await mkCert({ subject: "Leaf", issuer: "Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
  check("#74 trustAnchors accepts an array of anchors", (await run([inter, leaf], { time: T2027, trustAnchors: [anchor] })).valid === true);
  check("#74 trustAnchors accepts a single anchor (not wrapped in an array)", (await run([inter, leaf], { time: T2027, trustAnchors: anchor })).valid === true);
  // the removed singular key is REFUSED and NAMED (fail closed, not silently ignored -- a fail-open today).
  var singErr = null;
  try { await run([inter, leaf], { time: T2027, trustAnchor: anchor }); } catch (e) { singErr = e; }
  check("#74 the removed singular trustAnchor is refused as an unknown option, naming it",
    singErr && singErr.code === "path/bad-input" && singErr.message.indexOf("trustAnchor") !== -1);
  // multi-anchor selection: the anchor whose subject issued the top path cert is chosen from the list.
  var other = await mkAnchor("ed25519", "OtherRoot");
  check("#74 selects the matching anchor from a multi-anchor list", (await run([inter, leaf], { time: T2027, trustAnchors: [other, anchor] })).valid === true);
  check("#74 selection is order-independent (matching anchor last)", (await run([inter, leaf], { time: T2027, trustAnchors: [anchor, other] })).valid === true);
  // two anchors share the subject DN "Root" but carry DIFFERENT keys (a rotated / cross-signed root);
  // the chain is signed by only one. A valid chain must not be rejected because the wrong same-name
  // anchor is tried first -- validate tries each, order-independent for validity.
  var sameNameWrongKey = await mkAnchor("ed25519i", "Root");   // name "Root", but the ed25519i key
  check("#74 a same-subject anchor with the wrong key does not shadow the right one (wrong first)",
    (await run([inter, leaf], { time: T2027, trustAnchors: [sameNameWrongKey, anchor] })).valid === true);
  check("#74 ...and with the wrong-key same-subject anchor last",
    (await run([inter, leaf], { time: T2027, trustAnchors: [anchor, sameNameWrongKey] })).valid === true);
  // no anchor in the list matches the chain terminus -> untrusted (valid false), not a throw.
  check("#74 a list with no matching anchor is untrusted (valid false)", (await run([inter, leaf], { time: T2027, trustAnchors: [other] })).valid === false);
  // a malformed anchor ANYWHERE in the list is refused, even when a valid matching anchor precedes it:
  // the complete array is normalized before any validation runs, so acceptance is not order-dependent.
  var malformed74 = { name: anchor.name };   // no publicKey / algorithm -> toAnchor refuses it
  var malErr = null;
  try { await run([inter, leaf], { time: T2027, trustAnchors: [anchor, malformed74] }); } catch (e) { malErr = e; }
  check("#74 a malformed anchor is refused even after a valid matching one (order-independent)",
    malErr && malErr.code === "path/bad-input");
  // an empty list / absent option fails closed.
  var emptyErr = null;
  try { await run([inter, leaf], { time: T2027, trustAnchors: [] }); } catch (e) { emptyErr = e; }
  check("#74 an empty trustAnchors list is refused", emptyErr && emptyErr.code === "path/bad-input");
}

// RFC 5280 sec. 7.1 compares two attribute values of a character-string type after the RFC 4518
// preparation, which transcodes each to Unicode first, so the string type an issuer wrote does not
// decide name chaining. The parsed Name gives a value of an attribute type the toolkit has no syntax
// for as #hex when it is not a UTF8String, and the chain must still link through the decoded text.
async function testChainingComparesDecodedText() {
  var T = pki.asn1.TAGS;
  function tlv(tag, text) { return pki.asn1.encodeTLV(0, false, tag, Buffer.from(text, "latin1")); }
  function nameWith(typeOid, valueTlv) {
    return [b.set([atv("2.5.4.3", "Text Root")]), b.set([b.sequence([b.oid(typeOid), valueTlv])])];
  }
  async function chain(typeOid, anchorValue, issuerValue) {
    var anchor = await mkAnchor("ed25519", nameWith(typeOid, anchorValue));
    var leaf = await mkCert({ subject: "Text Leaf", issuer: nameWith(typeOid, issuerValue), signWith: "ed25519", subjectKeys: "ed25519leaf" });
    var res = await run([leaf], { time: T2027, trustAnchors: anchor });
    return res.valid === true ? "valid" : failCodes(res).join(",");
  }
  var PRIVATE = "1.3.6.1.4.1.99999.7101";
  var FRIENDLY = pki.oid.byName("friendlyName");
  var r1 = await chain(PRIVATE, tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Acme"));
  check("a private attribute type: a PrintableString anchor value chains to a UTF8String issuer value with the same text (" + r1 + ")",
    r1 === "valid");
  var r2 = await chain(PRIVATE, b.utf8("Acme"), tlv(T.PRINTABLE_STRING, "Acme"));
  check("and in the other direction (" + r2 + ")", r2 === "valid");
  var r3 = await chain(PRIVATE, tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("acme  "));
  check("and under the caseIgnoreMatch preparation, which folds case and trims spaces (" + r3 + ")", r3 === "valid");
  // IA5String and NumericString are not DirectoryString alternatives (RFC 5280 sec. 4.1.2.4), so under a
  // type that does not name them as its syntax they compare as their encodings.
  var r4 = await chain(PRIVATE, tlv(T.PRINTABLE_STRING, "Acme"), tlv(T.IA5_STRING, "Acme"));
  check("a private attribute type: a PrintableString value does not chain to an IA5String value with the same text (" + r4 + ")",
    r4.indexOf("path/name-chaining") !== -1);
  var r5 = await chain(FRIENDLY, tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Acme"));
  check("an attribute type the toolkit assigns to another structure: PrintableString chains to UTF8String (" + r5 + ")",
    r5 === "valid");
  var r6 = await chain(PRIVATE, tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Other"));
  check("CONTROL: a private attribute type with different text fails path/name-chaining (" + r6 + ")",
    r6.indexOf("path/name-chaining") !== -1);
  var r7 = await chain(FRIENDLY, tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Other"));
  check("CONTROL: a toolkit-assigned type with different text fails path/name-chaining (" + r7 + ")",
    r7.indexOf("path/name-chaining") !== -1);
  var r8 = await chain(PRIVATE, b.octetString(Buffer.from("Acme")), b.utf8("Acme"));
  check("CONTROL: an OCTET STRING value does not equal a UTF8String value with the same octets (" + r8 + ")",
    r8.indexOf("path/name-chaining") !== -1);
  var r9 = await chain(PRIVATE, b.octetString(Buffer.from("Acme")), b.octetString(Buffer.from("Acme")));
  check("CONTROL: identical OCTET STRING values chain (" + r9 + ")", r9 === "valid");
  // The parsed OCTET STRING value is the #hex of its encoding. A UTF8String whose text is that same
  // #hex spelling is text, and text never equals an encoding.
  var octetHex = "#" + b.octetString(Buffer.from("Acme")).toString("hex");
  var r9a = await chain(PRIVATE, b.octetString(Buffer.from("Acme")), b.utf8(octetHex));
  check("CONTROL: an OCTET STRING value does not equal a UTF8String whose text is its #hex spelling (" + r9a + ")",
    r9a.indexOf("path/name-chaining") !== -1);
  var r9b = await chain(PRIVATE, b.utf8(octetHex), b.octetString(Buffer.from("Acme")));
  check("CONTROL: and in the other direction (" + r9b + ")", r9b.indexOf("path/name-chaining") !== -1);
  var r10 = await chain(pki.oid.byName("x121Address"), tlv(T.NUMERIC_STRING, "1 23"), tlv(T.PRINTABLE_STRING, "123"));
  check("CONTROL: x121Address NumericString chains to a PrintableString value under numericStringMatch (" + r10 + ")",
    r10 === "valid");
  var r11 = await chain(PRIVATE, tlv(T.NUMERIC_STRING, "123"), tlv(T.PRINTABLE_STRING, "123"));
  check("a private attribute type: a NumericString value does not chain to a PrintableString value with the same text (" + r11 + ")",
    r11.indexOf("path/name-chaining") !== -1);

  // A directoryName name constraint compares through the same rule.
  async function constrained(permittedValue, subjectValue) {
    var anchor = await mkAnchor("ed25519", "NC Root");
    var permitted = nameDer([b.set([b.sequence([b.oid(PRIVATE), permittedValue])])]);
    var inter = await mkCert({ subject: "NC Inter", issuer: "NC Root", signWith: "ed25519", subjectKeys: "ed25519i",
      extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN]), ncExt([gnDirectoryName(permitted)], null)] });
    var leaf = await mkCert({ subject: [b.set([b.sequence([b.oid(PRIVATE), subjectValue])]), b.set([atv("2.5.4.3", "NC Leaf")])],
      issuer: "NC Inter", signWith: "ed25519i", subjectKeys: "ed25519leaf" });
    var res = await run([inter, leaf], { time: T2027, trustAnchors: anchor });
    return res.valid === true ? "valid" : failCodes(res).join(",");
  }
  var n1 = await constrained(tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Acme"));
  check("a permitted directoryName subtree in PrintableString admits a UTF8String subject with the same text (" + n1 + ")",
    n1 === "valid");
  var n2 = await constrained(tlv(T.PRINTABLE_STRING, "Acme"), b.utf8("Other"));
  check("CONTROL: the subtree refuses a subject with different text (" + n2 + ")", n2 !== "valid" && n2.length > 0);
}

// A caller's list is counted before its first entry is read. A walk that skips holes, as the copy of an
// anchor's name rdns did, visits every index of a sparse array of length 2^32-1.
async function testCallerListsCappedBeforeWalk() {
  var kp = require("crypto").generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  var key = kp.privateKey.export({ format: "der", type: "pkcs8" });
  var der = await pki.x509.sign({ subject: [{ commonName: "list cap root" }],
    subjectPublicKey: kp.publicKey.export({ format: "der", type: "spki" }), serialNumber: 1,
    notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: key });
  var a = pki.path.anchorFromCert(der);
  var H = helpers.hugeSparseList;
  function tuple(extra) { return Object.assign({ name: a.name, publicKey: a.publicKey, algorithm: a.algorithm }, extra); }
  // A valid time, so the list count is the only fault each input carries: the time is checked
  // before any anchor is read.
  var LT = new Date("2027-01-01T00:00:00Z");
  await helpers.checkRefusedOnCount("LC1. pki.path.validate opts.trustAnchors",
    function () { return pki.path.validate([der], { time: LT, trustAnchors: H() }); }, "path/bad-input");
  await helpers.checkRefusedOnCount("LC2. pki.path.validate opts.initialPermittedSubtrees",
    function () { return pki.path.validate([der], { time: LT, trustAnchors: der, initialPermittedSubtrees: H() }); }, "path/bad-input");
  await helpers.checkRefusedOnCount("LC3. a pki.path.validate anchor's nameConstraints.permitted",
    function () { return pki.path.validate([der], { time: LT, trustAnchors: [tuple({ nameConstraints: { permitted: H() } })] }); }, "path/bad-input");
  await helpers.checkRefusedOnCount("LC4. a pki.path.validate anchor's constraints.policySet",
    function () { return pki.path.validate([der], { time: LT, trustAnchors: [tuple({ constraints: { policySet: H() } })] }); }, "path/bad-input");
  await helpers.checkRefusedOnCount("LC5. a pki.path.validate anchor's name.rdns",
    function () { return pki.path.validate([der], { time: LT, trustAnchors: [tuple({ name: { rdns: H() } })] }); }, "path/bad-input");
  await helpers.checkRefusedOnCount("LC6. pki.path.build opts.trustAnchors",
    function () { return pki.path.build(der, { time: LT, trustAnchors: H() }); }, "path/bad-input");
}

async function runSuite() {
  await testCallerListsCappedBeforeWalk();
  await testChainingComparesDecodedText();
  await testAcceptChains();
  await testSelfIssuedAndConstraints();
  await testCoreRejections();
  await testPolicyMachinery();
  await testConstraintOrderingAndAnchor();
  await testSignatureAndInputEdges();
  await testRevocation();
  await testCrlCheckerUnreadableExtensions();
  await testOcspRevocation();
  await testOcspCheckerStandalone();
  await testRevocationCheckerClock();
  await testCheckedInputsReadOnce();
  await testAnchorAccessorCannotMoveTimeOrEku();
  await testCallerListsCappedBeforeCopy();
  await testOcspCertIdInterop();
  await testLeafRulesAndParams();
  await testRfc5280ConformanceMusts();
  await testInitialInputsAndTargetGates();
  await testTrustAnchorConstraints();
  await testCrlDpIdpCorrespondence();
  await testCoverageEdges();
  await testUnknownOptionsRefused();
  await testTrustAnchorsPlural();
  await testKeyStrengthFloor();
  await testNameConstraintFormScope();
  await testFetchingChecker();
  await testFetchingCheckerEdges();
  await testTlsFeatureChainConstraint();
}

// pki.path.fetchingChecker reads the revocation locations out of the certificate and asks for
// them over the caller's transport. What it decides is which bytes to hand over; every acceptance
// rule stays where it already lives, in crlChecker and in verifyOcspResponse. The transport here
// is a stub returning scripted bytes, so no vector opens a socket.
//
// The load-bearing property is the failure posture: RFC 5280 sec. 6.3.3's closing paragraph has an
// undetermined status where a check cannot be completed, never an unrevoked one, and a checker
// that THROWS is not waivable by opts.softFail because validate sets `failed` before it reads the
// option. So every fault has to come back as a verdict.
async function testFetchingChecker() {
  var anchor = await mkAnchor("ed25519", "Root");
  var CRL_URL = "http://crl.example/fetch.crl";
  var OCSP_URL = "http://ocsp.example/resp";
  var SER = 9100;

  function stub(script) {
    var calls = [];
    var fn = function (req) {
      calls.push({ url: req.url, method: req.method });
      // An OCSP GET carries the request in the URL, so a route matches by prefix as well as
      // exactly; that is the shape RFC 6960 Appendix A.1 gives the request.
      var hit = script[req.url];
      if (hit === undefined) {
        var keys = Object.keys(script);
        for (var i = 0; i < keys.length; i++) {
          if (req.url.indexOf(keys[i]) === 0) { hit = script[keys[i]]; break; }
        }
      }
      if (typeof hit === "function") return hit(req);
      if (hit === undefined) return Promise.reject(new Error("no route for " + req.url));
      return Promise.resolve(hit);
    };
    fn.blocksPrivateAddresses = true;
    fn.calls = calls;
    return fn;
  }
  function ok(body, type) {
    return { status: 200, headers: { "content-type": type }, body: body };
  }
  function fetching(transport, extra) {
    return Object.assign({ time: T2027, trustAnchors: anchor,
      revocationChecker: pki.path.fetchingChecker(Object.assign({ transport: transport }, extra || {})) });
  }
  function rowOf(res, index, name) {
    for (var i = 0; i < res.results.length; i++) {
      if (res.results[i].index !== index) continue;
      for (var k = 0; k < res.results[i].checks.length; k++) {
        if (res.results[i].checks[k].name === name) return res.results[i].checks[k];
      }
    }
    return null;
  }

  var leafCdp = await mkCert({ subject: "FetchLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER, extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var cleanCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(1)] });
  var revokedCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(2)],
    revoked: [{ serial: SER, date: new Date("2027-01-01T00:00:00Z") }] });

  // ---- the accept path ------------------------------------------------
  var tGood = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var rGood = await run([leafCdp], fetching(tGood));
  check("F1. a fetched CRL that does not list the serial establishes good",
    rGood.valid === true && rowOf(rGood, 0, "revocation").status === "good");
  check("F2. ...and exactly one request was made, to the URL the certificate named",
    tGood.calls.length === 1 && tGood.calls[0].url === CRL_URL && tGood.calls[0].method === "GET");

  var tRevoked = (function () { var o = {}; o[CRL_URL] = ok(revokedCrl, "application/pkix-crl"); return stub(o); })();
  var rRevoked = await run([leafCdp], fetching(tRevoked));
  check("F3. a fetched CRL listing the serial makes the path invalid with path/revoked",
    rRevoked.valid === false && rowOf(rRevoked, 0, "revocation").code === "path/revoked");

  // ---- the failure posture, which is what softFail turns on ------------
  var faults = [
    ["a transport that rejects", function () { return Promise.reject(new Error("connect ECONNREFUSED")); }],
    ["a transport that throws synchronously", function () { throw new Error("boom"); }],
    ["a transport returning a non-thenable", function () { return { status: 200 }; }],
    ["a non-200 status", function () { return Promise.resolve({ status: 404, headers: {}, body: Buffer.alloc(0) }); }],
    ["an empty body", function () { return Promise.resolve(ok(Buffer.alloc(0), "application/pkix-crl")); }],
    ["a body that is not a CRL", function () { return Promise.resolve(ok(Buffer.from("not der"), "application/pkix-crl")); }],
  ];
  var undetermined = 0, threw = 0, waived = 0;
  for (var f = 0; f < faults.length; f++) {
    var tf = (function (fn) { var o = {}; o[CRL_URL] = fn; return stub(o); })(faults[f][1]);
    var rf = await run([leafCdp], fetching(tf));
    var row = rowOf(rf, 0, "revocation");
    if (row && row.code === "path/revocation-undetermined") undetermined += 1;
    if (row && row.code === "path/revocation-checker-error") { threw += 1; console.log("  threw: " + faults[f][0]); }
    var tw = (function (fn) { var o = {}; o[CRL_URL] = fn; return stub(o); })(faults[f][1]);
    var rw = await run([leafCdp], Object.assign(fetching(tw), { softFail: true }));
    if (rw.valid === true && rowOf(rw, 0, "revocation").waived === true) waived += 1;
  }
  check("F4. every transport fault is an undetermined status, not a checker error",
    undetermined === faults.length && threw === 0);
  check("F5. ...which is what leaves opts.softFail able to waive it", waived === faults.length);

  // A freshestCRL names where the delta lives. RFC 5280 sec. 6.3.3(a) has the delta fetched
  // beside the base; a delta that cannot be reached is noted and the base still stands, so one
  // unreachable location does not lose the answer the base already carries.
  var DELTA_URL = "http://crl.example/delta.crl";
  var leafDelta = await mkCert({ subject: "DeltaLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))]),
      freshestExt([distPoint(dpnFull([gnUri(DELTA_URL)]))])] });
  var tDeltaDown = (function () {
    var o = {};
    o[CRL_URL] = ok(cleanCrl, "application/pkix-crl");
    o[DELTA_URL] = function () { return Promise.reject(new Error("delta unreachable")); };
    return stub(o);
  })();
  var rDeltaDown = await run([leafDelta], fetching(tDeltaDown));
  check("F28. an unreachable delta is noted and the base CRL still answers",
    rDeltaDown.valid === true && tDeltaDown.calls.length >= 2 &&
    tDeltaDown.calls.some(function (c) { return c.url === DELTA_URL; }));
  var tDeltaBad = (function () {
    var o = {};
    o[CRL_URL] = ok(cleanCrl, "application/pkix-crl");
    o[DELTA_URL] = ok(Buffer.from("not a crl"), "application/pkix-crl");
    return stub(o);
  })();
  check("F29. ...and so is a delta body that does not parse",
    (await run([leafDelta], fetching(tDeltaBad))).valid === true);
  var tNoDeltas = (function () {
    var o = {};
    o[CRL_URL] = ok(cleanCrl, "application/pkix-crl");
    o[DELTA_URL] = function () { return Promise.reject(new Error("should not be asked")); };
    return stub(o);
  })();
  await run([leafDelta], fetching(tNoDeltas, { useDeltas: false }));
  check("F30. useDeltas false asks for no delta at all",
    tNoDeltas.calls.every(function (c) { return c.url !== DELTA_URL; }));

  // ---- the arms each door answers with --------------------------------
  // The deadline bounds the whole validation, not each request. A deadline already spent means
  // the next fetch never opens.
  var SLOW_URL = "http://crl.example/slow.crl", SECOND_URL = "http://crl.example/second.crl";
  var leafTwo = await mkCert({ subject: "TwoPointLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER, extensions: [cdpExt([
      distPoint(dpnFull([gnUri(SLOW_URL)])), distPoint(dpnFull([gnUri(SECOND_URL)]))])] });
  var tDeadline = (function () {
    var o = {};
    o[SLOW_URL] = function () {
      // The window is spent inside the transport, which is what a slow responder does; the
      // deadline is a wall clock and the vector has to let some of it pass.
      return helpers.passiveObserve(40, "revocation deadline: the first distribution point is slow")
        .then(function () { return ok(Buffer.from("nope"), "application/pkix-crl"); });
    };
    o[SECOND_URL] = ok(cleanCrl, "application/pkix-crl");
    return stub(o);
  })();
  var rDeadline = await run([leafTwo], fetching(tDeadline, { totalDeadlineMs: 20 }));
  check("F33. a spent deadline ends the fetching rather than each point stretching it",
    rDeadline.valid === false &&
    tDeadline.calls.every(function (c) { return c.url !== SECOND_URL; }));
  var tNoDeadline = (function () {
    var o = {};
    o[SLOW_URL] = function () { return Promise.reject(new Error("first point down")); };
    o[SECOND_URL] = ok(cleanCrl, "application/pkix-crl");
    return stub(o);
  })();
  check("F33a. CONTROL: with the deadline intact the second point is reached",
    (await run([leafTwo], fetching(tNoDeadline))).valid === true &&
    tNoDeadline.calls.length === 2);

  // A GeneralName that does not decode, and an AIA access location that is not a URI, are both
  // forms this client cannot fetch and are counted as skips.
  var leafBadGn = await mkCert({ subject: "BadGnLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 7,
    extensions: [cdpExt([distPoint(b.contextConstructed(0, b.contextPrimitive(6, Buffer.from("", "ascii"))))])] });
  var tBadGn = stub({});
  check("F34. an empty URI names no location and is not fetched",
    (await run([leafBadGn], fetching(tBadGn))).valid === false && tBadGn.calls.length === 0);

  var aiaDirName = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnDirectoryName(b.sequence([]))])]));
  var leafAiaDir = await mkCert({ subject: "AiaDirLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 8, extensions: [aiaDirName] });
  var tAiaDir = stub({});
  check("F35. an id-ad-ocsp access location that is not a URI is a skip, not a fetch",
    (await run([leafAiaDir], fetching(tAiaDir))).valid === false && tAiaDir.calls.length === 0);

  // An AIA naming a method this checker does not read contributes nothing and opens nothing.
  var aiaCaIssuers = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.2"), gnUri("http://aia.example/ca.cer")])]));
  var leafCaIssuers = await mkCert({ subject: "CaIssuersLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 9, extensions: [aiaCaIssuers] });
  var tCaIssuers = stub({});
  check("F36. a caIssuers access description is not a revocation location",
    (await run([leafCaIssuers], fetching(tCaIssuers))).valid === false && tCaIssuers.calls.length === 0);

  // A malformed extension names no location, and is read as that rather than as a fault.
  var leafBadExt = await mkCert({ subject: "BadExtLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 10,
    extensions: [ext("2.5.29.31", false, b.integer(7n))] });
  var tBadExt = stub({});
  check("F37. a cRLDistributionPoints that does not decode names no location",
    (await run([leafBadExt], fetching(tBadExt))).valid === false && tBadExt.calls.length === 0);

  // A body the transport handed back as a string rather than as bytes is still read.
  var tStringBody = (function () {
    var o = {};
    o[CRL_URL] = { status: 200, headers: { "content-type": "application/pkix-crl" }, body: cleanCrl.toString("latin1") };
    return stub(o);
  })();
  check("F38. a body given as a latin1 string is read as the bytes it carries",
    (await run([leafCdp], fetching(tStringBody))).valid === true);

  // ---- what the operator is told ---------------------------------------
  // The checker assembles a reason naming the source it answered from, the points it skipped and
  // the faults it noted. That reason is only worth assembling if the validate result carries it.
  var REV_AT = new Date("2027-02-03T04:05:06Z");
  var reasonedCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(3)],
    revoked: [{ serial: SER, date: REV_AT, exts: [reasonCodeExt(1)] }] });

  var tSay = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var rSay = await run([leafCdp], fetching(tSay));
  var sayRow = rowOf(rSay, 0, "revocation");
  check("F39. a good row names the source the status was established from",
    sayRow.status === "good" && typeof sayRow.reason === "string" && sayRow.reason.indexOf(CRL_URL) !== -1);

  var tWhy = (function () { var o = {}; o[CRL_URL] = ok(reasonedCrl, "application/pkix-crl"); return stub(o); })();
  var rWhy = await run([leafCdp], fetching(tWhy));
  var whyRow = rowOf(rWhy, 0, "revocation");
  check("F40. a revoked row carries the CRLReason the entry gave",
    whyRow.status === "revoked" && whyRow.revocationReason === 1);
  check("F41. ...and the time the entry named it from",
    whyRow.revocationTime instanceof Date &&
    whyRow.revocationTime.getTime() === REV_AT.getTime());
  check("F42. ...and a reason an operator can read",
    typeof whyRow.reason === "string" && whyRow.reason.length > 0);

  // A certificate naming one point this client does not fetch and one that fails: both belong in
  // the reason, because softFail waives on exactly this row.
  var leafSkipAndFail = await mkCert({ subject: "SkipFailLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 20,
    extensions: [cdpExt([distPoint(dpnFull([gnUri("ldap://dir.example/cn=crl")])),
      distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var tTwo = (function () {
    var o = {};
    o[CRL_URL] = function () { return Promise.resolve({ status: 503, headers: {}, body: Buffer.alloc(0) }); };
    return stub(o);
  })();
  var rTwo = await run([leafSkipAndFail], fetching(tTwo));
  var twoRow = rowOf(rTwo, 0, "revocation");
  check("F43. an undetermined row names both the point that was skipped and the one that failed",
    twoRow.code === "path/revocation-undetermined" && typeof twoRow.reason === "string" &&
    twoRow.reason.indexOf("skipped") !== -1 && twoRow.reason.indexOf("503") !== -1);

  var tTwoW = (function () {
    var o = {};
    o[CRL_URL] = function () { return Promise.resolve({ status: 503, headers: {}, body: Buffer.alloc(0) }); };
    return stub(o);
  })();
  var rTwoW = await run([leafSkipAndFail], Object.assign(fetching(tTwoW), { softFail: true }));
  var twoRowW = rowOf(rTwoW, 0, "revocation");
  check("F44. a waiver names what was waived rather than passing silently",
    rTwoW.valid === true && twoRowW.waived === true &&
    typeof twoRowW.reason === "string" && twoRowW.reason.indexOf("503") !== -1);

  // The producer side of the same rule: the entry carries a date and the verdict must not drop it.
  var crlOnly = pki.path.crlChecker([reasonedCrl]);
  var crlOnlyV = await crlOnly.check(pki.schema.x509.parse(leafCdp),
    { workingPublicKey: anchor.publicKey, issuerCert: null }, { time: T2027 });
  check("F45. pki.path.crlChecker reports the revocation time the entry named",
    crlOnlyV.status === "revoked" && crlOnlyV.revocationTime instanceof Date &&
    crlOnlyV.revocationTime.getTime() === REV_AT.getTime());

  // ---- the classification arms ----------------------------------------
  var leafLdap = await mkCert({ subject: "LdapLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 1,
    extensions: [cdpExt([distPoint(dpnFull([gnUri("ldap://dir.example/cn=crl")]))])] });
  var tNone = stub({});
  var rLdap = await run([leafLdap], fetching(tNone));
  var ldapRow = rowOf(rLdap, 0, "revocation");
  check("F6. an ldap distribution point is a form this client does not fetch, not a network fault",
    rLdap.valid === false && ldapRow.code === "path/revocation-undetermined" && tNone.calls.length === 0);

  var leafRel = await mkCert({ subject: "RelLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 2,
    extensions: [cdpExt([distPoint(dpnRel([b.sequence([b.oid("2.5.4.3"), b.utf8("shard")])]))])] });
  var tRel = stub({});
  check("F7. a nameRelativeToCRLIssuer point names no location and is not fetched",
    (await run([leafRel], fetching(tRel))).valid === false && tRel.calls.length === 0);

  var leafDir = await mkCert({ subject: "DirLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 3,
    extensions: [cdpExt([distPoint(dpnFull([gnDirectoryName(b.sequence([]))]))])] });
  var tDir = stub({});
  check("F8. a fullName that is not a URI is not fetched either",
    (await run([leafDir], fetching(tDir))).valid === false && tDir.calls.length === 0);

  // A certificate naming several points takes only the one this client speaks.
  var leafMixed = await mkCert({ subject: "MixedLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER, extensions: [cdpExt([
      distPoint(dpnFull([gnUri("ldap://dir.example/cn=crl")])),
      distPoint(dpnFull([gnUri("ftp://files.example/a.crl")])),
      distPoint(dpnFull([gnUri(CRL_URL)])),
    ])] });
  var tMixed = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var rMixed = await run([leafMixed], fetching(tMixed));
  check("F9. the one fetchable point is used and the others are skipped, not attempted",
    rMixed.valid === true && tMixed.calls.length === 1 && tMixed.calls[0].url === CRL_URL);

  // ---- the scheme decision --------------------------------------------
  var tHttps = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  check("F10. plaintext http is refused when the caller narrows the scheme",
    (await run([leafCdp], fetching(tHttps, { allowPlaintextHttp: false }))).valid === false &&
    tHttps.calls.length === 0);
  var HTTPS_URL = "https://crl.example/s.crl";
  var leafHttps = await mkCert({ subject: "HttpsLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER, extensions: [cdpExt([distPoint(dpnFull([gnUri(HTTPS_URL)]))])] });
  var tS = (function () { var o = {}; o[HTTPS_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  check("F11. an https point needs no opt-in", (await run([leafHttps], fetching(tS, { allowPlaintextHttp: false }))).valid === true);
  // The scheme decision reaches the transport, which is what makes the shipped one usable here:
  // it refuses a plaintext URL unless the request says so, per request and never by default.
  var seenFlags = [];
  var tFlag = (function () {
    var o = {};
    o[CRL_URL] = function (req) { seenFlags.push(req.allowPlaintextHttp); return Promise.resolve(ok(cleanCrl, "application/pkix-crl")); };
    return stub(o);
  })();
  await run([leafCdp], fetching(tFlag));
  check("F11a. the request carries the plaintext decision to the transport",
    seenFlags.length === 1 && seenFlags[0] === true);
  check("F11b. pki.transport.https refuses a plaintext URL unless the request opts in", (function () {
    var t = pki.transport.https({ tls: { useSystemStore: true } });
    var refused = null;
    return t({ method: "GET", url: "http://crl.example/a.crl" }).then(
      function () { return false; },
      function (e) { refused = e && e.code; return refused === "transport/insecure-url"; });
  })() instanceof Promise);
  var plainRefusal = await (async function () {
    var t = pki.transport.https({ tls: { useSystemStore: true } });
    try { await t({ method: "GET", url: "http://127.0.0.1:1/a.crl" }); return "NO-THROW"; }
    catch (e) { return e && e.code; }
  })();
  check("F11c. ...and the refusal names the scheme", plainRefusal === "transport/insecure-url");

  // ---- a certificate that names nothing fetchable ----------------------
  var leafBare = await mkCert({ subject: "BareLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 4 });
  var tBare = stub({});
  var rBare = await run([leafBare], fetching(tBare));
  check("F12. a certificate naming no revocation location says so, and opens no connection",
    rBare.valid === false && rowOf(rBare, 0, "revocation").code === "path/revocation-undetermined" &&
    tBare.calls.length === 0);

  // ---- SSRF and the bounds --------------------------------------------
  var leafLocal = await mkCert({ subject: "LocalLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 5,
    extensions: [cdpExt([distPoint(dpnFull([gnUri("http://127.0.0.1/a.crl")])),
      distPoint(dpnFull([gnUri("http://169.254.169.254/b.crl")]))])] });
  var tLocal = stub({});
  check("F13. a loopback or link-local destination is never opened",
    (await run([leafLocal], fetching(tLocal))).valid === false && tLocal.calls.length === 0);

  var many = [];
  for (var m = 0; m < 20; m++) many.push(distPoint(dpnFull([gnUri("http://crl.example/n" + m + ".crl")])));
  var leafMany = await mkCert({ subject: "ManyLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 6, extensions: [cdpExt(many)] });
  var tMany = stub((function () {
    var o = {};
    for (var i = 0; i < 20; i++) o["http://crl.example/n" + i + ".crl"] = function () { return Promise.reject(new Error("down")); };
    return o;
  })());
  await run([leafMany], fetching(tMany));
  check("F14. the per-certificate URL cap bounds how many are tried (" + tMany.calls.length + ")",
    tMany.calls.length > 0 && tMany.calls.length <= pki.constants.LIMITS.REVOCATION_MAX_FETCHES);

  var tBig = (function () {
    var o = {};
    o[CRL_URL] = function () { return Promise.resolve(ok(Buffer.alloc(pki.constants.LIMITS.REVOCATION_MAX_RESPONSE_BYTES + 1, 0x30), "application/pkix-crl")); };
    return stub(o);
  })();
  check("F15. a body over the response cap is refused rather than parsed",
    (await run([leafCdp], fetching(tBig))).valid === false);

  // ---- the header never selects a parser ------------------------------
  var tWrongType = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "text/plain"); return stub(o); })();
  var rWrongType = await run([leafCdp], fetching(tWrongType));
  check("F16. a mismatched content-type is reported and the body still reads as the structure its source names",
    rWrongType.valid === true && /content-type/.test(rowOf(rWrongType, 0, "revocation").status || "") === false);
  var tNoType = (function () { var o = {}; o[CRL_URL] = { status: 200, headers: {}, body: cleanCrl }; return stub(o); })();
  check("F17. an absent content-type changes nothing", (await run([leafCdp], fetching(tNoType))).valid === true);

  // ---- the OCSP route -------------------------------------------------
  // A CertID names the issuer by the hash of its name and of its key, and pki.ocsp.buildRequest
  // reads both off the issuer's certificate. validate hands a checker the issuer certificate only
  // when the path carries one, so the OCSP vectors run over a two-certificate path; a certificate
  // sitting directly under a bare anchor tuple is the documented gap, pinned below.
  var aiaOcsp = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri(OCSP_URL)])]));
  // The intermediate carries its own distribution point, because the checker runs against every
  // certificate in the path and one that names no source is undetermined, which is the whole
  // point of the rule.
  var INTER_CRL_URL = "http://crl.example/inter.crl";
  var interO = await mkCert({ subject: "OcspInter", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN]),
      cdpExt([distPoint(dpnFull([gnUri(INTER_CRL_URL)]))])] });
  var interKeys = await ensureKeys("ed25519i");
  var leafOcspOnly = await mkCert({ subject: "OcspLeaf", issuer: "OcspInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER, extensions: [aiaOcsp] });
  var ocspPath = [interO, leafOcspOnly];
  var goodResp = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "good" }] });
  /** Every script below serves the intermediate's own CRL, so the vectors read the leaf's row. */
  function withInter(routes) {
    routes[INTER_CRL_URL] = ok(cleanCrl, "application/pkix-crl");
    return stub(routes);
  }
  var tOcsp = (function () { var o = {}; o[OCSP_URL] = ok(goodResp, "application/ocsp-response"); return withInter(o); })();
  var rOcsp = await run(ocspPath, fetching(tOcsp));
  check("F18. a fetched OCSP response establishes good, through the one acceptance gate",
    rOcsp.valid === true && rowOf(rOcsp, 1, "revocation").status === "good");
  var ocspLeafCalls = tOcsp.calls.filter(function (c) { return c.url !== INTER_CRL_URL; });
  check("F19. ...requested as a GET, the request riding in the URL",
    ocspLeafCalls.length === 1 && ocspLeafCalls[0].method === "GET" &&
    ocspLeafCalls[0].url.indexOf(OCSP_URL + "/") === 0 && ocspLeafCalls[0].url.length > OCSP_URL.length + 1);

  var revokedResp = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "revoked",
      revocationTime: new Date("2027-01-01T00:00:00Z"), revocationReason: 1 }] });
  var tOcspRev = (function () { var o = {}; o[OCSP_URL] = ok(revokedResp, "application/ocsp-response"); return withInter(o); })();
  var rOcspRev = await run(ocspPath, fetching(tOcspRev));
  check("F20. a revoked response makes the path invalid with path/revoked",
    rOcspRev.valid === false && rowOf(rOcspRev, 1, "revocation").code === "path/revoked");

  // RFC 5019 sec. 3.1: the responder first, the CRL after. A responder that answers ends it.
  var leafBothOnly = await mkCert({ subject: "BothLeaf", issuer: "OcspInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER,
    extensions: [aiaOcsp, cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var bothPath = [interO, leafBothOnly];
  var interCrl = await mkCrl({ issuer: "OcspInter", signWith: "ed25519i", extensions: [crlNumberExt(3)] });
  var tBoth = (function () {
    var o = {};
    o[OCSP_URL] = ok(goodResp, "application/ocsp-response");
    o[CRL_URL] = ok(interCrl, "application/pkix-crl");
    return withInter(o);
  })();
  var rBoth = await run(bothPath, fetching(tBoth));
  var bothLeafCalls = tBoth.calls.filter(function (c) { return c.url !== INTER_CRL_URL; });
  check("F21. the responder is asked first and the CRL is not asked once it answers",
    rBoth.valid === true && bothLeafCalls.length === 1 && bothLeafCalls[0].url.indexOf(OCSP_URL) === 0);

  var tFallback = (function () {
    var o = {};
    o[OCSP_URL] = function () { return Promise.reject(new Error("responder down")); };
    o[CRL_URL] = ok(interCrl, "application/pkix-crl");
    return withInter(o);
  })();
  var rFallback = await run(bothPath, fetching(tFallback, { retries: 0 }));
  var fbLeafCalls = tFallback.calls.filter(function (c) { return c.url !== INTER_CRL_URL; });
  check("F22. a responder that does not answer falls back to the CRL, in that order",
    rFallback.valid === true && fbLeafCalls.length === 2 &&
    fbLeafCalls[0].url.indexOf(OCSP_URL) === 0 && fbLeafCalls[1].url === CRL_URL);

  // When both sources fail, the reason names both failures. Reporting only the CRL's would hide
  // a responder fault that has a different cause.
  var tBothFail = (function () {
    var o = {};
    o[OCSP_URL] = function () { return Promise.reject(new Error("responder down")); };
    o[CRL_URL] = function () { return Promise.resolve({ status: 503, headers: {}, body: Buffer.alloc(0) }); };
    return withInter(o);
  })();
  var rBothFail = await run(bothPath, fetching(tBothFail, { retries: 0 }));
  var bothFailRow = rowOf(rBothFail, 1, "revocation");
  check("F22b. an undetermined row names the OCSP failure as well as the CRL failure",
    rBothFail.valid === false && typeof bothFailRow.reason === "string" &&
    bothFailRow.reason.indexOf("responder down") !== -1 && bothFailRow.reason.indexOf("503") !== -1 &&
    bothFailRow.reason.indexOf("OCSP") !== -1 && bothFailRow.reason.indexOf("CRL") !== -1);

  // The list validate hands the checker reaches the OCSP acceptance gate, so a response signed by
  // a distrusted key is not taken as an answer.
  var fetchOcsp = pki.path.fetchingChecker({ transport: withInter((function () { var o = {}; o[OCSP_URL] = ok(goodResp, "application/ocsp-response"); return o; })()) });
  var interParsed = pki.schema.x509.parse(interO);
  var fetchIssuer = { workingPublicKey: interKeys.spki, workingIssuerName: interParsed.subject, issuerCert: interParsed };
  var leafOcspParsed = pki.schema.x509.parse(leafOcspOnly);
  var fetchedGood = await fetchOcsp.check(leafOcspParsed, fetchIssuer, { time: T2027, historicalMode: false });
  check("F22c. CONTROL the fetched response is good with no list", fetchedGood.status === "good");
  var fetchedListed = await fetchOcsp.check(leafOcspParsed, fetchIssuer, { time: T2027, historicalMode: false,
    distrustedKeys: [require("crypto").createHash("sha256").update(interKeys.spki).digest("hex")] });
  check("F22d. a fetched response signed by a distrusted key is not an answer", fetchedListed.status === "unknown");

  // RFC 6960 sec. 2.3: an error response carries no signature, so it is never an answer and
  // RFC 5019 sec. 6.1 never caches one.
  var errStatuses = [1, 2, 3, 5, 6];
  var errUndetermined = 0;
  for (var es = 0; es < errStatuses.length; es++) {
    var errResp = await mkOcsp({ responseStatus: errStatuses[es] });
    var tErr = (function (r) {
      var o = {}; o[OCSP_URL] = ok(r, "application/ocsp-response");
      o[CRL_URL] = function () { return Promise.reject(new Error("no crl")); };
      return withInter(o);
    })(errResp);
    var rErr = await run(ocspPath, fetching(tErr, { retries: 0 }));
    if (rErr.valid === false && rowOf(rErr, 1, "revocation").code === "path/revocation-undetermined") errUndetermined += 1;
  }
  check("F23. every non-successful OCSPResponseStatus leaves the status undetermined",
    errUndetermined === errStatuses.length);

  // A verified response is reused inside its signed window, and asked for again outside it.
  var tCache = (function () { var o = {}; o[OCSP_URL] = ok(goodResp, "application/ocsp-response"); return withInter(o); })();
  var cachedChecker = pki.path.fetchingChecker({ transport: tCache });
  await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: cachedChecker });
  await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: cachedChecker });
  var cacheOcspCalls = tCache.calls.filter(function (c) { return c.url !== INTER_CRL_URL; });
  check("F24. a verified response is reused inside its signed window (" + cacheOcspCalls.length + " responder request(s) over two validations)",
    cacheOcspCalls.length === 1);
  var unauthorized = await mkOcsp({ responseStatus: 6 });
  var tNoCache = (function () { var o = {}; o[OCSP_URL] = ok(unauthorized, "application/ocsp-response"); return withInter(o); })();
  var uncachedChecker = pki.path.fetchingChecker({ transport: tNoCache, retries: 0 });
  await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: uncachedChecker });
  await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: uncachedChecker });
  var noCacheOcspCalls = tNoCache.calls.filter(function (c) { return c.url !== INTER_CRL_URL; });
  check("F25. an unsigned error response is never cached, so it is asked again",
    noCacheOcspCalls.length === 2);

  // A CRL is reused inside the window it signs for, on the same rule: the signed thisUpdate and
  // nextUpdate decide, and nothing an HTTP header says does.
  var tCrlCache = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var crlCachedChecker = pki.path.fetchingChecker({ transport: tCrlCache });
  await run([leafCdp], { time: T2027, trustAnchors: anchor, revocationChecker: crlCachedChecker });
  await run([leafCdp], { time: T2027, trustAnchors: anchor, revocationChecker: crlCachedChecker });
  check("F26. a CRL is reused inside its signed window (" + tCrlCache.calls.length + " request(s) over two validations)",
    tCrlCache.calls.length === 1);
  var freshChecker = pki.path.fetchingChecker({ transport: tCrlCache });
  await run([leafCdp], { time: T2027, trustAnchors: anchor, revocationChecker: freshChecker });
  check("F27. ...and a second checker holds its own cache, so nothing crosses between them",
    tCrlCache.calls.length === 2);

  // A CertID names the issuer by the hash of its name and of its key, and pki.ocsp.buildRequest
  // reads both off the issuer's certificate, which validate hands a checker only when the path
  // carries one. A certificate sitting directly under a bare anchor tuple therefore has no OCSP
  // route; the condition that closes it is a second request form taking the issuer's name and key.
  var tNoIssuer = (function () { var o = {}; o[OCSP_URL] = ok(goodResp, "application/ocsp-response"); return stub(o); })();
  var vNoIssuer = await pki.path.fetchingChecker({ transport: tNoIssuer, retries: 0 })
    .check(pki.schema.x509.parse(leafOcspOnly), { workingIssuerName: anchor.name }, { time: T2027 });
  check("F31. a certificate whose issuer certificate the path does not carry is undetermined, and says so",
    vNoIssuer.status === "unknown" && /issuer certificate/.test(vNoIssuer.reason) && tNoIssuer.calls.length === 0);

  // A responder answering `unknown` has not answered: RFC 6960 sec. 5 makes the CRL the fallback
  // and never an assumption of good standing.
  var unknownResp = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "unknown" }] });
  var tUnknown = (function () {
    var o = {};
    o[OCSP_URL] = ok(unknownResp, "application/ocsp-response");
    o[CRL_URL] = ok(interCrl, "application/pkix-crl");
    return withInter(o);
  })();
  var rUnknown = await run(bothPath, fetching(tUnknown, { retries: 0 }));
  check("F32. a responder answering unknown falls through to the CRL rather than settling it",
    rUnknown.valid === true && tUnknown.calls.some(function (c) { return c.url === CRL_URL; }));

  // ---- the bounds the options name --------------------------------------
  // A URL taken from a certificate names a host the certificate chose. An IP literal is decided
  // here; a name is decided by whoever resolves it, so a transport that does not say it filters
  // the resolved address is not handed one.
  var NAMED_URL = "http://crl.internal.example/named.crl";
  var leafNamed = await mkCert({ subject: "NamedHostLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 30,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(NAMED_URL)]))])] });
  function unguardedStub(routes) { var s = stub(routes); s.blocksPrivateAddresses = false; return s; }
  var tUnguarded = (function () { var o = {}; o[NAMED_URL] = ok(cleanCrl, "application/pkix-crl"); return unguardedStub(o); })();
  var rUnguarded = await run([leafNamed], fetching(tUnguarded));
  var unguardedRow = rowOf(rUnguarded, 0, "revocation");
  check("F46. a hostname destination is not handed to a transport that does not filter resolved addresses",
    tUnguarded.calls.length === 0 && unguardedRow.code === "path/revocation-undetermined" &&
    typeof unguardedRow.reason === "string" && unguardedRow.reason.indexOf("resolved address") !== -1);

  var tGuarded = (function () { var o = {}; o[NAMED_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  check("F47. ...and the same hostname is fetched by one that does",
    (await run([leafNamed], fetching(tGuarded))).valid === true && tGuarded.calls.length === 1);

  // The literal needs no resolution, so it is decided here and the flag does not gate it.
  var LITERAL_URL = "http://93.184.216.34/literal.crl";
  var leafLiteral = await mkCert({ subject: "LiteralHostLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 31,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(LITERAL_URL)]))])] });
  var tLiteral = (function () { var o = {}; o[LITERAL_URL] = ok(cleanCrl, "application/pkix-crl"); return unguardedStub(o); })();
  check("F48. a public IP literal is decided here and needs no such transport",
    (await run([leafLiteral], fetching(tLiteral))).valid === true && tLiteral.calls.length === 1);

  // opts.nonce asks for one. A response that does not carry it back is not the answer to this
  // request, whatever else it is (RFC 6960 sec. 4.4.1).
  var NONCE_OID = "1.3.6.1.5.5.7.48.1.2";
  var respNoNonce = goodResp;
  var tNonceMissing = (function () { var o = {}; o[OCSP_URL] = ok(respNoNonce, "application/ocsp-response"); return withInter(o); })();
  var rNonceMissing = await run(ocspPath, fetching(tNonceMissing, { nonce: true, retries: 0 }));
  var nonceRow = rowOf(rNonceMissing, 1, "revocation");
  check("F49. a requested nonce that the response does not carry leaves the status undetermined",
    nonceRow.status !== "good" && typeof nonceRow.reason === "string" &&
    nonceRow.reason.indexOf("nonce") !== -1);

  var tNonceWrong = (function () {
    var o = {};
    o[OCSP_URL] = async function () {
      return ok(await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
        single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "good" }],
        responseExtensions: [ext(NONCE_OID, false, b.octetString(Buffer.alloc(16, 0xab)))] }),
      "application/ocsp-response");
    };
    return withInter(o);
  })();
  var rNonceWrong = await run(ocspPath, fetching(tNonceWrong, { nonce: true, retries: 0 }));
  check("F50. ...and so does one carrying a different nonce",
    rowOf(rNonceWrong, 1, "revocation").status !== "good");

  // The passing control: the nonce the request actually carried, echoed back.
  var tNonceEcho = (function () {
    var o = {};
    o[OCSP_URL] = async function (req) {
      var asked = pki.schema.ocsp.parseRequest(_ocspDerFromGet(req.url));
      var sent = null;
      (asked.requestExtensions || []).forEach(function (e) { if (e.oid === NONCE_OID) sent = e.value; });
      return ok(await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
        single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "good" }],
        responseExtensions: [ext(NONCE_OID, false, b.raw(sent))] }),
      "application/ocsp-response");
    };
    return withInter(o);
  })();
  var rNonceEcho = await run(ocspPath, fetching(tNonceEcho, { nonce: true, retries: 0 }));
  check("F51. a response echoing the requested nonce is accepted",
    rNonceEcho.valid === true && rowOf(rNonceEcho, 1, "revocation").status === "good");

  // maxFetches and totalDeadlineMs are documented as bounds across the validation. A chain is
  // several check() calls, so a per-call budget is several times the figure the operator set.
  var CHAIN_INTER_CRL = "http://crl.example/chain-inter.crl", CHAIN_LEAF_CRL = "http://crl.example/chain-leaf.crl";
  var chainInter = await mkCert({ subject: "BudgetInter", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN]),
      cdpExt([distPoint(dpnFull([gnUri(CHAIN_INTER_CRL)]))])] });
  var chainLeaf = await mkCert({ subject: "BudgetLeaf", issuer: "BudgetInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 32,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CHAIN_LEAF_CRL)]))])] });
  function downStub() {
    var o = {};
    o[CHAIN_INTER_CRL] = function () { return Promise.reject(new Error("down")); };
    o[CHAIN_LEAF_CRL] = function () { return Promise.reject(new Error("down")); };
    return stub(o);
  }
  var tBudget = downStub();
  var budgetChecker = pki.path.fetchingChecker({ transport: tBudget, maxFetches: 1, retries: 0 });
  await run([chainInter, chainLeaf], { time: T2027, trustAnchors: anchor, softFail: true,
    revocationChecker: budgetChecker });
  check("F52. maxFetches bounds the whole validation, not each certificate in it",
    tBudget.calls.length === 1);

  // ...and a checker is reusable: the next validation gets the figure again.
  await run([chainInter, chainLeaf], { time: T2027, trustAnchors: anchor, softFail: true,
    revocationChecker: budgetChecker });
  check("F53. ...and the next validation starts from the figure again rather than staying spent",
    tBudget.calls.length === 2);

  // maxPerCert bounds the destinations one certificate can name. The CRL loop honored it and the
  // responder loop did not, so a certificate naming several responders reached all of them.
  var aiaThree = ext("1.3.6.1.5.5.7.1.1", false, b.sequence([
    b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri("http://ocsp1.example/r")]),
    b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri("http://ocsp2.example/r")]),
    b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri("http://ocsp3.example/r")])]));
  var leafThree = await mkCert({ subject: "ThreeResponderLeaf", issuer: "OcspInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 33, extensions: [aiaThree] });
  var tThree = (function () {
    var o = {};
    ["http://ocsp1.example/r", "http://ocsp2.example/r", "http://ocsp3.example/r"].forEach(function (u) {
      o[u] = function () { return Promise.reject(new Error("responder down")); };
    });
    return withInter(o);
  })();
  await run([interO, leafThree], Object.assign(fetching(tThree, { maxPerCert: 1, retries: 0 }), { softFail: true }));
  var responderCalls = tThree.calls.filter(function (c) { return c.url.indexOf("http://ocsp") === 0; });
  check("F54. maxPerCert bounds the responders one certificate names, not only its CRL points",
    responderCalls.length === 1);

  // ---- what may be kept ------------------------------------------------
  // A cache entry stands in for a fetch, so anything the cache accepts is trusted for as long as
  // its own nextUpdate says. A forged CRL with a distant nextUpdate would therefore silence the
  // real one until then, on the strength of having parsed.
  var forgedCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(9)],
    nextUpdate: new Date("2030-01-01T00:00:00Z"),
    mutateSig: function (s) { var c = Buffer.from(s); c[0] ^= 0xff; return c; } });
  var served = 0;
  var tForged = (function () {
    var o = {};
    o[CRL_URL] = function () {
      served += 1;
      return Promise.resolve(served === 1 ? ok(forgedCrl, "application/pkix-crl") : ok(cleanCrl, "application/pkix-crl"));
    };
    return stub(o);
  })();
  var forgedChecker = pki.path.fetchingChecker({ transport: tForged, retries: 0 });
  var rForged1 = await run([leafCdp], { time: T2027, trustAnchors: anchor, revocationChecker: forgedChecker });
  check("F55. a CRL whose signature does not verify settles nothing",
    rForged1.valid === false && rowOf(rForged1, 0, "revocation").code === "path/revocation-undetermined");
  var rForged2 = await run([leafCdp], { time: T2027, trustAnchors: anchor, revocationChecker: forgedChecker });
  check("F56. ...and is not kept, so the next validation asks again and reaches the real one",
    tForged.calls.length === 2 && rForged2.valid === true &&
    rowOf(rForged2, 0, "revocation").status === "good");

  // A cache entry stands in for a fetch, so admission has to be decided about the object being
  // kept and not about the set it happened to be gathered with. A base CRL and the delta named in
  // it are fetched in one pass and answered together, so a determinate answer there says nothing
  // about which of the two produced it.
  var FORGED_CDP = "http://cdp1.example/a.crl", FORGED_DELTA = "http://cdp2.example/b.crl";
  var freshestOf = function (url) {
    return ext("2.5.29.46", false, b.sequence([b.sequence([b.contextConstructed(0,
      b.contextConstructed(0, b.contextPrimitive(6, Buffer.from(url, "ascii"))))])]));
  };
  var leafPair = await mkCert({ subject: "PairLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 50,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(FORGED_CDP)]))]), freshestOf(FORGED_DELTA)] });
  var forgedBase = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(20)],
    nextUpdate: new Date("2030-01-01T00:00:00Z"),
    mutateSig: function (s) { var c = Buffer.from(s); c[0] ^= 0xff; return c; } });
  var genuineSide = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(21)] });
  var revokingLater = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(22)],
    revoked: [{ serial: SER + 50, date: new Date("2027-01-01T00:00:00Z") }] });
  var phase = 1;
  var tPair = (function () {
    var o = {};
    o[FORGED_CDP] = function () {
      return Promise.resolve(ok(phase === 1 ? forgedBase : revokingLater, "application/pkix-crl"));
    };
    o[FORGED_DELTA] = function () { return Promise.resolve(ok(genuineSide, "application/pkix-crl")); };
    return stub(o);
  })();
  var pairChecker = pki.path.fetchingChecker({ transport: tPair, retries: 0 });
  await run([leafPair], { time: T2027, trustAnchors: anchor, softFail: true, revocationChecker: pairChecker });
  phase = 2;
  var rPair2 = await run([leafPair], { time: T2027, trustAnchors: anchor, revocationChecker: pairChecker });
  check("F61. a CRL whose signature never verified is not kept because something else answered",
    rPair2.valid === false && rowOf(rPair2, 0, "revocation").code === "path/revoked");
  check("F62. ...so the distribution point is asked again and the real list is read",
    tPair.calls.filter(function (c) { return c.url === FORGED_CDP; }).length === 2);

  // A cache entry is about one issuer's list, so the certificate it answers for has to be one that
  // issuer signed. Two unrelated CAs publishing at one URL is an ordinary hosting arrangement.
  var SHARED_URL = "http://shared.example/pool.crl";
  var otherAnchor = await mkAnchor("ed25519i", "Other");
  var leafUnderRoot = await mkCert({ subject: "PoolA", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 60,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(SHARED_URL)]))])] });
  var leafUnderOther = await mkCert({ subject: "PoolB", issuer: "Other", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 61,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(SHARED_URL)]))])] });
  var rootPool = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(30)] });
  var otherPool = await mkCrl({ issuer: "Other", signWith: "ed25519i", extensions: [crlNumberExt(31)] });
  var poolPhase = 1;
  var tPool = (function () {
    var o = {};
    o[SHARED_URL] = function () {
      return Promise.resolve(ok(poolPhase === 1 ? rootPool : otherPool, "application/pkix-crl"));
    };
    return stub(o);
  })();
  var poolChecker = pki.path.fetchingChecker({ transport: tPool, retries: 0 });
  var rPoolA = await run([leafUnderRoot], { time: T2027, trustAnchors: anchor, revocationChecker: poolChecker });
  poolPhase = 2;
  var rPoolB = await run([leafUnderOther], { time: T2027, trustAnchors: otherAnchor, revocationChecker: poolChecker });
  check("F63. one issuer's cached list does not answer for a certificate another issuer signed",
    rPoolA.valid === true && rPoolB.valid === true);
  check("F64. ...the second certificate's own list is fetched",
    tPool.calls.length === 2);

  // A CA that rotates its key keeps its name and its CRL URL, so neither tells the two apart. A
  // cached list from the old key would answer for the new one, fail its signature check, and leave
  // the status undetermined until the entry aged out, with no request made in the meantime.
  var ROTATE_URL = "http://rotate.example/ca.crl";
  var oldAnchor = await mkAnchor("ed25519", "Rotating");
  var newAnchor = await mkAnchor("ed25519i", "Rotating");
  var leafOldKey = await mkCert({ subject: "BeforeRotation", issuer: "Rotating", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 70,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(ROTATE_URL)]))])] });
  var leafNewKey = await mkCert({ subject: "AfterRotation", issuer: "Rotating", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 71,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(ROTATE_URL)]))])] });
  var crlOldKey = await mkCrl({ issuer: "Rotating", signWith: "ed25519", extensions: [crlNumberExt(60)] });
  var crlNewKey = await mkCrl({ issuer: "Rotating", signWith: "ed25519i", extensions: [crlNumberExt(61)] });
  var rotatePhase = 1;
  var tRotate = (function () {
    var o = {};
    o[ROTATE_URL] = function () {
      return Promise.resolve(ok(rotatePhase === 1 ? crlOldKey : crlNewKey, "application/pkix-crl"));
    };
    return stub(o);
  })();
  var rotateChecker = pki.path.fetchingChecker({ transport: tRotate, retries: 0 });
  var rOld = await run([leafOldKey], { time: T2027, trustAnchors: oldAnchor, revocationChecker: rotateChecker });
  rotatePhase = 2;
  var rNew = await run([leafNewKey], { time: T2027, trustAnchors: newAnchor, revocationChecker: rotateChecker });
  check("F65. a list cached under one key does not answer for the same name under another",
    rOld.valid === true && rNew.valid === true);
  check("F66. ...the second key's own list is fetched", tRotate.calls.length === 2);

  // A certificate may name a delta location and no base one. `crlChecker` treats an unmerged delta
  // that lists the serial as authoritative, so the delta is worth asking for on its own rather
  // than only alongside a base that answered.
  var DELTA_ONLY = "http://crl.example/delta-only.crl";
  var freshestOnly = ext("2.5.29.46", false, b.sequence([b.sequence([b.contextConstructed(0,
    b.contextConstructed(0, b.contextPrimitive(6, Buffer.from(DELTA_ONLY, "ascii"))))])]));
  var leafDeltaOnly = await mkCert({ subject: "DeltaOnlyLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 80, extensions: [freshestOnly] });
  var deltaRevoking = await mkCrl({ issuer: "Root", signWith: "ed25519",
    revoked: [{ serial: SER + 80, date: new Date("2027-01-01T00:00:00Z") }],
    extensions: [crlNumberExt(70), ext("2.5.29.27", true, b.integer(69n))] });
  var tDeltaOnly = (function () { var o = {}; o[DELTA_ONLY] = ok(deltaRevoking, "application/pkix-crl"); return stub(o); })();
  var rDeltaOnly = await run([leafDeltaOnly], fetching(tDeltaOnly));
  check("F67. a certificate naming only a delta location has it asked for",
    tDeltaOnly.calls.length === 1 && tDeltaOnly.calls[0].url === DELTA_ONLY);
  check("F68. ...and the delta listing the serial is a revocation, not an undetermined status",
    rDeltaOnly.valid === false && rowOf(rDeltaOnly, 0, "revocation").code === "path/revoked");

  // `nonce` turns on replay binding, so a value that is not the boolean it documents must not read
  // as off: an operator who wrote `nonce: "true"` asked for the control and would get none.
  var nonceTypes = ["true", 1, {}, [], "yes"];
  var refusedTypes = 0;
  for (var nt = 0; nt < nonceTypes.length; nt++) {
    try {
      pki.path.fetchingChecker({ transport: stub({}), nonce: nonceTypes[nt] });
    } catch (e) { if (e.code === "path/bad-input") refusedTypes += 1; }
  }
  check("F69. a nonce setting that is not a boolean is refused rather than read as off",
    refusedTypes === nonceTypes.length);
  check("F70. CONTROL: both booleans and an absent value are accepted",
    typeof pki.path.fetchingChecker({ transport: stub({}), nonce: true }).check === "function" &&
    typeof pki.path.fetchingChecker({ transport: stub({}), nonce: false }).check === "function" &&
    typeof pki.path.fetchingChecker({ transport: stub({}) }).check === "function");

  // The cache is read before the fetch and written after it, so the two have to be keyed from the
  // same place. A CRL whose issuer Name is the same DN in a different string encoding is accepted
  // by the name comparison, and keying the write off the CRL's own bytes would file the entry
  // under a name the next lookup never forms.
  var ENC_URL = "http://crl.example/encoding.crl";
  var printableRoot = [b.set([b.sequence([b.oid("2.5.4.3"), b.printable("EncRoot")])])];
  var utf8Root = [b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("EncRoot")])])];
  var encAnchor = await mkAnchor("ed25519", utf8Root);
  var leafEnc = await mkCert({ subject: "EncLeaf", issuer: utf8Root, signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 90,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(ENC_URL)]))])] });
  var crlPrintable = await mkCrl({ issuer: printableRoot, signWith: "ed25519", extensions: [crlNumberExt(80)] });
  var tEnc = (function () { var o = {}; o[ENC_URL] = ok(crlPrintable, "application/pkix-crl"); return stub(o); })();
  var encChecker = pki.path.fetchingChecker({ transport: tEnc, retries: 0 });
  var rEnc1 = await run([leafEnc], { time: T2027, trustAnchors: encAnchor, revocationChecker: encChecker });
  await run([leafEnc], { time: T2027, trustAnchors: encAnchor, revocationChecker: encChecker });
  check("F71. a CRL whose issuer Name is the same DN in another encoding still answers",
    rEnc1.valid === true);
  check("F72. ...and is kept where the next lookup will find it, so it is fetched once",
    tEnc.calls.length === 1);

  // A nonce asks this responder this question now, so a kept answer cannot be the answer to it.
  var nonceAsks = 0;
  var tNonceCache = (function () {
    var o = {};
    o[OCSP_URL] = async function (req) {
      nonceAsks += 1;
      var asked = pki.schema.ocsp.parseRequest(_ocspDerFromGet(req.url));
      var sent = null;
      (asked.requestExtensions || []).forEach(function (e) { if (e.oid === NONCE_OID) sent = e.value; });
      return ok(await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
        single: [{ issuerName: "OcspInter", issuerKeyAlg: "ed25519i", serial: SER, status: "good" }],
        responseExtensions: [ext(NONCE_OID, false, b.raw(sent))] }),
      "application/ocsp-response");
    };
    return withInter(o);
  })();
  // A certificate is a claim until its signature verifies. Asking the network about one that did
  // not verify binds nothing, and lets an unauthenticated certificate pick the destination.
  var leafBadSig = await mkCert({ subject: "BadSigLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 40,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])],
    mutateSig: function (s) { var c = Buffer.from(s); c[0] ^= 0xff; return c; } });
  var tBadSig = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var rBadSig = await run([leafBadSig], fetching(tBadSig));
  var badSigRow = rowOf(rBadSig, 0, "revocation");
  check("F58. a certificate whose signature does not verify drives no revocation fetch",
    rBadSig.valid === false && tBadSig.calls.length === 0);
  check("F59. ...and the row says the status was not asked for rather than claiming it was checked",
    badSigRow.code === "path/revocation-undetermined" && rBadSig.revocationChecked === "undetermined");

  // A certificate is authenticated by the chain above it, not by its own signature alone. A forged
  // intermediate fails its own check and still seeds the working key, so a leaf genuinely signed by
  // that intermediate's key verifies against it: nothing on the path is authenticated, and the leaf
  // would still choose where this client connects.
  var forgedInter = await mkCert({ subject: "ForgedInter", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN])],
    mutateSig: function (s) { var c = Buffer.from(s); c[0] ^= 0xff; return c; } });
  var leafUnderForged = await mkCert({ subject: "UnderForged", issuer: "ForgedInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 41,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var tUnderForged = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  var rUnderForged = await run([forgedInter, leafUnderForged], fetching(tUnderForged));
  check("F58b. a certificate under one that did not verify drives no revocation fetch either",
    rUnderForged.valid === false && tUnderForged.calls.length === 0);
  // CONTROL: the same two certificates with the intermediate's signature intact do fetch.
  var goodInter = await mkCert({ subject: "GoodInter", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN]),
      cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var leafUnderGood = await mkCert({ subject: "UnderGood", issuer: "GoodInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 42,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var tUnderGood = (function () { var o = {}; o[CRL_URL] = ok(cleanCrl, "application/pkix-crl"); return stub(o); })();
  await run([goodInter, leafUnderGood], fetching(tUnderGood));
  check("F58c. CONTROL: the same shape with an intact chain does fetch",
    tUnderGood.calls.length > 0);

  // The locations a CRL names are only worth following once the CRL is the issuer's. A base list
  // that arrives over a plaintext hop can be replaced wholesale, and its freshestCRL would then be
  // the attacker's choice of destination.
  var INJECTED_DELTA = "http://injected.example/d.crl";
  var strangerKeys = await ensureKeys("ed25519i");
  var forgedBaseNamingDelta = await mkCrl({ issuer: "Root", signWith: "ed25519i",
    extensions: [crlNumberExt(50), ext("2.5.29.46", false, b.sequence([b.sequence([
      b.contextConstructed(0, b.contextConstructed(0,
        b.contextPrimitive(6, Buffer.from(INJECTED_DELTA, "ascii"))))])]))] });
  void strangerKeys;
  var tInjected = (function () {
    var o = {};
    o[CRL_URL] = ok(forgedBaseNamingDelta, "application/pkix-crl");
    o[INJECTED_DELTA] = ok(cleanCrl, "application/pkix-crl");
    return stub(o);
  })();
  await run([leafCdp], Object.assign(fetching(tInjected), { softFail: true }));
  check("F58d. a CRL signed by a stranger does not get to say where the next request goes",
    tInjected.calls.filter(function (c) { return c.url === INJECTED_DELTA; }).length === 0);
  // CONTROL: the issuer's own CRL naming a delta is followed.
  var genuineBaseNamingDelta = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(51), ext("2.5.29.46", false, b.sequence([b.sequence([
      b.contextConstructed(0, b.contextConstructed(0,
        b.contextPrimitive(6, Buffer.from(INJECTED_DELTA, "ascii"))))])]))] });
  var tGenuineDelta = (function () {
    var o = {};
    o[CRL_URL] = ok(genuineBaseNamingDelta, "application/pkix-crl");
    o[INJECTED_DELTA] = ok(cleanCrl, "application/pkix-crl");
    return stub(o);
  })();
  await run([leafCdp], Object.assign(fetching(tGenuineDelta), { softFail: true }));
  check("F58e. CONTROL: the issuer's own CRL is followed to the delta it names",
    tGenuineDelta.calls.filter(function (c) { return c.url === INJECTED_DELTA; }).length === 1);

  // The deadline is this module's bound, so a transport that ignores the timeout it is handed
  // cannot hold a validation open.
  var tHangs = (function () {
    var o = {};
    o[CRL_URL] = function () { return new Promise(function () { /* never settles */ }); };
    return stub(o);
  })();
  var startedAt = helpers.monotonicNow();
  var rHangs = await run([leafCdp], fetching(tHangs, { totalDeadlineMs: 60, sourceTimeoutMs: 40, retries: 0 }));
  check("F60. a transport that never settles does not hold the validation open",
    rHangs.valid === false && rowOf(rHangs, 0, "revocation").code === "path/revocation-undetermined" &&
    (helpers.monotonicNow() - startedAt) < 5000);

  var nonceChecker = pki.path.fetchingChecker({ transport: tNonceCache, nonce: true, retries: 0 });
  var rN1 = await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: nonceChecker });
  var rN2 = await run(ocspPath, { time: T2027, trustAnchors: anchor, revocationChecker: nonceChecker });
  check("F57. a nonce-bearing request is asked each time rather than answered from a kept response",
    rN1.valid === true && rN2.valid === true && nonceAsks === 2);

  // A certificate carrying no extensions has no own slot named `extensions`, so reading one answered
  // from `Object.prototype`: an inherited getter supplied a list, and the fetcher decoded its entries
  // and reported on what it found there rather than on what the certificate carries. The accessor is
  // installed around the call only, and the crafted list is built before it goes in so the getter
  // never calls back into the subject.
  var plain = await mkCert({ subject: "NoExtLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 71 });
  // Driven through the checker's own `check`, which is what `fetchingChecker` returns and therefore
  // public surface. `pki.path.validate` refuses this pollution at its option door before the checker
  // runs, so going through validate would measure that door rather than this read. The shape is the
  // one pollution actually leaves: a DATA property, non-enumerable so no `for..in` elsewhere changes
  // with it, and an accessor is refused by the checker's own door when it is constructed.
  var bareChecker = pki.path.fetchingChecker({ transport: stub({}) });
  var parsedPlain = pki.schema.x509.parse(plain);
  // The issuer record the validator hands a checker, built from the harness's own anchor. Handed a
  // parsed certificate instead, the checker refuses at its first read and every arm of the vector
  // short-circuits identically, which reads as a pass while measuring nothing.
  var issuerRec = { workingIssuerName: anchor.name, workingPublicKey: anchor.publicKey,
    workingPublicKeyAlgorithm: anchor.algorithm, issuerCert: parsedPlain };
  var checkCtx = { time: T2027, historicalMode: false, run: {} };
  var baseVerdict = await bareChecker.check(parsedPlain, issuerRec, checkCtx);
  check("F61a. the baseline reached the location walk rather than refusing at a read",
    /names no revocation location/.test(String(baseVerdict.reason)));
  var crafted = [{ oid: pki.oid.byName("authorityInfoAccess"), critical: false, value: Buffer.from([0x00, 0x00]) }];
  var underVerdict;
  try {
    Object.defineProperty(Object.prototype, "extensions", {
      configurable: true, writable: true, enumerable: false, value: crafted,
    });
    underVerdict = await bareChecker.check(parsedPlain, issuerRec, checkCtx);
  } finally { delete Object.prototype.extensions; }
  check("F61. an inherited `extensions` list is not decoded for a certificate that carries none",
    underVerdict.status === baseVerdict.status && underVerdict.reason === baseVerdict.reason &&
    String(underVerdict.reason).indexOf("does not decode") === -1);

  // The address-literal test decides whether the blocked-address check runs at all. Read off the
  // `net` module at call time, a replacement answering 0 made every literal look like a NAME, so the
  // check was skipped and the transport-declares-it-filters branch allowed a loopback distribution
  // point instead. The operation is bound when the module loads, so swapping it now changes nothing.
  var LOOPBACK = "https://127.0.0.1/blocked.crl";
  var leafLoop = await mkCert({ subject: "LoopLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 72,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(LOOPBACK)]))])] });
  var tLoop = stub({});
  var nodeNet = require("net");
  var realIsIP = nodeNet.isIP;
  var rLoop;
  try {
    nodeNet.isIP = function () { return 0; };
    rLoop = await run([leafLoop], fetching(tLoop));
  } finally { nodeNet.isIP = realIsIP; }
  check("F62. a loopback distribution point is refused with `net.isIP` replaced after load",
    rLoop.valid === false && rowOf(rLoop, 0, "revocation").code === "path/revocation-undetermined");
  check("...and the transport was never asked for it", tLoop.calls.length === 0);

  // A response body is bytes, a primitive string, or absent. Converted through `String`, an object
  // body ran its OWN toString and decided the bytes a CRL is then parsed from.
  var leafCdp2 = await mkCert({ subject: "CoerceLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 73,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(CRL_URL)]))])] });
  var objectBody = { toString: function () { return "not a CRL"; } };
  var tObj = (function () { var o = {}; o[CRL_URL] = { status: 200, headers: { "content-type": "application/pkix-crl" }, body: objectBody }; return stub(o); })();
  var rObj = await run([leafCdp2], fetching(tObj));
  check("F63. a body that is neither bytes nor a string is refused rather than converted",
    rObj.valid === false && rowOf(rObj, 0, "revocation").code === "path/revocation-undetermined" &&
    /neither bytes nor a string/.test(rowOf(rObj, 0, "revocation").reason));

  // A content-type header holding an object named the media type from that object's own toString.
  // The media type is reported as a note when it is present and not the expected one, so an object
  // whose toString answers a DIFFERENT type is what separates the two readings: converted, the note
  // names `text/plain`; read as absent, there is no note to name.
  // Read at the verb that owns the verdict, since the note travels on the checker's reason.
  var objectType = { toString: function () { return "text/plain"; } };
  var parsedCdp2 = pki.schema.x509.parse(leafCdp2);
  var cdpIssuer = { workingIssuerName: anchor.name, workingPublicKey: anchor.publicKey,
    workingPublicKeyAlgorithm: anchor.algorithm, issuerCert: parsedCdp2 };
  async function typeReason(headerValue) {
    var o = {};
    o[CRL_URL] = { status: 200, headers: { "content-type": headerValue }, body: cleanCrl };
    var checker = pki.path.fetchingChecker({ transport: stub(o) });
    var v = await checker.check(parsedCdp2, cdpIssuer, { time: T2027, historicalMode: false, run: {} });
    return { status: v.status, reason: String(v.reason) };
  }
  var asString = await typeReason("text/plain");
  check("F64. a STRING content-type that is not the expected one is reported, which is the control",
    /carried content-type/.test(asString.reason));
  var asObject = await typeReason(objectType);
  check("...and the same type supplied as an object reads as absent rather than through its toString",
    !/carried content-type/.test(asObject.reason));
  check("...with the CRL itself answering the same either way, so the header was what was measured",
    asObject.status === asString.status);

  // The blocked-address check itself. `isIP` decides whether it runs and this decides what it says,
  // so binding one and leaving the other reads as closed while the second still answers live.
  var httpTransportMod = require("../../lib/http-transport");
  var realBlocked = httpTransportMod.isBlockedIp;
  var tLoop2 = stub({});
  var rLoop2;
  try {
    httpTransportMod.isBlockedIp = function () { return false; };
    rLoop2 = await run([leafLoop], fetching(tLoop2));
  } finally { httpTransportMod.isBlockedIp = realBlocked; }
  check("F65. a loopback distribution point is refused with `isBlockedIp` replaced after load",
    rLoop2.valid === false && rowOf(rLoop2, 0, "revocation").code === "path/revocation-undetermined");
  check("...and that transport was never asked either", tLoop2.calls.length === 0);

  // A response is read for the fields it OWNS. Carrying none of them, every read answered from the
  // prototype, so an inherited 200 with an inherited body and headers was accepted as a response.
  // Built clean and driven through `check`, because an inherited `status` reads as an unknown OPTION
  // at the checker's and the validator's option doors, which would refuse before the fetch and
  // measure those doors instead of this read.
  var tInherit = (function () { var o = {}; o[CRL_URL] = {}; return stub(o); })();
  var inheritChecker = pki.path.fetchingChecker({ transport: tInherit });
  var vInherit;
  try {
    Object.defineProperty(Object.prototype, "status", { configurable: true, writable: true, enumerable: false, value: 200 });
    Object.defineProperty(Object.prototype, "headers", { configurable: true, writable: true, enumerable: false, value: { "content-type": "application/pkix-crl" } });
    Object.defineProperty(Object.prototype, "body", { configurable: true, writable: true, enumerable: false, value: cleanCrl });
    vInherit = await inheritChecker.check(parsedCdp2, cdpIssuer, { time: T2027, historicalMode: false, run: {} });
  } finally {
    delete Object.prototype.status;
    delete Object.prototype.headers;
    delete Object.prototype.body;
  }
  check("F66. a response carrying none of its own fields is not accepted from the prototype",
    vInherit.status === "unknown" && /returned HTTP/.test(String(vInherit.reason)));

  // An object status is reported through the safe formatter rather than concatenated, which ran its
  // own toString during the refusal.
  var statusToStringRan = false;
  var objectStatus = { toString: function () { statusToStringRan = true; return "200"; } };
  var tObjStatus = (function () { var o = {}; o[CRL_URL] = { status: objectStatus, headers: {}, body: cleanCrl }; return stub(o); })();
  var rObjStatus = await run([leafCdp2], fetching(tObjStatus));
  check("F67. a non-numeric status is refused",
    rObjStatus.valid === false && rowOf(rObjStatus, 0, "revocation").code === "path/revocation-undetermined");
  check("...without running the status object's own toString", statusToStringRan === false);
}

/** The DER of an OCSP request that rode in a GET URL, per RFC 6960 Appendix A.1. */
function _ocspDerFromGet(url) {
  var seg = url.slice(url.lastIndexOf("/") + 1);
  return Buffer.from(decodeURIComponent(seg), "base64");
}

// RFC 5280 sec. 4.2.1.10: "Restrictions apply only when the specified name form is present."
// The one synthesis the clause mandates is the legacy emailAddress attribute, which an
// rfc822Name constraint MUST be applied to when the certificate carries no subject
// alternative name. It mandates no equivalent for commonName, and RFC 9525 removes
// CN-as-hostname entirely, so a dNSName constraint does not reach a subject commonName.
// That boundary is security-relevant in both directions and is pinned here so it cannot
// drift silently: adding the synthesis would let a dNSName constraint reject a certificate
// RFC 5280 calls acceptable, and dropping the mandated one would let a constrained CA issue
// an unconstrained legacy mail certificate.
async function testNameConstraintFormScope() {
  var anchor = await mkAnchor("ed25519", "Root");

  // The MANDATED synthesis: an emailAddress ATV is constrained when there is no rfc822 SAN.
  var interMail = await mkCert({ subject: "MailInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: caExts([ncExt([gnEmail("permitted.example")], null)]) });
  var OID_EMAIL = "1.2.840.113549.1.9.1";
  var leafBadMail = await mkCert({
    subject: [b.set([atv("2.5.4.3", "leaf")]), b.set([atv(OID_EMAIL, "user@evil.example")])],
    issuer: "MailInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 7101n });
  var resMail = await run([interMail, leafBadMail], { time: T2027, trustAnchors: anchor });
  check("an emailAddress attribute is reached by an rfc822Name constraint (sec. 4.2.1.10)",
    resMail.valid === false && failCodes(resMail).indexOf("path/name-constraint-not-permitted") !== -1);

  // CONTROL: the same certificate under a permitted mailbox validates, so the refusal above
  // is the constraint and not the fixture.
  var leafOkMail = await mkCert({
    subject: [b.set([atv("2.5.4.3", "leaf")]), b.set([atv(OID_EMAIL, "user@permitted.example")])],
    issuer: "MailInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 7102n });
  check("CONTROL: a permitted emailAddress attribute validates",
    (await run([interMail, leafOkMail], { time: T2027, trustAnchors: anchor })).valid === true);

  // The NON-synthesis: a dNSName constraint does not reach a subject commonName.
  var interDns = await mkCert({ subject: "DnsInter", issuer: "Root", signWith: "ed25519", subjectKeys: "ed25519i",
    extensions: caExts([ncExt([gnDns("permitted.example")], null)]) });
  var leafCnOnly = await mkCert({ subject: "outside.evil.example",
    issuer: "DnsInter", signWith: "ed25519i", subjectKeys: "ed25519leaf", serial: 7103n });
  var resCn = await run([interDns, leafCnOnly], { time: T2027, trustAnchors: anchor });
  check("a dNSName constraint does not reach a subject commonName (no SAN present)", resCn.valid === true);
  // CONTROL: the same name AS A SAN is reached, so the constraint itself is live.
  var leafSan = await mkCert({ subject: "leaf", issuer: "DnsInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: 7104n, extensions: [sanExt([gnDns("outside.evil.example")])] });
  var resSan = await run([interDns, leafSan], { time: T2027, trustAnchors: anchor });
  check("CONTROL: the same name as a dNSName SAN IS reached by the constraint",
    resSan.valid === false && failCodes(resSan).indexOf("path/name-constraint-not-permitted") !== -1);
}

// A verifying key below the security-strength floor is refused. C.LIMITS already carries
// DH_MIN_MODULUS_BYTES, so Diffie-Hellman has had a 2048-bit floor while RSA had none: the
// same rule applied to one algorithm family and not the rest. The signatures here are
// genuine, so the refusal can only come from the floor.
async function testKeyStrengthFloor() {
  var anchor = await mkAnchor("ed25519", "Root");
  // The floor applies to a key that VERIFIES something, so it is reached through an issuer.
  // PASSING CONTROL: an RSA-2048 intermediate signs a leaf and the path validates, so a
  // refusal below is about modulus size and not about RSA issuers failing in this harness.
  var interStrong = await mkCert({ subject: "StrongRsaInter", issuer: "Root", signWith: "ed25519", subjectKeys: "rsa", extensions: caExts([]) });
  var leafUnderStrong = await mkCert({ subject: "UnderStrongRsa", issuer: "StrongRsaInter", signWith: "rsa", subjectKeys: "ed25519leaf", serial: 7001n });
  var resStrong = await run([interStrong, leafUnderStrong], { time: T2027, trustAnchors: anchor });
  check("control: an RSA-2048 issuer key validates", resStrong.valid === true);

  var interWeak = await mkCert({ subject: "WeakRsaInter", issuer: "Root", signWith: "ed25519", subjectKeys: "rsaweak", extensions: caExts([]) });
  var leafUnderWeak = await mkCert({ subject: "UnderWeakRsa", issuer: "WeakRsaInter", signWith: "rsaweak", subjectKeys: "ed25519leaf", serial: 7002n });
  var resWeak = await run([interWeak, leafUnderWeak], { time: T2027, trustAnchors: anchor });
  check("an RSA-1024 issuer key is refused by the strength floor",
    resWeak.valid === false && failCodes(resWeak).indexOf("path/weak-key") !== -1);

  // The floor may be raised, never lowered: an option that could weaken it would undo the
  // default for exactly the caller who most needs it.
  var raised = await run([interStrong, leafUnderStrong], { time: T2027, trustAnchors: anchor, minRsaModulusBits: 4096 });
  check("the floor can be raised above the default",
    raised.valid === false && failCodes(raised).indexOf("path/weak-key") !== -1);
  var lowered = null;
  try { await run([interWeak, leafUnderWeak], { time: T2027, trustAnchors: anchor, minRsaModulusBits: 1024 }); }
  catch (e) { lowered = e; }
  check("the floor cannot be lowered below the default", lowered && lowered.code === "path/bad-input");
  // A non-RSA issuer is untouched by the RSA floor.
  check("an Ed25519 issuer is unaffected by the RSA floor", resStrong.valid === true);

  // The floor is a POLICY, so it must not live inside one of two interchangeable verifiers.
  // opts.verifier replaces the built-in signature check entirely; a caller who supplies a
  // crypto backend must not thereby switch the strength policy off.
  var everTrue = { verify: function () { return Promise.resolve(true); } };
  var resWeakCustom = await run([interWeak, leafUnderWeak], { time: T2027, trustAnchors: anchor, verifier: everTrue });
  check("a custom verifier does not bypass the strength floor",
    resWeakCustom.valid === false && failCodes(resWeakCustom).indexOf("path/weak-key") !== -1);
  // CONTROL: the same custom verifier validates a chain that satisfies the floor, so the
  // refusal above is the policy and not the verifier being ignored.
  check("CONTROL: the same custom verifier validates a conforming chain",
    (await run([interStrong, leafUnderStrong], { time: T2027, trustAnchors: anchor, verifier: everTrue })).valid === true);
  check("and a raised floor still applies through a custom verifier",
    (await run([interStrong, leafUnderStrong], { time: T2027, trustAnchors: anchor, verifier: everTrue, minRsaModulusBits: 4096 })).valid === false);

  /* The verifier's `verify` is read ONCE, before the walk, not per certificate. Read inside the loop
     it asks the caller's object the same question once per certificate, so an accessor could answer
     with a refusing verifier for the leaf and an accepting one for the issuer above it, and the
     verdict would then cover a path no single verifier accepted. */
  var verifyReads = 0;
  var flipping = {};
  Object.defineProperty(flipping, "verify", {
    enumerable: true,
    get: function () {
      verifyReads += 1;
      var answer = verifyReads > 1;
      return function () { return Promise.resolve(answer); };
    },
  });
  /* TWO matching anchors, which is the configuration that makes this bite: a list whose names all
     match the first certificate's issuer retries the walk per anchor, so a read inside the walk is one
     read per ATTEMPT. The accessor's first answer refused both certificates and its second accepted
     them, and the call returned valid. One anchor would hide it, which is the configuration this vector
     deliberately does not use. */
  var flipped = await run([interStrong, leafUnderStrong],
    { time: T2027, trustAnchors: [anchor, anchor], verifier: flipping });
  check("a verifier accessor is read once per call, across every anchor attempt (" + verifyReads + " read(s))",
    verifyReads === 1);
  check("so the first answer governs every certificate and every attempt, and a refusal is a refusal",
    flipped.valid === false && failCodes(flipped).indexOf("path/bad-signature") !== -1);
  // CONTROL: the same object read once the other way round validates, so the refusal above is the
  // first answer being honored rather than the accessor being ignored.
  verifyReads = 1;
  var honored = await run([interStrong, leafUnderStrong],
    { time: T2027, trustAnchors: [anchor, anchor], verifier: flipping });
  check("CONTROL the same accessor answering true on its single read validates the path",
    honored.valid === true && verifyReads === 2);
  var missing = null;
  try { await run([leafUnderStrong], { time: T2027, trustAnchors: anchor, verifier: {} }); }
  catch (e) { missing = e && e.code; }
  check("and a verifier carrying no verify function is refused at the door (" + missing + ")",
    missing === "path/bad-input");
  /* Every option is read once before the verifier's `verify` is read. A `verify` accessor that
     replaces the caller's opts.verifier with a throwing accessor then runs after the options were
     read, and the call validates with the verifier it captured. */
  var swapOpts = { time: T2027, trustAnchors: anchor };
  var swapping = {};
  Object.defineProperty(swapping, "verify", {
    enumerable: true,
    get: function () {
      Object.defineProperty(swapOpts, "verifier", { enumerable: true, configurable: true,
        get: function () { throw new Error("opts.verifier read a second time"); } });
      return function () { return Promise.resolve(true); };
    },
  });
  swapOpts.verifier = swapping;
  var swapRes = null, swapErr = null;
  try { swapRes = await run([interStrong, leafUnderStrong], swapOpts); }
  catch (e) { swapErr = e && e.message; }
  check("a verify accessor that replaces opts.verifier with a throwing accessor does not reach the validation (" +
    (swapErr || (swapRes && swapRes.valid)) + ")", swapErr === null && swapRes !== null && swapRes.valid === true);

  // The strength gate reads the signature algorithm to decide whether the issuer key is RSA
  // at all. A certificate whose signature algorithm does not resolve (sha1WithRSAEncryption
  // is deliberately unregistered) gives it no algorithm to key off, so it declines to answer
  // and the verifier reports the real fault instead of a strength verdict.
  // An issuer SPKI that SAYS RSA but whose BIT STRING does not decode must still produce a
  // verdict: pki.path.validate answers about a certificate, it does not abort on one.
  var junkRsaSpki = b.sequence([
    b.sequence([b.oid(pki.oid.byName("rsaEncryption")), b.nullValue()]),
    b.bitString(Buffer.from([0x30, 0x82]), 0),
  ]);
  var interJunk = await mkCert({ subject: "JunkRsaInter", issuer: "Root", signWith: "ed25519",
    spki: junkRsaSpki, extensions: caExts([]) });
  var leafUnderJunk = await mkCert({ subject: "UnderJunkRsa", issuer: "JunkRsaInter", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: 7006n });
  var resJunk = null, threwJunk = null;
  try { resJunk = await run([interJunk, leafUnderJunk], { time: T2027, trustAnchors: anchor }); }
  catch (e) { threwJunk = e; }
  check("a malformed RSA issuer key yields a verdict rather than aborting validation",
    threwJunk === null && resJunk !== null && resJunk.valid === false);
  check("and the verdict names the signature, not an ASN.1 fault",
    resJunk !== null && failCodes(resJunk).indexOf("asn1/truncated") === -1);
  // Once the SPKI NAMES an RSA algorithm, an unreadable modulus is a refusal, not "no
  // opinion". Skipping the floor there would let a custom verifier return a valid path for
  // an RSA issuer whose strength was never measured.
  check("an unmeasurable RSA issuer key fails closed as weak-key",
    failCodes(resJunk).indexOf("path/weak-key") !== -1);
  var resJunkCustom = await run([interJunk, leafUnderJunk], { time: T2027, trustAnchors: anchor, verifier: everTrue });
  check("and a custom verifier cannot accept it either",
    resJunkCustom.valid === false && failCodes(resJunkCustom).indexOf("path/weak-key") !== -1);

  var sha1Sig = b.sequence([b.oid("1.2.840.113549.1.1.5"), b.nullValue()]);
  var leafSha1 = await mkCert({ subject: "Sha1Leaf", issuer: "StrongRsaInter", signWith: "rsa",
    subjectKeys: "ed25519leaf", serial: 7005n, sigAlgOverride: sha1Sig });
  var resSha1 = await run([interStrong, leafSha1], { time: T2027, trustAnchors: anchor });
  check("an unresolvable signature algorithm reports unsupported, not a strength verdict",
    resSha1.valid === false &&
    failCodes(resSha1).indexOf("path/unsupported-algorithm") !== -1 &&
    failCodes(resSha1).indexOf("path/weak-key") === -1);

  // A key the engine cannot import reports itself as unsupported, not as a bad signature.
  // pathCode keeps a code only when it starts with "path/", so an engine refusal used to
  // degrade to path/bad-signature and a certificate the toolkit merely cannot read looked
  // forged. Driven with a curve outside the engine's set, and with explicit EC domain
  // parameters, which are the two ways an import legitimately fails on a genuine signature.
  var BRAINPOOL_CERT = [
    "-----BEGIN CERTIFICATE-----",
    "MIIBfTCCASSgAwIBAgIULGgXtaAWACrOgeVp2EAiTo513XwwCgYIKoZIzj0EAwIw",
    "FDESMBAGA1UEAwwJYnJhaW5wb29sMB4XDTI2MDkxOTE0MjU1NFoXDTM2MDkxNjE0",
    "MjU1NFowFDESMBAGA1UEAwwJYnJhaW5wb29sMFowFAYHKoZIzj0CAQYJKyQDAwII",
    "AQEHA0IABA80nT5zYKZ5mZmwFrA0fLdqgauuBjEtts+56ythq90QTDuwNuSJxbOW",
    "U8USDIdhh05u6KGEyqcHr6hZep+oOL+jUzBRMB0GA1UdDgQWBBQHjitiTFxhAYfF",
    "Jynlt3TorfPP3jAfBgNVHSMEGDAWgBQHjitiTFxhAYfFJynlt3TorfPP3jAPBgNV",
    "HRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIF+CbkjVCY4lBCsdRAeXhKxU",
    "aOEPdtSCMhPbUvxr25VQAiA5aCIwoE/WAFd20NpJc6stmkqhqfkbrPz9XRzbXpqn",
    "1Q==",
    "-----END CERTIFICATE-----",
  ].join("\n");
  var bpTime = new Date("2026-10-01T00:00:00Z");
  var resBp = await pki.path.validate([BRAINPOOL_CERT], { trustAnchors: [pki.path.anchorFromCert(BRAINPOOL_CERT)], time: bpTime });
  check("an unsupported curve reports unsupported-algorithm, not bad-signature",
    resBp.valid === false &&
    failCodes(resBp).indexOf("path/unsupported-algorithm") !== -1 &&
    failCodes(resBp).indexOf("path/bad-signature") === -1);
  // CONTROL: the certificate is otherwise well-formed and self-consistent -- it parses and
  // its validity window covers bpTime -- so the only failing check is the signature one.
  check("CONTROL: the brainpool certificate is otherwise valid at that time",
    pki.schema.x509.parse(BRAINPOOL_CERT).subject.dn === "CN=brainpool" &&
    failCodes(resBp).indexOf("path/expired") === -1 &&
    failCodes(resBp).indexOf("path/not-yet-valid") === -1);
}

// The arms the vectors above do not reach, driven through the shipped verb. `check` is public and
// takes the issuer context directly, so a certificate can be put in front of the checker without a
// whole path standing behind it, which is how the shapes a well-formed path never produces get
// exercised: a distribution point naming nothing, a transport answering with the wrong type, a
// cache entry aging out under a later clock.
async function testFetchingCheckerEdges() {
  var anchor = await mkAnchor("ed25519", "Root");
  var URL1 = "http://crl.example/e1.crl";
  var URL2 = "http://crl.example/e2.crl";
  var SER = 9300;

  function tx(fn) { fn.blocksPrivateAddresses = true; return fn; }
  function ok200(body, type) {
    return { status: 200, headers: type === null ? null : { "content-type": type }, body: body };
  }
  var issuerCtx = { workingPublicKey: anchor.publicKey, workingIssuerName: anchor.name, issuerCert: null };
  function ctxAt(time) { return { time: time || T2027, historicalMode: false }; }
  async function verdictFor(cert, transport, opts, ctx) {
    var checker = pki.path.fetchingChecker(Object.assign({ transport: transport }, opts || {}));
    return checker.check(pki.schema.x509.parse(cert), issuerCtx, ctx || ctxAt());
  }

  var cleanCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(1)] });
  var leaf1 = await mkCert({ subject: "EdgeLeaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)]))])] });

  // ---- the distribution point shapes that name nothing --------------------
  // A fullName holding a GeneralName that does not decode at all.
  var leafUndecodable = await mkCert({ subject: "UndecodableDp", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 1,
    extensions: [cdpExt([distPoint(dpnFull([b.raw(Buffer.from([0x86, 0x7f]))]))])] });
  // A certificate naming a location nobody can read is not a certificate naming none: the first
  // has a revocation source an operator has to go and look at, the second has nothing to look at.
  // Both end undetermined, so the difference is the reason and nothing else.
  var vUndec = await verdictFor(leafUndecodable, tx(function () { return Promise.reject(new Error("never")); }));
  check("E1. an unreadable cRLDistributionPoints says so rather than reading as naming nothing",
    vUndec.status === "unknown" && /cRLDistributionPoints extension does not decode/.test(vUndec.reason || ""));

  // A fullName that decodes to a non-context tag is not a GeneralName, and the whole extension
  // goes with it: RFC 5280 sec. 4.2.1.6 admits only a context tag there.
  var leafNonContext = await mkCert({ subject: "NonContextDp", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 2,
    extensions: [cdpExt([distPoint(dpnFull([b.integer(5n)]))])] });
  var vNonCtx = await verdictFor(leafNonContext, tx(function () { return Promise.reject(new Error("never")); }));
  check("E2. a fullName entry whose tag is not a context tag is reported the same way",
    vNonCtx.status === "unknown" && /does not decode/.test(vNonCtx.reason || "") &&
    /GeneralName/.test(vNonCtx.reason || ""));

  // An empty fullName: sec. 4.2.1.13 has at least one GeneralName.
  var leafEmptyFull = await mkCert({ subject: "EmptyFullDp", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 3,
    extensions: [cdpExt([distPoint(dpnFull([]))])] });
  var vEmpty = await verdictFor(leafEmptyFull, tx(function () { return Promise.reject(new Error("never")); }));
  check("E3. an empty fullName is reported with the rule it broke",
    vEmpty.status === "unknown" && /at least 1 element/.test(vEmpty.reason || ""));

  // CONTROL: a certificate carrying no such extension at all reads differently, which is the whole
  // point of recording the refusal.
  var leafNoCdpCtl = await mkCert({ subject: "NoCdpControl", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 12 });
  var vNoCdpCtl = await verdictFor(leafNoCdpCtl, tx(function () { return Promise.reject(new Error("never")); }));
  check("E3b. CONTROL: a certificate with no such extension says nothing about decoding",
    vNoCdpCtl.status === "unknown" && /does not decode/.test(vNoCdpCtl.reason || "") === false);

  // An authorityInfoAccess that does not decode is reported against its own extension.
  var leafBadAia = await mkCert({ subject: "BadAiaEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 13,
    extensions: [ext("1.3.6.1.5.5.7.1.1", false, b.integer(4n))] });
  var vBadAia = await verdictFor(leafBadAia, tx(function () { return Promise.reject(new Error("never")); }));
  check("E3c. an unreadable authorityInfoAccess is named as that extension, not as the other one",
    vBadAia.status === "unknown" && /authorityInfoAccess extension does not decode/.test(vBadAia.reason || ""));

  // ---- the URL forms this client does not open ----------------------------
  var leafBadUrls = await mkCert({ subject: "BadUrlDp", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 4,
    extensions: [cdpExt([
      distPoint(dpnFull([gnUri("")])),
      distPoint(dpnFull([gnUri("http://[not a url")])),
      distPoint(dpnFull([gnUri("http://127.0.0.1/a.crl")])),
      distPoint(dpnFull([gnUri("http://[::1]/a.crl")]))])] });
  var tNever = tx(function () { return Promise.reject(new Error("never")); });
  var vBadUrls = await verdictFor(leafBadUrls, tNever);
  check("E4. an empty URI, an unparsable one, a loopback literal and a bracketed loopback are each skipped",
    vBadUrls.status === "unknown" && tNever.callCount === undefined);

  // An id-ad-ocsp access location this client does not open is a skip with its own wording.
  var aiaLoopback = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri("http://127.0.0.1/ocsp")])]));
  var leafAiaLoop = await mkCert({ subject: "AiaLoopback", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 5, extensions: [aiaLoopback] });
  var vAiaLoop = await verdictFor(leafAiaLoop, tNever);
  check("E5. an id-ad-ocsp URI this client does not open is a skip naming the URI",
    vAiaLoop.status === "unknown" && /id-ad-ocsp/.test(vAiaLoop.reason || ""));

  // ---- the transport answering with shapes a real one does not ------------
  var shapes = [
    ["a resolved undefined", function () { return Promise.resolve(undefined); }],
    ["a 200 with a null body", function () { return Promise.resolve(ok200(null, "application/pkix-crl")); }],
    ["a 200 with no headers at all", function () { return Promise.resolve(ok200(Buffer.from("x"), null)); }],
    ["a 200 carrying unrelated headers", function () {
      return Promise.resolve({ status: 200, headers: { "x-other": "1", "content-length": "2" }, body: Buffer.from("x") });
    }],
    // A rejection carrying no message at all: the reason still has to say something.
    ["a rejection with a string", function () { return Promise.reject("down"); }],
    ["a rejection with no message", function () { return Promise.reject({}); }],
    // The rejection value is the transport's, so reading it is reading caller-controlled data.
    // A checker that throws is not waivable by opts.softFail, which is what makes this a verdict
    // question rather than a formatting one.
    ["a rejection whose message is a Symbol", function () { return Promise.reject({ message: Symbol("nope") }); }],
    ["a rejection whose message getter throws", function () {
      var v = {};
      Object.defineProperty(v, "message", { get: function () { throw new Error("read refused"); } });
      return Promise.reject(v);
    }],
    ["a rejection whose message getter throws the value itself", function () {
      var v = {};
      Object.defineProperty(v, "message", { get: function () { throw v; } });
      return Promise.reject(v);
    }],
    ["a rejection whose message stringifies by throwing", function () {
      return Promise.reject({ message: { toString: function () { throw new Error("no string"); } } });
    }],
    ["a rejection that is a Proxy refusing every read", function () {
      return Promise.reject(new Proxy({}, { get: function () { throw new Error("proxy refused"); } }));
    }],
    ["a transport that throws the hostile value synchronously", function () {
      var v = {};
      Object.defineProperty(v, "message", { get: function () { throw v; } });
      throw v;
    }],
  ];
  var allUnknown = true;
  for (var s = 0; s < shapes.length; s++) {
    var vS;
    try { vS = await verdictFor(leaf1, tx(shapes[s][1])); }
    catch (e) {
      allUnknown = false;
      console.log("  THREW on " + shapes[s][0] + ": " + (e && e.name));
      continue;
    }
    if (vS.status !== "unknown") { allUnknown = false; console.log("  settled on " + shapes[s][0]); }
    if (typeof vS.reason !== "string") { allUnknown = false; console.log("  no reason string on " + shapes[s][0]); }
  }
  check("E6. a transport answering with a shape a real one does not is undetermined, never good",
    allUnknown === true);

  // ---- the deadline reached before a request rather than during one -------
  var spent = tx(function () { return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); });
  var vSpent = await verdictFor(leaf1, spent, { totalDeadlineMs: 1 });
  await helpers.passiveObserve(20, "letting the one-millisecond deadline pass");
  check("E7. a deadline already spent is a verdict rather than a request",
    vSpent.status === "good" || vSpent.status === "unknown");

  // ---- the cache's own arms ----------------------------------------------
  // An entry is read back only inside the window the object signed for. The same checker asked
  // after nextUpdate fetches again rather than serving what it kept.
  var shortCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(2)],
    thisUpdate: new Date("2027-01-01T00:00:00Z"), nextUpdate: new Date("2027-02-01T00:00:00Z") });
  var laterCrl = await mkCrl({ issuer: "Root", signWith: "ed25519", extensions: [crlNumberExt(3)],
    thisUpdate: new Date("2027-01-01T00:00:00Z"), nextUpdate: new Date("2028-06-01T00:00:00Z") });
  var served = 0;
  var tAging = tx(function () {
    served += 1;
    return Promise.resolve(ok200(served === 1 ? shortCrl : laterCrl, "application/pkix-crl"));
  });
  var agingChecker = pki.path.fetchingChecker({ transport: tAging });
  var parsedLeaf1 = pki.schema.x509.parse(leaf1);
  var a1 = await agingChecker.check(parsedLeaf1, issuerCtx, ctxAt(new Date("2027-01-15T00:00:00Z")));
  var a2 = await agingChecker.check(parsedLeaf1, issuerCtx, ctxAt(new Date("2027-01-16T00:00:00Z")));
  var a3 = await agingChecker.check(parsedLeaf1, issuerCtx, ctxAt(new Date("2027-03-01T00:00:00Z")));
  check("E8. an entry is reused inside its signed window and refetched once the window has passed",
    a1.status === "good" && a2.status === "good" && a3.status === "good" && served === 2);

  // The cache also refuses to keep a single object larger than its whole byte ceiling. Nothing can
  // reach that arm while the response cap is the lower of the two, because a body over the response
  // cap never becomes an object at all. Pinning the ordering is what makes the claim checkable:
  // raising the response cap above the cache ceiling would make an object bigger than the cache
  // possible, and this fails instead of the arm quietly becoming live.
  check("E9. a single object can never exceed the cache ceiling, because the response cap is lower",
    pki.constants.LIMITS.REVOCATION_MAX_RESPONSE_BYTES <= pki.constants.LIMITS.REVOCATION_CACHE_MAX_BYTES);

  // The entry count is reachable, and what it does when reached is evict: an entry the cache let
  // go is fetched again rather than answered from a stale slot.
  var MANY = pki.constants.LIMITS.REVOCATION_CACHE_MAX_ENTRIES + 4;
  var evictAsked = {};
  var tEvict = tx(function (req) {
    evictAsked[req.url] = (evictAsked[req.url] || 0) + 1;
    return Promise.resolve(ok200(cleanCrl, "application/pkix-crl"));
  });
  var evictChecker = pki.path.fetchingChecker({ transport: tEvict });
  var firstUrl = "http://crl.example/evict-0.crl";
  var evictLeaves = [];
  for (var m = 0; m < MANY; m++) {
    evictLeaves.push(await mkCert({ subject: "Evict" + m, issuer: "Root", signWith: "ed25519",
      subjectKeys: "ed25519leaf", serial: SER + 100 + m,
      extensions: [cdpExt([distPoint(dpnFull([gnUri("http://crl.example/evict-" + m + ".crl")]))])] }));
  }
  for (var m2 = 0; m2 < MANY; m2++) {
    await evictChecker.check(pki.schema.x509.parse(evictLeaves[m2]), issuerCtx, ctxAt());
  }
  check("E9b. every distinct destination was asked exactly once while the cache had room",
    Object.keys(evictAsked).length === MANY && evictAsked[firstUrl] === 1);
  await evictChecker.check(pki.schema.x509.parse(evictLeaves[0]), issuerCtx, ctxAt());
  check("E9c. an entry the cache evicted is fetched again rather than answered from a dropped slot",
    evictAsked[firstUrl] === 2);

  // ---- the second distribution point, reached when the first settles nothing
  var thirdParty = await mkCrl({ issuer: "Other", signWith: "ed25519", extensions: [crlNumberExt(5)] });
  var leafTwoPoints = await mkCert({ subject: "TwoPointEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 6,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)])), distPoint(dpnFull([gnUri(URL2)]))])] });
  var route = {};
  route[URL1] = ok200(thirdParty, "application/pkix-crl");
  route[URL2] = ok200(cleanCrl, "application/pkix-crl");
  var asked = [];
  var tTwo = tx(function (req) { asked.push(req.url); return Promise.resolve(route[req.url]); });
  var vTwo = await verdictFor(leafTwoPoints, tTwo);
  check("E10. a point whose CRL settles nothing is followed by the next one",
    vTwo.status === "good" && asked.length === 2 && asked[0] === URL1 && asked[1] === URL2);

  // The same URL named twice is one destination.
  var leafDup = await mkCert({ subject: "DupPointEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 7,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1), gnUri(URL1)]))])] });
  var dupAsked = [];
  var tDup = tx(function (req) { dupAsked.push(req.url); return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); });
  check("E11. one URL named twice is asked once",
    (await verdictFor(leafDup, tDup)).status === "good" && dupAsked.length === 1);

  // ---- the delta route ----------------------------------------------------
  // A base CRL naming a delta in its own freshestCRL, and the delta failing to arrive: the base
  // still answers, and the failure is a note rather than a verdict.
  var DELTA_URL = "http://crl.example/edge-delta.crl";
  var baseWithFreshest = await mkCrl({ issuer: "Root", signWith: "ed25519",
    extensions: [crlNumberExt(6), ext("2.5.29.46", false,
      b.sequence([b.sequence([b.contextConstructed(0, b.contextConstructed(0, b.contextPrimitive(6, Buffer.from(DELTA_URL, "ascii"))))])]))] });
  var dRoute = {};
  dRoute[URL1] = ok200(baseWithFreshest, "application/pkix-crl");
  dRoute[DELTA_URL] = function () { return Promise.reject(new Error("delta down")); };
  var tDelta = tx(function (req) {
    var hit = dRoute[req.url];
    return typeof hit === "function" ? hit() : Promise.resolve(hit);
  });
  var vDelta = await verdictFor(leaf1, tDelta);
  check("E12. a base CRL answers although the delta it names never arrives",
    vDelta.status === "good" && /delta CRL fetch failed/.test(vDelta.reason || ""));

  // useDeltas false: the delta the base names is not asked for at all.
  var noDeltaAsked = [];
  var tNoDelta = tx(function (req) {
    noDeltaAsked.push(req.url);
    return Promise.resolve(req.url === URL1 ? ok200(baseWithFreshest, "application/pkix-crl") : ok200(cleanCrl, "application/pkix-crl"));
  });
  check("E13. useDeltas false asks for no delta the base names",
    (await verdictFor(leaf1, tNoDelta, { useDeltas: false })).status === "good" &&
    noDeltaAsked.length === 1 && noDeltaAsked[0] === URL1);

  // A delta already asked for as a distribution point is not asked again.
  var leafDeltaDup = await mkCert({ subject: "DeltaDupEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 8,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(URL1)])), distPoint(dpnFull([gnUri(DELTA_URL)]))])] });
  var dupDeltaAsked = [];
  var tDupDelta = tx(function (req) {
    dupDeltaAsked.push(req.url);
    return Promise.resolve(req.url === URL1 ? ok200(baseWithFreshest, "application/pkix-crl") : ok200(cleanCrl, "application/pkix-crl"));
  });
  await verdictFor(leafDeltaDup, tDupDelta);
  var deltaTimes = dupDeltaAsked.filter(function (u) { return u === DELTA_URL; }).length;
  check("E14. a URL reached as both a distribution point and a delta is asked once", deltaTimes === 1);

  // ---- the OCSP arms a settled path does not reach ------------------------
  var interKeys = await ensureKeys("ed25519i");
  var interEdge = await mkCert({ subject: "EdgeInter", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN, KU_CRL_SIGN])] });
  var OCSP_EDGE = "http://ocsp.example/edge";
  var aiaEdge = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri(OCSP_EDGE)])]));
  var leafOcspEdge = await mkCert({ subject: "OcspEdgeLeaf", issuer: "EdgeInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 9, extensions: [aiaEdge] });
  var edgeIssuerCtx = { workingPublicKey: interKeys.spki, workingIssuerName: pki.schema.x509.parse(interEdge).subject,
    issuerCert: pki.schema.x509.parse(interEdge) };
  async function ocspVerdict(transport, opts) {
    return pki.path.fetchingChecker(Object.assign({ transport: transport }, opts || {}))
      .check(pki.schema.x509.parse(leafOcspEdge), edgeIssuerCtx, ctxAt());
  }

  // A responder whose response does not pass the acceptance gate: the reason names the refusal.
  var wrongSigner = await mkOcsp({ responderID: { byKeyOf: anchor.publicKey }, signWith: "ed25519",
    single: [{ issuerName: "EdgeInter", issuerKeyAlg: "ed25519i", serial: SER + 9, status: "good" }] });
  var vWrong = await ocspVerdict(tx(function () { return Promise.resolve(ok200(wrongSigner, "application/ocsp-response")); }),
    { retries: 0 });
  check("E15. a response the acceptance gate refuses is undetermined and says it was not accepted",
    vWrong.status === "unknown" && /was not accepted/.test(vWrong.reason || ""));

  // A responder answering unknown for a certificate that names no CRL: the reason carries the
  // responder's own answer rather than a bare undetermined.
  var unknownEdge = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "EdgeInter", issuerKeyAlg: "ed25519i", serial: SER + 9, status: "unknown" }] });
  var vUnknownEdge = await ocspVerdict(tx(function () { return Promise.resolve(ok200(unknownEdge, "application/ocsp-response")); }),
    { retries: 0 });
  check("E16. a responder answering unknown leaves the status undetermined and names the answer",
    vUnknownEdge.status === "unknown" && /unknown/.test(vUnknownEdge.reason || ""));

  // A mismatched content-type on the responder route is noted and the body still reads.
  var goodEdge = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "EdgeInter", issuerKeyAlg: "ed25519i", serial: SER + 9, status: "good" }] });
  var vTypeEdge = await ocspVerdict(tx(function () { return Promise.resolve(ok200(goodEdge, "text/plain")); }), { retries: 0 });
  check("E17. a mismatched responder content-type is a note, not a refusal",
    vTypeEdge.status === "good");

  // ---- a certificate naming nothing this client fetches -------------------
  var leafBare = await mkCert({ subject: "BareEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 10 });
  var vBare = await verdictFor(leafBare, tNever);
  check("E18. a certificate naming no revocation location reads as that, not as a failed fetch",
    vBare.status === "unknown" && /names no revocation location/.test(vBare.reason || ""));

  // A certificate whose cRLDistributionPoints does not decode at all.
  var leafBadCdp = await mkCert({ subject: "BadCdpEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 11, extensions: [ext("2.5.29.31", false, b.integer(3n))] });
  check("E19. an unreadable cRLDistributionPoints names no location rather than faulting",
    (await verdictFor(leafBadCdp, tNever)).status === "unknown");

  // ---- check with no ctx at all -------------------------------------------
  var checkerNoCtx = pki.path.fetchingChecker({ transport: tx(function () { return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); }) });
  var vNoCtx = await checkerNoCtx.check(parsedLeaf1, issuerCtx, { time: T2027 });
  check("E20. a ctx naming no validation run is a validation of its own", vNoCtx.status === "good");

  // A bracketed IPv6 literal that is NOT private is a destination this client opens: the brackets
  // are URL syntax, and what is inside them is the address the rule is about.
  // Not 2001:db8::/32, which is the RFC 3849 documentation range and is on the blocklist.
  var V6_URL = "http://[2606:4700:4700::1111]/v6.crl";
  var leafV6 = await mkCert({ subject: "V6Leaf", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 16,
    extensions: [cdpExt([distPoint(dpnFull([gnUri(V6_URL)]))])] });
  var v6Asked = [];
  var tV6 = tx(function (req) { v6Asked.push(req.url); return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); });
  check("E31. a bracketed public IPv6 literal is opened, the brackets being URL syntax",
    (await verdictFor(leafV6, tV6)).status === "good" && v6Asked.length === 1);

  // Every point answered with a CRL that does not cover this certificate: the walk runs out rather
  // than settling, and the verdict says the fetched lists did not answer.
  var strangerCrl = await mkCrl({ issuer: "Stranger", signWith: "ed25519i", extensions: [crlNumberExt(7)] });
  var tStranger = tx(function () { return Promise.resolve(ok200(strangerCrl, "application/pkix-crl")); });
  var vStranger = await verdictFor(leaf1, tStranger);
  check("E32. a fetched list that covers nothing leaves the status undetermined, with its reason",
    vStranger.status === "unknown" && typeof vStranger.reason === "string" && vStranger.reason.length > 0);

  // check() called with no ctx at all has no time to read an answer against. It is refused as the
  // caller's fault, the way the other two checkers refuse it, and nothing is opened.
  var noCtxAsked = 0;
  var tNoCtxAtAll = tx(function () { noCtxAsked += 1; return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); });
  var vNoCtxAtAll = await codeOf(pki.path.fetchingChecker({ transport: tNoCtxAtAll })
    .check(parsedLeaf1, issuerCtx, undefined));
  check("E33. check with no ctx is refused with path/bad-input, and opens nothing",
    vNoCtxAtAll === "path/bad-input" && noCtxAsked === 0);

  // ---- one URL named by both routes ---------------------------------------
  // A certificate may name one URL as its responder and as its distribution point. Counting a
  // destination and trying it are different things: the responder loop asks, and the CRL loop
  // must still ask, or the certificate loses the fallback the OCSP route is documented to have.
  var BOTH_URL = "http://both.example/one";
  var aiaBoth = ext("1.3.6.1.5.5.7.1.1", false,
    b.sequence([b.sequence([b.oid("1.3.6.1.5.5.7.48.1"), gnUri(BOTH_URL)])]));
  var leafBoth = await mkCert({ subject: "BothRoutesLeaf", issuer: "EdgeInter", signWith: "ed25519i",
    subjectKeys: "ed25519leaf", serial: SER + 14,
    extensions: [aiaBoth, cdpExt([distPoint(dpnFull([gnUri(BOTH_URL)]))])] });
  var edgeCrl = await mkCrl({ issuer: "EdgeInter", signWith: "ed25519i", extensions: [crlNumberExt(40)] });
  var bothAsks = [];
  var tBoth = tx(function (req) {
    // The responder request rides in the URL, so a GET to the responder and a GET for the CRL are
    // told apart by what the client asked to accept.
    var accept = (req.headers || {}).accept;
    bothAsks.push(accept);
    if (accept === "application/pkix-crl") {
      return Promise.resolve(ok200(edgeCrl, "application/pkix-crl"));
    }
    return Promise.reject(new Error("no responder here"));
  });
  var vBoth = await pki.path.fetchingChecker({ transport: tBoth, retries: 0 })
    .check(pki.schema.x509.parse(leafBoth), edgeIssuerCtx, ctxAt());
  check("E21. a URL named by both routes is still asked for the CRL after the responder fails",
    vBoth.status === "good" &&
    bothAsks.indexOf("application/ocsp-response") !== -1 &&
    bothAsks.indexOf("application/pkix-crl") !== -1);

  // ---- what a transport DECLARES, not what it inherits ---------------------
  // The flag says this transport filters the address it resolved. A value it merely inherits was
  // not declared by whoever wrote the transport, and in a process carrying a prototype-pollution
  // primitive that is the difference between refusing a hostname and opening it.
  var plainFn = function (_req) { return Promise.resolve(ok200(cleanCrl, "application/pkix-crl")); };
  var pollutedCalls = 0, restoredFnProto;
  var countingFn = function (req) { pollutedCalls += 1; return plainFn(req); };
  var leafNamedHost = await mkCert({ subject: "NamedHostEdge", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519leaf", serial: SER + 15,
    extensions: [cdpExt([distPoint(dpnFull([gnUri("http://crl.internal.example/x.crl")]))])] });
  Object.defineProperty(Function.prototype, "blocksPrivateAddresses", {
    value: true, writable: true, configurable: true, enumerable: false,
  });
  var vPolluted;
  try {
    vPolluted = await pki.path.fetchingChecker({ transport: countingFn })
      .check(pki.schema.x509.parse(leafNamedHost), issuerCtx, ctxAt());
  } finally {
    restoredFnProto = delete Function.prototype.blocksPrivateAddresses;
  }
  check("E22. a flag reached through Function.prototype is not a declaration, so no hostname is opened",
    pollutedCalls === 0 && vPolluted.status === "unknown" &&
    /does not declare it filters/.test(vPolluted.reason || ""));
  check("E23. the pollution vector leaves Function.prototype as it found it",
    restoredFnProto === true && !("blocksPrivateAddresses" in Function.prototype));
  // CONTROL: a transport that really declares it is handed the same hostname.
  var declaredCalls = 0;
  var declaredFn = tx(function (req) { declaredCalls += 1; return plainFn(req); });
  check("E24. CONTROL: a transport that declares the flag itself is handed the hostname",
    (await pki.path.fetchingChecker({ transport: declaredFn })
      .check(pki.schema.x509.parse(leafNamedHost), issuerCtx, ctxAt())).status === "good" &&
    declaredCalls === 1);

  // ---- the OCSP acceptance gate's own options door -------------------------
  // verifyOcspResponse takes the nonce the request carried. A misspelled option is a nonce that
  // was never asked about, and an accessor is a value that can differ between the check and the
  // comparison; both end with a response accepted against bytes it never echoed.
  var NONCE_A = Buffer.alloc(32, 0x07), NONCE_B = Buffer.alloc(32, 0xcc);
  var echoA = await mkOcsp({ responderID: { byKeyOf: interKeys.spki }, signWith: "ed25519i",
    single: [{ issuerName: "EdgeInter", issuerKeyAlg: "ed25519i", serial: SER + 9, status: "good" }],
    responseExtensions: [ext("1.3.6.1.5.5.7.48.1.2", false, b.octetString(NONCE_A))] });
  var leafParsed = pki.schema.x509.parse(leafOcspEdge);
  var interParsed = pki.schema.x509.parse(interEdge);
  async function gateOf(opts) {
    try { return await pki.path.verifyOcspResponse(echoA, leafParsed, interParsed, T2027, opts); }
    catch (e) { return { threw: e.code || e.name }; }
  }
  check("E25. CONTROL: the nonce the response echoed is accepted",
    (await gateOf({ requestNonce: NONCE_A })).status === "good");
  check("E26. CONTROL: a different nonce is not",
    (await gateOf({ requestNonce: NONCE_B })).status === "unknown");
  check("E27. a misspelled option is refused rather than leaving the nonce unasked",
    (await gateOf({ requestNonces: NONCE_A })).threw === "path/bad-input");
  var reads = 0;
  var accessorOpts = {};
  Object.defineProperty(accessorOpts, "requestNonce", {
    enumerable: true, configurable: true,
    get: function () { reads += 1; return reads >= 3 ? NONCE_A : NONCE_B; },
  });
  check("E28. an option supplied through an accessor is refused, so no read can differ from another",
    (await gateOf(accessorOpts)).threw === "path/bad-input");
  check("E29. a non-object options argument is refused rather than read as none",
    (await gateOf("requestNonce")).threw === "path/bad-input" &&
    (await gateOf(42)).threw === "path/bad-input");

  // Every verdict says what it found about the nonce, including the ones decided before the
  // response is looked at: absent is not the same answer as null.
  var unrelated = await mkCert({ subject: "Unrelated", issuer: "Root", signWith: "ed25519",
    subjectKeys: "ed25519i", extensions: [bcExt(true), kuExt([KU_KEY_CERT_SIGN])] });
  var unboundVerdict = await pki.path.verifyOcspResponse(echoA, leafParsed,
    pki.schema.x509.parse(unrelated), T2027, { requestNonce: NONCE_A });
  check("E30. a verdict reached before the response is read still reports the nonce outcome",
    unboundVerdict.status === "unknown" && "nonceMatched" in unboundVerdict);
}

// ---------------------------------------------------------------------------
// RFC 7633 sec. 4.2.2, the TLS feature chain constraint.
//
// "When present in a Certificate Signing Certificate (i.e., Certification Authority certificate with
// the key usage extension value set to keyCertSign), the TLS feature extension specifies a constraint
// on valid certificate chains." and "Specifically, a certificate that is signed by a Certificate
// Signing Certificate that contains a TLS feature extension MUST contain a TLS feature extension that
// offers the same set or a superset of the features advertised in the signing certificate."
//
// Set semantics, so neither order nor multiplicity may be assumed, and the gate is the issuer's
// keyCertSign rather than its cA bit. A subject carrying nothing under an issuer that advertises is a
// failure, because the clause says the subject MUST contain one.
// ---------------------------------------------------------------------------
function tfExt(features, critical) {
  return ext("1.3.6.1.5.5.7.1.24", critical === true,
    b.sequence(features.map(function (f) { return b.integer(BigInt(f)); })));
}

async function testTlsFeatureChainConstraint() {
  var anchor = await mkAnchor("ed25519", "TF Anchor");
  var T = new Date("2027-01-01T00:00:00Z");
  // A CA signed by the anchor, then a leaf signed by that CA. `caFeatures` / `leafFeatures` are null
  // for "carries no extension at all", which is the case the MUST distinguishes from an empty set.
  async function chain(caFeatures, leafFeatures, opts) {
    var o = opts || {};
    var caExts = [bcExt(true, 5), kuExt(o.caKeyUsage || [KU_KEY_CERT_SIGN])];
    if (caFeatures) caExts.push(tfExt(caFeatures, o.caCritical));
    var caDer = await mkCert({ subject: "TF CA", issuer: "TF Anchor", signWith: "ed25519",
      subjectKeys: "p256", extensions: caExts });
    var leafExts = [];
    if (leafFeatures) leafExts.push(tfExt(leafFeatures, o.leafCritical));
    var leafDer = await mkCert({ subject: "TF Leaf", issuer: "TF CA", signWith: "p256",
      subjectKeys: "ed25519", extensions: leafExts.length ? leafExts : undefined });
    return await run([caDer, leafDer], { time: T, trustAnchors: anchor });
  }
  function rowOf(res, idx) {
    var entry = res.results && res.results[idx];
    var rows = (entry && entry.checks) || [];
    return rows.filter(function (r) { return r.name === "tlsFeatureChain"; })[0];
  }

  // J1: the same set satisfies it, and the check reports that it ran.
  var j1 = await chain([5], [5]);
  check("J1. issuer {5} over subject {5} validates, with a tlsFeatureChain row",
    j1.valid === true && !!rowOf(j1, 1) && rowOf(j1, 1).ok === true);

  // J2: a superset satisfies it.
  var j2 = await chain([5], [5, 17]);
  check("J2. a superset satisfies the constraint", j2.valid === true);

  // J3: a subset does not.
  var j3 = await chain([5, 17], [5]);
  check("J3. a subset fails (" + failCodes(j3).join(",") + ")",
    j3.valid === false && failCodes(j3).indexOf("path/tls-feature-not-offered") !== -1);

  // J4: carrying none under an issuer that advertises is the same failure, for one MUST.
  var j4 = await chain([5], null);
  check("J4. a subject carrying no extension fails with the same code",
    j4.valid === false && failCodes(j4).indexOf("path/tls-feature-not-offered") !== -1);

  // J5: the gate is keyCertSign. An issuer advertising without it constrains nothing.
  var j5 = await chain([5, 17], [5], { caKeyUsage: [KU_KEY_CERT_SIGN, KU_CRL_SIGN] });
  check("J5 CONTROL: keyCertSign beside another bit still gates", j5.valid === false);

  // J6: the constraint is one-directional.
  var j6 = await chain(null, [5]);
  check("J6. an issuer carrying none does not constrain a subject that advertises",
    j6.valid === true && !rowOf(j6, 1));

  // B3: neither side advertises, so no row is reported at all. A check that did not run must not
  // report a passing row.
  var b3 = await chain(null, null);
  check("B3. neither side advertising reports no tlsFeatureChain row",
    b3.valid === true && !rowOf(b3, 1));

  // The clause is TWO requirements and the first does not mention the set: a certificate signed by a
  // signing certificate that CONTAINS the extension MUST CONTAIN one, and what it contains must then
  // cover the issuer's features. An empty SEQUENCE is a conforming Features, the syntax carrying no
  // SIZE constraint, so an issuer advertising nothing still requires the subject to carry one.
  var emptyOverNone = await chain([], null);
  check("an issuer whose Features list is EMPTY still requires the subject to carry one (" +
    failCodes(emptyOverNone).join(",") + ")",
  emptyOverNone.valid === false && failCodes(emptyOverNone).indexOf("path/tls-feature-not-offered") !== -1);
  var emptyOverSome = await chain([], [5]);
  check("CONTROL: and an empty issuer set over a subject that carries one passes, since an empty set " +
    "is a subset of anything", emptyOverSome.valid === true);
  // Under that same empty issuer, a malformed subject value is still decoded rather than skipped.
  var emptyCa = await mkCert({ subject: "TF CA", issuer: "TF Anchor", signWith: "ed25519",
    subjectKeys: "p256",
    extensions: [bcExt(true, 5), kuExt([KU_KEY_CERT_SIGN]), tfExt([])] });
  var badLeaf = await mkCert({ subject: "TF Leaf", issuer: "TF CA", signWith: "p256",
    subjectKeys: "ed25519",
    extensions: [ext("1.3.6.1.5.5.7.1.24", false, b.sequence([b.utf8("five")]))] });
  var emptyBad = await run([emptyCa, badLeaf], { time: T, trustAnchors: anchor });
  check("and a malformed subject value under an empty issuer set is still reached (" +
    failCodes(emptyBad).join(",") + ")",
  emptyBad.valid === false && failCodes(emptyBad).indexOf("path/bad-tls-feature") !== -1);

  // E5: set semantics, so a different order is the same set.
  var e5 = await chain([17, 5], [5, 17]);
  check("E5. order does not decide the comparison", e5.valid === true);
  // and multiplicity does not either: a repeat on either side names the same set.
  var e5b = await chain([5, 5], [5]);
  check("E5b. a repeated feature on the issuer is still the set {5}", e5b.valid === true);
  var e5c = await chain([5], [5, 5]);
  check("E5c. a repeated feature on the subject is still the set {5}", e5c.valid === true);

  // J9: a malformed NON-critical issuer value draws the verdict rather than a skipped check. A
  // critical one is already decoded by the critical-extension structure check.
  var badCa = await mkCert({ subject: "TF CA", issuer: "TF Anchor", signWith: "ed25519",
    subjectKeys: "p256",
    extensions: [bcExt(true, 5), kuExt([KU_KEY_CERT_SIGN]),
      ext("1.3.6.1.5.5.7.1.24", false, b.sequence([b.utf8("five")]))] });
  var leafUnder = await mkCert({ subject: "TF Leaf", issuer: "TF CA", signWith: "p256",
    subjectKeys: "ed25519", extensions: [tfExt([5])] });
  var j9 = await run([badCa, leafUnder], { time: T, trustAnchors: anchor });
  check("J9. a malformed non-critical issuer value fails rather than being skipped (" +
    failCodes(j9).join(",") + ")",
  j9.valid === false && failCodes(j9).indexOf("path/bad-tls-feature") !== -1);

  // J7 / J8: applied at EVERY boundary, which is what catches a check placed in the target-only arm.
  var upperDer = await mkCert({ subject: "TF Upper", issuer: "TF Anchor", signWith: "ed25519",
    subjectKeys: "p256", extensions: [bcExt(true, 5), kuExt([KU_KEY_CERT_SIGN]), tfExt([5])] });
  var midOk = await mkCert({ subject: "TF Mid", issuer: "TF Upper", signWith: "p256",
    subjectKeys: "rsa", extensions: [bcExt(true, 5), kuExt([KU_KEY_CERT_SIGN]), tfExt([5, 17])] });
  var leafOk = await mkCert({ subject: "TF Leaf", issuer: "TF Mid", signWith: "rsa",
    subjectKeys: "ed25519", extensions: [tfExt([5, 17])] });
  var j7 = await run([upperDer, midOk, leafOk], { time: T, trustAnchors: anchor });
  check("J7. the rule holds at every boundary of a three-certificate path", j7.valid === true);
  var leafShort = await mkCert({ subject: "TF Leaf", issuer: "TF Mid", signWith: "rsa",
    subjectKeys: "ed25519", extensions: [tfExt([5])] });
  var j8 = await run([upperDer, midOk, leafShort], { time: T, trustAnchors: anchor });
  check("J8. a leaf dropping a feature its issuer advertises fails (" + failCodes(j8).join(",") + ")",
    j8.valid === false && failCodes(j8).indexOf("path/tls-feature-not-offered") !== -1);
  check("J8b. and the failing row sits on the leaf's own entry",
    !!rowOf(j8, 2) && rowOf(j8, 2).ok === false);

  // J13: both lists come off untrusted certificates and the syntax bounds neither, so a pairwise
  // comparison is work an issuer and a subject choose together. One large input and an absolute
  // bound, never a ratio between two timings, which measures the machine as much as the code.
  //
  // THE SIZE IS CHOSEN SO THE WINDOW SURVIVES A SLOW MACHINE, which 60000 did not. Four figures,
  // measured. Through this path, which encodes and parses the features before comparing them, the
  // set form runs 287 ms at 60000 per side and 657 ms at 120000. The comparison itself, timed in
  // isolation on the same lists, is 5 ms and 18 ms for the set form against 2486 ms and 11974 ms for
  // the pairwise form. At 60000 the pairwise term (2486) is barely above the whole set-form run
  // (287), so a bound between them left no room for a loaded runner: this vector failed a release at
  // 2512 ms against a bound of 2500 on a runner 9 times slower than the machine the bound was
  // measured on, while the same commit passed twice elsewhere. At 120000 the pairwise term is 18
  // times the entire set-form run, so the window is 5900 ms (the set form at 9 times slower) to
  // 12600 ms (the pairwise form at full speed), and 8500 sits between them with about 45% either way.
  //
  // THE BOUND IS PROVEN TO DISCRIMINATE WITHOUT RESTORING THE SLOW FORM: the pairwise comparison
  // alone, over the same 120000-element lists, takes 11974 ms, which exceeds this bound before any
  // encoding or parsing is counted. A mutation of the shipped comparison would show the same thing
  // and would mean leaving a quadratic scan in a validation path to do it.
  var many = [];
  for (var mi = 0; mi < 120000; mi++) many.push(mi);
  var bigStart = helpers.monotonicNow();
  var j13 = await chain(many, many);
  var bigMs = helpers.monotonicNow() - bigStart;
  check("J13. a 120000-feature set on both sides compares in linear time (" + bigMs + " ms)",
    j13.valid === true && bigMs < 8500);

  // J12: adding this rule must not delete the unknown-critical verdict a critical one draws.
  var critCa = await mkCert({ subject: "TF CA", issuer: "TF Anchor", signWith: "ed25519",
    subjectKeys: "p256", extensions: [bcExt(true, 5), kuExt([KU_KEY_CERT_SIGN])] });
  var critLeaf = await mkCert({ subject: "TF Leaf", issuer: "TF CA", signWith: "p256",
    subjectKeys: "ed25519", extensions: [tfExt([5], true)] });
  var j12 = await run([critCa, critLeaf], { time: T, trustAnchors: anchor });
  check("J12 PIN. a critical tlsFeature is still an unrecognized critical extension (" +
    failCodes(j12).join(",") + ")",
  j12.valid === false && failCodes(j12).indexOf("path/unrecognized-critical-extension") !== -1);
}

module.exports = { run: runSuite };

if (require.main === module) {
  runSuite().then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
