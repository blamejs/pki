// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";

/**
 * @module pki.path
 * @nav Path validation
 * @title Certification path validation (RFC 5280 6)
 * @fullname Certificate chain validation (RFC 5280 sec. 6 path validation)
 * @intro
 * RFC 5280 6 certification-path validation as a pure, re-entrant algorithm
 * over already-parsed certificates. `pki.path.validate(path, opts)` runs the
 * 6.1 state machine (signature chaining, validity windows, name chaining,
 * basic constraints and path length, key usage, name constraints, and the
 * certificate-policy tree) and returns a structured verdict with a per-check
 * reason code for every step. Validity-window enforcement is always on, with
 * the check date an explicit input; the trust anchor is an input, never one of
 * the validated certificates, and no input object is mutated.
 *
 * Revocation is a pluggable hook: `pki.path.crlChecker(crls)` ships a CRL
 * consultation built on `pki.schema.crl.parse`; an OCSP checker satisfies the
 * same interface. Signature verification derives its algorithm from the
 * certificate and the issuer key, never from a value the message controls,
 * and fails closed on an unknown critical extension, an undetermined
 * revocation status, or any structural fault.
 *
 * @card
 *   RFC 5280 6 certification-path validation: run the 6.1 state machine over
 *   an ordered path and a trust anchor for a structured, fail-closed verdict
 *   with per-check reason codes. Pure and re-entrant.
 */

var webcrypto = require("./webcrypto");
var pkix = require("./schema-pkix");
var oid = require("./oid");
var ct = require("./ct");
var identity = require("./identity-match");
var errors = require("./framework-error");
var asn1 = require("./asn1-der");
var schema = require("./schema-engine");
var x509 = require("./schema-x509");
var crl = require("./schema-crl");
var ocsp = require("./schema-ocsp");
var ocspVerify = require("./ocsp-verify");
var crlVerify = require("./crl-verify");
var csrVerify = require("./csr-verify");
var crmfVerify = require("./crmf-verify");
var attrcertVerify = require("./attrcert-verify");
var ocspRequestVerify = require("./ocsp-request-verify");
var relatedCert = require("./related-cert");
var altSig = require("./alt-sig");
var possession = require("./possession");
var cmpVerify = require("./cmp-verify");
var cmsVerify = require("./cms-verify");
var cmpSession = require("./cmp-session");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _pop = intrinsic.pop;
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _strIndexOf = intrinsic.uncurry(String.prototype.indexOf);
/** @internal The case fold a name constraint is compared under. Read off the live prototype, it is
 * the replaceable operation that decides whether a name falls inside an EXCLUDED subtree, and a
 * replacement that mangles the constraint alone while leaving the host as it is makes the exclusion
 * stop matching: measured, a leaf naming `www.bad.example` under an `excludedSubtrees` of
 * `bad.example` was ADMITTED with no failure code at all. Appending to both sides preserves the
 * suffix relation and hides this, so only the asymmetric replacement shows it. */
var _strToLowerCase = intrinsic.toLowerCase;
var _resolve = intrinsic.uncurry(intrinsic.promiseResolve);
var _reject = intrinsic.uncurry(intrinsic.promiseReject);
/** @internal The promise constructor, captured at load. `promiseResolve` builds its promise from the
 * RECEIVER it is called on, so reading the global binding at the call hands that construction to
 * whatever the binding holds: a descriptor failure answering `false` through a replaced constructor is
 * not a refusal, and this module's verdicts are what a caller acts on. */
var _Promise = intrinsic.Promise;
/** @internal The URL parser, taken at load: the host it reports from an access descriptor is the host a
 *  revocation fetch would be directed to. Its accessors are taken with it, because the constructor's
 *  capture does not cover the prototype the value reads its parts off, and the host read here is the
 *  one the address filter is applied to. */
var _URL = intrinsic.URL;
var _urlHref = intrinsic.urlHref;
var _urlProtocol = intrinsic.urlProtocol;
var _urlHostname = intrinsic.urlHostname;
var _urlSetHash = intrinsic.urlSetHash;
var constants = require("./constants");
var validator = require("./validator-all");
var cms = require("./schema-cms");
var httpTransport = require("./http-transport");
var net = require("net");
/** @internal The address-family classification, captured at load. It decides the SSRF question for an
 * AIA URL: a host the classifier calls an IP LITERAL is fetched without requiring the transport to
 * declare that it filters resolved addresses, so a replacement answering that a DNS name is a
 * literal fetches it under a guarantee nothing made. The export is writable, and this runs before
 * the blocklist it feeds. */
var _netIsIP = net.isIP;
var compositeSig = require("./composite-sig");
/** @internal Captured at load: `pki.shbs` is the same module object the public surface exposes, and its
 * `verify` is a writable property, so reading it when a signature is checked would let whoever wrote it
 * last decide the verdict. */
var _shbsHssVerify = require("./shbs").verify;
var edwardsPoint = require("./edwards-point");

var PathError = errors.PathError;
function E(code, message, cause) { return new PathError(code, message, cause); }
function pathCode(e, fallback) {
  if (!e || typeof e.code !== "string") return fallback;
  if (_strIndexOf(e.code, "path/") === 0) return e.code;
  if (e.code === "webcrypto/not-supported" || e.code === "webcrypto/data") return "path/unsupported-algorithm";
  return fallback;
}

var contains = guard.list.contains;
var containsAll = guard.list.containsAll;
function mapsAnyPolicy(mappings) {
  return guard.list.anyMatches(mappings, function (m) {
    return !!m && (m.issuerDomainPolicy === OID.anyPolicy || m.subjectDomainPolicy === OID.anyPolicy);
  });
}

var NS = pkix.makeNS("path", PathError, oid);
var EXT_DECODERS = pkix.certExtensionDecoders(NS).byOid;
var ANCHOR_SPKI_SCHEMA = pkix.spki(NS);

var subtle = webcrypto.webcrypto.subtle;
/** @internal The two SubtleCrypto operations a certificate signature verdict rests on, captured at
 * load. The object was held and its METHODS fetched per call, which leaves them replaceable: a
 * `verify` answering true accepts a certificate nothing in the path signed. */
var _subtleImportKey = intrinsic.uncurry(subtle.importKey);
var _subtleVerify = intrinsic.uncurry(subtle.verify);

var OID = intrinsic.assign(intrinsic.create(null), {
  basicConstraints: oid.byName("basicConstraints"),
  keyUsage: oid.byName("keyUsage"),
  nameConstraints: oid.byName("nameConstraints"),
  certificatePolicies: oid.byName("certificatePolicies"),
  policyMappings: oid.byName("policyMappings"),
  policyConstraints: oid.byName("policyConstraints"),
  inhibitAnyPolicy: oid.byName("inhibitAnyPolicy"),
  subjectAltName: oid.byName("subjectAltName"),
  anyPolicy: oid.byName("anyPolicy"),
  emailAddress: oid.byName("emailAddress"),
  extKeyUsage: oid.byName("extKeyUsage"),
  anyExtendedKeyUsage: oid.byName("anyExtendedKeyUsage"),
  cRLDistributionPoints: oid.byName("cRLDistributionPoints"),
  subjectKeyIdentifier: oid.byName("subjectKeyIdentifier"),
  tlsFeature: oid.byName("tlsFeature"),
  authorityKeyIdentifier: oid.byName("authorityKeyIdentifier"),
  authorityInfoAccess: oid.byName("authorityInfoAccess"),
  caIssuers: oid.byName("caIssuers"),
});

var PROCESSED_EXTENSIONS = intrinsic.create(null);
[OID.basicConstraints, OID.keyUsage, OID.nameConstraints, OID.certificatePolicies,
 OID.policyMappings, OID.policyConstraints, OID.inhibitAnyPolicy, OID.subjectAltName,
 OID.extKeyUsage, OID.cRLDistributionPoints].
  forEach(function (o) { PROCESSED_EXTENSIONS[o] = true; });
Object.freeze(PROCESSED_EXTENSIONS);


var SIG_ALGS = intrinsic.create(null);
function _sig(name, verify, imp, params, ecdsa, sameKeyOid) {
  var entry = { verify: verify, imp: imp, params: params };
  if (ecdsa) entry.ecdsa = true;
  if (sameKeyOid) entry.sameKeyOid = true;
  if (verify.name === "Ed25519") entry.eddsa = 6;
  else if (verify.name === "Ed448") entry.eddsa = 7;
  SIG_ALGS[oid.byName(name)] = entry;
  return entry;
}
_sig("sha256WithRSAEncryption", { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, "null");
_sig("sha384WithRSAEncryption", { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, "null");
_sig("sha512WithRSAEncryption", { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" }, "null");
_sig("ecdsaWithSHA256", { name: "ECDSA", hash: "SHA-256" }, { name: "ECDSA" }, "absent", true);
_sig("ecdsaWithSHA384", { name: "ECDSA", hash: "SHA-384" }, { name: "ECDSA" }, "absent", true);
_sig("ecdsaWithSHA512", { name: "ECDSA", hash: "SHA-512" }, { name: "ECDSA" }, "absent", true);
_sig("Ed25519", { name: "Ed25519" }, { name: "Ed25519" }, "absent", false, true);
_sig("Ed448", { name: "Ed448" }, { name: "Ed448" }, "absent", false, true);
_sig("id-ml-dsa-44", { name: "ML-DSA-44" }, { name: "ML-DSA-44" }, "absent", false, true);
_sig("id-ml-dsa-65", { name: "ML-DSA-65" }, { name: "ML-DSA-65" }, "absent", false, true);
_sig("id-ml-dsa-87", { name: "ML-DSA-87" }, { name: "ML-DSA-87" }, "absent", false, true);
intrinsic.forEach(["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
  "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"
], function (set) {
  var wc = "SLH-DSA-" + set.toUpperCase();
  _sig("id-slh-dsa-" + set, { name: wc }, { name: wc }, "absent", false, true);
});

/** @internal RFC 9802: a stateful hash-based signature over the whole tbsCertificate rather than a digest
 * of it (sec. 7.1), with the RFC 8554 public key carried directly in the subjectPublicKey BIT STRING and the
 * signature directly in signatureValue, neither with any further ASN.1 wrapping (sec. 5, sec. 6). It verifies
 * through the toolkit's own engine rather than the crypto engine, so the descriptor names that route instead
 * of an import. Verification only: signing a stateful key belongs in hardware that owns the state. */
_sig("id-alg-hss-lms-hashsig", { name: "HSS-LMS" }, null, "absent", false, true).shbs = true;

var OID_RSA_PSS = oid.byName("rsassaPss");
var OID_RSA_ENCRYPTION = oid.byName("rsaEncryption");
var OID_MGF1 = oid.byName("mgf1");
var HASH_BY_OID = intrinsic.create(null);
HASH_BY_OID[oid.byName("sha256")] = "SHA-256";
HASH_BY_OID[oid.byName("sha384")] = "SHA-384";
HASH_BY_OID[oid.byName("sha512")] = "SHA-512";


function seqAlgOid(seq) {
  if (!seq || seq.tagClass !== "universal" || seq.tagNumber !== asn1.TAGS.SEQUENCE || !seq.children || seq.children.length < 1 || seq.children.length > 2) {
    throw E("path/unsupported-algorithm", "expected an AlgorithmIdentifier SEQUENCE { OID, parameters? }");
  }
  return asn1.read.oid(seq.children[0]);
}
function hashAlgOid(seq) {
  var o = seqAlgOid(seq);
  if (seq.children.length === 2) {
    var p = seq.children[1];
    if (p.tagClass !== "universal" || p.tagNumber !== asn1.TAGS.NULL) throw E("path/unsupported-algorithm", "hash AlgorithmIdentifier parameters must be NULL or absent (RFC 4055)");
    try { asn1.read.nullValue(p); }
    catch (e) { throw E("path/unsupported-algorithm", "hash AlgorithmIdentifier NULL parameters must have empty content (RFC 4055)", e); }
  }
  return o;
}
function explicitHashAlgOid(wrapper) {
  if (!wrapper.children || wrapper.children.length !== 1) throw E("path/unsupported-algorithm", "malformed EXPLICIT hash AlgorithmIdentifier");
  return hashAlgOid(wrapper.children[0]);
}

function resolveRsaPss(paramsBytes) {
  var hash = null, saltLength = 20, mgfNode = null, trailer = 1;
  if (!paramsBytes) throw E("path/unsupported-algorithm", "RSASSA-PSS requires explicit parameters (the SHA-1 defaults are rejected)");
  var n = asn1.decode(paramsBytes);
  if (n.tagClass !== "universal" || n.tagNumber !== asn1.TAGS.SEQUENCE || !n.children) {
    throw E("path/unsupported-algorithm", "RSASSA-PSS parameters must be an RSASSA-PSS-params SEQUENCE (RFC 4055)");
  }
  var pssLastTag = -1;
  intrinsic.forEach(n.children, function (f) {
    if (f.tagClass !== "context") throw E("path/unsupported-algorithm", "RSASSA-PSS-params fields must be context-tagged (RFC 4055)");
    if (f.tagNumber > 3 || f.tagNumber <= pssLastTag) throw E("path/unsupported-algorithm", "RSASSA-PSS-params has an unexpected, duplicate, or out-of-order field [" + f.tagNumber + "]");
    pssLastTag = f.tagNumber;
    if (!f.children || f.children.length !== 1) throw E("path/unsupported-algorithm", "malformed RSASSA-PSS parameter field [" + f.tagNumber + "] (an EXPLICIT wrapper carries exactly one value)");
    if (f.tagNumber === 0) {
      var h = explicitHashAlgOid(f);
      if (!HASH_BY_OID[h]) throw E("path/unsupported-algorithm", "unsupported RSASSA-PSS hash algorithm " + h);
      hash = HASH_BY_OID[h];
    } else if (f.tagNumber === 1) {
      mgfNode = f.children[0];
    } else if (f.tagNumber === 2) {
      var sl = asn1.read.integer(f.children[0]);
      saltLength = guard.range.uint31(sl, E, "path/unsupported-algorithm", "RSASSA-PSS saltLength");
    } else if (f.tagNumber === 3) {
      trailer = guard.range.uint31(asn1.read.integer(f.children[0]), E, "path/unsupported-algorithm", "RSASSA-PSS trailerField");
    }
  });
  if (hash === null) throw E("path/unsupported-algorithm", "RSASSA-PSS hashAlgorithm must be stated explicitly (the SHA-1 default is rejected)");
  if (!mgfNode) throw E("path/unsupported-algorithm", "RSASSA-PSS maskGenAlgorithm must be stated explicitly (the mgf1SHA1 default is rejected)");
  var mgfOid = seqAlgOid(mgfNode);
  if (mgfOid !== OID_MGF1) throw E("path/unsupported-algorithm", "unsupported RSASSA-PSS mask-generation function " + mgfOid);
  if (!mgfNode.children[1]) throw E("path/unsupported-algorithm", "RSASSA-PSS MGF1 requires an explicit hash parameter");
  var mgfHashOid = hashAlgOid(mgfNode.children[1]);
  if (HASH_BY_OID[mgfHashOid] !== hash) throw E("path/unsupported-algorithm", "RSASSA-PSS MGF1 hash must match the signature hash (RFC 4055)");
  if (trailer !== 1) throw E("path/unsupported-algorithm", "unsupported RSASSA-PSS trailerField " + trailer);
  return { verify: { name: "RSA-PSS", saltLength: saltLength }, imp: { name: "RSA-PSS", hash: hash } };
}

function isDerNull(p) { return guard.der.isNull(p); }

function resolveDescriptor(sigAlg) {
  if (sigAlg.oid === OID_RSA_PSS) return resolveRsaPss(sigAlg.parameters);
  var comp = compositeSig.resolveCompositeDescriptor(sigAlg, PathError, "path/unsupported-algorithm");
  if (comp) return comp;
  var d = SIG_ALGS[sigAlg.oid];
  if (!d) throw E("path/unsupported-algorithm", "no verify descriptor for signature algorithm " + (sigAlg.name || sigAlg.oid));
  var p = sigAlg.parameters;
  if (d.params === "null" && !isDerNull(p)) throw E("path/unsupported-algorithm", "signature algorithm parameters must be NULL (RFC 4055)");
  if (d.params === "absent" && p !== null && p !== undefined) throw E("path/unsupported-algorithm", "signature algorithm parameters must be absent (RFC 5758/8410)");
  return d;
}

function assertKeyMatchesSigAlg(spkiBytes, sigOid, d) {
  if (!d || !d.sameKeyOid) return;
  var keyOid;
  try { keyOid = asn1.read.oid(asn1.decode(spkiBytes).children[0].children[0]); }
  catch (e) { throw E("path/algorithm-mismatch", "cannot read the issuer public-key algorithm identifier", e); }
  if (keyOid !== sigOid) {
    throw E("path/algorithm-mismatch", "issuer public-key algorithm " + keyOid + " does not match the signature algorithm " + sigOid + " (RFC 9814 sec. 4 - algorithm confusion)");
  }
}



function compositeKeyUsageCheck(cert) {
  var ku;
  try { ku = decodeExt(cert, OID.keyUsage); }
  catch (e) { return guard.verdict.of({ ok: false, code: "path/composite-key-usage", error: e }); }
  if (!ku) return guard.verdict.of({ ok: true });
  var v = ku.value;
  if (v.keyEncipherment || v.dataEncipherment || v.keyAgreement || v.encipherOnly || v.decipherOnly) {
    return guard.verdict.of({ ok: false, code: "path/composite-key-usage",
      error: E("path/composite-key-usage", "a composite ML-DSA key asserts a forbidden encryption/key-establishment keyUsage bit (draft-ietf-lamps-pq-composite-sigs sec. 5.2)") });
  }
  if (!(v.digitalSignature || v.nonRepudiation || v.keyCertSign || v.cRLSign)) {
    return guard.verdict.of({ ok: false, code: "path/composite-key-usage",
      error: E("path/composite-key-usage", "a composite ML-DSA key's keyUsage asserts no signature bit (draft-ietf-lamps-pq-composite-sigs sec. 5.2)") });
  }
  return guard.verdict.of({ ok: true });
}

var STATEFUL_HBS_OIDS = intrinsic.create(null);
intrinsic.forEach(["id-alg-hss-lms-hashsig", "id-alg-xmss-hashsig", "id-alg-xmssmt-hashsig"], function (n) { STATEFUL_HBS_OIDS[oid.byName(n)] = true; });

/** @internal RFC 9802 sec. 6 states the rule twice, and the two differ: a certification authority's
 * certificate may assert keyCertSign, an end entity's may not. Both must assert at least one of the values
 * their list names, and neither may assert any value outside it. An absent extension is unrestricted, as
 * RFC 5280 sec. 4.2.1.3 has it. */
/** @internal Whether the certificate states that it is a certification authority. An extension that does
 * not decode leaves the stricter end-entity rule in force. */
function _isCaCert(cert) {
  var bc;
  try { bc = decodeExt(cert, OID.basicConstraints); }
  // allow:swallow-unverified a basicConstraints that cannot be read is refused by its own check
  catch (_e) { return false; }
  return !!(bc && bc.value && bc.value.cA === true);
}

/** @internal RFC 7633 sec. 4.2.2, the one requirement in that document decidable from certificate
 * bytes: "a certificate that is signed by a Certificate Signing Certificate that contains a TLS
 * feature extension MUST contain a TLS feature extension that offers the same set or a superset of
 * the features advertised in the signing certificate." The clause's own gate is the issuer's key
 * usage, "Certification Authority certificate with the key usage extension value set to
 * keyCertSign", which is a different question from its basicConstraints cA bit, so this asks
 * keyUsage. A subject carrying NO extension under an issuer that advertises fails, because the
 * clause says the subject MUST contain one; an issuer carrying none constrains nothing, so the
 * constraint is one-directional.
 *
 * Set semantics. SEQUENCE OF fixes no order and forbids no repeat, so neither side's order nor its
 * multiplicity may be read as meaning, and the comparison cannot stop at a first match.
 *
 * Returns null when there is nothing to check, so a boundary that was not checked reports no row
 * rather than a passing one.
 *
 * The anchor is not read. `anchorFromCert` keeps the name, key and algorithm and drops the
 * certificate's extensions, so a trust anchor's own advertised features cannot reach this and the
 * rule is applied from the first certificate in the path downward. An anchor that advertises
 * features constrains nothing here, which is stated rather than implied. */
function tlsFeatureChainCheck(issuerCert, cert) {
  if (!issuerCert) return null;
  var issuerKu;
  try { issuerKu = decodeExt(issuerCert, OID.keyUsage); }
  // allow:swallow-unverified a keyUsage that cannot be read is refused by its own check on that certificate
  catch (_e) { return null; }
  if (!(issuerKu && issuerKu.value && issuerKu.value.keyCertSign === true)) return null;
  var issuerFeatures;
  try { issuerFeatures = decodeExt(issuerCert, OID.tlsFeature); }
  catch (e) { return guard.verdict.of({ ok: false, code: pathCode(e, "path/bad-tls-feature") }); }
  if (!issuerFeatures) return null;
  /** @internal The subject's extension is read BEFORE the issuer's set is looked at, because the
   * clause is two requirements and the first one does not mention the set: a certificate signed by a
   * signing certificate that CONTAINS the extension MUST CONTAIN one, and what it contains must then
   * cover the issuer's features. Testing the set first read an issuer whose Features list is EMPTY as
   * nothing to require and returned success for a subject that carried no extension at all, which the
   * MUST CONTAIN half forbids; it also meant a malformed subject value under such an issuer was never
   * decoded. An empty SEQUENCE is a conforming Features, the syntax carrying no SIZE constraint. */
  var offeredExt;
  try { offeredExt = decodeExt(cert, OID.tlsFeature); }
  catch (e) { return guard.verdict.of({ ok: false, code: pathCode(e, "path/bad-tls-feature") }); }
  if (!offeredExt) return guard.verdict.of({ ok: false, code: "path/tls-feature-not-offered" });
  var required = (issuerFeatures.value && issuerFeatures.value.features) || [];
  if (!required.length) return guard.verdict.of({ ok: true });
  var offered = (offeredExt.value && offeredExt.value.features) || [];
  /** @internal Membership through a set rather than a scan of the offered list per required value.
   * Both lists come off untrusted certificates and the syntax bounds neither, so the pairwise form is
   * work an issuer and a subject choose together: MEASURED, 20000 values on each side is 4 x 10^8
   * comparisons, synchronous, on a path whose signatures may already have failed. A set makes it
   * linear in the two lengths, and the values are bigints, which a set compares by value. */
  var offeredSet = new intrinsic.Set();
  for (var j = 0; j < offered.length; j++) intrinsic.setAdd(offeredSet, offered[j]);
  for (var i = 0; i < required.length; i++) {
    if (!intrinsic.setHas(offeredSet, required[i])) {
      return guard.verdict.of({ ok: false, code: "path/tls-feature-not-offered" });
    }
  }
  return guard.verdict.of({ ok: true });
}

function statefulHbsKeyUsageCheck(cert, isCa) {
  var ku;
  try { ku = decodeExt(cert, OID.keyUsage); }
  catch (e) { return guard.verdict.of({ ok: false, code: "path/hbs-key-usage", error: e }); }
  if (!ku) return guard.verdict.of({ ok: true });
  var v = ku.value;
  var where = isCa ? "a certification authority" : "an end entity";
  var allowed = isCa ? "digitalSignature, nonRepudiation, keyCertSign or cRLSign"
    : "digitalSignature, nonRepudiation or cRLSign";
  var asserted = v.digitalSignature || v.nonRepudiation || v.cRLSign || v.keyCertSign;
  if (!asserted) {
    return guard.verdict.of({ ok: false, code: "path/hbs-key-usage",
      error: E("path/hbs-key-usage", "a stateful hash-based key in " + where + " certificate must assert at least one of " + allowed + " (RFC 9802 sec. 6)") });
  }
  var forbidden = v.keyEncipherment || v.dataEncipherment || v.keyAgreement || v.encipherOnly ||
    v.decipherOnly || (!isCa && v.keyCertSign) || (v.reservedBitsSet === true);
  if (forbidden) {
    return guard.verdict.of({ ok: false, code: "path/hbs-key-usage",
      error: E("path/hbs-key-usage", "a stateful hash-based key in " + where + " certificate must assert no keyUsage value outside " + allowed + " (RFC 9802 sec. 6)") });
  }
  return guard.verdict.of({ ok: true });
}

var ML_KEM_OIDS = intrinsic.create(null);
intrinsic.forEach(["id-ml-kem-512", "id-ml-kem-768", "id-ml-kem-1024"], function (n) { ML_KEM_OIDS[oid.byName(n)] = true; });

function kemKeyUsageCheck(cert) {
  var ku;
  try { ku = decodeExt(cert, OID.keyUsage); }
  catch (e) { return guard.verdict.of({ ok: false, code: "path/kem-key-usage", error: e }); }
  if (!ku) return guard.verdict.of({ ok: true });
  var v = ku.value;
  var others = v.digitalSignature || v.nonRepudiation || v.dataEncipherment || v.keyAgreement ||
    v.keyCertSign || v.cRLSign || v.encipherOnly || v.decipherOnly || (v.reservedBitsSet === true);
  if (!v.keyEncipherment || others) {
    return guard.verdict.of({ ok: false, code: "path/kem-key-usage",
      error: E("path/kem-key-usage", "an ML-KEM key's keyUsage must assert keyEncipherment as the only bit (RFC 9935 sec. 5)") });
  }
  return guard.verdict.of({ ok: true });
}

function _importVerifyKey(spkiBytes, d) {
  try {
    if (d.eddsa) edwardsPoint.validateSpki(spkiBytes, d.eddsa, PathError, "path/bad-signature");
  } catch (e) { return _reject(_Promise, e); }
  return _subtleImportKey(subtle, "spki", spkiBytes, d.imp, false, ["verify"]);
}

/** @internal The RFC 8554 public key the SubjectPublicKeyInfo carries, and the verdict on a signature over
 * `message`. A key or signature the engine cannot read is a refusal, never a pass. */
function _shbsVerify(spkiBytes, sigBytes, message) {
  var rawKey;
  /** @internal An RFC 8554 public key is a whole number of octets, and the codec accepts a BIT STRING that
   * declares unused bits as long as they are zero, so the same key admits a second encoding unless the
   * count is checked. The signature is held to the same rule by its caller. */
  try {
    var bits = asn1.read.bitString(asn1.decode(spkiBytes).children[1]);
    if (!guard.crypto.isOctetAligned(bits)) {
      return guard.verdict.of({ ok: false, code: "path/bad-signature",
        error: E("path/bad-signature", "an HSS subjectPublicKey must be a whole number of octets, and this one declares " + bits.unusedBits + " unused bits") });
    }
    rawKey = bits.bytes;
  } catch (e) { return guard.verdict.of({ ok: false, code: pathCode(e, "path/bad-signature"), error: e }); }
  try {
    return guard.verdict.of({ ok: _shbsHssVerify(rawKey, message, sigBytes) === true });
  } catch (e) { return guard.verdict.of({ ok: false, code: pathCode(e, "path/bad-signature"), error: e }); }
}

function _weakIssuerKey(state) {
  var spkiBytes = state.workingPublicKey;
  var isRsa;
  try { isRsa = _issuerKeyIsRsa(spkiBytes); }
  catch (_e) { return null; }
  if (!isRsa) return null;
  var bits;
  try { bits = _rsaModulusBits(spkiBytes); }
  catch (_e) { bits = null; }
  if (bits === null) {
    return E("path/weak-key",
      "the issuer's key names an RSA algorithm and its modulus cannot be read, so its strength cannot be established");
  }
  var floor = state.minRsaModulusBits || constants.LIMITS.RSA_MIN_MODULUS_BITS;
  if (bits >= floor) return null;
  return E("path/weak-key", "the issuer's RSA modulus is " + bits + " bits, below the " + floor + "-bit minimum");
}

function _issuerKeyIsRsa(spkiBytes) {
  if (!spkiBytes || !spkiBytes.length) return false;
  var kids = pkix.rootSequenceChildren(asn1.decode(spkiBytes), 2, 2);
  if (!kids) return false;
  var algKids = pkix.rootSequenceChildren(kids[0], 1);
  if (!algKids) return false;
  var keyAlg = asn1.read.oid(algKids[0]);
  return keyAlg === OID_RSA_ENCRYPTION || keyAlg === OID_RSA_PSS;
}

function _rsaModulusBits(spkiBytes) {
  var spki = asn1.decode(spkiBytes);
  var keyBits = asn1.read.bitString(spki.children[1]);
  var innerKids = pkix.rootSequenceChildren(asn1.decode(keyBits.bytes), 1);
  if (!innerKids) return null;
  var modulus = innerKids[0].content;
  if (!modulus || !modulus.length) return null;
  var i = 0;
  while (i < modulus.length && modulus[i] === 0) i += 1;
  if (i >= modulus.length) return 0;
  var top = modulus[i], topBits = 0;
  while (top > 0) { topBits += 1; top >>= 1; }
  return (modulus.length - i - 1) * 8 + topBits;
}

function builtinVerify(state, cert) {
  var d;
  try {
    d = resolveDescriptor(cert.signatureAlgorithm);
    assertKeyMatchesSigAlg(state.workingPublicKey, cert.signatureAlgorithm.oid, d);
  /** @internal Resolving reads `then` off the value, so every verdict here is built with an own one,
   * on the asynchronous arms as much as the synchronous ones: an inherited accessor would otherwise run
   * with the verdict as its receiver and hand the caller a different object (see guard-verdict). The
   * resolution of the `.then` callbacks below is the same window as the `_resolve` calls here. */
  } catch (e) { return _resolve(_Promise, guard.verdict.of({ ok: false, code: pathCode(e, "path/unsupported-algorithm"), error: e })); }
  if (!guard.crypto.isOctetAligned(cert.signatureValue)) return _resolve(_Promise, guard.verdict.of({ ok: false, code: "path/bad-signature" }));
  if (d.composite) return compositeSig.compositeVerify(state.workingPublicKey, cert.signatureValue.bytes, cert.tbsBytes, d.composite, PathError, "path/unsupported-algorithm", "path/bad-signature");
  if (d.shbs) return _resolve(_Promise, _shbsVerify(state.workingPublicKey, cert.signatureValue.bytes, cert.tbsBytes));
  var key;
  /** @internal Both continuations come from the capture. A continuation is read off the promise at
   * the call, and the one below IS where the signature verdict is decided: a replacement settling
   * the import step hands this a key nothing imported, and one settling the verify step reports
   * `ok: true` for a signature that was never checked, after which a chain whose issuer name matches
   * a supplied root is accepted on a signature that does not verify. */
  var verified = intrinsic.chain(_importVerifyKey(state.workingPublicKey, d), function (k) {
    key = k;
    var sig = cert.signatureValue.bytes;
    if (d.ecdsa) sig = validator.sig.ecdsaDerToP1363(sig, key.algorithm.namedCurve, PathError, "path/bad-signature");
    return _subtleVerify(subtle, d.verify, key, sig, cert.tbsBytes);
  });
  return intrinsic.chain(verified, function (ok) {
    return guard.verdict.of({ ok: ok === true });
  }, function (e) {
    return guard.verdict.of({ ok: false, code: pathCode(e, "path/bad-signature"), error: e });
  });
}


function dnEqual(rdnsA, rdnsB) {
  return guard.name.dnEqual(rdnsA, rdnsB, E, "path/name-chaining", "distinguished name");
}

function rdnEqual(a, b) {
  return guard.name.rdnEqual(a, b, E, "path/name-chaining", "distinguished name");
}


function findExt(cert, extOid) {
  for (var i = 0; i < cert.extensions.length; i++) {
    if (cert.extensions[i].oid === extOid) return cert.extensions[i];
  }
  return null;
}

function decodeExt(cert, extOid) {
  var ext = findExt(cert, extOid);
  if (!ext) return null;
  var dec = EXT_DECODERS[extOid];
  return { critical: ext.critical, value: dec(ext.value) };
}

function requireCriticalExt(ext, name, checks) {
  if (ext && ext.critical !== true) {
    guard.list.append(checks,{ name: name, ok: false, code: "path/extension-not-critical" });
    return E("path/extension-not-critical", name + " extension must be marked critical (RFC 5280 4.2.1)");
  }
  return null;
}


var splitMailbox = guard.name.splitMailbox;

function emailMatch(constraint, mailbox) {
  var mb = splitMailbox(mailbox);
  if (mb === "ambiguous") return "unsupported";
  if (_strIndexOf(constraint, "@") !== -1) {
    var cb = splitMailbox(constraint);
    if (cb === "ambiguous" || cb === null || mb === null) return "unsupported";
    /** @internal A constraint naming a whole mailbox asks the RFC 5280 sec. 7.5 question, so it is
     * asked of the one place that holds that rule. A trailing dot on either domain is removed first,
     * since sec. 4.2.1.10 compares a host and `a.example` and `a.example.` are one host. */
    var verdict = guard.name.emailEqual(mb[0] + "@" + stripTrailingDot(mb[1]),
      cb[0] + "@" + stripTrailingDot(cb[1]));
    if (verdict === "match") return true;
    if (verdict === "no-match") return false;
    return "unsupported";
  }
  if (mb === null) return "unsupported";
  var host = stripTrailingDot(_strToLowerCase(mb[1]));
  if (host === "") return "unsupported";
  var c = stripTrailingDot(_strToLowerCase(constraint));
  if (_charCodeAt(c, 0) === 46) return host.length > c.length && _strSlice(host, -c.length) === c;
  return host === c;
}

var stripTrailingDot = guard.name.stripTrailingDot;

/** @internal `reachIntoBase` asks the excluded question rather than the permitted one. A wildcard
 * dNSName stands for every name one label below its parent, so it is a set rather than a name. A
 * permitted subtree asks whether that whole set stays inside the base, which the literal comparison
 * already answers: `*.foo.com` ends with `.foo.com`, so a base of `foo.com` covers all of it. An
 * excluded subtree asks the other question, whether any member of the set falls inside the base, and
 * the literal comparison answers it in the fail-open direction: `*.example.com` is not the string
 * `bar.example.com`, so an exclusion of `bar.example.com` admitted a certificate that presents
 * exactly the name the exclusion forbids. Widening this for the permitted direction would be the
 * fail-open mirror, so it is asked for only where the caller wants reach. A wildcard reaches exactly
 * one label, so a base below the wildcard's parent is reached only when it is one label below it. */
function hostConstraintMatch(constraint, host, reachIntoBase) {
  var c = stripTrailingDot(_strToLowerCase(constraint)), h = stripTrailingDot(_strToLowerCase(host));
  if (c === "") return true;
  if (_charCodeAt(c, 0) === 46) return h.length > c.length && _strSlice(h, -c.length) === c;
  if (h === c || (h.length > c.length && _strSlice(h, -(c.length + 1)) === "." + c)) return true;
  if (reachIntoBase === true && h.length > 2 && _charCodeAt(h, 0) === 42 && _charCodeAt(h, 1) === 46) {
    var parent = _strSlice(h, 2);
    if (parent.length > 0 && c.length > parent.length && _strSlice(c, -(parent.length + 1)) === "." + parent) {
      return _strIndexOf(_strSlice(c, 0, c.length - parent.length - 1), ".") === -1;
    }
  }
  return false;
}

function _startsWithDigit(s) { if (s.length === 0) return false; var c = _charCodeAt(s, 0); return c >= 48 && c <= 57; }

var isFqdnHost = guard.name.isFqdnHost;

/** @internal `URL.hostname` keeps an IPv6 literal's brackets, and `net.isIP` reads the address
 * without them. */
function _stripBrackets(s) {
  var n = s.length;
  return (n >= 2 && _charCodeAt(s, 0) === 91 && _charCodeAt(s, n - 1) === 93) ? _strSlice(s, 1, n - 1) : s;
}

function uriMatch(constraint, uri) {
  var host = uriHost(uri);
  if (host === null) return "unsupported";
  if (!isFqdnHost(host)) return "unsupported";
  var c = stripTrailingDot(_strToLowerCase(constraint)), h = stripTrailingDot(_strToLowerCase(host));
  if (!isFqdnHost(_charCodeAt(c, 0) === 46 ? _strSlice(c, 1) : c)) return "unsupported";
  if (_charCodeAt(c, 0) === 46) return h.length > c.length && _strSlice(h, -c.length) === c;
  return h === c;
}

/** @internal The host a `uniformResourceIdentifier` constraint compares against. A URI written
 * without an authority has no host, and RFC 5280 sec. 4.2.1.10 constrains a host, so the caller
 * reads that as `unsupported` rather than as a name. The brackets an IPv6 literal arrives in are
 * kept, so the value stays the one the certificate carries and `isFqdnHost` refuses it. */
function uriHost(uri) {
  var p = guard.name.uriParts(uri);
  if (p === null || !p.hasAuthority || p.host === null) return null;
  return p.bracketed ? "[" + p.host + "]" : p.host;
}

function ipMatch(constraint, addr) {
  var half = constraint.length / 2;
  if (addr.length !== half) return false;
  for (var i = 0; i < half; i++) {
    if ((addr[i] & constraint[half + i]) !== (constraint[i] & constraint[half + i])) return false;
  }
  return true;
}

/** @internal The one place a constraint base meets a name, so the base's form is read here and
 * nowhere else. A caller's base met `guard.name.constraintBaseRefusal` at the door; a base a
 * certificate carries in its own nameConstraints extension met no door, and the same rule decides it
 * here. Answering a base outside its tag's form with no match rather than no verdict would make an
 * excluded subtree that covers nothing exclude nothing. */
function nameMatchesConstraint(gnTag, gnValue, base, reachIntoBase) {
  if (base.tagNumber !== gnTag) return null;
  if (gnTag === 1 || gnTag === 2 || gnTag === 6) {
    if (guard.name.constraintBaseUnreadable(gnTag, base.value)) return "unsupported";
  }
  switch (gnTag) {
    case 1: return emailMatch(base.value, gnValue);
    case 2: return hostConstraintMatch(base.value, gnValue, reachIntoBase);
    case 6: return uriMatch(base.value, gnValue);
    case 7: return ipMatch(base.value, gnValue);
    case 4: return dnStartsWith(gnValue, base.value);
    default: return "unsupported";
  }
}

function dnStartsWith(nameDn, constraintDn) {
  if (constraintDn.rdns.length > nameDn.rdns.length) return false;
  for (var i = 0; i < constraintDn.rdns.length; i++) {
    if (!rdnEqual(nameDn.rdns[i], constraintDn.rdns[i])) return false;
  }
  return true;
}

function certNameForms(cert) {
  var forms = [];
  var san = decodeExt(cert, OID.subjectAltName);
  var hasRfc822San = false;
  /** @internal The walks that collect the certificate's OWN names come from the captures. A replaced
   * `Array.prototype.forEach` that skips an entry here leaves the name out of `forms`, and a name
   * that was never collected is a name no constraint can match: measured, skipping the leaf's
   * `subjectAltName` entry admitted it under an exclusion that named it exactly. The comparison
   * operations and the subtree collection were converted first and neither covers this. */
  if (san) {
    intrinsic.forEach(san.value.names, function (nm) {
      if (nm.tagNumber === 1) hasRfc822San = true;
      guard.list.append(forms, { tag: nm.tagNumber, value: nm.value === undefined ? null : nm.value });
    });
  }
  if (!hasRfc822San) {
    intrinsic.forEach(cert.subject.rdns, function (rdn) {
      intrinsic.forEach(rdn, function (atv) {
        if (atv.type === OID.emailAddress && typeof atv.value === "string") guard.list.append(forms, { tag: 1, value: atv.value });
      });
    });
  }
  if (cert.subject.rdns.length > 0) guard.list.append(forms, { tag: 4, value: cert.subject });
  return forms;
}

function checkNameConstraints(state, cert) {
  var forms = certNameForms(cert);
  for (var e = 0; e < state.excludedSubtrees.length; e++) {
    var ex = state.excludedSubtrees[e];
    for (var i = 0; i < forms.length; i++) {
      var m = nameMatchesConstraint(forms[i].tag, forms[i].value, { tagNumber: ex.tag, value: ex.base }, true);
      if (m === true) return guard.verdict.of({ ok: false, code: "path/name-constraint-excluded" });
      if (m === "unsupported") return guard.verdict.of({ ok: false, code: "path/name-constraint-unsupported" });
    }
  }
  for (var f = 0; f < forms.length; f++) {
    var nf = forms[f];
    for (var g = 0; g < state.permittedGenerations.length; g++) {
      /** @internal The filter and the walk come from the captures. An EMPTY result here means "this
       * generation constrains no name of this form", which SKIPS the permitted check for it, so a
       * replaced `filter` answering with an empty array admits a name no subtree permits. The
       * excluded direction refuses on a match and the permitted direction refuses on the absence of
       * one, so this is the arm where a dropped entry opens rather than closes. */
      var formSubtrees = intrinsic.selectList(state.permittedGenerations[g], function (s) { return s.tag === nf.tag; });
      if (!formSubtrees.length) continue;
      var permitted = false, unsupported = false;
      intrinsic.forEach(formSubtrees, function (s) {
        var r = nameMatchesConstraint(nf.tag, nf.value, { tagNumber: s.tag, value: s.base });
        if (r === true) permitted = true;
        else if (r === "unsupported") unsupported = true;
      });
      if (!permitted) return guard.verdict.of({ ok: false, code: unsupported ? "path/name-constraint-unsupported" : "path/name-constraint-not-permitted" });
    }
  }
  return guard.verdict.of({ ok: true });
}

/** @internal The walks that COLLECT the constraints come from the captures, not the live prototypes.
 * Converting the comparisons alone does not cover the collection that feeds them: a replaced
 * `Array.prototype.forEach` that skips an excluded-subtree entry means the exclusion is never
 * recorded, so there is nothing left to compare against. Measured, a leaf naming `www.bad.example`
 * was ADMITTED with no failure code when the entry was skipped on its way in. */
function absorbNameConstraints(state, decoded) {
  if (decoded.permittedSubtrees.length) {
    guard.list.append(state.permittedGenerations, intrinsic.mapList(decoded.permittedSubtrees, function (st) {
      return { tag: st.base.tagNumber, base: st.base.value };
    }));
  }
  intrinsic.forEach(decoded.excludedSubtrees, function (st) {
    guard.list.append(state.excludedSubtrees, { tag: st.base.tagNumber, base: st.base.value });
  });
}


/**
 * @internal The RFC 9618 valid_policy_graph. RFC 5280 sec. 6.1.3 step (d)(1)(i) creates one child per
 * matching parent, so a chain where several issuer policies map to one subject policy multiplies the
 * structure at every level: measured on a conforming chain carrying four policies mapped to each
 * other, the tree wants 5461 nodes at six certificates against this graph's 25, and the node cap
 * refuses the path. RFC 9618 sec. 5.2 keeps at most ONE node per (depth, policy identifier) and
 * gives it several parents instead, which holds the same information in linear size.
 *
 * `state.policyIndex[depth]` maps a policy identifier to the one node at that depth, so the "is there
 * already a node here for this policy" question every step asks is a lookup rather than a walk.
 */
/** @internal The predicate for "the first element this list holds", so a selection reads one slot
 * once rather than testing it and then reading it. */
function _anyElement() { return true; }
function graphRoot() {
  return { depth: 0, validPolicy: OID.anyPolicy, qualifierSet: [], expectedPolicySet: [OID.anyPolicy], children: [], parents: [] };
}
/** @internal `policyIndex` has NO PROTOTYPE, because it is keyed by depth and holds nothing at a
 * depth no node has been placed at yet. Held in an array, every such depth was a hole: reading one
 * answered from the array prototype, so a value installed at an index was taken for the layer at
 * that depth and the lookups below read their nodes, and the expected policy sets those nodes carry,
 * out of it. Creating the layer was a store at the same index, which runs an inherited setter. */
function policyLayer(state, depth) {
  var layer = state.policyIndex[depth];
  if (layer === undefined) { layer = intrinsic.create(null); state.policyIndex[depth] = layer; }
  return layer;
}
function nodeAt(state, depth, policyOid) {
  var layer = state.policyIndex[depth];
  if (layer === undefined || !intrinsic.hasOwn(layer, policyOid)) return null;
  return layer[policyOid];
}
function nodesAt(state, depth) {
  var layer = state.policyIndex[depth];
  if (layer === undefined) return [];
  var out = [];
  intrinsic.forEach(intrinsic.keys(layer), function (k) { guard.list.append(out, layer[k]); });
  return out;
}
/** @internal One node per (depth, policy). Meeting the same pair twice joins the parents onto the
 *  node that is already there rather than making a second one, which is the invariant the wrap-up
 *  procedure's single-parent test depends on. */
function addPolicyNode(state, depth, validPolicy, qualifiers, expectedPolicySet, parents) {
  if (parents.length === 0) return null;
  var node = nodeAt(state, depth, validPolicy);
  if (node === null) {
    if (state.policyNodeCount >= state.maxPolicyNodes) { state._capHit = true; return null; }
    node = { depth: depth, validPolicy: validPolicy, qualifierSet: qualifiers ? [qualifiers] : [],
      expectedPolicySet: expectedPolicySet, children: [], parents: [] };
    policyLayer(state, depth)[validPolicy] = node;
    state.policyNodeCount++;
  }
  for (var i = 0; i < parents.length; i++) {
    if (intrinsic.indexOf(node.parents, parents[i]) !== -1) continue;
    guard.list.append(node.parents, parents[i]);
    guard.list.append(parents[i].children, node);
  }
  return node;
}
function removePolicyNode(state, node) {
  /** @internal The unlinking walks come from the captures. Removing a node is how a policy stops
   * being valid for the chain, so a walk that skips an edge leaves the node reachable and the policy
   * still counted after the step that disqualified it. */
  /** @internal The removal goes through `guard.list.removeAt`, not `splice`. `splice` RETURNS what it
   * removed, so it builds that result through `ArraySpeciesCreate`, which reads the receiver's
   * `constructor` and then its `Symbol.species`: a getter installed on `Array.prototype.constructor`
   * is handed the real `children` array as its `this`, which gives caller code a reference to the
   * policy-node records mid-edit and a window to change a surviving node's expected-policy set
   * before the walk reads it. Capturing `splice` closes which function runs, not the protocol it
   * consults. `removeAt` returns nothing and constructs nothing. */
  intrinsic.forEach(node.parents, function (p) {
    var idx = intrinsic.ownIndexOf(p.children, node);
    if (idx !== -1) guard.list.removeAt(p.children, idx);
  });
  intrinsic.forEach(node.children, function (c) {
    var idx = intrinsic.ownIndexOf(c.parents, node);
    if (idx !== -1) guard.list.removeAt(c.parents, idx);
  });
  node.parents = [];
  var layer = state.policyIndex[node.depth];
  if (layer !== undefined && layer[node.validPolicy] === node) delete layer[node.validPolicy];
  state.policyNodeCount--;
}
/** @internal RFC 9618 sec. 5.3 step (d)(3): delete every node of depth `depth` or less that has no
 *  children, and repeat, since deleting one can leave its own parents childless. Depth zero is the
 *  root, which is never deleted: an empty graph is a root with no children, which the caller reads
 *  as NULL. */
function prunePolicyChildless(state, depth) {
  for (var d = depth; d > 0; d--) {
    /** @internal The pruning walk is captured. A node with no children is one no policy below it
     * depends on, and leaving it in place is what makes an emptied graph read as non-empty, which is
     * the test `initialExplicitPolicy` fails a chain on. */
    intrinsic.forEach(nodesAt(state, d), function (node) {
      if (node.children.length === 0) removePolicyNode(state, node);
    });
  }
}
function graphIsEmpty(state) { return state.validPolicyGraph.children.length === 0; }
/**
 * @internal The graph a caller reads, as a flat list of nodes linked by index. A graph is not a
 * tree, and handing back a root to walk would invite the caller to recurse into every child and
 * rebuild the exponential structure this replaced: `JSON.stringify` on such a value re-expands a
 * shared node once per path that reaches it. A node list is linear however it is read, holds the
 * parent relation the wrap-up procedure needs, and carries no cycle to serialize. The root is
 * index 0.
 */
function graphSnapshot(root) {
  if (!root) return null;
  var originals = [];
  var indexOfNode = new intrinsic.Map();
  (function walk(node) {
    if (intrinsic.mapHas(indexOfNode, node)) return;
    intrinsic.mapSet(indexOfNode, node, originals.length);
    guard.list.append(originals, node);
    intrinsic.forEach(node.children, walk);
  })(root);
  function idsOf(list) {
    var out = [];
    for (var j = 0; j < list.length; j++) {
      if (intrinsic.mapHas(indexOfNode, list[j])) guard.list.append(out, intrinsic.mapGet(indexOfNode, list[j]));
    }
    return out;
  }
  var nodes = [];
  for (var i = 0; i < originals.length; i++) {
    var o = originals[i];
    guard.list.append(nodes, {
      id: i, depth: o.depth, validPolicy: o.validPolicy, qualifierSet: o.qualifierSet,
      expectedPolicySet: o.expectedPolicySet, parents: idsOf(o.parents), children: idsOf(o.children),
    });
  }
  return { nodes: nodes };
}


function isSubtreeBaseValid(tag, base) {
  switch (tag) {
    case 1: case 2: case 6: return guard.name.constraintBaseRefusal(tag, base) === null;
    case 7: return Buffer.isBuffer(base) && (base.length === 8 || base.length === 32);
    case 4: return base !== null && typeof base === "object" && !!base.rdns && intrinsic.isArray(base.rdns);
    default: return base !== undefined;
  }
}

function checkedSubtreeSeeds(list, optName) {
  if (list === undefined || list === null) return [];
  if (!intrinsic.isArray(list) || intrinsic.types.isProxy(list)) throw E("path/bad-input", "validate: opts." + optName + " must be a plain array of { tag, base } subtree entries");
  var seedCount = guard.list.countCapped(list, "checkedSubtreeSeeds", E, "path/bad-input", "validate: opts." + optName);
  for (var li = 0; li < seedCount; li++) {
    var ld = intrinsic.getOwnPropertyDescriptor(list, li);
    if (ld === undefined) throw E("path/bad-input", "validate: opts." + optName + " must not be a sparse array; index " + li + " is a hole");
    if (!intrinsic.hasOwn(ld, "value")) throw E("path/bad-input", "validate: opts." + optName + " entry " + li + " must be a data property, not an accessor");
  }
  /** @internal Built with a plain loop into a fresh array: Array.prototype.map consults the caller
   * array's constructor and Symbol.species, which is more caller code running mid-copy. */
  var seedsOut = [];
  for (var si = 0; si < seedCount; si++) {
    guard.list.append(seedsOut, (function (st) {
    var shapeMsg = "validate: opts." + optName + " entries must be { tag: <GeneralName tag number 0..8>, base: <that form's constraint value> }";
    if (!st || typeof st !== "object" || intrinsic.types.isProxy(st)) throw E("path/bad-input", shapeMsg);
    /** @internal Read tag and base once each, from their own data properties: an accessor could
     * answer with a restrictive value to a check and a permissive one to the copy. */
    var tagD = intrinsic.getOwnPropertyDescriptor(st, "tag");
    var baseD = intrinsic.getOwnPropertyDescriptor(st, "base");
    if (tagD !== undefined && !intrinsic.hasOwn(tagD, "value")) throw E("path/bad-input", "validate: opts." + optName + " entry tag must be a data property, not an accessor");
    if (baseD !== undefined && !intrinsic.hasOwn(baseD, "value")) throw E("path/bad-input", "validate: opts." + optName + " entry base must be a data property, not an accessor");
    var tag = tagD === undefined ? undefined : tagD.value;
    var base = baseD === undefined ? undefined : baseD.value;
    if (!Number.isInteger(tag) || tag < 0 || tag > 8) throw E("path/bad-input", shapeMsg);
    if (tag === 7 && guard.bytes.isByteSource(base)) {
      base = guard.bytes.snapshotSource(base, PathError, "path/bad-input", "an iPAddress subtree base");
    }
    if (tag === 4 && base !== null && typeof base === "object") {
      var seedRdns = _capturedRdns(base, "validate: opts." + optName);
      if (seedRdns !== undefined) {
        var dnCopy = {};
        intrinsic.defineProperty(dnCopy, "rdns", { value: seedRdns, enumerable: true, configurable: true, writable: true });
        base = dnCopy;
      }
    }
    if (!isSubtreeBaseValid(tag, base)) throw E("path/bad-input", shapeMsg);
    return { tag: tag, base: base };
    })(intrinsic.getOwnPropertyDescriptor(list, si).value));
  }
  return seedsOut;
}

/**
 * @internal RFC 5280 sec. 6.1.1(h)(i): the anchor's own permitted/excluded subtrees, the way a root
 * program restricts a root to a namespace its certificate does not state. Validated through the same
 * entry-point checker the caller's seeds use, so a mis-shaped subtree is refused rather than dropped.
 */
function _anchorSubtreeSeeds(anchor) {
  var nc = anchor.nameConstraints;
  if (nc === undefined || nc === null) return { permitted: [], excluded: [] };
  if (typeof nc !== "object" || intrinsic.isArray(nc)) {
    throw E("path/bad-input", "validate: a trustAnchor nameConstraints must be a { permitted, excluded } object of { tag, base } subtree entries");
  }
  return {
    permitted: checkedSubtreeSeeds(nc.permitted, "trustAnchors[].nameConstraints.permitted"),
    excluded: checkedSubtreeSeeds(nc.excluded, "trustAnchors[].nameConstraints.excluded"),
  };
}

/**
 * @internal An RFC 5914 trust anchor's `certPath` constraints, read off the anchor `pki.trust`
 * produced. Absent on an anchor from any other source, so every reader below sees empty lists and
 * nothing changes for a caller who does not use the format.
 */
function _anchorRfc5914Constraints(anchor) {
  var empty = { permitted: [], excluded: [], policySet: null, policyFlags: null, pathLenConstraint: null };
  var c = anchor === null || anchor === undefined ? undefined : anchor.constraints;
  if (!c || typeof c !== "object") return empty;
  var nc = c.nameConstraints;
  return {
    permitted: nc && intrinsic.isArray(nc.permitted) ? checkedSubtreeSeeds(nc.permitted, "trustAnchors[].constraints.nameConstraints.permitted") : [],
    excluded: nc && intrinsic.isArray(nc.excluded) ? checkedSubtreeSeeds(nc.excluded, "trustAnchors[].constraints.nameConstraints.excluded") : [],
    policySet: intrinsic.isArray(c.policySet) ? c.policySet : null,
    policyFlags: c.policyFlags && typeof c.policyFlags === "object" ? c.policyFlags : null,
    pathLenConstraint: intrinsic.isInteger(c.pathLenConstraint) ? c.pathLenConstraint : null,
  };
}

/**
 * @internal RFC 5937 sec. 3.2, the policy set. anyPolicy on either side means "any policy satisfies
 * me", so intersecting with it leaves the other side's set untouched: filtering it literally would
 * compare a concrete identifier against the wildcard identifier, find no match, and refuse a path
 * both sides accept. Only where BOTH name concrete policies is the intersection a comparison, and
 * an empty result there is a real answer rather than "unconstrained": the two name disjoint policy
 * spaces, so no policy satisfies both.
 */
function _mergedPolicySet(callerSet, anchorSet) {
  if (anchorSet === null) return callerSet;
  var callerAny = callerSet === undefined || callerSet === null || contains(callerSet, OID.anyPolicy);
  var anchorAny = contains(anchorSet, OID.anyPolicy);
  if (anchorAny && callerAny) return [OID.anyPolicy];
  if (anchorAny) return intrinsic.mapList(callerSet, function (p) { return p; });
  if (callerAny) return intrinsic.mapList(anchorSet, function (p) { return p; });
  return intrinsic.selectList(anchorSet, function (p) { return contains(callerSet, p); });
}

/**
 * @internal RFC 5937 sec. 3.2, the flags. Each is one-directional: a flag the anchor asserts turns
 * the matching initial value on where it was off and never off where it was on, so an anchor can
 * only narrow what a caller asked for. That is what makes RFC 5914's "always enforced" safe.
 */
function _flagSet(callerValue, anchorFlags, name) {
  if (callerValue) return true;
  return anchorFlags !== null && anchorFlags[name] === true;
}

/** @internal `policySwitches` carries the sec. 6.1.1 policy inputs (the three flags and the
 *  user-initial-policy-set) as the door read and typed them.
 *  They are not read off `params` here: normalizing an anchor runs caller accessors for its name,
 *  key and algorithm, so an options object the caller still holds can carry a different value by
 *  the time this runs, and the state would be built from a value nothing typed. */
function initialize(certs, params, seeds, anchor, ta, policySwitches) {
  var n = certs.length;
  var state = _initialState(certs, params, seeds, anchor, n, ta, policySwitches);
  /** @internal The root is the depth-zero anyPolicy node, and it is indexed like any other, so the
   * "is there a node at this depth for this policy" lookup answers for depth zero too. */
  policyLayer(state, 0)[OID.anyPolicy] = state.validPolicyGraph;
  return state;
}

function _initialState(certs, params, seeds, anchor, n, ta, policySwitches) {
  /** @internal The anchor's constraints are read HERE rather than merged into a copy of `params`,
   * because a copy answers only for the own properties the copy loop enumerated. A caller option
   * defined non-enumerably would be dropped by the copy and the anchor would then WIDEN the
   * validation, which is the one thing sec. 3.2 does not allow. Reading the caller's object
   * directly keeps every option live whatever its descriptor. */
  var anchorPathLen = ta.pathLenConstraint;
  return {
    validPolicyGraph: graphRoot(),
    policyIndex: intrinsic.create(null),
    policyNodeCount: 1,
    maxPolicyNodes: params.maxPolicyNodes != null ? params.maxPolicyNodes : constants.LIMITS.PATH_MAX_POLICY_NODES,
    minRsaModulusBits: params.minRsaModulusBits != null ? params.minRsaModulusBits : constants.LIMITS.RSA_MIN_MODULUS_BITS,
    permittedGenerations: intrinsic.selectList(seeds.permittedGenerations, function (g) { return g.length > 0; }),
    excludedSubtrees: seeds.excluded,
    explicitPolicy: _flagSet(policySwitches.initialExplicitPolicy, ta.policyFlags, "requireExplicitPolicy") ? 0 : n + 1,
    inhibitAnyPolicy: _flagSet(policySwitches.initialAnyPolicyInhibit, ta.policyFlags, "inhibitAnyPolicy") ? 0 : n + 1,
    policyMapping: _flagSet(policySwitches.initialPolicyMappingInhibit, ta.policyFlags, "inhibitPolicyMapping") ? 0 : n + 1,
    workingPublicKeyAlgorithm: anchor.algorithm,
    workingPublicKey: anchor.publicKey,
    workingPublicKeyParameters: anchor.parameters || null,
    workingIssuerName: anchor.name,
    /** @internal RFC 5937 sec. 3.2: "If a basic constraints extension is associated with the trust
     * anchor and contains a pathLenConstraint value, set the max_path_length state variable equal
     * to the pathLenConstraint value". Taken as the lower of the two, since sec. 6.1.2's own
     * initial value is the path length and an anchor may only narrow. */
    maxPathLength: intrinsic.isInteger(anchorPathLen) && anchorPathLen < n ? anchorPathLen : n,
    userInitialPolicySet: _mergedPolicySet(policySwitches.userInitialPolicySet, ta.policySet) || [OID.anyPolicy],
    results: [],
  };
}

function selfIssued(cert) {
  try { return dnEqual(cert.subject.rdns, cert.issuer.rdns); }
  catch (_e) { return false; }
}

function processPolicies(state, cert, i, checks) {
  var cp;
  try { cp = decodeExt(cert, OID.certificatePolicies); }
  catch (e) { guard.list.append(checks,{ name: "policies", ok: false, code: "path/bad-policy" }); return { fatal: true, error: e }; }

  if (cp && state.validPolicyGraph) {
    var policies = cp.value;
    var prev = i - 1;
    var anyPolicyActive = state.inhibitAnyPolicy > 0 || (i < state._n && selfIssued(cert));
    var anyPolicyPresent = false;
    var anyPolicyQualifiers = null;

    /** @internal RFC 9618 sec. 5.3 step (d)(1): ONE node per policy, carrying every depth i-1 node
     * that expected it. Creating one per parent instead is what made the structure exponential. */
    /** @internal The walk comes from the capture. It decides which of the certificate's SIGNED
     * policy entries reach the graph, so a replacement calling the callback with a fabricated
     * `policyIdentifier` builds a node for an OID the certificate never asserted, and under
     * `initialExplicitPolicy` with a stated `userInitialPolicySet` that is what makes an otherwise
     * policy-invalid chain acceptable. */
    intrinsic.forEach(policies, function (p) {
      if (p.policyIdentifier === OID.anyPolicy) { anyPolicyPresent = true; anyPolicyQualifiers = p.qualifiersBytes; return; }
      var parents = intrinsic.selectList(nodesAt(state, prev), function (node) {
        return contains(node.expectedPolicySet, p.policyIdentifier);
      });
      if (parents.length === 0) {
        /** @internal (d)(1)(ii): no node expected it, so it hangs off the anyPolicy node if there
         * is one. That single anyPolicy parent is what step (g)(2) later reads. */
        var anyPrev = nodeAt(state, prev, OID.anyPolicy);
        if (anyPrev === null) return;
        parents = [anyPrev];
      }
      addPolicyNode(state, i, p.policyIdentifier, p.qualifiersBytes, [p.policyIdentifier], parents);
    });

    /** @internal (d)(2): for each policy some depth i-1 node expects, if depth i has no node for it
     * yet, one node carrying every parent that expected it. */
    if (anyPolicyPresent && anyPolicyActive) {
      var expected = [];
      /** @internal The anyPolicy arm's three walks and its membership test come from the captures
       * for the same reason: each decides which policies the graph carries at this depth. */
      intrinsic.forEach(nodesAt(state, prev), function (node) {
        intrinsic.forEach(node.expectedPolicySet, function (ep) {
          if (intrinsic.indexOf(expected, ep) === -1) guard.list.append(expected, ep);
        });
      });
      intrinsic.forEach(expected, function (ep) {
        if (nodeAt(state, i, ep) !== null) return;
        var parents = intrinsic.selectList(nodesAt(state, prev), function (node) {
          return contains(node.expectedPolicySet, ep);
        });
        addPolicyNode(state, i, ep, anyPolicyQualifiers, [ep], parents);
      });
    }

    if (state._capHit) return { fatal: true, error: E("path/policy-tree-cap", "policy graph exceeded the node cap") };
    prunePolicyChildless(state, prev);
    if (graphIsEmpty(state)) state.validPolicyGraph = null;
  } else if (!cp) {
    state.validPolicyGraph = null;
  }

  if (!(state.explicitPolicy > 0 || state.validPolicyGraph !== null)) {
    guard.list.append(checks,{ name: "policy", ok: false, code: "path/policy-required" });
    return { fatal: true, error: E("path/policy-required", "explicit policy required but the valid-policy graph is empty") };
  }
  void checks;
  return { fatal: false };
}

function isNullOrAbsentParams(p) {
  return guard.der.paramsAbsentOrNull(p);
}

function spliceSpkiParameters(spki, algOid, paramsBytes) {
  return asn1.build.sequence([
    asn1.build.sequence([asn1.build.oid(algOid), asn1.build.raw(paramsBytes)]),
    asn1.build.bitString(spki.publicKey.bytes, spki.publicKey.unusedBits),
  ]);
}

/** @internal The certificate's key with the parameters it inherits from its issuer spliced in, the
 *  way `updateWorkingKey` builds the key the next signature is verified under, or null when the
 *  certificate states its own parameters or inherits none. Read before `updateWorkingKey` runs for
 *  this certificate, while `state` still holds the issuer's working key. */
function _inheritedSpki(state, cert) {
  var keyAlg = cert.subjectPublicKeyInfo.algorithm;
  if (!isNullOrAbsentParams(keyAlg.parameters)) return null;
  if (keyAlg.oid !== state.workingPublicKeyAlgorithm || !state.workingPublicKeyParameters) return null;
  return spliceSpkiParameters(cert.subjectPublicKeyInfo, keyAlg.oid, state.workingPublicKeyParameters);
}

function updateWorkingKey(state, cert) {
  var keyAlg = cert.subjectPublicKeyInfo.algorithm;
  if (!isNullOrAbsentParams(keyAlg.parameters)) {
    state.workingPublicKeyParameters = keyAlg.parameters;
  } else if (keyAlg.oid !== state.workingPublicKeyAlgorithm) {
    state.workingPublicKeyParameters = null;
  }
  if (isNullOrAbsentParams(keyAlg.parameters) && state.workingPublicKeyParameters) {
    state.workingPublicKey = spliceSpkiParameters(cert.subjectPublicKeyInfo, keyAlg.oid, state.workingPublicKeyParameters);
  } else {
    state.workingPublicKey = cert.subjectPublicKeyInfo.bytes;
  }
  state.workingPublicKeyAlgorithm = keyAlg.oid;
}

function ekuPurposeFails(cert, requiredEku, checks) {
  var eku;
  try { eku = decodeExt(cert, OID.extKeyUsage); }
  // allow:fail-open-verify -- ekuPurposeFails returns true to mean the EKU purpose FAILS (a rejecting verdict); a bad extension is recorded in checks and the purpose is treated as failed, which is fail-closed
  catch (e) { guard.list.append(checks,{ name: "extendedKeyUsage", ok: false, code: pathCode(e, "path/bad-extension-value") }); return true; }
  if (!eku) return false;
  var purposes = eku.value;
  var ok = contains(purposes, OID.anyExtendedKeyUsage) || containsAll(purposes, requiredEku);
  guard.list.append(checks,{ name: "extendedKeyUsage", ok: ok, code: ok ? undefined : "path/eku-not-permitted" });
  return !ok;
}

function prepareNext(state, cert, i, checks) {
  var isSelfIssued = selfIssued(cert);

  if (state.requiredEku && ekuPurposeFails(cert, state.requiredEku, checks)) {
    return { fatal: true, error: E("path/eku-not-permitted", "an intermediate CA extendedKeyUsage does not permit a required purpose (RFC 5280 4.2.1.12)") };
  }

  var pm;
  try { pm = decodeExt(cert, OID.policyMappings); }
  catch (e) { guard.list.append(checks,{ name: "policyMappings", ok: false, code: "path/bad-policy" }); return { fatal: true, error: e }; }
  if (pm) {
    var badAny = mapsAnyPolicy(pm.value);
    if (badAny) { guard.list.append(checks,{ name: "policyMappings", ok: false, code: "path/bad-policy" }); return { fatal: true, error: E("path/bad-policy", "policyMappings must not map to or from anyPolicy (RFC 5280 6.1.4(a))") }; }
    if (state.validPolicyGraph) applyPolicyMappings(state, pm.value, i);
  }

  var nc;
  try { nc = decodeExt(cert, OID.nameConstraints); }
  catch (e) { guard.list.append(checks,{ name: "nameConstraints", ok: false, code: pathCode(e, "path/bad-name-constraints") }); return { fatal: true, error: e }; }
  var ncCritErr = requireCriticalExt(nc, "nameConstraints", checks);
  if (ncCritErr) return { fatal: true, error: ncCritErr };
  if (nc) absorbNameConstraints(state, nc.value);

  if (!isSelfIssued) {
    if (state.explicitPolicy > 0) state.explicitPolicy--;
    if (state.policyMapping > 0) state.policyMapping--;
    if (state.inhibitAnyPolicy > 0) state.inhibitAnyPolicy--;
  }

  var pc;
  try { pc = decodeExt(cert, OID.policyConstraints); }
  catch (e) { guard.list.append(checks,{ name: "policyConstraints", ok: false, code: "path/bad-policy" }); return { fatal: true, error: e }; }
  var pcCritErr = requireCriticalExt(pc, "policyConstraints", checks);
  if (pcCritErr) return { fatal: true, error: pcCritErr };
  if (pc) {
    if (pc.value.requireExplicitPolicy !== null && pc.value.requireExplicitPolicy < state.explicitPolicy) state.explicitPolicy = pc.value.requireExplicitPolicy;
    if (pc.value.inhibitPolicyMapping !== null && pc.value.inhibitPolicyMapping < state.policyMapping) state.policyMapping = pc.value.inhibitPolicyMapping;
  }
  var iap;
  try { iap = decodeExt(cert, OID.inhibitAnyPolicy); }
  catch (e) { guard.list.append(checks,{ name: "inhibitAnyPolicy", ok: false, code: "path/bad-policy" }); return { fatal: true, error: e }; }
  var iapCritErr = requireCriticalExt(iap, "inhibitAnyPolicy", checks);
  if (iapCritErr) return { fatal: true, error: iapCritErr };
  if (iap && iap.value < state.inhibitAnyPolicy) state.inhibitAnyPolicy = iap.value;

  var bc;
  try { bc = decodeExt(cert, OID.basicConstraints); }
  catch (e) { guard.list.append(checks,{ name: "basicConstraints", ok: false, code: "path/bad-basic-constraints" }); return { fatal: true, error: e }; }
  if (!bc || bc.value.cA !== true) {
    guard.list.append(checks,{ name: "basicConstraints", ok: false, code: "path/not-a-ca" });
    return { fatal: true, error: E("path/not-a-ca", "intermediate certificate is not a CA (basicConstraints cA is not TRUE, RFC 5280 6.1.4(k))") };
  }
  var bcCritErr = requireCriticalExt(bc, "basicConstraints", checks);
  if (bcCritErr) return { fatal: true, error: bcCritErr };
  if (!isSelfIssued) {
    if (state.maxPathLength <= 0) { guard.list.append(checks,{ name: "pathLength", ok: false, code: "path/path-length-exceeded" }); return { fatal: true, error: E("path/path-length-exceeded", "certification path is longer than the CA path-length constraint allows") }; }
    state.maxPathLength--;
  }
  if (bc.value.pathLenConstraint !== null && bc.value.pathLenConstraint < state.maxPathLength) state.maxPathLength = bc.value.pathLenConstraint;

  var ku;
  try { ku = decodeExt(cert, OID.keyUsage); }
  catch (e) { guard.list.append(checks,{ name: "keyUsage", ok: false, code: "path/bad-key-usage" }); return { fatal: true, error: e }; }
  if (ku && ku.value.keyCertSign !== true) {
    guard.list.append(checks,{ name: "keyUsage", ok: false, code: "path/missing-key-cert-sign" });
    return { fatal: true, error: E("path/missing-key-cert-sign", "CA certificate keyUsage does not assert keyCertSign (RFC 5280 6.1.4(n))") };
  }
  return { fatal: false };
}

/** @internal RFC 9618 sec. 5.4 rewrites RFC 5280 sec. 6.1.4 step (b) over the graph. Each clause is
 *  singular where the tree's was plural, because at most one node at a depth carries a given policy.
 *
 * A mapping naming anyPolicy on either side is skipped here as well as refused by the caller
 * (sec. 6.1.4(a)), because mapping one in would rewrite the anyPolicy node's expected policy set and
 * the graph's invariant is that it is always {anyPolicy}. The caller refusing it keeps that from
 * happening today; skipping it here is what keeps it true of this function. */
function applyPolicyMappings(state, mappings, i) {
  if (state.policyMapping > 0) {
    var mappedFrom = intrinsic.create(null);
    /** @internal Both mapping walks are captured. The pair a mapping carries is what substitutes one
     * policy for another down the chain, so a walk handing back a fabricated pair maps a policy the
     * certificate does not state, and one that skips a pair leaves the issuer's policy in place
     * where the step requires it to be replaced. */
    intrinsic.forEach(mappings, function (m) {
      if (m.issuerDomainPolicy === OID.anyPolicy || m.subjectDomainPolicy === OID.anyPolicy) return;
      guard.list.append(mappedFrom[m.issuerDomainPolicy] = mappedFrom[m.issuerDomainPolicy] || [], m.subjectDomainPolicy);
    });
    intrinsic.forEach(intrinsic.keys(mappedFrom), function (idp) {
      var node = nodeAt(state, i, idp);
      if (node !== null) {
        /** @internal (b)(1). The copy is built through a value this toolkit constructs itself. A
         * captured `slice` still builds its result through the constructor it reads off the
         * receiver, and this copy BECOMES the node's expectedPolicySet, so a construction that
         * substitutes an element maps an issuer domain policy to a subject policy the certificate
         * never authorized and the path reports valid. */
        node.expectedPolicySet = intrinsic.copyList(mappedFrom[idp]);
        return;
      }
      /** @internal (b)(2): no node for the issuer domain policy, so one is generated under the
       * anyPolicy node at depth i-1, taking the depth-i anyPolicy node's qualifiers. */
      var anyHere = nodeAt(state, i, OID.anyPolicy);
      if (anyHere === null) return;
      var anyPrev = nodeAt(state, i - 1, OID.anyPolicy);
      if (anyPrev === null) return;
      /** @internal The qualifier is the first element the list HOLDS, in one read. `qualifierSet[0]`
       * on an empty list answers from the array prototype, so a value installed there would become
       * the qualifier of a node this step generates; an own-slot test followed by a read is two
       * reads of one slot, which an accessor answers twice. */
      var anyQual = guard.list.firstMatch(anyHere.qualifierSet, _anyElement);
      addPolicyNode(state, i, idp, anyQual, intrinsic.copyList(mappedFrom[idp]), [anyPrev]);
    });
    return;
  }
  /** @internal (b)(3): mapping is inhibited, so the node for each issuer domain policy is deleted
   * and every ancestor it leaves childless goes with it. */
  if (!state.validPolicyGraph) return;
  var deleted = false;
  intrinsic.forEach(mappings, function (m) {
    if (m.issuerDomainPolicy === OID.anyPolicy) return;
    var node = nodeAt(state, i, m.issuerDomainPolicy);
    if (node !== null) { removePolicyNode(state, node); deleted = true; }
  });
  if (!deleted) return;
  prunePolicyChildless(state, i - 1);
  if (graphIsEmpty(state)) state.validPolicyGraph = null;
}

var TARGET_UNPROCESSED_IF_CRITICAL = intrinsic.create(null);
TARGET_UNPROCESSED_IF_CRITICAL[OID.policyMappings] = true;
Object.freeze(TARGET_UNPROCESSED_IF_CRITICAL);

function unrecognizedCriticalExtension(cert, isTarget) {
  for (var i = 0; i < cert.extensions.length; i++) {
    var ext = cert.extensions[i];
    if (!ext.critical) continue;
    if (!intrinsic.hasOwn(PROCESSED_EXTENSIONS, ext.oid)) return ext.oid;
    if (isTarget && intrinsic.hasOwn(TARGET_UNPROCESSED_IF_CRITICAL, ext.oid)) return ext.oid;
  }
  return null;
}

function validateCriticalExtensionStructure(cert) {
  for (var i = 0; i < cert.extensions.length; i++) {
    var ext = cert.extensions[i];
    if (!ext.critical) continue;
    var dec = EXT_DECODERS[ext.oid];
    if (!dec) continue;
    try { dec(ext.value); }
    catch (e) { return pathCode(e, "path/bad-extension-value"); }
  }
  return null;
}

/** @internal A checker decides on more than a status: which source answered, which locations it
 * skipped, and for a revocation the CRLReason and the time the entry named. Those reach the caller
 * on the check row, because the status alone cannot tell a waiver what it waived or a revocation
 * why. The verdict is a caller-supplied object where `opts.revocationChecker` is, so each field is
 * read once into a local and the value is copied rather than the object. `reasonCode` is the name
 * `crlChecker` gives the CRLReason integer and `revocationReason` the name `ocspChecker` gives it;
 * both are read so the row does not depend on which checker answered. */
function _revocationRow(row, rv) {
  /** @internal The row carries the sentinel from here rather than only from the walk that shields the
   * finished results, so a row returned to anything that awaits it is shielded on both arms. */
  if (rv == null) return guard.verdict.shield(row);
  var reason = rv.reason;
  if (typeof reason === "string" && reason.length > 0) row.reason = reason;
  var code = rv.revocationReason;
  if (typeof code !== "number") code = rv.reasonCode;
  if (intrinsic.numberIsFinite(code)) row.revocationReason = code;
  var at = rv.revocationTime;
  if (guard.time.isDate(at)) row.revocationTime = new intrinsic.Date(guard.time.instantOf(at));
  return guard.verdict.shield(row);
}

/**
 * @primitive  pki.path.validate
 * @signature  pki.path.validate(path, opts) -> Promise<result>
 * @since      0.1.16
 * @status     stable
 * @spec       RFC 5280
 * @related    pki.schema.x509.parse, pki.path.crlChecker
 *
 * Validate an ordered certification `path` (anchor->target) against a trust
 * anchor per RFC 5280 6.1. `path` is an array of `pki.schema.x509.parse`
 * objects (or DER/PEM the function parses); `opts` carries `time` (the
 * always-on window check), `trustAnchors` (a single { name, publicKey,
 * algorithm, parameters? } anchor or a non-empty array of them; with several,
 * the one that issued the path terminus is selected), the 6.1.1 user-initial
 * inputs (`initialExplicitPolicy`,
 * `initialAnyPolicyInhibit`, `initialPolicyMappingInhibit`,
 * `userInitialPolicySet`, and `initialPermittedSubtrees` /
 * `initialExcludedSubtrees`: arrays of `{ tag, base }` where `tag` is the
 * GeneralName tag number and `base` that form's constraint value), an
 * optional `requiredEku` (key purposes the target's extendedKeyUsage must
 * assert, given as registered OID names or dotted OID strings; an absent
 * extension is unrestricted, RFC 5280 4.2.1.12), and an optional
 * `revocationChecker`. An optional `verifier` replaces the built-in signature
 * check with `verifier.verify({ cert, workingPublicKey, workingPublicKeyAlgorithm,
 * workingPublicKeyParameters })`, which is how a chain on a curve the engine does
 * not carry, such as a brainpool one, is validated. It replaces the signature step
 * only: the key-strength floor and every other RFC 5280 check still apply.
 * The value-carrying options (`time`, `maxPathCerts`,
 * `maxPolicyNodes`, `minRsaModulusBits`, the subtree seeds, `userInitialPolicySet`, `requiredEku`)
 * are validated at the entry point. A mis-shaped value throws `path/bad-input`,
 * so it cannot silently go unapplied. `requireRevocation` makes the revocation
 * determination mandatory, failing the path with `path/revocation-undetermined`
 * where it could not be made. It and the three sec. 6.1.1 policy inputs
 * (`initialExplicitPolicy`, `initialAnyPolicyInhibit`,
 * `initialPolicyMappingInhibit`) each take `true`, `false`, `null` or an absent
 * option, and any other value throws `path/bad-input` for the same reason. Returns `{ valid, revocationChecked, anchorConstraints,
 * distrustedKeysApplied, path, results, workingPublicKey, workingPublicKeyAlgorithm,
 * workingPublicKeyParameters, validPolicyGraph, userConstrainedPolicySet }` where `results[i].checks`
 * carries a per-check reason code (`path/*`) for every step. Pure and
 * re-entrant: no input object is mutated. An empty path or a missing anchor
 * throws a typed `PathError`.
 *
 * Certificate policies are processed as the RFC 9618 `valid_policy_graph`, which replaces the
 * RFC 5280 sec. 6.1 `valid_policy_tree`. `validPolicyGraph` is a directed acyclic graph holding at
 * most one node per depth and policy identifier; a node reached from several policies carries them
 * all in `parents`, where the tree held a separate node under each. The graph is linear in the
 * number of policies and mappings on the path, so a chain whose tree would not fit inside
 * `maxPolicyNodes` validates. It is `{ nodes }`, a flat list linked by index, each entry
 * `{ id, depth, validPolicy, qualifierSet, expectedPolicySet, parents, children }` where `parents`
 * and `children` hold the ids of other entries and the root is id 0.
 *
 * A certificate signed with the RFC 9802 stateful hash-based algorithm
 * `id-alg-hss-lms-hashsig` is verified like any other, through the toolkit's own
 * HSS engine rather than the crypto engine. The signature covers the whole
 * tbsCertificate rather than a digest of it (RFC 9802 7.1), the RFC 8554 public
 * key is read from the subjectPublicKey BIT STRING and the signature from
 * signatureValue with no further ASN.1 wrapping (5, 6), the algorithm identifier
 * carries no parameters, and the subject public key must name the algorithm the
 * signature names. A `pki.crl.verify` CertificateList naming it takes the same
 * route, which 6 provides for. Signing is out of scope: a stateful key's
 * one-time state belongs in hardware that owns it.
 *
 * A certificate carrying any of the three stateful hash-based keys, HSS, XMSS or
 * XMSS^MT, is held to the RFC 9802 6 key-usage rule whichever algorithm signed
 * it, reported as the `hbsKeyUsage` check and refused with `path/hbs-key-usage`.
 * The rule differs by role: a certification authority's certificate must assert
 * at least one of digitalSignature, nonRepudiation, keyCertSign or cRLSign, an
 * end entity's at least one of digitalSignature, nonRepudiation or cRLSign, and
 * neither may assert any value outside its own list. An absent keyUsage is
 * unrestricted, as RFC 5280 4.2.1.3 has it.
 *
 * `valid` alone cannot say whether revocation was ever established, so
 * `revocationChecked` answers separately, taking the WEAKEST outcome on the
 * path: `false` when no `revocationChecker` was supplied, `"determined"` when
 * every certificate got an explicit good or revoked answer, `"waived"` when
 * `softFail` turned an undetermined one into a pass, and `"undetermined"` when
 * one could not be answered at all and the path fails for it. The
 * per-certificate `revocation` check carries the `status` it was decided on and
 * marks a waiver, so "checked, good" is distinguishable from "could not check,
 * and you waived it", a distinction a stored verdict is re-read to settle. It
 * also carries what the checker decided on: `reason` (the source that answered,
 * the locations it skipped, the faults it noted), and for a revocation
 * `revocationReason` (the CRLReason integer) and `revocationTime`. A
 * throw from a checker is a fault in the checker: no status was reported, so the
 * path fails as `path/revocation-checker-error` carrying the fault whatever
 * `softFail` says. `softFail` opts into an undetermined answer; the built-in
 * checkers report one as `{ status: "unknown" }` and do not throw.
 *
 * `distrustedKeys` is a list of SHA-256 digests of DER SubjectPublicKeyInfo values, each 64
 * hexadecimal characters or 32 bytes (`pki.trust.spkiDigest` computes one from a certificate). A
 * certificate on the path whose key is listed fails with `path/distrusted-key` in its
 * `distrustedKey` row, and a listed trust anchor key fails the path with the same code in the
 * `distrustedIssuerKey` row of the certificate the anchor issued. A key matches when the digest of
 * the SubjectPublicKeyInfo as the certificate encodes it, or as node re-encodes the key (an
 * uncompressed EC point, RSA parameters with NULL), is listed, so one entry refuses a CA certificate
 * and every cross-certificate for the same key. No revocation status is asked for a certificate at
 * or below a distrusted key, and a standalone `crlChecker`, `ocspChecker` or `fetchingChecker` given
 * the list in its context answers `"unknown"` for an issuer whose key is listed.
 *
 * A key whose private key is public is refused whether or not a list is given, and no option turns
 * the refusal off: a key on `pki.trust.knownCompromisedKeys()`, and an elliptic curve key on P-256,
 * P-384, P-521 or secp256k1 whose private key is an integer below 256. Such a key fails the path with
 * `path/compromised-key`, in the `compromisedKey` row of the certificate that carries it or in the
 * `compromisedIssuerKey` row of the certificate a trust anchor with such a key issued. A compromised
 * key is reported in these rows rather than as distrusted when the list names it too, and the
 * revocation checkers answer `"unknown"` for a compromised issuer as they do for a listed one.
 * `distrustedKeysApplied` reports whether a non-empty list was supplied. A malformed list is
 * `path/bad-input`.
 *
 * `anchorConstraints` reports what the anchor's own trust metadata decided:
 * the `checkedPurpose` it was judged under, and whether the `distrustAfter`
 * date, the `purposes` delegator map and the `nameConstraints` namespace each
 * applied. The purpose-keyed metadata is keyed BY key purpose, so an anchor
 * carrying it while `opts.checkPurpose` is absent is a configuration fault
 * (`path/bad-input`). A silently inert constraint would let a root distrusted
 * years ago quietly validate a current leaf.
 *
 * An anchor may also carry `nameConstraints`, a `{ permitted, excluded }` pair
 * of `{ tag, base }` subtrees naming the namespace that root is trusted for.
 * A root program restricts a root this way when the restriction appears in no
 * `nameConstraints` extension the root certificate carries. The subtrees become
 * the RFC 5280 sec. 6.1.1(h)(i) initial permitted and excluded state, so an
 * intermediate's own `nameConstraints` extension intersects with them and a leaf
 * must satisfy both. They are a separate generation from
 * `opts.initialPermittedSubtrees`, so those two intersect as well. A mis-shaped
 * subtree is refused with `path/bad-input` rather than left inert, and so is one
 * whose base is outside the form its tag names: a host name for tags 2 and 6, a
 * mailbox or host name for tag 1, at least one relative name with object
 * identifier types and string values for tag 4, and 8 or 32 bytes for tag 7. An
 * anchor whose `nameConstraints` names no subtree at all is refused the same way.
 * A certificate's own `nameConstraints` extension is compared as the certificate
 * wrote it; this rule is on the subtrees a caller supplies.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var der = await pki.x509.sign({ subject: "example.com", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2019-01-01T00:00:00Z"), notAfter: new Date("2029-01-01T00:00:00Z") },
 *     { key: await pki.key.export(pair.privateKey) });
 *   var cert = pki.schema.x509.parse(der);
 *   var res = await pki.path.validate([cert], {
 *     time: new Date("2020-01-01T00:00:00Z"),
 *     // the anchor's own key algorithm, not the algorithm its issuer signed it with
 *     trustAnchors: [{ name: cert.issuer, publicKey: cert.subjectPublicKeyInfo.bytes,
 *       algorithm: cert.subjectPublicKeyInfo.algorithm.oid }],
 *   });
 *   res.valid;  // boolean; res.results[0].checks carries the per-check codes
 */
var _VALIDATE_OPTS = intrinsic.assign(intrinsic.create(null), {
  checkPurpose: 1, ctLogList: 1, ctPolicy: 1, distrustedKeys: 1, historicalMode: 1, identity: 1, initialAnyPolicyInhibit: 1,
  initialExcludedSubtrees: 1, initialExplicitPolicy: 1, initialPermittedSubtrees: 1,
  initialPolicyMappingInhibit: 1, maxPathCerts: 1, maxPolicyNodes: 1, minRsaModulusBits: 1, requireRevocation: 1,
  requiredEku: 1, revocationChecker: 1, softFail: 1, time: 1, trustAnchors: 1,
  userInitialPolicySet: 1, verifier: 1
});

/** @internal The CT policy figures, checked and copied from one read of each. The gate applies them
 * after every signature on the path is verified, and a verifier or revocation checker the caller
 * supplied runs before that and can write to the policy object the caller still holds. */
function _snapshotCtPolicy(raw, who) {
  var ctp = guard.identifier.optionsObject(raw, E, "path/bad-input", who + ": opts.ctPolicy");
  guard.identifier.assertKnownKeys(ctp, { minScts: 1, minOperators: 1 }, E, "path/bad-input", who + ": opts.ctPolicy has an unknown key (the CT policy keys are minScts / minOperators): ");
  var minScts = ctp.minScts, minOperators = ctp.minOperators;
  if (minScts != null && (typeof minScts !== "number" || !intrinsic.isInteger(minScts) || minScts < 1)) throw E("path/bad-input", who + ": opts.ctPolicy.minScts must be a positive integer");
  if (minOperators != null && (typeof minOperators !== "number" || !intrinsic.isInteger(minOperators) || minOperators < 1)) throw E("path/bad-input", who + ": opts.ctPolicy.minOperators must be a positive integer");
  return intrinsic.freeze(intrinsic.assign(intrinsic.create(null), { minScts: minScts, minOperators: minOperators }));
}

/** @internal The trusted CT logs, copied from one read of the caller's `byLogId` map. The gate reads
 * the logs after every signature on the path is verified, and a verifier or revocation checker the
 * caller supplied runs before that and can add, remove or change a log on the list the caller still
 * holds. The copy carries the map only, which is all the SCT verification reads.
 * @guard-via guard.bytes.snapshotDeep */
function _snapshotCtLogList(list, who) {
  var byLogId = (list !== null && typeof list === "object") ? list.byLogId : undefined;
  if (byLogId === null || typeof byLogId !== "object") throw E("path/bad-input", who + ": opts.ctLogList must be a pki.ct.parseLogList result");
  var copied = guard.bytes.snapshotDeep(byLogId, E, "path/bad-input", who + ": opts.ctLogList.byLogId");
  var map = intrinsic.create(null);
  var ids = intrinsic.getOwnPropertyNames(copied);
  for (var i = 0; i < ids.length; i++) map[ids[i]] = copied[ids[i]];
  return intrinsic.freeze(intrinsic.assign(intrinsic.create(null), { byLogId: intrinsic.freeze(map) }));
}

var OID_SCT_LIST = oid.byName("signedCertificateTimestampList");
async function ctGateCheck(leaf, certs, anchor, ctLogList, ctPolicy, n, at) {
  var exts = leaf.extensions || [], sctExt = null;
  for (var i = 0; i < exts.length; i++) {
    if (exts[i] && (exts[i].oid === OID_SCT_LIST || exts[i].name === "signedCertificateTimestampList")) { sctExt = exts[i]; break; }
  }
  if (sctExt == null) return guard.verdict.of({ name: "ct", ok: false, code: "path/ct-required" });
  var issuer = n >= 2 ? certs[n - 2] : { subjectPublicKeyInfo: { bytes: anchor.publicKey } };
  var entry, list;
  try {
    entry = ct.x509CertEntry(leaf, issuer);
    list = ct.parseSctList(sctExt.value);
  } catch (e) {
    return guard.verdict.of({ name: "ct", ok: false, code: pathCode(e, "path/ct-required") });
  }
  var verdict;
  try {
    verdict = await ct.verifySctList(entry, list, ctLogList,
      { minScts: ctPolicy.minScts, minOperators: ctPolicy.minOperators, certNotAfter: leaf.validity.notAfter, at: at });
  } catch (e) {
    if (e && e.isPkiError) throw E("path/bad-input", "validate: the CT policy or log-list is invalid (" + (e.code || "ct/bad-input") + "): " + e.message);
    throw e;
  }
  return guard.verdict.of({ name: "ct", ok: verdict.policyOk === true, code: verdict.policyOk ? undefined : "path/ct-policy-not-met" });
}

async function validate(path, opts) {
  return _validateDoor(path, opts, null);
}

/** @internal The `validate` door. `pinned` is null for a call to `pki.path.validate`, which reads the
 * verifier from its own options; `build` passes the verifier its own door read, so every validation a
 * build runs asks the same `verify`. */
async function _validateDoor(path, opts, pinned) {
  var checked = guard.identifier.optionsObject(opts, E, "path/bad-input", "validate: opts");
  guard.identifier.assertKnownKeys(checked, _VALIDATE_OPTS, E, "path/bad-input",
    "pki.path.validate has an unknown option (the anchor option is `trustAnchors`, a single anchor or an array). The unknown option was: ");
  /** @internal One validation, named by an object nothing outside this module can reach. A
   * revocation checker that budgets fetches is called once per certificate and again per anchor
   * attempt, so without a name for the run it cannot tell "the next certificate on this path" from
   * "a new validation", and the totals it documents become per-certificate totals. The checker
   * holds its state against this object; the object is unreachable once the validation returns, so
   * a checker stays reusable and nothing accumulates between runs. The anchor recursion carries the
   * same one, and a caller has no way to supply one, so two validations never share a budget. */
  /** @internal The options are read once, into a bag the caller does not hold, before anything below
   * reads one. The caller keeps its own object, and reading a trust anchor, a verifier or a revocation
   * checker runs caller code that can write to it; an option checked on that object and read from it
   * again after one of those runs is read from whatever the caller left there. The verifier's `verify`
   * accessor is caller code, so the verifier and the distrust list below are read from this bag.
   * @guard-via guard.identifier.snapshotPresentOptions */
  var settled = guard.identifier.snapshotPresentOptions(checked, _VALIDATE_OPTS);
  return _validateSettled(path, settled, pinned !== null ? pinned : _readVerifier(settled.verifier, "validate"));
}

/** @internal The verifier's `verify` is read ONCE per public call, at the door, and carried through
 * every anchor attempt. A list of trust anchors whose names all match the first certificate's issuer
 * retries the walk per anchor, and `build` calls `validate` once per anchor; a `verify` read per
 * attempt is an accessor that can refuse on the first attempt and accept on the next. It is the
 * function that answers whether each signature in the path verifies, so one reading of it governs the
 * whole call. Returns a frozen `{ verifier, verify }`; both are null when no verifier was supplied. */
function _readVerifier(raw, who) {
  var suppliedVerifier = raw || null;
  var suppliedVerify = suppliedVerifier === null ? null : suppliedVerifier.verify;
  if (suppliedVerifier !== null && typeof suppliedVerify !== "function") {
    throw E("path/bad-input", who + ": opts.verifier must carry a verify(args) function");
  }
  return intrinsic.freeze(intrinsic.assign(intrinsic.create(null), { verifier: suppliedVerifier, verify: suppliedVerify }));
}

/** @internal `validate` after its door: `settled` is a copy of the options this module holds, and
 * `pinned` is the verifier read by `_readVerifier` in the public door that started the call (the
 * `validate` door, or the `build` door for every validation a build runs). `settled.verifier` is not
 * read here. */
async function _validateSettled(path, settled, pinned) {
  var suppliedVerifier = pinned.verifier;
  var suppliedVerify = pinned.verify;
  /** @internal The distrust list is read and copied here, once, and every anchor attempt reads the
   * copy: the attempts run after awaits, and a list re-read from the caller's array there could have
   * been emptied by a revocation checker that ran in between. */
  var distrusted = guard.distrust.keys(settled.distrustedKeys, E, "path/bad-input", "validate: opts.distrustedKeys");
  var scope = intrinsic.freeze(intrinsic.assign(intrinsic.create(null), {
    verifier: suppliedVerifier, verify: suppliedVerify, distrusted: distrusted,
  }));
  return _validate(path, settled, intrinsic.freeze(intrinsic.create(null)), scope);
}

/** @internal The options are the ones the door above checked, and each anchor attempt is handed a
 * copy this module built, so the door runs once per call rather than once per anchor. */
async function _validate(path, opts, run, scope) {
  if (opts.ctPolicy != null && opts.ctLogList == null) throw E("path/bad-input", "validate: opts.ctPolicy requires opts.ctLogList (the trusted CT log-list to verify the certificate's SCTs against)");
  /** @internal The CT log list and policy figures are copied as they are checked, and the gate and
   * every anchor attempt read the copies. */
  var ctPolicyOnce = null, ctLogListOnce = null;
  if (opts.ctLogList != null) {
    ctLogListOnce = _snapshotCtLogList(opts.ctLogList, "validate");
    ctPolicyOnce = _snapshotCtPolicy(opts.ctPolicy, "validate");
  }
  /** @internal RFC 9525 sec. 6.1.1 has the client build its reference identities before it asks,
   * and everything between this call and the comparison is awaited, so the list is read and copied
   * here. A caller that reuses its options object, or whose object is reachable from elsewhere,
   * then cannot change the question after asking it. */
  var identityRefs = null;
  if (opts.identity != null) {
    try { identityRefs = identity.snapshotReferences(opts.identity); }
    catch (e) { throw E("path/bad-input", "validate: opts.identity is not a reference identity this toolkit reads", e); }
  }
  if (!intrinsic.isArray(path)) throw E("path/bad-input", "validate: path must be an array of certificates");
  var maxCerts = guard.limits.cap(opts.maxPathCerts, "validate: opts.maxPathCerts", constants.LIMITS.PATH_MAX_CERTS, { E: E, code: "path/bad-input", min: 1 });
  if (opts.minRsaModulusBits != null) {
    if (typeof opts.minRsaModulusBits !== "number" || !intrinsic.isInteger(opts.minRsaModulusBits)) {
      throw E("path/bad-input", "validate: opts.minRsaModulusBits must be an integer");
    }
    if (opts.minRsaModulusBits < constants.LIMITS.RSA_MIN_MODULUS_BITS) {
      throw E("path/bad-input", "validate: opts.minRsaModulusBits may only raise the " + constants.LIMITS.RSA_MIN_MODULUS_BITS + "-bit minimum, not lower it");
    }
  }
  /** @internal The path's count is read once, capped before any certificate is read, and every anchor
   *  attempt below is handed this copy rather than the caller's array. Each entry is size-checked,
   *  copied and parsed before the next slot is read: a malformed or oversized certificate is refused
   *  before a later entry is copied, a later slot's accessor that overwrites an earlier certificate's
   *  buffer runs after that certificate was copied, and an anchor attempt after an await parses the
   *  bytes this call was given. */
  var pathEntries = _copyParsedCerts(path, function (count) {
    if (count > maxCerts) throw E("path/bad-input", "validate: the certification path has more than " + maxCerts + " certificates, exceeding the maxPathCerts limit (" + maxCerts + ")");
  }, "validate: the certification path", function (ci) { return "validate: path[" + ci + "]"; }, null);
  var pathList = pathEntries.sources;
  /** @internal The certificate list is built through a value this toolkit constructs itself, because
   * its LENGTH is what bounds the validation loop below. A built-in projection builds its result
   * through the constructor it reads off the receiver, and one answering with a shorter object drops
   * certificates from the middle of the path: the loop then never reaches the intermediate that
   * carried a name constraint or a basicConstraints path-length bound, and the shortened path is
   * what gets validated. */
  var certs = pathEntries.certs;
  var n = certs.length;
  if (n < 1) throw E("path/empty-path", "validate: the certification path is empty");
  /** @internal The four switches that turn a requirement on, each read as the boolean it documents
   * and read HERE, before any anchor is normalized. An anchor's own copies of the three policy
   * flags are typed where they are copied, and `_flagSet` compares the caller's value with the
   * anchor's, so typing one side and not the other would accept at the door what the comparison
   * refuses. Normalizing an anchor reads its name, key and algorithm, and those reads run caller
   * code when the anchor carries accessors: the typed values below are what every anchor attempt
   * is handed, so a requirement cannot be turned off between the attempts. */
  var policySwitches = {
    requireRevocation: guard.identifier.booleanOption(opts.requireRevocation, E,
      "path/bad-input", "validate: opts.requireRevocation"),
    initialExplicitPolicy: guard.identifier.booleanOption(opts.initialExplicitPolicy, E,
      "path/bad-input", "validate: opts.initialExplicitPolicy"),
    initialAnyPolicyInhibit: guard.identifier.booleanOption(opts.initialAnyPolicyInhibit, E,
      "path/bad-input", "validate: opts.initialAnyPolicyInhibit"),
    initialPolicyMappingInhibit: guard.identifier.booleanOption(opts.initialPolicyMappingInhibit, E,
      "path/bad-input", "validate: opts.initialPolicyMappingInhibit"),
    /** @internal The copy that passed the check, taken with the switches and for the same reason:
     * the policy processing reads this copy, and every anchor attempt is handed it. */
    userInitialPolicySet: _assertUserInitialPolicySet(opts.userInitialPolicySet, "validate"),
  };
  /** @internal Captured before any anchor is normalized: an anchor field may be an accessor, and
   * that getter runs caller code which could otherwise clear these lists first. */
  var callerPermitted = checkedSubtreeSeeds(opts.initialPermittedSubtrees, "initialPermittedSubtrees");
  var callerExcluded = checkedSubtreeSeeds(opts.initialExcludedSubtrees, "initialExcludedSubtrees");
  /** @internal The clock and the required key purposes are checked and copied here, before any anchor
   * is read, for the same reason: normalizing an anchor runs its accessors, and a Date or a list
   * still held by the caller can be moved or rewritten by that code. Every anchor attempt, and the
   * single-anchor walk below, reads these copies. */
  var timeOnce = guard.time.snapshotValid(opts.time, E, "path/bad-input", "validate: opts.time (the always-on validity-window check date)");
  var purposeOnce = resolvePurposeOpts(opts);
  var rawAnchors = opts.trustAnchors;
  var anchorList = intrinsic.isArray(rawAnchors) ? rawAnchors : [rawAnchors];
  if (rawAnchors == null || anchorList.length === 0) throw E("path/bad-input", "validate: trustAnchors is required (a single anchor or a non-empty array of anchors)");
  /** @internal Read the caller's list once here, whatever its length, so neither branch below reads
   * one of its indices twice. */
  if (intrinsic.isArray(rawAnchors)) anchorList = _ownAnchorEntries(rawAnchors, "validate");
  if (anchorList.length > 1) {
    var anchorEntries = anchorList;
    var preNc = _precaptureAnchorNameConstraints(anchorEntries, "validate");
    var tuples = [];
    for (var ti = 0; ti < anchorEntries.length; ti++) {
      /** @internal Appended by defining the index. A store at an index this list has no own property
       * at consults a setter inherited from the array prototype, and these are the trust anchors each
       * attempt below is run against. */
      guard.list.append(tuples, toAnchor(anchorEntries[ti], "validate"));
      if (preNc[ti] !== undefined) intrinsic.defineProperty(tuples[ti], "nameConstraints", { value: preNc[ti], enumerable: true, configurable: true, writable: true });
    }
    /** @internal Each anchor is a separate attempt and the later ones run after an await, so the
     * caller's own subtree lists are read once here rather than again per attempt. */
    var permRawOnce = opts.initialPermittedSubtrees;
    var exclRawOnce = opts.initialExcludedSubtrees;
    var ekuOnce = purposeOnce.requiredEku === null ? null : intrinsic.freeze(purposeOnce.requiredEku);
    var singleOpts = function (a) {
      var keys = intrinsic.ownKeys(opts);
      var o = intrinsic.create(null);
      for (var ki = 0; ki < keys.length; ki++) { o[keys[ki]] = opts[keys[ki]]; }
      o.trustAnchors = a;
      if (permRawOnce != null) o.initialPermittedSubtrees = callerPermitted;
      if (exclRawOnce != null) o.initialExcludedSubtrees = callerExcluded;
      /** @internal The snapshot taken in this call's prologue, so every anchor attempt asks the
       * question the caller asked. Copying `opts.identity` across would have each attempt read
       * the caller's own list again, after the awaits the earlier attempts spent. */
      if (identityRefs !== null) o.identity = identityRefs;
      /** @internal The four switches as this call typed them, carried into every attempt rather
       * than copied from an options object the caller still holds: the tuples above were built by
       * reading each anchor, which runs the caller's accessors, so a value copied here would be
       * whatever those left behind. */
      o.requireRevocation = policySwitches.requireRevocation;
      o.initialExplicitPolicy = policySwitches.initialExplicitPolicy;
      o.initialAnyPolicyInhibit = policySwitches.initialAnyPolicyInhibit;
      o.initialPolicyMappingInhibit = policySwitches.initialPolicyMappingInhibit;
      if (policySwitches.userInitialPolicySet !== undefined) o.userInitialPolicySet = policySwitches.userInitialPolicySet;
      o.time = timeOnce;
      if (ctPolicyOnce !== null) o.ctPolicy = ctPolicyOnce;
      if (ctLogListOnce !== null) o.ctLogList = ctLogListOnce;
      if (ekuOnce !== null) o.requiredEku = ekuOnce;
      return o;
    };
    var lastMatched = null, anyMatched = false;
    for (var ai = 0; ai < tuples.length; ai++) {
      if (!dnEqual(tuples[ai].name.rdns, certs[0].issuer.rdns)) continue;
      anyMatched = true;
      var oneRes = await _validate(pathList, singleOpts(tuples[ai]), run, scope);
      if (oneRes && oneRes.valid) return oneRes;
      lastMatched = oneRes;
    }
    return anyMatched ? lastMatched : _validate(pathList, singleOpts(tuples[0]), run, scope);
  }
  var anchor = toAnchor(anchorList[0], "validate");
  /** @internal The validation clock, copied from the one read that passed the check. Every validity
   * comparison below reads this copy, and each revocation check is handed a copy of its own, so a
   * checker or a verifier that moves a Date does not move the instant the next certificate is
   * checked at. */
  var atInstant = guard.time.instantOf(timeOnce);
  guard.limits.cap(opts.maxPolicyNodes, "validate: opts.maxPolicyNodes", undefined, { E: E, code: "path/bad-input", min: 1 });
  var anchorNc = _anchorSubtreeSeeds(anchor);
  /** @internal RFC 5937 sec. 3.2 says how an RFC 5914 anchor's own constraints reach this
   * algorithm, and the rule is uniform: the stricter of the anchor's value and the caller's wins.
   * Its name constraints are a SEPARATE generation from the caller's and from the `nameConstraints`
   * overlay, because generations intersect and a replacement would let one loosen the other. */
  var taConstraints = _anchorRfc5914Constraints(anchor);
  var seeds = {
    permittedGenerations: [callerPermitted, anchorNc.permitted, taConstraints.permitted],
    excluded: intrinsic.concatList(intrinsic.concatList(callerExcluded, anchorNc.excluded), taConstraints.excluded),
  };
  var anchorNameConstraintsApplied = anchorNc.permitted.length > 0 || anchorNc.excluded.length > 0 ||
    taConstraints.permitted.length > 0 || taConstraints.excluded.length > 0;
  var requiredEku = purposeOnce.requiredEku;
  var checkPurpose = purposeOnce.checkPurpose;

  var state = initialize(certs, opts, seeds, anchor, taConstraints, policySwitches);
  state._n = n;
  state.requiredEku = requiredEku;
  /** @internal The verifier comes from the per-call scope the door built, never from `opts`: the option
   * bag is rebuilt per anchor attempt and reading it again would ask the caller's object once per
   * attempt (see the note in `validate`). */
  var verifier = scope.verifier;
  var verifierVerify = scope.verify;
  var revocationChecker = opts.revocationChecker || null;
  var softFail = opts.softFail === true;
  var requireRevocation = policySwitches.requireRevocation;
  var failed = false;
  var revocationRan = false, revocationWaived = false, revocationUndetermined = false;
  var prefixAuthentic = true;
  var anchorDistrustApplied = false, anchorPurposeApplied = false;
  var distrusted = scope.distrusted;
  var anchorKeyCompromised = guard.distrust.compromised(anchor.publicKey);
  var anchorKeyDistrusted = guard.distrust.has(distrusted, anchor.publicKey);
  /** @internal The first path index whose issuer chain holds a distrusted key: the anchor's key
   * makes it 0, a certificate's own key makes it that certificate. From there down, no revocation
   * status is asked for. The path fails either way, and a checker that fetches would open a
   * connection on behalf of certificates issued under a key the caller refuses. */
  var distrustedFrom = anchorKeyDistrusted ? 0 : -1;
  if (!checkPurpose && _hasPurposeScopedMetadata(anchor)) {
    throw E("path/bad-input", "validate: the trust anchor carries purpose-scoped metadata (distrustAfter / purposes), which is keyed by key purpose -- supply opts.checkPurpose to say which purpose this validation is for, or the constraint cannot be applied");
  }

  for (var idx = 0; idx < n; idx++) {
    var i = idx + 1;
    var cert = certs[idx];
    var checks = [];

    var sigRes;
    var weak = _weakIssuerKey(state);
    if (weak) {
      sigRes = guard.verdict.of({ ok: false, code: "path/weak-key", error: weak });
    } else if (verifier) {
      var vv;
      try {
        vv = await intrinsic.apply(verifierVerify, verifier, [{
          cert: cert,
          workingPublicKey: state.workingPublicKey,
          workingPublicKeyAlgorithm: state.workingPublicKeyAlgorithm,
          workingPublicKeyParameters: state.workingPublicKeyParameters,
        }]);
      } catch (_e) { vv = false; }
      sigRes = guard.verdict.of({ ok: vv === true });
    } else {
      sigRes = await builtinVerify(state, cert);
    }
    guard.list.append(checks, { name: "signature", ok: sigRes.ok, code: sigRes.ok ? undefined : (sigRes.code || "path/bad-signature") });
    if (!sigRes.ok) failed = true;
    /** @internal What authenticates a certificate is the chain above it, not its own signature:
     * a forged issuer fails its own check and its key still becomes the working key, so everything
     * below verifies against a key nothing vouched for. Once a signature on the path has failed,
     * no certificate under it is authenticated however its own check reads. */
    if (!sigRes.ok) prefixAuthentic = false;

    /** @internal The digest covers the SubjectPublicKeyInfo as the certificate encodes it, not the
     * working key, which carries parameters inherited from the issuer. A cross-signed certificate
     * carries the same encoded key as the certificate it duplicates, so one entry refuses both. */
    if (idx === 0 && anchorKeyCompromised !== null) {
      guard.list.append(checks, { name: "compromisedIssuerKey", ok: false, code: "path/compromised-key" });
      failed = true;
    } else if (idx === 0 && anchorKeyDistrusted) {
      guard.list.append(checks, { name: "distrustedIssuerKey", ok: false, code: "path/distrusted-key" });
      failed = true;
    }
    var inheritedSpki = _inheritedSpki(state, cert);
    var keyCompromised = guard.distrust.compromised(cert.subjectPublicKeyInfo.bytes) || guard.distrust.compromised(inheritedSpki);
    if (keyCompromised !== null) {
      guard.list.append(checks, { name: "compromisedKey", ok: false, code: "path/compromised-key" });
      failed = true;
      if (distrustedFrom === -1) distrustedFrom = idx;
    } else if (guard.distrust.has(distrusted, cert.subjectPublicKeyInfo.bytes) || guard.distrust.has(distrusted, inheritedSpki)) {
      guard.list.append(checks, { name: "distrustedKey", ok: false, code: "path/distrusted-key" });
      failed = true;
      if (distrustedFrom === -1) distrustedFrom = idx;
    }

    if (compositeSig.COMPOSITE_ALGS[cert.subjectPublicKeyInfo.algorithm.oid]) {
      var cku = compositeKeyUsageCheck(cert);
      guard.list.append(checks,{ name: "compositeKeyUsage", ok: cku.ok, code: cku.ok ? undefined : cku.code });
      if (!cku.ok) failed = true;
    }

    if (STATEFUL_HBS_OIDS[cert.subjectPublicKeyInfo.algorithm.oid]) {
      var hku = statefulHbsKeyUsageCheck(cert, _isCaCert(cert));
      guard.list.append(checks, { name: "hbsKeyUsage", ok: hku.ok, code: hku.ok ? undefined : hku.code });
      if (!hku.ok) failed = true;
    }

    if (ML_KEM_OIDS[cert.subjectPublicKeyInfo.algorithm.oid]) {
      var kku = kemKeyUsageCheck(cert);
      guard.list.append(checks,{ name: "kemKeyUsage", ok: kku.ok, code: kku.ok ? undefined : kku.code });
      if (!kku.ok) failed = true;
    }

    var t = atInstant;
    var vOk = true, vCode;
    if (t < guard.time.instantOf(cert.validity.notBefore)) { vOk = false; vCode = "path/not-yet-valid"; }
    else if (t > guard.time.instantOf(cert.validity.notAfter)) { vOk = false; vCode = "path/expired"; }
    guard.list.append(checks,{ name: "validity", ok: vOk, code: vCode });
    if (!vOk) failed = true;

    var chainOk;
    try { chainOk = dnEqual(cert.issuer.rdns, state.workingIssuerName.rdns); }
    catch (_e) { chainOk = false; }
    guard.list.append(checks,{ name: "nameChaining", ok: chainOk === true, code: chainOk === true ? undefined : "path/name-chaining" });
    if (chainOk !== true) failed = true;

    /** @internal In the loop body, so it runs at EVERY issuer-to-subject boundary rather than only at
     * the target: RFC 7633 sec. 4.2.2 constrains each certificate against the one that signed it. The
     * issuer is the previous entry, which is `null` for the first certificate because the anchor's
     * extensions are not part of the path. */
    var tfRes = tlsFeatureChainCheck(idx > 0 ? certs[idx - 1] : null, cert);
    if (tfRes) {
      guard.list.append(checks, { name: "tlsFeatureChain", ok: tfRes.ok, code: tfRes.ok ? undefined : tfRes.code });
      if (!tfRes.ok) failed = true;
    }

    if (!(selfIssued(cert) && i !== n)) {
      var ncRes;
      try { ncRes = checkNameConstraints(state, cert); }
      catch (e) { ncRes = { ok: false, code: pathCode(e, "path/bad-name-constraints") }; }
      guard.list.append(checks,{ name: "nameConstraints", ok: ncRes.ok, code: ncRes.ok ? undefined : ncRes.code });
      if (!ncRes.ok) failed = true;
    }

    /** @internal RFC 5019 sec. 3.2 has the status asked for after the chain signatures are
     * validated, and a certificate no chain has authenticated is a claim: the serial and issuer a
     * responder would answer about are ones nothing has bound to a key. A checker may open a
     * socket, so asking anyway lets an unauthenticated certificate choose a destination and spend
     * the fetch budget. The row says the status was not asked for, which is an undetermined
     * outcome and not a checked one. */
    if (revocationChecker && distrustedFrom !== -1 && idx >= distrustedFrom) {
      guard.list.append(checks, { name: "revocation", ok: false, status: "unknown",
        code: "path/revocation-undetermined",
        reason: "a key at or above this certificate on the path is distrusted, so no revocation status was asked for" });
      revocationUndetermined = true;
      revocationRan = true;
    } else if (revocationChecker && !prefixAuthentic) {
      guard.list.append(checks, { name: "revocation", ok: false, status: "unknown",
        code: "path/revocation-undetermined",
        reason: sigRes.ok
          ? "a signature above this certificate on the path did not verify, so no revocation status was asked for"
          : "the certificate's own signature did not verify, so no revocation status was asked for" });
      revocationUndetermined = true;
      revocationRan = true;
    } else if (revocationChecker) {
      var issuerCert = idx > 0 ? certs[idx - 1] : null;
      var rv, rvError = null;
      try { rv = await revocationChecker.check(cert, { workingIssuerName: state.workingIssuerName, workingPublicKey: state.workingPublicKey, workingPublicKeyAlgorithm: state.workingPublicKeyAlgorithm, issuerCert: issuerCert }, { time: new intrinsic.Date(atInstant), historicalMode: opts.historicalMode === true, run: run, distrustedKeys: distrusted }); }
      catch (e) { rv = { status: "error" }; rvError = e; }
      var rvStatus = (rv && typeof rv.status === "string") ? rv.status : "unknown";
      if (rv && rv.status === "good") { guard.list.append(checks, _revocationRow({ name: "revocation", ok: true, status: "good" }, rv)); }
      else if (rv && rv.status === "revoked") { guard.list.append(checks, _revocationRow({ name: "revocation", ok: false, status: "revoked", code: "path/revoked" }, rv)); failed = true; }
      else if (rvError) {
        guard.list.append(checks,{ name: "revocation", ok: false, status: "error", code: "path/revocation-checker-error", error: rvError });
        revocationUndetermined = true;
        failed = true;
      }
      else if (softFail) {
        guard.list.append(checks, _revocationRow({ name: "revocation", ok: true, status: rvStatus, waived: true }, rv));
        revocationWaived = true;
      } else {
        guard.list.append(checks, _revocationRow({ name: "revocation", ok: false, status: rvStatus, code: "path/revocation-undetermined" }, rv));
        revocationUndetermined = true;
        failed = true;
      }
      revocationRan = true;
    } else if (requireRevocation) {
      guard.list.append(checks,{ name: "revocation", ok: false, code: "path/revocation-undetermined" }); failed = true;
    }

    var polRes = processPolicies(state, cert, i, checks);
    if (state._capHit) { guard.list.append(checks,{ name: "policyTree", ok: false, code: "path/policy-tree-cap" }); failed = true; }
    else if (polRes.fatal) failed = true;

    if (cert.subject.rdns.length === 0) {
      var san = findExt(cert, OID.subjectAltName);
      if (!san || !san.critical) { guard.list.append(checks,{ name: "emptySubject", ok: false, code: "path/empty-subject-no-critical-san" }); failed = true; }
    }

    if (i !== n) {
      /** @internal RFC 5280 sec. 6.1.4 (c) through (f) set the name and key the next certificate is
       * checked against. They run before any check below that can fail the path, so a failure here is
       * reported against this certificate alone and the certificates under it are still checked
       * against their actual issuer. */
      state.workingIssuerName = cert.subject;
      updateWorkingKey(state, cert);
      if (!state._capHit) {
        var prep = prepareNext(state, cert, i, checks);
        if (prep.fatal) failed = true;
      }
    } else {
      if (state.explicitPolicy > 0) state.explicitPolicy--;
      var lpc;
      try { lpc = decodeExt(cert, OID.policyConstraints); }
      catch (_e) { lpc = null; guard.list.append(checks,{ name: "policyConstraints", ok: false, code: "path/bad-policy" }); failed = true; }
      if (requireCriticalExt(lpc, "policyConstraints", checks)) failed = true;
      if (lpc && lpc.value.requireExplicitPolicy === 0) state.explicitPolicy = 0;
      var lpm;
      try { lpm = decodeExt(cert, OID.policyMappings); }
      catch (_e) { lpm = null; guard.list.append(checks,{ name: "policyMappings", ok: false, code: "path/bad-policy" }); failed = true; }
      if (lpm && mapsAnyPolicy(lpm.value)) {
        guard.list.append(checks,{ name: "policyMappings", ok: false, code: "path/bad-policy" }); failed = true;
      }
      var lnc;
      try { lnc = decodeExt(cert, OID.nameConstraints); }
      catch (e) { lnc = null; guard.list.append(checks,{ name: "nameConstraints", ok: false, code: pathCode(e, "path/bad-name-constraints") }); failed = true; }
      if (requireCriticalExt(lnc, "nameConstraints", checks)) failed = true;
      var liap;
      try { liap = decodeExt(cert, OID.inhibitAnyPolicy); }
      catch (e) { liap = null; guard.list.append(checks,{ name: "inhibitAnyPolicy", ok: false, code: pathCode(e, "path/bad-policy") }); failed = true; }
      if (requireCriticalExt(liap, "inhibitAnyPolicy", checks)) failed = true;
      if (requiredEku && ekuPurposeFails(cert, requiredEku, checks)) failed = true;
      var ta = anchor;
      var distrustDate = assertAnchorConstraints(ta, checkPurpose);
      if (distrustDate != null) {
        anchorDistrustApplied = true;
        if (guard.time.instantOf(cert.validity.notBefore) > guard.time.instantOf(distrustDate)) {
          guard.list.append(checks,{ name: "distrustAfter", ok: false, code: "path/distrusted-after" }); failed = true;
        }
      }
      if (checkPurpose && ta.purposes) {
        anchorPurposeApplied = true;
        if (!intrinsic.hasOwn(ta.purposes, checkPurpose) || ta.purposes[checkPurpose] !== true) {
          guard.list.append(checks,{ name: "purposeTrust", ok: false, code: "path/purpose-not-trusted" }); failed = true;
        }
      }
      updateWorkingKey(state, cert);
    }

    var unk = unrecognizedCriticalExtension(cert, i === n);
    if (unk) { guard.list.append(checks,{ name: "criticalExtensions", ok: false, code: "path/unrecognized-critical-extension" }); failed = true; }

    var crit = validateCriticalExtensionStructure(cert);
    if (crit) { guard.list.append(checks,{ name: "criticalExtensionValue", ok: false, code: crit }); failed = true; }

    guard.list.append(state.results, { index: idx, checks: checks });
  }

  var ucps = userConstrainedPolicies(state, n);
  var policyOk = state.explicitPolicy > 0 || ucps.length > 0;
  if (!policyOk) {
    var last = state.results[state.results.length - 1];
    if (!guard.list.anyMatches(last.checks, function (c) { return c.code === "path/policy-required"; })) {
      guard.list.append(last.checks, { name: "policy", ok: false, code: "path/policy-required" });
    }
    failed = true;
  }

  if (ctLogListOnce !== null) {
    var ctCheck = await ctGateCheck(certs[n - 1], certs, anchor, ctLogListOnce, ctPolicyOnce, n, new intrinsic.Date(atInstant));
    var target = null;
    for (var tr = 0; tr < state.results.length; tr++) { if (state.results[tr].index === n - 1) { target = state.results[tr]; break; } }
    if (target) guard.list.append(target.checks, ctCheck);
    if (!ctCheck.ok) failed = true;
  }

  /** @internal RFC 9525 sec. 1.2 has identity matching run in addition to the sec. 6.1 checks
   * rather than in place of any of them, and sec. 1.2 again has it read the leaf alone. So this
   * runs after the per-certificate loop, against `certs[n-1]`, and its row joins that certificate's
   * checks beside the sec. 6.1 rows rather than replacing them. */
  var identityChecked = false;
  if (identityRefs !== null) {
    var idVerdict = identity.match(certs[n - 1], identityRefs);
    var idRow = guard.verdict.of(idVerdict.matched
      ? { name: "identity", ok: true }
      : { name: "identity", ok: false, code: "path/identity-mismatch" });
    var idTarget = null;
    for (var ir = 0; ir < state.results.length; ir++) { if (state.results[ir].index === n - 1) { idTarget = state.results[ir]; break; } }
    if (idTarget) guard.list.append(idTarget.checks, idRow);
    if (!idVerdict.matched) failed = true;
    identityChecked = idVerdict.matched ? idVerdict.matchedReference : false;
  }

  return guard.verdict.of({
    valid: !failed,
    identityChecked: identityChecked,
    distrustedKeysApplied: distrusted !== null && distrusted.length > 0,
    revocationChecked: !revocationRan ? false
      : revocationUndetermined ? "undetermined"
        : revocationWaived ? "waived" : "determined",
    anchorConstraints: {
      checkedPurpose: checkPurpose || null,
      distrustAfterApplied: anchorDistrustApplied,
      purposeTrustApplied: anchorPurposeApplied,
      nameConstraintsApplied: anchorNameConstraintsApplied,
    },
    path: certs,
    results: shieldResults(state.results),
    workingPublicKey: state.workingPublicKey,
    workingPublicKeyAlgorithm: state.workingPublicKeyAlgorithm,
    workingPublicKeyParameters: state.workingPublicKeyParameters,
    validPolicyGraph: graphSnapshot(state.validPolicyGraph),
    userConstrainedPolicySet: ucps,
  });
}

/**
 * @internal A per-certificate result and every check row inside it is a verdict a caller reads `ok`
 * off, and the rows are appended from some thirty places, two of them after the result itself is
 * recorded. The sentinel is applied once over the finished set rather than at each append, so a row
 * a check written later contributes carries it without being told to. `shield` adds the member in
 * place, which keeps the row identity the appends and the identity lookup above rely on.
 */
function shieldResults(results) {
  for (var r = 0; r < results.length; r++) {
    var row = results[r];
    for (var c = 0; c < row.checks.length; c++) guard.verdict.shield(row.checks[c]);
    guard.verdict.shield(row);
  }
  return results;
}

/**
 * @internal RFC 9618 sec. 5.5 rewrites RFC 5280 sec. 6.1.5 step (g) over the graph. The set is read
 * from the nodes whose only parent is the anyPolicy node, at ANY depth rather than at the deepest
 * one, plus the anyPolicy node at depth n. Policy qualifiers are not collected: sec. 5.5 step
 * (g)(4)(ii) lets an application that does not use them skip it, and this returns identifiers.
 */
function userConstrainedPolicies(state, n) {
  if (!state.validPolicyGraph) return [];
  var authority = [];
  /** @internal The walks and membership tests that build this set are captured. This IS the policy
   * answer the caller reads and the one `initialExplicitPolicy` requires to be non-empty, so a walk
   * that adds a policy no node carries reports a chain as valid for it, and one that drops a policy
   * fails a chain that satisfies the stated set. */
  function note(node) {
    if (intrinsic.indexOf(authority, node.validPolicy) === -1) guard.list.append(authority, node.validPolicy);
  }
  /** @internal (g)(2) */
  for (var d = 1; d <= n; d++) {
    intrinsic.forEach(nodesAt(state, d), function (node) {
      if (node.validPolicy === OID.anyPolicy) return;
      if (node.parents.length === 1 && node.parents[0].validPolicy === OID.anyPolicy) note(node);
    });
  }
  /** @internal (g)(3) */
  var anyAtN = nodeAt(state, n, OID.anyPolicy);
  if (anyAtN !== null) note(anyAtN);

  /** @internal (g)(5) and (g)(6) */
  var uips = state.userInitialPolicySet;
  if (contains(uips, OID.anyPolicy)) return authority;
  var out = intrinsic.selectList(authority, function (p) { return contains(uips, p); });
  if (contains(authority, OID.anyPolicy)) {
    intrinsic.forEach(uips, function (p) { if (intrinsic.indexOf(out, p) === -1) guard.list.append(out, p); });
  }
  return out;
}


var OID_IDP = oid.byName("issuingDistributionPoint");
var OID_DELTA_CRL = oid.byName("deltaCRLIndicator");
var OID_AUTHORITY_KEY_ID = oid.byName("authorityKeyIdentifier");
var OID_CRL_NUMBER = oid.byName("cRLNumber");
var OID_FRESHEST_CRL = oid.byName("freshestCRL");

var ALL_REASONS = 0x1FE;

function reasonMaskFromBitString(bs) {
  if (!bs || !bs.bytes) return null;
  try { schema.assertMinimalNamedBits(bs.unusedBits, bs.bytes, function (msg) { throw E("path/bad-idp", msg); }); }
  catch (_e) { return null; }
  var mask = 0;
  for (var bit = 1; bit <= 8; bit++) {
    var byteI = bit >> 3;
    if (byteI >= bs.bytes.length) break;
    if (bs.bytes[byteI] & (0x80 >> (bit & 7))) mask |= (1 << bit);
  }
  return mask;
}

function interimReasonMask(idpMask, dpMask) {
  if (idpMask != null && dpMask != null) return idpMask & dpMask;
  if (idpMask != null) return idpMask;
  if (dpMask != null) return dpMask;
  return ALL_REASONS;
}

/** @internal The structural read is shared with certificate-revocation-list linting through
 * schema-pkix, so the two cannot disagree about what a well-formed IssuingDistributionPoint is.
 * Only the reason-flags MASK is added here, because only path validation compares against it. */
function decodeIdp(ext) {
  var s = pkix.decodeIssuingDistributionPointValue(NS, ext.value, "path/bad-idp");
  var out = {
    hasDistributionPoint: s.hasDistributionPoint, distributionPoint: s.distributionPoint,
    onlyUser: s.onlyUser, onlyCa: s.onlyCa,
    onlySomeReasons: s.onlySomeReasonsPresent ? true : null,
    indirect: s.indirect, onlyAttr: s.onlyAttr, malformed: s.malformed,
    onlySomeReasonsMask: null,
  };
  if (out.malformed) return out;
  if (s.onlySomeReasonsPresent) {
    out.onlySomeReasonsMask = reasonMaskFromBitString(s.onlySomeReasonsValue);
    if (out.onlySomeReasonsMask === null) out.malformed = true;
  }
  return out;
}

function correspondingCertDp(idpDpn, certDPs, issuerRdns) {
  if (!idpDpn || !certDPs) return null;
  for (var i = 0; i < certDPs.length; i++) {
    var dp = certDPs[i];
    if (!dp.distributionPoint) continue;
    if (dp.cRLIssuer && !crlIssuerNamesIssuer(dp.cRLIssuer, issuerRdns)) continue;
    if (guard.name.dpnCorresponds(idpDpn, dp.distributionPoint, E, "path/bad-idp", "a CRL distribution point")) return dp;
  }
  return null;
}

function crlIssuerNamesIssuer(cRLIssuer, issuerRdns) {
  for (var i = 0; i < cRLIssuer.names.length; i++) {
    var n = cRLIssuer.names[i];
    if (n.tagNumber !== 4 || !n.value || !n.value.rdns) continue;
    try { if (dnEqual(n.value.rdns, issuerRdns)) return true; }
    catch (_e) { return false; }
  }
  return false;
}

function crlExtValue(theCrl, wantOid) {
  for (var i = 0; i < theCrl.crlExtensions.length; i++) {
    if (theCrl.crlExtensions[i].oid === wantOid) return theCrl.crlExtensions[i].value;
  }
  return null;
}

function crlNumberWithinBound(n) {
  if (typeof n !== "bigint" || n < 0n) return false;
  try { return asn1.decode(asn1.build.integer(n)).content.length <= 20; }
  catch (_e) { return false; }
}

function classifyCrls(parsed) {
  var completes = [], deltas = [];
  for (var i = 0; i < parsed.length; i++) {
    var theCrl = parsed[i];
    var deltaRaw = crlExtValue(theCrl, OID_DELTA_CRL);
    var deltaCritical = false;
    for (var dz = 0; dz < theCrl.crlExtensions.length; dz++) {
      if (theCrl.crlExtensions[dz].oid === OID_DELTA_CRL) { deltaCritical = theCrl.crlExtensions[dz].critical === true; break; }
    }
    var num = crlExtValue(theCrl, OID_CRL_NUMBER);
    var rec = {
      crl: theCrl,
      crlNumber: crlNumberWithinBound(num) ? num : null,
      idpRaw: crlExtValue(theCrl, OID_IDP),
      akiRaw: crlExtValue(theCrl, OID_AUTHORITY_KEY_ID),
      baseCrlNumber: null,
      mergeable: false,
    };
    if (deltaRaw === null) { guard.list.append(completes, rec); continue; }
    try {
      var n = asn1.read.integer(asn1.decode(deltaRaw));
      if (crlNumberWithinBound(n) && deltaCritical) { rec.baseCrlNumber = n; rec.mergeable = true; }
    } catch (_e) {
    }
    guard.list.append(deltas, rec);
  }
  return { completes: completes, deltas: deltas };
}

function deltaMergesWith(delta, complete) {
  if (!delta.mergeable) return false;
  if (complete.crlNumber === null || delta.crlNumber === null) return false;
  if (!dnEqualUsable(delta.crl.issuer.rdns, complete.crl.issuer.rdns)) return false;
  if (!sameRawExt(delta.idpRaw, complete.idpRaw)) return false;
  if (!sameRawExt(delta.akiRaw, complete.akiRaw)) return false;
  if (!(complete.crlNumber >= delta.baseCrlNumber)) return false;
  if (!(complete.crlNumber < delta.crlNumber)) return false;
  return true;
}
function dnEqualUsable(a, b) {
  try { return dnEqual(a, b); }
  catch (_e) { return false; }
}

function sameRawExt(a, b) {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  return a.equals(b);
}

function selectDelta(candidates) {
  var best = null;
  for (var i = 0; i < candidates.length; i++) {
    var c = candidates[i];
    if (best === null) { best = c; continue; }
    var t = guard.time.instantOf(c.crl.thisUpdate), bt = guard.time.instantOf(best.crl.thisUpdate);
    if (t > bt) { best = c; continue; }
    if (t === bt && c.crlNumber !== null && best.crlNumber !== null && c.crlNumber > best.crlNumber) best = c;
  }
  return best;
}

/**
 * @primitive  pki.path.crlChecker
 * @signature  pki.path.crlChecker(crls, opts?) -> RevocationChecker
 * @since      0.1.16
 * @status     stable
 * @spec       RFC 5280
 * @related    pki.path.validate, pki.schema.crl.parse
 *
 * Build a CRL-backed `RevocationChecker` for `pki.path.validate`'s
 * `revocationChecker` option from a set of CRLs (DER/PEM or already-parsed).
 * For each certificate it locates a CRL issued by the certificate's issuer,
 * verifies the CRL signature over its `tbsBytes`, honors the issuing
 * distribution point scope and reason coverage, checks currency
 * (`thisUpdate`/`nextUpdate`), and reports `{ status: "good"|"revoked"|
 * "unknown" }`. A partitioned/sharded CRL (a critical IDP naming a
 * distribution point) establishes "good" when it corresponds to one of the
 * certificate's own cRLDistributionPoints: at least one identically-encoded
 * name in common (RFC 5280 sec. 6.3.3). Reason-sharded CRLs ACCUMULATE: each
 * corresponding CRL contributes its interim reason mask (sec. 6.3.3(d)) and the
 * certificate is "good" once the shards together cover all eight revocation
 * reasons, so a CA that partitions by reason code is served. A DELTA CRL is
 * merged onto a complete CRL it may be combined with (sec. 5.2.4 / 6.3.3(c)):
 * the delta is searched first, the complete CRL only if the delta left the
 * status unrevoked, and `removeFromCRL` then releases the certificate. A
 * base+delta pair reports a real verdict where the base alone could not. A
 * delta that merges with nothing is still consulted for revocation and still
 * blocks "good": merging may turn undetermined into good or revoked, never a
 * revoked into a good. A non-corresponding shard is consulted for revocation
 * only. An out-of-scope, stale, unauthorized, or unverifiable CRL yields
 * `unknown`, which the validator fails closed unless `softFail` is set.
 *
 * A `revoked` verdict carries `reasonCode` (the CRLReason integer, 0 for
 * `unspecified`), a `reason` naming it, and `revocationTime` from the entry's
 * revocationDate.
 *
 * `check(cert, issuer, ctx)` reads `ctx.time` as the instant CRL currency is checked at. A
 * `ctx.time` that is not a valid Date, or an omitted `ctx`, is refused with `path/bad-input`.
 *
 * @opts
 *   useDeltas  boolean  merge delta CRLs onto their base (RFC 5280 sec. 6.3.1(b)). Default `true`;
 *              a value other than `true`, `false`, `null` or an absent option is refused
 *              `path/bad-input`.
 *                       Default true. When false a delta is never merged; it is
 *                       still consulted for revocation.
 *
 * @example
 *   var checker = pki.path.crlChecker([]);   // no CRLs -> every cert is "unknown"
 *   typeof checker.check;                     // "function"
 */
function crlChecker(crls, opts) {
  /** @internal A LIST, held to being one before it is mapped. An omitted list is "nothing to check" and
   *  stays accepted; anything else that is not an array fell through to `.map`, where an ArrayBuffer or a
   *  plain object raised a bare TypeError naming an internal expression and a single CRL Buffer mapped
   *  over its BYTES and reported the first byte as a malformed CRL. Passing one CRL where a list belongs
   *  is the natural slip, and it is the one that read furthest before failing. */
  if (crls !== undefined && crls !== null && !intrinsic.isArray(crls)) {
    throw E("path/bad-input", "crlChecker: crls must be an array of CRLs");
  }
  /** @internal Mapped with the protocol-free verb: `map` builds its result through a constructor read
   * off the receiver and a species read off that, and a caller's array is where that constructor comes
   * from. A result that reads as empty is a checker with no CRLs, which answers "nothing revoked".
   * Each CRL is parsed before the next slot is read, and the parse copies the bytes it is given, so a
   * later slot's accessor that overwrites an earlier CRL's buffer runs after that CRL was copied. */
  var parsed = guard.list.copyMap(crls || [], function (c, ci) {
    return guard.parsed.acceptDerived(c, "crl", crl.parse, E, "path/bad-input", "crlChecker: crls[" + ci + "]");
  }, undefined, E, "path/bad-input", "crlChecker: crls");
  /** @internal The sec. 6.3.1(b) merge, read as the boolean it documents: the comparison this
   * replaces answered for a value of any other type by merging deltas the caller turned off. */
  var useDeltas = guard.identifier.booleanOptionDefaultOn(opts && opts.useDeltas, E,
    "path/bad-input", "crlChecker: opts.useDeltas");
  return {
    check: async function (cert, issuer, ctx) {
      /** @internal A copy of the instant that passed: every currency comparison below runs after an
       * await, and the caller's Date can be moved in between. */
      var time = guard.time.snapshotValid(ctx == null ? undefined : ctx.time, E, "path/bad-input",
        "crlChecker: ctx.time (the instant CRL currency is checked at)");
      var historical = ctx.historicalMode === true;
      /** @internal Every CRL this checker takes is verified under the issuer's key, so a listed
       * issuer key leaves no CRL that can answer. */
      var distrusted = guard.distrust.keys(ctx.distrustedKeys, E, "path/bad-input", "crlChecker: ctx.distrustedKeys");
      var issuerRefusal = guard.distrust.refusal(distrusted, issuer.workingPublicKey, "distrustedKeys");
      if (issuerRefusal !== null) {
        return guard.verdict.of({ status: "unknown", reason: "the issuer's key " + issuerRefusal + ", so no CRL it signs is an answer" });
      }
      var certIsCa = null, certScopeFault = null;
      try {
        var bc = decodeExt(cert, OID.basicConstraints);
        certIsCa = !!(bc && bc.value.cA === true);
      } catch (e) {
        certScopeFault = pathCode(e, "path/bad-extension-value");
      }
      var certDPs = null;
      var certCdpExt = findExt(cert, OID.cRLDistributionPoints);
      if (certCdpExt) {
        try { certDPs = EXT_DECODERS[OID.cRLDistributionPoints](certCdpExt.value); }
        catch (_e) { certDPs = null; }
      }
      var signerAuthorized = true;
      if (issuer && issuer.issuerCert) {
        var iku;
        try { iku = decodeExt(issuer.issuerCert, OID.keyUsage); }
        catch (e) {
          return guard.verdict.of({ status: "unknown", reason: "the CRL issuer's keyUsage extension is unreadable (" + pathCode(e, "path/bad-key-usage") + "), so its authorization to sign CRLs cannot be verified" });
        }
        if (iku && iku.value.cRLSign !== true) signerAuthorized = false;
      }

      var certStatus = null, certTime = null;
      var reasonsMask = 0;
      var releasedByUnmergedDelta = false;
      var sawUnmergedDelta = false;
      var classified = classifyCrls(parsed);
      var consumedDeltas = [];

      async function gateCrl(rec) {
        if (rec._gated) return rec._gate;
        rec._gate = await gateCrlUncached(rec);
        rec._gated = true;
        return rec._gate;
      }
      async function gateCrlUncached(rec) {
        var theCrl = rec.crl;
        var issuerMatches;
        try { issuerMatches = dnEqual(theCrl.issuer.rdns, cert.issuer.rdns); }
        catch (_e) { return null; }
        if (!issuerMatches) return null;
        if (!signerAuthorized) return null;

        var unhandledCritical = false;
        for (var x = 0; x < theCrl.crlExtensions.length; x++) {
          var xe = theCrl.crlExtensions[x];
          if (xe.critical && xe.oid !== OID_IDP && xe.oid !== OID_DELTA_CRL) { unhandledCritical = true; break; }
        }
        for (var ry = 0; ry < theCrl.revokedCertificates.length && !unhandledCritical; ry++) {
          var ees = theCrl.revokedCertificates[ry].crlEntryExtensions || [];
          for (var ex = 0; ex < ees.length; ex++) {
            if (ees[ex].critical && ees[ex].oid !== OID_REASON_CODE) { unhandledCritical = true; break; }
          }
        }
        if (unhandledCritical) return null;

        var noCoverage = false;
        var idpMask = null, dpMask = null, sawIdp = false;
        var idpExtension = null;
        for (var e = 0; e < theCrl.crlExtensions.length; e++) if (theCrl.crlExtensions[e].oid === OID_IDP) idpExtension = theCrl.crlExtensions[e];
        if (idpExtension) {
          sawIdp = true;
          var idp = decodeIdp(idpExtension);
          if (idp.malformed) return null;
          if (idp.indirect) return null;
          if (idp.onlyAttr) return null;
          if (idp.onlyCa && certIsCa !== true) return null;
          if (idp.onlyUser && certIsCa !== false) return null;
          if (idpExtension.critical === true) idpMask = idp.onlySomeReasonsMask;
          else if (idp.onlySomeReasons) noCoverage = true;
          if (idp.hasDistributionPoint) {
            var matchedDp = idpExtension.critical === true
              ? correspondingCertDp(idp.distributionPoint, certDPs, cert.issuer.rdns)
              : null;
            if (!matchedDp) noCoverage = true;
            else if (matchedDp.reasons) {
              dpMask = reasonMaskFromBitString(matchedDp.reasons);
              if (dpMask === null) noCoverage = true;
            }
          }
        }
        if (guard.time.instantOf(theCrl.thisUpdate) > guard.time.instantOf(time)) return null;
        if (!theCrl.nextUpdate ||
          guard.time.instantOf(theCrl.nextUpdate) < guard.time.instantOf(time)) return null;

        var sigOk = await crlVerify.verifyCrlSignature(theCrl, issuer.workingPublicKey);
        if (!sigOk) return null;

        void sawIdp;
        return { interim: noCoverage ? 0 : interimReasonMask(idpMask, dpMask) };
      }

      function scanCrl(theCrl) {
        for (var r = 0; r < theCrl.revokedCertificates.length; r++) {
          var entry = theCrl.revokedCertificates[r];
          if (entry.serialNumberHex !== cert.serialNumberHex) continue;
          // allow:nan-date-comparison-unguarded -- revocationDate is codec-parsed (NaN-rejected); a NaN check time makes this FAIL CLOSED (the skip is not taken -> the entry is treated as revoked), and `time` is validated at the path.validate / crlChecker entry points.
          if (historical && guard.time.isDate(entry.revocationDate) &&
            guard.time.instantOf(entry.revocationDate) > guard.time.instantOf(time)) continue;
          var rc = crlEntryReason(entry);
          return { code: rc === null ? 0 : rc,
            at: guard.time.isDate(entry.revocationDate) ? entry.revocationDate : null };
        }
        return null;
      }

      var certHasFreshest = !!findExt(cert, OID_FRESHEST_CRL);
      function deltaLocatorPresent(completeRec) {
        return certHasFreshest || crlExtValue(completeRec.crl, OID_FRESHEST_CRL) !== null;
      }

      for (var ci = 0; ci < classified.completes.length; ci++) {
        var rec = classified.completes[ci];
        var gate = await gateCrl(rec);
        if (!gate) continue;

        var chosenDelta = null;
        if (useDeltas && deltaLocatorPresent(rec)) {
          var candidates = [];
          for (var di = 0; di < classified.deltas.length; di++) {
            var cand = classified.deltas[di];
            if (!deltaMergesWith(cand, rec)) continue;
            if (!(await gateCrl(cand))) continue;
            cand.accounted = true;
            guard.list.append(candidates, cand);
          }
          chosenDelta = selectDelta(candidates);
        }

        var status;
        if (chosenDelta) {
          guard.list.append(consumedDeltas, chosenDelta);
          status = scanCrl(chosenDelta.crl);
          if (status === null) status = scanCrl(rec.crl);
        } else {
          status = scanCrl(rec.crl);
        }
        if (status !== null && status.code === 8) status = null;

        if (status !== null && certStatus === null) { certStatus = status.code; certTime = status.at; }
        else if (status === null) reasonsMask |= gate.interim;
      }

      for (var dj = 0; dj < classified.deltas.length; dj++) {
        var dRec = classified.deltas[dj];
        if (contains(consumedDeltas, dRec)) continue;
        if (dRec.accounted) continue;
        if (!(await gateCrl(dRec))) continue;
        sawUnmergedDelta = true;
        var dStatus = scanCrl(dRec.crl);
        if (dStatus === null) continue;
        if (dStatus.code === 8) { releasedByUnmergedDelta = true; continue; }
        if (certStatus === null) { certStatus = dStatus.code; certTime = dStatus.at; }
      }

      if (releasedByUnmergedDelta) return guard.verdict.of({ status: "unknown", reason: "a delta CRL released this serial from hold; without merging its base CRL the revocation status is undetermined" });
      if (certStatus !== null) {
        var reasonName = constants.NAMES.CRL_REASON[String(certStatus)] || "unspecified";
        return guard.verdict.of({ status: "revoked", reasonCode: certStatus, reason: "serial listed in a CRL (" + reasonName + ")" },
          certTime === null ? null : { revocationTime: certTime });
      }
      if (sawUnmergedDelta) return guard.verdict.of({ status: "unknown", reason: "a delta CRL cannot be combined with any complete CRL held here, so the revocation picture is incomplete" });
      if ((reasonsMask & ALL_REASONS) === ALL_REASONS) return guard.verdict.of({ status: "good" });
      if (certScopeFault) {
        return guard.verdict.of({ status: "unknown", reason: "no authoritative in-scope CRL covers this certificate; its basicConstraints extension is unreadable (" + certScopeFault + "), so scope-limited CRLs were skipped" });
      }
      if (reasonsMask !== 0) {
        return guard.verdict.of({ status: "unknown", reason: "the CRLs available cover only some revocation reasons for this certificate; no combination covers all of them" });
      }
      return guard.verdict.of({ status: "unknown", reason: "no authoritative in-scope CRL covers this certificate" });
    },
  };
}

var OID_REASON_CODE = oid.byName("reasonCode");
var OID_OCSP_NONCE = oid.byName("ocspNonce");
function crlEntryReason(entry) {
  var exts = entry.crlEntryExtensions || [];
  for (var i = 0; i < exts.length; i++) {
    if (exts[i].oid === OID_REASON_CODE) return exts[i].value;
  }
  return null;
}

function _verifyWithSpki(sigAlg, rawSig, spkiBytes, tbsBytes) {
  var d;
  try {
    d = resolveDescriptor(sigAlg);
    assertKeyMatchesSigAlg(spkiBytes, sigAlg.oid, d);
  } catch (_e) { return _resolve(_Promise, false); }
  if (d.composite) {
    return intrinsic.chain(compositeSig.compositeVerify(spkiBytes, rawSig, tbsBytes, d.composite,
      PathError, "path/unsupported-algorithm", "path/bad-signature"), function (r) { return r.ok === true; });
  }
  /** @internal RFC 9802 sec. 6 names the CertificateList as well as the Certificate, so a revocation list
   * signed with a stateful hash-based key reaches the same engine the certificate path uses. */
  if (d.shbs) return _resolve(_Promise, _shbsVerify(spkiBytes, rawSig, tbsBytes).ok === true);
  /** @internal The same two continuations, for the engine every other verifier in this toolkit is
   * wired to: this is what tells a CRL, a CSR, a CRMF proof and an OCSP response's signature from
   * one that does not verify, and a `true` resolved past the callback is that verdict. */
  var checked = intrinsic.chain(_importVerifyKey(spkiBytes, d), function (key) {
    var sig = rawSig;
    if (d.ecdsa) sig = validator.sig.ecdsaDerToP1363(sig, key.algorithm.namedCurve, PathError, "path/bad-signature");
    return _subtleVerify(subtle, d.verify, key, sig, tbsBytes);
  });
  return intrinsic.chain(checked, function (ok) { return ok === true; }, function () { return false; });
}

crlVerify.setEngine(_verifyWithSpki);

csrVerify.setEngine(_verifyWithSpki);

crmfVerify.setEngine(_verifyWithSpki);

attrcertVerify.setEngine(_verifyWithSpki);

ocspRequestVerify.setEngine(_verifyWithSpki);

/** @internal RFC 9763 sec. 3.1's proof of possession is a signature by the key of a certificate the
 *  request names, so it reaches the same engine the certificate path uses and the same binding of the
 *  advertised algorithm to the key. */
relatedCert.setEngine(_verifyWithSpki);

/** @internal An ITU-T X.509 (2019) clause 9.8 alternative signature is a signature over a certificate
 *  or a CRL by a key in an extension, so it reaches the same engine and the same binding of the
 *  advertised algorithm to the key. */
altSig.setEngine(_verifyWithSpki);

/** @internal RFC 9883 sec. 4 makes certification path validation of the signature certificate a MUST
 *  alongside the signature check, so the possession verb needs the validator as well as the engine and
 *  runs the same `validate` a caller would call rather than holding a second copy of it. */
possession.setEngine({ verifyWithSpki: _verifyWithSpki, validate: validate });


var ocspCore = ocspVerify.makeOcspVerify({
  verifyWithSpki: _verifyWithSpki,
  decodeExt: decodeExt, findExt: findExt,
  unrecognizedCriticalExtension: unrecognizedCriticalExtension,
  validateCriticalExtensionStructure: validateCriticalExtensionStructure,
  compositeKeyUsageCheck: compositeKeyUsageCheck,
  isNullOrAbsentParams: isNullOrAbsentParams, spliceSpkiParameters: spliceSpkiParameters,
  dnEqual: dnEqual,
});

cmpVerify.setEngine({ verifyWithSpki: _verifyWithSpki, build: build, validate: validate });
cmpSession.setEngine({ build: build, validate: validate, toAnchor: toAnchor, coerceCert: coerceCert, verifyWithSpki: _verifyWithSpki });
cmsVerify.setEngine({ build: build, validate: validate, toAnchor: toAnchor,
  resolvePurposeOpts: resolvePurposeOpts, assertAnchorConstraints: assertAnchorConstraints });

/**
 * @primitive  pki.path.ocspChecker
 * @signature  pki.path.ocspChecker(responses) -> RevocationChecker
 * @since      0.1.32
 * @status     stable
 * @spec       RFC 6960
 * @related    pki.path.validate, pki.schema.ocsp.parseResponse, pki.path.crlChecker
 *
 * Build an OCSP-backed `RevocationChecker` for `pki.path.validate`'s
 * `revocationChecker` option from a set of pre-fetched OCSP responses (DER/PEM
 * or already-parsed). For each certificate it locates a SingleResponse whose
 * CertID binds this cert's serial to its issuer (recomputing `issuerNameHash`
 * and `issuerKeyHash` under the CertID's own hashAlgorithm, SHA-1 or SHA-2, so
 * a response using either matches), confirms the responder is authorized (the
 * issuing CA directly, or a valid CA-issued delegate bearing both id-kp-OCSPSigning
 * and id-pkix-ocsp-nocheck), verifies the response signature over
 * `tbsResponseDataBytes`, checks currency
 * (`thisUpdate`/`nextUpdate`), and reports `{ status: "good"|"revoked"|
 * "unknown" }`. A wrong-issuer CertID, an unauthorized responder, a stale,
 * not-yet-valid, nextUpdate-less, non-successful, or unverifiable response
 * yields `unknown`, which the validator fails closed unless `softFail` is set;
 * a `revoked` status surfaces its `revocationReason`. It is transport-free: the
 * caller supplies bytes it collected (an OCSP fetch or a stapled response), so
 * nonce anti-replay is the live client's responsibility and the residual replay
 * defense is the `thisUpdate`/`nextUpdate` currency window.
 *
 * `check(cert, issuer, ctx)` reads `ctx.time` as the instant response currency is checked at. A
 * `ctx.time` that is not a valid Date, or an omitted `ctx`, is refused with `path/bad-input`.
 *
 * @example
 *   var checker = pki.path.ocspChecker([]);   // no responses -> every cert is "unknown"
 *   typeof checker.check;                       // "function"
 */
function ocspChecker(responses) {
  /** @internal A LIST, for the reason at `crlChecker`. */
  if (responses !== undefined && responses !== null && !intrinsic.isArray(responses)) {
    throw E("path/bad-input", "ocspChecker: responses must be an array of OCSP responses");
  }
  /** @internal Mapped with the protocol-free verb, for the reason at `crlChecker`: a result reading as
   * empty is a checker holding no responses, and every certificate it is asked about is "unknown".
   * Each response is parsed, and so copied, before the next slot is read, for the reason at
   * `crlChecker`. */
  var parsed = guard.list.copyMap(responses || [], function (r) { return _ocspFromBytes(r); },
    undefined, E, "path/bad-input", "ocspChecker: responses");
  return {
    check: async function (cert, issuer, ctx) {
      /** @internal A copy of the instant that passed, for the reason at `crlChecker`. */
      var time = guard.time.snapshotValid(ctx == null ? undefined : ctx.time, E, "path/bad-input",
        "ocspChecker: ctx.time (the instant OCSP response currency is checked at)");
      var historical = ctx.historicalMode === true;
      var distrusted = guard.distrust.keys(ctx.distrustedKeys, E, "path/bad-input", "ocspChecker: ctx.distrustedKeys");
      var issuerNameCandidates = [cert.issuer.bytes];
      function addNameCandidate(nm) {
        if (nm && nm.bytes && !guard.list.anyMatches(issuerNameCandidates, function (e) { return e.equals(nm.bytes); })) guard.list.append(issuerNameCandidates, nm.bytes);
      }
      if (issuer.issuerCert) addNameCandidate(issuer.issuerCert.subject);
      addNameCandidate(issuer.workingIssuerName);
      var issuerKeyBits;
      try { issuerKeyBits = ocspVerify.ocspKeyValue(issuer.workingPublicKey); }
      catch (_e) { return guard.verdict.of({ status: "unknown", reason: "the issuer public key could not be read to recompute the OCSP CertID" }); }

      var revokedResult = null;
      var sawGood = false;
      var sawUnknownStatus = false;

      for (var k = 0; k < parsed.length; k++) {
        var v = await ocspCore.evaluateResponse(parsed[k], cert, issuer, issuerKeyBits, issuerNameCandidates, time, historical, distrusted);
        if (v.revoked && !revokedResult) {
          revokedResult = guard.verdict.of({ status: "revoked", revocationReason: v.revoked.revocationReason, revocationTime: v.revoked.revocationTime, reason: v.revoked.reason });
        }
        if (v.sawGood) sawGood = true;
        if (v.sawUnknownStatus) sawUnknownStatus = true;
      }
      if (revokedResult) return revokedResult;
      if (sawGood) return guard.verdict.of({ status: "good" });
      return guard.verdict.of({
        status: "unknown",
        reason: sawUnknownStatus
          ? "the OCSP responder reported certStatus unknown for this certificate"
          : "no authoritative, current, in-scope OCSP response covers this certificate",
      });
    },
  };
}

/**
 * @primitive  pki.path.verifyOcspResponse
 * @signature  pki.path.verifyOcspResponse(response, cert, issuerCert, time, opts?) -> Promise<{ valid, status, responderAuthorized, signatureValid, matched, nonceMatched, thisUpdate, nextUpdate, revocationReason?, revocationTime?, reason }>
 * @since       0.2.22
 * @status      stable
 * @spec        RFC 6960, RFC 9654
 * @related     pki.ocsp.verify, pki.path.ocspChecker
 *
 * Verify a single OCSP response for one certificate
 * against its already-parsed issuer certificate at `time`. This is the lower-level
 * primitive `pki.ocsp.verify` composes after parsing its inputs (most callers want
 * that ergonomic entry, which also handles DER/PEM decoding). It runs exactly the gates the path validator's `ocspChecker`
 * does: it locates the SingleResponse whose CertID binds this cert's serial to
 * its issuer (recomputing `issuerNameHash`/`issuerKeyHash` under the CertID's
 * own hashAlgorithm), confirms the responder is authorized (the issuing CA
 * directly, or a CA-issued delegate bearing both id-kp-OCSPSigning and
 * id-pkix-ocsp-nocheck and passing the full out-of-path certificate gates),
 * verifies the response signature over `tbsResponseDataBytes`, and checks
 * currency (`thisUpdate`/`nextUpdate`). There is no weaker second OCSP verify
 * path. It is fail-closed and never throws on an unauthorized, stale, or
 * unverifiable response: those yield `{ status: "unknown" }` with the granular
 * `responderAuthorized`/`signatureValid`/`matched` flags and a `reason`; a
 * `revoked` status surfaces its `revocationReason`. Setting `opts.historicalMode`
 * treats a revocation whose `revocationTime` is strictly after `time` as not-yet-
 * revoked (`good`): for validating a signature as of a past `time`, before the
 * certificate was later revoked; the responder certificate is still validated at
 * `time` either way. `time` must be a valid `Date`. A malformed response's parse
 * fault surfaces as the parser's typed `ocsp/*` / `asn1/*` error.
 *
 * `opts.distrustedKeys` lists SHA-256 SubjectPublicKeyInfo digests (see `pki.trust.spkiDigest`). A
 * response signed by a listed key, whether the issuing CA's or a delegated responder's, has no
 * authorized responder and is `"unknown"` with `responderAuthorized: false`. `pki.path.ocspChecker`
 * and `pki.path.fetchingChecker` apply the list `pki.path.validate` was given.
 *
 * `opts.requestNonce` is the nonce bytes the request carried. Given one, the response must echo it
 * (RFC 9654 sec. 2.1, RFC 6960 sec. 4.4.1), compared in constant time, and `nonceMatched` reports
 * the outcome: `true`, `false`, or `null` when no nonce was sent. An unechoed nonce takes a `good`
 * to `unknown`, because a response that does not carry it answers an earlier question; a `revoked`
 * keeps its status and carries `nonceMatched: false`, a stale revocation being no safer to accept.
 * This is where the rule is applied, so every caller reaching this gate gets it.
 *
 * The response is its DER bytes, a PEM string, or an unmodified
 * `pki.schema.ocsp.parseResponse` result. A REBUILT parsed response is refused. A
 * signature check has three parts (the signature, the algorithm that verifies it,
 * and the bytes it covers) and on a parsed object all three are separate properties:
 * a genuine CA signature over a certificate that CA issued, relabeled, verifies as a
 * ResponseData signature for a response that never existed. The parser marks what it
 * returns, so those three are known to have been derived together from one byte
 * string; `Object.assign`, spread and a JSON round-trip all drop the mark, which is
 * exactly how such an object is assembled.
 *
 * @example
 *   var ca = await pki.key.generate("Ed25519");
 *   var caKey = await pki.key.export(ca.privateKey);
 *   var caDer = await pki.x509.sign({ subject: "Example CA", subjectPublicKey: await pki.key.export(ca.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } },
 *     { key: caKey });
 *   var leaf = await pki.key.generate("Ed25519");
 *   var leafDer = await pki.x509.sign({ subject: "leaf.example", subjectPublicKey: await pki.key.export(leaf.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") },
 *     { cert: caDer, key: caKey });
 *   var der = await pki.ocsp.sign(
 *     { responderID: "byName", responses: [{ cert: leafDer, issuer: caDer, status: "good" }] },
 *     { cert: caDer, key: caKey });
 *   var cert = pki.schema.x509.parse(leafDer), issuerCert = pki.schema.x509.parse(caDer);
 *   var v = await pki.path.verifyOcspResponse(der, cert, issuerCert, new Date());
 *   v.status;   // "good" | "revoked" | "unknown"
 */
var _VERIFY_OCSP_OPTS = intrinsic.assign(intrinsic.create(null), { distrustedKeys: 1, historicalMode: 1, requestNonce: 1 });

async function verifyOcspResponse(response, cert, issuerCert, time, opts) {
  var parsedResponse, subject, issuer, checkedOpts;
  try {
    /** @internal The options go through the same door every other verb's do. Without it a
     * misspelled `requestNonce` leaves the nonce unasked and the response is accepted against
     * bytes nobody compared, and an accessor supplies one value to the check and another to the
     * comparison. This verb is the acceptance gate, so both end at a response reported good. */
    checkedOpts = guard.identifier.optionsObject(opts, E, "path/bad-input", "verifyOcspResponse: opts");
    guard.identifier.assertKnownKeys(checkedOpts, _VERIFY_OCSP_OPTS, E, "path/bad-input",
      "pki.path.verifyOcspResponse has an unknown option (the request nonce to bind against is `requestNonce`). The unknown option was: ");
    var distrusted = guard.distrust.keys(checkedOpts.distrustedKeys, E, "path/bad-input", "verifyOcspResponse: opts.distrustedKeys");
    parsedResponse = _ocspFromBytes(response);
    subject = coerceCert(cert, "the certificate");
    issuer = coerceCert(issuerCert, "the issuer certificate");
  } catch (e) { return _reject(_Promise, e); }
  var v = await _verifyOcspParsed(parsedResponse, subject, issuer, time,
    { historicalMode: checkedOpts.historicalMode, requestNonce: checkedOpts.requestNonce, distrustedKeys: distrusted });
  var out = guard.verdict.of(v);
  return guard.verdict.of(out, { valid: out.status === "good" });
}

var _OCSP_CLAIM = ["responseStatus", "basicResponse", "tbsResponseDataBytes"];
function _ocspFromBytes(response) {
  return guard.parsed.fromTrustedSource(response, "ocspResponse", _OCSP_CLAIM, function (bytes) {
    if (!guard.bytes.isByteSource(bytes) && typeof bytes !== "string") {
      throw E("path/bad-input", "verifyOcspResponse: the response must be an OCSP response DER BufferSource, a PEM string, or a pki.schema.ocsp.parseResponse result");
    }
    return ocsp.parseResponse(bytes);
  }, E, "path/bad-input",
  "verifyOcspResponse: the response must be its DER bytes, a PEM string, or an unmodified pki.schema.ocsp.parseResponse result: the signature, the algorithm that verifies it and the bytes it covers are separate properties of a parsed object, so a REBUILT response (Object.assign, spread, a JSON round-trip) could have the three describe different responses and is refused");
}

function _verifyOcspParsed(parsedResponse, cert, issuerCert, time, opts) {
  opts = opts || intrinsic.create(null);
  /** @internal The captured finite test rather than a live `isNaN`: a valid Date's instant is always
   * finite and an invalid one's is not, so the two answer the same question, and the instant is read
   * ONCE into the value the test decides on. */
  var timeInstant = guard.time.isDate(time) ? guard.time.instantOf(time) : NaN;
  if (!intrinsic.numberIsFinite(timeInstant)) {
    return _reject(_Promise, E("path/bad-input", "verifyOcspResponse: time must be a valid Date (the currency + responder-validity check date)"));
  }
  /** @internal The continuations below compare currency after awaits, so they read a copy of the
   * instant that passed rather than the caller's Date, which can be moved in between. */
  time = new intrinsic.Date(timeInstant);
  /** @internal Snapshotted in the synchronous prologue: the bytes compared are the bytes the caller
   * passed, not what its BufferSource holds once the verify has awaited. A value that is not bytes
   * at all is not a refusal, because a caller that asked for a nonce and supplied something that
   * cannot be one has still asked: `wantNonce` stays set with nothing to compare, so the response
   * cannot echo it and the verdict fails closed rather than passing the check by skipping it. */
  var wantNonce = opts.requestNonce != null;
  var nonce = (wantNonce && guard.bytes.isByteSource(opts.requestNonce))
    ? guard.bytes.snapshotSource(opts.requestNonce, PathError, "path/bad-input", "opts.requestNonce")
    : null;
  /** @internal A verdict decided before the response is read is still a verdict, and the field
   * that says what became of the nonce is on every one of them: absent is not the same answer as
   * "no nonce was sent", which is what `null` says. */
  function unbound(reason) {
    return _withNonceRule(guard.verdict.of({ status: "unknown", responderAuthorized: false, signatureValid: false, matched: false, thisUpdate: null, nextUpdate: null, reason: reason }), parsedResponse, wantNonce, nonce);
  }
  var boundName;
  try { boundName = dnEqual(cert.issuer.rdns, issuerCert.subject.rdns); }
  catch (e) { return _reject(_Promise, e); }
  if (!boundName) {
    return _resolve(_Promise, unbound("the supplied issuer certificate's subject does not match the target certificate's issuer"));
  }
  /** @internal Both continuations are taken from the capture, for the reason the verifier's own are:
   * the first reads the signature verdict that binds this certificate to the supplied issuer, and
   * the second reads the revocation status the response carries. A settled value in place of either
   * reports a status for a certificate whose issuer was never confirmed. */
  return intrinsic.chain(builtinVerify({ workingPublicKey: issuerCert.subjectPublicKeyInfo.bytes }, cert), function (sig) {
    if (!sig.ok) return unbound("the target certificate's signature does not verify under the supplied issuer certificate's key");
    var issuerCtx = { workingPublicKey: issuerCert.subjectPublicKeyInfo.bytes, workingIssuerName: issuerCert.subject, issuerCert: issuerCert };
    var issuerNameCandidates = [cert.issuer.bytes];
    function add(nm) { if (nm && nm.bytes && !guard.list.anyMatches(issuerNameCandidates, function (e) { return e.equals(nm.bytes); })) guard.list.append(issuerNameCandidates, nm.bytes); }
    add(issuerCert.subject);
    var issuerKeyBits;
    try { issuerKeyBits = ocspVerify.ocspKeyValue(issuerCert.subjectPublicKeyInfo.bytes); }
    catch (_e) { return unbound("the issuer public key could not be read to recompute the OCSP CertID"); }
    return intrinsic.chain(ocspCore.evaluateResponse(parsedResponse, cert, issuerCtx, issuerKeyBits,
      issuerNameCandidates, time, opts.historicalMode === true, opts.distrustedKeys || null), function (v) {
      if (v.revoked) return _withNonceRule(guard.verdict.of({ status: "revoked", responderAuthorized: true, signatureValid: true, matched: true, thisUpdate: v.thisUpdate, nextUpdate: v.nextUpdate, revocationReason: v.revoked.revocationReason, revocationTime: v.revoked.revocationTime, reason: v.revoked.reason }), parsedResponse, wantNonce, nonce);
      if (v.sawGood) return _withNonceRule(guard.verdict.of({ status: "good", responderAuthorized: true, signatureValid: true, matched: true, thisUpdate: v.thisUpdate, nextUpdate: v.nextUpdate, reason: "good" }), parsedResponse, wantNonce, nonce);
      return _withNonceRule(guard.verdict.of({ status: "unknown", responderAuthorized: v.responderAuthorized === true, signatureValid: v.signatureValid === true, matched: v.matched === true, thisUpdate: v.thisUpdate, nextUpdate: v.nextUpdate, reason: v.reason }), parsedResponse, wantNonce, nonce);
    });
  });
}

/** @internal RFC 9654 sec. 2.1 with RFC 6960 sec. 4.4.1: a client that sent a nonce is asking this
 * responder this question now, and a response that does not echo it answers some earlier question.
 * The rule lives here because this is the acceptance gate every OCSP consumer reaches, and a copy
 * above it would leave a consumer that does not go through that copy with no check at all.
 *
 * An unechoed nonce takes a `good` to undetermined and leaves a `revoked` standing: a response
 * saying the certificate is revoked is not made safe by being stale, so the verdict keeps its
 * status and reports `nonceMatched: false` beside it. The comparison is constant-time. */
function _withNonceRule(verdict, parsedResponse, wantNonce, requestNonce) {
  if (!wantNonce) return guard.verdict.of(verdict, { nonceMatched: null });
  var respNonce = _responseNonce(parsedResponse);
  var matched = requestNonce !== null && respNonce != null &&
    guard.crypto.constantTimeEqual(respNonce, requestNonce);
  var out = guard.verdict.of(verdict, { nonceMatched: matched });
  if (matched || out.status !== "good") return out;
  return guard.verdict.of(out, { status: "unknown",
    reason: "the OCSP response nonce does not echo the request nonce (RFC 9654 sec. 2.1)" });
}

function _responseNonce(parsedResponse) {
  var br = parsedResponse && parsedResponse.basicResponse;
  var exts = (br && br.responseExtensions) || [];
  for (var i = 0; i < exts.length; i++) if (exts[i].oid === OID_OCSP_NONCE) return exts[i].nonce || null;
  return null;
}


function softDecode(cert, extOid) {
  try { return decodeExt(cert, extOid); }
  catch (_e) { return null; }
}

function nameMatchSoft(rdnsA, rdnsB) {
  try { return dnEqual(rdnsA, rdnsB); }
  catch (_e) { return false; }
}

function coerceCert(input, label) {
  return guard.parsed.acceptDerived(input, "certificate", x509.parse, E, "path/bad-input",
    label || "a certificate");
}

/** @internal A caller's certificate list, walked once under its count cap. Each entry given as bytes
 *  is refused above the parser input cap before it is copied, and each entry is parsed before the
 *  next slot is read. `sources` holds the copies, or the caller's string or parsed value, and
 *  `certs` the parsed certificates, both built by this toolkit. `parseFault`, when a string, is the
 *  message a parse refusal is reported under. */
function _copyParsedCerts(list, onCount, listLabel, entryLabel, parseFault) {
  var pairs = guard.list.copyMap(list, function (c, ci) {
    var where = entryLabel(ci);
    var src = guard.bytes.isByteSource(c) ? guard.bytes.snapshotParserInput(c, E, "path/bad-input", where) : c;
    var cert;
    if (parseFault === null) cert = coerceCert(src, where);
    else {
      try { cert = coerceCert(src, where); }
      catch (e) { throw E("path/bad-input", parseFault, e); }
    }
    return [src, cert];
  }, onCount, E, "path/bad-input", listLabel);
  return {
    sources: intrinsic.mapList(pairs, function (p) { return p[0]; }),
    certs: intrinsic.mapList(pairs, function (p) { return p[1]; }),
  };
}

function _hasPurposeScopedMetadata(ta) {
  if (!ta || typeof ta !== "object") return false;
  return guard.list.anyMatches(["distrustAfter", "purposes"], function (k) {
    var m = ta[k];
    return !!m && typeof m === "object" && intrinsic.getOwnPropertyNames(m).length > 0;
  });
}

function assertAnchorConstraints(ta, checkPurpose) {
  if (!checkPurpose || !ta) return null;
  var da = ta.distrustAfter;
  var d = (da && intrinsic.hasOwn(da, checkPurpose)) ? da[checkPurpose] : null;
  if (d == null) return null;
  return guard.time.assertValid(d, E, "path/bad-input", "trustAnchor.distrustAfter." + checkPurpose);
}

function resolvePurposeOpts(opts) {
  var requiredEku = null;
  var ekuGiven = opts.requiredEku;
  // allow:caller-option-presence-tested-against-undefined -- absence means no EKU is required, so a null must be refused rather than drop the restriction
  if (ekuGiven !== undefined) {
    var ekuList = intrinsic.isArray(ekuGiven)
      ? guard.list.snapshot(ekuGiven, E, "path/bad-input", "validate: opts.requiredEku") : null;
    if (ekuList === null || ekuList.length === 0) {
      throw E("path/bad-input", "validate: opts.requiredEku must be a non-empty array of key-purpose OID names or dotted OID strings");
    }
    requiredEku = intrinsic.mapList(ekuList, function (p) {
      if (typeof p !== "string" || p.length === 0) throw E("path/bad-input", "validate: opts.requiredEku entries must be non-empty strings");
      if (_startsWithDigit(p)) return guard.identifier.assertCanonicalOid(p, E, "path/bad-input", "validate: opts.requiredEku entry " + JSON.stringify(p));
      var dotted = oid.byName(p);
      if (typeof dotted !== "string") throw E("path/bad-input", "validate: opts.requiredEku entry " + guard.text.showValue(p) + " is not a registered OID name");
      return dotted;
    });
  }
  var checkPurpose = null;
  // allow:caller-option-presence-tested-against-undefined -- absence means no purpose is checked, so a null must be refused rather than drop the check
  if (opts.checkPurpose !== undefined) {
    if (typeof opts.checkPurpose !== "string" || opts.checkPurpose.length === 0) {
      throw E("path/bad-input", "validate: opts.checkPurpose must be a key-purpose OID name or dotted OID string");
    }
    if (_startsWithDigit(opts.checkPurpose)) {
      var cpDotted = guard.identifier.assertCanonicalOid(opts.checkPurpose, E, "path/bad-input", "validate: opts.checkPurpose");
      checkPurpose = oid.name(cpDotted) || cpDotted;
    } else {
      if (typeof oid.byName(opts.checkPurpose) !== "string") throw E("path/bad-input", "validate: opts.checkPurpose " + guard.text.showValue(opts.checkPurpose) + " is not a registered OID name");
      checkPurpose = opts.checkPurpose;
    }
  }
  return { requiredEku: requiredEku, checkPurpose: checkPurpose };
}

function _snapshotConstraintMap(m, E, code, who) {
  var out = intrinsic.create(null);
  var proto = intrinsic.getPrototypeOf(m);
  if (proto !== null && proto !== intrinsic.ObjectProto) throw E(code, who + ": a trustAnchor constraint map must be a plain object (its own entries only), not one with a custom or cross-realm prototype");
  var keys = intrinsic.getOwnPropertyNames(m);
  if (intrinsic.ownKeys(m).length !== keys.length) throw E(code, who + ": a trustAnchor constraint map must not have symbol-keyed entries");
  for (var i = 0; i < keys.length; i++) {
    if (keys[i] === "__proto__") throw E(code, who + ": a trustAnchor constraint map must not have an own __proto__ entry");
    var d = intrinsic.getOwnPropertyDescriptor(m, keys[i]);
    if (!d || !intrinsic.hasOwn(d, "value")) throw E(code, who + ": a trustAnchor constraint-map entry must be a data property, not an accessor");
    var v = d.value;
    if (intrinsic.types.isDate(v)) v = new intrinsic.Date(guard.time.instantOf(v));
    intrinsic.defineProperty(out, keys[i], { value: v, enumerable: true, configurable: true, writable: true });
  }
  return out;
}

function _normalizeConstraintField(v, E, code, who) {
  if (v === null || v === undefined) return v;
  if (typeof v !== "object" || intrinsic.isBuffer(v)) throw E(code, who + ": a trustAnchor constraint map must be a plain object");
  return _snapshotConstraintMap(v, E, code, who);
}

function _captureConstraintMap(entry, key, E, code, who) {
  var d = intrinsic.getOwnPropertyDescriptor(entry, key);
  if (d === undefined) {
    if (key in entry) throw E(code, who + ": a trustAnchor " + key + " must be an own data property, not inherited");
    return undefined;
  }
  if (!intrinsic.hasOwn(d, "value")) throw E(code, who + ": a trustAnchor " + key + " must be a data property, not an accessor");
  if (intrinsic.types.isProxy(d.value)) throw E(code, who + ": a trustAnchor " + key + " map must not be a Proxy");
  return d.value;
}

function _captureOwnData(entry, key) {
  var d = intrinsic.getOwnPropertyDescriptor(entry, key);
  return (d && intrinsic.hasOwn(d, "value")) ? d.value : undefined;
}

/**
 * @internal Copy the anchor's subtree lists getter-free, so a caller mutating the entry afterwards
 * cannot widen the namespace the validation already resolved.
 */
/**
 * @internal Read a directoryName base's `rdns` once, from its own data property. Reading it twice,
 * to test its shape and then to copy it, lets an accessor answer differently each time and hand the
 * validation an empty DN, which matches every name.
 */
var _ATV_KEYS = ["type", "value", "name"];
/**
 * @internal Build the directoryName's own copy from property descriptors alone, so no caller code
 * runs while the namespace is read: a getter, own or inherited, could clear another part of the
 * namespace before it is captured. A directoryName is a relative-name sequence of attribute lists
 * and nothing deeper, so exactly those levels are walked and a self-referencing array is refused
 * rather than followed.
 */
function _capturedRdns(base, who) {
  return guard.name.capturedRdns(base, E, "path/bad-input", who + ": a trustAnchor nameConstraints directoryName base");
}
var _NC_SUBTREE_KEYS = ["tag", "base"];
var _NC_LIST_KEYS = ["permitted", "excluded"];
function _copyAnchorSubtreeList(list, key, who) {
  if (list === undefined || list === null) return undefined;
  if (!intrinsic.isArray(list) || intrinsic.types.isProxy(list)) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " must be a plain array of { tag, base } subtree entries");
  var copied = [];
  var len = guard.list.countCapped(list, "_copyAnchorSubtreeList", E, "path/bad-input", who + ": a trustAnchor nameConstraints." + key);
  for (var i = 0; i < len; i++) {
    var entryD = intrinsic.getOwnPropertyDescriptor(list, i);
    if (entryD === undefined) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " must not be a sparse array; index " + i + " is a hole");
    if (!intrinsic.hasOwn(entryD, "value")) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " entry " + i + " must be a data property, not an accessor");
    var st = entryD.value;
    if (st === null || typeof st !== "object" || intrinsic.types.isProxy(st)) {
      throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " entry must be a plain { tag, base } object");
    }
    var out = {};
    for (var k = 0; k < _NC_SUBTREE_KEYS.length; k++) {
      var field = _NC_SUBTREE_KEYS[k];
      var fd = intrinsic.getOwnPropertyDescriptor(st, field);
      if (fd === undefined) continue;
      if (!intrinsic.hasOwn(fd, "value")) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " " + field + " must be a data property, not an accessor");
      var fv = fd.value;
      if (field === "base" && fv !== null && typeof fv === "object") {
        var rdnsOwn = _capturedRdns(fv, who);
        if (rdnsOwn !== undefined) {
          var dnBase = {};
          intrinsic.defineProperty(dnBase, "rdns", { value: rdnsOwn, enumerable: true, configurable: true, writable: true });
          fv = dnBase;
        } else if (guard.bytes.isByteSource(fv)) {
          fv = guard.bytes.snapshotSource(fv, PathError, "path/bad-input", who + ": a trustAnchor nameConstraints iPAddress subtree base");
        }
      }
      intrinsic.defineProperty(out, field, { value: fv, enumerable: true, configurable: true, writable: true });
    }
    guard.list.append(copied, out);
  }
  return copied;
}
/**
 * @internal Anchors are normalized one at a time, and each may expose fields through getters that
 * run caller code. Capture every anchor's namespace first, so an earlier anchor's getter cannot
 * clear a later anchor's restriction before that anchor is reached.
 */
/**
 * @internal Read a caller's anchor list once, from its own indices, into a fresh array. The list is
 * walked twice, to capture namespaces and then to normalize, and an accessor index could answer
 * differently each time.
 */
function _ownAnchorEntries(list, who) {
  if (intrinsic.types.isProxy(list)) throw E("path/bad-input", who + ": trustAnchors must be a plain array, not a Proxy");
  var out = [];
  var n = guard.list.countCapped(list, "_ownAnchorEntries", E, "path/bad-input", who + ": opts.trustAnchors");
  for (var i = 0; i < n; i++) {
    var d = intrinsic.getOwnPropertyDescriptor(list, i);
    if (d === undefined) throw E("path/bad-input", who + ": trustAnchors index " + i + " is a hole or is inherited; every entry must be its own");
    if (!intrinsic.hasOwn(d, "value")) throw E("path/bad-input", who + ": trustAnchors entry " + i + " must be a data property, not an accessor");
    guard.list.append(out, d.value);
  }
  return out;
}
function _precaptureAnchorNameConstraints(list, who) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    var entry = list[i];
    var captured;
    if (entry && typeof entry === "object" && !intrinsic.isBuffer(entry) && !guard.parsed.isRecorded(entry) && !intrinsic.types.isProxy(entry)) {
      var raw = _captureConstraintMap(entry, "nameConstraints", E, "path/bad-input", who);
      captured = raw == null ? undefined : _copyAnchorNameConstraints(raw, who);
    }
    guard.list.append(out, captured);
  }
  return out;
}
var _TA_CONSTRAINT_KEYS = intrinsic.assign(intrinsic.create(null), {
  nameConstraints: 1, policySet: 1, policyFlags: 1, pathLenConstraint: 1 });
var _TA_FLAG_KEYS = intrinsic.assign(intrinsic.create(null), {
  inhibitPolicyMapping: 1, requireExplicitPolicy: 1, inhibitAnyPolicy: 1 });
/**
 * @internal An RFC 5914 anchor's own constraints, snapshotted the way every other anchor field is:
 * read once from its own data property, copied, and never read again. A caller object that answered
 * one value to the check and another to the enforcement would otherwise decide the namespace and
 * the policy set a path is held to.
 */
function _copyAnchorRfc5914Constraints(c, who) {
  var label = who + ": a trustAnchor constraints";
  if (c === null || typeof c !== "object" || intrinsic.isArray(c)) {
    throw E("path/bad-input", label + " must be a { nameConstraints, policySet, policyFlags, pathLenConstraint } object");
  }
  guard.identifier.assertPlainRecord(c, E, "path/bad-input", label);
  guard.identifier.assertKnownKeys(c, _TA_CONSTRAINT_KEYS, E, "path/bad-input",
    label + " names nameConstraints, policySet, policyFlags and pathLenConstraint. The unknown key was: ");
  var out = {};
  var ncD = intrinsic.getOwnPropertyDescriptor(c, "nameConstraints");
  if (ncD !== undefined) {
    if (!intrinsic.hasOwn(ncD, "value")) throw E("path/bad-input", label + ".nameConstraints must be a data property, not an accessor");
    intrinsic.defineProperty(out, "nameConstraints", { value: _copyAnchorNameConstraints(ncD.value, who + ": a trustAnchor constraints"), enumerable: true, configurable: true, writable: true });
  }
  var psD = intrinsic.getOwnPropertyDescriptor(c, "policySet");
  if (psD !== undefined) {
    if (!intrinsic.hasOwn(psD, "value")) throw E("path/bad-input", label + ".policySet must be a data property, not an accessor");
    var ps = psD.value;
    if (!intrinsic.isArray(ps) || intrinsic.types.isProxy(ps)) throw E("path/bad-input", label + ".policySet must be a plain array of policy identifiers");
    var psOut = [];
    var psCount = guard.list.countCapped(ps, "policySet", E, "path/bad-input", label + ".policySet");
    for (var i = 0; i < psCount; i++) {
      var pd = intrinsic.getOwnPropertyDescriptor(ps, i);
      if (pd === undefined || !intrinsic.hasOwn(pd, "value")) throw E("path/bad-input", label + ".policySet entry " + i + " must be a data property, not a hole or an accessor");
      if (typeof pd.value !== "string" || pd.value.length === 0) throw E("path/bad-input", label + ".policySet entries must be dotted-decimal policy identifiers");
      guard.list.append(psOut, guard.identifier.assertCanonicalOid(pd.value, E, "path/bad-input", label + ".policySet entry " + pd.value));
    }
    intrinsic.defineProperty(out, "policySet", { value: psOut, enumerable: true, configurable: true, writable: true });
  }
  var pfD = intrinsic.getOwnPropertyDescriptor(c, "policyFlags");
  if (pfD !== undefined) {
    if (!intrinsic.hasOwn(pfD, "value")) throw E("path/bad-input", label + ".policyFlags must be a data property, not an accessor");
    var pf = pfD.value;
    if (pf === null || typeof pf !== "object" || intrinsic.isArray(pf)) throw E("path/bad-input", label + ".policyFlags must be an object of boolean flags");
    guard.identifier.assertPlainRecord(pf, E, "path/bad-input", label + ".policyFlags");
    guard.identifier.assertKnownKeys(pf, _TA_FLAG_KEYS, E, "path/bad-input", label + ".policyFlags names the three RFC 5914 flags. The unknown key was: ");
    var fOut = {};
    intrinsic.forEach(intrinsic.keys(_TA_FLAG_KEYS), function (k) {
      var fd = intrinsic.getOwnPropertyDescriptor(pf, k);
      if (fd === undefined) return;
      if (!intrinsic.hasOwn(fd, "value")) throw E("path/bad-input", label + ".policyFlags." + k + " must be a data property, not an accessor");
      if (typeof fd.value !== "boolean") throw E("path/bad-input", label + ".policyFlags." + k + " must be a boolean");
      intrinsic.defineProperty(fOut, k, { value: fd.value, enumerable: true, configurable: true, writable: true });
    });
    intrinsic.defineProperty(out, "policyFlags", { value: fOut, enumerable: true, configurable: true, writable: true });
  }
  var plD = intrinsic.getOwnPropertyDescriptor(c, "pathLenConstraint");
  if (plD !== undefined) {
    if (!intrinsic.hasOwn(plD, "value")) throw E("path/bad-input", label + ".pathLenConstraint must be a data property, not an accessor");
    if (!intrinsic.isInteger(plD.value) || plD.value < 0) throw E("path/bad-input", label + ".pathLenConstraint must be a non-negative integer");
    intrinsic.defineProperty(out, "pathLenConstraint", { value: plD.value, enumerable: true, configurable: true, writable: true });
  }
  return out;
}

function _copyAnchorNameConstraints(nc, who) {
  if (nc === null || typeof nc !== "object" || intrinsic.isArray(nc)) {
    throw E("path/bad-input", who + ": a trustAnchor nameConstraints must be a { permitted, excluded } object of { tag, base } subtree entries");
  }
  guard.identifier.assertPlainRecord(nc, E, "path/bad-input", who + ": a trustAnchor nameConstraints");
  guard.identifier.assertKnownKeys(nc, { permitted: 1, excluded: 1 }, E, "path/bad-input",
    who + ": a trustAnchor nameConstraints names its subtree lists `permitted` and `excluded`. The unknown key was: ");
  var out = {};
  for (var i = 0; i < _NC_LIST_KEYS.length; i++) {
    var key = _NC_LIST_KEYS[i];
    var d = intrinsic.getOwnPropertyDescriptor(nc, key);
    if (d === undefined) {
      if (key in nc) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " must be an own data property, not inherited");
      continue;
    }
    if (!intrinsic.hasOwn(d, "value")) throw E("path/bad-input", who + ": a trustAnchor nameConstraints." + key + " must be a data property, not an accessor");
    var copiedList = _copyAnchorSubtreeList(d.value, key, who);
    if (copiedList === undefined) continue;
    /** @internal Validated while the anchor is normalized, so a malformed subtree is refused
     * wherever the anchor sits in the list rather than only once that anchor is reached. */
    var checkedList = checkedSubtreeSeeds(copiedList, "trustAnchors[].nameConstraints." + key);
    intrinsic.defineProperty(out, key, { value: checkedList, enumerable: true, configurable: true, writable: true });
  }
  /** @internal An anchor carrying the option but naming no subtree restricts nothing, and reads to
   * whoever built it as a namespace that has been applied. */
  if ((out.permitted === undefined || out.permitted.length === 0) &&
      (out.excluded === undefined || out.excluded.length === 0)) {
    throw E("path/bad-input", who + ": a trustAnchor nameConstraints must name at least one permitted or excluded subtree");
  }
  return out;
}

function _copyAtv(atv) {
  var out = {};
  var t = atv.type;
  if (t !== undefined) intrinsic.defineProperty(out, "type", { value: t, enumerable: true, configurable: true, writable: true });
  var v = atv.value;
  if (v !== undefined) intrinsic.defineProperty(out, "value", { value: v, enumerable: true, configurable: true, writable: true });
  var nm = atv.name;
  if (nm !== undefined) intrinsic.defineProperty(out, "name", { value: nm, enumerable: true, configurable: true, writable: true });
  return out;
}

/** @internal Each count is read ONCE and each element is read once. `isArray` is satisfied by a
 * Proxy over an array, so a `length` trap answers afresh on every read: the length the result was
 * sized to and the length the walk ran to could differ, and an element read three times for a type
 * test, a copy and a fallback could be three different values, which is a copy of something the test
 * never saw. This is the door a caller's own distinguished name comes through. */
function _copyRdnsDeep(rdns) {
  if (!intrinsic.isArray(rdns)) return rdns;
  var out = [];
  var n = guard.list.countCapped(rdns, "name rdns", E, "path/bad-input", "a trust anchor's name rdns");
  out.length = n;
  for (var i = 0; i < n; i++) {
    if (!intrinsic.hasOwn(rdns, i)) continue;
    var rdn = rdns[i], val;
    if (intrinsic.isArray(rdn)) {
      var rdnOut = [];
      var m = guard.list.countCapped(rdn, "a name rdn", E, "path/bad-input", "a trust anchor's name rdn");
      rdnOut.length = m;
      for (var j = 0; j < m; j++) {
        if (!intrinsic.hasOwn(rdn, j)) continue;
        var raw = rdn[j];
        var atv = (raw !== null && typeof raw === "object") ? _copyAtv(raw) : raw;
        intrinsic.defineProperty(rdnOut, j, { value: atv, enumerable: true, configurable: true, writable: true });
      }
      val = rdnOut;
    } else { val = rdn; }
    intrinsic.defineProperty(out, i, { value: val, enumerable: true, configurable: true, writable: true });
  }
  return out;
}

function toAnchor(entry, verb) {
  var who = verb || "build";
  var isTuple = false, alg = null, pubRaw, nameRaw = null, pk = null, purposesSnap, distrustSnap;
  var subjectDerRaw, labelRaw, mozRaw, ncSnap, taSnap;
  if (intrinsic.types.isProxy(entry)) {
    throw E("path/bad-input", who + ": a trustAnchor must not be a Proxy");
  }
  if (entry !== null && typeof entry === "object") {
    var proto = intrinsic.getPrototypeOf(entry);
    while (proto !== null) {
      if (intrinsic.types.isProxy(proto)) throw E("path/bad-input", who + ": a trustAnchor must not inherit from a Proxy");
      proto = intrinsic.getPrototypeOf(proto);
    }
  }
  try {
    if (entry && typeof entry === "object" && !Buffer.isBuffer(entry) && !guard.parsed.isRecorded(entry)) {
      var pRaw = _captureConstraintMap(entry, "purposes", E, "path/bad-input", who);
      purposesSnap = _normalizeConstraintField(pRaw, E, "path/bad-input", who);
      var dRaw = _captureConstraintMap(entry, "distrustAfter", E, "path/bad-input", who);
      distrustSnap = _normalizeConstraintField(dRaw, E, "path/bad-input", who);
      var ncRaw = _captureConstraintMap(entry, "nameConstraints", E, "path/bad-input", who);
      ncSnap = ncRaw == null ? undefined : _copyAnchorNameConstraints(ncRaw, who);
      var taRaw = _captureConstraintMap(entry, "constraints", E, "path/bad-input", who);
      taSnap = taRaw == null ? undefined : _copyAnchorRfc5914Constraints(taRaw, who);
      subjectDerRaw = _captureOwnData(entry, "subjectDer");
      labelRaw = _captureOwnData(entry, "label");
      mozRaw = _captureOwnData(entry, "mozillaCaPolicy");
      pubRaw = entry.publicKey;
      if (guard.bytes.isByteSource(pubRaw)) {
        pk = guard.bytes.snapshotSource(pubRaw, PathError, "path/bad-input", who + ": trustAnchor publicKey");
      }
      nameRaw = entry.name;
      alg = entry.algorithm;
      isTuple = !!(nameRaw && pubRaw && alg);
    }
  } catch (e) {
    throw E("path/bad-input", who + ": a trustAnchor accessor threw", e);
  }
  if (isTuple) {
    var algStr;
    try {
      if (typeof alg === "string") {
        algStr = alg;
      } else if (alg !== null && typeof alg === "object") {
        if (intrinsic.types.isProxy(alg)) throw E("path/bad-input", who + ": a trustAnchor algorithm must not be a Proxy");
        var algOidD = intrinsic.getOwnPropertyDescriptor(alg, "oid");
        if (algOidD && !intrinsic.hasOwn(algOidD, "value")) throw E("path/bad-input", who + ": a trustAnchor algorithm.oid must be a data property, not an accessor");
        var algOid = algOidD ? algOidD.value : undefined;
        algStr = typeof algOid === "string" ? algOid : null;
      } else {
        algStr = null;
      }
    } catch (e) { throw E("path/bad-input", who + ": a trustAnchor algorithm.oid accessor threw", e); }
    var nameOut = {};
    try {
      var nsrc = (nameRaw !== null && typeof nameRaw === "object") ? nameRaw : null;
      if (nsrc !== null && intrinsic.types.isProxy(nsrc)) throw E("path/bad-input", who + ": a trustAnchor name must not be a Proxy");
      var rdnsD = nsrc ? intrinsic.getOwnPropertyDescriptor(nsrc, "rdns") : undefined;
      if (rdnsD && !intrinsic.hasOwn(rdnsD, "value")) throw E("path/bad-input", who + ": a trustAnchor name.rdns must be a data property, not an accessor");
      var rdnsVal = rdnsD ? rdnsD.value : undefined;
      if (rdnsVal !== undefined) {
        intrinsic.defineProperty(nameOut, "rdns", { value: _copyRdnsDeep(rdnsVal), enumerable: true, configurable: true, writable: true });
      }
      var bytesD = nsrc ? intrinsic.getOwnPropertyDescriptor(nsrc, "bytes") : undefined;
      if (bytesD && !intrinsic.hasOwn(bytesD, "value")) throw E("path/bad-input", who + ": a trustAnchor name.bytes must be a data property, not an accessor");
      var nBytes = bytesD ? bytesD.value : undefined;
      if (nBytes !== undefined) {
        intrinsic.defineProperty(nameOut, "bytes", { value: nBytes, enumerable: true, configurable: true, writable: true });
      }
      var dnD = nsrc ? intrinsic.getOwnPropertyDescriptor(nsrc, "dn") : undefined;
      if (dnD && !intrinsic.hasOwn(dnD, "value")) throw E("path/bad-input", who + ": a trustAnchor name.dn must be a data property, not an accessor");
      var nDn = dnD ? dnD.value : undefined;
      if (typeof nDn === "string") {
        intrinsic.defineProperty(nameOut, "dn", { value: nDn, enumerable: true, configurable: true, writable: true });
      }
    } catch (e) { throw E("path/bad-input", who + ": trustAnchor name could not be materialized", e); }
    var nameHasRdns = intrinsic.hasOwn(nameOut, "rdns") && intrinsic.isArray(nameOut.rdns);
    if (!nameHasRdns || !Buffer.isBuffer(pk) || algStr === null) {
      throw E("path/bad-input", who + ": a trustAnchor tuple must be { name: { rdns: [...] }, publicKey: Buffer, algorithm: an OID string or a SubjectPublicKeyInfo algorithm carrying an oid }");
    }
    guard.identifier.assertCanonicalOid(algStr, E, "path/bad-input", who + ": trustAnchor algorithm " + algStr);
    var spkiAlg;
    try { spkiAlg = schema.walk(ANCHOR_SPKI_SCHEMA, asn1.decode(pk), NS).result.algorithm; }
    catch (e) { throw E("path/bad-input", who + ": trustAnchor publicKey is not a valid SubjectPublicKeyInfo", e); }
    if (spkiAlg.oid !== algStr) {
      throw E("path/bad-input", who + ": trustAnchor algorithm " + algStr + " does not match its publicKey key algorithm " + spkiAlg.oid);
    }
    var flat = {};
    intrinsic.defineProperty(flat, "name", { value: nameOut, enumerable: true, configurable: true, writable: true });
    if (purposesSnap !== undefined) intrinsic.defineProperty(flat, "purposes", { value: purposesSnap, enumerable: true, configurable: true, writable: true });
    if (distrustSnap !== undefined) intrinsic.defineProperty(flat, "distrustAfter", { value: distrustSnap, enumerable: true, configurable: true, writable: true });
    if (ncSnap !== undefined) intrinsic.defineProperty(flat, "nameConstraints", { value: ncSnap, enumerable: true, configurable: true, writable: true });
    if (taSnap !== undefined) intrinsic.defineProperty(flat, "constraints", { value: taSnap, enumerable: true, configurable: true, writable: true });
    if (subjectDerRaw !== undefined) intrinsic.defineProperty(flat, "subjectDer", { value: subjectDerRaw, enumerable: true, configurable: true, writable: true });
    if (labelRaw !== undefined) intrinsic.defineProperty(flat, "label", { value: labelRaw, enumerable: true, configurable: true, writable: true });
    if (mozRaw !== undefined) intrinsic.defineProperty(flat, "mozillaCaPolicy", { value: mozRaw, enumerable: true, configurable: true, writable: true });
    intrinsic.defineProperty(flat, "publicKey", { value: pk, enumerable: true, configurable: true, writable: true });
    intrinsic.defineProperty(flat, "algorithm", { value: spkiAlg.oid, enumerable: true, configurable: true, writable: true });
    intrinsic.defineProperty(flat, "parameters", { value: spkiAlg.parameters, enumerable: true, configurable: true, writable: true });
    return flat;
  }
  if (entry && typeof entry === "object" && (("purposes" in entry) || ("distrustAfter" in entry) || ("nameConstraints" in entry))) {
    throw E("path/bad-input", who + ": a trustAnchor certificate must not carry purposes / distrustAfter / nameConstraints -- put anchor constraints on a { name, publicKey, algorithm, purposes, distrustAfter, nameConstraints } tuple (or a pki.trust anchor), not on a parsed certificate");
  }
  var cert;
  try { cert = coerceCert(entry); }
  catch (e) { throw E("path/bad-input", who + ": a trustAnchor entry must be a { name, publicKey, algorithm } tuple or a certificate", e); }
  var spki = cert.subjectPublicKeyInfo;
  var out = { name: cert.subject, publicKey: spki.bytes, algorithm: spki.algorithm.oid, parameters: spki.algorithm.parameters, subjectDer: cert.subject.bytes };
  /** @internal The certificate's own basic constraints are associated with the anchor, so its
   * pathLenConstraint bounds the path below it (RFC 5937 sec. 3.2). Defined rather than assigned,
   * for the reason every other anchor field is. */
  var certPathLen = pkix.anchorPathLenFromExtensions(cert.extensions, NS, who + ": the trustAnchor certificate");
  if (certPathLen !== null) {
    var c = intrinsic.create(null);
    c.pathLenConstraint = certPathLen;
    guard.verdict.set(out, "constraints", c);
  }
  return out;
}

/**
 * @primitive  pki.path.anchorFromCert
 * @signature  pki.path.anchorFromCert(cert) -> { name, publicKey, algorithm, parameters, subjectDer }
 * @status     stable
 * @spec       RFC 5280 sec. 6.1.1
 *
 * Turn a parsed certificate into the trust-anchor tuple `pki.path.validate` and `pki.path.build` consume
 * as `opts.trustAnchors` (a single anchor or an array), so a root can be pinned directly instead of
 * hand-building `{ name, publicKey, algorithm }`. The subject becomes the anchor name and its
 * SubjectPublicKeyInfo the anchor key and algorithm. A value that is neither a parsed certificate nor a
 * ready anchor tuple is refused with `path/bad-input`. `validate` and `build` already normalize a
 * certificate passed directly; this exposes the same conversion for a caller that wants the tuple.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var rootDer = await pki.x509.sign({ subject: "Root CA", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date(0), notAfter: new Date("2999-01-01") }, { key: pair.privateKey });
 *   var anchor = pki.path.anchorFromCert(pki.schema.x509.parse(rootDer));
 *   // anchor is { name, publicKey, algorithm, ... } -- pass it as opts.trustAnchors to pki.path.validate
 */
function anchorFromCert(cert) { return toAnchor(cert, "anchorFromCert"); }

function identityKey(cert) {
  var san = findExt(cert, OID.subjectAltName);
  return cert.subject.bytes.toString("hex") + "|" + (san ? san.value.toString("hex") : "") + "|" +
    cert.subjectPublicKeyInfo.bytes.toString("hex");
}

function certDerKey(cert) {
  return cert.tbsBytes.toString("base64") + "|" + (cert.signatureValue && cert.signatureValue.bytes ? cert.signatureValue.bytes.toString("base64") : "");
}

function childAkiKeyId(cert) {
  var d = softDecode(cert, OID.authorityKeyIdentifier);
  return (d && d.value && d.value.keyIdentifier) ? d.value.keyIdentifier : null;
}

function _candBaseScore(cand, time) {
  var score = 0;
  var bc = softDecode(cand, OID.basicConstraints);
  if (bc && bc.value && bc.value.cA === true) score += 10;
  var ku = softDecode(cand, OID.keyUsage);
  if (ku && ku.value && ku.value.keyCertSign === true) score += 10;
  var v = cand.validity;
  // allow:nan-date-comparison-unguarded -- cand.validity dates are codec-parsed (asn1 readTime rejects a NaN instant) and time is guard.time.assertValid'd at entry; the validity term is a fail-safe sort hint regardless.
  if (v && guard.time.isDate(v.notBefore) && guard.time.isDate(v.notAfter) &&
    guard.time.instantOf(v.notBefore) <= guard.time.instantOf(time) &&
    guard.time.instantOf(time) <= guard.time.instantOf(v.notAfter)) score += 5;
  return score;
}

/** @internal A relative name that cannot be compared ends the shared prefix below; the count is a sort hint
 * and every candidate is still tried, so the comparison fault decides nothing. */
function _rdnEqualSoft(a, b) {
  try { return rdnEqual(a, b); }
  catch (_e) { return false; } // allow:swallow-unverified a name the comparison refuses ends the shared prefix
}

/** @internal How many leading relative names two distinguished names share, under the RFC 5280 sec. 7.1
 * comparison. Names in a public-key infrastructure are built as a tree, so in a mesh of cross-certified domains
 * a certificate in the target's own domain shares a prefix with it and one from a foreign domain shares little
 * or none (RFC 4158 sec. 3.5.16, sec. 3.5.19). */
function rdnPrefixLength(a, b) {
  if (!intrinsic.isArray(a) || !intrinsic.isArray(b)) return 0;
  var n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (!_rdnEqualSoft(a[i], b[i])) return i;
  }
  return n;
}

var RDN_PREFIX_WEIGHT = 5;
/** @internal Within the name term, a shared prefix is the weaker signal and stays under an exact match,
 * however many relative names it shares. The terms are summed the way the rest of the RFC 4158 sec. 3.5
 * hints are, so this bounds the name term rather than the whole score. */
var RDN_PREFIX_MAX = 95;
var EXACT_NAME_BONUS = 100;
function _prefixScore(a, b) {
  var s = rdnPrefixLength(a, b) * RDN_PREFIX_WEIGHT;
  return s > RDN_PREFIX_MAX ? RDN_PREFIX_MAX : s;
}

/** @internal RFC 4158 sec. 3.5.7: a certificate whose path length constraint cannot cover the certificates
 * already below it in the path cannot complete that path. The constraint counts the non-self-issued
 * certificates that follow (RFC 5280 sec. 6.1.4(m)), which forward building knows from the chain it holds, so
 * a key-rollover certificate below the candidate spends none of the budget. */
function _forwardPathLenIneligible(cand, chain) {
  /** @internal A forward chain is built by prepending, so the leaf is its last entry and every entry before
   * it is an intermediate the candidate would sit above. */
  var below = 0;
  for (var i = 0; i < chain.length - 1; i++) {
    if (!selfIssued(chain[i])) below += 1;
  }
  if (below === 0) return false;
  var bc = softDecode(cand, OID.basicConstraints);
  var lim = bc && bc.value ? bc.value.pathLenConstraint : undefined;
  if (typeof lim !== "number") return false;
  return lim < below;
}

/** @internal Reverse building holds no such count: it knows what lies between a candidate and the anchor, and
 * the constraint governs what lies between the candidate and the target, which is the part not yet built. Every
 * candidate at one frame would take the same penalty, which orders nothing, so the rule is forward-only here. */

/** @internal RFC 4158 sec. 3.5.19, a candidate whose subject shares more relative names with the target's
 * issuer, orders nothing in this direction: forward building selects a candidate BY its subject matching the
 * current certificate's issuer, so every candidate at one decision point carries that same name. Reverse
 * building selects by issuer instead, and there the rule is the ordering below. */
function scoreCandidate(cand, childAki, anchors, time) {
  var score = _candBaseScore(cand, time);
  if (childAki) {
    var d = softDecode(cand, OID.subjectKeyIdentifier);
    if (d && Buffer.isBuffer(d.value) && d.value.equals(childAki)) score += 1000;
  }
  var best = 0;
  for (var i = 0; i < anchors.length; i++) {
    if (nameMatchSoft(cand.issuer.rdns, anchors[i].name.rdns)) { best = EXACT_NAME_BONUS; break; }
    var p = _prefixScore(cand.issuer.rdns, anchors[i].name.rdns);
    if (p > best) best = p;
  }
  return score + best;
}

function scoreCandidateReverse(cand, parentCert, leafCert, time) {
  var score = _candBaseScore(cand, time);
  if (parentCert) {
    var candAki = childAkiKeyId(cand);
    if (candAki) {
      var d = softDecode(parentCert, OID.subjectKeyIdentifier);
      if (d && intrinsic.isBuffer(d.value) && intrinsic.bufferEquals(d.value, candAki)) score += 1000;
    }
  }
  if (nameMatchSoft(leafCert.issuer.rdns, cand.subject.rdns)) score += EXACT_NAME_BONUS;
  else score += _prefixScore(cand.subject.rdns, leafCert.issuer.rdns);
  return score;
}

function _pickBuildDirection(leafCert, pool, anchors, fetchAia) {
  if (fetchAia) return "forward";
  var fwdFirstHop = 0, revFirstHop = 0;
  for (var i = 0; i < pool.length; i++) {
    if (nameMatchSoft(pool[i].subject.rdns, leafCert.issuer.rdns)) fwdFirstHop += 1;
    for (var a = 0; a < anchors.length; a++) {
      if (nameMatchSoft(pool[i].issuer.rdns, anchors[a].name.rdns)) { revFirstHop += 1; break; }
    }
  }
  return revFirstHop < fwdFirstHop ? "reverse" : "forward";
}

function _policyScore(result, uips) {
  var ucps = result && result.userConstrainedPolicySet;
  if (!ucps) return 0;
  var n = 0;
  for (var i = 0; i < ucps.length; i++) {
    for (var j = 0; j < uips.length; j++) {
      if (ucps[i] === uips[j]) { n += 1; break; }
    }
  }
  return n;
}

function _bestByPolicy(accepted, uips) {
  var best = accepted[0], bestScore = _policyScore(accepted[0].result, uips);
  for (var i = 1; i < accepted.length; i++) {
    var s = _policyScore(accepted[i].result, uips);
    if (s > bestScore) { best = accepted[i]; bestScore = s; }
  }
  /** @internal The candidate carries a verdict in its `result`, so the wrapper carries the sentinel
   * too: whichever of the two a caller awaits, the lookup ends on the object itself. */
  return guard.verdict.shield(best);
}

/** @internal Returns the copy it checked, or `undefined` when the option is absent. Every later use
 *  reads that copy: the caller's array is read once, here, so an own accessor at an index or a Proxy
 *  over an array cannot pass the check with one set and have the policy processing run on another. */
function _assertUserInitialPolicySet(uips, prefix) {
  if (uips === undefined) return undefined;
  var list = intrinsic.isArray(uips)
    ? guard.list.snapshot(uips, E, "path/bad-input", prefix + ": opts.userInitialPolicySet") : null;
  var ok = list !== null && list.length > 0 &&
    guard.list.allMatch(list, function (p) { return typeof p === "string" && p.length > 0; });
  if (!ok) throw E("path/bad-input", prefix + ": opts.userInitialPolicySet must be a non-empty array of policy OID strings");
  for (var i = 0; i < list.length; i++) {
    guard.identifier.assertCanonicalOid(list[i], E, "path/bad-input", prefix + ": opts.userInitialPolicySet entry " + guard.text.showValue(list[i]));
  }
  return list;
}

/** @internal Sorted so the candidate tried FIRST is last in the array, since the caller pushes onto a stack.
 * A candidate whose path length constraint cannot cover the certificates below it sorts under every candidate
 * that can, whatever the heuristics score it, and the score orders within each of the two groups. */
function _pushCandidates(frame, scored, stack, counter, down) {
  intrinsic.sort(scored, function (a, b) {
    if (!a.ineligible !== !b.ineligible) return a.ineligible ? -1 : 1;
    return a.score - b.score;
  });
  var n = 0;
  for (var ci = 0; ci < scored.length; ci++) {
    counter.tick();
    n += 1;
    var cand = scored[ci].cand, candKey = identityKey(cand);
    if (intrinsic.setHas(frame.keys, candKey)) continue;
    var childKeys = new Set(frame.keys);
    intrinsic.setAdd(childKeys, candKey);
    guard.list.append(stack, down
      ? { chain: intrinsic.concatList(frame.chain, [cand]), hop: frame.hop + 1, keys: childKeys, anchor: frame.anchor }
      : { chain: intrinsic.concatList([cand], frame.chain), hop: frame.hop + 1, keys: childKeys });
  }
  return n;
}


function _isBlockedAiaHost(host) {
  if (_charCodeAt(host, 0) === 91 && _charCodeAt(host, host.length - 1) === 93) host = _strSlice(host, 1, -1);
  if (_netIsIP(host) === 0) return false;
  return httpTransport.isBlockedIp(host);
}

function _aiaParseBody(body, contentType, maxCerts) {
  /** @internal The conversion and the fold are captured: together they decide HOW a fetched AIA
   * response body is parsed, and therefore which certificates are taken out of it. */
  var certsFirst = _strIndexOf(_strToLowerCase(intrinsic.String(contentType || "")), "pkcs7") >= 0;
  var order = certsFirst ? ["certs", "cert"] : ["cert", "certs"];
  for (var i = 0; i < order.length; i++) {
    try {
      if (order[i] === "cert") { x509.parse(body); return [Buffer.from(body)]; }
      return cms.parseCertsOnly(body, E, "path", maxCerts).certificates;
    } catch (_e) { }
  }
  throw E("path/aia-bad-body", "an AIA response body is neither a DER certificate nor a certs-only CMS");
}

async function _aiaFetchOne(uri, aia) {
  var res = await guard.async.invoked(aia.transport,
    [{ method: "GET", url: uri, tls: aia.tls, timeout: aia.timeout, maxResponseBytes: aia.maxResponseBytes, blockPrivateAddresses: true }],
    E, "path/bad-input", "opts.transport");
  res = res || intrinsic.create(null);
  if (res.status !== 200) throw E("path/aia-status", "an AIA fetch returned HTTP " + res.status + " (only 200 is a cert source; no redirect following)");
  var body = guard.bytes.isByteSource(res.body)
    ? guard.bytes.source(res.body, PathError, "path/aia-bad-body", "the AIA response body")
    : Buffer.from(res.body == null ? "" : String(res.body), "latin1");
  if (body.length === 0) throw E("path/aia-empty", "an AIA fetch returned an empty body");
  if (body.length > aia.maxResponseBytes) throw E("path/aia-too-large", "an AIA response exceeds the " + aia.maxResponseBytes + "-byte cap");
  var headers = guard.header.lowerCased(res.headers);
  return _aiaParseBody(body, headers["content-type"], aia.maxCertsPerResponse);
}

async function _fetchAiaIssuers(current, aia) {
  var d = softDecode(current, OID.authorityInfoAccess);
  if (!d || !d.value) return [];
  var uris = [];
  var seenThisCert = new Set();
  for (var i = 0; i < d.value.length; i++) {
    var ad = d.value[i];
    if (ad.accessMethod !== OID.caIssuers) continue;
    if (!ad.accessLocation || ad.accessLocation.tag !== 6) continue;
    var u;
    try { u = new _URL(ad.accessLocation.value); }
    catch (_e) { continue; }
    if (_urlProtocol(u) !== "https:") continue;
    /** @internal The host read ONCE and both address tests applied to that one string: the blocklist
     * and the literal-versus-name question have to be answered about the same host. */
    var uHost = _urlHostname(u);
    if (_isBlockedAiaHost(uHost)) continue;
    if (_netIsIP(_stripBrackets(uHost)) === 0 && !aia.transportGuardsAddresses) continue;
    _urlSetHash(u, "");
    var uHref = _urlHref(u);
    if (intrinsic.setHas(aia.fetchedUrls, uHref) || intrinsic.setHas(seenThisCert, uHref)) continue;
    if (seenThisCert.size >= aia.maxPerCert) break;
    intrinsic.setAdd(seenThisCert, uHref);
    guard.list.append(uris, uHref);
  }
  var out = [];
  for (var k = 0; k < uris.length; k++) {
    if (intrinsic.setHas(aia.fetchedUrls, uris[k])) continue;
    if (aia.fetches >= aia.maxFetches) break;
    intrinsic.setAdd(aia.fetchedUrls, uris[k]);
    aia.fetches += 1;
    var certs;
    /** @internal Every failure of a fetch is skipped and the next URL tried, because AIA is a
     * best-effort source of issuers and one unreachable host must not fail a build that another URL
     * can complete. A transport that throws where a rejecting one would only reject is the same
     * failure reported a different way, so the two are treated alike rather than one of them ending
     * the build. */
    try { certs = await _aiaFetchOne(uris[k], aia); }
    catch (_e2) { continue; }
    for (var c = 0; c < certs.length; c++) {
      var parsed;
      try { parsed = coerceCert(certs[c]); }
      catch (_e3) { /* allow:swallow-unverified verified-unreachable: every cert here already passed the IDENTICAL x509.parse in _aiaParseBody (single-DER validates `body`; certs-only validates each via parseCertsOnly), so coerceCert re-parsing the same bytes cannot throw -- the guard stays as defense-in-depth */ continue; }
      guard.list.append(out, parsed);
    }
  }
  return out;
}

/**
 * @primitive  pki.path.build
 * @signature  pki.path.build(leaf, opts) -> Promise<{ valid, path, trustAnchor, result, candidatesConsidered, aiaFetches, depthLimited? }>
 * @since       0.3.7
 * @status      stable
 * @spec        RFC 4158, RFC 5280
 * @related     pki.path.validate, pki.schema.x509.parse, pki.trust.parseCertdata
 *
 * Discover the ordered certification path from a leaf certificate up to a trust anchor, over an
 * untrusted pool of candidate CA certificates, then validate it. `build` is the discovering
 * complement of `validate`: `validate` takes an already-ordered path and a trust anchor and runs
 * the 6.1 state machine; `build` takes a leaf, an unordered pool of candidate issuers, and a
 * trust store, and searches for the ordered leaf->anchor path `validate` accepts.
 *
 * Candidate issuers are matched by RFC 5280 7.1 name chaining, prioritized by the RFC 4158 3.5
 * heuristics (a subjectKeyIdentifier/authorityKeyIdentifier match, an anchor-adjacent issuer,
 * CA + keyCertSign, validity at the check time; each orders the search without excluding a
 * candidate).
 *
 * Where cross-certified domains meet, several candidates chain by name and the order they are
 * tried in decides how much of the mesh is walked. Two more RFC 4158 3.5 orderings apply there.
 * A candidate is ranked by how many leading relative names it shares with the name the search is
 * heading for, its issuer against a trust anchor's name going forward (3.5.16) and its subject
 * against the leaf's issuer going in reverse (3.5.16 and 3.5.19 reverse methods), so a
 * certificate in the target's own domain is tried before one from a cross-certified domain.
 * Forward building also sorts a candidate under every candidate that can complete the path when its
 * `basicConstraints` path length constraint cannot cover the certificates already below it (3.5.7,
 * counting the non-self-issued ones the way 5280 6.1.4(m) does). That one outranks the other hints
 * rather than competing with them, so a key identifier or an anchor-adjacent issuer does not raise
 * a candidate whose constraint the path already exceeds. All of it is ordering alone: no candidate
 * is removed, every assembled path is handed to `validate`, and an unbounded search still reaches
 * every path the pool holds. A bounded one spends its budget on whichever branches it is steered
 * to, so a build that reports `path/build-limit` where an earlier order succeeded wants a larger
 * `maxCandidatesConsidered`, and the same holds for the `maxAiaFetches` allowance.
 *
 * The search runs depth-first with backtracking: the first ordered path that
 * `pki.path.validate` accepts wins. A name or key-identifier match is only an ordering hint;
 * every accept flows through `validate`, so `build` never weakens or duplicates a 6.1 check. The
 * search over the untrusted pool is bounded: a depth cap on chain length, a total-work cap on
 * candidate expansions, and a visited-set keyed on the (subject, subjectAltName, public key)
 * tuple. A cross-certificate cycle or Bridge-CA fan-out therefore terminates deterministically;
 * the search cannot grow without bound.
 *
 * `leaf` is a DER `Buffer`, a PEM string, or an already-parsed `pki.schema.x509` object. Returns
 * `{ valid, path, trustAnchor, result, candidatesConsidered }`, where `path` is the ordered array
 * `validate` consumes (anchor-proximal first, leaf last, the anchor excluded). Fail-closed: bad
 * options throw `path/bad-input`; no chain to any anchor throws `path/no-path`; chains that
 * assemble but none validate return `{ valid:false }` with the best failing `validate` result;
 * the search bound throws `path/build-limit`. A `{ valid:false }` return carries
 * `depthLimited: true` when the depth cap stopped an expansion that still had candidates waiting,
 * which means the chain reported is the best one ASSEMBLED rather than the best one that exists: a
 * caller that treats `valid:false` as a verdict about the certificates should read that field and
 * raise `opts.maxDepth` instead. It is absent on a successful return and on a failing one the
 * search explored to its end. By default `build` is OFFLINE (zero network), so supply
 * intermediates in `opts.candidates`. Set `opts.fetchAia: true` to opt in to fetching a MISSING intermediate
 * from a certificate's Authority Information Access `caIssuers` URL (RFC 5280 sec. 4.2.2.1) over
 * `pki.transport`: the fetch triggers only on a pool miss, every fetched certificate is UNTRUSTED pool material
 * that still flows through `validate` when validation is on (never a trust anchor), and the whole surface is
 * SSRF/amplification bounded: https-only, a total fetch budget (a SILENT cap, never a throw that denies a
 * buildable path), a per-cert URL cap, a build-wide URL dedupe, a response size + certificate-count cap, and no
 * redirect following; every fetch fault is a silent skip. `aiaFetches` reports how many network GETs the build
 * performed (`0` when `fetchAia` is off). NOTE: with `opts.validate:false` (pure-builder mode) a fetched cert is
 * returned unvalidated, identical to a static candidate; the "flows through validate" guarantee needs validation on.
 *
 * @opts  candidates             The untrusted candidate CA pool (array of DER/PEM/parsed certs; alias `intermediates`).
 * @opts  trustAnchors           The trust store (non-empty array of `{ name, publicKey, algorithm }` tuples or self-signed root certificates).
 * @opts  time                   The check date (`Date`, required); forwarded to every internal `validate` call.
 * @opts  direction              Search direction: `"forward"` (default, from the leaf toward an anchor), `"reverse"` (from an anchor toward the leaf, RFC 4158 sec. 3.1, narrower when the anchor set is small and the leaf fans out), or `"auto"` (pick by first-hop fan-out). Reverse building is pool-only and does not combine with `fetchAia`. Every direction hands each assembled path to `validate`, so the direction changes only search order, never which paths are accepted.
 * @opts  maxDepth               Chain-length depth cap (default `C.LIMITS.PATH_BUILD_MAX_DEPTH`).
 * @opts  maxCandidatesConsidered  Total-work cap on candidate expansions (default `C.LIMITS.PATH_BUILD_MAX_CANDIDATES`).
 * @opts  validate               `false` returns the ordered path without validating (pure-builder mode; default `true`). It takes `true`, `false`, `null` or an absent option, and any other value is refused `path/bad-input` at the door rather than read as on.
 * @opts  fetchAia               `true` opts in to AIA caIssuers network fetching of a missing intermediate (default `false`, fully offline). Off unless set; when set, a fetch runs only on a pool miss for a non-anchor-adjacent cert, and (with validation on) every fetched cert still flows through `validate`.
 * @opts  transport              The injectable transport seam (`fn(request) -> Promise<{ status, headers, body }>`); tests drive the fetch offline. With none, the default `pki.transport.https` is used, which fails closed unless `opts.tls` carries trust. SSRF: for a caIssuers URL with a DNS hostname, a custom transport is used only if it declares `fn.blocksPrivateAddresses = true`, which vouches that it refuses (and pins) a resolved private / loopback / link-local / special-use address, as the default transport does. Without that marker a DNS-name AIA URL is fail-closed (skipped) and only an IP-literal URL (validated up front) is fetched; set the marker on your transport when it filters resolved addresses.
 * @opts  tls                    The TLS trust for the AIA HTTPS host (`{ anchors, useSystemStore, ... }`). This is distinct from `opts.trustAnchors`, the PKI trust store the path validates against. The default transport refuses an unpinned server.
 * @opts  maxAiaFetches          Total AIA network GET budget across the whole build (default `C.LIMITS.PATH_AIA_MAX_FETCHES`); on reaching it the builder stops fetching (a silent cap) and does not throw, so a fetch bound cannot deny a path the pool could build.
 * @opts  maxAiaPerCert          Cap on caIssuers URLs tried per certificate (default `C.LIMITS.PATH_AIA_MAX_PER_CERT`).
 * @opts  aiaTimeout             Per-fetch timeout in ms, forwarded to the transport.
 * @opts  maxResponseBytes       Per-fetch response size cap, forwarded to the transport (tightenable downward only).
 * @opts  distrustedKeys         SHA-256 SubjectPublicKeyInfo digests refused on every path `validate` is handed (see `pki.path.validate`). It is read once at this door, refused with `path/bad-input` when malformed even if no path assembles, and refused alongside `validate: false`. A path through a distrusted intermediate or anchor fails, so the search backtracks to another, such as a cross-certificate to a different root.
 * @opts  (validate options)     Every `pki.path.validate` option (`requiredEku`, `revocationChecker`, `checkPurpose`, the initial policy inputs, ...) is forwarded unchanged. `requireRevocation` and the three policy inputs are typed at this door as well as at `validate`'s, because a build reaches an AIA fetch before it reaches `validate` and a build that assembles no path never calls it. When `userInitialPolicySet` is supplied, build returns the accepted path whose user-constrained policy set best satisfies it (RFC 4158 sec. 4 forward policy chaining) rather than the first accepted path; `validate` still gates every path, so this changes only which valid path is chosen. The ranking explores more of the candidate graph than a first-accept build, so it is bounded by `maxCandidatesConsidered` like the rest of the search. Reaching that cap means stop looking, not nothing found: if a valid path was already accepted, build returns the best-policy one of those; it reaches `path/build-limit` only when the cap is hit before any valid path is accepted. An `anyPolicy` entry makes the set unconstrained, so ranking is skipped and the first accepted path is returned.
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var pemString = await pki.x509.sign({ subject: "Example Root", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z"),
 *     extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } },
 *     { key: await pki.key.export(pair.privateKey) }, { pem: true });
 *   var result = await pki.path.build(pemString, {
 *     candidates: [],              // untrusted intermediates (the openssl -untrusted set)
 *     trustAnchors: [pemString],   // a self-signed root, or a { name, publicKey, algorithm } tuple
 *     time: new Date(),
 *   });
 *   result.valid;                  // true when a path to a trust anchor was found and validated
 */
var _BUILD_OPTS = (function () {
  var o = intrinsic.assign(intrinsic.create(null), {
    aiaTimeout: 1, candidates: 1, direction: 1, fetchAia: 1, intermediates: 1, maxAiaFetches: 1,
    maxAiaPerCert: 1, maxCandidatesConsidered: 1, maxDepth: 1, maxPathCerts: 1,
    maxResponseBytes: 1, time: 1, tls: 1, transport: 1, trustAnchors: 1, validate: 1
  });
  intrinsic.forEach(intrinsic.keys(_VALIDATE_OPTS), function (k) { o[k] = 1; });
  return o;
})();

/** @internal The TLS policy for the AIA host, checked and copied at the build door. An AIA fetch fault
 *  is a silent skip, so a misspelled key or a malformed distrust list that reached the transport
 *  would only ever show as an intermediate that was not fetched. */
function _aiaTls(tls) {
  if (tls == null) return intrinsic.create(null);
  guard.identifier.assertKnownKeys(tls, httpTransport.TLS_KEYS, E, "path/bad-input", "build: opts.tls has an unknown option ");
  /** @internal Each setting the transport reads is taken by value, inherited or own, as the transport
   *  reads the bag. */
  var copy = guard.identifier.pickSettings(tls, intrinsic.keys(httpTransport.TLS_KEYS));
  if (copy.distrustedKeys != null) {
    copy.distrustedKeys = guard.distrust.keys(copy.distrustedKeys, E, "path/bad-input", "build: opts.tls.distrustedKeys");
  }
  return copy;
}

async function build(leaf, opts) {
  opts = guard.identifier.optionsObject(opts, E, "path/bad-input", "build: opts");
  guard.identifier.assertKnownKeys(opts, _BUILD_OPTS, E, "path/bad-input",
    "pki.path.build has an unknown option (the anchor option is `trustAnchors`). The unknown option was: ");
  /** @internal The options are read once, into a bag the caller does not hold, before any caller code
   * runs. Parsing the leaf and the candidates, reading the tls settings and normalizing an anchor run
   * caller accessors that can write to the caller's object, and an option checked there and read from
   * it again afterwards (aiaTimeout is checked and then handed to the transport) would be read from
   * whatever that code left. Everything below reads this bag.
   * @guard-via guard.identifier.snapshotPresentOptions */
  opts = guard.identifier.snapshotPresentOptions(opts, _BUILD_OPTS);
  /** @internal Checked at the door, before any certificate is parsed, and whether or not AIA
   * fetching is on: supplying a transport that cannot be called is a wiring fault at the moment it
   * is written. The checked value is the one used below, since reading the option again would ask a
   * second time and an accessor can answer differently on each read. */
  var checkedTransport = guard.identifier.assertCallableOption(opts, "transport", E, "path/bad-input",
    "build: opts.transport", "(request) -> Promise<{ status, headers, body }>");
  /** @internal The switches build forwards to `validate` are typed at THIS door too, because build
   * reaches the network before it reaches `validate`: with `fetchAia` on it fetches AIA issuers
   * while assembling a chain, and a build that assembles none returns `path/no-path` with no
   * `validate` call having read them. A door that only the successful route passes through is not
   * a door. */
  var FORWARDED_SWITCHES = ["requireRevocation", "initialExplicitPolicy", "initialAnyPolicyInhibit",
    "initialPolicyMappingInhibit"];
  var forwardedSwitches = intrinsic.create(null);
  intrinsic.forEach(FORWARDED_SWITCHES, function (k) {
    /** @internal Every one of the four is typed and recorded, including the ones the caller left
     * out. An absent switch recorded as `false` is the same question answered the same way, and
     * recording it is what stops a later read from finding one that was not there at this door:
     * reading each anchor runs the caller's accessors, and an accessor can add an option. */
    forwardedSwitches[k] = guard.identifier.booleanOption(opts[k], E, "path/bad-input", "build: opts." + k);
  });
  /** @internal `validate` defaults ON, so absence means on here and the off form is `false`. A
   * value outside that set is a caller asking for pure-builder mode in a spelling this verb does
   * not read, and running the validation they asked to skip is as silent as skipping it. */
  var doValidateOpt = (opts.validate === undefined || opts.validate === null) ? true
    : guard.identifier.booleanOption(opts.validate, E, "path/bad-input", "build: opts.validate");
  /** @internal Pure-builder mode runs no validation, so a requirement asked for alongside it is a
   * requirement nothing will apply. The combination is refused rather than answered with an
   * ordered path, the same way an asked-for check that its input cannot satisfy is refused. */
  if (!doValidateOpt) {
    intrinsic.forEach(FORWARDED_SWITCHES, function (k) {
      if (forwardedSwitches[k] === true) {
        throw E("path/bad-input", "build: opts." + k + " asks for a check that only validation " +
          "applies, and opts.validate is false, which returns the ordered path without validating; " +
          "drop one of the two");
      }
    });
  }
  /** @internal Typed and copied at this door for the reason the switches are: a build that
   * assembles no path never reaches `validate`, and every path it does assemble is validated after
   * an await. Every `validate` call is handed this copy. */
  var buildDistrusted = guard.distrust.keys(opts.distrustedKeys, E, "path/bad-input", "build: opts.distrustedKeys");
  if (!doValidateOpt && buildDistrusted !== null && buildDistrusted.length > 0) {
    throw E("path/bad-input", "build: opts.distrustedKeys refuses keys during validation, and opts.validate is false, " +
      "which returns the ordered path without validating; drop one of the two");
  }
  var leafCert;
  try { leafCert = coerceCert(leaf); }
  catch (e) { throw E("path/bad-input", "build: the leaf certificate did not parse", e); }

  var poolInput = opts.candidates != null ? opts.candidates : opts.intermediates;
  if (poolInput === undefined) poolInput = [];
  if (!intrinsic.isArray(poolInput)) throw E("path/bad-input", "build: opts.candidates must be an array of certificates");
  var poolCeiling = constants.LIMITS.PATH_BUILD_MAX_CANDIDATES;
  /** @internal Each candidate is size-checked, copied and parsed before the next slot is read, for the
   *  reason at the path copy in `validate`. */
  var pool = _copyParsedCerts(poolInput, function (count) {
    if (count > poolCeiling) throw E("path/bad-input", "build: the candidate pool has more than " + poolCeiling + " certificates, exceeding the " + poolCeiling + " ceiling");
  }, "build: opts.candidates", function (ci) { return "build: opts.candidates[" + ci + "]"; },
  "build: a candidate certificate did not parse").certs;
  var poolDerKeys = new Set();
  for (var pdk = 0; pdk < pool.length; pdk++) intrinsic.setAdd(poolDerKeys, certDerKey(pool[pdk]));

  if (!intrinsic.isArray(opts.trustAnchors) || opts.trustAnchors.length === 0) throw E("path/bad-input", "build: opts.trustAnchors must be a non-empty array of anchor tuples or root certificates");
  /** @internal Captured before any anchor is normalized: an anchor field may be an accessor whose
   * getter runs caller code, and every candidate is validated in its own pass after an await. */
  var buildPermRaw = opts.initialPermittedSubtrees;
  var buildExclRaw = opts.initialExcludedSubtrees;
  var buildPermSeeds = checkedSubtreeSeeds(buildPermRaw, "initialPermittedSubtrees");
  var buildExclSeeds = checkedSubtreeSeeds(buildExclRaw, "initialExcludedSubtrees");

  /** @internal Copied from the one read that passed: the candidates are scored and validated after
   * awaits, and the caller's Date can be moved through `setTime` by caller code that runs between. */
  var buildTime = guard.time.snapshotValid(opts.time, E, "path/bad-input", "build: opts.time (the validity-window check date, forwarded to validate)");
  var effectiveMaxCerts = guard.limits.cap(opts.maxPathCerts, "build: opts.maxPathCerts", constants.LIMITS.PATH_MAX_CERTS, { E: E, code: "path/bad-input", min: 1 });
  var depthCeiling = effectiveMaxCerts - 1;
  // allow:guard-shape-reinlined -- opts.maxDepth here is the path-building chain depth (capped via guard.limits.cap against the PATH_BUILD_MAX_DEPTH ceiling), a different concept from the decode-recursion depth guard.limits.depthCap enforces
  var maxDepth = guard.limits.cap(opts.maxDepth, "build: opts.maxDepth", Math.min(constants.LIMITS.PATH_BUILD_MAX_DEPTH, depthCeiling), { E: E, code: "path/bad-input", min: 0, max: depthCeiling });
  var maxConsidered = guard.limits.cap(opts.maxCandidatesConsidered, "build: opts.maxCandidatesConsidered", poolCeiling, { E: E, code: "path/bad-input", min: 1 });
  var doValidate = doValidateOpt;

  var direction = opts.direction != null ? opts.direction : "forward";
  if (direction !== "forward" && direction !== "reverse" && direction !== "auto") {
    throw E("path/bad-input", "build: opts.direction must be \"forward\", \"reverse\", or \"auto\", got " + guard.text.showValue(opts.direction));
  }

  var aiaCtx = null;
  if (opts.fetchAia === true) {
    if (opts.aiaTimeout != null) {
      guard.limits.cap(opts.aiaTimeout, "build: opts.aiaTimeout", 1, { E: E, code: "path/bad-input", min: 1, max: httpTransport.MAX_TIMEOUT });
    }
    var aiaTransport = checkedTransport || httpTransport.https({ E: E, errPrefix: "path" });
    aiaCtx = {
      transport: aiaTransport,
      /** @internal Read off the slot, not the chain: `Function.prototype` carries whatever has
       * been written to it for every function in the process, so a transport that declares
       * nothing would otherwise be read as promising it filters the address it resolved, and a
       * hostname taken from a certificate would be opened on that promise.
       * @guard-via guard.identifier.declaresOwn */
      transportGuardsAddresses: guard.identifier.declaresOwn(aiaTransport, "blocksPrivateAddresses"),
      tls: _aiaTls(opts.tls),
      timeout: opts.aiaTimeout,
      maxResponseBytes: guard.limits.cap(opts.maxResponseBytes, "build: opts.maxResponseBytes", constants.LIMITS.PATH_AIA_MAX_RESPONSE_BYTES, { E: E, code: "path/bad-input", min: 1, max: constants.LIMITS.PATH_AIA_MAX_RESPONSE_BYTES }),
      maxPerCert: guard.limits.cap(opts.maxAiaPerCert, "build: opts.maxAiaPerCert", constants.LIMITS.PATH_AIA_MAX_PER_CERT, { E: E, code: "path/bad-input", min: 0 }),
      maxCertsPerResponse: constants.LIMITS.PATH_AIA_MAX_CERTS_PER_RESPONSE,
      maxFetches: guard.limits.cap(opts.maxAiaFetches, "build: opts.maxAiaFetches", constants.LIMITS.PATH_AIA_MAX_FETCHES, { E: E, code: "path/bad-input", min: 0 }),
      fetchedUrls: new Set(),
      fetches: 0,
    };
  }

  var BUILD_ONLY_OPT = { candidates: 1, intermediates: 1, trustAnchors: 1, maxDepth: 1, maxCandidatesConsidered: 1, validate: 1,
    fetchAia: 1, transport: 1, tls: 1, maxAiaFetches: 1, maxAiaPerCert: 1, aiaTimeout: 1, maxResponseBytes: 1 };
  /** @internal The names this door forwards by VALUE: every validate option that is not consumed by
   * the builder and not one of the switches typed above. Absence has to survive the copy, so the
   * presence-preserving snapshot is the one to take: an option the caller omitted stays omitted
   * rather than arriving at `validate` as a name holding `undefined`.
   * @guard-via guard.identifier.snapshotPresentOptions */
  var FORWARD_BY_VALUE = intrinsic.create(null);
  intrinsic.forEach(intrinsic.keys(_VALIDATE_OPTS), function (k) {
    if (intrinsic.hasOwn(BUILD_ONLY_OPT, k) || intrinsic.hasOwn(forwardedSwitches, k) || k === "distrustedKeys") return;
    FORWARD_BY_VALUE[k] = 1;
  });
  var forwarded = guard.identifier.snapshotPresentOptions(opts, FORWARD_BY_VALUE);
  /** @internal The verifier and its `verify` are read once, here, and every `validate` call below is
   * handed this reading; reading `verify` per call would ask it once per anchor attempt. A build-only
   * call validates nothing and does not read it. */
  var buildVerifier = doValidate ? _readVerifier(forwarded.verifier, "build") : null;
  /** @internal A switch this door typed is forwarded as the value it typed, overlaid after the copy.
   * Reading it off the options object again would ask a second time, and normalizing an anchor
   * between the two runs caller accessors, so the value `validate` is handed need not be the one that
   * passed here. All four are validate options and none is build-only, so the overlay adds no name
   * the loop above would have skipped. */
  intrinsic.forEach(intrinsic.keys(forwardedSwitches), function (k) {
    forwarded[k] = forwardedSwitches[k];
  });
  forwarded.time = buildTime;
  /** @internal The copy above is shallow, and every candidate is validated in its own pass after
   * awaits. The options that hold a caller's object are read once here, and each pass is handed the
   * copy: the required key purposes, the reference identities, and the CT log list and policy. */
  if (doValidate) {
    var buildPurpose = resolvePurposeOpts(forwarded);
    if (buildPurpose.requiredEku !== null) forwarded.requiredEku = intrinsic.freeze(buildPurpose.requiredEku);
    if (forwarded.identity != null) {
      try { forwarded.identity = identity.snapshotReferences(forwarded.identity); }
      catch (e) { throw E("path/bad-input", "build: opts.identity is not a reference identity this toolkit reads", e); }
    }
    if (forwarded.ctLogList != null) forwarded.ctLogList = _snapshotCtLogList(forwarded.ctLogList, "build");
    if (forwarded.ctPolicy != null) forwarded.ctPolicy = _snapshotCtPolicy(forwarded.ctPolicy, "build");
  }
  if (buildPermRaw != null) forwarded.initialPermittedSubtrees = buildPermSeeds;
  if (buildExclRaw != null) forwarded.initialExcludedSubtrees = buildExclSeeds;
  if (buildDistrusted !== null) forwarded.distrustedKeys = buildDistrusted;
  /** @internal The copy that passed the check ranks the paths AND is what every `validate` call is
   * handed, so the set a path is ranked by is the set it is validated against. It is taken before the
   * anchors are read, because an anchor accessor can rewrite the caller's array. */
  var buildUips = _assertUserInitialPolicySet(opts.userInitialPolicySet, "build");
  if (buildUips !== undefined) forwarded.userInitialPolicySet = buildUips;
  /** @internal The anchors are normalized only after every option `validate` is handed has been
   * copied: normalizing an anchor reads its fields, and an accessor there runs caller code that could
   * otherwise move the time or rewrite a list before it was copied. */
  var buildEntries = _ownAnchorEntries(opts.trustAnchors, "build");
  var buildPreNc = _precaptureAnchorNameConstraints(buildEntries, "build");
  var anchors = [];
  for (var bai = 0; bai < buildEntries.length; bai++) {
    var bAnchor = toAnchor(buildEntries[bai], "build");
    if (buildPreNc[bai] !== undefined) intrinsic.defineProperty(bAnchor, "nameConstraints", { value: buildPreNc[bai], enumerable: true, configurable: true, writable: true });
    guard.list.append(anchors, bAnchor);
  }
  if (direction === "auto") direction = _pickBuildDirection(leafCert, pool, anchors, opts.fetchAia === true);
  if (direction === "reverse" && opts.fetchAia === true) throw E("path/bad-input", "build: opts.fetchAia is only supported with forward building; reverse building is pool-only (RFC 4158 sec. 3.1)");
  function validateOpts(anchor) {
    var vo = Object.create(null);
    intrinsic.forEach(intrinsic.keys(forwarded), function (f) { vo[f] = forwarded[f]; });
    vo.trustAnchors = anchor;
    return vo;
  }

  var counter = guard.limits.counter(maxConsidered, E, "path/build-limit", "build: candidate-issuer expansion");
  var considered = 0;
  var anyChainAssembled = false;
  var bestFail = null;
  /** @internal Whether the depth bound stopped an expansion that had candidates waiting. A reached
   * bound is "stopped looking", not "the chain is bad", and the two left this verb returning the
   * same `valid:false`. */
  var depthStopped = false;
  var success = null;
  var uipsDistinct = null, selectByPolicy = false;
  if (doValidate && buildUips !== undefined) {
    uipsDistinct = [];
    var containsAny = false;
    for (var ui = 0; ui < buildUips.length; ui++) {
      var uip = buildUips[ui];
      if (uip === OID.anyPolicy) { containsAny = true; break; }
      var dupUip = false;
      for (var uj = 0; uj < uipsDistinct.length; uj++) { if (uipsDistinct[uj] === uip) { dupUip = true; break; } }
      if (!dupUip) guard.list.append(uipsDistinct, uip);
    }
    selectByPolicy = !containsAny;
  }
  var accepted = selectByPolicy ? [] : null;

  try {
  if (direction === "reverse") {
    var rstack = [];
    for (var rsi = 0; rsi < anchors.length; rsi++) guard.list.append(rstack, { chain: [], hop: 0, keys: new Set([identityKey(leafCert)]), anchor: anchors[rsi] });
    while (rstack.length) {
      var rframe = _pop(rstack);
      var frontierCert = rframe.chain.length ? rframe.chain[rframe.chain.length - 1] : null;
      var frontierName = frontierCert ? frontierCert.subject.rdns : rframe.anchor.name.rdns;
      if (nameMatchSoft(leafCert.issuer.rdns, frontierName)) {
        var rpath = intrinsic.concatList(rframe.chain, [leafCert]);
        if (!doValidate) { success = { path: rpath, trustAnchor: rframe.anchor }; break; }
        anyChainAssembled = true;
        var rres = await _validateDoor(rpath, validateOpts(rframe.anchor), buildVerifier);
        if (rres.valid) {
          var racc = { valid: true, path: rpath, trustAnchor: rframe.anchor, result: rres };
          if (!selectByPolicy) { success = racc; break; }
          if (_policyScore(rres, uipsDistinct) >= uipsDistinct.length) { success = racc; break; }
          guard.list.append(accepted, racc);
        } else if (!bestFail) bestFail = { path: rpath, trustAnchor: rframe.anchor, result: rres };
      }
      var rscored = [];
      for (var rpi = 0; rpi < pool.length; rpi++) {
        if (nameMatchSoft(pool[rpi].subject.rdns, rframe.anchor.name.rdns) &&
          intrinsic.bufferEquals(pool[rpi].subjectPublicKeyInfo.bytes, rframe.anchor.publicKey)) continue;
        if (nameMatchSoft(pool[rpi].issuer.rdns, frontierName)) {
          guard.list.append(rscored, { cand: pool[rpi], score: scoreCandidateReverse(pool[rpi], frontierCert, leafCert, buildTime) });
        }
      }
      /** @internal The anchor-first search answers the same question the forward one does, for the
       * same reason: candidates scored before the bound is consulted, so reaching it can say whether
       * it stopped anything. */
      if (rframe.hop >= maxDepth) {
        if (_anyExpandable(rscored, rframe)) depthStopped = true;
        continue;
      }
      considered += _pushCandidates(rframe, rscored, rstack, counter, true);
    }
  } else {
  var stack = [{ chain: [leafCert], hop: 0, keys: new Set([identityKey(leafCert)]) }];
  var deferredAia = [];
  var deferSeq = 0;
  while (!success) {
    if (!stack.length) {
      var _bi = -1;
      for (var _di = 0; _di < deferredAia.length; _di++) {
        var _f = deferredAia[_di];
        if (_f.fetched && _f.poolMark >= pool.length) continue;
        if (_bi === -1) { _bi = _di; continue; }
        var _bf = deferredAia[_bi];
        if (_f.hop > _bf.hop || (_f.hop === _bf.hop && _f.seq < _bf.seq)) _bi = _di;
      }
      if (_bi === -1) break;
      var fb = deferredAia[_bi];
      var fbCur = fb.chain[0];
      if (!fb.fetched && aiaCtx && aiaCtx.fetches < aiaCtx.maxFetches) {
        var fetched = await _fetchAiaIssuers(fbCur, aiaCtx);
        for (var fj = 0; fj < fetched.length; fj++) {
          var fdk = certDerKey(fetched[fj]);
          if (intrinsic.setHas(poolDerKeys, fdk)) continue;
          intrinsic.setAdd(poolDerKeys, fdk);
          if (pool.length < poolCeiling) guard.list.append(pool, fetched[fj]);
        }
      }
      fb.fetched = true;
      var fbAki = childAkiKeyId(fbCur);
      var fbScored = [];
      for (var pj = fb.poolMark; pj < pool.length; pj++) {
        if (nameMatchSoft(pool[pj].subject.rdns, fbCur.issuer.rdns)) {
          guard.list.append(fbScored, { cand: pool[pj], score: scoreCandidate(pool[pj], fbAki, anchors, buildTime),
            ineligible: _forwardPathLenIneligible(pool[pj], fb.chain) });
        }
      }
      fb.poolMark = pool.length;
      considered += _pushCandidates(fb, fbScored, stack, counter);
      continue;
    }
    var frame = _pop(stack);
    var current = frame.chain[0];

    for (var ai = 0; ai < anchors.length; ai++) {
      if (!nameMatchSoft(current.issuer.rdns, anchors[ai].name.rdns)) continue;
      /** @internal The REPORTED path is copied the same way the validated one is read, so the chain
       * an operator sees in the result cannot differ from the chain that was checked. */
      if (!doValidate) { success = { path: intrinsic.copyList(frame.chain), trustAnchor: anchors[ai] }; break; }
      anyChainAssembled = true;
      var res = await _validateDoor(frame.chain, validateOpts(anchors[ai]), buildVerifier);
      if (res.valid) {
        var acc = { valid: true, path: intrinsic.copyList(frame.chain), trustAnchor: anchors[ai], result: res };
        if (!selectByPolicy) { success = acc; break; }
        if (_policyScore(res, uipsDistinct) >= uipsDistinct.length) { success = acc; break; }
        guard.list.append(accepted, acc);
      } else if (!bestFail) bestFail = { path: intrinsic.copyList(frame.chain), trustAnchor: anchors[ai], result: res };
    }
    if (success) continue;

    var childAki = childAkiKeyId(current);
    var scored = [];
    for (var pi = 0; pi < pool.length; pi++) {
      if (nameMatchSoft(pool[pi].subject.rdns, current.issuer.rdns)) {
        guard.list.append(scored, { cand: pool[pi], score: scoreCandidate(pool[pi], childAki, anchors, buildTime),
          ineligible: _forwardPathLenIneligible(pool[pi], frame.chain) });
      }
    }
    /** @internal The candidates are scored BEFORE the depth bound is consulted, so reaching the
     * bound can say whether it stopped anything. A chain whose last hop lands on the bound with
     * nothing left to expand was explored to its end, and a chain with candidates waiting was
     * TRUNCATED: the two produce the same `valid:false` otherwise, and a caller reading that cannot
     * tell a refused chain from one the search never assembled. Nothing is pushed either way, so the
     * reorder costs one pool pass on a frame at the bound and changes no outcome. */
    if (frame.hop >= maxDepth) {
      if (_anyExpandable(scored, frame)) depthStopped = true;
      continue;
    }
    if (aiaCtx && frame.hop < maxDepth && aiaCtx.fetches < aiaCtx.maxFetches) {
      guard.list.append(deferredAia, { chain: frame.chain, hop: frame.hop, keys: frame.keys, poolMark: pool.length, seq: deferSeq, fetched: false });
      deferSeq += 1;
    }
    considered += _pushCandidates(frame, scored, stack, counter);
  }
  }
  } catch (_limitErr) {
    // allow:swallow-unverified the candidate cap means "stop looking", not "nothing found": once a valid path has
    if (!(selectByPolicy && accepted && accepted.length && _limitErr && _limitErr.code === "path/build-limit")) throw _limitErr;
    considered = counter.count();
  }

  if (selectByPolicy && !success && accepted.length) success = _bestByPolicy(accepted, uipsDistinct);

  var aiaFetches = aiaCtx ? aiaCtx.fetches : 0;
  if (success) {
    if (doValidate) return guard.verdict.of({ valid: true, path: success.path, trustAnchor: success.trustAnchor, result: success.result, candidatesConsidered: considered, aiaFetches: aiaFetches });
    return guard.verdict.of({ path: success.path, trustAnchor: success.trustAnchor, candidatesConsidered: considered, aiaFetches: aiaFetches });
  }
  if (anyChainAssembled) {
    /** @internal `depthLimited` is carried only on the FAILING return, and only when the bound
     * stopped an expansion. On a success the bound hid nothing that mattered, and a caller reading
     * the field on every verdict would have to ask what it meant for a valid path. */
    var failed = { valid: false, path: bestFail.path, trustAnchor: bestFail.trustAnchor, result: bestFail.result, candidatesConsidered: considered, aiaFetches: aiaFetches };
    if (depthStopped) failed.depthLimited = true;
    return guard.verdict.of(failed);
  }
  throw E("path/no-path", "build: no certification path from the leaf to any configured trust anchor could be assembled");
}

/** @internal Whether raising the depth cap could reach anything through these candidates. A
 * candidate already on the chain is skipped by `_pushCandidates` on the identity key, so a deeper
 * search would skip it too: counting it reports a truncated search where the search is exhausted,
 * which turns a chain this toolkit refuses into one it says it never finished reading. The identity
 * key and the frame's visited set are the same two the push uses, so the two cannot disagree about
 * which candidate is reachable. */
function _anyExpandable(scored, frame) {
  for (var i = 0; i < scored.length; i++) {
    if (!intrinsic.setHas(frame.keys, identityKey(scored[i].cand))) return true;
  }
  return false;
}

/** @internal The fetching checker composes the two gates below, so it loads after this module
 * rather than beside it. The require sits in the call so the cycle resolves at first use, which is
 * the documented reason an inline require is permitted. */
function fetchingChecker(opts) { return require("./revocation-fetch").fetchingChecker(opts); }

/** @internal Frozen, because a consumer reads a verb off this object at the call and the verb IS the
 *  check at that point. The metadata anchoring fold reaches `validate` this way, so a replacement
 *  resolving `{ valid: true }` makes an x5c leaf unrelated to every supplied root pass, and the
 *  catalogue that leaf signed is then branded verified. */
module.exports = intrinsic.freeze({
  validate: validate,
  build: build,
  anchorFromCert: anchorFromCert,
  crlChecker: crlChecker,
  fetchingChecker: fetchingChecker,
  ocspChecker: ocspChecker,
  verifyOcspResponse: verifyOcspResponse,
  PROCESSED_EXTENSIONS: PROCESSED_EXTENSIONS,
  TARGET_UNPROCESSED_IF_CRITICAL: TARGET_UNPROCESSED_IF_CRITICAL,
});
