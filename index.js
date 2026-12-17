// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @blamejs/pki -- public API entry point.
 *
 * A pure-JavaScript PKI toolkit that owns its stack. Zero npm runtime
 * dependencies; strict, fail-closed parsing; post-quantum-first crypto.
 *
 * Public surface lives on the exported object below. Notable groupings:
 *
 *   Core:          C / constants (scale helpers + version), errors
 *                  (PkiError taxonomy), asn1 (strict DER codec), oid
 *                  (OID <-> name registry), webcrypto (W3C SubtleCrypto
 *                  engine over node:crypto -- PQC-first, classical-capable,
 *                  ML-DSA / ML-KEM / SLH-DSA alongside the classical set)
 *   Schema:        schema (the structure-schema engine + the registered
 *                  format parsers -- X.509, CRL, CSR, PKCS#8, PKCS#12, CMS,
 *                  OCSP, timestamps, CRMF, CMP, attribute certificates --
 *                  with detect-and-route schema.parse; schema.all() lists
 *                  the registered set)
 *   Validation:    path (RFC 5280 certification-path validation), ct
 *                  (RFC 6962 Certificate Transparency SCT decoding)
 *
 * ROADMAP.md tracks what remains ahead of the shipped surface.
 *
 * See LICENSE (Apache-2.0) and NOTICE for vendored attribution.
 */

var constants = require("./lib/constants");
var errors    = require("./lib/framework-error");
var asn1      = require("./lib/asn1-der");
var cbor      = require("./lib/cbor-det");
var oid       = require("./lib/oid");
var webcrypto = require("./lib/webcrypto");
var schema    = require("./lib/schema-all");
var path      = require("./lib/path-validate");
var identity  = require("./lib/identity-match");
var ct        = require("./lib/ct");
var tuf       = require("./lib/tuf");
var relatedCert = require("./lib/related-cert");
var altSig    = require("./lib/alt-sig");
var possession = require("./lib/possession");
var tls       = require("./lib/tls-cert-compress");
var cms       = require("./lib/cms-verify");
var smime     = require("./lib/smime");
var cmc       = require("./lib/cmc-verify");
var tsp       = require("./lib/tsp-sign");
var ocsp      = require("./lib/ocsp");
var x509      = require("./lib/x509-sign");
var csr       = require("./lib/csr-sign");
var attrcert  = require("./lib/attrcert-sign");
var crmf      = require("./lib/crmf-sign");
var cmp       = require("./lib/cmp-session");
var crl       = require("./lib/crl-sign");
var key       = require("./lib/key");
var pkcs12    = require("./lib/pkcs12-build");
var pkcs11    = require("./lib/pkcs11-uri");
var merkle    = require("./lib/merkle");
var tlog      = require("./lib/tlog");
var shbs      = require("./lib/shbs");
var hpke      = require("./lib/hpke");
var compositeKem = require("./lib/composite-kem");
var sigstore  = require("./lib/sigstore");
var est        = require("./lib/est");
var scep       = require("./lib/scep");
var transport  = require("./lib/http-transport");
var jose       = require("./lib/jose");
var acme       = require("./lib/acme");
var trust      = require("./lib/trust");
var trustanchorBuild = require("./lib/trustanchor-build");
var inspect    = require("./lib/inspect");
var lint       = require("./lib/lint");
var webauthn   = require("./lib/webauthn");
var mcp        = require("./lib/mcp");

/* Every value in the export object below is a bare identifier, and the ten `var`s here are what make
 * that true. Node detects a CommonJS module's named exports with `cjs-module-lexer`, which follows
 * `name: ident` and a shorthand and stops at anything else: a member expression, a nested object
 * literal, a call. `version: constants.version` was the first entry, so it stopped the lexer before
 * any namespace was seen and `import { x509 } from "@blamejs/pki"` failed for all 47 of them, with
 * only `default`, `module.exports` and `version` reaching an ESM caller. Hoisting is the whole fix;
 * it needs no build step and changes nothing a `require` caller sees. A new namespace added below
 * must be a bare identifier, which a vector in `esm-named-exports.test.js` holds it to. */
var _version = constants.version;
var _identityNs = { match: identity.match };
var _cmsNs = {
  verify: cms.verify, sign: cms.sign, countersign: cms.countersign, encrypt: cms.encrypt,
  authenticate: cms.authenticate, decrypt: cms.decrypt, compress: cms.compress, decompress: cms.decompress,
  digest: cms.digest, verifyDigest: cms.verifyDigest,
  certsOnly: cms.certsOnly, parseCertsOnly: cms.parseCertsOnly, isCertsOnly: cms.isCertsOnly,
  timestampImprint: cms.timestampImprint, attachTimestamp: cms.attachTimestamp,
};
var _cmpNs = {
  build: cmp.build, transfer: cmp.transfer, wellKnownUrl: cmp.wellKnownUrl, verify: cmp.verify,
  openKeyPackage: cmp.openKeyPackage, session: cmp.session,
};
var _keyNs = {
  encrypt: key.encrypt, decrypt: key.decrypt, export: key.export, import: key.import,
  generate: key.generate, publicFromPrivate: key.publicFromPrivate,
};
var _kemNs = { encapsulate: compositeKem.encapsulate, decapsulate: compositeKem.decapsulate };
var _scepNs = {
  build: scep.build, parse: scep.parse, getCACaps: scep.getCACaps, getCACert: scep.getCACert,
  getNextCACert: scep.getNextCACert, enroll: scep.enroll, renew: scep.renew, getCert: scep.getCert,
  getCrl: scep.getCrl, parseCapabilities: scep.parseCapabilities,
};
var _transportNs = { https: transport.https, peerChain: transport.peerChain };
var _lintNs = {
  certificate: lint.certificate,
  csr:         lint.csr,
  crl:         lint.crl,
  ocsp:        lint.ocsp,
  cms:         lint.cms,
  tsp:         lint.tsp,
  attrcert:    lint.attrcert,
  rules:       lint.rules,
  profiles:    lint.profiles,
};
var _webcryptoNs = _webcryptoNamespace();
var _mcpNs = { serve: mcp.serve, tools: mcp.tools };

module.exports = {
  version:   _version,
  // `C` is the terse call-site alias; `constants` the discoverable name.
  C:         constants,
  constants: constants,
  errors:    errors,
  // `asn1` is the strict DER codec (decode/encode/build/read/TAGS).
  asn1:      asn1,
  // `cbor` is the strict, fail-closed RFC 8949 deterministic CBOR codec
  // (decode + read.* leaf readers), sibling to `asn1`. It rejects every
  // non-deterministic shape -- indefinite length, a non-minimal argument,
  // unsorted / duplicate map keys, a non-shortest float, trailing bytes --
  // before it walks a byte, and surfaces zero-copy bytes / content views.
  cbor:      cbor,
  oid:       oid,
  // `schema` is the family: the L2 structure-schema engine (schema.engine) and
  // the per-format parsers (schema.x509, ...) with detect-and-route schema.parse.
  schema:    schema,
  // `path` is RFC 5280 sec. 6 certification-path validation -- pki.path.validate
  // runs the sec. 6.1 state machine over an already-parsed path + a trust anchor.
  path:      path,
  // `identity` is RFC 9525 service identity -- pki.identity.match says whether a certificate
  // presents a name the client was trying to reach. A separate answer from path validation,
  // which pki.path.validate gives; sec. 1.2 has an application need both.
  identity:  _identityNs,
  // `ct` is RFC 6962 Certificate Transparency -- pki.ct.parseSctList decodes the
  // SCT-list extension a certificate / OCSP response carries; the signature is
  // surfaced raw for external verification (pki.ct.reconstructSignedData).
  ct:        ct,
  tuf:       tuf,
  relatedCert: relatedCert,
  altSig:    altSig,
  possession: possession,
  // 'tls' is TLS handshake structures that carry certificates -- RFC 8879 compressed
  // certificate messages (zlib / brotli / zstd) and the RFC 8446 Certificate message
  // inside them, decoded to per-entry certificate DER. Structure only; no handshake.
  tls:       tls,
  // Curated, the way pki.cmp is: cms-verify also exports `setEngine`, the seam path-validate injects
  // its path builder through. That is plumbing between two internal modules, not an operator verb,
  // and exporting the module wholesale would put it on the public surface.
  cms:       _cmsNs,
  smime:     smime,
  // `cmc` interprets an RFC 5272 Full PKI Response into one terminal verdict;
  // `pki.schema.cmc` is the decoder underneath it.
  cmc:       cmc,
  tsp:       tsp,
  ocsp:      ocsp,
  // `x509` is the certificate-issuance producing side -- pki.x509.sign builds and
  // signs an X.509 certificate (RFC 5280 sec. 4), self-signed or CA-signed, over any
  // signature algorithm the registry resolves (RSA/ECDSA/EdDSA/ML-DSA/SLH-DSA/composite).
  // Parsing lives at pki.schema.x509.parse.
  x509:      x509,
  // `csr` is the PKCS#10 certification-request producing side -- pki.csr.sign builds and
  // signs a CertificationRequest (RFC 2986), self-signed by the subject key for proof of
  // possession, with requested extensions in a PKCS#9 extensionRequest attribute. Parsing
  // lives at pki.schema.csr.parse.
  csr:       csr,
  // `attrcert` is the RFC 5755 attribute-certificate producing side -- pki.attrcert.sign
  // builds and signs an AttributeCertificate binding a Holder to privilege attributes as an
  // Attribute Authority (never self-signed). Parsing lives at pki.schema.attrcert.parse.
  attrcert:  attrcert,
  // `crmf` is the RFC 4211 certificate-request-message producing side -- pki.crmf.build
  // assembles a CertReqMessages (a CertTemplate + a signature proof of possession) for a CMP
  // or EST enrollment. Parsing lives at pki.schema.crmf.parse.
  crmf:      crmf,
  // `cmp` is the RFC 9810 Certificate Management Protocol producing side -- pki.cmp.build assembles a
  // protected PKIMessage (a certificate request / confirmation / revocation / general message),
  // and pki.cmp.verify checks the protection on an incoming one. pki.cmp.openKeyPackage opens a
  // centrally generated private key a CA delivered. Parsing lives at pki.schema.cmp.parse.
  // setEngine is the @internal path-validate seam -- kept off the public surface.
  cmp:       _cmpNs,
  // `crl` is the RFC 5280 sec. 5 CRL producing side -- pki.crl.sign builds and signs a CertificateList
  // over any registry algorithm, pki.crl.verify checks a CRL signature through the one path-validation
  // signature engine, and pki.crl.isRevoked looks a serial up. Parsing lives at pki.schema.crl.parse.
  crl:       crl,
  // `key` is the key-material lifecycle domain -- pki.key.encrypt / decrypt a private key under RFC 8018
  // PBES2 (EncryptedPrivateKeyInfo), pki.key.export / import a PKCS#8 private or SPKI public key, and
  // pki.key.generate / publicFromPrivate over every WebCrypto algorithm. Parsing lives at pki.schema.pkcs8.
  // Curated: correspondsTo is the @internal check pki.cmp.session holds a delivered key and its
  // certificate to each other with, and stays off the public surface.
  key:       _keyNs,
  // `pkcs12` is the RFC 7292 / RFC 9579 PKCS#12 (.p12/.pfx) producing side -- pki.pkcs12.build assembles a
  // password-integrity store (key/cert/crl/secret bags in an AuthenticatedSafe, shrouded keys + cert safes
  // under PBES2, a classic HMAC or PBMAC1 MAC), and pki.pkcs12.verifyMac checks a store's MAC. Parsing lives
  // at pki.schema.pkcs12.parse.
  pkcs12:    pkcs12,
  // `pkcs11` is the RFC 7512 PKCS #11 URI syntax -- pki.pkcs11.parseUri reads a URI naming a token,
  // a slot, a library and an object on a PKCS #11 device into a prototype-less record, and
  // pki.pkcs11.formatUri writes one back. Syntax only: nothing here loads a module or talks to a
  // token, and `id` is carried as bytes rather than text so two spellings of one identifier compare.
  pkcs11:    pkcs11,
  // `merkle` is the RFC 6962 / RFC 9162 Merkle-tree proof-verification core --
  // pki.merkle.leafHash / nodeHash / emptyRootHash build the domain-separated
  // (0x00 leaf / 0x01 node) SHA-256 tree hashes; pki.merkle.verifyInclusion and
  // verifyConsistency fold an audit / consistency proof and constant-time-
  // compare to a checkpoint root. Pure sync hashing, fail-closed, transport-free.
  merkle:    merkle,
  // `tlog` is the C2SP transparency-log envelope over those hashes: a signed
  // note, the checkpoint body a log signs into one, and the tile paths a static
  // log serves them beside. Verifying only; nothing signs and nothing fetches.
  tlog:      tlog,
  // `shbs` verifies stateful hash-based signatures -- HSS/LMS (RFC 8554),
  // carried by RFC 9802 (X.509) and RFC 9708 (CMS), profiled by NIST SP 800-208.
  // VERIFY ONLY by design: stateful signing requires atomic one-time-key index
  // state that belongs in an HSM, so this module never mints a signature.
  shbs:      shbs,
  // `hpke` is RFC 9180 Hybrid Public Key Encryption -- the KEM + key schedule +
  // AEAD context construction behind TLS ECH / MLS / OHTTP. Pure composition over
  // node:crypto; five DHKEM suites, three ML-KEM suites and three PQ/T hybrids,
  // over the two-stage HKDF and single-stage SHAKE key schedules, all four modes.
  hpke:      hpke,
  // `kem` is composite ML-KEM key establishment (draft-ietf-lamps-pq-composite-kem):
  // pki.kem.encapsulate / decapsulate over a post-quantum ML-KEM hybridized with a
  // traditional RSA-OAEP / ECDH / X25519 / X448, mixed through the SHA3-256 combiner.
  kem:       _kemNs,
  // `sigstore` verifies a Sigstore bundle (the npm --provenance artifact): a
  // keyless Fulcio signature over a DSSE-wrapped in-toto SLSA attestation with a
  // Rekor inclusion proof -- offline, zero-dep, against caller-pinned trust.
  sigstore:  sigstore,
  // `est` is RFC 7030 / 8951 / 9908 Enrollment over Secure Transport -- the thin
  // client verbs (pki.est.cacerts / simpleenroll / simplereenroll) over pki.transport,
  // plus the transport-agnostic codecs they compose (base64 transfer, multipart
  // splitter, certs-only + serverkeygen validators over CMS, the enroll-attribute
  // builders, the HTTP response classifier). est opens no socket; fail-closed.
  est:       est,
  scep:      _scepNs,
  // `transport` is the shared fail-closed node:https transport the enrollment clients
  // drive -- pki.transport.https(defaults) returns a transport(request) -> {status,
  // headers, body}. The toolkit's sole socket choke point: explicit trust anchors,
  // rejectUnauthorized always on, a TLS floor, a streaming response cap, and a timeout.
  // Curated to the public `https` factory; the module's `isBlockedIp` classifier is an
  // internal helper pki.path.build reuses (require the module), not a public surface.
  transport: _transportNs,
  // `jose` is the RFC 7515 Flattened JWS + RFC 7638 JWK-thumbprint layer: a strict
  // base64url codec, a bounded duplicate-key-rejecting JSON reader, profiled
  // sign/verify (ACME-outer / EAB-inner / keyChange-inner), and an alg registry
  // (ES/RS/PS/EdDSA/ML-DSA). It is the crypto envelope pki.acme composes.
  jose:      jose,
  // `acme` is the RFC 8555 / 8737 / 8738 / 9773 ACME message layer over pki.jose:
  // resource-object validators, the three state machines, request builders,
  // http-01 / dns-01 / tls-alpn-01 challenge math, and the ARI certID. A message
  // layer, not an HTTP client -- transport is the operator's to inject.
  acme:      acme,
  // `trust` is Mozilla/NSS certdata.txt + CCADB CSV root-store ingestion --
  // pki.trust.parseCertdata / parseCcadbCsv produce constraint-carrying trust
  // anchors (per-purpose trust bits + per-purpose distrust-after dates the bare
  // root list omits); pki.trust.anchor hands one to pki.path.validate. Offline:
  // the operator supplies the text; no fetch.
  trust:     trust,
  // `trustanchor` writes the RFC 5914 TrustAnchorList a root program publishes:
  // each anchor as a certificate, a bare TBSCertificate, or a TrustAnchorInfo
  // carrying the name it is known by plus the policies, namespace and path
  // length a relying party applies beneath it. pki.schema.trustanchor reads one.
  trustanchor: trustanchorBuild,
  // `inspect` is human-readable inspection -- pki.inspect.certificate(pem|der|parsed)
  // renders an OpenSSL-familiar `x509 -text`-style report from the strict parser +
  // OID registry, naming extension/algorithm OIDs OpenSSL shows only as raw bytes.
  // Pure, no OpenSSL dependency; best-effort (a bad extension falls back to hex).
  inspect:   inspect,
  // `lint` is named member by member rather than passed through, because the module also exports the
  // build-time gate the authoring verbs call and the two readers its conformance vectors use. Those
  // are internal plumbing, so they stay off the public namespace.
  lint: _lintNs,
  // `webauthn` verifies a W3C WebAuthn / passkey attestation -- pki.webauthn.verify
  // checks the attestation-statement signature + each format's structural bindings
  // (packed / tpm / android-key / apple / fido-u2f / none) and surfaces the x5c chain
  // for the caller to anchor to a pinned root via pki.path.validate; it does not
  // itself chain to a trust anchor. parseAttestationObject structurally decodes the
  // attestation object + authenticatorData + COSE key over the strict pki.cbor codec.
  // A verifier, not a ceremony client; fail-closed.
  webauthn:  webauthn,
  // `mcp` is a Model Context Protocol server -- pki.mcp.serve speaks newline-delimited JSON-RPC over a
  // caller's streams (`pki mcp` runs it on stdin and stdout) and offers read-only tools that inspect,
  // lint, convert and path-validate PKI structures; pki.mcp.tools lists their descriptors.
  mcp:       _mcpNs,
  // A ready W3C Crypto instance (globalThis.crypto shape) with the classes for
  // constructing more attached under the same namespace (pki.webcrypto.CryptoKey,
  // .SubtleCrypto, .Crypto, .WebCryptoError). PQC-first, classical-capable, zero-dep.
  webcrypto: _webcryptoNs,
};

function _webcryptoNamespace() {
  var wc = webcrypto.webcrypto;                 // the ready Crypto instance
  wc.Crypto = webcrypto.Crypto;
  wc.SubtleCrypto = webcrypto.SubtleCrypto;
  wc.CryptoKey = webcrypto.CryptoKey;
  wc.WebCryptoError = webcrypto.WebCryptoError;
  return wc;
}
