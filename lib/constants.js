// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.C
 * @nav        Core
 * @title      Constants
 * @fullname   Constants: size caps, time units and named bounds
 * @order      10
 * @featured   true
 * @slug       constants
 *
 * @intro
 *   Version-stable constant namespace for the toolkit. Scale values are
 *   FUNCTIONS, not pre-baked discrete numbers: `C.TIME.days(30)` reads
 *   at the call site and computes at boot, so a caller never hand-writes
 *   `30 * 24 * 60 * 60 * 1000` (a raw-literal the codebase gate refuses)
 *   and a reviewer never has to decode it.
 *
 *   Every scale helper is config-time / entry-point validation: it THROWS
 *   `ConstantsError` on a non-finite or negative argument, and on a product
 *   outside the safe-integer range, so an operator catches the typo at boot
 *   instead of shipping a silently-wrong window or an Infinity that would
 *   disable a size cap.
 *
 * @card
 *   Functional scale helpers (`C.TIME.*`, `C.BYTES.*`) plus the toolkit
 *   version and shared codec limits.
 */

var frameworkError = require("./framework-error");

var ConstantsError = frameworkError.ConstantsError;

function _positive(n, who) {
  if (typeof n !== "number" || !isFinite(n) || n < 0) {
    throw new ConstantsError(
      "constants/bad-scale",
      who + ": expected a finite number >= 0, got " + String(n)
    );
  }
  return n;
}

function _scale(n, who, factor) {
  var out = Math.round(_positive(n, who) * factor);
  if (!Number.isSafeInteger(out)) {
    throw new ConstantsError(
      "constants/bad-scale",
      who + ": the result " + String(out) + " is not a safe integer"
    );
  }
  return out;
}

var MS_PER_SECOND = 1000;
var SECONDS_PER_MINUTE = 60;
var MINUTES_PER_HOUR = 60;
var HOURS_PER_DAY = 24;
var DAYS_PER_WEEK = 7;

/**
 * @primitive  pki.C.TIME
 * @signature  C.TIME.days(n) -> milliseconds
 * @since      0.1.0
 * @status     stable
 * @spec       internal (design: functional time-scale helpers)
 *
 * Duration helpers. Each returns an integer count of milliseconds so the
 * value drops straight into `setTimeout`, a validity window, or an OCSP
 * `nextUpdate` computation. Composing reads naturally:
 * `C.TIME.days(365)` for a one-year certificate lifetime.
 *
 * @example
 *   var oneYear = pki.C.TIME.days(365);
 *   // -> 31536000000
 */
var TIME = Object.assign(Object.create(null), {
  milliseconds: function (n) { return _scale(n, "C.TIME.milliseconds", 1); },
  seconds: function (n) { return _scale(n, "C.TIME.seconds", MS_PER_SECOND); },
  minutes: function (n) { return _scale(n, "C.TIME.minutes", SECONDS_PER_MINUTE * MS_PER_SECOND); },
  hours:   function (n) { return _scale(n, "C.TIME.hours", MINUTES_PER_HOUR * SECONDS_PER_MINUTE * MS_PER_SECOND); },
  days:    function (n) { return _scale(n, "C.TIME.days", HOURS_PER_DAY * MINUTES_PER_HOUR * SECONDS_PER_MINUTE * MS_PER_SECOND); },
  weeks:   function (n) { return _scale(n, "C.TIME.weeks", DAYS_PER_WEEK * HOURS_PER_DAY * MINUTES_PER_HOUR * SECONDS_PER_MINUTE * MS_PER_SECOND); },
});

var BYTES_PER_KIB = 1024;

/**
 * @primitive  pki.C.BYTES
 * @signature  C.BYTES.mib(n) -> bytes
 * @since      0.1.0
 * @status     stable
 * @spec       IEC 80000-13
 *
 * Binary-magnitude size helpers. Each returns an integer byte count for
 * codec limits (max DER input, max PEM block) so a size bound reads as
 * `C.BYTES.mib(16)` instead of `16 * 1024 * 1024`.
 *
 * @example
 *   var cap = pki.C.BYTES.mib(16);
 *   // -> 16777216
 */
var BYTES = Object.assign(Object.create(null), {
  b:   function (n) { return _scale(n, "C.BYTES.b", 1); },
  kib: function (n) { return _scale(n, "C.BYTES.kib", BYTES_PER_KIB); },
  mib: function (n) { return _scale(n, "C.BYTES.mib", BYTES_PER_KIB * BYTES_PER_KIB); },
  gib: function (n) { return _scale(n, "C.BYTES.gib", BYTES_PER_KIB * BYTES_PER_KIB * BYTES_PER_KIB); },
});

var LIMITS = Object.assign(Object.create(null), {
  DER_MAX_BYTES: BYTES.mib(16),
  DER_MAX_DEPTH: 64,
  DER_MAX_ITEMS: 4000000,
  DUMP_MAX_NODES: 65536,
  DUMP_MAX_VALUE_BYTES: 256,
  /** @internal The values one deep copy of a caller's object may visit. A copy visits every reference
   *  independently, so a value holding the same subobject in two places costs twice, and depth alone
   *  bounds nothing: nested 19 levels with each level sharing its child expands to half a million values.
   *  The figure bounds the WORST case as well as admitting the real one, which is why it is not larger.
   *  MEASURED: a 1000-record trust-anchor list is about 9000 values and copies in 54 ms, 10000 records in
   *  482 ms, and this bound is reached in about 400 ms, so a hostile value costs that much once instead of
   *  growing without limit. An options bag or a key is tens of values. */
  DEEP_COPY_MAX_NODES: 65536,
  /** @internal The entries a caller's list may report before `guard.list.snapshot` or
   *  `guard.list.copyMap` copies it. The count is refused before any element is read, because a
   *  sparse array holds no elements below the length it reports and a copy reads one index per unit
   *  of length: MEASURED, a sparse list of 2^32-1 took 23.5 s and then a RangeError, and a sparse list
   *  at this figure copies in about 150 ms. It equals `MERKLE_MAX_LEAVES`, the longest list a verb here
   *  copies through these walks; a verb with a lower limit of its own applies that limit first. */
  CALLER_LIST_MAX_ENTRIES: 1048576,
  /** @internal The bytes a signing or building verb copies out of its spec, key and options arguments
   *  before it reads them: one byte value at most FIXED_CALL_MAX_FIELD_BYTES, the largest DER this
   *  toolkit decodes, and all of them in one call at most FIXED_CALL_MAX_TOTAL_BYTES. Each value is
   *  measured from its source view before it is copied, so an unknown or inherited option over either
   *  figure is refused without the copy. The content a CMS verb signs, encrypts or digests is the verb's
   *  input and is held to neither figure. */
  FIXED_CALL_MAX_FIELD_BYTES: BYTES.mib(16),
  FIXED_CALL_MAX_TOTAL_BYTES: BYTES.mib(32),
  /** @internal The certificates a CT log's accepted-roots response may carry. A configured log is trusted
   *  for its own signatures and not for its resource use, and the response body cap bounds the BYTES while
   *  saying nothing about the element count: a body well under it carries about a million empty strings,
   *  each of which becomes its own Buffer. The figure is far above any real log, the public ones listing a
   *  few hundred roots. */
  CT_MAX_ROOTS: 4096,
  NAMED_SCAN_MAX_ELEMENTS: 16777216,
  MAX_DECODE_DEPTH_CEILING: 256,
  PEM_MAX_BYTES: BYTES.mib(16),
  PEM_MAX_BLOCKS: 512,
  PEM_MAX_DECODED_BYTES: BYTES.mib(16),
  DER_MAX_INTEGER_BYTES: BYTES.kib(16),
  DH_MAX_MODULUS_BYTES: 512,
  DH_MIN_SUBGROUP_BYTES: 20,
  DH_MIN_MODULUS_BYTES: 256,
  RSA_MIN_MODULUS_BITS: 2048,
  DH_PRIME_MEMO_ENTRIES: 64,
  OID_MAX_SUBIDENTIFIER_BYTES: 32,
  OID_MAX_SUBIDENTIFIERS: 128,
  HTTP_MAX_RESPONSE_BYTES: BYTES.mib(24),
  HTTP_AUTH_HEADER_MAX_BYTES: BYTES.kib(8),
  CBOR_MAX_BYTES: BYTES.mib(16),
  CBOR_MAX_DEPTH: 64,
  CBOR_MAX_BIGUINT_BYTES: BYTES.kib(16),
  CBOR_MAX_ITEMS: 1000000,
  SCT_MAX_BYTES: BYTES.kib(64) + 1,
  SCT_MAX_COUNT: 256,
  SAN_MAX_ENTRIES: 256,
  IDENTITY_MAX_REFERENCES: 64,
  REVOCATION_MAX_FETCHES: 12,
  REVOCATION_MAX_PER_CERT: 6,
  REVOCATION_MAX_RESPONSE_BYTES: BYTES.mib(8),
  REVOCATION_TOTAL_DEADLINE_MS: TIME.seconds(20),
  REVOCATION_SOURCE_TIMEOUT_MS: TIME.seconds(5),
  REVOCATION_CACHE_MAX_ENTRIES: 256,
  REVOCATION_CACHE_MAX_BYTES: BYTES.mib(32),
  TLOG_MAX_COUNT: 32,
  CMS_MAX_KARI_ENCRYPTED_KEYS: 64,
  CMP_KEM_MAX_KEY_BYTES: 1024,
  CMP_KEM_MIN_KEY_BYTES: 20,
  MERKLE_MAX_PROOF_NODES: 65,
  MERKLE_MAX_LEAVES: 1048576,
  PROXY_MAX_TLS_ANCHORS: 256,
  DISTRUSTED_KEYS_MAX: 4096,
  PATH_MAX_CERTS: 100,
  PATH_MAX_POLICY_NODES: 4096,
  PATH_BUILD_MAX_DEPTH: 20,
  PATH_BUILD_MAX_CANDIDATES: 1000,
  PATH_AIA_MAX_FETCHES: 10,
  PATH_AIA_MAX_PER_CERT: 3,
  PATH_AIA_MAX_RESPONSE_BYTES: BYTES.mib(1),
  PATH_AIA_MAX_CERTS_PER_RESPONSE: 16,
  PKCS12_MAX_ELEMENTS: 1024,
  PKCS12_MAX_DH_PAIRS: 8,
  PKCS12_MAX_REDECODES: 64,
  PKCS12_MAX_BAG_DEPTH: 16,
  CMS_MAX_COUNTERSIGNATURE_DEPTH: 16,
  BER_MAX_STRING_NESTING: 8,
  ATTRIBUTE_MAX_VALUES: 256,
  JSON_MAX_BYTES: BYTES.mib(1),
  JSON_MAX_DEPTH: 32,
  CT_LOG_LIST_MAX_BYTES: BYTES.mib(4),
  CT_MAX_ENTRIES_PER_REQUEST: 1024,
  TUF_MAX_ROOT_CHAIN: 1024,
  PBKDF2_MAX_ITERATIONS: 10000000,
  PBKDF2_MAX_SALT: 1024,
  MIME_MAX_BYTES: BYTES.mib(16),
  HEADER_LINE_MAX_OCTETS: 998,
  MIME_MAX_PARTS: 1024,
  MIME_MAX_HEADERS: 1024,
  MIME_MAX_PARAMS: 256,
  COMPRESS_MAX_BYTES: BYTES.mib(16),
  TLS_CERT_MSG_MAX_BYTES: BYTES.mib(16) - 1,
  TLS_CERT_MAX_ENTRIES: 100,
  TLS_MAX_PEER_CHAIN: 16,
  TLOG_MAX_NOTE_BYTES: BYTES.mib(1),
  TLOG_MAX_SIGNATURES: 64,
  TLOG_MAX_EXTENSION_LINES: 64,
  TLOG_MAX_ENTRY_BUNDLE_BYTES: BYTES.mib(16),
  /** @internal A tile is 256 wide, so an entry bundle covers at most that many entries (C2SP tlog-tiles).
   *  The byte cap alone does not bound the COUNT: a megabyte of zero bytes is half a million zero-length
   *  entries, each one an object, so the permitted input allocates hundreds of megabytes. */
  TLOG_MAX_ENTRY_BUNDLE_ENTRIES: 256,
  MDS_BLOB_MAX_BYTES: BYTES.mib(32),
  MDS_BLOB_HEADER_MAX_BYTES: BYTES.kib(256),
  MDS_BLOB_SIG_MAX_BYTES: BYTES.kib(8),
  MDS_MAX_ENTRIES: 4096,
  MDS_MAX_STATUS_REPORTS_PER_ENTRY: 256,
  MDS_MAX_ANCHORS_PER_ENTRY: 16,
  MDS_MAX_KEY_IDS_PER_ENTRY: 64,
  WEBAUTHN_COMPOUND_MAX_STATEMENTS: 16,
  WEBAUTHN_X5C_MAX_CERTS: 10,
  SAFETYNET_JWS_MAX_BYTES: BYTES.kib(64),
  SAFETYNET_CERT_MAX_BYTES: BYTES.kib(64),
  ACME_TOKEN_MIN_CHARS: 22,
  /** @internal The identifiers of one ACME order, as `pki.acme.newOrder`, `pki.acme.finalize` and a
   *  client's `downloadCertificate` read them. RFC 8555 sets no limit; public CAs allow up to 250
   *  names on one order. */
  ACME_MAX_IDENTIFIERS: 1000,
  CMP_MIN_NONCE_BYTES: 16,
  CMP_TRANSACTION_ID_BYTES: 16,
  SCEP_TRANSACTION_ID_MAX: 255,
  OCSP_MAX_CERTS: 32,
  HSS_MAX_LEVELS: 8,
  TRUST_MAX_BYTES: BYTES.mib(16),
  TRUST_MAX_OCTAL_BYTES: BYTES.kib(64),
  TRUST_MAX_OBJECTS: 10000,
  TRUST_MAX_CSV_ROWS: 10000,
  TRUST_MAX_CSV_FIELD_BYTES: BYTES.kib(64),
  /** @internal `pki.mcp.serve`: the longest message line, the largest tool result, the tool calls
   *  running at once, how long a canceled call that has not settled keeps its place before it is
   *  abandoned, the unsettled abandoned calls at which a new tool call is refused (calls already
   *  running can still be abandoned past it, up to MCP_MAX_ABANDONED + MCP_MAX_IN_FLIGHT - 1 in all),
   *  the subscriptions open at once, the
   *  rate of tool calls and subscriptions/listen
   *  requests together (a token bucket of MCP_RATE_BURST refilled at MCP_RATE_PER_SECOND), how long
   *  calls still running and lines the output has not yet accepted at end of input may take, how long
   *  a full output may go without accepting a line while input is held, the ttlMs on list results,
   *  the levels of DER inside an OCTET or BIT STRING the private-key refusal looks through, the
   *  ASN.1 nodes one tool input may decode to (the input and every DER value read inside its
   *  primitives together, no more than DUMP_MAX_NODES), the longest string id, the request ids a
   *  2025-11-25 or 2025-06-18 session remembers outside its one run of consecutive integers, and how
   *  long a tool call may run before it is answered with mcp/timeout (the default, and the most the
   *  callTimeoutMs option may set). */
  MCP_MAX_LINE_BYTES: BYTES.mib(4),
  MCP_MAX_RESULT_BYTES: BYTES.mib(1),
  MCP_MAX_IN_FLIGHT: 4,
  MCP_CANCEL_GRACE_MS: TIME.seconds(2),
  MCP_CALL_TIMEOUT_MS: TIME.minutes(2),
  MCP_CALL_TIMEOUT_MS_MAX: TIME.hours(1),
  MCP_MAX_ABANDONED: 16,
  MCP_MAX_SUBSCRIPTIONS: 16,
  MCP_RATE_BURST: 64,
  MCP_RATE_PER_SECOND: 16,
  MCP_EOF_DEADLINE_MS: TIME.seconds(5),
  MCP_OUTPUT_STALL_MS: TIME.seconds(30),
  MCP_LIST_TTL_MS: TIME.minutes(5),
  MCP_MAX_ENCAPSULATION_DEPTH: 8,
  MCP_MAX_ASN1_NODES: 65536,
  MCP_MAX_ID_CHARS: 256,
  MCP_MAX_SESSION_IDS: 65536,
});

var NAMES = Object.assign(Object.create(null), {
  DN_SHORT: {
    commonName: "CN", surname: "SN", serialNumber: "SERIALNUMBER", countryName: "C",
    localityName: "L", stateOrProvinceName: "ST", streetAddress: "STREET",
    organizationName: "O", organizationalUnitName: "OU", title: "title", givenName: "GN",
    initials: "initials", generationQualifier: "generationQualifier", distinguishedNameQualifier: "dnQualifier",
    pseudonym: "pseudonym", domainComponent: "DC", userId: "UID", emailAddress: "emailAddress",
    businessCategory: "businessCategory", postalCode: "postalCode", name: "name",
    jurisdictionCountryName: "jurisdictionC", jurisdictionStateOrProvinceName: "jurisdictionST",
    jurisdictionLocalityName: "jurisdictionL", organizationIdentifier: "organizationIdentifier",
  },
  EXTENSION: {
    basicConstraints: "X509v3 Basic Constraints", keyUsage: "X509v3 Key Usage",
    extKeyUsage: "X509v3 Extended Key Usage", subjectAltName: "X509v3 Subject Alternative Name",
    issuerAltName: "X509v3 Issuer Alternative Name", subjectKeyIdentifier: "X509v3 Subject Key Identifier",
    authorityKeyIdentifier: "X509v3 Authority Key Identifier", certificatePolicies: "X509v3 Certificate Policies",
    policyMappings: "X509v3 Policy Mappings", policyConstraints: "X509v3 Policy Constraints",
    inhibitAnyPolicy: "X509v3 Inhibit Any Policy", nameConstraints: "X509v3 Name Constraints",
    cRLDistributionPoints: "X509v3 CRL Distribution Points", freshestCRL: "X509v3 Freshest CRL",
    subjectInfoAccess: "Subject Information Access", authorityInfoAccess: "Authority Information Access",
    cRLNumber: "X509v3 CRL Number", deltaCRLIndicator: "X509v3 Delta CRL Indicator",
    issuingDistributionPoint: "X509v3 Issuing Distribution Point", cRLReason: "X509v3 CRL Reason Code",
    invalidityDate: "Invalidity Date", certificateIssuer: "X509v3 Certificate Issuer",
    signedCertificateTimestampList: "CT Precertificate SCTs", precertificatePoison: "CT Precertificate Poison",
    subjectDirectoryAttributes: "X509v3 Subject Directory Attributes", ocspNoCheck: "OCSP No Check",
  },
  KEY_USAGE: {
    digitalSignature: "Digital Signature", nonRepudiation: "Non Repudiation", keyEncipherment: "Key Encipherment",
    dataEncipherment: "Data Encipherment", keyAgreement: "Key Agreement", keyCertSign: "Certificate Sign",
    cRLSign: "CRL Sign", encipherOnly: "Encipher Only", decipherOnly: "Decipher Only",
  },
  EXT_KEY_USAGE: {
    anyExtendedKeyUsage: "Any Extended Key Usage", serverAuth: "TLS Web Server Authentication",
    clientAuth: "TLS Web Client Authentication", codeSigning: "Code Signing",
    emailProtection: "E-mail Protection", timeStamping: "Time Stamping", ocspSigning: "OCSP Signing",
  },
  GENERAL_NAME: { 0: "othername", 1: "email", 2: "DNS", 3: "X400Name", 4: "DirName", 5: "EdiPartyName", 6: "URI", 7: "IP Address", 8: "Registered ID" },
  NIST_CURVE: { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" },
  REASON_FLAGS: {
    1: "Key Compromise", 2: "CA Compromise", 3: "Affiliation Changed", 4: "Superseded",
    5: "Cessation Of Operation", 6: "Certificate Hold", 7: "Privilege Withdrawn", 8: "AA Compromise",
  },
  CRL_REASON: {
    "0": "unspecified", "1": "keyCompromise", "2": "cACompromise", "3": "affiliationChanged",
    "4": "superseded", "5": "cessationOfOperation", "6": "certificateHold",
    "8": "removeFromCRL", "9": "privilegeWithdrawn", "10": "aACompromise",
  },
  OCSP_STATUS: { "0": "successful", "1": "malformedRequest", "2": "internalError", "3": "tryLater", "5": "sigRequired", "6": "unauthorized" },
  /** @internal The TLS ExtensionType values this build names for the TLS feature extension. RFC 7633
   *  sec. 4 declares the syntax and sec. 4.1 points at the IANA TLS Extensions registry for the values
   *  themselves, so neither clause lists one. A value outside this table is printed as its number. */
  TLS_FEATURE: { "5": "status_request", "17": "status_request_v2" },
  /** @internal The IANA Address Family Numbers RFC 3779 sec. 2.2.3.3 names. */
  ADDRESS_FAMILY: { "1": "IPv4", "2": "IPv6" },
  OBJECT_DIGEST_TYPE: { "0": "publicKey", "1": "publicKeyCert", "2": "otherObjectTypes" },
  ALGORITHM: {
    rsaEncryption: "rsaEncryption", rsassaPss: "rsassaPss", rsaesOaep: "rsaesOaep", ecPublicKey: "id-ecPublicKey",
    ed25519: "ED25519", ed448: "ED448", x25519: "X25519", x448: "X448",
    "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
    "ML-KEM-512": "ML-KEM-512", "ML-KEM-768": "ML-KEM-768", "ML-KEM-1024": "ML-KEM-1024",
    "SLH-DSA-SHA2-128s": "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f": "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s": "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s": "SLH-DSA-SHA2-256s",
  },
  /** @internal The output length in octets of each fixed-length digest, by the OID registry's name
   * (FIPS 180-4, FIPS 202). A structure that carries "the hash of X under algorithm A" is held to
   * this length: an OCSP CertID's issuer hashes, a timestamp's messageImprint. The XOFs (SHAKE) have
   * no single length and are absent. */
  DIGEST_OCTETS: { sha1: 20, sha256: 32, sha384: 48, sha512: 64, "sha3-256": 32, "sha3-512": 64 },
  /** @internal The digests a verify path refuses by default and admits only under an explicit
   *  opt-in, by the OID registry's name, with the WebCrypto hash name each maps to. A digest is weak
   *  once a collision is reachable, which breaks the binding of every structure that carries "the
   *  hash of X": a signature's message digest, a timestamp's messageImprint, an ESS certificate
   *  identifier. Membership is defined once here, so a path that refuses one refuses all of them and
   *  a path that admits them under an opt-in admits the same set. A digest no path will compute at
   *  all is not listed; it is absent from DIGEST_HASH instead. */
  WEAK_DIGESTS: { sha1: "SHA-1" },
  /** @internal The digests an RFC 3161 message imprint may name in this build, by the OID registry's
   *  name, with the node name each computes under. One table for the whole timestamp round trip: a
   *  verb that TAKES an imprint, a verb that attaches a token over one, and the verifier that reads
   *  it all answer from this, so none of them can produce an imprint another would refuse. SHA-1 is
   *  listed because archived tokens carry it and the verifier admits it under an explicit opt-in;
   *  WEAK_DIGESTS is what decides that, not absence from here. */
  TIMESTAMP_IMPRINT_DIGESTS: { sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512" },
});

/** @internal Each inner table is looked up by a name a certificate supplies, so it answers from
 * its own entries alone rather than from whatever Object.prototype carries under that name. */
Object.keys(NAMES).forEach(function (k) {
  NAMES[k] = Object.freeze(Object.assign(Object.create(null), NAMES[k]));
});
Object.freeze(NAMES);

var VERSION = require("../package.json").version;

/** @internal Frozen, because these tables are read BY NAME at call time to decide an admission.
 *  `cms.sign` asks `NAMES.WEAK_DIGESTS` whether a digest is weak and `NAMES.TIMESTAMP_IMPRINT_DIGESTS`
 *  whether one is permitted at all, so a caller able to assign `constants.NAMES` a copy with an empty
 *  weak list turns the refusal off and a SHA-1 timestamp imprint is accepted. Freezing the tables
 *  alone left the PROPERTIES naming them writable, which is the same hole one level out. */
module.exports = Object.freeze({
  TIME:    TIME,
  BYTES:   BYTES,
  LIMITS:  LIMITS,
  NAMES:   NAMES,
  version: VERSION,
});
