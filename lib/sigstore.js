// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module pki.sigstore
 * @nav        Supply chain
 * @title      Sigstore
 * @fullname   Sigstore bundles: keyless signing and provenance
 * @intro Zero-dependency verifier for a Sigstore bundle, the exact artifact
 *   `npm publish --provenance` produces and the npm registry serves at its
 *   attestations API. A bundle is a keyless (Fulcio) signature with a Rekor
 *   transparency-log inclusion proof, over one of two content arms: a DSSE-wrapped
 *   in-toto attestation, which `cosign attest` and npm provenance produce, or a
 *   message signature over an artifact's own bytes, which `cosign sign-blob`
 *   produces. `verifyBundle` composes five fail-closed legs against caller-supplied
 *   trust material (the Fulcio CA roots + Rekor log keys, never trusted from the
 *   bundle): the signature under the Fulcio leaf key, over the DSSE PAE preimage or
 *   over the artifact `opts.artifact` supplies; the Fulcio certificate chain,
 *   validated as of the Rekor log time (the cert is ephemeral, ~10 minutes); the
 *   Rekor inclusion proof folded to a Rekor-signed tree root; the log entry binding
 *   to this exact signature and certificate; and the artifact binding, which is the
 *   in-toto subject digest the caller confirms for a DSSE bundle and the entry's own
 *   authenticated hash for a message signature. Verify-only and offline: every input
 *   is in the bundle or a caller argument. Reuses the shipped X.509 parser, RFC 5280
 *   path validator, RFC 9162 Merkle verifier, and native crypto engine; the net-new
 *   codecs are the DSSE PAE byte-builder and a fail-closed JSON bundle reader.
 * @spec DSSE, Sigstore bundle v0.3, RFC 9162, SLSA provenance v1
 * @card Verify an npm --provenance Sigstore bundle offline (DSSE + Fulcio + Rekor + SLSA).
 */

var frameworkError = require("./framework-error");
var constants = require("./constants");
var asn1 = require("./asn1-der");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var x509 = require("./schema-x509");
var pkix = require("./schema-pkix");
var pathValidate = require("./path-validate");
var merkle = require("./merkle");
var tlog = require("./tlog");
var tsp = require("./tsp-sign");
var oid = require("./oid");
var ct = require("./ct");
var edwardsPoint = require("./edwards-point");
/** @internal The four verdicts this verifier trusts another module for, captured at load. Each module
 * exports an ordinary object, so a property fetched at the moment of the call is replaceable: one
 * answering `verified: true` passes a checkpoint nothing signed, and the same holds for the timestamp,
 * the embedded SCT and the certification path. */
var _tlogParseNote = tlog.parseNote;
var _tlogVerifyCheckpoint = tlog.verifyCheckpoint;
var _tspVerify = tsp.verify;
var _ctVerifySct = ct.verifySct;
var _pathBuild = pathValidate.build;

/** @internal The operations this module decides with, taken at load. The bundle copy every later
 * check runs on settles what is verified, so which function answers "what does this object own" and
 * "what does it hold" is fixed before any caller code runs; one replaced after this module loads
 * would otherwise be asked at the moment of the call. An emptied key list alone turns a bundle into
 * one carrying no content arm. */
var _ownNames = intrinsic.getOwnPropertyNames;
var _ownDescriptor = intrinsic.getOwnPropertyDescriptor;
var _isArray = intrinsic.isArray;
var _create = intrinsic.create;
var _assign = intrinsic.assign;
var _freeze = intrinsic.freeze;
var _stringOf = intrinsic.String;
var _numberOf = intrinsic.Number;
var _bigIntOf = intrinsic.BigInt;
/** @internal The largest log index the verdict's `logIndex` can carry without losing precision, since
 *  that field is a number while a tree index is a BigInt. One above it is reported as no index rather
 *  than as a value a caller would read as exact. */
var _MAX_SAFE_BIGINT = _bigIntOf(Number.MAX_SAFE_INTEGER);
var _Date = intrinsic.Date;
var _dateParse = intrinsic.dateParse;
var _isNaN = intrinsic.numberIsNaN;
/** @internal Whether an object OWNS a name. The oneof rules are written on this question, so a
 * replacement answering no for one arm hides it and a bundle setting two is read as setting one. */
var _hasOwn = intrinsic.hasOwn;
var _isFiniteNumber = intrinsic.numberIsFinite;
var _isSafeInt = intrinsic.isSafeInteger;
var _isBuffer = intrinsic.isBuffer;
var _bufferFrom = intrinsic.bufferFrom;
var _bufferConcat = intrinsic.bufferConcat;
var _bufToString = intrinsic.bufToString;
var _bufferEquals = intrinsic.bufferEquals;
var _subarray = intrinsic.subarray;
var _bufIndexOf = intrinsic.uncurry(Buffer.prototype.indexOf);
/** @internal The canonical form a Rekor signed entry timestamp is verified over. A replacement
 * writing different bytes decides what that signature is checked against. */
var _jsonStringify = intrinsic.stringify;
/** @internal Every field the copy holds is DEFINED as its own, never assigned. An assignment consults
 * the target's prototype for a setter, and something that installs one sees each field the copy
 * writes and can hand back a different one, so a malformed value arrives valid and the checks read
 * what the caller never sent. Defining reaches no prototype. */
var _defineProp = intrinsic.defineProperty;
var _isFiniteNum = intrinsic.isFinite;
/** @internal Uncurried, so the copy reads a character's code through the operation taken at load
 * rather than through whatever the string it is walking offers under that name. What a character
 * costs decides whether a bundle passes the size limit. */
var _charCodeAt = intrinsic.uncurry(String.prototype.charCodeAt);
var _charAt = intrinsic.uncurry(String.prototype.charAt);
var _strSlice = intrinsic.uncurry(String.prototype.slice);
var _strIndexOf = intrinsic.stringIndexOf;
var _split = intrinsic.uncurry(String.prototype.split);
var _join = intrinsic.join;
var _map = intrinsic.map;
var _forEach = intrinsic.forEach;
var _filter = intrinsic.filter;
var _arraySlice = intrinsic.arraySlice;
var _fromCharCode = intrinsic.fromCharCode;

var C = constants;
var SigstoreError = frameworkError.SigstoreError;
function _err(code, message, cause) { return new SigstoreError(code, message, cause); }

/** @internal Whether a oneof arm is PRESENT, which is not the same as whether it is truthy. A bundle
 * setting an arm to false or to an empty string has set it: reading presence as truthiness lets a
 * second arm sit beside the one being read, which is the state the oneof rule exists to refuse. Own
 * properties only, so a polluted prototype cannot conjure an arm the bundle does not carry. */
function _armPresent(obj, name) {
  return !!obj && typeof obj === "object" &&
    _hasOwn(obj, name) && obj[name] !== undefined && obj[name] !== null;
}

/** @internal The HashAlgorithm enum members a message signature may name its digest under, keyed by
 * the name protojson writes. All five members that name an algorithm are here, the two SHA-3
 * members included: they
 * are marked deprecated, which says a producer should not choose one, not that a bundle carrying one
 * is malformed, and this digest names its own algorithm independently of the one the log entry
 * records. A member this table does not carry is refused rather than mapped by guessing at its name,
 * so a member added to the enum later cannot be read as one of these.
 * HASH_ALGORITHM_UNSPECIFIED is absent for the reason it exists: it names no algorithm. */
var _HASH_BY_ENUM = _freeze(_assign(_create(null), {
  SHA2_256: { node: "sha256", bytes: 32 },
  SHA2_384: { node: "sha384", bytes: 48 },
  SHA2_512: { node: "sha512", bytes: 64 },
  SHA3_256: { node: "sha3-256", bytes: 32 },
  SHA3_384: { node: "sha3-384", bytes: 48 },
}));

/** @internal The same members under the numbers the enum assigns them. The JSON mapping states that
 * a parser "accept[s] both enum names and integer values", so a bundle naming its digest algorithm as
 * 1 is one a conforming producer may write and this reads it as the name it stands for. Zero is
 * absent for the reason the name it belongs to is: HASH_ALGORITHM_UNSPECIFIED names no algorithm. */
var _HASH_BY_NUMBER = _freeze(_assign(_create(null), {
  1: _HASH_BY_ENUM.SHA2_256,
  2: _HASH_BY_ENUM.SHA2_384,
  3: _HASH_BY_ENUM.SHA2_512,
  4: _HASH_BY_ENUM.SHA3_256,
  5: _HASH_BY_ENUM.SHA3_384,
}));

/** @internal The algorithm a HashAlgorithm field names, in either encoding, or null when it names
 * none this build verifies under. A number that is not one of the members is refused rather than
 * rounded or coerced into one. */
function _hashOf(algorithm) {
  if (typeof algorithm === "string") return _HASH_BY_ENUM[algorithm] || null;
  if (typeof algorithm === "number" && _isSafeInt(algorithm)) {
    return _HASH_BY_NUMBER[algorithm] || null;
  }
  return null;
}

/** @internal The same three algorithms keyed the way a hashedrekord names them. The entry is the
 * authenticated statement of what was signed, so its algorithm is the one the artifact is digested
 * under; the schema enumerates exactly these three. */
/** @internal The signing-key algorithm a Rekor v0.0.2 entry's `keyDetails` names, as the OID the
 * leaf's SubjectPublicKeyInfo would carry for it. The entry's statement about the key is held to the
 * key rather than read in its place, since a verifier that took the declared algorithm could be told
 * one thing while the signature was made with another. A name outside this table is refused rather
 * than passed over, because passing over it would accept the statement unchecked. */
/** @internal What a Rekor `keyDetails` name STATES about the signing key. The name carries more than a
 * key family: an ECDSA one names its curve and an RSA one its modulus size, and every NIST curve shares
 * the `ecPublicKey` OID while every RSA size shares `rsaEncryption`. So holding the entry to the family
 * alone leaves the rest of its own statement unchecked, and an entry can claim P-384 with SHA-384 over a
 * P-256 key that signed with SHA-256. `curve` is the named-curve OID the SubjectPublicKeyInfo parameters
 * must carry, and `bits` the exact modulus size the name states. */
var _KEY_DETAILS_ALG = _freeze(_assign(_create(null), {
  PKIX_ECDSA_P256_SHA_256: { oid: "ecPublicKey", curve: "prime256v1" },
  PKIX_ECDSA_P384_SHA_384: { oid: "ecPublicKey", curve: "secp384r1" },
  PKIX_ECDSA_P521_SHA_512: { oid: "ecPublicKey", curve: "secp521r1" },
  PKIX_ED25519: { oid: "Ed25519" },
  PKIX_RSA_PKCS1V15_2048_SHA256: { oid: "rsaEncryption", bits: 2048 },
  PKIX_RSA_PKCS1V15_3072_SHA256: { oid: "rsaEncryption", bits: 3072 },
  PKIX_RSA_PKCS1V15_4096_SHA256: { oid: "rsaEncryption", bits: 4096 },
}));

/** @internal Names this build RECOGNIZES but cannot verify a signature under, mapped to the scheme it
 * would otherwise have used. A `keyDetails` name states a signature scheme as well as a key, and
 * signatures here are checked with RSA PKCS#1 v1.5 and ordinary Ed25519. So an entry declaring RSA-PSS
 * would have had a PKCS#1 v1.5 signature accepted for it, and one declaring Ed25519ph an ordinary
 * Ed25519 signature: the declaration would be read and then not honored, which is the one outcome a
 * declaration must never have. They are refused instead, and refused by NAME so the message says which
 * scheme is missing rather than reporting an unknown algorithm.
 *
 * Re-open condition: each becomes a row in the table above once its scheme is carried into signature
 * verification. RSA-PSS needs the padding and salt length threaded from the entry to the verify call;
 * Ed25519ph needs a pre-hashed Ed25519 the runtime does not currently offer. */
var _KEY_DETAILS_UNVERIFIABLE = _freeze(_assign(_create(null), {
  PKIX_ED25519_PH: "Ed25519ph, a pre-hashed Ed25519",
  PKIX_RSA_PSS_2048_SHA256: "RSASSA-PSS",
  PKIX_RSA_PSS_3072_SHA256: "RSASSA-PSS",
  PKIX_RSA_PSS_4096_SHA256: "RSASSA-PSS",
}));

/** @internal The rest of what a `keyDetails` name states, held to the key. The family OID is compared by
 * the caller; this is the curve an ECDSA name carries and the modulus size an RSA name carries, neither of
 * which the OID distinguishes. An Ed25519 name states nothing further, its OID being the whole algorithm.
 * A name whose parameters the key does not match is `entry-mismatch`, the same verdict as a family that
 * does not match: the entry describes a key other than the one in the bundle either way. */
function _assertKeyDetailsParameters(want, leafSpki, declared) {
  if (want.curve !== undefined) {
    var params = leafSpki.algorithm.parameters;
    var named = null;
    if (params !== null && params !== undefined) {
      try { named = asn1.read.oid(asn1.decode(params)); }
      catch (_e) { named = null; }   // allow:swallow-unverified -- parameters this build cannot read name no curve, and the mismatch below is then the verdict
    }
    if (named !== oid.byName(want.curve)) {
      throw _err("sigstore/entry-mismatch", "the Rekor entry states the signing key is " +
        guard.text.showValue(declared) + ", whose curve is " + want.curve +
        ", while the bundle's leaf key is on " +
        (named === null ? "no curve this build reads" : guard.text.showValue(oid.name(named) || named)));
    }
  }
  if (want.bits !== undefined) {
    var bits;
    try {
      bits = guard.crypto.keyDetails(
        guard.crypto.publicKey({ key: leafSpki.bytes, format: "der", type: "spki" })).modulusLength;
    } catch (_e) { bits = null; }   // allow:swallow-unverified -- a key that will not import has no modulus size to match, and the mismatch below is the verdict
    if (bits !== want.bits) {
      throw _err("sigstore/entry-mismatch", "the Rekor entry states the signing key is " +
        guard.text.showValue(declared) + ", which is " + want.bits + " bits, while the bundle's leaf key is " +
        (bits === null ? "not an RSA key this build reads" : bits + " bits"));
    }
  }
}

var _HASH_BY_REKOR = _freeze(_assign(_create(null), {
  sha256: { node: "sha256", bytes: 32 },
  sha384: { node: "sha384", bytes: 48 },
  sha512: { node: "sha512", bytes: 64 },
}));

var JSON_MAX = C.LIMITS.JSON_MAX_BYTES;

/** @internal How deeply a bundle may nest, stated once and read by both routes into it. A bundle
 * given as text and the same bundle given as an object are the same document, so a limit either one
 * applied alone would admit it one way and refuse it the other. */
var BUNDLE_MAX_DEPTH = 64;

/** @internal The bundle members read as integers, and so the members whose number tokens must denote
 *  exactly the integer they are read as. Each goes into the canonical form a signed entry timestamp
 *  covers, so a rounding spelling verifies under the log's signature while naming another value.
 *
 *  Named individually because this reader also parses the in-toto statement, whose `predicate` is
 *  arbitrary JSON by specification and may legitimately carry fractional numbers. A rule over every
 *  number in the document would refuse a conforming attestation. */
var EXACT_INTEGER_BUNDLE_MEMBERS = intrinsic.assign(intrinsic.create(null), {
  logIndex: 1, integratedTime: 1, treeSize: 1,
});

var SP = _bufferFrom(" ", "ascii");
var DSSEV1 = _bufferFrom("DSSEv1", "ascii");
var _EM_DASH = _fromCharCode(0x2014);

function _stripTrailingEquals(s) {
  var i = s.length;
  while (i > 0 && _charAt(s, i - 1) === "=") i -= 1;
  return _strSlice(s, 0, i);
}

var _BUNDLE_MEDIA_TYPES = _assign(_create(null), {
  "application/vnd.dev.sigstore.bundle.v0.1+json": 1,
  "application/vnd.dev.sigstore.bundle.v0.2+json": 1,
  "application/vnd.dev.sigstore.bundle.v0.3+json": 1,
  "application/vnd.dev.sigstore.bundle+json;version=0.1": 1,
  "application/vnd.dev.sigstore.bundle+json;version=0.2": 1,
  "application/vnd.dev.sigstore.bundle+json;version=0.3": 1
});
function _isBundleMediaType(mt) {
  return typeof mt === "string" && _hasOwn(_BUNDLE_MEDIA_TYPES, mt);
}

/** @internal `exactIntegerMembers` is passed by the CALLER, because this helper reads two different
 *  documents and only one of them has members whose numbers mean an integer.
 *
 *  The bundle's `logIndex`, `integratedTime` and `treeSize` enter the canonical form a signed entry
 *  timestamp covers, so a spelling that rounds to a different value than it denotes verifies while the
 *  value reported is not the one the log signed, and `1.0000000000000001` converts to the Number 1 so no
 *  check made after conversion can tell.
 *
 *  The in-toto STATEMENT carries none: its `predicate` is arbitrary JSON by specification, so a predicate
 *  is passed no policy at all. Naming members here instead would constrain a predicate field for merely
 *  sharing a name with log metadata, and `predicate: { integratedTime: 0.5 }` is as conforming as
 *  `predicate: { score: 0.5 }`. A document-wide rule and a name-matched one fail the same way; what the
 *  rule has to follow is which DOCUMENT is being read. */
function _jsonParse(input, code, label, exactMembers) {
  return guard.json.parse(input, _err, {
    maxBytes: JSON_MAX, maxDepth: BUNDLE_MAX_DEPTH,
    exactIntegerMembers: exactMembers,
    badJson: code, tooDeep: code, duplicateMember: code, tooLarge: code, badInput: code, label: label,
  });
}


/**
 * @primitive pki.sigstore.pae
 * @signature pki.sigstore.pae(payloadType, payloadBytes) -> Buffer
 * @since 0.2.3
 * @status stable
 * @spec DSSE
 * @related pki.sigstore.verifyBundle
 *
 * The DSSE Pre-Authentication Encoding: `"DSSEv1" SP LEN(type) SP type SP
 * LEN(body) SP body`, where `LEN` is the ASCII-decimal byte length (no leading
 * zeros) and `type` is the UTF-8 `payloadType`. This is the exact preimage a DSSE
 * signature covers; `LEN` is over the decoded body byte length, never the base64
 * length. Any deviation is a signature-verify bypass.
 *
 * @example
 *   var b = pki.sigstore.pae("application/vnd.in-toto+json", Buffer.from("{}"));
 *   b.slice(0, 6).toString(); // "DSSEv1"
 */
function pae(payloadType, payloadBytes) {
  if (typeof payloadType !== "string") throw new TypeError("pae: payloadType must be a string");
  var type = _bufferFrom(payloadType, "utf8");
  var body = _isBuffer(payloadBytes) ? payloadBytes : _bufferFrom(payloadBytes || []);
  return _bufferConcat([
    DSSEV1, SP,
    _bufferFrom(_stringOf(type.length), "ascii"), SP, type, SP,
    _bufferFrom(_stringOf(body.length), "ascii"), SP, body,
  ]);
}


function _b64(s, label) {
  if (typeof s !== "string") throw _err("sigstore/bad-bundle", label + " must be a base64 string");
  var urlSafe = _strIndexOf(s, "-") !== -1 || _strIndexOf(s, "_") !== -1;
  var enc = urlSafe ? "base64url" : "base64";
  var buf = _bufferFrom(s, enc);
  if (_stripTrailingEquals(_bufToString(buf, enc)) !== _stripTrailingEquals(s)) {
    throw _err("sigstore/bad-bundle", label + " is not canonical base64");
  }
  return buf;
}


/**
 * @primitive pki.sigstore.parseBundle
 * @signature pki.sigstore.parseBundle(input) -> bundle
 * @since 0.2.3
 * @status stable
 * @spec Sigstore bundle v0.3
 * @related pki.sigstore.verifyBundle
 *
 * Decode + structurally validate a Sigstore bundle (a JSON object, string, or
 * Buffer) fail-closed: a non-object, malformed JSON, an oversize input, an
 * unknown `mediaType`, or a missing required member throws a typed
 * `sigstore/bad-bundle` / `sigstore/bad-bundle-version`. Returns the validated
 * bundle (structure only, no cryptographic verification).
 *
 * An object is copied into plain data and read back before any rule runs on it,
 * and the copy is what comes back, so a caller reads what was checked. A field
 * reached through an accessor is refused rather than called, and so is a value
 * JSON does not carry: a bundle is data, and a field that computes its value can
 * remove another the walk has already counted. `pki.sigstore.verifyBundle` takes
 * the same copy, so the two verbs cannot answer differently about one bundle.
 *
 * @example
 *   // requires: `bundle` -- a Sigstore bundle as cosign or npm provenance emits it
 *   // (the JSON object, a JSON string, or its raw bytes)
 *   var b = pki.sigstore.parseBundle(bundle);
 *   b.mediaType; // "application/vnd.dev.sigstore.bundle.v0.3+json"
 */
function parseBundle(input) {
  var obj;
  if (_isBuffer(input) || typeof input === "string") {
    obj = _jsonParse(input, "sigstore/bad-bundle", "bundle", EXACT_INTEGER_BUNDLE_MEMBERS);
  } else if (input && typeof input === "object") {
    /** @internal An object is copied and read back before a single rule runs on it, so this verb
     * decides what the verifying one decides. Checking the caller's object in place would run its
     * accessors, and one of those can remove a field a check has already counted: a bundle owning
     * two content arms passes the oneof rule when reading the first deletes the second. */
    obj = _snapshotBundle(input);
  } else {
    throw _err("sigstore/bad-bundle", "bundle must be a JSON object, string, or Buffer");
  }
  if (!obj || typeof obj !== "object" || _isArray(obj)) throw _err("sigstore/bad-bundle", "bundle must be a JSON object");
  var mt = obj.mediaType;
  if (!_isBundleMediaType(mt)) {
    throw _err("sigstore/bad-bundle-version", "unsupported or unknown bundle media type: " + (mt === undefined ? "(none)" : guard.text.showValue(mt)));
  }
  if (!obj.verificationMaterial || typeof obj.verificationMaterial !== "object") {
    throw _err("sigstore/bad-bundle", "bundle is missing verificationMaterial");
  }
  _assertMaterialOneOf(obj.verificationMaterial);
  _assertContentOneOf(obj);
  if (_armPresent(obj, "messageSignature")) {
    _parseMessageSignature(obj.messageSignature);
    return obj;
  }
  if (!obj.dsseEnvelope || typeof obj.dsseEnvelope !== "object") {
    throw _err("sigstore/bad-bundle", "bundle is missing a dsseEnvelope");
  }
  var d = obj.dsseEnvelope;
  if (typeof d.payload !== "string" || typeof d.payloadType !== "string" || !_isArray(d.signatures) || !d.signatures.length ||
      !d.signatures[0] || typeof d.signatures[0] !== "object" || typeof d.signatures[0].sig !== "string") {
    throw _err("sigstore/bad-dsse", "the DSSE envelope is missing a required field (payload / payloadType / signatures[].sig)");
  }
  /** @internal The bundle specification states this on the producer and again on the verifier: an
   * envelope in a bundle carries exactly one signature, and a verifier rejects one whose count is
   * not one. Only `signatures[0]` is ever read, so admitting a second would return a verdict that
   * says nothing about content the envelope carries. */
  if (d.signatures.length !== 1) {
    throw _err("sigstore/bad-dsse", "a bundle's DSSE envelope carries exactly one signature; this one carries " + d.signatures.length);
  }
  return obj;
}

/** @internal The bundle's content is a protobuf oneof, so a bundle setting both arms is malformed
 * and is refused rather than read as whichever arm this build happens to support: verifying the
 * envelope and passing over the other arm reports a verdict that says nothing about content the
 * bundle carries. */
function _assertContentOneOf(obj) {
  if (_armPresent(obj, "messageSignature") && _armPresent(obj, "dsseEnvelope")) {
    throw _err("sigstore/bad-bundle", "bundle carries both dsse_envelope and message_signature; the bundle content is a oneof and exactly one arm may be present");
  }
}

/** @internal The verification material's certificate is a oneof of the same kind. Both arms set draws
 * the leaf from one and the chain it is validated through from the other, so the certificate whose
 * key is checked and the certificates it is checked through come from different statements about the
 * same signer. The two refusals are separate because a caller can act on one and not the other. */
function _assertMaterialOneOf(vm) {
  var arms = 0;
  if (_armPresent(vm, "certificate")) arms++;
  if (_armPresent(vm, "x509CertificateChain")) arms++;
  if (_armPresent(vm, "publicKey")) arms++;
  if (arms > 1) {
    throw _err("sigstore/bad-bundle", "verificationMaterial carries more than one of certificate, x509CertificateChain and publicKey; it is a oneof and exactly one arm may be present");
  }
}

/** @internal The bytes a string costs in the JSON a document would be written as, charged while it is
 * scanned so a long one is refused part-way rather than measured whole. Counted as JSON writes it: an
 * escape costs the characters it takes, a character outside ASCII costs its UTF-8 bytes, a surrogate
 * pair costs the four its code point takes, and an unpaired surrogate costs the six a \u escape
 * takes. Charging the string's own length instead charges UTF-16 units, which is fewer than the text
 * form for anything escaped or non-ASCII, and would admit an object the same document as text is
 * refused for. Scanned by character code, since a pattern here would be matched through a replaceable
 * protocol. */
function _chargeString(budget, s) {
  _charge(budget, 2);
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    var cost;
    if (c === 0x22 || c === 0x5c) cost = 2;
    else if (c === 0x08 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d) cost = 2;
    else if (c < 0x20) cost = 6;
    else if (c < 0x80) cost = 1;
    else if (c < 0x800) cost = 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      var next = i + 1 < s.length ? _charCodeAt(s, i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) { cost = 4; i++; } else { cost = 6; }
    } else if (c >= 0xdc00 && c <= 0xdfff) { cost = 6; } else { cost = 3; }
    _charge(budget, cost);
  }
}

/** @internal A bundle field read as a number, without asking the value to convert itself. A log entry
 * carries its time and index as JSON numbers, and a document may write either as a string, so both
 * are read; anything else is not a number and reads as one that is not finite, which the caller of
 * this already refuses. Converting an arbitrary value would ask it for a primitive, and a value that
 * has no way to give one throws where this module's contract is a typed refusal. */
function _numOf(v) {
  var t = typeof v;
  if (t === "number") return v;
  if (t === "string" || t === "boolean") return _numberOf(v);
  return NaN;
}

/** @internal Charge the copy's running size, refusing the moment it passes what the reader admits.
 * What is counted is the size the same document costs as text, exactly: the punctuation JSON writes
 * around a value, the digits a number takes, and the bytes a string takes once escaped. Counting
 * less would admit an object the text reader refuses; counting more would refuse one it admits. */
function _charge(budget, cost) {
  budget.n += cost;
  if (budget.n > JSON_MAX) {
    throw _err("sigstore/bad-bundle", "the bundle is larger than the " + JSON_MAX + " byte limit");
  }
}

/** @internal Bound the WALK, which is a separate question from the size. A property whose value is
 * skipped costs the walk a step while costing the document nothing, so a structure made of them is
 * bounded here rather than by the byte count, which would have to overstate the document to do it. */
function _step(budget) {
  budget.steps++;
  if (budget.steps > JSON_MAX) {
    throw _err("sigstore/bad-bundle", "the bundle holds more values than a bundle of the maximum size can");
  }
}

/** @internal One property of the caller's structure, copied. Taken from the property's DESCRIPTOR,
 * which does not run an accessor, and an accessor is refused rather than called. A bundle is data; a
 * field that computes its value is not one. Reading through the object would run the caller's code in
 * the middle of the walk, and that code can change the object being walked: a getter on one property
 * deleting another leaves a key this already listed reading as absent, so an object carrying two
 * content arms would be copied with one. Not calling anything is what makes that unreachable, rather
 * than another rule about what a second read may say. Named properties and array elements both come
 * through here, because an indexed accessor runs the same code a named one does.
 * Returns `undefined` for a property that is absent or holds `undefined`, which is what a bundle
 * without that field means. */
function _valueOf(obj, key, depth, budget) {
  var d = _ownDescriptor(obj, key);
  if (d === undefined) return undefined;
  if (typeof d.get === "function" || typeof d.set === "function") {
    throw _err("sigstore/bad-bundle", "the bundle reaches " + guard.text.showValue(key) +
      " through an accessor rather than holding a value; a bundle is data");
  }
  if (d.value === undefined) return undefined;
  return _plainCopy(d.value, depth + 1, budget);
}

/** @internal A bundle object copied into plain data, reading each own enumerable property EXACTLY
 * ONCE. That single read is the whole guarantee: an accessor has no second answer to give, so no two
 * observations of the same field can disagree and no check can be shown one value while another is
 * used. Serializing the object instead would read it a second time, which is how a field could be
 * checked in one place and used in another.
 * A value JSON does not carry is refused rather than skipped. Skipping is what serializing does, and
 * a dropped value turns a bundle setting two content arms into one setting a single arm: a refusal
 * sanitized into an accept. A bundle is JSON data, so a function, a symbol or a non-finite number
 * anywhere in it means the object is not one. `undefined` is the exception and is skipped, since that
 * is what a bundle absent a field means and what the presence test already reads it as. */
function _plainCopy(v, depth, budget) {
  /** @internal The size the copy would serialize to, charged AS IT IS BUILT so the refusal comes
   * before the allocation rather than after it. Two shapes both need this and neither is bounded by
   * a depth limit: one sub-object shared between two properties is copied twice, so a few hundred
   * bytes describes hundreds of millions of values, and a modest array of long strings is a handful
   * of values holding tens of megabytes. Each value is charged what JSON writes it as, so the object
   * path admits and refuses exactly what the text path does. */
  _step(budget);
  if (depth > BUNDLE_MAX_DEPTH) {
    throw _err("sigstore/bad-bundle", "the bundle nests deeper than " + BUNDLE_MAX_DEPTH + " levels");
  }
  if (v === null) { _charge(budget, 4); return null; }
  var t = typeof v;
  if (t === "string") { _chargeString(budget, v); return v; }
  if (t === "boolean") { _charge(budget, v ? 4 : 5); return v; }
  if (t === "number") {
    if (!_isFiniteNum(v)) throw _err("sigstore/bad-bundle", "the bundle carries a number JSON cannot represent");
    /** @internal A finite number is written by JSON exactly as the language writes it, so the digits
     * it takes are the bytes it costs. One in exponent form is long and would otherwise be counted
     * as a single byte. */
    _charge(budget, _stringOf(v).length);
    return v;
  }
  if (t !== "object") {
    throw _err("sigstore/bad-bundle", "the bundle carries a " + t + " where JSON carries only objects, arrays, strings, numbers, booleans and null");
  }
  /** @internal The two brackets or braces this value is written between. */
  _charge(budget, 2);
  var out, i;
  if (_isArray(v)) {
    out = [];
    for (i = 0; i < v.length; i++) {
      if (i > 0) _charge(budget, 1);
      /** @internal An element is a property, and is taken the same way a named one is. An indexed
       * accessor runs the caller's code exactly as a named accessor does, and can do the same thing
       * with it: deleting a content arm the walk has already listed. A hole is written as null, and
       * costs what null costs. */
      var el = _valueOf(v, _stringOf(i), depth, budget);
      if (el === undefined) _charge(budget, 4);
      _defineProp(out, _stringOf(out.length), { value: el, writable: true, enumerable: true, configurable: true });
    }
    return out;
  }
  /** @internal Built with no prototype, so a property named __proto__ is copied as a field of that
   * name. Assigning it onto an ordinary object runs the inherited setter instead, which sets the
   * copy's prototype rather than one of its fields: an object owning nothing but __proto__ would
   * then read as whatever it holds, and the same document as JSON text is refused. The reader this
   * module parses text with states the same rule, so both routes agree. */
  out = _create(null);
  /** @internal EVERY own string-keyed property, not only the enumerable ones, because that is what
   * the presence test the oneof rules are built on reads. Enumerating a narrower set than the test
   * does is how a second content arm gets counted where the bundle is parsed and dropped where it is
   * copied, which is a refusal turned into an acceptance. */
  var keys = _ownNames(v);
  var kept = 0;
  for (i = 0; i < keys.length; i++) {
    /** @internal Every enumerated property costs the walk a step, whether or not its value is kept.
     * Its SIZE is charged only if it is kept, since JSON omits a property whose value is not
     * written and charging one would refuse a document the text reader admits. */
    _step(budget);
    /** @internal Taken from the property's DESCRIPTOR, which does not run an accessor, and an
     * accessor is refused rather than called. A bundle is data; a field that computes its value is
     * not one. Reading through the object would run the caller's code in the middle of the walk,
     * and that code can change the object being walked: a getter on one property deleting another
     * leaves a key this already listed reading as absent, so an object carrying two content arms
     * would be copied with one. Not calling anything is what makes that unreachable, rather than
     * another rule about what a second read may say. */
    var val = _valueOf(v, keys[i], depth, budget);
    if (val === undefined) continue;
    /** @internal What JSON writes around a kept property: the comma before it once one has been
     * written, its name in quotes, and the colon. */
    if (kept > 0) _charge(budget, 1);
    _chargeString(budget, keys[i]);
    _charge(budget, 1);
    kept++;
    _defineProp(out, keys[i], { value: val, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** @internal The bundle a verdict is computed from: JSON text as it came, or an object copied once
 * into plain data and re-read through the same reader, so the caps that bound a text bundle bound an
 * object one too. Every check below runs on that copy and none of them consults the original again,
 * which is what makes the verdict a statement about one fixed set of bytes.
 * The scope this cannot reach, stated so it is not mistaken for an oversight: an exotic object whose
 * own descriptors say one thing while a direct property read says another, which a Proxy can be
 * written to do. There is no truer answer to prefer between the two, and the verdict describes the
 * one the copy took, so it remains a statement about what was actually verified. A caller comparing
 * a separate parseBundle of the same object may see the other answer. */
function _snapshotBundle(bundle) {
  /** @internal The copy IS the snapshot. It is plain data already, and the size and depth the reader
   * bounds a text bundle by were charged while it was built, so serializing it and reading it back
   * would repeat work that is already done. It would also put a step between the copy and the checks
   * that is not this module's: a serializer replaced after this module loaded is read at the moment
   * it is called, and one that drops a field would hand the checks a bundle carrying one content arm
   * where the copy holds two. Nothing here converts the copy to text, so there is no such step.
   * Reading a caller's object runs the caller's own accessors, and one that throws must arrive as
   * this module's refusal rather than as whatever it threw: a bundle this cannot read is refused with
   * a typed error like any other it cannot read. This module's own refusals pass through unchanged,
   * so a size or depth verdict keeps its own message. */
  try {
    return _plainCopy(bundle, 0, { n: 0, steps: 0 });
  } catch (e) {
    if (e instanceof SigstoreError) throw e;
    throw _err("sigstore/bad-bundle", "the bundle object could not be read", e);
  }
}

/** @internal Which content arm a parsed bundle carries. parseBundle has already refused a bundle
 * setting both or neither, so this reads the one that is there. */
function _contentTypeOf(obj) {
  return _armPresent(obj, "messageSignature") ? "messageSignature" : "dsseEnvelope";
}

/** @internal The shape of a MessageSignature (sigstore_common.proto). `signature` is REQUIRED;
 * `message_digest` is not, and the bundle format states why: a verifier is given the artifact, so the
 * digest is a hint rather than an input. The field comment says so outright, "Clients MUST NOT attempt
 * to use this digest to verify the associated signature; it is intended solely for identification",
 * which is why nothing here derives a verification input from it. What it IS held to is describing
 * itself: an algorithm this build knows, and a digest of that algorithm's own length. */
function _parseMessageSignature(ms) {
  if (!ms || typeof ms !== "object" || _isArray(ms)) {
    throw _err("sigstore/bad-message-signature", "messageSignature is not an object");
  }
  var sig = ms.signature;
  if (typeof sig !== "string" || sig === "") {
    throw _err("sigstore/bad-message-signature", "messageSignature is missing its signature");
  }
  if (!_armPresent(ms, "messageDigest")) return { signature: sig, digestAlg: null, digest: null };
  var md = ms.messageDigest;
  if (typeof md !== "object" || _isArray(md)) {
    throw _err("sigstore/bad-message-signature", "messageSignature.messageDigest is not an object");
  }
  /** @internal Read for being a string or an integer BEFORE it is used as a key. A value whose own
   * conversion throws would otherwise escape as an untyped error out of a verb whose contract is that
   * malformed input is refused with a typed one, and a bundle is caller-supplied JSON. */
  var alg = _hashOf(md.algorithm);
  if (!alg) {
    throw _err("sigstore/bad-message-signature", "messageSignature.messageDigest names a hash algorithm this build does not verify under: " +
      (md.algorithm === undefined ? "(none)" : guard.text.showValue(md.algorithm)));
  }
  if (typeof md.digest !== "string") {
    throw _err("sigstore/bad-message-signature", "messageSignature.messageDigest is missing its digest");
  }
  var raw = _b64(md.digest, "messageSignature.messageDigest.digest");
  if (raw.length !== alg.bytes) {
    throw _err("sigstore/bad-message-signature", "messageSignature.messageDigest states " + md.algorithm +
      " and carries " + raw.length + " bytes, which that algorithm does not produce");
  }
  /** @internal The checked values are RETURNED rather than left to be read again. A bundle is a
   * caller-supplied object, so a second read of the same field is a second chance to answer
   * differently; everything downstream uses what was validated here. */
  return { signature: sig, digestAlg: alg, digest: raw };
}


function _certBytes(c, label) {
  if (!c || typeof c !== "object" || typeof c.rawBytes !== "string") throw _err("sigstore/bad-bundle", label + " is not a { rawBytes } certificate");
  return _b64(c.rawBytes, label);
}
function _leafCertDer(vm) {
  if (vm.certificate) return _certBytes(vm.certificate, "verificationMaterial.certificate");
  if (vm.x509CertificateChain && _isArray(vm.x509CertificateChain.certificates) && vm.x509CertificateChain.certificates.length) {
    return _certBytes(vm.x509CertificateChain.certificates[0], "verificationMaterial.x509CertificateChain[0]");
  }
  throw _err("sigstore/bad-bundle", "bundle has no Fulcio certificate (public_key bundles are not supported)");
}
function _chainDers(vm) {
  if (vm.x509CertificateChain && _isArray(vm.x509CertificateChain.certificates)) {
    return _map(vm.x509CertificateChain.certificates, function (c, i) { return _certBytes(c, "x509CertificateChain[" + i + "]"); });
  }
  return [_leafCertDer(vm)];
}

function _rawVerify(keyObj, data, derSig) {
  var t = guard.crypto.keyType(keyObj);
  if (t === "ed25519" || t === "ed448") {
    var edSpki = guard.crypto.exportKey(keyObj, { type: "spki", format: "der" });
    edwardsPoint.validateSpki(edSpki, t === "ed25519" ? 6 : 7, SigstoreError, "sigstore/bad-key");
    return guard.crypto.verify(null, data, keyObj, derSig);
  }
  var keyObjDetails = guard.crypto.keyDetails(keyObj);
  var crv = keyObjDetails && keyObjDetails.namedCurve;
  var hash = crv === "secp384r1" ? "sha384" : (crv === "secp521r1" ? "sha512" : "sha256");
  return guard.crypto.verify(hash, data, { key: keyObj, dsaEncoding: "der" }, derSig);
}
function _pubFromSpki(spkiDer, label) {
  var key;
  try { key = guard.crypto.publicKey({ key: spkiDer, format: "der", type: "spki" }); }
  catch (e) { throw _err("sigstore/bad-key", "invalid " + label + " public key", e); }
  var t = guard.crypto.keyType(key);
  if (t === "ed25519" || t === "ed448") {
    edwardsPoint.validateSpki(spkiDer, t === "ed25519" ? 6 : 7, SigstoreError, "sigstore/bad-key");
  }
  return key;
}
function _parseCert(der, label) {
  try { return x509.parse(der); }
  catch (e) { throw _err("sigstore/bad-certificate", "invalid " + label, e); }
}


function _sha256(buf) { return guard.crypto.digest("sha256", buf); }

function _toMs(x) {
  if (x == null) return null;
  if (typeof x === "number") return _isFiniteNumber(x) ? x : null;
  if (guard.time.isDate(x)) { var d = guard.time.instantOf(x); return _isNaN(d) ? null : d; }
  if (typeof x === "string") { var t = _dateParse(x); return _isNaN(t) ? null : t; }
  return null;
}
/** @internal A pinned validity window, resolved to milliseconds ONCE and copied off the caller's object.
 * `_inWindow` runs on both sides of an await, so a window read from the caller at each check could widen
 * between two of them. A bound that is present but not a time becomes NaN, which no comparison satisfies,
 * so an unreadable window keeps the key out exactly as reading it late did. A `validFor` that is not an
 * object imposes nothing, which is what a missing one does. */
function _normWindow(vf) {
  if (vf == null || typeof vf !== "object") return null;
  /** @internal Each bound is read from the caller ONCE, into a local, and the presence test, the conversion
   *  and the stored value all read that local. A presence test plus a conversion plus an assignment is
   *  three reads of one member, and an accessor answering the first two with a bound and the third with
   *  null would have the window discarded after it had already been parsed. */
  var rawStart = vf.start, rawEnd = vf.end;
  var s = rawStart == null ? null : _toMs(rawStart);
  var e = rawEnd == null ? null : _toMs(rawEnd);
  var out = _create(null);
  out.start = rawStart == null ? null : (s === null ? NaN : s);
  out.end = rawEnd == null ? null : (e === null ? NaN : e);
  return out;
}
/** @internal Copies a caller's bytes when they are bytes, and passes anything else through so the check
 * that owns the field still reports it. */
function _maybeSnapshot(v, label) {
  if (v == null || !guard.bytes.isByteSource(v)) return v;
  /** @internal Normalized to a byte view before it is copied. The test above admits what
   *  `guard.bytes.isByteSource` admits, which includes a DataView and an ArrayBuffer, and
   *  `guard.bytes.snapshot` takes neither, so a pinned key held as the ArrayBuffer
   *  `Response.arrayBuffer()` returns had the bundle refused for its container rather than its content.
   *  `snapshotSource` views and copies in one call, and the view shares the caller's store, so the copy
   *  is still the only allocation. */
  return guard.bytes.snapshotSource(v, _err, "sigstore/bad-input", label);
}
function _inWindow(timeMs, vf) {
  if (!vf) return true;
  if (vf.start !== null && !(timeMs >= vf.start)) return false;
  if (vf.end !== null && !(timeMs <= vf.end)) return false;
  return true;
}
/** @internal The signed tree head, verified through `pki.tlog` rather than re-implemented here. The
 * one implementation is what holds the note to the shape its specification fixes: the text ends at
 * the LAST blank line, the body is three non-empty lines, the tree size carries no leading zero, the
 * root is 32 bytes, no ASCII control byte appears outside a newline, and the signature lines are
 * capped.
 *
 * Which log signed it is the load-bearing part. The entry names its log in `logId.keyId`, and only
 * that log's key is offered to the verify, because a valid signature from a second pinned log over
 * the same tree root is a statement about that log's tree and not about this entry's. Resolving on
 * the four-byte hint alone accepted one for the other. With no `logId.keyId` the entry claims no log,
 * so there is nothing to bind and every key valid at the instant is offered.
 *
 * The key name comes from the note's own signature lines. The identifier derivation binds the name to
 * the key material for the algorithms where the name is in it, so a line that renames a key no longer
 * matches its identifier; for ECDSA the identifier is the key material alone and the binding is the
 * pinned key itself. Returns the verified checkpoint, whose size and root the fold then uses, or
 * `null` when no pinned key signed it. */
async function _verifyCheckpoint(envelope, te, rekorKeys, timeMs) {
  var claimed = te.logId && te.logId.keyId ? _b64(te.logId.keyId, "logId.keyId") : null;
  var usable = [];
  for (var i = 0; i < rekorKeys.length; i++) {
    var k = rekorKeys[i];
    if (!_inWindow(timeMs, k.validFor)) continue;
    if (claimed !== null && !(k.keyId && _bufferEquals(k.keyId, claimed))) continue;
    /** @internal The caller's own key is validated here, by the function that owns that error, so a
     * pinned key that does not parse is reported as the trust-material fault it is rather than as a
     * malformed checkpoint. */
    _pubFromSpki(k.spki, "Rekor log");
    guard.list.append(usable, k);
  }
  if (!usable.length) return null;
  var note;
  try { note = _tlogParseNote(envelope); }
  catch (e) { throw _err("sigstore/bad-checkpoint", "the checkpoint is not a well-formed signed note: " + e.message, e); }
  var seen = _create(null), names = [];
  for (var s = 0; s < note.signatures.length; s++) {
    var nm = note.signatures[s].keyName;
    if (seen[nm] === undefined) { seen[nm] = 1; guard.list.append(names, nm); }
  }
  var keys = [];
  for (var u = 0; u < usable.length; u++) {
    for (var n = 0; n < names.length; n++) guard.list.append(keys, { name: names[n], publicKey: usable[u].spki });
  }
  /** @internal Unreachable while the two steps above hold: a parsed note carries at least one
   * signature line, so `names` is never empty, and an empty `usable` already returned. It is kept
   * because the two are separate steps and a change to how names are collected should not reach a
   * verify with no candidate. */
  if (!keys.length) return null;
  var v;
  try { v = await _tlogVerifyCheckpoint(envelope, keys); }
  catch (e) {
    /** @internal A signature from a key this caller pinned that does not verify is not a malformed
     * checkpoint; it is an unattested root, which is the verdict the caller already handles. */
    if (e && e.code === "tlog/bad-signature") return null;
    throw _err("sigstore/bad-checkpoint", "the checkpoint is malformed: " + e.message, e);
  }
  return v.verified ? v : null;
}

function _verifySet(te, rekorKeys, timeMs, canonBody) {
  var promise = te.inclusionPromise;
  if (!promise || typeof promise.signedEntryTimestamp !== "string") return false;
  var keyId = te.logId && te.logId.keyId ? _b64(te.logId.keyId, "logId.keyId") : null;
  if (keyId === null) return false;
  var canonical = _jsonStringify({
    body: canonBody,
    integratedTime: _numOf(te.integratedTime),
    logID: _bufToString(keyId, "hex"),
    logIndex: _numOf(te.logIndex),
  });
  var sig = _b64(promise.signedEntryTimestamp, "signedEntryTimestamp");
  var msg = _bufferFrom(canonical, "utf8");
  /** @internal EVERY key the entry's own identifier selects is tried, not the first. A caller may
   * pin two keys carrying one identifier -- a rotated pair, or a stale entry beside a current one --
   * and stopping at the first would report "not attested" for a timestamp the second key signed.
   * That is a denial of a sound bundle rather than a security property. */
  for (var i = 0; i < rekorKeys.length; i++) {
    var k = rekorKeys[i];
    if (!_inWindow(timeMs, k.validFor)) continue;
    if (!(k.keyId && _bufferEquals(k.keyId, keyId))) continue;
    if (_rawVerify(_pubFromSpki(k.spki, "Rekor log"), msg, sig)) return true;
  }
  return false;
}

/** @internal The entry rows this build reads, keyed on the entry's OWN kind and apiVersion together.
 * A version is not a detail of a kind here: a hashedrekord v0.0.2 body names its fields differently
 * (`spec.hashedRekordV002`, a raw certificate in place of a PEM), so dispatching on the kind alone
 * would read one shape's field names out of the other and report a mismatch rather than an
 * unsupported entry. Each row states which content arm it may accompany, because an entry describing
 * a DSSE envelope says nothing about a message signature and the two must agree. */
var _ENTRY_ROWS = _freeze(_assign(_create(null), {
  "dsse@0.0.1": { contents: _freeze(_assign(_create(null), { dsseEnvelope: 1 })), bind: _bindDsseEntry, time: "set" },
  "hashedrekord@0.0.1": { contents: _freeze(_assign(_create(null), { messageSignature: 1 })), bind: _bindHashedRekordEntry, time: "set" },
  /** @internal Rekor v2 supports no DSSE entry type, so a DSSE signature is logged as a
   * hashedrekord over the hash of its PAE preimage. One row therefore serves both arms, and the
   * digest it binds differs by arm: the PAE hash for an envelope, the artifact hash for a message
   * signature. The version is part of the key because a v2 body names its fields differently from a
   * v0.0.1 one, so reading one shape's names out of the other would report a mismatch rather than an
   * unsupported entry. `time: "rfc3161"` because Rekor v2 issues no signed entry timestamp. */
  "hashedrekord@0.0.2": {
    contents: _freeze(_assign(_create(null), { dsseEnvelope: 1, messageSignature: 1 })),
    bind: _bindHashedRekordV002Entry, time: "rfc3161",
  },
}));

function _entryBody(canonBytes) {
  /** @internal A Rekor entry body carries `logIndex` and `integratedTime` the same way the bundle does,
   *  and its canonical bytes are what the entry's inclusion is proven over, so the same members apply. */
  var body = _jsonParse(canonBytes, "sigstore/bad-tlog-entry", "Rekor entry body",
    EXACT_INTEGER_BUNDLE_MEMBERS);
  if (!body || typeof body !== "object" || _isArray(body)) throw _err("sigstore/bad-tlog-entry", "the Rekor entry body is not a JSON object");
  return body;
}

/** @internal The row for an entry, refused when the body names a kind and version this build does not
 * read or one that does not go with the arm the bundle carries. */
function _entryRow(body, contentType) {
  /** @internal Both halves are read for being strings before either is joined into a key, since the
   * body is caller-supplied JSON and a value whose own conversion throws would escape untyped. */
  if (typeof body.kind !== "string" || typeof body.apiVersion !== "string") {
    throw _err("sigstore/unsupported-content", "the Rekor entry does not name its kind and apiVersion as strings");
  }
  var key = body.kind + "@" + body.apiVersion;
  var row = _ENTRY_ROWS[key];
  if (!row) {
    throw _err("sigstore/unsupported-content", "unsupported Rekor entry kind and version: " + guard.text.showValue(key));
  }
  if (row.contents[contentType] !== 1) {
    throw _err("sigstore/unsupported-content", "the Rekor entry is a " + guard.text.showValue(key) +
      " while the bundle carries a " + contentType + "; the entry and the content arm must describe the same signature");
  }
  return row;
}

function _bindDsseEntry(body, envelope, leafDer) {
  var spec = body.spec;
  if (!spec || typeof spec !== "object" || !_isArray(spec.signatures) || !spec.signatures.length ||
      !spec.signatures[0] || typeof spec.signatures[0] !== "object" || typeof spec.signatures[0].signature !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor dsse entry is missing its signature");
  }
  var envSig = _b64(envelope.signatures[0].sig, "dsseEnvelope.signatures[0].sig");
  var bodySig = _b64(spec.signatures[0].signature, "Rekor entry signature");
  if (!_bufferEquals(envSig, bodySig)) throw _err("sigstore/entry-mismatch", "the Rekor entry signature does not match the bundle signature");
  var payload = _b64(envelope.payload, "dsseEnvelope.payload");
  if (!spec.payloadHash || typeof spec.payloadHash.value !== "string") throw _err("sigstore/bad-tlog-entry", "the Rekor dsse entry is missing its payloadHash");
  if (spec.payloadHash.value !== _bufToString(_sha256(payload), "hex")) {
    throw _err("sigstore/entry-mismatch", "the Rekor entry payloadHash does not match the bundle payload");
  }
  var vf = spec.signatures[0].verifier;
  if (typeof vf !== "string") throw _err("sigstore/bad-tlog-entry", "the Rekor dsse entry is missing its verifier certificate");
  var vDer;
  try { vDer = x509.pemDecode(_bufToString(_b64(vf, "Rekor entry verifier"), "utf8"), "CERTIFICATE"); }
  catch (e) { throw _err("sigstore/bad-tlog-entry", "the Rekor entry verifier is not a valid certificate", e); }
  if (!_bufferEquals(vDer, leafDer)) throw _err("sigstore/entry-mismatch", "the Rekor entry verifier certificate does not match the bundle leaf certificate");
}

/** @internal The entry's verifier, bound to the bundle's leaf. The Rekor field is "the public key
 * that can verify the signature; this can also be an X509 code signing certificate that contains the
 * raw public key information", so an entry states one or the other and both are read. A certificate
 * binds as the same certificate; a bare key binds as the same key, which is what the entry claims
 * about it, and the certificate's own identity is settled by the chain leg rather than here. Neither
 * form is guessed at from the bytes: the armor names which one the entry wrote. */
function _bindVerifier(content, leafDer) {
  var text = _bufToString(_b64(content, "Rekor entry verifier"), "utf8");
  var vDer;
  try { vDer = x509.pemDecode(text, "CERTIFICATE"); } catch (_e) { vDer = null; } // allow:swallow-unverified the other armor is tried next and a value carrying neither is refused below
  if (vDer !== null) {
    if (!_bufferEquals(vDer, leafDer)) {
      throw _err("sigstore/entry-mismatch", "the Rekor entry verifier certificate does not match the bundle leaf certificate");
    }
    return;
  }
  var spki;
  try { spki = x509.pemDecode(text, "PUBLIC KEY"); }
  catch (e) { throw _err("sigstore/bad-tlog-entry", "the Rekor entry verifier is neither a certificate nor a public key", e); }
  var leafSpki = _parseCert(leafDer, "Fulcio leaf certificate").subjectPublicKeyInfo.bytes;
  if (!_bufferEquals(spki, _bufferFrom(leafSpki))) {
    throw _err("sigstore/entry-mismatch", "the Rekor entry verifier public key does not match the bundle leaf certificate's key");
  }
}

/** @internal Whether a string is a run of lowercase hexadecimal digits. The Rekor schema states the
 * artifact hash that way, and the comparison it feeds comes from a hex encoder that emits lowercase,
 * so an uppercase or non-hex value would compare unequal and be reported as a mismatched artifact
 * rather than as the malformed entry it is. Scanned by character code, since a pattern here would be
 * matched through a replaceable protocol. */
function _isLowerHex(s) {
  for (var i = 0; i < s.length; i++) {
    var c = _charCodeAt(s, i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return false;
  }
  return s.length > 0;
}

/** @internal The hashedrekord v0.0.1 sibling of the row above. It answers the same three questions
 * the client specification states for binding an entry to the material being verified: the signature
 * in the body is the one the bundle carries, the certificate in the body is the bundle's leaf, and
 * the body names the artifact. The third is what makes this entry worth having, because
 * `data.hash` sits inside the canonicalized body that the inclusion proof folds to a signed root,
 * while the bundle's own messageDigest is covered by no signature at all. Returns that authenticated
 * hash, which is the statement the artifact is then held to. */
function _bindHashedRekordEntry(body, ms, leafDer) {
  var spec = body.spec;
  if (!spec || typeof spec !== "object" || !spec.signature || typeof spec.signature !== "object") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord entry has no signature object");
  }
  if (typeof spec.signature.content !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord entry is missing its signature content");
  }
  var bodySig = _b64(spec.signature.content, "Rekor entry signature");
  var armSig = _b64(ms.signature, "messageSignature.signature");
  if (!_bufferEquals(armSig, bodySig)) {
    throw _err("sigstore/entry-mismatch", "the Rekor entry signature does not match the bundle signature");
  }
  var pk = spec.signature.publicKey;
  if (!pk || typeof pk !== "object" || typeof pk.content !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord entry is missing its verifier public key");
  }
  _bindVerifier(pk.content, leafDer);
  var data = spec.data;
  if (!data || typeof data !== "object" || !data.hash || typeof data.hash !== "object") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord entry has no data hash");
  }
  var alg = typeof data.hash.algorithm === "string" ? _HASH_BY_REKOR[data.hash.algorithm] : null;
  if (!alg) {
    throw _err("sigstore/bad-tlog-entry", "the Rekor entry names a hash algorithm outside the schema's own three: " +
      (data.hash.algorithm === undefined ? "(none)" : guard.text.showValue(data.hash.algorithm)));
  }
  if (typeof data.hash.value !== "string" || data.hash.value.length !== alg.bytes * 2 ||
      !_isLowerHex(data.hash.value)) {
    throw _err("sigstore/bad-tlog-entry", "the Rekor entry's artifact hash is not a lowercase hex digest of its own algorithm");
  }
  return { algorithm: data.hash.algorithm, node: alg.node, value: data.hash.value };
}

/** @internal The Rekor v2 `hashedrekord` v0.0.2 binding. Proving inclusion of some bytes says
 * nothing until those bytes are shown to describe THIS artifact and THIS signature, and the entry
 * body is what the log actually wrote rather than something reconstructed here, so the whole burden
 * falls on these comparisons. Each leg is separate because dropping any one leaves inclusion proving
 * nothing about this bundle: the signature, the certificate that made it, and the digest it was made
 * over.
 *
 * The digest differs by arm. For a DSSE envelope Rekor v2 records the hash of the PAE preimage, so it
 * is recomputed here from the bundle's own envelope; for a message signature it records the
 * artifact's digest, which the caller confirms against the bytes it supplies, exactly as the v0.0.1
 * arm does. */
function _bindHashedRekordV002Entry(body, arm, leafDer, contentType, payloadType, payload) {
  var spec = body.spec;
  if (!spec || typeof spec !== "object") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 entry has no spec");
  }
  var hr = spec.hashedRekordV002;
  if (!hr || typeof hr !== "object") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 entry has no hashedRekordV002 spec");
  }
  var sig = hr.signature;
  if (!sig || typeof sig !== "object" || typeof sig.content !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 entry is missing its signature content");
  }
  var bodySig = _b64(sig.content, "Rekor entry signature");
  var armSig = contentType === "dsseEnvelope"
    ? _b64(arm.signatures[0].sig, "dsseEnvelope.signatures[0].sig")
    : _b64(arm.signature, "messageSignature.signature");
  if (!_bufferEquals(armSig, bodySig)) {
    throw _err("sigstore/entry-mismatch", "the Rekor entry signature does not match the bundle signature");
  }
  var verifier = sig.verifier;
  if (!verifier || typeof verifier !== "object") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 entry is missing its signature verifier");
  }
  var x5 = verifier.x509Certificate;
  if (!x5 || typeof x5 !== "object" || typeof x5.rawBytes !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 verifier carries no x509Certificate rawBytes");
  }
  /** @internal A v0.0.2 verifier carries the raw certificate, where a v0.0.1 one carried PEM. */
  if (!_bufferEquals(_b64(x5.rawBytes, "verifier.x509Certificate.rawBytes"), leafDer)) {
    throw _err("sigstore/entry-mismatch", "the Rekor entry verifier certificate does not match the bundle leaf certificate");
  }
  /** @internal The entry states which algorithm the key is, and that statement is held to the key
   * itself: a declared algorithm a caller reads instead of the key's own would let the entry name one
   * thing while the signature was made with another. */
  /** @internal A declaration that is PRESENT is read, whatever its type. Entering this only for a string
   *  meant a `keyDetails` of any other type was passed over as though the entry had declared nothing, which
   *  is the looser of the two readings of one field: an unknown STRING is refused below, so a number would
   *  have been the way past every check here. Protobuf JSON permits an enum as its numeric value, so a
   *  number is a shape a real producer emits; this build reads the names, and says so. An ABSENT
   *  keyDetails is the separate case that states nothing to hold. */
  if (verifier.keyDetails !== undefined && verifier.keyDetails !== null &&
      typeof verifier.keyDetails !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor entry states a key algorithm as " +
      guard.text.showValue(verifier.keyDetails) + "; this build reads the enum by NAME, so a declaration " +
      "it cannot read is refused rather than passed over as though none had been made");
  }
  if (typeof verifier.keyDetails === "string") {
    /** @internal Checked BEFORE the key comparison: a name whose scheme cannot be honored is refused
     *  whatever key the bundle carries, because verifying it would mean checking the signature under a
     *  scheme other than the one the entry states. */
    var missing = _KEY_DETAILS_UNVERIFIABLE[guard.text.keyOf(verifier.keyDetails)];
    if (missing !== undefined) {
      throw _err("sigstore/bad-tlog-entry", "the Rekor entry states the signing key is " +
        guard.text.showValue(verifier.keyDetails) + ", whose signature scheme is " + missing +
        "; this build verifies RSA PKCS#1 v1.5 and ordinary Ed25519, so honoring that entry would mean " +
        "checking the signature under a scheme the entry does not name");
    }
    var want = _KEY_DETAILS_ALG[verifier.keyDetails];
    if (want === undefined) {
      throw _err("sigstore/bad-tlog-entry", "the Rekor entry names a key algorithm this build does not read: " +
        guard.text.showValue(verifier.keyDetails));
    }
    var leafSpki = _parseCert(leafDer, "Fulcio leaf certificate").subjectPublicKeyInfo;
    if (oid.byName(want.oid) !== leafSpki.algorithm.oid) {
      throw _err("sigstore/entry-mismatch", "the Rekor entry states the signing key is " +
        guard.text.showValue(verifier.keyDetails) + " while the bundle's leaf key is not");
    }
    _assertKeyDetailsParameters(want, leafSpki, verifier.keyDetails);
  }
  var data = hr.data;
  if (!data || typeof data !== "object" || typeof data.digest !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the Rekor hashedrekord v0.0.2 entry has no data digest");
  }
  var alg = _hashOf(data.algorithm);
  if (!alg) {
    throw _err("sigstore/bad-tlog-entry", "the Rekor v0.0.2 entry names a digest algorithm outside the schema: " +
      (data.algorithm === undefined ? "(none)" : guard.text.showValue(data.algorithm)));
  }
  var digest = _b64(data.digest, "hashedRekordV002.data.digest");
  if (contentType === "dsseEnvelope") {
    var computed = guard.crypto.digest(alg.node, pae(payloadType, payload));
    if (!guard.crypto.constantTimeEqual(computed, digest)) {
      throw _err("sigstore/entry-mismatch", "the Rekor entry digest is not the hash of this envelope's " +
        "signing preimage, so the entry records a different signature than the bundle carries");
    }
    return null;
  }
  if (digest.length !== alg.bytes) {
    throw _err("sigstore/bad-tlog-entry", "the Rekor v0.0.2 entry digest is " + digest.length +
      " bytes where " + data.algorithm + " is " + alg.bytes);
  }
  return { algorithm: data.algorithm, node: alg.node, value: _bufToString(digest, "hex") };
}

async function _verifyRekor(te, envelope, rekorKeys, leafDer, payloadType, payload, externalMs) {
  return _verifyRekorEntry(te, rekorKeys, leafDer, "dsseEnvelope", envelope, payloadType, payload, externalMs);
}

/** @internal The message-signature route through the same entry verification. Only the binding
 * differs, so the inclusion proof, the checkpoint and the log time are checked in one place for both
 * arms rather than in a copy per arm. */
async function _verifyRekorMessage(te, ms, rekorKeys, leafDer, externalMs) {
  return _verifyRekorEntry(te, rekorKeys, leafDer, "messageSignature", ms, null, null, externalMs);
}

async function _verifyRekorEntry(te, rekorKeys, leafDer, contentType, arm, payloadType, payload, externalMs) {
  var ip = te.inclusionProof;
  if (!ip || typeof ip.rootHash !== "string" || !_isArray(ip.hashes)) {
    throw _err("sigstore/bad-inclusion-proof", "the transparency-log entry has no inclusion proof");
  }
  var claimedSec = _numOf(te.integratedTime);
  var claimedMs = _isFiniteNumber(claimedSec) ? C.TIME.seconds(claimedSec) : NaN;
  /** @internal The canonicalized body is read ONCE and every check below runs on that one copy: the
   * signature and certificate it binds, the leaf hash the inclusion proof folds, and the bytes the
   * signed entry timestamp covers. A transparency-log entry is a caller-supplied object, so reading
   * the field again would let one body be bound while a different one is proven, and the verdict
   * would then attest an entry that never recorded what was verified. */
  var canonB64 = te.canonicalizedBody;
  if (typeof canonB64 !== "string") {
    throw _err("sigstore/bad-tlog-entry", "the transparency-log entry has no canonicalizedBody");
  }
  var canonBytes = _b64(canonB64, "canonicalizedBody");
  var body = _entryBody(canonBytes);
  var row = _entryRow(body, contentType);
  var artifactHash = row.bind(body, arm, leafDer, contentType, payloadType, payload) || null;
  /** @internal The instant a pinned Rekor key's validity window is judged at. An entry carrying a
   * signed entry timestamp dates itself, so that is the instant. A Rekor v2 entry does not: its
   * `integratedTime` is always zero and must be ignored, so the instant is the one established
   * outside the log, from a timestamp token or from the caller. */
  var atMs = row.time === "set" ? claimedMs : externalMs;
  /** @internal The checkpoint is verified BEFORE the fold, and the fold then uses the size and the
   * root IT carries. The `inclusionProof` fields naming a root and a tree size are covered by no
   * signature, so folding against them and comparing afterwards decides the proof against a number
   * the bundle chose. Verifying first means the only root in scope is an attested one. */
  var cpResult = (ip.checkpoint && typeof ip.checkpoint.envelope === "string")
    ? await _verifyCheckpoint(ip.checkpoint.envelope, te, rekorKeys, atMs) : null;
  if (!cpResult) throw _err("sigstore/unsigned-root", "the Rekor checkpoint (the signed tree root) did not verify under the Rekor key this entry names -- the inclusion-proof root is not attested");
  var checkpoint = cpResult.checkpoint;
  /** @internal WHICH field positions the leaf depends on the log's generation. Rekor v2 states the index
   *  once, at the top level: its client guidance says the log index "should be read from the top-level
   *  TransparencyLogEntry.log_index", and that `inclusion_proof.log_index` is one of the fields
   *  "repeated elsewhere and should be ignored", along with the proof's own `root_hash` and `tree_size`
   *  that the checkpoint already supplies above. Folding against a field a conforming log need not
   *  populate, and reporting it as the entry's index, gave a caller a number that does not find the
   *  entry in the log. A Rekor v1 entry carries two different numbers, a global index and a
   *  shard-relative one, and the proof folds against the shard the checkpoint covers, so there the
   *  proof's own field is the one that positions the leaf and the entry's is what the signed entry
   *  timestamp covers.
   *  ONE conversion either way, bound here and used both to fold the proof and to report the result.
   *  Converting the field twice let the two disagree: `BigInt` reads a single element array through its
   *  string form, so `["1"]` folds as leaf 1 and verifies, while a second numeric conversion of the same
   *  field gives NaN and the verdict then said it had no index at all. */
  var leafIsFromProof = row.time === "set";
  var proofLeaf;
  try { proofLeaf = _bigIntOf(leafIsFromProof ? ip.logIndex : te.logIndex); }
  catch (e) {
    throw _err("sigstore/bad-inclusion-proof",
      (leafIsFromProof ? "the inclusion proof's logIndex" : "the entry's logIndex") + " is not an integer", e);
  }
  var included;
  try {
    included = merkle.verifyInclusion({
      leafIndex: proofLeaf,
      treeSize: checkpoint.treeSize,
      leafHash: merkle.leafHash(canonBytes),
      proof: _map(ip.hashes, function (h, i) { return _b64(h, "inclusionProof.hashes[" + i + "]"); }),
      rootHash: checkpoint.rootHash,
    });
  } catch (e) {
    throw _err("sigstore/bad-inclusion-proof", "the inclusion proof is malformed: " + e.message, e);
  }
  if (!included) throw _err("sigstore/inclusion-proof-mismatch", "the inclusion proof does not reconstruct the tree root the checkpoint attests");
  /** @internal Only an entry whose log issues a signed entry timestamp has one to check. Rekor v2
   * issues none and writes `integratedTime` as zero, so reading it as a log time would date an
   * ephemeral certificate against a value nothing signed and nobody claimed; the instant for such an
   * entry comes from a timestamp token instead, and `integratedTime` is left null here so no caller
   * can mistake the absence for a time. */
  var integratedTime = null;
  if (row.time === "set") {
    if (!_verifySet(te, rekorKeys, claimedMs, canonB64)) {
      throw _err("sigstore/unattested-time", "the Rekor SET (the signed source of integratedTime) did not verify -- the log time is not attested and cannot date the Fulcio certificate");
    }
    var t = _numOf(te.integratedTime);
    if (!_isFiniteNumber(t) || t < 0) throw _err("sigstore/bad-tlog-entry", "the transparency-log entry has a malformed integratedTime");
    integratedTime = t;
  }
  /** @internal The index reported is an ATTESTED one on either path. On v1 the signed entry timestamp
   *  covers the entry's own `logIndex`, which is a different quantity from the shard-relative index the
   *  proof folded at, so the two need not agree and comparing them would refuse sound bundles. On v2
   *  there is one index and the fold above ran at it, so the number reported is the position the proof
   *  established rather than one the bundle merely stated. */
  var li = leafIsFromProof ? _numOf(te.logIndex)
    : (proofLeaf <= _MAX_SAFE_BIGINT ? _numberOf(proofLeaf) : NaN);
  var signer = cpResult.signers.length ? cpResult.signers[0] : null;
  return {
    integratedTime: integratedTime, logIndex: _isFiniteNumber(li) ? li : null,
    logId: te.logId && te.logId.keyId ? _bufToString(_b64(te.logId.keyId, "logId.keyId"), "hex") : null,
    artifactHash: artifactHash,
    logOrigin: checkpoint.origin,
    treeSize: checkpoint.treeSize,
    checkpointKeyId: signer ? _bufToString(signer.keyId, "hex") : null,
  };
}


/** @internal The instant an RFC 3161 timestamp token establishes over the signature bytes, in
 * milliseconds, or null when the bundle carries none or the caller pinned no timestamp-authority
 * anchor. Rekor v2 issues no signed entry timestamp, so for such a bundle this is the only attested
 * instant there is and a Fulcio certificate that lives about ten minutes cannot be dated without it.
 *
 * Every token offered is tried and every one that verifies contributes its instant, because a bundle
 * may carry a token from more than one authority and only the ones whose anchor the caller pinned can
 * be checked. A token that does not verify is passed over rather than refused: it is a statement from
 * an authority this caller did not pin, which says nothing either way. With no token verifying, the
 * caller is left with no attested instant and the verdict says so. */
async function _timestampInstants(vm, sigBytes, tsaRoots, distrusted) {
  if (!tsaRoots) return null;
  var anchors = _normTsaAnchors(tsaRoots);
  if (!anchors.length) {
    throw _err("sigstore/bad-input", "opts.tsaRoots names no anchor; omit it rather than passing an " +
      "empty list, which would read as a timestamp policy that checks nothing");
  }
  var tvd = vm.timestampVerificationData;
  if (!tvd || typeof tvd !== "object") return [];
  var tokens = _isArray(tvd.rfc3161Timestamps) ? tvd.rfc3161Timestamps : [];
  if (tokens.length > C.LIMITS.TLOG_MAX_COUNT) {
    throw _err("sigstore/bad-bundle", "a bundle offers at most " + C.LIMITS.TLOG_MAX_COUNT +
      " RFC 3161 timestamps; this one offers " + tokens.length);
  }
  /** @internal EVERY verified token's instant is returned, not the first. A bundle may carry a token over
   * an archived signature alongside the one made at signing, and the later instant can fall outside the
   * ephemeral certificate's validity while the earlier proves signing inside it. Stopping at the first
   * refused such a bundle for `sigstore/chain-invalid`, which is a denial of a sound bundle rather than a
   * security property; the caller tries each. Duplicates are dropped so two tokens naming one second cost
   * one attempt. */
  var instants = [];
  for (var i = 0; i < tokens.length; i++) {
    var t = tokens[i];
    var der = t && typeof t.signedTimestamp === "string"
      ? _b64(t.signedTimestamp, "rfc3161Timestamps[" + i + "].signedTimestamp") : null;
    if (der === null) continue;
    var res;
    try { res = await _tspVerify(der, sigBytes, { trustAnchors: anchors, distrustedKeys: distrusted }); }
    catch (_e) { continue; } // allow:swallow-unverified a token this caller cannot check says nothing; the next is tried and a bundle with none verifying is refused for want of an instant
    if (!res || res.valid !== true || res.trusted !== true) continue;
    var ms = guard.time.instantOf(res.genTime);
    if (!_isFiniteNumber(ms)) continue;
    var seen = false;
    for (var j = 0; j < instants.length; j++) if (instants[j] === ms) { seen = true; break; }
    if (!seen) guard.list.append(instants, ms);
  }
  return instants;
}

/** @internal A timestamp-authority anchor from the same `{ der }` shape the other trust material
 * takes, converted to the anchor `pki.tsp.verify` names. A caller pins one kind of thing. */
function _normTsaAnchors(tsaRoots) {
  var list = _isArray(tsaRoots) ? tsaRoots : [tsaRoots];
  return _mapCallerList(list, function (r, i) {
    var der = _isBuffer(r) ? r : (r && (r.der || r.rawBytes));
    if (!_isBuffer(der)) throw _err("sigstore/bad-input", "tsaRoots[" + i + "] must be a DER Buffer or { der }");
    var cert = _parseCert(der, "timestamp-authority root [" + i + "]");
    return { name: cert.subject, publicKey: cert.subjectPublicKeyInfo.bytes,
      algorithm: cert.subjectPublicKeyInfo.algorithm.oid };
  }, "opts.tsaRoots");
}

/** @internal A caller's trust list mapped through `fn`, its count read once and refused above the
 *  shared caller-list ceiling before any entry is read. */
function _mapCallerList(list, fn, label) {
  return guard.list.copyMap(list, fn, undefined, _err, "sigstore/bad-input", label);
}

function _normRoots(fulcioRoots) {
  return _mapCallerList(fulcioRoots, function (r, i) {
    var der = _isBuffer(r) ? r : (r && (r.der || r.rawBytes));
    if (!_isBuffer(der)) throw _err("sigstore/bad-input", "fulcioRoots[" + i + "] must be a DER Buffer or { der, validFor }");
    return { cert: _parseCert(der, "Fulcio CA root [" + i + "]"), validFor: _normWindow(r && r.validFor) };
  }, "opts.fulcioRoots");
}

var OID_SCT_LIST = oid.byName("signedCertificateTimestampList");

/** @internal The certificate-transparency logs a caller pins, in the shape the Rekor keys take: an
 * operator builds both from the one trusted-root document. An empty array is refused rather than read
 * as "no logs to check against", which would turn an opted-in check into a silent pass. */
function _normCtLogs(ctLogs) {
  if (!_isArray(ctLogs)) throw _err("sigstore/bad-input", "ctLogs must be an array of { keyId, spki, validFor? }");
  if (ctLogs.length === 0) throw _err("sigstore/bad-input", "ctLogs is empty; omit the option to skip the certificate-transparency check rather than supplying no logs");
  return _mapCallerList(ctLogs, function (l, i) {
    if (l === null || typeof l !== "object") throw _err("sigstore/bad-input", "ctLogs[" + i + "] must be { keyId, spki, validFor? }");
    if (!_isBuffer(l.keyId)) throw _err("sigstore/bad-input", "ctLogs[" + i + "].keyId must be the log id as a Buffer");
    if (!_isBuffer(l.spki)) throw _err("sigstore/bad-input", "ctLogs[" + i + "].spki must be the log's SubjectPublicKeyInfo DER");
    return { keyId: _maybeSnapshot(l.keyId, "ctLogs[" + i + "].keyId"),
      spki: _maybeSnapshot(l.spki, "ctLogs[" + i + "].spki"), validFor: _normWindow(l.validFor) };
  }, "opts.ctLogs");
}

/** @internal The pinned Rekor keys, copied record by record before the first await. `snapshotOptions`
 * copies the array reference, so each record is still the caller's own object, and the checkpoint and the
 * signed entry timestamp are verified on either side of an await: a caller replacing a record's `spki`
 * between them could have the two verified under different key material filed under one identifier, and
 * the verdict would then attest an entry no single pinned key authenticated. Every field either check
 * reads is copied here, and the window is resolved with it. */
function _normRekorKeys(rekorKeys) {
  if (rekorKeys == null) return [];
  if (!_isArray(rekorKeys)) throw _err("sigstore/bad-input", "rekorKeys must be an array of { keyId, spki, validFor? }");
  return _mapCallerList(rekorKeys, function (k, i) {
    if (k === null || typeof k !== "object") throw _err("sigstore/bad-input", "rekorKeys[" + i + "] must be { keyId, spki, validFor? }");
    return { keyId: _maybeSnapshot(k.keyId, "rekorKeys[" + i + "].keyId"),
      spki: _maybeSnapshot(k.spki, "rekorKeys[" + i + "].spki"), validFor: _normWindow(k.validFor) };
  }, "opts.rekorKeys");
}

/** @internal RFC 6962 sec. 3.2: Fulcio logs the certificate as it issues it and embeds the log's
 * receipt, so the receipt covers the certificate WITHOUT that extension, under the issuer's key hash.
 * `pki.ct.x509CertEntry` reconstructs exactly that entry from the final certificate, and each receipt
 * is checked against the log the caller pinned for it. At least one must verify, which is the sec. 3.3
 * floor; a receipt from a log the caller did not pin counts for nothing. */
async function _verifyEmbeddedScts(leaf, leafDer, issuer, logs, timeMs, atMs) {
  /** @internal `logs` arrives ALREADY normalized, from before the first await, for the reason given at
   *  `_verifyChain`: a list read after a yield is the caller's array as it stands then. */
  if (logs === undefined || logs === null) return { checked: false, validScts: 0 };
  var ext = null;
  var exts = leaf.extensions || [];
  for (var i = 0; i < exts.length; i++) { if (exts[i].oid === OID_SCT_LIST) { ext = exts[i]; break; } }
  if (!ext) {
    throw _err("sigstore/sct-missing", "ctLogs was supplied but the Fulcio certificate carries no signedCertificateTimestampList extension (RFC 6962 sec. 3.3)");
  }
  var entry, list;
  try {
    entry = ct.x509CertEntry(leafDer, issuer);
    list = ct.parseSctList(ext.value);
  } catch (e) { throw _err("sigstore/sct-unverified", "the embedded certificate-transparency receipt could not be read: " + e.message, e); }
  var valid = 0;
  for (var s = 0; s < list.scts.length; s++) {
    var sct = list.scts[s];
    /** @internal A log key's window says when that key was the log's, so the receipt is held to the
     * window as it stood when the receipt was signed, not when the artifact was later logged. */
    var log = _ctLogFor(logs, sct.logId, _sctMs(sct));
    if (!log) continue;
    /** @internal RFC 6962 sec. 5.2: a client rejects a receipt dated after the instant it is checking
     * at, which a log cannot have issued yet. The reference is the caller's own `opts.time` and never
     * the Rekor entry time, which records whole seconds while a receipt carries milliseconds, so a
     * receipt issued in the same second as the entry would read as dated after it. The bound is the end
     * of that second instead, so the granularity is allowed for and nothing later is. The timestamp is a
     * BigInt and a relational comparison against a Number is exact for both. */
    if (sct.timestamp != null && sct.timestamp > atMs) continue;
    if (await _sctVerifies(entry, sct, log.spki)) valid += 1;
  }
  if (valid < 1) {
    throw _err("sigstore/sct-unverified", "no embedded certificate-transparency receipt verified against a pinned log (RFC 6962 sec. 3.3)");
  }
  return { checked: true, validScts: valid };
}

/** @internal A receipt the verifier refuses structurally counted as verified would be the whole leg
 * lost, so a fault is an unverified receipt and the next one is still tried. */
function _sctVerifies(entry, sct, spki) {
  return intrinsic.chain(_ctVerifySct(entry, sct, spki), function (ok) { return ok === true; }, function () { return false; });
}

/** @internal A receipt's own instant, in milliseconds. The parser's `timestampMs` is this same value
 * wherever it is representable, and above 2^53 there is no reachable instant either way. */
function _sctMs(sct) { return _numberOf(sct.timestamp || 0); }

function _ctLogFor(logs, logIdBytes, timeMs) {
  var want = _isBuffer(logIdBytes) ? logIdBytes : _bufferFrom(logIdBytes || []);
  for (var i = 0; i < logs.length; i++) {
    if (_bufferEquals(logs[i].keyId, want) && _inWindow(timeMs, logs[i].validFor)) return logs[i];
  }
  return null;
}

/** @internal `roots` arrives ALREADY normalized, from before the first await in `verifyBundle`. Normalizing
 *  here read the caller's array after a yield, so a caller could add an anchor while verification was
 *  pending and decide which CA is trusted: an empty list that grows during the timestamp check would have
 *  passed a chain the call was made without any anchor for. */
async function _verifyChain(leaf, chainDers, roots, timeMs, distrusted) {
  var inWindow = _filter(roots, function (r) { return _inWindow(timeMs, r.validFor); });
  /** @internal The pool is the bundle's certificates after the leaf plus the anchors in their window,
   * and a pool past the builder's ceiling is refused on that count BEFORE any bundle certificate is
   * parsed. The builder reports such a pool as a `path/bad-input`, and a bundle carrying too many
   * certificates to search is not a bad argument from this verb nor a verdict that its chain is
   * invalid: it is a chain this call did not establish. Counted as the builder counts, against the same
   * ceiling, so the two cannot disagree about which pools are searchable. */
  var linkCount = chainDers.length - 1;
  if (linkCount + inWindow.length > C.LIMITS.PATH_BUILD_MAX_CANDIDATES) {
    throw _err("sigstore/chain-incomplete", "the bundle and the supplied anchors together name " +
      (linkCount + inWindow.length) + " certificates, past the " + C.LIMITS.PATH_BUILD_MAX_CANDIDATES +
      " the path search will consider, so no chain to an anchor was established");
  }
  var bundleLinks = _map(_arraySlice(chainDers, 1), function (d, i) { return _parseCert(d, "bundle intermediate [" + i + "]"); });
  if (!inWindow.length) {
    throw _err("sigstore/chain-incomplete", "no caller-supplied Fulcio anchor (within its validity window) issues the chain");
  }
  /** @internal The search is `pki.path.build`, which owns it. This module walked the pool itself, and the
   * walk decided which candidates a bound was spent on: a rotated CA reissues under ONE subject DN, so
   * several bundle certificates chain by name and only one of them signed the leaf. The local walk capped
   * COLLECTED PATHS and ordered candidates by name alone, so where more than that many same-subject
   * certificates were issued directly by the anchor the cap was spent on whichever the bundle listed
   * first and the one that signed the leaf was never validated: a bundle holding a valid path was
   * reported `chain-invalid`. `build` ranks candidates by the RFC 4158 sec. 3.5 heuristics, the key
   * identifier among them, EXCLUDING none, and bounds the search by total candidate expansions rather
   * than by how many paths it has collected, so a later candidate stays reachable and an exhausted
   * budget is reported as `path/build-limit` rather than as a verdict about the chain, and a depth bound
   * that stopped an expansion as `depthLimited` on the failing return. Both reach the incomplete code
   * below, because a bound the search reached says nothing about the certificates it never read. Every
   * assembled path still flows through `pki.path.validate`, so this delegates the search and duplicates
   * no check.
   * The anchors go into the pool as well as the trust store, because a cross-signed root appears in a
   * chain as an intermediate under another anchor. */
  var anchorTuples = _map(inWindow, function (r) {
    var spki = r.cert.subjectPublicKeyInfo;
    return { name: r.cert.subject, publicKey: spki.bytes, algorithm: spki.algorithm.oid, parameters: spki.algorithm.parameters };
  });
  var pool = guard.list.snapshot(bundleLinks);
  _forEach(inWindow, function (r) { guard.list.append(pool, r.cert); });

  var built;
  try {
    built = await _pathBuild(leaf, {
      candidates: pool,
      trustAnchors: anchorTuples,
      time: new _Date(timeMs),
      historicalMode: true,
      requiredEku: ["codeSigning"],
      distrustedKeys: distrusted,
    });
  } catch (e) {
    if (e && e.code === "path/no-path") {
      throw _err("sigstore/chain-incomplete", "no caller-supplied Fulcio anchor (within its validity window) issues the chain", e);
    }
    /** @internal A reached search bound is not a verdict about the chain. `build` stops looking when a
     * bundle's candidates expand past its cap, which a fan-out of same-subject certificates reaching no
     * anchor does, and this leg then knows no path was established rather than that one was refused. It
     * reports the incomplete code for that, with the bound as the cause so a caller that wants to tell
     * the two apart reads `path/build-limit` there. */
    if (e && e.code === "path/build-limit") {
      throw _err("sigstore/chain-incomplete", "no chain to a caller-supplied Fulcio anchor was established before the path search reached its candidate bound", e);
    }
    throw _err("sigstore/chain-invalid", "the Fulcio certificate chain failed validation: " + e.message, e);
  }
  if (!built.valid) {
    /** @internal The third outcome that means "stopped looking". `build` reports `depthLimited` when
     * its depth bound stopped an expansion that had candidates waiting, so the chain it hands back
     * is the best one it ASSEMBLED rather than the best one that exists. Reporting that as invalid
     * denies a bundle whose path the search never reached, which is the same denial the candidate
     * bound above avoids, so it answers with the same incomplete code. */
    if (built.depthLimited) {
      throw _err("sigstore/chain-incomplete", "no chain to a caller-supplied Fulcio anchor was established before the path search reached its depth bound");
    }
    throw _err("sigstore/chain-invalid", "the Fulcio certificate chain is not valid as of the log time");
  }
  /** @internal `path` is anchor-proximal first and leaf last with the anchor excluded, so the certificate
   * directly above the leaf issued it, and the anchor did when the leaf sits alone. Returning it here is
   * what lets the certificate-transparency leg reconstruct the logged entry without resolving the issuer a
   * second time, from a chain this leg has already validated. The anchor is matched back to its
   * CERTIFICATE by its public key rather than by its name, because rotation is exactly the case where two
   * anchors carry one name and the transparency leg hashes the issuer's KEY. */
  var path = built.path;
  if (path.length > 1) return { issuer: path[path.length - 2] };
  var anchorKey = built.trustAnchor && built.trustAnchor.publicKey;
  for (var i = 0; i < inWindow.length; i++) {
    if (_isBuffer(anchorKey) && _bufferEquals(inWindow[i].cert.subjectPublicKeyInfo.bytes, anchorKey)) {
      return { issuer: inWindow[i].cert };
    }
  }
  throw _err("sigstore/chain-invalid", "the validated chain names a trust anchor this call was not given");
}


var SAN_OID = oid.byName("subjectAltName");
/** @internal The shared table's entry, so the SAN this verb reads is read under the rules every
 * other consumer of a GeneralNames reads it under. It is built on the certificate namespace rather
 * than this module's, so a malformed name raises a CertificateError that `_identity` re-types to
 * `sigstore/bad-certificate` with that fault as its cause. That is the code this module already
 * reports for a certificate it cannot read, so the fix adds no new code to the public surface. */
var _sanDecoder = pkix.certExtensionDecoders(
  pkix.makeNS("x509", frameworkError.CertificateError, oid)).byOid[SAN_OID];
var FULCIO_PREFIX = _join(_arraySlice(intrinsic.splitChar(oid.byName("otherName"), 46), 0, -1), ".") + ".";
function _identity(leaf) {
  var out = { san: null, extensions: _create(null) };
  try {
    _forEach(leaf.extensions || [], function (ext) {
      if (ext.oid === SAN_OID) { out.san = _sanValue(ext); return; }
      if (_strIndexOf(ext.oid, FULCIO_PREFIX) === 0) {
        out.extensions[ext.name || ext.oid] = _fulcioExtValue(ext, _numberOf(_strSlice(ext.oid, FULCIO_PREFIX.length)));
      }
    });
  } catch (e) {
    if (e instanceof SigstoreError) throw e;
    throw _err("sigstore/bad-certificate", "the Fulcio certificate identity could not be decoded", e);
  }
  return out;
}
var GN_TYPE = _assign(_create(null), { 1: "rfc822Name", 2: "dNSName", 6: "uri" });
/** @internal The GeneralNames come from the shared extension decoder, which is where the RFC 5280
 * sec. 4.2.1.6 rules live: at least one name, a non-empty IA5String for the text forms, and no
 * control byte inside one (CVE-2009-2408). Reading the SEQUENCE here instead left this verb
 * accepting a dNSName carrying a NUL or a CR and handing it on as the signer's identity.
 *
 * The one-identity rule counts every name the SAN carries, not the subset this verb turns into an
 * identity string. Counting only the recognized forms let a certificate pair a URI with an
 * iPAddress and pass as single-identity, with the second binding invisible to the caller's policy
 * -- which is the thing the rule exists to stop. A SAN of one name this verb has no string form
 * for still yields null, so a policy gates on the null rather than on a name nothing read. */
function _sanValue(ext) {
  /** @internal The shared decoder is the gate: it applies the sec. 4.2.1.6 rules and throws on a
   * name that breaks one. What it returns is a GeneralNames view rather than the codec nodes the
   * mapping below reads, so the count comes from it and the one name is then taken from the raw
   * decode, which carries the node shape `octetStringImplicit` and the otherName walk need. */
  var validated = _sanDecoder(ext.value).names || [];
  if (validated.length > 1) throw _err("sigstore/bad-certificate", "the Fulcio certificate carries multiple SAN identities");
  var n = (asn1.decode(ext.value).children || [])[0];
  if (!n || n.tagClass !== "context") return null;
  if (!n.constructed && GN_TYPE[n.tagNumber]) {
    return { type: GN_TYPE[n.tagNumber], value: _bufToString(asn1.read.octetStringImplicit(n, n.tagNumber), "utf8") };
  }
  if (n.constructed && n.tagNumber === 0 && (n.children || []).length >= 2) {
    var inner = (n.children[1].children || [])[0] || n.children[1];
    var v;
    try { v = asn1.read.string(inner); }
    catch (_e) { v = null; }      // allow:swallow-unverified an otherName body with no string form has no identity string, which the caller's policy then gates on
    return { type: "otherName", oid: asn1.read.oid(n.children[0]), value: v };
  }
  return null;
}
function _fulcioExtValue(ext, leafArc) {
  if (!_isBuffer(ext.value)) throw _err("sigstore/bad-certificate", "Fulcio extension " + ext.oid + " has no value");
  if (leafArc >= 1 && leafArc <= 6) return _bufToString(ext.value, "utf8");
  return asn1.read.string(asn1.decode(ext.value));
}

var IDENTITY_FIELDS = ["san", "issuer", "sourceRepositoryURI"];
var IDENTITY_KEYS = _assign(_create(null), { san: 1, issuer: 1, sourceRepositoryURI: 1 });
var _VERIFY_BUNDLE_OPTS = _assign(_create(null), { fulcioRoots: 1, rekorKeys: 1, ctLogs: 1, identity: 1, predicateType: 1, time: 1, artifact: 1, tsaRoots: 1, distrustedKeys: 1 });

/** @internal The bytes a message signature covers, taken once. There is no shape here in which a
 * caller hands over a precomputed digest: the arm's own field comment forbids using one as a
 * verification input, and the client specification asks a verifier to accept the artifact and compute
 * the digest itself so the two cannot be confused. So this takes a byte source and nothing else, and
 * a hex string or a digest-shaped object is refused at the door rather than hashed as if it were the
 * artifact. Snapshotted, because both the digest and the signature read these bytes and a view whose
 * backing store changes between the two would be verified in one form and reported in the other. */
function _artifactBytes(v) {
  if (!guard.bytes.isByteSource(v)) {
    throw _err("sigstore/bad-input", "opts.artifact must be the artifact's bytes (a Buffer, TypedArray, DataView or ArrayBuffer); " +
      "a digest is not accepted in its place, since the signature covers the artifact itself");
  }
  return guard.bytes.snapshotSource(v, SigstoreError, "sigstore/bad-input", "opts.artifact");
}

function _checkIdentity(id, policy) {
  // allow:registry-table-inherits-object-prototype -- the identityChecked record an operator reads by field name, whose three keys are the fixed IDENTITY_FIELDS rather than anything the bundle supplies
  var ran = { san: false, issuer: false, sourceRepositoryURI: false };
  if (policy === undefined || policy === null) return ran;
  if (typeof policy !== "object" || _isArray(policy)) {
    throw _err("sigstore/bad-input", "opts.identity must be an object naming the identity fields to pin (" + _join(IDENTITY_FIELDS, ", ") + ")");
  }
  guard.identifier.assertKnownKeys(policy, IDENTITY_KEYS, _err, "sigstore/bad-input", "opts.identity has an unknown key ");
  var asked = _filter(IDENTITY_FIELDS, function (f) { return policy[f] !== undefined; });
  if (!asked.length) {
    throw _err("sigstore/bad-input", "opts.identity constrains nothing -- name at least one of " + _join(IDENTITY_FIELDS, ", ") + ", or omit it to state that the signer is not being checked");
  }
  _forEach(asked, function (f) {
    if (typeof policy[f] !== "string" || policy[f] === "") {
      throw _err("sigstore/bad-input", "opts.identity." + f + " must be a non-empty string -- a value that cannot be compared would leave the signer unchecked under a policy that names it");
    }
    ran[f] = true;
  });
  var sanValue = id.san && id.san.value;
  if (policy.san && sanValue !== policy.san) throw _err("sigstore/identity-mismatch", "the certificate SAN " + _jsonStringify(sanValue) + " does not match the expected identity");
  if (policy.issuer && policy.issuer !== id.extensions.issuer && policy.issuer !== id.extensions.issuerLegacy) throw _err("sigstore/identity-mismatch", "the certificate OIDC issuer does not match the expected issuer");
  if (policy.sourceRepositoryURI && id.extensions.sourceRepositoryURI !== policy.sourceRepositoryURI) throw _err("sigstore/identity-mismatch", "the certificate source-repository URI does not match");
  return ran;
}


function _statement(payload, payloadType, expectedPredicate) {
  if (payloadType !== "application/vnd.in-toto+json") {
    throw _err("sigstore/bad-statement", "unsupported DSSE payloadType: " + payloadType);
  }
  /** @internal NO member policy. An in-toto `predicate` is arbitrary JSON by specification, so no member
   *  name in a statement means an integer, and naming one would constrain a predicate field for merely
   *  sharing a name with the bundle's log metadata. */
  var st = _jsonParse(payload, "sigstore/bad-statement", "in-toto statement");
  if (!st || typeof st !== "object" || st._type !== "https://in-toto.io/Statement/v1") throw _err("sigstore/bad-statement", "the payload is not an in-toto Statement v1");
  if (!_isArray(st.subject) || !st.subject.length) throw _err("sigstore/bad-statement", "the in-toto statement has no subject");
  if (expectedPredicate && st.predicateType !== expectedPredicate) {
    throw _err("sigstore/predicate-mismatch", "the statement predicateType " + _jsonStringify(st.predicateType) + " does not match the expected " + _jsonStringify(expectedPredicate));
  }
  return st;
}


/**
 * @primitive pki.sigstore.verifyBundle
 * @signature pki.sigstore.verifyBundle(bundle, opts) -> Promise<result>
 * @since 0.2.3
 * @status stable
 * @spec DSSE, Sigstore bundle v0.3, RFC 9162, SLSA provenance v1
 * @related pki.sigstore.parseBundle, pki.sigstore.pae
 *
 * Verify a Sigstore bundle (an npm `--provenance` artifact) offline against
 * caller-supplied trust material, composing five fail-closed legs: the DSSE
 * signature over its PAE under the Fulcio leaf key; the Fulcio chain validated as
 * of the Rekor log time; the Rekor inclusion proof folded to a Rekor-signed root;
 * the log entry bound to this exact signature; and the in-toto SLSA statement.
 * Any leg failing throws a typed `sigstore/*` error. On success returns
 * `{ valid: true, verified: true, payload, statement, subjects, predicateType, predicate,
 * identity, identityChecked, predicateTypeChecked, sctChecked, validScts, integratedTime, logIndex, logId }` (`valid` is the
 * canonical toolkit-wide verdict alias of `verified`, `predicateTypeChecked` says whether a pinned
 * `opts.predicateType` was checked, and `logIndex` / `logId` identify the attested Rekor log entry).
 * `payload` is the raw verified
 * envelope bytes (never a re-serialization), and the caller confirms a
 * `subjects[].digest` matches the published artifact.
 *
 * Fulcio logs every certificate it issues to a certificate-transparency log and
 * embeds the log's receipt in the certificate (RFC 6962 sec. 3.2). Supplying
 * `opts.ctLogs` checks it: the receipt is verified over the certificate as it
 * stood before the receipt was added, under the key of the log that issued it,
 * and at least one receipt must verify against a pinned log (sec. 3.3). It is
 * what says the signing certificate was public when it was issued rather than
 * handed out quietly. The option is opt-in, so a caller that pins no log is
 * unaffected and `sctChecked` reports `false`; supplying an empty array is
 * refused rather than read as a policy that checks nothing. `validScts` counts
 * the receipts that verified.
 *
 * A log's `validFor` window is read at the instant the receipt was signed, since
 * that is when the key was the log's, not at the time the artifact was later
 * logged. A receipt dated after the instant being validated at is not counted
 * (RFC 6962 sec. 5.2); with no `opts.time` that instant is the end of the Rekor
 * entry's own second, which allows for the entry recording whole seconds while a
 * receipt carries milliseconds, and accepts nothing beyond it.
 *
 * `verified: true` says the artifact was signed and logged; it says nothing about
 * who. Fulcio issues a certificate to anyone who completes an OIDC flow, so who
 * signed is decided only by `opts.identity`, and `identityChecked` reports which of
 * its fields were compared (`{ san, issuer, sourceRepositoryURI }`, each a boolean).
 * An `identity` naming none of them is refused, since it would accept every signer
 * while reading as a policy; so is an unrecognized field name, which would otherwise
 * pin nothing under a spelling the operator believes constrains the signer.
 *
 * A bundle carrying a `message_signature` is verified against the artifact itself,
 * which `opts.artifact` supplies as bytes and which this hashes. It is required for
 * that arm: the `messageDigest` the bundle carries is covered by no signature, and
 * the arm's own definition says a client must not use it to verify the signature, so
 * there is no shape here in which a caller hands over a digest instead. The artifact
 * is held to the hash the Rekor entry records, which the inclusion proof covers, and
 * then the signature is checked over its bytes. `artifactDigest` reports the digest
 * this computed and `digestAlgorithm` the algorithm the entry named;
 * `messageDigestChecked` says whether the bundle's own digest was there to agree with.
 * `opts.predicateType` is refused for that arm, and `opts.artifact` for a DSSE one,
 * rather than being read and ignored.
 *
 * The verdict has one shape for both arms. `contentType` names the arm, and the
 * fields the other arm has nothing to report are present and `null`.
 *
 * A Rekor v2 entry (`hashedrekord` v0.0.2) is read on either arm. Rekor v2 supports no DSSE entry
 * type, so a DSSE signature is logged as a `hashedrekord` over the hash of its signing preimage, and
 * the entry is bound to the bundle by three separate comparisons: the signature it records, the
 * certificate that made it, and that digest. Where the entry states `keyDetails`, that statement is
 * held to the leaf key rather than read in its place.
 *
 * Rekor v2 issues no signed entry timestamp and writes `integratedTime` as zero, so it is ignored and
 * the instant comes from an RFC 3161 timestamp token over the signature bytes, verified against the
 * anchors `opts.tsaRoots` pins. With neither a token this caller can check nor `opts.time`, the
 * verdict is `sigstore/no-attested-time`: a Fulcio certificate lives about ten minutes and cannot be
 * validated against an unattested instant. `timestampSource` reports which of the three dated the
 * certificate, and `logOrigin`, `treeSize` and `checkpointKeyId` report what the verified checkpoint
 * said.
 *
 * @opts
 *   fulcioRoots:   Array,      // the Fulcio CA anchors: a DER Buffer or { der, validFor } each
 *   rekorKeys:     Array,      // [{ keyId, spki, validFor? }] the Rekor log public keys
 *   ctLogs:        Array,      // optional [{ keyId, spki, validFor? }] certificate-transparency logs; when given, the certificate's embedded receipt is checked
 *   identity:      object,     // optional policy: { san, issuer, sourceRepositoryURI }; at least one required when present
 *   predicateType: string,     // optional: require this in-toto predicateType (e.g. the SLSA URI); dsse_envelope bundles only
 *   artifact:      BufferSource, // the bytes a message_signature covers; required for that arm, refused for a dsse_envelope
 *   tsaRoots:      Array,      // optional timestamp-authority anchors: a DER Buffer or { der } each; required to date a Rekor v2 bundle, which carries no signed entry timestamp
 *   distrustedKeys: Array,     // optional SHA-256 digests of SubjectPublicKeyInfo DER (64 hex characters or 32 bytes); a listed key fails the Fulcio chain, or the timestamp authority's chain so its token dates nothing
 *   time:          Date,       // optional check-date override (default: the Rekor integratedTime, or an RFC 3161 token's genTime on a v2 entry); a value that is not a valid Date is refused with sigstore/bad-input
 *
 * @example
 *   // requires: `bundle` from cosign / npm provenance, and `sigstoreTrust` built from
 *   // the public-good trusted_root.json (the Fulcio + Rekor material it pins)
 *   var out = await pki.sigstore.verifyBundle(bundle, sigstoreTrust);
 *   out.verified;            // true
 *   out.subjects[0].digest;  // { sha512: "..." } -- confirm against your tarball
 */
async function verifyBundle(bundle, opts) {
  if (bundle === null || typeof bundle !== "object" && typeof bundle !== "string" && !_isBuffer(bundle)) {
    throw new TypeError("verifyBundle: bundle must be an object, JSON string, or Buffer");
  }
  opts = opts || _create(null);
  guard.identifier.assertKnownKeys(opts, _VERIFY_BUNDLE_OPTS, _err, "sigstore/bad-input", "pki.sigstore.verifyBundle has an unknown option ");
  /** @internal parseBundle takes the copy, so every check below runs on plain data that cannot change
   * under it, whichever field it reads and however many times. */
  var b = parseBundle(bundle);
  var vm = b.verificationMaterial;
  var contentType = _contentTypeOf(b);
  var isMsg = contentType === "messageSignature";
  var env = b.dsseEnvelope;
  /** @internal Every option is read once, into a snapshot the checks and the verdict both read. An
   * option reached through an accessor answers each read separately, so a second read is a second
   * answer: one that passed a refusal could be reported by the verdict as a different value, and a
   * verdict that names an option is naming the value the check ran on. */
  var o = guard.identifier.snapshotOptions(opts, _VERIFY_BUNDLE_OPTS);
  var rekorKeys = _normRekorKeys(o.rekorKeys);
  /** @internal Every pinned trust list is normalized HERE, before the first await, because each is read
   *  again after one: the anchors by the chain check, the logs by the transparency check. Left to the
   *  point of use, the list read is the caller's own array as it stands then, and material added while
   *  verification is pending would decide a check the call was made without it. */
  var fulcioRoots = _normRoots(o.fulcioRoots || []);
  var ctLogs = o.ctLogs === undefined || o.ctLogs === null ? o.ctLogs : _normCtLogs(o.ctLogs);
  /** @internal Typed here, before the timestamp leg, because that leg passes over a token whose
   *  verification throws, and a malformed list must be reported as the caller's input fault. */
  var distrusted = guard.distrust.keys(o.distrustedKeys, _err, "sigstore/bad-input", "opts.distrustedKeys");

  /** @internal Each option belongs to one arm, and one supplied for the other is refused rather than
   * passed over. An ignored option reads as a check that ran: opts.artifact on a DSSE bundle names
   * bytes nothing here compares, and opts.predicateType on a message signature names a statement
   * there is none of. */
  if (!isMsg && o.artifact != null) {
    throw _err("sigstore/bad-input", "opts.artifact is only read for a message_signature bundle; this bundle carries a dsse_envelope, whose artifact binding is the statement's own subject digest");
  }
  if (isMsg && o.predicateType != null) {
    throw _err("sigstore/bad-input", "opts.predicateType is only read for a dsse_envelope bundle; a message_signature carries no statement to pin a predicate type on");
  }
  var artifact = null;
  if (isMsg) {
    if (o.artifact == null) {
      throw _err("sigstore/artifact-required", "verifying a message_signature bundle requires opts.artifact, the bytes the signature covers; the bundle's own messageDigest is unauthenticated and is not a substitute");
    }
    artifact = _artifactBytes(o.artifact);
  }

  var leafDer = _leafCertDer(vm);
  var leaf = _parseCert(leafDer, "Fulcio leaf certificate");
  var leafKey = _pubFromSpki(leaf.subjectPublicKeyInfo.bytes, "Fulcio leaf");
  /** @internal Read once, validated once, used from the validated copy everywhere below. */
  var msParsed = isMsg ? _parseMessageSignature(b.messageSignature) : null;
  var payload = null, derSig;
  if (isMsg) {
    derSig = _b64(msParsed.signature, "messageSignature.signature");
  } else {
    payload = _b64(env.payload, "dsseEnvelope.payload");
    derSig = _b64(env.signatures[0].sig, "dsseEnvelope.signatures[0].sig");
    if (!_rawVerify(leafKey, pae(env.payloadType, payload), derSig)) throw _err("sigstore/dsse-verify-failed", "the DSSE signature does not verify under the Fulcio leaf key");
  }

  var tlogs = _isArray(vm.tlogEntries) ? vm.tlogEntries : [];
  if (!tlogs.length) throw _err("sigstore/bad-bundle", "a keyless bundle requires at least one transparency-log entry");
  /** @internal An entry is tried until one passes every check that depends on which entry it is,
   * and those checks include a certification-path validation whose instant comes from the entry
   * itself unless the caller pins one. The count is therefore a work multiplier, and the byte
   * budget alone leaves room for far more entries than any real bundle carries. This is a local
   * resource bound rather than a rule the bundle specification states. */
  if (tlogs.length > C.LIMITS.TLOG_MAX_COUNT) {
    throw _err("sigstore/bad-bundle", "a bundle offers at most " + C.LIMITS.TLOG_MAX_COUNT
      + " transparency-log entries; this one offers " + tlogs.length);
  }
  /** @internal Selecting an entry means finding one that passes EVERY check deciding WHICH entry it
   * is: that it binds to this signature and certificate, that it records this artifact, and that the
   * certificate chain and the embedded timestamps hold at the instant it attests. Any of those
   * failing is a reason to try the next entry rather than to refuse the bundle, because a log can
   * hold several entries for one signature. Each check left after the loop refused a bundle whose
   * later entry would have passed it, once for the artifact hash and again for the chain instant.
   * Passing over an entry is not accepting a weaker one: the selected entry has passed all of them,
   * and when none does the last failure is what the caller is told. */
  if (o.time != null) guard.time.assertValid(o.time, _err, "sigstore/bad-input", "opts.time");
  var haveCallerTime = guard.time.isDate(o.time);
  var callerTime = haveCallerTime ? guard.time.instantOf(o.time) : null;
  /** @internal An RFC 3161 token dates itself and chains to anchors the caller pins, so it is
   * established BEFORE any entry is tried: it needs no log time, and a Rekor v2 entry needs an
   * instant before its checkpoint key's validity window can be judged. The token must cover the
   * SIGNATURE bytes, which is what dates the ephemeral certificate that made them; a token over the
   * payload would date the thing signed rather than the signing. */
  var tsaMsList = null;
  if (!haveCallerTime) tsaMsList = await _timestampInstants(vm, derSig, o.tsaRoots, distrusted);
  var chainDers = _chainDers(vm);
  /** @internal A caller-pinned instant is the same for every candidate, so the chain it decides is
   * computed on the first candidate and reused rather than rebuilt per entry. Without one the instant
   * comes from the entry and every candidate is its own question. The timestamps are not cached
   * beside it: a candidate that reaches them and passes is selected immediately, so no later
   * candidate could read the result. */
  var pinnedChain = null;
  /** @internal A candidate is an ENTRY paired with the instant to date it by, because both decide which
   * entry is selected and either can be the one that fails. A caller's own instant gives one pair per
   * entry. Otherwise every verified timestamp gives a pair, since the token a bundle lists first may fall
   * outside the certificate's validity while a later one proves signing inside it; trying only the first
   * refused such a bundle. The product is bounded so a hostile bundle cannot multiply the work: the
   * existing per-list cap is the budget for the pairs too. */
  var instantsToTry = (haveCallerTime || tsaMsList === null || tsaMsList.length === 0) ? [null] : tsaMsList;
  if (tlogs.length * instantsToTry.length > C.LIMITS.TLOG_MAX_COUNT) {
    throw _err("sigstore/bad-bundle", "a bundle offering " + tlogs.length + " transparency-log entries " +
      "and " + instantsToTry.length + " verified timestamps asks for " + (tlogs.length * instantsToTry.length) +
      " combinations; at most " + C.LIMITS.TLOG_MAX_COUNT + " are tried");
  }
  var attempts = [];
  for (var ei = 0; ei < tlogs.length; ei++) {
    for (var xi = 0; xi < instantsToTry.length; xi++) {
      guard.list.append(attempts, { entry: tlogs[ei], tsaMs: instantsToTry[xi] });
    }
  }
  var rekor = null, lastErr = null, artifactComputed = null, sctResult = null;
  /** @internal The artifact's digest under one algorithm, computed once for that algorithm. The
   *  comparison below is per ATTEMPT and the artifact is the caller's whole file, so an attempt that
   *  failed after the comparison sent the next one over those bytes again: at the cap of 32 attempts a
   *  100 MB artifact was hashed 32 times. The same bytes under the same algorithm are the same digest,
   *  so each algorithm an entry names costs one pass. */
  var artifactDigests = intrinsic.create(null);
  function _artifactDigest(nodeName) {
    if (!intrinsic.hasOwn(artifactDigests, nodeName)) {
      artifactDigests[nodeName] = guard.crypto.digest(nodeName, artifact);
    }
    return artifactDigests[nodeName];
  }
  for (var ti = 0; ti < attempts.length; ti++) {
    var entry = attempts[ti].entry, tsaMs = attempts[ti].tsaMs;
    if (!entry || typeof entry !== "object") { lastErr = _err("sigstore/bad-bundle", "a transparency-log entry is not an object"); continue; }
    try {
      var externalMs = haveCallerTime ? callerTime : (tsaMs === null ? NaN : tsaMs);
      var candidate = isMsg ? await _verifyRekorMessage(entry, msParsed, rekorKeys, leafDer, externalMs)
        : await _verifyRekor(entry, env, rekorKeys, leafDer, env.payloadType, payload, externalMs);
      var candidateDigest = null;
      if (isMsg) {
        candidateDigest = _artifactDigest(candidate.artifactHash.node);
        if (!guard.crypto.constantTimeEqual(candidateDigest, _bufferFrom(candidate.artifactHash.value, "hex"))) {
          throw _err("sigstore/artifact-mismatch", "the artifact does not match the one the transparency-log entry records; its " +
            candidate.artifactHash.algorithm + " digest is " + _bufToString(candidateDigest, "hex") + " and the entry names " + candidate.artifactHash.value);
        }
      }
      /** @internal Three sources, in the order of what they establish. The caller's own instant wins
       * where given. Otherwise an entry carrying a signed entry timestamp dates itself. An entry that
       * does not -- a Rekor v2 one -- is dated by the timestamp token, and with neither there is no
       * attested instant and nothing can date the ephemeral certificate. */
      var candidateSource, candidateTime, candidateBound;
      if (haveCallerTime) {
        candidateSource = "caller"; candidateTime = callerTime; candidateBound = callerTime;
      } else if (candidate.integratedTime !== null) {
        candidateSource = "set";
        candidateTime = C.TIME.seconds(candidate.integratedTime);
        /** @internal The authenticated log-entry time's whole second is inclusive: a certificate
         * logged in the same second as its entry is not dated after it, and nothing beyond that
         * second is accepted. */
        candidateBound = candidateTime + 999;
      } else if (tsaMs !== null) {
        candidateSource = "rfc3161"; candidateTime = tsaMs; candidateBound = tsaMs;
      } else {
        throw _err("sigstore/no-attested-time", "the transparency-log entry carries no signed entry " +
          "timestamp and the bundle carries no RFC 3161 timestamp this caller can check, so no " +
          "attested instant dates the ephemeral Fulcio certificate: pin opts.tsaRoots for the " +
          "timestamp authority, or supply opts.time");
      }
      var candidateChain = pinnedChain !== null ? pinnedChain
        : await _verifyChain(leaf, chainDers, fulcioRoots, candidateTime, distrusted);
      if (haveCallerTime) pinnedChain = candidateChain;
      var candidateScts = await _verifyEmbeddedScts(leaf, leafDer, candidateChain.issuer, ctLogs, candidateTime, candidateBound);
      rekor = candidate;
      rekor.timestampSource = candidateSource;
      artifactComputed = candidateDigest;
      sctResult = candidateScts;
      break;
    } catch (e) { lastErr = e; }
  }
  if (rekor === null) throw lastErr;
  var integratedTime = rekor.integratedTime;

  /** @internal The order the client specification states: the entry is verified first, because it is
   * what supplies both the time the certificate is checked at and the authenticated statement of what
   * was signed. The artifact is held to THAT hash rather than to the digest the bundle carries, which
   * no signature covers, and that comparison is what selected the entry above. Only after the
   * artifact is the one the log recorded is the signature checked over its bytes. */
  var artifactDigest = null, digestAlgorithm = null, messageDigestChecked = false;
  if (isMsg) {
    digestAlgorithm = rekor.artifactHash.algorithm;
    var computed = artifactComputed;
    artifactDigest = _bufToString(computed, "hex");
    if (msParsed.digest !== null) {
      /** @internal Through the same memo as the attempts above, so the whole call reads the artifact
       *  once per algorithm. Matching the selected entry's algorithm was already answered from
       *  `computed`; a messageDigest naming a DIFFERENT algorithm went around that to hash the artifact
       *  again, and an earlier attempt that failed under that same algorithm had already hashed it. */
      var againstClaim = msParsed.digestAlg.node === rekor.artifactHash.node ? computed
        : _artifactDigest(msParsed.digestAlg.node);
      if (!guard.crypto.constantTimeEqual(againstClaim, msParsed.digest)) {
        throw _err("sigstore/artifact-mismatch", "the artifact does not match the messageDigest the bundle carries");
      }
      messageDigestChecked = true;
    }
    if (!_rawVerify(leafKey, artifact, derSig)) {
      throw _err("sigstore/signature-verify-failed", "the message signature does not verify over the artifact under the Fulcio leaf key");
    }
  }

  var identity = _identity(leaf);
  var identityChecked = _checkIdentity(identity, o.identity);

  /** @internal One verdict shape for both arms, so a caller reads the same fields whichever a bundle
   * carries and a missing key never has to be told apart from a false one. The fields the other arm
   * has nothing to report are present and null. */
  var st = isMsg ? null : _statement(payload, env.payloadType, o.predicateType);

  return guard.verdict.of({
    valid: true,
    verified: true,
    contentType: contentType,
    payload: payload,
    statement: st,
    subjects: st === null ? null : st.subject,
    predicateType: st === null ? null : st.predicateType,
    predicate: st === null ? null : st.predicate,
    artifactDigest: artifactDigest,
    digestAlgorithm: digestAlgorithm,
    messageDigestChecked: messageDigestChecked,
    identity: identity,
    identityChecked: identityChecked,
    predicateTypeChecked: o.predicateType != null,
    sctChecked: sctResult.checked,
    validScts: sctResult.validScts,
    integratedTime: integratedTime,
    logIndex: rekor.logIndex,
    logId: rekor.logId,
    logOrigin: rekor.logOrigin,
    treeSize: rekor.treeSize,
    checkpointKeyId: rekor.checkpointKeyId,
    timestampSource: rekor.timestampSource,
  });
}

module.exports = {
  pae: pae,
  parseBundle: parseBundle,
  verifyBundle: verifyBundle,
};
