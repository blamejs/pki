// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- pki.acme (RFC 8555 / 8737 / 8738 / 9773 ACME message layer).
 * RED-first: pki.acme is undefined until the module lands. The object model
 * (spec validators + identify + the three state machines) is exercised here;
 * the builders, challenge computations, and ARI compose the pki.jose envelope.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var vectors = require("../helpers/vectors");
var subtle = require("../../lib/webcrypto").webcrypto.subtle;
var asn1 = pki.asn1;
var b = asn1.build;
var oid = require("../../lib/oid");

function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }
async function acode(fn) { try { await fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }

var REAL_CERT = pki.schema.x509.pemDecode(vectors.CERT_EC_PEM);
// A structurally-valid validation certificate: REAL_CERT's tbs with its [3]
// extensions replaced (x509.parse is structural, so the placeholder signature is fine).
function makeValidationCert(exts) {
  var tbs = asn1.decode(REAL_CERT).children[0];
  var cert = asn1.decode(REAL_CERT);
  var newTbs = b.sequence([
    tbs.children[0].bytes, tbs.children[1].bytes, tbs.children[2].bytes, tbs.children[3].bytes,
    tbs.children[4].bytes, tbs.children[5].bytes, tbs.children[6].bytes,
    b.explicit(3, b.sequence(exts)),
  ]);
  return b.sequence([newTbs, cert.children[1].bytes, cert.children[2].bytes]);
}
function sanExt(names, critical) {
  var children = [b.oid(oid.byName("subjectAltName"))];
  if (critical) children.push(b.boolean(true));
  children.push(b.octetString(b.sequence(names)));
  return b.sequence(children);
}
function dnsName(v) { return b.contextPrimitive(2, Buffer.from(v, "ascii")); }
function ipName(bytes) { return b.contextPrimitive(7, Buffer.from(bytes)); }
// A hand-built acmeIdentifier extension whose Authorization is `digest` (any size).
function acmeIdExt(digest, critical) {
  var children = [b.oid(oid.byName("acmeIdentifier"))];
  if (critical) children.push(b.boolean(true));
  children.push(b.octetString(b.octetString(digest)));
  return b.sequence(children);
}
// An acmeIdentifier extension whose extnValue wraps arbitrary inner DER -- drives
// the malformed-Authorization reject path in _readAcmeIdentifier (non-OCTET-STRING).
function acmeIdExtRaw(innerDer, critical) {
  var children = [b.oid(oid.byName("acmeIdentifier"))];
  if (critical) children.push(b.boolean(true));
  children.push(b.octetString(innerDer));
  return b.sequence(children);
}
// An authorityKeyIdentifier extension carrying `keyId` (a [0] IMPLICIT keyIdentifier).
function akiExt(keyId) {
  var akiValue = b.sequence([b.contextPrimitive(0, keyId)]);
  return b.sequence([b.oid(oid.byName("authorityKeyIdentifier")), b.octetString(akiValue)]);
}
// An AKI carrying authorityCertIssuer [1] + authorityCertSerialNumber [2] but NO
// keyIdentifier [0]: it decodes cleanly, so ariCertId must reject it on the missing
// keyIdentifier itself (not merely on a decoder-level shape error).
function akiExtNoKeyId() {
  var akiValue = b.sequence([b.contextConstructed(1, b.contextPrimitive(2, Buffer.from("ca.example", "ascii"))), b.contextPrimitive(2, Buffer.from([0x2a]))]);
  return b.sequence([b.oid(oid.byName("authorityKeyIdentifier")), b.octetString(akiValue)]);
}
// A cert derived from REAL_CERT with its serialNumber (child 1) and/or [3]
// extensions (child 7) swapped; the placeholder signature stays (x509.parse is structural).
function makeCert(opts) {
  opts = opts || {};
  var cert = asn1.decode(REAL_CERT);
  var kids = cert.children[0].children.map(function (c) { return c.bytes; });
  if (opts.serial) kids[1] = opts.serial;
  if (opts.exts) kids[7] = b.explicit(3, b.sequence(opts.exts));
  return b.sequence([b.sequence(kids), cert.children[1].bytes, cert.children[2].bytes]);
}
// A minimal DER PKCS#10 CSR: version 0, empty-or-CN subject, the given raw SPKI
// DER, and an optional extensionRequest attribute carrying a SAN of dNSNames.
var ECDSA_SHA256 = "1.2.840.10045.4.3.2";
function sanExtension(dnsNames) {
  var gns = dnsNames.map(function (n) { return b.contextPrimitive(2, Buffer.from(n, "ascii")); });
  return b.sequence([b.oid(oid.byName("subjectAltName")), b.octetString(b.sequence(gns))]);
}
function extensionRequestAttr(dnsNames) {
  var exts = b.sequence([sanExtension(dnsNames)]);          // Extensions ::= SEQUENCE OF Extension
  return b.sequence([b.oid(oid.byName("extensionRequest")), b.set([exts])]);
}
function cnSubject(cn) { return b.sequence([b.set([b.sequence([b.oid(oid.byName("commonName")), b.utf8(cn)])])]); }
function cnRdn(cn) { return b.set([b.sequence([b.oid(oid.byName("commonName")), b.utf8(cn)])]); }
function twoCnSubject(cn1, cn2) { return b.sequence([cnRdn(cn1), cnRdn(cn2)]); }
function buildCsr(o) {
  o = o || {};
  var attrTlvs = [];
  if (o.san) attrTlvs.push(extensionRequestAttr(o.san));
  if (o.san2) attrTlvs.push(extensionRequestAttr(o.san2));   // a SECOND extensionRequest attribute
  attrTlvs.sort(Buffer.compare);                             // DER SET OF ordering
  var attrList = attrTlvs.length ? Buffer.concat(attrTlvs) : Buffer.alloc(0);
  var cri = b.sequence([
    b.integer(0n),
    o.subject || b.sequence([]),
    o.spki,
    b.contextConstructed(0, attrList),
  ]);
  return b.sequence([cri, b.sequence([b.oid(ECDSA_SHA256)]), b.bitString(Buffer.from([0x00]), 0)]);
}
// A subject whose only RDN is a non-CN attribute (organizationName) -- the CN
// collector must walk it and NOT count it, so the CSR identifier set stays SAN-only.
function orgSubject(o) { return b.sequence([b.set([b.sequence([b.oid(oid.byName("organizationName")), b.utf8(o)])])]); }
// A PKCS#9 challengePassword attribute -- a RECOGNIZED but non-extensionRequest
// attribute the identifier collector must skip (aggregate only extensionRequests).
function challengePwAttr(v) { return b.sequence([b.oid(oid.byName("challengePassword")), b.set([b.utf8(v)])]); }
// An extensionRequest whose Extensions carries a SAN of dNSNames PLUS a non-SAN
// extension (basicConstraints) -- the collector must skip the non-SAN extension.
function extReqWithBasicConstraints(dnsNames) {
  var bc = b.sequence([b.oid(oid.byName("basicConstraints")), b.octetString(b.sequence([]))]);
  return b.sequence([b.oid(oid.byName("extensionRequest")), b.set([b.sequence([sanExtension(dnsNames), bc])])]);
}
// An extensionRequest whose SAN carries a single iPAddress GeneralName (tag 7).
function ipSanExtReqAttr(ipBytesArr) {
  var san = b.sequence([b.oid(oid.byName("subjectAltName")), b.octetString(b.sequence([b.contextPrimitive(7, Buffer.from(ipBytesArr))]))]);
  return b.sequence([b.oid(oid.byName("extensionRequest")), b.set([b.sequence([san])])]);
}
// Build a CSR from a subject + an arbitrary list of raw attribute TLVs (DER SET-OF ordered).
function buildCsrAttrs(o) {
  var attrTlvs = (o.attrs || []).slice().sort(Buffer.compare);
  var attrList = attrTlvs.length ? Buffer.concat(attrTlvs) : Buffer.alloc(0);
  var cri = b.sequence([b.integer(0n), o.subject || b.sequence([]), o.spki, b.contextConstructed(0, attrList)]);
  return b.sequence([cri, b.sequence([b.oid(ECDSA_SHA256)]), b.bitString(Buffer.from([0x00]), 0)]);
}
async function ecKeyPair() {
  var kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return { key: kp.privateKey, jwk: await subtle.exportKey("jwk", kp.publicKey), spki: Buffer.from(await subtle.exportKey("spki", kp.publicKey)) };
}
function b64uJson(s) { return JSON.parse(Buffer.from(pki.jose.base64url.decode(s)).toString("utf8")); }

var DIRECTORY = { newNonce: "https://ca/n", newAccount: "https://ca/a", newOrder: "https://ca/o", revokeCert: "https://ca/r", keyChange: "https://ca/k", meta: { termsOfService: "https://ca/tos" }, renewalInfo: "https://ca/ri" };
var ORDER = { status: "pending", expires: "2026-01-01T00:00:00Z", identifiers: [{ type: "dns", value: "example.org" }], authorizations: ["https://ca/authz/1"], finalize: "https://ca/o/1/finalize" };
var AUTHZ = { identifier: { type: "dns", value: "example.org" }, status: "pending", challenges: [{ type: "http-01", url: "https://ca/chall/1", status: "pending", token: "DGyRejmCefe7v4NfDGDKfA" }] };
var CHALLENGE = { type: "http-01", url: "https://ca/chall/1", status: "pending", token: "DGyRejmCefe7v4NfDGDKfA" };

// ---- object validators (RFC 8555 sec. 7.1.x) -------------------------
function testObjects() {
  // 39. a full directory validates.
  check("39. directory validates", pki.acme.validate("directory", DIRECTORY).newNonce === "https://ca/n");
  // 40. a directory missing a required resource rejects.
  var noNonce = Object.assign({}, DIRECTORY); delete noNonce.newNonce;
  check("40. directory missing newNonce rejected", code(function () { pki.acme.validate("directory", noNonce); }) === "acme/missing-field");
  // URL fields are PARSED, not prefix-matched -- a malformed or hostless value is rejected.
  check("40b. malformed directory URL rejected", code(function () { pki.acme.validate("directory", Object.assign({}, DIRECTORY, { newNonce: "https://[" })); }) === "acme/bad-directory");
  check("40c. hostless directory URL rejected", code(function () { pki.acme.validate("directory", Object.assign({}, DIRECTORY, { newNonce: "http://" })); }) === "acme/bad-directory");
  // a URL the parser would REPAIR (trim leading space, insert the missing //) is rejected.
  check("40d. leading-whitespace URL rejected", code(function () { pki.acme.validate("directory", Object.assign({}, DIRECTORY, { newNonce: " https://ca/n" })); }) === "acme/bad-directory");
  check("40e. authority-less URL rejected", code(function () { pki.acme.validate("directory", Object.assign({}, DIRECTORY, { newNonce: "https:ca.example/n" })); }) === "acme/bad-directory");
  // 41. an unrecognized order status rejects.
  check("41. order bad status rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { status: "complete" })); }) === "acme/bad-status");
  // 42. expires is required-when pending/valid; optional otherwise.
  var pendNoExp = Object.assign({}, ORDER); delete pendNoExp.expires;
  check("42a. pending order without expires rejected", code(function () { pki.acme.validate("order", pendNoExp); }) === "acme/missing-field");
  check("42b. invalid order without expires accepted", pki.acme.validate("order", Object.assign({}, pendNoExp, { status: "invalid" })).status === "invalid");
  // 43. finalize URL + non-empty authorizations required.
  var noFin = Object.assign({}, ORDER); delete noFin.finalize;
  check("43a. order without finalize rejected", code(function () { pki.acme.validate("order", noFin); }) === "acme/missing-field");
  check("43b. empty authorizations rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { authorizations: [] })); }) === "acme/bad-order");
  // 43c. Each resource kind is refused with its OWN code, so the code names the resource an
  // operator has to go and look at. These were assembled from a stem at runtime and so were
  // frozen by nothing; the two below had no test naming them at all.
  check("43c. a non-object authorization -> acme/bad-authorization",
    code(function () { pki.acme.validate("authorization", "not-an-object"); }) === "acme/bad-authorization");
  check("43d. a non-object challenge -> acme/bad-challenge",
    code(function () { pki.acme.validate("challenge", "not-an-object"); }) === "acme/bad-challenge");
  check("43e. a non-object directory -> acme/bad-directory",
    code(function () { pki.acme.validate("directory", "not-an-object"); }) === "acme/bad-directory");
  // 44. an authorization identifier value beginning *. rejected (sec. 7.1.4).
  check("44. authz wildcard value rejected", code(function () { pki.acme.validate("authorization", Object.assign({}, AUTHZ, { identifier: { type: "dns", value: "*.example.org" } })); }) === "acme/bad-identifier");
  // 45. wildcard flag true / false / absent all accepted for the authz shape.
  check("45a. wildcard true accepted", pki.acme.validate("authorization", Object.assign({}, AUTHZ, { wildcard: true })).wildcard === true);
  check("45b. wildcard false accepted", pki.acme.validate("authorization", Object.assign({}, AUTHZ, { wildcard: false })).wildcard === false);
  check("45c. wildcard absent accepted", pki.acme.validate("authorization", AUTHZ).status === "pending");
  // 46. validated is required-when the challenge is valid.
  check("46a. valid challenge without validated rejected", code(function () { pki.acme.validate("challenge", Object.assign({}, CHALLENGE, { status: "valid" })); }) === "acme/missing-field");
  check("46b. valid challenge with validated accepted", pki.acme.validate("challenge", Object.assign({}, CHALLENGE, { status: "valid", validated: "2026-01-01T00:00:00Z" })).status === "valid");
  // 47. a processing challenge MAY carry an error (errata 5732).
  check("47. processing challenge with error accepted", pki.acme.validate("challenge", Object.assign({}, CHALLENGE, { status: "processing", error: { type: "urn:ietf:params:acme:error:connection" } })).status === "processing");
  // a registered challenge type REQUIRES an entropy-bearing token; a short/absent one fails closed.
  check("46c. known challenge type without token rejected", code(function () { pki.acme.validate("challenge", { type: "http-01", url: "https://ca/c", status: "pending" }); }) === "acme/missing-field");
  check("46d. known challenge type with a short token rejected", code(function () { pki.acme.validate("challenge", { type: "http-01", url: "https://ca/c", status: "pending", token: "short" }); }) === "acme/bad-token");
  check("46e. unknown challenge type without a token accepted", pki.acme.validate("challenge", { type: "future-99", url: "https://ca/c", status: "pending" }).type === "future-99");
  // unknown fields are tolerated, never reflected.
  check("47b. unknown field ignored", pki.acme.validate("order", Object.assign({}, ORDER, { futureField: 1 })).status === "pending");
  // An ACME resource may carry extension members, and this validator documents unknown fields as
  // ignored. Ignoring one means not reading it: an accessor on an unknown name is caller code, so
  // invoking it lets a throwing getter leave by a path that carries no code, and lets a
  // side-effecting getter change a field the validator has not captured yet. The order of the keys
  // puts the unknown one first, which is where it would run before any known field is read.
  var unknownFired = 0;
  var withThrowingUnknown = {};
  Object.defineProperty(withThrowingUnknown, "futureField", {
    enumerable: true, configurable: true,
    get: function () { unknownFired++; throw new RangeError("an unknown field's accessor ran"); },
  });
  Object.keys(ORDER).forEach(function (k) { withThrowingUnknown[k] = ORDER[k]; });
  check("47b1. an unknown field's throwing accessor is never invoked",
    pki.acme.validate("order", withThrowingUnknown).status === "pending" && unknownFired === 0);

  var mutated = {};
  Object.defineProperty(mutated, "futureField", {
    enumerable: true, configurable: true,
    get: function () { mutated.status = "valid"; return 1; },
  });
  Object.keys(ORDER).forEach(function (k) { mutated[k] = ORDER[k]; });
  check("47b2. and it cannot change a known field before that field is read",
    pki.acme.validate("order", mutated).status === "pending");
  // a wildcard dns identifier is legal in an ORDER (CA order resources carry them);
  // the order validator must not reject the *. shape the authorization validator does.
  check("47c. wildcard order identifier accepted", pki.acme.validate("order", Object.assign({}, ORDER, { identifiers: [{ type: "dns", value: "*.example.org" }] })).identifiers.length === 1);
  check("47d. double-label wildcard order identifier rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { identifiers: [{ type: "dns", value: "*.*.example.org" }] })); }) === "acme/bad-identifier");
  // an account contact is a URI, most commonly mailto: -- it must not be narrowed to http(s).
  check("47e. account mailto contact accepted", pki.acme.validate("account", { status: "valid", orders: "https://ca/acct/1/orders", contact: ["mailto:admin@example.org"] }).status === "valid");
  check("47f. account non-URI contact rejected", code(function () { pki.acme.validate("account", { status: "valid", orders: "https://ca/acct/1/orders", contact: ["not a uri"] }); }) === "acme/bad-account");
  // a syntactically well-formed but CALENDAR-impossible RFC 3339 instant is rejected.
  check("47g. impossible month rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-13-01T00:00:00Z" })); }) === "acme/bad-order");
  check("47h. February 30 rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-02-30T00:00:00Z" })); }) === "acme/bad-order");
  check("47i. hour 25 rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-01-01T25:00:00Z" })); }) === "acme/bad-order");
  check("47j. out-of-range zone offset rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-01-01T00:00:00+25:00" })); }) === "acme/bad-order");

  /* 47k-47o. A validator's verdict must be about a value it actually read. The shared field walk read
     `obj[field.name]` THREE times per field: the closed-enum check, the error message, and the type
     check. An accessor answers each read separately, so a `status` could pass the enum allowlist as
     "valid" and be anything at all by the time the type check or any later reader looked, while the
     validator reported the object as conforming. A closed status enum is the whole point of validating an
     ACME state, so the check passing for a value the object does not carry is the check not happening.
     Each field's value is read ONCE per field now. The object is still returned as-is, which the
     documented signature fixes; what changed is that the verdict is about one value. */
  function reads(obj, member) {
    var n = 0, answers = arguments[2];
    var out = {};
    Object.keys(obj).forEach(function (k) {
      Object.defineProperty(out, k, {
        enumerable: true,
        get: function () {
          if (k !== member) return obj[k];
          n += 1;
          return answers ? answers(n) : obj[k];
        },
      });
    });
    return { obj: out, count: function () { return n; } };
  }

  var acctSrc = { status: "valid", orders: "https://ca/acct/1/orders" };
  var acctProbe = reads(acctSrc, "status", function (n) { return n === 1 ? "valid" : "NOT-A-STATUS"; });
  var acctCode = code(function () { pki.acme.validate("account", acctProbe.obj); });
  check("47k. an accessor-backed status cannot pass the enum as one value and be typed as another (" +
    acctProbe.count() + " read(s), " + acctCode + ")",
    acctProbe.count() <= 1);
  /* CONTROL: a plain conforming account still validates and a genuinely bad status is still refused, so
     reading the field once did not change either verdict. */
  check("47l. CONTROL a conforming account still validates and a bad status is still refused",
    pki.acme.validate("account", acctSrc).status === "valid" &&
    code(function () { pki.acme.validate("account", { status: "NOPE" }); }) === "acme/bad-status");

  /* `validateProblem` read `obj.type` twice in one expression: the string test, then the namespace test.
     A non-string on the second read reached `.indexOf` and raised a bare TypeError with no code. */
  var probSrc = { type: "urn:ietf:params:acme:error:malformed", detail: "x" };
  var probProbe = reads(probSrc, "type", function (n) { return n === 1 ? probSrc.type : 42; });
  var probCode = code(function () { pki.acme.validateProblem(probProbe.obj); });
  check("47m. validateProblem reads type once, so a divergent second read cannot reach .indexOf (" +
    probProbe.count() + " read(s), " + probCode + ")",
    probProbe.count() <= 1 && probCode.indexOf("RAW:") !== 0);
  check("47n. CONTROL a conforming problem still validates and one outside the namespace is refused",
    pki.acme.validateProblem(probSrc).type === probSrc.type &&
    code(function () { pki.acme.validateProblem({ type: "urn:example:other" }); }) === "acme/bad-problem");

  /* `identify` is a DISPATCHER: what it returns decides which validator a caller reaches for. It read
     `obj.type` twice, so the kind it names could be chosen from one value and the object carry another. */
  var idSrc = { type: "urn:ietf:params:acme:error:malformed" };
  var idProbe = reads(idSrc, "type", function (n) { return n === 1 ? idSrc.type : "dns"; });
  var idKind = pki.acme.identify(idProbe.obj);
  check("47o. identify reads type once, so the kind it names comes from one value (" +
    idProbe.count() + " read(s), named " + idKind + ")",
    idProbe.count() <= 1);
  check("47p. CONTROL identify still names each kind it knows",
    pki.acme.identify(idSrc) === "problem" &&
    pki.acme.identify({ type: "dns", value: "example.com" }) === "unknown" &&
    pki.acme.identify({ suggestedWindow: {} }) === "renewalInfo");

  /* `validateRenewalInfo` read `suggestedWindow` twice: the object test, then the binding whose `start`
     and `end` are parsed. A non-object on the second read reached `.start` and raised a bare TypeError. */
  var riSrc = { suggestedWindow: { start: "2027-01-01T00:00:00Z", end: "2027-01-02T00:00:00Z" } };
  var riProbe = reads(riSrc, "suggestedWindow", function (n) { return n === 1 ? riSrc.suggestedWindow : 7; });
  var riCode = code(function () { pki.acme.validateRenewalInfo(riProbe.obj); });
  check("47q. validateRenewalInfo reads suggestedWindow once (" + riProbe.count() + " read(s), " +
    riCode + ")",
    riProbe.count() <= 1 && riCode.indexOf("RAW:") !== 0);
  check("47r. CONTROL a conforming renewalInfo still validates and an inverted window is refused",
    pki.acme.validateRenewalInfo(riSrc).suggestedWindow.start === riSrc.suggestedWindow.start &&
    code(function () {
      pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2027-01-02T00:00:00Z", end: "2027-01-01T00:00:00Z" } });
    }) === "acme/bad-renewal-window");
  check("47k. leap-year February 29 accepted", pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2028-02-29T00:00:00Z" })).status === "pending");
  check("47l. non-leap February 29 rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-02-29T00:00:00Z" })); }) === "acme/bad-order");
  // a :60 leap second is rejected -- the toolkit only handles instants it can compare.
  check("47o. leap-second timestamp rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: "2026-06-30T23:59:60Z" })); }) === "acme/bad-order");
  // an authorization's challenges are each validated as a challenge, not just "an object".
  check("47m. authz with a malformed challenge rejected", code(function () { pki.acme.validate("authorization", Object.assign({}, AUTHZ, { challenges: [{ type: "http-01" }] })); }) === "acme/missing-field");
  check("47n. authz with a bad-status challenge rejected", code(function () { pki.acme.validate("authorization", Object.assign({}, AUTHZ, { challenges: [{ type: "http-01", url: "https://ca/c", status: "bogus" }] })); }) === "acme/bad-status");
  // a non-string value in an RFC 3339 field is rejected (a numeric expiry never reaches a Date compare).
  check("81a. non-string expires rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { expires: 5 })); }) === "acme/bad-order");
  // a non-string plain string field, a non-object object field, and a non-boolean boolean field are each rejected.
  check("81b. non-string replaces rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { replaces: 5 })); }) === "acme/bad-order");
  check("81c. non-object error field rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { error: 5 })); }) === "acme/bad-order");
  check("81d. non-boolean account termsOfServiceAgreed rejected", code(function () { pki.acme.validate("account", { status: "valid", termsOfServiceAgreed: "yes" }); }) === "acme/bad-account");
  // a URL-typed array element that is not a URL string is rejected element-wise.
  check("81e. authorizations with a non-URL element rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { authorizations: ["not-a-url"] })); }) === "acme/bad-order");
  // a valid numeric zone offset is accepted; an out-of-range offset MINUTE (>59) is rejected.
  check("81f. numeric zone offset accepted", pki.acme.validate("order", Object.assign({}, ORDER, { notBefore: "2026-01-01T00:00:00+05:30" })).status === "pending");
  check("81g. out-of-range offset minute rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { notBefore: "2026-01-01T00:00:00+00:60" })); }) === "acme/bad-order");
  // a non-array value in an array-typed field is rejected (before any element walk).
  check("81h. non-array identifiers rejected", code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { identifiers: "example.org" })); }) === "acme/bad-order");
}

// ---- state machines (RFC 8555 sec. 7.1.6) ----------------------------
function testTransitions() {
  // 48. every legal edge accepted; one illegal edge per machine rejected.
  check("48a. order pending->ready ok", code(function () { pki.acme.assertTransition("order", "pending", "ready"); }) === "NO-THROW");
  check("48b. order ready->processing->valid ok", code(function () { pki.acme.assertTransition("order", "ready", "processing"); pki.acme.assertTransition("order", "processing", "valid"); }) === "NO-THROW");
  check("48c. any->invalid ok", code(function () { pki.acme.assertTransition("order", "processing", "invalid"); }) === "NO-THROW");
  check("48d. order valid->pending rejected", code(function () { pki.acme.assertTransition("order", "valid", "pending"); }) === "acme/bad-transition");
  check("48e. challenge invalid->valid rejected", code(function () { pki.acme.assertTransition("challenge", "invalid", "valid"); }) === "acme/bad-transition");
  check("48f. authz deactivated->valid rejected", code(function () { pki.acme.assertTransition("authorization", "deactivated", "valid"); }) === "acme/bad-transition");
  check("48g. challenge processing retry (self) ok", code(function () { pki.acme.assertTransition("challenge", "processing", "processing"); }) === "NO-THROW");
  // a terminal valid order/challenge must NOT regress to invalid (RFC 8555 sec. 7.1.6).
  check("48h. order valid->invalid rejected (valid is terminal)", code(function () { pki.acme.assertTransition("order", "valid", "invalid"); }) === "acme/bad-transition");
  check("48i. challenge valid->invalid rejected (valid is terminal)", code(function () { pki.acme.assertTransition("challenge", "valid", "invalid"); }) === "acme/bad-transition");
  // a non-terminal state -> invalid stays legal (the table, not a blanket shortcut).
  check("48j. order ready->invalid ok", code(function () { pki.acme.assertTransition("order", "ready", "invalid"); }) === "NO-THROW");
  // a synchronous CA may issue immediately: ready -> valid without a visible processing (RFC 8555 sec. 7.1.6).
  check("48k. order ready->valid ok (synchronous issuance)", code(function () { pki.acme.assertTransition("order", "ready", "valid"); }) === "NO-THROW");
  // an unknown resource kind has no transition table -- fail closed, never accept the edge.
  check("48l. assertTransition unknown kind rejected", code(function () { pki.acme.assertTransition("account", "valid", "revoked"); }) === "acme/bad-input");
  // an inherited Object.prototype name as the kind or the from-status must take the same fail-closed path, not a bare TypeError or a silently skipped validation.
  check("48m. assertTransition inherited-property kind (toString) rejected", code(function () { pki.acme.assertTransition("toString", "pending", "ready"); }) === "acme/bad-input");
  check("48n. assertTransition inherited-property from-status (toString) rejected", code(function () { pki.acme.assertTransition("order", "toString", "ready"); }) === "acme/bad-transition");
  check("48o. validate inherited-property kind (toString) rejected, never a silent pass", code(function () { pki.acme.validate("toString", {}); }) === "acme/bad-input");
}

// ---- problem documents (RFC 8555 sec. 6.7) ---------------------------
function testProblem() {
  // 49. a top-level identifier is forbidden.
  check("49. problem top-level identifier rejected", code(function () { pki.acme.validate("problem", { type: "urn:ietf:params:acme:error:malformed", identifier: { type: "dns", value: "x" } }); }) === "acme/bad-problem");
  // the type MUST be in the ACME error namespace -- a generic problem+json (about:blank) is not an ACME error.
  check("49b. non-namespace problem type rejected", code(function () { pki.acme.validate("problem", { type: "about:blank" }); }) === "acme/bad-problem");
  check("49c. non-namespace subproblem type rejected", code(function () { pki.acme.validateProblem({ type: "urn:ietf:params:acme:error:compound", subproblems: [{ type: "about:blank" }] }); }) === "acme/bad-problem");
  // 50. subproblems (each optionally carrying an identifier) surfaced.
  var compound = { type: "urn:ietf:params:acme:error:compound", subproblems: [{ type: "urn:ietf:params:acme:error:rejectedIdentifier", identifier: { type: "dns", value: "a.example" } }] };
  check("50. compound + subproblem identifier accepted", pki.acme.validate("problem", compound).subproblems.length === 1);
  // validateProblem is reachable directly (not only via validate("problem", ...)).
  check("50b. validateProblem accepts a bare problem document", pki.acme.validateProblem({ type: "urn:ietf:params:acme:error:malformed", detail: "x" }).detail === "x");
  // a subproblem identifier MAY be a wildcard (a rejectedIdentifier for a wildcard order).
  check("50c. wildcard subproblem identifier accepted", pki.acme.validateProblem({ type: "urn:ietf:params:acme:error:compound", subproblems: [{ type: "urn:ietf:params:acme:error:rejectedIdentifier", identifier: { type: "dns", value: "*.example.org" } }] }).subproblems.length === 1);
  // a non-object problem document, and a non-array subproblems member, each fail closed.
  check("50d. non-object problem document rejected", code(function () { pki.acme.validateProblem(5); }) === "acme/bad-problem");
  check("50e. non-array subproblems rejected", code(function () { pki.acme.validateProblem({ type: "urn:ietf:params:acme:error:compound", subproblems: "x" }); }) === "acme/bad-problem");
  // an unknown object kind routed through validate() fails closed with a typed fault.
  check("50f. validate unknown kind rejected", code(function () { pki.acme.validate("bogus", {}); }) === "acme/bad-input");
}

// ---- identifiers (RFC 8555 sec. 7.1.4 / RFC 8738) --------------------
function testIdentifiers() {
  function dns(v) { return pki.acme.validate("authorization", { identifier: { type: "dns", value: v }, status: "pending", challenges: [{ type: "http-01", url: "https://ca/c", status: "pending", token: "DGyRejmCefe7v4NfDGDKfA" }] }); }
  // 52. a non-ASCII (u-umlaut) dns value rejected (A-label required).
  check("52. non-ASCII dns rejected", code(function () { dns("münchen.example"); }) === "acme/bad-identifier");
  // 53. a malformed xn-- A-label rejected.
  check("53. bad xn-- ACE rejected", code(function () { dns("xn--.example"); }) === "acme/bad-identifier");
  check("53b. good xn-- ACE accepted", dns("xn--mnchen-3ya.example").status === "pending");
  // a label over 63 octets is invalid (RFC 1035 sec. 2.3.4).
  check("53c. over-long dns label rejected", code(function () { dns(new Array(65).join("a") + ".example"); }) === "acme/bad-identifier");
  check("53d. 63-octet label accepted", dns(new Array(64).join("a") + ".example").status === "pending");
  // A value whose last label is a number is an IPv4 address to a resolver and to WHATWG URL
  // (127.0.0.1, 0x7f.0.0.1, 0177.0.0.1, 127.1), so it is no domain name. An address takes the
  // "ip" identifier type (RFC 8738 sec. 3); as a "dns" identifier, a dNSName SAN would prove it.
  ["127.0.0.1", "0x7f.0.0.1", "0177.0.0.1", "127.1", "2130706433", "a.0x1", "example.123"].forEach(function (v) {
    check("53e. an address as a dns identifier is rejected: " + v, code(function () { dns(v); }) === "acme/bad-identifier");
    check("53f. and as a dns order identifier: " + v,
      code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { identifiers: [{ type: "dns", value: v }] })); }) === "acme/bad-identifier");
  });
  check("53g. a wildcard over an address is rejected as an order identifier",
    code(function () { pki.acme.validate("order", Object.assign({}, ORDER, { identifiers: [{ type: "dns", value: "*.0.0.1" }] })); }) === "acme/bad-identifier");
  check("53h. CONTROL: a numeric label that is not the last is an ordinary name", dns("123.example").status === "pending" && dns("0x7f.example").status === "pending");
  // 54. ip canonical round-trip (RFC 8738 / RFC 5952).
  function ip(v) { return pki.acme.validate("authorization", { identifier: { type: "ip", value: v }, status: "pending", challenges: [{ type: "http-01", url: "https://ca/c", status: "pending", token: "DGyRejmCefe7v4NfDGDKfA" }] }); }
  check("54a. IPv4 leading-zero rejected", code(function () { ip("192.168.001.001"); }) === "acme/bad-identifier");
  check("54b. IPv6 non-canonical rejected", code(function () { ip("2001:0db8::1"); }) === "acme/bad-identifier");
  check("54c. IPv6 canonical accepted", ip("2001:db8::1").status === "pending");
  check("54d. IPv4 canonical accepted", ip("192.168.1.1").status === "pending");
  check("54e. IPv6 uppercase rejected", code(function () { ip("2001:DB8::1"); }) === "acme/bad-identifier");
  // an identifier missing its value (or not an object) fails closed, never a raw TypeError.
  check("55a. identifier missing value rejected", code(function () { pki.acme.validate("authorization", { identifier: { type: "dns" }, status: "pending", challenges: [{ type: "http-01", url: "https://ca/c", status: "pending", token: "DGyRejmCefe7v4NfDGDKfA" }] }); }) === "acme/bad-identifier");
  // an empty dns value and an over-253-character dns value are each rejected.
  check("55b. empty dns value rejected", code(function () { dns(""); }) === "acme/bad-identifier");
  var over253 = new Array(64).join("a") + "." + new Array(64).join("a") + "." + new Array(64).join("a") + "." + new Array(64).join("a");
  check("55c. over-253-character dns name rejected", code(function () { dns(over253); }) === "acme/bad-identifier");
  // an ip value that is neither IPv4 nor IPv6 textual form is rejected.
  check("55d. non-address ip value rejected", code(function () { ip("hello"); }) === "acme/bad-identifier");
  // IPv6 canonicalization fails closed on: two "::" runs, a wrong group count, a bad hex
  // group, and a "::" that would compress zero groups (fill < 1).
  check("55e. IPv6 with two :: runs rejected", code(function () { ip("2001::db8::1"); }) === "acme/bad-identifier");
  check("55f. IPv6 wrong group count rejected", code(function () { ip("1:2:3"); }) === "acme/bad-identifier");
  check("55g. IPv6 non-hex group rejected", code(function () { ip("2001:db8::x"); }) === "acme/bad-identifier");
  check("55h. IPv6 :: with nothing to compress rejected", code(function () { ip("1:2:3:4:5:6:7:8::"); }) === "acme/bad-identifier");
  // a fully-expanded IPv6 with no compressible zero run round-trips and is accepted.
  check("55i. IPv6 with no zero-run accepted", ip("2001:db8:1:2:3:4:5:6").status === "pending");
  // a label that PASSES the generic LDH check but is not a well-formed xn-- A-label is
  // rejected -- a bare "xn--" fails LDH first, so "xn---a" is needed to reach the
  // ACE-specific check (a hyphen where the ACE payload's first char must be alnum).
  check("55j. LDH-valid but malformed xn-- A-label rejected", code(function () { dns("xn---a.example"); }) === "acme/bad-identifier");
  // a leading "::" IPv6 (loopback ::1) canonicalizes with an EMPTY left half and is
  // accepted -- the left of the "::" split is "" (falsy), taking the empty-groups path.
  check("55k. leading :: IPv6 (::1) accepted", ip("::1").status === "pending");
}

// ---- identify mutual exclusion (RFC 8555 dispatch) -------------------
function testIdentify() {
  // 80. every fixture identifies as exactly one kind.
  var cases = { directory: DIRECTORY, order: ORDER, authorization: AUTHZ, challenge: CHALLENGE, renewalInfo: { suggestedWindow: { start: "2026-01-01T00:00:00Z", end: "2026-01-08T00:00:00Z" } }, account: { status: "valid", orders: "https://ca/acct/1/orders" }, problem: { type: "urn:ietf:params:acme:error:malformed" }, jws: { protected: "eyJ", payload: "", signature: "abc" } };
  var ok = true;
  Object.keys(cases).forEach(function (k) { if (pki.acme.identify(cases[k]) !== k) { ok = false; console.log("  identify " + k + " -> " + pki.acme.identify(cases[k])); } });
  check("80. every ACME object identifies as its one kind", ok);
  // a DER structure (a Buffer / non-object) identifies as unknown, never routes.
  check("80b. DER buffer -> unknown", pki.acme.identify(Buffer.from([0x30, 0x03])) === "unknown");
  check("80c. plain object -> unknown", pki.acme.identify({ hello: 1 }) === "unknown");
  // a non-object (null / primitive) identifies as unknown, never a kind.
  check("80d. null -> unknown", pki.acme.identify(null) === "unknown");
  check("80e. number -> unknown", pki.acme.identify(5) === "unknown");
  // the account discriminator resolves on ANY of orders / contact / termsOfServiceAgreed.
  check("80f. status+contact -> account", pki.acme.identify({ status: "valid", contact: ["mailto:a@b.example"] }) === "account");
  check("80g. status+termsOfServiceAgreed -> account", pki.acme.identify({ status: "valid", termsOfServiceAgreed: true }) === "account");
  // a bare status with no account marker is not an account.
  check("80h. status alone -> unknown", pki.acme.identify({ status: "valid" }) === "unknown");
}

// ---- challenge computations (RFC 8555 sec. 8 / 8737 / 8738) ----------
var TOKEN = "DGyRejmCefe7v4NfDGDKfA";   // 22 base64url chars
async function testChallenges() {
  var ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var jwk = await subtle.exportKey("jwk", ec.publicKey);
  var ec2 = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  var jwk2 = await subtle.exportKey("jwk", ec2.publicKey);
  // 51. token syntax: `=`, `+`, and a 21-char token each rejected.
  check("51a. token with = rejected", (await acode(function () { return pki.acme.keyAuthorization("DGyRejmCefe7v4NfDGDKf=", jwk); })) === "acme/bad-token");
  check("51b. token with + rejected", (await acode(function () { return pki.acme.keyAuthorization("DGyRejmCefe7v4NfDGDK+A", jwk); })) === "acme/bad-token");
  check("51c. 21-char token rejected", (await acode(function () { return pki.acme.keyAuthorization("DGyRejmCefe7v4NfDGDKf", jwk); })) === "acme/bad-token");
  // 51d. The character set the token is checked against is a table holding an entry per character it
  // allows and nothing at the codes it does not. Built as an array literal, every code outside the
  // set was a hole, and a read at a hole answers from the array prototype: with `Array.prototype[47]`
  // installed, `/` read as allowed and a token carrying it was accepted. The table has no prototype
  // now, so there is nothing to inherit. A value at 47 and at 43 (`+`, also outside the set) leaves
  // both refusals in place.
  var slashToken = "DGyRejmCefe7v4NfDGDKf/";
  var underProto;
  Object.defineProperty(Array.prototype, "47", { configurable: true, value: true, writable: true });
  Object.defineProperty(Array.prototype, "43", { configurable: true, value: true, writable: true });
  try {
    underProto = await acode(function () { return pki.acme.keyAuthorization(slashToken, jwk); });
  } finally { delete Array.prototype[47]; delete Array.prototype[43]; }
  check("51d. a value installed at an array index cannot make a disallowed token character pass (" +
    underProto + ")", underProto === "acme/bad-token");
  // 56. keyAuthorization = token.thumbprint; changing the account key changes it.
  var ka = await pki.acme.keyAuthorization(TOKEN, jwk);
  var tp = await pki.jose.thumbprint(jwk);
  check("56. keyAuthorization format", ka === TOKEN + "." + tp && ka !== (await pki.acme.keyAuthorization(TOKEN, jwk2)));
  // 57. http-01 path + body.
  var h = await pki.acme.http01(TOKEN, jwk);
  check("57. http-01 path + body", h.path === "/.well-known/acme-challenge/" + TOKEN && h.body === ka && !/\n$/.test(h.body));
  // 58. dns-01 name + value = b64u(sha256(keyAuth)).
  var d = await pki.acme.dns01(TOKEN, jwk, "example.org");
  var expectDns = pki.jose.base64url.encode(Buffer.from(await subtle.digest("SHA-256", Buffer.from(ka, "ascii"))));
  check("58. dns-01 name + digest", d.name === "_acme-challenge.example.org" && d.value === expectDns);
  // 59. wildcard order identifier validates at the base domain.
  check("59. dns-01 wildcard strip", (await pki.acme.dns01(TOKEN, jwk, "*.example.org")).name === "_acme-challenge.example.org");
  // 60. tls-alpn extnValue = OCTET STRING(32) of the digest; build/read round-trip.
  var digest32 = Buffer.from(await subtle.digest("SHA-256", Buffer.from(ka, "ascii")));
  var ext = await pki.acme.tlsAlpn01Extension(TOKEN, jwk);
  var extDec = asn1.decode(ext);
  var innerAuth = asn1.read.octetString(asn1.decode(asn1.read.octetString(extDec.children[extDec.children.length - 1])));
  check("60. tls-alpn extnValue 32-byte digest round-trip", innerAuth.length === 32 && innerAuth.equals(digest32) && extDec.children[1].tagNumber === 1 /* BOOLEAN critical */);
  // a full validation cert verifies; a 31/33-byte Authorization is rejected.
  var goodCert = makeValidationCert([acmeIdExt(digest32, true), sanExt([dnsName("pkijs.com")], false)]);
  check("60b. valid tls-alpn cert verifies", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "NO-THROW");
  // A dNSName SAN never proves an address: a "dns" identifier that is one is refused before the SAN is read.
  var addrCert = makeValidationCert([acmeIdExt(digest32, true), sanExt([dnsName("127.0.0.1")], false)]);
  check("60b1. a dns identifier that is an address is refused, whatever the dNSName says",
    (await acode(function () { return pki.acme.verifyTlsAlpn01(addrCert, TOKEN, jwk, { type: "dns", value: "127.0.0.1" }); })) === "acme/bad-identifier");
  check("60c. 33-byte Authorization rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(makeValidationCert([acmeIdExt(Buffer.alloc(33), true), sanExt([dnsName("pkijs.com")], false)]), TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // 61. non-critical acmeIdentifier + a two-entry SAN each rejected.
  check("61a. non-critical acmeIdentifier rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(makeValidationCert([acmeIdExt(digest32, false), sanExt([dnsName("pkijs.com")], false)]), TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  check("61b. two-entry SAN rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(makeValidationCert([acmeIdExt(digest32, true), sanExt([dnsName("pkijs.com"), dnsName("www.pkijs.com")], false)]), TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // 61c. a wrong-domain SAN rejected.
  check("61c. wrong SAN dNSName rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, { type: "dns", value: "other.example" }); })) === "acme/bad-tlsalpn");
  // 61d. a wildcard or malformed dns identifier is rejected (tls-alpn validates a base name).
  var wildCert = makeValidationCert([acmeIdExt(digest32, true), sanExt([dnsName("*.example.org")], false)]);
  check("61d. wildcard dns identifier rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(wildCert, TOKEN, jwk, { type: "dns", value: "*.example.org" }); })) === "acme/bad-identifier");
  check("61e. dns identifier with no value fails closed (no TypeError)", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, { type: "dns" }); })) === "acme/bad-identifier");
  // 62. an ip identifier requires a single iPAddress SAN.
  var ipCert = makeValidationCert([acmeIdExt(digest32, true), sanExt([ipName([192, 168, 1, 1])], false)]);
  check("62a. ip identifier iPAddress SAN accepted", (await acode(function () { return pki.acme.verifyTlsAlpn01(ipCert, TOKEN, jwk, { type: "ip", value: "192.168.1.1" }); })) === "NO-THROW");
  check("62b. ip identifier with dNSName SAN rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, { type: "ip", value: "192.168.1.1" }); })) === "acme/bad-tlsalpn");
  // 62c. the iPAddress SAN VALUE must equal the requested ip -- a cert for one IP must
  // not verify for a different requested IP (only the tag was checked before).
  check("62c. mismatched iPAddress SAN rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(ipCert, TOKEN, jwk, { type: "ip", value: "203.0.113.10" }); })) === "acme/bad-tlsalpn");
  var ip6Cert = makeValidationCert([acmeIdExt(digest32, true), sanExt([ipName([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])], false)]);
  check("62d. matching IPv6 iPAddress SAN accepted", (await acode(function () { return pki.acme.verifyTlsAlpn01(ip6Cert, TOKEN, jwk, { type: "ip", value: "2001:db8::1" }); })) === "NO-THROW");
  // 62e. a non-canonical ip identifier is REJECTED, not silently normalized to match.
  check("62e. non-canonical ip identifier rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(ipCert, TOKEN, jwk, { type: "ip", value: "192.168.001.001" }); })) === "acme/bad-identifier");
  check("62f. ip identifier with no value fails closed (no TypeError)", (await acode(function () { return pki.acme.verifyTlsAlpn01(ipCert, TOKEN, jwk, { type: "ip" }); })) === "acme/bad-identifier");
  // 63. the acmeIdentifier OID row resolves.
  check("63. acmeIdentifier OID row", oid.name("1.3.6.1.5.5.7.1.31") === "acmeIdentifier");
  // dns01 requires a domain string -- a non-string fails closed (no raw TypeError).
  check("63b. dns01 non-string domain rejected", (await acode(function () { return pki.acme.dns01(TOKEN, jwk, 123); })) === "acme/bad-identifier");
  // a same-length (32-byte) but WRONG Authorization digest is rejected (not just a length check).
  var wrongDigestCert = makeValidationCert([acmeIdExt(Buffer.alloc(32, 7), true), sanExt([dnsName("pkijs.com")], false)]);
  check("63c. wrong 32-byte Authorization digest rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(wrongDigestCert, TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // a validation cert with the acmeIdentifier but no SubjectAltName is rejected.
  check("63d. missing SubjectAltName rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(makeValidationCert([acmeIdExt(digest32, true)]), TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // a missing / typeless identifier argument fails closed with a typed input fault.
  check("63e. null identifier rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, null); })) === "acme/bad-input");
  check("63f. identifier with no type rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, {}); })) === "acme/bad-input");
  // a dns identifier whose SAN entry is an iPAddress (wrong tag) is rejected.
  check("63g. dns identifier vs iPAddress SAN rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(ipCert, TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // an unsupported identifier type (neither dns nor ip) is rejected.
  check("63h. unsupported identifier type rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(goodCert, TOKEN, jwk, { type: "email", value: "a@b" }); })) === "acme/bad-tlsalpn");
  // a malformed acmeIdentifier extnValue (inner DER is not an OCTET STRING) is rejected.
  var malformedAuthCert = makeValidationCert([acmeIdExtRaw(b.integer(5n), true), sanExt([dnsName("pkijs.com")], false)]);
  check("63i. malformed acmeIdentifier extnValue rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(malformedAuthCert, TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
  // a wrong-length iPAddress SAN is rejected by the SAN decoder (fail closed before the compare).
  var badIpLenCert = makeValidationCert([acmeIdExt(digest32, true), sanExt([ipName([1, 2, 3])], false)]);
  check("63j. wrong-length iPAddress SAN rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(badIpLenCert, TOKEN, jwk, { type: "ip", value: "192.168.1.1" }); })) === "acme/bad-extension-value");
  // a validation cert that HAS extensions but carries no acmeIdentifier is rejected on the
  // missing-extension path (distinct from a cert with no extensions at all).
  check("63k. cert with extensions but no acmeIdentifier rejected", (await acode(function () { return pki.acme.verifyTlsAlpn01(makeValidationCert([sanExt([dnsName("pkijs.com")], false)]), TOKEN, jwk, { type: "dns", value: "pkijs.com" }); })) === "acme/bad-tlsalpn");
}

// ---- request builders (RFC 8555 sec. 7.x) ----------------------------
async function testBuilders() {
  var acct = await ecKeyPair();
  var cert = await ecKeyPair();
  var kid = "https://ca/acct/1";
  var base = { key: acct.key, alg: "ES256", nonce: "aGVsbG8", url: "https://ca/o", kid: kid };

  /* The request builders validate a member and then serialize it into the payload they SIGN, and each read
     of an accessor answers separately: the validator saw one reading and the signed JWS carried another.
     So every documented payload rule could be satisfied by a value the request does not contain, the
     sharpest case being `revokeCert`, where the RFC 5280 CRLReason whitelist exists to exclude exactly one
     value (7, unassigned) and that is what could reach the certification authority.
     The client methods were never exposed, because they already pass their options through the gate that
     refuses an accessor-backed field. These module-level builders now do too, which refuses such an object
     outright rather than reading it once. */
  function twoFaced(src, member, first, second) {
    var n = 0;
    var bag = Object.assign({}, src);
    delete bag[member];
    Object.defineProperty(bag, member, {
      enumerable: true,
      get: function () { n += 1; return n === 1 ? first : second; },
    });
    return bag;
  }
  var revokeBase = Object.assign({}, base, { certificate: cert.der || cert.certDer });
  if (revokeBase.certificate === undefined) {
    revokeBase.certificate = pki.schema.x509.pemDecode(vectors.CERT_EC_PEM, "CERTIFICATE");
  }
  var reasonCode = await acode(function () {
    return pki.acme.revokeCert(twoFaced(revokeBase, "reason", 1, 7));
  });
  check("B-R1. revokeCert cannot pass the CRLReason whitelist as one value and sign another (" +
    reasonCode + ")",
    reasonCode !== "NO-THROW");
  /* CONTROL: an assigned reason still signs, and the unassigned 7 is still refused as a plain value, so
     the gate did not narrow the reasons the RFC assigns. */
  check("B-R2. CONTROL an assigned reason still signs and the unassigned 7 is still refused",
    typeof (await pki.acme.revokeCert(Object.assign({}, revokeBase, { reason: 1 }))).signature === "string" &&
    (await acode(function () {
      return pki.acme.revokeCert(Object.assign({}, revokeBase, { reason: 7 }));
    })) === "acme/bad-revocation-reason");
  /* The same shape on the contact list, the other documented payload rule: a mailto carrying header
     fields is refused, and it must not reach the signed payload by answering the validator differently. */
  var contactCode = await acode(function () {
    return pki.acme.updateAccount(twoFaced(base, "contact",
      ["mailto:admin@example.org"], ["mailto:admin@example.org?subject=hijack"]));
  });
  check("B-R3. updateAccount cannot validate one contact list and sign another (" + contactCode + ")",
    contactCode !== "NO-THROW");
  check("B-R4. CONTROL a clean contact list still signs and a mailto with header fields is still refused",
    typeof (await pki.acme.updateAccount(Object.assign({}, base, {
      contact: ["mailto:admin@example.org"] }))).signature === "string" &&
    (await acode(function () {
      return pki.acme.updateAccount(Object.assign({}, base, {
        contact: ["mailto:admin@example.org?subject=x"] }));
    })) !== "NO-THROW");

  // 64. finalize payload csr = strict-b64u DER (not PEM); decodes back to the CSR.
  var goodCsr = buildCsr({ spki: cert.spki, san: ["example.org"] });
  var fin = await pki.acme.finalize(Object.assign({}, base, { url: "https://ca/o/1/finalize", csr: goodCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk }));
  check("64. finalize csr is b64u DER round-trip", Buffer.from(pki.jose.base64url.decode(b64uJson(fin.payload).csr)).equals(goodCsr));
  // the outer JWS verifies under the account key + acme-outer profile.
  check("64b. finalize JWS verifies", (await acode(function () { return pki.jose.verify(fin, { profile: "acme-outer", key: acct.jwk }); })) === "NO-THROW");

  // 65. identifier-set match (order-insensitive; CN counted).
  check("65a. matching SAN accepted", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  check("65b. mismatched identifiers rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns", value: "other.example" }], accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");
  check("65c. superset order rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns", value: "example.org" }, { type: "dns", value: "www.example.org" }], accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");
  var cnCsr = buildCsr({ spki: cert.spki, subject: cnSubject("cn.example") });
  check("65d. CN counted in the identifier set", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: cnCsr, identifiers: [{ type: "dns", value: "cn.example" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  check("65e. finalize with a malformed identifier fails closed (no TypeError)", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns" }], accountJwk: acct.jwk })); })) === "acme/bad-identifier");
  check("65f. finalize with a sparse identifiers array (a hole) is refused, not skipped", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: new Array(1), accountJwk: acct.jwk })); })) === "acme/bad-input");
  // 65f/g. a SECOND extensionRequest attribute's SAN is aggregated, not ignored.
  var twoAttrCsr = buildCsr({ spki: cert.spki, san: ["example.org"], san2: ["extra.example"] });
  check("65f. finalize counts a second extensionRequest's SAN (mismatch)", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: twoAttrCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");
  check("65g. finalize matches the full aggregated set", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: twoAttrCsr, identifiers: [{ type: "dns", value: "example.org" }, { type: "dns", value: "extra.example" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  // 65h. every subject CN is counted (a second CN cannot be smuggled past the match).
  var twoCnCsr = buildCsr({ spki: cert.spki, subject: twoCnSubject("cn1.example", "cn2.example") });
  check("65h. finalize counts every subject CN", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: twoCnCsr, identifiers: [{ type: "dns", value: "cn1.example" }], accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");

  // 65i. a subject RDN that is NOT a commonName (organizationName) is walked but not counted,
  // so the CSR identifier set stays SAN-only and still matches the order identifiers.
  var orgCsr = buildCsrAttrs({ spki: cert.spki, subject: orgSubject("Acme"), attrs: [extensionRequestAttr(["example.org"])] });
  check("65i. non-CN subject RDN not counted in the identifier set", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: orgCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  // 65j. a non-extensionRequest attribute (challengePassword) is skipped by the collector.
  var cpCsr = buildCsrAttrs({ spki: cert.spki, attrs: [extensionRequestAttr(["example.org"]), challengePwAttr("secret")] });
  check("65j. a challengePassword attribute is ignored by the identifier collector", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: cpCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  // 65k. a non-SAN extension inside the extensionRequest (basicConstraints) is skipped.
  var bcCsr = buildCsrAttrs({ spki: cert.spki, attrs: [extReqWithBasicConstraints(["example.org"])] });
  check("65k. a non-SAN extension in the extensionRequest is ignored", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: bcCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  // 65l. an iPAddress SAN in the CSR is canonicalized and matched against an order ip identifier.
  var ipSanCsr = buildCsrAttrs({ spki: cert.spki, attrs: [ipSanExtReqAttr([192, 168, 1, 1])] });
  check("65l. an iPAddress SAN matches an order ip identifier", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: ipSanCsr, identifiers: [{ type: "ip", value: "192.168.1.1" }], accountJwk: acct.jwk })); })) === "NO-THROW");
  check("65m. an iPAddress-SAN CSR mismatched against a dns order rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: ipSanCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");
  // 65n. The identifier count is read once, as a non-negative integer, and capped at
  // C.LIMITS.ACME_MAX_IDENTIFIERS before any element is read. A length that lies (an object, a
  // negative, a fraction, a string, 2^53, a throwing getter) is acme/bad-input, never an empty list
  // compared against the CSR and never a raw TypeError.
  function lyingIds(len) {
    return new Proxy([{ type: "dns", value: "example.org" }], { get: function (t, k, r) {
      if (k === "length") { if (len === "throw") throw new Error("length read"); return len; }
      return Reflect.get(t, k, r);
    } });
  }
  var idLies = [-1, "3", 1.5, Math.pow(2, 53), "throw"];
  for (var il = 0; il < idLies.length; il++) {
    var lieCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: lyingIds(idLies[il]), accountJwk: acct.jwk })); });
    check("65n. finalize refuses an identifiers length of " + String(idLies[il]) + " (" + lieCode + ")", lieCode === "acme/bad-input");
  }
  var idElementReads = 0;
  var overCap = new Proxy([], { get: function (t, k, r) {
    if (k === "length") return pki.C.LIMITS.ACME_MAX_IDENTIFIERS + 1;
    if (typeof k === "string" && String(Number(k)) === k) idElementReads++;
    return Reflect.get(t, k, r);
  }, getOwnPropertyDescriptor: function (t, k) {
    if (typeof k === "string" && String(Number(k)) === k) idElementReads++;
    return Reflect.getOwnPropertyDescriptor(t, k);
  } });
  check("65o. finalize refuses more than C.LIMITS.ACME_MAX_IDENTIFIERS identifiers before reading one",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: overCap, accountJwk: acct.jwk })); })) === "acme/bad-input" &&
      idElementReads === 0);
  var shrinking = [{ type: "dns", value: "example.org" }, { type: "dns", value: "www.example.org" }];
  Object.defineProperty(shrinking, 0, { get: function () { shrinking.length = 1; return { type: "dns", value: "example.org" }; }, enumerable: true, configurable: true });
  check("65p. finalize walks the count it took, so an element that shrinks the list does not shorten the order compared",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: shrinking, accountJwk: acct.jwk })); })) !== "NO-THROW");

  // 66. CSR public key == account key -> acme/key-reuse (sec. 11.1).
  var reuseCsr = buildCsr({ spki: acct.spki, san: ["example.org"] });
  check("66. finalize account-key-reuse rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: reuseCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acct.jwk })); })) === "acme/key-reuse");

  // 67. EAB inner JWS: HS256 MAC only; payload == the account JWK; no nonce; url == outer.
  var macKey = Buffer.from("0123456789abcdef0123456789abcdef", "ascii");
  var macJwk = { kty: "oct", k: pki.jose.base64url.encode(macKey) };
  var eab = await pki.acme.externalAccountBinding({ macKey: macKey, kid: "mac-kid-1", url: base.url, accountJwk: acct.jwk });
  check("67a. EAB inner verifies under eab-inner + oct macKey", (await acode(function () { return pki.jose.verify(eab, { profile: "eab-inner", key: macJwk }); })) === "NO-THROW");
  check("67b. EAB inner payload == account JWK", JSON.stringify(b64uJson(eab.payload)) === JSON.stringify(acct.jwk));
  var eabHdr = b64uJson(eab.protected);
  check("67c. EAB header: HS256, kid, url==outer, no nonce", eabHdr.alg === "HS256" && eabHdr.kid === "mac-kid-1" && eabHdr.url === base.url && !("nonce" in eabHdr));
  check("67d. EAB rejects a signature alg", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: macKey, kid: "k", url: base.url, accountJwk: acct.jwk, alg: "ES256" }); })) === "acme/bad-input");
  check("67e. EAB rejects an inherited-property alg (toString)", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: macKey, kid: "k", url: base.url, accountJwk: acct.jwk, alg: "toString" }); })) === "acme/bad-input");
  check("67d2. EAB rejects a non-key macKey (fail closed, no raw TypeError)", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: "notakey", kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  // a non-Buffer object that is not a secret CryptoKey (e.g. a public key) is rejected on the
  // key.type check; a null macKey is rejected on the falsy-key check -- both fail closed.
  check("67d4. EAB rejects a non-secret CryptoKey macKey", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: { type: "public" }, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  check("67d5. EAB rejects a null macKey", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: null, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  // a pre-imported HMAC secret CryptoKey is accepted (the non-Buffer, secret-key path) and verifies.
  var hmacCryptoKey = await subtle.importKey("raw", Buffer.from("0123456789abcdef0123456789abcdef", "ascii"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  var eabCk = await pki.acme.externalAccountBinding({ macKey: hmacCryptoKey, kid: "mac-kid-ck", url: base.url, accountJwk: acct.jwk });
  check("67p. EAB accepts a secret HMAC CryptoKey macKey", (await acode(function () { return pki.jose.verify(eabCk, { profile: "eab-inner", key: { kty: "oct", k: pki.jose.base64url.encode(Buffer.from("0123456789abcdef0123456789abcdef", "ascii")) } }); })) === "NO-THROW");
  // The macKey's kind is taken from the key material, never from a `type` the caller's object answers.
  // A private ECDSA CryptoKey with an own `type` getter answering "secret" is refused at the EAB door,
  // and a genuine HMAC key answering "public" is still the secret key it is.
  var posingPriv = (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).privateKey;
  Object.defineProperty(posingPriv, "type", { get: function () { return "secret"; } });
  check("67q. EAB refuses a private CryptoKey whose own type getter answers 'secret'", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: posingPriv, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  var nativePriv = (await require("node:crypto").webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).privateKey;
  Object.defineProperty(nativePriv, "type", { get: function () { return "secret"; } });
  check("67r. EAB refuses a native private CryptoKey whose own type getter answers 'secret'", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: nativePriv, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  check("67s. EAB refuses a plain object carrying type 'secret' and no key material", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: { type: "secret" }, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");
  var posingHmac = await subtle.importKey("raw", Buffer.from("0123456789abcdef0123456789abcdef", "ascii"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  Object.defineProperty(posingHmac, "type", { get: function () { return "public"; } });
  check("67t. EAB accepts an HMAC CryptoKey whose own type getter answers 'public'", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: posingHmac, kid: "k", url: base.url, accountJwk: acct.jwk }); })) === "NO-THROW");
  var acctPrivJwk = await subtle.exportKey("jwk", acct.key);   // carries the private `d`
  check("67d3. EAB rejects a private account jwk (no key leak in the payload)", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: macKey, kid: "k", url: base.url, accountJwk: acctPrivJwk }); })) === "jose/private-key-material");
  check("67e. EAB inner refused by the outer profile (no HS* outside EAB)", (await acode(function () { return pki.jose.verify(eab, { profile: "acme-outer", key: macJwk }); })) !== "NO-THROW");

  // newAccount: jwk-signed (a new account has no kid), contact validated fail-closed, EAB attached.
  var na = await pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["mailto:admin@example.org"], termsOfServiceAgreed: true, externalAccountBinding: eab });
  var naPayload = b64uJson(na.payload);
  check("67f. newAccount payload carries contact + tos + EAB", naPayload.contact[0] === "mailto:admin@example.org" && naPayload.termsOfServiceAgreed === true && naPayload.externalAccountBinding.protected === eab.protected);
  check("67g. newAccount is jwk-signed and verifies under the account key", JSON.stringify(b64uJson(na.protected).jwk) === JSON.stringify(acct.jwk) && (await acode(function () { return pki.jose.verify(na, { profile: "acme-outer", key: acct.jwk }); })) === "NO-THROW");
  check("67h. newAccount mailto with header fields rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["mailto:a@b.com?subject=x"] }); })) === "acme/bad-contact");
  check("67i. newAccount mailto with two addresses rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["mailto:a@b.com,c@d.com"] }); })) === "acme/bad-contact");
  check("67j. newAccount without an embedded jwk rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url }); })) === "acme/bad-input");
  check("67k. newAccount non-URI contact rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["not a uri"] }); })) === "acme/bad-contact");
  check("67l. newAccount bare-email contact rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["admin@example.org"] }); })) === "acme/bad-contact");
  // The contact list and resignKeys are counted before their first entry is read.
  await helpers.checkRefusedOnCount("LC1. pki.acme.newAccount contact", function () {
    return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: helpers.hugeSparseList() });
  }, "acme/bad-contact");
  await helpers.checkRefusedOnCount("LC2. pki.acme.updateAccount contact", function () {
    return pki.acme.updateAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: "https://ca.example/acct/1", kid: "https://ca.example/acct/1", contact: helpers.hugeSparseList() });
  }, "acme/bad-contact");
  await helpers.checkRefusedOnCount("LC3. pki.acme.client opts.resignKeys", function () {
    return pki.acme.client("https://ca.example/dir", { accountKey: acct.key, accountJwk: acct.jwk, alg: "ES256",
      transport: function () { throw new Error("the count is refused before any request"); }, resignKeys: helpers.hugeSparseList() });
  }, "acme/bad-input");
  // a kid-mode builder called without a kid must fail closed, not emit a keyless header.
  check("67m. newOrder with an undefined kid rejected", (await acode(function () { return pki.acme.newOrder({ key: acct.key, alg: "ES256", nonce: base.nonce, url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org" }] }); })) === "jose/bad-header");
  // account flags must be actual booleans -- never coerce "false"/0 to true.
  check("67n. newAccount non-boolean termsOfServiceAgreed rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, termsOfServiceAgreed: "false" }); })) === "acme/bad-input");
  check("67o. newAccount non-boolean onlyReturnExisting rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, onlyReturnExisting: 1 }); })) === "acme/bad-input");
  // a mailto contact is caught regardless of scheme case (RFC 3986 schemes are case-insensitive).
  check("67q. newAccount uppercase MAILTO with header fields rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["MAILTO:a@b.com?subject=x"] }); })) === "acme/bad-contact");

  // 68. keyChange nested JWS: inner jwk, no nonce, url == outer; payload {account, oldKey}.
  var nk = await ecKeyPair();
  var kc = await pki.acme.keyChange({ key: acct.key, alg: "ES256", kid: kid, account: kid, oldKey: acct.jwk, newKey: nk.key, newJwk: nk.jwk, newAlg: "ES256", nonce: base.nonce, url: "https://ca/k" });
  var inner = b64uJson(kc.payload);
  var innerHdr = b64uJson(inner.protected);
  var innerPay = b64uJson(inner.payload);
  check("68a. keyChange inner header jwk, url==outer, no nonce", JSON.stringify(innerHdr.jwk) === JSON.stringify(nk.jwk) && innerHdr.url === "https://ca/k" && !("nonce" in innerHdr));
  check("68b. keyChange inner payload {account, oldKey}", innerPay.account === kid && JSON.stringify(innerPay.oldKey) === JSON.stringify(acct.jwk));
  check("68c. keyChange inner verifies under keychange-inner + new key", (await acode(function () { return pki.jose.verify(inner, { profile: "keychange-inner", key: nk.jwk }); })) === "NO-THROW");
  check("68d. keyChange missing oldKey rejected", (await acode(function () { return pki.acme.keyChange({ key: acct.key, alg: "ES256", kid: kid, account: kid, newKey: nk.key, newJwk: nk.jwk, newAlg: "ES256", nonce: base.nonce, url: "https://ca/k" }); })) === "acme/bad-input");
  var acctPrivJwk2 = await subtle.exportKey("jwk", acct.key);
  check("68e. keyChange rejects a private oldKey (no key leak in the inner payload)", (await acode(function () { return pki.acme.keyChange({ key: acct.key, alg: "ES256", kid: kid, account: kid, oldKey: acctPrivJwk2, newKey: nk.key, newJwk: nk.jwk, newAlg: "ES256", nonce: base.nonce, url: "https://ca/k" }); })) === "jose/private-key-material");

  // 69. revokeCert: certificate = b64u(DER); reason 0..10; both key modes; exactly-one key ref.
  var predCert = makeCert({ exts: [akiExt(Buffer.from("aabbccddeeff00112233445566778899aabbccdd", "hex"))] });
  var rev = await pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, reason: 1 }));
  check("69a. revokeCert certificate is b64u DER", Buffer.from(pki.jose.base64url.decode(b64uJson(rev.payload).certificate)).equals(predCert) && b64uJson(rev.payload).reason === 1);
  check("69b. revokeCert kid-mode verifies", (await acode(function () { return pki.jose.verify(rev, { profile: "acme-outer", key: acct.jwk }); })) === "NO-THROW");
  var revJwk = await pki.acme.revokeCert({ key: cert.key, alg: "ES256", nonce: base.nonce, url: "https://ca/r", certificate: predCert, jwk: cert.jwk });
  check("69c. revokeCert jwk-mode signs with the cert key", (await acode(function () { return pki.jose.verify(revJwk, { profile: "acme-outer", key: cert.jwk }); })) === "NO-THROW");
  check("69d. revokeCert reason out of range rejected", (await acode(function () { return pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, reason: 11 })); })) === "acme/bad-revocation-reason");
  check("69e. revokeCert both kid and jwk rejected", (await acode(function () { return pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, jwk: cert.jwk })); })) === "acme/bad-input");
  check("69g. revokeCert unassigned reason 7 rejected", (await acode(function () { return pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, reason: 7 })); })) === "acme/bad-revocation-reason");
  check("69h. revokeCert assigned reasons 6 and 8 accepted", (await acode(function () { return pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, reason: 6 })); })) === "NO-THROW" && (await acode(function () { return pki.acme.revokeCert(Object.assign({}, base, { url: "https://ca/r", certificate: predCert, reason: 8 })); })) === "NO-THROW");

  // deactivate: the only client-settable status, kid-signed.
  var deact = await pki.acme.deactivate({ key: acct.key, alg: "ES256", nonce: base.nonce, url: "https://ca/authz/1", kid: kid });
  check("69f. deactivate payload is {status:deactivated} and verifies", b64uJson(deact.payload).status === "deactivated" && (await acode(function () { return pki.jose.verify(deact, { profile: "acme-outer", key: acct.jwk }); })) === "NO-THROW");
  check("69i. deactivate with no options fails closed (no TypeError)", (await acode(function () { return pki.acme.deactivate(); })) === "acme/bad-input");

  // 70. newOrder replaces == the ARI certID of the predecessor.
  var predId = pki.acme.ariCertId(predCert);
  var ord = await pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org" }], replaces: predId }));
  check("70. newOrder replaces == predecessor certID", b64uJson(ord.payload).replaces === predId);
  // a wildcard order identifier is accepted; a double wildcard is not.
  check("70b. wildcard order identifier accepted", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "*.example.org" }] })); })) === "NO-THROW");
  check("70c. double-label wildcard rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "*.*.example.org" }] })); })) === "acme/bad-identifier");

  // POST-as-GET emits an empty payload; challengeResponse emits {} -- distinct bytes.
  var pag = await pki.acme.postAsGet(Object.assign({}, base, { url: kid }));
  var cr = await pki.acme.challengeResponse(Object.assign({}, base, { url: "https://ca/chall/1" }));
  check("33. POST-as-GET payload empty vs challenge {} distinct", pag.payload === "" && cr.payload === pki.jose.base64url.encode(Buffer.from("{}", "utf8")));
  // POST-as-GET is always kid-signed: a leftover jwk (no kid) is ignored, and the
  // missing kid fails closed rather than downgrading to an embedded-key read.
  check("33b. postAsGet ignores a leftover jwk and requires kid", (await acode(function () { return pki.acme.postAsGet({ key: acct.key, alg: "ES256", nonce: base.nonce, url: kid, jwk: acct.jwk }); })) === "jose/bad-header");
  var pag2 = await pki.acme.postAsGet(Object.assign({}, base, { url: kid, jwk: acct.jwk }));
  check("33c. postAsGet with kid+jwk still emits a kid-only header", !("jwk" in b64uJson(pag2.protected)) && b64uJson(pag2.protected).kid === kid);

  // ---- builder input-guard coverage (fail closed on missing / malformed options) ----
  // the request-options builders require an options object; a bare call fails closed.
  check("90a. postAsGet with no options rejected", (await acode(function () { return pki.acme.postAsGet(); })) === "acme/bad-input");
  check("90b. challengeResponse with no options rejected", (await acode(function () { return pki.acme.challengeResponse(); })) === "acme/bad-input");
  check("90c. revokeCert with no options rejected", (await acode(function () { return pki.acme.revokeCert({}); })) === "acme/bad-input");
  check("90d. finalize with no CSR rejected", (await acode(function () { return pki.acme.finalize({}); })) === "acme/bad-input");
  check("90e. finalize with a non-Buffer CSR rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: "not-a-buffer" })); })) === "acme/bad-input");
  check("90f. keyChange with no options rejected", (await acode(function () { return pki.acme.keyChange(); })) === "acme/bad-input");
  // an options object present but missing the signing key fails closed at the shared signer
  // (opts.key required) -- a kid-signed builder must never emit a keyless JWS.
  check("90g. postAsGet without a signing key rejected", (await acode(function () { return pki.acme.postAsGet({ alg: "ES256", nonce: base.nonce, url: kid, kid: kid }); })) === "acme/bad-input");

  // challengeResponse: a non-object payload is rejected; a custom-type payload object is accepted.
  check("91a. challengeResponse non-object payload rejected", (await acode(function () { return pki.acme.challengeResponse(Object.assign({}, base, { url: "https://ca/chall/1", payload: 5 })); })) === "acme/bad-input");
  check("91b. challengeResponse custom payload object accepted", (await acode(function () { return pki.acme.challengeResponse(Object.assign({}, base, { url: "https://ca/chall/1", payload: { keyAuthorization: "x" } })); })) === "NO-THROW");

  // newAccount: a non-array contact, a mailto with no addr-spec (@ count != 1), a non-object
  // externalAccountBinding are each rejected; onlyReturnExisting: true is accepted.
  check("92a. newAccount non-array contact rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: "mailto:a@b.com" }); })) === "acme/bad-contact");
  check("92b. newAccount mailto with no addr-spec rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, contact: ["mailto:noatsign"] }); })) === "acme/bad-contact");
  check("92c. newAccount non-object externalAccountBinding rejected", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, externalAccountBinding: 5 }); })) === "acme/bad-input");
  check("92d. newAccount onlyReturnExisting true accepted", (await acode(function () { return pki.acme.newAccount({ key: acct.key, alg: "ES256", nonce: base.nonce, url: base.url, jwk: acct.jwk, onlyReturnExisting: true }); })) === "NO-THROW");

  // externalAccountBinding requires the account jwk and the CA-issued kid.
  var macKey2 = Buffer.from("0123456789abcdef0123456789abcdef", "ascii");
  check("93a. EAB without accountJwk rejected", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: macKey2, kid: "k", url: base.url }); })) === "acme/bad-input");
  check("93b. EAB without kid rejected", (await acode(function () { return pki.acme.externalAccountBinding({ macKey: macKey2, url: base.url, accountJwk: acct.jwk }); })) === "acme/bad-input");

  // finalize identifier-array guard + order-ip-set comparison.
  check("94a. finalize empty identifiers array rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [] })); })) === "acme/bad-input");
  check("94b. finalize order-ip vs dns-only CSR mismatch", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "ip", value: "192.168.1.1" }] })); })) === "acme/csr-identifier-mismatch");

  // finalize derives the account SPKI across key types (RSA / OKP), and fails closed on
  // an unsupported key type or an unimportable JWK.
  var edKp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  var edJwk = await subtle.exportKey("jwk", edKp.publicKey);
  check("95a. finalize with an OKP (Ed25519) account JWK accepted", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: edJwk })); })) === "NO-THROW");
  var rsaKp = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  var rsaJwk = await subtle.exportKey("jwk", rsaKp.publicKey);
  check("95b. finalize with an RSA account JWK accepted", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: rsaJwk })); })) === "NO-THROW");
  check("95c. finalize with an unsupported account key type rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: { kty: "OCT" } })); })) === "acme/bad-key");
  check("95d. finalize with an unimportable account JWK rejected", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: { kty: "EC", crv: "P-256" } })); })) === "acme/bad-key");
  // an AKP (ML-DSA) account JWK derives its SubjectPublicKeyInfo through the AKP registry row
  // (name := jwk.alg), so a PQC account key is a first-class account-key-reuse subject.
  var akpKp = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
  var akpJwk = await subtle.exportKey("jwk", akpKp.publicKey);
  check("95e. finalize with an AKP (ML-DSA-65) account JWK accepted", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: akpJwk })); })) === "NO-THROW");
  // 95f. A public account JWK that carries `ext: false` (RFC 7517 sec. 4.3 member; W3C importKey jwk)
  // is a valid account key. Deriving its SubjectPublicKeyInfo does not ask for an extractable key, so
  // finalize accepts it, and the key-reuse refusal still fires when the CSR carries that same key.
  // Driven for every account key type the comparison covers (EC, RSA, AKP).
  var rsaSpki = Buffer.from(await subtle.exportKey("spki", rsaKp.publicKey));
  var akpSpki = Buffer.from(await subtle.exportKey("spki", akpKp.publicKey));
  var extFalseCases = [
    { label: "EC", jwk: Object.assign({}, acct.jwk, { ext: false, key_ops: ["verify"] }), spki: acct.spki },
    { label: "RSA", jwk: Object.assign({}, rsaJwk, { ext: false }), spki: rsaSpki },
    { label: "AKP (ML-DSA-65)", jwk: Object.assign({}, akpJwk, { ext: false }), spki: akpSpki },
  ];
  for (var efi = 0; efi < extFalseCases.length; efi++) {
    var efc = extFalseCases[efi];
    check("95f. finalize accepts an " + efc.label + " account JWK with ext false",
      (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: efc.jwk })); })) === "NO-THROW");
    var efReuse = buildCsr({ spki: efc.spki, san: ["example.org"] });
    check("95g. finalize refuses key reuse against an " + efc.label + " account JWK with ext false",
      (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: efReuse, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: efc.jwk })); })) === "acme/key-reuse");
  }
  // 95h. A private JWK is not an account public key; it stays refused, with or without ext.
  var ecPrivJwk = await subtle.exportKey("jwk", (await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])).privateKey);
  check("95h. finalize refuses a private account JWK", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: ecPrivJwk })); })) === "acme/bad-key");
  check("95h. finalize refuses a private account JWK with ext false", (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, accountJwk: Object.assign({}, ecPrivJwk, { ext: false }) })); })) === "acme/bad-key");
  // 95i. The account JWK's alg member names the JWS algorithm the account signs with (RFC 8555 sec. 6.2
  // admits any JWS algorithm the server supports), not a property of the public key. finalize compares
  // the CSR key with the account key for every RSA alg (RS256/384/512, PS256/384/512) and for an EC key
  // on P-384 labeled ES384: a different CSR key is accepted, and the same key is acme/key-reuse.
  var es384Kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  var es384Jwk = await subtle.exportKey("jwk", es384Kp.publicKey);
  var es384Spki = Buffer.from(await subtle.exportKey("spki", es384Kp.publicKey));
  var algCases = [
    { alg: "RS256", jwk: Object.assign({}, rsaJwk, { alg: "RS256" }), spki: rsaSpki },
    { alg: "RS384", jwk: Object.assign({}, rsaJwk, { alg: "RS384" }), spki: rsaSpki },
    { alg: "RS512", jwk: Object.assign({}, rsaJwk, { alg: "RS512" }), spki: rsaSpki },
    { alg: "PS256", jwk: Object.assign({}, rsaJwk, { alg: "PS256" }), spki: rsaSpki },
    { alg: "PS384", jwk: Object.assign({}, rsaJwk, { alg: "PS384" }), spki: rsaSpki },
    { alg: "PS512", jwk: Object.assign({}, rsaJwk, { alg: "PS512" }), spki: rsaSpki },
    { alg: "ES384", jwk: Object.assign({}, es384Jwk, { alg: "ES384" }), spki: es384Spki },
  ];
  for (var aci = 0; aci < algCases.length; aci++) {
    var acs = algCases[aci];
    var acOk = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acs.jwk })); });
    check("95i. finalize accepts a " + acs.alg + " account JWK with a different CSR key (" + acOk + ")", acOk === "NO-THROW");
    var acReuseCsr = buildCsr({ spki: acs.spki, san: ["example.org"] });
    var acReuse = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: acReuseCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: acs.jwk })); });
    check("95i. finalize refuses key reuse against a " + acs.alg + " account JWK (" + acReuse + ")", acReuse === "acme/key-reuse");
  }
  // 95j. One public key has more than one SubjectPublicKeyInfo encoding: an EC point in compressed form
  // (RFC 5480 sec. 2.2) and an RSA modulus under id-RSASSA-PSS (RFC 4055 sec. 1.2). A CSR carrying the
  // account key in either encoding is still the account key, so it is acme/key-reuse.
  var nodeCrypto = require("crypto");
  var es384Point = es384Spki.subarray(es384Spki.length - 97);
  var es384Compressed = nodeCrypto.ECDH.convertKey(es384Point, "secp384r1", undefined, undefined, "compressed");
  var es384CompSpki = b.sequence([b.sequence([b.oid(oid.byName("ecPublicKey")), b.oid(oid.byName("secp384r1"))]), b.bitString(es384Compressed, 0)]);
  var rsaPkcs1 = nodeCrypto.createPublicKey({ key: rsaSpki, format: "der", type: "spki" }).export({ format: "der", type: "pkcs1" });
  var rsaPssSpki = b.sequence([b.sequence([b.oid(oid.byName("rsassaPss"))]), b.bitString(rsaPkcs1, 0)]);
  // The hybrid form 0x06 / 0x07 (X9.62) is refused by the toolkit's key import but read by OpenSSL as the
  // same point, and an RSA modulus under id-RSAES-OAEP is not imported by node; a CA can still read either
  // as the account key, so both are acme/key-reuse too.
  var es384Hybrid = Buffer.from(es384Point);
  es384Hybrid[0] = (es384Point[es384Point.length - 1] & 1) ? 0x07 : 0x06;
  var es384HybridSpki = b.sequence([b.sequence([b.oid(oid.byName("ecPublicKey")), b.oid(oid.byName("secp384r1"))]), b.bitString(es384Hybrid, 0)]);
  var rsaOaepSpki = b.sequence([b.sequence([b.oid(oid.byName("rsaesOaep"))]), b.bitString(rsaPkcs1, 0)]);
  var encodingCases = [
    { label: "a compressed P-384 point", jwk: es384Jwk, spki: es384CompSpki },
    { label: "the RSA key under id-RSASSA-PSS", jwk: Object.assign({}, rsaJwk, { alg: "PS256" }), spki: rsaPssSpki },
    { label: "the RSA key under id-RSAES-OAEP", jwk: Object.assign({}, rsaJwk, { alg: "RS256" }), spki: rsaOaepSpki },
    { label: "a hybrid-form P-384 point", jwk: es384Jwk, spki: es384HybridSpki },
  ];
  for (var eci = 0; eci < encodingCases.length; eci++) {
    var ecs = encodingCases[eci];
    var ecsCsr = buildCsr({ spki: ecs.spki, san: ["example.org"] });
    var ecsCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: ecsCsr, identifiers: [{ type: "dns", value: "example.org" }], accountJwk: ecs.jwk })); });
    check("95j. finalize refuses the account key in a CSR as " + ecs.label + " (" + ecsCode + ")", ecsCode === "acme/key-reuse");
  }
  // 95k. Only the subjectPublicKey BIT STRING names the CSR's key. A CSR whose key is a different P-256
  // point, with explicit curve parameters (RFC 3279 sec. 2.3.5 ECParameters) whose base point is the
  // account key's point, is not the account key. An ML-DSA-44 key whose first 32 octets (rho) equal an
  // Ed25519 account key is not that account key either. Both are accepted; the same key spellings with
  // the account key as the CSR key stay acme/key-reuse.
  var p256 = {
    p: Buffer.from("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", "hex"),
    a: Buffer.from("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", "hex"),
    b: Buffer.from("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", "hex"),
    n: Buffer.from("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", "hex"),
  };
  function explicitP256Spki(point, basePoint) {
    var params = b.sequence([
      b.integer(1n),
      b.sequence([b.oid("1.2.840.10045.1.1"), b.integer(BigInt("0x" + p256.p.toString("hex")))]),
      b.sequence([b.octetString(p256.a), b.octetString(p256.b)]),
      b.octetString(basePoint),
      b.integer(BigInt("0x" + p256.n.toString("hex"))),
      b.integer(1n),
    ]);
    return b.sequence([b.sequence([b.oid(oid.byName("ecPublicKey")), params]), b.bitString(point, 0)]);
  }
  var acctPoint = acct.spki.subarray(acct.spki.length - 65);
  var otherPoint = cert.spki.subarray(cert.spki.length - 65);
  var explicitIds = [{ type: "dns", value: "example.org" }];
  var explicitOther = buildCsr({ spki: explicitP256Spki(otherPoint, acctPoint), san: ["example.org"] });
  var explicitOtherCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: explicitOther, identifiers: explicitIds, accountJwk: acct.jwk })); });
  check("95k. finalize accepts a different P-256 key whose explicit base point is the account key (" + explicitOtherCode + ")", explicitOtherCode === "NO-THROW");
  var explicitSame = buildCsr({ spki: explicitP256Spki(acctPoint, otherPoint), san: ["example.org"] });
  check("95k. finalize refuses the account key with explicit P-256 parameters",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: explicitSame, identifiers: explicitIds, accountJwk: acct.jwk })); })) === "acme/key-reuse");
  var acctCompressed = nodeCrypto.ECDH.convertKey(acctPoint, "prime256v1", undefined, undefined, "compressed");
  var explicitCompressed = buildCsr({ spki: explicitP256Spki(acctCompressed, otherPoint), san: ["example.org"] });
  check("95k. finalize refuses the account key as a compressed point with explicit P-256 parameters",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: explicitCompressed, identifiers: explicitIds, accountJwk: acct.jwk })); })) === "acme/key-reuse");
  var edRaw = pki.jose.base64url.decode(edJwk.x);
  var mlKp = await subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
  var mlSpki = Buffer.from(await subtle.exportKey("spki", mlKp.publicKey));
  var mlPub = Buffer.from(mlSpki.subarray(mlSpki.length - 1312));
  edRaw.copy(mlPub, 0);
  var mlRhoSpki = b.sequence([b.sequence([b.oid(oid.byName("id-ml-dsa-44"))]), b.bitString(mlPub, 0)]);
  var mlRhoCsr = buildCsr({ spki: mlRhoSpki, san: ["example.org"] });
  var mlRhoCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: mlRhoCsr, identifiers: explicitIds, accountJwk: edJwk })); });
  check("95k. finalize accepts an ML-DSA-44 key whose first 32 octets are an Ed25519 account key (" + mlRhoCode + ")", mlRhoCode === "NO-THROW");
  var edSpki = Buffer.from(await subtle.exportKey("spki", edKp.publicKey));
  check("95k. finalize refuses the Ed25519 account key itself",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: buildCsr({ spki: edSpki, san: ["example.org"] }), identifiers: explicitIds, accountJwk: edJwk })); })) === "acme/key-reuse");
  var rsaMod = pki.jose.base64url.decode(rsaJwk.n);
  var rsaNoZero = b.sequence([Buffer.concat([Buffer.from([0x02, 0x82, rsaMod.length >> 8, rsaMod.length & 0xff]), rsaMod]), b.integer(65537n)]);
  var rsaNoZeroSpki = b.sequence([b.sequence([b.oid(oid.byName("rsaEncryption")), b.nullValue()]), b.bitString(rsaNoZero, 0)]);
  check("95k. finalize refuses the RSA account key whose modulus INTEGER omits the leading zero octet",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: buildCsr({ spki: rsaNoZeroSpki, san: ["example.org"] }), identifiers: explicitIds, accountJwk: rsaJwk })); })) === "acme/key-reuse");
  // An RSA key whose BIT STRING is not strict DER (here, one trailing octet after the RSAPublicKey) is
  // still searched for the modulus; the same octets under a non-RSA algorithm are not an RSA key.
  var rsaTrailing = Buffer.concat([Buffer.from(rsaPkcs1), Buffer.from([0x00])]);
  var rsaTrailingSpki = b.sequence([b.sequence([b.oid(oid.byName("rsaEncryption")), b.nullValue()]), b.bitString(rsaTrailing, 0)]);
  check("95k. finalize refuses the RSA account key in a BIT STRING that is not strict DER",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: buildCsr({ spki: rsaTrailingSpki, san: ["example.org"] }), identifiers: explicitIds, accountJwk: rsaJwk })); })) === "acme/key-reuse");
  var notRsaSpki = b.sequence([b.sequence([b.oid(oid.byName("id-ml-dsa-44"))]), b.bitString(rsaTrailing, 0)]);
  var notRsaCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: buildCsr({ spki: notRsaSpki, san: ["example.org"] }), identifiers: explicitIds, accountJwk: rsaJwk })); });
  check("95k. finalize accepts the RSA modulus octets inside a non-RSA key that is not an RSAPublicKey (" + notRsaCode + ")", notRsaCode === "NO-THROW");
  // 95l. OpenSSL reads an RSA key under id-ea-rsa (X.509 2.5.8.1.1) the same as under rsaEncryption, so
  // a BER RSAPublicKey (a non-minimal outer length) under that OID, with or without NULL parameters, is
  // the account key.
  var rsaBer = Buffer.concat([Buffer.from([0x30, 0x83, 0x00, rsaPkcs1[2], rsaPkcs1[3]]), rsaPkcs1.subarray(4)]);
  var eaRsaCases = [
    { label: "a BER RSAPublicKey under id-ea-rsa with NULL parameters", alg: b.sequence([b.oid(oid.byName("rsa")), b.nullValue()]), bits: rsaBer },
    { label: "a BER RSAPublicKey under id-ea-rsa with no parameters", alg: b.sequence([b.oid(oid.byName("rsa"))]), bits: rsaBer },
    { label: "a DER RSAPublicKey under id-ea-rsa", alg: b.sequence([b.oid(oid.byName("rsa")), b.nullValue()]), bits: rsaPkcs1 },
  ];
  for (var eri = 0; eri < eaRsaCases.length; eri++) {
    var erc = eaRsaCases[eri];
    var ercCsr = buildCsr({ spki: b.sequence([erc.alg, b.bitString(erc.bits, 0)]), san: ["example.org"] });
    var ercCode = await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: ercCsr, identifiers: explicitIds, accountJwk: rsaJwk })); });
    check("95l. finalize refuses the RSA account key as " + erc.label + " (" + ercCode + ")", ercCode === "acme/key-reuse");
  }

  // newOrder: empty identifiers, a non-string replaces, and a malformed notBefore each fail closed;
  // a non-leading wildcard is rejected; a valid ip identifier + notBefore/notAfter are accepted.
  check("96a. newOrder with no identifiers rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o" })); })) === "acme/bad-order");
  check("96b. newOrder non-string replaces rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org" }], replaces: 5 })); })) === "acme/bad-order");
  check("96c. newOrder malformed notBefore rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org" }], notBefore: "not-a-date" })); })) === "acme/bad-order");
  check("96d. newOrder non-leading wildcard rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "ex*ample.org" }] })); })) === "acme/bad-identifier");
  check("96e. newOrder ip identifier + notBefore/notAfter accepted", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "ip", value: "192.168.1.1" }], notBefore: "2026-01-01T00:00:00Z", notAfter: "2026-02-01T00:00:00Z" })); })) === "NO-THROW");
  // an ip identifier has no wildcard form (RFC 8738); a "*" in an ip value fails closed.
  check("96f. newOrder ip identifier with a wildcard rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "ip", value: "192.168.*.1" }] })); })) === "acme/bad-identifier");
  // a malformed notAfter (present but not RFC 3339) fails closed, matching the notBefore guard.
  check("96g. newOrder malformed notAfter rejected", (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org" }], notAfter: "not-a-date" })); })) === "acme/bad-order");
  // 96g2. newOrder reads the identifier count once and validates every index it counted. A hole is
  // refused rather than skipped (map skips it and JSON writes null), and a count that answers 1 to
  // the emptiness check and 0 to the copy does not sign an empty order.
  var sparseIds = [{ type: "dns", value: "a.example" }];
  sparseIds.length = 2;
  check("96g2. newOrder refuses a sparse identifiers array",
    (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: sparseIds })); })) === "acme/bad-order");
  function flipLength(first, then) {
    var reads = 0;
    return new Proxy([{ type: "dns", value: "a.example" }], { get: function (t, k, r) {
      if (k === "length") { reads++; return reads === 1 ? first : then; }
      return Reflect.get(t, k, r);
    } });
  }
  var flipOrder = await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: flipLength(1, 0) })); });
  check("96g2. newOrder reads the identifier count once, so a count of 1 then 0 is not an empty order (" + flipOrder + ")",
    flipOrder === "NO-THROW");
  var flipJws = await pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: flipLength(1, 2) }));
  check("96g2. and a count of 1 then 2 signs the one identifier it counted",
    JSON.stringify(b64uJson(flipJws.payload).identifiers) === JSON.stringify([{ type: "dns", value: "a.example" }]));
  // 96g3. One ceiling, C.LIMITS.ACME_MAX_IDENTIFIERS, applies to every verb that takes an order's
  // identifiers, so an order newOrder signs is one finalize accepts.
  var maxIds = pki.C.LIMITS.ACME_MAX_IDENTIFIERS;
  function manyIds(n) {
    var out = [];
    for (var mi = 0; mi < n; mi++) out.push({ type: "dns", value: "h" + mi + ".example.org" });
    return out;
  }
  check("96g3. the identifier ceiling is above the 250 names a public CA allows on one order", maxIds >= 250);
  check("96g3. newOrder signs an order of C.LIMITS.ACME_MAX_IDENTIFIERS identifiers",
    (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: manyIds(maxIds) })); })) === "NO-THROW");
  check("96g3. finalize compares the CSR against an order of C.LIMITS.ACME_MAX_IDENTIFIERS identifiers",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: manyIds(maxIds), accountJwk: acct.jwk })); })) === "acme/csr-identifier-mismatch");
  check("96g3. newOrder refuses one identifier more than the ceiling",
    (await acode(function () { return pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: manyIds(maxIds + 1) })); })) === "acme/bad-order");
  check("96g3. finalize refuses one identifier more than the ceiling",
    (await acode(function () { return pki.acme.finalize(Object.assign({}, base, { csr: goodCsr, identifiers: manyIds(maxIds + 1), accountJwk: acct.jwk })); })) === "acme/bad-input");
  // 96g4. Each identifier is validated and copied before the next slot is read. Slot 1 is a getter that
  // rewrites slot 0's record to the second name when it is read, so an order whose records were copied
  // first and validated afterwards signed the second name twice.
  function rewritingIds() {
    var first = { type: "dns", value: "first.example" };
    var ids = [first];
    Object.defineProperty(ids, 1, { enumerable: true, configurable: true, get: function () {
      first.value = "second.example";
      return { type: "dns", value: "second.example" };
    } });
    return ids;
  }
  var rewritten = await pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: rewritingIds() }));
  var rewrittenIds = b64uJson(rewritten.payload).identifiers;
  check("96g4. newOrder signs the two names it was given when reading slot 1 rewrites slot 0's record (" +
    JSON.stringify(rewrittenIds) + ")",
    JSON.stringify(rewrittenIds) === JSON.stringify([{ type: "dns", value: "first.example" }, { type: "dns", value: "second.example" }]));

  // newAuthz: a single-identifier pre-authorization (RFC 8555 sec. 7.4.1) -> a kid-signed { identifier } payload;
  // a missing identifier fails closed, and (unlike an order) a wildcard authorization identifier is rejected.
  var naJws = await pki.acme.newAuthz(Object.assign({}, base, { url: "https://ca/authz", identifier: { type: "dns", value: "example.org" } }));
  check("96h. newAuthz emits a kid-signed single-identifier payload", b64uJson(naJws.protected).kid === kid && b64uJson(naJws.protected).url === "https://ca/authz" && JSON.parse(Buffer.from(naJws.payload, "base64").toString("utf8")).identifier.value === "example.org");
  check("96i. newAuthz without an identifier rejected (an identifier error, not an order error -- no order is involved)", (await acode(function () { return pki.acme.newAuthz(Object.assign({}, base, { url: "https://ca/authz" })); })) === "acme/bad-identifier");
  check("96j. newAuthz a wildcard authorization identifier rejected", (await acode(function () { return pki.acme.newAuthz(Object.assign({}, base, { url: "https://ca/authz", identifier: { type: "dns", value: "*.example.org" } })); })) === "acme/bad-identifier");
  // 96k. newAuthz serializes ONLY the validated { type, value }: an inherited (getter-backed) field is not dropped
  // by JSON.stringify, and an extra enumerable field is not sent to the CA.
  var naInh = await pki.acme.newAuthz(Object.assign({}, base, { url: "https://ca/authz", identifier: Object.create({ type: "dns", value: "inherited.example" }) }));
  var naExtra = await pki.acme.newAuthz(Object.assign({}, base, { url: "https://ca/authz", identifier: { type: "dns", value: "example.org", injected: "evil" } }));
  var pInh = JSON.parse(Buffer.from(naInh.payload, "base64").toString("utf8")).identifier;
  var pExt = JSON.parse(Buffer.from(naExtra.payload, "base64").toString("utf8")).identifier;
  check("96k. newAuthz serializes only the validated identifier fields", pInh.value === "inherited.example" && pExt.injected === undefined && pExt.value === "example.org" && Object.keys(pExt).length === 2);
  // 96l. newOrder likewise serializes only each order identifier's validated { type, value }.
  var noInh = await pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [Object.create({ type: "dns", value: "inherited.example" })] }));
  var noExtra = await pki.acme.newOrder(Object.assign({}, base, { url: "https://ca/o", identifiers: [{ type: "dns", value: "example.org", injected: "evil" }] }));
  var idsInh = JSON.parse(Buffer.from(noInh.payload, "base64").toString("utf8")).identifiers;
  var idsExt = JSON.parse(Buffer.from(noExtra.payload, "base64").toString("utf8")).identifiers;
  check("96l. newOrder serializes only the validated identifier fields", idsInh[0].value === "inherited.example" && idsExt[0].injected === undefined && Object.keys(idsExt[0]).length === 2);

  // keyChange requires the account URL and the new account public JWK.
  var nk2 = await ecKeyPair();
  check("97a. keyChange without account URL rejected", (await acode(function () { return pki.acme.keyChange({ key: acct.key, alg: "ES256", kid: kid, oldKey: acct.jwk, newKey: nk2.key, newJwk: nk2.jwk, newAlg: "ES256", nonce: base.nonce, url: "https://ca/k" }); })) === "acme/bad-input");
  check("97b. keyChange without newJwk rejected", (await acode(function () { return pki.acme.keyChange({ key: acct.key, alg: "ES256", kid: kid, account: kid, oldKey: acct.jwk, newKey: nk2.key, newAlg: "ES256", nonce: base.nonce, url: "https://ca/k" }); })) === "acme/bad-input");
}

// ---- ARI (RFC 9773) --------------------------------------------------
// pki.acme.client's config boundary. Each option carries the account IDENTITY or the signing
// algorithm, so a missing one cannot be defaulted -- there is nothing safe to default it TO, and a
// client constructed without one would sign requests the server attributes to the wrong account or
// cannot verify at all. Each is named separately so the operator is told which is absent.
function testClientConfig() {
  var DIR = "https://acme.test/directory";
  var OK = { accountKey: "k", accountJwk: { kty: "EC" }, alg: "ES256" };
  function without(k) { var o = Object.assign({}, OK); delete o[k]; return o; }
  check("client: no opts at all names the account key", code(function () { pki.acme.client(DIR); }) === "acme/bad-input");
  check("client: a missing accountKey is named", code(function () { pki.acme.client(DIR, without("accountKey")); }) === "acme/bad-input");
  check("client: a missing accountJwk is named", code(function () { pki.acme.client(DIR, without("accountJwk")); }) === "acme/bad-input");
  check("client: a missing alg is named", code(function () { pki.acme.client(DIR, without("alg")); }) === "acme/bad-input");
  // The JWK must be an OBJECT: a string that merely looks like one would be carried into the
  // protected header and produce a signature the server cannot bind to a key.
  check("client: a non-object accountJwk is refused",
    code(function () { pki.acme.client(DIR, Object.assign({}, OK, { accountJwk: "{\"kty\":\"EC\"}" })); }) === "acme/bad-input");
  // Each rejection names its own field rather than sharing one message, so the operator does not
  // have to bisect their config to find out which is missing.
  function msg(fn) { try { fn(); return ""; } catch (e) { return e.message; } }
  check("client: each missing option produces its own message",
    new Set([msg(function () { pki.acme.client(DIR, without("accountKey")); }),
      msg(function () { pki.acme.client(DIR, without("accountJwk")); }),
      msg(function () { pki.acme.client(DIR, without("alg")); })]).size === 3);

  // The directory URL is gated before any socket. RFC 8555 sec. 6.1 requires https, and userinfo in
  // the authority is refused rather than stripped -- a URL carrying credentials is not silently
  // rewritten into one that does not.
  check("client: a plain-http directory URL is refused",
    code(function () { pki.acme.client("http://acme.test/directory", OK); }) === "acme/insecure-url");
  check("client: a directory URL carrying userinfo is refused, not stripped",
    code(function () { pki.acme.client("https://user@acme.test/directory", OK); }) === "acme/bad-url");
  check("client: an unparseable directory URL is refused",
    code(function () { pki.acme.client("not a url", OK); }) === "acme/bad-url");

}

function testAri() {
  var keyId = Buffer.from("aabbccddeeff00112233445566778899aabbccdd", "hex");
  var cert = makeCert({ exts: [akiExt(keyId)] });
  // 71. certID = b64u(aki).b64u(serial); parse round-trips both halves strict-b64u.
  var id = pki.acme.ariCertId(cert);
  check("71a. certID two b64u halves joined by .", /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(id));
  var parsed = pki.acme.parseAriCertId(id);
  check("71b. parseAriCertId keyIdentifier round-trips", Buffer.isBuffer(parsed.keyIdentifier) && parsed.keyIdentifier.equals(keyId));
  check("71c. a certID with padding rejected", code(function () { pki.acme.parseAriCertId(id.split(".")[0] + "=." + id.split(".")[1]); }) === "acme/bad-certid");
  check("71d. a one-part certID rejected", code(function () { pki.acme.parseAriCertId("onlyonepart"); }) === "acme/bad-certid");
  check("71e. a cert with no AKI rejected", code(function () { pki.acme.ariCertId(REAL_CERT); }) === "acme/bad-certid");

  // 72. a high-bit serial keeps its leading 00 content octet (the class bug).
  var highbit = makeCert({ serial: b.integer(0xC0FFEEn), exts: [akiExt(keyId)] });
  var hbSerial = pki.acme.parseAriCertId(pki.acme.ariCertId(highbit)).serial;
  check("72. high-bit serial keeps leading 00 sign-pad octet", hbSerial.length === 4 && hbSerial[0] === 0x00 && hbSerial.equals(Buffer.from([0x00, 0xc0, 0xff, 0xee])));

  // 73. an inverted / zero-width renewal window rejected.
  check("73a. inverted window rejected", code(function () { pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2026-01-08T00:00:00Z", end: "2026-01-01T00:00:00Z" } }); }) === "acme/bad-renewal-window");
  check("73b. zero-width window rejected", code(function () { pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2026-01-01T00:00:00Z", end: "2026-01-01T00:00:00Z" } }); }) === "acme/bad-renewal-window");
  check("73c. a valid window accepted", pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2026-01-01T00:00:00Z", end: "2026-01-08T00:00:00Z" } }).suggestedWindow.end === "2026-01-08T00:00:00Z");
  check("73d. a leap-second window endpoint rejected", code(function () { pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2026-01-01T00:00:00Z", end: "2026-06-30T23:59:60Z" } }); }) === "acme/bad-renewal-window");
  // 74. missing start or end rejected.
  check("74a. missing end rejected", code(function () { pki.acme.validateRenewalInfo({ suggestedWindow: { start: "2026-01-01T00:00:00Z" } }); }) === "acme/bad-renewal-window");
  check("74b. missing start rejected", code(function () { pki.acme.validateRenewalInfo({ suggestedWindow: { end: "2026-01-08T00:00:00Z" } }); }) === "acme/bad-renewal-window");
  // the generic validate() dispatch routes renewalInfo through the full window check,
  // not just the spec shape -- a { suggestedWindow: {} } must not slip through.
  check("74f. validate(renewalInfo) applies the window check", code(function () { pki.acme.validate("renewalInfo", { suggestedWindow: {} }); }) === "acme/bad-renewal-window");
  // A malformed renewalInfo must throw a WELL-FORMED typed fault -- the kind name
  // "renewalInfo" must not leak camelCase into the error code (a code like
  // "acme/bad-renewalInfo" violates the domain/reason shape and would make the
  // error constructor itself throw a raw TypeError instead of a PkiError).
  check("74c. non-object renewalInfo throws a typed acme fault", code(function () { pki.acme.validate("renewalInfo", "notanobject"); }).indexOf("acme/") === 0);
  check("74d. mistyped suggestedWindow throws a typed acme fault", code(function () { pki.acme.validate("renewalInfo", { suggestedWindow: 5 }); }).indexOf("acme/") === 0);
  check("74e. validateRenewalInfo on a non-object throws a typed acme fault", code(function () { pki.acme.validateRenewalInfo(42); }).indexOf("acme/") === 0);
  // ariCertId requires a Buffer; parseAriCertId requires a string -- each fails closed.
  check("75a. ariCertId on a non-Buffer rejected", code(function () { pki.acme.ariCertId("not-a-buffer"); }) === "acme/bad-input");
  check("75b. parseAriCertId on a non-string rejected", code(function () { pki.acme.parseAriCertId(5); }) === "acme/bad-certid");
  // an AKI that decodes cleanly but carries NO keyIdentifier ([1]+[2] only) is rejected.
  check("75c. ariCertId on an AKI without a keyIdentifier rejected", code(function () { pki.acme.ariCertId(makeCert({ exts: [akiExtNoKeyId()] })); }) === "acme/bad-certid");
}

// ---- FORMATS non-registration (dispatch) -----------------------------
function testRegistration() {
  // 79. ACME is a JSON layer; it never registers in the DER format orchestrator.
  var formats = pki.schema.all().map(function (f) { return f.key || f.name || f; });
  check("79a. schema.all() has no acme/jose entry", formats.indexOf("acme") === -1 && formats.indexOf("jose") === -1);
  var jsonBody = Buffer.from(JSON.stringify(DIRECTORY), "utf8");
  check("79b. an ACME JSON body into schema.parse never routes", code(function () { pki.schema.parse(jsonBody); }).indexOf("schema/") === 0);
}

function run() {
  return Promise.resolve().then(function () {
    testObjects();
    testTransitions();
    testProblem();
    testIdentifiers();
    testIdentify();
    testRegistration();
    return testChallenges();
  }).then(function () {
    return testBuilders();
  }).then(function () {
    testClientConfig();
    testAri();
    console.log("CHECKS " + helpers.getChecks());
  });
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(function () {}, function (e) { console.error(e && e.stack || e); process.exit(1); });
}
