// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.schema.pkcs12
 * @nav        Schema
 * @title      PKCS#12
 * @order      190
 * @slug       pkcs12
 *
 * @intro
 *   PKCS#12 (PFX) key-and-certificate store handling per RFC 7292. `parse`
 *   decodes a `.p12` / `.pfx` container, the personal-information-exchange
 *   format OpenSSL, Windows CAPI, macOS Keychain, and NSS emit, into its
 *   bags: private keys (delegated to the PKCS#8 parser), shrouded keys
 *   (algorithm surfaced, ciphertext kept opaque), certificates, CRLs,
 *   secrets, and nested safe contents, each with its `friendlyName` /
 *   `localKeyId` attributes decoded.
 *
 *   A PFX is a nested container: the authenticated safe is a CMS ContentInfo
 *   whose OCTET STRING content re-decodes to a list of ContentInfos, each
 *   carrying plaintext safe contents or a CMS EncryptedData / EnvelopedData
 *   privacy wrapper (surfaced structurally via the CMS module; ciphertext is
 *   never parsed). Integrity is surfaced, not verified: password mode yields
 *   the MAC parameters plus the exact byte range the HMAC covers
 *   (`macedBytes`), public-key mode the SignedData with its signers, and a
 *   MAC-less store surfaces `integrityMode: "none"` for the caller's policy
 *   to judge. RFC 7292
 *   sec. 4.1 encodes content in BER, so parsing this one format accepts exactly
 *   two BER shapes (indefinite lengths and constructed OCTET STRINGs)
 *   anywhere in the store; every other strictness verdict, and every other
 *   format, stays strict DER, fail-closed.
 *
 * @card
 *   Parse DER / BER / PEM RFC 7292 PKCS#12 (PFX) stores into key / cert /
 *   CRL / secret bags with their attributes: keys via the PKCS#8 parser,
 *   encrypted safes via CMS, MAC inputs surfaced raw for external
 *   verification, fail-closed.
 */

var C = require("./constants.js");
var asn1 = require("./asn1-der.js");
var oid = require("./oid.js");
var schema = require("./schema-engine.js");
var pkix = require("./schema-pkix.js");
var cms = require("./schema-cms.js");
var pkcs8 = require("./schema-pkcs8.js");
var frameworkError = require("./framework-error.js");
var guard = require("./guard-all.js");
/** @internal The append this module's lists are built with: `push` stores at the index and a store
 *  consults a setter inherited there, which takes the element being appended. */
var _push = guard.list.append;

var Pkcs12Error = frameworkError.Pkcs12Error;
var PemError = frameworkError.PemError;
var NS = pkix.makeNS("pkcs12", Pkcs12Error, oid);
var TAGS = asn1.TAGS;

var OID_DATA = oid.byName("data");
var OID_SIGNED_DATA = oid.byName("signedData");
var OID_ENVELOPED_DATA = oid.byName("envelopedData");
var OID_ENCRYPTED_DATA = oid.byName("encryptedData");
var OID_KEY_BAG = oid.byName("keyBag");
var OID_SHROUDED_KEY_BAG = oid.byName("pkcs8ShroudedKeyBag");
var OID_CERT_BAG = oid.byName("certBag");
var OID_CRL_BAG = oid.byName("crlBag");
var OID_SECRET_BAG = oid.byName("secretBag");
var OID_SAFE_CONTENTS_BAG = oid.byName("safeContentsBag");
var OID_X509_CERTIFICATE = oid.byName("x509Certificate");
var OID_SDSI_CERTIFICATE = oid.byName("sdsiCertificate");
var OID_X509_CRL = oid.byName("x509CRL");
var OID_FRIENDLY_NAME = oid.byName("friendlyName");
var OID_LOCAL_KEY_ID = oid.byName("localKeyId");
var OID_PBMAC1 = oid.byName("pbmac1");
var DIGEST_INFO = schema.seq([
  schema.field("digestAlgorithm", pkix.algorithmIdentifier(NS)),
  schema.field("digest", schema.octetString()),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-mac-data", what: "DigestInfo",
  build: function (m) {
    return { digestAlgorithm: m.fields.digestAlgorithm.value.result, digest: m.fields.digest.value };
  },
});

var PBMAC1_PARAMS = pkix.pbmac1Params(NS);

var MAC_DATA = schema.seq([
  schema.field("mac", DIGEST_INFO),
  schema.field("macSalt", schema.octetString()),
  schema.optional("iterations", schema.integerLeaf(), { whenUniversal: [TAGS.INTEGER], default: 1 }),
], {
  assert: "sequence", code: "pkcs12/bad-mac-data", what: "MacData",
  build: function (m, ctx) {
    var it = m.fields.iterations;
    var iterations = 1;
    if (it.present) {
      var v = it.value;
      if (v === 1n) throw ctx.E("pkcs12/bad-mac-iterations", "iterations equal to its DEFAULT 1 must be omitted (X.690 sec. 11.5)");
      iterations = guard.range.positiveInt31(v, ctx.E, "pkcs12/bad-mac-iterations", "MacData iterations");
    }
    var di = m.fields.mac.value.result;
    var pbmac1 = null;
    if (di.digestAlgorithm.oid === OID_PBMAC1) {
      if (di.digestAlgorithm.parameters === null) {
        throw ctx.E("pkcs12/bad-mac-data", "a PBMAC1 MacData must carry PBMAC1-params (RFC 9579 sec. 4)");
      }
      pbmac1 = schema.embeddedDer(PBMAC1_PARAMS, di.digestAlgorithm.parameters, ctx,
        { code: "pkcs12/bad-mac-data", what: "PBMAC1-params", ber: true }).result;
    }
    return {
      kind: pbmac1 ? "pbmac1" : "hmac",
      hashOid: di.digestAlgorithm.oid,
      hashName: di.digestAlgorithm.name,
      hashParameters: di.digestAlgorithm.parameters,
      pbmac1: pbmac1,
      macValue: di.digest,
      macSalt: m.fields.macSalt.value,
      iterations: iterations,
    };
  },
});

var CERT_BAG = schema.seq([
  schema.field("certId", schema.oidLeaf()),
  schema.field("certValue", schema.explicit(0, schema.any(), { code: "pkcs12/bad-bag-value", what: "certValue" })),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-bag-value", what: "CertBag",
  build: function (m, ctx) {
    var certId = m.fields.certId.value;
    var node = m.fields.certValue.value;
    if (certId === OID_X509_CERTIFICATE) {
      return { certType: "x509Certificate", certId: certId, certValue: _octetContent(node, ctx, "an x509Certificate certValue") };
    }
    if (certId === OID_SDSI_CERTIFICATE) {
      if (!(node.tagClass === "universal" && node.tagNumber === TAGS.IA5_STRING && node.content)) {
        throw ctx.E("pkcs12/bad-bag-value", "an sdsiCertificate certValue must be an IA5String (RFC 7292 sec. 4.2.3)");
      }
      return { certType: "sdsiCertificate", certId: certId, certValue: node.content };
    }
    throw ctx.E("pkcs12/bad-cert-type", (ctx.oid.name(certId) || certId) + " is not a recognized CertBag certId (RFC 7292 sec. 4.2.3)");
  },
});

var CRL_BAG = schema.seq([
  schema.field("crlId", schema.oidLeaf()),
  schema.field("crlValue", schema.explicit(0, schema.any(), { code: "pkcs12/bad-bag-value", what: "crlValue" })),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-bag-value", what: "CRLBag",
  build: function (m, ctx) {
    var crlId = m.fields.crlId.value;
    if (crlId !== OID_X509_CRL) {
      throw ctx.E("pkcs12/bad-crl-type", (ctx.oid.name(crlId) || crlId) + " is not a recognized CRLBag crlId (RFC 7292 sec. 4.2.4)");
    }
    return { crlType: "x509CRL", crlId: crlId, crlValue: _octetContent(m.fields.crlValue.value, ctx, "an x509CRL crlValue") };
  },
});

var SECRET_BAG = schema.seq([
  schema.field("secretTypeId", schema.oidLeaf()),
  schema.field("secretValue", schema.explicit(0, schema.any(), { code: "pkcs12/bad-bag-value", what: "secretValue" })),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-bag-value", what: "SecretBag",
  build: function (m, ctx) {
    var t = m.fields.secretTypeId.value;
    return { secretTypeId: t, secretTypeName: ctx.oid.name(t) || null, secretValue: m.fields.secretValue.value.bytes };
  },
});

var SAFE_BAG = schema.seq([
  schema.field("bagId", schema.oidLeaf()),
  schema.field("bagValue", schema.explicit(0, schema.any(), { code: "pkcs12/bad-bag-value", what: "bagValue" })),
  /** @internal RFC 7292 App. D states PKCS12Attribute attrValues as SET OF with no SIZE, so a bag
   *  attribute may carry no value; friendlyName and localKeyId are held to one below. */
  schema.optional("bagAttributes", schema.setOf(pkix.attribute(NS, { minValues: 0 }), {
    code: "pkcs12/bad-attributes", what: "bagAttributes",
    max: C.LIMITS.PKCS12_MAX_ELEMENTS, maxCode: "pkcs12/too-many-elements",
  }), { whenUniversal: [TAGS.SET] }),
], {
  assert: "sequence", code: "pkcs12/bad-safe-contents", what: "SafeBag",
  build: function (m, ctx) {
    var attributes = [];
    var friendlyName = null;
    var localKeyId = null;
    var seen = Object.create(null);
    if (m.fields.bagAttributes.present) {
      var items = m.fields.bagAttributes.value.items;
      for (var i = 0; i < items.length; i++) {
        var a = items[i].value.result;
        _push(attributes, a);
        if (a.type === OID_FRIENDLY_NAME) {
          if (seen[a.type] || a.values.length !== 1) throw ctx.E("pkcs12/bad-friendly-name", "friendlyName carries exactly one BMPString value (PKCS#9 SINGLE VALUE)");
          friendlyName = _bmpValue(a.values[0], ctx);
        }
        if (a.type === OID_LOCAL_KEY_ID) {
          if (seen[a.type] || a.values.length !== 1) throw ctx.E("pkcs12/bad-local-key-id", "localKeyId carries exactly one OCTET STRING value (PKCS#9 SINGLE VALUE)");
          localKeyId = _octetContent(pkix.decodeNested(a.values[0], ctx, "a localKeyId value", { ber: true }), ctx,
            "a localKeyId value", "pkcs12/bad-local-key-id");
        }
        seen[a.type] = true;
      }
    }
    return {
      bagId: m.fields.bagId.value,
      valueNode: m.fields.bagValue.value,
      attributes: attributes,
      friendlyName: friendlyName,
      localKeyId: localKeyId,
    };
  },
});

var SAFE_CONTENTS = schema.seqOf(SAFE_BAG, {
  code: "pkcs12/bad-safe-contents", what: "SafeContents",
  max: C.LIMITS.PKCS12_MAX_ELEMENTS, maxCode: "pkcs12/too-many-elements",
});

var AS_ELEMENT = schema.seq([
  schema.field("contentType", schema.oidLeaf()),
  schema.field("content", schema.explicit(0, schema.any(), { code: "pkcs12/bad-safe-contentinfo", what: "safe ContentInfo content" })),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-safe-contentinfo", what: "safe ContentInfo",
  build: function (m) {
    return { contentType: m.fields.contentType.value, innerNode: m.fields.content.value };
  },
});
var AUTHENTICATED_SAFE = schema.seqOf(AS_ELEMENT, {
  code: "pkcs12/bad-authenticated-safe", what: "AuthenticatedSafe",
  max: C.LIMITS.PKCS12_MAX_ELEMENTS, maxCode: "pkcs12/too-many-elements",
});

var AUTH_SAFE = schema.seq([
  schema.field("contentType", schema.oidLeaf()),
  schema.field("content", schema.explicit(0, schema.any(), { code: "pkcs12/bad-authsafe", what: "authSafe content" })),
], {
  assert: "sequence", arity: { exact: 2 }, code: "pkcs12/bad-authsafe", what: "authSafe ContentInfo",
  build: function (m) {
    return { contentType: m.fields.contentType.value, innerNode: m.fields.content.value };
  },
});

var PFX = schema.seq([
  schema.field("version", pkix.versionReader(NS, { "3": 3 })),
  schema.field("authSafe", AUTH_SAFE),
  schema.optional("macData", MAC_DATA, { whenUniversal: [TAGS.SEQUENCE] }),
], {
  assert: "sequence", code: "pkcs12/not-a-pfx", what: "PFX",
  build: function (m, ctx) {
    var version = m.fields.version.value;
    var authSafe = m.fields.authSafe.value.result;
    var macPresent = m.fields.macData.present;
    var mac = macPresent ? m.fields.macData.value.result : null;
    var state = { budget: { remaining: C.LIMITS.PKCS12_MAX_REDECODES }, bagDepth: 0 };

    if (authSafe.contentType === OID_DATA) {
      var macedBytes = _octetContent(authSafe.innerNode, ctx, "an id-data authSafe content", "pkcs12/bad-authsafe");
      var dispatched = _dispatchSafes(_walkAuthenticatedSafe(macedBytes, state, ctx), state, ctx);
      return {
        version: version, integrityMode: macPresent ? "password" : "none", mac: mac, macedBytes: macedBytes,
        authSafeSigned: null, safeBags: dispatched.safeBags, encryptedSafes: dispatched.encryptedSafes,
      };
    }
    if (authSafe.contentType === OID_SIGNED_DATA) {
      if (macPresent) throw ctx.E("pkcs12/bad-integrity-mode", "an id-signedData authSafe (public-key integrity) must omit macData (RFC 7292 sec. 4)");
      var signed = cms.walkSignedData(authSafe.innerNode, ctx);
      if (signed.encapContentInfo.eContentType !== OID_DATA) {
        throw ctx.E("pkcs12/bad-authsafe", "a public-key-integrity authSafe must encapsulate id-data carrying the AuthenticatedSafe (RFC 7292 sec. 4.1)");
      }
      if (signed.encapContentInfo.eContent === null) {
        throw ctx.E("pkcs12/bad-authsafe", "a public-key-integrity authSafe must carry attached eContent (RFC 7292 sec. 4.1)");
      }
      if (signed.signerInfos.length < 1) {
        throw ctx.E("pkcs12/bad-authsafe", "a public-key-integrity authSafe must carry at least one SignerInfo (RFC 7292 sec. 4)");
      }
      var dispatchedSigned = _dispatchSafes(_walkAuthenticatedSafe(signed.encapContentInfo.eContent, state, ctx), state, ctx);
      return {
        version: version, integrityMode: "public-key", mac: null, macedBytes: null,
        authSafeSigned: signed, safeBags: dispatchedSigned.safeBags, encryptedSafes: dispatchedSigned.encryptedSafes,
      };
    }
    throw ctx.E("pkcs12/bad-authsafe-type", "authSafe contentType must be id-data or id-signedData (RFC 7292 sec. 4), got " +
      (ctx.oid.name(authSafe.contentType) || authSafe.contentType));
  },
});

function _octetContent(node, ctx, what, code) {
  if (!(node && node.tagClass === "universal" && node.tagNumber === TAGS.OCTET_STRING && node.content)) {
    throw ctx.E(code || "pkcs12/bad-bag-value", what + " must be an OCTET STRING");
  }
  return node.content;
}

function _privacySafe(content, ctx) {
  if (content.encryptedContentInfo.contentType !== OID_DATA) {
    throw ctx.E("pkcs12/bad-safe-contentinfo-type",
      "an encrypted safe must declare id-data (SafeContents) as its encrypted content type (RFC 7292 sec. 4.1)");
  }
  if (content.encryptedContentInfo.encryptedContent === null || content.encryptedContentInfo.encryptedContent.length === 0) {
    throw ctx.E("pkcs12/bad-safe-contentinfo",
      "an encrypted safe must carry non-empty attached ciphertext -- its encryptedContent is the SafeContents (RFC 7292 sec. 4.1)");
  }
  return content;
}

function _bmpValue(bytes, ctx) {
  var node = pkix.decodeNested(bytes, ctx, "a friendlyName value", { ber: true });
  if (!(node.tagClass === "universal" && node.tagNumber === TAGS.BMP_STRING)) {
    throw ctx.E("pkcs12/bad-friendly-name", "a friendlyName value must be a BMPString (RFC 7292 sec. 4.2)");
  }
  return asn1.read.string(node);
}

function _walkAuthenticatedSafe(bytes, state, ctx) {
  return schema.embeddedDer(AUTHENTICATED_SAFE, bytes, ctx, {
    code: "pkcs12/bad-der", what: "the AuthenticatedSafe", ber: true,
    budget: state.budget, budgetCode: "pkcs12/too-deep",
  });
}

/** @internal Reads a decrypted SafeContents. `ctx` is the parse context of the door that produced
 *  the bytes when there is one, so its caps and budget reach the bags; the decrypt path in
 *  pki.pkcs12.open has none and takes the built-in ceilings. A SafeContents is part of a PFX, so it
 *  is walked under the BER context whichever caller reached it (RFC 7292 sec. 4). */
function walkSafeContents(der, ctx) {
  var ns = pkix.berContext(schema.withResources(NS, ctx));
  var walked = schema.walk(SAFE_CONTENTS, pkix.decodeNested(der, ns, "a SafeContents", { ber: true }), ns);
  var state = { budget: { remaining: C.LIMITS.PKCS12_MAX_REDECODES }, bagDepth: 0 };
  var bags = [];
  for (var i = 0; i < walked.items.length; i++) _push(bags, _buildBag(walked.items[i].value.result, state, ns));
  return bags;
}

function _dispatchSafes(asMatch, state, ctx) {
  var safeBags = [];
  var encryptedSafes = [];
  for (var i = 0; i < asMatch.items.length; i++) {
    var el = asMatch.items[i].value.result;
    if (el.contentType === OID_DATA) {
      var contents = schema.embeddedDer(SAFE_CONTENTS, _octetContent(el.innerNode, ctx, "an id-data safe content", "pkcs12/bad-safe-contentinfo"), ctx, {
        code: "pkcs12/bad-der", what: "a SafeContents", ber: true,
        budget: state.budget, budgetCode: "pkcs12/too-deep",
      });
      for (var j = 0; j < contents.items.length; j++) {
        _push(safeBags, _buildBag(contents.items[j].value.result, state, ctx));
      }
    } else if (el.contentType === OID_ENCRYPTED_DATA) {
      _push(encryptedSafes, { type: "encryptedData", content: _privacySafe(cms.walkEncryptedData(el.innerNode, ctx), ctx) });
    } else if (el.contentType === OID_ENVELOPED_DATA) {
      _push(encryptedSafes, { type: "envelopedData", content: _privacySafe(cms.walkEnvelopedData(el.innerNode, ctx), ctx), envelopedDataDer: el.innerNode.bytes });
    } else {
      throw ctx.E("pkcs12/bad-safe-contentinfo-type", "an AuthenticatedSafe element must be id-data, id-encryptedData, or id-envelopedData (RFC 7292 sec. 4.1), got " +
        (ctx.oid.name(el.contentType) || el.contentType));
    }
  }
  return { safeBags: safeBags, encryptedSafes: encryptedSafes };
}

function _buildBag(rec, state, ctx) {
  var bag = {
    type: null, bagId: rec.bagId,
    friendlyName: rec.friendlyName, localKeyId: rec.localKeyId, attributes: rec.attributes,
  };
  if (rec.bagId === OID_KEY_BAG) {
    bag.type = "keyBag";
    bag.key = pkcs8.walkPrivateKeyInfo(rec.valueNode, ctx);
    bag.keyDer = rec.valueNode.bytes;
    return bag;
  }
  if (rec.bagId === OID_SHROUDED_KEY_BAG) {
    bag.type = "pkcs8ShroudedKeyBag";
    bag.encrypted = pkcs8.walkEncryptedPrivateKeyInfo(rec.valueNode, ctx);
    return bag;
  }
  if (rec.bagId === OID_CERT_BAG) {
    bag.type = "certBag";
    var cert = schema.walk(CERT_BAG, rec.valueNode, ctx).result;
    bag.certType = cert.certType; bag.certId = cert.certId; bag.certValue = cert.certValue;
    return bag;
  }
  if (rec.bagId === OID_CRL_BAG) {
    bag.type = "crlBag";
    var crl = schema.walk(CRL_BAG, rec.valueNode, ctx).result;
    bag.crlType = crl.crlType; bag.crlId = crl.crlId; bag.crlValue = crl.crlValue;
    return bag;
  }
  if (rec.bagId === OID_SECRET_BAG) {
    bag.type = "secretBag";
    var secret = schema.walk(SECRET_BAG, rec.valueNode, ctx).result;
    bag.secretTypeId = secret.secretTypeId; bag.secretTypeName = secret.secretTypeName; bag.secretValue = secret.secretValue;
    return bag;
  }
  if (rec.bagId === OID_SAFE_CONTENTS_BAG) {
    if (state.bagDepth + 1 > C.LIMITS.PKCS12_MAX_BAG_DEPTH) {
      throw ctx.E("pkcs12/too-deep", "safeContentsBag nesting exceeds the depth cap " + C.LIMITS.PKCS12_MAX_BAG_DEPTH);
    }
    var nestedState = { budget: state.budget, bagDepth: state.bagDepth + 1 };
    bag.type = "safeContentsBag";
    bag.nested = [];
    var nestedMatch = schema.walk(SAFE_CONTENTS, rec.valueNode, ctx);
    for (var i = 0; i < nestedMatch.items.length; i++) {
      _push(bag.nested, _buildBag(nestedMatch.items[i].value.result, nestedState, ctx));
    }
    return bag;
  }
  throw ctx.E("pkcs12/bad-bag-type", (ctx.oid.name(rec.bagId) || rec.bagId) + " is not a recognized SafeBag bagId (RFC 7292 sec. 4.2)");
}

/**
 * @primitive  pki.schema.pkcs12.parse
 * @signature  pki.schema.pkcs12.parse(input, caps?) -> pfx
 * @since      0.1.18
 * @status     stable
 * @spec       RFC 7292, RFC 9579
 * @defends    ASN.1-parser-DoS (CWE-400)
 * @related    pki.schema.parse, pki.schema.pkcs8.parse, pki.schema.cms.parse
 *
 * Parse a DER / BER `Buffer` or a PEM string into a structured PFX:
 * `{ version, integrityMode, mac, macedBytes, authSafeSigned, safeBags,
 * encryptedSafes }`. `integrityMode` is `"password"` (id-data authSafe with
 * MacData: `mac` carries `{ kind, hashOid, hashName, hashParameters,
 * pbmac1, macValue, macSalt, iterations }`, where `kind` distinguishes the
 * RFC 9579 PBMAC1 arm; for PBMAC1 the required parameters are validated and
 * decoded onto `pbmac1` (`{ kdf: { salt, iterationCount, keyLength, prfOid,
 * prfName }, schemeOid, schemeName }`) with `hashParameters` keeping the raw
 * bytes, and `macedBytes` is the exact byte range the HMAC covers),
 * `"none"` (id-data authSafe without MacData, the shape
 * `openssl pkcs12 -export -nomac` emits; `mac` is `null` and the store
 * carries no integrity protection, a policy decision left to the caller),
 * or `"public-key"` (id-signedData authSafe, the CMS SignedData surfaced
 * on `authSafeSigned`, signature not verified here). Each of `safeBags` is
 * `{ type, bagId, friendlyName, localKeyId, attributes }` plus its arm:
 * a `keyBag` carries `key` (the PKCS#8 parse), a `pkcs8ShroudedKeyBag`
 * carries `encrypted` (algorithm surfaced, ciphertext opaque), `certBag` /
 * `crlBag` / `secretBag` carry their values raw and byte-exact, and a
 * `safeContentsBag` carries `nested` bags. Encrypted / enveloped safes are
 * surfaced structurally on `encryptedSafes` via the CMS module: recipient
 * infos and algorithms decoded, ciphertext never parsed. MAC verification
 * and bag decryption are passphrase operations for an external layer; the
 * inputs are surfaced exactly.
 *
 * Throws `Pkcs12Error` when the bytes are not a well-formed PFX, and
 * `Asn1Error` when the underlying encoding is malformed. Faults inside a
 * delegated CMS structure (a signedData authSafe, an encrypted / enveloped
 * safe) surface as `CmsError` (`cms/*`) and inside a key bag as `Pkcs8Error`
 * (`pkcs8/*`), all of them `PkiError` subclasses.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Signer", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: key });
 *   var der = await pki.pkcs12.build({ key: key, cert: cert }, { password: "changeit" });
 *   var store = pki.schema.pkcs12.parse(der);
 *   store.safeBags.map(function (b) { return b.type; });
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
var parse = pkix.makeRecordingParser({
  pemLabel: "PKCS12", PemError: PemError, ErrorClass: Pkcs12Error,
  prefix: "pkcs12", what: "PFX", topSchema: PFX, ns: NS, ber: true,
}, "pkcs12Store");

/**
 * @primitive  pki.schema.pkcs12.pemDecode
 * @signature  pki.schema.pkcs12.pemDecode(text, label?) -> Buffer
 * @since      0.1.18
 * @status     stable
 * @spec       RFC 7468, RFC 7292
 * @related    pki.schema.pkcs12.parse
 *
 * Extract the DER bytes from a PEM block (default label `PKCS12`). A
 * `.p12` / `.pfx` file is almost always binary, so the PEM path is a
 * convenience for stores that transit text channels.
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Signer", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: key });
 *   var p12 = await pki.pkcs12.build({ key: key, cert: cert }, { password: "changeit" });
 *   var pemText = pki.schema.pkcs12.pemEncode(p12);
 *   var der = pki.schema.pkcs12.pemDecode(pemText);
 */
function pemDecode(text, label) { return pkix.pemDecode(text, label || "PKCS12", PemError); }

/**
 * @primitive  pki.schema.pkcs12.pemEncode
 * @signature  pki.schema.pkcs12.pemEncode(der, label?) -> string
 * @since      0.1.18
 * @status     stable
 * @spec       RFC 7468
 * @related    pki.schema.pkcs12.pemDecode
 *
 * Wrap DER bytes in a PEM envelope (default label `PKCS12`).
 *
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var cert = await pki.x509.sign({ subject: "Signer", subjectPublicKey: await pki.key.export(pair.publicKey),
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: key });
 *   var der = await pki.pkcs12.build({ key: key, cert: cert }, { password: "changeit" });
 *   var pem = pki.schema.pkcs12.pemEncode(der);
 */
function pemEncode(der, label) { return pkix.pemEncode(der, label || "PKCS12", PemError); }

function matches(root) {
  var k = pkix.rootSequenceChildren(root, 2, 3);
  if (!k) return false;
  if (!schema.isUniversal(k[0], TAGS.INTEGER)) return false;
  var ci = k[1];
  if (!(ci.children && schema.isUniversal(ci, TAGS.SEQUENCE) && ci.children.length === 2)) return false;
  if (!schema.isUniversal(ci.children[0], TAGS.OBJECT_IDENTIFIER)) return false;
  if (!(schema.isContext(ci.children[1], 0) && ci.children[1].children)) return false;
  if (k.length === 3 && !(schema.isUniversal(k[2], TAGS.SEQUENCE) && k[2].children)) return false;
  return true;
}

module.exports = {
  parse: parse,
  pemDecode: pemDecode,
  pemEncode: pemEncode,
  matches: matches,
  walkSafeContents: walkSafeContents,
};
