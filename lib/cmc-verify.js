// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.cmc
 * @nav        Enrollment
 * @title      CMC
 * @fullname   CMC (Certificate Management over CMS, RFC 5272)
 * @intro Interpret an RFC 5272 Full PKI Response. `verify(response, sent)` takes the response
 *   a CA returned and the state the client retained from its request, binds the two together
 *   (transaction identifier, the Sender/Recipient Nonce echo, the Data Return echo), reads the
 *   ordered status verdicts, and reduces them to one terminal outcome: `issued`, `pending`,
 *   `confirm-required`, `pop-required` or `rejected`. The issued certificates come from the CMS
 *   certificate bag, where RFC 5272 sec. 4.2 puts them. Nothing here is trusted: the bag and any
 *   Publish Trust Anchors control are surfaced as DATA for the caller to validate through
 *   `pki.path.validate`.
 * @spec RFC 5272, RFC 5273, RFC 6402
 * @card Interpret a CMC Full PKI Response into one terminal verdict: transaction and nonce
 *   binding, the status verdicts, the certificate bag surfaced untrusted.
 */

var asn1 = require("./asn1-der");
var oid = require("./oid");
var cmc = require("./schema-cmc");
var cmsVerify = require("./cms-verify");
var cmsDecrypt = require("./cms-decrypt");
var guard = require("./guard-all");
var intrinsic = require("./guard-intrinsic");
var _hasOwn = intrinsic.hasOwn;
/** @internal The verify entry gates its body on a resolved promise and returns its refusals as
 *  rejected ones, and both build from the RECEIVER, so a replacement read at the call decides whether
 *  the body runs and whether a refusal stays a refusal. Taken at load. */
var _Promise = intrinsic.Promise;
var _promiseResolve = intrinsic.uncurry(intrinsic.promiseResolve);
var _promiseReject = intrinsic.uncurry(intrinsic.promiseReject);
var frameworkError = require("./framework-error");

var CmcError = frameworkError.CmcError;
function E(code, message, cause) { return new CmcError(code, message, cause); }
function O(name) { return oid.byName(name); }

var OID_TRANSACTION_ID = O("id-cmc-transactionId");
var OID_SENDER_NONCE = O("id-cmc-senderNonce");
var OID_RECIPIENT_NONCE = O("id-cmc-recipientNonce");
var OID_DATA_RETURN = O("id-cmc-dataReturn");
var OID_TRUSTED_ANCHORS = O("id-cmc-trustedAnchors");
var OID_CONFIRM_CERT_ACCEPTANCE = O("id-cmc-confirmCertAcceptance");

var OUTCOME_BY_STATUS = intrinsic.assign(intrinsic.create(null), {
  success: "issued",
  pending: "pending",
  partial: "pending",
  confirmRequired: "confirm-required",
  popRequired: "pop-required",
  failed: "rejected",
  noSupport: "rejected",
});

var OUTCOME_SEVERITY = intrinsic.assign(intrinsic.create(null), { rejected: 4, "pop-required": 3, "confirm-required": 2, pending: 1, issued: 0 });

function _singleValue(control, what) {
  if (control.values.length !== 1) {
    throw E("cmc/bad-control", "the " + what + " control carries exactly one value, got " + control.values.length);
  }
  return control.values[0];
}
function _findControl(controls, attrType, what) {
  var found = null;
  for (var i = 0; i < controls.length; i++) {
    if (controls[i].attrType !== attrType) continue;
    if (found) {
      throw E("cmc/duplicate-control",
        "the response carries more than one " + what + " control; which one binds the exchange is ambiguous, so it is refused");
    }
    found = controls[i];
  }
  return found;
}
function _octets(control, what) {
  return asn1.read.octetString(asn1.decode(_singleValue(control, what)));
}

function _bagOf(parsedCms, originatorKey, topKey) {
  if (!parsedCms) return [];
  var list = parsedCms[topKey];
  if ((!list || !list.length) && parsedCms.originatorInfo) list = parsedCms.originatorInfo[originatorKey];
  return (list || []).map(function (c) { return c.bytes; });
}


function _assertBound(body, sent) {
  function _carries(v) {
    if (v == null) return false;
    if (typeof v === "string") return v.length > 0;
    if (Buffer.isBuffer(v) || v instanceof Uint8Array) return v.length > 0;   // allow:byte-source-narrow -- sent.senderNonce / dataReturn are already normalized to a Buffer by _snapshotSent; this is a length test on a settled value, not an input door
    return true;
  }
  var bound = guard.verdict.of({
    transactionId: _carries(sent.transactionId),
    senderNonce: _carries(sent.senderNonce),
    dataReturn: _carries(sent.dataReturn),
    bodyPartIDs: Array.isArray(sent.bodyPartIDs),
    boundToRequest: false,
  });
  if (sent.transactionId != null) {
    var txControl = _findControl(body.controls, OID_TRANSACTION_ID, "Transaction Identifier");
    if (!txControl) {
      throw E("cmc/transaction-mismatch",
        "the request carried a Transaction Identifier control, so the response MUST include the same one (RFC 5272 sec. 6.6)");
    }
    var got = asn1.read.integer(asn1.decode(_singleValue(txControl, "Transaction Identifier")));
    if (got !== sent.transactionIdValue) {
      throw E("cmc/transaction-mismatch",
        "the response Transaction Identifier " + got + " does not match the request's " + sent.transactionId);
    }
  }

  if (sent.senderNonce != null) {
    var rn = _findControl(body.controls, OID_RECIPIENT_NONCE, "Recipient Nonce");
    if (!rn) {
      throw E("cmc/nonce-mismatch",
        "the request carried a Sender Nonce, so the response MUST reflect it back as a Recipient Nonce control (RFC 5272 sec. 6.6)");
    }
    if (!guard.crypto.constantTimeEqual(_octets(rn, "Recipient Nonce"), Buffer.from(sent.senderNonce))) {
      throw E("cmc/nonce-mismatch", "the response Recipient Nonce does not match the Sender Nonce the request sent");
    }
  }

  if (sent.dataReturn != null) {
    var dr = _findControl(body.controls, OID_DATA_RETURN, "Data Return");
    if (!dr) {
      throw E("cmc/data-return-missing",
        "the request carried a Data Return control, so the server MUST return it in the PKI Response (RFC 5272 sec. 6.4)");
    }
    if (!_octets(dr, "Data Return").equals(Buffer.from(sent.dataReturn))) {
      throw E("cmc/data-return-mismatch", "the returned Data Return control does not carry the bytes the request sent");
    }
  }

  function _pathRetained(retained, want) {
    if (!Array.isArray(retained)) return false;
    return retained.some(function (have) {
      return Array.isArray(have) && have.length === want.length && have.every(function (seg, i) {
        return String(seg) === String(want[i]);
      });
    });
  }
  if (Array.isArray(sent.bodyPartIDs)) {
    var known = Object.create(null);
    sent.bodyPartIDs.forEach(function (id) { known[String(id)] = true; });
    known["0"] = true;
    body.statuses.forEach(function (s) {
      (s.bodyList || []).forEach(function (ref) {
        var path = ref.bodyPartPath;
        if (path && path.length > 1) {
          if (_pathRetained(sent.bodyPartPaths, path)) return;
          throw E("cmc/body-part-unknown",
            "a status control reports on a body part nested inside another message (path " + path.join("/") +
            "), which this request never sent -- nothing here can confirm what that names " +
            "(RFC 5272 sec. 6.1.1)");
        }
        var id = ref.bodyPartID != null ? ref.bodyPartID : (path && path.length ? path[0] : null);
        if (id == null || known[String(id)]) return;
        throw E("cmc/body-part-unknown",
          "a status control reports on body part " + id + ", which this request never sent -- the response " +
          "is about a different message (RFC 5272 sec. 6.1.1)");
      });
    });
  }

  bound.boundToRequest = bound.transactionId || bound.senderNonce || bound.dataReturn;
  if (!bound.boundToRequest && sent.allowUnbound !== true) {
    throw E("cmc/unbound-response",
      "nothing ties this response to a request. Pass what the request retained (`transactionId`, " +
      "`senderNonce`, whose echo is the replay defense of RFC 5272 sec. 6.6, or `dataReturn`) so the " +
      "echo can be checked, or `allowUnbound: true` to interpret a response that could be a replay of " +
      "any earlier exchange with this CA");
  }
  return bound;
}

function _reduceOutcome(statuses) {
  var outcome = "issued";
  for (var i = 0; i < statuses.length; i++) {
    var candidate = OUTCOME_BY_STATUS[statuses[i].status];
    if (OUTCOME_SEVERITY[candidate] > OUTCOME_SEVERITY[outcome]) outcome = candidate;
  }
  return outcome;
}

function _governingStatus(statuses, outcome) {
  for (var i = 0; i < statuses.length; i++) {
    if (OUTCOME_BY_STATUS[statuses[i].status] === outcome) return statuses[i];
  }
  return null;
}

/**
 * @primitive  pki.cmc.verify
 * @signature  pki.cmc.verify(response, sent?) -> Promise<verdict>
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 5272, RFC 5273, RFC 6402
 * @defends    cmc-response-replay (CWE-294)
 * @related    pki.schema.cmc.parse, pki.path.validate, pki.cms.verify
 *
 * The verdict carries `valid`, the toolkit-wide alias the other verify verbs use, true only for the
 * `issued` outcome. Every other outcome, including `pending`, is `valid: false`, and which one it
 * was stays in `outcome` alongside `failInfo` and `pendToken`.
 *
 * Interpret a Full PKI Response into one terminal verdict. `response` is the DER or a PEM `CMS`
 * block; an already-parsed message is interpreted too, but only under `allowUnverified: true`,
 * because both carriers authenticate over BYTES and a parsed object the caller still owns pins
 * none. `sent` is what the client retained from its request:
 * `transactionId`, `senderNonce`, `dataReturn`, and `bodyPartIDs` (every identifier the request
 * carried). Each of those is checked only if it was sent, and once sent an absent or differing
 * echo is a refusal: that asymmetry is the replay defense. `bodyPartIDs` is the same rule applied
 * to what the response is ABOUT: a status naming a body part the request never sent is refused
 * with `cmc/body-part-unknown`, which the transaction and nonce cannot catch, since a server can
 * echo both correctly while reporting on something else.
 *
 * Because each half is conditional, a caller who retains nothing runs none of them. A Full PKI
 * Response captured from any earlier exchange with the same CA would then read as this request's
 * answer, correctly signed. That case is refused as `cmc/unbound-response` unless the caller names
 * it with `allowUnbound: true`, a separate opt-out from `allowUnverified` because it answers a
 * separate question: a replayed response is authentic. `bodyPartIDs` alone does not satisfy it,
 * since identifiers are allocated per message from a small range (RFC 5272 sec. 3.2.2) and the
 * same set recurs across requests. The verdict reports which halves ran as `bound.transactionId`,
 * `bound.senderNonce`, `bound.dataReturn` and `bound.bodyPartIDs`, with `boundToRequest` for the
 * roll-up.
 *
 * The verdict carries the response's own `cmsSequence` and `otherMsgs` raw, because a request whose
 * only arm was the other-message form has no certificate to return and RFC 5272 sec. 4.1 puts its
 * answer there instead.
 *
 * The verdict's `outcome` is `issued`, `pending`, `confirm-required`, `pop-required` or
 * `rejected`. When a response carries several status controls the WORST governs, so a failure
 * cannot be hidden behind a success earlier in the sequence.
 *
 * The carrier's signature MUST be verified (RFC 5272 sec. 3.2.1.3.4). A conforming SignedData
 * carries its own signer certificate, so the ordinary case needs nothing from the caller: the
 * signature is checked and the verdict reports `signatureVerified: true`. Where the signer cannot be
 * found (not embedded and not supplied), the posture is fail-closed with a NAMED opt-out rather
 * than a silent one: pass `certs` with the responder's certificate, or `allowUnverified: true` and
 * the verdict reports `signatureVerified: false`. Doing neither is refused, because that is the case
 * where a caller would otherwise assume a check happened. The opt-out covers "could not check",
 * never "checked and it failed": a signature that is present and wrong is always a refusal. A
 * carrier with no SignerInfo at all is not a Full PKI Response and is refused outright.
 *
 * `certs` SUPPLEMENTS the certificates the message carries; it does not pin the signer (a SignedData
 * names its own, which is what the signature is checked against) and it establishes no trust.
 * Deciding the signer is acceptable is path validation, which is the caller's.
 *
 * The other carrier sec. 3.2 permits, AuthenticatedData, is authenticated by its MAC instead: pass
 * `recipient` with the key material and the MAC is checked through `pki.cms.decrypt`, so a caller
 * who holds the key gets an authenticated verdict instead of the unauthenticated opt-out.
 *
 * Nothing is trusted here. `certificates` is the CMS certificate bag, where RFC 5272 sec. 4.2
 * puts the issued certificates, surfaced raw for the caller to run through `pki.path.validate`,
 * and a Publish Trust Anchors control is surfaced as `publishTrustAnchors` with `trusted: false`,
 * never added to any store (RFC 5272 sec. 6.15 makes accepting one a four-part manual decision).
 * The CMS signature is likewise the caller's to verify through `pki.cms.verify`.
 *
 * @opts
 *   - `transactionId` (number|bigint) -- the Transaction Identifier the request sent.
 *   - `senderNonce` (Buffer) -- the Sender Nonce the request sent, echoed back as Recipient Nonce.
 *   - `dataReturn` (Buffer) -- the Data Return payload the request sent, echoed verbatim.
 *   - `certs` (Buffer[]) -- extra certificates for signer lookup, for a message that does not carry
 *     its own signer; the certificates the message carries are searched either way.
 *   - `recipient` (object) -- `{ identifier, secret }` for a response MACed under the shared secret
 *     the client enrolled with, which derives the key the way RFC 5272 sec. 3.2(c) states, or key
 *     material for an AuthenticatedData carrier, in the shape
 *     `pki.cms.decrypt` takes. Its MAC is then checked and the verdict reports
 *     `signatureVerified: true`; the content it authenticates is bound to the content the verdict
 *     was read from, so a MAC over other bytes cannot stand in for it.
 *   - `allowUnverified` (boolean) -- interpret without verifying the carrier; sets `signatureVerified: false`.
 *   - `allowUnbound` (boolean) -- interpret a response nothing ties to a request; sets
 *     `boundToRequest: false`. Needed only when none of `transactionId`, `senderNonce` or
 *     `dataReturn` was retained, and what it accepts is a possible replay.
 * @example
 *   var b = pki.asn1.build, oid = pki.oid;
 *   var sid = b.sequence([b.sequence([b.set([b.sequence([b.oid(oid.byName("commonName")),
 *     b.utf8("CA")])])]), b.integer(1n)]);
 *   var attrs = b.contextConstructed(0, Buffer.concat([
 *     b.sequence([b.oid(oid.byName("contentType")), b.set([b.oid(oid.byName("id-cct-PKIResponse"))])]),
 *     b.sequence([b.oid(oid.byName("messageDigest")), b.set([b.octetString(Buffer.alloc(32, 3))])])]));
 *   var si = b.sequence([b.integer(1n), sid, b.sequence([b.oid(oid.byName("sha256")), b.nullValue()]),
 *     attrs, b.sequence([b.oid(oid.byName("rsaEncryption")), b.nullValue()]), b.octetString(Buffer.alloc(8, 1))]);
 *   var body = b.sequence([b.sequence([]), b.sequence([]), b.sequence([])]);
 *   var encap = b.sequence([b.oid(oid.byName("id-cct-PKIResponse")), b.explicit(0, b.octetString(body))]);
 *   var sd = b.sequence([b.integer(3n), b.set([]), encap, b.set([si])]);
 *   var der = b.sequence([b.oid(oid.byName("signedData")), b.explicit(0, sd)]);
 *   var v = await pki.cmc.verify(der, { allowUnverified: true, allowUnbound: true });
 *   v.outcome;             // "issued" -- no status control means success is assumed
 *   v.signatureVerified;   // false -- the opt-out was named, so nothing was checked
 *   v.boundToRequest;      // false: nothing ties this response to a request either
 */
function verify(response, sent) {
  var frozenResponse, frozenSent, ownedSecret = null;
  /** @internal The options snapshot owns a copy of a byte-valued shared secret from the moment it is
   * taken, so it is wiped when the verification settles however it settles: a malformed response, a
   * carrier that never needed the secret, a refusal on the way to the MAC, and a failure in the rest
   * of this prologue all reach here. A failure DURING the snapshot is cleared by the snapshot itself,
   * which is the only place that can still reach a half-built copy. The caller's own buffer is theirs
   * and is never touched. */
  function _wipeOwnedSecret() {
    if (ownedSecret) guard.secret.zeroize(ownedSecret, CmcError, "cmc/bad-input", "the shared-secret copy");
    ownedSecret = null;
  }
  try {
    frozenSent = _snapshotSent(_assertOpts(sent));
    ownedSecret = frozenSent.recipient && guard.bytes.isByteSource(frozenSent.recipient.secret)
      ? frozenSent.recipient.secret : null;
    frozenResponse = _snapshotIfBytes(response);
  } catch (e) {
    _wipeOwnedSecret();
    return _promiseReject(_Promise, e);
  }
  return guard.async.cleanup(
    guard.async.deferred(function () { return _verify(frozenResponse, frozenSent); }),
    _wipeOwnedSecret);
}

function _assertOpts(sent) {
  if (sent == null) return {};
  if (typeof sent !== "object" || Array.isArray(sent) || Buffer.isBuffer(sent)) {
    throw E("cmc/bad-input", "pki.cmc.verify options must be an object");
  }
  return sent;
}

function _snapshotIfBytes(input) {
  if (guard.bytes.isByteSource(input)) {
    return guard.bytes.snapshotSource(input, CmcError, "cmc/bad-input", "pki.cmc.verify");
  }
  return input;
}

function _copyAnyBytes(v) {
  if (!guard.bytes.isByteSource(v)) return v;
  return guard.bytes.snapshotSource(v, CmcError, "cmc/bad-input", "a byte field of the request");
}

function _snapshotSent(sent) {
  var out = guard.identifier.ownOptions(sent);
  if (out.transactionId != null) {
    out.transactionIdValue = guard.range.authoredInteger(out.transactionId, E, "cmc/bad-input", "sent.transactionId");
  }
  out.senderNonce = _copyAnyBytes(out.senderNonce);
  out.dataReturn = _copyAnyBytes(out.dataReturn);
  if (Array.isArray(out.bodyPartIDs)) out.bodyPartIDs = guard.list.snapshot(out.bodyPartIDs, E, "cmc/bad-input", "sent.bodyPartIDs");
  if (Array.isArray(out.bodyPartPaths)) {
    out.bodyPartPaths = guard.list.copyMap(out.bodyPartPaths, function (p) {
      return Array.isArray(p) ? guard.list.snapshot(p, E, "cmc/bad-input", "a sent.bodyPartPaths entry") : p;
    }, undefined, E, "cmc/bad-input", "sent.bodyPartPaths");
  }
  /** @internal Once a copy of a shared secret exists, EVERYTHING that follows is protected, to the
   * return: the remaining copies, the last option reads, all of it. A caller field is read through
   * whatever accessor the caller wrote, so any of these steps can throw, and the copy would then be
   * left behind with nothing holding it. Guarding one step at a time is what let three earlier
   * versions of this each miss the next one. */
  var takenSecret = null;
  try {
    if (out.recipient && typeof out.recipient === "object") {
      var r = intrinsic.create(null);
      var rNames = guard.identifier.optionNames(out.recipient);
      for (var ri = 0; ri < rNames.length; ri++) {
        var rk = rNames[ri];
        r[rk] = _copyAnyBytes(out.recipient[rk]);
        if (rk === "secret" && guard.bytes.isByteSource(r[rk])) takenSecret = r[rk];
      }
      out.recipient = r;
    }
    if (Array.isArray(out.certs)) out.certs = guard.list.copyMap(out.certs, _copyAnyBytes, undefined, E, "cmc/bad-input", "sent.certs");
    out.allowUnverified = sent.allowUnverified === true;
    out.allowUnbound = sent.allowUnbound === true;
    return out;
  } catch (e) {
    if (takenSecret) guard.secret.zeroize(takenSecret, CmcError, "cmc/bad-input", "the shared-secret copy");
    throw e;
  }
}

function _verify(response, sent) {
  var body = cmc.parse(response);
  if (body.kind !== "pkiResponse") {
    throw E("cmc/not-a-response",
      "pki.cmc.verify interprets a Full PKI Response (id-cct-PKIResponse); this message is a " + body.kind);
  }

  return intrinsic.chain(_assertAuthentic(body, sent, response), function (signatureVerified) {
    return _shape(body, sent, signatureVerified, _assertBound(body, sent));
  });
}


function _assertAuthentic(body, sent, responseBytes) {
  return intrinsic.chain(_promiseResolve(_Promise, undefined), function () {
    var haveBytes = typeof responseBytes === "string" ||
      Buffer.isBuffer(responseBytes) || responseBytes instanceof Uint8Array;   // allow:byte-source-narrow -- responseBytes is _snapshotIfBytes's return: any BufferSource is already a Buffer here, so this is Buffer-or-string by construction
    if (body.cms && body.cms.contentTypeName === "authData") {
      if (sent.recipient != null) {
        if (!haveBytes) {
          throw E("cmc/bad-input",
            "authenticating an AuthenticatedData response needs the response as DER bytes or PEM, " +
            "because its MAC is computed over them -- pass the encoded response rather than a parsed one");
        }
        /** @internal A caller naming the shared secret it enrolled with gets the sec. 3.2(c) derivation
         * from the same function the producer uses, rather than deriving it again by hand. Raw key
         * material is still taken as it was, which is what an implementation that derived the key
         * itself supplies. */
        var recipient = sent.recipient, derivedKey = null;
        /** @internal The concatenation this derivation owns. The secret copy it was built from belongs
         * to the options snapshot, which `verify` wipes when the verification settles. */
        function _wipeDerived() {
          if (derivedKey) guard.secret.zeroize(derivedKey, CmcError, "cmc/bad-input", "the derived shared-secret key");
          derivedKey = null;
        }
        if (recipient && typeof recipient === "object" && recipient.mac == null &&
            (recipient.identifier != null || recipient.secret != null) && recipient.password == null) {
          derivedKey = cmcBuild.macPassword(recipient);
          recipient = { password: derivedKey };
        }
        /** @internal The refusal `pki.cms.decrypt` applies to RSAES-PKCS1-v1_5 key transport protects a
         *  content whose padding is the only integrity check. This is an AuthenticatedData, whose MAC is
         *  that check, so the premise does not hold here and the opt-in states it. The opt-in is inert on
         *  this path, because an AuthenticatedData is dispatched to the MAC verifier before the refusal is
         *  reached; it is passed so the premise stays recorded where the content type is decided. */
        var decrypted = intrinsic.chain(
          cmsDecrypt.decrypt(responseBytes, recipient, { allowUnauthenticatedRsa15: true }),
          function (r) { _wipeDerived(); return r; },
          function (e) {
            _wipeDerived();
            throw E("cmc/unverified-response",
              "the AuthenticatedData response did not authenticate under the supplied recipient key", e);
          });
        return intrinsic.chain(decrypted, function (res) {
          if (!res || res.authenticated !== true) {
            throw E("cmc/unverified-response", "the AuthenticatedData response did not authenticate under the supplied recipient key");
          }
          var authed = res.content;
          var eContent = body.cms.encapContentInfo && body.cms.encapContentInfo.eContent;
          if (!eContent || !Buffer.isBuffer(authed) || !guard.crypto.constantTimeEqual(authed, eContent)) {
            throw E("cmc/unverified-response",
              "the authenticated content is not the content this verdict was read from");
          }
          return true;
        });
      }
      if (sent.allowUnverified === true) return false;
      throw E("cmc/unverified-response",
        "an AuthenticatedData response is authenticated by its MAC, which needs the recipient key this layer does not hold -- pass `recipient` with the key material (the shape pki.cms.decrypt takes), or `allowUnverified: true` to interpret it unauthenticated");
    }
    var signerInfos = (body.cms && body.cms.signerInfos) || [];
    if (!signerInfos.length) {
      throw E("cmc/unsigned-response",
        "a Full PKI Response is a SignedData carrying at least one SignerInfo; this carrier has none, so there is no signature to verify (RFC 5272 sec. 4.2 / 3.2.1.3.4)");
    }
    if (!haveBytes) {
      if (sent.allowUnverified === true) return false;
      throw E("cmc/bad-input",
        "verifying a CMC response signature needs the response as DER bytes or PEM, because the " +
        "signature is over them -- pass the encoded response rather than a parsed one, or " +
        "`allowUnverified: true` to interpret it unauthenticated");
    }
    return intrinsic.chain(
      cmsVerify.verify(responseBytes, sent.certs && sent.certs.length ? { certs: sent.certs } : {}),
      function (res) {
        if (res.valid) return true;
        var failed = (res.signers || []).filter(function (s) { return !s.ok; });
        var code = failed.length ? failed[0].code : null;
        var onlyMissing = failed.length > 0 && failed.every(function (s) {
          return s.code === "cms/signer-cert-not-found";
        });
        if (onlyMissing && sent.allowUnverified === true) return false;
        throw E("cmc/unverified-response",
          "the CMC response signature did not verify" + (code ? " (" + code + ")" : "") +
          " -- pass `certs` with the responder's certificate if it is not carried in the message, or " +
          "`allowUnverified: true` to accept an unauthenticated response deliberately");
      });
  });
}

function _shape(body, sent, signatureVerified, bound) {
  var outcome = _reduceOutcome(body.statuses);
  var governing = _governingStatus(body.statuses, outcome);
  var anchors = _findControl(body.controls, OID_TRUSTED_ANCHORS, "Publish Trust Anchors");
  var confirm = _findControl(body.controls, OID_CONFIRM_CERT_ACCEPTANCE, "Confirm Certificate Acceptance");
  var serverNonce = _findControl(body.controls, OID_SENDER_NONCE, "Sender Nonce");

  return guard.verdict.of({
    valid: outcome === "issued",
    outcome: outcome,
    statuses: body.statuses,
    failInfo: governing ? governing.failInfoName : null,
    failInfoValue: governing ? governing.failInfo : null,
    extendedFailInfo: governing ? governing.extendedFailInfo : null,
    pendToken: governing && governing.pendInfo ? governing.pendInfo.pendToken : null,
    pendTime: governing && governing.pendInfo ? governing.pendInfo.pendTime : null,
    statusString: governing ? governing.statusString : null,
    transactionId: sent.transactionId != null ? sent.transactionId : null,
    senderNonce: serverNonce ? _octets(serverNonce, "Sender Nonce") : null,
    certificates: _bagOf(body.cms, "certs", "certificates"),
    crls: _bagOf(body.cms, "crls", "crls"),
    cmsSequence: (body.cmsSequence || []).slice(),
    otherMsgs: (body.otherMsgs || []).slice(),
    publishTrustAnchors: anchors ? anchors.values.slice() : null,
    confirmCertId: confirm ? _singleValue(confirm, "Confirm Certificate Acceptance") : null,
    signatureVerified: signatureVerified,
    bound: {
      transactionId: bound.transactionId,
      senderNonce: bound.senderNonce,
      dataReturn: bound.dataReturn,
      bodyPartIDs: bound.bodyPartIDs,
    },
    boundToRequest: bound.boundToRequest,
    trusted: false,
    controls: body.controls,
    unhandled: body.unhandled,
    cms: body.cms,
  });
}

/**
 * @primitive  pki.cmc.build
 * @signature  pki.cmc.build(spec, signer, opts?) -> Promise<Buffer|string>
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 5272, RFC 6402
 * @defends    enrollment-request-substitution (CWE-345)
 * @related    pki.cmc.verify, pki.schema.cmc.parse, pki.cms.sign
 *
 * Build and sign an RFC 5272 Full PKI Request. `spec.requests` is the list of certification
 * requests, each naming exactly one arm: `tcr` (a PKCS#10 CSR), `crm` (a CRMF CertReqMsg, or the
 * CertReqMessages `pki.crmf.build` returns when it carries exactly one) or `orm`
 * (`{ type, value }`). `spec.controls` are additional controls as `{ type, value }`, and `signer`
 * is the `{ cert, key }` that signs the enclosing CMS SignedData. RFC 5272 sec. 3.2 gives a Full PKI
 * Request a second carrier for a client that has no key to sign with: pass
 * `{ mac: { identifier, secret } }` in place of `{ cert, key }` and the request is an
 * AuthenticatedData whose MAC the shared secret keys, through the PasswordRecipientInfo sec. 3.2(a)
 * requires. The key is derived from the identifier encoded as UTF-8 followed by the secret
 * (sec. 3.2(c)), which is the derivation `pki.cmc.verify` reads a `recipient` under, so a caller names
 * what it enrolled with at both ends rather than concatenating by hand. The request also carries the
 * identifier in an Identification control, because a PasswordRecipientInfo names no recipient and that
 * control is what "assists the server in locating the shared-secret" (RFC 5272 sec. 6.2.3); supplying
 * a different name through `spec.identityProof.identity` is refused rather than chosen between. Since
 * carrying that control also changes how an Identity Proof witness is derived (sec. 6.2.3), a request
 * carrying both derives the witness with the name it carries, and its MAC and its Identity Proof are
 * keyed from one secret rather than two. Naming a signature and a shared secret together is refused,
 * since a request has one carrier. A `tcr` request is verified against
 * its own proof-of-possession first: a PKCS#10 whose self-signature does not verify under its subject
 * public key is refused (`cmc/bad-popo`) rather than signed into a message a CA would reject.
 *
 * Body part identifiers are allocated automatically, unique across the whole message and never 0
 * (RFC 5272 sec. 3.2.2). A caller may pin one, and a clash is refused, never renumbered, because
 * silently moving an identifier would break any control that already referenced it. For a `crm`
 * arm the identity is the CertReqMsg's own `certReqId`, read back out of the supplied message.
 *
 * `spec.identityProof: { secret, identity? }` attaches an Identity Proof V2 control whose witness is
 * computed over the reqSequence bytes exactly as they are emitted (sec. 6.2.1 step 1: "encoded
 * exactly as it appears in the Full PKI Request including the sequence type and length"). Supplying
 * `identity` also emits the Identification control naming the shared secret and, per sec. 6.2.3,
 * derives the MAC key from `hash(secret || identity)` in place of `hash(secret)`: the two travel
 * together because the control's presence is what changes the derivation. And
 * `spec.popLink: { secret }` attaches a POP Link Witness V2 together with the POP Link Random
 * control that PL1 requires in the same request. `spec.renewal: true` marks a renewal, which MUST
 * carry neither Identification nor Identity Proof (sec. 3.2 (a)), so asking for both is refused
 * and never silently dropped.
 *
 * `spec.popChallenge: { challenge, recipient }` answers an authority's challenge-response proof of
 * possession, which is how a key that cannot sign for itself proves the client holds it (RFC 5272
 * sec. 6.7). `challenge` is the Encrypted POP control's value and `recipient` is the key material
 * `pki.cms.decrypt` takes. The proof value is decrypted, hashed under the witness algorithm the
 * challenge names and compared with the witness it carries; a value that does not decrypt or does not
 * match is not the one the authority issued, so the request is refused with `cmc/pop-failed` and no
 * proof is sent. The answer is a MAC over the request the challenge carried, keyed by that value
 * (truncated to 64 bytes, sec. 6.7) under the algorithm the challenge named, and it names the
 * certification request in THIS request, so a request carrying more than one is refused. The
 * algorithms are the ones RFC 5274 sec. 4.2 requires of a client: SHA-1 or SHA-256 for the witness,
 * HMAC-SHA1 or HMAC-SHA256 for the proof.
 *
 * A `tcr` request signed with `id-alg-noSignature` (RFC 5272 App. C.1) is the request a decrypt-only
 * key produces, and it carries no proof of its own. It is accepted only when this message answers a
 * challenge for that same request and the key that opened the challenge is the request's own subject
 * public key, compared as keys rather than as encodings. A challenge opened by a password or a
 * key-encryption key identifies no key and does not qualify, and its parameters must be present and
 * encoded as NULL. Without such an answer the request is refused with `cmc/bad-popo`, and a request
 * that does carry a signature is still held to it.
 *
 * `spec.transactionId` (number|bigint), `spec.senderNonce` and `spec.dataReturn` (bytes) attach the
 * exchange-binding controls (RFC 5272 sec. 6.6 / 6.4), the same three `pki.cmc.verify` checks the
 * response against. They are named fields, not something to hand-encode into
 * `spec.controls`, because a request that quietly omits them has no replay defense and neither end
 * can tell: the verifier only enforces the halves the client says it sent. An unrecognized spec
 * field is refused for the same reason: a misspelling would otherwise build and sign a message
 * that simply does not carry what was asked for.
 *
 * @opts
 *   - `pem` (boolean) -- return a PEM `CMS` block instead of DER.
 *   - `popLinkRandomBytes` (number) -- the length of R; default 64 (PL1 SHOULD: >= 512 bits).
 * @example
 *   var pair = await pki.key.generate("Ed25519");
 *   var key = await pki.key.export(pair.privateKey);
 *   var spki = await pki.key.export(pair.publicKey);
 *   var cert = await pki.x509.sign({ subject: "client", subjectPublicKey: spki,
 *     notBefore: new Date("2026-01-01T00:00:00Z"), notAfter: new Date("2036-01-01T00:00:00Z") }, { key: key });
 *   var csr = await pki.csr.sign({ subject: "client", subjectPublicKey: spki }, { key: key });
 *   var req = await pki.cmc.build({ requests: [{ tcr: csr }] }, { cert: cert, key: key });
 *   pki.schema.cmc.parse(req).requests[0].arm;   // "tcr"
 */
var cmcBuild = require("./cmc-build");
var build = cmcBuild.build;

module.exports = intrinsic.freeze({ verify: verify, build: build });
