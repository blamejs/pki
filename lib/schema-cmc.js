// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * @module     pki.schema.cmc
 * @nav        Schema
 * @title      CMC
 * @order      185
 * @slug       cmc
 *
 * @intro
 *   RFC 5272 CMC message-layer decoding, as updated by RFC 6402. A Full PKI
 *   Request (`PKIData`) and a Full PKI Response (`PKIResponse`) both ride inside
 *   a CMS SignedData (or AuthenticatedData) as the encapsulated content, named by
 *   the eContentType `id-cct-PKIData` / `id-cct-PKIResponse`, so `parse` peels
 *   the CMS layer, dispatches on that content type, and decodes the message.
 *
 *   Every body part carries a `BodyPartID`, and the identifier MUST be unique
 *   across the whole message, not merely within one sequence; 0 is reserved as
 *   the reference to the enclosing PKIData and is never an element's own
 *   identity. Controls are surfaced as an ordered list with their values raw: an
 *   unrecognized control is data, not a fault, because the rule that a server
 *   fails an unrecognized control binds the server, not the client reading a
 *   response. The status controls (`CMCStatusInfo` v1 and `CMCStatusInfoV2`) are
 *   collected in wire order. A response may carry several verdicts, and the
 *   ABSENCE of one means success.
 *
 *   The `reqSequence` byte range is surfaced exactly as it appeared on the wire,
 *   tag and length included, because the Identity Proof V2 witness is computed
 *   over those bytes and a re-serialization would silently differ.
 *
 * @spec RFC 5272, RFC 5273, RFC 5274, RFC 6402
 * @card
 *   Decode RFC 5272 CMC Full PKI Requests and Responses inside CMS: controls
 *   with raw values, tagged requests (PKCS#10 / CRMF / other), ordered status
 *   verdicts with the RFC 6402 two-module OtherStatusInfo ambiguity resolved,
 *   whole-message body-part identity, raw reqSequence bytes, fail-closed.
 */

var asn1 = require("./asn1-der");
var schema = require("./schema-engine");
var pkix = require("./schema-pkix");
var oid = require("./oid");
var cms = require("./schema-cms");
var csr = require("./schema-csr");
var crmf = require("./schema-crmf");
var guard = require("./guard-all");
/** @internal The append this module's lists are built with: `push` stores at the index and a store
 *  consults a setter inherited there, which takes the element being appended. */
var _push = guard.list.append;
var frameworkError = require("./framework-error");

var CmcError = frameworkError.CmcError;

var NS = pkix.makeNS("cmc", CmcError, oid);
var TAGS = asn1.TAGS;

function E(code, message, cause) { return new CmcError(code, message, cause); }
function O(name) { return oid.byName(name); }

var OID_PKI_DATA = O("id-cct-PKIData");
var OID_PKI_RESPONSE = O("id-cct-PKIResponse");
var OID_ENCRYPTED_POP = O("id-cmc-encryptedPOP");
var OID_DECRYPTED_POP = O("id-cmc-decryptedPOP");
var OID_STATUS_INFO = O("id-cmc-statusInfo");
var OID_STATUS_INFO_V2 = O("id-cmc-statusInfoV2");
var OID_RESPONSE_BODY = O("id-cmc-responseBody");
var OID_RA_IDENTITY_WITNESS = O("id-cmc-raIdentityWitness");

var BODY_PART_MAX = 4294967295n;

var STATUS_BY_VALUE = Object.assign(Object.create(null), {
  0: "success", 2: "failed", 3: "pending", 4: "noSupport",
  5: "confirmRequired", 6: "popRequired", 7: "partial",
});

var FAIL_INFO_BY_VALUE = Object.assign(Object.create(null), {
  0: "badAlg", 1: "badMessageCheck", 2: "badRequest", 3: "badTime", 4: "badCertId",
  5: "unsupportedExt", 6: "mustArchiveKeys", 7: "badIdentity", 8: "popRequired",
  9: "popFailed", 10: "noKeyReuse", 11: "internalCAError", 12: "tryLater",
  13: "authDataFail",
});

var CMC_CARRIERS = Object.assign(Object.create(null), { signedData: 1, authData: 1 });

var CONTROL_PLACEMENT = Object.create(null);
CONTROL_PLACEMENT[OID_RESPONSE_BODY] = "pkiResponse";
CONTROL_PLACEMENT[OID_RA_IDENTITY_WITNESS] = "pkiData";
/** @internal The two halves of the challenge-response exchange travel in opposite directions: the
 * authority sends the challenge in its response, and the client answers in its next request (RFC 5272
 * sec. 6.7). A message carrying the other one is not the message that section describes. */
CONTROL_PLACEMENT[OID_ENCRYPTED_POP] = "pkiResponse";
CONTROL_PLACEMENT[OID_DECRYPTED_POP] = "pkiData";


function readBodyPartId(node, label) {
  var v = asn1.read.integer(node);
  return guard.range.int(v, 0n, BODY_PART_MAX, E, "cmc/bad-body-part-id", label || "a BodyPartID");
}

function readBodyPartIdentity(node) {
  var id = readBodyPartId(node, "a body part identity");
  if (id === 0) {
    throw E("cmc/reserved-body-part-id",
      "bodyPartID 0 is reserved as the reference to the current PKIData and cannot identify a body part (RFC 5272 sec. 3.2.2)");
  }
  return id;
}


var TAGGED_ATTRIBUTE = schema.seq([
  schema.field("bodyPartID", schema.decode(readBodyPartIdentity)),
  schema.field("attrType", schema.oidLeaf()),
  schema.field("attrValues", schema.setOf(schema.any(),
    { code: "cmc/bad-control", what: "TaggedAttribute attrValues", build: rawList })),
], {
  assert: "sequence", arity: { exact: 3 }, code: "cmc/bad-control", what: "a TaggedAttribute",
  build: function (m) {
    var attrType = m.fields.attrType.value;
    return {
      bodyPartID: m.fields.bodyPartID.value,
      attrType: attrType,
      attrName: oid.name(attrType) || null,
      values: m.fields.attrValues.value.result,
    };
  },
});

function assertControlPlacement(control, where) {
  var placement = CONTROL_PLACEMENT[control.attrType];
  if (placement && placement !== where) {
    throw E("cmc/control-misplaced",
      "the control " + (control.attrName || control.attrType) + " may appear only in the control sequence of a " +
      placement + " (RFC 6402 sec. 2.5 / 2.6)");
  }
}


function parseBodyPartReference(node) {
  if (node.tagClass === "universal" && node.tagNumber === TAGS.INTEGER) {
    return { bodyPartID: readBodyPartId(node), bodyPartPath: null };
  }
  if (node.tagClass === "universal" && node.tagNumber === TAGS.SEQUENCE && node.constructed) {
    if (node.children.length < 1) {
      throw E("cmc/bad-body-part-path", "a BodyPartPath is SEQUENCE SIZE(1..MAX) and cannot be empty (RFC 5272 sec. 3.2.2)");
    }
    return { bodyPartID: null, bodyPartPath: node.children.map(function (c) { return readBodyPartId(c); }) };
  }
  throw E("cmc/bad-status-info", "a BodyPartReference must be a BodyPartID INTEGER or a BodyPartPath SEQUENCE");
}


function parseOtherStatusInfo(node, version) {
  var extendedAllowed = version !== 1;
  if (node.tagClass === "universal" && node.tagNumber === TAGS.INTEGER) {
    var v = asn1.read.integer(node);
    var n = guard.range.int(v, 0n, 0xFFFFFFFFn, E, "cmc/bad-status-info", "a CMCFailInfo");
    return { failInfo: n, failInfoName: FAIL_INFO_BY_VALUE[n] || null, pendInfo: null, extendedFailInfo: null };
  }
  if (node.tagClass === "context" && node.tagNumber === 1) {
    if (!extendedAllowed) {
      throw E("cmc/bad-status-info",
        "a v1 CMCStatusInfo otherInfo is failInfo or pendInfo only; the [1] extendedFailInfo arm is CMCStatusInfoV2's (RFC 5272 sec. 6.1.1)");
    }
    return { failInfo: null, failInfoName: null, pendInfo: null, extendedFailInfo: readExtendedFailInfo(node.children, "[1] extendedFailInfo") };
  }
  if (node.tagClass === "universal" && node.tagNumber === TAGS.SEQUENCE && node.constructed) {
    var first = node.children[0];
    if (!first) throw E("cmc/ambiguous-status-info", "an empty OtherStatusInfo SEQUENCE matches neither pendInfo nor extendedFailInfo");
    if (first.tagClass === "universal" && first.tagNumber === TAGS.OCTET_STRING) {
      if (node.children.length !== 2) throw E("cmc/bad-status-info", "PendInfo must be { pendToken, pendTime }");
      var timeNode = node.children[1];
      if (timeNode.tagClass !== "universal" || timeNode.tagNumber !== TAGS.GENERALIZED_TIME) {
        throw E("cmc/bad-status-info", "PendInfo pendTime must be a GeneralizedTime (RFC 5272 sec. 6.1.1)");
      }
      return {
        failInfo: null, failInfoName: null, extendedFailInfo: null,
        pendInfo: { pendToken: asn1.read.octetString(first), pendTime: asn1.read.time(timeNode) },
      };
    }
    if (first.tagClass === "universal" && first.tagNumber === TAGS.OBJECT_IDENTIFIER) {
      if (!extendedAllowed) {
        throw E("cmc/bad-status-info",
          "a v1 CMCStatusInfo otherInfo SEQUENCE is pendInfo; this one leads with an OBJECT IDENTIFIER, which is the extendedFailInfo shape CMCStatusInfoV2 introduced (RFC 5272 sec. 6.1.1)");
      }
      return { failInfo: null, failInfoName: null, pendInfo: null, extendedFailInfo: readExtendedFailInfo(node.children, "extendedFailInfo") };
    }
    throw E("cmc/ambiguous-status-info",
      "an untagged OtherStatusInfo SEQUENCE is pendInfo or extendedFailInfo depending on its first element, and this one is neither an OCTET STRING nor an OBJECT IDENTIFIER (RFC 5272 App A vs RFC 6402 App A.1/A.2)");
  }
  throw E("cmc/bad-status-info", "OtherStatusInfo must be a CMCFailInfo INTEGER, a PendInfo SEQUENCE, or an extendedFailInfo");
}

function readExtendedFailInfo(children, what) {
  if (!children || children.length !== 2) {
    throw E("cmc/bad-status-info", what + " must be SEQUENCE { failInfoOID, failInfoValue }");
  }
  return { failInfoOID: asn1.read.oid(children[0]), failInfoValueBytes: children[1].bytes };
}

function parseStatusInfo(valueDer, version, bodyPartID, ctx) {
  var root = pkix.decodeNested(valueDer, ctx, "a CMCStatusInfo value");
  if (root.tagClass !== "universal" || root.tagNumber !== TAGS.SEQUENCE || !root.constructed) {
    throw E("cmc/bad-status-info", "a CMCStatusInfo value must be a SEQUENCE");
  }
  var kids = root.children;
  if (kids.length < 2) throw E("cmc/bad-status-info", "a CMCStatusInfo needs at least cMCStatus and bodyList");

  var statusValue = asn1.read.integer(kids[0]);
  var statusNum = guard.range.int(statusValue, 0n, 0xFFFFFFFFn, E, "cmc/bad-status", "a CMCStatus");
  var statusName = STATUS_BY_VALUE[statusNum];
  if (!statusName) {
    throw E("cmc/bad-status", "unknown CMCStatus " + statusNum + " (1 is reserved; RFC 5272 sec. 6.1.3)");
  }

  var listNode = kids[1];
  if (listNode.tagClass !== "universal" || listNode.tagNumber !== TAGS.SEQUENCE || !listNode.constructed) {
    throw E("cmc/bad-status-info", "the CMCStatusInfo bodyList must be a SEQUENCE");
  }
  if (listNode.children.length < 1) {
    throw E("cmc/bad-status-info", "the CMCStatusInfo bodyList is SEQUENCE SIZE(1..MAX) and cannot be empty (RFC 5272 sec. 6.1.1)");
  }
  var bodyList = listNode.children.map(function (c) {
    return version === 2 ? parseBodyPartReference(c) : { bodyPartID: readBodyPartId(c), bodyPartPath: null };
  });

  var statusString = null, other = null, sawOther = false;
  for (var i = 2; i < kids.length; i++) {
    var k = kids[i];
    if (k.tagClass === "universal" && k.tagNumber === TAGS.UTF8_STRING && statusString === null && !sawOther) {
      statusString = asn1.read.string(k);
      continue;
    }
    if (sawOther) {
      throw E("cmc/bad-status-info",
        "a CMCStatusInfo carries at most one OtherStatusInfo, and the OPTIONAL statusString precedes it (RFC 5272 sec. 6.1.1)");
    }
    other = parseOtherStatusInfo(k, version);
    sawOther = true;
  }

  var out = {
    version: version, bodyPartID: bodyPartID, status: statusName, statusValue: statusNum,
    bodyList: bodyList, statusString: statusString,
    failInfo: other ? other.failInfo : null,
    failInfoName: other ? other.failInfoName : null,
    pendInfo: other ? other.pendInfo : null,
    extendedFailInfo: other ? other.extendedFailInfo : null,
  };
  _assertStatusCoherent(out);
  return guard.verdict.shield(out);
}

function _assertStatusCoherent(s) {
  var isFailed = s.status === "failed";
  var isPending = s.status === "pending" || s.status === "partial";
  if ((s.failInfo !== null || s.extendedFailInfo !== null) && !isFailed) {
    throw E("cmc/status-info-mismatch",
      "a failInfo / extendedFailInfo is present only when cMCStatus is failed, got " + s.status + " (RFC 5272 sec. 6.1.1)");
  }
  if (s.pendInfo !== null && !isPending) {
    throw E("cmc/status-info-mismatch",
      "a pendInfo is present only when cMCStatus is pending or partial, got " + s.status + " (RFC 5272 sec. 6.1.1)");
  }
  if (isPending && s.pendInfo === null) {
    throw E("cmc/status-info-mismatch",
      "the pendInfo field MUST be populated for a cMCStatus of " + s.status + " (RFC 5272 sec. 6.1.2)");
  }
}


function _asUniversalSequence(node) {
  var headerLen = node.header.end - node.header.start;
  return asn1.encode(0x00, true, TAGS.SEQUENCE, node.bytes.subarray(headerLen));
}

function parseTaggedRequest(node) {
  if (node.tagClass !== "context" || !node.constructed) {
    throw E("cmc/bad-tagged-request", "a TaggedRequest must be a context-tagged constructed CHOICE arm (RFC 5272 sec. 3.2.1.2)");
  }
  if (node.tagNumber === 0) {
    if (node.children.length !== 2) {
      throw E("cmc/bad-tagged-request", "a tcr arm is [0] IMPLICIT { bodyPartID, certificationRequest }; the module is IMPLICIT TAGS, so an EXPLICIT wrapper is not this arm");
    }
    var csrNode = node.children[1];
    if (csrNode.tagClass !== "universal" || csrNode.tagNumber !== TAGS.SEQUENCE || !csrNode.constructed) {
      throw E("cmc/bad-tagged-request", "the tcr certificationRequest must be a CertificationRequest SEQUENCE");
    }
    return {
      arm: "tcr", bodyPartID: readBodyPartIdentity(node.children[0]),
      certificationRequestBytes: csrNode.bytes, certReqMsgBytes: null,
      requestMessageType: null, requestMessageValueBytes: null,
    };
  }
  if (node.tagNumber === 1) {
    var certReq = node.children[0];
    if (!certReq || certReq.tagClass !== "universal" || certReq.tagNumber !== TAGS.SEQUENCE || !certReq.constructed) {
      throw E("cmc/bad-tagged-request", "a crm arm is [1] IMPLICIT CertReqMsg, whose first element is a CertRequest SEQUENCE");
    }
    if (!certReq.children.length) {
      throw E("cmc/bad-tagged-request", "a CertRequest must lead with its certReqId INTEGER (RFC 4211 sec. 5)");
    }
    return {
      arm: "crm", bodyPartID: readBodyPartIdentity(certReq.children[0]),
      certificationRequestBytes: null,
      certReqMsgBytes: _asUniversalSequence(node),
      requestMessageType: null, requestMessageValueBytes: null,
    };
  }
  if (node.tagNumber === 2) {
    if (node.children.length !== 3) {
      throw E("cmc/bad-tagged-request", "an orm arm is [2] IMPLICIT { bodyPartID, requestMessageType, requestMessageValue }");
    }
    return {
      arm: "orm", bodyPartID: readBodyPartIdentity(node.children[0]),
      certificationRequestBytes: null, certReqMsgBytes: null,
      requestMessageType: asn1.read.oid(node.children[1]),
      requestMessageValueBytes: node.children[2].bytes,
    };
  }
  throw E("cmc/bad-tagged-request", "unknown TaggedRequest alternative [" + node.tagNumber + "] (RFC 5272 sec. 3.2.1.2)");
}


function assertUniqueBodyPartIds(ids) {
  var seen = Object.create(null);
  for (var i = 0; i < ids.length; i++) {
    if (ids[i] === null) continue;
    if (seen[ids[i]]) {
      throw E("cmc/duplicate-body-part-id",
        "bodyPartID " + ids[i] + " appears more than once; it MUST be unique within a single PKIData or PKIResponse (RFC 5272 sec. 3.2.2)");
    }
    seen[ids[i]] = true;
  }
}


function builtList(match) { return match.items.map(function (i) { return i.value.result; }); }
function decodedList(match) { return match.items.map(function (i) { return i.value; }); }
function rawList(match) { return match.items.map(function (i) { return i.node.bytes; }); }

var CONTROL_SEQUENCE = schema.seqOf(TAGGED_ATTRIBUTE,
  { code: "cmc/bad-control", what: "a control sequence", build: builtList });
var REQ_SEQUENCE = schema.seqOf(schema.decode(parseTaggedRequest),
  { code: "cmc/bad-tagged-request", what: "a reqSequence", build: decodedList });

var TAGGED_CONTENT_INFO = schema.seq([
  schema.field("bodyPartID", schema.decode(readBodyPartIdentity)),
  schema.field("contentInfo", schema.any()),
], {
  assert: "sequence", arity: { exact: 2 }, code: "cmc/bad-cms-sequence", what: "a TaggedContentInfo",
  build: function (m) {
    var ci = m.fields.contentInfo.value;
    var kids = ci.children || [];
    var lead = kids[0];
    if (!(ci.tagClass === "universal" && ci.tagNumber === TAGS.SEQUENCE && ci.constructed) || !lead) {
      throw E("cmc/bad-cms-sequence",
        "a TaggedContentInfo carries a CMS ContentInfo, which leads with its contentType OBJECT IDENTIFIER (RFC 5652 sec. 3)");
    }
    try { asn1.read.oid(lead); }
    catch (e) {
      throw E("cmc/bad-cms-sequence",
        "a TaggedContentInfo carries a CMS ContentInfo, whose contentType must be a readable OBJECT IDENTIFIER (RFC 5652 sec. 3)", e);
    }
    if (kids.length > 2) {
      throw E("cmc/bad-cms-sequence",
        "a CMS ContentInfo is { contentType, [0] EXPLICIT content OPTIONAL }; this carries " +
        kids.length + " fields (RFC 5652 sec. 3)");
    }
    if (kids.length === 2) {
      var content = kids[1];
      if (content.tagClass !== "context" || content.tagNumber !== 0 || !content.constructed) {
        throw E("cmc/bad-cms-sequence",
          "a CMS ContentInfo's second field is the [0] EXPLICIT content (RFC 5652 sec. 3)");
      }
      if (!content.children || content.children.length !== 1) {
        throw E("cmc/bad-cms-sequence",
          "a ContentInfo's [0] EXPLICIT content wraps exactly one value, got " +
          ((content.children && content.children.length) || 0) + " (X.690 sec. 8.14)");
      }
    }
    return { bodyPartID: m.fields.bodyPartID.value, contentInfoBytes: ci.bytes };
  },
});

var OTHER_MSG = schema.seq([
  schema.field("bodyPartID", schema.decode(readBodyPartIdentity)),
  schema.field("otherMsgType", schema.oidLeaf()),
  schema.field("otherMsgValue", schema.any()),
], {
  assert: "sequence", arity: { exact: 3 }, code: "cmc/bad-other-msg", what: "an OtherMsg",
  build: function (m) {
    return {
      bodyPartID: m.fields.bodyPartID.value,
      otherMsgType: m.fields.otherMsgType.value,
      otherMsgValueBytes: m.fields.otherMsgValue.value.bytes,
    };
  },
});

var PKI_DATA = schema.seq([
  schema.field("controlSequence", CONTROL_SEQUENCE),
  schema.field("reqSequence", REQ_SEQUENCE),
  schema.field("cmsSequence", schema.seqOf(TAGGED_CONTENT_INFO,
    { code: "cmc/bad-cms-sequence", what: "the PKIData cmsSequence", build: builtList })),
  schema.field("otherMsgSequence", schema.seqOf(OTHER_MSG,
    { code: "cmc/bad-other-msg", what: "the PKIData otherMsgSequence", build: builtList })),
], {
  assert: "sequence", arity: { exact: 4 }, code: "cmc/bad-pkidata",
  what: "a PKIData (SEQUENCE { controlSequence, reqSequence, cmsSequence, otherMsgSequence }, all four mandatory though each may be empty -- RFC 5272 sec. 3.2.1)",
  build: function (m) {
    return {
      kind: "pkiData",
      controls: m.fields.controlSequence.value.result,
      requests: m.fields.reqSequence.value.result,
      cmsSequence: m.fields.cmsSequence.value.result,
      otherMsgs: m.fields.otherMsgSequence.value.result,
      reqSequenceBytes: m.fields.reqSequence.node.bytes,
    };
  },
});

var PKI_RESPONSE = schema.seq([
  schema.field("controlSequence", CONTROL_SEQUENCE),
  schema.field("cmsSequence", schema.seqOf(TAGGED_CONTENT_INFO,
    { code: "cmc/bad-cms-sequence", what: "the PKIResponse cmsSequence", build: builtList })),
  schema.field("otherMsgSequence", schema.seqOf(OTHER_MSG,
    { code: "cmc/bad-other-msg", what: "the PKIResponse otherMsgSequence", build: builtList })),
], {
  assert: "sequence", arity: { exact: 3 }, code: "cmc/bad-pkiresponse",
  what: "a PKIResponse (SEQUENCE { controlSequence, cmsSequence, otherMsgSequence } -- three fields, all mandatory though each may be empty -- RFC 5272 sec. 4.2.1)",
  build: function (m) {
    return {
      kind: "pkiResponse",
      controls: m.fields.controlSequence.value.result,
      requests: [],
      cmsSequence: m.fields.cmsSequence.value.result,
      otherMsgs: m.fields.otherMsgSequence.value.result,
      reqSequenceBytes: null,
    };
  },
});

/** @internal The challenge-response proof of possession a server sends when the key being certified
 * cannot sign for itself (RFC 5272 sec. 6.7). The `cms` field is surfaced as the bytes it arrived as,
 * because it is an EnvelopedData a caller decrypts with its own key material rather than something
 * this parser opens. */
/** @internal The request a challenge quotes is one the client answers for, so it is held to the
 * definition of the arm it uses rather than to its outer tag alone: a proof computed over a request
 * that is not one could never be checked against anything. This is asked of a CHALLENGED request only.
 * A request body carries what its sender sent, and judging it is the enrollment's business, not the
 * decoder's. */
function _assertAnswerableRequest(request, ctx) {
  if (request.arm !== "tcr" && request.arm !== "crm") return;
  /** @internal A CertReqMessages of one, which is the shape the CRMF parser takes; built outside the
   * catch below so only the parse it wraps can be what fails. */
  var payload = request.arm === "tcr" ? request.certificationRequestBytes
    : asn1.build.sequence([asn1.build.raw(request.certReqMsgBytes)]);
  try {
    var caps = ctx ? ctx.caps : undefined;
    if (request.arm === "tcr") { csr.parse(payload, caps); } else { crmf.parse(payload, caps); }
  } catch (e) {
    throw E("cmc/bad-pop-challenge",
      "the request an EncryptedPOP quotes is not a " +
      (request.arm === "tcr" ? "PKCS#10 CertificationRequest" : "CRMF CertReqMsg") +
      ", so a proof over it could not be checked: " + ((e && e.message) || "malformed") +
      " (RFC 5272 sec. 6.7)", e);
  }
}

function parseEncryptedPop(node, ctx) {
  if (node.tagClass !== "universal" || node.tagNumber !== TAGS.SEQUENCE || !node.constructed ||
      node.children.length !== 5) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP is SEQUENCE { request, cms, thePOPAlgID, witnessAlgID, witness } (RFC 5272 sec. 6.7)");
  }
  var envelope = _assertEnvelopedChallenge(node.children[1], ctx);
  var request;
  try { request = parseTaggedRequest(node.children[0]); }
  catch (e) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP quotes the request it challenges as a TaggedRequest: " +
      ((e && e.message) || "malformed") + " (RFC 5272 sec. 6.7)", e);
  }
  _assertAnswerableRequest(request, ctx);
  return {
    request: request,
    /** @internal The TaggedRequest exactly as it arrived. A proof of possession is a MAC over these
     * bytes, and the challenge carries them so neither side has to re-encode the request to agree on
     * what was covered (RFC 5272 sec. 6.7). */
    requestBytes: node.children[0].bytes,
    cms: envelope.bytes,
    cmsRecipientCount: envelope.recipientCount,
    thePOPAlgID: _popAlgorithm(node.children[2], "thePOPAlgID"),
    witnessAlgID: _popAlgorithm(node.children[3], "witnessAlgID"),
    witness: _popOctetString(node.children[4], "witness"),
  };
}

/** @internal A leaf of one of the POP controls. A malformed one is a malformed challenge, so it carries
 * this control's code rather than the codec's. */
function _popOctetString(node, what) {
  try { return asn1.read.octetString(node); }
  catch (e) {
    throw E("cmc/bad-pop-challenge", "a POP " + what + " is an OCTET STRING (RFC 5272 sec. 6.7)", e);
  }
}

function parseDecryptedPop(node) {
  if (node.tagClass !== "universal" || node.tagNumber !== TAGS.SEQUENCE || !node.constructed ||
      node.children.length !== 3) {
    throw E("cmc/bad-pop-challenge",
      "a DecryptedPOP is SEQUENCE { bodyPartID, thePOPAlgID, thePOP } (RFC 5272 sec. 6.7)");
  }
  var bodyPartID;
  try { bodyPartID = readBodyPartIdentity(node.children[0]); }
  catch (e) {
    throw E("cmc/bad-pop-challenge",
      "a DecryptedPOP names the certification request it proves with a BodyPartID: " +
      ((e && e.message) || "malformed") + " (RFC 5272 sec. 6.7)", e);
  }
  return {
    bodyPartID: bodyPartID,
    thePOPAlgID: _popAlgorithm(node.children[1], "thePOPAlgID"),
    thePOP: _popOctetString(node.children[2], "thePOP"),
  };
}

/** @internal The proof value travels in an EnvelopedData (RFC 5272 sec. 6.7), and the bytes are handed
 * on unopened because opening them needs key material this parser does not hold. Unopened is not
 * unchecked: a field that is not a ContentInfo carrying an EnvelopedData cannot be a challenge, and
 * saying so here is what keeps a control that could never be answered from reading as one. */
function _assertEnvelopedChallenge(node, ctx) {
  var kids = pkix.rootSequenceChildren(node, 2, 2);
  if (!kids) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP carries the proof value in a CMS ContentInfo, which is a SEQUENCE of a content " +
      "type and its content (RFC 5272 sec. 6.7)");
  }
  var contentType;
  try { contentType = asn1.read.oid(kids[0]); }
  catch (e) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP's ContentInfo names its content type with an OBJECT IDENTIFIER (RFC 5272 sec. 6.7)", e);
  }
  if (contentType !== O("envelopedData")) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP carries the proof value in an EnvelopedData, got " +
      (oid.name(contentType) || contentType) + " (RFC 5272 sec. 6.7)");
  }
  var content = kids[1];
  if (content.tagClass !== "context" || content.tagNumber !== 0 || !content.constructed ||
      content.children.length !== 1) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP's ContentInfo carries its content in [0] EXPLICIT (RFC 5652 sec. 3)");
  }
  /** @internal Validated by the CMS EnvelopedData schema itself rather than by a shape check written
   * here, so every field is held to one definition and the count reported below is the count of
   * recipients that same definition accepted. Sec. 6.7 also allows a recipient identified by an
   * issuerAndSerialNumber whose issuer is encoded as NULL, which is not the Name that schema requires;
   * a challenge addressed only that way is refused here, and `pki.cms.decrypt` could not open it
   * either, so it is refused where the reason can be named rather than after a failed answer. */
  var enveloped;
  try { enveloped = cms.walkEnvelopedData(content.children[0], ctx); }
  catch (e) {
    throw E("cmc/bad-pop-challenge",
      "an EncryptedPOP's ContentInfo does not carry an EnvelopedData a recipient could open: " +
      ((e && e.message) || "malformed") + " (RFC 5652 sec. 6.1)", e);
  }
  var recipients = (enveloped.recipientInfos || []).length;
  if (recipients < 1) {
    throw E("cmc/bad-pop-challenge",
      "an EnvelopedData names at least one recipient in its recipientInfos SET (RFC 5652 sec. 6.1)");
  }
  return { bytes: node.bytes, recipientCount: recipients };
}

/** @internal Both fields are AlgorithmIdentifiers, and both are read the same way: the OID names the
 * algorithm and the parameters travel with it, so a caller answering a challenge copies what it was
 * sent rather than reconstructing it. */
function _popAlgorithm(node, what) {
  if (node.tagClass !== "universal" || node.tagNumber !== TAGS.SEQUENCE || !node.constructed ||
      node.children.length < 1 || node.children.length > 2) {
    throw E("cmc/bad-pop-challenge", "a POP " + what + " is an AlgorithmIdentifier (RFC 5272 sec. 6.7)");
  }
  var algOid;
  try { algOid = asn1.read.oid(node.children[0]); }
  catch (e) {
    throw E("cmc/bad-pop-challenge",
      "a POP " + what + " names its algorithm with an OBJECT IDENTIFIER (RFC 5272 sec. 6.7)", e);
  }
  /** @internal The parameters are an open type in a DER structure, held to DER as the shared
   *  AlgorithmIdentifier reader holds them. */
  if (node.children.length === 2) {
    guard.der.element(node.children[1], E, "cmc/bad-pop-challenge", "a POP " + what + " parameters value");
  }
  return {
    oid: algOid,
    name: oid.name(algOid) || null,
    parameters: node.children.length === 2 ? node.children[1].bytes : null,
    bytes: node.bytes,
  };
}

/** @internal One AttributeValue, which is what a control carrying a single structure holds. */
function _onlyValue(c, what, ctx) {
  if (c.values.length !== 1) {
    throw E("cmc/bad-pop-challenge",
      "a " + what + " control carries exactly one AttributeValue, got " + c.values.length);
  }
  return pkix.decodeNested(c.values[0], ctx, what + " control value");
}

function _decodePopChallenges(controls, ctx) {
  for (var i = 0; i < controls.length; i++) {
    var c = controls[i];
    if (c.attrType === OID_ENCRYPTED_POP) {
      c.encryptedPOP = parseEncryptedPop(_onlyValue(c, "an Encrypted POP", ctx), ctx);
    } else if (c.attrType === OID_DECRYPTED_POP) {
      c.decryptedPOP = parseDecryptedPop(_onlyValue(c, "a Decrypted POP", ctx));
    }
  }
}

function _collectStatuses(controls, ctx) {
  var out = [];
  for (var i = 0; i < controls.length; i++) {
    var c = controls[i];
    var version = c.attrType === OID_STATUS_INFO_V2 ? 2 : (c.attrType === OID_STATUS_INFO ? 1 : 0);
    if (!version) continue;
    if (c.values.length !== 1) {
      throw E("cmc/bad-status-info", "a CMC status control carries exactly one AttributeValue, got " + c.values.length);
    }
    _push(out, parseStatusInfo(c.values[0], version, c.bodyPartID, ctx));
  }
  return out;
}

function _finishBody(body, where, ctx) {
  for (var i = 0; i < body.controls.length; i++) assertControlPlacement(body.controls[i], where);
  _decodePopChallenges(body.controls, ctx);
  body.statuses = _collectStatuses(body.controls, ctx);
  body.unhandled = body.controls.filter(function (c) {
    return c.attrType !== OID_STATUS_INFO && c.attrType !== OID_STATUS_INFO_V2 && c.attrName === null;
  });
  var ids = [];
  function collect(list) { for (var j = 0; j < list.length; j++) _push(ids, list[j].bodyPartID); }
  collect(body.controls);
  collect(body.requests);
  collect(body.cmsSequence);
  collect(body.otherMsgs);
  assertUniqueBodyPartIds(ids);
  return body;
}

/**
 * @primitive  pki.schema.cmc.parsePkiData
 * @signature  pki.schema.cmc.parsePkiData(der, caps?) -> parsed
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 5272 sec. 3.2.1
 * @related    pki.schema.cmc.parse, pki.schema.cmc.parsePkiResponse
 *
 * Decode a bare `PKIData` body (the encapsulated content of a Full PKI Request),
 * without the CMS layer. All FOUR sequences are mandatory though each may be
 * empty, so a message that simply omits a trailing empty one is malformed rather
 * than shorthand. `reqSequenceBytes` is the raw `reqSequence` TLV, tag and length
 * included, because the Identity Proof V2 witness is computed over exactly those
 * bytes (RFC 5272 sec. 6.2.1).
 *
 * @example
 *   var b = pki.asn1.build;
 *   var der = b.sequence([b.sequence([]), b.sequence([]), b.sequence([]), b.sequence([])]);
 *   var d = pki.schema.cmc.parsePkiData(der);
 *   d.controls.length;   // 0 -- present and empty, which is legal
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
function parsePkiData(input, callerOpts) {
  return pkix.runParseWith(input, _BODY_PARSE_OPTS, callerOpts, function (root, ns) {
    var body = schema.walk(PKI_DATA, root, ns).result;
    body.bytes = root.bytes;
    return _finishBody(body, "pkiData", ns);
  });
}

/**
 * @primitive  pki.schema.cmc.parsePkiResponse
 * @signature  pki.schema.cmc.parsePkiResponse(der, caps?) -> parsed
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 5272 sec. 4.2.1
 * @related    pki.schema.cmc.parse, pki.schema.cmc.parsePkiData
 *
 * Decode a bare `PKIResponse` body. A PKIResponse has three sequences (there is
 * no `reqSequence`) and all three are mandatory though each may be empty. The
 * status controls are collected in wire order; a response may legitimately carry
 * several, and carrying none means success (RFC 5272 sec. 6.1.2).
 *
 * @example
 *   var b = pki.asn1.build;
 *   var der = b.sequence([b.sequence([]), b.sequence([]), b.sequence([])]);
 *   var r = pki.schema.cmc.parsePkiResponse(der);
 *   r.statuses.length;   // 0 -- no status control means success is assumed
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
function parsePkiResponse(input, callerOpts) {
  return pkix.runParseWith(input, _BODY_PARSE_OPTS, callerOpts, function (root, ns) {
    var body = schema.walk(PKI_RESPONSE, root, ns).result;
    body.bytes = root.bytes;
    return _finishBody(body, "pkiResponse", ns);
  });
}

/** @internal The door options for the two body parsers, which read a bare DER body rather than
 *  a CMS carrier, so they take no PEM label. `rawDecodeErrors` keeps the codec's own code for a
 *  malformed body, which callers already pin. */
var _CARRIER_PARSE_OPTS = pkix.parseOpts({ ErrorClass: CmcError, prefix: "cmc", what: "the CMC message" });

var _BODY_PARSE_OPTS = pkix.parseOpts({
  ns: NS, ErrorClass: CmcError, PemError: CmcError, prefix: "cmc",
  what: "the CMC body", pemLabel: null, rawDecodeErrors: true,
});

/**
 * @primitive  pki.schema.cmc.parse
 * @signature  pki.schema.cmc.parse(input, caps?) -> parsed
 * @since      0.4.16
 * @status     stable
 * @spec       RFC 5272, RFC 6402
 * @defends    cmc-status-confusion (CWE-20)
 * @related    pki.schema.cmc.parsePkiData, pki.schema.cmc.parsePkiResponse, pki.cms.verify
 *
 * Decode a CMC Full PKI Request or Full PKI Response from its CMS carrier. `input`
 * is DER, a PEM `CMS` block, or an already-parsed `pki.schema.cms` object. The CMS
 * layer is peeled, the encapsulated content type selects the body
 * (`id-cct-PKIData` -> a request, `id-cct-PKIResponse` -> a response), and any
 * other content type is refused as not-CMC, never guessed at.
 *
 * The parsed CMS is returned on `cms` so a caller can verify the signature; this
 * decoder never does: reading a message and trusting it are separate steps, and
 * RFC 5272 sec. 3.2.1.3.4 makes the signature check the caller's obligation.
 *
 * @example
 *   var b = pki.asn1.build;
 *   var body = b.sequence([b.sequence([]), b.sequence([]), b.sequence([]), b.sequence([])]);
 *   var encap = b.sequence([b.oid(pki.oid.byName("id-cct-PKIData")), b.explicit(0, b.octetString(body))]);
 *   var sd = b.sequence([b.integer(3n), b.set([]), encap, b.set([])]);
 *   var der = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, sd)]);
 *   pki.schema.cmc.parse(der).kind;   // "pkiData"
 * @opts
 *   - `maxBytes` / `maxDepth` / `maxItems` (number) -- decode caps for this parse. Each
 *     defaults to the matching `pki.C.LIMITS` figure and may only be set lower; a value
 *     above it, or an option outside this set, is refused. A parse that exceeds one is
 *     refused with the `/too-large` code of this format.
 */
function parse(input, callerOpts) {
  /** @internal Before the branch, because the already-parsed arm reaches no decode and would
   *  otherwise hold a caller to the option contract only when they passed bytes. The snapshot
   *  is what travels onward: handing the caller's own object to the CMS parser would read each
   *  cap a second time, and a value read twice need not answer the same way twice. */
  var caps = pkix.parseCaps(callerOpts, _CARRIER_PARSE_OPTS);
  var alreadyParsed = input && typeof input === "object" && !ArrayBuffer.isView(input) &&
    !guard.bytes.isByteSource(input) && input.encapContentInfo != null;
  var parsedCms;
  if (alreadyParsed) { parsedCms = input; }
  else {
    /** @internal Bytes that are not a CMS message at all are a CMC message this cannot read, and every
     * other format parser answers for its own input in its own domain. A resource refusal is the one
     * exception: it is not a statement about the bytes, so it keeps its own code. */
    try { parsedCms = cms.parse(input, caps); }
    catch (e) {
      if (e && typeof e.code === "string" && e.code.indexOf("/too-large") !== -1) {
        throw E("cmc/too-large", "the CMC message exceeds the decode budget for this parse: " + (e.message || ""), e);
      }
      throw E("cmc/bad-der",
        "a CMC message is carried in a CMS SignedData or AuthenticatedData, and these bytes are not " +
        "one: " + ((e && e.message) || "malformed") + " (RFC 5272 sec. 3.2 / 4.2)", e);
    }
  }
  if (CMC_CARRIERS[parsedCms.contentTypeName] !== 1) {
    throw E("cmc/not-cmc",
      "a Full PKI Request / Response is carried in a CMS SignedData or AuthenticatedData, got " +
      (parsedCms.contentTypeName || "an unnamed content type") + " (RFC 5272 sec. 3.2 / 4.2)");
  }
  var encap = parsedCms.encapContentInfo;
  if (!encap) throw E("cmc/not-cmc", "a CMC message is carried in a CMS SignedData or AuthenticatedData");
  var eContentType = encap.eContentType;
  if (eContentType !== OID_PKI_DATA && eContentType !== OID_PKI_RESPONSE) {
    throw E("cmc/not-cmc",
      "the encapsulated content type is " + (oid.name(eContentType) || eContentType) +
      ", not id-cct-PKIData or id-cct-PKIResponse (RFC 5272 sec. 3.2 / 4.2)");
  }
  if (encap.eContent == null) {
    throw E("cmc/no-content",
      "a Full PKI Request / Response carries its body as the encapsulated content; this SignedData is detached (RFC 5272 sec. 3.2)");
  }
  var body = eContentType === OID_PKI_DATA
    ? parsePkiData(encap.eContent, caps)
    : parsePkiResponse(encap.eContent, caps);
  body.cms = parsedCms;
  body.eContentType = eContentType;
  return body;
}

module.exports = Object.freeze({
  parseEncryptedPop: parseEncryptedPop,
  parseTaggedRequest: parseTaggedRequest,
  parse: parse,
  parsePkiData: parsePkiData,
  parsePkiResponse: parsePkiResponse,
  STATUS_BY_VALUE: STATUS_BY_VALUE,
  FAIL_INFO_BY_VALUE: FAIL_INFO_BY_VALUE,
});
