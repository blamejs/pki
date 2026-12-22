// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * test/helpers/name-control-fixtures -- pre-encoded GeneralName, Name and extension fixtures for the
 * CVE-2009-2408 write-side vectors. Each "Nul" fixture carries a control character in the one field
 * it names; each "Ok" fixture is the same shape holding plain text, so a vector can pair a refusal
 * with a control that the same structure is still written.
 *
 * Control bytes are built at runtime with String.fromCharCode, so this source stays pure ASCII.
 */

var pki = require("../../index.js");
var b = pki.asn1.build;

var NUL = String.fromCharCode(0);
var UPN = "1.3.6.1.4.1.311.20.2.3";

function O(n) { return pki.oid.byName(n); }
function nameOf(valueTlv) { return b.sequence([b.set([b.sequence([b.oid(O("commonName")), valueTlv])])]); }
function ia5Form(tag, text) { return b.contextPrimitive(tag, Buffer.from(text, "latin1")); }
function otherName(text) { return b.contextConstructed(0, Buffer.concat([b.oid(UPN), b.explicit(0, b.utf8(text))])); }
/** An otherName whose value is a SEQUENCE holding a [1] IMPLICIT-tagged string. */
function otherNameImplicit(text) {
  return b.contextConstructed(0, Buffer.concat([b.oid("1.3.6.1.4.1.99999.5.5"),
    b.explicit(0, b.sequence([b.contextPrimitive(1, Buffer.from(text, "latin1"))]))]));
}
/** An x400Address [3] IMPLICIT ORAddress whose built-in standard attributes are `builtIn` and whose
 *  extension attributes, when given, are the SET `extensions`. */
function x400(builtIn, extensions) {
  return b.contextConstructed(3, Buffer.concat(extensions ? [b.sequence(builtIn), extensions] : [b.sequence(builtIn)]));
}
/** personal-name [5] IMPLICIT SET { surname [0] IMPLICIT PrintableString }. */
function x400Surname(text) { return b.contextConstructed(5, b.contextPrimitive(0, Buffer.from(text, "latin1"))); }
/** network-address [0] IMPLICIT NumericString. */
function x400Network(text) { return b.contextPrimitive(0, Buffer.from(text, "latin1")); }
/** One ExtensionAttribute { extension-attribute-type [0] IMPLICIT INTEGER, value [1] EXPLICIT ANY }. */
function x400Extension(type, valueTlv) {
  return b.sequence([b.contextPrimitive(0, Buffer.from([type])), b.explicit(1, valueTlv)]);
}

/** One Extension DER. `nameOrOid` is a registered name or a dotted OID. */
function ext(nameOrOid, valueDer, critical) {
  var dotted = nameOrOid.indexOf(".") > 0 ? nameOrOid : O(nameOrOid);
  var kids = [b.oid(dotted)];
  if (critical) kids.push(b.boolean(true));
  kids.push(b.octetString(valueDer));
  return b.sequence(kids);
}

var gn = {
  dirNul: b.explicit(4, nameOf(b.utf8("a" + NUL + "b"))),
  dirOk: b.explicit(4, nameOf(b.utf8("ok"))),
  dnsNul: ia5Form(2, "www.bank.example" + NUL + ".evil.org"),
  dnsOk: ia5Form(2, "www.bank.example"),
  rfc822Nul: ia5Form(1, "a@bank.example" + NUL + ".evil.org"),
  uriNul: ia5Form(6, "http://crl.example" + NUL + ".evil.org/ca.crl"),
  uriOk: ia5Form(6, "http://crl.example/ca.crl"),
  otherNameNul: otherName("admin@corp.example" + NUL + ".evil.org"),
  otherNameOk: otherName("admin@corp.example"),
  ediNul: b.contextConstructed(5, b.explicit(1, b.utf8("party" + NUL))),
  ipOk: b.contextPrimitive(7, Buffer.from([192, 0, 2, 1])),
  // An otherName of an unregistered syntax whose [1] IMPLICIT primitive holds 0x01, as an IMPLICIT
  // INTEGER or OBJECT IDENTIFIER can: the syntax is not known, so the octet is not read as text.
  otherNameImplicitBinary: otherNameImplicit(String.fromCharCode(1)),
  x400SurnameNul: x400([x400Surname("Sm" + NUL + "th")]),
  x400NetworkNul: x400([x400Network("12" + NUL + "3")]),
  // A PrintableString TLV built by hand, since the builder refuses NUL in one.
  x400ExtensionNul: x400([x400Surname("Smith")], b.set([x400Extension(1, Buffer.concat([Buffer.from([0x13, 3]), Buffer.from("Jo" + NUL, "latin1")]))])),
  // common-name (type 1) and terminal-type (type 23, an INTEGER): the type octets 0x01 and 0x17 and the
  // INTEGER value 0x03 are not text.
  x400Ok: x400([x400Network("123"), x400Surname("Smith")],
    b.set([x400Extension(1, b.printable("Jo Smith")), x400Extension(23, b.integer(3n))])),
};

/** ServiceLocator ::= SEQUENCE { issuer Name, locator AuthorityInfoAccessSyntax } (RFC 6960 sec. 4.4.6). */
function serviceLocator(issuerNameDer, locatorGn) {
  return b.sequence([issuerNameDer, b.sequence([b.sequence([b.oid(O("caIssuers")), locatorGn])])]);
}
/** RoleSyntax ::= SEQUENCE { roleAuthority [0] GeneralNames OPTIONAL, roleName [1] GeneralName }. */
function roleSyntax(authorityGns, roleNameGn) {
  var parts = [];
  if (authorityGns) parts.push(b.contextConstructed(0, Buffer.concat(authorityGns)));
  parts.push(b.explicit(1, roleNameGn));
  return b.sequence(parts);
}
/** IetfAttrSyntax ::= SEQUENCE { policyAuthority [0] GeneralNames OPTIONAL, values SEQUENCE OF CHOICE }. */
function ietfAttrSyntax(authorityGns, valueTlvs) {
  var parts = [];
  if (authorityGns) parts.push(b.contextConstructed(0, Buffer.concat(authorityGns)));
  parts.push(b.sequence(valueTlvs));
  return b.sequence(parts);
}
/** SvceAuthInfo ::= SEQUENCE { service GeneralName, ident GeneralName, authInfo OCTET STRING OPTIONAL }. */
function svceAuthInfo(serviceGn, identGn) { return b.sequence([serviceGn, identGn]); }
/** One Attribute { type, SET { value } }. */
function attribute(nameOrOid, valueTlv) {
  var dotted = nameOrOid.indexOf(".") > 0 ? nameOrOid : O(nameOrOid);
  return b.sequence([b.oid(dotted), b.set([valueTlv])]);
}

/** A DistributionPoints SEQUENCE holding one point whose only field is `field`. */
function distributionPoints(field) { return b.sequence([b.sequence([field])]); }
/** distributionPoint [0] { fullName [0] { gn } }. */
function fullName(gnDer) { return b.contextConstructed(0, b.contextConstructed(0, gnDer)); }
/** distributionPoint [0] { nameRelativeToCRLIssuer [1] { commonName value } }. */
function relativeName(valueTlv) {
  return b.contextConstructed(0, b.contextConstructed(1, b.sequence([b.oid(O("commonName")), valueTlv])));
}
/** cRLIssuer [2] IMPLICIT GeneralNames. */
function crlIssuer(gns) { return b.contextConstructed(2, Buffer.concat(gns)); }
/** AccessDescription list with one entry. */
function accessDescriptions(method, gnDer) { return b.sequence([b.sequence([b.oid(method), gnDer])]); }
/** NameConstraints with one permitted subtree whose base is `gnDer`. */
function permittedSubtree(gnDer) { return b.sequence([b.contextConstructed(0, b.sequence([gnDer]))]); }
/** QCStatements with one semantics statement naming `gnDer` as a name registration authority. */
function qcSemantics(gnDer) {
  return b.sequence([b.sequence([b.oid(O("qcsPkixQCSyntaxV2")), b.sequence([b.sequence([gnDer])])])]);
}
/** QCStatements with one PDS location. */
function qcPds(url) {
  return b.sequence([b.sequence([b.oid(O("qcPDS")), b.sequence([b.sequence([b.ia5(url), b.printable("en")])])])]);
}
/** CertificatePolicies with one policy carrying one CPS pointer. */
function policyCps(url) {
  return b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.2.1"), b.sequence([b.sequence([b.oid(O("cps")), b.ia5(url)])])])]);
}
/** CertificatePolicies with one policy carrying one user notice of `text`. */
function policyNotice(text) {
  return b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.2.1"), b.sequence([b.sequence([b.oid(O("unotice")),
    b.sequence([b.utf8(text)])])])])]);
}
/** SubjectDirectoryAttributes with one attribute holding `valueTlv`. */
function directoryAttribute(valueTlv) { return b.sequence([b.sequence([b.oid("1.3.6.1.4.1.99999.9.1"), b.set([valueTlv])])]); }
/** A SEQUENCE OF Targets holding one Target. */
function targets(targetDer) { return b.sequence([b.sequence([targetDer])]); }

module.exports = {
  NUL: NUL, O: O, nameOf: nameOf, ext: ext, gn: gn,
  distributionPoints: distributionPoints, fullName: fullName, relativeName: relativeName, crlIssuer: crlIssuer,
  accessDescriptions: accessDescriptions, permittedSubtree: permittedSubtree,
  qcSemantics: qcSemantics, qcPds: qcPds, policyCps: policyCps, policyNotice: policyNotice,
  directoryAttribute: directoryAttribute, targets: targets,
  serviceLocator: serviceLocator, roleSyntax: roleSyntax, ietfAttrSyntax: ietfAttrSyntax, svceAuthInfo: svceAuthInfo,
  attribute: attribute,
};
