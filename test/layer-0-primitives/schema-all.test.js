// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — pki.schema (the family orchestrator). Detect-and-route dispatch +
 * the stable schema/* error codes. SchemaError is (code, message), so a caller
 * reading err.code must see the schema/* code, not the human message.
 */

var helpers = require("../helpers");
var pki = helpers.pki;
var check = helpers.check;
var b = pki.asn1.build;
var fs = require("fs");
var path = require("path");

function code(fn) { try { fn(); return "NO-THROW"; } catch (e) { return (e && e.code) || ("RAW:" + (e && e.constructor && e.constructor.name)); } }

// The matches() detectors are internal dispatch infrastructure (off the curated
// surface) — reached via the modules directly, keyed by registry name.
var DETECTORS = {
  "cms":           require("../../lib/schema-cms").matches,
  "tsp":           require("../../lib/schema-tsp").matches,
  "crmf":          require("../../lib/schema-crmf").matches,
  "cmp":           require("../../lib/schema-cmp").matches,
  "csrattrs":      require("../../lib/schema-csrattrs").matches,
  "trustanchor":   require("../../lib/schema-trustanchor").matches,
  "ocsp-request":  require("../../lib/schema-ocsp").matchesRequest,
  "ocsp-response": require("../../lib/schema-ocsp").matchesResponse,
  "pkcs12":        require("../../lib/schema-pkcs12").matches,
  "pkcs8":         require("../../lib/schema-pkcs8").matches,
  "csr":           require("../../lib/schema-csr").matches,
  "attrcert":      require("../../lib/schema-attrcert").matches,
  "attrcert-v1":   require("../../lib/schema-attrcert").matchesV1,
  "crl":           require("../../lib/schema-crl").matches,
  "x509":          require("../../lib/schema-x509").matches,
};

function crlDer() {
  var tbs = b.sequence([
    b.sequence([b.oid("1.2.840.10045.4.3.2")]),
    b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("CA")])])]),
    b.utcTime(new Date("2026-01-01T00:00:00Z")),
  ]);
  return b.sequence([tbs, b.sequence([b.oid("1.2.840.10045.4.3.2")]), b.bitString(Buffer.from([0x00]), 0)]);
}

function run() {
  check("all() lists the registered formats in detection order", JSON.stringify(pki.schema.all()) === JSON.stringify(["cms", "tsp", "crmf", "cmp", "csrattrs", "trustanchor", "ocsp-request", "ocsp-response", "pkcs12", "pkcs8", "csr", "attrcert", "attrcert-v1", "crl", "x509"]));

  // A CertReqMessages (RFC 4211) routes to crmf, not to the ocsp-request it sits ahead of.
  var crmfSubject = b.contextConstructed(5, b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("req")])]));
  var crmfDer = b.sequence([b.sequence([b.sequence([b.integer(0n), b.sequence([crmfSubject])])])]);
  check("parse routes a CertReqMessages to crmf", Array.isArray(pki.schema.parse(crmfDer).messages));

  var certPem = fs.readFileSync(path.join(__dirname, "..", "fixtures", "pkijs-selfsigned-ec.pem"), "utf8");
  var cert = pki.schema.parse(certPem);
  check("parse routes a certificate to x509", cert.version === 3 && cert.validity && cert.validity.notBefore instanceof Date);

  var crl = pki.schema.parse(crlDer());
  check("parse routes a CRL to crl", crl.thisUpdate instanceof Date && Array.isArray(crl.revokedCertificates));

  // A .pem file read with fs.readFileSync arrives as a Buffer of ASCII armor,
  // not DER — parse must unwrap it, then route.
  check("parse unwraps + routes a PEM Buffer (readFileSync path)", pki.schema.parse(Buffer.from(certPem, "utf8")).version === 3);
  // A raw DER Buffer still routes directly.
  check("parse routes a raw DER Buffer", pki.schema.parse(pki.schema.x509.pemDecode(certPem, "CERTIFICATE")).version === 3);

  // Stable schema/* codes: err.code must be the code, not the message
  // (SchemaError is (code, message); the base PkiError is (message, code)).
  check("unknown format → err.code schema/unknown-format", code(function () { pki.schema.parse(b.integer(5n)); }) === "schema/unknown-format");
  check("bad input → err.code schema/bad-input", code(function () { pki.schema.parse(42); }) === "schema/bad-input");
  check("undecodable DER → err.code schema/bad-der", code(function () { pki.schema.parse(Buffer.from([0x30, 0x80])); }) === "schema/bad-der");
  /* A child nothing refuses is a child a detector may count. Each format's `matches` reads the shape
     of the root's children to decide where the bytes go, so a universal tag X.680 Table 1 reserves
     and assigns to no type -- 15, or anything from 37 up -- would be a child that could steer that
     choice while meaning nothing. The codec refuses the element, so neither the orchestrator nor the
     detector it dispatches on ever sees one. */
  var reservedChild = Buffer.from("30040f00" + "0500", "hex");
  check("a child carrying a reserved universal tag is refused before any detector reads it",
    code(function () { pki.schema.parse(reservedChild); }) === "schema/bad-der" &&
    code(function () { pki.schema.detectFormat(reservedChild); }) === "schema/bad-der");
  var addendaChild = Buffer.from("30051f2500" + "0500", "hex");
  check("and so is one carrying a tag from the addenda range",
    code(function () { pki.schema.parse(addendaChild); }) === "schema/bad-der");

  // A CertificationRequestInfo missing the mandatory [0] attributes element (only
  // 3 children) is neither a certificate (no Validity) nor a well-formed CSR (no
  // attributes) — it must NOT be misrouted; it is an unknown format.
  var incompleteCri = b.sequence([
    b.sequence([b.integer(0n), b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("req")])])]), b.sequence([b.sequence([b.oid("1.2.840.10045.2.1")]), b.bitString(Buffer.from([1, 2, 3]), 0)])]),
    b.sequence([b.oid("1.2.840.10045.4.3.2")]),
    b.bitString(Buffer.from([0x00]), 0),
  ]);
  check("an incomplete CRI (no [0] attributes) is unknown-format (not misrouted)", code(function () { pki.schema.parse(incompleteCri); }) === "schema/unknown-format");

  // A complete PKCS#10 CSR (a 4-child CRI ending in the IMPLICIT [0] attributes)
  // routes to csr — never misclassified as a certificate or CRL.
  var completeCsr = b.sequence([
    b.sequence([
      b.integer(0n),
      b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8("req.example")])])]),
      b.sequence([b.sequence([b.oid("1.2.840.10045.2.1"), b.oid("1.2.840.10045.3.1.7")]), b.bitString(Buffer.from([0x04, 1, 2, 3]), 0)]),
      b.contextConstructed(0, Buffer.alloc(0)),
    ]),
    b.sequence([b.oid("1.2.840.10045.4.3.2")]),
    b.bitString(Buffer.from([0x00]), 0),
  ]);
  var routedCsr = pki.schema.parse(completeCsr);
  check("parse routes a complete CSR to csr", routedCsr.version === 1 && routedCsr.subject.dn === "CN=req.example" && Array.isArray(routedCsr.attributes));

  // ---- dispatch first-match matrix -----------------------------------
  // Detection is a first-match loop over FORMATS, so the routing invariant is:
  // for every format's canonical fixture, the FIRST detector (in registry
  // order) returning true is the owning format. This pins both mutual
  // exclusivity where it must hold AND the deliberate refinement orderings
  // (tsp shadows ocsp-request by design). Generated over pki.schema.all(), so
  // a newly registered format fails here until it adds its fixture row —
  // exclusivity coverage is structural, not per-format authoring discipline.
  function algIdOf(o) { return b.sequence([b.oid(o)]); }
  function nameOf(cn) { return b.sequence([b.set([b.sequence([b.oid("2.5.4.3"), b.utf8(cn)])])]); }
  function gtime(iso) { return b.generalizedTime(new Date(iso)); }
  var DIG = "2.16.840.1.101.3.4.2.1";
  var SIG = "1.2.840.10045.4.3.2";
  var DATA = "1.2.840.113549.1.7.1";
  var cmsFixture = b.sequence([b.oid("1.2.840.113549.1.7.2"),
    b.explicit(0, b.sequence([b.integer(1n), b.set([algIdOf(DIG)]), b.sequence([b.oid(DATA)]), b.set([])]))]);
  var tspFixture = b.sequence([b.sequence([b.integer(0n)])]);
  var ocspRequestFixture = b.sequence([b.sequence([b.sequence([b.sequence([
    b.sequence([algIdOf(DIG), b.octetString(Buffer.from([1])), b.octetString(Buffer.from([2])), b.integer(5n)])])])])]);
  var ocspResponseFixture = b.sequence([b.enumerated(0)]);
  var certBagValue = b.sequence([b.oid("1.2.840.113549.1.9.22.1"), b.explicit(0, b.octetString(Buffer.from([0x30, 0x00])))]);
  var p12SafeBag = b.sequence([b.oid("1.2.840.113549.1.12.10.1.3"), b.explicit(0, certBagValue)]);
  var p12AuthSafe = b.sequence([b.sequence([b.oid(DATA), b.explicit(0, b.octetString(b.sequence([p12SafeBag])))])]);
  var p12MacData = b.sequence([b.sequence([algIdOf(DIG), b.octetString(Buffer.alloc(32, 2))]), b.octetString(Buffer.alloc(8, 3)), b.integer(2048n)]);
  var pkcs12Fixture = b.sequence([b.integer(3n), b.sequence([b.oid(DATA), b.explicit(0, b.octetString(p12AuthSafe))]), p12MacData]);
  var pkcs8Fixture = b.sequence([b.integer(0n), algIdOf("1.2.840.10045.2.1"), b.octetString(Buffer.from([1, 2, 3]))]);
  var acinfoV2 = b.sequence([b.integer(1n),
    b.sequence([b.contextConstructed(1, Buffer.concat([b.explicit(4, nameOf("H"))]))]),
    b.contextConstructed(0, Buffer.concat([b.sequence([b.explicit(4, nameOf("I"))])])),
    algIdOf(SIG), b.integer(7n),
    b.sequence([gtime("2026-01-01T00:00:00Z"), gtime("2027-01-01T00:00:00Z")]),
    b.sequence([b.sequence([b.oid("2.5.4.72"), b.set([b.utf8("a")])])])]);
  var attrcertFixture = b.sequence([acinfoV2, algIdOf(SIG), b.bitString(Buffer.from([0x00]), 0)]);
  // AttributeCertificateV1 subject is a CHOICE: baseCertificateID [0] IssuerSerial
  // or subjectName [1] GeneralNames. The matrix row uses the [0] arm because it is
  // the one registry overlap whose ordering is load-bearing: a [0]-subject v1 AC
  // ALSO satisfies x509.matches (the [0] child reads as the certificate's EXPLICIT
  // version marker, putting the 2-GeneralizedTime validity at the Validity probe
  // offset), so this row fails if attrcert-v1 is ever reordered below x509.
  function acV1Fixture(subject) {
    var acinfo = b.sequence([
      subject,
      b.sequence([b.explicit(4, nameOf("I"))]),
      algIdOf(SIG), b.integer(7n),
      b.sequence([gtime("2026-01-01T00:00:00Z"), gtime("2027-01-01T00:00:00Z")]),
      b.sequence([b.sequence([b.oid("2.5.4.72"), b.set([b.utf8("a")])])])]);
    return b.sequence([acinfo, algIdOf(SIG), b.bitString(Buffer.from([0x00]), 0)]);
  }
  var attrcertV1Fixture = acV1Fixture(b.contextConstructed(0,
    Buffer.concat([b.sequence([b.explicit(4, nameOf("H"))]), b.integer(1n)])));
  // A minimal error PKIMessage (RFC 9810): header {pvno, NULL-DN sender,
  // recipient}, body error[23]. Its first child is a bare INTEGER, so it never
  // matches ocsp-request; cmp registers ahead of ocsp-request for the ir[0]
  // overlap the matrix pins.
  var cmpFixture = b.sequence([
    b.sequence([b.integer(2n), b.contextConstructed(4, b.sequence([])), b.contextConstructed(4, nameOf("CA"))]),
    b.explicit(23, b.sequence([b.sequence([b.integer(2n)])])),
  ]);
  // CsrAttrs ::= SEQUENCE OF AttrOrOID -- one Attribute (rsaEncryption {2048}).
  var csrattrsFixture = b.sequence([b.sequence([b.oid("1.2.840.113549.1.1.1"), b.set([b.integer(2048n)])])]);
  // TrustAnchorList ::= SEQUENCE SIZE (1..MAX) OF TrustAnchorChoice -- one [2] EXPLICIT
  // TrustAnchorInfo { pubKey, keyId }. The context tag is what tells the list from a bare
  // certificate chain, which is a SEQUENCE of untagged Certificates and belongs to x509.
  var trustanchorFixture = b.sequence([b.explicit(2, b.sequence([
    b.sequence([b.sequence([b.oid("1.3.101.112")]), b.bitString(Buffer.alloc(32), 0)]),
    b.octetString(Buffer.alloc(20, 7)),
  ]))]);
  var MATRIX_FIXTURES = {
    "cms":           cmsFixture,
    "tsp":           tspFixture,
    "crmf":          crmfDer,
    "cmp":           cmpFixture,
    "csrattrs":      csrattrsFixture,
    "trustanchor":   trustanchorFixture,
    "ocsp-request":  ocspRequestFixture,
    "ocsp-response": ocspResponseFixture,
    "pkcs12":        pkcs12Fixture,
    "pkcs8":         pkcs8Fixture,
    "csr":           completeCsr,
    "attrcert":      attrcertFixture,
    "attrcert-v1":   attrcertV1Fixture,
    "crl":           crlDer(),
    "x509":          pki.schema.x509.pemDecode(certPem, "CERTIFICATE"),
  };
  var order = pki.schema.all();
  order.forEach(function (name) {
    check("dispatch matrix: registry member " + name + " has a fixture and a detector",
          Boolean(MATRIX_FIXTURES[name]) && typeof DETECTORS[name] === "function");
  });
  order.forEach(function (name) {
    var root = pki.asn1.decode(MATRIX_FIXTURES[name]);
    var first = null;
    for (var i = 0; i < order.length; i++) {
      if (DETECTORS[order[i]](root)) { first = order[i]; break; }
    }
    check("dispatch matrix: the " + name + " fixture first-matches " + name, first === name);
  });

  // The cms pem surface round-trips its own armor: pemEncode emits RFC 7468
  // armor that pemDecode returns to byte-identical DER, and the armored text
  // routes through the orchestrator like any PEM input.
  var cmsPem = pki.schema.cms.pemEncode(cmsFixture, "CMS");
  check("cms pemEncode/pemDecode round-trips to identical DER",
        pki.schema.cms.pemDecode(cmsPem, "CMS").equals(cmsFixture));
  check("parse unwraps + routes the cms PEM armor",
        pki.schema.parse(Buffer.from(cmsPem, "utf8")).contentType === pki.schema.parse(cmsFixture).contentType);

  // The one deliberate detector overlap in the registry: BOTH attrcert-v1 and
  // x509 accept a [0]-subject v1 AC, and first-match order must resolve it to
  // the attrcert-v1 legacy defer, never to the x509 parser. Both subject CHOICE
  // arms route to the same stable code through the shipped orchestrator.
  var v1Root = pki.asn1.decode(attrcertV1Fixture);
  check("a [0]-subject v1 AC satisfies BOTH the attrcert-v1 and x509 detectors",
        DETECTORS["attrcert-v1"](v1Root) === true && DETECTORS["x509"](v1Root) === true);
  check("parse defers a [0]-subject v1 AC as legacy (never routed to x509)",
        code(function () { pki.schema.parse(attrcertV1Fixture); }) === "attrcert/legacy-v1-not-supported");
  check("parse defers a [1]-subject v1 AC as legacy",
        code(function () { pki.schema.parse(acV1Fixture(b.contextConstructed(1, Buffer.concat([b.explicit(4, nameOf("H"))])))); }) === "attrcert/legacy-v1-not-supported");

  // RFC 5940: a CMS message CARRYING an OCSP response in its crls field is still a CMS message, and
  // the embedded response is still independently routable. The two detectors do not collide: the
  // outer ContentInfo leads with a content-type OID, the response leads with an ENUMERATED.
  var riResp = b.sequence([b.enumerated(0n)]);
  var riEntry = b.contextConstructed(1, b.sequence([b.oid("1.3.6.1.5.5.7.16.2"), riResp]));
  var riCms = b.sequence([b.oid("1.2.840.113549.1.7.2"), b.explicit(0, b.sequence([
    b.integer(5n), b.set([]), b.sequence([b.oid("1.2.840.113549.1.7.1")]),
    b.contextConstructed(1, riEntry), b.set([])]))]);
  check("L1 PIN a message carrying an other-revocation entry detects as cms",
    pki.schema.detectFormat(riCms) === "cms");
  check("L2 PIN the embedded response bytes detect as ocsp-response on their own",
    pki.schema.detectFormat(riResp) === "ocsp-response");
  check("L3 PIN the format registry is unchanged by the feature",
    pki.schema.all().length === 15 && pki.schema.all().indexOf("ocsp-response") !== -1);
  return testOpenValuesStrictDerEveryFormat();
}

// Every SEQUENCE { OBJECT IDENTIFIER, value } in a format's own structure is an AlgorithmIdentifier,
// an AttributeTypeAndValue or an Attribute whose value is an open type. Wherever a parser accepts a
// DER value of some universal type at such a position, it must refuse a non-DER value of the same
// type there, since every one of these structures is DER throughout. The positions are found by
// shape over each fixture rather than listed, so a format module that reads an open type without
// the strict check is reached without being named here.
async function testOpenValuesStrictDerEveryFormat() {
  var surgery = require("../helpers/der-surgery");
  var SHAPES = [
    ["BOOLEAN", "0101ff", "010101"],
    ["INTEGER", "020101", "02020001"],
    ["OBJECT IDENTIFIER", "06012a", "060181"],
    ["SET", "3106020101020102", "3106020102020101"],
  ];
  function pairPositions(der) {
    var out = [], i = 0;
    surgery.patch(der, function (n) {
      var k = n.children;
      if (n.constructed && n.tagClass === "universal" && n.tagNumber === pki.asn1.TAGS.SEQUENCE && k.length === 2 &&
          k[0].tagClass === "universal" && k[0].tagNumber === pki.asn1.TAGS.OBJECT_IDENTIFIER) out.push(i);
      i++;
      return undefined;
    });
    return out;
  }
  function withValueAt(der, idx, tlv) {
    var i = 0;
    return surgery.patch(der, function (n) {
      var me = i++;
      return me === idx ? b.sequence([Buffer.from(n.children[0].bytes), tlv]) : undefined;
    });
  }
  var pair = await pki.key.generate({ name: "ECDSA", namedCurve: "P-256" });
  var spki = await pki.key.export(pair.publicKey);
  var csr = Buffer.from(await pki.csr.sign({ subject: "example.org", subjectPublicKey: spki }, { key: pair.privateKey }));
  var p8 = Buffer.from(await pki.key.export(pair.privateKey));
  var certPem = fs.readFileSync(path.join(__dirname, "..", "fixtures", "pkijs-selfsigned-ec.pem"), "utf8");
  var FIXTURES = [
    ["x509", pki.schema.x509.parse, pki.schema.x509.pemDecode(certPem, "CERTIFICATE")],
    ["crl", pki.schema.crl.parse, crlDer()],
    ["csr", pki.schema.csr.parse, csr],
    ["pkcs8", pki.schema.pkcs8.parse, p8],
    ["cms", pki.schema.cms.parse, fs.readFileSync(path.join(__dirname, "..", "fixtures", "cms", "rsa-nocerts.p7s"))],
  ];
  FIXTURES.forEach(function (f) {
    var name = f[0], parse = f[1], der = f[2];
    check("CONTROL: the " + name + " fixture parses", code(function () { parse(der); }) === "NO-THROW");
    var reached = 0;
    pairPositions(der).forEach(function (idx) {
      SHAPES.forEach(function (s) {
        if (code(function () { parse(withValueAt(der, idx, Buffer.from(s[1], "hex"))); }) !== "NO-THROW") return;
        reached++;
        var got = code(function () { parse(withValueAt(der, idx, Buffer.from(s[2], "hex"))); });
        check(name + ": a non-DER " + s[0] + " at the open value of node " + idx + " is refused (got " + got + ")",
          got !== "NO-THROW" && got.indexOf("RAW:") !== 0);
      });
    });
    check(name + ": the sweep reached at least one open value", reached > 0);
  });
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
