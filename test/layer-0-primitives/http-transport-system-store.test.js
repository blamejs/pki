// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 -- what `tls.useSystemStore` trusts, and the Host header a default-port request sends.
 *
 * The transport binds `tls.getCACertificates`, `tls.connect` and `net.connect` when it loads, so a
 * wrapper installed afterwards is never consulted. Each vector therefore runs in a child process
 * that installs its wrappers BEFORE requiring the toolkit: one records the `ca` list every TLS
 * connection is opened with, one decides what the platform store answers, and one routes a
 * connection made to port 80 or 443 to a loopback server, so a URL that names no port reaches it.
 *
 * Every child runs with NODE_EXTRA_CA_CERTS naming the test root. Node adds that file to its
 * default store, which is the store a connection uses when it is given no `ca` at all. A vector
 * that reaches the server under it has fallen back to Node's default store.
 *
 *   SS1-SS2  useSystemStore hands TLS the platform store and nothing else
 *   SS3-SS4  an empty platform store is refused, on the origin and on an https proxy
 *   SS5-SS6  a request that states no port sends a Host header with no port
 *   SS7      the platform store reaches TLS once per certificate, without expired certificates,
 *            checked at every request rather than when the store is first read
 *   SS7d     tls.distrustedKeys reads the store branches from the same list TLS is handed
 *   SS7e     a certificate under another label OpenSSL reads is held to the same rules
 *   SS7f     an entry whose notAfter node cannot read as an instant is left out
 */

var fs = require("fs");
var os = require("os");
var path = require("path");
var childProcess = require("child_process");

if (process.argv[2] === "--child") {
  childMain(process.argv[3], JSON.parse(process.env.PKI_TEST_FIXTURE)).then(function (out) {
    process.stdout.write("RESULT " + JSON.stringify(out) + "\n");
    process.exit(0);
  }, function (e) {
    process.stdout.write("RESULT " + JSON.stringify({ crashed: String(e && e.stack || e) }) + "\n");
    process.exit(0);
  });
} else {
  module.exports = { run: run };
  if (require.main === module) {
    run().then(function () {}, function (e) { console.error(e && e.stack || e); process.exit(1); });
  }
}

function relabel(pem, label) {
  return pem.split("-----BEGIN CERTIFICATE-----").join("-----BEGIN " + label + "-----")
    .split("-----END CERTIFICATE-----").join("-----END " + label + "-----");
}

async function childMain(mode, fx) {
  var tls = require("tls");
  var net = require("net");
  var realGetCa = tls.getCACertificates;
  var realTlsConnect = tls.connect;
  var realNetConnect = net.connect;
  var recordedCa = [];
  if (mode === "throw-system") {
    tls.getCACertificates = function (type) {
      if (type === "system") throw new Error("the platform store could not be read");
      return realGetCa.call(tls, type);
    };
  }
  if (mode === "nan-not-after") {
    // The expired root answers its notAfter as an Invalid Date, read through the getter the transport
    // binds at load. The store holds the test root and that entry.
    var X509 = require("crypto").X509Certificate;
    var toDesc = Object.getOwnPropertyDescriptor(X509.prototype, "validToDate");
    var subjectGet = Object.getOwnPropertyDescriptor(X509.prototype, "subject").get;
    Object.defineProperty(X509.prototype, "validToDate", { configurable: true, enumerable: toDesc.enumerable,
      get: function () {
        if (String(subjectGet.call(this)).indexOf("Expired Root") !== -1) return new Date(NaN);
        return toDesc.get.call(this);
      } });
    tls.getCACertificates = function (type) {
      if (type === "system") return [fs.readFileSync(fx.rootPem, "latin1"), fs.readFileSync(fx.expiredPem, "latin1")];
      return realGetCa.call(tls, type);
    };
  }
  if (mode === "dup-expired" || mode === "unreadable-entry" || mode === "other-labels") {
    tls.getCACertificates = function (type) {
      if (type === "system" && mode === "unreadable-entry") return [fs.readFileSync(fx.rootPem, "latin1"), "not a certificate"];
      // OpenSSL reads a certificate under the TRUSTED CERTIFICATE and X509 CERTIFICATE labels as well:
      // the root again, and the expired root, each spelled with one of them.
      if (type === "system" && mode === "other-labels") {
        return [fs.readFileSync(fx.rootPem, "latin1"), relabel(fs.readFileSync(fx.rootPem, "latin1"), "TRUSTED CERTIFICATE"),
          relabel(fs.readFileSync(fx.expiredPem, "latin1"), "X509 CERTIFICATE"), relabel(fs.readFileSync(fx.expiredPem, "latin1"), "TRUSTED CERTIFICATE")];
      }
      if (type === "system") return [fs.readFileSync(fx.rootPem, "latin1"), fs.readFileSync(fx.rootPem, "latin1"), fs.readFileSync(fx.expiredPem, "latin1")];
      return realGetCa.call(tls, type);
    };
  }
  // The clock the toolkit reads is moved forward between two requests. The toolkit captures `Date`
  // when it loads, so the replacement is installed before the require below; OpenSSL keeps the
  // real clock, and every certificate the handshake checks is valid under both.
  var clock = { offset: 0 };
  if (mode === "expires-later" || mode === "distrust-expires") {
    var RealDate = Date;
    global.Date = class extends RealDate {
      constructor() {
        if (arguments.length === 0) super(RealDate.now() + clock.offset);
        else super(...arguments);
      }
      static now() { return RealDate.now() + clock.offset; }
    };
    tls.getCACertificates = function (type) {
      // The store holds the test root, a short-lived cross-certificate for the test root issued by
      // a second root, and that second root.
      if (type === "system" && mode === "distrust-expires") {
        return [fs.readFileSync(fx.rootPem, "latin1"), fs.readFileSync(fx.crossPem, "latin1"), fs.readFileSync(fx.otherRootPem, "latin1")];
      }
      // The third entry holds two certificates, and the second of them expires first.
      if (type === "system") {
        return [fs.readFileSync(fx.rootPem, "latin1"), fs.readFileSync(fx.shortPem, "latin1"),
          fs.readFileSync(fx.rootPem, "latin1") + fs.readFileSync(fx.shortPem, "latin1")];
      }
      return realGetCa.call(tls, type);
    };
  }
  if (mode === "empty-system" || mode === "empty-all" || mode === "proxy-empty") {
    tls.getCACertificates = function (type) {
      if (type === "system") return [];
      if (type === "bundled" && mode === "empty-all") return [];
      return realGetCa.call(tls, type);
    };
  }
  tls.connect = function (opts) {
    if (opts && typeof opts === "object") {
      recordedCa.push(opts.ca === undefined ? null : (Array.isArray(opts.ca) ? opts.ca.length : 1));
      if (mode === "host" && (opts.port === 443 || opts.port === "443") && !opts.socket) opts.port = fx.httpsPort;
    }
    return realTlsConnect.apply(this, arguments);
  };
  net.connect = function (opts) {
    if (mode === "host" && opts && typeof opts === "object" && (opts.port === 80 || opts.port === "80")) opts.port = fx.httpPort;
    return realNetConnect.apply(this, arguments);
  };

  var pki = require(fx.repo + "/index.js");
  var https = require("https");
  var http = require("http");
  var seenHosts = [];
  var srv = https.createServer({ cert: fs.readFileSync(fx.leafChainPem), key: fs.readFileSync(fx.leafKeyPem) },
    function (req, res) { seenHosts.push(req.headers.host); res.end("reached"); });
  srv.on("clientError", function () {});
  var plain = http.createServer(function (req, res) { seenHosts.push(req.headers.host); res.end("reached"); });
  await new Promise(function (r) { srv.listen(fx.httpsPort || 0, "127.0.0.1", r); });
  await new Promise(function (r) { plain.listen(fx.httpPort || 0, "127.0.0.1", r); });
  var port = srv.address().port;
  function codeOf(p) { return p.then(function (res) { return "OK " + res.status; }, function (e) { return e.code || ("RAW " + e.message); }); }
  var out = { mode: mode };
  try {
    var t = pki.transport.https({});
    if (mode === "real") {
      out.code = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: { useSystemStore: true }, timeout: 5000 }));
      // What the store holds once each certificate is counted once and the expired ones are left
      // out. An entry node cannot read is not counted, since the transport leaves it out.
      var seenFp = {}, usable = 0, nowMs = Date.now(), unreadable = [];
      realGetCa.call(tls, "system").forEach(function (p) {
        var x = null;
        try { x = new (require("crypto").X509Certificate)(p); } catch (e) { unreadable.push(String(e && e.message)); }
        if (x === null) return;
        if (seenFp[x.fingerprint256] || x.validToDate.getTime() < nowMs) return;
        seenFp[x.fingerprint256] = true;
        usable++;
      });
      out.systemLen = usable;
      out.unreadable = unreadable;
      out.recorded = recordedCa;
    } else if (mode === "dup-expired" || mode === "unreadable-entry" || mode === "other-labels" || mode === "nan-not-after") {
      out.code = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: { useSystemStore: true }, timeout: 5000 }));
      out.recorded = recordedCa;
    } else if (mode === "expires-later") {
      out.first = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: { useSystemStore: true }, timeout: 5000 }));
      clock.offset = 2 * 3600 * 1000;
      out.second = await codeOf(pki.transport.https({})({ method: "GET", url: "https://localhost:" + port + "/",
        tls: { useSystemStore: true }, timeout: 5000 }));
      out.recorded = recordedCa;
    } else if (mode === "distrust-expires") {
      var dk = { useSystemStore: true, distrustedKeys: [fx.otherRootDigest] };
      out.first = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: dk, timeout: 5000 }));
      clock.offset = 2 * 3600 * 1000;
      out.second = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: dk, timeout: 5000 }));
      out.recorded = recordedCa;
    } else if (mode === "throw-system") {
      out.code = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: { useSystemStore: true }, timeout: 5000 }));
    } else if (mode === "empty-system" || mode === "empty-all") {
      out.code = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/", tls: { useSystemStore: true }, timeout: 5000 }));
      out.connectsBeforeAnchor = recordedCa.length;
      out.peerCode = await codeOf(pki.transport.peerChain({ url: "https://localhost:" + port + "/", timeout: 5000 }, { tls: { useSystemStore: true } }));
      out.withAnchor = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/",
        tls: { useSystemStore: true, anchors: [fs.readFileSync(fx.rootPem, "latin1")] }, timeout: 5000 }));
      out.recorded = recordedCa;
    } else if (mode === "proxy-empty") {
      out.code = await codeOf(t({ method: "GET", url: "https://localhost:" + port + "/",
        tls: { anchors: [fs.readFileSync(fx.rootPem, "latin1")] },
        proxy: { url: "https://127.0.0.1:" + port, tls: { useSystemStore: true } }, timeout: 5000 }));
    } else if (mode === "host") {
      out.plain = await codeOf(t({ method: "GET", url: "http://localhost/", allowPlaintextHttp: true, timeout: 5000 }));
      out.secure = await codeOf(t({ method: "GET", url: "https://localhost/", tls: { anchors: [fs.readFileSync(fx.rootPem, "latin1")] }, timeout: 5000 }));
      out.explicit = await codeOf(t({ method: "GET", url: "http://localhost:" + plain.address().port + "/", allowPlaintextHttp: true, timeout: 5000 }));
      out.explicitPort = plain.address().port;
      out.hosts = seenHosts;
    }
  } finally {
    srv.close();
    plain.close();
  }
  return out;
}

async function run() {
  var helpers = require("../helpers");
  var pki = helpers.pki;
  var check = helpers.check;
  var signing = require("../helpers/signing");
  var tlsMod = require("tls");

  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "pki-sysstore-"));
  var root = signing.makeSigner("ec-p256");
  var leaf = signing.makeSigner("ec-p256");
  var NB = new Date("2024-01-01T00:00:00Z"), NA = new Date("2044-01-01T00:00:00Z");
  var rootDer = await pki.x509.sign({ subject: "System Store Test Root", subjectPublicKey: root.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } }, { key: root.key });
  var leafDer = await pki.x509.sign({ subject: "localhost", subjectPublicKey: leaf.spki, notBefore: NB, notAfter: NA,
    extensions: { subjectAltName: [{ dNSName: "localhost" }, { iPAddress: "127.0.0.1" }], keyUsage: ["digitalSignature"] } },
    { cert: rootDer, key: root.key });
  var rootPem = path.join(dir, "root.pem");
  var chainPem = path.join(dir, "chain.pem");
  var keyPem = path.join(dir, "key.pem");
  fs.writeFileSync(rootPem, pki.schema.x509.pemEncode(rootDer, "CERTIFICATE"));
  fs.writeFileSync(chainPem, pki.schema.x509.pemEncode(leafDer, "CERTIFICATE") + pki.schema.x509.pemEncode(rootDer, "CERTIFICATE"));
  fs.writeFileSync(keyPem, pki.schema.pkcs8.pemEncode(leaf.key, "PRIVATE KEY"));
  var old = signing.makeSigner("ec-p256");
  var expiredDer = await pki.x509.sign({ subject: "System Store Expired Root", subjectPublicKey: old.spki,
    notBefore: new Date("2010-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z"),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: old.key });
  var expiredPem = path.join(dir, "expired.pem");
  fs.writeFileSync(expiredPem, pki.schema.x509.pemEncode(expiredDer, "CERTIFICATE"));
  var brief = signing.makeSigner("ec-p256");
  var shortDer = await pki.x509.sign({ subject: "System Store Short-Lived Root", subjectPublicKey: brief.spki,
    notBefore: NB, notAfter: new Date(Math.floor(Date.now() / 1000) * 1000 + 3600 * 1000),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"] } }, { key: brief.key });
  var shortPem = path.join(dir, "short.pem");
  fs.writeFileSync(shortPem, pki.schema.x509.pemEncode(shortDer, "CERTIFICATE"));
  var other = signing.makeSigner("ec-p256");
  var otherRootDer = await pki.x509.sign({ subject: "System Store Other Root", subjectPublicKey: other.spki, notBefore: NB, notAfter: NA,
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } }, { key: other.key });
  var crossDer = await pki.x509.sign({ subject: "System Store Test Root", subjectPublicKey: root.spki,
    notBefore: NB, notAfter: new Date(Math.floor(Date.now() / 1000) * 1000 + 3600 * 1000),
    extensions: { basicConstraints: { cA: true }, keyUsage: ["keyCertSign"], subjectKeyIdentifier: true } },
    { cert: otherRootDer, key: other.key });
  var otherRootPem = path.join(dir, "other-root.pem");
  var crossPem = path.join(dir, "cross.pem");
  fs.writeFileSync(otherRootPem, pki.schema.x509.pemEncode(otherRootDer, "CERTIFICATE"));
  fs.writeFileSync(crossPem, pki.schema.x509.pemEncode(crossDer, "CERTIFICATE"));

  function child(mode, extra) {
    var fx = Object.assign({ repo: path.resolve(__dirname, "../.."), rootPem: rootPem, leafChainPem: chainPem, leafKeyPem: keyPem,
      expiredPem: expiredPem, shortPem: shortPem, otherRootPem: otherRootPem, crossPem: crossPem,
      otherRootDigest: pki.trust.spkiDigest(otherRootDer) }, extra || {});
    var env = Object.assign({}, process.env, { NODE_EXTRA_CA_CERTS: rootPem, PKI_TEST_FIXTURE: JSON.stringify(fx) });
    var r = childProcess.spawnSync(process.execPath, [__filename, "--child", mode], { env: env, encoding: "utf8", timeout: 60000 });
    var line = String(r.stdout || "").split("\n").filter(function (l) { return l.indexOf("RESULT ") === 0; })[0];
    if (!line) throw new Error("child " + mode + " produced no result: " + r.stdout + r.stderr);
    var out = JSON.parse(line.slice(7));
    if (out.crashed) throw new Error("child " + mode + " crashed: " + out.crashed);
    return out;
  }

  // ---- SS1-SS2: the platform store, and nothing else ------------------------------------------
  var real = child("real");
  check("SS1. useSystemStore does not trust a root that only Node's default store carries (" + real.code + ")",
    real.code === "transport/server-auth-failed");
  check("SS2. the CA list handed to TLS is the platform store alone, not the platform store plus Node's bundled set (" +
    JSON.stringify(real.recorded) + " vs system " + real.systemLen + ", unreadable " + JSON.stringify(real.unreadable) + ")",
    real.recorded.length === 1 && real.recorded[0] === real.systemLen);

  // ---- SS7: the platform store is handed to TLS once per certificate, without expired ones ----
  // Node returns a certificate once for each store location that holds it, and on Windows returns
  // expired certificates as well.
  if (typeof tlsMod.getCACertificates === "function") {
    var dupExpired = child("dup-expired");
    check("SS7. a store listing a root twice and an expired root hands TLS one copy of the root (" +
      JSON.stringify(dupExpired.recorded) + ", " + dupExpired.code + ")",
      dupExpired.code === "OK 200" && dupExpired.recorded.length === 1 && dupExpired.recorded[0] === 1);
    var unreadable = child("unreadable-entry");
    check("SS7b. an entry the transport cannot read a certificate from is left out, and the root is still handed to TLS (" +
      JSON.stringify(unreadable.recorded) + ", " + unreadable.code + ")",
      unreadable.code === "OK 200" && unreadable.recorded.length === 1 && unreadable.recorded[0] === 1);
    var labels = child("other-labels");
    check("SS7e. a store certificate under the TRUSTED CERTIFICATE or X509 CERTIFICATE label is deduplicated and its expiry " +
      "applied like one under CERTIFICATE (" + JSON.stringify(labels.recorded) + ", " + labels.code + ")",
      labels.code === "OK 200" && labels.recorded.length === 1 && labels.recorded[0] === 1);
    var nanNotAfter = child("nan-not-after");
    check("SS7f. a store entry whose notAfter node reads as an Invalid Date is left out, and the root is still handed to TLS (" +
      JSON.stringify(nanNotAfter.recorded) + ", " + nanNotAfter.code + ")",
      nanNotAfter.code === "OK 200" && nanNotAfter.recorded.length === 1 && nanNotAfter.recorded[0] === 1);
    var later = child("expires-later");
    check("SS7c. a store certificate whose notAfter passes after the first request is not handed to TLS on a later one (" +
      JSON.stringify(later.recorded) + ", " + later.first + ", " + later.second + ")",
      later.first === "OK 200" && later.second === "OK 200" && later.recorded.length === 2 &&
      later.recorded[0] === 3 && later.recorded[1] === 1);
    var dExp = child("distrust-expires");
    check("SS7d. with tls.distrustedKeys, a store branch through a certificate that has since expired is not followed on a later request (" +
      JSON.stringify(dExp.recorded) + ", " + dExp.first + ", " + dExp.second + ")",
      dExp.first === "transport/server-key-distrusted" && dExp.second === "OK 200" &&
      dExp.recorded.length === 2 && dExp.recorded[0] === 3 && dExp.recorded[1] === 2);
  }

  // ---- SS3-SS4: an empty platform store is a refusal, not Node's default store ----------------
  if (typeof tlsMod.getCACertificates === "function") {
    var emptySys = child("empty-system");
    check("SS3. an empty platform store is refused before a socket opens (" + emptySys.code + ")",
      emptySys.code === "transport/no-trust-anchors" && emptySys.connectsBeforeAnchor === 0);
    check("SS3b. ...on peerChain as well (" + emptySys.peerCode + ")", emptySys.peerCode === "transport/no-trust-anchors");
    check("SS3c. ...while a request that also names an anchor still connects under that anchor (" + emptySys.withAnchor + ")",
      emptySys.withAnchor === "OK 200");
    var emptyAll = child("empty-all");
    check("SS3d. with every store empty the request is refused rather than handed Node's default store (" + emptyAll.code + ")",
      emptyAll.code === "transport/no-trust-anchors");
    var throwing = child("throw-system");
    check("SS3e a platform store that cannot be read is refused like an empty one (" + throwing.code + ")",
      throwing.code === "transport/no-trust-anchors");
    var proxyEmpty = child("proxy-empty");
    check("SS4. an https proxy under useSystemStore with an empty platform store is refused (" + proxyEmpty.code + ")",
      proxyEmpty.code === "transport/no-trust-anchors");
  }

  // ---- SS5-SS6: the Host header -------------------------------------------------------------
  var free = await new Promise(function (r) {
    var s = require("net").createServer(); s.listen(0, "127.0.0.1", function () { var p = s.address().port; s.close(function () { r(p); }); });
  });
  var free2 = await new Promise(function (r) {
    var s = require("net").createServer(); s.listen(0, "127.0.0.1", function () { var p = s.address().port; s.close(function () { r(p); }); });
  });
  var host = child("host", { httpPort: free, httpsPort: free2 });
  check("SS5. an http URL with no port sends Host without :80 (" + JSON.stringify(host.hosts) + ")",
    host.plain === "OK 200" && host.hosts[0] === "localhost");
  check("SS5b. an https URL with no port sends Host without :443", host.secure === "OK 200" && host.hosts[1] === "localhost");
  check("SS6. a URL that states a port still sends it", host.explicit === "OK 200" && host.hosts[2] === "localhost:" + host.explicitPort);

  fs.rmSync(dir, { recursive: true, force: true });
  console.log("CHECKS " + helpers.getChecks());
}
