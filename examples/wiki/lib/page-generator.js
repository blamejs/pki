// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
// page-generator — build the source-driven documentation site entirely
// from the @module + @primitive comment blocks in the toolkit's lib/.
//
// build({ libDir, siteUrl? }) returns:
//
//   {
//     pages:        { "<path>": { title, h1, html, etag, cspScriptHashes } },
//     navGroups:    [ { group, items: [ { slug, title, path } ] } ],
//     groupForPath: function (path) -> group name | null,
//     entries:      the auto-derived site entries
//     assets:       { hrefs, files }     content-hashed CSS/JS (lib/assets)
//     searchIndex:  [ { path, title, headings, text } ]
//     symbolsJson:  the /symbols.json body
//     sitemapXml:   the /sitemap.xml body
//     robotsTxt:    the /robots.txt body
//   }
//
// The generator is pure aside from reading the source tree: it reads
// lib/ (and this example's concepts.js), never writes. server.js serves
// pages.html; test/e2e.js asserts every namespace page renders an <h1>
// and populated content. No runtime dependencies — the whole site is a
// function of the source comments.

var fs      = require("node:fs");
var path    = require("node:path");
var crypto  = require("node:crypto");
var parser  = require("./source-doc-parser");
var auto    = require("./auto-site-entries");
var ent     = require("./html-entities");
var markdown = require("./markdown");
var assets  = require("./assets");
var searchlib = require("./search");
var symbolIndex = require("./symbol-index");
var harvestErrors = require("./harvest-errors");
var site    = require("../site.config");

// The GitHub blob base for rewriting the README's repo-relative links so they
// resolve from the deployed wiki (a `.md` sibling or a bare repo path points at
// the source tree, not a wiki route).
var REPO_BLOB = "https://github.com/blamejs/pki/blob/main/";
var REPO_URL  = "https://github.com/blamejs/pki";
var NPM_URL   = "https://www.npmjs.com/package/@blamejs/pki";

// Rewrite one README link/image target for the wiki context: the logo asset is
// served locally; an in-page `#anchor` and any absolute URL pass through; a
// repo-relative path (ROADMAP.md, assets/..., LICENSE) points at the GitHub
// source tree.
function _readmeLink(href) {
  if (!href) return href;
  if (href.indexOf("assets/pkijs-logo.png") !== -1) return "/pkijs-logo.png";
  if (href.charAt(0) === "#") return href;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(href) || href.indexOf("mailto:") === 0) return href;
  return REPO_BLOB + href.replace(/^\.?\//, "");
}

var esc = ent.escapeHtml;

var BRAND = "pkijs.com";
// The npm coordinate, which is what a reader searches for after seeing the package anywhere else,
// and the category words a developer actually types. A <title> ending in a bare domain carries
// neither: "CMS" alone is a content management system to a search engine, and "ACME" is a
// corporation. Every page title therefore ends in both, so each page states what it is about and
// which package it documents without depending on the domain name to carry the meaning.
var PACKAGE = "@blamejs/pki";
var CATEGORY = "JavaScript PKI toolkit";
var SITE_DESCRIPTION = "A pure-JavaScript PKI toolkit: X.509, ASN.1/DER, OID, CMS, OCSP, timestamping, EST, and PKCS formats — with an in-house, fail-closed DER codec, a post-quantum-first algorithm registry, and zero runtime dependencies.";

// A search result renders roughly 60 characters of a title before truncating it, and a page whose
// own name is long has nothing to gain from a suffix that gets cut off. So the suffixes are ordered
// longest to shortest and the first one that still fits wins: a short name keeps the category words
// a reader is likely to have typed, a long one keeps only the package it documents, and a name that
// is already at the limit stands alone. Truncation costs a click, not an index entry, so the last
// row is a floor rather than a hard cap.
// The commit dates scripts/gen-wiki-lastmod.js left behind, keyed by repo-relative source path.
// Read once at load. Absent (a tree that never ran the script, or a checkout without one) means
// every page reports an unknown date and the sitemap simply carries no <lastmod>, which is the
// honest outcome -- the generator never falls back to the clock.
var LASTMOD = (function () {
  try { return JSON.parse(fs.readFileSync(path.join(__dirname, "..", "page-lastmod.json"), "utf8")); }
  catch (_e) { return {}; }
})();
var REPO_ROOT = path.resolve(__dirname, "..", "..", "..");

// The renderers themselves are an input to every page. Several pages have their text authored HERE
// rather than in a content file -- the home page's headings and examples, the API index, the error
// catalogue -- and every page's headings, titles and primitive sections are produced by this code.
// So a change to a renderer IS a change to the pages it renders, and dating a page only by the
// content file it also reads reports a revision older than the page. Chrome (stylesheet, client
// script, icons) is deliberately NOT here: it changes how a page looks, not what it says, and
// folding it in would move all 46 dates for a CSS tweak, which is the same overclaim as stamping
// build time. Absent from the manifest -> contributes nothing, and the pages fall back to their
// own sources.
// site.config.js belongs here too: it selects the library directory the entries are derived from
// and decides the navigation grouping, so a change to it can add a page, remove one, or move it.
var GENERATOR_SOURCES = (function () {
  var names;
  try { names = fs.readdirSync(__dirname).filter(function (n) { return /\.js$/.test(n); }); }
  catch (_e) { return ["examples/wiki/site.config.js"]; }
  return names.map(function (n) { return "examples/wiki/lib/" + n; }).concat(["examples/wiki/site.config.js"]);
})();

// WHAT IS DELIBERATELY NOT AN INPUT: the cross-file `@related` resolution. A concept or namespace
// page renders links whose targets come from the global primitive index, so a change in an
// unrelated module can alter a link on this page. Dating for that would make every page depend on
// the whole library tree, and all 46 dates would collapse to "the newest thing in the repository" --
// which is true, carries no per-page signal, and is the flattening this manifest exists to avoid.
// The line drawn is the one a crawler cares about: the date a page's OWN asserted content last
// changed, not the date one of its outbound links acquired a new target.

// source: a repo-relative path, an absolute path under the repo, or an array of either (a page
// generated from several files takes the most recent of them). Unknown -> null.
function _lastmodFor(source) {
  if (!source) return null;
  var best = _newestOf(GENERATOR_SOURCES);
  var d = _rawLastmod(source);
  return d && (!best || d > best) ? d : best;
}

function _newestOf(list) {
  var best = null;
  list.forEach(function (s) { var d = _rawLastmod(s); if (d && (!best || d > best)) best = d; });
  return best;
}

function _rawLastmod(source) {
  if (!source) return null;
  if (Array.isArray(source)) return _newestOf(source);
  var rel = path.isAbsolute(source) ? path.relative(REPO_ROOT, source) : source;
  rel = rel.split(path.sep).join("/");
  return Object.prototype.hasOwnProperty.call(LASTMOD, rel) ? LASTMOD[rel] : null;
}

var TITLE_BUDGET = 62;
function _titleWithSuffix(name) {
  var suffixes = [" — " + CATEGORY + " | " + PACKAGE, " | " + PACKAGE, ""];
  for (var i = 0; i < suffixes.length; i++) {
    if (name.length + suffixes[i].length <= TITLE_BUDGET) return name + suffixes[i];
  }
  return name + suffixes[suffixes.length - 1];
}

// A one-line meta description from prose: strip tags/whitespace, cap length.
function _metaDescription(src) {
  var text = String(src || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
  if (text.length > 200) text = text.slice(0, 197).replace(/\s+\S*$/, "") + "…";
  return text || SITE_DESCRIPTION;
}

function _moduleNs(modTag) {
  return String(modTag || "").replace(/^\s*pki\./, "").trim();
}
function _bare(sig) {
  return String(sig)
    .replace(/->[\s\S]*$/, "")
    .replace(/\([^)]*\)/g, "")
    .replace(/\s+/g, "")
    .replace(/^pki\./, "");
}
function _anchor(bare) {
  return String(bare).replace(/\./g, "-");
}
function _slugify(text) {
  return String(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

// Render prose: escape HTML, turn `inline code` into <code>, split blank-
// line-separated paragraphs into <p>, collapse hard-wrapped single
// newlines into spaces within a paragraph.
function _renderProse(text) {
  if (!text) return "";
  var paras = String(text).replace(/\r/g, "").split(/\n[ \t]*\n/);
  return paras.map(function (para) {
    var body = esc(para.replace(/\n[ \t]*/g, " ").replace(/^\s+|\s+$/g, ""));
    body = body.replace(/`([^`]+)`/g, function (_m, code) { return "<code>" + code + "</code>"; });
    return "<p>" + body + "</p>";
  }).join("\n");
}

function _renderPre(text, lang) {
  var cls = lang ? ' class="language-' + esc(lang) + '"' : "";
  return '<pre class="code"><code' + cls + ">" + esc(String(text).replace(/\r/g, "")) + "</code></pre>";
}

// A concise @example may use top-level `await`. Wrap such a body in an async
// function for display, so the rendered snippet is copy-paste runnable in a plain
// script (not only in a REPL / ESM top-level-await context). An example that is
// already async (declares its own `async`) is left untouched.
function _wrapAsyncExample(text) {
  var body = String(text).replace(/\r/g, "");
  if (!/\bawait\b/.test(body) || /\basync\b/.test(body)) return body;
  var indented = body.split("\n").map(function (l) { return l ? "  " + l : l; }).join("\n");
  return "async function example() {\n" + indented + "\n}\nexample();";
}

function _badge(label, value, cls) {
  return '<span class="badge ' + cls + '">' + esc(label) + " " + esc(value) + "</span>";
}

// A page is a slug, not a namespace: several source files may merge onto one
// page, and two files sharing a namespace may sit on different pages. Resolve
// the records from the files the entry was derived from, falling back to the
// namespace index for an entry that carries no files.
function _recsForEntry(e, docsByNs, docsByPath) {
  var out = [];
  var paths = e.sourcePaths || [];
  for (var i = 0; i < paths.length; i++) {
    var rec = docsByPath && docsByPath[paths[i]];
    if (rec) out.push(rec);
  }
  if (out.length) return out;
  var byNs = docsByNs[e.namespaces[0]];
  return byNs ? [byNs] : [];
}

// Build a global index of documented primitives so @related resolves to a
// page + anchor. Keyed by bare signature (e.g. "asn1.decode").
function _primitiveIndex(entries, docsByNs, docsByPath) {
  var byBare = {};
  var nsToSlug = {};
  entries.forEach(function (e) {
    e.namespaces.forEach(function (ns) { if (!nsToSlug[ns]) nsToSlug[ns] = e.slug; });
    _recsForEntry(e, docsByNs, docsByPath).forEach(function (rec) {
      rec.primitives.forEach(function (p) {
        var primTag = p.tags && p.tags.primitive;
        if (!primTag) return;
        var bare = _bare(primTag);
        byBare[bare] = { slug: e.slug, anchor: _anchor(bare), tag: primTag };
      });
    });
  });
  return { byBare: byBare, nsToSlug: nsToSlug };
}

function _renderRelated(relatedTag, index) {
  var refs = String(relatedTag).split(",").map(function (s) { return s.trim(); }).filter(Boolean);
  var parts = refs.map(function (ref) {
    var bare = _bare(ref);
    var hit = index.byBare[bare];
    if (hit) {
      return '<a href="/' + esc(hit.slug) + "#" + esc(hit.anchor) + '"><code>' + esc(ref) + "</code></a>";
    }
    var ns = bare.split(".")[0];
    if (index.nsToSlug[ns] && bare === ns) {
      return '<a href="/' + esc(index.nsToSlug[ns]) + '"><code>' + esc(ref) + "</code></a>";
    }
    return "<code>" + esc(ref) + "</code>";
  });
  return parts.join(", ");
}

// Map an @spec / @defends reference to its canonical URL, or null when the
// source has no stable deep link (paywalled ISO/ANSI, internal, semver) —
// those render as plain <code>. Deep links: RFC section anchors on the IETF
// datatracker, FIPS/SP on NIST CSRC, X.NNN on ITU, W3C, CVE, CWE.
function _specUrl(ref) {
  var r = String(ref).trim();
  var m;
  if ((m = r.match(/^RFC (\d+)(?:\s+§([\w.]+))?/)))      return "https://datatracker.ietf.org/doc/html/rfc" + m[1] + (m[2] ? "#section-" + m[2] : "");
  if ((m = r.match(/^(draft-[a-z][a-z0-9-]+)/i)))        return "https://datatracker.ietf.org/doc/html/" + m[1].toLowerCase();
  if ((m = r.match(/^FIPS (\d+(?:-\d+)?)/)))             return "https://csrc.nist.gov/pubs/fips/" + m[1].toLowerCase() + "/final";
  if ((m = r.match(/^(?:NIST )?SP (800-\d+[A-Za-z]?)/))) return "https://csrc.nist.gov/publications/detail/sp/" + m[1].toLowerCase() + "/final";
  if ((m = r.match(/^ITU-T (X\.\d+)/)))                  return "https://www.itu.int/rec/T-REC-" + m[1];
  if ((m = r.match(/^(X\.\d+)/)))                        return "https://www.itu.int/rec/T-REC-" + m[1];
  if ((m = r.match(/^SEC (\d+)/)))                       return "https://www.secg.org/sec" + m[1] + "-v2.pdf";
  if (/^W3C WebCrypto/.test(r))                          return "https://www.w3.org/TR/WebCryptoAPI/";
  if (/^FIDO Metadata Service v3\.0/.test(r))            return "https://fidoalliance.org/specs/mds/fido-metadata-service-v3.0-ps-20210518.html";
  if ((m = r.match(/^C2SP ([a-z][a-z0-9-]*)/)))          return "https://c2sp.org/" + m[1];
  if (/^TUF\b/.test(r))                                  return "https://theupdateframework.github.io/specification/latest/";
  if ((m = r.match(/^MCP (\d{4}-\d{2}-\d{2})/)))         return "https://modelcontextprotocol.io/specification/" + m[1];
  if ((m = r.match(/^ETSI (EN|TS|TR) (\d{3}) (\d{3})(?:-(\d+))?/))) {
    // Every ETSI deliverable sits under /deliver/etsi_<series>/<hundred-block>/<number><part>/, the
    // part padded to two digits and absent for a deliverable published in one piece.
    var etsiNum = m[2] + m[3];
    var block = String(Math.floor(Number(etsiNum) / 100) * 100);
    return "https://www.etsi.org/deliver/etsi_" + m[1].toLowerCase() + "/" + block + "_" +
      String(Number(block) + 99) + "/" + etsiNum + (m[4] ? (m[4].length < 2 ? "0" + m[4] : m[4]) : "") + "/";
  }
  if ((m = r.match(/^CVE-(\d{4}-\d+)/)))                 return "https://www.cve.org/CVERecord?id=CVE-" + m[1];
  if ((m = r.match(/^CWE-(\d+)/)))                       return "https://cwe.mitre.org/data/definitions/" + m[1] + ".html";
  return null;
}

// Render @spec / @defends as a per-primitive "References" section: each entry
// linked to its normative source where one exists, so a reader (or auditor)
// jumps from the primitive to the clause it implements or the attack it guards.
function _renderReferences(tags) {
  var items = [];
  function add(tagVal, kind) {
    if (!tagVal) return;
    String(tagVal).split(",").map(function (s) { return s.trim(); }).filter(Boolean).forEach(function (ref) {
      var url = _specUrl(ref);
      var body = url
        ? '<a href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' + esc(ref) + "</a>"
        : "<code>" + esc(ref) + "</code>";
      items.push('<li><span class="ref-kind">' + esc(kind) + "</span> " + body + "</li>");
    });
  }
  add(tags.spec, "spec");
  add(tags.defends, "defends");
  if (!items.length) return null;
  return '<h3 class="sub">References</h3><ul class="refs">' + items.join("") + "</ul>";
}

function _renderPrimitive(p, index) {
  var tags = p.tags || {};
  var primTag = tags.primitive;
  var bare = _bare(primTag);
  var anchor = _anchor(bare);
  var out = [];
  out.push('<section class="primitive" id="' + esc(anchor) + '">');
  out.push('<h2><a href="#' + esc(anchor) + '">' + esc(primTag) + "</a></h2>");

  var badges = [];
  if (tags.since)  badges.push(_badge("since", tags.since, "badge-since"));
  if (tags.originated) badges.push(_badge("originated", tags.originated, "badge-since"));
  if (tags.status) badges.push(_badge("", tags.status, "badge-status badge-" + esc(tags.status)));
  if (tags.compliance) {
    String(tags.compliance).split(",").map(function (s) { return s.trim(); }).filter(Boolean).forEach(function (c) {
      badges.push(_badge("", c, "badge-compliance"));
    });
  }
  if (badges.length) out.push('<div class="badges">' + badges.join(" ") + "</div>");

  if (tags.signature) out.push(_renderPre(tags.signature));
  out.push(_renderProse(p.prose));

  if (tags.opts) {
    out.push('<h3 class="sub">Options</h3>');
    out.push(_renderPre(tags.opts, "js"));
  }
  if (Array.isArray(tags.examples) && tags.examples.length) {
    out.push('<h3 class="sub">Example</h3>');
    tags.examples.forEach(function (ex) { out.push(_renderPre(_wrapAsyncExample(ex), "js")); });
  }
  if (tags.related) {
    out.push('<p class="related"><strong>See also:</strong> ' + _renderRelated(tags.related, index) + "</p>");
  }
  var refsHtml = _renderReferences(tags);
  if (refsHtml) out.push(refsHtml);
  out.push("</section>");
  return out.join("\n");
}

// JSON-LD structured data. Emitted as an inline <script type="application/
// ld+json"> whose sha256 the server adds to that page's script-src, so the
// CSP stays hash-strict with no 'unsafe-inline'.
// The site is NAMED for the package it documents, not for the domain it happens to be served from.
// A reader who meets this project anywhere else meets it as `@blamejs/pki`, and a structured-data
// name of "pkijs.com" ties the documentation to a hostname that is one letter from an unrelated
// project's. The domain remains the canonical URL; it is no longer the identity.
var SITE_NAME = PACKAGE;
function _jsonLd(kind, opts) {
  var data;
  if (kind === "website") {
    data = {
      "@context": "https://schema.org",
      "@type": "WebSite",
      "name": SITE_NAME,
      "alternateName": BRAND,
      "url": opts.siteUrl + "/",
      "description": SITE_DESCRIPTION,
    };
  } else {
    data = {
      "@context": "https://schema.org",
      "@type": "TechArticle",
      "headline": opts.title,
      "url": opts.canonical,
      "description": opts.description,
      "isPartOf": { "@type": "WebSite", "name": SITE_NAME, "url": opts.siteUrl + "/" },
    };
  }
  // `<` is escaped inside the JSON so no value can close the script
  // element (`</script>`); the CSP hash is computed over the exact bytes
  // that ship between the tags.
  var json = JSON.stringify(data).replace(/</g, "\\u003c");
  var hash = crypto.createHash("sha256").update(json, "utf8").digest("base64");
  return {
    script: '<script type="application/ld+json">' + json + "</script>",
    cspHash: "'sha256-" + hash + "'",
  };
}

function _shell(opts) {
  // opts: { title, nav, main, siteUrl, path, description, assets, jsonLd }
  var siteUrl = (opts.siteUrl || "https://" + BRAND).replace(/\/+$/, "");
  var canonical = siteUrl + (opts.path || "/");
  var desc = String(opts.description || SITE_DESCRIPTION).replace(/\s+/g, " ").trim();
  // `seoTitle` is the expanded name where a page has one (@fullname on the @module block); `title`
  // stays the short sidebar label. A page that is already a phrase supplies neither and reads fine.
  var fullTitle = esc(_titleWithSuffix(opts.seoTitle || opts.title));
  var ogImage = siteUrl + "/pkijs-logo.png";
  var hrefs = (opts.assets && opts.assets.hrefs) || {};
  var head = [
    "<!doctype html>",
    '<html lang="en"><head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    "<title>" + fullTitle + "</title>",
    '<meta name="description" content="' + esc(desc) + '">',
    '<meta name="robots" content="index,follow">',
    '<meta name="color-scheme" content="dark light">',
    '<link rel="canonical" href="' + esc(canonical) + '">',
    // Icons + PWA install surface.
    '<link rel="icon" href="/favicon.ico" sizes="any">',
    '<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png">',
    '<link rel="icon" type="image/png" sizes="16x16" href="/favicon-16.png">',
    '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
    '<link rel="manifest" href="/manifest.webmanifest">',
    '<meta name="theme-color" content="#0d1117">',
    '<meta name="application-name" content="' + BRAND + '">',
    '<meta name="apple-mobile-web-app-title" content="' + BRAND + '">',
    '<meta name="apple-mobile-web-app-capable" content="yes">',
    '<meta name="mobile-web-app-capable" content="yes">',
    '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">',
    // Open Graph.
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="' + SITE_NAME + '">',
    '<meta property="og:title" content="' + fullTitle + '">',
    '<meta property="og:description" content="' + esc(desc) + '">',
    '<meta property="og:url" content="' + esc(canonical) + '">',
    '<meta property="og:image" content="' + esc(ogImage) + '">',
    '<meta property="og:image:alt" content="' + BRAND + '">',
    '<meta property="og:locale" content="en_US">',
    // Twitter card.
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:title" content="' + fullTitle + '">',
    '<meta name="twitter:description" content="' + esc(desc) + '">',
    '<meta name="twitter:image" content="' + esc(ogImage) + '">',
  ];
  if (hrefs.prismCss) head.push('<link rel="stylesheet" href="' + esc(hrefs.prismCss) + '">');
  if (hrefs.css)      head.push('<link rel="stylesheet" href="' + esc(hrefs.css) + '">');
  if (opts.jsonLd)    head.push(opts.jsonLd);
  head.push("</head><body>");

  var tail = [];
  tail.push('<a class="skip-link" href="#content">Skip to content</a>');
  tail.push('<div class="wrap">');
  tail.push(opts.nav);
  tail.push('<main id="content">' + opts.main);
  tail.push("<footer>" + esc(BRAND) + " — source-driven documentation, generated from the toolkit's own <code>@primitive</code> comment blocks. Zero runtime dependencies.</footer>");
  tail.push("</main></div>");
  if (hrefs.prismJs) tail.push('<script src="' + esc(hrefs.prismJs) + '" defer></script>');
  if (hrefs.js)      tail.push('<script src="' + esc(hrefs.js) + '" defer></script>');
  tail.push("</body></html>");

  return head.concat(tail).join("\n");
}

function _renderNav(navGroups, currentPath, activeGroup) {
  var out = [];
  out.push('<aside class="side">');
  // On a narrow screen the nav collapses behind the label below, which is CSS-only: the checkbox
  // carries the open state so the menu works with JavaScript off, as the search form does. Both the
  // checkbox and the label are inert above the stylesheet's 720px breakpoint.
  out.push('<input type="checkbox" id="navtoggle" class="nav-toggle">');
  out.push('<div class="side-top">');
  out.push('<a class="brand" href="/"><img src="/pkijs-logo.png" alt="' + esc(BRAND) + '"><span>' + esc(BRAND) + "</span></a>");
  out.push('<label class="nav-toggle-btn" for="navtoggle">Menu</label>');
  out.push("</div>");
  out.push('<div class="side-body">');
  // Full-text search: a plain GET form — works without JavaScript.
  out.push('<form class="side-search" action="/search" method="get" role="search">');
  out.push('<label class="visually-hidden" for="q">Search documentation</label>');
  out.push('<input type="search" id="q" name="q" placeholder="Search docs" maxlength="200" autocomplete="off">');
  out.push("</form>");
  // Symbol autocomplete (progressive enhancement; inert without JS).
  out.push('<div class="sym-search">');
  out.push('<label class="visually-hidden" for="symq">Find a primitive</label>');
  out.push('<input type="search" id="symq" placeholder="Find pki.x.y  ( / )" autocomplete="off" autocapitalize="none" spellcheck="false" aria-controls="symq-results">');
  out.push('<ul id="symq-results" class="sym-results" role="listbox" hidden></ul>');
  out.push("</div>");
  out.push('<nav aria-label="Site">');
  navGroups.forEach(function (g) {
    var open = g.group === activeGroup ? " open" : "";
    out.push('<details class="navgrp"' + open + "><summary>" + esc(g.group) + "</summary><ul>");
    g.items.forEach(function (it) {
      var current = it.path === currentPath ? ' aria-current="page"' : "";
      out.push('<li><a href="' + esc(it.path) + '"' + current + ">" + esc(it.title) + "</a></li>");
    });
    out.push("</ul></details>");
  });
  out.push("</nav>");
  out.push('<div class="side-foot">');
  out.push('<a href="' + esc(REPO_URL) + '" target="_blank" rel="noopener noreferrer">GitHub</a> · ');
  out.push('<a href="' + esc(NPM_URL) + '" target="_blank" rel="noopener noreferrer">npm</a>');
  out.push("</div>");
  out.push("</div>");
  out.push("</aside>");
  return out.join("\n");
}

// ---- Concepts: narrative pages from the wiki's own concepts.js ----
// Each /** @concept */ block becomes a page: single-line tags (@concept,
// @title, @order, @related), prose, then @section blocks whose first line
// is the heading. Parsed with the same block parser the lib/ walk uses.
function _loadConcepts() {
  var conceptsPath = path.join(__dirname, "..", "concepts.js");
  var src;
  try { src = fs.readFileSync(conceptsPath, "utf8"); } catch (_e) { return []; }
  var out = [];
  parser.extractBlocks(src).forEach(function (b) {
    var parsed = parser.parseBlock(b.raw);
    var tags = parsed.tags || {};
    if (!tags.concept) return;
    var orderRaw = tags.order != null ? parseInt(tags.order, 10) : NaN;
    out.push({
      id:       String(tags.concept).trim(),
      title:    tags.title || String(tags.concept).trim(),
      order:    isFinite(orderRaw) ? orderRaw : 100,
      related:  tags.related || null,
      prose:    parsed.prose,
      sections: Array.isArray(tags.sections) ? tags.sections : [],
    });
  });
  out.sort(function (a, b) { return a.order - b.order || (a.id < b.id ? -1 : 1); });
  return out;
}

function _renderConcept(c, index) {
  var main = [];
  main.push("<h1>" + esc(c.title) + "</h1>");
  main.push('<div class="intro">' + _renderProse(c.prose).replace(/^<p>|<\/p>$/g, "") + "</div>");
  c.sections.forEach(function (s) {
    var anchor = _slugify(s.heading);
    main.push('<h2 id="' + esc(anchor) + '"><a href="#' + esc(anchor) + '">' + esc(s.heading) + "</a></h2>");
    main.push(_renderProse(s.body));
  });
  if (c.related) {
    main.push('<p class="related"><strong>See also:</strong> ' + _renderRelated(c.related, index) + "</p>");
  }
  return main.join("\n");
}

// ---- Reference: the auto-generated API index ----
function _renderApiIndex(entries, docsByNs, docsByPath) {
  var main = [];
  main.push("<h1>API index</h1>");
  var total = 0;
  var sections = [];
  entries.forEach(function (e) {
    var rows = [];
    _recsForEntry(e, docsByNs, docsByPath).forEach(function (rec) {
      rec.primitives.forEach(function (p) {
        var tags = p.tags || {};
        if (!tags.primitive) return;
        total += 1;
        var bare = _bare(tags.primitive);
        var anchor = _anchor(bare);
        var sig = tags.signature ? String(tags.signature).replace(/\s+/g, " ").trim() : tags.primitive;
        rows.push("<tr><td><a href=\"/" + esc(e.slug) + "#" + esc(anchor) + "\"><code>" + esc(sig) + "</code></a></td>" +
          "<td>" + (tags.since ? esc(tags.since) : "") + "</td>" +
          "<td>" + (tags.status ? esc(tags.status) : "") + "</td></tr>");
      });
    });
    if (!rows.length) return;
    var hid = "ns-" + esc(e.slug);
    sections.push('<h2 id="' + hid + '"><a href="#' + hid + '">' + esc(e.title) + "</a></h2>" +
      '<table class="ref-table"><thead><tr><th>Primitive</th><th>Since</th><th>Status</th></tr></thead><tbody>' +
      rows.join("") + "</tbody></table>");
  });
  main.push('<div class="intro">Every documented primitive, grouped by namespace page — ' + total + " primitives. Generated from the same source comments that build the rest of this site.</div>");
  main.push(sections.join("\n"));
  return main.join("\n");
}

// ---- Reference: the error catalogue ----
function _renderErrorCatalog(libDir) {
  var main = [];
  main.push("<h1>Error catalogue</h1>");
  var data;
  try { data = harvestErrors.harvest(libDir); }
  catch (e) {
    main.push('<div class="callout"><span class="callout-label">Harvest failed</span>' + esc(String(e && e.message || e)) + "</div>");
    return main.join("\n");
  }
  main.push('<div class="intro">Every error class the toolkit throws and every stable <code>domain/reason</code> code, harvested from the source at boot — ' +
    data.classCount + " classes, " + data.codeCount + " codes. Each error extends <code>PkiError</code>: catch once with <code>err instanceof pki.errors.PkiError</code> and switch on <code>err.code</code>.</div>");

  main.push('<h2 id="classes"><a href="#classes">Error classes</a></h2>');
  var rows = data.classes.map(function (c) {
    return "<tr><td><code>" + esc(c.name) + "</code></td><td><code>" + esc(c.file) + "</code></td><td>" + esc(c.flags.join(", ")) + "</td></tr>";
  });
  main.push('<table class="ref-table"><thead><tr><th>Class</th><th>Declared in</th><th>Flags</th></tr></thead><tbody>' + rows.join("") + "</tbody></table>");

  data.domains.forEach(function (d) {
    var hid = "domain-" + esc(d.domain);
    main.push('<h2 id="' + hid + '"><a href="#' + hid + '"><code>' + esc(d.domain) + "/*</code></a></h2>");
    var codeRows = d.codes.map(function (c) {
      return "<tr><td><code>" + esc(c.code) + "</code></td><td>" + c.files.map(function (f) { return "<code>" + esc(f) + "</code>"; }).join(", ") + "</td></tr>";
    });
    main.push('<table class="ref-table"><thead><tr><th>Code</th><th>Thrown from</th></tr></thead><tbody>' + codeRows.join("") + "</tbody></table>");
  });
  return main.join("\n");
}

// ---- Search results page (rendered per-request by server.js) ----
function renderSearch(built, q) {
  var results = searchlib.search(built.searchIndex, q);
  var main = [];
  var qTrim = String(q || "").slice(0, searchlib.MAX_QUERY_CHARS);
  main.push("<h1>Search</h1>");
  if (!qTrim.trim()) {
    main.push('<div class="intro">Type a query into the search box — every page\'s full text is searched.</div>');
  } else {
    main.push('<div class="intro">' + results.length + (results.length === 1 ? " result" : " results") + ' for "' + esc(qTrim) + '"</div>');
    results.forEach(function (r) {
      main.push('<div class="search-hit">');
      main.push('<h2><a href="' + esc(r.path) + '">' + esc(r.title) + "</a></h2>");
      main.push('<div class="hit-path">' + esc(r.path) + "</div>");
      main.push('<p class="hit-excerpt">' + r.excerpt + "</p>");
      main.push("</div>");
    });
  }
  return _shell({
    title: "Search",
    path: "/search",
    description: "Full-text search over the pkijs.com documentation.",
    nav: _renderNav(built.navGroups, "/search", null),
    main: main.join("\n"),
    siteUrl: built.siteUrl,
    assets: built.assets,
  });
}

function _etag(html) {
  return '"' + crypto.createHash("sha256").update(html, "utf8").digest("hex").slice(0, 32) + '"';
}

function build(opts) {
  opts = opts || {};
  var libDir = opts.libDir || site.LIB_DIR;
  var siteUrl = opts.siteUrl || site.siteUrl;

  var docsByPath = parser.parseTree(libDir);
  var entries = auto.deriveFromLib(libDir);
  var shellAssets = assets.build();

  // Index parsed records by namespace for quick primitive lookup.
  var docsByNs = {};
  Object.keys(docsByPath).forEach(function (file) {
    var rec = docsByPath[file];
    if (!rec.module) return;
    var ns = _moduleNs(rec.module.tags && rec.module.tags.module);
    if (ns && !docsByNs[ns]) docsByNs[ns] = rec;
  });

  var index = _primitiveIndex(entries, docsByNs, docsByPath);
  var concepts = _loadConcepts();

  // Nav groups: group -> items, preserving the auto-sorted entry order.
  var groupOrder = [];
  var groupMap = {};
  var pathToGroup = {};
  entries.forEach(function (e) {
    var item = { slug: e.slug, title: e.title, path: "/" + e.slug };
    if (!groupMap[e.group]) { groupMap[e.group] = []; groupOrder.push(e.group); }
    groupMap[e.group].push(item);
    pathToGroup["/" + e.slug] = e.group;
  });
  var navGroups = groupOrder.map(function (g) { return { group: g, items: groupMap[g] }; });

  // Concepts group right after Overview; Reference pinned last.
  if (concepts.length) {
    navGroups.unshift({
      group: "Concepts",
      items: concepts.map(function (c) {
        var slug = "concepts-" + c.id;
        pathToGroup["/" + slug] = "Concepts";
        return { slug: slug, title: c.title, path: "/" + slug };
      }),
    });
  }

  // ---- Overview: the repository README, rendered to HTML ----
  // A single curated top-level page (like Home) -- the README is the project's
  // front door, so the wiki carries it verbatim rather than a hand-maintained
  // second copy. Repo-relative links are rewritten for the wiki context.
  var overviewItem = { slug: "overview", title: "Overview", path: "/overview" };
  var readmePath = path.resolve(libDir, "..", "README.md");
  var readmeHtml;
  try { readmeHtml = markdown.render(fs.readFileSync(readmePath, "utf8"), { rewriteLink: _readmeLink }); }
  catch (_e) { readmeHtml = null; }
  if (readmeHtml) {
    navGroups.unshift({ group: "Overview", items: [overviewItem] });
    pathToGroup["/overview"] = "Overview";
  }

  // Reference: the auto-generated index + error catalogue, pinned last.
  var referenceItems = [
    { slug: "api", title: "API index", path: "/api" },
    { slug: "reference-errors", title: "Error catalogue", path: "/reference-errors" },
  ];
  navGroups.push({ group: "Reference", items: referenceItems });
  referenceItems.forEach(function (it) { pathToGroup[it.path] = "Reference"; });

  var pages = {};
  var searchIndexArr = [];

  // One place stamps every page: shell + etag + CSP hash + search text.
  function _addPage(pth, meta) {
    // meta: { title, seoTitle, h1, main, description, ldKind, headings, source }
    var canonical = siteUrl + pth;
    // The structured-data name follows the <title>, not the sidebar label: a rich result that says
    // "CMS" and a title that says "Cryptographic Message Syntax" describe two different pages.
    var ld = _jsonLd(meta.ldKind || "article", {
      siteUrl: siteUrl, title: meta.seoTitle || meta.title, canonical: canonical,
      description: meta.description || SITE_DESCRIPTION,
    });
    var html = _shell({
      title: meta.title,
      seoTitle: meta.seoTitle,
      path: pth,
      description: meta.description,
      nav: _renderNav(navGroups, pth, pathToGroup[pth] || null),
      main: meta.main,
      siteUrl: siteUrl,
      assets: shellAssets,
      jsonLd: ld.script,
    });
    pages[pth] = {
      title: meta.title,
      h1:    meta.h1 || meta.title,
      html:  html,
      etag:  _etag(html),
      lastmod: _lastmodFor(meta.source),
      cspScriptHashes: [ld.cspHash],
    };
    searchIndexArr.push({
      path:     pth,
      title:    meta.title,
      headings: meta.headings || "",
      text:     searchlib.extractText(meta.main),
    });
  }

  // ---- Home page ----
  // The published version and the supported Node floor come from the toolkit's package.json, so the
  // pinned MCP command and the Requirements paragraph match the release the site documents.
  var pkgJson = JSON.parse(fs.readFileSync(path.resolve(libDir, "..", "package.json"), "utf8"));
  var pkgVersion = String(pkgJson.version);
  var nodeEngines = String((pkgJson.engines && pkgJson.engines.node) || "");
  var nodeFloor = nodeEngines.replace(/^>=\s*/, "");
  var homeMain = [];
  homeMain.push('<div class="hero">');
  homeMain.push('<img src="/pkijs-logo.png" alt="' + esc(BRAND) + ' logo">');
  // The heading states what the package is. A domain name as the h1 tells a reader arriving from a
  // search nothing they did not already see in the address bar, and gives a crawler no subject.
  homeMain.push("<div><h1>" + esc(PACKAGE) + " — pure-JavaScript PKI toolkit for Node.js</h1>" +
    '<div class="tag">X.509 certificates, ASN.1/DER, CMS, OCSP, CRLs and PKCS formats, with a fail-closed codec, ' +
    "post-quantum algorithms alongside the classical ones, and no npm runtime dependencies.</div></div>");
  homeMain.push("</div>");
  homeMain.push('<div class="pills">');
  ["Zero npm dependencies", "PQC-first", "Fail-closed DER", "MCP server", "CommonJS, no transpilation", "Apache-2.0"].forEach(function (p) {
    homeMain.push('<span class="pill">' + esc(p) + "</span>");
  });
  homeMain.push("</div>");
  homeMain.push("<p class=\"intro\">Every page in this reference is generated from the toolkit's own source comments. Zero npm runtime dependencies — the cryptography runs on Node's native <code>node:crypto</code> (classical and FIPS post-quantum), nothing vendored.</p>");

  homeMain.push('<h2 id="quick-start"><a href="#quick-start">Quick start</a></h2>');
  homeMain.push(_renderPre("npm install @blamejs/pki", "sh"));
  homeMain.push(_renderPre(
    'var pki = require("@blamejs/pki");\n\n' +
    "var cert = pki.schema.x509.parse(pemText);\n" +
    'cert.subject.dn;                 // "CN=example.com, O=Example"\n' +
    "cert.validity.notAfter;          // Date\n" +
    'cert.signatureAlgorithm.name;    // "sha256WithRSAEncryption"', "js"));
  homeMain.push('<div class="callout callout-tip"><span class="callout-label">Tip</span>Parse without knowing the format first: <code>pki.schema.parse(der)</code> detects which of the toolkit\'s registered formats the bytes encode — certificate, CRL, CSR, CMS, OCSP, PKCS#8, PKCS#12, timestamp token, and the rest — and routes to the owning parser. <code>pki.schema.all()</code> lists the registered formats.</div>');

  var mcpSpec = PACKAGE + "@" + pkgVersion;
  homeMain.push('<h2 id="mcp-server"><a href="#mcp-server">Use it from an MCP client</a></h2>');
  homeMain.push("<p><code>pki mcp</code> runs a Model Context Protocol server on stdin and stdout, so an AI " +
    "assistant or IDE agent that speaks MCP can call the toolkit as tools. The tools are <code>oid</code>, " +
    "<code>inspect</code>, <code>parse_certificate</code>, <code>lint</code>, <code>lint_rules</code>, " +
    "<code>verify_path</code> and <code>convert</code>. <code>inspect</code>, <code>lint</code> and " +
    "<code>convert</code> take a certificate, CRL, request, OCSP message, timestamp or CMS message as PEM text " +
    "or base64 DER, <code>parse_certificate</code> takes an X.509 certificate in the same forms, " +
    "<code>verify_path</code> takes a chain and an anchor, " +
    "<code>oid</code> takes a name or dotted OID, and <code>lint_rules</code> lists the lint rules. " +
    "The server speaks MCP 2026-07-28 and the " +
    "<code>initialize</code>-based revisions 2025-11-25 and 2025-06-18.</p>");
  homeMain.push(_renderPre("npx -y -p " + mcpSpec + " pki mcp", "sh"));
  homeMain.push("<p>A client that reads its servers from a JSON configuration file takes:</p>");
  homeMain.push(_renderPre(
    '{\n  "mcpServers": {\n    "pki": { "command": "npx", "args": ["-y", "-p", "' + mcpSpec + '", "pki", "mcp"] }\n  }\n}', "js"));
  homeMain.push("<p>With no flags the server opens no network connection and reads no file. " +
    "<code>--allow-network</code> adds <code>fetch_chain</code>, which connects to public addresses on port 443, " +
    "and <code>--root &lt;dir&gt;</code> lets a tool read a file under that directory by path. " +
    "A tool refuses input that holds a private-key structure (PKCS#8, encrypted PKCS#8, PKCS#1, SEC 1, DSA or " +
    "PKCS#12) with <code>mcp/private-key-refused</code>.</p>");
  homeMain.push('<div class="callout callout-tip"><span class="callout-label">Tip</span>The ' +
    '<a href="/mcp">MCP server reference</a> lists every refusal, limit and error code, and the ' +
    '<a href="/overview#mcp-server">Overview</a> shows the Windows <code>cmd /c</code> configuration. ' +
    "The command pins a version, because an unpinned <code>npx -y</code> runs whatever version was published " +
    "last when the client starts.</div>");

  // Task-shaped entry points. The rest of the site answers "what is the signature of X", which only
  // helps a reader who already knows X exists. These answer "how do I do Y", which is both what gets
  // searched for and what gets linked to, and each one hands off to the namespace page that owns it.
  homeMain.push('<h2 id="common-tasks"><a href="#common-tasks">Common tasks</a></h2>');
  var TASKS = [
    { q: "Read a certificate's subject, validity and extensions",
      code: 'var cert = pki.schema.x509.parse(pemOrDer);\ncert.subject.dn;          // "CN=example.com, O=Example"\ncert.validity.notAfter;   // Date\ncert.serialNumberHex;     // "75cb4dae..."\ncert.extensions;          // [ { oid, name: "subjectAltName", critical, value }, ... ]',
      more: "/x509" },
    { q: "Verify a CMS / PKCS#7 signature",
      code: 'var res = await pki.cms.verify(signedDer, { trustAnchors: [rootDer] });\nres.valid;                // every signer verified\nres.eContentType;         // "1.2.840.113549.1.7.1" -- the encapsulated type, as an OID\nres.signers[0].ok;        // this signer verified\nres.trusted;              // the signers chained to an anchor',
      more: "/cms" },
    { q: "Validate a certificate chain to a trust anchor",
      code: '// Two shapes to get right. The path runs ANCHOR-ADJACENT FIRST and the TARGET LAST --\n// the reverse of how a chain is usually written. And the anchor is an object built from the\n// parsed root, not the root\'s DER (both take trustAnchors; cms.verify above passed an array, this\n// passes a single anchor).\nvar root = pki.schema.x509.parse(rootDer);\nvar res = await pki.path.validate([intermediate, leaf], {\n  trustAnchors: {\n    name: root.subject,\n    publicKey: root.subjectPublicKeyInfo.bytes,\n    algorithm: root.subjectPublicKeyInfo.algorithm.oid,   // the anchor\'s own key algorithm\n  },\n  time: new Date(),\n});\nres.valid;                // true -- the verb throws on malformed input, so this is a real verdict\nres.revocationChecked;    // what was actually checked, not what was assumed\nres.results[0].checks;    // [ { name: "signature", ok }, { name: "nameChaining", ok }, ... ]',
      more: "/path" },
    { q: "Check whether a certificate has been revoked",
      code: 'var crl = pki.schema.crl.parse(crlDer);\nvar revoked = crl.revokedCertificates.filter(function (r) {\n  return r.serialNumber === cert.serialNumber;   // both are BigInt\n});\nrevoked[0] && revoked[0].revocationDate;         // Date',
      more: "/crl" },
    { q: "Create a certificate signing request",
      code: '// sign(spec, key, opts) -- the signing key is the SECOND argument, not an option\nvar csrPem = await pki.csr.sign(\n  { subject: "example.com", subjectPublicKey: spkiDer },\n  { key: keyDer },\n  { pem: true }\n);',
      more: "/csr" },
    { q: "Open a PKCS#12 keystore",
      code: '// The password is a positional argument; omitting it is not the empty password\nvar store = await pki.pkcs12.open(p12Bytes, "changeit");\nstore.macVerified;        // the integrity MAC checked out',
      more: "/pkcs12" },
  ];
  homeMain.push('<div class="tasks">');
  TASKS.forEach(function (t, i) {
    var id = "task-" + (i + 1);
    homeMain.push('<h3 id="' + id + '"><a href="#' + id + '">' + esc(t.q) + "</a></h3>");
    homeMain.push(_renderPre(t.code, "js"));
    homeMain.push('<p class="more"><a href="' + esc(t.more) + '">Full reference for this namespace</a></p>');
  });
  homeMain.push("</div>");

  homeMain.push('<h2 id="requirements"><a href="#requirements">Requirements</a></h2>');
  homeMain.push("<p>Node.js " + esc(nodeFloor) + " or later (<code>engines.node</code> is <code>" + esc(nodeEngines) +
    "</code>), the current LTS release as shipped. The package is CommonJS and is published without a build step, " +
    "so <code>require(\"@blamejs/pki\")</code> loads the same JavaScript that lives in the repository. " +
    "There is no TypeScript compilation, no bundler, and no transpilation between the source and the tarball. " +
    "Cryptography runs on Node's built-in <code>node:crypto</code>, which covers the classical algorithms and " +
    "the FIPS post-quantum ones, so no native module is compiled at install time.</p>");

  homeMain.push('<h2 id="design-tenets"><a href="#design-tenets">Design tenets</a></h2>');
  homeMain.push('<ul class="tenets">');
  homeMain.push("<li><strong>Zero runtime dependencies.</strong> The published package's dependency object is empty; the cryptography is Node's own <code>node:crypto</code>.</li>");
  homeMain.push("<li><strong>Fail closed.</strong> Every verify path throws; malformed input is a typed <code>PkiError</code> with a stable <code>domain/reason</code> code.</li>");
  homeMain.push("<li><strong>Strict DER.</strong> The codec rejects every non-DER shape and enforces size and depth caps before it walks a byte.</li>");
  homeMain.push("<li><strong>Post-quantum first.</strong> ML-DSA, ML-KEM, and SLH-DSA resolve through the same OID-keyed registry as the classical algorithms.</li>");
  homeMain.push("<li><strong>Standards are the contract.</strong> Every structure maps to a named RFC, and a parser round-trips a valid input to identical bytes.</li>");
  homeMain.push("</ul>");

  var featured = entries.filter(function (e) { return e.featured; });
  var cardSet = featured.length ? featured : entries;
  homeMain.push('<h2 id="namespaces"><a href="#namespaces">Namespaces</a></h2>');
  homeMain.push('<div class="cards">');
  cardSet.forEach(function (e) {
    var desc = e.card ? e.card.description : "";
    homeMain.push('<a class="card" href="/' + esc(e.slug) + '"><h3>' + esc(e.title) + "</h3><p>" + esc(desc) + "</p></a>");
  });
  homeMain.push("</div>");
  // The home page's own <title> is the one query surface that has to stand alone, so it names the
  // package and the job rather than the word "Home", which describes no page's subject.
  _addPage("/", {
    title: "Home",
    seoTitle: "X.509, ASN.1/DER and CMS for Node.js",
    h1: PACKAGE,
    main: homeMain.join("\n"),
    description: SITE_DESCRIPTION,
    ldKind: "website",
    // The whole library tree, not just the README: the namespace cards below render each module's
    // @title and @card, so editing any module's block changes what this page says. package.json gives
    // the version and the Node floor.
    source: ["README.md", "package.json"].concat(Object.keys(docsByPath)),
  });

  // ---- Overview page (rendered README) ----
  if (readmeHtml) {
    _addPage("/overview", {
      title: "Overview",
      seoTitle: "Overview: what ships, and how it differs from the alternatives",
      h1: PACKAGE,
      main: '<div class="readme">' + readmeHtml + "</div>",
      description: SITE_DESCRIPTION,
      source: "README.md",
    });
  }

  // ---- Concept pages ----
  concepts.forEach(function (c) {
    _addPage("/concepts-" + c.id, {
      title: c.title,
      main: _renderConcept(c, index),
      description: _metaDescription(_renderProse(c.prose)),
      headings: c.sections.map(function (s) { return s.heading; }).join(" "),
      source: "examples/wiki/concepts.js",
    });
  });

  // ---- Namespace pages ----
  entries.forEach(function (e) {
    var recs = _recsForEntry(e, docsByNs, docsByPath);
    if (!recs.length) return;
    var modTags = (recs[0].module && recs[0].module.tags) || {};
    // The expanded name is the one the page's own module blocks declare. A page can merge several
    // namespaces (pki.tsp and pki.schema.tsp both land on /tsp); it takes the name from whichever
    // of them declares one, so a slug does not silently keep its bare acronym because the module
    // that carries the @fullname happens to sort second.
    var fullname = null;
    for (var ri = 0; ri < recs.length && !fullname; ri++) {
      var rtags = (recs[ri].module && recs[ri].module.tags) || {};
      if (rtags.fullname) fullname = rtags.fullname;
    }
    var main = [];
    // The heading follows the <title>, so the page's most prominent line names the thing in the
    // words a reader arriving from a search actually used, not the sidebar's four-letter label.
    main.push("<h1>" + esc(fullname || e.title) + "</h1>");
    var introSrc = modTags.intro || (e.card && e.card.description) || "";
    if (introSrc) main.push('<div class="intro">' + _renderProse(introSrc).replace(/^<p>|<\/p>$/g, "") + "</div>");
    var headingParts = [];
    recs.forEach(function (rec) {
      rec.primitives.forEach(function (p) {
        main.push(_renderPrimitive(p, index));
        if (p.tags && p.tags.primitive) headingParts.push(p.tags.primitive);
      });
    });
    _addPage("/" + e.slug, {
      title: e.title,
      seoTitle: fullname || e.title,
      main: main.join("\n"),
      description: _metaDescription(introSrc),
      headings: headingParts.join(" "),
      source: recs.map(function (r) { return r.sourcePath; }).filter(Boolean),
    });
  });

  // ---- Reference pages ----
  // Both are built from the whole of lib/, so their last-modified date is the most recent commit
  // across every file that feeds them rather than any single module's.
  var allSources = Object.keys(docsByPath);
  _addPage("/api", {
    title: "API index",
    seoTitle: "API index: every primitive by namespace",
    main: _renderApiIndex(entries, docsByNs, docsByPath),
    description: "Every documented primitive in the toolkit, grouped by namespace, with since-version and stability.",
    source: allSources,
  });
  _addPage("/reference-errors", {
    title: "Error catalogue",
    seoTitle: "Error catalogue: every domain/reason code",
    main: _renderErrorCatalog(libDir),
    description: "Every PkiError class and every stable domain/reason error code the toolkit throws, harvested from the source.",
    source: allSources,
  });

  // ---- Machine surfaces: symbols manifest, sitemap, robots ----
  var symbols = symbolIndex.build(entries, function (e) {
    return _recsForEntry(e, docsByNs, docsByPath);
  }, { bare: _bare, anchor: _anchor });
  var symbolsJson = JSON.stringify({ count: symbols.length, symbols: symbols });

  // <lastmod> comes from the commit that last touched the source the page is generated from (see
  // scripts/gen-wiki-lastmod.js), never from the clock. Stamping build time would tell a crawler
  // that all 46 URLs changed on every deploy, which is false for all but the one that did, and a
  // <lastmod> that is demonstrably unreliable is one a crawler learns to disregard. Where the date
  // is unknown -- no manifest, or a source file with no commit yet -- the element is omitted, which
  // sitemaps.org allows and which claims nothing rather than claiming something untrue.
  // <changefreq> is dropped for the same reason: "weekly" on every URL was never measured.
  var sitemapEntries = Object.keys(pages).sort().map(function (p) {
    var mod = pages[p].lastmod;
    return "  <url><loc>" + esc(siteUrl + p) + "</loc>" +
      (mod ? "<lastmod>" + esc(mod) + "</lastmod>" : "") +
      "<priority>" + (p === "/" ? "1.0" : "0.8") + "</priority></url>";
  });
  var sitemapXml = '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    sitemapEntries.join("\n") + "\n</urlset>\n";

  var robotsTxt = "User-agent: *\nAllow: /\n\nSitemap: " + siteUrl + "/sitemap.xml\n";

  function groupForPath(p) { return pathToGroup[p] || null; }

  return {
    pages:        pages,
    navGroups:    navGroups,
    groupForPath: groupForPath,
    entries:      entries,
    siteUrl:      siteUrl,
    assets:       shellAssets,
    searchIndex:  searchIndexArr,
    symbolsJson:  symbolsJson,
    sitemapXml:   sitemapXml,
    robotsTxt:    robotsTxt,
  };
}

module.exports = { build: build, specUrl: _specUrl, renderSearch: renderSearch };
