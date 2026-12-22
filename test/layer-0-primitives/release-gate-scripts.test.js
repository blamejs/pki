// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Layer 0 — release + publish gate scripts.
 * Oracles:
 *   - scripts/check-pack-against-gitignore.js: the last gate between a
 *     gitignored file and the published tarball. A gitignored packed path
 *     fails the publish; a `!`-negation-unignored path and the CI-generated
 *     sbom.cdx.json pass.
 *   - scripts/build-vendored-sbom.js: scoped-npm purls keep the '/'
 *     namespace separator literal (purl npm type), and every hash the SBOM
 *     emits is re-derived from the on-disk vendored bytes — the SBOM never
 *     attests a hash nothing checked.
 *   - scripts/generate-ssdf-attestation.js: the software identity fails
 *     closed without a commit source — an attestation is auditable only
 *     against a specific source revision.
 */

var cp   = require("node:child_process");
var fs   = require("node:fs");
var os   = require("node:os");
var path = require("node:path");
var crypto = require("node:crypto");

var helpers = require("../helpers");
var check   = helpers.check;

var ROOT = path.resolve(__dirname, "..", "..");

// Parse captured stdout as JSON; a parse failure surfaces as a marker object
// (never a throw) so each check can assert on the shape it expected.
function parseJson(s) {
  try { return JSON.parse(s); }
  catch (e) { return { parseError: String((e && e.message) || e) }; }
}

// ---- prepack tarball guard (scripts/check-pack-against-gitignore.js) ----

var GUARD = path.join(ROOT, "scripts", "check-pack-against-gitignore.js");

// A hermetic packable fixture: its own git repo (so `git check-ignore`
// resolves only the fixture's .gitignore), a package.json whose `files`
// list names the paths under test, and the files themselves.
function makePackFixture(files, gitignore) {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "pki-pack-guard-"));
  // The fixture's hermeticity DEPENDS on this repo existing: without it `git check-ignore` walks up
  // to whatever repository encloses the temp directory, and the guard then answers about THIS repo's
  // ignore rules instead of the fixture's. A silent failure here surfaces later as the guard's own
  // verdict being wrong, which reads as a real gate failure -- so name the setup fault instead.
  var init = cp.spawnSync("git", ["init", "-q"], { cwd: dir, encoding: "utf8", env: withoutGlobalGitConfig(Object.assign({}, process.env), dir) });
  if (init.error || init.status !== 0) {
    throw new Error("pack-guard fixture setup failed: `git init` in " + dir + " exited "
      + (init.error ? String(init.error.message) : String(init.status))
      + " -- the fixture would not be hermetic, so the guard's verdict would describe the wrong repository");
  }
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({
    name: "pack-guard-fixture",
    version: "1.0.0",
    license: "Apache-2.0",
    files: files,
  }, null, 2));
  files.forEach(function (f) { fs.writeFileSync(path.join(dir, f), "fixture: " + f + "\n"); });
  if (gitignore !== null) fs.writeFileSync(path.join(dir, ".gitignore"), gitignore);
  return dir;
}

function runGuard(cwd) {
  return cp.spawnSync(process.execPath, [GUARD], { cwd: cwd, encoding: "utf8", env: guardEnv() });
}
// The guard shells out to `npm pack --dry-run` and `git check-ignore`, so an environment without
// those tools fails it for a reason unrelated to the rule under test. Availability is measured from
// the ENVIRONMENT directly -- never inferred from the guard's own failure output. Reading the guard's
// diagnostics to decide whether to skip would make the gate disable itself on precisely the
// regressions it exists to catch: a broken npm invocation, broken JSON parsing, or a mis-issued
// git call would all look like "the tool is missing" and silently skip every behavioral test.
// A restricted environment often HAS npm while npm cannot write its default cache, so `npm --version`
// succeeds and `npm pack` fails with EPERM. Point npm at a scratch cache instead, which lets the group
// actually RUN there rather than skip -- a gate that executes is worth more than one that opts out.
// Created only while the pack-guard group runs, and removed in a finally so a failing check does not
// leave it behind. Allocating it at module load would strand a cache directory under the system temp
// on every invocation of this file -- including the runs that skip the group entirely.
var NPM_CACHE = null;
function withScratchNpmCache(fn) {
  NPM_CACHE = fs.mkdtempSync(path.join(os.tmpdir(), "pki-npm-cache-"));
  try { return fn(); }
  finally {
    // A cleanup fault must not mask the group's verdict, and a leftover temp dir is not a test result.
    try { fs.rmSync(NPM_CACHE, { recursive: true, force: true }); } catch (_e) { /* best-effort */ }
    NPM_CACHE = null;
  }
}
// Every CASE variant of the key is removed before the scratch one is set. Windows treats environment
// names case-insensitively, so a parent that already exports NPM_CONFIG_CACHE (pointing at the very
// location that cannot be written) would survive alongside a lowercase addition and keep winning --
// leaving the group skipped in exactly the restricted environment this exists to let it run in.
function guardEnv() {
  var env = {};
  Object.keys(process.env).forEach(function (k) {
    if (k.toLowerCase() !== "npm_config_cache") env[k] = process.env[k];
  });
  env.npm_config_cache = NPM_CACHE;
  return withoutGlobalGitConfig(env, NPM_CACHE);
}
// A fixture repository answers for its own configuration alone. The developer's global git config
// would otherwise reach into every git call made in or about it: a `commit.gpgSign` that needs a
// key the test runner does not hold fails the fixture commit, and a `core.excludesFile` hides a
// fixture file from `check-ignore`. Git reads no global file when GIT_CONFIG_GLOBAL names one that
// does not exist, and no system file under GIT_CONFIG_NOSYSTEM.
function withoutGlobalGitConfig(env, dir) {
  env.GIT_CONFIG_GLOBAL = path.join(dir, "no-global-gitconfig");
  env.GIT_CONFIG_NOSYSTEM = "1";
  return env;
}
function toolAvailable(cmd) {
  var r = cp.spawnSync(cmd + " --version", [], { encoding: "utf8", shell: true });
  return !r.error && r.status === 0;
}

// Decided ONCE for the whole pack-guard group rather than inside each test: every one of them shells
// out to the same guard, so per-test skips would have to be repeated, and the test added next year
// would omit its copy and fail the suite in exactly the environment the skip exists to tolerate.
// The npm side probes the OPERATION the guard performs, not merely that a binary answers --version:
// an environment can have npm and still be unable to pack. The probe runs `npm pack` DIRECTLY rather
// than through the guard, so a regression inside the guard stays a test failure instead of being
// reclassified as an unavailable environment.
function packGuardRunnable() {
  if (!toolAvailable("git")) return false;
  var dir = makePackFixture(["keep.txt"], null);
  try {
    var r = cp.spawnSync("npm pack --dry-run --ignore-scripts --json", [], {
      cwd: dir, encoding: "utf8", shell: true, env: guardEnv(),
    });
    return !r.error && r.status === 0;
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function testPackGuardClean() {
  var dir = makePackFixture(["keep.txt"], null);
  try {
    var rv = runGuard(dir);
    check("no gitignored path: guard passes", rv.status === 0);
    check("no gitignored path: reports none gitignored", /none gitignored/.test(rv.stdout));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function testPackGuardRefusesIgnoredPath() {
  var dir = makePackFixture(["keep.txt", "generated.bin"], "generated.bin\n");
  try {
    var rv = runGuard(dir);
    check("a gitignored packed path fails the publish", rv.status === 1);
    check("the refusal names the gitignored path", /generated\.bin/.test(rv.stderr));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function testPackGuardAllowsNegationUnignored() {
  // `git check-ignore -v` prints negation matches with exit 0; a path whose
  // LAST matching rule is a `!`-negation is NOT ignored and must ship.
  var dir = makePackFixture(["secret-ok.txt"], "secret*\n!secret-ok.txt\n");
  try {
    var rv = runGuard(dir);
    check("a negation-unignored path passes", rv.status === 0);
    check("the pass names the negation rule", /negation/.test(rv.stdout));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function testPackGuardExemptsGeneratedSbom() {
  // sbom.cdx.json is gitignored on purpose (CI generates it just-in-time
  // before publish) and exempt from the guard.
  var dir = makePackFixture(["keep.txt", "sbom.cdx.json"], "sbom.cdx.json\n");
  try {
    var rv = runGuard(dir);
    check("the CI-generated sbom.cdx.json is exempt", rv.status === 0);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// ---- vendored SBOM builder (scripts/build-vendored-sbom.js) -------------

var sbom = require(path.join(ROOT, "scripts", "build-vendored-sbom.js"));

function testScopedPurlKeepsNamespaceSeparator() {
  // purl npm type: the scope is the namespace with '/' as the un-encoded
  // separator (pkg:npm/%40scope/name@v). Percent-encoding the separator
  // collapses namespace+name into one segment and breaks CVE/OSV matching.
  var scoped = sbom.purlFor({ version: "1.2.3", source: "https://registry.npmjs.org/@scope/name" }, "@scope/name");
  check("scoped npm purl keeps the namespace '/' literal", scoped === "pkg:npm/%40scope/name@1.2.3");
  var plain = sbom.purlFor({ version: "1.2.3", source: "npm" }, "name");
  check("unscoped npm purl unchanged", plain === "pkg:npm/name@1.2.3");
  var gh = sbom.purlFor({ version: "2.0.0", source: "https://github.com/owner/repo.git" }, "repo");
  check("github-source purl unchanged", gh === "pkg:github/owner/repo@2.0.0");
}

function testSbomHashesVerifiedAgainstDisk() {
  var tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pki-sbom-hash-"));
  try {
    var content = Buffer.from("vendored bundle bytes\n");
    fs.writeFileSync(path.join(tmp, "bundle.cjs"), content);
    var hex = crypto.createHash("sha256").update(content).digest("hex");

    // canonical files+hashes shape: matching on-disk bytes pass through.
    var ok = sbom.hashesFor({
      version: "1.0.0",
      files:  { main: "bundle.cjs" },
      hashes: { main: "sha256:" + hex },
    }, tmp);
    check("a matching recorded hash is emitted", ok.length === 1 && ok[0].alg === "SHA-256" && ok[0].content === hex);

    // tampered bytes: the recorded hash no longer matches — fail closed.
    fs.writeFileSync(path.join(tmp, "bundle.cjs"), "tampered\n");
    var mismatch = false;
    try {
      sbom.hashesFor({ version: "1.0.0", files: { main: "bundle.cjs" }, hashes: { main: "sha256:" + hex } }, tmp);
    } catch (e) { mismatch = /mismatch|match/.test(String(e && e.message)); }
    check("a recorded hash that mismatches the on-disk bytes throws", mismatch);

    // a recorded hash with no backing file is unverifiable — fail closed.
    var missing = false;
    try {
      sbom.hashesFor({ version: "1.0.0", files: { main: "gone.cjs" }, hashes: { main: "sha256:" + hex } }, tmp);
    } catch (e) { missing = e instanceof Error; }
    check("a recorded hash whose file is missing throws", missing);

    // bare entry.sha256 must be 64-hex.
    var badHex = false;
    try {
      sbom.hashesFor({ version: "1.0.0", sha256: "nothex" }, tmp);
    } catch (e) { badHex = /64-hex|hex/.test(String(e && e.message)); }
    check("a bare sha256 that is not 64-hex throws", badHex);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function testSbomEmptyManifestStillEmits() {
  // packages: {} is the native-first default — the script emits a valid
  // zero-component CycloneDX document rather than erroring.
  var rv = cp.spawnSync(process.execPath, [path.join(ROOT, "scripts", "build-vendored-sbom.js")],
    { cwd: ROOT, encoding: "utf8" });
  check("empty manifest: builder exits 0", rv.status === 0);
  var doc = parseJson(rv.stdout);
  check("empty manifest: valid CycloneDX doc with zero components",
    doc && doc.bomFormat === "CycloneDX" && Array.isArray(doc.components) && doc.components.length === 0);
}

// ---- SSDF attestation generator (scripts/generate-ssdf-attestation.js) --

function testSsdfAttestationRequiresCommit() {
  var script = path.join(ROOT, "scripts", "generate-ssdf-attestation.js");
  // GITHUB_SHA emptied: in CI the runner injects it, and the fail-closed
  // branch under test is the one with NO commit source at all.
  var bare = cp.spawnSync(process.execPath, [script, "--date", "2026-01-01T00:00:00Z"],
    { cwd: ROOT, encoding: "utf8", env: Object.assign({}, process.env, { GITHUB_SHA: "", SOURCE_DATE_EPOCH: "" }) });
  check("no commit source: generator fails closed", bare.status !== 0 && /commit/.test(bare.stderr));

  var ok = cp.spawnSync(process.execPath, [script, "--date", "2026-01-01T00:00:00Z", "--commit", "abc123"],
    { cwd: ROOT, encoding: "utf8", env: Object.assign({}, process.env, { GITHUB_SHA: "", SOURCE_DATE_EPOCH: "" }) });
  var doc = parseJson(ok.stdout);
  check("--commit: attestation carries the commit",
    ok.status === 0 && doc.software && doc.software.commit === "abc123");

  var env = cp.spawnSync(process.execPath, [script, "--date", "2026-01-01T00:00:00Z"],
    { cwd: ROOT, encoding: "utf8", env: Object.assign({}, process.env, { GITHUB_SHA: "def456", SOURCE_DATE_EPOCH: "" }) });
  var envDoc = parseJson(env.stdout);
  check("GITHUB_SHA: attestation carries the env commit",
    env.status === 0 && envDoc.software && envDoc.software.commit === "def456");
}

function run() {
  withScratchNpmCache(function () {
    if (packGuardRunnable()) {
      testPackGuardClean();
      testPackGuardRefusesIgnoredPath();
      testPackGuardAllowsNegationUnignored();
      testPackGuardExemptsGeneratedSbom();
    } else {
      console.log("  SKIP the pack-guard group: npm pack / git check-ignore cannot run in this environment");
    }
  });
  testScopedPurlKeepsNamespaceSeparator();
  testSbomHashesVerifiedAgainstDisk();
  testSbomEmptyManifestStillEmits();
  testSsdfAttestationRequiresCommit();
  testSpellingCanarySweepsARecycledPid();
  if (toolAvailable("git")) testWikiLastmodDatesEveryFileOnOneCalendar();
  else console.log("  SKIP the wiki-lastmod group: git cannot run in this environment");
  if (toolAvailable("git")) testChangelogDatesReadOneClock();
  else console.log("  SKIP the changelog-date group: git cannot run in this environment");
}

// ---- the changelog reads one clock -----------------------------------------------
//
// A tag's date is read as the committer epoch and rendered in UTC. Read as `%cd --date=short` it
// renders in whichever zone the committer was in, and the two disagree whenever a tag lands late
// in a negative-offset zone: three of this repository's own v0.8.x tags have a local day of
// 2026-09-19 and a UTC day of 2026-09-20. A CHANGELOG mixing the two reads as though a release
// shipped before the one it follows, which is what the wiki lastmod map was already fixed for.
function testChangelogDatesReadOneClock() {
  // The tracked renderer, not the operator-local `gen-changelog.js`, which a checkout does not
  // carry: both render the same entry and this is the copy every run has.
  var gen = require(path.join(ROOT, "scripts", "generate-changelog-entry.js"));
  var tags = cp.spawnSync("git", ["tag", "--list", "v*"], { cwd: ROOT, encoding: "utf8" });
  var list = String(tags.stdout || "").trim().split("\n").filter(Boolean);
  if (list.length === 0) { helpers.skip("no version tags in this checkout"); return; }

  // `%cd --date=short` renders in the zone the process is running in, so whether the two clocks
  // disagree is a fact about the RUNNER and not about the repository: on a UTC machine, which is
  // what CI is, they agree for every tag and the exercised-check below would fail although nothing
  // is wrong. The zone is therefore chosen here rather than inherited, and both directions are
  // tried so a tag at any hour of the UTC day can disagree with one of them.
  var ZONES = ["America/Los_Angeles", "Asia/Tokyo"];
  function localDay(tag, zone) {
    return String(cp.spawnSync("git", ["log", "-1", "--format=%cd", "--date=short", tag],
      { cwd: ROOT, encoding: "utf8", env: Object.assign({}, process.env, { TZ: zone }) }).stdout || "").trim();
  }

  var disagreed = 0, wrong = 0;
  list.forEach(function (tag) {
    var epoch = String(cp.spawnSync("git", ["log", "-1", "--format=%ct", tag], { cwd: ROOT, encoding: "utf8" }).stdout || "").trim();
    if (!/^\d+$/.test(epoch)) return;
    var utc = new Date(Number(epoch) * 1000).toISOString().slice(0, 10);
    if (ZONES.some(function (z) { return localDay(tag, z) !== utc; })) disagreed += 1;
    if (gen.tagDate(tag.replace(/^v/, "")) !== utc) wrong += 1;
  });
  check("every tag's changelog date is the UTC day of its commit", wrong === 0);
  // The vector only means something where the two clocks actually differ, which is what the forced
  // zones above arrange. A history in which no tag disagrees with either of them would leave the
  // rule unasked, so that is recorded as a skip rather than passing silently.
  if (disagreed > 0) {
    check("and a tag's local and UTC days differ under a chosen zone, so the rule was exercised",
      disagreed > 0);
  } else {
    helpers.skip("no tag in this history falls on a different day in either forced zone");
  }

  // A release note may pin its own date, which overrides the tag. A pinned date that disagrees
  // with the tag it ships under is how the changelog came to carry five entries dated five days
  // after the commits that shipped them.
  var notesDir = path.join(ROOT, "release-notes");
  var mismatched = [];
  fs.readdirSync(notesDir).forEach(function (f) {
    var m = /^v(\d+\.\d+\.\d+)\.json$/.exec(f);
    if (!m) return;
    var doc = JSON.parse(fs.readFileSync(path.join(notesDir, f), "utf8"));
    if (!doc.date) return;
    var tagged = gen.tagDate(m[1]);
    if (tagged !== null && doc.date !== tagged) mismatched.push(f + " pins " + doc.date + ", its tag is " + tagged);
  });
  check("no release note pins a date its own tag disagrees with (" + mismatched.join("; ") + ")",
    mismatched.length === 0);

  // And the rendered result reads forward: an entry listed above an older one carries a date that
  // is not earlier than it. A reader scanning the file takes the order as chronological.
  var rows = [];
  fs.readFileSync(path.join(ROOT, "CHANGELOG.md"), "utf8").split("\n").forEach(function (line) {
    var m2 = /^## v(\S+) . (\d{4}-\d{2}-\d{2})/.exec(line);
    if (m2) rows.push({ v: m2[1], d: m2[2] });
  });
  var backward = [];
  for (var i = 1; i < rows.length; i++) {
    if (rows[i].d > rows[i - 1].d) backward.push("v" + rows[i - 1].v + " " + rows[i - 1].d + " above v" + rows[i].v + " " + rows[i].d);
  }
  check("the changelog reads forward, newest first (" + backward.join("; ") + ")", backward.length === 0);
  check("and it has entries to read", rows.length > 100);

  // Requiring the generator must not write the file: a test that regenerates the CHANGELOG would
  // mask a drift the release gate exists to catch.
  var before = fs.statSync(path.join(ROOT, "CHANGELOG.md")).mtimeMs;
  var renderer = path.join(ROOT, "scripts", "generate-changelog-entry.js");
  delete require.cache[require.resolve(renderer)];
  require(renderer);
  check("requiring the renderer writes nothing",
    fs.statSync(path.join(ROOT, "CHANGELOG.md")).mtimeMs === before);
}

// ---- wiki lastmod map: one calendar for a committed file and a modified one ------------
//
// The map dates a committed file from its commit and a modified file from today, and the release
// itself is dated in UTC. A commit made in the evening west of Greenwich sits on one calendar day
// by its committer offset and on the next by UTC; dating it by the offset put a file committed
// at 17:43 -07:00 on the 11th beside a file modified minutes later on the 12th, and a later cut
// that touched the first file moved its date backward. Both dates come from the UTC calendar.
function testWikiLastmodDatesEveryFileOnOneCalendar() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), "pki-wiki-lastmod-"));
  var env = withoutGlobalGitConfig(Object.assign({}, process.env, {
    GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid",
    GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid",
    GIT_AUTHOR_DATE: "2026-09-11T17:43:02-07:00", GIT_COMMITTER_DATE: "2026-09-11T17:43:02-07:00",
  }), dir);
  function git(args) {
    var rv = cp.spawnSync("git", args, { cwd: dir, encoding: "utf8", env: env });
    if (rv.error || rv.status !== 0) throw new Error("wiki-lastmod fixture: git " + args.join(" ") + " failed: " + (rv.error ? rv.error.message : rv.stderr));
  }
  try {
    git(["init", "-q"]);
    fs.mkdirSync(path.join(dir, "lib"));
    fs.mkdirSync(path.join(dir, "examples", "wiki"), { recursive: true });
    fs.writeFileSync(path.join(dir, "lib", "committed.js"), "module.exports = 1;\n");
    git(["add", "lib/committed.js"]);
    git(["commit", "-q", "-m", "one"]);
    fs.writeFileSync(path.join(dir, "lib", "modified.js"), "module.exports = 2;\n");
    fs.writeFileSync(path.join(dir, "package.json"), "{}\n");
    var run = cp.spawnSync(process.execPath, [path.join(ROOT, "scripts", "gen-wiki-lastmod.js"), dir], { cwd: ROOT, encoding: "utf8", env: env });
    var out = path.join(dir, "examples", "wiki", "page-lastmod.json");
    check("the lastmod generator accepts a repository root, exits clean and writes that root's map",
          run.status === 0 && fs.existsSync(out));
    var map = fs.existsSync(out) ? parseJson(fs.readFileSync(out, "utf8")) : {};
    var todayUtc = new Date().toISOString().slice(0, 10);
    check("a file committed at 17:43 -07:00 on the 11th is dated the 12th, the UTC day the release is dated on",
          map["lib/committed.js"] === "2026-09-12");
    check("a file modified in the working tree is dated today in UTC", map["lib/modified.js"] === todayUtc);
    check("the package.json the home page reads its version and Node floor from is dated", map["package.json"] === todayUtc);
    check("the committed date never exceeds the modified one on the shared calendar",
          typeof map["lib/committed.js"] === "string" && map["lib/committed.js"] <= map["lib/modified.js"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---- spelling gate: a probe left under a pid the OS later reassigns -------------
//
// The gate writes a probe named for its own pid, proves the file set it reads includes an
// untracked file, and removes it. A run killed in between leaves the probe behind, and an
// operating system reassigns pids: a later run can draw the same number. Treating a probe bearing
// "my" pid as this run's own then deadlocked the gate -- it refused to overwrite the file and
// failed every invocation until somebody deleted it by hand.
//
// A pid cannot be predicted from outside, so the probe is planted from INSIDE the process that
// then loads the gate: same pid by construction, which is the case the sweep has to decide.
//
// What is asserted is the SWEEP, never the gate's exit status. The gate exits non-zero for a
// spelling finding, and for an environment with no `git` on PATH at all -- the container image
// this suite also runs in is one. Asserting a clean exit would make an unrelated environmental
// failure read as a defect in this sweep, and the sweep's own answer is whether the file survived
// and whether the gate refused to overwrite it.
function testSpellingCanarySweepsARecycledPid() {
  var gate = path.join(ROOT, "scripts", "check-spelling-consistency.js").replace(/\\/g, "/");
  var child = [
    "var fs=require('fs');",
    "var planted=" + JSON.stringify(ROOT.replace(/\\/g, "/")) +
      "+'/check-spelling-canary-'+process.pid+'.js';",
    "fs.writeFileSync(planted, 'module.exports = 1;\\n');",
    "process.stderr.write('PLANTED '+planted+'\\n');",
    "require(" + JSON.stringify(gate) + ");"
  ].join("");
  var run = cp.spawnSync(process.execPath, ["-e", child], { cwd: ROOT, encoding: "utf8" });
  var both = String(run.stderr || "") + String(run.stdout || "");
  var plantedPath = ((both.match(/PLANTED (.+)/) || [])[1] || "").trim();
  var survived = plantedPath ? fs.existsSync(plantedPath) : true;
  if (plantedPath && survived) fs.rmSync(plantedPath, { force: true });

  check("the spelling gate plants and reports its probe path", plantedPath !== "");
  check("a probe bearing a reused pid is swept rather than taken for this run's own", !survived);
  check("and the gate never reports the file as one it will not overwrite",
        !/already exists and does not hold/.test(both));

  // The sweep reads the file before removing it, and now retries that read over a budget, because a
  // sync-and-scan client can hold a brand-new file for tens of milliseconds and a single failed
  // attempt kept it -- after which every run in that checkout refused to overwrite it. The budget
  // must not cost the safety rule the read exists for: a file parked at that path by a developer
  // holds something else, and is kept and reported rather than deleted.
  // Planted from INSIDE the process that then loads the gate, like the sweep case above: the name
  // has to carry the gate's own pid for the sweep to reach the content test at all.
  var PARKED_BODY = "module.exports = 'a developer parked this here';\n";
  var parkedChild = [
    "var fs=require('fs');",
    "var parked=" + JSON.stringify(ROOT.replace(/\\/g, "/")) +
      "+'/check-spelling-canary-'+process.pid+'.js';",
    "fs.writeFileSync(parked, " + JSON.stringify(PARKED_BODY) + ");",
    "process.stderr.write('PARKED '+parked+'\\n');",
    "require(" + JSON.stringify(gate) + ");"
  ].join("");
  var kept = cp.spawnSync(process.execPath, ["-e", parkedChild], { cwd: ROOT, encoding: "utf8" });
  var keptOut = String(kept.stderr || "") + String(kept.stdout || "");
  var parked = ((keptOut.match(/PARKED (.+)/) || [])[1] || "").trim();
  var stillThere = parked ? fs.existsSync(parked) : false;
  var keptBody = stillThere ? fs.readFileSync(parked, "utf8") : "";
  if (parked) fs.rmSync(parked, { force: true });
  check("a file parked at the probe path holding something else is kept, with its bytes untouched",
        stillThere && keptBody === PARKED_BODY);
  check("and the gate says so rather than running on",
        /already exists and does not hold/.test(keptOut) && kept.status !== 0);

  runCodexVerdict();
}

// ---- Codex review verdict (scripts/codex-verdict.js) ----

/* The merge gate asks whether Codex has reviewed the pushed head, and one of its two answers comes
   from Codex's summary comment. That comment is edited in place and names the commit it is CURRENTLY
   working on, so the head's sha appearing in it is not a verdict: while a review is in flight the row
   carrying that sha reads `**Running**`. Accepting the sha alone reported a reviewed head three
   minutes after a push-fix on PR #372, and the thread gate behind it then read the findings of the
   PREVIOUS head. The bodies below are the real ones, trimmed: the first is what the gate accepted at
   08:48:22Z, where the newest actual review predated the head by 79 minutes. */
function runCodexVerdict() {
  var verdict = require(path.join(ROOT, "scripts", "codex-verdict.js"));
  var HEAD = "69e93a81d48057e3d5a53a7fef6bad6c13addb09";

  var running = "<!-- codex-pull-request-review-summary -->\n\n## Codex Review Summary\n\n" +
    "| Review | Status | Commit | Review trigger |\n| --- | --- | --- | --- |\n" +
    "| Code Review | **Running** since <relative-time datetime=\"2026-10-03T08:48:22.750230Z\">" +
    "2026-10-03T08:48:22.750230Z</relative-time> | `69e93a8` | Manual request |\n";
  check("a summary naming the head while the review is still running is not a verdict",
        verdict.commentReportsFinishedReview(running, HEAD) === false);

  var finished = "<!-- codex-pull-request-review-summary -->\n\n## Codex Review Summary\n\n" +
    "| Review | Status | Commit | Review trigger |\n| --- | --- | --- | --- |\n" +
    "| Code Review | **Completed** | `69e93a8` | Manual request |\n";
  check("CONTROL the same summary reporting a finished review of that head is a verdict",
        verdict.commentReportsFinishedReview(finished, HEAD) === true);

  /* The abbreviation length is Codex's: the prose verdict prints ten characters where the table
     prints seven, so both have to be read as prefixes rather than at a fixed width. */
  check("a ten-character abbreviation of the head is read as well as a seven-character one",
        verdict.commentReportsFinishedReview("No findings for 69e93a81d4.", HEAD) === true);
  check("and a sha that is not this head's prefix is not accepted",
        verdict.commentReportsFinishedReview("No findings for 2edc47ba909.", HEAD) === false);

  /* The list arm reads only the reviewer's own comments, so a human quoting the head does not stand
     in for a review of it. Which login counts is the caller's to say, and the gate passes its own, so
     the vector supplies one of its own rather than naming a service. */
  var REVIEWER = "the-review-bot";
  function isReviewer(login) { return login === REVIEWER; }
  check("a comment from anyone else is not a review, whatever sha it quotes",
        verdict.anyCommentReportsFinishedReview(
          [{ author: { login: "dotCooCoo" }, body: "pushed 69e93a81d4, please review" }],
          HEAD, isReviewer) === false);
  check("CONTROL the same body from the reviewer is read",
        verdict.anyCommentReportsFinishedReview(
          [{ author: { login: REVIEWER }, body: "reviewed 69e93a81d4" }],
          HEAD, isReviewer) === true);
  check("an empty head is never satisfied, so a missing sha cannot read as reviewed",
        verdict.commentReportsFinishedReview("reviewed 69e93a81d4", "") === false);
}

module.exports = { run: run };

if (require.main === module) {
  Promise.resolve().then(run).then(
    function () { console.log("CHECKS " + helpers.getChecks()); },
    function (e) { console.error(helpers.formatErr(e)); process.exit(1); }
  );
}
