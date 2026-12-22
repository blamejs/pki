#!/bin/bash -eu
#
# ClusterFuzzLite / OSS-Fuzz build script for @blamejs/pki.
#
# Wires every `fuzz/<name>.fuzz.js` harness into a libFuzzer-shaped
# runnable via the base-builder-javascript image's
# `compile_javascript_fuzzer` helper. The matching
# `fuzz/<name>_seed_corpus/` directory is zipped into the seed corpus
# the engine bootstraps from.
#
# Local debug:
#   docker build -f .clusterfuzzlite/Dockerfile -t pkijs-cflite .
#   docker run --rm -it pkijs-cflite bash -c 'bash $SRC/build.sh'

# The shebang's flags do not apply when the script is run as `bash build.sh`, so they are set here:
# the build stops at the first failing command.
set -eu

cd "$SRC/pkijs"

# The Dockerfile puts the pinned Node release at /opt/node, first on PATH.
# The build stops here if the Node on PATH is older than the toolkit's
# minimum, so no target is compiled against the base image's Node 20.
PKIJS_NODE_HOME="${PKIJS_NODE_HOME:-/opt/node}"
node -e '
  var want = require("./package.json").engines.node.replace(/^>=\s*/, "").split(".").map(Number);
  var have = process.versions.node.split(".").map(Number);
  for (var i = 0; i < 3; i++) {
    if (have[i] > want[i]) process.exit(0);
    if (have[i] < want[i]) {
      console.error("[pkijs build] Node " + process.versions.node + " is older than the required " + want.join("."));
      process.exit(1);
    }
  }
'
echo "[pkijs build] building with Node $(node --version) from $(command -v node)"

# Install the harness workspace's pinned jazzer.js at the repo root before
# compiling. compile_javascript_fuzzer generates each wrapper to resolve
# @jazzer.js/core from the project's node_modules ($OUT/pkijs/node_modules,
# copied from here). The install is `npm ci` against fuzz/package-lock.json,
# the single source of the jazzer pin, which checks every package against its
# recorded integrity hash. The installed tree is then moved to the repo root,
# where the wrappers and the $OUT copy resolve it.
npm ci --prefix fuzz --omit=dev --no-audit --no-fund
rm -rf node_modules
mv fuzz/node_modules node_modules

# The pinned Node is copied into the project directory before the first
# compile_javascript_fuzzer call, which copies the project to $OUT/pkijs, so
# the runtime travels with the targets to the image that runs them.
rm -rf node-runtime
cp -a "$PKIJS_NODE_HOME" node-runtime

# Stage every harness into $OUT/<base>.fuzz. compile_javascript_fuzzer
# resolves the module via Node's normal resolution from the repo root,
# so `require("..")` in each harness picks up the toolkit entry point.
# Jazzer's default async mode awaits a harness that returns a promise and runs a synchronous one
# unchanged. Many harnesses here are async (the verify, sign, decrypt and MCP targets), and --sync
# would block the event loop before their promise settles, so no target is compiled with --sync.
for fuzzer in fuzz/*.fuzz.js; do
  base=$(basename "$fuzzer" .fuzz.js)
  echo "[pkijs build] compiling $base"
  compile_javascript_fuzzer pkijs "$fuzzer"

  # The helper's wrapper starts jazzer.js through the `node` on the runner's
  # PATH. It is replaced with one that runs the copied Node 26 runtime.
  # The LLVMFuzzerTestOneInput comment line is what check_build looks for.
  cat > "$OUT/${base}.fuzz" <<EOF
#!/bin/bash
# LLVMFuzzerTestOneInput so that the wrapper script is recognized as a fuzz target for 'check_build'.
project_dir=\$(dirname "\$0")/pkijs
export PATH="\$project_dir/node-runtime/bin:\$PATH"
exec "\$project_dir/node-runtime/bin/node" "\$project_dir/node_modules/@jazzer.js/core/dist/cli.js" "\$project_dir/$fuzzer" \$JAZZERJS_EXTRA_ARGS -- "\$@"
EOF
  chmod +x "$OUT/${base}.fuzz"

  # Zip the seed corpus if it exists, named after the compiled wrapper so
  # OSS-Fuzz / ClusterFuzzLite attaches it. compile_javascript_fuzzer derives
  # the wrapper name with `basename -s .js` (strips only `.js`), so
  # fuzz/<base>.fuzz.js -> $OUT/<base>.fuzz, and the corpus must be
  # $OUT/<base>.fuzz_seed_corpus.zip (not <base>_seed_corpus.zip).
  seed_dir="fuzz/${base}_seed_corpus"
  if [ -d "$seed_dir" ]; then
    echo "[pkijs build] packaging seed corpus for ${base}.fuzz"
    ( cd "$seed_dir" && zip -q -r "$OUT/${base}.fuzz_seed_corpus.zip" . )
  fi
done

echo "[pkijs build] done: $(find "$OUT" -mindepth 1 -maxdepth 1 | wc -l) artifacts in \$OUT"
