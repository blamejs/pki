# ClusterFuzzLite build image for @blamejs/pki.
#
# Inherits from oss-fuzz's JavaScript base-builder (libFuzzer and the
# compile_javascript_fuzzer helper pre-installed). The image copies the
# toolkit source and harnesses, and build.sh wires each fuzz target into
# a libFuzzer-shaped runnable.
#
# This directory is the ClusterFuzzLite / OSS-Fuzz integration spec. The
# fuzzing that runs in CI drives jazzer.js directly
# (`.github/workflows/cflite_*.yml`), because the CFLite v1 action image
# refuses JavaScript projects. OpenSSF Scorecard's Fuzzing check reads
# this Dockerfile.
#
# The base is digest-pinned (Dependabot bumps it via the docker ecosystem
# entry for /.clusterfuzzlite).
FROM gcr.io/oss-fuzz-base/base-builder-javascript@sha256:5fb71ba2a032b92cd6340653fb97eea5690ac9e4faf378ca9785fa0d8ec5c756

# The base image ships Node 20, and the toolkit and its harnesses require
# Node 26.15.0 or later (package.json `engines`). The pinned release is
# downloaded from nodejs.org, checked against the SHA-256 that
# https://nodejs.org/dist/v26.15.0/SHASUMS256.txt publishes for
# node-v26.15.0-linux-x64.tar.gz, and unpacked to /opt/node, which is
# first on PATH for the build. build.sh copies it next to the compiled
# targets, and each target's wrapper runs it.
ENV PKIJS_NODE_VERSION=26.15.0
ENV PKIJS_NODE_SHA256=a531f5c08156828506cb0db029ef0ed4c4411482a2961763bcb1408ff2dbc0c0
RUN curl -fsSL -o /tmp/node.tar.gz \
      "https://nodejs.org/dist/v${PKIJS_NODE_VERSION}/node-v${PKIJS_NODE_VERSION}-linux-x64.tar.gz" \
 && echo "${PKIJS_NODE_SHA256}  /tmp/node.tar.gz" | sha256sum -c - \
 && mkdir -p /opt/node \
 && tar -xzf /tmp/node.tar.gz -C /opt/node --strip-components=1 --no-same-owner \
 && rm /tmp/node.tar.gz \
 && /opt/node/bin/node --version
ENV PATH=/opt/node/bin:$PATH

# The whole repo is the fuzzed project: each harness require("..")s the
# toolkit root, which ships zero npm runtime dependencies.
COPY . $SRC/pkijs

# Build script wires compile_javascript_fuzzer for each harness.
COPY .clusterfuzzlite/build.sh $SRC/

WORKDIR $SRC/pkijs
