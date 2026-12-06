#!/usr/bin/env bash
# Run ON the Hetzner box: assemble the T2 sidecar image from a pinned build's outputs
# (docker/build-enclave.sh → $OUT) and save it as a tarball to ship to the node.
#   ./build-signerd-image-t2.sh ~/tee-signer-out/build-1 [tag]
set -euo pipefail
OUT=${1:?build output dir}; TAG=${2:-tee-signer/signerd:t2}
CTX=$(mktemp -d); trap 'rm -rf "$CTX"' EXIT
cp "$OUT"/{signerd,dcap-quote-helper,enclave.signed.so,MANIFEST} "$CTX/"
cp "$(dirname "$0")/Dockerfile.signerd-t2" "$CTX/Dockerfile"
# NO_CACHE=1: rebuild every layer — the rule for an image that is to be shipped (a cached layer is an old layer)
docker build ${NO_CACHE:+--no-cache} -t "$TAG" "$CTX"
docker save "$TAG" | gzip > "$OUT/signerd-t2-image.tar.gz"
"$(dirname "$0")/image-files.sh" "$TAG" > "$OUT/signerd-t2-image.files.sha256"
echo "built $TAG; tarball $OUT/signerd-t2-image.tar.gz ($(du -h "$OUT/signerd-t2-image.tar.gz" | cut -f1)); MRENCLAVE per $OUT/sigstruct.dump; per-file list $OUT/signerd-t2-image.files.sha256 (sha256 $(sha256sum "$OUT/signerd-t2-image.files.sha256" | cut -c1-16)…)"
