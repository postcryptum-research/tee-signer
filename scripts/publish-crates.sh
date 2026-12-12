#!/usr/bin/env bash
# The crates.io copy of the core: `core/` (`signer-core` in this repository), published as `tee-signer`
# (docs/RELEASES.md, "The names" and "Publishing").
#
#   scripts/publish-crates.sh                          check: package and build the copy of HEAD, upload nothing
#   VERSION=0.1.0 scripts/publish-crates.sh            the check, of the commit the tag v0.1.0 is on
#   VERSION=0.1.0 scripts/publish-crates.sh --publish  upload it (the owner's step: after `cargo login`, or the workflow)
#   CARGO="cargo +1.92.0" scripts/publish-crates.sh    a pinned toolchain
#   further arguments go to cargo publish (`--no-verify` for an upload whose check already built the same copy)
#
# The sources come from the commit the tag is on, never from the working tree: a version can be yanked but never
# deleted, so only a release is published (docs/RELEASES.md). The crate's page (packaging/crates/tee-signer/README.md)
# comes from the commit this script runs at; both commits are recorded in the published manifest.
#
# What the copy changes, and why:
# - the name `tee-signer`: `signer-core` on crates.io is an unrelated crate; the library is `tee_signer`;
# - one version, the release's; the check runs under a number that is never published;
# - no `publish = false`; the crate's page, repository, keywords and categories;
# - no `hollow-test` feature: it exists for the mutation suite only, and its code compiles out without it;
# - no integration tests, and so no dev-dependencies: the tests name the library `signer_core` and stay in the
#   repository with their vectors.
set -euo pipefail
MODE=""
if [ "${1:-}" = "--publish" ]; then MODE="--publish"; shift; fi
if [ "$MODE" = "--publish" ] && [ -z "${VERSION:-}" ]; then
  echo "give the version to publish: VERSION=x.y.z scripts/publish-crates.sh --publish" >&2
  exit 1
fi
root="$(git rev-parse --show-toplevel)"
here="$(git -C "$root" rev-parse HEAD)"
if [ -n "$(git -C "$root" status --porcelain -- packaging/crates scripts/publish-crates.sh)" ]; then
  echo "uncommitted changes under packaging/crates or in this script: commit them first" >&2
  exit 1
fi
if [ -n "${VERSION:-}" ]; then
  [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-pre\.[0-9]+)?$ ]] || { echo "not a release number: $VERSION" >&2; exit 1; }
  source="$(git -C "$root" rev-parse --verify --quiet "refs/tags/v$VERSION^{commit}")" \
    || { echo "no tag v$VERSION here: only a release is published (git fetch --tags)" >&2; exit 1; }
else
  VERSION="0.0.0-check"
  source="$here"
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git -C "$root" archive "$source" core | tar -x -C "$work"
git -C "$root" archive "$here" packaging/crates/tee-signer/README.md | tar -x -C "$work"
crate="$work/tee-signer"
mv "$work/core" "$crate"
rm -rf "$crate/tests"
cp "$work/packaging/crates/tee-signer/README.md" "$crate/README.md"

python3 - "$crate/Cargo.toml" "$VERSION" "$source" "$here" <<'PY'
import re, sys
path, version, source, here = sys.argv[1:]
s = open(path).read()

def sub(old, new):
    global s
    n = len(re.findall(old, s, flags=re.M))
    if n != 1:
        sys.exit(f"core/Cargo.toml: expected one match of {old!r}, found {n}")
    s = re.sub(old, new, s, flags=re.M)

sub(r'^name = "signer-core"$', 'name = "tee-signer"')
sub(r'^version = "[^"]+"$', f'version = "{version}"')
sub(r'^publish = false\n', '')
sub(r'^(description = .*)$',
    r'\1\n'
    'readme = "README.md"\n'
    'repository = "https://github.com/postcryptum-research/tee-signer"\n'
    'homepage = "https://github.com/postcryptum-research/tee-signer"\n'
    'keywords = ["bitcoin", "psbt", "sgx", "btcpay", "signer"]\n'
    'categories = ["cryptography::cryptocurrencies", "no-std"]')
sub(r'^hollow-test = \[.*\]\n', '')
sub(r'^\[dev-dependencies\]\n(?:[^\[\n].*\n)*\n?', '')
# the feature's code compiles out; the name stays known to the compiler, so the build says nothing about it
sub(r'^\[lints\.clippy\]$',
    '[lints.rust]\nunexpected_cfgs = { level = "warn", check-cfg = [\'cfg(feature, values("hollow-test"))\'] }\n\n'
    '[lints.clippy]')
s += f'\n[package.metadata.source]\ncommit = "{source}"\npackaging = "{here}"\n'
open(path, "w").write(s)
print(f"copy assembled: tee-signer {version}, sources from {source}, page from {here}")
PY

cd "$crate"
if [ "$MODE" = "--publish" ]; then
  ${CARGO:-cargo} publish --allow-dirty "$@"
else
  ${CARGO:-cargo} publish --allow-dirty --dry-run "$@"
fi
