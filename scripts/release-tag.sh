#!/usr/bin/env bash
# The tag of a release is decided in a pull request and placed by CI (the owner's rule, 2026-12-07; docs/RELEASES.md).
# A pull request declares a tag by adding releases/<tag>.md — the release notes. This script finds the one declared
# tag that does not exist yet and, with --apply (the release workflow, on the merge to main), creates it as an
# annotated tag on the given commit. Without --apply it only checks and prints (the pull request's CI).
#   release-tag.sh [--apply] [<commit>]        prints: "tag=<tag>" or "tag="
# Refuses: a file name that is not a tag of this project; more than one undeclared tag in one merge; a product
# crate or the plugin whose version is not the release's. An existing tag is never touched.
set -euo pipefail
cd "$(dirname "$0")/.."
APPLY=0; [ "${1:-}" = "--apply" ] && { APPLY=1; shift; }
COMMIT=${1:-HEAD}
RE='^v[0-9]+\.[0-9]+\.[0-9]+(-(pre-internal-audit|pre-external-audit|post-external-audit))?$'
NEW=()
for f in releases/*.md; do
  [ -e "$f" ] || continue
  t=$(basename "$f" .md)
  [[ "$t" =~ $RE ]] || { echo "release-tag: $f is not named for a tag of this project (docs/RELEASES.md)" >&2; exit 1; }
  [ -s "$f" ] || { echo "release-tag: $f is empty" >&2; exit 1; }
  git rev-parse -q --verify "refs/tags/$t" >/dev/null || NEW+=("$t")
done
[ "${#NEW[@]}" -le 1 ] || { echo "release-tag: more than one tag declared and not yet placed: ${NEW[*]}" >&2; exit 1; }
[ "${#NEW[@]}" -eq 1 ] || { echo "tag="; exit 0; }
TAG=${NEW[0]}
if [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then   # a release: every product version is the release's
  V=${TAG#v}
  for m in core/Cargo.toml enclave/rcore/Cargo.toml host/signerd/Cargo.toml owner/owner-cli/Cargo.toml; do
    grep -m1 '^version' "$m" | grep -q "\"$V\"" || { echo "release-tag: $m is not at $V" >&2; exit 1; }
  done
  grep -q "<Version>$V</Version>" btcpay/BTCPayServer.Plugins.TeeSigner/BTCPayServer.Plugins.TeeSigner.csproj \
    || { echo "release-tag: the plugin is not at $V" >&2; exit 1; }
fi
if [ "$APPLY" = 1 ]; then
  git tag -a "$TAG" "$COMMIT" -m "$TAG — declared by releases/$TAG.md, placed by CI on the merge to main"
fi
echo "tag=$TAG"
