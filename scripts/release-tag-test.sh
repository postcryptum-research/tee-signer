#!/usr/bin/env bash
# The cases of scripts/release-tag.sh, in a throwaway clone (CI runs this on every pull request).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
git clone -q "$ROOT" "$T/r"; rm -rf "$T/r/releases" "$T/r/scripts"; cp -r "$ROOT/releases" "$ROOT/scripts" "$T/r/"; cd "$T/r"
git config user.name test; git config user.email test@example.invalid; git config commit.gpgsign false; git config tag.gpgsign false
git tag -l | xargs -r git tag -d >/dev/null          # the clone starts with no tag placed
git add -A; git commit -qm "the tree under test" --allow-empty
V=$(grep -m1 '^version' core/Cargo.toml | cut -d'"' -f2); R=releases/v$V.md
[ -s "$R" ] || echo "notes" > "$R"; find releases -name '*.md' ! -name "v$V.md" -delete
ok() { echo "  PASS $1"; }; bad() { echo "  FAIL $1"; exit 1; }
refuses() { if scripts/release-tag.sh >/dev/null 2>"$T/err"; then bad "$1 (accepted)"; else grep -q "$2" "$T/err" && ok "$1" || bad "$1 (wrong reason: $(cat "$T/err"))"; fi; }

[ "$(scripts/release-tag.sh)" = "tag=v$V" ] && ok "the check names the declared tag and places nothing" || bad "check"
[ -z "$(git tag -l)" ] || bad "the check placed a tag"
H=$(git rev-parse HEAD)
[ "$(scripts/release-tag.sh --apply "$H")" = "tag=v$V" ] && [ "$(git rev-parse "v$V^{commit}")" = "$H" ] && [ "$(git cat-file -t "v$V")" = "tag" ] \
  && ok "--apply places an annotated tag on the given commit" || bad "apply"
git commit -qm "a later commit" --allow-empty
[ "$(scripts/release-tag.sh --apply HEAD)" = "tag=" ] && [ "$(git rev-parse "v$V^{commit}")" = "$H" ] && ok "a placed tag is never moved; nothing left to place" || bad "moved"
cp "$R" releases/v9.9.8-pre-internal-audit.md
[ "$(scripts/release-tag.sh)" = "tag=v9.9.8-pre-internal-audit" ] && ok "an audit tag is declared the same way (no version check)" || bad "audit tag"
cp "$R" releases/v9.9.9-pre-external-audit.md; refuses "two undeclared tags in one merge" "more than one"; rm releases/v9.9.9-pre-external-audit.md releases/v9.9.8-pre-internal-audit.md
cp "$R" releases/latest.md;  refuses "a file not named for a tag" "not named for a tag"; rm releases/latest.md
cp "$R" releases/v9.9.9-rc1.md; refuses "a suffix the procedure does not know" "not named for a tag"; rm releases/v9.9.9-rc1.md
: > releases/v9.9.9.md; refuses "empty release notes" "is empty"; rm releases/v9.9.9.md
cp "$R" releases/v9.9.9.md; refuses "a release whose crates are at another version" "is not at 9.9.9"; rm releases/v9.9.9.md
echo "release-tag: ALL PASS"
