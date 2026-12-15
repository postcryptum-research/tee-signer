#!/usr/bin/env bash
# The dependency advisories of every lock file in the repository (issue #76, C-R18-12): `cargo audit` on each, compared
# with the accepted list in scripts/advisories-accepted.tsv. Fails on a vulnerability, an unmaintained/unsound notice or
# a yanked version that is not listed there with its reason, and on a listed line that matches nothing any more.
# Needs cargo-audit (CI installs 0.23.0) and the network (the advisory database and the registry index).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
ACCEPTED=scripts/advisories-accepted.tsv
LOCKS=(core/Cargo.lock enclave/rcore/Cargo.lock host/signerd/Cargo.lock owner/owner-cli/Cargo.lock fuzz/Cargo.lock tools/seed-leak-vector/Cargo.lock)
# a lock file added to the tree and not to the list above is a gap, not a pass
while IFS= read -r f; do
  f=${f#./}; case " ${LOCKS[*]} " in *" $f "*) ;; *) echo "!! $f is not in the list of scripts/cargo-audit.sh"; exit 1;; esac
done < <(find . -name Cargo.lock -not -path '*/target/*' -not -path './.local/*' -not -path './.git/*')
rc=0
for lock in "${LOCKS[@]}"; do
  out=$(mktemp)
  cargo audit --json -f "$lock" > "$out" 2>/dev/null
  python3 - "$lock" "$out" "$ACCEPTED" <<'PY' || rc=1
import json, sys
lock, out, accepted = sys.argv[1:4]
try:
    d = json.load(open(out))
except Exception as e:
    print(f"!! {lock}: cargo audit gave no report ({e})"); sys.exit(1)
found = {}
for v in d["vulnerabilities"]["list"]:
    found.setdefault(v["advisory"]["id"], set()).add(f'{v["package"]["name"]} {v["package"]["version"]}')
for kind, items in (d.get("warnings") or {}).items():
    for w in items:
        p = w["package"]; adv = w.get("advisory")
        key = adv["id"] if adv else f'{kind}:{p["name"]}@{p["version"]}'
        found.setdefault(key, set()).add(f'{p["name"]} {p["version"]} ({kind})')
listed = {}
for line in open(accepted):
    if line.startswith("#") or not line.strip(): continue
    f = line.rstrip("\n").split("\t")
    if len(f) != 4 or not f[3].strip(): print(f"!! {accepted}: a line without its four fields: {line!r}"); sys.exit(1)
    if f[0] == lock: listed[f[1]] = (f[2], f[3])
bad = False
for k in sorted(found):
    if k in listed: print(f"   accepted  {lock}: {k} {', '.join(sorted(found[k]))} — {listed[k][1]}")
    else: print(f"!! NOT LISTED {lock}: {k} {', '.join(sorted(found[k]))}"); bad = True
for k in sorted(set(listed) - set(found)):
    print(f"!! STALE line in {accepted}: {lock} {k} ({listed[k][0]}) matches nothing now — remove it"); bad = True
if not found: print(f"   clean     {lock}")
sys.exit(1 if bad else 0)
PY
  rm -f "$out"
done
[ "$rc" = 0 ] && echo "advisories: every finding is on the accepted list, and the list has no stale line" || echo "advisories: FAILED"
exit "$rc"
