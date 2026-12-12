#!/usr/bin/env bash
# The pointer packages hold names and do nothing (docs/RELEASES.md, "The names"). Checked here without building,
# installing or publishing anything: no install script and no dependency; using one fails and says where the real
# tool comes from; the page says first that it is not a package of that ecosystem.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root/packaging"
repo="https://github.com/postcryptum-research/tee-signer"
fail() { echo "packaging/$1" >&2; exit 1; }

for d in npm/*/; do
  d="${d%/}"; name="${d#npm/}"
  python3 -I - "$d/package.json" "$name" <<'PY' || fail "$d/package.json: see above"
import json, sys
p, name = json.load(open(sys.argv[1])), sys.argv[2]
assert p.get("name") == name, f"name {p.get('name')!r} is not the folder's {name!r}"
assert p.get("version") == "0.0.1", "a pointer stays at 0.0.1"
bad = [k for k in ("scripts", "dependencies", "optionalDependencies", "peerDependencies", "bundleDependencies") if p.get(k)]
assert not bad, f"a pointer carries no {', '.join(bad)}"
assert p.get("description", "").startswith("Not an npm package"), "the description starts with 'Not an npm package'"
PY
  if out="$(node -e "require('./$d')" 2>&1)"; then fail "$d: requiring it did not fail"; fi
  grep -qF "$repo" <<<"$out" || fail "$d: its error does not name $repo"
  sed -n '3p' "$d/README.md" | grep -q '^Not an npm package\.' || fail "$d/README.md: does not start with 'Not an npm package.'"
done

for d in pypi/*/; do
  d="${d%/}"
  for m in "$d"/src/*/; do
    m="${m%/}"
    python3 -I -B - "$d/src" "${m##*/}" "$repo" <<'PY' || fail "$m: see above"
import importlib, io, sys, contextlib
src, mod, repo = sys.argv[1:]
sys.path.insert(0, src)
m = importlib.import_module(mod)
try:
    getattr(m, "anything")
except ImportError as e:
    assert repo in str(e), "the ImportError does not name the repository"
else:
    raise AssertionError("importing a name from it did not raise ImportError")
err = io.StringIO()
with contextlib.redirect_stderr(err):
    rc = m.main()
assert rc == 1, f"its command returned {rc}, not 1"
assert repo in err.getvalue(), "its command does not name the repository"
PY
  done
  grep -qE '^description = "Not a Python package' "$d/pyproject.toml" || fail "$d/pyproject.toml: the description does not start with 'Not a Python package'"
  sed -n '3p' "$d/README.md" | grep -q '^Not a Python package\.' || fail "$d/README.md: does not start with 'Not a Python package.'"
done
echo "pointer packages: they hold names and do nothing"
