#!/usr/bin/env bash
# The content of an image as one line per file: "<sha256>  <mode> <uid>:<gid> <path>" (symlinks: their target), sorted.
# Two builds of the pinned T2 image agree on this list; the Docker image id does not (layer metadata).
#   btcpay/docker/image-files.sh tee-signer/signerd:t2 > files.sha256
set -euo pipefail
IMG=${1:?image}; T=$(mktemp -d); trap 'chmod -R u+rwX "$T" 2>/dev/null; rm -rf "$T"' EXIT
C=$(docker create "$IMG"); docker export "$C" > "$T/fs.tar"; docker rm "$C" >/dev/null
python3 - "$T/fs.tar" <<'PY'
import hashlib, sys, tarfile
out = []
with tarfile.open(sys.argv[1]) as t:
    for m in t:
        if m.isfile():
            h = hashlib.sha256(t.extractfile(m).read()).hexdigest()
        elif m.issym() or m.islnk():
            h = "link:" + m.linkname
        elif m.isdir():
            h = "dir"
        else:
            h = "other"
        out.append("%s  %04o %d:%d %s" % (h, m.mode, m.uid, m.gid, m.name))
print("\n".join(sorted(out, key=lambda l: l.split(" ", 4)[-1])))
PY
