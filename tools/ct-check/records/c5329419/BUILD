MRENCLAVE: c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2
enclave.so sha256: 91ec9d2f05c46b030a942c5b52c2005d848b3c29b60dda40768ad3f4b7fff1f5
built from: commit 29113da (main; R19 and R20) — the build on the node since 2026-12-27
the tie: the file checked is byte-identical to enclave.so of the three builds on record for this measurement
(docs/REPRODUCIBLE-BUILD.md); the script was run without its MRENCLAVE and commit arguments, so the log's first lines
say "not given" and its sha256 line is the tie.
run: 2026-12-27 19:48Z to 2026-12-28 05:04Z on the project's build box, ct-check.sh and overflow-sites.py as committed
(sha256 79a04488… and 52c7ef1d…), limits 900 s and 6000 s.
not run on this binary: the whole-operation scripts and the multiplication pass of records/b4a68619 (they are tied to
that binary's addresses).
overflow checks: this binary has 211 such jumps, b4a68619 has 191 (the number in the accepted assumption). Counted per
function from the two overflow-sites.txt with the script's own name patterns (STACK without bitcoin::, and EXTRA): the
curve stack has 41 of them in 17 functions in both builds, the same count in each function, and the four leaves of
EXTRA have none; the twenty new ones are in the decoding of transactions (bitcoin::consensus), in
signer_core::classify::funding_script and in one slice iterator, none in a function this check covers.
memory: the run above had no memory limit (the script's header did not print it then; it does now, so the script's
sha256 differs from the one above by that line). diffie_hellman's two passes ended by the time limit in it. Run again
alone on 2026-12-28 under MEMORY=16g, both passes were killed at the limit, after about 5 and about 19 minutes:
diffie_hellman-memory-2026-12-28/ (ct.log, raw.txt, and mem.log with the container's memory every 30 s; the first
container in mem.log is the control).
same instructions as b4a68619 (2026-12-28, tools/ct-check/compare-builds.py on the two enclave.so, sha256 6f57e585… and
91ec9d2f…; output in compare-builds.txt): all 69 functions of the crates the check takes its names from (63 names; the
check covers 63 of the 69) have the same instructions in both builds once addresses are normalised, and so have the
four whole operations of records/b4a68619/whole (ChainKey::derive, ChainKey::sign, recovery::encrypt, recovery::kdf)
and the functions those operations ran without a stub where they are functions of their own (the digest and HMAC
finalisation, the AES-GCM tag, polyval, black_box, the memcpy family): the "OP same" lines. The script keeps the name
of a function called through the +lvi-cfi thunk (the name stands in the address load's comment; the first version of
the script dropped it — the co-author's read; the result is the same with it kept). Not compared: data, the
allocator, sgx_read_rand. This is a comparison of code, not a run of the whole-operation scripts on this binary.
command: compare-builds.py <enclave.so of b4a68619> <enclave.so of c5329419> "ChainKey.*::(derive|sign)$"
  "recovery::(encrypt|kdf)$" "hkdf::|hmac::|digest::|aes_gcm::|ctr::|polyval::|black_box|memcpy"
