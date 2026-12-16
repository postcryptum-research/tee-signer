# RESP — pq1 design: CONDITIONAL DESIGN-PASS (2026-12-16)

The auditor's answer to `REQ-pq1-mldsa-p2mr-pilot-design-2026-12-16.md`, read by him at the PR head `1d7a02d`
(design only). Recorded here by the dev from the auditor's message, in his words; the dev's acceptance of each
condition is §10 of the REQ.

## Verdict

CONDITIONAL DESIGN-PASS. Taking it now does not displace R19: the R19 implementation REQ is graded first, and
pq1's code lands as the measurement after it. The firsthand re-verification of the node's source and the owed
measurements are IMPL-grade gates, below.

## The claim gate: PASS

"A post-quantum spend under an enforced policy, not a post-quantum signer," the control path explicitly classical,
every classical key named in the threat model in the same change, and the T0/T1/T2 tier row saying so — that is the
honest posture. Keep the public-facing copy mirroring exactly this; the day it drifts to "tee-signer is
post-quantum" it becomes a false claim, but the design itself does not do that.

## Checked and found sound

- The keys derive from the seed by their own hardened path, never from a curve key; the rationale (the node's own
  wallet derived ML-DSA keys from the secp256k1 descriptor key until 2026-12-07) is right, and deriving from the
  seed is the correct fix.
- The fee-cap asymmetry: a vsize *lower* bound, own input exact, foreign input the smallest the type admits, and
  vector 7 guarding that a claimed-larger foreign witness cannot raise the cap. The error to rule out is a
  too-large bound.
- The header arithmetic reproducing the node's quotient/remainder split step for step, because the rounding is
  consensus.
- The ML-DSA-87 sizes are correct FIPS 204 (public key 2592, signature 4627 plus the hash-type byte).

## The four questions

**Q1 — the encoding split is acceptable; keep it.** A general scheme tag and variable-length control-path fields
are speculative until there is a post-quantum control-path key to exercise them; unexercised flexibility is a
footgun. One condition: when the first post-quantum control-path key lands, its REQ must treat the control-path
encoding change as a versioned format/protocol change — the host drivers and the migration of sealed control-path
objects checked — so it is flagged now as a known future protocol change, not a surprise.

**Q2 — the per-branch first-public-key hash is fine, but it is a seed-witness, not a tree-binder.** An xpub
commits the whole tree; a single hash commits only index 0, which `recovery-verify` re-derives from the mnemonic
and compares. So (a) pin the derivation path template and the KDF salt/version (`tee-signer/pq-wallet/v1`) in the
card or mandate, so that a recovery re-derives the identical tree; and (b) state in the card's shape that it
witnesses the seed, and that classification correctness rests on in-enclave re-derivation (§4, compare the root),
not on the card.

**Q3 — a labelled statement is enough for a testnet pilot, with two conditions.** The label must be precise: what
an adversary who can cheaply fork a young one-minute one-pool chain can do to the enclave's clock, and which
policy limits depend on that clock (per-window outflow, reorg depth, freshness). And it must carry a time-stable
boundary: the weak-header acceptance is for the testnet pilot only — real funds on this network need a stronger
freshness source than a cheaply forkable proof-of-work header chain. The pilot's scope is what makes it
acceptable, not the absence of danger.

**Q4 — the library is deferred to the object-code grade, with the criteria set now:** the R19 method on the
measured binary (the rejection-sampling branch argued non-revealing, not assumed); the no-`unsafe` / no-allocator
posture verified on object code rather than taken from a README; `cargo audit` on the pinned versions with lock
hashes. Deterministic signing is accepted for the pilot with the fault caveat labelled, plus a defense in depth:
the enclave verifies its own signature before release (a faulted output fails its own check and is never
emitted). "Revisit hedged versus deterministic and fault countermeasures before real funds" is the time-stable
boundary.

## IMPL-grade gates (what the pass is conditional on)

1. The owed measurements: key generation per classified index, and signing stack and time on T2. If
   keygen × `ownIndexGap` forces the sealed public-key-hash cache, that cache is state: it needs its own rule and a
   re-review, and must not arrive as "an optimization".
2. The auditor's own firsthand re-read of the node's source at tag `v0.6.0-testnet`, commit `2728500` — the
   output and leaf shape, the header fields, the identity bytes, and the rest — before the IMPL pass. A helper's
   read is not his read.
3. The §9 deliverables graded firsthand at the ref: the frozen vectors including the KDF→ξ known-answer test, the
   header differential against the node's `getblockheader` (with the clamped and at-limit stretches), the negative
   vectors each with its removed-check failure, the object-code constant-time check, stack and time, and the
   recorded testnet run with the over-cap refusal.

## Not cleared here

The public-testnet pilot run itself is the owner's operational call: this passes the design and does not
pre-authorize a deploy. The network choice is taken as the owner's scope decision, not as a security claim.
