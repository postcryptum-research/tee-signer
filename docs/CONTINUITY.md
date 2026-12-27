# Continuity model — accidents, not adversaries

`THREAT-MODEL.md` is about compromise: an adversary, what they can reach, what the enclave refuses,
what the monitor detects. This document is about **accidents**: hardware that dies, a disk that is
lost, a laptop that is stolen or wiped, a key that is forgotten. Both are risks and both are
managed, but they are not the same thing and their checks have different names: the threat model
ships **attack vectors**; this model ships **recovery drills**. (Owner's rule, 2026-11-03: never
mix the two.)

## 1. What can be lost, and what the funds depend on

| Loss | Funds | Operations | Recovery |
|---|---|---|---|
| the enclave's sealed state (disk, container volume, the server itself) | **safe** — the seed is also in the recovery blob | signing stops | restore the wallet from the recovery blob into any BIP84 wallet, **or** re-initialise a new enclave wallet and move the coins there (a planned sweep, signed by the restored wallet) |
| the whole T2 node / the SGX hardware — including a **cloud VM that comes back on a different physical host** (Azure `deallocate`/`start`, a security-type change such as the Trusted Launch conversion, provider maintenance): the sealed state is bound to the CPU's sealing key, so the blob refuses with `STATE_UNSEALABLE` on the new host even though the disk is intact | safe (same) | stops | same; a new enclave on new hardware is a **new** wallet (new seed): there is no way to put the old seed into a new enclave, by design (`init` draws the seed from RDRAND; the release build has no seed-taking op) |
| the recovery key's passphrase is known but too short | safe | — | `owner-cli key-passphrase --key OLD --out NEW`: the same key in a new file under a new passphrase, no new wallet; old copies still open with the old passphrase, so every new copy is made on fresh media and checked after the drive was unmounted and plugged in again, and only then are the old media destroyed (FAQ) |
| the recovery key (file lost or passphrase forgotten) **while the enclave lives** | safe while the enclave lives | — | rotate: `rotate-owner`/`recover` cannot change the recovery key; the honest move is to **initialise a new wallet** (new recovery blob to a new recovery key) and sweep to it under the mandate |
| the recovery key **and** the enclave | **lost** | — | none — the two-of-two this design rests on; hence the recovery key lives offline and is backed up (two media, two places) |
| the owner key (keyfile or the TPM in the laptop) | safe | mandate changes impossible; signing within the mandate continues | `recover --recovery-key …` hands the owner role to a new key, immediately (DESIGN §7) |
| the laptop (operator machine) altogether | safe if the recovery key is backed up elsewhere | owner operations stop until a new operator machine is set up | restore the recovery key from its backup, then as above; the TPM owner key died with the laptop → `recover` |
| the ceremony enclave-signing key | safe | new enclave builds cannot be signed with the pinned MRSIGNER | a new ceremony key + a new pin; the running enclave keeps working (sealing is MRENCLAVE-bound) |
| the host's receipt log | safe | the monitor alarms (`SEQ_REGRESSION`) | the enclave's state still carries `seq`; the owner acknowledges after review |
| the server reboots, the signer restarts, the daemon is updated (R7; R9 where a TPM is anchored) | safe | **without a TPM, payouts pause**: a restarted enclave judges and signs nothing until the owner approves that load. **Where the state is anchored to a TPM (T2 `sgx-node-3` since 2026-11-18) nothing pauses: the first call after the restart that carries a counter proof which agrees arms the load, no owner — and a payout is such a call, so it does not wait for a block** (drilled 2026-11-18 17:15Z on an idle node, no payout sent: restart → next signet block → `boot_armed true`; arming by a payout is shown by the code and its test, not yet by a payout on the node); a proof that disagrees is `STATE_STALE` → the owner's `anchor` (row below) | `owner-cli arm --key <owner> --wallet-record <wallet.json>` in the owner's own time; a reboot at night is a pause until the morning, never a loss. An unexpected restart with a lower sequence than the owner last saw is the signature of a rollback — investigate before arming |
| the TPM counter runs ahead of the sealed state (R9: a host crash between seal and increment; a header-feed persist inside the owner's `tpm-certify → anchor` window — seen on `sgx-node-3` 2026-11-18, 2 s after the first anchor of wallet `7180f2b6`) | safe | **payouts pause**: `STATE_STALE` on every state-changing or signing call, `arm` included; the header feed stops too | the owner's `anchor` (deploy/README, "put the vTPM in front of the T2 signer", step 4): `tpm-info` → the owner's nonce → `tpm-certify` → `owner-cli anchor` → `submit`; a pause until the owner has a minute, never a loss; a second attempt if a block lands in the same minute again — only on a build before REQ-r9a; since 2026-11-19 the T2 build `2073c234…` pins the counter the TPM certifies when the anchor lands, and that window is gone (first anchor of `735e6acd`: 140 → 141, clean) |
| the TPM's chain index (R18; a wallet born with one) — deleted or re-provisioned (by mistake, or by root) while the attestation key and the counter stand — or the TPM itself (cleared, replaced) | **safe** — the seed is also in the recovery blob | **signing stops for good on that server**: the index's first step is authorised at `init` only, so a new index at the same handle is never written and the wallet's states do not open there; a cleared or replaced TPM takes the attestation key with it (`THREAT-MODEL.md §5`) | restore the seed from the recovery blob, sweep to a new wallet and `init` it on the next free chain handle. Not `tpm-teardown --chain-index`: it has no chain-only form yet and goes on to remove the counter and the attestation key, which every later wallet on that server is born on (issue #75). The `tpm-info` file taken **after** `init`, kept beside `tpm-setup.json`, identifies the dead index (`FAQ.md`, "The chain index is gone") |

The one sentence: **the seed exists in two places — inside the enclave and in the recovery blob
encrypted to the offline recovery key — and nowhere else; lose both and the funds are gone.**

## 2. Recovery drills (what has been executed, what has not)

| Drill | Status |
|---|---|
| D1 `recovery-verify` **without printing**: the blob decrypts to a mnemonic whose BIP84 xpub and fingerprint equal the wallet record's | executed on every wallet initialised so far (T1, T2, throwaways) — the standard check before funding |
| D2 full restore: mnemonic → a different BIP84 wallet → it sees the coins → it spends | **executed once on signet (2026-11-03) in the course of a threat-model vector**, which is the wrong frame: it proved the restore works, but it was run on an online laptop and the words entered a chat. The drill proper is: offline machine, air-gapped wallet, a sweep to a new wallet, and the old wallet treated as burned afterwards |
| D3 enclave loss → new enclave wallet → sweep from the restored old wallet | not executed. The Trusted Launch conversion of `sgx-node-3` (issue #1) happened 2026-11-17 18:18Z and re-placed the VM: `signerd status` = `STATE_UNSEALABLE` from the first poll, blob intact on disk — the real enclave loss for wallet `cc685457` (42 566 signet-sat); the owner decided 2026-11-17 to **abandon** those test coins rather than build the sweep tool now — D1 on that blob (2026-11-12) stays the proof that it is recoverable; the sweep path (`tools/recovery-sweep`: words from stdin only, never persisted or logged, local signing, one sweep tx; auditor's review before use; rehearsal on a faucet-funded throwaway) is to be validated before mainnet, as this drill. **2026-11-18:** the new enclave wallet `7180f2b6` was initialised on `sgx-node-3` by the owner's run (same MRENCLAVE, quote verified, `recovery-verify` OK); the old record `wallet-cc685457-retired-2026-11-17.json` (laptop) and blob `retired-cc685457-20261118-155928/` (node volume) are kept; the sweep stays unexecuted by decision. **2026-11-19:** `7180f2b6` retired at 0 sat (never funded) for the REQ-r9a build — `retired-7180f2b6-20261119-135250/` (node volume), record `wallet-7180f2b6-retired-2026-11-19.json` (laptop); the live wallet is `735e6acd` on `2073c234…` |
| D4 owner-key loss → `recover` with the recovery key → new owner | the message path is vectored (R1/R2); the drill on a live wallet not executed |
| D5 laptop loss → recovery key from backup | not executed; the backup discipline is the owner's |

## 3. Rules that follow

- `--print-mnemonic` is a **continuity tool**: an explicit, warned, confirmed act, on an offline
  machine, for D2 only. It is never a security test and never run on a wallet one intends to
  keep using — printing it ends that wallet's life (sweep and retire).
- The recovery key never touches the BTCPay box or the build host; it is backed up on two media (owner's confirmation for `recovery-r7.key`: 2026-11-17).
- A recovery is followed by a **retire**: the restored seed is spent to a new enclave wallet and
  never reused.
- Drills are scheduled, not improvised; each executed drill is recorded here with a date.
