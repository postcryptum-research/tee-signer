# RESP-r18 c4 — the two TPM anchors across a restart of the machine — run of 2026-12-10

**What was asked.** The deploy-gate condition of R18 (issue #63): the chain index, and the counter beside it, must
keep their values across a restart of the machine that carries the vTPM, and the wallet must open afterwards. The
auditor ruled (relayed, 2026-12-10) that a run on a throwaway Azure VM discharges the condition if the vTPM's fixed
properties match the node's, with the product's own binaries making both indices, the node's counter flavour
(`--no-orderly`), five restart events, and a functional check after each. The adversarial reset (an index deleted
and re-created, a rolled-back blob, a fresh vTPM) is not this test: `enclave/rcore/tests/replay.rs` covers it.

**Where.** A throwaway VM in its own resource group, West Europe, Ubuntu 22.04 (Gen2), Trusted Launch, vTPM on,
secure boot off — the node's settings. Size `Standard_D2s_v3`: the B-series the ruling names was not obtainable
(no quota for v2, no capacity for v1). The group was deleted after the run. No node was touched.

**How.** `scripts/vtpm-retention.sh` at `a0e2be5` (code as bound at `08df0be`; `core/` and `enclave/` unchanged since),
binaries built on the VM with `nosgx,tss`: `setup` (tpm-setup `--no-orderly` with the chain handle, a wallet born
bound with a chain, two seals), then after every event `check`: both values read from the TPM must equal the
record, the daemon starts on the state as it is, the first fresh call must open it, two more operations seal.
An ORDERLY counter beside it (`contrast-*`) is the documented contrast. The events were issued one after another;
each `check` ran in a new boot (the boot ids differ). The clock in the "vector" lines is the driver's start time,
the same in all five; the time of each check is in its `boot` line.

## The vTPM's fixed properties

Throwaway VM (`tpm2_getcap properties-fixed`):

```
TPM2_PT_FAMILY_INDICATOR: raw: 0x322E3000
TPM2_PT_LEVEL: raw: 0
TPM2_PT_REVISION: raw: 0x8A
TPM2_PT_DAY_OF_YEAR: raw: 0x160
TPM2_PT_YEAR: raw: 0x7E3
TPM2_PT_MANUFACTURER: raw: 0x4D534654
TPM2_PT_VENDOR_STRING_1: raw: 0x54504D20
TPM2_PT_VENDOR_STRING_2: raw: 0x53696D75
TPM2_PT_VENDOR_STRING_3: raw: 0x6C61746F
TPM2_PT_VENDOR_STRING_4: raw: 0x72202020
TPM2_PT_VENDOR_TPM_TYPE: raw: 0x1
TPM2_PT_FIRMWARE_VERSION_1: raw: 0x20200312
TPM2_PT_FIRMWARE_VERSION_2: raw: 0x120004
```

The node's record of 2026-11-17 holds four of these, and they are equal: revision `0x8A`, manufacturer
`0x4D534654`, vendor string 1 `0x54504D20`, firmware version 1 `0x20200312`. **Not compared yet:** firmware
version 2 and the other vendor strings are not in that record; one read-only `tpm2_getcap properties-fixed` on the
node at the deploy gate closes it. A difference there means this run does not carry over.

## The run

```
boot a08ac06f-2656-423f-b7cb-8e7f0d7e5374, up since 2026-12-10 15:12:08, 2026-12-10T15:25:39Z
TPM chain: index 0x01800201, born at 509b7fa721a2…; after init `signerd tpm-info` must show chain_name_hex 000b4ae674a851d81e14141cee093f4093d42d692aecfa1d67d9bb03902de0253e3d
born with a chain: index 0x01800201 Name 000b4ae674a851d81e14141cee093f4093d42d692aecfa1d67d9bb03902de0253e3d
installed: {"installed":true}
owner message nonce 1 (the daemon's current 0 + 1)
recorded: counter 0000000000000005 chain ebf8ac1fbb74b24af917306952969357d44f45c042b3163ce2132d2467ee7fdf
SETUP OK — restart the machine, then: scripts/vtpm-retention.sh check <label>
contrast (orderly counter at 0x01800263): 0000000000000002
boot a08ac06f-2656-423f-b7cb-8e7f0d7e5374, up since 2026-12-10 15:12:08, 2026-12-10T15:29:33Z
[no-restart] counter: recorded 0000000000000005, the TPM reads 0000000000000005
[no-restart] chain:   recorded ebf8ac1fbb74b24af917306952969357d44f45c042b3163ce2132d2467ee7fdf, the TPM reads ebf8ac1fbb74b24af917306952969357d44f45c042b3163ce2132d2467ee7fdf
[no-restart] PASS: both values are exactly as recorded
[no-restart] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 7}
[no-restart] recorded for the next round: counter 0000000000000007 chain 89efb6b672c55a2734f0080cc170bb04635554abc8fee10748d987714b7758db
=== vector a-clean-reboot (15:30:45 start)
boot 486a9459-994e-4274-b09f-652aebd2c360, up since 2026-12-10 15:31:00, 2026-12-10T15:31:38Z
[a-clean-reboot] counter: recorded 0000000000000007, the TPM reads 0000000000000007
[a-clean-reboot] chain:   recorded 89efb6b672c55a2734f0080cc170bb04635554abc8fee10748d987714b7758db, the TPM reads 89efb6b672c55a2734f0080cc170bb04635554abc8fee10748d987714b7758db
[a-clean-reboot] PASS: both values are exactly as recorded
[a-clean-reboot] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 9}
[a-clean-reboot] recorded for the next round: counter 0000000000000009 chain e0a091d2b7c238b467097bd8a26468fb0508181a3574497b92fd4d2a0aac272f
[a-clean-reboot] NOTE: the ORDERLY counter reads the same (0000000000000002)
=== vector b-sysrq-reset-no-shutdown (15:30:45 start)
boot 96c6f9f0-6447-4bc3-a3fc-720db6ef50f0, up since 2026-12-10 15:32:49, 2026-12-10T15:33:26Z
[b-sysrq-reset-no-shutdown] counter: recorded 0000000000000009, the TPM reads 0000000000000009
[b-sysrq-reset-no-shutdown] chain:   recorded e0a091d2b7c238b467097bd8a26468fb0508181a3574497b92fd4d2a0aac272f, the TPM reads e0a091d2b7c238b467097bd8a26468fb0508181a3574497b92fd4d2a0aac272f
[b-sysrq-reset-no-shutdown] PASS: both values are exactly as recorded
[b-sysrq-reset-no-shutdown] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 11}
[b-sysrq-reset-no-shutdown] recorded for the next round: counter 000000000000000b chain c2fc890c6052ed4b52a503f72a50d32a5103df6ff26d0339842d9ffdd80c7c3d
[b-sysrq-reset-no-shutdown] NOTE: the ORDERLY counter held 0000000000000002 and reads '00000000000000ff' — a wallet on it would be STATE_STALE until the owner anchors
=== vector c-az-vm-restart (15:30:45 start)
boot 9fce0fc1-27de-49b7-b9a8-782c47dc7fdf, up since 2026-12-10 15:35:59, 2026-12-10T15:36:40Z
[c-az-vm-restart] counter: recorded 000000000000000b, the TPM reads 000000000000000b
[c-az-vm-restart] chain:   recorded c2fc890c6052ed4b52a503f72a50d32a5103df6ff26d0339842d9ffdd80c7c3d, the TPM reads c2fc890c6052ed4b52a503f72a50d32a5103df6ff26d0339842d9ffdd80c7c3d
[c-az-vm-restart] PASS: both values are exactly as recorded
[c-az-vm-restart] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 13}
[c-az-vm-restart] recorded for the next round: counter 000000000000000d chain aec70c36692202277f3f92301ebf281a90f92f56ca9efa718a46653f278a396f
[c-az-vm-restart] NOTE: the ORDERLY counter reads the same (00000000000000ff)
=== vector d-deallocate-start (15:30:45 start)
boot f52c7bb0-3db2-4afe-b5ff-f97ebd85b38c, up since 2026-12-10 15:38:36, 2026-12-10T15:39:29Z
[d-deallocate-start] counter: recorded 000000000000000d, the TPM reads 000000000000000d
[d-deallocate-start] chain:   recorded aec70c36692202277f3f92301ebf281a90f92f56ca9efa718a46653f278a396f, the TPM reads aec70c36692202277f3f92301ebf281a90f92f56ca9efa718a46653f278a396f
[d-deallocate-start] PASS: both values are exactly as recorded
[d-deallocate-start] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 15}
[d-deallocate-start] recorded for the next round: counter 000000000000000f chain e9381075233972b9eab72350c46780d8c75afc9a764b78cb42bd0655c8c12eb9
[d-deallocate-start] NOTE: the ORDERLY counter reads the same (00000000000000ff)
=== vector e-az-vm-redeploy (15:30:45 start)
boot 5f8f5243-5f45-4c63-af8e-2986e245d3b1, up since 2026-12-10 15:41:21, 2026-12-10T15:42:04Z
[e-az-vm-redeploy] counter: recorded 000000000000000f, the TPM reads 000000000000000f
[e-az-vm-redeploy] chain:   recorded e9381075233972b9eab72350c46780d8c75afc9a764b78cb42bd0655c8c12eb9, the TPM reads e9381075233972b9eab72350c46780d8c75afc9a764b78cb42bd0655c8c12eb9
[e-az-vm-redeploy] PASS: both values are exactly as recorded
[e-az-vm-redeploy] PASS: the state opened on the first fresh call and sealed twice: {'boot_armed': True, 'tpm_last_fresh': True, 'tpm_expected': 17}
[e-az-vm-redeploy] recorded for the next round: counter 0000000000000011 chain 4b5ed8c865b22466825667253b2641f6f3413f9c6ce9294525e90feaa56f6dd6
[e-az-vm-redeploy] NOTE: the ORDERLY counter reads the same (00000000000000ff)
ALL VECTORS DONE
```

Teardown on the VM, by the records: the chain index, the counter index and the attestation key removed; the handle
lists identical to before the run.

## Result

- **The counter (not orderly) and the chain index held their exact values across all five events**, and after each
  the state opened on the first fresh call and sealed again: a clean reboot, a reset without a shutdown command, a
  restart by the platform, deallocate and start, a forced redeploy to another host.
- **The contrast:** the ORDERLY counter jumped forward (2 → 255) after the reset without a shutdown and stayed put
  after the others — a wallet on that flavour would be `STATE_STALE` until the owner anchors. The node uses
  `--no-orderly`.
- **Residual, stated:** a fault of the host itself cannot be induced. For that case the result leans on the
  platform keeping the vTPM state, and on the enclave's two checks: a state opens only at the sealed counter and
  chain values.

## The auditor's ruling (relayed, 2026-12-10)

Read firsthand at `aba912c`. **c4 is discharged up to one open step:** a read-only `tpm2_getcap properties-fixed`
on the node at the deploy gate, every field compared with the values above; a difference voids the carry-over.
The D-series machine is accepted: the variable is the platform's vTPM, not the VM size, and the substitution was
forced. The orderly contrast is what makes the check non-vacuous — it told a kept value from a lost one. The
host-fault residual is the right one to carry. The host-side changes in the range since `08df0be` (`signerd`'s
failed persist on a missing authorisation, `owner-cli`'s `anchor_chain`) were read and found to tighten, not loosen.

## The node's vTPM, read 2026-12-10 (the open step)

One read-only `tpm2_getcap properties-fixed` on the node (no write, no restart; owner's word that a read needs no
separate go). The thirteen fields listed above — family, level, revision, day and year, manufacturer, the four
vendor strings, the vendor TPM type, firmware versions 1 and 2 — are **identical** on the node and on the throwaway
VM (`diff` of the two lists: empty). The run's result carries over to the node's vTPM. For the auditor to confirm.


**Confirmed by the auditor (relayed, 2026-12-10):** read at `5cdaded`; c4 is discharged in full. The host-fault
residual is a carried limit, not a gate. A discharged c4 does not authorise the deployment: the co-author's
sign-off, the merge and the owner's direct go remain.
