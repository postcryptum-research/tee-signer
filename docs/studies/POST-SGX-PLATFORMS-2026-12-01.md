# Study — the product form after SGX leaves Azure: Azure TDX, AWS Nitro, TDX on bare metal — 2026-12-01

**Why now.** The owner asked (2026-12-01): "the product form after SGX leaves Azure — we should look at TDX on Azure,
Nitro on AWS, TDX on bare metal." Azure retires the DCsv3 series on 2029-10-31 (`SGX-VS-TDX-2026-11-11.md`). That
study settled the architecture question with the auditor: a VM-level TEE protects the VM from the provider, not
the signer from root inside the VM; a shared confidential VM would be a regression; the only VM-level form is an
**appliance** nobody logs into. This study is the platform fact sheet under that architecture: what each platform
gives the signer today, what it withholds, and what our design would have to change on each. It is for the owner to
decide the product form later and for the auditor to think along; it decides nothing and changes no code.

**How it was made.** Written by the dev session on 2026-12-01 from the providers' primary documents read that day
(the list at the end says which pages were read in full and which facts come from a search summary only). Facts
that matter for a decision are re-read by a person before the decision. Dates are UTC.

**Кратко по-русски.** Azure: TDX‑машины (DCesv6/ECesv6) в GA с февраля 2026, паравизор OpenHCL, свой vTPM внутри
границы TEE, запечатывание диска через аттестацию; состояние vTPM лежит в VMGS и живёт вместе с OS‑диском — откат
control plane остаётся таким же, как сегодня. AWS: Nitro Enclave — изолированная VM внутри того же инстанса (форма
«одна машина» возвращается), но без постоянного хранилища и без ключа запечатывания: seed придётся выдавать при каждом
старте — либо из KMS (провайдер в контуре), либо с устройства владельца; NitroTPM — счётчик родительского инстанса,
состояние которого не входит в снимки EBS. TDX на bare metal: стек аттестации в Ubuntu ещё не готов, vTPM для TD Intel
заархивировал; но тот же сервер даёт SGX с FLC — наш дизайн работает на нём без изменений и с физическим TPM. Вывод
ниже: по умолчанию — собственный сервер с SGX FLC; Azure TDX — appliance в две машины; Nitro — отдельный разговор про
хранение seed; TDX bare metal сам по себе — не раньше 2027–28.

## 1. What the signer needs from a platform

From `SGX-VS-TDX-2026-11-11.md` §1, restated as six questions to ask of every platform:

| # | Need | On SGX today |
|---|---|---|
| N1 | the seed exists only inside the TEE, at rest and in use | sealed to the enclave identity on this CPU; no key leaves |
| N2 | every signature judged by the mandate inside the TEE; the host decides nothing | `signer-core` inside the enclave |
| N3 | the owner can verify *which code* holds the seed | DCAP quote → MRENCLAVE of one binary, reproducible, ceremony-signed |
| N4 | freshness after a restart (REQ-r7/r9: the owner's arm, or a counter the host cannot turn back) | the owner's `Arm`; a TPM counter certified over the enclave's nonce |
| N5 | an auditable trusted base | ~6 300 lines of Rust, a C shell, seven crates, no OS |
| N6 | the merchant's form: one machine, one login, no operators | BTCPay and the signer on one VM |

The adversary of record is root inside the machine (`THREAT-MODEL.md` V3); the provider is an accepted residual (V7).
For an appliance "root inside" becomes "whoever can get into the appliance", which is nobody by construction, and the
weight moves to N3 (is the image what we think) and to the control plane (V7).

## 2. Azure: Intel TDX confidential VMs (DCesv6 / ECesv6)

**What exists (read 2026-12-01).** Series DCesv6, DCedsv6 (local NVMe), ECesv6, ECedsv6 on Intel Xeon Platinum 8573C
(Emerald Rapids), 2–128 vCPUs, generally available since February 2026 in West US, West US 3, West Europe, East US and
South Central US (the GA post as updated 2026-09-30). The hypervisor, host management code and administrators are
denied access to the VM's memory and state. These are Azure's first VMs on **OpenHCL**, Microsoft's open-source
paravisor, which runs inside the TD at a higher virtual trust level and hosts the **vTPM**: "Confidential VMs have
their own dedicated vTPM instance, which runs in a secure environment outside the reach of any VM" (the overview);
the vTPM concept page (written for SEV-SNP, the TDX text is the same architecture) adds that the vTPM "runs inside the
VM in a hardware-based protected memory region", is measured by the hardware, and its attestation key appears in
the hardware report. **Confidential OS disk encryption** binds the disk key to the vTPM and releases it only after
Microsoft Azure Attestation attests the platform; keys platform-managed or customer-managed (Key Vault / Managed
HSM); "you can't change Confidential OS disk encryption settings after deployment"; disks for it must be under
128 GB. The **VMGS** disk "contains the security state of the VM's components. Some components include the vTPM and
UEFI bootloader"; the Trusted Launch FAQ: "the lifecycle of the VMGS blob is tied to that of the OS disk", and a VM
created from a snapshot fails if the snapshot's vTPM state is locked — i.e. the vTPM state **travels with the
snapshot**. Not supported: live migration (the overview; the DCesv6 page says "coming soon"), nested
virtualization, accelerated networking, Site Recovery; Azure Backup for confidential VMs in preview. Encrypted OS
disks cost more from 2026-03-30; the VMGS disk is billed. Guest OS: Ubuntu 22.04/24.04, Windows Server 2025, RHEL.
Attestation: MAA, or Intel Trust Authority as an independent verifier (free tier, OIDC tokens), or local
verification of the TD quote (`dcap-qvl` verifies TDX quotes; the owner's tool already carries it).

**Against the six needs.**

| Need | Azure TDX appliance | Change from today |
|---|---|---|
| N1 seed | sealed through the **paravisor vTPM** (a key under a PCR policy on the attested image), never through Key Vault (the auditor's Q3 of 11-11: a provider KMS in the loop breaks "only inside") | the sealing code moves from SGX sealing to TPM-sealing via the vTPM; `signer-core` unchanged |
| N2 judge inside | the daemon and `signer-core` are the whole appliance | the C shell and `rcore` become a daemon host; the ecall protocol stays |
| N3 which code | MRTD + RTMRs of the whole image (OpenHCL, UEFI, kernel, initrd, rootfs, the daemon), through MAA / ITA / `dcap-qvl` | a **reproducible image pipeline** replaces the reproducible binary; the auditor's bar (11-11): bit-for-bit image, minimal, an SBOM, the measurement decomposed, Microsoft's paravisor named in the trust base |
| N4 freshness | the vTPM is inside the TEE boundary: R9's counter and certify work as they do today, now protected from the **host hypervisor** too; against the **control plane** nothing changes — VMGS and the OS disk restore together, the comparison passes (THREAT-MODEL V7, the paper's Table 2) | none in the protocol; the label is the same as today's T2 |
| N5 trusted base | the Rust plus a minimal OS image | the honest label changes from "line by line" to "reproducible and enumerated" |
| N6 one machine | **lost**: BTCPay on any VM, the signer in its own CVM (smallest size DC2es_v6, 2 vCPU / 8 GiB); mTLS or a private network between them | the SMB simplicity thesis takes the hit the 11-11 study named |

**Reading.** The Azure TDX appliance is the straightforward successor of today's T2 for an operator who stays on Azure:
the provider residual is unchanged, the freshness design is unchanged, the control-plane column is unchanged, and
the price is the image pipeline and the second VM. Nothing in it needs deciding before 2028; nothing in it is lost by
waiting, since the vTPM path (R9's `tss` transport) and the DCAP verifier are already the code an appliance would use.

## 3. AWS: Nitro Enclaves, NitroTPM, and what AWS does not offer

**What exists (read 2026-12-01).** A Nitro Enclave is "a separate, hardened, and highly-constrained virtual machine"
carved from a parent EC2 instance's vCPUs and memory by the Nitro Hypervisor; it has "no persistent storage,
interactive access, or external networking", only a local socket (vsock) to the parent; "the data and applications
inside the enclave cannot be accessed by the processes, applications, or users (root or admin) of the parent
instance". Up to four enclaves per instance; enclaves end when the parent stops. Supported on most Nitro instance
types except the smallest size of each family and the `.metal` sizes; the enclave must run Linux; no extra charge.
Attestation: the Nitro Secure Module signs an attestation document with the enclave's PCRs (PCR0 the image, PCR1 the
kernel and boot, PCR2 the application, PCR3/4 the parent's IAM role and instance id, PCR8 the signing certificate);
AWS KMS can gate `Decrypt`/`GenerateDataKey` on those PCRs and returns the plaintext encrypted to the enclave's
public key. The root of trust for the document is AWS's Nitro attestation PKI, not Intel's.

**NitroTPM** is a TPM 2.0 virtual device of the **parent instance**, provided by the Nitro System: measured boot,
sealing to PCRs, attestation (`nitro-tpm-attest`, KMS condition keys); enabled only at launch; "The NitroTPM state
is not included in Amazon EBS snapshots" and "not included in VM Import/Export images"; "BitLocker volumes that are
encrypted with NitroTPM-based keys can only be used on the original instance".

**AWS has no Intel TDX instances** that the search found; it has AMD SEV-SNP on M6a/C6a/R6a (a 10 % surcharge on
shared tenancy; Dedicated Hosts since July 2026) — a VM-level TEE with the same appliance logic as §2, minus a
paravisor vTPM story we have not read.

**Against the six needs — the Nitro Enclave form.**

| Need | Nitro Enclave | Change from today |
|---|---|---|
| N1 seed | **the hard problem.** An enclave has no persistent storage and no hardware-derived sealing key; it is stateless by design. The sealed blob can live on the parent's disk, but the key that opens it must come from outside the parent at **every enclave start**: either **AWS KMS** gated on the PCRs (the provider holds a key that opens the seed — the label "the seed exists only inside" becomes false, the auditor's Q3 reading) or **the owner's device** acting as the key broker (an owner-run release after verifying the attestation document: source 1 at every start — R7's liveness, carrying the seed's key instead of an arm) | a new custody design, owner-gated; the cheapest honest form is "the owner's device releases the wallet key to an attested enclave at each start", i.e. the pause of R7 is built into the platform |
| N2 judge inside | the daemon on the parent, `signer-core` in the enclave, the ecall protocol over vsock | the shell is a small Linux image instead of the SGX SDK; `signer-core` unchanged |
| N3 which code | PCR0–2 of the enclave image file, built from a container image — small and deterministic, so reproducibility is tractable; verified against AWS's root | the pin becomes PCR0/1/2; the verifier changes root (AWS instead of Intel) |
| N4 freshness | **NitroTPM as source 3** with a twist: the counter belongs to the parent instance, which is root's — but a TPM's counter cannot be decremented by its owner either, and the enclave verifies the certify over its own nonce under an AK pinned at setup exactly as R9 does. Against the parent's root: the same bound as R9 against VM-root. Against the control plane: NitroTPM state is **not in EBS snapshots**, so a customer-side disk restore does not restore the counter and the rollback is detected — stronger than Azure's VMGS coupling; AWS itself owns the device, so the provider residual stays. The owner's `Arm` stays as the override | R9's `tss` transport talks to the parent's `/dev/tpmrm0`; the enclave side is unchanged |
| N5 trusted base | the Rust plus a minimal enclave image (the EIF's kernel and init) | as for Azure: "reproducible and enumerated" |
| N6 one machine | **restored**: the enclave is carved out of the merchant's own EC2 instance; BTCPay runs on the parent, the signer in the enclave, one instance, one bill — at the cost of an instance of at least `.xlarge` size (two vCPUs go to the enclave) and AWS only | the SMB form the SGX design was built for, on a different cloud |

**Reading.** Nitro restores the one-machine form and gives a snapshot-resistant counter, and it moves the hard
question from freshness to **seed custody**: a stateless enclave gets its seed from somewhere at every start, and the
two somewheres are the provider's KMS (a label change the auditor has already called a break) or the owner's device
(the owner online at every restart, with the key, not just a signature). That is a design question of its own, not a
port; it is the one thing in this study worth a REQ if the owner ever leans to AWS.

## 4. Intel TDX on bare metal

**What exists (read 2026-12-01).** TDX needs 4th Gen Xeon Scalable (Sapphire Rapids, select SKUs; TDX module
1.5), 5th Gen (Emerald Rapids; 1.5), or Xeon 6 (Sierra Forest 1.5; Granite Rapids needs 2.0). Canonical's stack:
Ubuntu 24.04/25.04 hosts with a PPA, "starting with Ubuntu 25.10, base TDX host support has been fully enabled
directly in Ubuntu"; BIOS: TME, TME-MT, TDX, the SEAM loader, a non-zero key split, and **SGX enabled**; TDs launched
with QEMU or libvirt; "reboot is not supported in TD guests"; RTMRs hold the runtime measurements. **Attestation on
bare metal:** the TDX flow "is based on the Intel SGX attestation flow" — DCAP's QGS and PCCS on the host (an Intel
PCS subscription key; production hardware), or the Intel Trust Authority client inside the TD; the README's own
status: "Attestation support is still under development. We plan to provide partial support in Ubuntu 26.04 LTS."
Three Intel advisories of 2026 touch the verifier stack (INTEL-SA-01421 on the Quote Verification Library,
CVE-2026-20702 on DCAP, INTEL-SA-01520 on TDX workload attestation): check fixed versions before pinning a verifier.
**vTPM for a TD:** Intel's reference, `rust-vtpm-td` (a vTPM running as its own TD, "VMM out of TCB"), was **archived
on 2025-09-04**: "This project will no longer be maintained by Intel." Canonical's README mentions no vTPM. **Rental:**
OpenMetal advertises TDX-enabled dedicated servers (Emerald and Granite Rapids); nothing confirms TDX at Hetzner or
OVH (vendor pages not read; to check with the provider before any plan).

**Against the six needs — a bare-metal TD appliance.**

| Need | Bare-metal TD | Change from today |
|---|---|---|
| N1 seed | **no sealing primitive**: TDX gives a TD no hardware-derived key, the maintained vTPM-TD does not exist, and the server's physical TPM is the host's — a TD cannot measure into it, and root uses it as freely as the TD. Persistent secrets therefore need a **key broker** the TD attests to (the Confidential Containers' Trustee KBS "typically operates on behalf of the guest owner"): for us, the owner's device releasing the wallet key after verifying the TD quote — source 1 at every start, as on Nitro | a custody design, as §3 |
| N2 judge inside | as §2 | as §2 |
| N3 which code | MRTD + RTMRs through DCAP against Intel's root — the verifier family we use today | the image pipeline, as §2 |
| N4 freshness | the server's **physical TPM** as source 3 with **no provider**: the TD verifies the certify over its nonce under the pinned AK; root on the host relays and cannot decrement — R9's own best case | none in the protocol |
| N5 | as §2 | as §2 |
| N6 one machine | kept in hardware (one server) but the TD appliance is a second machine on it, with BTCPay in another VM or on the host | a second machine on one box |

**The observation that settles this section.** The same hardware runs **SGX with flexible launch control**: every
TDX-capable Xeon is an SGX-capable Xeon, and Canonical's BIOS checklist for TDX includes enabling SGX. On the
operator's own server our design runs **unchanged** — process-level enclave, MRENCLAVE attestation through DCAP,
sealing on this CPU, the physical TPM for R9, BTCPay beside the signer on one machine, no provider anywhere — which is
route 1 of the 11-11 study. A TDX appliance on that server adds an image pipeline, a key broker and a second machine
to get the same properties with a weaker sealing story and an attestation stack that its own distributor calls
unfinished. Route 1 dominates a bare-metal TD until a maintained vTPM-for-TDs or an owner-run key-release design
exists; and buying a current Xeon for route 1 keeps TDX available on the same box for the day that changes.

## 5. The platforms side by side

| | Azure SGX (today, to 2029) | Azure TDX appliance | AWS Nitro Enclave | Own server, SGX FLC (route 1) | Own server, TDX appliance |
|---|---|---|---|---|---|
| seed only inside (N1) | yes (sealing) | yes, via the paravisor vTPM | **no** without a key broker: KMS (provider) or the owner's device at every start | yes (sealing) | **no** without a key broker |
| which code (N3) | MRENCLAVE of one binary, DCAP, Intel root | MRTD/RTMRs of an image, MAA/ITA/DCAP | PCR0–2 of an image, AWS root | MRENCLAVE, DCAP, Intel root | MRTD/RTMRs, DCAP (stack unfinished on Ubuntu) |
| counter for R9 (N4) | the Trusted Launch vTPM, provider-owned, state in VMGS with the disk | the paravisor vTPM inside the TEE; state in VMGS with the disk | NitroTPM of the parent, provider-owned, **state not in snapshots** | the physical TPM, **no provider** | the physical TPM, no provider |
| control-plane rollback | passes (disk + VMGS restore) | passes (the same) | detected for a disk restore; AWS itself remains | no control plane | no control plane |
| one machine (N6) | yes | no (two VMs) | **yes** (an enclave carved from the instance) | yes | no (two machines on one box) |
| trusted base (N5) | Rust + SDK shell | Rust + a minimal image + the paravisor | Rust + a minimal image | Rust + SDK shell | Rust + a minimal image |
| new design work | none | image pipeline; TPM-sealing of the seed | **seed custody at every start** (a REQ); image pipeline; vsock shell | none; a physical-TPM `tpm-setup` | image pipeline; key broker; immature attestation |
| when | now to 2029-10 | any time; nothing lost by waiting | only after a custody decision | any time; the first step after Azure | not before the attestation stack and a vTPM story mature (2027–28) |

## 6. What can be done now without choosing (unchanged, plus two)

The five items of `SGX-VS-TDX-2026-11-11.md` §5 stand: `signer-core` TEE-agnostic (a CI gate costs an afternoon),
the ecall protocol as the host–core interface, R9's `tss` transport as the appliance's counter path, the "attested
unit kind" tag in the owner's record, no image pipeline before the product form is decided. Two additions from this
study:

1. **Write the seed-custody question down as a REQ skeleton** when the owner wants AWS or bare-metal TDX considered
   seriously: "a stateless TEE receives its wallet key from the owner's device at every start after attestation"
   is source 1 carrying a key, and its loss table differs from R7's (the owner's device holds a key that opens the
   seed, not a key that merely arms). Not before the owner asks.
2. **Keep the next hardware purchase TDX-capable.** If the owner buys or rents for route 1, a Sapphire/Emerald
   Rapids or Xeon 6 server with SGX FLC and TDX in the BIOS serves route 1 today and leaves route D open; a server
   without TDX does not.

## 7. Questions for the auditor (a study, not a REQ — think along)

1. §3, Nitro: do you agree that the Nitro form moves the hard problem to seed custody, and that "the owner's device
   releases the wallet key to an attested enclave at every start" is source 1 in a heavier coat whose loss table
   must be written before anything else (the owner's device becomes a key that opens the seed, not a key that arms)?
2. §3, NitroTPM as source 3: a counter owned by the parent instance, certified over the enclave's nonce under a
   pinned AK — the same bound as R9 against the parent's root? And does "state not in EBS snapshots" make a
   customer-side disk restore detectable in your reading, with AWS itself the remaining residual?
3. §2, Azure TDX: the paravisor vTPM as both the sealing root (PCR policy on the attested image) and R9's counter —
   consistent with your Q3 ruling of 11-11 (vTPM-bound keeps "only inside", KMS release breaks it)?
4. §4: do you accept that route 1 (SGX FLC on the operator's own Xeon) dominates a bare-metal TD appliance on the
   same hardware until a maintained vTPM-for-TDs or an owner-run key-release design exists?
5. Timing: nothing here before the product-form decision; is there any platform fact above that you would want
   re-read by a person sooner, because a plan could be built on it by mistake?

## Sources (read 2026-12-01 unless marked)

- Microsoft Learn, *DCesv6-series* (read in full): processors, sizes, feature support (live migration "coming soon",
  no nested virtualization). https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dcesv6-series
- Microsoft Learn, *About Azure confidential VMs* (read in full): the vTPM "outside the reach of any VM", confidential
  OS disk encryption and key release, the VMGS disk and what it holds, limitations, pricing notes.
  https://learn.microsoft.com/en-us/azure/confidential-computing/confidential-vm-overview
- Microsoft Learn, *Virtual TPMs in Azure confidential VMs* (read in full) and *Leverage virtual TPMs …* (read in
  full): the vTPM inside the protected region, measured by the hardware, its AK in the hardware report.
  https://learn.microsoft.com/en-us/azure/confidential-computing/virtual-tpms-in-azure-confidential-vm ;
  https://learn.microsoft.com/en-us/azure/confidential-computing/how-to-leverage-virtual-tpms-in-azure-confidential-vms
- Microsoft Learn, *FAQ for Trusted Launch* (the VMGS and snapshot questions read): "the lifecycle of the VMGS blob is
  tied to that of the OS disk"; the locked-vTPM-state error on creating from a snapshot.
  https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq
- Microsoft Tech Community, *Announcing general availability of Azure Intel TDX confidential VMs* (read in full;
  posted 2026-02-26, updated 2026-09-30): regions, OpenHCL, guest OS.
  https://techcommunity.microsoft.com/t5/azure-confidential-computing/announcing-general-availability-of-azure-intel-tdx-confidential/ba-p/4495693
- AWS, *What is Nitro Enclaves?* (read in full): isolation, no persistent storage, vsock, instance types, KMS.
  https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html
- AWS, *Using cryptographic attestation with AWS KMS* and *Cryptographic attestation* (search summary; PCR list and
  the KMS flow to be re-read). https://docs.aws.amazon.com/enclaves/latest/user/kms.html ;
  https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html
- AWS, *NitroTPM for Amazon EC2 instances*, *Requirements for using NitroTPM*, *Enable or stop using NitroTPM* (read in
  full): "The NitroTPM state is not included in Amazon EBS snapshots"; launch-time only.
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm.html ;
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html
- AWS, *AMD SEV-SNP for Amazon EC2 instances* and the July 2026 Dedicated Hosts announcement (search summary).
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html ;
  https://aws.amazon.com/about-aws/whats-new/2026/07/ec2-amd-sev-snp-dedicated-hosts
- Canonical, *canonical/tdx* README (read in full): hardware, host releases, BIOS, attestation status, RTMRs.
  https://github.com/canonical/tdx
- Intel, *intel/vtpm-td* README (read in full): archived 2025-09-04, "no longer maintained by Intel".
  https://github.com/intel/vtpm-td
- Confidential Containers, *trustee* README (read in full): KBS, AS, RVPS; "operates on behalf of the guest owner".
  https://github.com/confidential-containers/trustee
- Linux kernel documentation, *Intel Trust Domain Extensions (TDX)* (search summary): host-side module init,
  TDX 1.5 vs 2.0 by CPU generation. https://docs.kernel.org/arch/x86/tdx.html
- Intel Trust Authority documentation and the 2026 advisories INTEL-SA-01421, INTEL-SA-01520, CVE-2026-20702
  (search summary; to re-read before pinning a verifier). https://docs.trustauthority.intel.com/ ;
  https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01421.html ;
  https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01520.html
- OpenMetal product pages for TDX-enabled dedicated servers (search summary; vendor-stated).
  https://openmetal.io/resources/hardware-details/bare-metal-dedicated-server-xl-v4-tdx/
- Project documents: `SGX-VS-TDX-2026-11-11.md`, `FRESHNESS-SOURCES-2026-11-05.md`, `THREAT-MODEL.md` (V3, V7),
  `REQ-r9-*`, `REQ-r9a-*`.
