//! Stable refusal identifiers (`docs/POLICY.md §6`). Every identifier has at least one refusal
//! vector in `vectors/`. The numeric codes are part of the host API and never renumbered.

use alloc::string::String;
use alloc::vec::Vec;

/// Why the enclave refused. Carries a label where the policy names one (trusted destinations).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The PSBT did not parse (BIP174 structure, transaction, scripts).
    PsbtParse,
    /// A field that affects meaning is unknown.
    UnknownField,
    /// An own input lacks `non_witness_utxo` (I2).
    InputNoPrevTx,
    /// `non_witness_utxo`'s txid does not equal the outpoint's txid (I2).
    InputPrevTxMismatch,
    /// An input claimed as own does not match any in-enclave derivation (I1).
    InputNotOwn,
    /// A foreign input is present and the mandate forbids it.
    InputForeignForbidden,
    /// An input's script type is not in the mandate's `wallet.scriptTypes`.
    InputScriptType,
    /// An own output's script type is not allowed.
    OutputScriptType,
    /// An own output's index is beyond `own_index_bound + ownIndexGap`.
    ChangeIndexBeyondGap,
    /// Sighash other than `ALL`.
    Sighash,
    /// Transaction version other than 1 or 2.
    TxVersion,
    /// RBF signalled while `rules.rbf == false`.
    RbfForbidden,
    /// `OP_RETURN` present under `opReturn = none`, or with non-zero value.
    OpReturnForbidden,
    /// Net outflow exceeds `limits.maxPerTx`.
    CapTx,
    /// Net outflow would exceed `limits.window.maxOutflow` for the window.
    CapWindow,
    /// Unlisted outputs exceed `destinations.unlisted.maxPerTx`.
    CapUnlistedTx,
    /// Unlisted outputs would exceed `destinations.unlisted.maxPerWindow`.
    CapUnlistedWindow,
    /// REQ-r20: a version 2 mandate has no `unlisted` class, and the transaction pays a script that is neither the
    /// wallet's own, nor listed, nor a `return`, nor covered by a `voucher`. Any amount, zero included.
    DestUnknown,
    /// REQ-r20 §10: an input offered as returnable lacks a funding transaction, carries one whose txid is not the
    /// outpoint its previous transaction spends, or carries a malformed one.
    ReturnGrandparent,
    /// REQ-r20 §10: the inputs of the transaction that paid the coin spend more than one script (several payers, or a
    /// payjoin with the wallet's own input): the coin is not returnable, such a refund needs a voucher.
    ReturnSeveralPayers,
    /// REQ-r20 §10: the transaction that paid the coin has more inputs than the bound, or none that spends anything.
    ReturnFunding,
    /// REQ-r20 (the auditor's Q3): more inputs are offered as returnable than `ret::RETURN_MAX_COINS`.
    ReturnTooMany,
    /// REQ-r20 §10: an output marked as a return names an input that is not a returnable own input, or pays a script
    /// other than the one that funded that coin.
    ReturnScript,
    /// REQ-r20 §10: a return above the value of the coin it returns.
    ReturnAboveCoin,
    /// REQ-r20 §10: two return outputs on one coin.
    ReturnTwice,
    /// REQ-r20 addendum of 2026-12-22: an output marked as the return of a coin on the wallet's change branch.
    /// The change branch is where the owner's own money goes; nothing on it goes back to a payer.
    ReturnChangeCoin,
    /// REQ-r20 §3.4: returns exceed `destinations.return.maxPerTx`, or the class is off (a zero cap) and a return
    /// output is present, whatever its amount.
    CapReturnTx,
    /// REQ-r20 §3.4: returns would exceed `destinations.return.maxPerWindow`.
    CapReturnWindow,
    /// REQ-r20 §3.2: more outputs carry a voucher than `voucher::MAX_PER_TX`. Refused before any is decoded.
    VoucherTooMany,
    /// REQ-r20 §3.2: a voucher that does not decode (length, shape, an empty or oversized script).
    VoucherParse,
    /// REQ-r20 §3.2: the voucher names another script than the output pays.
    VoucherScript,
    /// REQ-r20 §3.2: the output pays more than the voucher allows.
    VoucherAmount,
    /// REQ-r20 §3.2: the voucher is for another enclave.
    VoucherEnclave,
    /// REQ-r20 §3.2: the voucher's signature does not verify under the mandate's voucher key (the owner key when
    /// the mandate names none).
    VoucherSig,
    /// REQ-r20 §3.2: the enclave's header chain is past the voucher's `not_after`, or the voucher is below the
    /// sealed floor (a used voucher of that height or a later one has already left the list): such a height does
    /// not come back for a voucher, whatever the chain view is re-pinned to.
    VoucherExpired,
    /// REQ-r20 §3.2: the voucher's `not_after` is more than `voucher::MAX_AHEAD` blocks past the enclave's best
    /// height.
    VoucherTooFar,
    /// REQ-r20 §3.2: the voucher has paid already (its nonce is in the sealed state), or two outputs of this
    /// transaction carry the same voucher.
    VoucherUsed,
    /// REQ-r20 §3.2: the sealed list of used vouchers is full (`voucher::MAX_USED`). Heals as their heights pass,
    /// within `voucher::MAX_AHEAD` blocks at most.
    VoucherListFull,
    /// REQ-r20 §3.4: voucher payments would exceed `destinations.voucher.maxPerWindow`, or the class is off (a
    /// zero cap) and a voucher output is present, whatever its amount.
    CapVoucherWindow,
    /// A trusted destination's `maxPerTx` exceeded (label).
    CapTrustedTx(String),
    /// A trusted destination's `maxPerWindow` would be exceeded (label).
    CapTrustedWindow(String),
    /// REQ-r16 (issue #40): the payment names a trusted label with no usage yet while the usage list already holds
    /// the maximum (labels removed by a tightening keep their usage until it leaves the window).
    TrustedUsageFull,
    /// Fee exceeds `limits.maxFeeAbs`.
    FeeAbs,
    /// Fee exceeds `limits.maxFeeRate` × upper-bound vsize.
    FeeRate,
    /// Fees would exceed `limits.maxFeePerWindow`.
    FeeWindow,
    /// More inputs than `limits.maxInputs`.
    TooManyInputs,
    /// More outputs than `limits.maxOutputs`.
    TooManyOutputs,
    /// Checked arithmetic overflowed.
    Overflow,
    /// `best_height > validity.notAfterHeight`.
    MandateExpired,
    /// The signer is frozen.
    Frozen,
    /// The chain view is unusable (no verified best header).
    ChainStale,
    /// A reorg deeper than `limits.maxReorg` was seen; re-pin required.
    ChainReorg,
    /// `freshness.required` and no token.
    FreshnessMissing,
    /// Witness token signature invalid.
    FreshnessSig,
    /// Witness token's tip is not in the verified chain within `maxTipLag`.
    FreshnessTip,
    /// Witness token's `last_seen_seq` is ahead of ours: rollback suspected; owner re-arm needed.
    FreshnessSeqBehind,
    /// Owner / recovery signature invalid.
    PolicySig,
    /// Nonce is not `installed + 1`.
    PolicyNonce,
    /// Mandate's network differs from the sealed one.
    PolicyNetwork,
    /// Mandate's wallet differs from the sealed one.
    PolicyWallet,
    /// A loosening update is already pending.
    PolicyPending,
    /// Mandate failed structural validation (bounds, duplicates, shape).
    PolicyInvalid,
    /// The sealed state could not be opened or decoded.
    StateUnsealable,
    /// A header did not verify (link, target, proof of work, median time).
    HeaderInvalid,
    /// The input state's sequence is below what this enclave session already produced
    /// (two judges from one base, or an older blob presented after a newer one).
    SeqBehindSession,
    /// This enclave load has not been approved by the owner (REQ-r7): no signature until `Arm`.
    NotArmed,
    /// `Arm` carries a challenge that is not this load's (a replayed or mis-copied Arm).
    ArmChallenge,
    /// `Arm` says the owner saw a sequence higher than the enclave's: the state was rolled back.
    ArmSeqBehind,
    /// REQ-r12: the owner saw more operations than this blob remembers — a rollback (of any state, a
    /// signing or not) shown by the operation count.
    ArmOpsBehind,
    /// REQ-r12: the policy the owner's override expects (mandate, freeze, pending items, keys, TPM binding)
    /// is not the policy this blob holds — a reverted or substituted policy; refused before any count.
    ArmPolicyMismatch,
    /// REQ-r12 (host side): a status without a valid identity-key attestation is not shown or trusted.
    StatusUnattested,
    /// R13 (F-2026-12-02-02, L-01): the input blob's operation count is below what this enclave load already
    /// produced or opened — an older blob presented after a newer one, a signing or not (the `seq` mark sees
    /// signings only).
    StateRollback,
    /// R13 (F-2026-12-02-02): `INSTALL` of a keys-only blob in a process that has verified a counter proof of an
    /// anchored lineage — a second, unanchored lineage would be started under a living anchored one.
    InstallAfterAnchor,
    /// R13 (F-2026-12-02-03): a classified trusted-destination index is not in the judged mandate's list —
    /// impossible when one mandate classifies and judges; refused, never defaulted.
    TrustedIndex,
    /// R13 (F-2026-12-02-01, owner's machine): the attested identity card names an owner or recovery key other
    /// than the one the owner's tool holds or sent — the host substituted a key at `INIT`.
    CardKeysMismatch,
    /// R14 (C-R13-4): an `INIT` naming a genesis anchor whose attestation key is not a P-256 point or whose index Name
    /// is not a SHA-256 Name.
    InitAnchorInvalid,
    /// R14 (owner's machine): the attested identity card's genesis anchor is absent or names another TPM key or
    /// counter index than the one the owner's tool sent — the host stripped or substituted the anchor at `INIT`.
    CardAnchorMismatch,
    /// R14 (owner's machine): the counter the enclave certified at `INIT` is below the owner's own attested read taken
    /// before it — a counter that went backwards is not a counter.
    GenesisCounterBehind,
    /// R13 (F-2026-12-02-04, owner's machine): the policy digest recomputed from the attested status fields is
    /// not the attested digest — an enclave or a relay that does not add up; nothing is recorded.
    StatusDigestMismatch,
    /// REQ-r9: the state is TPM-bound and no counter proof was presented for this call.
    TpmRequired,
    /// REQ-r9: the counter proof is not a well-formed `TPM_ST_ATTEST_NV` attestation.
    TpmParse,
    /// REQ-r9: the proof's `extraData` is not the nonce this enclave issued for this call (a replay).
    TpmNonce,
    /// REQ-r9: the proof certifies an index other than the pinned one.
    TpmIndex,
    /// REQ-r9: the proof is not signed by the pinned attestation key.
    TpmSig,
    /// REQ-r9: the TPM certifies a counter other than the one this blob expects — the blob is not
    /// the latest state (a rollback, a crash between seal and increment, or a spurious increment).
    StateStale,
    /// REQ-r9a: an `Anchor` on a TPM-bound state names an attestation key or a counter index other
    /// than the sealed ones — the host handed the owner the identity of a TPM it controls. The TPM
    /// identity is bound for the wallet's life; a replaced TPM under a living wallet means a new
    /// wallet (or a re-bind ceremony), never a re-point by Anchor.
    AnchorTpmMismatch,
    /// REQ-r9a: the counter the host's live proof certifies is BELOW the value the owner saw
    /// certified — impossible for an honest, monotone TPM: a lying host or a replaced TPM.
    AnchorCounterBehind,
    /// R11 (C-EXT1-3): the sealed state opened but its policy fails its own bounds — impossible under the
    /// seal (every bound was validated at its write site and the seal preserved it): a corrupted state
    /// file, or a test build without the seal's MAC. Refused at the one door every op passes, before any
    /// gate reads a bound and before a counter proof is consumed.
    StateInvalid,
    /// R11 (C-EXT1-4): the trusted-destination scan would exceed its derivation bound (`wallet::DERIVATION_CAP`,
    /// the validated worst case) — unreachable for a mandate that passed `validate`; the bound makes the
    /// worst case explicit and refuses during the scan, never at its end.
    PolicyTooExpensive,
}

impl Reason {
    /// The stable identifier string of `POLICY.md §6`.
    pub fn code(&self) -> &'static str {
        match self {
            Reason::PsbtParse => "PSBT_PARSE",
            Reason::UnknownField => "UNKNOWN_FIELD",
            Reason::InputNoPrevTx => "INPUT_NO_PREVTX",
            Reason::InputPrevTxMismatch => "INPUT_PREVTX_MISMATCH",
            Reason::InputNotOwn => "INPUT_NOT_OWN",
            Reason::InputForeignForbidden => "INPUT_FOREIGN_FORBIDDEN",
            Reason::InputScriptType => "INPUT_SCRIPT_TYPE",
            Reason::OutputScriptType => "OUTPUT_SCRIPT_TYPE",
            Reason::ChangeIndexBeyondGap => "CHANGE_INDEX_BEYOND_GAP",
            Reason::Sighash => "SIGHASH",
            Reason::TxVersion => "TX_VERSION",
            Reason::RbfForbidden => "RBF_FORBIDDEN",
            Reason::OpReturnForbidden => "OPRETURN_FORBIDDEN",
            Reason::CapTx => "CAP_TX",
            Reason::CapWindow => "CAP_WINDOW",
            Reason::CapUnlistedTx => "CAP_UNLISTED_TX",
            Reason::CapUnlistedWindow => "CAP_UNLISTED_WINDOW",
            Reason::DestUnknown => "DEST_UNKNOWN",
            Reason::ReturnGrandparent => "RETURN_GRANDPARENT",
            Reason::ReturnSeveralPayers => "RETURN_SEVERAL_PAYERS",
            Reason::ReturnFunding => "RETURN_FUNDING",
            Reason::ReturnTooMany => "RETURN_TOO_MANY",
            Reason::ReturnScript => "RETURN_SCRIPT",
            Reason::ReturnAboveCoin => "RETURN_ABOVE_COIN",
            Reason::ReturnTwice => "RETURN_TWICE",
            Reason::ReturnChangeCoin => "RETURN_CHANGE_COIN",
            Reason::CapReturnTx => "CAP_RETURN_TX",
            Reason::CapReturnWindow => "CAP_RETURN_WINDOW",
            Reason::VoucherTooMany => "VOUCHER_TOO_MANY",
            Reason::VoucherParse => "VOUCHER_PARSE",
            Reason::VoucherScript => "VOUCHER_SCRIPT",
            Reason::VoucherAmount => "VOUCHER_AMOUNT",
            Reason::VoucherEnclave => "VOUCHER_ENCLAVE",
            Reason::VoucherSig => "VOUCHER_SIG",
            Reason::VoucherExpired => "VOUCHER_EXPIRED",
            Reason::VoucherTooFar => "VOUCHER_TOO_FAR",
            Reason::VoucherUsed => "VOUCHER_USED",
            Reason::VoucherListFull => "VOUCHER_LIST_FULL",
            Reason::CapVoucherWindow => "CAP_VOUCHER_WINDOW",
            Reason::CapTrustedTx(_) => "CAP_TRUSTED_TX",
            Reason::CapTrustedWindow(_) => "CAP_TRUSTED_WINDOW",
            Reason::TrustedUsageFull => "TRUSTED_USAGE_FULL",
            Reason::FeeAbs => "FEE_ABS",
            Reason::FeeRate => "FEE_RATE",
            Reason::FeeWindow => "FEE_WINDOW",
            Reason::TooManyInputs => "TOO_MANY_INPUTS",
            Reason::TooManyOutputs => "TOO_MANY_OUTPUTS",
            Reason::Overflow => "OVERFLOW",
            Reason::MandateExpired => "MANDATE_EXPIRED",
            Reason::Frozen => "FROZEN",
            Reason::ChainStale => "CHAIN_STALE",
            Reason::ChainReorg => "CHAIN_REORG",
            Reason::FreshnessMissing => "FRESHNESS_MISSING",
            Reason::FreshnessSig => "FRESHNESS_SIG",
            Reason::FreshnessTip => "FRESHNESS_TIP",
            Reason::FreshnessSeqBehind => "FRESHNESS_SEQ_BEHIND",
            Reason::PolicySig => "POLICY_SIG",
            Reason::PolicyNonce => "POLICY_NONCE",
            Reason::PolicyNetwork => "POLICY_NETWORK",
            Reason::PolicyWallet => "POLICY_WALLET",
            Reason::PolicyPending => "POLICY_PENDING",
            Reason::PolicyInvalid => "POLICY_INVALID",
            Reason::StateUnsealable => "STATE_UNSEALABLE",
            Reason::HeaderInvalid => "HEADER_INVALID",
            Reason::SeqBehindSession => "SEQ_BEHIND_SESSION",
            Reason::NotArmed => "NOT_ARMED",
            Reason::ArmChallenge => "ARM_CHALLENGE",
            Reason::ArmSeqBehind => "ARM_SEQ_BEHIND",
            Reason::ArmOpsBehind => "ARM_OPS_BEHIND",
            Reason::ArmPolicyMismatch => "ARM_POLICY_MISMATCH",
            Reason::StatusUnattested => "STATUS_UNATTESTED",
            Reason::StateRollback => "STATE_ROLLBACK",
            Reason::InstallAfterAnchor => "INSTALL_AFTER_ANCHOR",
            Reason::TrustedIndex => "TRUSTED_INDEX",
            Reason::CardKeysMismatch => "CARD_KEYS_MISMATCH",
            Reason::InitAnchorInvalid => "INIT_ANCHOR_INVALID",
            Reason::CardAnchorMismatch => "CARD_ANCHOR_MISMATCH",
            Reason::GenesisCounterBehind => "GENESIS_COUNTER_BEHIND",
            Reason::StatusDigestMismatch => "STATUS_DIGEST_MISMATCH",
            Reason::TpmRequired => "TPM_REQUIRED",
            Reason::TpmParse => "TPM_PARSE",
            Reason::TpmNonce => "TPM_NONCE",
            Reason::TpmIndex => "TPM_INDEX",
            Reason::TpmSig => "TPM_SIG",
            Reason::StateStale => "STATE_STALE",
            Reason::AnchorTpmMismatch => "ANCHOR_TPM_MISMATCH",
            Reason::AnchorCounterBehind => "ANCHOR_COUNTER_BEHIND",
            Reason::StateInvalid => "STATE_INVALID",
            Reason::PolicyTooExpensive => "POLICY_TOO_EXPENSIVE",
        }
    }
}

/// A refusal: one or more reasons. Never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(pub Vec<Reason>);

impl Refusal {
    /// One reason.
    pub fn one(r: Reason) -> Self {
        Refusal(alloc::vec![r])
    }
}

impl From<Reason> for Refusal {
    fn from(r: Reason) -> Self {
        Refusal::one(r)
    }
}

/// Host-side only (REQ-r9a C6): the sanctioned next step for the refusals an operator meets in the
/// daemon's answer, the plugin page or `owner-cli`. The enclave never carries these strings; the
/// host prints them next to the stable code so nobody retries into a wall.
#[cfg(feature = "std")]
pub fn hint_for_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "STATE_INVALID" => {
            "the sealed state opened but its policy fails its own bounds — impossible under the seal; a corrupted \
             state file or a test build: stop the daemon, restore the last written state file (the one the TPM counter \
             expects), nothing signs until then; if the file was not touched, tell the auditor"
        }
        "POLICY_TOO_EXPENSIVE" => {
            "the trusted-destination scan hit its derivation bound — unreachable for a mandate that passed its own \
             validation; the sealed mandate is not what INSTALL accepted: treat as STATE_INVALID and tell the auditor"
        }
        "ANCHOR_TPM_MISMATCH" => {
            "the host presented a TPM identity (attestation key / counter Name) different from the one this wallet is \
             bound to — do not retry; a replaced TPM under a living wallet means a new wallet, or a re-bind ceremony \
             (REQ pending); check tpm-info against the tpm-setup record and tell the auditor"
        }
        "ANCHOR_COUNTER_BEHIND" => {
            "the host's live counter proof is BELOW the value you saw certified — an honest TPM only moves forward; \
             do not retry with this host's files; take tpm-info and tpm-certify again and compare, then tell the auditor"
        }
        "ARM_OPS_BEHIND" => {
            "the enclave remembers fewer operations than you last saw — a rolled-back state (a tightening, a freeze \
             or a signing undone). Do not override before you have compared the policy the tool printed with what \
             you installed; `--i-have-investigated` is logged"
        }
        "ARM_POLICY_MISMATCH" => {
            "the policy this enclave holds (mandate, freeze, pending changes, keys, TPM binding) is not the one \
             your record expects — a reverted or substituted policy. Read the attested status, compare every \
             difference and its direction; only `--accept-policy <attested digest>` with `--i-have-investigated` \
             builds an override for it, both digests logged"
        }
        "STATUS_UNATTESTED" => {
            "the status the server returned carries no valid attestation by the enclave's identity key — the \
             daemon or the host is lying or outdated; nothing in it is shown or trusted"
        }
        "STATE_ROLLBACK" => {
            "the state file handed to the enclave remembers fewer operations than a blob this enclave load already \
             worked on — root restored an older state file without a restart; the newest file is the one to use; if \
             it is gone, this is a rollback: freeze, and tell the auditor"
        }
        "INSTALL_AFTER_ANCHOR" => {
            "a keys-only (just-initialised) state was offered for INSTALL to an enclave load that has already worked \
             on a TPM-anchored wallet — a second wallet lineage under a living anchored one is never installed in the \
             same load; a genuine new wallet is set up on a fresh daemon; anything else is root starting over without \
             you: freeze, and tell the auditor"
        }
        "TRUSTED_INDEX" => {
            "the classified trusted destination is not in the judged mandate's list — impossible in a correct enclave \
             (one mandate classifies and judges); treat as STATE_INVALID and tell the auditor"
        }
        "INIT_ANCHOR_INVALID" => {
            "the TPM named at initialisation is not well formed (the key is not a P-256 point or the counter's Name \
             is not a SHA-256 Name) — check the tpm-info file you carried; nothing was created"
        }
        "CARD_ANCHOR_MISMATCH" => {
            "the enclave's attested identity card does not name the TPM key and counter your tool sent at \
             initialisation — the host stripped or substituted the anchor; do not fund or install this wallet"
        }
        "GENESIS_COUNTER_BEHIND" => {
            "the counter the enclave certified at initialisation is lower than your own attested read taken just \
             before — a counter does not go backwards; another TPM answered; do not fund or install this wallet"
        }
        "CARD_KEYS_MISMATCH" => {
            "the enclave's attested identity card names an owner or recovery key other than the one your tool sent — \
             the server substituted a key at init; do NOT fund this wallet, do not record it; tell the auditor"
        }
        "STATUS_DIGEST_MISMATCH" => {
            "the policy digest recomputed from the attested status fields is not the digest the enclave attests — an \
             enclave build or a relay that does not add up; nothing is recorded or compared; tell the auditor"
        }
        "STATE_STALE" => {
            "the TPM counter and the sealed state disagree (a rollback, a crash between seal and increment, or a \
             persist that raced your anchor): the signer pauses; the owner's anchor (tpm-info → your nonce → \
             tpm-certify → owner-cli anchor → submit) is the remedy — from this state it is race-free"
        }
        "TPM_REQUIRED" => {
            "the state is TPM-bound and this call carried no counter proof: the daemon's TPM transport is missing or \
             failing (SIGNERD_TPM, /dev/tpmrm0, the tpm.env secret); fix the transport, nothing to sign until then"
        }
        "NOT_ARMED" => {
            "this enclave load has not been approved: the owner's `arm` (R7), or — when the state is TPM-anchored — \
             the first state-changing call with a fresh counter proof arms it (R9)"
        }
        _ => return None,
    })
}
