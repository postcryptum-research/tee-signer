using NBitcoin;

namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>What a payout to an address off the mandate's list rides on under a version 2 mandate (REQ-r20): the
/// PSBT fields that say "this output returns the coin of that input to the script that paid it" or "this output is
/// paid by this voucher of the owner's", and the plugin's own reading of the enclave's refusals. Pure functions of
/// NBitcoin types, with no BTCPay type in sight, so that they are tested on their own
/// (btcpay/BTCPayServer.Plugins.TeeSigner.Tests).
///
/// Nothing here is trusted by the enclave: it recomputes every txid, reads the payer's script from the funding
/// transactions itself and verifies the voucher's signature. A wrong field costs a refusal by name, never a
/// payment. The checks below repeat the enclave's only to refuse early, with a message a person can act on.</summary>
public static class PayoutMarks
{
    /// <summary>The prefix of this project's proprietary PSBT fields (core/src/classify.rs, PSBT_PREFIX).</summary>
    public static readonly byte[] Prefix = "tee-signer"u8.ToArray();
    /// <summary>Per input: one funding transaction of the input's previous transaction. Key data: one byte, the
    /// index j of the previous transaction's input it funds. Value: the transaction, consensus-serialised.</summary>
    public const byte InFundingTx = 0x01;
    /// <summary>Per output: "returns the coin of input k". No key data. Value: k, four bytes little-endian.</summary>
    public const byte OutReturnOf = 0x02;
    /// <summary>Per output: "paid by this voucher". No key data. Value: the encoded voucher.</summary>
    public const byte OutVoucher = 0x03;

    /// <summary>The most inputs the paying transaction may have for its coin to be returnable (core/src/ret.rs).</summary>
    public const int MaxFundingInputs = 8;
    /// <summary>The longest encoded voucher and the longest script one may name (core/src/voucher.rs).</summary>
    public const int MaxVoucherBytes = 192;
    /// <summary>The most bytes of a whole PSBT the enclave reads (`MAX_PSBT`, core/src/proto.rs); above it the
    /// answer is PSBT_PARSE.</summary>
    public const int MaxPsbtBytes = 262_144;
    public const int MaxVoucherScript = 42;

    /// <summary>The key of a proprietary field as BIP 174 writes it and as NBitcoin keeps an unknown key (the type
    /// byte included): 0xFC, the prefix with its length, the subtype, the key data.</summary>
    public static byte[] Key(byte subtype, params byte[] keyData)
    {
        var key = new byte[2 + Prefix.Length + 1 + keyData.Length];
        key[0] = 0xFC;
        key[1] = (byte)Prefix.Length;
        Prefix.CopyTo(key, 2);
        key[2 + Prefix.Length] = subtype;
        keyData.CopyTo(key, 3 + Prefix.Length);
        return key;
    }

    /// <summary>The one script every input of <paramref name="paying"/> spends, read from the funding transactions
    /// (<paramref name="funders"/>[j] is the transaction whose output input j spends) — the rule of the enclave's
    /// `ret::sole_funding_script`. Null with the reason when the coin can be returned to nobody.</summary>
    public static Script? SoleFundingScript(Transaction paying, IReadOnlyList<Transaction> funders, out string? error)
    {
        error = null;
        var n = paying.Inputs.Count;
        if (n == 0 || n > MaxFundingInputs)
        {
            error = $"the transaction that paid this coin has {n} inputs; a return is possible with 1 to {MaxFundingInputs}";
            return null;
        }
        if (funders.Count != n)
        {
            error = $"{funders.Count} funding transactions for {n} inputs";
            return null;
        }
        Script? sole = null;
        for (var j = 0; j < n; j++)
        {
            var prev = paying.Inputs[j].PrevOut;
            if (prev.IsNull)
            {
                error = "the transaction that paid this coin is a coinbase";
                return null;
            }
            if (funders[j].GetHash() != prev.Hash)
            {
                error = $"funding transaction {j} does not have the txid input {j} spends";
                return null;
            }
            if (prev.N >= funders[j].Outputs.Count)
            {
                error = $"funding transaction {j} has no output {prev.N}";
                return null;
            }
            var script = funders[j].Outputs[(int)prev.N].ScriptPubKey;
            if (sole is null) sole = script;
            else if (sole != script)
            {
                error = "the coin was paid from more than one address: a return goes to the ONE address that paid the whole coin; this refund needs a voucher";
                return null;
            }
        }
        return sole;
    }

    /// <summary>Mark <paramref name="output"/> of the PSBT as the return of the coin its <paramref name="input"/>
    /// spends, and attach the funding transactions the enclave reads the payer from. The PSBT must already carry
    /// that input's full previous transaction (the plugin always asks NBXplorer for it).</summary>
    public static void MarkReturn(PSBT psbt, int input, int output, IReadOnlyList<Transaction> funders)
    {
        if (funders.Count == 0 || funders.Count > MaxFundingInputs)
            throw new ArgumentException("1 to 8 funding transactions", nameof(funders));
        for (var j = 0; j < funders.Count; j++)
            psbt.Inputs[input].Unknown[Key(InFundingTx, (byte)j)] = funders[j].ToBytes();
        psbt.Outputs[output].Unknown[Key(OutReturnOf)] = BitConverter.IsLittleEndian
            ? BitConverter.GetBytes((uint)input)
            : BitConverter.GetBytes((uint)input).Reverse().ToArray();
    }

    /// <summary>Attach the owner's voucher to the output it pays.</summary>
    public static void MarkVoucher(PSBT psbt, int output, byte[] voucher)
        => psbt.Outputs[output].Unknown[Key(OutVoucher)] = voucher;

    /// <summary>What the plugin reads of a voucher: enough to match it to a payout and to drop one that is spent
    /// or out of date. The signature is the enclave's to judge.</summary>
    public sealed record Voucher(byte[] EnclaveId, Script Script, ulong MaxAmount, uint NotAfter, byte[] Nonce);

    /// <summary>Strict decode of `voucher::Voucher::encode`: enclave id (32), script (u32 length, 1 to 42 bytes),
    /// max amount (u64), last height (u32), nonce (16), signature (64); little-endian; no trailing byte.</summary>
    public static Voucher? DecodeVoucher(byte[]? b)
    {
        if (b is null || b.Length > MaxVoucherBytes || b.Length < 32 + 4) return null;
        var len = BitConverter.ToUInt32(Le(b, 32, 4));
        if (len == 0 || len > MaxVoucherScript) return null;
        var n = (int)len;
        if (b.Length != 32 + 4 + n + 8 + 4 + 16 + 64) return null;
        var at = 36 + n;
        return new Voucher(
            b[..32],
            Script.FromBytesUnsafe(b[36..at]),
            BitConverter.ToUInt64(Le(b, at, 8)),
            BitConverter.ToUInt32(Le(b, at + 8, 4)),
            b[(at + 12)..(at + 28)]);
    }

    private static byte[] Le(byte[] b, int at, int n)
    {
        var s = b[at..(at + n)];
        if (!BitConverter.IsLittleEndian) Array.Reverse(s);
        return s;
    }

    /// <summary>Hex, or null when the text is not hex of whole bytes.</summary>
    public static byte[]? Hex(string? s)
    {
        s = s?.Trim();
        if (string.IsNullOrEmpty(s) || s.Length % 2 != 0) return null;
        try { return Convert.FromHexString(s); } catch (FormatException) { return null; }
    }

    /// <summary>How far past the enclave's best height a voucher's height may reach (core/src/voucher.rs, MAX_AHEAD):
    /// one dated further is answered VOUCHER_TOO_FAR until the chain has come that close.</summary>
    public const uint VoucherMaxAhead = 2_016;

    /// <summary>Does this voucher fit this payout now: the same script, an amount it covers, a height not yet passed
    /// and not further ahead than the enclave accepts, and (when the daemon names its identity key) this enclave.</summary>
    public static bool VoucherFits(Voucher v, Script script, ulong amountSats, uint bestHeight, byte[]? enclaveId)
        => v.Script == script && amountSats <= v.MaxAmount && v.NotAfter >= bestHeight
           && (ulong)v.NotAfter <= (ulong)bestHeight + VoucherMaxAhead
           && (enclaveId is null || v.EnclaveId.AsSpan().SequenceEqual(enclaveId));

    /// <summary>Of the stored vouchers (hex) the one this payout should use, or null: among those that fit, the one
    /// with the smallest amount bound, then the earliest height — so a small payout does not use up the voucher a
    /// larger payout to the same address needs, and a voucher dated too far ahead does not stand in the way of one
    /// that can be used now (#108, points 7 and 8).</summary>
    public static string? PickVoucher(IEnumerable<string> stored, Script script, ulong amountSats, uint bestHeight)
    {
        string? best = null;
        Voucher? bestV = null;
        foreach (var hex in stored)
        {
            if (Hex(hex) is not { } bytes || DecodeVoucher(bytes) is not { } v || !VoucherFits(v, script, amountSats, bestHeight, null))
                continue;
            if (bestV is null || v.MaxAmount < bestV.MaxAmount || (v.MaxAmount == bestV.MaxAmount && v.NotAfter < bestV.NotAfter))
            {
                best = hex;
                bestV = v;
            }
        }
        return best;
    }

    /// <summary>Does the store hold a voucher that would fit this payout but for its height, which lies further ahead
    /// than the enclave accepts. PickVoucher passes such a voucher over; this is what lets the plugin say so.</summary>
    public static bool VoucherTooFar(IEnumerable<string> stored, Script script, ulong amountSats, uint bestHeight)
        => stored.Any(hex => Hex(hex) is { } bytes && DecodeVoucher(bytes) is { } v
            && v.Script == script && amountSats <= v.MaxAmount && (ulong)v.NotAfter > (ulong)bestHeight + VoucherMaxAhead);

    /// <summary>Why no coin of the wallet's can go back to this address, the most telling cause first.</summary>
    public static string WhyNoCoin(int small, int pruned, int unnamed, int unseen)
    {
        if (small > 0) return $"the {small} coin(s) this address paid are each smaller than the payout (a return gives back one coin, no more than its value)";
        var parts = new List<string>();
        if (pruned > 0) parts.Add($"{pruned} coin(s) whose funding transactions the node no longer serves (their block is pruned)");
        if (unnamed > 0) parts.Add($"{unnamed} coin(s) whose funding transactions the node could not find a block for (the payment was first seen already confirmed)");
        if (unseen > 0) parts.Add($"{unseen} coin(s) received while the plugin kept no record (BTCPay Server was down, or the coin is older than this version of the plugin)");
        return parts.Count == 0
            ? "no coin in the wallet was paid from this address"
            : "no coin in the wallet is known to be paid from this address; who paid these is not known: " + string.Join("; ", parts);
    }

    /// <summary>Refusals that clear by themselves (a window rolls over, the owner unfreezes or arms, the header
    /// feed catches up, a place in the used-voucher list frees up). They never count towards switching the
    /// processor off for a payout: retrying costs nothing, no signature is produced. CAP_RETURN_WINDOW and
    /// CAP_VOUCHER_WINDOW are also what a class that is OFF in the mandate answers (a zero cap); for a voucher
    /// it then comes alone, so the log line for these two says both readings. FEE_RATE and FEE_ABS are here
    /// because the fee comes from the node's estimate at the moment of the build: it falls again, and a refund or
    /// a payout asked in a fee spike must not be counted out, or made voucher-only, for it (#108, points 4 and 5).
    /// FEE_ABS of several payouts together may never clear: AfterRefusal halves that batch. Two more do not clear
    /// by themselves and are asked every minute all the same: the store's fallback rate above the mandate's
    /// maxFeeRate where the node gives no estimate, and one payout funded from so many small coins that its fee is
    /// above maxFeeAbs. The log line for a fee refusal names the three settings to look at.</summary>
    public static readonly IReadOnlySet<string> TransientReasons = new HashSet<string>
    {
        "CAP_WINDOW", "CAP_UNLISTED_WINDOW", "CAP_TRUSTED_WINDOW", "TRUSTED_USAGE_FULL", "FEE_WINDOW",
        "FEE_RATE", "FEE_ABS",
        "FROZEN", "NOT_ARMED", "CHAIN_STALE", "CHAIN_REORG",
        "FRESHNESS_MISSING", "FRESHNESS_SIG", "FRESHNESS_TIP", "FRESHNESS_SEQ_BEHIND", "SEQ_BEHIND_SESSION",
        "CAP_RETURN_WINDOW", "CAP_VOUCHER_WINDOW", "VOUCHER_LIST_FULL", "VOUCHER_TOO_FAR",
    };

    /// <summary>Refusals that say the voucher itself will never pay this output: it is dropped from the store.</summary>
    public static readonly IReadOnlySet<string> DeadVoucherReasons = new HashSet<string>
    {
        "VOUCHER_PARSE", "VOUCHER_SCRIPT", "VOUCHER_AMOUNT", "VOUCHER_ENCLAVE", "VOUCHER_SIG", "VOUCHER_EXPIRED", "VOUCHER_USED",
    };

    /// <summary>The two refusals that mean either "this class's window is full" or "this class is off in the mandate".</summary>
    public static readonly IReadOnlySet<string> ClassWindowReasons = new HashSet<string> { "CAP_RETURN_WINDOW", "CAP_VOUCHER_WINDOW" };

    /// <summary>The address is off the mandate's list and the payout carried neither a return nor a voucher.</summary>
    public const string DestUnknown = "DEST_UNKNOWN";

    public enum Refusal
    {
        /// <summary>Clears by itself: retried, never counted.</summary>
        Transient,
        /// <summary>The payout waits for the owner's voucher: retried, never counted, said in the log.</summary>
        NeedsVoucher,
        /// <summary>Can never clear as built: counted towards switching the processor off for the payout.</summary>
        Final,
    }

    /// <summary>How the processor treats a refusal. An empty list of reasons is Final: a refusal the daemon did
    /// not name is not one the plugin may retry for ever.</summary>
    public static Refusal Classify(IReadOnlyCollection<string> reasons)
    {
        if (reasons.Count == 0) return Refusal.Final;
        if (reasons.All(TransientReasons.Contains)) return Refusal.Transient;
        if (reasons.All(r => r == DestUnknown || TransientReasons.Contains(r))) return Refusal.NeedsVoucher;
        return Refusal.Final;
    }

    public enum Step
    {
        /// <summary>Clears by itself: the same payouts are asked again in a later run, nothing is counted.</summary>
        Retry,
        /// <summary>DEST_UNKNOWN: each payout is asked alone, with a return or a voucher if one is found.</summary>
        OneByOne,
        /// <summary>A refusal that cannot clear, given to several payouts at once: half of them are asked again.</summary>
        Halve,
        /// <summary>A refusal that cannot clear, given to one payout: counted against it.</summary>
        Count,
    }

    /// <summary>What follows a refusal of payouts sent without a return or a voucher. A refusal that cannot clear
    /// is counted only against a payout that was asked alone: several together can be refused for what none of
    /// them is refused for alone — the total above a cap of one transaction (CAP_TX, CAP_UNLISTED_TX,
    /// CAP_TRUSTED_TX), more outputs or coins than the mandate allows (TOO_MANY_OUTPUTS, TOO_MANY_INPUTS) — and the
    /// plugin, which does not know the mandate, cannot tell these from a refusal every one of them would get. So the
    /// batch is halved until one payout answers for itself. The fee that grows with the outputs (FEE_ABS) halves a
    /// batch too, and alone it is retried, not counted.</summary>
    public static Step AfterRefusal(IReadOnlyCollection<string> reasons, int payouts) => Classify(reasons) switch
    {
        // the fee of one transaction grows with its outputs: for one payout FEE_ABS clears when the estimate
        // falls, for several it may hold at any estimate, so they are asked in a smaller batch
        Refusal.Transient when payouts > 1 && reasons.Contains(FeeAbs) => Step.Halve,
        Refusal.Transient => Step.Retry,
        Refusal.NeedsVoucher => Step.OneByOne,
        _ => payouts > 1 ? Step.Halve : Step.Count,
    };

    /// <summary>The fee of the whole transaction is above the mandate's maxFeeAbs.</summary>
    public const string FeeAbs = "FEE_ABS";

    /// <summary>Which kept funding records (named by txid) to drop: those of transactions NBXplorer knows for this
    /// wallet (<paramref name="known"/>) none of whose outputs is a coin of the wallet's now, the one just kept
    /// excepted, and any whose name is not a txid. A payment that was replaced never becomes a coin, and its record —
    /// up to 200,000 bytes of transactions — would otherwise stay for good; a payer can make many by replacing one
    /// payment again and again (#108, point 15). A transaction that is not among the known keeps its record: a coin
    /// list that is short (NBXplorer rebuilt, the wallet not yet rescanned) then removes nothing, and a record
    /// cannot be made again once its payment has confirmed.</summary>
    public static List<string> StaleFunding(IEnumerable<string> kept, IReadOnlySet<uint256> coinTxids, uint256 justKept, IReadOnlySet<uint256> known)
        => kept.Where(id => !uint256.TryParse(id, out var t) || (t != justKept && !coinTxids.Contains(t) && known.Contains(t))).ToList();

    /// <summary>The kept records NBXplorer has to be asked about before StaleFunding can decide: txids that are
    /// neither the one just kept nor a coin's.</summary>
    public static List<uint256> StaleCandidates(IEnumerable<string> kept, IReadOnlySet<uint256> coinTxids, uint256 justKept)
        => kept.Select(id => uint256.TryParse(id, out var t) ? t : null).Where(t => t is not null && t != justKept && !coinTxids.Contains(t)).Select(t => t!).ToList();

    /// <summary>The size of the batch asked after one of <paramref name="payouts"/> was halved: never zero for two or more.</summary>
    public static int Halved(int payouts) => payouts / 2; // SafeMath is the Rust crates' rule; an int halved cannot overflow
}
