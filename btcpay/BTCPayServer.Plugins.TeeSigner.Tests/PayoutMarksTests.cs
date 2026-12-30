using NBitcoin;
using Xunit;

namespace BTCPayServer.Plugins.TeeSigner.Tests;

public class PayoutMarksTests
{
    private static readonly Network Net = Network.TestNet;
    private static Script P2wpkh(byte tag) => new Key(Enumerable.Repeat(tag, 32).ToArray()).PubKey.WitHash.ScriptPubKey;

    /// <summary>A transaction with one output per script, spending nothing that matters.</summary>
    private static Transaction Funder(byte salt, params Script[] outs)
    {
        var tx = Net.CreateTransaction();
        tx.Inputs.Add(new OutPoint(new uint256(Enumerable.Repeat(salt, 32).ToArray()), 0));
        foreach (var s in outs) tx.Outputs.Add(Money.Satoshis(50_000), s);
        return tx;
    }

    private static Transaction Paying(Script to, params (Transaction funder, uint n)[] from)
    {
        var tx = Net.CreateTransaction();
        foreach (var (f, n) in from) tx.Inputs.Add(new OutPoint(f.GetHash(), n));
        tx.Outputs.Add(Money.Satoshis(40_000), to);
        return tx;
    }

    // the same bytes are asserted on the Rust side, in owner/owner-cli/src/main.rs: the funding and return keys in
    // `a_return_marked_here_is_one_the_core_classifies_and_the_lies_are_refused_here`, the voucher key in
    // `a_voucher_signed_here_is_the_one_the_core_verifies_and_psbt_build_carries` — so the plugin and the tool
    // that the enclave's own tests use cannot drift apart
    [Fact]
    public void The_field_keys_are_the_ones_the_enclave_reads()
    {
        Assert.Equal("fc0a7465652d7369676e65720100", Convert.ToHexString(PayoutMarks.Key(PayoutMarks.InFundingTx, 0)).ToLowerInvariant());
        Assert.Equal("fc0a7465652d7369676e65720107", Convert.ToHexString(PayoutMarks.Key(PayoutMarks.InFundingTx, 7)).ToLowerInvariant());
        Assert.Equal("fc0a7465652d7369676e657202", Convert.ToHexString(PayoutMarks.Key(PayoutMarks.OutReturnOf)).ToLowerInvariant());
        Assert.Equal("fc0a7465652d7369676e657203", Convert.ToHexString(PayoutMarks.Key(PayoutMarks.OutVoucher)).ToLowerInvariant());
    }

    [Fact]
    public void One_payer_is_found_and_two_are_refused_by_name()
    {
        var payer = P2wpkh(1); var other = P2wpkh(2); var own = P2wpkh(3);
        var g0 = Funder(10, other, payer); var g1 = Funder(11, payer);
        var t = Paying(own, (g0, 1), (g1, 0));
        Assert.Equal(payer, PayoutMarks.SoleFundingScript(t, new[] { g0, g1 }, out var err));
        Assert.Null(err);

        // input 0 now spends the other script's output
        var t2 = Paying(own, (g0, 0), (g1, 0));
        Assert.Null(PayoutMarks.SoleFundingScript(t2, new[] { g0, g1 }, out err));
        Assert.Contains("more than one address", err);
    }

    [Fact]
    public void A_wrong_count_a_wrong_txid_a_missing_output_and_too_many_inputs_are_refused()
    {
        var payer = P2wpkh(1); var own = P2wpkh(3);
        var g0 = Funder(10, payer); var g1 = Funder(11, payer);
        var t = Paying(own, (g0, 0), (g1, 0));
        Assert.Null(PayoutMarks.SoleFundingScript(t, new[] { g0 }, out var err));
        Assert.Contains("1 funding transactions for 2 inputs", err);
        Assert.Null(PayoutMarks.SoleFundingScript(t, new[] { g1, g0 }, out err));
        Assert.Contains("does not have the txid", err);
        var t3 = Paying(own, (g0, 5));
        Assert.Null(PayoutMarks.SoleFundingScript(t3, new[] { g0 }, out err));
        Assert.Contains("has no output 5", err);

        var many = Enumerable.Range(0, 9).Select(i => Funder((byte)(20 + i), payer)).ToArray();
        var t9 = Paying(own, many.Select(g => (g, 0u)).ToArray());
        Assert.Null(PayoutMarks.SoleFundingScript(t9, many, out err));
        Assert.Contains("9 inputs", err);
        var t8 = Paying(own, many.Take(8).Select(g => (g, 0u)).ToArray());
        Assert.Equal(payer, PayoutMarks.SoleFundingScript(t8, many.Take(8).ToArray(), out err));

        var empty = Net.CreateTransaction();
        empty.Outputs.Add(Money.Satoshis(1), own);
        Assert.Null(PayoutMarks.SoleFundingScript(empty, Array.Empty<Transaction>(), out err));
        Assert.Contains("0 inputs", err);
    }

    [Fact]
    public void A_marked_psbt_keeps_its_fields_through_base64_and_names_the_right_input()
    {
        var payer = P2wpkh(1); var own = P2wpkh(3); var change = P2wpkh(4);
        var g0 = Funder(10, payer); var g1 = Funder(11, payer);
        var paying = Paying(own, (g0, 0), (g1, 0));
        var feeCoin = Funder(12, own);

        var spend = Net.CreateTransaction();
        spend.Inputs.Add(new OutPoint(feeCoin.GetHash(), 0));
        spend.Inputs.Add(new OutPoint(paying.GetHash(), 0));
        spend.Outputs.Add(Money.Satoshis(1_000), change);
        spend.Outputs.Add(Money.Satoshis(40_000), payer);
        var psbt = PSBT.FromTransaction(spend, Net);

        PayoutMarks.MarkReturn(psbt, input: 1, output: 1, new[] { g0, g1 });
        var back = PSBT.Parse(psbt.ToBase64(), Net);

        Assert.Empty(back.Inputs[0].Unknown);
        Assert.Equal(2, back.Inputs[1].Unknown.Count);
        Assert.Equal(g0.ToBytes(), back.Inputs[1].Unknown[PayoutMarks.Key(PayoutMarks.InFundingTx, 0)]);
        Assert.Equal(g1.ToBytes(), back.Inputs[1].Unknown[PayoutMarks.Key(PayoutMarks.InFundingTx, 1)]);
        Assert.Empty(back.Outputs[0].Unknown);
        Assert.Equal(new byte[] { 1, 0, 0, 0 }, back.Outputs[1].Unknown[PayoutMarks.Key(PayoutMarks.OutReturnOf)]);
        // the transaction itself is untouched: the id sent for signing is the id that comes back
        Assert.Equal(spend.GetHash(), back.GetGlobalTransaction().GetHash());
    }

    private static byte[] VoucherBytes(Script script, ulong max, uint notAfter, byte enclave = 0xE1)
    {
        var s = script.ToBytes();
        var b = new List<byte>();
        b.AddRange(Enumerable.Repeat(enclave, 32));
        b.AddRange(BitConverter.GetBytes((uint)s.Length));
        b.AddRange(s);
        b.AddRange(BitConverter.GetBytes(max));
        b.AddRange(BitConverter.GetBytes(notAfter));
        b.AddRange(Enumerable.Repeat((byte)0x0C, 16));
        b.AddRange(Enumerable.Repeat((byte)0x51, 64));
        return b.ToArray();
    }

    [Fact]
    public void A_voucher_decodes_strictly()
    {
        var script = P2wpkh(1);
        var bytes = VoucherBytes(script, 123_456, 340_000);
        Assert.Equal(32 + 4 + 22 + 8 + 4 + 16 + 64, bytes.Length);
        var v = PayoutMarks.DecodeVoucher(bytes)!;
        Assert.Equal(script, v.Script);
        Assert.Equal(123_456UL, v.MaxAmount);
        Assert.Equal(340_000U, v.NotAfter);
        Assert.Equal(Enumerable.Repeat((byte)0xE1, 32), v.EnclaveId);
        Assert.Equal(Enumerable.Repeat((byte)0x0C, 16), v.Nonce);

        Assert.Null(PayoutMarks.DecodeVoucher(null));
        Assert.Null(PayoutMarks.DecodeVoucher(bytes[..^1]));                      // one byte short
        Assert.Null(PayoutMarks.DecodeVoucher(bytes.Append((byte)0).ToArray())); // a trailing byte
        var zero = (byte[])bytes.Clone(); zero[32] = 0;                           // a script of no bytes
        Assert.Null(PayoutMarks.DecodeVoucher(zero));
        var longScript = (byte[])bytes.Clone(); longScript[32] = 43;              // a script over the bound
        Assert.Null(PayoutMarks.DecodeVoucher(longScript));
        Assert.Null(PayoutMarks.DecodeVoucher(new byte[193]));                    // over the length bound
    }

    [Fact]
    public void A_voucher_fits_only_its_script_amount_height_and_enclave()
    {
        var script = P2wpkh(1);
        var v = PayoutMarks.DecodeVoucher(VoucherBytes(script, 100_000, 340_000))!;
        var id = Enumerable.Repeat((byte)0xE1, 32).ToArray();
        Assert.True(PayoutMarks.VoucherFits(v, script, 100_000, 340_000, id));
        Assert.True(PayoutMarks.VoucherFits(v, script, 1, 340_000 - PayoutMarks.VoucherMaxAhead, null));
        // dated further ahead than the enclave accepts (VOUCHER_TOO_FAR): not yet
        Assert.False(PayoutMarks.VoucherFits(v, script, 1, 340_000 - PayoutMarks.VoucherMaxAhead - 1, null));
        Assert.False(PayoutMarks.VoucherFits(v, script, 1, 1, null));
        Assert.Equal(2_016u, PayoutMarks.VoucherMaxAhead);
        // a height at the top of the range does not wrap
        var top = PayoutMarks.DecodeVoucher(VoucherBytes(script, 100_000, uint.MaxValue))!;
        Assert.True(PayoutMarks.VoucherFits(top, script, 1, uint.MaxValue, null));
        Assert.False(PayoutMarks.VoucherFits(top, script, 1, 340_000, null));
        Assert.False(PayoutMarks.VoucherFits(v, P2wpkh(2), 100_000, 340_000, id));
        Assert.False(PayoutMarks.VoucherFits(v, script, 100_001, 340_000, id));
        Assert.False(PayoutMarks.VoucherFits(v, script, 100_000, 340_001, id));
        Assert.False(PayoutMarks.VoucherFits(v, script, 100_000, 340_000, Enumerable.Repeat((byte)0xE2, 32).ToArray()));
    }

    [Fact]
    public void A_voucher_field_goes_on_its_output()
    {
        var spend = Net.CreateTransaction();
        spend.Inputs.Add(new OutPoint(uint256.One, 0));
        spend.Outputs.Add(Money.Satoshis(1_000), P2wpkh(4));
        spend.Outputs.Add(Money.Satoshis(40_000), P2wpkh(1));
        var psbt = PSBT.FromTransaction(spend, Net);
        var voucher = VoucherBytes(P2wpkh(1), 40_000, 340_000);
        PayoutMarks.MarkVoucher(psbt, 1, voucher);
        var back = PSBT.Parse(psbt.ToBase64(), Net);
        Assert.Empty(back.Outputs[0].Unknown);
        Assert.Equal(voucher, back.Outputs[1].Unknown[PayoutMarks.Key(PayoutMarks.OutVoucher)]);
    }

    [Theory]
    [InlineData("FROZEN", PayoutMarks.Refusal.Transient)]
    [InlineData("CAP_RETURN_WINDOW", PayoutMarks.Refusal.Transient)]
    [InlineData("CAP_VOUCHER_WINDOW,VOUCHER_LIST_FULL", PayoutMarks.Refusal.Transient)]
    [InlineData("VOUCHER_TOO_FAR", PayoutMarks.Refusal.Transient)]
    [InlineData("DEST_UNKNOWN", PayoutMarks.Refusal.NeedsVoucher)]
    [InlineData("DEST_UNKNOWN,CAP_WINDOW", PayoutMarks.Refusal.NeedsVoucher)]
    [InlineData("DEST_UNKNOWN,RETURN_SCRIPT", PayoutMarks.Refusal.Final)]
    // #108, points 4 and 5: the fee is the node's estimate of the moment and falls again
    [InlineData("FEE_RATE", PayoutMarks.Refusal.Transient)]
    [InlineData("FEE_ABS", PayoutMarks.Refusal.Transient)]
    [InlineData("FEE_RATE,FEE_ABS,CAP_RETURN_WINDOW", PayoutMarks.Refusal.Transient)]
    [InlineData("DEST_UNKNOWN,FEE_RATE", PayoutMarks.Refusal.NeedsVoucher)]
    [InlineData("DEST_UNKNOWN,CAP_TX", PayoutMarks.Refusal.Final)]
    [InlineData("FEE_RATE,CAP_RETURN_TX", PayoutMarks.Refusal.Final)]
    [InlineData("RETURN_ABOVE_COIN", PayoutMarks.Refusal.Final)]
    [InlineData("RETURN_CHANGE_COIN", PayoutMarks.Refusal.Final)]
    [InlineData("VOUCHER_USED", PayoutMarks.Refusal.Final)]
    [InlineData("CAP_RETURN_TX", PayoutMarks.Refusal.Final)]
    [InlineData("UNKNOWN_FIELD", PayoutMarks.Refusal.Final)]
    [InlineData("SOMETHING_NEW", PayoutMarks.Refusal.Final)]
    [InlineData("", PayoutMarks.Refusal.Final)]
    public void Refusals_are_sorted_into_retry_wait_for_the_owner_and_count(string reasons, PayoutMarks.Refusal expected)
        => Assert.Equal(expected, PayoutMarks.Classify(reasons.Split(',', StringSplitOptions.RemoveEmptyEntries)));

    [Fact]
    public void A_dead_voucher_is_named_as_one()
    {
        foreach (var r in new[] { "VOUCHER_PARSE", "VOUCHER_SCRIPT", "VOUCHER_AMOUNT", "VOUCHER_ENCLAVE", "VOUCHER_SIG", "VOUCHER_EXPIRED", "VOUCHER_USED" })
            Assert.Contains(r, PayoutMarks.DeadVoucherReasons);
        foreach (var r in new[] { "VOUCHER_TOO_FAR", "VOUCHER_LIST_FULL", "CAP_VOUCHER_WINDOW", "VOUCHER_TOO_MANY" })
            Assert.DoesNotContain(r, PayoutMarks.DeadVoucherReasons);
    }

    [Fact]
    public void Hex_is_read_or_refused()
    {
        Assert.Equal(new byte[] { 0xAB, 0x01 }, PayoutMarks.Hex(" ab01\n"));
        Assert.Null(PayoutMarks.Hex("abc"));
        Assert.Null(PayoutMarks.Hex("zz"));
        Assert.Null(PayoutMarks.Hex(""));
        Assert.Null(PayoutMarks.Hex(null));
    }

    // review of PR #115: the reason a payout waits says what happened, the most telling cause first
    [Fact]
    public void The_reason_no_coin_goes_back_says_what_happened()
    {
        Assert.Equal("no coin in the wallet was paid from this address", PayoutMarks.WhyNoCoin(0, 0, 0, 0));
        Assert.Contains("smaller than the payout", PayoutMarks.WhyNoCoin(2, 1, 1, 1));
        var pruned = PayoutMarks.WhyNoCoin(0, 3, 0, 0);
        Assert.Contains("3 coin(s)", pruned);
        Assert.Contains("pruned", pruned);
        Assert.DoesNotContain("first seen", pruned);
        var unnamed = PayoutMarks.WhyNoCoin(0, 0, 1, 0);
        Assert.Contains("first seen already confirmed", unnamed);
        Assert.DoesNotContain("pruned", unnamed);
        var unseen = PayoutMarks.WhyNoCoin(0, 0, 0, 4);
        Assert.Contains("kept no record", unseen);
        Assert.DoesNotContain("was paid from this address", unseen);
    }

    // a class that is off answers with its window refusal too: both are in the transient list, and named apart
    // so the log can say the second reading
    [Fact]
    public void The_two_class_window_refusals_are_transient_and_named()
    {
        foreach (var r in PayoutMarks.ClassWindowReasons) Assert.Contains(r, PayoutMarks.TransientReasons);
        Assert.Equal(new[] { "CAP_RETURN_WINDOW", "CAP_VOUCHER_WINDOW" }, PayoutMarks.ClassWindowReasons.OrderBy(r => r).ToArray());
        // a return refused because its class is off carries CAP_RETURN_TX as well: not transient
        Assert.Equal(PayoutMarks.Refusal.Final, PayoutMarks.Classify(new[] { "CAP_RETURN_TX", "CAP_RETURN_WINDOW" }));
        Assert.Equal(262_144, PayoutMarks.MaxPsbtBytes);
    }

    [Theory]
    // what several payouts together can be refused for though each alone may pass
    [InlineData("CAP_TX")]
    [InlineData("CAP_UNLISTED_TX")]
    [InlineData("CAP_TRUSTED_TX")]
    [InlineData("TOO_MANY_OUTPUTS")]
    [InlineData("TOO_MANY_INPUTS")]
    // a refusal the plugin does not know, and one mixed with DEST_UNKNOWN: the same rule
    [InlineData("SOMETHING_NEW")]
    [InlineData("DEST_UNKNOWN,CAP_TX")]
    [InlineData("")]
    public void A_refusal_that_cannot_clear_is_counted_only_against_a_payout_asked_alone(string reasons)
    {
        var r = reasons.Split(',', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(PayoutMarks.Step.Halve, PayoutMarks.AfterRefusal(r, 3));
        Assert.Equal(PayoutMarks.Step.Halve, PayoutMarks.AfterRefusal(r, 2));
        Assert.Equal(PayoutMarks.Step.Count, PayoutMarks.AfterRefusal(r, 1));
    }

    [Fact]
    public void A_refusal_that_clears_or_asks_for_a_voucher_is_never_halved_or_counted()
    {
        foreach (var n in new[] { 1, 2, 8 })
        {
            Assert.Equal(PayoutMarks.Step.Retry, PayoutMarks.AfterRefusal(new[] { "CAP_WINDOW" }, n));
            Assert.Equal(PayoutMarks.Step.OneByOne, PayoutMarks.AfterRefusal(new[] { "DEST_UNKNOWN" }, n));
            Assert.Equal(PayoutMarks.Step.OneByOne, PayoutMarks.AfterRefusal(new[] { "DEST_UNKNOWN", "CAP_WINDOW" }, n));
        }
    }

    // #108, points 4 and 5: a fee refusal is never counted; FEE_ABS of several payouts together is halved, since
    // the fee of one transaction grows with its outputs and may hold at any estimate
    [Fact]
    public void A_fee_refusal_is_retried_for_one_payout_and_FEE_ABS_halves_a_batch()
    {
        Assert.Equal(PayoutMarks.Step.Retry, PayoutMarks.AfterRefusal(new[] { "FEE_ABS" }, 1));
        Assert.Equal(PayoutMarks.Step.Retry, PayoutMarks.AfterRefusal(new[] { "FEE_RATE" }, 1));
        Assert.Equal(PayoutMarks.Step.Retry, PayoutMarks.AfterRefusal(new[] { "FEE_RATE" }, 5));
        Assert.Equal(PayoutMarks.Step.Retry, PayoutMarks.AfterRefusal(new[] { "FEE_RATE", "FEE_ABS" }, 1));
        Assert.Equal(PayoutMarks.Step.Halve, PayoutMarks.AfterRefusal(new[] { "FEE_ABS" }, 2));
        Assert.Equal(PayoutMarks.Step.Halve, PayoutMarks.AfterRefusal(new[] { "FEE_RATE", "FEE_ABS" }, 8));
        Assert.Equal(PayoutMarks.Step.Halve, PayoutMarks.AfterRefusal(new[] { "FEE_ABS", "CAP_WINDOW" }, 3));
        // with DEST_UNKNOWN the payouts are asked one by one anyway, and one alone then waits or is retried
        Assert.Equal(PayoutMarks.Step.OneByOne, PayoutMarks.AfterRefusal(new[] { "DEST_UNKNOWN", "FEE_ABS" }, 4));
        Assert.Equal(PayoutMarks.Step.OneByOne, PayoutMarks.AfterRefusal(new[] { "DEST_UNKNOWN", "FEE_RATE" }, 1));
        Assert.Contains(PayoutMarks.FeeAbs, PayoutMarks.TransientReasons);
    }

    // #108, points 7 and 8: the closest voucher that fits, and one dated too far ahead does not stand in the way
    [Fact]
    public void The_voucher_picked_is_the_closest_that_fits_now()
    {
        var script = P2wpkh(1);
        string H(ulong max, uint notAfter, Script? sc = null) => Convert.ToHexString(VoucherBytes(sc ?? script, max, notAfter)).ToLowerInvariant();
        var large = H(500_000, 340_100);
        var small = H(50_000, 340_100);
        var smallLater = H(50_000, 340_200);
        var tooFar = H(40_000, 340_000 + 5_000);
        var passed = H(40_000, 339_999);
        var other = H(40_000, 340_100, P2wpkh(2));
        // the small payout takes the small voucher whatever the order, and leaves the large one
        Assert.Equal(small, PayoutMarks.PickVoucher(new[] { large, small }, script, 30_000, 340_000));
        Assert.Equal(small, PayoutMarks.PickVoucher(new[] { small, large }, script, 30_000, 340_000));
        // the large payout can only take the large one
        Assert.Equal(large, PayoutMarks.PickVoucher(new[] { small, large }, script, 60_000, 340_000));
        // equal bounds: the one that expires first
        Assert.Equal(small, PayoutMarks.PickVoucher(new[] { smallLater, small }, script, 30_000, 340_000));
        // too far ahead, passed, another address, and text that is not a voucher are passed over
        Assert.Equal(large, PayoutMarks.PickVoucher(new[] { tooFar, passed, other, "zz", "", large }, script, 30_000, 340_000));
        Assert.Null(PayoutMarks.PickVoucher(new[] { tooFar, passed, other }, script, 30_000, 340_000));
        Assert.Null(PayoutMarks.PickVoucher(Array.Empty<string>(), script, 30_000, 340_000));
        // a voucher passed over only for its height is named, so that the owner is told (the others are not)
        Assert.True(PayoutMarks.VoucherTooFar(new[] { passed, other, tooFar }, script, 30_000, 340_000));
        Assert.False(PayoutMarks.VoucherTooFar(new[] { passed, other, large, "zz" }, script, 30_000, 340_000));
        Assert.False(PayoutMarks.VoucherTooFar(new[] { tooFar }, script, 40_001, 340_000));      // would not cover it anyway
        Assert.False(PayoutMarks.VoucherTooFar(new[] { tooFar }, script, 30_000, 340_000 + 2_984)); // exactly 2,016 ahead
        Assert.True(PayoutMarks.VoucherTooFar(new[] { tooFar }, script, 30_000, 340_000 + 2_983));
        // the one dated too far is picked once the chain has come within reach
        Assert.Equal(tooFar, PayoutMarks.PickVoucher(new[] { tooFar, large }, script, 30_000, 340_000 + 5_000 - PayoutMarks.VoucherMaxAhead));
    }

    // #108, point 15: records of payments that never became a coin do not stay for good
    [Fact]
    public void Funding_records_of_payments_that_are_no_coin_are_stale_except_the_one_just_kept()
    {
        uint256 T(byte b) => new(Enumerable.Repeat(b, 32).ToArray());
        var coins = new HashSet<uint256> { T(1), T(2) };
        // 3 was replaced, 4 has just been kept and is not yet among the coins, 1 and 2 are coins; 5 is no coin and
        // NBXplorer does not know it for this wallet (rebuilt, wiped): its record stays
        var all = new[] { T(1).ToString(), T(2).ToString(), T(3).ToString(), T(4).ToString(), "not-a-txid", T(5).ToString() };
        var known = new HashSet<uint256> { T(1), T(2), T(3), T(4) };
        Assert.Equal(new[] { T(3), T(5) }, PayoutMarks.StaleCandidates(all, coins, T(4)));
        Assert.Equal(new[] { T(3).ToString(), "not-a-txid" }, PayoutMarks.StaleFunding(all, coins, T(4), known));
        // nothing known (NBXplorer's database rebuilt): nothing but the malformed name goes, whatever the coin list says
        Assert.Equal(new[] { "not-a-txid" }, PayoutMarks.StaleFunding(all, new HashSet<uint256>(), T(4), new HashSet<uint256>()));
        Assert.Empty(PayoutMarks.StaleFunding(new[] { T(1).ToString() }, coins, T(9), known));
        Assert.Empty(PayoutMarks.StaleFunding(Array.Empty<string>(), coins, T(9), known));
        // a wallet with no coin left keeps only the record just made
        Assert.Equal(new[] { T(1).ToString() }, PayoutMarks.StaleFunding(new[] { T(1).ToString(), T(4).ToString() }, new HashSet<uint256>(), T(4), known));
    }

    [Fact]
    public void Halving_ends_at_one_payout_from_any_batch()
    {
        for (var n = 2; n <= 64; n++)
        {
            var k = n;
            var steps = 0;
            while (k > 1) { k = PayoutMarks.Halved(k); steps++; Assert.True(k >= 1); }
            Assert.Equal(1, k);
            Assert.True(steps <= 6);
        }
    }
}
