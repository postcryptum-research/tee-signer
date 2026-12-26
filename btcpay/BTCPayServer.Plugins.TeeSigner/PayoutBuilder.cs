using BTCPayServer.Data;
using BTCPayServer.Services.Wallets;
using NBitcoin;
using NBXplorer;
using NBXplorer.Models;

namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>Builds the PSBT of one payment through NBXplorer and, for an address off the mandate's list, finds
/// what the payment can ride on under a version 2 mandate (REQ-r20): a voucher of the owner's that the store
/// holds, or a coin of the wallet's that the address itself paid, which is then spent in the payment and marked
/// as returned. Shared by the payout processor and the plugin's Send page. It only arranges bytes: the enclave
/// judges every one of them again.</summary>
public class PayoutBuilder
{
    private readonly ExplorerClientProvider _explorers;
    private readonly BTCPayWalletProvider _wallets;
    private readonly FundingCapture _funding;
    private readonly VoucherStore _vouchers;

    public PayoutBuilder(ExplorerClientProvider explorers, BTCPayWalletProvider wallets, FundingCapture funding, VoucherStore vouchers)
    {
        _explorers = explorers;
        _wallets = wallets;
        _funding = funding;
        _vouchers = vouchers;
    }

    // Signed transactions the node has not taken (#108, point 2): txid -> the coins it spends. NBXplorer learns of a
    // transaction only when the node has it, so until then these coins look unspent, and a later build that spent
    // them would make a transaction that conflicts with the signed one. In memory only: after a restart of BTCPay
    // the list is empty (README, "What this does not cover").
    private readonly System.Collections.Concurrent.ConcurrentDictionary<uint256, OutPoint[]> _held = new();

    /// <summary>Keeps the coins of a signed transaction the node did not take out of later builds, until NBXplorer
    /// knows the transaction.</summary>
    public void Hold(Transaction tx) => _held[tx.GetHash()] = tx.Inputs.Select(i => i.PrevOut).ToArray();

    /// <summary>The transactions held now, for the log: a build that is short because of them says so.</summary>
    public IReadOnlyList<uint256> HeldTransactions => _held.Keys.ToList();

    /// <summary>The coin a return would spend is held (a hold appeared between the lookup and the build).</summary>
    public sealed class HeldCoinException : Exception
    {
        public HeldCoinException() : base("the coin to return is spent by a signed transaction the node has not taken yet") { }
    }

    /// <summary>The coins held now. A transaction NBXplorer has come to know is let go: its coins are then spent in
    /// NBXplorer's own view. An answer that fails keeps the hold.</summary>
    private async Task<HashSet<OutPoint>> Held(ExplorerClient explorer, CancellationToken ct)
    {
        var held = new HashSet<OutPoint>();
        foreach (var (txid, coins) in _held.ToArray())
        {
            var known = false;
            try { known = await explorer.GetTransactionAsync(txid, ct) is not null; }
            catch (Exception e) when (e is not OperationCanceledException) { /* held */ }
            if (known) _held.TryRemove(txid, out _);
            else held.UnionWith(coins);
        }
        return held;
    }

    /// <summary>What a payment to an unlisted address rides on.</summary>
    public sealed record Mark(string? VoucherHex, OutPoint? Coin, IReadOnlyList<Transaction>? Funders)
    {
        public bool IsVoucher => VoucherHex is not null;
        public override string ToString() => IsVoucher ? "voucher" : $"return of {Coin}";
    }

    /// <summary>A voucher the store holds that fits, else (unless only a voucher is wanted) a coin the destination
    /// itself paid. Null with the reason a person can act on when there is neither. A voucher the store holds that
    /// is dated too far ahead is named in <c>tooFar</c> (empty when there is none), with a coin too; the reason
    /// carries it as well.</summary>
    public async Task<(Mark? mark, string why, string tooFar)> FindMark(string storeId, DerivationSchemeSettings config, BTCPayNetwork network,
        Script destination, Money amount, uint bestHeight, int minConfirmations, bool voucherOnly, CancellationToken ct, bool returnOnly = false)
    {
        var sats = (ulong)amount.Satoshi;
        if (!returnOnly && PayoutMarks.PickVoucher(await _vouchers.Get(storeId), destination, sats, bestHeight) is { } picked)
            return (new Mark(picked, null, null), "", "");
        // #108: a voucher dated beyond what the enclave accepts is passed over, and the owner is told so
        var tooFar = !returnOnly && PayoutMarks.VoucherTooFar(await _vouchers.Get(storeId), destination, sats, bestHeight)
            ? $"; the store holds a voucher for it dated more than {PayoutMarks.VoucherMaxAhead} blocks ahead of the signer's height {bestHeight}, which the enclave does not accept yet (VOUCHER_TOO_FAR): it is used once the chain is that close, or sign one with a nearer height"
            : "";
        if (voucherOnly) return (null, "the store holds no voucher for it that can be used now" + tooFar, tooFar);

        var walletId = new WalletId(storeId, network.CryptoCode);
        var wallet = _wallets.GetWallet(network);
        var coins = (await wallet.GetUnspentCoins(config.AccountDerivation, minConfirmations > 0, ct))
            // the receive branch only: a coin on the change branch is never returned, whoever paid it
            .Where(c => c.KeyPath is { Indexes.Length: 2 } k && k.Indexes[0] == 0)
            .Where(c => c.Confirmations >= minConfirmations && c.Value is Money)
            .OrderBy(c => ((Money)c.Value).Satoshi)
            .ToList();
        var explorer = _explorers.GetExplorerClient(network.CryptoCode);
        var held = await Held(explorer, ct);
        coins.RemoveAll(c => held.Contains(c.OutPoint));
        var records = await _funding.LoadMany(walletId, coins.Select(c => c.OutPoint.Hash));
        // what was seen on the way, for the reason given when nothing fits
        int unseen = 0, pruned = 0, unnamed = 0, small = 0;
        foreach (var coin in coins)
        {
            if (!records.TryGetValue(coin.OutPoint.Hash, out var record)) { unseen++; continue; }
            if (record.NotReturnable is not null) continue;
            var enough = (Money)coin.Value >= amount;
            if (!record.Complete)
            {
                if (!enough) continue;
                // a funding transaction that was not at hand when the payment arrived: one whose block is known
                // is asked once more
                var again = await _funding.Load(walletId, coin.OutPoint.Hash, ct);
                if (again is null || !again.Complete)
                {
                    if ((again ?? record).Funders.Any(f => f.Hex is null && f.Block is null)) unnamed++; else pruned++;
                    continue;
                }
                record = again;
            }
            if (record.Payer != destination) continue;
            if (!enough) { small++; continue; }
            var paying = (await explorer.GetTransactionAsync(coin.OutPoint.Hash, ct))?.Transaction;
            var funders = record.Transactions(network.NBitcoinNetwork);
            if (paying is null || funders is null) continue;
            if (PayoutMarks.SoleFundingScript(paying, funders, out _) != destination) continue;
            return (new Mark(null, coin.OutPoint, funders), tooFar, tooFar);
        }
        return (null, PayoutMarks.WhyNoCoin(small, pruned, unnamed, unseen) + tooFar, tooFar);
    }

    /// <summary>After a payment was signed and handed to the node: the records of the received transactions it
    /// spent the last coin of are dropped. Never throws: the payment is already out.</summary>
    public async Task ForgetSpent(string storeId, DerivationSchemeSettings config, BTCPayNetwork network, Transaction tx)
    {
        try
        {
            var spent = tx.Inputs.Select(i => i.PrevOut).ToHashSet();
            var left = (await _wallets.GetWallet(network).GetUnspentCoins(config.AccountDerivation, false, CancellationToken.None))
                .Where(c => !spent.Contains(c.OutPoint)).Select(c => c.OutPoint.Hash).ToHashSet();
            var walletId = new WalletId(storeId, network.CryptoCode);
            foreach (var txid in spent.Select(o => o.Hash).Distinct().Where(h => !left.Contains(h)))
                await _funding.Forget(walletId, txid);
        }
        catch (Exception) { /* a record left behind costs space, nothing else */ }
    }

    /// <summary>Marks the change address of a transaction the enclave has just signed as used in NBXplorer, so that
    /// the next build takes the next one though this transaction is not yet seen by NBXplorer. Only when the
    /// wallet's next unused change address is the one this transaction pays; a failure costs nothing but the reuse
    /// of one change address, so nothing is thrown.</summary>
    public async Task ReserveChange(DerivationSchemeSettings config, BTCPayNetwork network, Transaction tx)
    {
        try
        {
            var explorer = _explorers.GetExplorerClient(network.CryptoCode);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var next = await explorer.GetUnusedAsync(config.AccountDerivation, NBXplorer.DerivationStrategy.DerivationFeature.Change, 0, false, cts.Token);
            if (next is null || !tx.Outputs.Any(o => o.ScriptPubKey == next.ScriptPubKey)) return;
            await explorer.GetUnusedAsync(config.AccountDerivation, NBXplorer.DerivationStrategy.DerivationFeature.Change, 0, true, cts.Token);
        }
        catch (Exception) { /* see the summary */ }
    }

    /// <summary>The PSBT of a payment to these destinations. With a return mark the coin is spent in it (and one
    /// more coin of the wallet's pays the fee when the coin alone does not cover amount and fee); the mark goes on
    /// the first destination, which is then the only one.</summary>
    public async Task<PSBT> Build(DerivationSchemeSettings config, BTCPayNetwork network, List<CreatePSBTDestination> destinations,
        FeeRate feeRate, int minConfirmations, Mark? mark, CancellationToken ct)
    {
        var explorer = _explorers.GetExplorerClient(network.CryptoCode);
        var held = await Held(explorer, ct);
        if (mark?.Coin is { } wanted && held.Contains(wanted))
            throw new HeldCoinException();
        CreatePSBTRequest Request(List<OutPoint>? only) => new()
        {
            Destinations = destinations,
            FeePreference = new FeePreference { ExplicitFeeRate = feeRate },
            // #108, point 3: not reserved here. A reservation is for good, and the enclave signs a change index only
            // within ownIndexGap of the highest one it has signed: a hundred refused builds would put every later
            // payout beyond the gap. The address is reserved by ReserveChange once the enclave has signed.
            ReserveChangeAddress = false,
            RBF = true,
            MinConfirmations = minConfirmations,
            AlwaysIncludeNonWitnessUTXO = true,            // I2: the enclave needs the full previous transaction
            RebaseKeyPaths = config.GetPSBTRebaseKeyRules().ToList(), // origin hints with the master fingerprint (I1/I3)
            IncludeOnlyOutpoints = only,
            ExcludeOutpoints = only is null && held.Count > 0 ? held.ToList() : null,
            SpendAllMatchingOutpoints = only is null ? null : true,
        };
        PSBT psbt;
        if (mark?.Coin is not { } coin)
            psbt = (await explorer.CreatePSBTAsync(config.AccountDerivation, Request(null), ct)).PSBT;
        else
        {
            try { psbt = (await explorer.CreatePSBTAsync(config.AccountDerivation, Request(new List<OutPoint> { coin }), ct)).PSBT; }
            catch (NBXplorerException)
            {
                // the coin does not cover amount and fee: the largest other coin of the wallet pays the difference
                var other = (await _wallets.GetWallet(network).GetUnspentCoins(config.AccountDerivation, minConfirmations > 0, ct))
                    .Where(c => c.OutPoint != coin && !held.Contains(c.OutPoint) && c.Confirmations >= minConfirmations && c.Value is Money)
                    .OrderByDescending(c => ((Money)c.Value).Satoshi).FirstOrDefault();
                if (other is null) throw;
                psbt = (await explorer.CreatePSBTAsync(config.AccountDerivation, Request(new List<OutPoint> { coin, other.OutPoint }), ct)).PSBT;
            }
        }
        if (mark is null) return psbt;

        var dest = destinations[0];
        var script = dest.Destination.ScriptPubKey;
        var tx = psbt.GetGlobalTransaction();
        var output = -1;
        for (var i = 0; i < tx.Outputs.Count; i++)
            if (tx.Outputs[i].ScriptPubKey == script && tx.Outputs[i].Value == dest.Amount) { output = i; break; }
        if (output < 0) throw new InvalidOperationException("the payment's output is not in the PSBT NBXplorer built");
        if (mark.IsVoucher)
            PayoutMarks.MarkVoucher(psbt, output, PayoutMarks.Hex(mark.VoucherHex)!);
        else
        {
            var input = -1;
            for (var i = 0; i < tx.Inputs.Count; i++)
                if (tx.Inputs[i].PrevOut == mark.Coin) { input = i; break; }
            if (input < 0) throw new InvalidOperationException("the coin to return is not an input of the PSBT NBXplorer built");
            PayoutMarks.MarkReturn(psbt, input, output, mark.Funders!);
        }
        return psbt;
    }
}
