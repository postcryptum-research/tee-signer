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

    /// <summary>What a payment to an unlisted address rides on.</summary>
    public sealed record Mark(string? VoucherHex, OutPoint? Coin, IReadOnlyList<Transaction>? Funders)
    {
        public bool IsVoucher => VoucherHex is not null;
        public override string ToString() => IsVoucher ? "voucher" : $"return of {Coin}";
    }

    /// <summary>A voucher the store holds that fits, else a coin the destination itself paid. Null with the
    /// reason a person can act on when there is neither.</summary>
    public async Task<(Mark? mark, string why)> FindMark(string storeId, DerivationSchemeSettings config, BTCPayNetwork network,
        Script destination, Money amount, uint bestHeight, int minConfirmations, CancellationToken ct)
    {
        var sats = (ulong)amount.Satoshi;
        foreach (var hex in await _vouchers.Get(storeId))
            if (PayoutMarks.Hex(hex) is { } bytes && PayoutMarks.DecodeVoucher(bytes) is { } v
                && PayoutMarks.VoucherFits(v, destination, sats, bestHeight, null))
                return (new Mark(hex, null, null), "");

        var walletId = new WalletId(storeId, network.CryptoCode);
        var wallet = _wallets.GetWallet(network);
        var coins = (await wallet.GetUnspentCoins(config.AccountDerivation, minConfirmations > 0, ct))
            // the receive branch only: a coin on the change branch is never returned, whoever paid it
            .Where(c => c.KeyPath is { Indexes.Length: 2 } k && k.Indexes[0] == 0)
            .Where(c => c.Confirmations >= minConfirmations && c.Value is Money m && m >= amount)
            .OrderBy(c => ((Money)c.Value).Satoshi)
            .ToList();
        var records = await _funding.LoadMany(walletId, coins.Select(c => c.OutPoint.Hash));
        var explorer = _explorers.GetExplorerClient(network.CryptoCode);
        string why = "no coin in the wallet was paid from this address";
        foreach (var coin in coins)
        {
            if (!records.TryGetValue(coin.OutPoint.Hash, out var record) || record.NotReturnable is not null) continue;
            if (!record.Complete)
            {
                // a funding transaction that was not at hand when the payment arrived: asked once more
                record = await _funding.Load(walletId, coin.OutPoint.Hash, ct);
                if (record is null || !record.Complete)
                {
                    why = "a coin may be this address's, but its funding transactions could not be fetched from the node (pruned)";
                    continue;
                }
            }
            if (record.Payer != destination) continue;
            var paying = (await explorer.GetTransactionAsync(coin.OutPoint.Hash, ct))?.Transaction;
            var funders = record.Transactions(network.NBitcoinNetwork);
            if (paying is null || funders is null) continue;
            if (PayoutMarks.SoleFundingScript(paying, funders, out _) != destination) continue;
            return (new Mark(null, coin.OutPoint, funders), "");
        }
        return (null, why);
    }

    /// <summary>The PSBT of a payment to these destinations. With a return mark the coin is spent in it (and one
    /// more coin of the wallet's pays the fee when the coin alone does not cover amount and fee); the mark goes on
    /// the first destination, which is then the only one.</summary>
    public async Task<PSBT> Build(DerivationSchemeSettings config, BTCPayNetwork network, List<CreatePSBTDestination> destinations,
        FeeRate feeRate, int minConfirmations, Mark? mark, CancellationToken ct)
    {
        var explorer = _explorers.GetExplorerClient(network.CryptoCode);
        CreatePSBTRequest Request(List<OutPoint>? only) => new()
        {
            Destinations = destinations,
            FeePreference = new FeePreference { ExplicitFeeRate = feeRate },
            ReserveChangeAddress = true,
            RBF = true,
            MinConfirmations = minConfirmations,
            AlwaysIncludeNonWitnessUTXO = true,            // I2: the enclave needs the full previous transaction
            RebaseKeyPaths = config.GetPSBTRebaseKeyRules().ToList(), // origin hints with the master fingerprint (I1/I3)
            IncludeOnlyOutpoints = only,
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
                    .Where(c => c.OutPoint != coin && c.Confirmations >= minConfirmations && c.Value is Money)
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
