using BTCPayServer.Data;
using BTCPayServer.Events;
using BTCPayServer.HostedServices;
using BTCPayServer.Payments;
using BTCPayServer.Services;
using BTCPayServer.Services.Invoices;
using BTCPayServer.Services.Stores;
using Microsoft.Extensions.Logging;
using NBitcoin;
using NBitcoin.RPC;
using NBXplorer.DerivationStrategy;
using Newtonsoft.Json.Linq;

namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>
/// Keeps, for every payment a tee-signer store receives, the transactions that funded it — what a refund to the
/// payer needs under a version 2 mandate (REQ-r20: the enclave returns a coin only to the one script that paid all
/// of it, and reads that script from the funding transactions it is given in full).
///
/// Why at first sight and not at refund time. A plugin reaches the node only through NBXplorer's RPC proxy, which
/// in a stock deployment passes eleven methods (NBXplorer MainController, WhitelistedRPCMethods): no `getblock`,
/// no `getblockfrompeer`. The funding transactions are not the wallet's, and a node without a transaction index
/// serves a confirmed transaction only to a caller who names its block. While the payment is unconfirmed the
/// outputs it spends are still unspent in the chain's view, so `gettxout` gives their confirmations, from which
/// the block follows (`getblockheader`, `getblockhash`) and `getrawtransaction txid 0 blockhash` gives the
/// transaction. A funding transaction that is itself unconfirmed comes from the mempool. Once the payment has
/// confirmed, none of this can be asked any more.
///
/// What is lost, and said by name when a refund needs it: a payment first seen already confirmed (it arrived
/// while BTCPay Server or NBXplorer was not running, and BTCPay found it by polling) whose funding transaction
/// has no unspent output left for `gettxoutproof` to find its block by; and on a pruned node a funding
/// transaction whose block is gone, which there is the usual case for a payer's older coin — the block hash is
/// kept and the fetch is tried again at refund time. Such a refund needs the owner's voucher.
///
/// Untrusted by design, like the rest of the plugin: the enclave recomputes every txid.
/// </summary>
public class FundingCapture : EventHostedServiceBase
{
    /// <summary>The wallet-object type of a record: one per (store wallet, received transaction).</summary>
    public const string ObjectType = "tee-signer-funding";
    /// <summary>The most bytes of funding transactions kept for one payment. The enclave reads a PSBT of at most
    /// <see cref="PayoutMarks.MaxPsbtBytes"/> bytes, and the PSBT of a refund also holds the previous transaction
    /// of every input, so this is well under that bound; the built PSBT is measured again before it is sent
    /// (TeePayoutProcessor). More is not captured, and such a refund needs a voucher.</summary>
    public const int MaxBytes = 200_000;

    private readonly ExplorerClientProvider _explorers;
    private readonly PaymentMethodHandlerDictionary _handlers;
    private readonly StoreRepository _stores;
    private readonly TeeSignerSettingsStore _settings;
    private readonly WalletRepository _wallets;
    private readonly ILogger _log;

    public FundingCapture(EventAggregator events, ILoggerFactory loggers, ExplorerClientProvider explorers,
        PaymentMethodHandlerDictionary handlers, StoreRepository stores, TeeSignerSettingsStore settings, WalletRepository wallets)
        : base(events, loggers.CreateLogger("TeeSigner"))
    {
        _explorers = explorers;
        _handlers = handlers;
        _stores = stores;
        _settings = settings;
        _wallets = wallets;
        _log = loggers.CreateLogger("TeeSigner");
    }

    protected override void SubscribeToEvents()
    {
        Subscribe<NewOnChainTransactionEvent>();
        Subscribe<InvoiceEvent>();
    }

    protected override async Task ProcessEvent(object evt, CancellationToken ct)
    {
        if (evt is InvoiceEvent { Name: InvoiceEvent.ReceivedPayment, Payment: { } payment } ie)
        {
            // The second way a payment is announced, and the only one for a payment BTCPay found by polling —
            // it arrived while BTCPay Server or NBXplorer was not running — for which no transaction event is
            // raised. Events are handled one at a time, so a payment announced both ways is read once.
            if (_handlers.TryGetBitcoinHandler(payment.PaymentMethodId) is not { } h || ie.Invoice.StoreId is not { } store) return;
            if (await _settings.Get(store) is null) return;
            if (h.ParsePaymentDetails(payment.Details)?.Outpoint?.Hash is not { } paid) return;
            Transaction? seen;
            try { seen = (await _explorers.GetExplorerClient(h.Network.CryptoCode).GetTransactionAsync(paid, ct))?.Transaction; }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning("tee-signer: payment {Txid} could not be read now: {Err}", paid, SignerdChecks.Clip(ex.Message, 300));
                return;
            }
            if (seen is not null) await Keep(store, h.Network.CryptoCode, seen, null, ct);
            return;
        }
        if (evt is not NewOnChainTransactionEvent e) return;
        var nt = e.NewTransactionEvent;
        var derivation = nt.DerivationStrategy;
        var handler = _handlers.TryGetBitcoinHandler(e.PaymentMethodId);
        if (derivation is null || handler is null || nt.TransactionData?.Transaction is not { } tx) return;
        // only a coin on the receive branch can ever be returned (the change branch is where no return reaches)
        if (!nt.Outputs.Any(o => o.Feature == DerivationFeature.Deposit)) return;
        foreach (var storeId in await _stores.GetStoresFromDerivation(e.PaymentMethodId, derivation))
        {
            if (await _settings.Get(storeId) is null) continue; // not a tee-signer store: nothing is kept
            await Keep(storeId, handler.Network.CryptoCode, tx, derivation, ct);
        }
    }

    /// <summary>Every this many records kept, the wallet's records are gone through once (Sweep).</summary>
    public const int SweepEvery = 32;
    // per wallet: with one counter for the server a payer could time the 32nd record to fall on another store
    private readonly Dictionary<WalletId, int> _keptSinceSweep = new();

    private async Task Sweep(WalletId walletId, DerivationStrategyBase derivation, uint256 justKept, CancellationToken ct)
    {
        try
        {
            var explorer = _explorers.GetExplorerClient(walletId.CryptoCode);
            var utxos = await explorer.GetUTXOsAsync(derivation, ct);
            var coins = utxos.Confirmed.UTXOs.Concat(utxos.Unconfirmed.UTXOs).Select(u => u.Outpoint.Hash).ToHashSet();
            var kept = (await _wallets.GetWalletObjects(new GetWalletObjectsQuery(walletId, ObjectType, null) { IncludeNeighbours = false })).Keys.Select(k => k.Id).ToList();
            // A coin's absence from one read is no proof: after NBXplorer's database is rebuilt, or the wallet's
            // transactions are wiped, the list is short and a record cannot be made again once its payment has
            // confirmed. So a record goes only when NBXplorer knows its transaction FOR THIS WALLET (a replaced
            // payment is still listed, with what replaced it) and none of its outputs is a coin — the rule is
            // PayoutMarks.StaleFunding, which the unit test covers; here only the questions are asked.
            var known = new HashSet<uint256>();
            foreach (var txid in PayoutMarks.StaleCandidates(kept, coins, justKept))
                if (await explorer.GetTransactionAsync(derivation, txid, ct) is not null) known.Add(txid);
            var stale = PayoutMarks.StaleFunding(kept, coins, justKept, known);
            foreach (var id in stale)
                await _wallets.RemoveWalletObjects(new WalletObjectId(walletId, ObjectType, id));
            if (stale.Count > 0)
                _log.LogInformation("tee-signer: {Count} funding record(s) of payments that are no coin of the wallet's (replaced or spent) removed: {Ids}", stale.Count, SignerdChecks.Clip(string.Join(" ", stale), 700));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning("tee-signer: the funding records could not be gone through now: {Err}", SignerdChecks.Clip(ex.Message, 300));
        }
    }

    private async Task Keep(string storeId, string cryptoCode, Transaction tx, DerivationStrategyBase? derivation, CancellationToken ct)
    {
        var txid = tx.GetHash();
        var id = new WalletObjectId(new WalletId(storeId, cryptoCode), ObjectType, txid.ToString());
        var existing = Record.From((await _wallets.GetWalletObject(id, false))?.GetData());
        if (existing is not null && (existing.Complete || existing.NotReturnable is not null)) return;
        Record record;
        try { record = await Read(_explorers.GetExplorerClient(cryptoCode).RPCClient, tx, existing, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning("tee-signer: the funding transactions of {Txid} could not be read now: {Err}", txid, SignerdChecks.Clip(ex.Message, 300));
            return;
        }
        await _wallets.SetWalletObject(id, record.ToJson());
        // events are handled one at a time, so the counter needs no lock
        var since = checked(_keptSinceSweep.GetValueOrDefault(id.WalletId) + 1);
        _keptSinceSweep[id.WalletId] = since;
        if (derivation is not null && since >= SweepEvery)
        {
            _keptSinceSweep[id.WalletId] = 0;
            await Sweep(id.WalletId, derivation, txid, ct);
        }
        if (record.NotReturnable is not null)
            _log.LogInformation("tee-signer: payment {Txid} is not returnable to its payer ({Why}); a refund of it needs a voucher", txid, record.NotReturnable);
        else if (!record.Complete)
            _log.LogInformation("tee-signer: payment {Txid}: {Have} of {All} funding transactions kept; one whose block is known is asked again at refund time, one whose block the node could not name is not", txid, record.Funders.Count(f => f.Hex is not null), record.Funders.Count);
        else
            _log.LogInformation("tee-signer: funding of {Txid} kept ({All} transaction(s)); a refund to its payer needs no voucher", txid, record.Funders.Count);
    }

    /// <summary>The record of a payment a refund would spend, with the funding transactions that were not at hand
    /// when it arrived asked once more. Null when the payment was never seen unconfirmed by this plugin.</summary>
    public async Task<Record?> Load(WalletId walletId, uint256 txid, CancellationToken ct)
    {
        var id = new WalletObjectId(walletId, ObjectType, txid.ToString());
        var record = Record.From((await _wallets.GetWalletObject(id, false))?.GetData());
        if (record is null || record.Complete || record.NotReturnable is not null) return record;
        var rpc = _explorers.GetExplorerClient(walletId.CryptoCode).RPCClient;
        var changed = false;
        foreach (var f in record.Funders.Where(f => f.Hex is null && f.Block is not null))
        {
            if (await Raw(rpc, f.Txid, f.Block, ct) is { } hex) { f.Hex = hex; changed = true; }
        }
        if (changed)
        {
            record.SettlePayer(rpc.Network);
            await _wallets.SetWalletObject(id, record.ToJson());
        }
        return record;
    }

    /// <summary>Drop the record of a received transaction none of whose coins is left in the wallet: a spent
    /// coin can no longer be returned, and what is kept stays bounded by the wallet's unspent coins.</summary>
    public Task Forget(WalletId walletId, uint256 txid)
        => _wallets.RemoveWalletObjects(new WalletObjectId(walletId, ObjectType, txid.ToString()));

    /// <summary>The payer's scripts of the records kept for these transactions, in one query.</summary>
    public async Task<Dictionary<uint256, Record>> LoadMany(WalletId walletId, IEnumerable<uint256> txids)
    {
        var ids = txids.Select(t => t.ToString()).Distinct().ToArray();
        var found = new Dictionary<uint256, Record>();
        if (ids.Length == 0) return found;
        var objs = await _wallets.GetWalletObjects(new GetWalletObjectsQuery(walletId, ObjectType, ids) { IncludeNeighbours = false });
        foreach (var (key, value) in objs)
            if (Record.From(value.GetData()) is { } r && uint256.TryParse(key.Id, out var t))
                found[t] = r;
        return found;
    }

    private static async Task<Record> Read(RPCClient rpc, Transaction tx, Record? previous, CancellationToken ct)
    {
        var n = tx.Inputs.Count;
        if (n == 0 || n > PayoutMarks.MaxFundingInputs || tx.Inputs.Any(i => i.PrevOut.IsNull))
            return new Record { NotReturnable = $"{n} inputs; a return is possible with 1 to {PayoutMarks.MaxFundingInputs}" };
        var record = new Record();
        Script? sole = null;
        var bytes = 0;
        for (var j = 0; j < n; j++)
        {
            var prev = tx.Inputs[j].PrevOut;
            var f = previous?.Funders.ElementAtOrDefault(j) is { } old && old.Txid == prev.Hash ? old : new Funder { Txid = prev.Hash, Vout = prev.N };
            record.Funders.Add(f);
            if (f.Hex is null)
            {
                // unconfirmed: served from the mempool without an index
                f.Hex = await Raw(rpc, prev.Hash, null, ct);
                if (f.Hex is null)
                {
                    // confirmed: the output is unspent in the chain's view until the payment itself confirms
                    var txout = await Call(rpc, ct, "gettxout", prev.Hash.ToString(), prev.N, false);
                    if (txout is JObject o && o.Value<long?>("confirmations") is > 0 and var conf && o.Value<string>("bestblock") is { } best
                        && (await Call(rpc, ct, "getblockheader", best)) is JObject header && header.Value<long?>("height") is { } tip
                        && (await Call(rpc, ct, "getblockhash", tip - conf + 1))?.Value<string>() is { } hash && uint256.TryParse(hash, out var block))
                    {
                        f.Block = block;
                        f.Hex = await Raw(rpc, prev.Hash, block, ct);
                    }
                    // the payment was first seen already confirmed, so the output it spends is spent in the chain's
                    // view too, and `gettxout` answers a JSON null — which arrives here as a token of type Null,
                    // not as a C# null (a C# null is an RPC error). The node still finds the funding transaction's block, without an index, while any
                    // OTHER output of that transaction is unspent (the payer's change, another recipient):
                    // `gettxoutproof` answers with a proof that begins with the 80-byte block header.
                    else if (txout is { Type: JTokenType.Null } && (await Call(rpc, ct, "gettxoutproof", new object[] { new[] { prev.Hash.ToString() } }))?.Value<string>() is { Length: >= 160 } proof
                             && PayoutMarks.Hex(proof[..160]) is { } header80)
                    {
                        f.Block = new uint256(NBitcoin.Crypto.Hashes.DoubleSHA256RawBytes(header80, 0, 80));
                        f.Hex = await Raw(rpc, prev.Hash, f.Block, ct);
                    }
                }
            }
            if (f.Hex is null) continue;
            var g = Transaction.Parse(f.Hex, rpc.Network);
            if (g.GetHash() != prev.Hash || prev.N >= g.Outputs.Count) { f.Hex = null; continue; }
            bytes += f.Hex.Length / 2;
            var script = g.Outputs[(int)prev.N].ScriptPubKey;
            if (sole is null) sole = script;
            else if (sole != script) return new Record { NotReturnable = "paid from more than one address" };
        }
        if (bytes > MaxBytes) return new Record { NotReturnable = $"its funding transactions are {bytes} bytes" };
        record.SettlePayer(rpc.Network);
        return record;
    }

    private static async Task<string?> Raw(RPCClient rpc, uint256 txid, uint256? block, CancellationToken ct)
    {
        var r = block is null
            ? await Call(rpc, ct, "getrawtransaction", txid.ToString(), false)
            : await Call(rpc, ct, "getrawtransaction", txid.ToString(), false, block.ToString());
        return r?.Type == JTokenType.String ? r.Value<string>() : null;
    }

    /// <summary>One of the proxy's eleven methods; an RPC error (not found, pruned) is an answer, null.</summary>
    private static async Task<JToken?> Call(RPCClient rpc, CancellationToken ct, string method, params object[] args)
    {
        var response = await rpc.SendCommandAsync(new RPCRequest(method, args) { ThrowIfRPCError = false }, ct);
        return response.Error is null ? response.Result : null;
    }

    public class Funder
    {
        public uint256 Txid { get; set; } = uint256.Zero;
        public uint Vout { get; set; }
        /// <summary>The block it confirmed in, when it was read from the chain.</summary>
        public uint256? Block { get; set; }
        /// <summary>The transaction; null while it could not be fetched.</summary>
        public string? Hex { get; set; }
    }

    public class Record
    {
        /// <summary>One per input of the payment, in input order.</summary>
        public List<Funder> Funders { get; } = new();
        /// <summary>The one script that paid the whole payment; set only when every funding transaction is kept.</summary>
        public Script? Payer { get; set; }
        /// <summary>Why no coin of this payment goes back to anyone without a voucher.</summary>
        public string? NotReturnable { get; set; }
        public bool Complete => Funders.Count > 0 && Funders.All(f => f.Hex is not null);

        public JObject ToJson() => new()
        {
            ["v"] = 1,
            ["payer"] = Payer?.ToHex(),
            ["notReturnable"] = NotReturnable,
            ["funders"] = new JArray(Funders.Select(f => new JObject
            {
                ["txid"] = f.Txid.ToString(), ["vout"] = f.Vout, ["block"] = f.Block?.ToString(), ["hex"] = f.Hex,
            })),
        };

        public static Record? From(JObject? o)
        {
            if (o is null || o.Value<int?>("v") != 1) return null;
            var r = new Record { NotReturnable = o.Value<string>("notReturnable") };
            try
            {
                if (o.Value<string>("payer") is { Length: > 0 } payer) r.Payer = Script.FromHex(payer);
                foreach (var f in o["funders"] as JArray ?? new JArray())
                    r.Funders.Add(new Funder
                    {
                        Txid = uint256.Parse(f.Value<string>("txid")!),
                        Vout = f.Value<uint>("vout"),
                        Block = f.Value<string>("block") is { Length: > 0 } b ? uint256.Parse(b) : null,
                        Hex = f.Value<string>("hex") is { Length: > 0 } h ? h : null,
                    });
            }
            catch (Exception) { return null; }
            return r;
        }

        /// <summary>Set the payer from the kept transactions: the one script every funded output has, once all
        /// are kept; two scripts make the payment not returnable.</summary>
        public void SettlePayer(Network network)
        {
            Payer = null;
            if (!Complete) return;
            Script? sole = null;
            foreach (var f in Funders)
            {
                var g = Transaction.Parse(f.Hex!, network);
                if (f.Vout >= g.Outputs.Count) { NotReturnable = "a funding transaction lacks the output spent"; return; }
                var script = g.Outputs[(int)f.Vout].ScriptPubKey;
                if (sole is null) sole = script;
                else if (sole != script) { NotReturnable = "paid from more than one address"; return; }
            }
            Payer = sole;
        }

        /// <summary>The funding transactions, parsed; null while any is missing.</summary>
        public List<Transaction>? Transactions(Network network)
            => Complete ? Funders.Select(f => Transaction.Parse(f.Hex!, network)).ToList() : null;
    }
}
