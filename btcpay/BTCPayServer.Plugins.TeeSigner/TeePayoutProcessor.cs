using BTCPayServer.Abstractions.Contracts;
using BTCPayServer.Client.Models;
using BTCPayServer.Data;
using BTCPayServer.HostedServices;
using BTCPayServer.Payments;
using BTCPayServer.PayoutProcessors;
using BTCPayServer.PayoutProcessors.OnChain;
using BTCPayServer.Payouts;
using BTCPayServer.Services;
using BTCPayServer.Services.Invoices;
using BTCPayServer.Services.Stores;
using BTCPayServer.Services.Wallets;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NBitcoin;
using NBXplorer;
using NBXplorer.DerivationStrategy;
using NBXplorer.Models;
using PayoutData = BTCPayServer.Data.PayoutData;
using PayoutProcessorData = BTCPayServer.Data.PayoutProcessorData;

namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>
/// The automated payout processor for a COLD store wallet: builds the payout PSBT through
/// NBXplorer (full previous transactions and origin hints included, as the enclave requires),
/// sends it to signerd, broadcasts what comes back, and records the proof exactly as the stock
/// processor does. It never holds a key. It refuses a hot wallet outright.
/// </summary>
public class TeePayoutProcessor : BaseAutomatedPayoutProcessor<OnChainAutomatedPayoutBlob>
{
    private readonly ExplorerClientProvider _explorerClientProvider;
    private readonly BTCPayNetworkJsonSerializerSettings _serializer;
    private readonly BitcoinLikePayoutHandler _handler;
    private readonly TeeSignerClientFactory _clients;
    private readonly WalletRepository _walletRepository;
    private readonly DelayedTransactionBroadcaster _broadcaster;
    private readonly PayoutBuilder _builder;
    private readonly VoucherStore _vouchers;
    private readonly ILogger _log;

    /// <summary>The most payouts sent to the enclave one by one in a run after a batch was refused for an unlisted
    /// address. A payout known to wait for a voucher is not sent and takes none of these places.</summary>
    private const int MaxSingles = 8;
    /// <summary>Payouts the enclave has answered for under the mandate and start named in <see cref="_waitingUnder"/>:
    /// the address is off the list and there is no voucher (value false), or the return of the payer's coin was
    /// refused (value true). Until a voucher appears they are not sent again: the answer would be the same, and
    /// eight of them at the head of BTCPay's list would keep every payout behind them from being tried. Forgotten
    /// when the mandate changes or the signer restarts (the address may be listed now, the return class on).</summary>
    private readonly Dictionary<string, bool> _waiting = new();
    /// <summary>The waiting payouts already told that the store holds a voucher for them dated too far ahead. Said
    /// again whenever that becomes true for a payout: the usual order is that the payout waits first and the owner
    /// signs the voucher afterwards, and a voucher passed over in silence looks like a plugin that ignores it.</summary>
    private readonly HashSet<string> _saidTooFar = new();
    private (string? mandate, string? session) _waitingUnder;
    /// <summary>The run a payout was last sent alone and not signed in: those go last in the next run, so that
    /// payouts refused for a cause that clears by itself (a full window) take turns with the rest.</summary>
    private readonly Dictionary<string, long> _lastTried = new();
    private long _run;

    public BTCPayNetwork Network { get; }

    public TeePayoutProcessor(
        PayoutMethodId payoutMethodId,
        ApplicationDbContextFactory applicationDbContextFactory,
        ExplorerClientProvider explorerClientProvider,
        BTCPayNetworkJsonSerializerSettings serializer,
        ILoggerFactory logger,
        EventAggregator eventAggregator,
        WalletRepository walletRepository,
        StoreRepository storeRepository,
        PayoutProcessorData settings,
        PayoutMethodHandlerDictionary payoutHandlers,
        PaymentMethodHandlerDictionary handlers,
        IPluginHookService pluginHookService,
        DelayedTransactionBroadcaster broadcaster,
        PayoutBuilder builder,
        VoucherStore vouchers,
        TeeSignerClientFactory clients) :
        base(PaymentTypes.CHAIN.GetPaymentMethodId(((BitcoinLikePayoutHandler)payoutHandlers[payoutMethodId]).Network.CryptoCode),
            logger, storeRepository, settings, applicationDbContextFactory, handlers, pluginHookService, eventAggregator)
    {
        _explorerClientProvider = explorerClientProvider;
        _serializer = serializer;
        _handler = (BitcoinLikePayoutHandler)payoutHandlers[payoutMethodId];
        Network = _handler.Network;
        _clients = clients;
        _walletRepository = walletRepository;
        _broadcaster = broadcaster;
        _builder = builder;
        _vouchers = vouchers;
        _log = logger.CreateLogger("TeeSigner");
    }

    protected override async Task Process(object paymentMethodConfig, List<PayoutData> payouts)
    {
        if (paymentMethodConfig is not DerivationSchemeSettings config)
            return;
        // gate (a): the plugin itself refuses a hot wallet — the seed must be in the enclave, nowhere else
        if (config.IsHotWallet)
        {
            _log.LogError("tee-signer: store {Store} wallet is flagged HOT; refusing to process payouts. Re-import the enclave xpub as a cold wallet.", PayoutProcessorSettings.StoreId);
            return;
        }
        if (!_explorerClientProvider.IsAvailable(Network.CryptoCode))
            return;
        var (client, settings) = await _clients.For(PayoutProcessorSettings.StoreId);
        if (client is null || settings is null)
        {
            _log.LogWarning("tee-signer: store {Store} has no signer configured{Why}", PayoutProcessorSettings.StoreId, settings is null ? "" : $": {SignerdChecks.SignerdUrlError(settings.SignerdUrl)}");
            return;
        }
        var blob = GetBlob(PayoutProcessorSettings);
        if (payouts.Sum(p => p.Amount) < blob.Threshold)
            return;

        // C-R3-4 (defense-in-depth to D-R3-1): the signer must hold THIS store's wallet. A signerd
        // with another seed could not produce a valid signature for the store's inputs anyway; this
        // names the misconfiguration before any PSBT is built instead of leaving it to the enclave's refusal.
        TeeSignerClient.StatusJson status;
        try { status = await client.Status(CancellationToken); }
        catch (Exception e)
        {
            _log.LogWarning("tee-signer: signerd status unavailable: {Err}", e.Message);
            return;
        }
        var walletScheme = config.AccountDerivation?.ToString();
        var walletFp = TeeSignerClient.WalletFingerprint(config);
        if (!TeeSignerClient.XpubMatches(status, walletScheme, walletFp))
        {
            _log.LogError("tee-signer: the signer's xpub {SignerXpub} / fingerprint {SignerFp} does not match the store wallet {Wallet} / {WalletFp}; refusing to process payouts (C-R3-4)", status.Xpub, status.Fingerprint, walletScheme, walletFp);
            return;
        }

        var explorer = _explorerClientProvider.GetExplorerClient(Network.CryptoCode);
        var destinations = new List<(PayoutData payout, CreatePSBTDestination dest)>();
        foreach (var payout in payouts)
        {
            var pb = payout.GetBlob(_serializer);
            var (destination, error) = await _handler.ParseClaimDestination(pb.Destination, CancellationToken);
            if (!string.IsNullOrEmpty(error) || destination is not IBitcoinLikeClaimDestination bd)
            {
                pb.DisableProcessor(TeePayoutProcessorFactory.ProcessorName);
                payout.SetBlob(pb, _serializer);
                continue;
            }
            destinations.Add((payout, new CreatePSBTDestination
            {
                Destination = bd.Address,
                Amount = new Money(payout.Amount!.Value, MoneyUnit.BTC)
            }));
        }
        if (destinations.Count == 0)
            return;

        // Fee rate: the node's estimate for the target (the store's fallback when the node has none),
        // floored at 1 sat/vB. On a quiet signet the estimate equals the node's own minimum relay fee
        // (0.1 sat/vB) and the rounded transaction fee then falls one satoshi short at broadcast
        // ("min relay fee not met, 20 < 21", T1 2026-11-10). The mandate's maxFeeRate stays the
        // ceiling: the enclave refuses anything above it.
        var fallback = new FeeRate((decimal)Math.Max(1, settings.FallbackFeeRateSatVb));
        FeeRate feeRate;
        try { feeRate = (await explorer.GetFeeRateAsync(Math.Max(blob.FeeTargetBlock, 1), fallback, CancellationToken)).FeeRate; }
        catch (Exception) { feeRate = fallback; }
        if (feeRate.SatoshiPerByte < 1m)
            feeRate = new FeeRate(1m);

        // A batch as before. Under a version 2 mandate (REQ-r20) an address off the mandate's list is refused
        // with DEST_UNKNOWN unless the payment returns a coin to the address that paid it or carries a voucher of
        // the owner's. The plugin does not know the mandate, so it asks plainly first — a refusal costs nothing —
        // and only on that answer goes through the payouts one by one, each with what it can ride on. (Marks are
        // never sent first: a version 1 mandate refuses any PSBT that carries one.)
        if (_waitingUnder != (status.MandateHash, status.SessionId))
        {
            _waiting.Clear();
            _saidTooFar.Clear();
            _waitingUnder = (status.MandateHash, status.SessionId);
        }
        // A payout the enclave has already answered for under this mandate and this start of the signer is not
        // put into the batch again: it would be refused again, and eight of them with the change are more outputs
        // than a mandate with maxOutputs 8 signs at all. A batch of several refused for a reason that cannot clear
        // is halved and asked again (PayoutMarks.AfterRefusal says why); what is left out goes in the next run.
        // Neither is counted against a payout; a payout refused so when asked alone is counted as before.
        var batch = destinations.Where(d => !_waiting.ContainsKey(d.payout.Id)).ToList();
        var outcome = Outcome.NeedsVoucher;
        while (batch.Count > 0)
        {
            outcome = await Attempt(client, config, settings, feeRate, batch, null);
            if (outcome != Outcome.TooLarge) break;
            batch = batch.Take(PayoutMarks.Halved(batch.Count)).ToList();
        }
        // Payouts known to wait are gone through whatever the batch's answer was — a batch retried for hours (a full
        // window, a wallet that cannot fund it) must not keep a refund whose coin has confirmed, or a payout the
        // owner has signed a voucher for, from being found. Only the run that has just signed a batch ends here:
        // the wallet's coins have changed under it. The rest of the batch is sent one by one only on DEST_UNKNOWN.
        var askAll = outcome == Outcome.NeedsVoucher;
        if (outcome is Outcome.Signed or Outcome.SignedUnsent || (!askAll && _waiting.Count == 0))
            return;
        _run = checked(_run + 1);
        var live = destinations.Select(d => d.payout.Id).ToHashSet();
        foreach (var gone in _waiting.Keys.Where(k => !live.Contains(k)).ToList()) _waiting.Remove(gone);
        _saidTooFar.RemoveWhere(k => !live.Contains(k));
        foreach (var gone in _lastTried.Keys.Where(k => !live.Contains(k)).ToList()) _lastTried.Remove(gone);
        var sent = 0;
        var waiting = 0;
        foreach (var d in destinations.OrderBy(d => _lastTried.GetValueOrDefault(d.payout.Id)))
        {
            var id = d.payout.Id;
            var known = _waiting.ContainsKey(id);
            if (!askAll && !known) continue;
            PayoutBuilder.Mark? mark = null;
            var why = "";
            var single = Outcome.NeedsVoucher;
            var attempted = false;
            // #108, point 1: BTCPay saves the payouts only after Process has returned, and an exception thrown here
            // loses what this run has already recorded — a payout signed and sent a moment ago would be taken again
            // and paid twice. So nothing a later payout's lookup, build or signing call throws leaves this method:
            // it ends the pass, and the run returns with what was signed in it.
            try
            {
                var one = new List<(PayoutData payout, CreatePSBTDestination dest)> { d };
                // the enclave has answered DEST_UNKNOWN for this payout itself already (this run's batch of one, or
                // an earlier run); any other is asked plainly first — the batch's DEST_UNKNOWN may be another
                // payout's, and a voucher sent with a payment to a listed address is not used up by the enclave
                // while the plugin would drop it from the store (#108, point 11)
                var asked = known || (batch.Count == 1 && batch[0].payout.Id == id);
                if (!asked)
                {
                    if (sent >= MaxSingles) continue;
                    sent = checked(sent + 1);
                    attempted = true;
                    single = await Attempt(client, config, settings, feeRate, one, null);
                }
                if (single == Outcome.NeedsVoucher)
                {
                    (mark, why) = await _builder.FindMark(PayoutProcessorSettings.StoreId, config, Network, d.dest.Destination.ScriptPubKey,
                        d.dest.Amount, status.BestHeight, settings.MinConfirmations, known && _waiting[id], CancellationToken);
                    if (mark is not null)
                    {
                        if (!attempted)
                        {
                            if (sent >= MaxSingles) continue;
                            sent = checked(sent + 1);
                            attempted = true;
                        }
                        single = await Attempt(client, config, settings, feeRate, one, mark);
                    }
                }
                if (single is Outcome.Signed or Outcome.SignedUnsent) { _lastTried.Remove(id); _waiting.Remove(id); _saidTooFar.Remove(id); }
                else if (attempted) _lastTried[id] = _run;
            }
            // every exception, a cancellation too: the processor is stopped whenever its settings are saved or it is
            // switched on again, the calls above then throw, and BTCPay saves the payouts signed earlier in this pass
            // only if Process returns (its save takes no token, and the stop waits for the loop)
            catch (Exception e)
            {
                _lastTried[id] = _run;
                _log.LogWarning(e, "tee-signer: payout {Payout} could not be asked in this run (no signed transaction came back for it); the run ends here and the rest is tried in the next", id);
                break;
            }
            // #108, point 2: the node has not taken this transaction, so the coins it spends still look unspent to
            // NBXplorer and the next build could spend them again. As after a signed batch, the run ends here.
            if (single == Outcome.SignedUnsent) break;
            if (single != Outcome.NeedsVoucher) continue;
            waiting = checked(waiting + 1);
            var refusedReturn = mark is { IsVoucher: false };
            // a payout that waited for a coin and whose return was then refused is from now looked up for a voucher only
            var tooFar = why.Contains("VOUCHER_TOO_FAR", StringComparison.Ordinal);
            var sayTooFar = tooFar && _saidTooFar.Add(id);
            if (!tooFar) _saidTooFar.Remove(id);
            if (known)
            {
                if (refusedReturn) _waiting[id] = true;
                // a voucher added after the payout began to wait, and passed over for its height: said when it appears
                if (sayTooFar)
                    _log.LogWarning("tee-signer: payout {Payout} still waits{Why}; nothing was signed", id, why[why.IndexOf("; the store holds a voucher", StringComparison.Ordinal)..]);
                continue;
            }
            // said once per payout, mandate and start of the signer; afterwards the one line below
            _waiting[id] = refusedReturn;
            if (refusedReturn)
                _log.LogWarning("tee-signer: payout {Payout} goes to the address that paid, but the return of its coin was refused or does not fit (the line above){Why}: it waits for the owner's voucher (owner-cli voucher, then add it on the plugin's page); nothing was signed and nothing is counted against it", id, why);
            else
                _log.LogWarning("tee-signer: payout {Payout} goes to an address that is not on the mandate's list and {Why}: it waits for the owner's voucher (owner-cli voucher, then add it on the plugin's page); nothing was signed", id, why);
        }
        if (waiting > 0)
            _log.LogInformation("tee-signer: {Count} payout(s) wait for the owner's voucher", waiting);
    }

    /// <summary>SignedUnsent: the enclave signed, and the transaction is not known to be with the node (the node
    /// refused it, the call failed, or what came back could not be used) — the wallet's coins as NBXplorer sees
    /// them may still include the ones it spends.</summary>
    private enum Outcome { Signed, SignedUnsent, Retry, NeedsVoucher, Counted, TooLarge }

    /// <summary>One PSBT for these payouts: built, judged and signed in the enclave, broadcast, recorded.</summary>
    private async Task<Outcome> Attempt(TeeSignerClient client, DerivationSchemeSettings config, TeeSignerSettings settings, FeeRate feeRate,
        List<(PayoutData payout, CreatePSBTDestination dest)> destinations, PayoutBuilder.Mark? mark)
    {
        var explorer = _explorerClientProvider.GetExplorerClient(Network.CryptoCode);
        PSBT psbt;
        try
        {
            psbt = await _builder.Build(config, Network, destinations.Select(d => d.dest).ToList(), feeRate, settings.MinConfirmations, mark, CancellationToken);
        }
        catch (NBXplorerException e)
        {
            // Transient by nature (deposits not yet confirmed, an empty wallet, NBXplorer behind): retried and
            // not counted. Ten such minutes used to switch this processor off for the payout for good — the T2
            // stall of 2026-11-10, where the faucet deposit confirmed on the 11th minute and the payout then
            // waited forever. They are not added to the payout's error count either (#108, point 13): that is
            // the count a refusal switches the processor off at, and ten minutes of an empty wallet would
            // leave one refusal enough.
            // #108: a build that is short because coins are held says which signed transactions hold them — the
            // line that reported the refused broadcast may be hours back
            var held = _builder.HeldTransactions;
            _log.LogWarning("tee-signer: CreatePSBT failed: {Err} (will retry){Held}", e.Error?.Message,
                held.Count == 0 ? "" : $"; the coins of {held.Count} signed transaction(s) the node has not taken are left out of this build: {SignerdChecks.Clip(string.Join(" ", held), 700)}. They come back when the node has the transaction (send the raw bytes of the earlier log line), or at a restart of BTCPay — the step for a transaction that can no longer be valid");
            return Outcome.Retry;
        }
        catch (PayoutBuilder.HeldCoinException e)
        {
            _log.LogWarning("tee-signer: {Err} (will retry)", e.Message);
            return Outcome.Retry;
        }

        // A return carries the transactions that funded the payment; with the previous transaction of every input
        // the PSBT can pass what the enclave reads. Measured here, on the bytes that would be sent.
        if (mark is { IsVoucher: false } && psbt.ToBytes().Length is var size && size > PayoutMarks.MaxPsbtBytes)
        {
            _log.LogWarning("tee-signer: the PSBT of the {Mark} is {Size} bytes, above the {Max} the enclave reads; not sent", mark, size, PayoutMarks.MaxPsbtBytes);
            return Outcome.NeedsVoucher;
        }
        // Not the processor's token: a stop that landed on this call (the settings saved) would drop the request
        // while the enclave may finish the signature — a lost answer brought on by a click. The client's own
        // timeout (60 s) bounds it, and the stop waits for the loop.
        var result = await client.Sign(psbt.ToBase64(), CancellationToken.None);
        if (result.Refused is not null)
        {
            var reasons = result.Refused.Reasons;
            var kind = PayoutMarks.Classify(reasons);
            // a voucher the enclave will never honour for this output is dropped; the payout then waits for another
            if (mark is { IsVoucher: true } && reasons.Any(PayoutMarks.DeadVoucherReasons.Contains))
            {
                await _vouchers.Remove(PayoutProcessorSettings.StoreId, mark.VoucherHex!);
                _log.LogWarning("tee-signer: the enclave refused the voucher: {Reasons}; it is removed from the store's vouchers, nothing was signed", string.Join(",", reasons));
                return Outcome.Retry;
            }
            if (kind == PayoutMarks.Refusal.NeedsVoucher && mark is null)
            {
                _log.LogInformation("tee-signer: enclave refused {Count} payout(s) as built: {Reasons}", destinations.Count, string.Join(",", reasons));
                return Outcome.NeedsVoucher;
            }
            if (mark is null && PayoutMarks.AfterRefusal(reasons, destinations.Count) == PayoutMarks.Step.Halve)
            {
                _log.LogInformation("tee-signer: enclave refused a batch of {Count} payouts: {Reasons}; a smaller batch is tried", destinations.Count, string.Join(",", reasons));
                return Outcome.TooLarge;
            }
            var transient = kind == PayoutMarks.Refusal.Transient;
            var note = !transient ? ""
                : reasons.Any(PayoutMarks.ClassWindowReasons.Contains) ? " (will retry: this class's window is full — or the class is off in the mandate, and then only a new mandate clears it)"
                : reasons.Contains("FEE_RATE") || reasons.Contains("FEE_ABS") ? $" (will retry: the fee of this build, at {feeRate.SatoshiPerByte} sat/vB, is above the mandate's maxFeeRate or maxFeeAbs. It clears when the node's estimate falls; it does not clear by itself if the store's fallback rate is above maxFeeRate, or if the payout needs so many small coins that its fee is above maxFeeAbs)"
                : " (transient, will retry)";
            _log.LogWarning("tee-signer: enclave refused the payout batch{Mark}: {Reasons}{Note}", mark is null ? "" : $" ({mark})", string.Join(",", reasons), note);
            if (transient)
                return Outcome.Retry;
            // A return the enclave will not sign as built (the mandate has no return class or a lower cap, the
            // coin is not returnable after all) is no fault of the payout: a voucher still pays it. It ends as
            // "no coin found" ends — waiting, not counted. Counting it switched the processor off for a refund to
            // the very address that paid, after which BTCPay no longer hands the payout over and a voucher added
            // later was never used.
            if (mark is { IsVoucher: false })
                return Outcome.NeedsVoucher;
            foreach (var (payout, _) in destinations)
            {
                var pb = payout.GetBlob(_serializer);
                if (pb.IncrementErrorCount() >= 10) pb.DisableProcessor(TeePayoutProcessorFactory.ProcessorName);
                payout.SetBlob(pb, _serializer);
            }
            return Outcome.Counted;
        }
        // the enclave has recorded the voucher as used: it leaves the store whatever happens below (if the store
        // cannot be written now, the next try with it is answered VOUCHER_USED and removes it)
        if (mark is { IsVoucher: true })
        {
            try { await _vouchers.Remove(PayoutProcessorSettings.StoreId, mark.VoucherHex!); }
            catch (Exception e) { _log.LogWarning(e, "tee-signer: the used voucher could not be removed from the store's vouchers"); }
        }
        // F11 of the re-audit of 2026-12-06: from here the enclave HAS signed and charged the mandate's window, so
        // nothing below hands the payouts back to be signed again. If what came back does not parse, does not
        // finalize, or is not the transaction that was sent, the payouts are held InProgress under the id of the
        // transaction that was sent for signing (every input is the wallet's own P2WPKH, so that id does not depend
        // on the signatures) and the processor is switched off for them: the next tick signs nothing for them, and
        // a person looks at it. Before, this path returned and the same payouts were signed again every tick.
        var sentTxid = psbt.GetGlobalTransaction().GetHash();
        Transaction? tx = null;
        string failure = "";
        try
        {
            var signed = PSBT.Parse(result.Ok!.Psbt, Network.NBitcoinNetwork);
            if (!signed.TryFinalize(out var errors))
                failure = "finalize failed: " + string.Join(";", errors.Select(e => e.ToString()));
            else
            {
                tx = signed.ExtractTransaction();
                if (tx.GetHash() != sentTxid) { failure = $"the daemon returned transaction {tx.GetHash()}, not the one sent"; tx = null; }
            }
        }
        catch (Exception e) { failure = "the signed PSBT is unusable: " + e.Message; tx = null; }
        if (tx is null)
        {
            foreach (var (payout, _) in destinations)
            {
                var pb = payout.GetBlob(_serializer);
                pb.DisableProcessor(TeePayoutProcessorFactory.ProcessorName);
                payout.SetBlob(pb, _serializer);
                payout.State = PayoutState.InProgress;
                _handler.SetProofBlob(payout, new PayoutTransactionOnChainBlob
                {
                    Accounted = true,
                    TransactionId = sentTxid,
                    Candidates = new HashSet<uint256> { sentTxid }
                });
            }
            _log.LogError("tee-signer: the enclave signed (seq {Seq}) but {Failure}; the payouts are held InProgress under {Txid} and are NOT signed again — check the daemon and settle or cancel them by hand", result.Ok!.Seq, SignerdChecks.Clip(failure, 512), sentTxid);
            return Outcome.SignedUnsent;
        }
        var txHash = tx.GetHash();
        foreach (var (payout, _) in destinations)
        {
            payout.State = PayoutState.InProgress;
            _handler.SetProofBlob(payout, new PayoutTransactionOnChainBlob
            {
                Accounted = true,
                TransactionId = txHash,
                Candidates = new HashSet<uint256> { txHash }
            });
        }
        await _builder.ReserveChange(config, Network, tx);
        // #108, point 1: the payouts above are InProgress under this transaction in memory only; BTCPay saves them
        // when Process returns. So from here nothing may throw out of this method: a failed call to NBXplorer or
        // the database is logged, the transaction is handed to the delayed broadcaster, and the answer is "signed".
        BroadcastResult broadcast;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            broadcast = await explorer.BroadcastAsync(tx, cts.Token);
        }
        catch (Exception e)
        {
            _log.LogError(e, "tee-signer: the broadcast of {Txid} (enclave seq {Seq}) did not complete; it is handed to BTCPay for one more try, the payout stays InProgress and is NOT signed again. If the node does not have it afterwards, broadcast it by hand: {Hex}", txHash, result.Ok!.Seq, tx.ToHex());
            _builder.Hold(tx);
            await ScheduleQuietly(tx);
            return Outcome.SignedUnsent;
        }
        if (!broadcast.Success)
        {
            // The enclave has signed and charged the mandate's window for THIS transaction, so the
            // payout is never handed back to be signed again (every retry used to cost one more
            // signature — three in three minutes on T1, 2026-11-10). It stays InProgress with the
            // txid as its proof. BTCPay's delayed broadcaster (PlannedTransactions) tries the same
            // transaction ONCE more and then drops its record whatever the node answered (v2.4.7,
            // DelayedTransactionBroadcaster.cs:85-114), so the raw bytes go to the log for a person,
            // and the coins it spends are kept out of later builds (PayoutBuilder.Hold).
            _log.LogError("tee-signer: broadcast refused by the node: {Err}; {Txid} (enclave seq {Seq}) is handed to BTCPay for one more try, the payout stays InProgress and is NOT signed again. If the node does not have it afterwards, broadcast it by hand: {Hex}", broadcast.RPCMessage, txHash, result.Ok!.Seq, tx.ToHex());
            _builder.Hold(tx);
            await ScheduleQuietly(tx);
            return Outcome.SignedUnsent;
        }
        try
        {
            await _builder.ForgetSpent(PayoutProcessorSettings.StoreId, config, Network, tx);
            var walletId = new WalletId(PayoutProcessorSettings.StoreId, Network.CryptoCode);
            foreach (var (payout, _) in destinations)
                await _walletRepository.AddWalletTransactionAttachment(walletId, txHash, Attachment.Payout(payout.PullPaymentDataId, payout.Id));
        }
        catch (Exception e)
        {
            // the transaction is out; only the wallet page's label for it, or a funding record, is missing
            _log.LogWarning(e, "tee-signer: {Txid} is broadcast; its wallet label or the cleanup of a funding record failed", txHash);
        }
        _log.LogInformation("tee-signer: payout batch signed in the enclave (seq {Seq}, session {Session}{Mark}) and broadcast as {Txid}", result.Ok!.Seq, result.Ok!.SessionId, mark is null ? "" : $", {mark}", txHash);
        return Outcome.Signed;
    }
    /// <summary>Hands a signed transaction to BTCPay's delayed broadcaster, which tries it once; a failure is logged,
    /// never thrown — the payouts it pays are already held InProgress under its id, and the raw bytes are in the log.</summary>
    private async Task ScheduleQuietly(Transaction tx)
    {
        try { await _broadcaster.Schedule(DateTimeOffset.UtcNow, tx, Network); }
        catch (Exception e) { _log.LogError(e, "tee-signer: {Txid} could not be scheduled for rebroadcast: {Hex}", tx.GetHash(), tx.ToHex()); }
    }
}

public class TeePayoutProcessorFactory : IPayoutProcessorFactory
{
    private readonly PayoutMethodHandlerDictionary _handlers;
    private readonly IServiceProvider _sp;
    private readonly LinkGenerator _links;
    private readonly PayoutMethodId[] _supported;

    public TeePayoutProcessorFactory(PayoutMethodHandlerDictionary handlers, IServiceProvider sp, LinkGenerator links)
    {
        _handlers = handlers;
        _sp = sp;
        _links = links;
        _supported = handlers.OfType<BitcoinLikePayoutHandler>().Select(h => h.PayoutMethodId).ToArray();
    }

    public static string ProcessorName => "TeeSignerPayoutProcessor";
    public string Processor => ProcessorName;
    public string FriendlyName => "TEE signer (policy-bound, cold wallet)";

    public string ConfigureLink(string storeId, PayoutMethodId payoutMethodId, HttpRequest request)
        => _links.GetUriByAction("Settings", "UITeeSigner", new { storeId }, request.Scheme, request.Host, request.PathBase) ?? "";

    public IEnumerable<PayoutMethodId> GetSupportedPayoutMethods() => _supported;

    public Task<IHostedService> ConstructProcessor(PayoutProcessorData settings)
    {
        if (settings.Processor != Processor)
            throw new NotSupportedException("This processor cannot handle the provided requirements");
        var pm = settings.GetPayoutMethodId();
        if (!_handlers.TryGetValue(pm, out _))
            return Task.FromResult<IHostedService>(null!);
        return Task.FromResult<IHostedService>(ActivatorUtilities.CreateInstance<TeePayoutProcessor>(_sp, settings, pm));
    }
}
