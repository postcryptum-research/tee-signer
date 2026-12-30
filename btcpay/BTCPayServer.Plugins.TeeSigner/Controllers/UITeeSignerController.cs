using BTCPayServer.Abstractions.Constants;
using BTCPayServer.Abstractions.Extensions;
using BTCPayServer.Client;
using BTCPayServer.Data;
using BTCPayServer.Payments;
using BTCPayServer.PayoutProcessors;
using BTCPayServer.Plugins.Wallets;
using BTCPayServer.PayoutProcessors.OnChain;
using BTCPayServer.Payouts;
using BTCPayServer.Services;
using BTCPayServer.Services.Invoices;
using BTCPayServer.Services.Stores;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using NBitcoin;
using NBXplorer;
using NBXplorer.Models;
using PayoutProcessorData = BTCPayServer.Data.PayoutProcessorData;

namespace BTCPayServer.Plugins.TeeSigner.Controllers;

[Route("plugins/teesigner")]
[Authorize(Policy = Policies.CanModifyStoreSettings, AuthenticationSchemes = AuthenticationSchemes.Cookie)]
public class UITeeSignerController : Controller
{
    private const string CryptoCode = "BTC";
    private readonly StoreRepository _stores;
    private readonly TeeSignerSettingsStore _settings;
    private readonly TeeSignerClientFactory _clients;
    private readonly PaymentMethodHandlerDictionary _handlers;
    private readonly PayoutMethodHandlerDictionary _payoutHandlers;
    private readonly ExplorerClientProvider _explorers;
    private readonly BTCPayNetworkProvider _networks;
    private readonly PayoutProcessorService _processors;
    private readonly EventAggregator _events;
    private readonly TeePayoutProcessorFactory _factory;
    private readonly PayoutBuilder _builder;
    private readonly VoucherStore _vouchers;
    private readonly DelayedTransactionBroadcaster _broadcaster;
    private readonly ILogger<UITeeSignerController> _log;

    public UITeeSignerController(StoreRepository stores, TeeSignerSettingsStore settings, TeeSignerClientFactory clients,
        PaymentMethodHandlerDictionary handlers, PayoutMethodHandlerDictionary payoutHandlers, ExplorerClientProvider explorers,
        BTCPayNetworkProvider networks, PayoutProcessorService processors, EventAggregator events, TeePayoutProcessorFactory factory,
        PayoutBuilder builder, VoucherStore vouchers, DelayedTransactionBroadcaster broadcaster, ILogger<UITeeSignerController> log)
    {
        _broadcaster = broadcaster;
        _log = log;
        _builder = builder;
        _vouchers = vouchers;
        _stores = stores;
        _settings = settings;
        _clients = clients;
        _handlers = handlers;
        _payoutHandlers = payoutHandlers;
        _explorers = explorers;
        _networks = networks;
        _processors = processors;
        _events = events;
        _factory = factory;
    }

    public class SettingsVm
    {
        public string StoreId { get; set; } = "";
        public string SignerdUrl { get; set; } = "";
        public string Token { get; set; } = "";
        public int MinConfirmations { get; set; } = 1;
        public int FallbackFeeRateSatVb { get; set; } = 10;
        public bool Configured { get; set; }
        public string? Error { get; set; }
        public TeeSignerClient.StatusJson? Status { get; set; }
        public string? WalletXpub { get; set; }
        public bool WalletIsHot { get; set; }
        public bool WalletConfigured { get; set; }
        public bool XpubMatches { get; set; }
        public bool ProcessorEnabled { get; set; }
        public string? ReceiptsRaw { get; set; }
        /// <summary>A voucher to add (the hex `owner-cli voucher` prints).</summary>
        public string? NewVoucher { get; set; }
        /// <summary>The vouchers the store holds, as a person reads them.</summary>
        public List<VoucherLine> Vouchers { get; set; } = new();
    }

    public record VoucherLine(string Hex, string Address, ulong MaxAmount, uint NotAfter, bool Expired);

    internal async Task<SettingsVm> BuildVm(string storeId, StoreData store)
    {
        var vm = new SettingsVm { StoreId = storeId };
        var s = await _settings.Get(storeId);
        if (s is not null)
        {
            vm.Configured = true;
            vm.SignerdUrl = s.SignerdUrl;
            vm.Token = s.Token;
            vm.MinConfirmations = s.MinConfirmations;
            vm.FallbackFeeRateSatVb = s.FallbackFeeRateSatVb;
        }
        var scheme = store.GetDerivationSchemeSettings(_handlers, CryptoCode);
        if (scheme is not null)
        {
            vm.WalletConfigured = true;
            vm.WalletIsHot = scheme.IsHotWallet;
            vm.WalletXpub = scheme.AccountDerivation?.ToString();
        }
        var (client, _) = await _clients.For(storeId);
        if (client is null && s is not null)
            vm.Error = SignerdChecks.SignerdUrlError(s.SignerdUrl);
        if (client is not null)
        {
            try
            {
                vm.Status = await client.Status();
                // the enclave's account xpub must be the store's wallet: compare the base58 xpub
                // against the derivation scheme string (NBXplorer form "tpub...", possibly with
                // suffixes for non-P2WPKH schemes, which v1 does not use)
                vm.XpubMatches = TeeSignerClient.XpubMatches(vm.Status, vm.WalletXpub, scheme is null ? null : TeeSignerClient.WalletFingerprint(scheme));
                vm.ReceiptsRaw = await client.ReceiptsRaw();
            }
            catch (Exception e)
            {
                vm.Error = e.Message;
            }
        }
        var net = _networks.GetNetwork<BTCPayNetwork>(CryptoCode)?.NBitcoinNetwork;
        foreach (var hex in await _vouchers.Get(storeId))
            if (PayoutMarks.DecodeVoucher(PayoutMarks.Hex(hex)) is { } v)
                vm.Vouchers.Add(new VoucherLine(hex, (net is null ? null : v.Script.GetDestinationAddress(net))?.ToString() ?? v.Script.ToHex(),
                    v.MaxAmount, v.NotAfter, vm.Status is { BestHeight: > 0 } st && v.NotAfter < st.BestHeight));
        var pmId = PayoutTypes.CHAIN.GetPayoutMethodId(CryptoCode);
        var active = (await _processors.GetProcessors(new PayoutProcessorService.PayoutProcessorQuery
        {
            Stores = new[] { storeId },
            Processors = new[] { _factory.Processor },
            PayoutMethods = new[] { pmId }
        })).FirstOrDefault();
        vm.ProcessorEnabled = active is not null;
        return vm;
    }

    [HttpGet("{storeId}/settings")]
    public async Task<IActionResult> Settings(string storeId)
    {
        var store = await _stores.FindStore(storeId);
        if (store is null) return NotFound();
        return View($"{Plugin.ViewsDirectory}/Settings.cshtml", await BuildVm(storeId, store));
    }

    [HttpPost("{storeId}/settings")]
    public async Task<IActionResult> Settings(string storeId, SettingsVm vm, string command)
    {
        var store = await _stores.FindStore(storeId);
        if (store is null) return NotFound();
        if (command == "save" && SignerdChecks.SignerdUrlError(vm.SignerdUrl) is { } urlError)
        {
            TempData.SetStatusMessageModel(new Abstractions.Models.StatusMessageModel { Severity = Abstractions.Models.StatusMessageModel.StatusSeverity.Error, Message = $"Not saved: {urlError}" });
        }
        else if (command == "save")
        {
            await _settings.Set(storeId, new TeeSignerSettings
            {
                SignerdUrl = (vm.SignerdUrl ?? "").Trim(),
                Token = (vm.Token ?? "").Trim(),
                MinConfirmations = Math.Max(0, vm.MinConfirmations),
                FallbackFeeRateSatVb = Math.Max(1, vm.FallbackFeeRateSatVb)
            });
            TempData.SetStatusSuccess("tee-signer settings saved");
        }
        else if (command == "add-voucher")
        {
            if (await _vouchers.Add(storeId, vm.NewVoucher) is { } why)
                TempData.SetStatusMessageModel(new Abstractions.Models.StatusMessageModel { Severity = Abstractions.Models.StatusMessageModel.StatusSeverity.Error, Message = $"Not added: {why}" });
            else
                TempData.SetStatusSuccess($"voucher added; the payout it pays is tried on the processor's next run. A voucher dated more than {PayoutMarks.VoucherMaxAhead} blocks ahead of the signer's height is not used until the chain is that close (the log then says so)");
        }
        else if (command is not null && command.StartsWith("remove-voucher:", StringComparison.Ordinal))
        {
            await _vouchers.Remove(storeId, command["remove-voucher:".Length..]);
            TempData.SetStatusSuccess("voucher removed from this store (it is not revoked: the enclave would still honour it)");
        }
        else if (command == "enable-processor" || command == "disable-processor")
        {
            var scheme = store.GetDerivationSchemeSettings(_handlers, CryptoCode);
            if (scheme is null) { TempData.SetStatusMessageModel(new Abstractions.Models.StatusMessageModel { Severity = Abstractions.Models.StatusMessageModel.StatusSeverity.Error, Message = "No BTC wallet on this store" }); return RedirectToAction(nameof(Settings), new { storeId }); }
            if (scheme.IsHotWallet) { TempData.SetStatusMessageModel(new Abstractions.Models.StatusMessageModel { Severity = Abstractions.Models.StatusMessageModel.StatusSeverity.Error, Message = "The store wallet is HOT. tee-signer refuses to operate on a hot wallet: re-import the enclave xpub as a cold wallet." }); return RedirectToAction(nameof(Settings), new { storeId }); }
            var pmId = PayoutTypes.CHAIN.GetPayoutMethodId(CryptoCode);
            var active = (await _processors.GetProcessors(new PayoutProcessorService.PayoutProcessorQuery
            {
                Stores = new[] { storeId },
                Processors = new[] { _factory.Processor },
                PayoutMethods = new[] { pmId }
            })).FirstOrDefault();
            var tcs = new TaskCompletionSource();
            if (command == "enable-processor")
            {
                active ??= new PayoutProcessorData();
                active.HasTypedBlob<OnChainAutomatedPayoutBlob>().SetBlob(new OnChainAutomatedPayoutBlob
                {
                    Interval = TimeSpan.FromMinutes(1),
                    ProcessNewPayoutsInstantly = true,
                    FeeTargetBlock = 2,
                    Threshold = 0
                });
                active.StoreId = storeId;
                active.PayoutMethodId = pmId.ToString();
                active.Processor = _factory.Processor;
                _events.Publish(new PayoutProcessorUpdated { Data = active, Id = active.Id, Processed = tcs });
                await tcs.Task;
                TempData.SetStatusSuccess("TEE payout processor enabled (every minute, instantly on approval)");
            }
            else if (active is not null)
            {
                _events.Publish(new PayoutProcessorUpdated { Data = null, Id = active.Id, Processed = tcs });
                await tcs.Task;
                TempData.SetStatusSuccess("TEE payout processor disabled");
            }
        }
        return RedirectToAction(nameof(Settings), new { storeId });
    }

    public class SendVm
    {
        public string StoreId { get; set; } = "";
        public string Destination { get; set; } = "";
        public long AmountSats { get; set; }
        public decimal FeeRateSatVb { get; set; } = 2;
        /// <summary>Optional: the owner's voucher for this payment (hex), for an address off the mandate's list.</summary>
        public string? Voucher { get; set; }
        /// <summary>What the payment rode on, when it was not an ordinary one.</summary>
        public string? Rode { get; set; }
        public string? Result { get; set; }
        public string? Error { get; set; }
        public List<string> Reasons { get; set; } = new();
        public string? Txid { get; set; }
        public ulong Seq { get; set; }
        public string? ReceiptHex { get; set; }
        public string? SessionId { get; set; }
    }

    [HttpGet("{storeId}/send")]
    [Authorize(Policy = WalletPolicies.CanSignWalletTransactions, AuthenticationSchemes = AuthenticationSchemes.Cookie)]
    public IActionResult Send(string storeId) => View($"{Plugin.ViewsDirectory}/Send.cshtml", new SendVm { StoreId = storeId });

    /// <summary>Build a PSBT for one destination through NBXplorer, judge+sign it in the enclave,
    /// finalize, broadcast. The enclave decides; this page only routes.</summary>
    [HttpPost("{storeId}/send")]
    [Authorize(Policy = WalletPolicies.CanSignWalletTransactions, AuthenticationSchemes = AuthenticationSchemes.Cookie)]
    public async Task<IActionResult> Send(string storeId, SendVm vm, CancellationToken ct)
    {
        vm.StoreId = storeId;
        var store = await _stores.FindStore(storeId);
        if (store is null) return NotFound();
        var network = _networks.GetNetwork<BTCPayNetwork>(CryptoCode);
        var scheme = store.GetDerivationSchemeSettings(_handlers, CryptoCode);
        if (network is null || scheme is null) { vm.Error = "no BTC wallet on this store"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        if (scheme.IsHotWallet) { vm.Error = "the store wallet is HOT; tee-signer refuses"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        var (client, settings) = await _clients.For(storeId);
        if (client is null || settings is null) { vm.Error = settings is null ? "tee-signer is not configured for this store" : SignerdChecks.SignerdUrlError(settings.SignerdUrl) ?? "tee-signer is not configured for this store"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        TeeSignerClient.StatusJson status;
        try { status = await client.Status(ct); }
        catch (Exception e) { vm.Error = $"signerd status: {e.Message}"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        if (!TeeSignerClient.XpubMatches(status, scheme.AccountDerivation?.ToString(), TeeSignerClient.WalletFingerprint(scheme)))
        { vm.Error = $"the signer's xpub {status.Xpub} / fingerprint {status.Fingerprint} does not match the store wallet; refusing (C-R3-4)"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        BitcoinAddress dest;
        try { dest = BitcoinAddress.Create(vm.Destination.Trim(), network.NBitcoinNetwork); }
        catch (Exception e) { vm.Error = $"destination: {e.Message}"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
        var explorer = _explorers.GetExplorerClient(CryptoCode);
        var amount = Money.Satoshis(vm.AmountSats);
        var destinations = new List<CreatePSBTDestination> { new() { Destination = dest, Amount = amount } };
        var feeRate = new FeeRate(vm.FeeRateSatVb);
        // REQ-r20: a voucher typed here rides with the payment; without one the payment is asked plainly, and if
        // the enclave answers that the address is not on the mandate's list, a coin that this address itself paid
        // is looked for and returned to it. A refusal costs nothing, so asking twice is free.
        PayoutBuilder.Mark? typed = null;
        PayoutBuilder.Mark? mark = null;
        if (!string.IsNullOrWhiteSpace(vm.Voucher))
        {
            var bytes = PayoutMarks.Hex(vm.Voucher);
            if (PayoutMarks.DecodeVoucher(bytes) is not { } v) { vm.Error = "the voucher is not the hex `owner-cli voucher` prints"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
            if (v.Script != dest.ScriptPubKey) { vm.Error = "the voucher is for another address than the destination"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
            if ((ulong)amount.Satoshi > v.MaxAmount) { vm.Error = $"the amount is above the voucher's {v.MaxAmount} sat"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
            typed = new PayoutBuilder.Mark(Convert.ToHexString(bytes!).ToLowerInvariant(), null, null);
        }
        TeeSignerClient.SignResult result;
        PSBT psbt;
        for (var attempt = 0; ; attempt++)
        {
            try { psbt = await _builder.Build(scheme, network, destinations, feeRate, settings.MinConfirmations, mark, ct); }
            catch (NBXplorerException e)
            {
                var held = _builder.HeldTransactions;
                vm.Error = $"CreatePSBT: {e.Error?.Message}" + (held.Count == 0 ? "" : $". The coins of {held.Count} signed transaction(s) the node has not taken are left out of this build: {string.Join(" ", held.Take(10))}. They come back when the node has the transaction, or at a restart of BTCPay.");
                return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
            }
            catch (PayoutBuilder.HeldCoinException e) { vm.Error = e.Message; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
            // not the request's token: a page closed during the call would drop the request while the enclave may
            // finish the signature; the client's own timeout (60 s) bounds it
            try { result = await client.Sign(psbt.ToBase64(), CancellationToken.None); }
            catch (Exception e) { vm.Error = $"signerd: {e.Message}"; return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm); }
            if (result.Refused is null || attempt > 0 || PayoutMarks.Classify(result.Refused.Reasons) != PayoutMarks.Refusal.NeedsVoucher)
                break;
            // The address is not on the mandate's list. The voucher typed on the page rides now — not before: sent
            // with a payment to a listed address it is not used up by the enclave (#108, point 11). Without one,
            // only a return is looked for: the page says so, and a voucher the store holds is left for the payout
            // it was added for (#108, point 9).
            if (typed is not null) { mark = typed; continue; }
            var (found, why, _) = await _builder.FindMark(storeId, scheme, network, dest.ScriptPubKey, amount, status.BestHeight, settings.MinConfirmations, false, ct, returnOnly: true);
            if (found is null)
            {
                vm.Error = $"refused by the enclave: the address is not on the mandate's list and {why}. It needs the owner's voucher (owner-cli voucher), pasted below.";
                vm.Reasons = result.Refused.Reasons;
                return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
            }
            mark = found;
        }
        if (result.Refused is not null)
        {
            vm.Error = mark is null ? "refused by the enclave" : $"refused by the enclave ({mark})";
            vm.Reasons = result.Refused.Reasons;
            return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
        }
        // From here the enclave HAS signed: the window is charged and a voucher is used. Nothing below may lose
        // the transaction (#108, point 10): what cannot be broadcast now is handed to BTCPay's delayed broadcaster
        // and shown on the page with its id.
        vm.Rode = mark?.ToString();
        vm.Seq = result.Ok!.Seq;
        vm.ReceiptHex = result.Ok.ReceiptHex;
        vm.SessionId = result.Ok.SessionId;
        // a voucher the store also holds has just been used up
        if (mark is { IsVoucher: true })
        {
            try { await _vouchers.Remove(storeId, mark.VoucherHex!); } catch (Exception) { /* the next try with it is answered VOUCHER_USED */ }
        }
        Transaction tx;
        try
        {
            var signed = PSBT.Parse(result.Ok.Psbt, network.NBitcoinNetwork);
            if (!signed.TryFinalize(out var errors))
            {
                vm.Error = $"the enclave signed (seq {result.Ok.Seq}) but the result does not finalize: " + string.Join(";", errors.Select(e => e.ToString())) + $". The window is charged; the signed PSBT is: {result.Ok.Psbt}";
                return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
            }
            tx = signed.ExtractTransaction();
        }
        catch (Exception e)
        {
            vm.Error = $"the enclave signed (seq {result.Ok.Seq}) but what the daemon returned is unusable: {e.Message}. The window is charged; check the daemon.";
            return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
        }
        vm.Txid = tx.GetHash().ToString();
        await _builder.ReserveChange(scheme, network, tx);
        string? unsent = null;
        try
        {
            // its own 20 seconds, as in the processor: the page may have been closed while the enclave signed
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var br = await explorer.BroadcastAsync(tx, cts.Token);
            if (!br.Success) unsent = $"broadcast refused by the node: {br.RPCMessage}";
        }
        catch (Exception e) { unsent = $"the broadcast did not complete: {e.Message}"; }
        if (unsent is not null)
        {
            var scheduled = true;
            _builder.Hold(tx);
            // the page may be closed by now (the signing call and the broadcast finish without it): the bytes go to
            // the log too, as the processor's do
            _log.LogError("tee-signer: Send page: signed in the enclave (seq {Seq}), not yet with the node: {Why}; {Txid} is handed to BTCPay for one more try and is NOT signed again. If the node does not have it afterwards, broadcast it by hand. Raw transaction: {Hex}", result.Ok.Seq, unsent, vm.Txid, tx.ToHex());
            try { await _broadcaster.Schedule(DateTimeOffset.UtcNow, tx, network); } catch (Exception) { scheduled = false; }
            vm.Error = $"signed in the enclave (seq {result.Ok.Seq}), not yet with the node: {unsent}. Transaction {vm.Txid} "
                + (scheduled ? "is handed to BTCPay for one more try" : "could NOT be handed to BTCPay for another try")
                + $"; do not send this payment again. If the node does not have it afterwards, broadcast it by hand. Raw transaction: {tx.ToHex()}";
            return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
        }
        try { await _builder.ForgetSpent(storeId, scheme, network, tx); } catch (Exception) { /* a record left behind costs space */ }
        vm.Result = "signed in the enclave and broadcast";
        return View($"{Plugin.ViewsDirectory}/Send.cshtml", vm);
    }
}
