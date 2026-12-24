using BTCPayServer.Abstractions.Contracts;

namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>Per-store connection to the signer daemon. The token is a rate-limit credential, not
/// an authorisation (the mandate binds every signature); still kept out of logs.</summary>
public class TeeSignerSettings
{
    public string SignerdUrl { get; set; } = "http://tee-signer:7390";
    public string Token { get; set; } = "";
    /// <summary>Minimum confirmations for coins the payout processor may spend (0 for tests).</summary>
    public int MinConfirmations { get; set; } = 1;
    /// <summary>Fee rate (sat/vB) NBXplorer uses when the node has no fee estimate (fresh node, signet).
    /// Keeps a payout under the mandate's fee caps instead of BTCPay's 100 sat/vB static fallback.
    /// Plumbing only: the enclave's mandate is the fee ceiling that is enforced.</summary>
    public int FallbackFeeRateSatVb { get; set; } = 10;
}

public class TeeSignerSettingsStore
{
    private readonly ISettingsRepository _settings;
    public TeeSignerSettingsStore(ISettingsRepository settings) => _settings = settings;
    private static string Key(string storeId) => $"TeeSigner:{storeId}";
    public Task<TeeSignerSettings?> Get(string storeId) => _settings.GetSettingAsync<TeeSignerSettings>(Key(storeId));
    public Task Set(string storeId, TeeSignerSettings s) => _settings.UpdateSetting(s, Key(storeId));
}

/// <summary>The owner's vouchers a store holds for payouts to come (REQ-r20). A voucher is not a secret: it pays
/// only the address in it, once, up to its amount, until its height, and only the enclave it names honours it.
/// Kept as hex, at most <see cref="Max"/> (the enclave remembers at most as many used ones at a time).</summary>
public class VoucherStore
{
    public const int Max = 256;
    private readonly ISettingsRepository _settings;
    /// <summary>Add and Remove read, change and write the whole list: one at a time (the store is a singleton),
    /// or a voucher added while the processor removes a used one is lost without a word.</summary>
    private readonly SemaphoreSlim _gate = new(1, 1);
    public VoucherStore(ISettingsRepository settings) => _settings = settings;
    private static string Key(string storeId) => $"TeeSigner:vouchers:{storeId}";
    public class Blob { public List<string> Vouchers { get; set; } = new(); }

    public async Task<List<string>> Get(string storeId)
        => (await _settings.GetSettingAsync<Blob>(Key(storeId)))?.Vouchers ?? new List<string>();

    /// <summary>Add one voucher. Null on success, else why not.</summary>
    public async Task<string?> Add(string storeId, string? hex)
    {
        var bytes = PayoutMarks.Hex(hex);
        if (bytes is null || PayoutMarks.DecodeVoucher(bytes) is null)
            return "not a voucher: expected the hex that `owner-cli voucher` prints";
        var canonical = Convert.ToHexString(bytes).ToLowerInvariant();
        await _gate.WaitAsync();
        try
        {
            var list = await Get(storeId);
            if (list.Contains(canonical)) return null;
            if (list.Count >= Max) return $"the store already holds {Max} vouchers; remove the ones that are spent or out of date";
            list.Add(canonical);
            await _settings.UpdateSetting(new Blob { Vouchers = list }, Key(storeId));
            return null;
        }
        finally { _gate.Release(); }
    }

    public async Task Remove(string storeId, string hex)
    {
        await _gate.WaitAsync();
        try
        {
            var list = await Get(storeId);
            if (list.Remove(hex.Trim().ToLowerInvariant()))
                await _settings.UpdateSetting(new Blob { Vouchers = list }, Key(storeId));
        }
        finally { _gate.Release(); }
    }
}
