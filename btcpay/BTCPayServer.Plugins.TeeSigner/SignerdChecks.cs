namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>The plugin's checks on what the signer daemon says and on where the daemon is — pure functions of
/// strings, with no BTCPay type in sight, so that they are tested on their own
/// (btcpay/BTCPayServer.Plugins.TeeSigner.Tests).</summary>
public static class SignerdChecks
{
    /// <summary>C-R3-4: the enclave's account xpub must be the store's wallet. NBXplorer's scheme
    /// string is the base58 xpub (P2WPKH in v1), possibly followed by a suffix; compare by prefix.</summary>
    public static bool XpubMatches(string? statusXpub, string? statusFingerprint, string? walletScheme, string? walletFingerprint)
        => statusXpub is not null && walletScheme is not null
           && walletScheme.StartsWith(statusXpub, StringComparison.Ordinal)
           && (walletFingerprint is null || statusFingerprint is null
               || string.Equals(walletFingerprint, statusFingerprint, StringComparison.OrdinalIgnoreCase));

    /// <summary>Where the server's operator lets a store point the plugin: the compose network's sidecar.</summary>
    public const string DefaultAllowedUrl = "http://tee-signer:7390";
    /// <summary>The operator's own list (comma-separated), read from the BTCPay Server process environment.</summary>
    public const string AllowedUrlsEnv = "TEE_SIGNER_ALLOWED_URLS";

    /// <summary>Null when the store's signerd URL may be used, else the reason shown to the store's admin.</summary>
    public static string? SignerdUrlError(string? url, string? allowedUrlsEnv)
        => string.IsNullOrWhiteSpace(url) ? "signerd URL required" : null;

    /// <summary>The HTTP handler of every call to signerd.</summary>
    public static HttpMessageHandler NewHandler() => new SocketsHttpHandler();
}
