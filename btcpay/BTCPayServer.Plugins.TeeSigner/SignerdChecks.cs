namespace BTCPayServer.Plugins.TeeSigner;

/// <summary>The plugin's checks on what the signer daemon says and on where the daemon is — pure functions of
/// strings, with no BTCPay type in sight, so that they are tested on their own
/// (btcpay/BTCPayServer.Plugins.TeeSigner.Tests).</summary>
public static class SignerdChecks
{
    /// <summary>C-R3-4: the enclave's account key must be the store's wallet — the SAME base58 string as the
    /// wallet's derivation scheme (P2WPKH in v1: NBXplorer's scheme string is the bare xpub) and the SAME master
    /// fingerprint, both present on both sides. F10 of the re-audit of 2026-12-06: it used to compare by prefix and
    /// to pass when either fingerprint was absent, so a daemon answering with an empty or shortened key "matched".
    /// It is a guard against misconfiguration, not a security boundary: the daemon is untrusted and the enclave
    /// signs only its own wallet's inputs whatever this says.</summary>
    public static bool XpubMatches(string? statusXpub, string? statusFingerprint, string? walletScheme, string? walletFingerprint)
        => !string.IsNullOrEmpty(statusXpub) && !string.IsNullOrEmpty(statusFingerprint)
           && !string.IsNullOrEmpty(walletScheme) && !string.IsNullOrEmpty(walletFingerprint)
           && string.Equals(walletScheme, statusXpub, StringComparison.Ordinal)
           && string.Equals(walletFingerprint, statusFingerprint, StringComparison.OrdinalIgnoreCase);

    /// <summary>Where the server's operator lets a store point the plugin: the compose network's sidecar.</summary>
    public const string DefaultAllowedUrl = "http://tee-signer:7390";
    /// <summary>The operator's own list (comma-separated), read from the BTCPay Server process environment.</summary>
    public const string AllowedUrlsEnv = "TEE_SIGNER_ALLOWED_URLS";

    /// <summary>`scheme://host:port` of a URL that is nothing but an origin — http or https, no user, no path
    /// beyond "/", no query, no fragment — or null.</summary>
    public static string? Origin(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var t = url.Trim();
        if (!t.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !t.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return null;
        if (t.IndexOfAny(new[] { '@', '?', '#', '\\', ' ' }) >= 0) return null;
        if (!Uri.TryCreate(t, UriKind.Absolute, out var u)) return null;
        if (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps) return null;
        if (u.UserInfo.Length != 0 || u.Query.Length != 0 || u.Fragment.Length != 0 || u.AbsolutePath != "/" || u.Host.Length == 0) return null;
        var rest = t[(t.IndexOf("://", StringComparison.Ordinal) + 3)..];
        if (rest.TrimEnd('/').Contains('/')) return null; // a path that normalizes away ("/a/..") is still a path
        return $"{u.Scheme}://{u.IdnHost.ToLowerInvariant()}:{u.Port}";
    }

    /// <summary>The origins a store may name: the operator's list when the variable is set, else the sidecar.
    /// An entry that is not an origin is dropped, so a list with no usable entry allows nothing.</summary>
    public static IReadOnlyList<string> AllowedOrigins(string? allowedUrlsEnv)
    {
        var raw = string.IsNullOrWhiteSpace(allowedUrlsEnv) ? DefaultAllowedUrl : allowedUrlsEnv;
        return raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(Origin).Where(o => o is not null).Select(o => o!).Distinct().ToList();
    }

    /// <summary>Null when the store's signerd URL may be used, else the reason shown to the store's admin. F5 of
    /// the re-audit of 2026-12-06: a store's admin is a tenant of the server, and any URL they typed was called by
    /// the server and its answer shown to them. The URL must now be one of the origins the server's OPERATOR
    /// allows — checked when the setting is saved and again every time a client is built from a stored one.</summary>
    public static string? SignerdUrlError(string? url, string? allowedUrlsEnv)
    {
        if (string.IsNullOrWhiteSpace(url)) return "signerd URL required";
        var o = Origin(url);
        if (o is null) return "the signerd URL must be http(s)://host:port and nothing more (no user, path, query or fragment)";
        var allowed = AllowedOrigins(allowedUrlsEnv);
        return allowed.Contains(o, StringComparer.Ordinal)
            ? null
            : $"the signerd URL is not one the server's operator allows ({(allowed.Count == 0 ? "none" : string.Join(", ", allowed))}; the BTCPay Server environment variable {AllowedUrlsEnv} sets the list)";
    }

    /// <summary>The same check against this process's environment.</summary>
    public static string? SignerdUrlError(string? url) => SignerdUrlError(url, Environment.GetEnvironmentVariable(AllowedUrlsEnv));

    /// <summary>The HTTP handler of every call to signerd: a redirect is an answer, never followed (it would take
    /// the call, and the bearer token's request line, to an address nobody allowed), and no proxy is used.</summary>
    public static HttpMessageHandler NewHandler() => new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false };

    /// <summary>What of a daemon's answer is shown or logged: at most <paramref name="max"/> characters.</summary>
    public static string Clip(string? body, int max)
        => body is null ? "" : body.Length <= max ? body : string.Concat(body.AsSpan(0, max), "… (cut)");
}
