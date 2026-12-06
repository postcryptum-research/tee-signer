using BTCPayServer.Plugins.TeeSigner;
using Xunit;

namespace BTCPayServer.Plugins.TeeSigner.Tests;

/// <summary>The re-audit of 2026-12-06, F10: the guard that the enclave's account key is the store's wallet
/// matched by prefix and passed when either fingerprint was absent — a daemon answering with a shorter string, or
/// with no fingerprint, was shown as "matches the store wallet".</summary>
public class XpubMatches
{
    private const string Xpub = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
    private const string Fp = "0f09f381";

    [Fact]
    public void TheWalletsOwnKeyAndFingerprintMatch() => Assert.True(SignerdChecks.XpubMatches(Xpub, Fp, Xpub, Fp));

    [Fact]
    public void TheFingerprintComparesWithoutCase() => Assert.True(SignerdChecks.XpubMatches(Xpub, Fp.ToUpperInvariant(), Xpub, Fp));

    [Fact]
    public void AnEmptyKeyFromTheDaemonDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches("", Fp, Xpub, Fp));

    [Fact]
    public void APrefixOfTheKeyDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches(Xpub[..12], Fp, Xpub, Fp));

    [Fact]
    public void ADaemonThatReportsNoFingerprintDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches(Xpub, null, Xpub, Fp));

    [Fact]
    public void AWalletImportedWithoutItsFingerprintDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches(Xpub, Fp, Xpub, null));

    [Fact]
    public void AnotherFingerprintDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches(Xpub, "deadbeef", Xpub, Fp));

    [Fact]
    public void AnotherKeyDoesNotMatch() => Assert.False(SignerdChecks.XpubMatches(Xpub, Fp, Xpub[..^1] + "b", Fp));
}

/// <summary>The re-audit of 2026-12-06, F5: a store's admin — a tenant of the server, below its operator — could
/// set any URL as the signer daemon's, and the server then called it and showed the answer on the settings page.
/// The URL is now one of the origins the server's operator lists (one by default: the compose sidecar).</summary>
public class SignerdUrl
{
    [Fact]
    public void TheSidecarIsAllowedByDefault()
    {
        Assert.Null(SignerdChecks.SignerdUrlError("http://tee-signer:7390", null));
        Assert.Null(SignerdChecks.SignerdUrlError("http://tee-signer:7390/", ""));
        Assert.Null(SignerdChecks.SignerdUrlError("HTTP://TEE-SIGNER:7390", null));
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://169.254.169.254")]
    [InlineData("http://127.0.0.1:5432")]
    [InlineData("http://bitcoind:43782")]
    [InlineData("http://tee-signer:7391")]
    [InlineData("https://tee-signer:7390")]
    [InlineData("http://tee-signer.example:7390")]
    [InlineData("http://tee-signer:7390@169.254.169.254")]
    [InlineData("http://user:pw@tee-signer:7390")]
    [InlineData("http://tee-signer:7390/v1/../../admin")]
    [InlineData("http://tee-signer:7390/path")]
    [InlineData("http://tee-signer:7390?x=1")]
    [InlineData("http://tee-signer:7390#f")]
    [InlineData("file:///etc/passwd")]
    [InlineData("gopher://tee-signer:7390")]
    [InlineData("tee-signer:7390")]
    [InlineData("//tee-signer:7390")]
    public void AnythingElseIsRefused(string url) => Assert.NotNull(SignerdChecks.SignerdUrlError(url, null));

    [Fact]
    public void AnEmptyUrlIsRefused()
    {
        Assert.NotNull(SignerdChecks.SignerdUrlError("", null));
        Assert.NotNull(SignerdChecks.SignerdUrlError(null, null));
    }

    [Fact]
    public void TheOperatorsListReplacesTheDefault()
    {
        const string list = "http://signer-a:7390, https://signer.internal.example:8443";
        Assert.Null(SignerdChecks.SignerdUrlError("http://signer-a:7390", list));
        Assert.Null(SignerdChecks.SignerdUrlError("https://signer.internal.example:8443/", list));
        Assert.NotNull(SignerdChecks.SignerdUrlError("http://tee-signer:7390", list));
        Assert.NotNull(SignerdChecks.SignerdUrlError("http://signer-a:7391", list));
    }

    [Fact]
    public void AListWithNoUsableEntryAllowsNothing()
    {
        Assert.NotNull(SignerdChecks.SignerdUrlError("http://tee-signer:7390", "not a url"));
        Assert.NotNull(SignerdChecks.SignerdUrlError("http://169.254.169.254", "http://169.254.169.254/latest"));
    }

    /// <summary>A daemon (or whatever answers at its address) that redirects is not followed: the call ends with
    /// the redirect itself, and the second address is never asked.</summary>
    [Fact]
    public async Task ARedirectIsNotFollowed()
    {
        using var second = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        second.Start();
        var secondPort = ((System.Net.IPEndPoint)second.LocalEndpoint).Port;
        using var first = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        first.Start();
        var firstPort = ((System.Net.IPEndPoint)first.LocalEndpoint).Port;
        var serve = Task.Run(async () =>
        {
            using var c = await first.AcceptTcpClientAsync();
            var s = c.GetStream();
            var buf = new byte[4096];
            _ = await s.ReadAsync(buf);
            var answer = $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{secondPort}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            await s.WriteAsync(System.Text.Encoding.ASCII.GetBytes(answer));
        });
        var asked = second.AcceptTcpClientAsync();
        using var http = new HttpClient(SignerdChecks.NewHandler()) { Timeout = TimeSpan.FromSeconds(5) };
        HttpResponseMessage? r = null;
        try { r = await http.GetAsync($"http://127.0.0.1:{firstPort}/v1/status"); } catch (Exception) { }
        await serve;
        await Task.Delay(300);
        Assert.False(asked.IsCompleted, "the address named by the redirect was asked");
        Assert.NotNull(r);
        Assert.Equal(System.Net.HttpStatusCode.Found, r!.StatusCode);
        second.Stop();
    }

    [Fact]
    public void ALongAnswerIsCut()
    {
        Assert.Equal("abc", SignerdChecks.Clip("abc", 3));
        Assert.Equal("abc… (cut)", SignerdChecks.Clip("abcd", 3));
        Assert.Equal("", SignerdChecks.Clip(null, 3));
    }
}
