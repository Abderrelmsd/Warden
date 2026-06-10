namespace Warden;

public sealed class WardenOptions
{
    public const string SectionName = "Warden";

    /// <summary>Keep principal that Warden reads signing secrets as (granted per secret at endpoint creation).</summary>
    public string KeepPrincipal { get; set; } = "warden";

    /// <summary>Wire policy name used for webhook calls. Warden registers it with no retries — Relay owns retrying.</summary>
    public string WirePolicyName { get; set; } = "warden";
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Also sign with the previous secret version after a rotation, so receivers can switch over without dropping events.</summary>
    public bool SignWithPreviousSecretVersion { get; set; } = true;

    /// <summary>Deliver one endpoint's events strictly in publish order.</summary>
    public bool OrderedDelivery { get; set; } = true;

    /// <summary>Allow plain http:// URLs (development only).</summary>
    public bool AllowInsecureHttp { get; set; }

    /// <summary>Allow loopback/private/link-local targets (development only). Off by default: SSRF protection.</summary>
    public bool AllowPrivateNetworks { get; set; }

    public int MaxResponseSnippetChars { get; set; } = 512;
    public int MaxPayloadBytes { get; set; } = 256 * 1024;
    public string UserAgent { get; set; } = "Warden/0.1";
}
