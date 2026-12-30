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

    /// <summary>Whether a new endpoint delivers its events strictly in publish order. Each endpoint keeps its own flag; this is only the default at creation.</summary>
    public bool OrderedDelivery { get; set; } = true;

    /// <summary>Allow plain http:// URLs (development only).</summary>
    public bool AllowInsecureHttp { get; set; }

    /// <summary>Allow loopback/private/link-local targets (development only). Off by default: SSRF protection. Ignored when <see cref="AllowedNetworks"/> is not empty.</summary>
    public bool AllowPrivateNetworks { get; set; }

    /// <summary>
    /// Networks and hosts that are exempt from the SSRF guard, so one internal service can be reached without opening every private range. Each entry is a CIDR range
    /// (<c>10.20.0.0/16</c>, <c>fd00:1::/48</c>), a single address, or a host name (<c>billing.internal</c>, or <c>*.corp.example</c> for a whole domain). When the list is not
    /// empty it replaces <see cref="AllowPrivateNetworks"/>: only what is listed is exempt, and every other non-public target is still refused.
    /// A listed host name is trusted as written, whatever it resolves to.
    /// </summary>
    public IList<string> AllowedNetworks { get; set; } = [];

    /// <summary>
    /// An outbound HTTP proxy for webhook traffic, such as <c>http://proxy.corp:3128</c> (credentials may be given as <c>user:password@</c>). The proxy is trusted by
    /// configuration: the connect-time address check exempts it, and only it. The destination URL is still checked for shape and resolved address before every delivery,
    /// but the proxy resolves the name again and is the enforcement point for the final address, so a DNS-rebinding window reopens between the two lookups. Give the proxy its own egress policy.
    /// </summary>
    public Uri? Proxy { get; set; }

    public int MaxResponseSnippetChars { get; set; } = 512;
    public int MaxPayloadBytes { get; set; } = 256 * 1024;
    public string UserAgent { get; set; } = "Warden/0.1";
}
