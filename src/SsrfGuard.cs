using System.Net;
using System.Net.Sockets;

namespace Warden;

/// <summary>Refuses webhook targets that point at the platform's own network (loopback, private, link-local, metadata endpoints).</summary>
public sealed class SsrfGuard(WardenOptions options, Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
{
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve = resolve ?? ((host, ct) => Dns.GetHostAddressesAsync(host, ct));

    /// <summary>Static checks for registration time (scheme, credentials, literal hosts).</summary>
    public void ValidateShape(Uri url)
    {
        if (!url.IsAbsoluteUri) throw new WebhookUrlRejectedException("The webhook URL must be absolute.");
        if (url.Scheme != Uri.UriSchemeHttps && !(options.AllowInsecureHttp && url.Scheme == Uri.UriSchemeHttp))
            throw new WebhookUrlRejectedException("Webhook URLs must use https.");
        if (!string.IsNullOrEmpty(url.UserInfo)) throw new WebhookUrlRejectedException("Webhook URLs must not embed credentials.");
        if (options.AllowPrivateNetworks) return;

        var host = url.Host.TrimEnd('.').ToLowerInvariant();
        if (host is "localhost" or "metadata.google.internal" || host.EndsWith(".localhost") || host.EndsWith(".internal") || host.EndsWith(".local"))
            throw new WebhookUrlRejectedException($"'{host}' is not a public host.");
        if (IPAddress.TryParse(url.Host.Trim('[', ']'), out var ip) && IsBlocked(ip))
            throw new WebhookUrlRejectedException($"{ip} is not a public address.");
    }

    /// <summary>Delivery-time check: resolves the host and refuses if any address is non-public (defence against DNS pointing inward).</summary>
    public async Task ValidateResolvedAsync(Uri url, CancellationToken ct)
    {
        ValidateShape(url);
        if (options.AllowPrivateNetworks || IPAddress.TryParse(url.Host.Trim('[', ']'), out _)) return;
        var addresses = await _resolve(url.Host, ct);
        if (addresses.Length == 0) throw new WebhookUrlRejectedException($"'{url.Host}' did not resolve.");
        var bad = addresses.FirstOrDefault(IsBlocked);
        if (bad is not null) throw new WebhookUrlRejectedException($"'{url.Host}' resolves to non-public address {bad}.");
    }

    internal static bool IsBlocked(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast)) return true;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10 || b[0] == 0 || b[0] >= 224                        // 10/8, 0/8, multicast + reserved
                || (b[0] == 172 && b[1] is >= 16 and <= 31)                      // 172.16/12
                || (b[0] == 192 && b[1] == 168)                                  // 192.168/16
                || (b[0] == 169 && b[1] == 254)                                  // link-local + cloud metadata (169.254.169.254)
                || (b[0] == 100 && b[1] is >= 64 and <= 127)                     // CGNAT 100.64/10
                || (b[0] == 192 && b[1] == 0 && b[2] == 0);                      // 192.0.0/24
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC; // fe80::/10, fec0::/10, ff00::/8, fc00::/7
        }
        return true;
    }
}
