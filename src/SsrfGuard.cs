using System.Net;
using System.Net.Sockets;

namespace Warden;

/// <summary>Refuses webhook targets that point at the platform's own network (loopback, private, link-local, metadata endpoints).</summary>
public sealed class SsrfGuard(WardenOptions options, Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
{
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve = resolve ?? ((host, ct) => Dns.GetHostAddressesAsync(host, ct));
    private readonly NetworkAllowList _allow = NetworkAllowList.Parse(options.AllowedNetworks);

    /// <summary>True when the guard is off for this host: everything is allowed, or the host is named in <see cref="WardenOptions.AllowedNetworks"/>.</summary>
    private bool HostExempt(string host) => _allow.IsEmpty ? options.AllowPrivateNetworks : _allow.AllowsHost(host);

    /// <summary>The first address that is non-public and not exempt, or null. A listed host is exempt whatever it resolves to.</summary>
    internal IPAddress? FirstRefused(string host, IEnumerable<IPAddress> addresses)
    {
        if (HostExempt(host)) return null;
        return addresses.FirstOrDefault(a => IsBlocked(a) && !_allow.ContainsAddress(a));
    }

    /// <summary>Static checks for registration time (scheme, credentials, literal hosts).</summary>
    public void ValidateShape(Uri url)
    {
        if (!url.IsAbsoluteUri) throw new WebhookUrlRejectedException("The webhook URL must be absolute.");
        if (url.Scheme != Uri.UriSchemeHttps && !(options.AllowInsecureHttp && url.Scheme == Uri.UriSchemeHttp))
            throw new WebhookUrlRejectedException("Webhook URLs must use https.");
        if (!string.IsNullOrEmpty(url.UserInfo)) throw new WebhookUrlRejectedException("Webhook URLs must not embed credentials.");
        if (HostExempt(url.Host)) return;

        var host = url.Host.TrimEnd('.').ToLowerInvariant();
        if (host is "localhost" or "metadata.google.internal" || host.EndsWith(".localhost") || host.EndsWith(".internal") || host.EndsWith(".local"))
            throw new WebhookUrlRejectedException($"'{host}' is not a public host.");
        if (IPAddress.TryParse(url.Host.Trim('[', ']'), out var ip) && IsBlocked(ip) && !_allow.ContainsAddress(ip))
            throw new WebhookUrlRejectedException($"{ip} is not a public address.");
    }

    /// <summary>Delivery-time check: resolves the host and refuses if any address is non-public (defence against DNS pointing inward).</summary>
    public async Task ValidateResolvedAsync(Uri url, CancellationToken ct)
    {
        ValidateShape(url);
        if (HostExempt(url.Host) || IPAddress.TryParse(url.Host.Trim('[', ']'), out _)) return;
        var addresses = await _resolve(url.Host, ct);
        if (addresses.Length == 0) throw new WebhookUrlRejectedException($"'{url.Host}' did not resolve.");
        var bad = FirstRefused(url.Host, addresses);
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
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)                       // 192.0.0/24
                || (b[0] == 192 && b[1] == 0 && b[2] == 2)                       // TEST-NET-1 192.0.2/24
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)                    // TEST-NET-2 198.51.100/24
                || (b[0] == 203 && b[1] == 0 && b[2] == 113)                     // TEST-NET-3 203.0.113/24
                || (b[0] == 198 && b[1] is 18 or 19)                             // benchmarking 198.18/15
                || (b[0] == 192 && b[1] == 88 && b[2] == 99);                    // 6to4 relay anycast 192.88.99/24
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();

            // Forms that carry an IPv4 address: judge the address inside.
            if (b[..12].All(x => x == 0)) return true;                                          // ::/96, IPv4-compatible (deprecated)
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4..12].All(x => x == 0))
                return IsBlocked(new IPAddress(b[12..]));                                       // NAT64 64:ff9b::/96
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4] == 0x00 && b[5] == 0x01) return true; // 64:ff9b:1::/48 local-use NAT64
            if (b[0] == 0x20 && b[1] == 0x02) return IsBlocked(new IPAddress(b[2..6]));        // 6to4 2002::/16
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true;     // Teredo 2001::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return true;     // documentation 2001:db8::/32
            if (b[0] == 0x01 && b[1] == 0x00 && b[2..8].All(x => x == 0)) return true;         // discard-only 100::/64

            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC; // fe80::/10, fec0::/10, ff00::/8, fc00::/7
        }
        return true;
    }
}
