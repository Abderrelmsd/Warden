using System.Net;
using System.Net.Sockets;

namespace Warden;

/// <summary>
/// The parsed <see cref="WardenOptions.AllowedNetworks"/>: CIDR ranges, single addresses and host names that are exempt from the SSRF guard.
/// </summary>
internal sealed class NetworkAllowList
{
    private readonly List<(IPAddress Network, int Bits)> _ranges = [];
    private readonly HashSet<string> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _domains = [];

    public static NetworkAllowList Empty { get; } = new();

    public bool IsEmpty => _ranges.Count == 0 && _hosts.Count == 0 && _domains.Count == 0;

    public static NetworkAllowList Parse(IEnumerable<string>? entries)
    {
        var list = new NetworkAllowList();
        foreach (var raw in entries ?? [])
        {
            var entry = raw.Trim().TrimEnd('.');
            if (entry.Length == 0) continue;

            var slash = entry.IndexOf('/', StringComparison.Ordinal);
            var addressPart = slash < 0 ? entry : entry[..slash];
            if (IPAddress.TryParse(addressPart.Trim('[', ']'), out var address))
            {
                var max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                var bits = max;
                if (slash >= 0 && (!int.TryParse(entry[(slash + 1)..], out bits) || bits < 0 || bits > max))
                    throw new ArgumentException($"'{raw}' is not a valid network: the prefix length must be between 0 and {max}.", nameof(entries));
                list._ranges.Add((address, bits));
            }
            else if (slash >= 0)
            {
                throw new ArgumentException($"'{raw}' is not a valid network.", nameof(entries));
            }
            else if (entry.StartsWith("*.", StringComparison.Ordinal) && entry.Length > 2)
            {
                list._domains.Add(entry[1..].ToLowerInvariant()); // ".corp.example"
            }
            else if (entry.Contains('*', StringComparison.Ordinal) || entry.Contains(' ', StringComparison.Ordinal))
            {
                throw new ArgumentException($"'{raw}' is not a valid host name; use a name, or *.domain for a whole domain.", nameof(entries));
            }
            else
            {
                list._hosts.Add(entry);
            }
        }
        return list;
    }

    /// <summary>True when <paramref name="host"/> is named in the list, either exactly or under a listed <c>*.domain</c>.</summary>
    public bool AllowsHost(string host)
    {
        var h = host.TrimEnd('.').ToLowerInvariant();
        return _hosts.Contains(h) || _domains.Any(d => h.EndsWith(d, StringComparison.Ordinal));
    }

    public bool ContainsAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        foreach (var (network, bits) in _ranges)
        {
            var n = network.IsIPv4MappedToIPv6 ? network.MapToIPv4() : network;
            if (n.AddressFamily != address.AddressFamily) continue;
            if (Matches(n.GetAddressBytes(), address.GetAddressBytes(), bits)) return true;
        }
        return false;
    }

    private static bool Matches(byte[] network, byte[] address, int bits)
    {
        var whole = bits / 8;
        for (var i = 0; i < whole; i++) if (network[i] != address[i]) return false;
        var rest = bits % 8;
        if (rest == 0) return true;
        var mask = (byte)(0xFF << (8 - rest));
        return (network[whole] & mask) == (address[whole] & mask);
    }
}
