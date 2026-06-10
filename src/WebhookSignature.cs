using System.Security.Cryptography;
using System.Text;

namespace Warden;

/// <summary>
/// The signing scheme (Standard Webhooks): <c>signature = base64(HMAC-SHA256(key, "{id}.{timestamp}.{body}"))</c>, sent as
/// <c>webhook-signature: v1,&lt;sig&gt; [v1,&lt;sig2&gt;…]</c> alongside <c>webhook-id</c> and <c>webhook-timestamp</c> (unix seconds).
/// Secrets look like <c>whsec_&lt;base64 key&gt;</c>. Receivers can use <see cref="Verify"/> (or any Standard Webhooks library).
/// </summary>
public static class WebhookSignature
{
    public const string SecretPrefix = "whsec_";
    public const string IdHeader = "webhook-id";
    public const string TimestampHeader = "webhook-timestamp";
    public const string SignatureHeader = "webhook-signature";

    public static string NewSecret() => SecretPrefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static byte[] KeyBytes(string secret)
    {
        try { return Convert.FromBase64String(secret.StartsWith(SecretPrefix, StringComparison.Ordinal) ? secret[SecretPrefix.Length..] : secret); }
        catch (FormatException) { throw new WardenException("Malformed signing secret."); }
    }

    public static byte[] SignedContent(string messageId, long timestamp, ReadOnlySpan<byte> body)
    {
        var prefix = Encoding.UTF8.GetBytes($"{messageId}.{timestamp}.");
        var content = new byte[prefix.Length + body.Length];
        prefix.CopyTo(content, 0);
        body.CopyTo(content.AsSpan(prefix.Length));
        return content;
    }

    /// <summary>Header value for one or more secrets: <c>"v1,sigA v1,sigB"</c>.</summary>
    public static string Header(Cipher.Signing.IHmacService hmac, IEnumerable<string> secrets, string messageId, long timestamp, ReadOnlySpan<byte> body)
    {
        var content = SignedContent(messageId, timestamp, body);
        return string.Join(' ', secrets.Select(s => "v1," + Convert.ToBase64String(hmac.Sign(KeyBytes(s), content))));
    }

    /// <summary>Receiver-side check: any listed signature matching <paramref name="secret"/> and a timestamp within <paramref name="tolerance"/> (replay protection).</summary>
    public static bool Verify(string secret, string messageId, string timestampHeader, ReadOnlySpan<byte> body, string signatureHeader, DateTimeOffset now, TimeSpan tolerance)
    {
        if (!long.TryParse(timestampHeader, out var ts)) return false;
        if (Math.Abs((now - DateTimeOffset.FromUnixTimeSeconds(ts)).TotalSeconds) > tolerance.TotalSeconds) return false;

        var expected = HMACSHA256.HashData(KeyBytes(secret), SignedContent(messageId, ts, body));
        var ok = false;
        foreach (var part in signatureHeader.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var comma = part.IndexOf(',');
            if (comma < 0 || part[..comma] != "v1") continue;
            try { ok |= CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(part[(comma + 1)..]), expected); }
            catch (FormatException) { }
        }
        return ok;
    }
}
