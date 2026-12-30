using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Cipher.Signing;
using Keep;
using Relay;
using Wire;
using Wire.Http;

namespace Warden;

/// <summary>The Relay message payload for one endpoint delivery.</summary>
internal sealed record WardenJob(Guid EndpointId, string TenantId, string EventId, string EventType, byte[] Body, DateTimeOffset CreatedAt);

/// <summary>
/// Relay destination serving <c>warden:{endpointId}</c>: signs with the Keep-held secret (via Cipher's HMAC), POSTs through Wire, logs the attempt.
/// Relay owns retry/backoff/dead-lettering; this class only classifies outcomes.
/// </summary>
internal sealed class WardenDestination(IWardenStore store, ISecretVault keep, IHmacService hmac, IWireHttpClient http, SsrfGuard ssrf,
    IOptions<WardenOptions> options, TimeProvider time, ILogger<WardenDestination> logger) : IRelayDestination
{
    public const string Prefix = "warden:";
    public string Name => "warden";
    public bool Handles(string destination) => destination.StartsWith(Prefix, StringComparison.Ordinal);
    public static string DestinationFor(Guid endpointId) => Prefix + endpointId.ToString("N");

    private readonly WardenOptions _o = options.Value;

    public async Task DeliverAsync(RelayMessage message, CancellationToken ct)
    {
        var job = JsonSerializer.Deserialize<WardenJob>(message.Payload) ?? throw new RelayPermanentFailureException("Unreadable Warden job.");
        var started = Stopwatch.GetTimestamp();

        var endpoint = await store.GetEndpointAsync(job.EndpointId, ct);
        if (endpoint is null) throw await Fail(message, job, started, null, FailureReasons.DestinationUnavailable, "Endpoint no longer exists.", null, ct);
        if (!endpoint.IsActive) throw await Fail(message, job, started, null, FailureReasons.DestinationUnavailable, "Endpoint is disabled.", null, ct);

        try { await ssrf.ValidateResolvedAsync(endpoint.Url, ct); }
        catch (WebhookUrlRejectedException ex) { throw await Fail(message, job, started, null, FailureReasons.Rejected, ex.Message, null, ct); }

        var secrets = await LoadSecrets(endpoint, ct);
        var timestamp = time.GetUtcNow().ToUnixTimeSeconds();
        var webhookId = "msg_" + message.Id.ToString("N"); // stable across retries so receivers can de-duplicate
        var signature = WebhookSignature.Header(hmac, secrets, webhookId, timestamp, job.Body);

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(() =>
            {
                var req = new HttpRequestMessage(HttpMethod.Post, endpoint.Url) { Content = new ByteArrayContent(job.Body) };
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                req.Headers.TryAddWithoutValidation(WebhookSignature.IdHeader, webhookId);
                req.Headers.TryAddWithoutValidation(WebhookSignature.TimestampHeader, timestamp.ToString());
                req.Headers.TryAddWithoutValidation(WebhookSignature.SignatureHeader, signature);
                req.Headers.UserAgent.ParseAdd(_o.UserAgent);
                return req;
            }, new WireCallOptions { PolicyName = _o.WirePolicyName, EndpointKey = "warden:" + endpoint.Id.ToString("N"), Idempotent = false }, ct);
        }
        catch (WireCircuitOpenException ex)
        {
            var wait = ex.RetryAt - time.GetUtcNow();
            await Log(message, job, started, null, false, "Circuit open for this endpoint.", null, ct);
            throw new RelayRetryAfterException(wait > TimeSpan.Zero ? wait : TimeSpan.FromSeconds(1), "Circuit open for this endpoint.", ex);
        }
        catch (Exception ex) when (ex is HttpRequestException or WireTimeoutException or WireException)
        {
            await Log(message, job, started, null, false, ex.GetType().Name + ": " + ex.Message, null, ct);
            throw; // transient: Relay retries with backoff
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            var snippet = await Snippet(response, ct);
            if (response.IsSuccessStatusCode) { await Log(message, job, started, status, true, null, snippet, ct, DeliveryOutcome.Delivered); return; }

            switch (status)
            {
                case 410:
                    await store.SaveEndpointAsync(endpoint with { IsActive = false, DisabledAt = time.GetUtcNow(), DisabledReason = "Receiver answered 410 Gone." }, ct);
                    throw await Fail(message, job, started, status, FailureReasons.DestinationUnavailable, "HTTP 410 Gone: endpoint disabled.", snippet, ct);
                case 429:
                    await Log(message, job, started, status, false, "HTTP 429 Too Many Requests", snippet, ct);
                    throw new RelayRetryAfterException(RetryAfter(response) ?? TimeSpan.FromMinutes(1), "HTTP 429");
                case 408 or >= 500:
                    await Log(message, job, started, status, false, $"HTTP {status}", snippet, ct);
                    throw new InvalidOperationException($"Receiver answered HTTP {status}.");
                default: // 3xx (redirects are not followed) and other 4xx: the receiver rejected this delivery for good
                    throw await Fail(message, job, started, status, FailureReasons.Rejected, $"HTTP {status}: receiver rejected the delivery.", snippet, ct);
            }
        }
    }

    private async Task<List<string>> LoadSecrets(WebhookEndpoint endpoint, CancellationToken ct)
    {
        var current = await keep.GetAsync(_o.KeepPrincipal, endpoint.SecretRef, ct);
        var secrets = new List<string> { current.AsString() };
        if (_o.SignWithPreviousSecretVersion && current.Version > 1)
        {
            try { secrets.Add((await keep.GetVersionAsync(_o.KeepPrincipal, endpoint.SecretRef, current.Version - 1, ct)).AsString()); }
            catch (SecretNotFoundException) { } // revoked or never existed
        }
        return secrets;
    }

    // The failure reason travels in the exception text as "reason: detail", which Relay hands back to OnDeadLetteredAsync.
    private async Task<Exception> Fail(RelayMessage m, WardenJob job, long started, int? status, string reason, string error, string? snippet, CancellationToken ct)
    {
        await Log(m, job, started, status, false, error, snippet, ct);
        logger.LogWarning("Webhook {Event} to endpoint {Endpoint} failed permanently ({Reason}): {Error}", job.EventId, job.EndpointId, reason, error);
        return new RelayPermanentFailureException($"{reason}: {error}");
    }

    /// <summary>Writes the terminal row: the one place the log says an event ended without success, and why.</summary>
    public async Task OnDeadLetteredAsync(RelayMessage message, string reason, CancellationToken ct)
    {
        var job = JsonSerializer.Deserialize<WardenJob>(message.Payload);
        if (job is null) return;
        var category = FailureReasons.RetriesExhausted;
        var detail = reason;
        foreach (var known in new[] { FailureReasons.Rejected, FailureReasons.DestinationUnavailable })
            if (reason.StartsWith(known + ": ", StringComparison.Ordinal)) { category = known; detail = reason[(known.Length + 2)..]; break; }
        await store.AddDeliveryAsync(new WebhookDelivery(Guid.NewGuid(), job.EndpointId, job.TenantId, job.EventId, job.EventType, message.Attempts, time.GetUtcNow(), null,
            TimeSpan.Zero, false, detail, null, DeliveryOutcome.DeadLettered, category), ct);
    }

    private Task Log(RelayMessage m, WardenJob job, long started, int? status, bool success, string? error, string? snippet, CancellationToken ct, DeliveryOutcome outcome = DeliveryOutcome.Attempt)
        => store.AddDeliveryAsync(new WebhookDelivery(Guid.NewGuid(), job.EndpointId, job.TenantId, job.EventId, job.EventType, m.Attempts, time.GetUtcNow(), status,
            Stopwatch.GetElapsedTime(started), success, error, snippet, outcome), ct);

    private async Task<string?> Snippet(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            await using var s = await response.Content.ReadAsStreamAsync(ct);
            var buf = new byte[Math.Max(64, _o.MaxResponseSnippetChars * 4)];
            var n = await s.ReadAsync(buf, ct);
            var text = new string(Encoding.UTF8.GetString(buf, 0, n).Where(c => !char.IsControl(c) || c is '\n' or '\t').ToArray());
            return text.Length > _o.MaxResponseSnippetChars ? text[.._o.MaxResponseSnippetChars] : text;
        }
        catch { return null; }
    }

    private TimeSpan? RetryAfter(HttpResponseMessage r) => r.Headers.RetryAfter switch
    {
        { Delta: { } d } => d,
        { Date: { } date } => date - time.GetUtcNow(),
        _ => null,
    };
}
