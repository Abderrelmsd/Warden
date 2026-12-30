using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Keep;
using Relay;

namespace Warden;

internal sealed class WebhookEndpoints(IWardenStore store, ISecretAdmin keep, SsrfGuard guard, IOptions<WardenOptions> options, TimeProvider time) : IWebhookEndpoints
{
    private static readonly Regex EventTypeRegex = new(@"^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$", RegexOptions.Compiled);

    public async Task<EndpointWithSecret> CreateAsync(string tenantId, Uri url, IEnumerable<string>? eventTypes = null, string? description = null, bool? ordered = null, CancellationToken ct = default)
    {
        Require(tenantId);
        guard.ValidateShape(url);
        var id = Guid.NewGuid();
        var secretRef = $"warden/{tenantId}/{id:N}";
        var secret = WebhookSignature.NewSecret();

        await keep.PutAsync(secretRef, Encoding.UTF8.GetBytes(secret), ct);
        await keep.GrantAsync(options.Value.KeepPrincipal, secretRef, ct);

        var endpoint = new WebhookEndpoint(id, tenantId, url, NormalizeTypes(eventTypes), true, description, secretRef, time.GetUtcNow(), Ordered: ordered ?? options.Value.OrderedDelivery);
        await store.SaveEndpointAsync(endpoint, ct);
        return new EndpointWithSecret(endpoint, secret);
    }

    public async Task<EndpointWithSecret> RotateSecretAsync(string tenantId, Guid endpointId, CancellationToken ct = default)
    {
        var e = await Require(tenantId, endpointId, ct);
        var secret = WebhookSignature.NewSecret();
        await keep.RotateAsync(e.SecretRef, Encoding.UTF8.GetBytes(secret), ct);
        return new EndpointWithSecret(e, secret);
    }

    public async Task<WebhookEndpoint> UpdateAsync(string tenantId, Guid endpointId, Uri? url = null, IEnumerable<string>? eventTypes = null, string? description = null, bool? ordered = null, CancellationToken ct = default)
    {
        var e = await Require(tenantId, endpointId, ct);
        if (url is not null) guard.ValidateShape(url);
        var updated = e with { Url = url ?? e.Url, EventTypes = eventTypes is null ? e.EventTypes : NormalizeTypes(eventTypes), Description = description ?? e.Description, Ordered = ordered ?? e.Ordered };
        await store.SaveEndpointAsync(updated, ct);
        return updated;
    }

    public async Task SetActiveAsync(string tenantId, Guid endpointId, bool active, CancellationToken ct = default)
    {
        var e = await Require(tenantId, endpointId, ct);
        await store.SaveEndpointAsync(active ? e with { IsActive = true, DisabledAt = null, DisabledReason = null } : e with { IsActive = false, DisabledAt = time.GetUtcNow(), DisabledReason = "Disabled manually." }, ct);
    }

    public async Task DeleteAsync(string tenantId, Guid endpointId, CancellationToken ct = default)
    {
        var e = await Require(tenantId, endpointId, ct);
        await store.DeleteEndpointAsync(endpointId, ct);
        await keep.RevokeAsync(e.SecretRef, ct);
    }

    public async Task<WebhookEndpoint?> GetAsync(string tenantId, Guid endpointId, CancellationToken ct = default)
    {
        var e = await store.GetEndpointAsync(endpointId, ct);
        return e is not null && e.TenantId == tenantId ? e : null;
    }

    public Task<IReadOnlyList<WebhookEndpoint>> ListAsync(string tenantId, CancellationToken ct = default) => store.ListEndpointsAsync(Require(tenantId), ct);

    private async Task<WebhookEndpoint> Require(string tenantId, Guid id, CancellationToken ct)
    {
        Require(tenantId);
        return await GetAsync(tenantId, id, ct) ?? throw new EndpointNotFoundException(id);
    }

    private static string Require(string tenantId) => string.IsNullOrWhiteSpace(tenantId) ? throw new ArgumentException("Tenant id is required.", nameof(tenantId)) : tenantId;

    private static IReadOnlyList<string> NormalizeTypes(IEnumerable<string>? types)
    {
        var list = (types ?? []).Select(t => t.Trim().ToLowerInvariant()).Where(t => t.Length > 0).Distinct().Order().ToList();
        var bad = list.FirstOrDefault(t => !EventTypeRegex.IsMatch(t));
        return bad is null ? list : throw new ArgumentException($"'{bad}' is not a valid event type pattern (use e.g. 'order.paid', 'order.*' or '*').");
    }
}

internal sealed class WebhookPublisher(IWardenStore store, IRelayOutbox outbox, IOptions<WardenOptions> options, TimeProvider time) : IWebhookPublisher
{
    public async Task<PublishResult> PublishAsync(string tenantId, string eventType, JsonNode? data, string? eventId = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId)) throw new ArgumentException("Tenant id is required.", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(eventType)) throw new ArgumentException("Event type is required.", nameof(eventType));
        var endpoints = (await store.ListEndpointsAsync(tenantId, ct)).Where(e => e.IsActive && Matches(e.EventTypes, eventType)).ToList();
        return await Enqueue(tenantId, eventType, data, eventId ?? "evt_" + Guid.NewGuid().ToString("N"), endpoints, ct);
    }

    public async Task<PublishResult> PublishToEndpointAsync(string tenantId, Guid endpointId, string eventType, JsonNode? data, string eventId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId)) throw new ArgumentException("Tenant id is required.", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(eventType)) throw new ArgumentException("Event type is required.", nameof(eventType));
        if (string.IsNullOrWhiteSpace(eventId)) throw new ArgumentException("Event id is required: it is the idempotency key.", nameof(eventId));
        var e = await store.GetEndpointAsync(endpointId, ct);
        if (e is null || e.TenantId != tenantId) throw new EndpointNotFoundException(endpointId);
        if (!e.IsActive) throw new EndpointDisabledException(endpointId);
        return await Enqueue(tenantId, eventType, data, eventId, [e], ct);
    }

    public async Task<PublishResult> SendTestAsync(string tenantId, Guid endpointId, CancellationToken ct = default)
    {
        var e = await store.GetEndpointAsync(endpointId, ct);
        if (e is null || e.TenantId != tenantId) throw new EndpointNotFoundException(endpointId);
        return await Enqueue(tenantId, "warden.test", new JsonObject { ["message"] = "This is a test event from Warden." }, "evt_" + Guid.NewGuid().ToString("N"), [e], ct);
    }

    private async Task<PublishResult> Enqueue(string tenantId, string eventType, JsonNode? data, string eventId, IReadOnlyList<WebhookEndpoint> endpoints, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var body = Encoding.UTF8.GetBytes(new JsonObject
        {
            ["id"] = eventId, ["type"] = eventType, ["createdAt"] = now.ToString("O"), ["tenantId"] = tenantId, ["data"] = data?.DeepClone(),
        }.ToJsonString());
        if (body.Length > options.Value.MaxPayloadBytes) throw new WardenException($"Event payload is {body.Length} bytes; the limit is {options.Value.MaxPayloadBytes}.");

        foreach (var e in endpoints)
        {
            var job = new WardenJob(e.Id, tenantId, eventId, eventType, body, now);
            await outbox.EnqueueAsync(new RelayEnvelope
            {
                Destination = WardenDestination.DestinationFor(e.Id),
                Payload = JsonSerializer.SerializeToUtf8Bytes(job),
                OrderingKey = e.Ordered ? "events" : null, // scoped to this endpoint's destination
                TenantId = tenantId,
                MessageId = DeterministicId(e.Id, eventId),                    // publishing the same event twice is a no-op
            }, ct);
        }
        return new PublishResult(eventId, [.. endpoints.Select(e => e.Id)]);
    }

    internal static bool Matches(IReadOnlyList<string> subscriptions, string eventType)
    {
        if (subscriptions.Count == 0) return true;
        var t = eventType.ToLowerInvariant();
        return subscriptions.Any(p => p == "*" || p == t || (p.EndsWith(".*", StringComparison.Ordinal) && t.StartsWith(p[..^1], StringComparison.Ordinal)));
    }

    private static Guid DeterministicId(Guid endpointId, string eventId)
        => new(SHA256.HashData(Encoding.UTF8.GetBytes($"{endpointId:N}|{eventId}"))[..16]);
}

internal sealed class DeliveryLog(IWardenStore store, TimeProvider time) : IDeliveryLog
{
    public Task<IReadOnlyList<WebhookDelivery>> ListAsync(string tenantId, Guid? endpointId = null, string? eventId = null, int skip = 0, int take = 50, CancellationToken ct = default)
        => store.ListDeliveriesAsync(tenantId, endpointId, eventId, Math.Max(0, skip), Math.Clamp(take, 1, 500), ct);

    public Task<int> PurgeAsync(TimeSpan olderThan, CancellationToken ct = default) => store.PurgeDeliveriesAsync(time.GetUtcNow() - olderThan, ct);
}
