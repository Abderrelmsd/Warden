using System.Text.Json.Nodes;

namespace Warden;

/// <summary>Persistence for endpoints and the delivery log. In-memory default; back with Bedrock/Postgres in products.</summary>
public interface IWardenStore
{
    Task SaveEndpointAsync(WebhookEndpoint endpoint, CancellationToken ct);
    Task<WebhookEndpoint?> GetEndpointAsync(Guid id, CancellationToken ct);
    Task<IReadOnlyList<WebhookEndpoint>> ListEndpointsAsync(string tenantId, CancellationToken ct);
    Task<bool> DeleteEndpointAsync(Guid id, CancellationToken ct);

    Task AddDeliveryAsync(WebhookDelivery delivery, CancellationToken ct);
    Task<IReadOnlyList<WebhookDelivery>> ListDeliveriesAsync(string tenantId, Guid? endpointId, string? eventId, int skip, int take, CancellationToken ct);
    /// <summary>Retention: removes log rows older than <paramref name="cutoff"/>. Returns how many.</summary>
    Task<int> PurgeDeliveriesAsync(DateTimeOffset cutoff, CancellationToken ct);
}

public interface IWebhookEndpoints
{
    /// <summary>Registers an endpoint: validates the URL (https, public host), creates its signing secret in Keep and returns it once.</summary>
    Task<EndpointWithSecret> CreateAsync(string tenantId, Uri url, IEnumerable<string>? eventTypes = null, string? description = null, bool? ordered = null, CancellationToken ct = default);

    /// <summary>Rotates the signing secret in Keep. Until the next rotation deliveries carry signatures for both the new and the previous secret.</summary>
    Task<EndpointWithSecret> RotateSecretAsync(string tenantId, Guid endpointId, CancellationToken ct = default);

    Task<WebhookEndpoint> UpdateAsync(string tenantId, Guid endpointId, Uri? url = null, IEnumerable<string>? eventTypes = null, string? description = null, bool? ordered = null, CancellationToken ct = default);
    Task SetActiveAsync(string tenantId, Guid endpointId, bool active, CancellationToken ct = default);
    /// <summary>Removes the endpoint and revokes its secret in Keep.</summary>
    Task DeleteAsync(string tenantId, Guid endpointId, CancellationToken ct = default);
    /// <summary>Null when the endpoint doesn't exist <em>in this tenant</em>.</summary>
    Task<WebhookEndpoint?> GetAsync(string tenantId, Guid endpointId, CancellationToken ct = default);
    Task<IReadOnlyList<WebhookEndpoint>> ListAsync(string tenantId, CancellationToken ct = default);
}

public sealed record PublishResult(string EventId, IReadOnlyList<Guid> EndpointIds);

public interface IWebhookPublisher
{
    /// <summary>
    /// Publishes an event to every active endpoint of the tenant subscribed to <paramref name="eventType"/> (exact, <c>*</c>, or a <c>prefix.*</c> pattern).
    /// Each delivery is enqueued durably in Relay. <paramref name="eventId"/> makes publishing idempotent.
    /// </summary>
    Task<PublishResult> PublishAsync(string tenantId, string eventType, JsonNode? data, string? eventId = null, CancellationToken ct = default);

    /// <summary>
    /// Publishes an event to one endpoint, addressed by id, whatever its event-type subscriptions. Publishing the same <paramref name="eventId"/> to the same endpoint again
    /// is a no-op (the message id derives from the pair), so a retry or a replayed request cannot deliver twice. Throws <see cref="EndpointNotFoundException"/> when the endpoint
    /// does not exist in this tenant and <see cref="EndpointDisabledException"/> when it is disabled, so the caller can settle the event instead of losing it silently.
    /// </summary>
    Task<PublishResult> PublishToEndpointAsync(string tenantId, Guid endpointId, string eventType, JsonNode? data, string eventId, CancellationToken ct = default);

    /// <summary>Sends a <c>warden.test</c> event to one endpoint. (Replaying a failed delivery = requeueing its dead letter via Relay's <c>IRelayAdmin</c>.)</summary>
    Task<PublishResult> SendTestAsync(string tenantId, Guid endpointId, CancellationToken ct = default);
}

public interface IDeliveryLog
{
    Task<IReadOnlyList<WebhookDelivery>> ListAsync(string tenantId, Guid? endpointId = null, string? eventId = null, int skip = 0, int take = 50, CancellationToken ct = default);
    Task<int> PurgeAsync(TimeSpan olderThan, CancellationToken ct = default);
}
