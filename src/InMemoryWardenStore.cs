using System.Collections.Concurrent;

namespace Warden;

public sealed class InMemoryWardenStore : IWardenStore
{
    private readonly ConcurrentDictionary<Guid, WebhookEndpoint> _endpoints = new();
    private readonly List<WebhookDelivery> _log = [];
    private readonly Lock _gate = new();

    public Task SaveEndpointAsync(WebhookEndpoint e, CancellationToken ct) { _endpoints[e.Id] = e; return Task.CompletedTask; }
    public Task<WebhookEndpoint?> GetEndpointAsync(Guid id, CancellationToken ct) => Task.FromResult(_endpoints.GetValueOrDefault(id));
    public Task<IReadOnlyList<WebhookEndpoint>> ListEndpointsAsync(string tenantId, CancellationToken ct)
        => Task.FromResult<IReadOnlyList<WebhookEndpoint>>([.. _endpoints.Values.Where(e => e.TenantId == tenantId).OrderBy(e => e.CreatedAt).ThenBy(e => e.Id)]);
    public Task<bool> DeleteEndpointAsync(Guid id, CancellationToken ct) => Task.FromResult(_endpoints.TryRemove(id, out _));

    public Task AddDeliveryAsync(WebhookDelivery d, CancellationToken ct) { lock (_gate) _log.Add(d); return Task.CompletedTask; }

    public Task<IReadOnlyList<WebhookDelivery>> ListDeliveriesAsync(string tenantId, Guid? endpointId, string? eventId, int skip, int take, CancellationToken ct)
    {
        lock (_gate)
            return Task.FromResult<IReadOnlyList<WebhookDelivery>>([.. _log.Where(d => d.TenantId == tenantId && (endpointId is null || d.EndpointId == endpointId) && (eventId is null || d.EventId == eventId))
                .OrderByDescending(d => d.At).ThenByDescending(d => d.Attempt).Skip(skip).Take(take)]);
    }

    public Task<int> PurgeDeliveriesAsync(DateTimeOffset cutoff, CancellationToken ct) { lock (_gate) return Task.FromResult(_log.RemoveAll(d => d.At < cutoff)); }
}
