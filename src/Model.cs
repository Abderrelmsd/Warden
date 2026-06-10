namespace Warden;

public sealed record WebhookEndpoint(
    Guid Id,
    string TenantId,
    Uri Url,
    IReadOnlyList<string> EventTypes,
    bool IsActive,
    string? Description,
    string SecretRef,
    DateTimeOffset CreatedAt,
    DateTimeOffset? DisabledAt = null,
    string? DisabledReason = null);

/// <summary>Returned once at creation/rotation: the signing secret is never retrievable through Warden afterwards.</summary>
public sealed record EndpointWithSecret(WebhookEndpoint Endpoint, string SigningSecret);

/// <summary>One delivery attempt, kept for as long as retention allows (Relay keeps nothing about successes).</summary>
public sealed record WebhookDelivery(
    Guid Id,
    Guid EndpointId,
    string TenantId,
    string EventId,
    string EventType,
    int Attempt,
    DateTimeOffset At,
    int? StatusCode,
    TimeSpan Duration,
    bool Success,
    string? Error,
    string? ResponseSnippet);

public class WardenException(string message) : Exception(message);
public sealed class WebhookUrlRejectedException(string message) : WardenException(message);
public sealed class EndpointNotFoundException(Guid id) : WardenException($"Webhook endpoint {id} was not found.");
