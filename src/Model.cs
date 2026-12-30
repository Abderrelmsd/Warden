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
    string? DisabledReason = null,
    bool Ordered = true);

/// <summary>Returned once at creation/rotation: the signing secret is never retrievable through Warden afterwards.</summary>
public sealed record EndpointWithSecret(WebhookEndpoint Endpoint, string SigningSecret);

/// <summary>What a delivery log row records.</summary>
public enum DeliveryOutcome
{
    /// <summary>One attempt that did not settle the event: it failed and Relay will retry, or it failed and a terminal row follows.</summary>
    Attempt = 0,

    /// <summary>The attempt that got a 2xx. The event is settled as delivered.</summary>
    Delivered = 1,

    /// <summary>Written once when Relay dead-letters the event. It carries the final <see cref="WebhookDelivery.FailureReason"/>.</summary>
    DeadLettered = 2,
}

/// <summary>The fixed set of reasons a delivery can end without success (<see cref="WebhookDelivery.FailureReason"/>).</summary>
public static class FailureReasons
{
    /// <summary>Every attempt failed transiently and Relay ran out of attempts.</summary>
    public const string RetriesExhausted = "retries_exhausted";

    /// <summary>The receiver answered with a permanent response (a 4xx other than 408 and 429, or a redirect), or the URL failed the SSRF check.</summary>
    public const string Rejected = "rejected";

    /// <summary>The endpoint was disabled or deleted, or the receiver answered 410 Gone.</summary>
    public const string DestinationUnavailable = "destination_unavailable";
}

/// <summary>
/// One delivery log row, kept for as long as retention allows (Relay keeps nothing about successes). Most rows are attempts. A success is a row with
/// <see cref="DeliveryOutcome.Delivered"/>, and a dead letter adds a row with <see cref="DeliveryOutcome.DeadLettered"/> and a <see cref="FailureReason"/>, so
/// an event's final state can be read from the log without inspecting Relay.
/// </summary>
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
    string? ResponseSnippet,
    DeliveryOutcome Outcome = DeliveryOutcome.Attempt,
    string? FailureReason = null);

public class WardenException(string message) : Exception(message);
public sealed class WebhookUrlRejectedException(string message) : WardenException(message);
public sealed class EndpointDisabledException(Guid id) : WardenException($"Webhook endpoint {id} is disabled.");
public sealed class EndpointNotFoundException(Guid id) : WardenException($"Webhook endpoint {id} was not found.");
