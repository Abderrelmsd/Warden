using Npgsql;
using NpgsqlTypes;

namespace Warden;

/// <summary>
/// Endpoints and the delivery log in Postgres (<see cref="SchemaFor"/>). Every query names its tenant, so the store also works on a
/// connection that row-level security does not filter (the dispatcher delivers across tenants); a host that protects the tables with RLS
/// gives the store such a connection.
/// </summary>
public sealed class PostgresWardenStore(NpgsqlDataSource dataSource, string schema = "public") : IWardenStore
{
    private readonly string _endpoints = $"{Ident(schema)}.warden_endpoints";
    private readonly string _deliveries = $"{Ident(schema)}.warden_deliveries";

    /// <summary>The tables (<c>tenant_id</c> is text, the tenant's id as Warden is given it).</summary>
    public static string SchemaFor(string schema = "public") => $"""
        CREATE TABLE IF NOT EXISTS {Ident(schema)}.warden_endpoints (
            id              uuid        PRIMARY KEY,
            tenant_id       text        NOT NULL,
            url             text        NOT NULL,
            event_types     text[]      NOT NULL,
            is_active       boolean     NOT NULL,
            description     text,
            secret_ref      text        NOT NULL,
            created_at      timestamptz NOT NULL,
            disabled_at     timestamptz,
            disabled_reason text,
            ordered         boolean     NOT NULL DEFAULT true
        );
        CREATE INDEX IF NOT EXISTS ix_warden_endpoints_tenant ON {Ident(schema)}.warden_endpoints (tenant_id, created_at);
        CREATE TABLE IF NOT EXISTS {Ident(schema)}.warden_deliveries (
            id               uuid        PRIMARY KEY,
            endpoint_id      uuid        NOT NULL,
            tenant_id        text        NOT NULL,
            event_id         text        NOT NULL,
            event_type       text        NOT NULL,
            attempt          integer     NOT NULL,
            at               timestamptz NOT NULL,
            status_code      integer,
            duration_ms      double precision NOT NULL,
            success          boolean     NOT NULL,
            error            text,
            response_snippet text,
            outcome          smallint    NOT NULL DEFAULT 0,   -- 0 attempt, 1 delivered, 2 dead-lettered
            failure_reason   text
        );
        -- Upgrades from earlier versions: the same script adds what is missing and changes nothing else.
        ALTER TABLE {Ident(schema)}.warden_endpoints  ADD COLUMN IF NOT EXISTS ordered boolean NOT NULL DEFAULT true;
        ALTER TABLE {Ident(schema)}.warden_deliveries ADD COLUMN IF NOT EXISTS outcome smallint NOT NULL DEFAULT 0;
        ALTER TABLE {Ident(schema)}.warden_deliveries ADD COLUMN IF NOT EXISTS failure_reason text;
        CREATE INDEX IF NOT EXISTS ix_warden_deliveries_event ON {Ident(schema)}.warden_deliveries (tenant_id, event_id, at DESC);
        CREATE INDEX IF NOT EXISTS ix_warden_deliveries_tenant ON {Ident(schema)}.warden_deliveries (tenant_id, endpoint_id, at DESC);
        CREATE INDEX IF NOT EXISTS ix_warden_deliveries_at ON {Ident(schema)}.warden_deliveries (at);
        """;

    public async Task SaveEndpointAsync(WebhookEndpoint e, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"""
            INSERT INTO {_endpoints} (id, tenant_id, url, event_types, is_active, description, secret_ref, created_at, disabled_at, disabled_reason, ordered)
            VALUES (@id, @t, @url, @types, @active, @description, @secret, @created, @disabledAt, @disabledReason, @ordered)
            ON CONFLICT (id) DO UPDATE SET url = excluded.url, event_types = excluded.event_types, is_active = excluded.is_active,
                description = excluded.description, secret_ref = excluded.secret_ref, disabled_at = excluded.disabled_at, disabled_reason = excluded.disabled_reason,
                ordered = excluded.ordered
            """);
        cmd.Parameters.AddWithValue("id", e.Id);
        cmd.Parameters.AddWithValue("t", e.TenantId);
        cmd.Parameters.AddWithValue("url", e.Url.ToString());
        cmd.Parameters.AddWithValue("types", e.EventTypes.ToArray());
        cmd.Parameters.AddWithValue("active", e.IsActive);
        cmd.Parameters.Add(new NpgsqlParameter("description", NpgsqlDbType.Text) { Value = (object?)e.Description ?? DBNull.Value });
        cmd.Parameters.AddWithValue("secret", e.SecretRef);
        cmd.Parameters.AddWithValue("created", e.CreatedAt);
        cmd.Parameters.Add(new NpgsqlParameter("disabledAt", NpgsqlDbType.TimestampTz) { Value = (object?)e.DisabledAt ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("disabledReason", NpgsqlDbType.Text) { Value = (object?)e.DisabledReason ?? DBNull.Value });
        cmd.Parameters.AddWithValue("ordered", e.Ordered);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<WebhookEndpoint?> GetEndpointAsync(Guid id, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT {EndpointColumns} FROM {_endpoints} WHERE id = @id");
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadEndpoint(r) : null;
    }

    public async Task<IReadOnlyList<WebhookEndpoint>> ListEndpointsAsync(string tenantId, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT {EndpointColumns} FROM {_endpoints} WHERE tenant_id = @t ORDER BY created_at, id");
        cmd.Parameters.AddWithValue("t", tenantId);
        var list = new List<WebhookEndpoint>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadEndpoint(r));
        return list;
    }

    public async Task<bool> DeleteEndpointAsync(Guid id, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"DELETE FROM {_endpoints} WHERE id = @id");
        cmd.Parameters.AddWithValue("id", id);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task AddDeliveryAsync(WebhookDelivery d, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"""
            INSERT INTO {_deliveries} (id, endpoint_id, tenant_id, event_id, event_type, attempt, at, status_code, duration_ms, success, error, response_snippet, outcome, failure_reason)
            VALUES (@id, @e, @t, @event, @type, @attempt, @at, @status, @ms, @success, @error, @snippet, @outcome, @reason)
            ON CONFLICT (id) DO NOTHING
            """);
        cmd.Parameters.AddWithValue("id", d.Id);
        cmd.Parameters.AddWithValue("e", d.EndpointId);
        cmd.Parameters.AddWithValue("t", d.TenantId);
        cmd.Parameters.AddWithValue("event", d.EventId);
        cmd.Parameters.AddWithValue("type", d.EventType);
        cmd.Parameters.AddWithValue("attempt", d.Attempt);
        cmd.Parameters.AddWithValue("at", d.At);
        cmd.Parameters.Add(new NpgsqlParameter("status", NpgsqlDbType.Integer) { Value = (object?)d.StatusCode ?? DBNull.Value });
        cmd.Parameters.AddWithValue("ms", d.Duration.TotalMilliseconds);
        cmd.Parameters.AddWithValue("success", d.Success);
        cmd.Parameters.Add(new NpgsqlParameter("error", NpgsqlDbType.Text) { Value = (object?)d.Error ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("snippet", NpgsqlDbType.Text) { Value = (object?)d.ResponseSnippet ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("outcome", NpgsqlDbType.Smallint) { Value = (short)d.Outcome });
        cmd.Parameters.Add(new NpgsqlParameter("reason", NpgsqlDbType.Text) { Value = (object?)d.FailureReason ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<WebhookDelivery>> ListDeliveriesAsync(string tenantId, Guid? endpointId, string? eventId, int skip, int take, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"""
            SELECT id, endpoint_id, tenant_id, event_id, event_type, attempt, at, status_code, duration_ms, success, error, response_snippet, outcome, failure_reason
            FROM {_deliveries}
            WHERE tenant_id = @t AND (@e::uuid IS NULL OR endpoint_id = @e) AND (@event::text IS NULL OR event_id = @event)
            ORDER BY at DESC, attempt DESC OFFSET @skip LIMIT @take
            """);
        cmd.Parameters.AddWithValue("t", tenantId);
        cmd.Parameters.Add(new NpgsqlParameter("e", NpgsqlDbType.Uuid) { Value = (object?)endpointId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("event", NpgsqlDbType.Text) { Value = (object?)eventId ?? DBNull.Value });
        cmd.Parameters.AddWithValue("skip", skip);
        cmd.Parameters.AddWithValue("take", take);
        var list = new List<WebhookDelivery>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new WebhookDelivery(r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt32(5),
                r.GetFieldValue<DateTimeOffset>(6), r.IsDBNull(7) ? null : r.GetInt32(7), TimeSpan.FromMilliseconds(r.GetDouble(8)), r.GetBoolean(9),
                r.IsDBNull(10) ? null : r.GetString(10), r.IsDBNull(11) ? null : r.GetString(11), (DeliveryOutcome)r.GetInt16(12), r.IsDBNull(13) ? null : r.GetString(13)));
        return list;
    }

    public async Task<int> PurgeDeliveriesAsync(DateTimeOffset cutoff, CancellationToken ct)
    {
        await using var cmd = dataSource.CreateCommand($"DELETE FROM {_deliveries} WHERE at < @cutoff");
        cmd.Parameters.AddWithValue("cutoff", cutoff);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    private const string EndpointColumns = "id, tenant_id, url, event_types, is_active, description, secret_ref, created_at, disabled_at, disabled_reason, ordered";

    private static WebhookEndpoint ReadEndpoint(NpgsqlDataReader r) => new(r.GetGuid(0), r.GetString(1), new Uri(r.GetString(2)),
        r.GetFieldValue<string[]>(3), r.GetBoolean(4), r.IsDBNull(5) ? null : r.GetString(5), r.GetString(6), r.GetFieldValue<DateTimeOffset>(7),
        r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8), r.IsDBNull(9) ? null : r.GetString(9), r.GetBoolean(10));

    private static string Ident(string name)
        => System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z_][A-Za-z0-9_]{0,62}$") ? $"\"{name}\"" : throw new ArgumentException($"'{name}' is not a valid schema name.", nameof(name));
}
