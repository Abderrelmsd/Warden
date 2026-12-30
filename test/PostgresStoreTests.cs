using Npgsql;
using Testcontainers.PostgreSql;

namespace Warden.Tests;

public sealed class PgFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _c;
    public bool Available { get; private set; }
    // xUnit rejects a null skip reason even when the test runs, so it is never null.
    public string Reason { get; private set; } = "Docker/Postgres unavailable";
    public NpgsqlDataSource? DataSource { get; private set; }

    public async ValueTask InitializeAsync()
    {
        try
        {
            _c = new PostgreSqlBuilder("postgres:17-alpine").Build();
            await _c.StartAsync();
            DataSource = NpgsqlDataSource.Create(_c.GetConnectionString());
            Available = true;
        }
        catch (Exception ex) { Reason = "Docker/Postgres unavailable: " + ex.GetType().Name; }
    }

    public async ValueTask DisposeAsync()
    {
        if (DataSource is not null) await DataSource.DisposeAsync();
        if (_c is not null) await _c.DisposeAsync();
    }
}

public class PostgresStoreTests(PgFixture pg) : IClassFixture<PgFixture>
{
    private async Task ExecAsync(string sql)
    {
        await using var cmd = pg.DataSource!.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    // The tables as 0.3.x created them, before the ordering flag and the terminal outcome.
    private const string OldTables = """
        CREATE TABLE warden_endpoints (id uuid PRIMARY KEY, tenant_id text NOT NULL, url text NOT NULL, event_types text[] NOT NULL, is_active boolean NOT NULL,
            description text, secret_ref text NOT NULL, created_at timestamptz NOT NULL, disabled_at timestamptz, disabled_reason text);
        CREATE TABLE warden_deliveries (id uuid PRIMARY KEY, endpoint_id uuid NOT NULL, tenant_id text NOT NULL, event_id text NOT NULL, event_type text NOT NULL,
            attempt integer NOT NULL, at timestamptz NOT NULL, status_code integer, duration_ms double precision NOT NULL, success boolean NOT NULL, error text, response_snippet text);
        """;

    [Fact]
    public async Task The_schema_script_is_repeatable_and_upgrades_the_old_tables_in_place()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var s2 = "up2_" + Guid.NewGuid().ToString("N")[..8];
        await ExecAsync($"CREATE SCHEMA {s2}");
        await ExecAsync(OldTables.Replace("warden_endpoints", $"{s2}.warden_endpoints").Replace("warden_deliveries", $"{s2}.warden_deliveries"));

        await ExecAsync(PostgresWardenStore.SchemaFor(s2));
        await ExecAsync(PostgresWardenStore.SchemaFor(s2)); // repeatable

        await using var check = pg.DataSource!.CreateCommand(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = @s AND ((table_name = 'warden_endpoints' AND column_name = 'ordered') OR (table_name = 'warden_deliveries' AND column_name IN ('outcome', 'failure_reason')))");
        check.Parameters.AddWithValue("s", s2);
        Assert.Equal(3L, await check.ExecuteScalarAsync());
    }

    [Fact]
    public async Task The_ordering_flag_and_outcome_rows_round_trip()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var schema = "rt_" + Guid.NewGuid().ToString("N")[..8];
        await ExecAsync($"CREATE SCHEMA {schema}");
        await ExecAsync(PostgresWardenStore.SchemaFor(schema));
        var store = new PostgresWardenStore(pg.DataSource!, schema);

        var now = DateTimeOffset.UtcNow;
        var unordered = new WebhookEndpoint(Guid.NewGuid(), "t", new Uri("https://a.example.com/in"), ["x.*"], true, null, "ref", now, Ordered: false);
        var ordered = unordered with { Id = Guid.NewGuid(), Ordered = true };
        await store.SaveEndpointAsync(unordered, default);
        await store.SaveEndpointAsync(ordered, default);
        Assert.False((await store.GetEndpointAsync(unordered.Id, default))!.Ordered);
        Assert.True((await store.GetEndpointAsync(ordered.Id, default))!.Ordered);

        await store.SaveEndpointAsync(unordered with { Ordered = true }, default); // the flag updates
        Assert.True((await store.GetEndpointAsync(unordered.Id, default))!.Ordered);

        await store.AddDeliveryAsync(new WebhookDelivery(Guid.NewGuid(), ordered.Id, "t", "evt_1", "x.y", 1, now, 503, TimeSpan.FromMilliseconds(5), false, "HTTP 503", null), default);
        await store.AddDeliveryAsync(new WebhookDelivery(Guid.NewGuid(), ordered.Id, "t", "evt_1", "x.y", 2, now.AddSeconds(1), null, TimeSpan.Zero, false, "gave up", null,
            DeliveryOutcome.DeadLettered, FailureReasons.RetriesExhausted), default);
        await store.AddDeliveryAsync(new WebhookDelivery(Guid.NewGuid(), ordered.Id, "t", "evt_2", "x.y", 1, now, 200, TimeSpan.FromMilliseconds(5), true, null, "ok", DeliveryOutcome.Delivered), default);

        var evt1 = await store.ListDeliveriesAsync("t", null, "evt_1", 0, 10, default);
        Assert.Equal(2, evt1.Count);
        var terminal = Assert.Single(evt1.Where(d => d.Outcome == DeliveryOutcome.DeadLettered));
        Assert.Equal(FailureReasons.RetriesExhausted, terminal.FailureReason);
        Assert.Equal(DeliveryOutcome.Attempt, Assert.Single(evt1.Where(d => d.Outcome == DeliveryOutcome.Attempt)).Outcome);
        Assert.Equal(DeliveryOutcome.Delivered, Assert.Single(await store.ListDeliveriesAsync("t", null, "evt_2", 0, 10, default)).Outcome);
    }
}
