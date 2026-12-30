using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Cipher;
using Keep;
using Mesh;
using Relay;
using Wire;

namespace Warden.Tests;

/// <summary>Test stand-in for Cipher's internal HMAC service (same algorithm).</summary>
public sealed class HmacServiceProxy : Cipher.Signing.IHmacService
{
    public Task<Cipher.Signing.HmacSignature> SignAsync(string keyId, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    public Task<bool> VerifyAsync(string keyId, int keyVersion, ReadOnlyMemory<byte> data, ReadOnlyMemory<byte> signature, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    public byte[] Sign(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> data) => System.Security.Cryptography.HMACSHA256.HashData(secret, data);
    public bool Verify(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(Sign(secret, data), signature);
}

public sealed class FakeTime(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
    public void Advance(TimeSpan by) => Now += by;
}

public sealed record Received(Uri Url, string Body, Dictionary<string, string> Headers);

/// <summary>A pretend customer server.</summary>
public sealed class Receiver : HttpMessageHandler
{
    public List<Received> Requests { get; } = [];
    public Func<Received, HttpResponseMessage> Respond { get; set; } = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("ok") };
    public Func<Received, Exception?>? Throw { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
    {
        var body = await r.Content!.ReadAsStringAsync(ct);
        var headers = r.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => string.Join(",", h.Value));
        var rec = new Received(r.RequestUri!, body, headers);
        lock (Requests) Requests.Add(rec);
        if (Throw?.Invoke(rec) is { } ex) throw ex;
        return Respond(rec);
    }
}

public sealed class Env : IAsyncDisposable
{
    public FakeTime Time { get; } = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
    public Receiver Receiver { get; } = new();
    public ServiceProvider Sp { get; }
    public IWebhookEndpoints Endpoints => Sp.GetRequiredService<IWebhookEndpoints>();
    public IWebhookPublisher Publisher => Sp.GetRequiredService<IWebhookPublisher>();
    public IDeliveryLog Log => Sp.GetRequiredService<IDeliveryLog>();
    public IRelayProcessor Processor => Sp.GetRequiredService<IRelayProcessor>();
    public IRelayAdmin RelayAdmin => Sp.GetRequiredService<IRelayAdmin>();
    public InMemoryRelayStore RelayStore => (InMemoryRelayStore)Sp.GetRequiredService<IRelayStore>();
    public ISecretVault Vault => Sp.GetRequiredService<ISecretVault>();
    public ISecretAdmin KeepAdmin => Sp.GetRequiredService<ISecretAdmin>();

    public Env(Action<WardenOptions>? configure = null, Action<RelayOptions>? relay = null, Action<IServiceCollection>? more = null)
    {
        var s = new ServiceCollection();
        s.AddLogging(b => b.SetMinimumLevel(LogLevel.None));
        s.AddSingleton<TimeProvider>(Time);
        s.AddCipher(); s.AddMesh(); s.AddKeep();
        s.AddWire(o => o.Default = new ResiliencePolicy { MaxRetries = 0, CircuitFailureThreshold = 0 }, h => h.ConfigurePrimaryHttpMessageHandler(() => Receiver));
        s.AddRelay(o => { o.WorkerId = "w"; o.MaxConcurrency = 1; o.BaseDelay = TimeSpan.FromSeconds(10); o.MaxDelay = TimeSpan.FromMinutes(30); o.MaxAttempts = 4; o.CircuitFailureThreshold = 0; relay?.Invoke(o); });
        // No real DNS in tests: hostnames resolve to a public address unless the test says otherwise.
        s.AddSingleton(sp => new SsrfGuard(sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<WardenOptions>>().Value,
            (host, _) => Task.FromResult(host.StartsWith("internal") ? new[] { IPAddress.Parse("10.1.2.3") } : new[] { IPAddress.Parse("93.184.216.34") })));
        s.AddWarden(configure);
        more?.Invoke(s);
        Sp = s.BuildServiceProvider();
    }

    public static readonly Uri Hook = new("https://hooks.example.com/in");

    public async Task<int> Deliver(int passes = 1) { var n = 0; for (var i = 0; i < passes; i++) n += await Processor.ProcessOnceAsync(); return n; }
    public Task<EndpointWithSecret> Create(string tenant = "acme", Uri? url = null, params string[] types) => Endpoints.CreateAsync(tenant, url ?? Hook, types);

    public ValueTask DisposeAsync() => Sp.DisposeAsync();
}

public class EndpointTests
{
    [Fact]
    public async Task Creating_an_endpoint_stores_the_secret_in_keep_and_returns_it_once()
    {
        await using var env = new Env();
        var created = await env.Create("acme", Env.Hook, "order.*", "user.created");

        Assert.StartsWith("whsec_", created.SigningSecret);
        Assert.Equal(["order.*", "user.created"], created.Endpoint.EventTypes);
        Assert.DoesNotContain(created.SigningSecret, created.Endpoint.ToString());

        var stored = await env.Vault.GetAsync("warden", created.Endpoint.SecretRef);            // Warden's own Keep principal can read it…
        Assert.Equal(created.SigningSecret, stored.AsString());
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => env.Vault.GetAsync("someone-else", created.Endpoint.SecretRef)); // …nobody else can
        Assert.Equal(32, WebhookSignature.KeyBytes(created.SigningSecret).Length);
    }

    [Theory]
    [InlineData("http://hooks.example.com/in")]            // not https
    [InlineData("https://user:pw@hooks.example.com/in")]   // credentials in URL
    [InlineData("https://localhost/in")]
    [InlineData("https://127.0.0.1/in")]
    [InlineData("https://10.0.0.5/in")]
    [InlineData("https://192.168.1.10/in")]
    [InlineData("https://172.16.0.1/in")]
    [InlineData("https://169.254.169.254/latest/meta-data")]
    [InlineData("https://[::1]/in")]
    [InlineData("https://[fd00::1]/in")]
    [InlineData("https://[::ffff:10.0.0.1]/in")]
    [InlineData("https://metadata.google.internal/")]
    [InlineData("https://service.internal/")]
    public async Task Unsafe_urls_are_rejected_at_registration(string url)
    {
        await using var env = new Env();
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => env.Endpoints.CreateAsync("acme", new Uri(url)));
    }

    [Fact]
    public async Task Development_switches_allow_http_and_private_targets()
    {
        await using var env = new Env(o => { o.AllowInsecureHttp = true; o.AllowPrivateNetworks = true; });
        await env.Endpoints.CreateAsync("acme", new Uri("http://localhost:8080/hook"));
    }

    [Fact]
    public async Task Event_type_patterns_are_validated_and_normalized()
    {
        await using var env = new Env();
        var e = await env.Endpoints.CreateAsync("acme", Env.Hook, [" Order.Paid ", "order.paid", "user.*"]);
        Assert.Equal(["order.paid", "user.*"], e.Endpoint.EventTypes);
        await Assert.ThrowsAsync<ArgumentException>(() => env.Endpoints.CreateAsync("acme", Env.Hook, ["bad type!"]));
    }

    [Fact]
    public async Task Endpoints_are_tenant_scoped_and_management_calls_cannot_cross_tenants()
    {
        await using var env = new Env();
        var a = await env.Create("acme");
        await env.Create("globex");

        Assert.Single(await env.Endpoints.ListAsync("acme"));
        Assert.Null(await env.Endpoints.GetAsync("globex", a.Endpoint.Id));
        await Assert.ThrowsAsync<EndpointNotFoundException>(() => env.Endpoints.DeleteAsync("globex", a.Endpoint.Id));
        await Assert.ThrowsAsync<EndpointNotFoundException>(() => env.Endpoints.RotateSecretAsync("globex", a.Endpoint.Id));
        await Assert.ThrowsAsync<EndpointNotFoundException>(() => env.Publisher.SendTestAsync("globex", a.Endpoint.Id));
    }

    [Fact]
    public async Task Update_disable_and_delete_manage_the_endpoint_and_its_secret()
    {
        await using var env = new Env();
        var e = (await env.Create("acme")).Endpoint;
        var updated = await env.Endpoints.UpdateAsync("acme", e.Id, new Uri("https://other.example.com/x"), ["a.b"], "prod");
        Assert.Equal(("https://other.example.com/x", "prod"), (updated.Url.ToString(), updated.Description));
        Assert.Equal(["a.b"], updated.EventTypes);

        await env.Endpoints.SetActiveAsync("acme", e.Id, false);
        Assert.False((await env.Endpoints.GetAsync("acme", e.Id))!.IsActive);
        await env.Endpoints.SetActiveAsync("acme", e.Id, true);
        Assert.True((await env.Endpoints.GetAsync("acme", e.Id))!.IsActive);

        await env.Endpoints.DeleteAsync("acme", e.Id);
        Assert.Null(await env.Endpoints.GetAsync("acme", e.Id));
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => env.Vault.GetAsync("warden", e.SecretRef)); // secret revoked in Keep (grants removed)
    }
}

public class SignatureTests
{
    [Fact]
    public void Verify_accepts_valid_signatures_and_rejects_tampering_skew_and_wrong_secrets()
    {
        var hmac = new HmacServiceProxy();
        var secret = WebhookSignature.NewSecret();
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        var body = "{\"a\":1}"u8.ToArray();
        var header = WebhookSignature.Header(hmac, [secret], "msg_1", ts, body);

        Assert.True(WebhookSignature.Verify(secret, "msg_1", ts.ToString(), body, header, now, TimeSpan.FromMinutes(5)));
        Assert.False(WebhookSignature.Verify(secret, "msg_1", ts.ToString(), "{\"a\":2}"u8, header, now, TimeSpan.FromMinutes(5)));   // body tampered
        Assert.False(WebhookSignature.Verify(secret, "msg_2", ts.ToString(), body, header, now, TimeSpan.FromMinutes(5)));             // id tampered
        Assert.False(WebhookSignature.Verify(WebhookSignature.NewSecret(), "msg_1", ts.ToString(), body, header, now, TimeSpan.FromMinutes(5)));
        Assert.False(WebhookSignature.Verify(secret, "msg_1", ts.ToString(), body, header, now.AddHours(1), TimeSpan.FromMinutes(5)));   // replay outside the window
        Assert.False(WebhookSignature.Verify(secret, "msg_1", "notanumber", body, header, now, TimeSpan.FromMinutes(5)));
        Assert.False(WebhookSignature.Verify(secret, "msg_1", ts.ToString(), body, "v2,abc garbage", now, TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public void Multiple_signatures_verify_against_either_secret()
    {
        var hmac = new HmacServiceProxy();
        var (a, b) = (WebhookSignature.NewSecret(), WebhookSignature.NewSecret());
        var now = DateTimeOffset.UtcNow; var ts = now.ToUnixTimeSeconds();
        var header = WebhookSignature.Header(hmac, [a, b], "m", ts, "x"u8);
        Assert.Equal(2, header.Split(' ').Length);
        Assert.True(WebhookSignature.Verify(a, "m", ts.ToString(), "x"u8, header, now, TimeSpan.FromMinutes(1)));
        Assert.True(WebhookSignature.Verify(b, "m", ts.ToString(), "x"u8, header, now, TimeSpan.FromMinutes(1)));
    }

    [Fact]
    public void Matches_the_standard_webhooks_reference_vector()
    {
        // From the Standard Webhooks spec examples: secret "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw" (base64 key), id msg_p5jXN8AQM9LWM0D4loKWxJek,
        // timestamp 1614265330, payload {"test": 2432232314}  →  v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=
        var key = WebhookSignature.KeyBytes("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
        var sig = Convert.ToBase64String(System.Security.Cryptography.HMACSHA256.HashData(key, WebhookSignature.SignedContent("msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, "{\"test\": 2432232314}"u8)));
        Assert.Equal("g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", sig);
    }
}

public class DeliveryTests
{
    [Fact]
    public async Task Publish_delivers_a_signed_envelope_that_the_receiver_can_verify()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        var result = await env.Publisher.PublishAsync("acme", "order.paid", new JsonObject { ["orderId"] = "o1", ["total"] = 42 });
        Assert.Equal([ep.Endpoint.Id], result.EndpointIds);

        Assert.Equal(1, await env.Deliver());

        var r = Assert.Single(env.Receiver.Requests);
        Assert.Equal(Env.Hook, r.Url);
        Assert.Equal("application/json", r.Headers.GetValueOrDefault("content-type") ?? "application/json");
        var json = JsonNode.Parse(r.Body)!;
        Assert.Equal((result.EventId, "order.paid", "acme", "o1"), (json["id"]!.GetValue<string>(), json["type"]!.GetValue<string>(), json["tenantId"]!.GetValue<string>(), json["data"]!["orderId"]!.GetValue<string>()));
        Assert.True(WebhookSignature.Verify(ep.SigningSecret, r.Headers["webhook-id"], r.Headers["webhook-timestamp"], Encoding.UTF8.GetBytes(r.Body), r.Headers["webhook-signature"], env.Time.Now, TimeSpan.FromMinutes(5)));
        Assert.Equal("Warden/0.1", r.Headers["user-agent"]);
        Assert.Empty(env.RelayStore.Snapshot()); // delivered ⇒ gone from Relay
    }

    [Fact]
    public async Task Delivery_log_records_the_attempt_and_response_snippet()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        var res = await env.Publisher.PublishAsync("acme", "a.b", null);
        env.Receiver.Respond = _ => new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("queued\u0007!") };
        await env.Deliver();

        var d = Assert.Single(await env.Log.ListAsync("acme", ep.Endpoint.Id));
        Assert.Equal((true, 202, res.EventId, "a.b", 1), (d.Success, d.StatusCode, d.EventId, d.EventType, d.Attempt));
        Assert.Equal("queued!", d.ResponseSnippet); // control chars stripped
        Assert.Empty(await env.Log.ListAsync("globex"));
    }

    [Fact]
    public async Task Only_matching_active_endpoints_of_the_tenant_receive_the_event()
    {
        await using var env = new Env();
        var orders = await env.Create("acme", new Uri("https://a.example.com/x"), "order.*");
        var all = await env.Create("acme", new Uri("https://b.example.com/x"));           // no filter ⇒ everything
        var users = await env.Create("acme", new Uri("https://c.example.com/x"), "user.created");
        var off = await env.Create("acme", new Uri("https://d.example.com/x"), "*");
        await env.Endpoints.SetActiveAsync("acme", off.Endpoint.Id, false);
        await env.Create("globex", new Uri("https://e.example.com/x"), "*");

        var r = await env.Publisher.PublishAsync("acme", "order.paid", null);

        Assert.Equal(new[] { orders.Endpoint.Id, all.Endpoint.Id }.Order(), r.EndpointIds.Order());
        await env.Deliver();
        Assert.Equal(["a.example.com", "b.example.com"], env.Receiver.Requests.Select(x => x.Url.Host).Order());
        Assert.Empty((await env.Publisher.PublishAsync("acme", "billing.failed", null, "e1")).EndpointIds.Except([all.Endpoint.Id]));
    }

    [Fact]
    public async Task Publishing_the_same_event_id_twice_delivers_once()
    {
        await using var env = new Env();
        await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null, "evt_fixed");
        await env.Publisher.PublishAsync("acme", "x.y", null, "evt_fixed");
        await env.Deliver(3);
        Assert.Single(env.Receiver.Requests);
    }

    [Fact]
    public async Task Server_errors_retry_via_relay_with_the_same_webhook_id_then_succeed()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null);
        var calls = 0;
        env.Receiver.Respond = _ => new HttpResponseMessage(++calls < 3 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);

        await env.Deliver();                                  // attempt 1: 503
        Assert.Equal(0, await env.Deliver());                 // not due yet — Relay backs off
        env.Time.Advance(TimeSpan.FromMinutes(1)); await env.Deliver();   // attempt 2: 503
        env.Time.Advance(TimeSpan.FromMinutes(1)); await env.Deliver();   // attempt 3: 200

        Assert.Equal(3, env.Receiver.Requests.Count);
        Assert.Single(env.Receiver.Requests.Select(x => x.Headers["webhook-id"]).Distinct()); // receivers can de-duplicate retries
        var log = await env.Log.ListAsync("acme", ep.Endpoint.Id);
        Assert.Equal([false, false, true], log.OrderBy(d => d.Attempt).Select(d => d.Success));
        Assert.Equal([503, 503, 200], log.OrderBy(d => d.Attempt).Select(d => d.StatusCode!.Value));
        Assert.Empty(env.RelayStore.Snapshot());
    }

    [Fact]
    public async Task Network_failures_retry_and_exhausted_deliveries_land_in_the_dead_letter_queue()
    {
        await using var env = new Env();
        await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null);
        env.Receiver.Throw = _ => new HttpRequestException("connection refused");

        for (var i = 0; i < 4; i++) { await env.Deliver(); env.Time.Advance(TimeSpan.FromMinutes(31)); }

        var dead = Assert.Single(await env.RelayAdmin.ListDeadLettersAsync());
        Assert.Equal(4, dead.Attempts);
        Assert.StartsWith("warden:", dead.Destination);
        Assert.Equal(4, (await env.Log.ListAsync("acme")).Count(d => d.Outcome == DeliveryOutcome.Attempt && !d.Success && d.Error!.Contains("connection refused")));
        // Replay: requeue the dead letter once the receiver is healthy again.
        env.Receiver.Throw = null;
        Assert.True(await env.RelayAdmin.RequeueAsync(dead.Id));
        await env.Deliver();
        Assert.Equal(1, env.Receiver.Requests.Count - 4);
    }

    [Fact]
    public async Task Client_errors_dead_letter_immediately_and_410_disables_the_endpoint()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null);
        env.Receiver.Respond = _ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("invalid signature") };
        await env.Deliver();
        Assert.Single(await env.RelayAdmin.ListDeadLettersAsync());
        Assert.Equal(1, env.Receiver.Requests.Count);
        Assert.Equal("invalid signature", (await env.Log.ListAsync("acme")).Single(d => d.Outcome == DeliveryOutcome.Attempt).ResponseSnippet);

        await env.Publisher.PublishAsync("acme", "x.z", null);
        env.Receiver.Respond = _ => new HttpResponseMessage(HttpStatusCode.Gone);
        await env.Deliver();
        var after = (await env.Endpoints.GetAsync("acme", ep.Endpoint.Id))!;
        Assert.False(after.IsActive);
        Assert.Contains("410", after.DisabledReason);
        Assert.Empty((await env.Publisher.PublishAsync("acme", "x.q", null)).EndpointIds); // no longer receives events
    }

    [Fact]
    public async Task Rate_limiting_honours_retry_after()
    {
        await using var env = new Env();
        await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null);
        env.Receiver.Respond = _ => { var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests); r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMinutes(7)); return r; };
        await env.Deliver();
        Assert.Equal(env.Time.Now.AddMinutes(7), env.RelayStore.Snapshot().Single().AvailableAt);
    }

    [Fact]
    public async Task Messages_for_disabled_or_deleted_endpoints_are_dropped_not_sent()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "x.y", null);
        await env.Endpoints.SetActiveAsync("acme", ep.Endpoint.Id, false);      // disabled after publish, before delivery
        await env.Deliver();
        Assert.Empty(env.Receiver.Requests);
        Assert.Single(await env.RelayAdmin.ListDeadLettersAsync());
    }

    [Fact]
    public async Task Delivery_time_dns_check_blocks_hosts_that_resolve_to_private_addresses()
    {
        await using var env = new Env();
        var ep = await env.Create("acme", new Uri("https://internal-looking.example.com/x")); // passes the shape check…
        await env.Publisher.PublishAsync("acme", "x.y", null);
        await env.Deliver();                                                                    // …but its DNS answer is 10.1.2.3
        Assert.Empty(env.Receiver.Requests);
        Assert.Contains("non-public", (await env.Log.ListAsync("acme", ep.Endpoint.Id)).Single(d => d.Outcome == DeliveryOutcome.Attempt).Error);
        Assert.Single(await env.RelayAdmin.ListDeadLettersAsync());
    }

    [Fact]
    public async Task Secret_rotation_signs_with_both_the_new_and_previous_secret()
    {
        await using var env = new Env();
        var ep = await env.Create("acme");
        var rotated = await env.Endpoints.RotateSecretAsync("acme", ep.Endpoint.Id);
        await env.Publisher.PublishAsync("acme", "x.y", null);
        await env.Deliver();

        var r = env.Receiver.Requests.Single();
        var body = Encoding.UTF8.GetBytes(r.Body);
        Assert.Equal(2, r.Headers["webhook-signature"].Split(' ').Length);
        foreach (var secret in new[] { rotated.SigningSecret, ep.SigningSecret })   // receivers still on the old secret keep working
            Assert.True(WebhookSignature.Verify(secret, r.Headers["webhook-id"], r.Headers["webhook-timestamp"], body, r.Headers["webhook-signature"], env.Time.Now, TimeSpan.FromMinutes(5)));

        await using var env2 = new Env(o => o.SignWithPreviousSecretVersion = false);
        var ep2 = await env2.Create("acme");
        await env2.Endpoints.RotateSecretAsync("acme", ep2.Endpoint.Id);
        await env2.Publisher.PublishAsync("acme", "x.y", null);
        await env2.Deliver();
        Assert.Single(env2.Receiver.Requests.Single().Headers["webhook-signature"].Split(' '));
    }

    [Fact]
    public async Task Deliveries_to_one_endpoint_are_ordered_and_a_failing_endpoint_does_not_block_others()
    {
        await using var env = new Env(relay: o => { o.CircuitFailureThreshold = 1; o.MaxAttempts = 50; });
        await env.Create("acme", new Uri("https://good.example.com/x"));
        await env.Create("acme", new Uri("https://bad.example.com/x"));
        env.Receiver.Respond = r => new HttpResponseMessage(r.Url.Host == "bad.example.com" ? HttpStatusCode.InternalServerError : HttpStatusCode.OK);
        foreach (var i in Enumerable.Range(1, 3)) await env.Publisher.PublishAsync("acme", "seq.event", new JsonObject { ["n"] = i });

        await env.Deliver(6);

        var good = env.Receiver.Requests.Where(r => r.Url.Host == "good.example.com").Select(r => JsonNode.Parse(r.Body)!["data"]!["n"]!.GetValue<int>()).ToList();
        Assert.Equal([1, 2, 3], good);                                            // in order, unaffected by the bad endpoint
        Assert.Equal(1, env.Receiver.Requests.Count(r => r.Url.Host == "bad.example.com")); // head-of-line + its own open circuit: no hammering
    }

    [Fact]
    public async Task Test_events_can_be_sent_and_oversized_payloads_are_refused()
    {
        await using var env = new Env(o => o.MaxPayloadBytes = 1000);
        var ep = await env.Create("acme", Env.Hook, "only.this");
        await env.Publisher.SendTestAsync("acme", ep.Endpoint.Id);            // bypasses the subscription filter
        await env.Deliver();
        Assert.Equal("warden.test", JsonNode.Parse(env.Receiver.Requests.Single().Body)!["type"]!.GetValue<string>());

        await Assert.ThrowsAsync<WardenException>(() => env.Publisher.PublishAsync("acme", "only.this", new JsonObject { ["blob"] = new string('x', 2000) }));
    }

    [Fact]
    public async Task Delivery_log_retention_purges_old_entries()
    {
        await using var env = new Env();
        await env.Create("acme");
        await env.Publisher.PublishAsync("acme", "a.b", null);
        await env.Deliver();
        env.Time.Advance(TimeSpan.FromDays(40));
        await env.Publisher.PublishAsync("acme", "a.c", null);
        await env.Deliver();

        Assert.Equal(1, await env.Log.PurgeAsync(TimeSpan.FromDays(30)));
        Assert.Equal(["a.c"], (await env.Log.ListAsync("acme")).Select(d => d.EventType));
    }
}

public class SsrfGuardTests
{
    private static readonly WardenOptions Strict = new();

    [Fact]
    public async Task Connect_time_check_refuses_private_resolutions_before_any_connection_is_made()
    {
        var connected = false;
        var guard = new SsrfGuard(Strict);
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(async () => await ServiceCollectionExtensions.ConnectVettedAsync(guard, Strict, new DnsEndPoint("rebind.example.com", 443), default,
            connect: (ip, port, ct) => { connected = true; return Task.FromResult<Stream>(new MemoryStream()); },
            resolve: (h, ct) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Parse("169.254.169.254") })));
        Assert.False(connected);

        var ok = await ServiceCollectionExtensions.ConnectVettedAsync(guard, Strict, new DnsEndPoint("fine.example.com", 443), default,
            connect: (ip, port, ct) => Task.FromResult<Stream>(new MemoryStream()), resolve: (h, ct) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        Assert.NotNull(ok);
    }

    [Theory]
    [InlineData("8.8.8.8", false)] [InlineData("93.184.216.34", false)] [InlineData("2606:4700:4700::1111", false)]
    [InlineData("127.0.0.1", true)] [InlineData("0.0.0.0", true)] [InlineData("10.255.0.1", true)] [InlineData("172.31.255.255", true)] [InlineData("172.32.0.1", false)]
    [InlineData("192.168.0.1", true)] [InlineData("169.254.169.254", true)] [InlineData("100.64.0.1", true)] [InlineData("224.0.0.1", true)] [InlineData("::1", true)]
    [InlineData("fe80::1", true)] [InlineData("fc00::1", true)] [InlineData("::ffff:192.168.1.1", true)]
    [InlineData("192.0.2.1", true)] [InlineData("198.51.100.7", true)] [InlineData("203.0.113.9", true)] [InlineData("198.18.0.1", true)] [InlineData("198.20.0.1", false)] [InlineData("192.88.99.1", true)]
    [InlineData("64:ff9b::a00:1", true)] [InlineData("64:ff9b::808:808", false)] [InlineData("64:ff9b:1::1", true)]
    [InlineData("2002:a00:1::", true)] [InlineData("2002:808:808::", false)] [InlineData("2001::1", true)] [InlineData("2001:db8::1", true)] [InlineData("100::1", true)] [InlineData("::10.0.0.1", true)]
    public void Address_classification(string ip, bool blocked) => Assert.Equal(blocked, SsrfGuard.IsBlocked(IPAddress.Parse(ip)));
}
