using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Relay;

namespace Warden.Tests;

/// <summary>Targeted publish, per-endpoint ordering and the terminal outcome row.</summary>
internal static class Vet
{
    public static Task Connect(SsrfGuard guard, WardenOptions options, DnsEndPoint endpoint, CancellationToken ct,
        Func<IPAddress, int, CancellationToken, Task<Stream>>? connect = null, Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
        => ServiceCollectionExtensions.ConnectVettedAsync(guard, options, endpoint, ct, connect, resolve).AsTask();
}

public class TargetedPublishTests
{
    [Fact]
    public async Task Publishing_to_one_endpoint_reaches_only_that_endpoint_whatever_its_subscriptions()
    {
        await using var env = new Env();
        var a = await env.Create("acme", new Uri("https://a.example.com/in"), "order.*");
        var b = await env.Create("acme", new Uri("https://b.example.com/in"), "order.*");

        var result = await env.Publisher.PublishToEndpointAsync("acme", b.Endpoint.Id, "invoice.paid", new JsonObject { ["n"] = 1 }, "evt_1");
        Assert.Equal([b.Endpoint.Id], result.EndpointIds);
        await env.Deliver();

        var request = Assert.Single(env.Receiver.Requests);
        Assert.Equal("b.example.com", request.Url.Host);
        Assert.Contains("\"type\":\"invoice.paid\"", request.Body);
        Assert.Contains("\"id\":\"evt_1\"", request.Body);
        Assert.NotEqual(a.Endpoint.Id, b.Endpoint.Id);
    }

    [Fact]
    public async Task The_same_event_id_to_the_same_endpoint_is_a_no_op_and_to_another_endpoint_is_not()
    {
        await using var env = new Env();
        var a = await env.Create("acme", new Uri("https://a.example.com/in"));
        var b = await env.Create("acme", new Uri("https://b.example.com/in"));

        await env.Publisher.PublishToEndpointAsync("acme", a.Endpoint.Id, "x.y", null, "evt_1");
        await env.Publisher.PublishToEndpointAsync("acme", a.Endpoint.Id, "x.y", null, "evt_1");
        await env.Publisher.PublishToEndpointAsync("acme", b.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver(2);

        Assert.Equal(2, env.Receiver.Requests.Count);
        Assert.Equal(["a.example.com", "b.example.com"], env.Receiver.Requests.Select(r => r.Url.Host).Order());
    }

    [Fact]
    public async Task A_replay_id_is_a_new_delivery()
    {
        await using var env = new Env();
        var a = await env.Create("acme");
        await env.Publisher.PublishToEndpointAsync("acme", a.Endpoint.Id, "x.y", null, "evt_1");
        await env.Publisher.PublishToEndpointAsync("acme", a.Endpoint.Id, "x.y", null, "evt_1.r1");
        await env.Deliver(2);
        Assert.Equal(2, env.Receiver.Requests.Count);
    }

    [Fact]
    public async Task Unknown_other_tenant_and_disabled_endpoints_are_refused_instead_of_dropped()
    {
        await using var env = new Env();
        var a = await env.Create("acme");

        await Assert.ThrowsAsync<EndpointNotFoundException>(() => env.Publisher.PublishToEndpointAsync("acme", Guid.NewGuid(), "x.y", null, "evt_1"));
        await Assert.ThrowsAsync<EndpointNotFoundException>(() => env.Publisher.PublishToEndpointAsync("other", a.Endpoint.Id, "x.y", null, "evt_1"));
        await env.Endpoints.SetActiveAsync("acme", a.Endpoint.Id, false);
        await Assert.ThrowsAsync<EndpointDisabledException>(() => env.Publisher.PublishToEndpointAsync("acme", a.Endpoint.Id, "x.y", null, "evt_1"));
        Assert.Equal(0, await env.Deliver());
    }

    [Theory]
    [InlineData("", "x.y", "evt")]
    [InlineData("acme", "", "evt")]
    [InlineData("acme", "x.y", "")]
    public async Task Required_arguments_are_checked(string tenant, string type, string eventId)
    {
        await using var env = new Env();
        await Assert.ThrowsAsync<ArgumentException>(() => env.Publisher.PublishToEndpointAsync(tenant, Guid.NewGuid(), type, null, eventId));
    }
}

public class PerEndpointOrderingTests
{
    [Fact]
    public async Task Ordering_is_a_flag_on_each_endpoint_defaulting_to_the_option()
    {
        await using var env = new Env(o => o.OrderedDelivery = false);
        var defaulted = await env.Endpoints.CreateAsync("acme", new Uri("https://a.example.com/in"));
        var ordered = await env.Endpoints.CreateAsync("acme", new Uri("https://b.example.com/in"), ordered: true);

        Assert.False(defaulted.Endpoint.Ordered);
        Assert.True(ordered.Endpoint.Ordered);

        var updated = await env.Endpoints.UpdateAsync("acme", defaulted.Endpoint.Id, ordered: true);
        Assert.True(updated.Ordered);
        Assert.True((await env.Endpoints.UpdateAsync("acme", defaulted.Endpoint.Id, description: "d")).Ordered); // untouched when not given
    }

    [Fact]
    public async Task An_unordered_endpoint_delivers_past_a_failing_event_and_an_ordered_one_does_not()
    {
        await using var env = new Env(null, o => o.MaxAttempts = 50);
        var unordered = await env.Endpoints.CreateAsync("acme", new Uri("https://free.example.com/in"), ordered: false);
        var ordered = await env.Endpoints.CreateAsync("acme", new Uri("https://strict.example.com/in"), ordered: true);
        env.Receiver.Respond = r => new HttpResponseMessage(r.Body.Contains("\"id\":\"evt_1\"") ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);

        foreach (var id in new[] { "evt_1", "evt_2" })
        {
            await env.Publisher.PublishToEndpointAsync("acme", unordered.Endpoint.Id, "x.y", null, id);
            await env.Publisher.PublishToEndpointAsync("acme", ordered.Endpoint.Id, "x.y", null, id);
        }
        await env.Deliver();

        var delivered = env.Receiver.Requests.Where(r => r.Body.Contains("\"id\":\"evt_2\"")).Select(r => r.Url.Host).ToList();
        Assert.Contains("free.example.com", delivered);       // evt_2 got past the failing evt_1
        Assert.DoesNotContain("strict.example.com", delivered); // evt_2 waits behind it
    }
}

public class TerminalOutcomeTests
{
    private static async Task<List<WebhookDelivery>> Rows(Env env, Guid endpointId) => [.. await env.Log.ListAsync("acme", endpointId)];

    [Fact]
    public async Task A_success_is_a_delivered_row()
    {
        await using var env = new Env();
        var e = await env.Create("acme");
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver();

        var row = Assert.Single(await Rows(env, e.Endpoint.Id));
        Assert.Equal(DeliveryOutcome.Delivered, row.Outcome);
        Assert.True(row.Success);
        Assert.Null(row.FailureReason);
    }

    [Fact]
    public async Task A_permanent_response_dead_letters_with_the_rejected_reason()
    {
        await using var env = new Env();
        var e = await env.Create("acme");
        env.Receiver.Respond = _ => new HttpResponseMessage(HttpStatusCode.BadRequest);
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver();

        var terminal = Assert.Single((await Rows(env, e.Endpoint.Id)).Where(d => d.Outcome != DeliveryOutcome.Attempt));
        Assert.Equal(DeliveryOutcome.DeadLettered, terminal.Outcome);
        Assert.Equal(FailureReasons.Rejected, terminal.FailureReason);
        Assert.Equal("evt_1", terminal.EventId);
        Assert.DoesNotContain("rejected:", terminal.Error); // the category is a field, not text in the error
    }

    [Fact]
    public async Task A_receiver_that_answers_410_is_destination_unavailable()
    {
        await using var env = new Env();
        var e = await env.Create("acme");
        env.Receiver.Respond = _ => new HttpResponseMessage(HttpStatusCode.Gone);
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver();

        Assert.Equal(FailureReasons.DestinationUnavailable, Assert.Single((await Rows(env, e.Endpoint.Id)).Where(d => d.Outcome == DeliveryOutcome.DeadLettered)).FailureReason);
    }

    [Fact]
    public async Task An_endpoint_disabled_after_publishing_dead_letters_as_destination_unavailable()
    {
        await using var env = new Env();
        var e = await env.Create("acme");
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Endpoints.SetActiveAsync("acme", e.Endpoint.Id, false);
        await env.Deliver();

        Assert.Empty(env.Receiver.Requests);
        Assert.Equal(FailureReasons.DestinationUnavailable, Assert.Single((await Rows(env, e.Endpoint.Id)).Where(d => d.Outcome == DeliveryOutcome.DeadLettered)).FailureReason);
    }

    [Fact]
    public async Task A_delivery_the_ssrf_check_refuses_is_rejected()
    {
        await using var env = new Env();
        var e = await env.Create("acme", new Uri("https://internal-looking.example.com/x"));
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver();

        Assert.Equal(FailureReasons.Rejected, Assert.Single((await Rows(env, e.Endpoint.Id)).Where(d => d.Outcome == DeliveryOutcome.DeadLettered)).FailureReason);
    }

    [Fact]
    public async Task Running_out_of_attempts_is_retries_exhausted_and_a_retry_that_succeeds_has_no_terminal_failure()
    {
        await using var env = new Env();
        var e = await env.Create("acme");
        env.Receiver.Throw = _ => new HttpRequestException("connection refused");
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        for (var i = 0; i < 4; i++) { await env.Deliver(); env.Time.Advance(TimeSpan.FromMinutes(31)); }

        var rows = await Rows(env, e.Endpoint.Id);
        Assert.Equal(4, rows.Count(d => d.Outcome == DeliveryOutcome.Attempt));
        var terminal = Assert.Single(rows.Where(d => d.Outcome == DeliveryOutcome.DeadLettered));
        Assert.Equal(FailureReasons.RetriesExhausted, terminal.FailureReason);
        Assert.Equal(4, terminal.Attempt);

        // A second event fails once and then succeeds: attempts plus one delivered row, never a dead letter.
        env.Receiver.Throw = null;
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_2");
        await env.Deliver();
        var second = (await env.Log.ListAsync("acme", e.Endpoint.Id, "evt_2")).ToList();
        Assert.Single(second);
        Assert.Equal(DeliveryOutcome.Delivered, second[0].Outcome);
    }
}

public class AllowedNetworksTests
{
    private static SsrfGuard Guard(Action<WardenOptions> configure, params string[] resolvesTo)
    {
        var o = new WardenOptions();
        configure(o);
        return new SsrfGuard(o, (_, _) => Task.FromResult(resolvesTo.Select(IPAddress.Parse).ToArray()));
    }

    [Fact]
    public async Task A_listed_range_admits_only_that_range_and_everything_else_stays_refused()
    {
        var guard = Guard(o => o.AllowedNetworks = ["10.20.0.0/16"], "10.20.1.5");
        await guard.ValidateResolvedAsync(new Uri("https://billing.example.com/x"), default);   // resolves inside the range
        guard.ValidateShape(new Uri("https://10.20.3.4/x"));                                      // a literal in the range

        Assert.Throws<WebhookUrlRejectedException>(() => guard.ValidateShape(new Uri("https://10.21.0.1/x")));
        Assert.Throws<WebhookUrlRejectedException>(() => guard.ValidateShape(new Uri("https://192.168.1.1/x")));
        Assert.Throws<WebhookUrlRejectedException>(() => guard.ValidateShape(new Uri("https://localhost/x")));
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => Guard(o => o.AllowedNetworks = ["10.20.0.0/16"], "10.21.0.9").ValidateResolvedAsync(new Uri("https://x.example.com/"), default));
    }

    [Fact]
    public async Task A_name_that_resolves_to_both_an_allowed_and_a_disallowed_address_is_refused()
    {
        var guard = Guard(o => o.AllowedNetworks = ["10.20.0.0/16"], "10.20.1.5", "10.99.0.1");
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => guard.ValidateResolvedAsync(new Uri("https://x.example.com/"), default));
    }

    [Fact]
    public async Task The_list_replaces_allow_private_networks_instead_of_adding_to_it()
    {
        var guard = Guard(o => { o.AllowPrivateNetworks = true; o.AllowedNetworks = ["10.20.0.0/16"]; }, "172.16.0.9");
        Assert.Throws<WebhookUrlRejectedException>(() => guard.ValidateShape(new Uri("https://172.16.0.9/x")));
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => guard.ValidateResolvedAsync(new Uri("https://x.example.com/"), default));
    }

    [Fact]
    public async Task Without_a_list_allow_private_networks_still_allows_everything()
    {
        var guard = Guard(o => o.AllowPrivateNetworks = true, "172.16.0.9");
        guard.ValidateShape(new Uri("https://172.16.0.9/x"));
        await guard.ValidateResolvedAsync(new Uri("https://x.example.com/"), default);
    }

    [Fact]
    public async Task A_listed_host_and_a_listed_domain_are_exempt_whatever_they_resolve_to()
    {
        var guard = Guard(o => o.AllowedNetworks = ["billing.internal", "*.corp.example"], "10.1.1.1");
        guard.ValidateShape(new Uri("https://billing.internal/x"));              // the .internal suffix rule is waived for a listed name
        await guard.ValidateResolvedAsync(new Uri("https://billing.internal/x"), default);
        await guard.ValidateResolvedAsync(new Uri("https://api.corp.example/x"), default);

        Assert.Throws<WebhookUrlRejectedException>(() => guard.ValidateShape(new Uri("https://other.internal/x")));
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => guard.ValidateResolvedAsync(new Uri("https://evilcorp.example/x"), default)); // not under *.corp.example
    }

    [Theory]
    [InlineData("fd00:1::/48", "fd00:1::5", true)]
    [InlineData("fd00:1::/48", "fd00:2::5", false)]
    [InlineData("192.168.5.7", "192.168.5.7", true)]
    [InlineData("192.168.5.7", "192.168.5.8", false)]
    [InlineData("10.0.0.0/8", "::ffff:10.2.3.4", true)]
    [InlineData("10.0.0.0/9", "10.200.0.1", false)]
    public void Ranges_match_on_the_prefix(string entry, string address, bool inside)
        => Assert.Equal(inside, NetworkAllowList.Parse([entry]).ContainsAddress(IPAddress.Parse(address)));

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/x")]
    [InlineData("not a host")]
    [InlineData("a*b.example")]
    [InlineData("example.com/24")]
    public void Bad_entries_are_rejected_when_the_guard_is_built(string entry)
        => Assert.Throws<ArgumentException>(() => new SsrfGuard(new WardenOptions { AllowedNetworks = [entry] }));

    [Fact]
    public async Task The_connect_time_check_honours_the_list()
    {
        var o = new WardenOptions { AllowedNetworks = ["10.20.0.0/16"] };
        var guard = new SsrfGuard(o);
        var connected = new List<IPAddress>();
        Task<Stream> Connect(IPAddress ip, int port, CancellationToken ct) { connected.Add(ip); return Task.FromResult<Stream>(new MemoryStream()); }

        await ServiceCollectionExtensions.ConnectVettedAsync(guard, o, new DnsEndPoint("svc.example.com", 443), default, Connect, (_, _) => Task.FromResult(new[] { IPAddress.Parse("10.20.1.1") }));
        Assert.Single(connected);
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => Vet.Connect(guard, o, new DnsEndPoint("svc.example.com", 443), default, Connect, (_, _) => Task.FromResult(new[] { IPAddress.Parse("10.30.1.1") })));
    }
}

public class ProxyTests
{
    [Fact]
    public async Task Only_the_configured_proxy_is_exempt_at_connect_time()
    {
        var o = new WardenOptions { Proxy = new Uri("http://10.9.9.9:3128") };
        var guard = new SsrfGuard(o);
        var connected = new List<IPAddress>();
        Task<Stream> Connect(IPAddress ip, int port, CancellationToken ct) { connected.Add(ip); return Task.FromResult<Stream>(new MemoryStream()); }

        await ServiceCollectionExtensions.ConnectVettedAsync(guard, o, new DnsEndPoint("10.9.9.9", 3128), default, Connect);            // the proxy: allowed although private
        Assert.Single(connected);
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => Vet.Connect(guard, o, new DnsEndPoint("10.9.9.9", 3129), default, Connect));  // same host, other port
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => Vet.Connect(guard, o, new DnsEndPoint("10.9.9.8", 3128), default, Connect));  // another private host
    }

    [Fact]
    public async Task Without_a_proxy_a_private_address_is_still_refused_at_connect_time()
    {
        var o = new WardenOptions();
        await Assert.ThrowsAsync<WebhookUrlRejectedException>(() => Vet.Connect(new SsrfGuard(o), o, new DnsEndPoint("10.9.9.9", 3128), default,
            (_, _, _) => Task.FromResult<Stream>(new MemoryStream())));
    }

    [Fact]
    public void The_safe_handler_uses_the_configured_proxy_and_still_refuses_redirects()
    {
        var handler = ServiceCollectionExtensions.CreateSafeHandler(new WardenOptions { Proxy = new Uri("http://user:p%40ss@proxy.corp:3128") });
        Assert.False(handler.AllowAutoRedirect);
        Assert.True(handler.UseProxy);
        var proxy = Assert.IsType<WebProxy>(handler.Proxy);
        Assert.Equal(new Uri("http://proxy.corp:3128"), proxy.Address);
        var credentials = proxy.Credentials!.GetCredential(new Uri("http://proxy.corp:3128"), "Basic")!;
        Assert.Equal("user", credentials.UserName);
        Assert.Equal("p@ss", credentials.Password);
    }

    [Fact]
    public void Without_a_proxy_the_handler_keeps_its_defaults()
    {
        var handler = ServiceCollectionExtensions.CreateSafeHandler(new WardenOptions());
        Assert.False(handler.AllowAutoRedirect);
        Assert.Null(handler.Proxy is WebProxy ? handler.Proxy : null);
    }

    [Fact]
    public async Task The_destination_is_checked_before_delivery_even_when_a_proxy_is_configured()
    {
        await using var env = new Env(o => o.Proxy = new Uri("http://10.9.9.9:3128"));
        var e = await env.Create("acme", new Uri("https://internal-looking.example.com/x"));   // resolves to 10.1.2.3 in the test resolver
        await env.Publisher.PublishToEndpointAsync("acme", e.Endpoint.Id, "x.y", null, "evt_1");
        await env.Deliver();

        Assert.Empty(env.Receiver.Requests);
        Assert.Equal(FailureReasons.Rejected, Assert.Single((await env.Log.ListAsync("acme", e.Endpoint.Id)).Where(d => d.Outcome == DeliveryOutcome.DeadLettered)).FailureReason);
    }
}

public class PostgresSchemaTests
{
    [Fact]
    public void The_schema_adds_the_new_columns_idempotently()
    {
        var sql = PostgresWardenStore.SchemaFor();
        Assert.Contains("ADD COLUMN IF NOT EXISTS ordered", sql);
        Assert.Contains("ADD COLUMN IF NOT EXISTS outcome", sql);
        Assert.Contains("ADD COLUMN IF NOT EXISTS failure_reason", sql);
    }
}
