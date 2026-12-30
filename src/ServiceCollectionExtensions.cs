using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Npgsql;
using Relay;
using Wire;

namespace Warden;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers Warden. Requires Cipher, Keep, Relay (<c>AddRelay</c> + dispatcher) and Wire. Also configure Wire's HTTP handler with
    /// <see cref="CreateSafeHandler"/> so redirects are not followed and connections to private addresses are refused at connect time.
    /// </summary>
    public static IServiceCollection AddWarden(this IServiceCollection services, Action<WardenOptions>? configure = null)
    {
        var o = services.AddOptions<WardenOptions>();
        if (configure is not null) o.Configure(configure);
        // Wire must not retry webhook calls itself — Relay owns retrying — but its per-endpoint circuit breaker and timeout stay useful.
        services.AddOptions<WireOptions>().Configure<IOptions<WardenOptions>>((w, warden) =>
            w.Policies.TryAdd(warden.Value.WirePolicyName, new ResiliencePolicy { MaxRetries = 0, AttemptTimeout = warden.Value.RequestTimeout, CircuitFailureThreshold = 5, CircuitBreakDuration = TimeSpan.FromMinutes(1) }));
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IWardenStore, InMemoryWardenStore>();
        services.TryAddSingleton(sp => new SsrfGuard(sp.GetRequiredService<IOptions<WardenOptions>>().Value));
        services.TryAddSingleton<IWebhookEndpoints, WebhookEndpoints>();
        services.TryAddSingleton<IWebhookPublisher, WebhookPublisher>();
        services.TryAddSingleton<IDeliveryLog, DeliveryLog>();
        services.AddSingleton<IRelayDestination, WardenDestination>();
        return services;
    }

    /// <summary>
    /// Keeps endpoints and the delivery log in Postgres (<see cref="PostgresWardenStore"/>). Call before <see cref="AddWarden"/>, and apply
    /// <see cref="PostgresWardenStore.SchemaFor"/> in a migration.
    /// </summary>
    public static IServiceCollection AddWardenPostgres(this IServiceCollection services, Func<IServiceProvider, NpgsqlDataSource> dataSource, string schema = "public")
    {
        services.RemoveAll<IWardenStore>();
        services.AddSingleton<IWardenStore>(sp => new PostgresWardenStore(dataSource(sp), schema));
        return services;
    }

    /// <summary>
    /// An HTTP handler for webhook traffic: no automatic redirects, and every connection is made to an address vetted by <see cref="SsrfGuard"/>
    /// at connect time (so DNS rebinding cannot slip past the earlier check). Use with Wire: <c>AddWire(configureHttpClient: h =&gt; h.ConfigurePrimaryHttpMessageHandler(() =&gt; CreateSafeHandler(options)))</c>.
    /// </summary>
    public static SocketsHttpHandler CreateSafeHandler(WardenOptions options)
    {
        var guard = new SsrfGuard(options);
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, ConnectCallback = (ctx, ct) => ConnectVettedAsync(guard, options, ctx.DnsEndPoint, ct) };
        if (options.Proxy is { } proxy)
        {
            // Through a proxy the connect callback is asked for the proxy's address, not the destination's, so the proxy (and only the proxy) is exempt from vetting.
            // The destination itself is checked before every delivery (WardenDestination), but the proxy does its own lookup: see WardenOptions.Proxy.
            var webProxy = new WebProxy(proxy) { BypassProxyOnLocal = false };
            if (!string.IsNullOrEmpty(proxy.UserInfo))
            {
                var parts = proxy.UserInfo.Split(':', 2);
                webProxy.Credentials = new NetworkCredential(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
            }
            handler.Proxy = webProxy;
            handler.UseProxy = true;
        }
        return handler;
    }

    internal static async ValueTask<Stream> ConnectVettedAsync(SsrfGuard guard, WardenOptions options, DnsEndPoint endpoint, CancellationToken ct,
        Func<IPAddress, int, CancellationToken, Task<Stream>>? connect = null, Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
    {
        var addresses = IPAddress.TryParse(endpoint.Host, out var literal) ? [literal] : await (resolve ?? ((h, c) => Dns.GetHostAddressesAsync(h, c)))(endpoint.Host, ct);
        var isProxy = options.Proxy is { } proxy && string.Equals(proxy.Host, endpoint.Host, StringComparison.OrdinalIgnoreCase) && proxy.Port == endpoint.Port;
        if (!isProxy && guard.FirstRefused(endpoint.Host, addresses) is { } bad)
            throw new WebhookUrlRejectedException($"'{endpoint.Host}' resolves to non-public address {bad}.");

        Exception? last = null;
        foreach (var ip in addresses)
        {
            try
            {
                if (connect is not null) return await connect(ip, endpoint.Port, ct);
                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try { await socket.ConnectAsync(new IPEndPoint(ip, endpoint.Port), ct); return new NetworkStream(socket, ownsSocket: true); }
                catch { socket.Dispose(); throw; }
            }
            catch (Exception ex) when (ex is SocketException or IOException) { last = ex; }
        }
        throw last ?? new HttpRequestException($"Could not connect to {endpoint.Host}.");
    }
}
