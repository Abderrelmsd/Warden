# Warden

Signed webhook delivery for your product. Your customers register HTTPS endpoints, you publish events, and Warden signs each event and delivers it reliably, with a full delivery log.

Warden is a composition of other packages in this set: Relay for reliable delivery, Keep for signing secrets, Cipher for the HMAC, and Wire for HTTP. It owns only webhook semantics: endpoints, event matching, the signing scheme, how outcomes are classified, and the delivery log.

## Install

```bash
dotnet add package Abderrelmsd.Warden
```

## Quick start

```csharp
services.AddCipher(); services.AddMesh(); services.AddKeep();
services.AddWire(configureHttpClient: h => h.ConfigurePrimaryHttpMessageHandler(
    () => ServiceCollectionExtensions.CreateSafeHandler(new WardenOptions())));
services.AddRelay(); services.AddRelayDispatcher();
services.AddWarden();

var ep = await endpoints.CreateAsync(tenantId, new Uri("https://customer.example/hooks"), ["order.*"]);   // ep.SigningSecret is shown once
await publisher.PublishAsync(tenantId, "order.paid", new JsonObject { ["orderId"] = id });
var log = await deliveryLog.ListAsync(tenantId, ep.Endpoint.Id);        // every attempt: status, latency, response snippet
```

## Signatures

Warden follows the [Standard Webhooks](https://www.standardwebhooks.com/) scheme, so customers can verify with existing libraries. Each delivery carries `webhook-id`, `webhook-timestamp` and `webhook-signature: v1,<base64 HMAC-SHA256>`, computed over `id.timestamp.body`, with secrets in the `whsec_...` format. The implementation is checked against the published reference vector. If you want to verify inside your own code, use `WebhookSignature.Verify`.

The body is an envelope `{id, type, createdAt, tenantId, data}`. One body per event is signed and shared by all endpoints, and `webhook-id` stays the same across retries so receivers can de-duplicate. Publishing the same event id twice does nothing.

## Secrets and rotation

The signing secret is returned once, at creation or rotation. It lives in Keep, and Warden reads it as its own Keep principal (`warden`), which is granted only that secret; deleting an endpoint revokes it. `RotateSecretAsync` makes deliveries carry signatures for both the new and the previous secret until the next rotation (`SignWithPreviousSecretVersion`), so receivers can switch over without losing events.

## Reliability

Each endpoint is its own Relay destination (`warden:{endpointId}`), so ordering, backoff, circuit breaking and dead-lettering are per subscriber and one broken customer never blocks the others. Relay does the retrying: Wire is configured with a `warden` policy of `MaxRetries = 0`, and an open Wire circuit becomes a Relay retry-after.

| Response | What Warden does |
|---|---|
| 2xx | Delivered |
| 5xx, 408, network error, timeout | Retry |
| 429 | Retry after the `Retry-After` time |
| 410 | Disable the endpoint and dead-letter |
| Other 4xx, or a 3xx | Dead-letter. Redirects are not followed |

To replay a failed delivery, requeue its dead letter in Relay.

## Delivery log

One row per attempt with the status, duration and a sanitized snippet of the response. Relay only keeps history for dead letters, so this log is Warden's own. Use `PurgeAsync` for retention.

## Protection against SSRF

A subscriber-supplied URL is a request to an arbitrary server, so Warden checks it three times: the URL shape at registration (https only, no credentials, no loopback, private, link-local or metadata addresses), the DNS result at delivery time, and again at connect time using `CreateSafeHandler`, which also disables redirects and closes the DNS-rebinding window. For local development you can relax this with `AllowInsecureHttp` and `AllowPrivateNetworks`.

## Postgres storage

`AddWardenPostgres(sp => dataSource, schema)` keeps endpoints and the delivery log in Postgres; apply `PostgresWardenStore.SchemaFor(schema)` in a migration. Every query names its tenant, so the store also works on a connection that row-level security does not filter (the dispatcher delivers across tenants). A host that protects the tables with RLS gives the store such a connection.

## Tenancy and storage

Every id-based management call takes the tenant id and treats another tenant's endpoint as not found. Storage is behind `IWardenStore`; the in-memory default is meant to be replaced by a Bedrock-backed store in products, because Warden has no Bedrock dependency.

## Configuration

Section `Warden`.

| Option | Default | Meaning |
|---|---|---|
| `KeepPrincipal` | `warden` | Principal used to read secrets from Keep |
| `WirePolicyName` | `warden` | Wire policy used for deliveries |
| `RequestTimeout` | `10 s` | Timeout of one delivery attempt |
| `SignWithPreviousSecretVersion` | `true` | Also sign with the previous secret after a rotation |
| `OrderedDelivery` | `true` | Deliver in order per endpoint |
| `AllowInsecureHttp` | `false` | Permit plain http (development) |
| `AllowPrivateNetworks` | `false` | Permit private and loopback targets (development) |
| `MaxResponseSnippetChars` | `512` | Size of the stored response snippet |
| `MaxPayloadBytes` | `256 KB` | Largest event body |
| `UserAgent` | `Warden/0.1` | User-Agent sent to subscribers |

## Depends on

Relay, Keep, Cipher, Wire (and Mesh through Keep).
