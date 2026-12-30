# Changelog

All notable changes to Warden are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). While the major version is 0, a minor version can contain breaking changes.

## [Unreleased]

### Added

- `IWebhookPublisher.PublishToEndpointAsync`: publish to one endpoint by id, idempotent on `(endpointId, eventId)`, with `EndpointDisabledException` for a disabled endpoint.
- A per-endpoint `Ordered` flag on `WebhookEndpoint`, set through the new `ordered` argument of `CreateAsync` and `UpdateAsync`. `OrderedDelivery` is now only the default for new endpoints.
- `WardenOptions.AllowedNetworks`: CIDR ranges, addresses, host names and `*.domain` entries exempt from the SSRF guard. A non-empty list replaces `AllowPrivateNetworks`.
- `WardenOptions.Proxy`: `CreateSafeHandler` routes through the proxy and exempts only the proxy from the connect-time check. The destination is still checked before every delivery.
- A terminal outcome in the delivery log: `WebhookDelivery.Outcome` (`Attempt`, `Delivered`, `DeadLettered`) and `FailureReason` (`retries_exhausted`, `rejected`, `destination_unavailable`). Relay's dead-letter callback writes the `DeadLettered` row.
- Postgres: `ordered`, `outcome` and `failure_reason` columns and an index on `(tenant_id, event_id, at)`. `PostgresWardenStore.SchemaFor` adds them to existing tables with `ADD COLUMN IF NOT EXISTS`, so re-running it upgrades 0.3.x tables in place.

### Changed

- The package version is 0.4.0.
- `IWebhookEndpoints.CreateAsync` and `UpdateAsync` take `ordered` before the cancellation token. A caller that passed the token positionally must name it.
- `WebhookEndpoint` and `WebhookDelivery` gained trailing members with defaults, so existing construction still compiles.
- A dead-lettered event now leaves one more log row than before.

- Depends on `Abderrelmsd.Cipher` 0.4.0, `Abderrelmsd.Keep` 0.4.1, `Abderrelmsd.Relay` 0.4.0, `Abderrelmsd.Wire` 0.3.0; the package version is 0.3.1.
- Requires .NET 11 (was .NET 10), with the newest stable libraries; the package version is 0.3.0.
- Now includes the work from the feature branches (`feature/postgres-store`); the package version is 0.2.0. Earlier history lives on those branches.
- NuGet package ID is now `Abderrelmsd.Warden` (the `Abderrelmsd.` prefix avoids clashes on nuget.org). Namespaces and assembly names are unchanged. Packages come from nuget.org, so the GitHub Packages feed and its sign-in are gone from `nuget.config` and CI.
- Internal package references aligned to the versions now in this set: Cipher 0.1.0 to 0.2.0, Relay 0.1.0 to 0.3.0.

### Added

- GitHub Actions workflow that restores, builds, tests and packs on every push and pull request.
- `SECURITY.md` and this changelog.
- Package license (MIT) and tags in the NuGet package metadata.
- The SSRF guard now also refuses test and benchmarking ranges, NAT64, 6to4, Teredo and IPv4-compatible IPv6 addresses (judging the IPv4 address inside where there is one).

### Removed

- Names of unreleased packages from the feed mapping in `nuget.config`.

### Security

- `Microsoft.Bcl.Cryptography` 11.0.1, because the version other libraries bring has a known vulnerability (GHSA-jhxf-6qff-p2jg).

## [0.1.0]

The version current when this repository was made public. Earlier history was not kept in this file.
