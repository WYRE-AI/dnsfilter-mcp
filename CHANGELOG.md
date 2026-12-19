# Changelog

All notable changes to this project will be documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Per-version release notes for tagged releases are published on the [GitHub Releases page](https://github.com/WYRE-AI/dnsfilter-mcp/releases) - `semantic-release` generates them from commit history at release time.

## [Unreleased]

### Fixed

- Oversized tool input errors explain that the limit counts array items and object keys at every depth and ask callers to remove those items or keys before retrying.

- **The HTTP transport no longer exits on a malformed request (WYREAI-741).** The request
  target was parsed against the client-supplied `Host` header, and a value that does not parse
  (or a target such as `//`) threw inside the request listener before authentication. The
  target is now parsed against a fixed base, so `Host` is no longer consulted, and a target
  that still cannot be parsed gets a `400` JSON response while the server keeps running.

- Trimmed unsupported filters from the active-agent and active-organization QPS schemas and forwarding lists, omitted empty query values to preserve DNSFilter defaults, logged and surfaced redacted upstream error-body previews, and increased the query-log timeout to 25 seconds with clear timeout errors (HubSpot 324105959143).

### Added

- Initial v1 release: 57 read-only tools covering DNSFilter's organizations, networks (sites), filtering policies, content/application categories, custom block pages, organization-usage metrics, and the full 38-operation traffic/threat reporting surface. Static API-key authentication, sent as the raw `Authorization` header value (no `Bearer` prefix, per DNSFilter's own API docs). Every tool maps 1:1 to a documented `GET` operation in DNSFilter's own published OpenAPI spec (`api.dnsfilter.com/docs.json`); every write/mutation endpoint on every in-scope resource is deliberately excluded. See README's Scope and Authentication sections for the full excluded-endpoint accounting and the two-tier credential-scope confidence split.

### Changed

- Oversized tool input errors now read "Tool input has more than 10000 values. Send fewer or shorter values." instead of the previous maximum-elements message.
