# Changelog

All notable changes to this project will be documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Per-version release notes for tagged releases are published on the [GitHub Releases page](https://github.com/WYRE-AI/dnsfilter-mcp/releases) - `semantic-release` generates them from commit history at release time.

## [Unreleased]

### Security

- Bump vite to 7.3.8 (via vitest ^3.2.4) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).

### Changed

- **Docker image now runs on Node.js 26 (`node:26-alpine`); Node.js 22 is the minimum.** Node.js 20 reached end of life on 2026-04-30. This releases the Node 26 base image bump merged in #8.
- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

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
