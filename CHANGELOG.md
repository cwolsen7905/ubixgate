# Changelog

All notable changes to uBixGate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/) as described in
[docs/VERSIONING.md](docs/VERSIONING.md). While uBixGate is in beta, a change to a public
interface is listed under **Interface changes** in the release that makes it.

## [Unreleased]

## [0.4.0-beta.1] - 2027-01-01

Easier to try, and easier to trust a rule before you enforce it. The minor number moves
because this beta adds a command. Existing configs keep working unchanged. If you try deny
rules in shadow mode, upgrade: a rule that overlapped an earlier one was undercounted.

### Added

- `ubixgate audit shadow` reports what each shadow rule would have blocked, by user and
  tool, from the audit log. It separates calls the rule would have stopped from ones another
  rule refused anyway, and lists rules that never matched.
- A [quick start](docs/quickstart.md) for putting the gateway in front of an MCP server you
  already use, on your own machine, with no Vault or identity provider, and its config,
  `examples/local/gateway.yaml`.
- `SECURITY.md`, `CONTRIBUTING.md` and issue forms, including one for reporting what you
  tried the gateway with.

### Fixed

- Every shadow rule that matches a call is reported. Only the first one was, so a trial
  rule that overlapped an earlier one could look as if it never matched. Check the counts
  of any overlapping rules you tried before this release.
- `ubixgate --version` prints the version; it was an unknown command.
- A binary built with `go install` reports its module version instead of `dev`.

### Interface changes

- CLI: `ubixgate audit shadow`, and `--version` as another way to say `version`.
- Audit records gain `shadow_rules`, the list of every match, omitted when empty.
  `shadow_rule` still holds the first.
- `ubixgate_shadow_matches_total{rule}` counts every rule that matched, so one call can
  add to more than one rule's count.
- `ubixgate policy explain` prints a `shadow:` line for each match.

### Changed

- The `require-approval` job reads the group's `KELPIE_GITLAB_TOKEN`, the token Kelpie's
  review already uses, so a project needs no token of its own. `APPROVAL_CHECK_TOKEN` still
  works when it is unset.
- The Docker Compose demo and `run-local.sh` use uBixVault 1.10.0 (was 1.7.0). The README's
  demo output is a fresh CI capture.

## [0.3.0-beta.2] - 2026-12-21

Token exchange checked against a real Keycloak, and made easier to operate. If you use
token exchange with Keycloak, upgrade: refusals were recorded as outages.

### Added

- The audit record says how each call's credential was got, in `credential_source`:
  `exchange`, `vault_user` or `vault`.
- `ubixgate_token_exchanges_total{server,outcome}` counts the requests to the identity
  provider's token endpoint, by outcome: `ok`, `refused` or `unavailable`. A token served
  from the cache is not counted, so comparing it with `ubixgate_tool_calls_total` shows how
  often the cache saved a request.
- CI runs token exchange against a real Keycloak 26.4: an allowed audience, an audience not
  allowed, a token whose session ended, and a wrong client secret.

### Fixed

- Token exchange: a provider answering `invalid_request` refused the caller (RFC 8693 uses
  it for a subject token it will not accept, and Keycloak also for an audience the gateway
  may not have). The call was recorded as `upstream_error`; it is now `denied`. The log
  line also carries the provider's `error_description` when it is plain text.

### Interface changes

- Audit record: the field `credential_source`, added. Existing fields are unchanged.
- Metrics: `ubixgate_token_exchanges_total`.

## [0.3.0-beta.1] - 2026-12-18

The minor number moves because this beta adds capability: token exchange and a call
limit shared by every replica. Existing configs keep working unchanged.

### Added

- Token exchange (RFC 8693): with `credential.exchange`, an HTTP upstream's token for
  each call is exchanged at the identity provider for the caller's own token, so the
  upstream acts as that person without a secret stored per user. Cached per user, never
  past the caller's token's expiry; a provider refusal is `denied`, an outage
  `upstream_error`. Client authentication by client secret from Vault.
- One per-user call limit for every replica: with `limits.redis`, replicas count each
  user's calls per minute in a shared Redis or Valkey server. If the server cannot be
  reached, each replica falls back to its own count, and the new metric
  `ubixgate_limit_store_errors_total` counts those calls. No new dependency: the gateway
  speaks the few Redis commands it needs itself.

### Interface changes

- Config: `credential.exchange` (`token_url`, `audience`, `resource`, `scope`,
  `client_id`, `client_secret`, `timeout`) on an HTTP upstream, with `catalog_path` and
  `field` and no `path`.
- Config: `limits.redis` (`address`, `username`, `password_file`, `tls`, `key_prefix`).
- Metrics: `ubixgate_limit_store_errors_total`.

## [0.2.0-beta.1] - 2026-12-17

The minor number moves because this beta adds capability: per-user stdio credentials
and shadow rules. Existing configs keep working unchanged.

### Added

- Per-user credentials on stdio upstreams. Each caller gets a process of their own,
  started with their secret; one more process, started with `catalog_path`, lists the
  tools. `max_processes` (default 10) and `idle_timeout` (default 10m) bound them; when
  every process is busy a new caller's call fails rather than wait.
- Shadow rules: a deny rule with `shadow: true` is checked on every call but decides
  nothing. When it matches, the audit record names it and a metric counts it, so a rule can
  be tried on real traffic before it is enforced. `policy explain` reports it too.

### Interface changes

- Config: `max_processes` and `idle_timeout` on a stdio upstream with a per-user
  credential. A `{user}` credential path is no longer refused on stdio upstreams.
- Config: `shadow` on a policy rule (deny rules only).
- Audit records gain `shadow_rule`, omitted when empty.
- Metrics: `ubixgate_shadow_matches_total{rule}`.

## [0.1.0-beta.4] - 2026-12-17

### Added

- `forward_groups` on an HTTP upstream sends the caller's groups on each tool call as one
  comma-separated header, for upstreams that filter by permission themselves. Only groups
  on its `only` list (exact, or a prefix ending in `*`) are sent; it needs a credential so
  the upstream can trust the header, and an `X-` header name; the header is removed from
  every other request. The audit record gains `forwarded_groups`.

### Changed

- `docs/brand/logo.png` and `social-preview.png` are rendered in IBM Plex Sans, the
  family typeface; they had been rendered with a Helvetica fallback.

## [0.1.0-beta.3] - 2026-12-15

The third beta: the gateway is now tested against HashiCorp Vault as well as uBixVault,
the Helm chart has been installed on a real cluster, and the Go tests run on Windows. No
new configuration and no new dependency. It has still had no independent security review.

### Changed

- `/readyz` counts a HashiCorp Vault standby (HTTP 429 from `sys/health`) or
  performance standby (473) as healthy, since both serve client requests. A
  disaster-recovery secondary (472), an uninitialised node (501) and a sealed node (503)
  are not ready. Before, any status other than 200 was not ready.

### Fixed

- The Go tests pass on Windows. A `.gitattributes` keeps LF line endings in every checkout,
  and the audit file's 0600 mode is checked only where Unix modes exist.

### Documentation

- `docs/vault.md`: using the gateway with HashiCorp Vault, and what the CI job against a
  dev-mode HashiCorp Vault 1.18 covers (AppRole login, KV v2 reads, token renewal, a
  database lease and its revoke). The README no longer says the gateway is tested against
  uBixVault only.
- README: the Platforms row says what has been tried on Windows and what differs there (no
  `SIGHUP` reload; the audit file takes its directory's access list). A weekly workflow
  builds the gateway and runs its Go tests on Windows.
- `docs/kubernetes-trial.md`: a recipe for a throwaway install of the Helm chart on a real
  cluster, written after installing the published `0.1.0-beta.2` image on k3s (the chart
  needed no changes). It explains why static token mode cannot be used in a pod and what
  to run in its place.
- `docs/brand/`: the uBixGate icon, logo and social preview.

## [0.1.0-beta.2] - 2026-11-20

The second beta: requests from upstreams to the calling client under MCP 2026-07-28,
per-user upstream credentials, `policy explain`, a tamper-evident audit log, revocation
of unused dynamic-secret leases, and OpenTelemetry tracing. It has still had no
independent security review.

### Added

- Requests from an upstream to the caller's client (elicitation, sampling, roots) pass
  through to the calling client under MCP 2026-07-28, when a policy rule with
  `client_requests` allows that kind for that tool. Each is audited as its own record.
  The upstream's request state is sealed to the user, tool and arguments, expires after
  10 minutes, and is refused for anyone else (`invalid-request-state`). Clients and upstreams on
  2025-11-25 are refused them. `request_state_key_file` shares the sealing key across
  replicas.
- A tamper-evident audit log: with `audit.chain_key_file`, each record carries an
  HMAC chained over the one before, continued across restarts, and
  `ubixgate audit verify` names the first edited, removed, inserted or reordered line.
  Lines deleted from the end are not detectable from the file alone.
- Unused dynamic-secret leases are revoked: when the cache replaces or drops a
  credential (after a grace period of the longest upstream timeout, so calls already
  sent can finish; an expired credential nobody asks for again, such as a per-user one
  whose user stopped calling, is dropped within a minute), when a stdio process holding one stops, at shutdown, and at once
  when a lease is issued without the configured field.
- OpenTelemetry tracing, off by default: a `tracing` block exports spans over OTLP/HTTP
  for the request, auth, the call, policy, credential and upstream steps, continues the
  caller's W3C trace context and passes it to HTTP upstreams. Spans carry no argument
  values, credentials or caller identity.
- `ubixgate policy explain`: the decision, deciding rule, what the caller is shown,
  whether the tool is listed and which arguments are logged, for a user, groups, client,
  tool and arguments, without a live call. It runs the same decision step as the gateway.
- Per-user upstream credentials: an HTTP upstream's `credential.path` may contain
  `{user}`, so each call uses the caller's own secret and the upstream sees the person.
  A caller without one is refused (status `denied`, reason `credential_unavailable`),
  never given the shared credential. Vault being unreachable is an `upstream_error`
  with the same reason, not a refusal. An upstream with MCP sessions gets one session,
  opened with the shared secret, carrying every user's calls with their own tokens. `catalog_path` is the shared secret used only to
  connect and list tools.

### Changed

- The README's demo transcript is now the Docker Compose demo's real output, as CI
  captures it, instead of the loopback runner's.

### Fixed

- A dynamic secret's lease now caps the credential cache against uBixVault, which sends
  `lease_id` and `lease_duration` inside `data` rather than in the envelope. Before, the
  configured TTL applied, so a lease shorter than it could be served after it expired.

### Interface changes

- Policy rules take `client_requests`. A rule with it decides only those requests; a
  rule without it, as before, decides only calls.
- Audit records gain `client_request`, the statuses `input_required` and `not_sent`, and
  the reasons `client_request_denied` and `client_protocol`.
- Audit records may end with a `chain` field. Config: `audit.chain_key_file`.
- Config: `tracing` (`endpoint`, `service_name`, `sample_ratio`).
- New dependency: the OpenTelemetry Go SDK and its OTLP/HTTP trace exporter.
- Config: `credential.catalog_path`. A `{user}` path is rejected on stdio upstreams.
- Upstreams no longer see the gateway declare the roots capability; it declares no
  client capabilities of its own.

## [0.1.0-beta.1] - 2026-11-19

The first public beta: one authenticated MCP endpoint in front of many MCP servers, with
per-call policy, credential injection from Vault and an audit record for every call. It
has had no independent security review; see the README's security model before relying
on it.

### Added

- `ubixgate serve`: a Streamable HTTP MCP endpoint (stateless) that accepts protocol
  revisions 2026-07-28 and 2025-11-25 from clients, in front of HTTP and stdio upstreams.
  Upstreams are spoken to in whatever revision they support, down to 2025-11-25. Tools are
  named `server__tool`.
- Authentication with OIDC access tokens: RS256 and ES256 only, issuer, audience equal to
  the gateway's URL, `exp` and `nbf` with 60 seconds of skew, a JWKS cache that picks up
  key rotation. JWT validation uses only the Go standard library. A static token mode for
  local development, refused on non-loopback addresses. RFC 9728 protected resource
  metadata, linked from every 401.
- A deny-by-default policy of named rules, matched on user, group, client, server, tool
  globs and top-level string argument globs. Deny rules are checked first; the first match
  decides. Each caller's `tools/list` shows only the tools they may call, with
  `cacheScope: private`. Denials name the deciding rule. The policy reloads on SIGHUP.
- Credential injection from a Vault-API server, tested against uBixVault (HashiCorp Vault
  speaks the same API but is not tested in this release), logged in with a token, AppRole
  or Kubernetes, renewed at half its TTL. HTTP upstreams get the
  credential as a header on every request, with one retry after a 401; stdio upstreams get
  it as an environment variable at start and are restarted when it expires. Reads are
  cached per credential, shared across concurrent calls, capped by the secret's lease and
  never served past expiry. The caller's own token is never forwarded.
- One JSON-lines audit record per tool call with request ID, user, groups, client,
  declared client, tool, decision, deciding rule, status, reason and latency. Argument
  values are redacted unless the deciding rule keeps them, or replaced by an HMAC.
- A per-user call limit (in memory, per replica).
- `/healthz`, `/readyz` (upstreams connected and Vault healthy), Prometheus `/metrics`,
  JSON logs, `ubixgate check` to validate a config.
- A container image, `ghcr.io/ubixsys/ubixgate`: distroless, non-root, for linux/amd64 and
  linux/arm64, signed with keyless cosign.
- A Helm chart in `deploy/charts/ubixgate`: a Deployment from the gateway's config as a
  value, a Service, and optionally an Ingress that exposes only the MCP endpoint and its
  protected resource metadata, a ServiceMonitor and a PodDisruptionBudget. Config changes
  roll the pods. It runs the published image by default.
- A demo: Docker Compose with uBixVault, a toy identity provider, a fake ticket tracker
  and uBixShepherd as a stdio upstream; `examples/demo/run-local.sh` runs the same demo
  without Docker; `demo.sh` walks through it with curl. CI runs the Compose demo on every
  change and checks its outcomes.
- Release tooling: `make check`, cross builds for six platforms, signed checksums, and
  release notes from this file. Releases are published only at
  https://github.com/ubixsys/ubixgate/releases.
