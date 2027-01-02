# uBixGate

An open-source gateway for the Model Context Protocol (MCP), written in Go.

Coding agents such as Claude Code, Cursor and OpenCode connect to one URL. Behind it,
uBixGate fronts any number of MCP servers and, for every tool call, answers four
questions:

| Question | How uBixGate answers it |
|---|---|
| Who is calling? | An OIDC access token, validated against your identity provider's keys |
| What may they use? | A deny-by-default rule list. Each caller only sees the tools they may call |
| Where does the upstream's credential come from? | Vault, read at call time. The agent never holds it |
| What did they do? | One JSON audit line per call: who, which tool, the decision, the rule that made it |

**Status: beta (`0.4.0-beta.1`).** It works end to end and is tested,
but it has had **no independent security review**, and its config format, audit fields
and metrics may still change between betas. Read [What it does not protect against](#what-it-does-not-protect-against)
before putting it in front of anything that matters.

**MCP revision:** targets **2026-07-28** and also accepts **2025-11-25** from clients.
Upstream servers are spoken to in whatever revision they support, down to 2025-11-25.

## Why

Once a team gives agents MCP servers, three problems show up together. Every agent
config carries its own copy of each server's API token. Everyone gets every tool, because
MCP servers rarely know who is calling. And nobody can say afterwards which person's agent
did what. uBixGate moves all three to one place: tokens stay in Vault, access is a reviewed
YAML file, and the audit log names the person, not just "the agent".

## How it works

```
 Claude Code ---+                                    +--> tickets  (HTTP, gets a header)
 Cursor --------+--> uBixGate  /mcp  ---------------+--> shepherd (stdio, gets an env var)
 your agent ----+    1 authenticate (JWT)            +--> ...
                     2 filter the catalog
                     3 authorize the call            reads keys from:   your IdP (JWKS)
                     4 inject the credential         reads secrets:     uBixVault or Vault
                     5 forward, then audit           writes:            audit.jsonl
```

For each `tools/call`, in one place:

1. **Authenticate.** The bearer token must be an RS256 or ES256 JWT signed by a key in the
   issuer's JWKS, with the right issuer, an audience equal to the gateway's own URL, and a
   valid `exp` and `nbf` (60 seconds of skew). `alg: none` and HS* are refused. A failure
   is a 401 that points the client at the gateway's
   [protected resource metadata](https://datatracker.ietf.org/doc/html/rfc9728).
2. **Route.** Tool names are `server__tool` (`tickets__ticket_create`). The gateway knows
   which upstream owns each one.
3. **Authorize.** The policy decides. A denial is returned as a tool error naming the rule:
   `denied by rule contractors-no-writes`. A per-user call limit applies here too.
4. **Inject and forward.** The upstream's credential is read from Vault (cached briefly)
   and attached: as a header for HTTP upstreams, as an environment variable when a stdio
   upstream is started. **The caller's own token is never sent upstream.** With token
   exchange it goes to the identity provider that issued it, to get a different token for
   the upstream, and nowhere else. An HTTP upstream may also be sent some of the caller's
   groups (see "Forwarding groups").
5. **Audit.** Exactly one record per call, whatever the outcome.

`tools/list` runs authentication and the policy too: each caller gets only the tools some
rule would let them call, marked `cacheScope: private` so clients do not share the list.

## Start here

| You want to | Go to |
|---|---|
| Put it in front of an MCP server you already use, on your own machine, with no Vault or identity provider | [docs/quickstart.md](docs/quickstart.md) |
| See everything working together: two users, Vault, denials and the audit log | [Try it in five minutes](#try-it-in-five-minutes), below |
| Run it for a team | [Configure](#configure), then the [Helm chart](deploy/charts/ubixgate/README.md) |
| Ask something, or report what happened when you tried it | [Issues](https://github.com/ubixsys/ubixgate/issues). For a vulnerability, [SECURITY.md](SECURITY.md) |

## Try it in five minutes

You need Go 1.26 or later, git, curl and jq. With Docker:

```sh
docker compose -f examples/demo/compose.yaml up -d --build
./demo.sh
```

Without Docker, the same demo on loopback, built from published sources:

```sh
examples/demo/run-local.sh
```

The demo runs [uBixVault](https://github.com/ubixsys/ubixvault) (initialised and unsealed
by a one-shot script), a toy identity provider that mints real signed tokens for `alice`
(developers) and `bob` (contractors), a fake ticket tracker that refuses any request
without a service token stored in Vault, and [uBixShepherd](https://github.com/ubixsys/ubixshepherd)
as a stdio upstream. `demo.sh` speaks MCP with plain curl so every request is visible.

This is the real output of the Docker Compose demo (uBixVault 1.10.0, uBixShepherd
0.6.0-beta.1), as CI captured it on 2026-12-21. CI runs the Compose demo on every change
(`bin/ci/demo-compose.sh`), fails unless the 401, the service-token call and both denials
appear, and keeps the output as the job's `demo-output.txt` artifact.
`examples/demo/run-local.sh` runs the same script against the same config without Docker;
only the latencies differ.

```
== 0. No token, no entry
  HTTP/1.1 401 Unauthorized
  Www-Authenticate: Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource/mcp"

== 1. Alice (developers) and Bob (contractors) get tokens from the IdP, and see different tools
alice sees:
  shepherd__lane_list
  shepherd__run_list
  shepherd__shepherd_status
  tickets__ticket_close
  tickets__ticket_create
  tickets__ticket_delete
  tickets__ticket_list
bob sees:
  shepherd__lane_list
  shepherd__run_list
  shepherd__shepherd_status

== 2. Alice opens a ticket. The tracker requires a service token that only Vault and the gateway hold
  authenticated as svc-tickets: created ticket in myorg/web
  The service token appears nowhere in what Alice received, nor in this script's environment.

== 3. Alice reads Shepherd, a stdio upstream the gateway runs as a child process
  No open lanes. Open one with: shepherd lane open <name> --scope '<globs>'

== 4. Denials name the rule that decided
bob deletes a ticket:
  ERROR: denied by rule contractors-no-writes
alice deletes a ticket outside myorg/:
  ERROR: denied by rule default-deny

== 5. The audit log: one line per call, argument values redacted unless a rule keeps them
{"user":"alice","tool":"tickets__ticket_create","decision":"allow","rule":"devs-tickets-own-project","status":"ok","latency_ms":0,"args":{"project":"myorg/web","title":"[redacted]"}}
{"user":"alice","tool":"shepherd__lane_list","decision":"allow","rule":"devs-read-shepherd","status":"ok","latency_ms":1,"args":null}
{"user":"bob","tool":"tickets__ticket_delete","decision":"deny","rule":"contractors-no-writes","status":"denied","latency_ms":0,"args":{"id":"[redacted]","project":"[redacted]"}}
{"user":"alice","tool":"tickets__ticket_delete","decision":"deny","rule":"default-deny","status":"denied","latency_ms":0,"args":{"id":"[redacted]","project":"[redacted]"}}
```

To use the demo gateway from Claude Code while the stack is running:

```sh
claude mcp add --transport http ubixgate http://localhost:8080/mcp \
  --header "Authorization: Bearer $(curl -s 'localhost:9100/token?user=alice&client=claude-code')"
```

## Configure

One YAML file. Unknown keys are errors, and `ubixgate check FILE` validates a file
without starting anything. The demo's [gateway.yaml](examples/demo/gateway.yaml) is a
complete, commented example.

```yaml
listen: ":8080"
public_url: https://mcp.example.com/mcp   # the endpoint clients use, and the required token audience

identity:
  mode: jwt                                # or static: fixed tokens, loopback only, for local development
  issuer: https://idp.example.com
  jwks_url: https://idp.example.com/jwks
  claims: { user: email, groups: groups, client: azp }

vault:                                     # uBixVault or HashiCorp Vault
  address: https://vault.example.com
  auth: { method: approle, role_id_file: /run/role_id, secret_id_file: /run/secret_id }
  # or: { method: kubernetes, role: ubixgate }  or: { method: token, token_file: ... }

upstreams:
  - name: tickets                          # becomes the tool prefix: tickets__...
    transport: http
    url: http://tickets:9000/mcp
    credential: { path: secret/data/mcp/tickets, field: token, format: "Bearer {value}", ttl: 60s }
    # per user: credential: { path: "secret/data/mcp/tickets/{user}", catalog_path: secret/data/mcp/tickets, ... }
    # forward_groups: { header: X-Caller-Groups, only: [support, "team:*"] }   # see "Forwarding groups"
  - name: shepherd
    transport: stdio
    command: [shepherd, mcp]
    env: { SHEPHERD_HOME: /data/shepherd }
    # credential: { path: ..., field: ..., env: SOME_TOKEN }   # stdio: passed as an env var

limits: { per_user_per_minute: 120 }       # per replica, or shared: see "One limit for every replica"
request_state_key_file: /run/state_key     # optional; see "Requests to the client" below
audit: { sink: file, path: /var/log/ubixgate/audit.jsonl }   # or sink: stdout
# tracing: { endpoint: http://collector:4318, sample_ratio: 0.1 }   # OpenTelemetry; off when absent
# audit.chain_key_file: /run/audit_key   # chain each record to the one before; see "Audit records"
```

### Per-user credentials

An upstream's credential path may contain `{user}`. Each call then reads the
caller's own secret (`secret/data/mcp/tickets/alice@example.com`), so the upstream acts
as, and logs, that person. A caller with no secret there, or whose user name has
characters other than letters, digits and `@ . _ + -` (or is `.` or `..`), is refused
with status `denied` and reason `credential_unavailable`; the shared credential is never
used instead. If Vault cannot be reached, the call fails with status `upstream_error`
and the same reason, so an outage is not logged as a refusal. User names are matched
exactly, case included: `Alice@example.com` and `alice@example.com` are different paths.
`catalog_path` names the shared secret the gateway uses only to connect and list the
upstream's tools, never for a call. An upstream that keeps MCP sessions (2025-11-25) gets
one session, opened with that shared secret, and every user's calls arrive on it, each
with that user's own token. One that ties a session to the user who opened it will
reject the calls.

A stdio upstream with a per-user credential runs **one process per caller**, started with
that caller's secret in `credential.env`, so no process ever holds two people's
credentials. The tools are listed by one more process started with `catalog_path`, which
takes no calls.

```yaml
  - name: tracker
    transport: stdio
    command: [tracker-mcp]
    credential: { path: "secret/data/mcp/tracker/{user}", catalog_path: secret/data/mcp/tracker/catalog,
                  field: token, env: TRACKER_TOKEN }
    max_processes: 10     # default 10
    idle_timeout: 10m     # default 10m
```

A caller's process is stopped once it has been unused for `idle_timeout` (checked when
the next call arrives) or to make room when `max_processes` are running, the least
recently used idle one first. When every process has a call in flight, a new caller's
call fails with `upstream_error` rather than wait. The processes all run as the gateway's
own operating system user, so they are separated as processes, not by permissions.

### Token exchange

Instead of a secret an administrator stores for each person, an HTTP upstream's token can
come from the identity provider itself. With `credential.exchange`, each call trades the
caller's own token at the provider's token endpoint (RFC 8693) for one issued for the
upstream, naming the same person, and sends that:

```yaml
  - name: tickets
    transport: http
    url: https://tickets.example.com/mcp
    credential:
      catalog_path: secret/data/mcp/tickets   # the service secret that lists tools
      field: token
      format: "Bearer {value}"
      exchange:
        token_url: https://idp.example.com/realms/work/protocol/openid-connect/token
        audience: tickets                     # or resource: (RFC 8707), or both
        # scope: "tickets.read"               # optional
        client_id: ubixgate
        client_secret: { path: secret/data/ubixgate/idp-client, field: secret }
        # timeout: 5s                         # per request to the provider
```

The gateway authenticates to the provider as `client_id`, with a client secret read from
Vault, and asks for an access token for `audience` (and `resource` or `scope` if set). The
provider decides whether this client may exchange for that audience and for this person;
the gateway's policy still decides first whether the call may happen at all. The result
is cached per user until 30 seconds before it expires, and never past the caller's own
token's expiry; one exchange runs per user at a time. If the upstream answers 401, the
cached token is dropped and the call is retried once with a new exchange.

| Outcome | Audit status | Reason |
|---|---|---|
| The provider refuses (`invalid_grant`, `access_denied`, `invalid_target`, `invalid_request`) | `denied` | `credential_unavailable` |
| The provider cannot be reached, answers 5xx or anything else, or the client secret is missing | `upstream_error` | `credential_unavailable` |

The catalog secret is never used for a call. Exchange needs `identity.mode: jwt`, an
HTTP upstream and an `https` token URL (`http` only on a loopback host). Neither the
caller's token, the issued token nor the client secret is logged or audited.
The provider's error code, such as `invalid_target`, is in the gateway's `credential
unavailable` log line and never in the audit record. Each request to the provider is
counted in `ubixgate_token_exchanges_total{server,outcome}` (`ok`, `refused`,
`unavailable`), and the audit record names the source as `credential_source: exchange`.

Client authentication is `client_secret` in HTTP Basic (RFC 6749 section 2.3.1);
`private_key_jwt` is not built. The provider's error code and, when it is plain text, its
`error_description` go in the gateway's log line, so a refusal can be told from a mistake
in the provider's setup.

**Keycloak.** CI runs token exchange against Keycloak 26.4 with the realm in
`test/keycloak/work-realm.json`, which is the setup below in a form you can import:

- The gateway's client (`ubixgate`): confidential, with *Standard token exchange* on, and
  an *Audience* mapper adding the upstream's client (`reports`). The mapper is what makes
  that audience one the gateway may ask for.
- The agents' client: an *Audience* mapper adding `ubixgate`, since Keycloak exchanges only
  a token that names the requesting client in its `aud`. The gateway also needs its own URL
  there, so in a real setup add both.

Keycloak refuses an audience the gateway's client may not have, and a token whose session
has ended, with `invalid_request`, so both are `denied`. A wrong client secret is
`unauthorized_client`, an `upstream_error`: the gateway's setup is wrong, not the caller.

The cost: `invalid_request` also answers a request the provider finds malformed, and the
gateway cannot tell that apart from a refusal. Keycloak gives the same answer for an
audience the gateway is set up wrongly to ask for as for one this caller may not have. So a
setup mistake shows as every caller `denied`, not as an `upstream_error`. Watch for it:
`ubixgate_token_exchanges_total{outcome="refused"}` rising with no `ok`, and the
provider's description in the `credential unavailable` log line, say which it is.

### One limit for every replica

`per_user_per_minute` is counted in memory, so with three replicas a user gets three times
the limit. To share one count, point every replica at the same Redis or Valkey server:

```yaml
limits:
  per_user_per_minute: 120
  redis:
    address: valkey:6379
    username: ubixgate                       # optional; an ACL user
    password_file: /run/secrets/valkey_password   # optional
    tls: false
    key_prefix: "ubixgate:"                  # the default
```

Each call adds one to a key named for the user and the current minute
(`ubixgate:limit:<user>:<minute>`, expiring after two minutes), and is refused once the
minute's count passes the limit. The gateway needs only `INCR` and `EXPIRE` on keys under
its prefix, for example `ACL SETUSER ubixgate on >password ~ubixgate:* +incr +expire`.

Counting is a fixed window per minute, not a token bucket, so a user can make up to twice
the limit across the turn of a minute. Calls take turns on one connection, one round trip
each: a few thousand calls a second on a local network, far more than a team's agents make.
Each call gets 250ms in all, including its wait for a turn, a reconnect and `AUTH`. A call
that cannot get a turn in time is limited by the replica's own count. When the server cannot
be reached, errors or is too slow, the call is limited by the replica's own count too, and
the gateway stops asking the server for five seconds. `ubixgate_limit_store_errors_total`
counts every call limited this way; a warning is logged at most once a minute. The limit is never dropped, and calls are never refused because the server is
down, so `/readyz` does not check it.

### Forwarding groups

An HTTP upstream that decides for itself what each caller may see (a document search that
filters by permission, for example) needs to know the caller's groups. `forward_groups`
sends them on every tool call, as one comma-separated header:

```yaml
  - name: handbook
    transport: http
    url: http://collie:8000/mcp
    credential: { path: secret/data/mcp/collie, field: token, header: Authorization, format: "Bearer {value}" }
    forward_groups: { header: X-Ubixcollie-Access, only: [hr, payroll, "team:*"] }
```

Only groups on the `only` list go, so group names an upstream has no business seeing stay
in the gateway; an entry ending in `*` allows a prefix, and `"*"` alone (every group) is
refused. A group with a comma, a space or a control character is never sent, since it
could change the list. The header is removed from every other request to that upstream,
and the gateway never passes on one from a client. Tools are listed without it.

The upstream can only trust the header if it can tell the gateway from anyone else, so
`forward_groups` needs a `credential`. The header must start with `X-`, so it cannot
replace one that HTTP, MCP or tracing relies on, and may not be the credential's own. The upstream should reject a request without the
credential: then a caller who reaches it directly cannot claim groups.
[uBixCollie](https://github.com/ubixsys/ubixcollie) checks both, with the credential as
its gateway token. The audit record lists what was sent in `forwarded_groups`.

Keep upstream names short: some clients limit tool names to 64 characters, and the prefix
counts.

### Policy

Rules have a name, because the name is what a denial and the audit log show.

```yaml
policy:
  rules:
    - name: contractors-no-writes
      effect: deny
      when: { groups: [contractors] }
      server: "*"
      tools: ["*_create", "*_delete"]

    - name: devs-tickets-own-project
      effect: allow
      when: { groups: [developers], clients: [claude-code, cursor] }
      server: tickets
      tools: ["*"]
      args: { project: "myorg/*" }   # top-level string arguments, glob matched
      audit_args: [project]          # these values are logged; all others are redacted
```

| Rule of evaluation | Detail |
|---|---|
| Order | Deny rules first, then allow rules, each in file order. The first match decides. |
| Default | Nothing matches: denied by the built-in rule `default-deny`. |
| Matching | A rule matches when every field it sets matches. `when.users`, `when.groups` and `when.clients` match any listed value. |
| Globs | `*` matches any run of characters except `/`; `?` one character; `[...]` a class. |
| Arguments | Each argument named in `args` must be present, a string, and match. |
| Listing | A tool is listed if an allow rule matches it (ignoring `args`) and no deny rule without `args` matches it. So a listed tool can still be denied for its arguments. |
| Client requests | A rule with `client_requests` applies only to those requests, never to calls; a rule without it applies only to calls. See below. |
| Unknown tools | Answered as the policy would answer that name, so probing reveals nothing beyond your own list. The audit log records `unknown-tool`. |
| Shadow rules | A deny rule with `shadow: true` decides nothing: the call goes on as if the rule were absent, and when it matches, the audit record lists it in `shadow_rules` and `ubixgate_shadow_matches_total{rule}` counts it. It hides no tool from the listing. Only deny rules may be shadow rules. See below. |
| Reload | `SIGHUP` reloads the policy atomically. A file that fails validation is logged and ignored. Other changes need a restart. |

### Trying a rule before enforcing it

A new deny rule can be tried on real traffic first. Mark it `shadow: true`, reload, and
ask what it would have stopped. For example:

```yaml
    - name: no-deletes-yet
      effect: deny
      shadow: true            # report only; remove this line to enforce
      server: "*"
      tools: ["*_delete"]
```

```sh
$ ubixgate audit shadow -config ubixgate.yaml
Audit records: 412, 2027-01-04 09:12 to 2027-01-11 17:40

no-deletes-yet
  matched 5, last 2027-01-11 16:02
  would have blocked 4, refused by another rule anyway 1
       3  alice  tickets__ticket_delete
       1  carol  tickets__ticket_delete
```

It reads the config's audit file, or the files you name (rotated ones together), or stdin
as `-`, which suits a pod's log: `kubectl logs deploy/ubixgate | ubixgate audit shadow
-config ubixgate.yaml -`. After you change a rule, `-since 2027-01-11` leaves out what the
old version matched. A rule that never matched is listed too: it may be misspelled, or its
day may not have come yet. `policy explain` tells you which.

When the list holds only calls you mean to stop, delete the `shadow` line and reload. A
call a shadow rule matches is still decided by the other rules, which is why some of its
matches were refused anyway. To see what a whole new policy would
deny before turning it on, the same works with every deny rule in shadow and a temporary
allow rule for the tools in use.

### Why was I denied?

`ubixgate policy explain` answers that without a live call. It runs the gateway's own
decision step on the config's rules and prints the decision, the rule, what the caller
was shown, a shadow rule that matched, whether the tool is listed for them, and which
arguments are logged. It exits
0 when allowed and 1 when denied.

```sh
$ ubixgate policy explain -config examples/demo/gateway.yaml -user alice -groups developers \
    -client claude-code -tool tickets__ticket_delete -arg project=other/repo
decision: deny
rule:     default-deny
listed:   true
Offline: a tool on a configured upstream is assumed to exist; the per-user limit, credentials and the upstream are not checked.
```

Give `-user`, `-groups` and `-client` as the token's claims map them. `-client-request
elicitation` (or `sampling`, `roots`) asks about a request to the client instead of the
call, and needs a tool on a configured upstream, since only a running tool can make one. It cannot see the upstream's live tool list: a misspelled tool on a configured
upstream is judged as if it existed.

### Requests to the client

While it runs a tool, an upstream can ask the caller's client for something: to show
the person a question (elicitation), to run a prompt on the client's model (sampling),
or to list the client's roots. Under MCP 2026-07-28 these come back in an "input
required" result, and the client answers by retrying the call.

uBixGate passes such a request back to the calling client only when a rule allows that
kind of request for that tool, and refuses the whole call otherwise. Existing rules allow
none: an allow rule for a tool does not cover its requests.

```yaml
    - name: devs-confirm-closes
      effect: allow
      when: { groups: [developers] }
      server: tickets
      tools: [ticket_close]
      client_requests: [elicitation]   # any of: elicitation, sampling, roots
```

The upstream's opaque request state is sealed with an HMAC to the user, the tool and
its arguments before it goes to the client, and expires after 10 minutes. A retry with
state that is missing, altered, expired, another user's or another call's, or with
answers to requests that were not asked, is denied by the built-in rule
`invalid-request-state`. Within those 10 minutes the same user can send the same retry
again, and the upstream sees a repeated retry; the gateway does not make a state single
use. The key is generated at start unless `request_state_key_file` names a file of at
least 32 bytes; with several replicas behind one URL, give them the same key file, or a
retry that reaches another replica is refused.

| Case | What happens |
|---|---|
| Client on 2026-07-28, upstream on 2026-07-28 | Passed through when a rule allows it |
| Client on 2025-11-25 | Refused: this stateless gateway cannot send a request to it mid-call. The call fails, saying 2026-07-28 is required |
| Upstream on 2025-11-25 (stdio servers often are) | Refused: one connection serves every caller, so the gateway cannot tell whose call a request belongs to. It declares no client capabilities to such upstreams |

Sampling and roots are deprecated in MCP 2026-07-28 but still allowed during the
deprecation window, so they are decided on like elicitation.

### Audit records

One JSON object per line. Field names are a versioned interface.

| Field | Meaning |
|---|---|
| `time`, `request_id` | When, and an ID also returned to the client in the result's `_meta` |
| `user`, `groups`, `client` | From the token. `client` comes from a signed claim |
| `forwarded_groups` | The groups attached to the call under `forward_groups`. Absent when there were none, or when the credential could not be read and nothing was sent. With status `upstream_error` or `timeout` the request may not have reached the upstream |
| `credential_source` | How the upstream's credential is got: `exchange`, `vault_user` (a `{user}` path), or `vault`. Absent when the upstream has none. Set for a known tool even when the call is denied |
| `client_declared` | What the client says it is. Recorded, never trusted |
| `server`, `tool` | The upstream and the full tool name |
| `client_request` | Set on the record for an upstream's request to the client: `elicitation`, `sampling` or `roots`. It shares the `request_id` of the call that made it |
| `decision`, `rule` | `allow` or `deny`, and the rule that decided |
| `shadow_rules` | Every shadow rule that matched the call or request, in file order. They decided nothing. Absent when none did |
| `shadow_rule` | The first of `shadow_rules`. Use the list: this field alone misses a rule that overlaps an earlier one |
| `status`, `reason` | `ok`, `tool_error`, `upstream_error`, `timeout`, `denied`, `input_required` (the call waits for the client's answers) or `not_sent` (allowed, but not sent: another request in the same result was denied, or this client cannot receive them); a reason such as `credential_unavailable`, `client_request_denied` or `client_protocol` |
| `latency_ms` | Time spent in the gateway, including the upstream |
| `chain` | With `chain_key_file`: the HMAC linking this record to the one before. Always the last field |
| `args` | Argument keys, with values `[redacted]` unless the rule's `audit_args` keeps them. With `audit.hash_args: true` and a `hash_key_file`, values become an HMAC so equal values can be correlated |

With `audit.chain_key_file` (a key of at least 32 bytes, file sink only), every record
ends with a `chain` field: an HMAC-SHA256 over the previous record's chain and this line.
After a restart the gateway continues the chain from the file's last line, and it refuses
to start a chain on top of unchained records. `ubixgate audit verify` checks the file and
names the first line that is edited, removed, inserted or reordered:

```sh
$ ubixgate audit verify -config ubixgate.yaml
/var/log/ubixgate/audit.jsonl: line 2: chain does not follow: this line or one before it was edited, removed or inserted
Line 1 verifies.
```

On success it prints the last chain value. Lines cut off the end of the file leave a
valid shorter chain, so keep a copy of the last chain somewhere the gateway host cannot
write, and compare.

One gateway writes one file: two writers on the same file interleave two chains. A
record whose write fails does not advance the chain, and a line torn by a crash is left
for `audit verify` to name while the gateway continues the chain on the next line. To
rotate, move the file away and restart the gateway, which starts a new chain in the new
file. A file rotated by copying and truncating continues the old chain; verify it with
`-from`, the last chain of the file before it.

Requests that fail authentication get no audit record (there is no verified caller to
name). They are counted in `ubixgate_auth_failures_total` and logged.

## Run it

```sh
make build                                   # bin/ubixgate
bin/ubixgate check ubixgate.yaml
bin/ubixgate audit verify -config ubixgate.yaml   # with audit.chain_key_file set
bin/ubixgate audit shadow -config ubixgate.yaml   # what trial deny rules would have blocked
bin/ubixgate policy explain -user alice@example.com -groups developers -tool tickets__ticket_list
bin/ubixgate serve -config ubixgate.yaml     # -log-level debug for more
docker build -t ubixgate .                   # distroless, non-root; or use the released
                                             # ghcr.io/ubixsys/ubixgate:<version>
```

| Endpoint | Purpose |
|---|---|
| `<public_url path>` (`/mcp`) | The MCP endpoint, Streamable HTTP, stateless |
| `/.well-known/oauth-protected-resource/mcp` | RFC 9728 metadata naming the issuer |
| `/healthz` | The process is up |
| `/readyz` | Every upstream connected and listed, and Vault healthy; otherwise 503 naming what is not |
| `/metrics` | Prometheus: `ubixgate_tool_calls_total{server,decision,status}`, `ubixgate_tool_call_duration_seconds`, `ubixgate_auth_failures_total`, `ubixgate_upstream_up`, `ubixgate_shadow_matches_total{rule}`, `ubixgate_limit_store_errors_total`, `ubixgate_token_exchanges_total{server,outcome}` |

With a `tracing` block, each MCP request is traced with OpenTelemetry and exported over
OTLP/HTTP: spans for the request, `auth`, `tools/call`, `policy`, `credential` (HTTP
upstreams) and `upstream`. The call span carries the tool, server, decision, rule,
status and the audit `request_id`. No span carries argument values, credentials or the
caller's identity; join on `request_id` to find who. A caller's W3C `traceparent` is
continued and its sampling decision followed, and HTTP upstreams receive `traceparent`
for the gateway's span. `sample_ratio` (default 1) applies to new traces. Tracing is
off without the block, and then no trace context is read or passed on.

Logs are JSON on stderr (`log/slog`). Grant the gateway's Vault identity read access to
exactly the configured credential paths, plus `update` on `sys/leases/revoke` if any of
them is a dynamic secret, nothing else.

In Kubernetes, use the Helm chart in [deploy/charts/ubixgate](deploy/charts/ubixgate/README.md).
It takes the config above as a value, exposes only the MCP endpoint and its metadata on
the Ingress, and logs in to Vault with the pod's service account. It runs the image each
release publishes, `ghcr.io/ubixsys/ubixgate` (amd64 and arm64, signed with keyless
cosign; see [docs/RELEASING.md](docs/RELEASING.md#verifying-a-download)).

## Security model

uBixGate is a policy and attribution point for agents acting on behalf of authenticated
people. It assumes the agents are honest but fallible. It is not a sandbox: a call the
policy allows can still do everything that call can do.

### What it protects against

| Threat | How |
|---|---|
| An agent or a prompt leaking an upstream's token | The agent never receives it. It lives in Vault and in the gateway's memory |
| A user calling tools outside their role | Deny by default, checked on every call on the server side, not only in the listing |
| Finding out which tools exist | Each caller sees only their own tools; hidden and unknown tools are refused alike |
| Forged tokens, or tokens minted for another service | Signature, issuer, expiry and audience are checked; only RS256 and ES256 |
| The gateway acting as a confused deputy | The caller's token is never forwarded upstream; with token exchange the upstream gets a token issued for it, naming the caller |
| Not knowing who did what | One audit record per call with the person, client and deciding rule |
| One user exhausting an upstream | A per-user call limit |

### What it does not protect against

- **Prompt injection and hostile tool output.** Results are passed back unmodified. A tool
  can return text that steers the agent, or echo back a secret it holds.
- **Misuse within an allowed scope.** If a rule allows `project: myorg/*`, the caller may
  delete every ticket in `myorg`.
- **Arguments the upstream reads differently than the glob.** **Globs match the raw
  string. If an upstream normalises `myorg/..` or decodes `%2F`, an argument constraint can
  be bypassed. A constraint is only as strong as the upstream's own parsing.**
- **What a request to the client says.** A rule decides who may receive an upstream's
  elicitation or sampling request, not its content. An allowed elicitation can ask the
  person anything, and an allowed sampling request spends the caller's model.
- **A compromised upstream.** It holds its injected credential and sees every call routed
  to it.
- **A compromised gateway host.** It holds a Vault token and cached credentials for every
  upstream, and with per-user credentials, the token can read every user's secret.
  Scope its Vault policy tightly.
- **A user posing as another client.** The client name comes from a signed claim, but a
  user can run any program with their own token. Treat `client` as attribution, not a
  boundary, unless your IdP issues per-client tokens.
- **Shared state inside stdio upstreams.** One process serves every caller. If it keeps
  state between calls, users can see each other's effects there.
- **Tampering with the audit log by someone with file access**, unless
  `chain_key_file` is set. With it, editing, removing, inserting or reordering records is
  detected by `ubixgate audit verify`. Still possible: deleting lines from the end of the
  file, or the whole file, and rewriting the log entirely by anyone who can also read
  the key. Keep the key off the log's host if you can, and the last chain value
  elsewhere. Ship the log off the host if that matters.
- **Denial of service** beyond the per-user limit, which is per replica unless it is shared
  through Redis or Valkey.
- Anything an independent review would catch: **there has been none.**

## Limits of this beta

| Area | State |
|---|---|
| Vault servers | Tested against uBixVault (1.10.0, in CI through the Compose demo) and HashiCorp Vault (1.18, in CI against a dev-mode container). The HashiCorp run covers AppRole login, KV v2 reads, token renewal, a database lease and its revoke; the `kubernetes` and `token` logins are tested against fakes only. Other Vault-compatible servers (OpenBao and the like) are untried. See [docs/vault.md](docs/vault.md) |
| Upstream credentials | One service credential per upstream, or, for HTTP upstreams, one per user read from a `{user}` path, which an administrator stores in Vault for each person, or, for HTTP upstreams, one per user by token exchange at the identity provider (RFC 8693). With a service credential, upstream logs see the gateway and the audit log is the per-user record. Token exchange is tested against a fake provider and, in CI, Keycloak 26.4, and authenticates with a client secret; `private_key_jwt` is not built. A per-user stdio upstream runs one process per caller, all as the gateway's own OS user |
| Policy engine | The YAML rules only. The evaluator sits behind one interface so another engine could be added |
| Leases | A dynamic secret's lease caps the cache, read from the envelope (HashiCorp Vault) or from inside `data` (uBixVault). A lease the gateway stops using is revoked: after the longest upstream timeout when the cache replaces or drops it (an expired value nobody asks for again is dropped within a minute), when a stdio process holding it stops, and at shutdown. A revoke that fails is logged and the lease expires on its own. A gateway that is killed revokes nothing |
| Requests to the client | Elicitation, sampling and roots pass through only between a 2026-07-28 client and a 2026-07-28 upstream, when a rule allows them. Clients and upstreams on 2025-11-25 are refused them. Without a shared `request_state_key_file`, a retry must reach the same replica |
| Identity | OIDC JWTs. No SAML or SCIM |
| Not included | Admin UI, multi-tenancy, response filtering, plugins, rate limiting beyond the per-user limit (which can be shared across replicas) |
| Platforms | Linux and macOS are tested. On Windows the gateway builds and its Go tests pass in a weekly workflow, but no deployment has been tried. Two differences there: `SIGHUP` reload does not exist, so a policy change needs a restart, and the audit file is not made private (it takes its directory's access list, so restrict that directory) |

## Develop

```sh
make check    # gofmt, vet, golangci-lint, prose style, size budget, tests with -race
```

The whole gateway is under 4,500 lines of non-test Go, and `make size-check` keeps it
that way: it should be readable in an afternoon. Start with
[internal/gateway/gateway.go](internal/gateway/gateway.go), which runs every call.

| Package | Job |
|---|---|
| `internal/identity` | JWT and static-token validation, JWKS cache, resource metadata |
| `internal/policy` | Rule matching and catalog filtering |
| `internal/secrets` | Vault-API client and credential cache |
| `internal/upstream` | stdio and HTTP upstream clients, credential injection |
| `internal/exchange` | RFC 8693 token exchange at the identity provider, cached per user |
| `internal/gateway` | The MCP front and the per-call steps; assembly from config |
| `internal/audit` | Records, redaction, the JSON-lines sink |
| `internal/limit` | The per-user call count shared through Redis or Valkey |
| `internal/config`, `internal/ops` | The YAML file; health, readiness, metrics, logging |
| `test/` | End-to-end tests with an in-process IdP, Vault and upstreams over both transports and both protocol revisions |

Built on the official [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk). Its
other direct dependencies are a YAML parser, the Prometheus client and the OpenTelemetry
SDK with its OTLP/HTTP exporter; JWT validation uses the standard library.

To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md). Releases and versioning: [docs/RELEASING.md](docs/RELEASING.md),
[docs/VERSIONING.md](docs/VERSIONING.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## License

BSD 3-Clause, see [LICENSE](LICENSE). The uBix names and logos are covered by
[TRADEMARKS.md](TRADEMARKS.md).
