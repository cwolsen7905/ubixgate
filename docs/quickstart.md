# Quick start: your own MCP server, on your own machine

This puts uBixGate in front of an MCP server you already use. You need the gateway, the
server and an agent: no Vault, no identity provider, no Docker. At the end you have a log
of every tool call your agent makes, and a rule you can try before you enforce it.

It is a way to find out whether the gateway is useful to you. It is not how to run one for
a team: see [From here to a team](#from-here-to-a-team).

## 1. Get the gateway

Download the archive for your platform from the
[releases page](https://github.com/ubixsys/ubixgate/releases) and unpack it, or with Go
1.26 or later:

```sh
go install github.com/ubixsys/ubixgate/cmd/ubixgate@v0.4.0-beta.1
```

[RELEASING.md](RELEASING.md#verifying-a-download) says how to check a download's signature.
On macOS, a browser download may be blocked the first time because the binary is not
notarised by Apple. Check its signature, then clear the mark:
`xattr -d com.apple.quarantine ubixgate`.

## 2. Write the config

Save [examples/local/gateway.yaml](../examples/local/gateway.yaml) as `ubixgate.yaml` and
change two things: the token (`openssl rand -hex 24` makes one) and the server.

If your agent already has the server in a file such as `.mcp.json`, this is how it maps:

| In the agent's config | In `ubixgate.yaml` |
|---|---|
| the server's name | `name`: up to 24 lowercase letters, digits and dashes |
| `"command": "npx", "args": ["-y", "some-server"]` | `transport: stdio`, `command: [npx, -y, some-server]` |
| `"env": { "KEY": "value" }` | `env: { KEY: "value" }` |
| `"url": "https://..."` | `transport: http`, `url: https://...` |
| `"headers"` with a token | `credential`, which reads it from Vault. There is no way to write one in the file |

A token in `env` is as exposed here as it was in the agent's config. Moving it out of files
is what the Vault part is for.

```sh
ubixgate check ubixgate.yaml
ubixgate serve -config ubixgate.yaml
```

Look for a `connected` line naming your server. In another terminal,
`curl -s http://127.0.0.1:8080/readyz` prints `ready`, or names what is not.

## 3. Point the agent at it

For Claude Code:

```sh
claude mcp add --transport http ubixgate http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer YOUR-TOKEN"
```

Any client that speaks Streamable HTTP and can send a header works the same way. **Then
remove the server's old entry from the agent's config.** While it is still there, the agent
can go around the gateway, and those calls are neither checked nor logged.

## 4. Use it, then look

Ask the agent for something that uses the server. Each call is one line in `audit.jsonl`:

```sh
jq -c '{time, user, tool, decision, rule, status}' audit.jsonl
```

Argument names are logged and their values are not, unless a rule's `audit_args` names them.

## 5. Try a rule before it blocks anything

The example has a deny rule marked `shadow: true`. It stops nothing. After a day or a week
of normal work, ask what it would have done:

```sh
$ ubixgate audit shadow -config ubixgate.yaml
Audit records: 6, 2027-01-01 20:54 to 2027-01-01 20:54

no-writes
  matched 3, last 2027-01-01 20:54
  would have blocked 3, refused by another rule anyway 0
       2  me  files__write_file
       1  me  files__edit_file
```

| If the report says | Then |
|---|---|
| It would have blocked only calls you want stopped | Delete the `shadow` line and restart, or send the gateway `SIGHUP` to reload the rules |
| It would have blocked something you need | Narrow the rule, and count again from today with `-since` |
| It never matched | It may be misspelled, or the thing it guards against has not happened yet. `ubixgate policy explain` tells you which: ask it about a call the rule should catch |

## When it does not work

| You see | Likely cause |
|---|---|
| `401 Unauthorized` | The token in the agent's header is not the one in the config, or `Bearer ` is missing |
| `readyz` names your server | The server did not start. Run its command by hand. It gets only `PATH`, `HOME` and its `env`, so a variable you have exported is not passed on |
| The agent lists no tools | No allow rule matches. Nothing is allowed unless a rule says so |
| `denied by rule default-deny` | The same, for one call. `ubixgate policy explain` shows the decision without making the call |
| `static mode ... needs a loopback listen address` | Fixed tokens work only on `127.0.0.1`. For anything reachable, use your identity provider |

## From here to a team

| On your machine | For a team |
|---|---|
| A fixed token | `identity.mode: jwt` with your identity provider, so every record names a person |
| Credentials in `env` | `credential`, read from uBixVault or HashiCorp Vault at call time: see [vault.md](vault.md) |
| `127.0.0.1` | HTTPS in front of it, or the [Helm chart](../deploy/charts/ubixgate/README.md) |

Read [what it does not protect against](../README.md#what-it-does-not-protect-against)
first. The [demo](../README.md#try-it-in-five-minutes) shows all of it working together.
