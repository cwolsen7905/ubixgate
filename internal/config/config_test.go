package config

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ubixsys/ubixgate/internal/policy"
)

func load(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseFull(t *testing.T) {
	c, err := Parse(load(t))
	if err != nil {
		t.Fatal(err)
	}
	tk := c.Upstream("tickets")
	if tk == nil || tk.Credential.Header != "Authorization" || tk.Credential.TTL != 30*time.Second || tk.Timeout != time.Minute {
		t.Errorf("tickets defaults: %+v %+v", tk, tk.Credential)
	}
	if c.Vault.Auth.Mount != "approle" {
		t.Errorf("mount default = %q", c.Vault.Auth.Mount)
	}
	if r := c.Policy.Rules[1]; r.Effect != policy.Allow || r.Args["project"] != "myorg/*" || r.When.Clients[0] != "claude-code" {
		t.Errorf("rule = %+v", r)
	}
	src := strings.Replace(string(load(t)), "path: secret/data/mcp/tickets", "path: m/{user}\n      catalog_path: m/shared", 1)
	xsrc := strings.Replace(string(load(t)), "path: secret/data/mcp/tickets", xchg, 1)
	if xc, err := Parse([]byte(xsrc)); err != nil || xc.Upstream("tickets").Credential.Exchange.Timeout != 5*time.Second {
		t.Errorf("exchange credential: %v", err)
	}
	if pc, err := Parse([]byte(src)); err != nil || !pc.Upstream("tickets").Credential.PerUser() {
		t.Errorf("per-user credential: %v", err)
	}
	if rd := c.Limits.Redis; rd == nil || rd.Address != "valkey:6379" || rd.Username != "ubixgate" || !rd.TLS || rd.PasswordFile == "" {
		t.Errorf("limits.redis = %+v", rd)
	}
	if c.Identity.Claims.User != "email" {
		t.Errorf("claims = %+v", c.Identity.Claims)
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct{ name, from, to, want string }{
		{"unknown key", "listen:", "lisen:", "field lisen not found"},
		{"no public url", "public_url: https://mcp.example.com/mcp", "public_url: ''", "public_url"},
		{"bad mode", "mode: jwt", "mode: magic", "identity.mode"},
		{"static off loopback", "mode: jwt", "mode: static\n  tokens: [{token: dev-token-0123456789, user: a}]\n  # ", "loopback"},
		{"vault missing", "vault:\n  address: http://ubixvault:8200\n  auth: { method: approle, role_id_file: /run/role_id, secret_id_file: /run/secret_id }", "", "vault is required"},
		{"bad upstream name", "name: tickets", "name: Tickets__x", "name must be"},
		{"double dash name is fine but underscores are not", "name: shepherd", "name: shep_herd", "name must be"},
		{"stdio without command", "command: [shepherd, mcp]", "command: []", "needs a command"},
		{"format without value", `format: "Bearer {value}"`, `format: "Bearer"`, "must contain {value}"},
		{"policy names unknown server", "server: tickets", "server: jira", "matches no configured upstream"},
		{"bad sink", "sink: file", "sink: kafka", "audit.sink"},
		{"hash without key", "sink: file,", "hash_args: true, sink: file,", "hash_key_file"},
		{"tracing without endpoint", "limits:", "tracing: { service_name: x }\nlimits:", "tracing: endpoint"},
		{"tracing bad ratio", "limits:", "tracing: { endpoint: http://c:4318, sample_ratio: 2 }\nlimits:", "sample_ratio"},
		{"chain on stdout", "sink: file, path: /var/log/ubixgate/audit.jsonl", "sink: stdout, chain_key_file: /run/k", "needs the file sink"},
		{"per-user without catalog", "path: secret/data/mcp/tickets", "path: secret/data/mcp/tickets/{user}", "needs catalog_path"},
		{"per-user catalog with user", "path: secret/data/mcp/tickets", "path: x/{user}\n      catalog_path: y/{user}", "needs catalog_path"},
		{"catalog without per-user", "path: secret/data/mcp/tickets", "path: x\n      catalog_path: y", "only for a per-user"},
		{"forward on stdio", "env: { SHEPHERD_HOME: /data/shepherd }", "env: { SHEPHERD_HOME: /data/shepherd }\n    forward_groups: { header: X-G, only: [a] }", "needs an http upstream"},
		{"forward without credential", "    credential:\n      path: secret/data/mcp/tickets\n      field: token\n      format: \"Bearer {value}\"\n      ttl: 30s", "    forward_groups: { header: X-G, only: [a] }", "needs a credential"},
		{"forward in Authorization", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: authorization, only: [a] }", "starting with X-"},
		{"forward in a protocol header", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: Mcp-Session-Id, only: [a] }", "starting with X-"},
		{"forward in the credential header", "      ttl: 30s", "      header: X-Api-Key\n      ttl: 30s\n    forward_groups: { header: x-api-key, only: [a] }", "the credential's header"},
		{"forward bad header", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: \"X G\", only: [a] }", "must be a header name"},
		{"forward nothing listed", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: X-G }", "must list the groups"},
		{"forward every group", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: X-G, only: [\"*\"] }", "prefix ending in *"},
		{"forward star inside", "      ttl: 30s", "      ttl: 30s\n    forward_groups: { header: X-G, only: [\"a*b\"] }", "prefix ending in *"},
		{"process limits without per-user", "env: { SHEPHERD_HOME: /data/shepherd }", "env: { SHEPHERD_HOME: /data/shepherd }\n    max_processes: 3", "for a stdio upstream with a per-user credential"},
		{"process limits on http", "      ttl: 30s", "      ttl: 30s\n    idle_timeout: 5m", "for a stdio upstream with a per-user credential"},
		{"negative process limit", "env: { SHEPHERD_HOME: /data/shepherd }", "env: { SHEPHERD_HOME: /data/shepherd }\n    credential: { path: \"x/{user}\", catalog_path: y, field: t, env: T }\n    max_processes: -1", "cannot be negative"},
		{"exchange with a path", "path: secret/data/mcp/tickets", "path: x\n      " + xchg, "leave path empty"},
		{"exchange without catalog", "path: secret/data/mcp/tickets", strings.Replace(xchg, "catalog_path: c\n      ", "", 1), "needs catalog_path"},
		{"exchange over http", "path: secret/data/mcp/tickets", strings.Replace(xchg, "https://idp", "http://idp", 1), "https URL"},
		{"exchange without audience", "path: secret/data/mcp/tickets", strings.Replace(xchg, "audience: api, ", "", 1), "audience or resource"},
		{"exchange without client secret", "path: secret/data/mcp/tickets", strings.Replace(xchg, "field: s }", "field: \"\" }", 1), "client_secret"},
		{"exchange on stdio", "env: { SHEPHERD_HOME: /data/shepherd }", "env: { SHEPHERD_HOME: /data/shepherd }\n    credential:\n      field: token\n      env: T\n      " + xchg, "needs an http upstream"},
		{"redis without a limit", "  per_user_per_minute: 120\n", "  per_user_per_minute: 0\n", "needs per_user_per_minute"},
		{"redis user without password", "password_file: /run/redis_password, ", "", "username needs password_file"},
		{"redis address without port", "address: \"valkey:6379\"", "address: valkey", "must be host:port"},
		{"per-user stdio needs a catalog", "env: { SHEPHERD_HOME: /data/shepherd }", "env: { SHEPHERD_HOME: /data/shepherd }\n    credential: { path: \"x/{user}\", field: t, env: T }", "needs catalog_path"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := string(load(t))
			if !strings.Contains(src, c.from) {
				t.Fatalf("fixture lacks %q", c.from)
			}
			_, err := Parse([]byte(strings.Replace(src, c.from, c.to, 1)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestStaticOnLoopback(t *testing.T) {
	src := strings.Replace(string(load(t)), `listen: ":8080"`, `listen: "127.0.0.1:8080"`, 1)
	src = strings.Replace(src, "mode: jwt", "mode: static\n  tokens: [{token: dev-token-0123456789, user: a}]\n  #", 1)
	src = strings.Replace(src, "  issuer: https://idp.example.com\n", "", 1)
	src = strings.Replace(src, "  jwks_url: https://idp.example.com/jwks\n", "", 1)
	if _, err := Parse([]byte(src)); err != nil {
		t.Fatal(err)
	}
}

func TestReportsEveryProblem(t *testing.T) {
	_, err := Parse([]byte("public_url: x\nidentity: {mode: none}\n"))
	if err == nil {
		t.Fatal("want errors")
	}
	for _, want := range []string{"public_url", "identity.mode", "at least one upstream"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in: %v", want, err)
		}
	}
}

func TestForwardGroupsPick(t *testing.T) {
	f := &ForwardGroups{Header: "X-G", Only: []string{"hr", "team:*"}}
	cases := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"hr", "admins", "team:sales", "team:", "hr"}, "hr team: team:sales"},
		{[]string{"team:a,b", "team:a b", "team:\x01", "hrx", "HR"}, ""},
	}
	for _, c := range cases {
		if got := strings.Join(f.Pick(c.in), " "); got != c.want {
			t.Errorf("Pick(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// xchg is an exchange credential, in place of a credential path.
const xchg = "catalog_path: c\n      exchange: { token_url: https://idp/token, audience: api, client_id: gw, client_secret: { path: v, field: s } }"

// The quick start's config must not start with its placeholder token, and must be valid
// once that is replaced.
func TestLocalExample(t *testing.T) {
	b, err := os.ReadFile("../../examples/local/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "at least 16 characters") {
		t.Errorf("the placeholder token should be refused, got %v", err)
	}
	if _, err := Parse(bytes.ReplaceAll(b, []byte("REPLACE-ME"), []byte("0123456789abcdef"))); err != nil {
		t.Error(err)
	}
}
