package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ubixsys/ubixgate/internal/audit"
)

func TestRun(t *testing.T) {
	cases := []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"version"}, 0, "ubixgate dev\n"},
		{[]string{"--version"}, 0, "ubixgate dev\n"},
		{nil, 2, ""},
		{[]string{"nope"}, 2, ""},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if got := run(c.args, &out, &errb); got != c.code {
			t.Errorf("run(%q) = %d, want %d", c.args, got, c.code)
		}
		if c.out != "" && out.String() != c.out {
			t.Errorf("run(%q) printed %q, want %q", c.args, out.String(), c.out)
		}
		if c.code != 0 && !strings.Contains(errb.String(), "usage:") {
			t.Errorf("run(%q) should print usage on stderr", c.args)
		}
	}
}

func TestPolicyExplain(t *testing.T) {
	const cfg = "../../internal/config/testdata/full.yaml"
	cases := []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"-user", "alice", "-groups", "developers", "-client", "claude-code", "-tool", "tickets__ticket_create", "-arg", "project=myorg/web"},
			0, []string{"decision: allow", "rule:     devs-tickets-own-project", "listed:   true", "logged:   project"}},
		{[]string{"-user", "alice", "-groups", "developers", "-client", "claude-code", "-tool", "tickets__ticket_create", "-arg", "project=other/x"},
			1, []string{"decision: deny", "rule:     default-deny", "listed:   true"}},
		{[]string{"--user", "bob", "--groups", "contractors", "--tool", "tickets__ticket_delete"},
			1, []string{"rule:     contractors-no-writes", "listed:   false"}},
		// A shadow rule is reported beside the decision it did not make.
		{[]string{"-user", "alice", "-groups", "developers", "-client", "claude-code", "-tool", "tickets__ticket_delete", "-arg", "project=myorg/web"},
			0, []string{"decision: allow", "shadow:   would be denied by rule trial-no-deletes", "listed:   true"}},
		{[]string{"-user", "eve", "-tool", "jira__x"},
			1, []string{"rule:     unknown-tool", "shown:    denied by rule default-deny"}},
		{[]string{"-user", "alice", "-groups", "developers", "-tool", "tickets__ticket_create", "-client-request", "sampling"},
			1, []string{"rule:     default-deny"}},
		// A client request comes only from a tool the gateway is running, so an unknown
		// tool is a usage error, never a decision the gateway could not make.
		{[]string{"-user", "alice", "-tool", "jira__x", "-client-request", "sampling"}, 2, nil},
		{[]string{"-user", "alice", "-tool", "tickets", "-client-request", "sampling"}, 2, nil},
		{[]string{"-user", "alice"}, 2, nil},
		{[]string{"-tool", "tickets__x", "-arg", "noequals"}, 2, nil},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		args := append([]string{"policy", "explain", "-config", cfg}, c.args...)
		if got := run(args, &out, &errb); got != c.code {
			t.Errorf("%q: exit %d, want %d (%s)", c.args, got, c.code, errb.String())
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%q: output lacks %q:\n%s", c.args, w, out.String())
			}
		}
	}
}

func TestAuditVerify(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	log := filepath.Join(dir, "audit.jsonl")
	_ = os.WriteFile(key, []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	k, _ := os.ReadFile(key)
	s, err := audit.OpenFile(log, []byte(strings.TrimSpace(string(k))))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"alice", "bob", "carol"} {
		_ = s.Write(audit.Record{User: u, Tool: "t__x"})
	}
	_ = s.Close()
	verify := func() (int, string) {
		var out, errb bytes.Buffer
		code := run([]string{"audit", "verify", "-key", key, log}, &out, &errb)
		return code, out.String() + errb.String()
	}
	if code, out := verify(); code != 0 || !strings.Contains(out, "ok, 3 records") {
		t.Fatalf("intact: %d %s", code, out)
	}
	b, _ := os.ReadFile(log)
	_ = os.WriteFile(log, bytes.Replace(b, []byte(`"user":"bob"`), []byte(`"user":"eve"`), 1), 0o600)
	if code, out := verify(); code != 1 || !strings.Contains(out, "line 2: chain does not follow") || !strings.Contains(out, "Line 1 verifies.") {
		t.Errorf("tampered: %d %s", code, out)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"audit", "verify", "-key", filepath.Join(dir, "missing"), log}, &out, &errb); code != 1 {
		t.Errorf("missing key: exit %d", code)
	}
}

func TestShadowReport(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	conf := filepath.Join(dir, "gate.yaml")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(conf, `
public_url: http://127.0.0.1:8080/mcp
listen: 127.0.0.1:8080
identity: { mode: static, tokens: [{ token: 0123456789abcdef, user: me }] }
upstreams: [{ name: files, transport: stdio, command: [x] }]
audit: { sink: file, path: "`+filepath.ToSlash(log)+`" }
policy:
  rules:
    - { name: no-deletes, effect: deny, shadow: true, server: "*", tools: ["*_delete"] }
    - { name: no-typos, effect: deny, shadow: true, server: "*", tools: ["*_remvoe"] }
`)
	rec := func(day, user, decision, shadow string) string {
		return `{"time":"2027-01-` + day + `T12:00:00Z","request_id":"1","user":"` + user +
			`","tool":"files__doc_delete","decision":"` + decision + `","rule":"r","status":"ok","latency_ms":1` + shadow + "}\n"
	}
	write(log, rec("02", "ann", "allow", `,"shadow_rule":"no-deletes"`)+ // before shadow_rules existed
		rec("04", "bob", "allow", `,"shadow_rule":"old-trial","shadow_rules":["old-trial","no-deletes"]`)+
		rec("05", "bob", "allow", `,"shadow_rule":"no-deletes","shadow_rules":["no-deletes"]`)+
		rec("06", "mallory", "deny", `,"shadow_rule":"no-deletes","shadow_rules":["no-deletes"]`)+
		rec("07", "ann", "allow", "")+
		`{"level":"INFO","msg":"connected"}`+"\n"+`{"time":"2027-01-0`)

	report := func(stdin string, args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := shadowReport(append([]string{"-config", conf}, args...), strings.NewReader(stdin), &out, &errb)
		return code, out.String() + errb.String()
	}
	has := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("report lacks %q:\n%s", w, got)
			}
		}
	}

	code, got := report("")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, got)
	}
	has(got, "Audit records: 5,", "(2 other lines skipped)",
		"no-deletes\n  matched 4", "would have blocked 3, refused by another rule anyway 1", "Note: 1 of these",
		"       2  bob  files__doc_delete\n       1  ann  files__doc_delete\n",
		"no-typos\n  never matched",
		"old-trial (not a shadow rule in this config)\n  matched 1")
	if strings.Contains(got, "mallory") {
		t.Errorf("a call that was refused anyway is not one the rule would block:\n%s", got)
	}

	_, got = report("", "-since", "2027-01-05T00:00:00Z")
	has(got, "Audit records: 3,", "no-deletes\n  matched 2", "would have blocked 1")
	_, got = report(rec("08", "zoe", "allow", `,"shadow_rules":["no-deletes"]`), "-")
	has(got, "Audit records: 1,", "zoe")
	if strings.Contains(got, "Note:") {
		t.Errorf("no old records were read:\n%s", got)
	}
	// Rotated logs are read together.
	_, got = report("", log, log)
	has(got, "Audit records: 10,", "matched 8")

	if code, _ = report("", "-since", "yesterday"); code != 2 {
		t.Errorf("a bad -since: exit %d, want 2", code)
	}
	if code, _ = report("", filepath.Join(dir, "absent")); code != 1 {
		t.Errorf("a missing file: exit %d, want 1", code)
	}
}
