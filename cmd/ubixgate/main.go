// Command ubixgate is an MCP gateway: one authenticated Streamable HTTP endpoint in front
// of many upstream MCP servers, with per-call policy, credential injection and audit.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ubixsys/ubixgate/internal/audit"
	"github.com/ubixsys/ubixgate/internal/config"
	"github.com/ubixsys/ubixgate/internal/gateway"
	"github.com/ubixsys/ubixgate/internal/ops"
	"github.com/ubixsys/ubixgate/internal/policy"
	"github.com/ubixsys/ubixgate/internal/version"
)

const usage = `usage: ubixgate <command> [flags]

commands:
  serve -config FILE   run the gateway (SIGHUP reloads the policy)
  check FILE           validate a config file and exit
  policy explain -tool SERVER__TOOL -user U [-groups G1,G2] [-client C]
                 [-arg KEY=VALUE]... [-client-request KIND] [-config FILE]
                       print the decision and the rule that made it, offline
  audit verify [-config FILE] [-key KEYFILE] [-from CHAIN] [AUDIT_FILE]
                       check a chained audit log; name the first broken line
  audit shadow [-config FILE] [-since DATE] [AUDIT_FILE]...
                       report what each shadow rule would have blocked ("-" reads stdin)
  version              print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "ubixgate %s\n", version.Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "check":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		if _, err := config.Load(args[1]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: ok\n", args[1])
		return 0
	case "policy":
		if len(args) < 2 || args[1] != "explain" {
			fmt.Fprint(stderr, usage)
			return 2
		}
		return explain(args[2:], stdout, stderr)
	case "audit":
		switch {
		case len(args) > 1 && args[1] == "verify":
			return verifyAudit(args[2:], stdout, stderr)
		case len(args) > 1 && args[1] == "shadow":
			return shadowReport(args[2:], os.Stdin, stdout, stderr)
		}
		fmt.Fprint(stderr, usage)
		return 2
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(stderr)
		path := fs.String("config", "ubixgate.yaml", "config file")
		level := fs.String("log-level", "info", "debug, info, warn or error")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := serve(*path, *level); err != nil {
			fmt.Fprintln(stderr, "ubixgate:", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "ubixgate: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// explain answers "why was I denied" without a live call, with the gateway's own
// decision step. Exit status: 0 allowed, 1 denied or a bad config, 2 usage.
func explain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "ubixgate.yaml", "config file")
	user := fs.String("user", "", "user, as the identity claim gives it")
	groups := fs.String("groups", "", "comma-separated groups")
	client := fs.String("client", "", "client, as the signed claim gives it")
	name := fs.String("tool", "", "full tool name, server__tool")
	kind := fs.String("client-request", "", "decide an upstream request to the client instead: elicitation, sampling or roots")
	callArgs := map[string]any{}
	fs.Func("arg", "a top-level string argument, KEY=VALUE (repeatable)", func(s string) error {
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("want KEY=VALUE")
		}
		callArgs[k] = v
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *user == "" || *name == "" || fs.NArg() > 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pol, err := gateway.Policy(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	p := policy.Principal{User: *user, Client: *client}
	if *groups != "" {
		p.Groups = strings.Split(*groups, ",")
	}
	server, tool, _ := strings.Cut(*name, gateway.Sep)
	known := tool != "" && cfg.Upstream(server) != nil
	if *kind != "" && !known {
		// The gateway decides a client request only for a tool it is already running.
		fmt.Fprintf(stderr, "explain: -client-request needs a tool on a configured upstream (server__tool), not %q\n", *name)
		return 2
	}
	dec, shown := gateway.Decide(context.Background(), pol, policy.Request{Principal: p, Server: server, Tool: tool,
		Args: callArgs, ClientRequest: *kind}, known)

	fmt.Fprintf(stdout, "decision: %s\nrule:     %s\n", dec.Effect, dec.Rule)
	for _, rule := range dec.Shadow {
		fmt.Fprintf(stdout, "shadow:   would be denied by rule %s (shadow, not enforced)\n", rule)
	}
	if shown != dec.Rule {
		fmt.Fprintf(stdout, "shown:    denied by rule %s (what the caller sees)\n", shown)
	}
	if *kind == "" {
		fmt.Fprintf(stdout, "listed:   %v\n", known && pol.Visible(p, server, tool))
	}
	if len(dec.AuditArgs) > 0 {
		fmt.Fprintf(stdout, "logged:   %s\n", strings.Join(dec.AuditArgs, ", "))
	}
	fmt.Fprintln(stdout, "Offline: a tool on a configured upstream is assumed to exist; the per-user limit, credentials and the upstream are not checked.")
	if !dec.Allowed() {
		return 1
	}
	return 0
}

// verifyAudit checks a chained audit log. The key and file come from the config unless
// given. Exit status: 0 intact, 1 broken or unreadable, 2 usage.
func verifyAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "ubixgate.yaml", "config file, for audit.path and audit.chain_key_file")
	keyFile := fs.String("key", "", "chain key file; overrides the config's")
	from := fs.String("from", "", "the last chain of the file before this one, for a log that was rotated by copying")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	logFile := fs.Arg(0)
	if *keyFile == "" || logFile == "" {
		cfg, err := config.Load(*path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *keyFile == "" {
			*keyFile = cfg.Audit.ChainKeyFile
		}
		if logFile == "" {
			logFile = cfg.Audit.Path
		}
	}
	if *keyFile == "" {
		fmt.Fprintln(stderr, "ubixgate: no chain key: set audit.chain_key_file or pass -key")
		return 1
	}
	key, err := gateway.ReadKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "ubixgate:", err)
		return 1
	}
	f, err := os.Open(logFile)
	if err != nil {
		fmt.Fprintln(stderr, "ubixgate:", err)
		return 1
	}
	defer f.Close()
	n, last, err := audit.Verify(f, key, *from)
	if err != nil {
		fmt.Fprintf(stdout, "%s: %v\n", logFile, err)
		switch {
		case n == 1:
			fmt.Fprintln(stdout, "Line 1 verifies.")
		case n > 1:
			fmt.Fprintf(stdout, "Lines 1 to %d verify.\n", n)
		}
		return 1
	}
	fmt.Fprintf(stdout, "%s: ok, %d records\nlast chain: %s\n", logFile, n, last)
	fmt.Fprintln(stdout, "Lines removed from the end cannot be detected here: compare the last chain with a copy kept elsewhere.")
	return 0
}

// shadowReport says what enforcing each shadow rule would have changed, from audit logs.
// A rule in the config that never matched is listed too: it may be misspelled. Exit
// status: 0 reported, 1 a file could not be read, 2 usage.
func shadowReport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit shadow", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "ubixgate.yaml", "config file, for the rules and audit.path")
	rep := audit.Shadow{Rules: map[string]*audit.ShadowHits{}}
	fs.Func("since", "leave out records before this date or time (2006-01-02, or RFC 3339)", func(s string) (err error) {
		if rep.Since, err = time.ParseInLocation(time.DateOnly, s, time.Local); err != nil {
			rep.Since, err = time.Parse(time.RFC3339, s)
		}
		return err
	})
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	files := fs.Args()
	if len(files) == 0 {
		if cfg.Audit.Path == "" {
			fmt.Fprintln(stderr, "ubixgate: the config has no audit.path; name the audit file, or - for stdin")
			return 2
		}
		files = []string{cfg.Audit.Path}
	}
	for _, name := range files {
		in := stdin
		if name != "-" {
			f, err := os.Open(name)
			if err != nil {
				fmt.Fprintln(stderr, "ubixgate:", err)
				return 1
			}
			defer f.Close()
			in = f
		}
		if err := rep.Read(in); err != nil {
			fmt.Fprintf(stderr, "ubixgate: %s: %v\n", name, err)
			return 1
		}
	}

	const day = "2006-01-02 15:04"
	fmt.Fprintf(stdout, "Audit records: %d", rep.Records)
	if rep.Records > 0 {
		fmt.Fprintf(stdout, ", %s to %s", rep.First.Local().Format(day), rep.Last.Local().Format(day))
	}
	if rep.Skipped > 0 {
		fmt.Fprintf(stdout, " (%d other lines skipped)", rep.Skipped)
	}
	fmt.Fprintln(stdout)
	if rep.Old > 0 {
		fmt.Fprintf(stdout, "Note: %d of these are from before 0.4, which recorded only the first shadow rule to match. A rule that overlaps an earlier one may be undercounted.\n", rep.Old)
	}
	var names []string
	for _, r := range cfg.Policy.Rules {
		if r.Shadow {
			names = append(names, r.Name)
		}
	}
	if len(names) == 0 {
		fmt.Fprintln(stdout, "The config has no shadow rules.")
	}
	current := len(names)
	for _, name := range slices.Sorted(maps.Keys(rep.Rules)) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for i, name := range names {
		note := ""
		if i >= current {
			note = " (not a shadow rule in this config)"
		}
		h := rep.Rules[name]
		if h == nil {
			fmt.Fprintf(stdout, "\n%s%s\n  never matched: not used yet, or the rule does not say what you meant\n", name, note)
			continue
		}
		blocked := 0
		for _, n := range h.Blocks {
			blocked += n
		}
		fmt.Fprintf(stdout, "\n%s%s\n  matched %d, last %s\n  would have blocked %d, refused by another rule anyway %d\n",
			name, note, h.Matches, h.Last.Local().Format(day), blocked, h.Matches-blocked)
		callers := slices.SortedFunc(maps.Keys(h.Blocks), func(a, b audit.Caller) int {
			return cmp.Or(h.Blocks[b]-h.Blocks[a], strings.Compare(a.User, b.User), strings.Compare(a.Tool, b.Tool))
		})
		for _, c := range callers {
			fmt.Fprintf(stdout, "  %6d  %s  %s\n", h.Blocks[c], c.User, c.Tool)
		}
	}
	return 0
}

func serve(path, level string) error {
	log := ops.Logger(level)
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := gateway.Build(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer rt.Close()
	rt.Start(ctx)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			next, err := config.Load(path)
			if err == nil {
				err = rt.Reload(next)
			}
			if err != nil {
				log.Error("reload failed; keeping the current policy", "err", err)
				continue
			}
			log.Info("policy reloaded")
		}
	}()

	srv := &http.Server{Addr: cfg.Listen, Handler: rt.Handler, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("ubixgate listening", "addr", cfg.Listen, "endpoint", cfg.PublicURL, "version", version.Version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
