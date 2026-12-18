// Package upstream connects to the MCP servers behind the gateway, over Streamable HTTP
// or stdio, keeps their tool catalogs, and forwards calls with the upstream's own
// credential attached. The caller's token is never sent: each upstream request is built
// fresh by this package.
package upstream

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/ubixsys/ubixgate/internal/config"
	"github.com/ubixsys/ubixgate/internal/exchange"
	"github.com/ubixsys/ubixgate/internal/ops"
	"github.com/ubixsys/ubixgate/internal/secrets"
	"github.com/ubixsys/ubixgate/internal/version"
)

// Upstream is one connected MCP server.
type Upstream struct {
	cfg      config.Upstream
	creds    *secrets.Cache
	ex       *exchange.Client // set when calls use an exchanged token
	log      *slog.Logger
	onChange func() // called after the tool list changes

	mu       sync.Mutex
	session  *mcp.ClientSession
	tools    []*mcp.Tool
	inflight int
	credExp  time.Time        // stdio: when the credential the process was started with expires
	lease    string           // stdio: the dynamic secret lease the process holds, released when it stops
	users    map[string]*proc // stdio with a per-user credential: each caller's own process
	closed   bool             // set by Close: no more per-user processes start
	closing  int              // per-user processes being stopped, still counted against the limit
}

// proc is one caller's process on a per-user stdio upstream. calls and used are guarded
// by the parent's mu; a process with a call in flight is never stopped.
type proc struct {
	up    *Upstream
	calls int
	used  time.Time
}

// New returns an unconnected upstream. onChange is called whenever its catalog changes.
func New(cfg config.Upstream, creds *secrets.Cache, log *slog.Logger, onChange func()) *Upstream {
	u := &Upstream{cfg: cfg, creds: creds, log: log.With("upstream", cfg.Name), onChange: onChange}
	if cr := cfg.Credential; cr != nil && cr.Exchange != nil {
		u.ex = exchange.New(cr.Exchange, creds, http.DefaultTransport)
	}
	return u
}

// Name is the upstream's configured name, the prefix of its tools.
func (u *Upstream) Name() string { return u.cfg.Name }

// Tools returns the last fetched catalog.
func (u *Upstream) Tools() []*mcp.Tool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.tools
}

// Ready reports whether the upstream is connected and has listed its tools.
func (u *Upstream) Ready() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.session != nil && u.tools != nil
}

// Refresh connects if needed and fetches the tool list.
func (u *Upstream) Refresh(ctx context.Context) error {
	s, err := u.ensure(ctx)
	if err != nil {
		return err
	}
	var tools []*mcp.Tool
	for t, err := range s.Tools(ctx, nil) {
		if err != nil {
			u.drop(s)
			return fmt.Errorf("list tools: %w", err)
		}
		tools = append(tools, t)
	}
	slices.SortFunc(tools, func(a, b *mcp.Tool) int { return strings.Compare(a.Name, b.Name) })
	u.mu.Lock()
	changed := !sameTools(u.tools, tools)
	u.tools = tools
	u.mu.Unlock()
	if changed && u.onChange != nil {
		u.onChange()
	}
	return nil
}

// Call forwards one tool call made for user; params.Name is the upstream's own tool name. Errors
// returned are transport, credential or protocol failures; a tool that ran and failed
// comes back as a result with IsError set. A result that asks for client input is
// returned as is (NeedsInput), for the gateway to decide on.
func (u *Upstream) Call(ctx context.Context, user string, groups []string, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	ctx = context.WithValue(context.WithValue(ctx, callerKey{}, user), groupsKey{}, groups)
	ctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout)
	defer cancel()
	if u.cfg.Transport == "stdio" && u.cfg.Credential != nil && u.cfg.Credential.PerUser() {
		return u.perUser(ctx, user, groups, params)
	}
	if cr := u.cfg.Credential; cr != nil && u.cfg.Transport == "http" {
		// Fetch now so a Vault failure is reported as such, not as a transport error.
		cctx, span := ops.Tracer().Start(ctx, "credential")
		var err error
		if u.ex != nil {
			_, err = exchanged(cctx, u.ex, user)
		} else if cr, err = credFor(cctx, cr); err == nil {
			_, err = u.creds.Get(cctx, cr)
		}
		if err != nil {
			span.SetStatus(codes.Error, "credential_unavailable")
		}
		span.End()
		if err != nil {
			return nil, err
		}
	}
	s, err := u.ensure(ctx)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	u.inflight++
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.inflight--
		u.mu.Unlock()
	}()
	ctx, span := ops.Tracer().Start(ctx, "upstream", trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("ubixgate.server", u.cfg.Name)))
	defer span.End()
	res, err := s.CallTool(ctx, params)
	if err != nil {
		span.SetStatus(codes.Error, "upstream error")
	}
	if errors.Is(err, mcp.ErrConnectionClosed) {
		// The process exited or the connection broke. Not retried, since a tool call may
		// not be idempotent; the next call reconnects.
		u.drop(s)
	}
	return res, err
}

// perUser makes a call in the caller's own process, started with the caller's secret, so
// no process holds two people's credentials. Processes idle past idle_timeout are stopped;
// at max_processes the least recently used idle one makes room, and with none idle the
// call fails rather than wait.
func (u *Upstream) perUser(ctx context.Context, user string, groups []string, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	cr, err := credFor(ctx, u.cfg.Credential)
	if err == nil {
		_, err = u.creds.Get(ctx, cr) // no secret: refused before a process is started
	}
	if err != nil {
		return nil, err
	}
	limit, idle := cmp.Or(u.cfg.MaxProcesses, 10), cmp.Or(u.cfg.IdleTimeout, 10*time.Minute)
	var stop []*Upstream
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil, errors.New("upstream is shutting down")
	}
	lru := ""
	for name, p := range u.users {
		switch {
		case p.calls > 0 || name == user:
		case time.Since(p.used) > idle:
			delete(u.users, name)
			stop = append(stop, p.up)
		case lru == "" || p.used.Before(u.users[lru].used):
			lru = name
		}
	}
	p := u.users[user]
	if p == nil && len(u.users)+u.closing >= limit && lru != "" {
		stop = append(stop, u.users[lru].up)
		delete(u.users, lru)
	}
	// Processes being stopped still count, for other callers. This caller's own are stopped
	// before its process starts, so their places are its to take.
	u.closing += len(stop)
	if p == nil && len(u.users)+u.closing-len(stop) < limit {
		cfg := u.cfg
		cfg.Credential = cr
		p = &proc{up: New(cfg, u.creds, u.log.With("user", user), nil)}
		if u.users == nil {
			u.users = map[string]*proc{}
		}
		u.users[user] = p
	}
	if p != nil {
		p.calls++
	}
	u.mu.Unlock()
	for _, s := range stop { // before the new process starts, so the limit holds
		_ = s.Close()
		u.mu.Lock()
		u.closing--
		u.mu.Unlock()
	}
	if p == nil {
		return nil, fmt.Errorf("all %d per-user processes are busy", limit)
	}
	defer func() {
		u.mu.Lock()
		p.calls--
		p.used = time.Now()
		u.mu.Unlock()
	}()
	return p.up.Call(ctx, user, groups, params)
}

// ensure returns a live session, connecting or restarting as needed.
func (u *Upstream) ensure(ctx context.Context) (*mcp.ClientSession, error) {
	u.mu.Lock()
	if u.closed { // a call that raced Close must not start a process nothing will stop
		u.mu.Unlock()
		return nil, errors.New("upstream is closed")
	}
	s := u.session
	// A stdio process holds its credential in its environment, so a rotated credential
	// needs a restart. Do it only when no call is in flight.
	if s != nil && u.cfg.Transport == "stdio" && u.cfg.Credential != nil &&
		time.Now().After(u.credExp) && u.inflight == 0 {
		u.log.Info("restarting stdio upstream: its credential expired")
		held := u.lease
		u.session, u.lease = nil, ""
		u.mu.Unlock()
		_ = s.Close()
		u.creds.Release(held)
		u.mu.Lock()
		s = nil
	}
	u.mu.Unlock()
	if s != nil {
		return s, nil
	}

	t, credExp, lease, err := u.transport(ctx)
	if err != nil {
		return nil, err
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "ubixgate", Version: version.Version}, &mcp.ClientOptions{
		// The gateway itself answers no sampling, elicitation or roots requests, so an
		// upstream on an older revision, which would send them over this shared
		// connection, is told the client cannot. Newer upstreams see the calling client's
		// own capabilities per call and return their requests in the result instead.
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := u.Refresh(ctx); err != nil {
					u.log.Warn("refresh after tools/list_changed failed", "err", err)
				}
			}()
		},
	})
	s, err = client.Connect(ctx, t, nil)
	if err != nil {
		u.creds.Release(lease)
		return nil, fmt.Errorf("connect: %w", err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != nil { // another caller connected first
		go func() { _ = s.Close(); u.creds.Release(lease) }()
		return u.session, nil
	}
	u.session, u.credExp, u.lease = s, credExp, lease
	u.log.Info("connected", "protocol", protocolOf(s))
	return s, nil
}

func (u *Upstream) transport(ctx context.Context) (mcp.Transport, time.Time, string, error) {
	switch u.cfg.Transport {
	case "http":
		hc := &http.Client{Transport: &credTransport{base: http.DefaultTransport, creds: u.creds, ex: u.ex,
			cred: u.cfg.Credential, fwd: u.cfg.ForwardGroups}}
		return &mcp.StreamableClientTransport{Endpoint: u.cfg.URL, HTTPClient: hc, DisableStandaloneSSE: true}, time.Time{}, "", nil
	case "stdio":
		cmd := exec.Command(u.cfg.Command[0], u.cfg.Command[1:]...)
		// The child gets PATH and HOME, its configured env and its credential, never the
		// gateway's own environment.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
		for k, v := range u.cfg.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		var exp time.Time
		var lease string
		if cr := u.cfg.Credential; cr != nil {
			cr, err := credFor(ctx, cr) // a per-user upstream's catalog process uses catalog_path
			if err != nil {
				return nil, exp, "", err
			}
			v, err := u.creds.Get(ctx, cr)
			if err != nil {
				return nil, exp, "", err
			}
			cmd.Env = append(cmd.Env, cr.Env+"="+v)
			exp, lease = u.creds.Expiry(cr), u.creds.Hold(cr)
		}
		cmd.Stderr = &logWriter{log: u.log}
		return &mcp.CommandTransport{Command: cmd}, exp, lease, nil
	}
	return nil, time.Time{}, "", fmt.Errorf("unknown transport %q", u.cfg.Transport)
}

// drop forgets a broken session so the next use reconnects.
func (u *Upstream) drop(s *mcp.ClientSession) {
	u.mu.Lock()
	held := ""
	if u.session == s {
		u.session, held, u.lease = nil, u.lease, ""
	}
	u.mu.Unlock()
	_ = s.Close()
	u.creds.Release(held)
}

// Close disconnects.
func (u *Upstream) Close() error {
	u.mu.Lock()
	s, held := u.session, u.lease
	u.session, u.lease = nil, ""
	users := u.users
	u.users, u.closed = nil, true
	u.mu.Unlock()
	for _, p := range users {
		_ = p.up.Close()
	}
	if s != nil {
		err := s.Close()
		u.creds.Release(held)
		return err
	}
	return nil
}

// PerUser reports whether calls use the caller's own credential: from a {user} path or
// by token exchange.
func (u *Upstream) PerUser() bool {
	return u.cfg.Credential != nil && (u.cfg.Credential.PerUser() || u.ex != nil)
}

// callerKey marks a context as a tool call made for a user. Call always sets it, and the
// HTTP requests of that call carry the context.
type callerKey struct{}

// groupsKey carries the caller's groups on a call, for forward_groups.
type groupsKey struct{}

// subjectKey carries the caller's own token and its expiry, for token exchange only.
type subjectKey struct{}

type subject struct {
	token string
	exp   time.Time
}

// WithSubject gives a call's context the caller's token, which an exchange credential
// trades at the identity provider. It is never sent to an upstream.
func WithSubject(ctx context.Context, token string, exp time.Time) context.Context {
	return context.WithValue(ctx, subjectKey{}, subject{token, exp})
}

// exchanged is the call's token from ex; a call without the caller's token is refused.
func exchanged(ctx context.Context, ex *exchange.Client, user string) (string, error) {
	sub, ok := ctx.Value(subjectKey{}).(subject)
	if !ok || sub.token == "" {
		return "", fmt.Errorf("%w: no caller token to exchange", secrets.ErrNoSecret)
	}
	return ex.Token(ctx, user, sub.token, sub.exp)
}

// Forwarded is the part of groups this upstream is sent; none without forward_groups.
func (u *Upstream) Forwarded(groups []string) []string {
	if u.cfg.ForwardGroups == nil {
		return nil
	}
	return u.cfg.ForwardGroups.Pick(groups)
}

var userRE = regexp.MustCompile(`^[A-Za-z0-9@._+-]+$`)

// credFor picks the credential for a request: a per-user one for a call, resolved for
// its user, and the catalog one only for requests that are not calls. A user name that
// cannot safely form a path is refused, never mapped to another secret.
func credFor(ctx context.Context, cr *config.Credential) (*config.Credential, error) {
	if !cr.PerUser() && cr.Exchange == nil {
		return cr, nil
	}
	c := *cr
	user, isCall := ctx.Value(callerKey{}).(string)
	switch {
	case !isCall || cr.Exchange != nil: // an exchange call never reads a Vault path
		c.Path = cr.CatalogPath
	case !userRE.MatchString(user) || user == "." || user == "..":
		return nil, fmt.Errorf("%w: user %q cannot name a credential path", secrets.ErrNoSecret, user)
	default:
		c.Path = strings.ReplaceAll(cr.Path, "{user}", user)
	}
	return &c, nil
}

// credTransport attaches the upstream's credential to every HTTP request. On a 401 it
// drops the cached credential and retries once with a fresh one, which is safe because
// a rejected request was not executed.
type credTransport struct {
	base  http.RoundTripper
	creds *secrets.Cache
	ex    *exchange.Client
	cred  *config.Credential
	fwd   *config.ForwardGroups
}

func (t *credTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Pass the trace on: W3C trace context only, never the caller's token.
	req = req.Clone(req.Context())
	otel.GetTextMapPropagator().Inject(req.Context(), propagation.HeaderCarrier(req.Header))
	if t.fwd != nil {
		// Only the gateway sets this header, and only on a call, with the allowed groups.
		req.Header.Del(t.fwd.Header)
		groups, _ := req.Context().Value(groupsKey{}).([]string)
		if pick := t.fwd.Pick(groups); len(pick) > 0 {
			req.Header.Set(t.fwd.Header, strings.Join(pick, ","))
		}
	}
	if t.cred == nil {
		return t.base.RoundTrip(req)
	}
	cred, err := credFor(req.Context(), t.cred)
	if err != nil {
		return nil, err
	}
	user, isCall := req.Context().Value(callerKey{}).(string)
	exch := t.ex != nil && isCall
	var sent string // the exchanged token the last attempt sent
	send := func() (*http.Response, error) {
		var v string
		if exch {
			sent, err = exchanged(req.Context(), t.ex, user)
			v = strings.ReplaceAll(cred.Format, "{value}", sent)
		} else {
			v, err = t.creds.Get(req.Context(), cred)
		}
		if err != nil {
			return nil, err
		}
		r := req.Clone(req.Context())
		if req.GetBody != nil {
			if r.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		}
		r.Header.Set(cred.Header, v)
		return t.base.RoundTrip(r)
	}
	resp, err := send()
	if err != nil || resp.StatusCode != http.StatusUnauthorized || (req.Body != nil && req.GetBody == nil) {
		return resp, err
	}
	_ = resp.Body.Close()
	if exch {
		t.ex.Invalidate(user, sent)
	} else {
		t.creds.Invalidate(cred)
	}
	return send()
}

// logWriter sends a stdio upstream's stderr to the gateway's log, line by line.
type logWriter struct{ log *slog.Logger }

func (w *logWriter) Write(p []byte) (int, error) {
	w.log.Debug("stderr", "line", string(trimNL(p)))
	return len(p), nil
}

func trimNL(p []byte) []byte {
	for len(p) > 0 && (p[len(p)-1] == '\n' || p[len(p)-1] == '\r') {
		p = p[:len(p)-1]
	}
	return p
}

func protocolOf(s *mcp.ClientSession) string {
	if r := s.InitializeResult(); r != nil {
		return r.ProtocolVersion
	}
	return ""
}

func sameTools(a, b []*mcp.Tool) bool {
	if len(a) != len(b) || (a == nil) != (b == nil) {
		return false
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}
