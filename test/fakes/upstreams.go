package fakes

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TicketArgs are the arguments every tickets tool takes.
type TicketArgs struct {
	Project string `json:"project" jsonschema:"repository the ticket belongs to, like myorg/web"`
	Title   string `json:"title,omitempty" jsonschema:"ticket title"`
	ID      int    `json:"id,omitempty" jsonschema:"ticket number"`
}

// Tickets is a fake ticket tracker served over Streamable HTTP. It refuses any request
// whose Authorization header is not "Bearer <Token>", the credential the gateway
// injects from Vault. It records the headers it saw, so tests can prove the caller's
// own token never arrived.
type Tickets struct {
	Token    string
	Identity string // what the tool replies it is authenticated as
	Versions []string
	Users    map[string]string // personal tokens ("Bearer <token>") to the person they name
	// Validate, if set, also accepts an Authorization value and names its person: tokens
	// a fake IdP issued by exchange.
	Validate func(authorization string) (user string, ok bool)

	calls    []string // who each tool call was authenticated as
	groups   []string // the X-Caller-Groups header each tool call carried
	sessions []string // the MCP session each tool call came on, "" for none

	mu      sync.Mutex
	seen    []http.Header
	refused int
}

// Handler returns the HTTP handler for the MCP endpoint. It is stateless.
func (tk *Tickets) Handler() http.Handler { return tk.handler(tk.Versions, true) }

// SessionHandler serves the same tools on 2025-11-25 with MCP sessions: initialize
// assigns an Mcp-Session-Id that every later request must carry.
func (tk *Tickets) SessionHandler() http.Handler {
	return tk.handler([]string{"2025-11-25"}, false)
}

func (tk *Tickets) handler(versions []string, stateless bool) http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "tickets", Version: "0.0.1"},
		&mcp.ServerOptions{SupportedProtocolVersions: versions})
	reply := func(verb string) mcp.ToolHandlerFor[TicketArgs, any] {
		return func(_ context.Context, req *mcp.CallToolRequest, in TicketArgs) (*mcp.CallToolResult, any, error) {
			who := tk.whoIs(req.Extra.Header.Get("Authorization"))
			tk.mu.Lock()
			tk.calls = append(tk.calls, who)
			tk.groups = append(tk.groups, req.Extra.Header.Get("X-Caller-Groups"))
			tk.sessions = append(tk.sessions, req.Extra.Header.Get("Mcp-Session-Id"))
			tk.mu.Unlock()
			text := fmt.Sprintf("authenticated as %s: %s in %s", who, verb, in.Project)
			if in.Project == "" {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "project is required"}}}, nil, nil
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		}
	}
	mcp.AddTool(s, &mcp.Tool{Name: "ticket_create", Description: "Open a ticket."}, reply("created ticket"))
	mcp.AddTool(s, &mcp.Tool{Name: "ticket_list", Description: "List open tickets."}, reply("listed tickets"))
	mcp.AddTool(s, &mcp.Tool{Name: "ticket_delete", Description: "Delete a ticket."}, reply("deleted ticket"))
	// ticket_close asks the caller to confirm, by elicitation, before it closes anything.
	mcp.AddTool(s, &mcp.Tool{Name: "ticket_close", Description: "Close a ticket after asking."},
		func(_ context.Context, req *mcp.CallToolRequest, in TicketArgs) (*mcp.CallToolResult, any, error) {
			ans, ok := req.Params.InputResponses["confirm"].(*mcp.ElicitResult)
			if !ok {
				asks := mcp.InputRequestMap{
					"confirm": &mcp.ElicitParams{Message: "Close it?", RequestedSchema: map[string]any{"type": "object"}},
				}
				if in.Title == "and summarize" { // a second request, of another kind
					asks["summary"] = &mcp.CreateMessageWithToolsParams{MaxTokens: 10} //nolint:staticcheck // sampling is deprecated in 2026-07-28 but still sent
				}
				return &mcp.CallToolResult{RequestState: "state-for-" + in.Project, InputRequests: asks}, nil, nil
			}
			text := fmt.Sprintf("closed in %s: answer %s, state %s", in.Project, ans.Action, req.Params.RequestState)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: stateless, JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tk.mu.Lock()
		tk.seen = append(tk.seen, r.Header.Clone())
		_, personal := tk.Users[r.Header.Get("Authorization")]
		if tk.Validate != nil && !personal {
			_, personal = tk.Validate(r.Header.Get("Authorization"))
		}
		ok := r.Header.Get("Authorization") == "Bearer "+tk.Token || personal
		if !ok {
			tk.refused++
		}
		tk.mu.Unlock()
		if !ok {
			http.Error(w, "missing or wrong service token", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// CallGroups reports the X-Caller-Groups header of each tool call, in order.
func (tk *Tickets) CallGroups() []string {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return slices.Clone(tk.groups)
}

func (tk *Tickets) whoIs(auth string) string {
	if u, ok := tk.Users[auth]; ok {
		return u
	}
	if tk.Validate != nil {
		if u, ok := tk.Validate(auth); ok {
			return u
		}
	}
	return tk.Identity
}

// Calls reports who each tool call was authenticated as, in order.
func (tk *Tickets) Calls() []string {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return append([]string(nil), tk.calls...)
}

// Sessions reports the MCP session each tool call came on, in order.
func (tk *Tickets) Sessions() []string {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return append([]string(nil), tk.sessions...)
}

// SetToken changes the token the server accepts, as a rotation would.
func (tk *Tickets) SetToken(t string) {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	tk.Token = t
}

// SawHeaderValue reports whether any request carried a header containing s.
func (tk *Tickets) SawHeaderValue(s string) bool {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	for _, h := range tk.seen {
		for _, vs := range h {
			for _, v := range vs {
				if strings.Contains(v, s) {
					return true
				}
			}
		}
	}
	return false
}

// Refused reports how many requests were refused for a bad token.
func (tk *Tickets) Refused() int {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return tk.refused
}

// EnvTool is the name of the stdio fake's tool that reports an environment variable.
const EnvTool = "env_has"

// ServeStdio runs a fake MCP server on stdin and stdout that speaks only 2025-11-25,
// like many stdio servers today. Its tools: "status" (read only), "lane_delete", and
// env_has, which says whether the named environment variable equals a value without
// echoing it.
func ServeStdio(ctx context.Context) error {
	s := mcp.NewServer(&mcp.Implementation{Name: "stdio-fake", Version: "0.0.1"},
		&mcp.ServerOptions{SupportedProtocolVersions: []string{"2025-11-25"}})
	type envArgs struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: EnvTool, Description: "Check an environment variable."},
		func(_ context.Context, _ *mcp.CallToolRequest, in envArgs) (*mcp.CallToolResult, any, error) {
			got, set := os.LookupEnv(in.Name)
			text := fmt.Sprintf("%s set=%v match=%v", in.Name, set, set && got == in.Value)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	type none struct{}
	// ask tries to elicit from the client over the shared stdio connection, as a
	// 2025-11-25 server would, and reports what happened.
	mcp.AddTool(s, &mcp.Tool{Name: "ask", Description: "Ask the client a question."},
		func(ctx context.Context, req *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
			_, err := req.Session.Elicit(ctx, &mcp.ElicitParams{Message: "Sure?", RequestedSchema: map[string]any{"type": "object"}})
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("elicit error: %v", err)}}}, nil, nil
		})
	type waitArgs struct {
		Mark    string `json:"mark"`    // created when the call starts
		Release string `json:"release"` // the call returns once this exists
	}
	mcp.AddTool(s, &mcp.Tool{Name: "wait", Description: "Hold a call open, then report the process ID."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in waitArgs) (*mcp.CallToolResult, any, error) {
			_ = os.WriteFile(in.Mark, nil, 0o600)
			for ctx.Err() == nil {
				if _, err := os.Stat(in.Release); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strconv.Itoa(os.Getpid())}}}, nil, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "pid", Description: "Report the process ID."},
		func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strconv.Itoa(os.Getpid())}}}, nil, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "status", Description: "Report status."},
		func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "all quiet"}}}, nil, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "lane_delete", Description: "Delete a lane."},
		func(context.Context, *mcp.CallToolRequest, none) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "deleted"}}}, nil, nil
		})
	return s.Run(ctx, &mcp.StdioTransport{})
}
