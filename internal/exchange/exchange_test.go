package exchange

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubixsys/ubixgate/internal/config"
	"github.com/ubixsys/ubixgate/internal/secrets"
)

const subjectToken = "caller-subject-token"

// newClient returns a client for an IdP that answers with status and body, counting
// requests and checking what the gateway sent.
func newClient(t *testing.T, status int, body string) (*Client, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		id, secret, _ := r.BasicAuth()
		if id != "gw" || secret != "client-secret" || r.PostFormValue("subject_token") != subjectToken ||
			r.PostFormValue("audience") != "api" || r.PostFormValue("resource") != "" {
			t.Errorf("request: client %q, form %v", id, r.PostForm)
		}
		time.Sleep(10 * time.Millisecond) // let concurrent callers pile up
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Exchange{TokenURL: srv.URL, Audience: "api", ClientID: "gw", Timeout: time.Second}
	c := New(cfg, nil, srv.Client().Transport)
	c.secret = func(context.Context) (string, error) { return "client-secret", nil }
	return c, &n
}

func TestTokenCachedPerUser(t *testing.T) {
	c, n := newClient(t, 200, `{"access_token":"issued","token_type":"bearer","expires_in":300}`)
	exp := time.Now().Add(time.Hour)
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tok, err := c.Token(context.Background(), "carol", subjectToken, exp); err != nil || tok != "issued" {
				t.Errorf("carol: %q %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Errorf("exchanges = %d, want 1 for five concurrent calls", n.Load())
	}
	if _, err := c.Token(context.Background(), "erin", subjectToken, exp); err != nil || n.Load() != 2 {
		t.Errorf("erin: %v, exchanges = %d, want her own", err, n.Load())
	}
	c.Invalidate("carol", "an older token") // a late 401 for a token already replaced
	if _, err := c.Token(context.Background(), "carol", subjectToken, exp); err != nil || n.Load() != 2 {
		t.Errorf("after a stale Invalidate: %v, exchanges = %d, want 2", err, n.Load())
	}
	c.Invalidate("carol", "issued")
	if _, err := c.Token(context.Background(), "carol", subjectToken, exp); err != nil || n.Load() != 3 {
		t.Errorf("after Invalidate: %v, exchanges = %d, want 3", err, n.Load())
	}
}

// A cached token never outlives the caller's own token, nor its own lifetime less the
// skew; a missing lifetime is not "forever".
func TestTokenLifetime(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		exp        time.Duration
	}{
		{"caller token expires soon", `{"access_token":"a","token_type":"Bearer","expires_in":3600}`, 20 * time.Second},
		{"short upstream token", `{"access_token":"a","token_type":"Bearer","expires_in":10}`, time.Hour},
		{"no expires_in", `{"access_token":"a","token_type":"Bearer"}`, time.Hour},
	} {
		c, n := newClient(t, 200, tc.body)
		now := time.Now()
		c.now = func() time.Time { return now }
		exp := now.Add(tc.exp)
		for range 2 {
			if _, err := c.Token(context.Background(), "carol", subjectToken, exp); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if tc.name == "no expires_in" {
				now = now.Add(31 * time.Second) // 60s less the 30s skew
			}
		}
		if n.Load() != 2 {
			t.Errorf("%s: exchanges = %d, want 2 (not cached past its lifetime)", tc.name, n.Load())
		}
	}
}

// A refusal is ErrNoSecret (the call is denied); anything else is only ErrUnavailable
// (an outage). No error text holds the caller's token or the client secret.
func TestTokenErrors(t *testing.T) {
	for _, tc := range []struct {
		status  int
		body    string
		refused bool
	}{
		{400, `{"error":"invalid_grant"}`, true},
		{403, `{"error":"access_denied"}`, true},
		{400, `{"error":"invalid_target"}`, true},
		{401, `{"error":"invalid_client"}`, false},
		{503, `{"error":"temporarily_unavailable"}`, false},
		{500, `not json`, false},
		{200, `not json`, false},
		{200, `{"access_token":"a","token_type":"mac"}`, false},
		{200, `{"token_type":"Bearer","expires_in":60}`, false},
		{400, `{"error":"bad\ncode"}`, false},
	} {
		c, _ := newClient(t, tc.status, tc.body)
		_, err := c.Token(context.Background(), "carol", subjectToken, time.Now().Add(time.Hour))
		if !errors.Is(err, secrets.ErrUnavailable) || errors.Is(err, secrets.ErrNoSecret) != tc.refused {
			t.Errorf("%d %s: err = %v, refused = %v", tc.status, tc.body, err, tc.refused)
		}
		if err != nil && (strings.Contains(err.Error(), subjectToken) || strings.Contains(err.Error(), "client-secret") ||
			strings.Contains(err.Error(), "\n")) {
			t.Errorf("%d %s: error text leaks: %v", tc.status, tc.body, err)
		}
	}
	// The IdP unreachable, and the gateway's own client secret missing, are outages.
	c, _ := newClient(t, 200, `{}`)
	c.cfg.TokenURL = "http://127.0.0.1:1/token"
	if _, err := c.Token(context.Background(), "carol", subjectToken, time.Now().Add(time.Hour)); !errors.Is(err, secrets.ErrUnavailable) || errors.Is(err, secrets.ErrNoSecret) {
		t.Errorf("unreachable: %v", err)
	}
	c, _ = newClient(t, 200, `{}`)
	c.secret = func(context.Context) (string, error) { return "", secrets.ErrNoSecret }
	if _, err := c.Token(context.Background(), "carol", subjectToken, time.Now().Add(time.Hour)); !errors.Is(err, secrets.ErrUnavailable) || errors.Is(err, secrets.ErrNoSecret) {
		t.Errorf("no client secret: %v", err)
	}
}

// A redirect from the token endpoint is an outage, and the caller's token is not
// replayed to where it points.
func TestTokenNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(other.Close)
	c, _ := newClient(t, http.StatusTemporaryRedirect, "")
	c.hc.Transport = http.DefaultTransport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	c.cfg.TokenURL = srv.URL
	_, err := c.Token(context.Background(), "carol", subjectToken, time.Now().Add(time.Hour))
	if !errors.Is(err, secrets.ErrUnavailable) || errors.Is(err, secrets.ErrNoSecret) || elsewhere.Load() != 0 {
		t.Errorf("err = %v, requests elsewhere = %d", err, elsewhere.Load())
	}
}

// One caller giving up does not fail another waiting on the same exchange.
func TestTokenLeaderCancelled(t *testing.T) {
	c, n := newClient(t, 200, `{"access_token":"issued","token_type":"Bearer","expires_in":300}`)
	exp := time.Now().Add(time.Hour)
	leader, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Token(leader, "carol", subjectToken, exp)
		done <- err
	}()
	time.Sleep(2 * time.Millisecond) // the leader's exchange is in flight (the IdP waits 10ms)
	cancel()
	if tok, err := c.Token(context.Background(), "carol", subjectToken, exp); err != nil || tok != "issued" {
		t.Errorf("waiter: %q %v", tok, err)
	}
	if err := <-done; err == nil {
		t.Log("the leader finished before it was cancelled")
	}
	if n.Load() != 1 {
		t.Errorf("exchanges = %d, want 1", n.Load())
	}
}
