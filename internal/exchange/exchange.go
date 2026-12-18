// Package exchange gets a token for an upstream by exchanging the caller's own token at
// the identity provider that issued it (RFC 8693). The caller's token goes to that
// provider and nowhere else; the upstream sees only the token issued for it.
package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ubixsys/ubixgate/internal/config"
	"github.com/ubixsys/ubixgate/internal/secrets"
)

// skew is how long before expiry a cached token is replaced.
const skew = 30 * time.Second

// refused are the provider's answers that mean "not for this caller": the call is
// denied. Any other failure is an outage.
var refused = map[string]bool{"invalid_grant": true, "access_denied": true, "invalid_target": true}

// Client exchanges tokens for one upstream and caches the results per user.
type Client struct {
	cfg    *config.Exchange
	secret func(context.Context) (string, error) // the client secret, from Vault
	hc     *http.Client
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]*entry
}

type entry struct {
	ready   chan struct{}
	token   string
	expires time.Time
	err     error
}

// New returns a client that reads its client secret through creds. Redirects from the
// token endpoint are not followed: the caller's token goes to that URL and no other.
func New(cfg *config.Exchange, creds *secrets.Cache, base http.RoundTripper) *Client {
	sec := &config.Credential{Path: cfg.ClientSecret.Path, Field: cfg.ClientSecret.Field, Format: "{value}", TTL: time.Minute}
	hc := &http.Client{Transport: base, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{cfg: cfg, hc: hc, now: time.Now, cache: map[string]*entry{},
		secret: func(ctx context.Context) (string, error) { return creds.Get(ctx, sec) }}
}

// Token returns a token for the upstream naming user, exchanged for subject, the
// caller's own token, which expires at exp. A cached token never outlives exp. One
// exchange runs per user at a time; concurrent callers wait for it.
func (c *Client) Token(ctx context.Context, user, subject string, exp time.Time) (string, error) {
	c.mu.Lock()
	e := c.cache[user]
	if e != nil {
		select {
		case <-e.ready:
			if e.err != nil || !c.now().Before(e.expires) {
				e = nil
			}
		default:
		}
	}
	if e == nil {
		if len(c.cache) > 1000 {
			c.sweep()
		}
		e = &entry{ready: make(chan struct{})}
		c.cache[user] = e
		c.mu.Unlock()
		var ttl time.Duration
		// Not the caller's context: others may be waiting on this exchange, and one caller
		// going away must not fail theirs. The exchange has its own timeout.
		e.token, ttl, e.err = c.exchange(context.WithoutCancel(ctx), subject)
		e.expires = c.now().Add(ttl - skew)
		if cap := exp.Add(-skew); cap.Before(e.expires) {
			e.expires = cap
		}
		close(e.ready)
	} else {
		c.mu.Unlock()
	}
	select {
	case <-e.ready:
		return e.token, e.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Invalidate drops user's cached token if it is still token, the one the upstream
// refused; a newer one another call already got is kept.
func (c *Client) Invalidate(user, token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.cache[user]; e != nil {
		select {
		case <-e.ready:
			if e.token == token {
				delete(c.cache, user)
			}
		default: // an exchange in flight replaces it anyway
		}
	}
}

func (c *Client) sweep() {
	for u, e := range c.cache {
		select {
		case <-e.ready:
			if e.err != nil || !c.now().Before(e.expires) {
				delete(c.cache, u)
			}
		default:
		}
	}
}

// exchange makes one request to the token endpoint. Errors never carry a token or the
// client secret: only the provider's error code or the transport failure.
func (c *Client) exchange(ctx context.Context, subject string) (string, time.Duration, error) {
	secret, err := c.secret(ctx)
	if err != nil {
		// %v, not %w: the gateway's own secret missing is an outage, never the caller's refusal.
		return "", 0, fmt.Errorf("%w: client secret: %s", secrets.ErrUnavailable, err.Error())
	}
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {subject},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"client_id":            {c.cfg.ClientID},
	}
	for k, v := range map[string]string{"audience": c.cfg.Audience, "resource": c.cfg.Resource, "scope": c.cfg.Scope} {
		if v != "" {
			form.Set(k, v)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("%w: exchange: %w", secrets.ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(secret)) // RFC 6749 2.3.1
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("%w: exchange: %w", secrets.ErrUnavailable, unwrapURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil && resp.StatusCode == http.StatusOK {
		return "", 0, fmt.Errorf("%w: exchange: unreadable answer", secrets.ErrUnavailable)
	}
	switch {
	case resp.StatusCode != http.StatusOK && refused[body.Error]:
		return "", 0, fmt.Errorf("%w: exchange refused: %s", secrets.ErrNoSecret, body.Error)
	case resp.StatusCode != http.StatusOK:
		return "", 0, fmt.Errorf("%w: exchange failed: HTTP %d %s", secrets.ErrUnavailable, resp.StatusCode, safeCode(body.Error))
	case body.AccessToken == "" || !strings.EqualFold(body.TokenType, "bearer"):
		return "", 0, fmt.Errorf("%w: exchange: no bearer access_token in the answer", secrets.ErrUnavailable)
	}
	ttl := time.Duration(body.ExpiresIn) * time.Second
	if body.ExpiresIn <= 0 {
		ttl = time.Minute // a token without a lifetime is never kept for long
	}
	return body.AccessToken, ttl, nil
}

// unwrapURL drops the request URL from a transport error; it holds no secret, but the
// error is logged and the URL adds nothing.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// safeCode keeps an error code only if it looks like one (RFC 6749 error codes are
// printable ASCII), so a hostile answer cannot write into the log.
func safeCode(code string) string {
	if len(code) > 64 || strings.ContainsFunc(code, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return ""
	}
	return code
}
