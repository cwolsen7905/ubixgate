package limit_test

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ubixsys/ubixgate/internal/limit"
	"github.com/ubixsys/ubixgate/test/fakes"
)

func store(t *testing.T, username, password string) (*fakes.Redis, *limit.Redis) {
	t.Helper()
	srv, err := fakes.NewRedis(username, password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, &limit.Redis{Addr: srv.Addr, Prefix: "gw:", Timeout: 200 * time.Millisecond, Backoff: time.Second}
}

func TestCount(t *testing.T) {
	srv, s := store(t, "gate", "s3cret-pass")
	s.Username, s.Password = "gate", "s3cret-pass"
	for want := int64(1); want <= 3; want++ {
		if n, err := s.Count("alice"); err != nil || n != want {
			t.Fatalf("alice call %d: n=%d err=%v", want, n, err)
		}
	}
	// A user name with spaces, colons and a newline is one key, not a protocol error.
	odd := "bob smith:1\r\nINCR x"
	if n, err := s.Count(odd); err != nil || n != 1 {
		t.Fatalf("odd user: n=%d err=%v", n, err)
	}
	keys := srv.Keys()
	if len(keys) != 2 {
		t.Fatalf("keys = %v, want one per user", keys)
	}
	minute := time.Now().Unix() / 60
	for k, v := range keys {
		if !strings.HasPrefix(k, "gw:limit:") || !strings.HasSuffix(v, " ttl 120") {
			t.Errorf("key %q = %q, want prefix gw:limit: and ttl 120", k, v)
		}
		if !strings.HasSuffix(k, ":"+strconv.FormatInt(minute, 10)) && !strings.HasSuffix(k, ":"+strconv.FormatInt(minute-1, 10)) {
			t.Errorf("key %q does not end in the current minute", k)
		}
	}
	if srv.Conns() != 1 {
		t.Errorf("connections = %d, want one reused", srv.Conns())
	}
}

func TestWrongPassword(t *testing.T) {
	_, s := store(t, "", "right")
	s.Password = "wrong-pass-value"
	_, err := s.Count("alice")
	if err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Fatalf("err = %v, want WRONGPASS", err)
	}
	if strings.Contains(err.Error(), "wrong-pass-value") {
		t.Error("the error carries the password the server echoed")
	}
}

func TestFailures(t *testing.T) {
	t.Run("error reply", func(t *testing.T) {
		srv, s := store(t, "", "")
		srv.SetFail(true)
		if _, err := s.Count("alice"); err == nil {
			t.Fatal("an error reply counted as success")
		}
	})
	t.Run("closed port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		s := &limit.Redis{Addr: addr, Timeout: 200 * time.Millisecond, Backoff: time.Second}
		if _, err := s.Count("alice"); err == nil {
			t.Fatal("no error from a closed port")
		}
	})
	t.Run("slow reply, then back off", func(t *testing.T) {
		srv, s := store(t, "", "")
		srv.SetDelay(time.Second)
		start := time.Now()
		if _, err := s.Count("alice"); err == nil {
			t.Fatal("a reply slower than the timeout counted")
		}
		if d := time.Since(start); d > 600*time.Millisecond {
			t.Errorf("took %v, want about the 200ms timeout", d)
		}
		srv.SetDelay(0)
		if _, err := s.Count("alice"); !errors.Is(err, limit.ErrSkipped) {
			t.Errorf("err = %v, want ErrSkipped while backing off", err)
		}
		conns := srv.Conns()
		time.Sleep(1100 * time.Millisecond)
		if n, err := s.Count("alice"); err != nil || n < 1 {
			t.Fatalf("after the back-off: n=%d err=%v", n, err)
		}
		if srv.Conns() != conns+1 {
			t.Errorf("connections %d, want a fresh one after the failure", srv.Conns())
		}
	})
}
