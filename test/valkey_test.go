package test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ubixsys/ubixgate/internal/limit"
)

// TestValkey runs the shared call limit against a real Valkey (bin/ci/valkey.sh).
func TestValkey(t *testing.T) {
	addr := os.Getenv("VALKEY_ADDR")
	if addr == "" {
		t.Skip("VALKEY_ADDR not set; run bin/ci/valkey.sh")
	}
	s := &limit.Redis{Addr: addr, Username: "gate", Password: os.Getenv("VALKEY_PASSWORD"),
		Prefix: "gw:", Timeout: time.Second, Backoff: time.Second}
	for want := int64(1); want <= 3; want++ {
		if n, err := s.Count("alice@example.com"); err != nil || n != want {
			t.Fatalf("call %d: n=%d err=%v", want, n, err)
		}
	}
	if n, err := s.Count("bob smith\r\n:1"); err != nil || n != 1 {
		t.Fatalf("odd user name: n=%d err=%v", n, err)
	}
	bad := &limit.Redis{Addr: addr, Username: "gate", Password: "not-the-password",
		Prefix: "gw:", Timeout: time.Second, Backoff: time.Second}
	if _, err := bad.Count("alice@example.com"); err == nil || strings.Contains(err.Error(), "not-the-password") {
		t.Errorf("wrong password: err = %v", err)
	}
	other := &limit.Redis{Addr: addr, Username: "gate", Password: os.Getenv("VALKEY_PASSWORD"),
		Prefix: "elsewhere:", Timeout: time.Second, Backoff: time.Second}
	if _, err := other.Count("alice@example.com"); err == nil {
		t.Error("a key outside the user's allowed prefix was counted")
	}
}
