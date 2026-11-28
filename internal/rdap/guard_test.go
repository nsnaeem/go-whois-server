package rdap

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-whois-server/internal/netguard"
)

// Both the RDAP queries and the IANA bootstrap fetches must go through the
// guarded client, so redirects to internal hosts are refused.
func TestNewUsesGuardedHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	c := New(2 * time.Second)
	for name, hc := range map[string]*http.Client{"rdap": c.c.HTTP, "bootstrap": c.boot.HTTP} {
		if _, err := hc.Get(srv.URL); !errors.Is(err, netguard.ErrBlocked) {
			t.Errorf("%s client: Get(loopback) err = %v, want netguard.ErrBlocked", name, err)
		}
	}
}
