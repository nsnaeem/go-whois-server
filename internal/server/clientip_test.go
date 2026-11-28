package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"go-whois-server/internal/iprange"
)

func mustSet(t *testing.T, spec string) *iprange.Set {
	t.Helper()
	s, err := iprange.Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestClientAddr(t *testing.T) {
	trusted := mustSet(t, "127.0.0.1,10.0.0.0/8")
	cases := []struct {
		name    string
		trusted *iprange.Set
		remote  string
		xff     []string
		want    string
	}{
		{"no proxies configured ignores XFF", nil, "203.0.113.9:1", []string{"198.51.100.1"}, "203.0.113.9"},
		{"untrusted peer ignores XFF", trusted, "203.0.113.9:1", []string{"198.51.100.1"}, "203.0.113.9"},
		{"trusted peer uses XFF", trusted, "127.0.0.1:1", []string{"198.51.100.1"}, "198.51.100.1"},
		{"spoofed left entries ignored", trusted, "127.0.0.1:1", []string{"6.6.6.6, 198.51.100.1"}, "198.51.100.1"},
		{"skips trusted hops from the right", trusted, "127.0.0.1:1", []string{"198.51.100.1, 10.1.2.3"}, "198.51.100.1"},
		{"multiple XFF headers", trusted, "127.0.0.1:1", []string{"6.6.6.6", "198.51.100.1"}, "198.51.100.1"},
		{"garbage XFF falls back to peer", trusted, "127.0.0.1:1", []string{"not-an-ip"}, "127.0.0.1"},
		{"missing XFF falls back to peer", trusted, "127.0.0.1:1", nil, "127.0.0.1"},
		{"all hops trusted falls back to peer", trusted, "127.0.0.1:1", []string{"10.0.0.5"}, "127.0.0.1"},
		{"ipv6 entry", trusted, "127.0.0.1:1", []string{"2001:db8::1"}, "2001:db8::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handlers{TrustedProxies: tc.trusted}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			got, ok := h.clientAddr(r)
			if !ok || got != netip.MustParseAddr(tc.want) {
				t.Errorf("clientAddr = %v, %v; want %s", got, ok, tc.want)
			}
		})
	}
}

func TestAllowlist_BehindTrustedProxy(t *testing.T) {
	svc := allowedService()
	h := &Handlers{
		Service:        svc,
		Logger:         discardLogger(),
		Allow:          mustSet(t, "198.51.100.1"),
		TrustedProxies: mustSet(t, "127.0.0.1"),
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	req := func(xff string) int {
		r := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := req("198.51.100.1"); code != http.StatusOK {
		t.Errorf("allowed client via proxy: status %d, want 200", code)
	}
	if code := req("203.0.113.50"); code != http.StatusForbidden {
		t.Errorf("other client via proxy: status %d, want 403", code)
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
