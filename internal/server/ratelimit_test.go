package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestRateLimiter_BurstThenRefill(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newRateLimiter(60, 3) // 1 token/second, burst 3
	l.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")

	for i := 0; i < 3; i++ {
		if ok, _ := l.allow(ip); !ok {
			t.Fatalf("request %d denied within burst", i+1)
		}
	}
	ok, wait := l.allow(ip)
	if ok {
		t.Fatal("4th request allowed, want denied")
	}
	if wait <= 0 || wait > time.Second {
		t.Errorf("wait = %v, want (0, 1s]", wait)
	}
	if ok, _ := l.allow(netip.MustParseAddr("192.0.2.2")); !ok {
		t.Error("other IP denied; buckets must be per client")
	}
	now = now.Add(time.Second)
	if ok, _ := l.allow(ip); !ok {
		t.Error("request denied after refill interval")
	}
}

func TestRateLimiter_IPv6GroupedBy64(t *testing.T) {
	l := newRateLimiter(60, 1)
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:2::1")); !ok {
		t.Fatal("first request denied")
	}
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:2::ffff")); ok {
		t.Error("same /64 got a fresh bucket")
	}
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:3::1")); !ok {
		t.Error("different /64 denied")
	}
}

func TestRateLimiter_PrunesIdleBuckets(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newRateLimiter(60, 2)
	l.now = func() time.Time { return now }
	for i := 0; i < 50; i++ {
		l.allow(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
	}
	now = now.Add(10 * time.Minute)
	l.allow(netip.MustParseAddr("10.1.1.1"))
	if got := len(l.buckets); got != 1 {
		t.Errorf("buckets = %d after idle period, want 1", got)
	}
}

func TestRateLimit_Middleware(t *testing.T) {
	h := &Handlers{Service: allowedService(), RateLimitPerMinute: 60, RateLimitBurst: 2}
	h.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := http.NewServeMux()
	h.Routes(mux)

	for i := 0; i < 2; i++ {
		if rec := doRequest(mux, http.MethodGet, "/whois?domain=example.com", "198.51.100.7:1234"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i+1, rec.Code)
		}
	}
	rec := doRequest(mux, http.MethodGet, "/whois?domain=example.com", "198.51.100.7:1234")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra < 1 {
		t.Errorf("Retry-After = %q, want >= 1", rec.Header().Get("Retry-After"))
	}
	if rec := doRequest(mux, http.MethodGet, "/healthz", "198.51.100.7:1234"); rec.Code != http.StatusOK {
		t.Errorf("/healthz status = %d, want 200 (never rate limited)", rec.Code)
	}
}

func TestRateLimit_DisabledByDefault(t *testing.T) {
	h := &Handlers{Service: allowedService(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	mux := http.NewServeMux()
	h.Routes(mux)
	for i := 0; i < 50; i++ {
		if rec := doRequest(mux, http.MethodGet, "/whois?domain=example.com", "198.51.100.7:1234"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i+1, rec.Code)
		}
	}
}

func TestReloadCooldown_PrunesStaleKeys(t *testing.T) {
	h := &Handlers{ReloadMinInterval: time.Minute}
	base := time.Unix(1_000_000, 0)
	h.now = func() time.Time { return base }
	for i := 0; i < 100; i++ {
		h.checkAndReserveReload("d" + strconv.Itoa(i) + ".com")
	}
	base = base.Add(2 * time.Minute)
	h.checkAndReserveReload("fresh.com")
	if got := len(h.lastReloadByKey); got != 1 {
		t.Errorf("lastReloadByKey has %d entries, want 1", got)
	}
}
