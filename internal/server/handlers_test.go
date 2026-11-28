package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/openrdap/rdap"

	whoislib "github.com/likexian/whois"

	"go-whois-server/internal/cache"
	"go-whois-server/internal/iprange"
	"go-whois-server/internal/view"
	whoispkg "go-whois-server/internal/whois"
)

// fakeWhoisLooker satisfies whoispkg.Looker for handler tests.
type fakeWhoisLooker struct {
	respond func(ctx context.Context, target string) (string, error)
	calls   atomic.Int32
	lastArg atomic.Value
}

func (f *fakeWhoisLooker) Lookup(ctx context.Context, target string) (string, error) {
	f.calls.Add(1)
	f.lastArg.Store(target)
	return f.respond(ctx, target)
}

// fakeRDAPLooker satisfies rdappkg.Looker for handler tests.
type fakeRDAPLooker struct {
	respond func(ctx context.Context, target string) (*rdap.Domain, string, error)
	ipFn    func(ctx context.Context, target string) (*rdap.IPNetwork, string, error)
	asFn    func(ctx context.Context, target string) (*rdap.Autnum, string, error)
	calls   atomic.Int32
}

func (f *fakeRDAPLooker) Lookup(ctx context.Context, target string) (*rdap.Domain, string, error) {
	f.calls.Add(1)
	return f.respond(ctx, target)
}

func (f *fakeRDAPLooker) LookupIP(ctx context.Context, target string) (*rdap.IPNetwork, string, error) {
	if f.ipFn == nil {
		return nil, "", fmt.Errorf("fakeRDAPLooker: LookupIP not configured")
	}
	return f.ipFn(ctx, target)
}

func (f *fakeRDAPLooker) LookupAutnum(ctx context.Context, target string) (*rdap.Autnum, string, error) {
	if f.asFn == nil {
		return nil, "", fmt.Errorf("fakeRDAPLooker: LookupAutnum not configured")
	}
	return f.asFn(ctx, target)
}

// fakeService satisfies LookupService for handler tests. It bypasses the
// real cache so tests are deterministic.
type fakeService struct {
	respond        func(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	ipFn           func(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	asFn           func(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	reloadFn       func(ctx context.Context, target string, wantParsed bool) (*CachedResult, error)
	calls          atomic.Int32
	lastWantParsed atomic.Bool
}

func (f *fakeService) Lookup(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	f.calls.Add(1)
	f.lastWantParsed.Store(wantParsed)
	return f.respond(ctx, target, wantParsed)
}

func (f *fakeService) LookupIP(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	if f.ipFn == nil {
		return nil, false, fmt.Errorf("fakeService: LookupIP not configured")
	}
	return f.ipFn(ctx, target, wantParsed)
}

func (f *fakeService) LookupAutnum(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	if f.asFn == nil {
		return nil, false, fmt.Errorf("fakeService: LookupAutnum not configured")
	}
	return f.asFn(ctx, target, wantParsed)
}

func (f *fakeService) Reload(ctx context.Context, target string, wantParsed bool) (*CachedResult, error) {
	if f.reloadFn != nil {
		return f.reloadFn(ctx, target, wantParsed)
	}
	if f.respond != nil {
		res, _, err := f.respond(ctx, target, wantParsed)
		return res, err
	}
	return nil, fmt.Errorf("fakeService: Reload not configured")
}

func newTestHandlers(t *testing.T, svc LookupService) (*Handlers, *http.ServeMux) {
	t.Helper()
	h := &Handlers{Service: svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	mux := http.NewServeMux()
	h.Routes(mux)
	return h, mux
}

func TestHealth(t *testing.T) {
	_, mux := newTestHandlers(t, &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		t.Fatal("service should not be called for /healthz")
		return nil, false, nil
	}})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" {
		t.Fatalf("body = %v, want status=ok", body)
	}
}

func TestReloadCache_OK(t *testing.T) {
	svc := &fakeService{reloadFn: func(_ context.Context, target string, wantParsed bool) (*CachedResult, error) {
		if target != "example.com" {
			t.Fatalf("target = %q, want example.com", target)
		}
		if !wantParsed {
			t.Fatal("wantParsed = false, want true")
		}
		return &CachedResult{
			Raw:    "Domain Name: EXAMPLE.COM\n",
			Parsed: &whoisparser.WhoisInfo{Domain: &whoisparser.Domain{Name: "example", Extension: "com"}},
			Source: view.SourceWHOIS,
		}, nil
	}}
	h := &Handlers{
		Service:           svc,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ReloadMinInterval: 30 * time.Minute,
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	req := httptest.NewRequest(http.MethodPost, "/cache/reload?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Reloaded bool `json:"reloaded"`
		Result   *struct {
			Domain string `json:"domain"`
			Cached bool   `json:"cached"`
		} `json:"result"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.Reloaded {
		t.Fatal("reloaded = false, want true")
	}
	if body.Result == nil {
		t.Fatal("result is nil")
	}
	if body.Result.Domain != "example.com" {
		t.Fatalf("result.domain = %q, want example.com", body.Result.Domain)
	}
	if body.Result.Cached {
		t.Fatal("result.cached = true, want false")
	}
}

func TestReloadCache_MissingDomain(t *testing.T) {
	_, mux := newTestHandlers(t, &fakeService{reloadFn: func(context.Context, string, bool) (*CachedResult, error) {
		t.Fatal("reload should not be called")
		return nil, nil
	}})

	req := httptest.NewRequest(http.MethodPost, "/cache/reload", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}
}

func TestReloadCache_RejectsNonDomainTarget(t *testing.T) {
	_, mux := newTestHandlers(t, &fakeService{reloadFn: func(context.Context, string, bool) (*CachedResult, error) {
		t.Fatal("reload should not be called")
		return nil, nil
	}})

	req := httptest.NewRequest(http.MethodPost, "/cache/reload?domain=1.1.1.1", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}
}

func TestReloadCache_Cooldown(t *testing.T) {
	svc := &fakeService{reloadFn: func(context.Context, string, bool) (*CachedResult, error) {
		return &CachedResult{
			Raw:    "Domain Name: EXAMPLE.COM\n",
			Parsed: &whoisparser.WhoisInfo{Domain: &whoisparser.Domain{Name: "example", Extension: "com"}},
			Source: view.SourceWHOIS,
		}, nil
	}}
	h := &Handlers{
		Service:           svc,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ReloadMinInterval: time.Hour,
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	req1 := httptest.NewRequest(http.MethodPost, "/cache/reload?domain=example.com", nil)
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200; body = %s", rr1.Code, rr1.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodPost, "/cache/reload?domain=example.com", nil)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429; body = %s", rr2.Code, rr2.Body.String())
	}
	if rr2.Header().Get("Retry-After") == "" {
		t.Fatal("Retry-After header is empty")
	}
	var body map[string]any
	if err := json.NewDecoder(rr2.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "reload is on cooldown" {
		t.Fatalf("error = %v, want reload is on cooldown", body["error"])
	}
}

func TestWhois_DefaultsToJSON(t *testing.T) {
	svc := &fakeService{respond: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		if target != "example.com" {
			t.Fatalf("target = %q, want example.com", target)
		}
		return &CachedResult{
			Raw:    "Domain Name: EXAMPLE.COM\n",
			Parsed: &whoisparser.WhoisInfo{Domain: &whoisparser.Domain{Name: "example", Extension: "com"}},
			Source: view.SourceWHOIS,
		}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body struct {
		Domain string    `json:"domain"`
		Source string    `json:"source"`
		Cached bool      `json:"cached"`
		Raw    string    `json:"raw"`
		Info   *viewInfo `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Domain != "example.com" {
		t.Errorf("Domain = %q, want example.com", body.Domain)
	}
	if body.Source != "whois" {
		t.Errorf("Source = %q, want whois", body.Source)
	}
	if body.Cached {
		t.Errorf("Cached = true, want false on first call")
	}
	if body.Raw == "" {
		t.Error("Raw is empty")
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.DomainName != "example.com" {
		t.Errorf("Info.DomainName = %q, want example.com", body.Info.DomainName)
	}
}

// viewInfo mirrors view.Info for handler tests; declared here to keep
// the test file free of the view package's import cycle.
type viewInfo struct {
	DomainName string `json:"domain_name"`
}

func TestWhois_RDAPResponse(t *testing.T) {
	rdapJSON := `{"ldhName":"iana.info","status":["client transfer prohibited"],"nameservers":[{"ldhName":"ns1.example"}]}`
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		// In production, the rdap library decodes with its own decoder
		// (rdap: tags). For this test we manually build the struct since
		// encoding/json doesn't understand those tags.
		d := &rdap.Domain{
			LDHName: "iana.info",
			Status:  []string{"client transfer prohibited"},
			Nameservers: []rdap.Nameserver{
				{LDHName: "ns1.example"},
			},
		}
		return &CachedResult{
			Raw:    rdapJSON,
			RDAP:   d,
			Source: view.SourceRDAP,
		}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=iana.info", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Source string    `json:"source"`
		Info   *viewInfo `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Source != "rdap" {
		t.Errorf("Source = %q, want rdap", body.Source)
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.DomainName != "iana.info" {
		t.Errorf("Info.DomainName = %q, want iana.info", body.Info.DomainName)
	}
}

func TestWhois_ReportsCacheHit(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: "raw", Source: view.SourceWHOIS}, true, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var body struct {
		Cached bool `json:"cached"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.Cached {
		t.Errorf("Cached = false, want true")
	}
}

func TestWhois_RawFormat(t *testing.T) {
	const wantRaw = "Domain Name: EXAMPLE.COM\nRegistrar: IANA\n"
	var gotWantParsed atomic.Bool
	svc := &fakeService{respond: func(_ context.Context, _ string, wantParsed bool) (*CachedResult, bool, error) {
		gotWantParsed.Store(wantParsed)
		return &CachedResult{Raw: wantRaw, Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com&format=raw", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	if got := gotWantParsed.Load(); got {
		t.Errorf("wantParsed = true, want false for format=raw (skips parser work)")
	}
	if got := rr.Body.String(); got != wantRaw {
		t.Fatalf("body = %q, want %q", got, wantRaw)
	}
}

func TestWhois_RawFormatRDAP(t *testing.T) {
	// Raw format with RDAP source should return the raw RDAP JSON,
	// not the parsed struct.
	const rdapJSON = `{"ldhName":"iana.info"}`
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: rdapJSON, Source: view.SourceRDAP}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=iana.info&format=raw", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if got := rr.Body.String(); got != rdapJSON {
		t.Errorf("body = %q, want %q", got, rdapJSON)
	}
}

func TestWhois_MissingDomain(t *testing.T) {
	_, mux := newTestHandlers(t, &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		t.Fatal("service should not be called when domain is missing")
		return nil, false, nil
	}})

	req := httptest.NewRequest(http.MethodGet, "/whois", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestWhois_TooLong(t *testing.T) {
	huge := strings.Repeat("a", 254)
	_, mux := newTestHandlers(t, &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		t.Fatal("service should not be called for over-length input")
		return nil, false, nil
	}})

	req := httptest.NewRequest(http.MethodGet, "/whois?domain="+huge, nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestWhois_NotFound(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return nil, false, whoisparser.ErrNotFoundDomain
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=nope.invalid", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body = %s", rr.Code, rr.Body.String())
	}
}

func TestWhois_UpstreamError(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return nil, false, errors.New("network is down")
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body = %s", rr.Code, rr.Body.String())
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "upstream lookup failed" {
		t.Fatalf("error = %q, want %q", body["error"], "upstream lookup failed")
	}
}

func TestWhois_DeadlineExceeded(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return nil, false, context.DeadlineExceeded
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504; body = %s", rr.Code, rr.Body.String())
	}
}

func TestWhois_TrimsDomain(t *testing.T) {
	var got string
	svc := &fakeService{respond: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		got = target
		return &CachedResult{Raw: "raw", Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=%20%20example.com%20%20", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	if got != "example.com" {
		t.Fatalf("service received %q, want %q", got, "example.com")
	}
}

// ---- Tests for the real whoisService using fake lookers ----

// TestWhoisService_CachesLookups wires the real service with fakes (no
// network) to verify the cache + lookup wiring.
func TestWhoisService_CachesLookups(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return `Domain Name: EXAMPLE.COM
Registrar: RESERVED-Internet Assigned Numbers Authority
Domain Status: clientTransferProhibited
Name Server: A.IANA-SERVERS.NET
`, nil
	}}
	resultCache := cache.New[string, *CachedResult](time.Minute)
	defer resultCache.Stop()
	svc := NewLookupService(fl, nil, resultCache, slog.New(slog.NewTextHandler(io.Discard, nil)))

	res, fromCache, err := svc.Lookup(context.Background(), "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Raw == "" {
		t.Fatal("raw is empty")
	}
	if res.Parsed == nil || res.Parsed.Domain == nil {
		t.Fatalf("parsed.Domain = %+v, want non-nil", res.Parsed)
	}
	if res.Parsed.Domain.Extension != "com" {
		t.Errorf("Extension = %q, want com", res.Parsed.Domain.Extension)
	}
	if len(res.Parsed.Domain.Status) == 0 {
		t.Errorf("Status = %v, want at least one entry", res.Parsed.Domain.Status)
	}
	if res.Source != view.SourceWHOIS {
		t.Errorf("Source = %q, want %q", res.Source, view.SourceWHOIS)
	}
	if fromCache {
		t.Error("fromCache = true, want false on first call")
	}
	if got := fl.calls.Load(); got != 1 {
		t.Fatalf("looker called %d times, want 1", got)
	}

	// Second call should hit cache: fromCache=true, looker called 0 more times.
	_, fromCache, err = svc.Lookup(context.Background(), "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if !fromCache {
		t.Error("fromCache = false on second call, want true")
	}
	if got := fl.calls.Load(); got != 1 {
		t.Fatalf("looker called %d times after second call, want 1", got)
	}
}

// TestWhoisService_RawThenParsed verifies that a raw-mode lookup that
// fills the cache doesn't leave later parsed-mode callers without
// parsed fields.
func TestWhoisService_RawThenParsed(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return `Domain Name: EXAMPLE.COM
Registrar: RESERVED-Internet Assigned Numbers Authority
Name Server: A.IANA-SERVERS.NET
`, nil
	}}
	resultCache := cache.New[string, *CachedResult](time.Minute)
	defer resultCache.Stop()
	svc := NewLookupService(fl, nil, resultCache, slog.New(slog.NewTextHandler(io.Discard, nil)))

	raw, _, err := svc.Lookup(context.Background(), "example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if raw.Parsed != nil {
		t.Fatalf("raw-mode lookup parsed the response; want Parsed nil")
	}

	res, fromCache, err := svc.Lookup(context.Background(), "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if !fromCache {
		t.Error("fromCache = false, want true")
	}
	if res.Parsed == nil || res.Parsed.Domain == nil {
		t.Fatalf("Parsed = %+v after raw-mode cache fill, want parsed domain", res.Parsed)
	}
	if got := fl.calls.Load(); got != 1 {
		t.Errorf("looker called %d times, want 1", got)
	}
	if raw.Parsed != nil {
		t.Error("cached value shared with the earlier caller was mutated")
	}
}

func TestWhoisService_PropagatesNotFound(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return "", whoisparser.ErrNotFoundDomain
	}}
	svc := NewLookupService(fl, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, _, err := svc.Lookup(context.Background(), "nope.invalid", true)
	if !whoispkg.IsNotFound(err) {
		t.Fatalf("err = %v, want IsNotFound", err)
	}
}

// TestWhoisService_FallsBackToRDAP verifies that ErrWhoisServerNotFound
// from WHOIS triggers a single RDAP lookup.
func TestWhoisService_FallsBackToRDAP(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return "", whoislib.ErrWhoisServerNotFound
	}}
	rl := &fakeRDAPLooker{respond: func(_ context.Context, target string) (*rdap.Domain, string, error) {
		if target != "example.info" {
			t.Errorf("RDAP target = %q, want example.info", target)
		}
		var d rdap.Domain
		if err := json.Unmarshal([]byte(`{"ldhName":"example.info","status":["active"]}`), &d); err != nil {
			t.Fatal(err)
		}
		return &d, `{"ldhName":"example.info","status":["active"]}`, nil
	}}
	svc := NewLookupService(fl, rl, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	res, fromCache, err := svc.Lookup(context.Background(), "example.info", true)
	if err != nil {
		t.Fatal(err)
	}
	if fromCache {
		t.Error("fromCache = true, want false")
	}
	if res.Source != view.SourceRDAP {
		t.Errorf("Source = %q, want %q", res.Source, view.SourceRDAP)
	}
	if res.RDAP == nil {
		t.Fatal("RDAP is nil")
	}
	if res.RDAP.LDHName != "example.info" {
		t.Errorf("RDAP.LDHName = %q, want example.info", res.RDAP.LDHName)
	}
	if res.Parsed != nil {
		t.Errorf("Parsed should be nil for RDAP source, got %+v", res.Parsed)
	}
	if fl.calls.Load() != 1 {
		t.Errorf("whois calls = %d, want 1", fl.calls.Load())
	}
	if rl.calls.Load() != 1 {
		t.Errorf("rdap calls = %d, want 1", rl.calls.Load())
	}
}

// TestWhoisService_BothSourcesFail verifies that if WHOIS returns
// ErrWhoisServerNotFound AND RDAP fails, the WHOIS error surfaces (so
// callers see the same condition as before the fallback).
func TestWhoisService_BothSourcesFail(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return "", whoislib.ErrWhoisServerNotFound
	}}
	rl := &fakeRDAPLooker{respond: func(context.Context, string) (*rdap.Domain, string, error) {
		return nil, "", fmt.Errorf("rdap: network error")
	}}
	svc := NewLookupService(fl, rl, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, _, err := svc.Lookup(context.Background(), "foo.invalid", true)
	if err == nil {
		t.Fatal("err = nil, want error")
	}
	if !errors.Is(err, whoislib.ErrWhoisServerNotFound) {
		t.Errorf("err = %v, want it to surface ErrWhoisServerNotFound", err)
	}
}

// TestWhoisService_RDAPNotFound verifies that an RDAP ObjectDoesNotExist
// maps to a not-found error so the HTTP layer returns 404.
func TestWhoisService_RDAPNotFound(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return "", whoislib.ErrWhoisServerNotFound
	}}
	rl := &fakeRDAPLooker{respond: func(context.Context, string) (*rdap.Domain, string, error) {
		return nil, "", &rdap.ClientError{Type: rdap.ObjectDoesNotExist, Text: "no such"}
	}}
	svc := NewLookupService(fl, rl, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, _, err := svc.Lookup(context.Background(), "nope.info", true)
	if !whoispkg.IsNotFound(err) {
		t.Fatalf("err = %v, want IsNotFound", err)
	}
}

// TestWhoisService_FallsBackToRDAP_OnTransportError verifies that WHOIS
// transport/DNS errors trigger RDAP fallback for domain targets.
func TestWhoisService_FallsBackToRDAP_OnTransportError(t *testing.T) {
	fl := &fakeWhoisLooker{respond: func(context.Context, string) (string, error) {
		return "", errors.New("whois: connect to whois server failed: dial tcp: lookup whois.spaceship.com on 8.8.8.8:53: no such host")
	}}
	rl := &fakeRDAPLooker{respond: func(_ context.Context, target string) (*rdap.Domain, string, error) {
		if target != "ogitor.com" {
			t.Errorf("RDAP target = %q, want ogitor.com", target)
		}
		var d rdap.Domain
		if err := json.Unmarshal([]byte(`{"ldhName":"ogitor.com","status":["active"]}`), &d); err != nil {
			t.Fatal(err)
		}
		return &d, `{"ldhName":"ogitor.com","status":["active"]}`, nil
	}}
	svc := NewLookupService(fl, rl, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	res, _, err := svc.Lookup(context.Background(), "ogitor.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != view.SourceRDAP {
		t.Fatalf("Source = %q, want %q", res.Source, view.SourceRDAP)
	}
	if rl.calls.Load() != 1 {
		t.Errorf("rdap calls = %d, want 1", rl.calls.Load())
	}
}

// Sanity check: the WHOIS Validate helper rejects empty input before we hit
// the network.
func TestValidate(t *testing.T) {
	if err := whoispkg.Validate(""); err == nil {
		t.Error("Validate(\"\") = nil, want error")
	}
	if err := whoispkg.Validate("   "); err == nil {
		t.Error("Validate(\"   \") = nil, want error")
	}
	if err := whoispkg.Validate(strings.Repeat("a", 254)); err == nil {
		t.Error("Validate(254 chars) = nil, want error")
	}
	if err := whoispkg.Validate("example.com"); err != nil {
		t.Errorf("Validate(example.com) = %v, want nil", err)
	}
	// Control characters and inner whitespace would be written verbatim
	// to the WHOIS socket (the upstream client sends target+"\r\n").
	for _, bad := range []string{
		"example.com\r\nfoo",
		"example.com\nfoo",
		"example.com\x00",
		"exa mple.com",
		"example.com\tfoo",
		"example.com\u2028foo",
	} {
		if err := whoispkg.Validate(bad); err == nil {
			t.Errorf("Validate(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{"münchen.de", "2001:db8::1", "AS15169", " example.com "} {
		if err := whoispkg.Validate(good); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", good, err)
		}
	}
}

func TestWhois_RejectsCRLFInjection(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: "x", Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)
	for _, target := range []string{
		"/whois?domain=example.com%0D%0Aanything",
		"/whois/domain/example.com%0D%0Aanything",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, rec.Code)
		}
	}
	if got := svc.calls.Load(); got != 0 {
		t.Errorf("service called %d times, want 0", got)
	}
}

// ---- Allow-list middleware tests ----

// allowedService returns a 200 for any request.
func allowedService() *fakeService {
	return &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: "ok", Source: view.SourceWHOIS}, false, nil
	}}
}

func newAllowlistHandlers(t *testing.T, allow *iprange.Set) (*http.ServeMux, *fakeService) {
	t.Helper()
	svc := allowedService()
	h := &Handlers{
		Service: svc,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Allow:   allow,
	}
	mux := http.NewServeMux()
	h.Routes(mux)
	return mux, svc
}

func doRequest(mux *http.ServeMux, method, target, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remoteAddr
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestAllowlist_AllowsConfiguredIP(t *testing.T) {
	allow, err := iprange.Parse("127.0.0.1,10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	mux, svc := newAllowlistHandlers(t, allow)

	rr := doRequest(mux, "GET", "/whois?domain=example.com", "127.0.0.1:54321")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	if svc.calls.Load() != 1 {
		t.Errorf("service called %d times, want 1", svc.calls.Load())
	}
}

func TestAllowlist_DeniesOtherIP(t *testing.T) {
	allow, err := iprange.Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	mux, svc := newAllowlistHandlers(t, allow)

	rr := doRequest(mux, "GET", "/whois?domain=example.com", "203.0.113.42:54321")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", rr.Code, rr.Body.String())
	}
	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "forbidden" {
		t.Errorf("error = %q, want \"forbidden\"", body["error"])
	}
	if svc.calls.Load() != 0 {
		t.Errorf("service called %d times, want 0 (denied before handler)", svc.calls.Load())
	}
}

func TestAllowlist_DisabledWhenUnset(t *testing.T) {
	cases := map[string]*iprange.Set{
		"nil": nil,
		"empty": func() *iprange.Set {
			s, err := iprange.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			return s
		}(),
	}
	for name, allow := range cases {
		t.Run(name, func(t *testing.T) {
			mux, svc := newAllowlistHandlers(t, allow)
			rr := doRequest(mux, "GET", "/whois?domain=example.com", "203.0.113.42:54321")
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (no allow-list = unrestricted); body = %s", rr.Code, rr.Body.String())
			}
			if svc.calls.Load() != 1 {
				t.Errorf("service called %d times, want 1", svc.calls.Load())
			}
		})
	}
}

func TestAllowlist_HealthzAlwaysOpen(t *testing.T) {
	allow, err := iprange.Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := newAllowlistHandlers(t, allow)

	// /healthz should pass even when the requester is outside the allow-list.
	rr := doRequest(mux, "GET", "/healthz", "203.0.113.42:54321")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; /healthz must always be reachable", rr.Code)
	}
}

func TestAllowlist_HandlesIPv6RemoteAddr(t *testing.T) {
	allow, err := iprange.Parse("::1")
	if err != nil {
		t.Fatal(err)
	}
	mux, svc := newAllowlistHandlers(t, allow)

	rr := doRequest(mux, "GET", "/whois?domain=example.com", "[::1]:54321")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	if svc.calls.Load() != 1 {
		t.Errorf("service called %d times, want 1", svc.calls.Load())
	}
}

func TestAllowlist_HandlesIPv4MappedIPv6RemoteAddr(t *testing.T) {
	allow, err := iprange.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mux, svc := newAllowlistHandlers(t, allow)

	// Dual-stack listener reports IPv4 client as IPv4-mapped IPv6.
	rr := doRequest(mux, "GET", "/whois?domain=example.com", "[::ffff:127.0.0.1]:54321")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	if svc.calls.Load() != 1 {
		t.Errorf("service called %d times, want 1", svc.calls.Load())
	}
}

// ---- /whois/ip/{ip} route ----

func TestIP_RDAPResponse(t *testing.T) {
	net := &rdap.IPNetwork{
		StartAddress: "1.1.1.0",
		EndAddress:   "1.1.1.255",
		Country:      "AU",
		Remarks: []rdap.Remark{
			{Title: "description", Description: []string{"Routed globally by AS13335/Cloudflare"}},
		},
	}
	svc := &fakeService{ipFn: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		if target != "1.1.1.1" {
			t.Fatalf("target = %q, want 1.1.1.1", target)
		}
		return &CachedResult{
			Raw:    `{"handle":"NET-1-1-1-0-1"}`,
			IPNet:  net,
			Source: view.SourceRDAP,
		}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/ip/1.1.1.1", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Domain string `json:"domain"`
		Source string `json:"source"`
		Info   *struct {
			IP      string `json:"ip"`
			Decimal string `json:"decimal"`
			Route   string `json:"route"`
			ASN     string `json:"asn"`
			Country string `json:"country"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Domain != "1.1.1.1" {
		t.Errorf("Domain = %q", body.Domain)
	}
	if body.Source != "rdap" {
		t.Errorf("Source = %q", body.Source)
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.Decimal != "16843009" {
		t.Errorf("Decimal = %q, want 16843009", body.Info.Decimal)
	}
	if body.Info.Route != "1.1.1.0/24" {
		t.Errorf("Route = %q", body.Info.Route)
	}
	if body.Info.ASN != "AS13335" {
		t.Errorf("ASN = %q, want AS13335", body.Info.ASN)
	}
	if body.Info.Country != "AU" {
		t.Errorf("Country = %q", body.Info.Country)
	}
}

func TestIP_WHOISFallback(t *testing.T) {
	raw := `inetnum:        8.8.8.0 - 8.8.8.255
netname:        GOOGLE
country:        US
org-name:       Google LLC
address:        1600 Amphitheatre Parkway
`
	svc := &fakeService{ipFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/ip/8.8.8.8", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Info *struct {
			IP           string `json:"ip"`
			Decimal      string `json:"decimal"`
			Route        string `json:"route"`
			ISP          string `json:"isp"`
			Organization string `json:"organization"`
			Country      string `json:"country"`
			Address      string `json:"address"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.Route != "8.8.8.0/24" {
		t.Errorf("Route = %q, want 8.8.8.0/24", body.Info.Route)
	}
	if body.Info.ISP != "GOOGLE" {
		t.Errorf("ISP = %q, want GOOGLE", body.Info.ISP)
	}
	if body.Info.Organization != "Google LLC" {
		t.Errorf("Organization = %q, want Google LLC", body.Info.Organization)
	}
	if body.Info.Country != "US" {
		t.Errorf("Country = %q, want US", body.Info.Country)
	}
	if body.Info.Address != "1600 Amphitheatre Parkway" {
		t.Errorf("Address = %q", body.Info.Address)
	}
}

func TestIP_InvalidIP(t *testing.T) {
	svc := &fakeService{ipFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		t.Fatal("service should not be called for invalid IP")
		return nil, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/ip/not-an-ip", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}
}

func TestIP_NotFound(t *testing.T) {
	svc := &fakeService{ipFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return nil, false, whoisparser.ErrNotFoundDomain
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/ip/203.0.113.99", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body = %s", rr.Code, rr.Body.String())
	}
}

func TestIP_RawFormat(t *testing.T) {
	svc := &fakeService{ipFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: "raw whois text", Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/ip/1.1.1.1?format=raw", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	if got := rr.Body.String(); got != "raw whois text" {
		t.Errorf("body = %q", got)
	}
}

// ---- /whois/as/{as} route ----

func TestASN_RDAPResponse(t *testing.T) {
	a := &rdap.Autnum{
		Name:    "GOOGLE",
		Country: "US",
	}
	svc := &fakeService{asFn: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		if target != "AS15169" {
			t.Fatalf("target = %q, want AS15169", target)
		}
		return &CachedResult{
			Raw:    `{"handle":"AS15169"}`,
			Autnum: a,
			Source: view.SourceRDAP,
		}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/as/AS15169", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Source string `json:"source"`
		Info   *struct {
			ASN     string `json:"asn"`
			ISP     string `json:"isp"`
			Country string `json:"country"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Source != "rdap" {
		t.Errorf("Source = %q", body.Source)
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.ASN != "AS15169" {
		t.Errorf("ASN = %q", body.Info.ASN)
	}
	if body.Info.ISP != "GOOGLE" {
		t.Errorf("ISP = %q, want GOOGLE", body.Info.ISP)
	}
	if body.Info.Country != "US" {
		t.Errorf("Country = %q", body.Info.Country)
	}
}

func TestASN_WHOISFallback(t *testing.T) {
	raw := `ASNumber:       15169
ASName:         GOOGLE
OrgName:        Google LLC
Address:        1600 Amphitheatre Parkway
City:           Mountain View
StateProv:      CA
PostalCode:     94043
Country:        US
`
	svc := &fakeService{asFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/as/AS15169", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Info *struct {
			ASN       string `json:"asn"`
			ISP       string `json:"isp"`
			Country   string `json:"country"`
			City      string `json:"city"`
			Address   string `json:"address"`
			PostalZip string `json:"postal_zip"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Info == nil {
		t.Fatal("Info is nil")
	}
	if body.Info.ISP != "GOOGLE" {
		t.Errorf("ISP = %q, want GOOGLE", body.Info.ISP)
	}
	if body.Info.Country != "US" {
		t.Errorf("Country = %q, want US", body.Info.Country)
	}
	if body.Info.City != "Mountain View" {
		t.Errorf("City = %q", body.Info.City)
	}
	if body.Info.Address != "1600 Amphitheatre Parkway" {
		t.Errorf("Address = %q", body.Info.Address)
	}
	if body.Info.PostalZip != "94043" {
		t.Errorf("PostalZip = %q", body.Info.PostalZip)
	}
}

func TestASN_InvalidASN(t *testing.T) {
	svc := &fakeService{asFn: func(context.Context, string, bool) (*CachedResult, bool, error) {
		t.Fatal("service should not be called for invalid ASN")
		return nil, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/as/abc", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}
}

func TestASN_NumericInput(t *testing.T) {
	svc := &fakeService{asFn: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		if target != "15169" {
			t.Fatalf("target = %q, want 15169", target)
		}
		return &CachedResult{Raw: "ok", Autnum: &rdap.Autnum{}, Source: view.SourceRDAP}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/as/15169", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
}

// ---- Legacy /whois?domain= dispatch ----

func TestLegacyDispatch_IP(t *testing.T) {
	svc := &fakeService{
		respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
			t.Fatal("domain Lookup should not be called for IP target")
			return nil, false, nil
		},
		ipFn: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
			if target != "1.1.1.1" {
				t.Fatalf("target = %q", target)
			}
			return &CachedResult{Raw: "ok", IPNet: &rdap.IPNetwork{Country: "AU"}, Source: view.SourceRDAP}, false, nil
		},
	}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=1.1.1.1", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Info *struct {
			IP string `json:"ip"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Info == nil || body.Info.IP != "1.1.1.1" {
		t.Errorf("Info.IP = %+v, want 1.1.1.1", body.Info)
	}
}

func TestLegacyDispatch_ASN(t *testing.T) {
	svc := &fakeService{
		respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
			t.Fatal("domain Lookup should not be called for ASN target")
			return nil, false, nil
		},
		asFn: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
			if target != "AS15169" {
				t.Fatalf("target = %q", target)
			}
			return &CachedResult{Raw: "ok", Autnum: &rdap.Autnum{Name: "GOOGLE"}, Source: view.SourceRDAP}, false, nil
		},
	}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=AS15169", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Info *struct {
			ISP string `json:"isp"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Info == nil || body.Info.ISP != "GOOGLE" {
		t.Errorf("Info.ISP = %+v, want GOOGLE", body.Info)
	}
}

func TestLegacyDispatch_Domain(t *testing.T) {
	svc := &fakeService{respond: func(context.Context, string, bool) (*CachedResult, bool, error) {
		return &CachedResult{Raw: "ok", Source: view.SourceWHOIS}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois?domain=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
}

// ---- /whois/domain/{domain} route ----

func TestDomain_Route(t *testing.T) {
	svc := &fakeService{respond: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
		if target != "example.com" {
			t.Fatalf("target = %q, want example.com", target)
		}
		return &CachedResult{
			Raw:    "ok",
			Parsed: &whoisparser.WhoisInfo{Domain: &whoisparser.Domain{Name: "example", Extension: "com"}},
			Source: view.SourceWHOIS,
		}, false, nil
	}}
	_, mux := newTestHandlers(t, svc)

	req := httptest.NewRequest(http.MethodGet, "/whois/domain/example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Source string `json:"source"`
		Info   *struct {
			DomainName string `json:"domain_name"`
		} `json:"info"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Info == nil || body.Info.DomainName != "example.com" {
		t.Errorf("Info = %+v", body.Info)
	}
}

// A failed reload must not consume the cooldown, or one upstream blip
// locks the domain out of reloads for the whole interval.
func TestReloadCache_FailureReleasesCooldown(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	svc := &fakeService{reloadFn: func(context.Context, string, bool) (*CachedResult, error) {
		if fail.Load() {
			return nil, errors.New("upstream down")
		}
		return &CachedResult{Raw: "Domain Name: EXAMPLE.COM\n", Source: view.SourceWHOIS}, nil
	}}
	h := &Handlers{Service: svc, Logger: discardLogger(), ReloadMinInterval: time.Hour}
	mux := http.NewServeMux()
	h.Routes(mux)

	if rec := doRequest(mux, http.MethodPost, "/cache/reload?domain=example.com", "192.0.2.1:1"); rec.Code != http.StatusBadGateway {
		t.Fatalf("failing reload: status %d, want 502", rec.Code)
	}
	fail.Store(false)
	if rec := doRequest(mux, http.MethodPost, "/cache/reload?domain=example.com", "192.0.2.1:1"); rec.Code != http.StatusOK {
		t.Fatalf("retry after failure: status %d, want 200", rec.Code)
	}
	if rec := doRequest(mux, http.MethodPost, "/cache/reload?domain=example.com", "192.0.2.1:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("reload after success: status %d, want 429", rec.Code)
	}
}

// A client hanging up is routine; it should not produce warning logs.
// An upstream timeout still should.
func TestHandleLookupErr_CancelVsTimeoutLogging(t *testing.T) {
	for _, tc := range []struct {
		err      error
		wantLogs bool
	}{
		{context.Canceled, false},
		{context.DeadlineExceeded, true},
	} {
		var buf strings.Builder
		h := &Handlers{Logger: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))}
		rec := httptest.NewRecorder()
		h.handleLookupErr(rec, "example.com", tc.err)
		if rec.Code != http.StatusGatewayTimeout {
			t.Errorf("%v: status %d, want 504", tc.err, rec.Code)
		}
		if got := buf.Len() > 0; got != tc.wantLogs {
			t.Errorf("%v: logged at info+ = %v, want %v (%q)", tc.err, got, tc.wantLogs, buf.String())
		}
	}
}
