package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"go-whois-server/internal/view"
)

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":                    "example.com",
		"  example.com  ":                "example.com",
		"http://example.com":             "example.com",
		"https://example.com/":           "example.com",
		"HTTPS://Example.com/path/x?y#z": "Example.com",
		"example.com/":                   "example.com",
		"example.com/path?q=1":           "example.com",
		"example.com?x":                  "example.com",
		"example.com#frag":               "example.com",
		"example.com.":                   "example.com",
		"example.com:8080":               "example.com",
		"http://example.com:8080/x":      "example.com",
		"http://user:pw@example.com/":    "example.com",
		"ftp://example.com":              "example.com",
		"http:/example.com":              "example.com",
		"http//example.com":              "example.com",
		"https:example.com":              "example.com",
		"//example.com/":                 "example.com",
		"1.1.1.1":                        "1.1.1.1",
		"http://1.1.1.1/":                "1.1.1.1",
		"1.1.1.1:53":                     "1.1.1.1",
		"2001:db8::1":                    "2001:db8::1",
		"[2001:db8::1]":                  "2001:db8::1",
		"http://[2001:db8::1]:8080/":     "2001:db8::1",
		"AS13335":                        "AS13335",
		"13335":                          "13335",
		"":                               "",
		"http://":                        "",
	}
	for in, want := range cases {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// The handlers must hand the cleaned target to the service, so
// "http://example.com/" is looked up as "example.com".
func TestHandlers_NormalizeURLTargets(t *testing.T) {
	var last atomic.Value
	svc := &fakeService{
		respond: func(_ context.Context, target string, _ bool) (*CachedResult, bool, error) {
			last.Store(target)
			return &CachedResult{Raw: "ok", Source: view.SourceWHOIS}, false, nil
		},
		reloadFn: func(_ context.Context, target string, _ bool) (*CachedResult, error) {
			last.Store(target)
			return &CachedResult{Raw: "ok", Source: view.SourceWHOIS}, nil
		},
	}
	_, mux := newTestHandlers(t, svc)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/whois?domain=" + url.QueryEscape("http://example.com/")},
		{http.MethodGet, "/whois?domain=" + url.QueryEscape("https://www.example.com/a/b?c=d")},
		{http.MethodGet, "/whois/domain/" + url.PathEscape("http://example.com/")},
		{http.MethodGet, "/whois?domain=example.com%2F"},
		{http.MethodPost, "/cache/reload?domain=" + url.QueryEscape("https://example.com/")},
	} {
		last.Store("")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, nil))
		if rr.Code != http.StatusOK {
			t.Errorf("%s %s: status %d, body %s", tc.method, tc.path, rr.Code, rr.Body.String())
			continue
		}
		got, _ := last.Load().(string)
		if got != "example.com" && got != "www.example.com" {
			t.Errorf("%s %s: service got %q, want example.com", tc.method, tc.path, got)
		}
	}
}
