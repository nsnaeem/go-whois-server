package rdap

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/openrdap/rdap/bootstrap"
)

// fakeRDAP serves an IANA-style dns.json bootstrap file plus a
// domain endpoint, so Client can be exercised without the network.
func fakeRDAP(t *testing.T, domainHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/bootstrap/dns.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"version":"1.0","publication":"2024-01-01T00:00:00Z","services":[[["test"],["%s/rdap/"]]]}`, srv.URL)
	})
	mux.HandleFunc("/rdap/domain/", domainHandler)
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func okDomain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/rdap+json")
	fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.test"}`)
}

func newTestClient(t *testing.T, srv *httptest.Server, timeout time.Duration) *Client {
	t.Helper()
	base, err := url.Parse(srv.URL + "/bootstrap/")
	if err != nil {
		t.Fatal(err)
	}
	return newClient(timeout, &bootstrap.Client{BaseURL: base}, nil)
}

// TestClient_ConcurrentLookups is meant to be run with -race: a single
// Client is shared by every HTTP request in the server.
func TestClient_ConcurrentLookups(t *testing.T) {
	srv := fakeRDAP(t, okDomain)
	c := newTestClient(t, srv, 5*time.Second)

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, _, err := c.Lookup(context.Background(), "example.test")
			if err != nil {
				errs <- err
				return
			}
			if d.LDHName != "example.test" {
				errs <- fmt.Errorf("LDHName = %q", d.LDHName)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestClient_HonoursTimeout verifies the configured timeout bounds the
// whole call (openrdap's own default is 30s).
func TestClient_HonoursTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := fakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	c := newTestClient(t, srv, 200*time.Millisecond)

	start := time.Now()
	_, _, err := c.Lookup(context.Background(), "example.test")
	if err == nil {
		t.Fatal("err = nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Lookup took %v, want ~200ms", elapsed)
	}
}

func TestClient_NotFound(t *testing.T) {
	srv := fakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	c := newTestClient(t, srv, 5*time.Second)
	_, _, err := c.Lookup(context.Background(), "missing.test")
	if !IsNotFound(err) {
		t.Fatalf("err = %v, want IsNotFound", err)
	}
}
