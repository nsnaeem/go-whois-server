package netguard

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	cases := map[string]bool{
		"1.1.1.1":              true,
		"8.8.8.8":              true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"127.9.9.9":            false,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"169.254.169.254":      false, // cloud metadata
		"100.64.0.1":           false, // carrier-grade NAT
		"0.0.0.0":              false,
		"224.0.0.1":            false,
		"255.255.255.255":      false,
		"::1":                  false,
		"::":                   false,
		"fe80::1":              false,
		"fc00::1":              false,
		"fd12:3456::1":         false,
		"ff02::1":              false,
		"::ffff:127.0.0.1":     false, // IPv4-mapped loopback
		"::ffff:10.0.0.1":      false,
		"::ffff:1.1.1.1":       true,
	}
	for in, want := range cases {
		if got := IsPublic(netip.MustParseAddr(in)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", in, got, want)
		}
	}
}

func listen(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// A referral to a local service must be refused before connecting.
func TestDialerRefusesLoopback(t *testing.T) {
	addr := listen(t)
	_, err := NewDialer(time.Second, 1024).Dial("tcp", addr)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Dial(%s) err = %v, want ErrBlocked", addr, err)
	}
	// Host names are checked after resolution, so "localhost" is refused too.
	_, port, _ := net.SplitHostPort(addr)
	_, err = NewDialer(time.Second, 1024).Dial("tcp", net.JoinHostPort("localhost", port))
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Dial(localhost) err = %v, want ErrBlocked", err)
	}
}

func TestLimitConnStopsAtMax(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		server.Write(bytes.Repeat([]byte("x"), 100))
		server.Close()
	}()
	got, err := io.ReadAll(limitConn(client, 10))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if len(got) != 10 {
		t.Fatalf("read %d bytes, want 10", len(got))
	}
}

func TestLimitConnAllowsSmallReplies(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		server.Write([]byte("small reply"))
		server.Close()
	}()
	got, err := io.ReadAll(limitConn(client, 1024))
	if err != nil || string(got) != "small reply" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestHTTPClientRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("internal"))
	}))
	defer srv.Close()
	_, err := NewHTTPClient(time.Second, 1024).Get(srv.URL)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Get(%s) err = %v, want ErrBlocked", srv.URL, err)
	}
}

type fakeRT struct{ body string }

func (f fakeRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}

func TestLimitBodyStopsAtMax(t *testing.T) {
	rt := limitBody{next: fakeRT{body: strings.Repeat("y", 100)}, max: 10}
	resp, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	if !errors.Is(err, ErrTooLarge) || len(got) != 10 {
		t.Fatalf("read %d bytes, err %v; want 10 bytes and ErrTooLarge", len(got), err)
	}

	rt = limitBody{next: fakeRT{body: "ok"}, max: 10}
	resp, _ = rt.RoundTrip(httptest.NewRequest(http.MethodGet, "/", nil))
	if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "ok" {
		t.Fatalf("small body: got %q, %v", got, err)
	}
}
