package dnslookup

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestHost_EmptyForBlank(t *testing.T) {
	if got := Host(context.Background(), ""); got != "" {
		t.Errorf("Host(\"\") = %q, want empty", got)
	}
	if got := Host(context.Background(), "   "); got != "" {
		t.Errorf("Host(\"   \") = %q, want empty", got)
	}
}

func TestHost_EmptyOnLookupError(t *testing.T) {
	orig := lookupFunc
	defer func() { lookupFunc = orig }()
	lookupFunc = func(context.Context, string) ([]string, error) {
		return nil, errors.New("nxdomain")
	}
	if got := Host(context.Background(), "nx.invalid"); got != "" {
		t.Errorf("Host on error = %q, want empty", got)
	}
}

func TestHost_EmptyOnEmptyResult(t *testing.T) {
	orig := lookupFunc
	defer func() { lookupFunc = orig }()
	lookupFunc = func(context.Context, string) ([]string, error) {
		return nil, nil
	}
	if got := Host(context.Background(), "nx.invalid"); got != "" {
		t.Errorf("Host on empty result = %q, want empty", got)
	}
}

func TestHost_PrefersIPv4(t *testing.T) {
	orig := lookupFunc
	defer func() { lookupFunc = orig }()
	lookupFunc = func(context.Context, string) ([]string, error) {
		return []string{"2001:db8::1", "1.2.3.4"}, nil
	}
	got := Host(context.Background(), "example.com")
	if !strings.HasPrefix(got, "1.2.3.4 ") {
		t.Errorf("Host = %q, want IPv4 prefix", got)
	}
}

func TestHost_AcceptsIPv6Only(t *testing.T) {
	orig := lookupFunc
	defer func() { lookupFunc = orig }()
	lookupFunc = func(context.Context, string) ([]string, error) {
		return []string{"2001:db8::1"}, nil
	}
	got := Host(context.Background(), "example.com")
	if !strings.HasPrefix(got, "2001:db8::1 ") {
		t.Errorf("Host = %q, want IPv6 prefix", got)
	}
}

func TestHost_FormatsWithLatency(t *testing.T) {
	orig := lookupFunc
	defer func() { lookupFunc = orig }()
	lookupFunc = func(context.Context, string) ([]string, error) {
		return []string{"1.2.3.4"}, nil
	}
	got := Host(context.Background(), "example.com")
	// Format is "ip (Xms)". We don't assert the precise X.
	if !strings.HasPrefix(got, "1.2.3.4 (") || !strings.HasSuffix(got, "ms)") {
		t.Errorf("Host = %q, want 'ip (Xms)' shape", got)
	}
}
