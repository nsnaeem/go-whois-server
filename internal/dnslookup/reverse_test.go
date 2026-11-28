package dnslookup

import (
	"context"
	"errors"
	"testing"
)

func TestReverse_EmptyForBlank(t *testing.T) {
	if got := Reverse(context.Background(), ""); got != "" {
		t.Errorf("Reverse(\"\") = %q, want empty", got)
	}
}

func TestReverse_EmptyForInvalidIP(t *testing.T) {
	if got := Reverse(context.Background(), "not-an-ip"); got != "" {
		t.Errorf("Reverse(not-an-ip) = %q, want empty", got)
	}
}

func TestReverse_StripsZoneID(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(_ context.Context, ip string) ([]string, error) {
		if ip != "fe80::1" {
			t.Errorf("lookupAddr called with %q, want %q (zone stripped)", ip, "fe80::1")
		}
		return []string{"host.example.com"}, nil
	}
	got := Reverse(context.Background(), "fe80::1%eth0")
	if got != "host.example.com" {
		t.Errorf("Reverse = %q, want host.example.com", got)
	}
}

func TestReverse_EmptyOnLookupError(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(context.Context, string) ([]string, error) {
		return nil, errors.New("no ptr")
	}
	if got := Reverse(context.Background(), "1.1.1.1"); got != "" {
		t.Errorf("Reverse on error = %q, want empty", got)
	}
}

func TestReverse_EmptyOnEmptyResult(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(context.Context, string) ([]string, error) {
		return nil, nil
	}
	if got := Reverse(context.Background(), "1.1.1.1"); got != "" {
		t.Errorf("Reverse on empty = %q, want empty", got)
	}
}

func TestReverse_ReturnsFirstName(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(context.Context, string) ([]string, error) {
		return []string{"primary.example.com", "secondary.example.com"}, nil
	}
	got := Reverse(context.Background(), "1.1.1.1")
	if got != "primary.example.com" {
		t.Errorf("Reverse = %q, want primary", got)
	}
}
