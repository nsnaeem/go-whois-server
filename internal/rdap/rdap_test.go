package rdap

import (
	"errors"
	"fmt"
	"testing"

	"github.com/openrdap/rdap"
)

func TestIsDomainTarget(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.COM", true},
		{"a.b.c.example.io", true},
		{"  example.com  ", true},
		// IPv4
		{"1.1.1.1", false},
		{"192.168.0.1", false},
		// IPv6
		{"2001:dc7::1", false},
		{"::1", false},
		// ASN
		{"AS15169", false},
		{"as15169", false},
		{"15169", false},
		// Empty / no dot
		{"", false},
		{"localhost", false},
	}
	for _, c := range cases {
		got := IsDomainTarget(c.in)
		if got != c.want {
			t.Errorf("IsDomainTarget(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsNotSupported(t *testing.T) {
	if !IsNotSupported(ErrNotSupported) {
		t.Error("IsNotSupported(ErrNotSupported) = false, want true")
	}
	// A wrapped sentinel should also match.
	wrapped := fmt.Errorf("query failed: %w", ErrNotSupported)
	if !IsNotSupported(wrapped) {
		t.Error("IsNotSupported(wrapped) = false, want true")
	}
	// A plain unrelated error should not.
	if IsNotSupported(errors.New("not the sentinel")) {
		t.Error("IsNotSupported(unrelated) = true, want false")
	}
}

func TestIsNotFound(t *testing.T) {
	notFound := &rdap.ClientError{Type: rdap.ObjectDoesNotExist, Text: "no such"}
	if !IsNotFound(notFound) {
		t.Error("IsNotFound(ObjectDoesNotExist) = false, want true")
	}
	other := &rdap.ClientError{Type: rdap.BootstrapNoMatch, Text: "no match"}
	if IsNotFound(other) {
		t.Error("IsNotFound(BootstrapNoMatch) = true, want false")
	}
	if IsNotFound(errors.New("plain error")) {
		t.Error("IsNotFound(plain error) = true, want false")
	}
}

func TestNew_DefaultTimeout(t *testing.T) {
	c := New(0)
	if c.timeout <= 0 {
		t.Errorf("timeout = %v, want > 0", c.timeout)
	}
	c = New(-1 * 1000 * 1000)
	if c.timeout <= 0 {
		t.Errorf("timeout = %v, want > 0 (negative input replaced)", c.timeout)
	}
}
