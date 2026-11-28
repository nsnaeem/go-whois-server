package whois

import (
	"errors"
	"testing"
	"time"

	"go-whois-server/internal/netguard"
)

// The production client must refuse referrals to internal hosts.
func TestNewRefusesInternalServers(t *testing.T) {
	c := New(2 * time.Second)
	for _, server := range []string{"127.0.0.1", "localhost", "10.0.0.1", "169.254.169.254"} {
		_, err := c.c.Whois("example.com", server)
		if !errors.Is(err, netguard.ErrBlocked) {
			t.Errorf("Whois via %s: err = %v, want netguard.ErrBlocked", server, err)
		}
	}
}
