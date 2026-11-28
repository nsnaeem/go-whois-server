// Package dnslookup resolves a domain name to a single A/AAAA
// address and formats it as "ip (Xms)" for display in the /whois
// response. Failures are non-fatal — the caller treats an empty
// return as "unknown" and continues.
package dnslookup

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// resolveTimeout caps DNS lookups so a slow upstream can't hold the
// /whois handler past its upstream timeout.
const resolveTimeout = 2 * time.Second

// lookupFunc is the underlying resolver. Tests override it.
var lookupFunc = net.DefaultResolver.LookupHost

// Host returns "ip (Xms)" for the given domain, or "" on any failure.
// IPv4 is preferred when both A and AAAA records exist.
func Host(ctx context.Context, target string) string {
	if strings.TrimSpace(target) == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()

	start := time.Now()
	addrs, err := lookupFunc(ctx, target)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			return fmt.Sprintf("%s (%dms)", a, time.Since(start).Milliseconds())
		}
	}
	return fmt.Sprintf("%s (%dms)", addrs[0], time.Since(start).Milliseconds())
}
