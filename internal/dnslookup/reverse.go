package dnslookup

import (
	"context"
	"net"
	"strings"
)

// Reverse returns the PTR record (hostname) for an IP, or "" if no
// record exists or the lookup fails. IPv6 zone identifiers (after `%`)
// are stripped before lookup.
func Reverse(ctx context.Context, ip string) string {
	if ip == "" {
		return ""
	}
	if i := strings.Index(ip, "%"); i >= 0 {
		ip = ip[:i]
	}
	if net.ParseIP(ip) == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	names, err := lookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

// lookupAddr is the underlying resolver. Tests override it.
var lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}
