// Package netguard keeps outbound registry connections on the public
// internet and bounds how much they may return.
//
// WHOIS referrals ("Registrar WHOIS Server:", "ReferralServer:") and RDAP
// redirects are chosen by whoever controls the upstream record. Without a
// guard, a referral to 127.0.0.1 or a private address makes this server
// probe its own network and echo the reply back as the "raw" response.
// The check runs in net.Dialer.Control, i.e. on the resolved address at
// connect time, so DNS names that resolve to internal addresses (and DNS
// rebinding) are refused too.
package netguard

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrBlocked is returned when a connection to a non-public address is refused.
var ErrBlocked = errors.New("netguard: refusing to connect to a non-public address")

// ErrTooLarge is returned once a reply exceeds its size limit.
var ErrTooLarge = errors.New("netguard: reply exceeds size limit")

// Ranges that pass netip's IsGlobalUnicast/IsPrivate checks but are still
// not reachable public internet.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlocked, address)
	}
	if !IsPublic(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlocked, ap.Addr())
	}
	return nil
}

// Dialer dials public addresses only and caps how many bytes each
// connection may read. It satisfies golang.org/x/net/proxy.Dialer, which
// is what likexian/whois accepts via SetDialer.
type Dialer struct {
	d   net.Dialer
	max int64
}

// NewDialer returns a Dialer with the given connect timeout and read cap.
func NewDialer(timeout time.Duration, maxBytes int64) *Dialer {
	return &Dialer{d: net.Dialer{Timeout: timeout, Control: control}, max: maxBytes}
}

// Dial connects to address if it resolves to a public IP.
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	c, err := d.d.Dial(network, address)
	if err != nil {
		return nil, err
	}
	return limitConn(c, d.max), nil
}

type limitedConn struct {
	net.Conn
	left int64
}

func limitConn(c net.Conn, max int64) net.Conn { return &limitedConn{Conn: c, left: max} }

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// NewHTTPClient returns an HTTP client that connects (including after
// redirects) to public addresses only, ignores proxy environment
// variables, and fails reads of response bodies larger than maxBytes.
func NewHTTPClient(timeout time.Duration, maxBytes int64) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: control}).DialContext
	return &http.Client{Timeout: timeout, Transport: limitBody{next: tr, max: maxBytes}}
}

type limitBody struct {
	next http.RoundTripper
	max  int64
}

func (l limitBody) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(req)
	if err != nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = &limitedBody{rc: resp.Body, left: l.max}
	return resp, nil
}

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }
