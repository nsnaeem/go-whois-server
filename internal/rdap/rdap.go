// Package rdap is a thin, context-aware wrapper around github.com/openrdap/rdap.
//
// It exposes only the bits our HTTP layer needs: a Client that performs
// domain RDAP lookups with proper context cancellation, and helpers for
// detecting non-domain targets (IPs / ASNs) so the WHOIS fallback can take
// over for those.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openrdap/rdap"
	"github.com/openrdap/rdap/bootstrap"

	"go-whois-server/internal/netguard"
)

// Looker is the minimal client interface used by the HTTP handler.
// It exists so tests can stub the upstream call without touching the network.
type Looker interface {
	// Lookup returns the parsed RDAP domain and its raw JSON. The raw JSON
	// is the upstream response (with rdap: tags stripped to standard JSON
	// keys) so the handler can render it for format=raw callers. The
	// parsed struct is needed for the structured view — re-decoding the
	// raw JSON with encoding/json loses the rdap: tags.
	Lookup(ctx context.Context, target string) (domain *rdap.Domain, rawJSON string, err error)
	// LookupIP returns the parsed RDAP IPNetwork for an IPv4/IPv6 target.
	LookupIP(ctx context.Context, target string) (net *rdap.IPNetwork, rawJSON string, err error)
	// LookupAutnum returns the parsed RDAP Autnum for an ASN target.
	LookupAutnum(ctx context.Context, target string) (asn *rdap.Autnum, rawJSON string, err error)
}

// Client is the default Looker implementation backed by openrdap/rdap.
//
// openrdap's Client and bootstrap.Client are not safe for concurrent use
// (lazy field initialisation, an unguarded registry map, and in-place
// mutation of bootstrap URLs), but one Client serves every HTTP request
// here. So we run the bootstrap step ourselves under bootMu and hand
// Do a request with an explicit, cloned server URL, which skips those
// code paths. All fields of c are set up front and never written again.
type Client struct {
	c       *rdap.Client
	bootMu  sync.Mutex
	boot    *bootstrap.Client
	timeout time.Duration
}

// New returns a Client that will time out upstream calls after `timeout`.
// A zero or negative timeout is replaced with 10s.
//
// Requests, redirects and bootstrap fetches go to public addresses only,
// and response bodies are capped at MaxResponseBytes.
func New(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	hc := netguard.NewHTTPClient(timeout, MaxResponseBytes)
	return newClient(timeout, &bootstrap.Client{HTTP: hc}, hc)
}

// MaxResponseBytes caps one RDAP or bootstrap response. Large IP networks
// with many entities run to a few hundred KB.
const MaxResponseBytes = 4 << 20

// newClient builds a Client; a nil httpClient means a plain client (tests
// use it to reach httptest servers on loopback).
func newClient(timeout time.Duration, boot *bootstrap.Client, httpClient *http.Client) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	if boot.HTTP == nil {
		boot.HTTP = httpClient
	}
	noop := func(string) {}
	if boot.Verbose == nil {
		boot.Verbose = noop
	}
	return &Client{
		c: &rdap.Client{
			HTTP:      httpClient,
			Bootstrap: boot,
			Verbose:   noop,
		},
		boot:    boot,
		timeout: timeout,
	}
}

// query bootstraps the RDAP server(s) for query and tries each in turn,
// all bounded by both ctx and the configured timeout.
func (c *Client) query(ctx context.Context, typ rdap.RequestType, reg bootstrap.RegistryType, query string) (rdap.RDAPObject, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	q := (&bootstrap.Question{RegistryType: reg, Query: query}).WithContext(ctx)
	c.bootMu.Lock()
	answer, err := c.boot.Lookup(q)
	c.bootMu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(answer.URLs) == 0 {
		return nil, &rdap.ClientError{
			Type: rdap.BootstrapNoMatch,
			Text: fmt.Sprintf("No RDAP servers found for '%s'", query),
		}
	}

	var lastErr error
	for _, u := range answer.URLs {
		server := *u // Request.URL() writes to the URL; don't share it.
		req := (&rdap.Request{Type: typ, Query: query}).WithServer(&server).WithContext(ctx)
		resp, err := c.c.Do(req)
		if err == nil {
			if e, ok := resp.Object.(*rdap.Error); ok {
				return nil, &rdap.ClientError{
					Type: rdap.RDAPServerError,
					Text: fmt.Sprintf("Server returned error code %d, title='%s', description='%s'",
						e.ErrorCode, e.Title, strings.Join(e.Description, " ")),
				}
			}
			return resp.Object, nil
		}
		if IsNotFound(err) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
	}
	return nil, lastErr
}

func marshalRaw(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", fmt.Errorf("rdap: marshal: %w", err)
	}
	return string(b), nil
}

func wrongType(want string) error {
	return &rdap.ClientError{
		Type: rdap.WrongResponseType,
		Text: "The server returned a non-" + want + " RDAP response",
	}
}

// ErrNotSupported is returned when the target is not a domain (i.e. an
// IPv4/IPv6 address or ASN). RDAP technically supports these query types
// too, but our service only falls back to RDAP when WHOIS can't find a
// server, which only happens for domains — so IP/ASN lookups should go
// to WHOIS (where they work) instead of being silently dropped.
var ErrNotSupported = errors.New("rdap: target is not a domain")

// IsNotSupported reports whether err indicates the target isn't a domain.
func IsNotSupported(err error) bool {
	return errors.Is(err, ErrNotSupported)
}

// Lookup performs an RDAP query for `target`. Returns ErrNotSupported
// for IP addresses and ASNs.
func (c *Client) Lookup(ctx context.Context, target string) (*rdap.Domain, string, error) {
	if !IsDomainTarget(target) {
		return nil, "", ErrNotSupported
	}
	obj, err := c.query(ctx, rdap.DomainRequest, bootstrap.DNS, target)
	if err != nil {
		return nil, "", err
	}
	domain, ok := obj.(*rdap.Domain)
	if !ok {
		return nil, "", wrongType("Domain")
	}
	raw, err := marshalRaw(domain)
	if err != nil {
		return nil, "", err
	}
	return domain, raw, nil
}

// LookupIP queries RDAP for an IPv4 or IPv6 address.
func (c *Client) LookupIP(ctx context.Context, target string) (*rdap.IPNetwork, string, error) {
	reg := bootstrap.IPv4
	if strings.Contains(target, ":") {
		reg = bootstrap.IPv6
	}
	obj, err := c.query(ctx, rdap.IPRequest, reg, target)
	if err != nil {
		return nil, "", err
	}
	ipNet, ok := obj.(*rdap.IPNetwork)
	if !ok {
		return nil, "", wrongType("IPNetwork")
	}
	raw, err := marshalRaw(ipNet)
	if err != nil {
		return nil, "", err
	}
	return ipNet, raw, nil
}

// LookupAutnum queries RDAP for an Autonomous System Number.
// Accepts both "AS15169" and "15169" — openrdap/rdap accepts both.
func (c *Client) LookupAutnum(ctx context.Context, target string) (*rdap.Autnum, string, error) {
	obj, err := c.query(ctx, rdap.AutnumRequest, bootstrap.ASN, target)
	if err != nil {
		return nil, "", err
	}
	asn, ok := obj.(*rdap.Autnum)
	if !ok {
		return nil, "", wrongType("Autnum")
	}
	raw, err := marshalRaw(asn)
	if err != nil {
		return nil, "", err
	}
	return asn, raw, nil
}

// IsDomainTarget returns true for inputs that look like a DNS domain name.
// IPv4 dotted-quads, IPv6 colon-hex, and ASN identifiers ("AS15169" or
// "15169") return false. This is a coarse check — it doesn't validate the
// domain — but it's enough to route non-domain targets away from RDAP.
func IsDomainTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	// ASN: starts with AS (case-insensitive) followed by digits, or just digits.
	if isASN(t) {
		return false
	}
	// IPv4
	if net.ParseIP(t) != nil {
		return false
	}
	// Anything with a "." is treated as a domain candidate (could be wrong
	// for things like "1.2" but RDAP will reject those itself).
	if !strings.Contains(t, ".") {
		return false
	}
	return true
}

// asnPrefix is case-insensitive — strconv.ParseUint handles digits-only input.
func isASN(s string) bool {
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "AS") {
		if _, err := strconv.ParseUint(upper[2:], 10, 32); err == nil {
			return true
		}
	}
	if _, err := strconv.ParseUint(s, 10, 32); err == nil {
		return true
	}
	return false
}

// IsNotFound reports whether err corresponds to an upstream "object does
// not exist" condition (mapped to 404 by the HTTP layer).
func IsNotFound(err error) bool {
	var ce *rdap.ClientError
	if errors.As(err, &ce) {
		return ce.Type == rdap.ObjectDoesNotExist
	}
	return false
}
