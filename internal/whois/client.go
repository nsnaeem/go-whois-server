// Package whois is a thin, context-aware wrapper around github.com/likexian/whois
// and github.com/likexian/whois-parser.
//
// The goal is to keep upstream details in one place and to expose only the
// pieces our HTTP layer needs: a Client interface for transport, and a Parse
// function for converting raw WHOIS text to a structured result.
package whois

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	whoislib "github.com/likexian/whois"
	whoisparser "github.com/likexian/whois-parser"

	"go-whois-server/internal/netguard"
)

// MaxReplyBytes caps one WHOIS reply. Real records are a few KB; a server
// that streams more is broken or hostile.
const MaxReplyBytes = 1 << 20

// Looker is the minimal client interface used by the HTTP handler.
// It exists so tests can stub the upstream call without touching the network.
type Looker interface {
	Lookup(ctx context.Context, target string) (string, error)
}

// Client is the default Looker implementation backed by likexian/whois.
type Client struct {
	c *whoislib.Client
}

// New returns a Client that will time out upstream calls after `timeout`.
// A zero or negative timeout is replaced with 10s. Referrals are followed
// to public addresses only, and replies are capped at MaxReplyBytes.
func New(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		c: whoislib.NewClient().SetDialer(netguard.NewDialer(timeout, MaxReplyBytes)).SetTimeout(timeout),
	}
}

// Lookup performs a WHOIS query for `target`, which may be a domain, an IPv4
// address, an IPv6 address, or an ASN (e.g. "AS15169").
//
// Callers are expected to validate the target (e.g. via Validate) before
// invoking Lookup; the upstream client does not perform local validation.
//
// The underlying call is blocking; we run it in a goroutine so the caller's
// context can cancel it cleanly.
func (c *Client) Lookup(ctx context.Context, target string) (string, error) {
	type result struct {
		text string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		text, err := c.c.Whois(target)
		ch <- result{text: text, err: err}
	}()
	select {
	case r := <-ch:
		return r.text, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// ErrEmpty is returned when the supplied target is empty or whitespace.
var ErrEmpty = errors.New("whois: target is empty")

// ErrTooLong is returned when the supplied target exceeds 253 characters,
// the maximum length of a fully-qualified domain name per RFC 1035.
var ErrTooLong = errors.New("whois: target exceeds 253 characters")

// Validate rejects empty / oversized targets. It does NOT attempt a full DNS
// syntax check — upstream whois servers produce more useful errors for
// malformed input than we could synthesise locally.
func Validate(target string) error {
	if strings.TrimSpace(target) == "" {
		return ErrEmpty
	}
	if len(target) > 253 {
		return ErrTooLong
	}
	// The upstream client writes target+"\r\n" straight to the WHOIS
	// socket, so CR/LF (or any control/space character) would let a
	// caller inject extra query lines.
	for _, r := range strings.TrimSpace(target) {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ErrInvalidChar
		}
	}
	return nil
}

// ErrInvalidChar is returned when the target contains whitespace or
// control characters.
var ErrInvalidChar = errors.New("whois: target contains whitespace or control characters")

// Parse converts raw WHOIS text to a structured WhoisInfo.
//
// It surfaces a normalised "not found" error so the HTTP layer can map
// several upstream conditions to a single 404 response.
func Parse(raw string) (*whoisparser.WhoisInfo, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("whois: empty response from server")
	}
	if opensWithNotFound(raw) {
		return nil, whoisparser.ErrNotFoundDomain
	}
	info, err := whoisparser.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

// notFoundOpenings are how registries start a "no such domain" reply.
var notFoundOpenings = []string{
	"no match for",
	"no match",
	"not found",
	"domain not found",
	"no entries found",
	"no data found",
	"no matching record",
	"no object found",
	"the queried object does not exist",
	"object does not exist",
	"error:101: no entries found",
}

// opensWithNotFound reports whether the first lines of a reply say the
// domain does not exist. whois-parser misses some of these: it takes the
// word "domain" inside a quoted name ("No match for "MYDOMAIN.COM".") for
// a field label, parses a bogus name and skips its own not-found check.
// Only the opening lines are checked, so a registered name that merely
// contains "notfound" is not affected.
func opensWithNotFound(raw string) bool {
	seen := 0
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.ToLower(strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "%#")))
		if line == "" {
			continue
		}
		for _, p := range notFoundOpenings {
			if strings.HasPrefix(line, p) {
				return true
			}
		}
		if seen++; seen >= 3 {
			return false
		}
	}
	return false
}

// IsNotFound reports whether err corresponds to an upstream "domain not found"
// condition (mapped to 404 by the HTTP layer).
func IsNotFound(err error) bool {
	return errors.Is(err, whoisparser.ErrNotFoundDomain)
}

// IsNoWhoisServer reports whether err indicates the upstream WHOIS lookup
// could not find a whois server for the target. Callers may use this to
// fall back to RDAP, since registries that have deprecated plain WHOIS
// return this condition even for valid TLDs.
func IsNoWhoisServer(err error) bool {
	return errors.Is(err, whoislib.ErrWhoisServerNotFound)
}
