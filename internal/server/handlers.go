// Package server implements the HTTP layer for the WHOIS service.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/openrdap/rdap"

	"go-whois-server/internal/cache"
	"go-whois-server/internal/dnslookup"
	"go-whois-server/internal/iprange"
	rdappkg "go-whois-server/internal/rdap"
	"go-whois-server/internal/view"
	whoispkg "go-whois-server/internal/whois"
	"go-whois-server/internal/whoisparse"
)

// LookupService is what the cache + handler chain consumes.
// wantParsed is false for raw-mode requests to avoid parsing work that
// would be discarded. A nil result.Parsed with Source=view.SourceWHOIS
// is normal (parsing is best-effort; raw text is always returned). A
// result with Source=view.SourceRDAP has result.RDAP set and result.Parsed nil.
//
// IP and ASN lookups use RDAP first, then WHOIS as a fallback (the
// raw text is still returned for raw-mode callers; whoisparser can't
// parse IP/ASN-shaped text).
type LookupService interface {
	Lookup(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	LookupIP(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	LookupAutnum(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error)
	Reload(ctx context.Context, target string, wantParsed bool) (*CachedResult, error)
}

type whoisService struct {
	looker     whoispkg.Looker
	rdapLooker rdappkg.Looker
	cache      *cache.Cache[string, *CachedResult]
	logger     *slog.Logger
}

// CachedResult is what we store in the cache: the raw upstream response
// plus the parsed view. Exactly one of Parsed (WHOIS domain) / RDAP
// (RDAP domain) / IPNet (RDAP IP) / Autnum (RDAP ASN) is populated,
// indicated by Source.
//
// It is exported so the binary's main package can construct a typed cache
// (Go generics do not cross package boundaries).
type CachedResult struct {
	Raw    string                 `json:"raw"`
	Parsed *whoisparser.WhoisInfo `json:"parsed,omitempty"`
	RDAP   *rdap.Domain           `json:"rdap,omitempty"`
	IPNet  *rdap.IPNetwork        `json:"ipnet,omitempty"`
	Autnum *rdap.Autnum           `json:"autnum,omitempty"`
	Source string                 `json:"source"`
}

// NewLookupService wires a LookupService backed by the given lookers and cache.
// Either looker may be nil; if the whois looker is nil, the rdap looker is
// used directly. The cache may be nil, in which case every request hits
// upstream.
func NewLookupService(looker whoispkg.Looker, rdapLooker rdappkg.Looker, c *cache.Cache[string, *CachedResult], logger *slog.Logger) LookupService {
	if logger == nil {
		logger = slog.Default()
	}
	return &whoisService{looker: looker, rdapLooker: rdapLooker, cache: c, logger: logger}
}

func (s *whoisService) Lookup(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	key := "domain:" + normaliseKey(target)
	res, fromCache, err := s.lookupWithKey(ctx, key, target, wantParsed,
		func(ctx context.Context) (*CachedResult, error) {
			return s.lookupDomain(ctx, target, wantParsed)
		},
	)
	if err != nil || !wantParsed || !fromCache {
		return res, fromCache, err
	}
	// A raw-mode request may have filled the cache without parsing.
	// Parse now so parsed-mode callers still get structured fields.
	if res.Source == view.SourceWHOIS && res.Parsed == nil && strings.TrimSpace(res.Raw) != "" {
		parsed, perr := whoispkg.Parse(res.Raw)
		if perr != nil {
			if whoispkg.IsNotFound(perr) {
				return nil, false, perr
			}
			return res, fromCache, nil // best-effort, same as lookupWHOIS
		}
		upgraded := *res // copy: the cached pointer may be shared
		upgraded.Parsed = parsed
		if s.cache != nil {
			s.cache.Set(key, &upgraded)
		}
		return &upgraded, fromCache, nil
	}
	return res, fromCache, nil
}

func (s *whoisService) LookupIP(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	return s.lookupWithKey(ctx, "ip:"+normaliseKey(target), target, wantParsed,
		func(ctx context.Context) (*CachedResult, error) {
			return s.lookupIP(ctx, target)
		},
	)
}

func (s *whoisService) LookupAutnum(ctx context.Context, target string, wantParsed bool) (*CachedResult, bool, error) {
	return s.lookupWithKey(ctx, "asn:"+normaliseKey(target), target, wantParsed,
		func(ctx context.Context) (*CachedResult, error) {
			return s.lookupAutnum(ctx, target)
		},
	)
}

// Reload bypasses the cache for domain targets, refreshes from upstream,
// then stores the fresh value back into cache.
func (s *whoisService) Reload(ctx context.Context, target string, wantParsed bool) (*CachedResult, error) {
	res, err := s.lookupDomain(ctx, target, wantParsed)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		s.cache.Set("domain:"+normaliseKey(target), res)
	}
	return res, nil
}

// lookupWithKey is the shared cache+compute machinery. The compute
// callback returns the fresh upstream result.
func (s *whoisService) lookupWithKey(ctx context.Context, key, target string, wantParsed bool, compute func(context.Context) (*CachedResult, error)) (*CachedResult, bool, error) {
	if s.cache == nil {
		res, err := compute(ctx)
		if err != nil {
			return nil, false, err
		}
		return res, false, nil
	}
	res, fromCache, err := s.cache.GetOrCompute(ctx, key, compute)
	if err != nil {
		return nil, false, err
	}
	if fromCache {
		s.logger.Debug("whois cache hit", "target", target)
	} else {
		s.logger.Debug("whois cache miss", "target", target)
	}
	_ = wantParsed // currently unused; reserved for future parse-on-cache-fill
	return res, fromCache, nil
}

// lookupDomain fetches a domain-shaped response. WHOIS first; RDAP on
// missing-whois-server or recoverable WHOIS transport failures.
func (s *whoisService) lookupDomain(ctx context.Context, target string, wantParsed bool) (*CachedResult, error) {
	if s.looker != nil {
		res, err := s.lookupWHOIS(ctx, target, wantParsed)
		if err == nil {
			return res, nil
		}
		whoisErr := err
		if !shouldFallbackToRDAP(err) || s.rdapLooker == nil {
			return nil, err
		}
		s.logger.Debug("whois lookup failed; falling back to RDAP", "target", target, "err", err)
		if res, err := s.lookupRDAPDomain(ctx, target); err == nil {
			return res, nil
		} else if whoispkg.IsNotFound(err) {
			return nil, err
		} else {
			s.logger.Debug("rdap fallback also failed", "target", target, "err", err)
			return nil, whoisErr
		}
	}
	if s.rdapLooker == nil {
		return nil, fmt.Errorf("no looker available for target")
	}
	return s.lookupRDAPDomain(ctx, target)
}

// lookupIP fetches an IP-shaped response. RDAP first (structured,
// consistent across RIRs); WHOIS as a fallback (raw text only —
// whoisparser can't parse IP-shaped text).
func (s *whoisService) lookupIP(ctx context.Context, target string) (*CachedResult, error) {
	if s.rdapLooker != nil {
		net, raw, err := s.rdapLooker.LookupIP(ctx, target)
		if err == nil {
			return &CachedResult{Raw: raw, IPNet: net, Source: view.SourceRDAP}, nil
		}
		if rdappkg.IsNotFound(err) {
			return nil, whoisparser.ErrNotFoundDomain
		}
		s.logger.Debug("rdap IP lookup failed; falling back to WHOIS", "target", target, "err", err)
	}
	if s.looker == nil {
		return nil, fmt.Errorf("no looker available for IP target")
	}
	raw, err := s.looker.Lookup(ctx, target)
	if err != nil {
		return nil, err
	}
	return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, nil
}

// lookupAutnum fetches an ASN-shaped response. Same RDAP→WHOIS strategy.
func (s *whoisService) lookupAutnum(ctx context.Context, target string) (*CachedResult, error) {
	if s.rdapLooker != nil {
		asn, raw, err := s.rdapLooker.LookupAutnum(ctx, target)
		if err == nil {
			return &CachedResult{Raw: raw, Autnum: asn, Source: view.SourceRDAP}, nil
		}
		if rdappkg.IsNotFound(err) {
			return nil, whoisparser.ErrNotFoundDomain
		}
		s.logger.Debug("rdap autnum lookup failed; falling back to WHOIS", "target", target, "err", err)
	}
	if s.looker == nil {
		return nil, fmt.Errorf("no looker available for ASN target")
	}
	raw, err := s.looker.Lookup(ctx, target)
	if err != nil {
		return nil, err
	}
	return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, nil
}

func (s *whoisService) lookupWHOIS(ctx context.Context, target string, wantParsed bool) (*CachedResult, error) {
	raw, err := s.looker.Lookup(ctx, target)
	if err != nil {
		return nil, err
	}
	if !wantParsed {
		return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, nil
	}
	parsed, err := whoispkg.Parse(raw)
	if err != nil {
		if whoispkg.IsNotFound(err) {
			return nil, err
		}
		s.logger.Warn("whois parse failed; caching raw only", "target", target, "err", err)
		return &CachedResult{Raw: raw, Source: view.SourceWHOIS}, nil
	}
	return &CachedResult{Raw: raw, Parsed: parsed, Source: view.SourceWHOIS}, nil
}

func (s *whoisService) lookupRDAPDomain(ctx context.Context, target string) (*CachedResult, error) {
	domain, raw, err := s.rdapLooker.Lookup(ctx, target)
	if err != nil {
		if rdappkg.IsNotSupported(err) {
			return nil, fmt.Errorf("rdap: %w", err)
		}
		if rdappkg.IsNotFound(err) {
			return nil, whoisparser.ErrNotFoundDomain
		}
		return nil, err
	}
	return &CachedResult{Raw: raw, RDAP: domain, Source: view.SourceRDAP}, nil
}

func normaliseKey(target string) string {
	return strings.ToLower(strings.TrimSpace(target))
}

// shouldFallbackToRDAP reports whether a domain WHOIS error is likely
// recoverable through RDAP.
func shouldFallbackToRDAP(err error) bool {
	if err == nil {
		return false
	}
	if whoispkg.IsNoWhoisServer(err) {
		return true
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connect to whois server failed") ||
		strings.Contains(msg, "lookup ") && strings.Contains(msg, " no such host") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "i/o timeout")
}

type Handlers struct {
	Service LookupService
	Logger  *slog.Logger
	Allow   *iprange.Set // nil = no restriction
	// TrustedProxies lists reverse proxies whose X-Forwarded-For header
	// is believed. nil = use the TCP peer address only.
	TrustedProxies    *iprange.Set
	ReloadMinInterval time.Duration

	// RateLimitPerMinute is the sustained per-client request rate for
	// lookup and reload routes; 0 disables rate limiting. RateLimitBurst
	// is the bucket size (minimum 1).
	RateLimitPerMinute int
	RateLimitBurst     int

	limiter *rateLimiter
	now     func() time.Time // injectable for tests

	reloadMu        sync.Mutex
	lastReloadByKey map[string]time.Time
	lastReloadPrune time.Time
}

func (h *Handlers) Routes(mux *http.ServeMux) {
	if h.RateLimitPerMinute > 0 {
		h.limiter = newRateLimiter(h.RateLimitPerMinute, h.RateLimitBurst)
	}
	mux.HandleFunc("GET /healthz", h.Health)
	mux.Handle("GET /whois/domain/{domain}", h.protect(h.Domain))
	mux.Handle("GET /whois/ip/{ip}", h.protect(h.IP))
	mux.Handle("GET /whois/as/{as}", h.protect(h.ASN))
	mux.Handle("GET /whois", h.protect(h.LegacyDispatch))
	mux.Handle("POST /cache/reload", h.protect(h.ReloadCache))
}

// protect applies the allow-list and then the rate limiter.
func (h *Handlers) protect(fn http.HandlerFunc) http.Handler {
	return h.allowlist(h.rateLimit(fn))
}

func (h *Handlers) rateLimit(next http.Handler) http.Handler {
	if h.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := h.clientAddr(r)
		if !ok {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if ok, wait := h.limiter.allow(addr); !ok {
			retryAfter := max(1, int(wait.Round(time.Second)/time.Second))
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":               "rate limit exceeded",
				"retry_after_seconds": retryAfter,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handlers) allowlist(next http.Handler) http.Handler {
	if h.Allow == nil || h.Allow.IsEmpty() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := h.clientAddr(r)
		if !ok || !h.Allow.Allow(addr) {
			h.Logger.Info("whois denied by allow-list", "remote", r.RemoteAddr, "client", addr)
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handlers) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Domain handles /whois/domain/{domain}.
func (h *Handlers) Domain(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("domain"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "missing domain")
		return
	}
	if err := whoispkg.Validate(target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.serveDomain(w, r, target)
}

// IP handles /whois/ip/{ip}.
func (h *Handlers) IP(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("ip"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "missing ip")
		return
	}
	if net.ParseIP(target) == nil {
		writeError(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	h.serveIP(w, r, target)
}

// ASN handles /whois/as/{as}.
func (h *Handlers) ASN(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("as"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "missing ASN")
		return
	}
	if !isASN(target) {
		writeError(w, http.StatusBadRequest, "invalid ASN (expected 15169 or AS15169)")
		return
	}
	h.serveASN(w, r, target)
}

// LegacyDispatch handles the original /whois?domain=<target> form by
// inspecting the target and routing to the appropriate typed handler.
func (h *Handlers) LegacyDispatch(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("domain"))
	if target == "" {
		writeError(w, http.StatusBadRequest, "missing required query param: domain")
		return
	}
	if err := whoispkg.Validate(target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case rdappkg.IsDomainTarget(target):
		h.serveDomain(w, r, target)
	case net.ParseIP(target) != nil:
		h.serveIP(w, r, target)
	case isASN(target):
		h.serveASN(w, r, target)
	default:
		writeError(w, http.StatusBadRequest, "could not classify target as domain, IP, or ASN")
	}
}

// ReloadCache forces a fresh upstream lookup for a domain and updates cache.
// It accepts ?domain=<name> (and ?target=<name> as an alias).
func (h *Handlers) ReloadCache(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("domain"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("target"))
	}
	if target == "" {
		writeError(w, http.StatusBadRequest, "missing required query param: domain")
		return
	}
	if !rdappkg.IsDomainTarget(target) {
		writeError(w, http.StatusBadRequest, "reload supports domain targets only")
		return
	}
	if err := whoispkg.Validate(target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if ok, wait := h.checkAndReserveReload(normaliseKey(target)); !ok {
		retryAfter := int(wait.Round(time.Second) / time.Second)
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "reload is on cooldown",
			"retry_after_seconds": retryAfter,
		})
		return
	}

	res, err := h.Service.Reload(r.Context(), target, true)
	if err != nil {
		h.releaseReload(normaliseKey(target))
		h.handleLookupErr(w, target, err)
		return
	}

	host := dnslookup.Host(r.Context(), target)
	v := view.Build(view.Input{
		Raw:       res.Raw,
		Source:    res.Source,
		Parsed:    res.Parsed,
		RDAP:      res.RDAP,
		DNSHost:   host,
		Cached:    false,
		QueriedAt: time.Now().UTC(),
	}, target)
	writeJSON(w, http.StatusOK, map[string]any{
		"reloaded": true,
		"result":   v,
	})
}

func (h *Handlers) checkAndReserveReload(key string) (bool, time.Duration) {
	if h.ReloadMinInterval <= 0 {
		return true, 0
	}
	now := time.Now()
	if h.now != nil {
		now = h.now()
	}
	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()
	if h.lastReloadByKey == nil {
		h.lastReloadByKey = make(map[string]time.Time)
	}
	// Drop expired cooldowns so the map doesn't grow without bound.
	if now.Sub(h.lastReloadPrune) >= time.Minute {
		for k, last := range h.lastReloadByKey {
			if now.Sub(last) >= h.ReloadMinInterval {
				delete(h.lastReloadByKey, k)
			}
		}
		h.lastReloadPrune = now
	}
	if last, ok := h.lastReloadByKey[key]; ok {
		if elapsed := now.Sub(last); elapsed < h.ReloadMinInterval {
			return false, h.ReloadMinInterval - elapsed
		}
	}
	h.lastReloadByKey[key] = now
	return true, 0
}

// releaseReload undoes a reservation made by checkAndReserveReload
// after the reload itself failed.
func (h *Handlers) releaseReload(key string) {
	h.reloadMu.Lock()
	delete(h.lastReloadByKey, key)
	h.reloadMu.Unlock()
}

// serveDomain runs the domain lookup and renders the JSON view.
func (h *Handlers) serveDomain(w http.ResponseWriter, r *http.Request, target string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	rawMode := format == "raw"

	res, fromCache, err := h.Service.Lookup(r.Context(), target, !rawMode)
	if err != nil {
		h.handleLookupErr(w, target, err)
		return
	}

	if rawMode {
		h.writeRaw(w, res.Raw)
		return
	}

	var host string
	if rdappkg.IsDomainTarget(target) {
		host = dnslookup.Host(r.Context(), target)
	}
	v := view.Build(view.Input{
		Raw:       res.Raw,
		Source:    res.Source,
		Parsed:    res.Parsed,
		RDAP:      res.RDAP,
		DNSHost:   host,
		Cached:    fromCache,
		QueriedAt: time.Now().UTC(),
	}, target)
	writeJSON(w, http.StatusOK, v)
}

// serveIP runs the IP lookup and renders the IP-shaped view.
func (h *Handlers) serveIP(w http.ResponseWriter, r *http.Request, target string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	rawMode := format == "raw"

	res, fromCache, err := h.Service.LookupIP(r.Context(), target, !rawMode)
	if err != nil {
		h.handleLookupErr(w, target, err)
		return
	}

	if rawMode {
		h.writeRaw(w, res.Raw)
		return
	}

	reverse := dnslookup.Reverse(r.Context(), target)
	info := view.BuildIP(view.Input{
		Raw:       res.Raw,
		Source:    res.Source,
		IPNet:     res.IPNet,
		Cached:    fromCache,
		QueriedAt: time.Now().UTC(),
	}, target, reverse)

	// For WHOIS source, decorate with whoisparse-extracted fields.
	if info != nil && info.Info != nil && res.Source == view.SourceWHOIS {
		if parsed, err := whoisparse.ParseIP(res.Raw); err == nil {
			applyParsedIP(info.Info, parsed)
		} else {
			h.Logger.Debug("whoisparse ip fallback failed", "target", target, "err", err)
		}
	}
	writeJSON(w, http.StatusOK, info)
}

// serveASN runs the ASN lookup and renders the ASN-shaped view.
func (h *Handlers) serveASN(w http.ResponseWriter, r *http.Request, target string) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	rawMode := format == "raw"

	res, fromCache, err := h.Service.LookupAutnum(r.Context(), target, !rawMode)
	if err != nil {
		h.handleLookupErr(w, target, err)
		return
	}

	if rawMode {
		h.writeRaw(w, res.Raw)
		return
	}

	v := view.BuildASN(view.Input{
		Raw:       res.Raw,
		Source:    res.Source,
		Autnum:    res.Autnum,
		Cached:    fromCache,
		QueriedAt: time.Now().UTC(),
	}, target)

	if v != nil && v.Info != nil && res.Source == view.SourceWHOIS {
		if parsed, err := whoisparse.ParseASN(res.Raw); err == nil {
			applyParsedASN(v.Info, parsed)
		} else {
			h.Logger.Debug("whoisparse asn fallback failed", "target", target, "err", err)
		}
	}
	writeJSON(w, http.StatusOK, v)
}

func (h *Handlers) writeRaw(w http.ResponseWriter, raw string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(raw))
}

func (h *Handlers) handleLookupErr(w http.ResponseWriter, target string, err error) {
	switch {
	case errors.Is(err, context.Canceled):
		// Usually the client disconnected; nobody will read the response.
		h.Logger.Debug("whois lookup canceled", "target", target, "err", err)
		writeError(w, http.StatusGatewayTimeout, "upstream lookup timed out")
	case errors.Is(err, context.DeadlineExceeded):
		h.Logger.Warn("whois lookup timed out", "target", target, "err", err)
		writeError(w, http.StatusGatewayTimeout, "upstream lookup timed out")
	case whoispkg.IsNotFound(err):
		writeError(w, http.StatusNotFound, "not found")
	default:
		h.Logger.Error("whois lookup failed", "target", target, "err", err)
		writeError(w, http.StatusBadGateway, "upstream lookup failed")
	}
}

// isASN recognises both "AS15169" and bare "15169" forms.
func isASN(s string) bool {
	upper := strings.ToUpper(strings.TrimSpace(s))
	if strings.HasPrefix(upper, "AS") {
		if _, err := strconv.ParseUint(upper[2:], 10, 32); err == nil {
			return true
		}
	}
	if _, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32); err == nil {
		return true
	}
	return false
}

// applyParsedIP fills in fields the RDAP path didn't get (or fills in
// the entire view when the WHOIS source has no RDAP counterpart).
func applyParsedIP(info *view.IPInfo, parsed whoisparse.IPInfo) {
	if info.Route == "" {
		info.Route = parsed.Route
	}
	if info.ISP == "" {
		info.ISP = parsed.ISP
	}
	if info.Organization == "" {
		info.Organization = parsed.Organization
	}
	if info.Country == "" {
		info.Country = parsed.Country
	}
	if info.Address == "" {
		info.Address = parsed.Address
	}
	if info.ASN == "" {
		info.ASN = parsed.ASN
	}
}

// applyParsedASN does the same for ASN views.
func applyParsedASN(info *view.ASNInfo, parsed whoisparse.ASNInfo) {
	if info.ISP == "" {
		info.ISP = parsed.Name
		if info.ISP == "" {
			info.ISP = parsed.Organization
		}
	}
	if info.Country == "" {
		info.Country = parsed.Country
	}
	if info.City == "" {
		info.City = parsed.City
	}
	if info.Address == "" {
		info.Address = parsed.Address
	}
	if info.PostalZip == "" {
		info.PostalZip = parsed.PostalCode
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
