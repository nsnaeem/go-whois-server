package server

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientAddr returns the address used for allow-listing and rate
// limiting. By default that is the TCP peer. When the peer is in
// TrustedProxies, X-Forwarded-For is walked from the right and the
// first address that is not itself a trusted proxy wins; entries to the
// left of it are client-controlled and ignored. If XFF is missing or
// unparsable the peer address is used.
func (h *Handlers) clientAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	peer := ap.Addr().Unmap()
	if h.TrustedProxies.IsEmpty() || !h.TrustedProxies.Allow(peer) {
		return peer, true
	}

	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer, true
		}
		addr = addr.Unmap()
		if !h.TrustedProxies.Allow(addr) {
			return addr, true
		}
	}
	return peer, true
}
