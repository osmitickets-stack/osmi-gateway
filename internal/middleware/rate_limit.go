package middleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/time/rate"
)

type rateLimiter struct {
	limiters map[string]*rate.Limiter
	mu       sync.Mutex
	rate     rate.Limit
	burst    int
}

var globalLimiter = &rateLimiter{
	limiters: make(map[string]*rate.Limiter),
	rate:     10, // 10 peticiones por segundo
	burst:    20, // burst de 20
}

func (rl *rateLimiter) getLimiter(ip string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limiter, exists := rl.limiters[ip]
	if !exists {
		limiter = rate.NewLimiter(rl.rate, rl.burst)
		rl.limiters[ip] = limiter
	}
	return limiter
}

func RateLimit(next http.Handler) http.Handler {
	return RateLimitWithTrustedProxies(next, nil)
}

// ParseTrustedProxyCIDRs rejects malformed configuration at startup. An empty
// list means that forwarded addresses are never trusted.
func ParseTrustedProxyCIDRs(value string) ([]netip.Prefix, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, item := range strings.Split(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR: %w", err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func trusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func clientAddress(r *http.Request, prefixes []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return r.RemoteAddr
	}
	peer = peer.Unmap()
	if !trusted(peer, prefixes) {
		return peer.String()
	}
	current := peer
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return current.String()
	}
	parts := strings.Split(forwarded, ",")
	// Walk from the receiving proxy toward the client. Anything to the left
	// of the first untrusted hop is client supplied and must be ignored.
	for i := len(parts) - 1; i >= 0 && trusted(current, prefixes); i-- {
		previous, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return peer.String()
		}
		current = previous.Unmap()
	}
	return current.String()
}

func RateLimitWithTrustedProxies(next http.Handler, prefixes []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientAddress(r, prefixes)

		limiter := globalLimiter.getLimiter(ip)

		if !limiter.Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":"rate_limit_exceeded"}`))
			return
		}

		next.ServeHTTP(w, r)
	})
}
