package middleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type rateLimiter struct {
	limiters map[string]*clientLimiter
	mu       sync.Mutex
	rate     rate.Limit
	burst    int
}

type clientLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

var globalLimiter = &rateLimiter{
	limiters: make(map[string]*clientLimiter),
	rate:     10, // 10 peticiones por segundo
	burst:    20, // burst de 20
}

// Registration performs a password hash and may send one SES challenge. Keep
// it behind a narrower per-client budget as well as the per-mailbox DB limit.
var registrationLimiter = &rateLimiter{
	limiters: make(map[string]*clientLimiter),
	rate:     1,
	burst:    3,
}

var buyerSupportLimiter = &rateLimiter{limiters: make(map[string]*clientLimiter), rate: 0.2, burst: 6}

var guestRecoveryLimiter = &rateLimiter{limiters: make(map[string]*clientLimiter), rate: 1, burst: 5}

func (rl *rateLimiter) getLimiter(ip string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	entry, exists := rl.limiters[ip]
	if !exists {
		// Bound the in-memory map when many clients rotate addresses. Evict
		// stale entries first, then the oldest; this changes only throttling.
		if len(rl.limiters) >= 10000 {
			oldestKey := ""
			var oldest time.Time
			for key, candidate := range rl.limiters {
				if now.Sub(candidate.lastSeen) > 30*time.Minute {
					delete(rl.limiters, key)
					continue
				}
				if oldestKey == "" || candidate.lastSeen.Before(oldest) {
					oldestKey = key
					oldest = candidate.lastSeen
				}
			}
			if len(rl.limiters) >= 10000 && oldestKey != "" {
				delete(rl.limiters, oldestKey)
			}
		}
		entry = &clientLimiter{limiter: rate.NewLimiter(rl.rate, rl.burst)}
		rl.limiters[ip] = entry
	}
	entry.lastSeen = now
	return entry.limiter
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
		if (r.URL.Path == "/v1/users" || r.URL.Path == "/v1/users/confirm") &&
			!registrationLimiter.getLimiter(ip).Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":"rate_limit_exceeded"}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/buyer-support/") {
			switch r.URL.Path {
			case "/v1/buyer-support/start", "/v1/buyer-support/contact", "/v1/buyer-support/verify":
				if !buyerSupportLimiter.getLimiter(ip).Allow() {
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":"rate_limit_exceeded"}`))
					return
				}
			}
			if r.ContentLength > 8192 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
		}
		if strings.HasPrefix(r.URL.Path, "/v1/guest-recovery/") {
			if (r.URL.Path == "/v1/guest-recovery/start" || r.URL.Path == "/v1/guest-recovery/verify") &&
				!guestRecoveryLimiter.getLimiter(ip).Allow() {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limit_exceeded"}`))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
		}

		next.ServeHTTP(w, r)
	})
}
