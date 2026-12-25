package middleware

import (
	"net/http"
	"strings"
)

var privateAPIPaths = []string{
	"/v1/auth", "/v1/tickets", "/v1/customers", "/v1/users",
	"/v1/orders", "/v1/payments", "/v1/check-in", "/v1/checkout-attempts",
	"/v1/guest-recovery",
	"/v1/buyer-support",
	"/v1/organizers/me",
	"/v1/refund-requests",
	"/v1/refund-eligible-tickets",
}

// PrivateNoStore prevents browsers and intermediaries from retaining customer,
// order or QR responses. Public catalog requests keep their normal policy.
func PrivateNoStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, prefix := range privateAPIPaths {
			if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
				w.Header().Set("Cache-Control", "private, no-store")
				w.Header().Set("Pragma", "no-cache")
				break
			}
		}
		next.ServeHTTP(w, r)
	})
}
