package middleware

import (
	"net/http"
	"strings"
)

// TicketTransferGate keeps the transfer API unavailable until the recipient's
// authenticated ticket view is released. It defaults closed in production.
func TicketTransferGate(next http.Handler, enabled bool) http.Handler {
	if enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if r.Method == http.MethodPost && len(segments) == 4 &&
			segments[0] == "v1" && segments[1] == "tickets" &&
			segments[2] != "" && segments[3] == "transfer" {
			http.Error(w, "ticket transfers unavailable", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}
