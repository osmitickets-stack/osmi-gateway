package middleware

import (
	"log"
	"net/http"
	"strings"
	"time"
)

// Log only the API family. Resource IDs, checkout references and query
// strings must never become part of a shared access log.
func logRoute(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "v1" {
		return "/v1/" + parts[1]
	}
	return "/other"
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func Logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		wrapper := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(wrapper, r)

		requestID := GetRequestID(r.Context())
		duration := time.Since(start)

		log.Printf("[%s] %s %s %d %v",
			requestID,
			r.Method,
			logRoute(r.URL.Path),
			wrapper.statusCode,
			duration,
		)
	})
}
