package middleware

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogRouteOmitsPrivateReferences(t *testing.T) {
	for _, path := range []string{
		"/v1/orders/private-order-id/confirmation",
		"/v1/tickets/private-ticket-id/qr",
		"/v1/payments/private-payment-id",
	} {
		if got := logRoute(path); got == path || got == "/other" {
			t.Fatalf("unsafe or missing route label %q for %q", got, path)
		}
	}
}

func TestAccessLogDoesNotPrintPrivateURLData(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	r := httptest.NewRequest("POST", "/v1/orders/private-order-id/confirmation?checkout_proof=private-proof", nil)
	Logging(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })).ServeHTTP(httptest.NewRecorder(), r)
	entry := output.String()
	if strings.Contains(entry, "private-order-id") || strings.Contains(entry, "private-proof") || !strings.Contains(entry, "/v1/orders") {
		t.Fatalf("unsafe access log format: %q", entry)
	}
}
