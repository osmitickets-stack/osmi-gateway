package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrivateNoStoreDoesNotCacheQRAndKeepsCatalogPolicy(t *testing.T) {
	handler := PrivateNoStore(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, tc := range []struct {
		path    string
		private bool
	}{
		{"/v1/auth/login", true},
		{"/v1/auth/refresh", true},
		{"/v1/tickets/owner-ticket", true},
		{"/v1/orders/order-id/confirmation", true},
		{"/v1/checkout-attempts/release-check", true},
		{"/v1/guest-recovery/start", true},
		{"/v1/guest-recovery/verify", true},
		{"/v1/guest-recovery/tickets", true},
		{"/v1/guest-recovery/ticket", true},
		{"/v1/guest-recovery/end", true},
		{"/v1/users/user-id", true},
		{"/v1/organizers/me", true},
		{"/v1/refund-requests/folio-1/status", true},
		{"/v1/refund-eligible-tickets", true},
		{"/v1/events/public-event", false},
		{"/v1/tickets-extra", false},
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tc.path, nil))
		got := recorder.Header().Get("Cache-Control")
		if tc.private && got != "private, no-store" {
			t.Fatalf("%s: private cache policy=%q", tc.path, got)
		}
		if !tc.private && got != "" {
			t.Fatalf("%s: public cache policy=%q", tc.path, got)
		}
	}
}
