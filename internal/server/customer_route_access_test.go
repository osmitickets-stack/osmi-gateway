package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/osmitickets-stack/osmi-gateway/internal/middleware"
)

func TestCustomerRecordsAreNotPublicRoutes(t *testing.T) {
	handler := middleware.AuthWithPublicRoutes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), publicRoutes, "test-only-secret", nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/customers"},
		{http.MethodGet, "/v1/customers"},
		{http.MethodGet, "/v1/customers/stats"},
		{http.MethodGet, "/v1/customers/another-buyer"},
		{http.MethodGet, "/v1/customers/another-buyer/tickets"},
		{http.MethodPatch, "/v1/customers/another-buyer"},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s returned %d; wanted 401", tc.method, tc.path, response.Code)
		}
	}
}

// A public path is public only with its declared method. This includes paths
// that also have a different, private operation such as /v1/users or events.
func TestPublicRouteWrongMethodsRemainPrivate(t *testing.T) {
	handler := middleware.AuthWithPublicRoutes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), publicRoutes, "test-only-secret", nil)
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	for _, route := range publicRoutes {
		method := http.MethodGet
		if route.Method == http.MethodGet {
			method = http.MethodPatch
		}
		path := parameter.ReplaceAllString(route.Path, "synthetic")
		t.Run(method+" "+path, func(t *testing.T) {
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, httptest.NewRequest(method, path, nil))
			if out.Code != http.StatusUnauthorized {
				t.Fatalf("wrong method became public: status=%d", out.Code)
			}
		})
	}
}

func TestOnlyRequiredGuestOperationsArePublic(t *testing.T) {
	handler := middleware.AuthWithPublicRoutes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), publicRoutes, "test-only-secret", nil)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/v1/events", http.StatusNoContent},
		{http.MethodGet, "/v1/events/event-1", http.StatusNoContent},
		{http.MethodGet, "/v1/events/event-1/categories", http.StatusNoContent},
		{http.MethodPost, "/v1/events", http.StatusUnauthorized},
		{http.MethodPatch, "/v1/events/event-1", http.StatusUnauthorized},
		{http.MethodGet, "/v1/ticket-types", http.StatusNoContent},
		{http.MethodPost, "/v1/ticket-types", http.StatusUnauthorized},
		{http.MethodPost, "/v1/tickets/reserve", http.StatusUnauthorized},
		{http.MethodPost, "/v1/orders", http.StatusNoContent},
		{http.MethodPost, "/v1/checkout-attempts/release-check", http.StatusNoContent},
		{http.MethodGet, "/v1/checkout-attempts/release-check", http.StatusUnauthorized},
		{http.MethodPost, "/v1/orders/order-1/confirmation", http.StatusNoContent},
		{http.MethodGet, "/v1/orders/order-1/confirmation", http.StatusUnauthorized},
		{http.MethodGet, "/v1/orders/order-1", http.StatusUnauthorized},
		{http.MethodGet, "/v1/orders/order-1/confirmation/extra", http.StatusUnauthorized},
		{http.MethodPost, "/v1/payments/intent", http.StatusNoContent},
		{http.MethodPost, "/v1/refund-requests", http.StatusNoContent},
		{http.MethodPost, "/v1/refund-eligible-tickets", http.StatusNoContent},
		{http.MethodPost, "/v1/refund-requests/folio-1/status", http.StatusNoContent},
		{http.MethodPost, "/v1/refund-requests/guest-access/start", http.StatusNoContent},
		{http.MethodPost, "/v1/refund-requests/guest-access/verify", http.StatusNoContent},
		{http.MethodGet, "/v1/refund-requests/guest-access/start", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/folio-1/approve", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/folio-1/reject", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/folio-1/process", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/queue", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/external/resolve", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/external/claim", http.StatusUnauthorized},
		{http.MethodPost, "/v1/refund-requests/folio-1/resolve", http.StatusUnauthorized},
		{http.MethodPost, "/v1/payments", http.StatusUnauthorized},
		{http.MethodPost, "/v1/users", http.StatusNoContent},
		{http.MethodPost, "/v1/users/confirm", http.StatusNoContent},
		{http.MethodGet, "/v1/users/confirm", http.StatusUnauthorized},
		{http.MethodGet, "/v1/users", http.StatusUnauthorized},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
		if response.Code != tc.want {
			t.Errorf("%s %s returned %d; wanted %d", tc.method, tc.path, response.Code, tc.want)
		}
	}
}

// Keep this table aligned with every google.api.http operation in osmi.proto.
// It catches an accidental new public method or a variable route swallowing a
// sensitive static route before the request can reach the Server authorizer.
func TestAllDeclaredRoutesAnonymousBoundary(t *testing.T) {
	handler := middleware.AuthWithPublicRoutes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), publicRoutes, "test-only-secret", nil)
	for _, tc := range []struct {
		method, path string
		public       bool
	}{
		{"POST", "/v1/payments/intent", true},
		{"POST", "/v1/payments", false},
		{"POST", "/v1/webhooks/stripe", true},
		{"GET", "/v1/health", false},
		{"POST", "/v1/orders", true},
		{"POST", "/v1/checkout-attempts/release-check", true},
		{"POST", "/v1/orders/order-1/confirmation", true},
		{"POST", "/v1/auth/login", true},
		{"POST", "/v1/auth/logout", false},
		{"POST", "/v1/auth/refresh", true},
		{"POST", "/v1/users", true},
		{"POST", "/v1/users/confirm", true},
		{"GET", "/v1/users/confirm", false},
		{"GET", "/v1/users/user-1", false},
		{"PATCH", "/v1/users/user-1", false},
		{"DELETE", "/v1/users/user-1", false},
		{"GET", "/v1/users", false},
		{"POST", "/v1/customers", false},
		{"GET", "/v1/customers/customer-1", false},
		{"PATCH", "/v1/customers/customer-1", false},
		{"GET", "/v1/customers", false},
		{"GET", "/v1/customers/stats", false},
		{"GET", "/v1/customers/customer-1/tickets", false},
		{"POST", "/v1/events", false},
		{"GET", "/v1/events/event-1", true},
		{"GET", "/v1/events", true},
		{"PATCH", "/v1/events/event-1", false},
		{"POST", "/v1/categories", false},
		{"GET", "/v1/events/event-1/categories", true},
		{"POST", "/v1/ticket-types", false},
		{"GET", "/v1/ticket-types/type-1", true},
		{"GET", "/v1/ticket-types", true},
		{"PATCH", "/v1/ticket-types/type-1", false},
		{"DELETE", "/v1/ticket-types/type-1", false},
		{"GET", "/v1/check-in/events", false},
		{"POST", "/v1/tickets/validate", false},
		{"POST", "/v1/tickets/reserve", false},
		{"POST", "/v1/tickets/check-in", false},
		{"POST", "/v1/tickets/ticket-1/transfer", false},
		{"GET", "/v1/tickets", false},
		{"GET", "/v1/users/user-1/tickets", false},
		{"PATCH", "/v1/tickets/ticket-1/status", false},
		{"PATCH", "/v1/tickets/ticket-1", false},
		{"GET", "/v1/tickets/ticket-1", false},
		{"GET", "/v1/tickets/stats/event-1", false},
		{"POST", "/v1/tickets/expire-reservations", false},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, httptest.NewRequest(tc.method, tc.path, nil))
			want := http.StatusUnauthorized
			if tc.public {
				want = http.StatusNoContent
			}
			if out.Code != want {
				t.Fatalf("status=%d want=%d", out.Code, want)
			}
		})
	}
}
