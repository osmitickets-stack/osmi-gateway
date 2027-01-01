package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckoutAdmissionOnlyOnOrderAndIntent(t *testing.T) {
	grant := strings.Repeat("A", 43)
	for _, tt := range []struct {
		method, path string
		values       []string
		accepted     bool
	}{
		{"POST", "/v1/orders", []string{grant}, true},
		{"POST", "/v1/payments/intent", []string{grant}, true},
		{"GET", "/v1/orders", []string{grant}, false},
		{"POST", "/v1/orders/other/confirmation", []string{grant}, false},
		{"POST", "/v1/webhooks/stripe", []string{grant}, false},
		{"POST", "/v1/orders", []string{grant, grant}, false},
		{"POST", "/v1/orders", []string{"invalid"}, false},
	} {
		req := httptest.NewRequest(tt.method, tt.path, http.NoBody)
		for _, value := range tt.values {
			req.Header.Add("X-OSMI-Checkout-Admission", value)
		}
		md := checkoutAdmissionMetadata(req.Context(), req)
		if (len(md.Get("osmi-checkout-admission")) == 1) != tt.accepted {
			t.Errorf("%s %s: unexpected metadata", tt.method, tt.path)
		}
	}
	for _, alias := range []string{"Grpc-Metadata-Osmi-Checkout-Admission", "Grpc-Metadata-X-Osmi-Checkout-Admission"} {
		if _, ok := trustedIncomingHeaderMatcher(alias); ok {
			t.Errorf("unexpected admission alias %q", alias)
		}
	}
}
