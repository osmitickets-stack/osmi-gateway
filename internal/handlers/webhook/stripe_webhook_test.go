package webhook

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStripeWebhookRejectsOversizedBodyBeforeForwarding(t *testing.T) {
	handler := StripeWebhookHandler(nil)
	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/stripe", strings.NewReader(strings.Repeat("x", 4<<20+1)))
	req.Header.Set("Stripe-Signature", "test-only")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook returned %d", recorder.Code)
	}
}
