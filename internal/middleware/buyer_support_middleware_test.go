package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuyerSupportRateAndPrivateResponses(t *testing.T) {
	handler := PrivateNoStore(RateLimit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for index, action := range []string{"start", "contact", "verify", "contact", "start", "verify", "start", "status", "staff/queue"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/buyer-support/"+action, nil)
		req.RemoteAddr = "192.0.2.55:4000"
		req.Header.Set("X-Forwarded-For", "192.0.2."+string(rune('1'+index)))
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		want := http.StatusNoContent
		if index == 6 {
			want = http.StatusTooManyRequests
		}
		if resp.Code != want || resp.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("support %s status=%d cache=%q", action, resp.Code, resp.Header().Get("Cache-Control"))
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/buyer-support/start", strings.NewReader(strings.Repeat("a", 8193)))
	req.RemoteAddr = "192.0.2.56:4000"
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("support body limit returned %d", resp.Code)
	}
}
