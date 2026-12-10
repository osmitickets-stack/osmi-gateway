package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTransferGateDefaultsClosedWithoutBlockingTicketReads(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called++; w.WriteHeader(http.StatusNoContent) })
	for _, tc := range []struct {
		path, method string
		enabled      bool
		want         int
	}{
		{"/v1/tickets/ticket-id/transfer", http.MethodPost, false, http.StatusServiceUnavailable},
		{"/v1/tickets/ticket-id/transfer", http.MethodPost, true, http.StatusNoContent},
		{"/v1/tickets/ticket-id", http.MethodGet, false, http.StatusNoContent},
		{"/v1/tickets/ticket-id/transfer-extra", http.MethodPost, false, http.StatusNoContent},
	} {
		before := called
		recorder := httptest.NewRecorder()
		TicketTransferGate(next, tc.enabled).ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != tc.want {
			t.Fatalf("%s: status=%d want=%d", tc.path, recorder.Code, tc.want)
		}
		if tc.want == http.StatusServiceUnavailable && called != before {
			t.Fatal("closed gate reached transfer handler")
		}
	}
}
