package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestRequestIDNeverLogsArbitraryClientText(t *testing.T) {
	known := uuid.NewString()
	for _, tc := range []struct{ supplied, want string }{
		{"", "generated"},
		{"buyer@example.invalid secret=synthetic", "generated"},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "generated"},
		{known, known},
	} {
		request := httptest.NewRequest(http.MethodGet, "/v1/events", nil)
		request.Header.Set("X-Request-ID", tc.supplied)
		response := httptest.NewRecorder()
		RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := GetRequestID(r.Context())
			if tc.want == "generated" {
				if _, err := uuid.Parse(got); err != nil || got == tc.supplied {
					t.Errorf("unsafe generated request ID")
				}
			} else if got != tc.want {
				t.Errorf("valid request ID changed")
			}
		})).ServeHTTP(response, request)
	}
}
