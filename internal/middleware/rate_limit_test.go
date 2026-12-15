package middleware

import (
	"net/http/httptest"
	"testing"
)

func TestClientAddressTrustBoundary(t *testing.T) {
	proxies, err := ParseTrustedProxyCIDRs("127.0.0.1/32, 10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, peer, forwarded, want string
	}{
		{"direct spoof ignored", "198.51.100.10:4011", "203.0.113.1", "198.51.100.10"},
		{"peer port ignored", "198.51.100.10:4012", "203.0.113.2", "198.51.100.10"},
		{"trusted edge", "127.0.0.1:8080", "198.51.100.10", "198.51.100.10"},
		{"spoofed prefix ignored", "127.0.0.1:8080", "203.0.113.1, 198.51.100.10", "198.51.100.10"},
		{"trusted chain", "127.0.0.1:8080", "198.51.100.10, 10.0.0.2", "198.51.100.10"},
		{"malformed header falls back to peer", "127.0.0.1:8080", "invalid", "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/events", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set("X-Forwarded-For", tc.forwarded)
			if got := clientAddress(r, proxies); got != tc.want {
				t.Fatalf("client address = %q, want %q", got, tc.want)
			}
		})
	}
	if _, err := ParseTrustedProxyCIDRs("any"); err == nil {
		t.Fatal("invalid trusted proxy configuration accepted")
	}
	if got := clientAddress(httptest.NewRequest("GET", "/", nil), nil); got != "192.0.2.1" {
		t.Fatalf("default peer = %q", got)
	}
}
