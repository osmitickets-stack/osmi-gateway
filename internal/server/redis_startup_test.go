package server

import (
	"strings"
	"testing"

	"github.com/osmitickets-stack/osmi-gateway/internal/config"
)

func TestGatewayRequiresRevocationStore(t *testing.T) {
	_, err := NewServer(&config.Config{JWTSecret: "a5-isolated-only"})
	if err == nil || !strings.Contains(err.Error(), "REDIS_URL is required") {
		t.Fatalf("gateway started without a revocation store: %v", err)
	}
}
