// osmi-gateway/internal/server/server.go
package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/osmitickets-stack/osmi-gateway/internal/cache"
	"github.com/osmitickets-stack/osmi-gateway/internal/config"
	gatewayGrpc "github.com/osmitickets-stack/osmi-gateway/internal/grpc"
	"github.com/osmitickets-stack/osmi-gateway/internal/handlers/health"
	"github.com/osmitickets-stack/osmi-gateway/internal/handlers/webhook"
	"github.com/osmitickets-stack/osmi-gateway/internal/middleware"

	pb "github.com/osmitickets-stack/osmi-protobuf/gen/pb"
	"google.golang.org/grpc/metadata"
)

type Server struct {
	config      *config.Config
	grpcConn    *gatewayGrpc.ClientConnection
	httpServer  *http.Server
	redisClient *cache.RedisClient
}

// Public routes are limited to flows that do not reveal customer records.
// Customer profiles are created atomically by registration, not by an
// unauthenticated /v1/customers request.
var publicRoutes = []middleware.PublicRoute{
	{Method: http.MethodPost, Path: "/v1/auth/login", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/auth/refresh", DedicatedAuth: true},
	{Method: http.MethodGet, Path: "/v1/events"},
	{Method: http.MethodGet, Path: "/v1/events/{public_id}"},
	{Method: http.MethodGet, Path: "/v1/events/{public_id}/categories"},
	{Method: http.MethodGet, Path: "/v1/ticket-types"},
	{Method: http.MethodGet, Path: "/v1/ticket-types/{id}"},
	{Method: http.MethodPost, Path: "/v1/orders"},
	{Method: http.MethodPost, Path: "/v1/checkout-attempts/release-check"},
	{Method: http.MethodPost, Path: "/v1/buyer-support/start", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/buyer-support/status", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/buyer-support/contact", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/buyer-support/verify", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/guest-recovery/start", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/guest-recovery/verify", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/guest-recovery/tickets", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/guest-recovery/ticket", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/guest-recovery/end", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/orders/{order_id}/confirmation"},
	{Method: http.MethodPost, Path: "/v1/payments/intent"},
	{Method: http.MethodPost, Path: "/v1/refund-requests"},
	{Method: http.MethodPost, Path: "/v1/refund-eligible-tickets"},
	{Method: http.MethodPost, Path: "/v1/refund-requests/{folio}/status"},
	{Method: http.MethodPost, Path: "/v1/refund-requests/guest-access/start"},
	{Method: http.MethodPost, Path: "/v1/refund-requests/guest-access/verify"},
	{Method: http.MethodPost, Path: "/v1/webhooks/stripe", DedicatedAuth: true},
	{Method: http.MethodPost, Path: "/v1/users"},
	{Method: http.MethodPost, Path: "/v1/users/confirm"},
}

func NewServer(cfg *config.Config) (*Server, error) {
	trustedProxies, err := middleware.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET_KEY is required")
	}
	if cfg.RedisURL == "" {
		return nil, fmt.Errorf("REDIS_URL is required for token revocation")
	}

	grpcConn, err := gatewayGrpc.NewClientConnection(cfg)
	if err != nil {
		return nil, err
	}

	// Private routes must never accept a previously revoked token while the
	// revocation store is absent. A later Redis failure is handled by Auth.
	redisClient, err := cache.NewRedisClient(cfg.RedisURL, cfg.RedisPassword, cfg.RedisDB)
	if err != nil {
		grpcConn.Close()
		return nil, fmt.Errorf("connect token revocation store: %w", err)
	}
	log.Println("✅ Redis connected for token blacklist")

	mux := runtime.NewServeMux(
		runtime.WithMetadata(checkoutAdmissionMetadata),
		runtime.WithIncomingHeaderMatcher(
			trustedIncomingHeaderMatcher,
		),
	)

	grpcClient := pb.NewOsmiServiceClient(
		grpcConn.GetConnection(),
	)

	err = pb.RegisterOsmiServiceHandlerClient(
		context.Background(),
		mux,
		grpcClient,
	)
	if err != nil {
		grpcConn.Close()
		if redisClient != nil {
			redisClient.Close()
		}
		return nil, err
	}

	var handler http.Handler = mux

	handler = middleware.Recovery(handler)
	handler = middleware.RequestID(handler)
	handler = middleware.Logging(handler)
	handler = middleware.RateLimitWithTrustedProxies(handler, trustedProxies)
	handler = middleware.TicketTransferGate(handler, cfg.TicketTransfersEnabled)
	handler = middleware.AuthWithPublicRoutes(handler, publicRoutes, cfg.JWTSecret, redisClient)
	handler = middleware.PrivateNoStore(handler)
	handler = middleware.CORS(handler)

	mainMux := http.NewServeMux()
	mainMux.Handle("/", handler)
	mainMux.HandleFunc("/health", health.HealthHandler)
	mainMux.HandleFunc("/v1/webhooks/stripe", webhook.StripeWebhookHandler(grpcConn.GetConnection()))

	httpServer := &http.Server{
		Addr:         ":" + cfg.HTTPPort,
		Handler:      mainMux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	return &Server{
		config:      cfg,
		grpcConn:    grpcConn,
		httpServer:  httpServer,
		redisClient: redisClient,
	}, nil
}

func (s *Server) Start() error {
	return s.httpServer.ListenAndServe()
}

func (s *Server) Stop(ctx context.Context) error {
	if s.redisClient != nil {
		s.redisClient.Close()
	}
	if s.grpcConn != nil {
		s.grpcConn.Close()
	}
	if s.httpServer != nil {
		return s.httpServer.Shutdown(ctx)
	}
	return nil
}

// trustedIncomingHeaderMatcher impide que un cliente HTTP
// inyecte la identidad interna del usuario.
func trustedIncomingHeaderMatcher(key string) (string, bool) {
	mapped, ok := runtime.DefaultHeaderMatcher(key)
	if !ok {
		return "", false
	}

	// user-id pertenece exclusivamente a la capa de autenticación.
	normalized := strings.ReplaceAll(strings.ToLower(mapped), "_", "-")
	if normalized == "osmi-checkout-admission" || normalized == "x-osmi-checkout-admission" ||
		normalized == "user-id" || normalized == "x-user-id" || normalized == "role" || normalized == "roles" || normalized == "is-superuser" || normalized == "is-staff" {
		return "", false
	}

	return mapped, true
}

// Only the explicit HTTP admission header reaches the order and intent RPCs.
func checkoutAdmissionMetadata(_ context.Context, r *http.Request) metadata.MD {
	if r.Method != http.MethodPost || (r.URL.Path != "/v1/orders" && r.URL.Path != "/v1/payments/intent") {
		return nil
	}
	values := r.Header.Values("X-OSMI-Checkout-Admission")
	if len(values) != 1 || len(values[0]) != 43 {
		return nil
	}
	return metadata.Pairs("osmi-checkout-admission", values[0])
}
