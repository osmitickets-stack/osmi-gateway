package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	pb "github.com/osmitickets-stack/osmi-protobuf/gen/pb"
)

type checkoutAcceptanceTransport struct {
	pb.UnimplementedOsmiServiceServer
	version  string
	accepted bool
}

func (s *checkoutAcceptanceTransport) CreateOrder(_ context.Context, request *pb.CreateOrderRequest) (*pb.OrderResponse, error) {
	s.version = request.GetCheckoutPolicyVersion()
	s.accepted = request.GetCheckoutTermsAccepted()
	return &pb.OrderResponse{PublicId: "synthetic-order"}, nil
}

func TestCheckoutAcceptanceSurvivesGatewayJSON(t *testing.T) {
	mux := runtime.NewServeMux()
	capture := &checkoutAcceptanceTransport{}
	if err := pb.RegisterOsmiServiceHandlerServer(context.Background(), mux, capture); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/orders",
		strings.NewReader(`{"checkout_policy_version":"acceptance-test-v1","checkout_terms_accepted":true}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || capture.version != "acceptance-test-v1" || !capture.accepted {
		t.Fatalf("checkout acceptance lost at HTTP/gRPC mapping: status=%d", recorder.Code)
	}
}
