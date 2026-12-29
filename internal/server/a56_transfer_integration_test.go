package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/osmitickets-stack/osmi-gateway/internal/config"
)

// Exercise the existing transfer endpoint against the same Server and DB.
// The principal Gateway stays closed by default throughout the combined suite.
func a56ExerciseHTTPTransfer(t *testing.T, cfg *config.Config, client *http.Client, ticket, recipientID, ownerToken, recipientToken string) {
	t.Helper()
	config := *cfg
	config.TicketTransfersEnabled = true
	gateway, err := NewServer(&config)
	if err != nil {
		t.Fatal("isolated transfer Gateway unavailable")
	}
	defer gateway.Stop(context.Background())
	httpServer := httptest.NewServer(gateway.httpServer.Handler)
	defer httpServer.Close()
	body, err := json.Marshal(map[string]string{"toCustomerId": recipientID})
	if err != nil {
		t.Fatal("could not build transfer fixture")
	}
	post := func(token string) int {
		req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/tickets/"+ticket+"/transfer", bytes.NewReader(body))
		if err != nil {
			return 0
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if code := post(recipientToken); code != 404 {
		t.Fatalf("non-owner transfer returned %d", code)
	}
	results := make(chan int, 2)
	var release sync.WaitGroup
	release.Add(1)
	for i := 0; i < 2; i++ {
		go func() {
			release.Wait()
			results <- post(ownerToken)
		}()
	}
	release.Done()
	var success, denied int
	for i := 0; i < 2; i++ {
		switch <-results {
		case 200:
			success++
		case 400, 403, 404:
			denied++
		}
	}
	if success != 1 || denied != 1 {
		t.Fatalf("concurrent transfers returned success=%d denied=%d", success, denied)
	}
	t.Log("A56_HTTP_TRANSFER_ONE_WINNER=PASS")
}
