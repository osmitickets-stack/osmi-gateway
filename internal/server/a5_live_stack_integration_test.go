package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/osmitickets-stack/osmi-gateway/internal/config"
	"github.com/osmitickets-stack/osmi-gateway/internal/testutil/grpcpki"
	"github.com/osmitickets-stack/osmi-gateway/internal/transportsecurity"
)

// This opt-in test crosses a real HTTP Gateway, mutual TLS, a separate Server
// process, and the guarded local PostgreSQL cluster. It never calls Stripe or
// SES, and it refuses any database other than the synthetic A5 test cluster.
func TestA5RegistrationAuthorizationLiveStackIntegration(t *testing.T) {
	serverBinary := os.Getenv("OSMI_A5_SERVER_BINARY")
	databaseURL := os.Getenv("OSMI_TEST_DATABASE_URL")
	if serverBinary == "" || databaseURL == "" {
		t.Skip("set OSMI_A5_SERVER_BINARY and OSMI_TEST_DATABASE_URL for the isolated live-stack test")
	}
	if !strings.HasPrefix(databaseURL, "postgres://osmi@127.0.0.1:55440/osmidb_test?") {
		t.Fatal("refusing to run outside the isolated A5 PostgreSQL cluster")
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Fatal("psql is required to verify the isolated database guard")
	}
	query := func(sql string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, psql, "-X", "-w", "-q", "-A", "-t", "-d", databaseURL, "-c", sql).CombinedOutput()
		if err != nil {
			t.Fatalf("isolated SQL failed: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := query("SELECT current_database(), current_user, (SELECT marker FROM public.osmi_checkin_test_guard LIMIT 1), (SELECT version FROM public.schema_migrations LIMIT 1), (SELECT dirty FROM public.schema_migrations LIMIT 1)"); got != "osmidb_test|osmi|osmi-checkin-isolated-v1|17|f" {
		t.Fatalf("isolated database guard mismatch: %q", got)
	}

	ca := grpcpki.New(t)
	backendID := ca.Issue(t, "osmi-server", x509.ExtKeyUsageServerAuth, false)
	clientID := ca.Issue(t, "osmi-gateway", x509.ExtKeyUsageClientAuth, false)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	secret := "a5-isolated-only-0123456789abcdef0123456789abcdef"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, serverBinary)
	isolatedHome := t.TempDir()
	cmd.Dir = isolatedHome // Never load a repository or production .env file.
	// Do not inherit AWS, Stripe or other credentials from the developer's
	// machine. The child needs only a minimal Windows runtime and synthetic data.
	cmd.Env = []string{
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
		"WINDIR=" + os.Getenv("WINDIR"),
		"PATH=" + os.Getenv("PATH"),
		"TEMP=" + isolatedHome,
		"TMP=" + isolatedHome,
		"USERPROFILE=" + isolatedHome,
		"HOME=" + isolatedHome,
		"AWS_EC2_METADATA_DISABLED=true",
		"AWS_REGION=us-east-1",
		"DATABASE_URL=" + databaseURL,
		"GRPC_PORT=" + fmt.Sprint(port),
		"OSMI_GRPC_BIND_HOST=127.0.0.1",
		"OSMI_HEALTH_BIND_HOST=127.0.0.1",
		"GRPC_TLS_CA_FILE=" + ca.File,
		"GRPC_TLS_CERT_FILE=" + backendID.CertFile,
		"GRPC_TLS_KEY_FILE=" + backendID.KeyFile,
		"GRPC_TLS_GATEWAY_DNS_NAME=osmi-gateway",
		"JWT_SECRET_KEY=" + secret,
		"TICKET_QR_ACTIVE_KEY_ID=a5",
		"TICKET_QR_SIGNING_KEY=a5-isolated-only-0123456789abcdef0123456789abcdef",
		"REDIS_URL=127.0.0.1:1",
		"STRIPE_SECRET_KEY=sk_test_a5_isolated_never_used",
		"STRIPE_WEBHOOK_SECRET=whsec_a5_isolated_never_used",
	}
	var backendLog bytes.Buffer
	cmd.Stdout, cmd.Stderr = &backendLog, &backendLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err != nil {
		t.Fatal("isolated Server did not start; inspect the local synthetic process log")
	} else {
		conn.Close()
	}

	cfg := &config.Config{
		GRPCServerAddr: fmt.Sprintf("127.0.0.1:%d", port),
		JWTSecret:      secret,
		GRPCTLS: transportsecurity.Config{
			CAFile: ca.File, CertFile: clientID.CertFile,
			KeyFile: clientID.KeyFile, ServerName: "osmi-server",
		},
	}
	gw, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	httpServer := httptest.NewServer(gw.httpServer.Handler)
	t.Cleanup(httpServer.Close)
	httpClient := &http.Client{Timeout: 5 * time.Second}
	request := func(method, path, token, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, httpServer.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Grpc-Metadata-User-Id", "attacker")
		req.Header.Set("Grpc-Metadata-Is-Superuser", "true")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		_ = json.Unmarshal(data, &parsed)
		return resp.StatusCode, parsed
	}
	unique := uuid.NewString()
	password := "a5-isolated-test-password"
	// The fixture contains only synthetic records. Remove it from the guarded
	// database even when a later assertion fails.
	t.Cleanup(func() {
		// Ticket codes can be normalized by the database. The unique synthetic
		// ticket type is the stable fixture owner; remove its tickets first.
		query(fmt.Sprintf(`BEGIN;
DELETE FROM ticketing.tickets WHERE ticket_type_id IN (SELECT id FROM ticketing.ticket_types WHERE name='A5-%[1]s');
DELETE FROM ticketing.ticket_types WHERE name='A5-%[1]s';
DELETE FROM ticketing.events WHERE slug='a5-%[1]s';
DELETE FROM ticketing.organizers WHERE slug='a5-%[1]s';
DELETE FROM crm.customers WHERE user_id IN (SELECT id FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid');
DELETE FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid';
COMMIT;`, unique))
	})
	type buyer struct{ id, email, token string }
	buyers := make([]buyer, 2)
	for i := range buyers {
		buyers[i].email = fmt.Sprintf("a5-%d-%s@example.invalid", i, unique)
		payload, _ := json.Marshal(map[string]string{"name": "Synthetic Buyer", "email": buyers[i].email, "password": password, "role": "admin"})
		code, created := request(http.MethodPost, "/v1/users", "", string(payload))
		if code != 200 || created["role"] != "customer" {
			t.Fatalf("public registration: status=%d role=%v", code, created["role"])
		}
		buyers[i].id, _ = created["userId"].(string)
		login, _ := json.Marshal(map[string]string{"email": buyers[i].email, "password": password})
		code, logged := request(http.MethodPost, "/v1/auth/login", "", string(login))
		buyers[i].token, _ = logged["token"].(string)
		if code != 200 || buyers[i].token == "" || buyers[i].id == "" {
			t.Fatalf("isolated login/registration failed: status=%d", code)
		}
	}
	for _, buyer := range buyers {
		if got := query(fmt.Sprintf("SELECT count(*), bool_and(NOT is_staff AND NOT is_superuser), (SELECT count(*) FROM crm.customers WHERE user_id=u.id) FROM auth.users u WHERE email='%s' GROUP BY u.id", buyer.email)); got != "1|t|1" {
			t.Fatalf("registration was not committed as one customer profile: %q", got)
		}
	}
	organizerID := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email) VALUES ('A5 Synthetic','a5-%s','a5@example.invalid') RETURNING id", unique))
	eventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility) VALUES (%s,'a5-%s','A5 Synthetic',NOW()+INTERVAL '1 day',NOW()+INTERVAL '1 day 2 hours','published','public') RETURNING id", organizerID, unique))
	typeID := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity,reserved_quantity,sold_quantity) VALUES (%s,'A5-%s',10,'MXN',1,0,1) RETURNING id", eventID, unique))
	ownerCustomer := query(fmt.Sprintf("SELECT c.id FROM crm.customers c JOIN auth.users u ON u.id=c.user_id WHERE u.email='%s'", buyers[0].email))
	ticketID := uuid.NewString()
	query(fmt.Sprintf("INSERT INTO ticketing.tickets(public_uuid,ticket_type_id,event_id,customer_id,code,secret_hash,qr_code_data,status,final_price,currency,sold_at,created_at,updated_at) VALUES ('%s',%s,%s,%s,'A5-%s','synthetic-hash','synthetic-current-qr','sold',10,'MXN',NOW(),NOW(),NOW())", ticketID, typeID, eventID, ownerCustomer, unique))
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[0].token, ""); code != 200 || detail["qrCredential"] != "synthetic-current-qr" {
		t.Fatalf("owner could not read current QR: status=%d", code)
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[1].token, ""); code != 404 || detail["qrCredential"] != nil {
		t.Fatalf("other buyer accessed ticket/QR: status=%d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/tickets/"+ticketID, "", ""); code != 401 {
		t.Fatalf("anonymous ticket read: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT status, checked_in_at IS NULL, qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)); got != "sold|t|synthetic-current-qr" {
		t.Fatalf("ticket read changed check-in state: %q", got)
	}
	if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, buyers[0].token, ""); code != 200 {
		t.Fatalf("owner profile read: %d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, buyers[1].token, ""); code != 404 {
		t.Fatalf("cross-buyer profile read: %d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, "", ""); code != 401 {
		t.Fatalf("anonymous profile read: %d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/customers", buyers[0].token, ""); code != 403 {
		t.Fatalf("buyer listed customers: %d", code)
	}
	claims := jwt.MapClaims{"user_id": buyers[0].id, "role": "admin", "is_staff": true, "is_superuser": true, "exp": time.Now().Add(time.Minute).Unix()}
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := request(http.MethodGet, "/v1/customers", forged, ""); code != 403 {
		t.Fatalf("client claims overrode database role: %d", code)
	}
	query(fmt.Sprintf("UPDATE auth.users SET is_active=false WHERE email='%s'", buyers[0].email))
	if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, buyers[0].token, ""); code == 200 {
		t.Fatal("inactive buyer retained profile access")
	}
	t.Log("A5 live-stack registration, ticket QR, read-only access, A/B, forged claims and inactive user: PASS")
}
