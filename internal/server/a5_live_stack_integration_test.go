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
DELETE FROM ticketing.event_staff WHERE event_id IN (SELECT id FROM ticketing.events WHERE slug IN ('a5-%[1]s','a5-b-%[1]s'));
DELETE FROM ticketing.tickets WHERE ticket_type_id IN (SELECT id FROM ticketing.ticket_types WHERE name='A5-%[1]s');
DELETE FROM ticketing.ticket_types WHERE name='A5-%[1]s';
DELETE FROM ticketing.events WHERE slug IN ('a5-%[1]s','a5-b-%[1]s');
DELETE FROM ticketing.organizers WHERE slug IN ('a5-%[1]s','a5-b-%[1]s');
DELETE FROM crm.customers WHERE user_id IN (SELECT id FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid');
DELETE FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid';
COMMIT;`, unique))
	})
	type buyer struct{ id, email, token string }
	// Two buyers, event-A staff, event-A organizer and an administrator all
	// enter through the same public registration flow. Their privileged DB
	// assignments below exist only inside this guarded synthetic database.
	buyers := make([]buyer, 5)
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
	staffInternalID := query(fmt.Sprintf("UPDATE auth.users SET is_staff=true WHERE email='%s' RETURNING id", buyers[2].email))
	organizerInternalID := query(fmt.Sprintf("SELECT id FROM auth.users WHERE email='%s'", buyers[3].email))
	query(fmt.Sprintf("UPDATE auth.users SET is_staff=true,is_superuser=true WHERE email='%s' RETURNING id", buyers[4].email))
	organizerID := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email,user_id,approval_status) VALUES ('A5 Synthetic','a5-%s','a5@example.invalid',%s,'approved') RETURNING id", unique, organizerInternalID))
	eventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility) VALUES (%s,'a5-%s','A5 Synthetic',NOW()+INTERVAL '1 day',NOW()+INTERVAL '1 day 2 hours','published','public') RETURNING id", organizerID, unique))
	eventPublicID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.events WHERE id=%s", eventID))
	query(fmt.Sprintf("INSERT INTO ticketing.event_staff(event_id,user_id,role,is_active) VALUES (%s,%s,'checkin_staff',true) RETURNING id", eventID, staffInternalID))
	otherOrganizerID := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email) VALUES ('A5 Other','a5-b-%s','a5-b@example.invalid') RETURNING id", unique))
	otherEventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility) VALUES (%s,'a5-b-%s','A5 Other',NOW()+INTERVAL '1 day',NOW()+INTERVAL '1 day 2 hours','published','public') RETURNING public_uuid", otherOrganizerID, unique))
	typeID := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity,reserved_quantity,sold_quantity) VALUES (%s,'A5-%s',10,'MXN',1,0,1) RETURNING id", eventID, unique))
	ownerCustomer := query(fmt.Sprintf("SELECT c.id FROM crm.customers c JOIN auth.users u ON u.id=c.user_id WHERE u.email='%s'", buyers[0].email))
	ownerCustomerPublicID := query(fmt.Sprintf("SELECT public_uuid FROM crm.customers WHERE id=%s", ownerCustomer))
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
	for _, tc := range []struct {
		name, token  string
		wantA, wantB bool
	}{
		{"buyer", buyers[0].token, false, false},
		{"staff A", buyers[2].token, true, false},
		{"organizer A", buyers[3].token, true, false},
		{"administrator", buyers[4].token, true, true},
	} {
		t.Run("check-in events/"+tc.name, func(t *testing.T) {
			code, result := request(http.MethodGet, "/v1/check-in/events", tc.token, "")
			if code != 200 {
				t.Fatalf("status=%d, want 200", code)
			}
			events, _ := result["events"].([]any)
			gotA, gotB := false, false
			for _, raw := range events {
				event, _ := raw.(map[string]any)
				gotA = gotA || event["publicId"] == eventPublicID
				gotB = gotB || event["publicId"] == otherEventID
			}
			if gotA != tc.wantA || gotB != tc.wantB || (!tc.wantA && !tc.wantB && len(events) != 0) {
				t.Fatalf("event scope mismatch: count=%d A=%t B=%t", len(events), gotA, gotB)
			}
		})
	}
	if code, _ := request(http.MethodGet, "/v1/check-in/events", "", ""); code != 401 {
		t.Fatalf("anonymous scanner discovery: %d", code)
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[2].token, ""); code != 404 || detail["qrCredential"] != nil {
		t.Fatalf("event staff accessed buyer QR: %d", code)
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[3].token, ""); code != 404 || detail["qrCredential"] != nil {
		t.Fatalf("organizer accessed buyer QR: %d", code)
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[4].token, ""); code != 200 || (detail["qrCredential"] != nil && detail["qrCredential"] != "") {
		t.Fatalf("administrator QR must stay private to buyer: %d", code)
	}
	// Exact HTTP method/path/actor expectations for equivalent private reads.
	// The legacy user/customer ticket paths are deliberately unavailable even
	// when authenticated: the canonical collection derives ownership from DB.
	for _, tc := range []struct {
		name, method, path, token string
		want                      int
	}{
		{"guest own list", "GET", "/v1/tickets", "", 401},
		{"buyer own list", "GET", "/v1/tickets", buyers[0].token, 200},
		{"buyer B own list", "GET", "/v1/tickets", buyers[1].token, 200},
		{"staff own list", "GET", "/v1/tickets", buyers[2].token, 200},
		{"organizer own list", "GET", "/v1/tickets", buyers[3].token, 200},
		{"admin own list", "GET", "/v1/tickets", buyers[4].token, 200},
		{"guest legacy user tickets", "GET", "/v1/users/" + buyers[0].id + "/tickets", "", 401},
		{"buyer legacy user tickets", "GET", "/v1/users/" + buyers[0].id + "/tickets", buyers[0].token, 501},
		{"admin legacy user tickets", "GET", "/v1/users/" + buyers[0].id + "/tickets", buyers[4].token, 501},
		{"guest legacy customer tickets", "GET", "/v1/customers/" + ownerCustomerPublicID + "/tickets", "", 401},
		{"buyer legacy customer tickets", "GET", "/v1/customers/" + ownerCustomerPublicID + "/tickets", buyers[0].token, 501},
		{"admin legacy customer tickets", "GET", "/v1/customers/" + ownerCustomerPublicID + "/tickets", buyers[4].token, 501},
		{"guest customer", "GET", "/v1/customers/" + ownerCustomerPublicID, "", 401},
		{"buyer own customer", "GET", "/v1/customers/" + ownerCustomerPublicID, buyers[0].token, 200},
		{"buyer B customer", "GET", "/v1/customers/" + ownerCustomerPublicID, buyers[1].token, 404},
		{"staff customer", "GET", "/v1/customers/" + ownerCustomerPublicID, buyers[2].token, 404},
		{"organizer customer", "GET", "/v1/customers/" + ownerCustomerPublicID, buyers[3].token, 404},
		{"admin customer", "GET", "/v1/customers/" + ownerCustomerPublicID, buyers[4].token, 200},
		{"guest customer list", "GET", "/v1/customers", "", 401},
		{"buyer customer list", "GET", "/v1/customers", buyers[0].token, 403},
		{"staff customer list", "GET", "/v1/customers", buyers[2].token, 403},
		{"organizer customer list", "GET", "/v1/customers", buyers[3].token, 403},
		{"admin customer list", "GET", "/v1/customers", buyers[4].token, 200},
		{"staff other user", "GET", "/v1/users/" + buyers[0].id, buyers[2].token, 404},
		{"organizer other user", "GET", "/v1/users/" + buyers[0].id, buyers[3].token, 404},
		{"admin other user", "GET", "/v1/users/" + buyers[0].id, buyers[4].token, 200},
	} {
		t.Run("route role/"+tc.name, func(t *testing.T) {
			// Keep the production rate limiter enabled. This sequential audit
			// exercises more than its 20-request burst from one loopback IP.
			time.Sleep(125 * time.Millisecond)
			code, body := request(tc.method, tc.path, tc.token, "")
			if code != tc.want {
				t.Fatalf("%s %s: status=%d want=%d", tc.method, tc.path, code, tc.want)
			}
			if tc.path == "/v1/tickets" && code == 200 {
				tickets, _ := body["tickets"].([]any)
				wantCount := 0
				if tc.token == buyers[0].token {
					wantCount = 1
				}
				if len(tickets) != wantCount {
					t.Fatalf("private ticket list count=%d want=%d", len(tickets), wantCount)
				}
				for _, raw := range tickets {
					ticket, _ := raw.(map[string]any)
					if ticket["qrCredential"] != nil && ticket["qrCredential"] != "" {
						t.Fatal("collection exposed a private QR credential")
					}
				}
			}
		})
	}
	beforeTicket := query(fmt.Sprintf("SELECT status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID))
	beforeEvent := query(fmt.Sprintf("SELECT name,status FROM ticketing.events WHERE public_uuid='%s'", otherEventID))
	beforeStock := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID))
	// Every request below must fail before any state transition. These are
	// synthetic local records; no payment or real credential is involved.
	for _, tc := range []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"guest ticket edit", "PATCH", "/v1/tickets/" + ticketID, "", `{"attendeeName":"tamper"}`, 401},
		{"buyer ticket edit", "PATCH", "/v1/tickets/" + ticketID, buyers[0].token, `{"attendeeName":"tamper"}`, 403},
		{"staff ticket edit", "PATCH", "/v1/tickets/" + ticketID, buyers[2].token, `{"attendeeName":"tamper"}`, 403},
		{"organizer ticket edit", "PATCH", "/v1/tickets/" + ticketID, buyers[3].token, `{"attendeeName":"tamper"}`, 403},
		{"admin financial status via generic edit", "PATCH", "/v1/tickets/" + ticketID, buyers[4].token, `{"status":"refunded"}`, 403},
		{"guest customer edit", "PATCH", "/v1/customers/" + ownerCustomerPublicID, "", `{"name":"tamper"}`, 401},
		{"buyer customer edit", "PATCH", "/v1/customers/" + ownerCustomerPublicID, buyers[0].token, `{"name":"tamper"}`, 403},
		{"staff customer edit", "PATCH", "/v1/customers/" + ownerCustomerPublicID, buyers[2].token, `{"name":"tamper"}`, 403},
		{"organizer customer edit", "PATCH", "/v1/customers/" + ownerCustomerPublicID, buyers[3].token, `{"name":"tamper"}`, 403},
		{"guest other event edit", "PATCH", "/v1/events/" + otherEventID, "", `{"name":"tamper"}`, 401},
		{"buyer other event edit", "PATCH", "/v1/events/" + otherEventID, buyers[0].token, `{"name":"tamper"}`, 403},
		{"staff other event edit", "PATCH", "/v1/events/" + otherEventID, buyers[2].token, `{"name":"tamper"}`, 403},
		{"organizer other event edit", "PATCH", "/v1/events/" + otherEventID, buyers[3].token, `{"name":"tamper"}`, 403},
		{"guest standalone reserve", "POST", "/v1/tickets/reserve", "", `{}`, 401},
		{"buyer standalone reserve", "POST", "/v1/tickets/reserve", buyers[0].token, `{}`, 501},
		{"admin standalone reserve", "POST", "/v1/tickets/reserve", buyers[4].token, `{}`, 501},
		{"guest transfer gate", "POST", "/v1/tickets/" + ticketID + "/transfer", "", `{}`, 401},
		{"owner transfer gate", "POST", "/v1/tickets/" + ticketID + "/transfer", buyers[0].token, `{}`, 503},
		{"admin transfer gate", "POST", "/v1/tickets/" + ticketID + "/transfer", buyers[4].token, `{}`, 503},
		{"guest expiry", "POST", "/v1/tickets/expire-reservations", "", `{}`, 401},
		{"buyer expiry unavailable", "POST", "/v1/tickets/expire-reservations", buyers[0].token, `{}`, 501},
		{"staff expiry unavailable", "POST", "/v1/tickets/expire-reservations", buyers[2].token, `{}`, 501},
		{"organizer expiry unavailable", "POST", "/v1/tickets/expire-reservations", buyers[3].token, `{}`, 501},
	} {
		t.Run("rejected write/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, _ := request(tc.method, tc.path, tc.token, tc.body)
			if code != tc.want {
				t.Fatalf("%s %s: status=%d want=%d", tc.method, tc.path, code, tc.want)
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)); got != beforeTicket {
		t.Fatal("rejected writes changed ticket state")
	}
	if got := query(fmt.Sprintf("SELECT name,status FROM ticketing.events WHERE public_uuid='%s'", otherEventID)); got != beforeEvent {
		t.Fatal("rejected writes changed event state")
	}
	if got := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)); got != beforeStock {
		t.Fatal("rejected writes changed inventory")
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
