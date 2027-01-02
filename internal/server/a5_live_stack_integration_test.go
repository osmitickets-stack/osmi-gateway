package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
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
	workerBinary := os.Getenv("OSMI_A5_WORKER_TEST_BINARY")
	databaseURL := os.Getenv("OSMI_TEST_DATABASE_URL")
	guestRecovery := os.Getenv("OSMI_A54_TEST") == "1"
	buyerSupport := os.Getenv("OSMI_A55_TEST") == "1"
	combined := os.Getenv("OSMI_A56_TEST") == "1"
	if (buyerSupport && guestRecovery) || (combined && (buyerSupport || guestRecovery)) {
		t.Fatal("select one isolated suite")
	}
	if serverBinary == "" || databaseURL == "" {
		t.Skip("set OSMI_A5_SERVER_BINARY and OSMI_TEST_DATABASE_URL for the isolated live-stack test")
	}
	if workerBinary == "" {
		t.Fatal("set OSMI_A5_WORKER_TEST_BINARY to the isolated email-worker test binary")
	}
	testDB, guard := "osmidb_test", "osmi-checkin-isolated-v1|29|f"
	if guestRecovery {
		testDB, guard = "osmidb_a54", "osmi-a54-isolated-v1|30|f"
	}
	if buyerSupport || combined {
		testDB, guard = "osmidb_a56", "osmi-a56-isolated-v1|32|f"
	}
	if !strings.HasPrefix(databaseURL, "postgres://osmi@127.0.0.1:55440/"+testDB+"?") {
		t.Fatal("refusing to run outside the isolated A5 PostgreSQL cluster")
	}
	redisURL := os.Getenv("OSMI_A5_REDIS_URL")
	if redisURL != "127.0.0.1:56379" {
		t.Fatal("this test requires isolated loopback Redis at 127.0.0.1:56379")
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
	if got := query("SELECT current_database(), current_user, (SELECT marker FROM public.osmi_checkin_test_guard LIMIT 1), (SELECT version FROM public.schema_migrations LIMIT 1), (SELECT dirty FROM public.schema_migrations LIMIT 1)"); got != testDB+"|osmi|"+guard {
		t.Fatalf("isolated database guard mismatch: %q", got)
	}
	if os.Getenv("OSMI_A5_FAKE_STRIPE_BINARY") != "1" {
		t.Fatal("this test requires a Server binary compiled with -tags=a5_isolated_stripe")
	}
	supportOrderID := uuid.NewString()
	var supportPaymentInvalid atomic.Bool
	var fakeIntentCreates atomic.Int32
	var fakeRefundCreates atomic.Int32
	var fakeRefundStatus atomic.Value
	fakeRefundStatus.Store("pending")
	var fakeRefundFolio atomic.Value
	fakeRefundFolio.Store("")
	fakeStripe := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if (buyerSupport || combined) && r.Method == http.MethodGet && r.URL.Path == "/v1/payment_intents/pi_a55_isolated" {
			var amount int64 = 2000
			if supportPaymentInvalid.Load() {
				amount = 1999
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "pi_a55_isolated", "currency": "mxn",
				"amount_received": amount, "status": "succeeded", "metadata": map[string]string{"order_id": supportOrderID},
				"latest_charge": map[string]any{"id": "ch_a55_isolated", "paid": true, "amount_refunded": 0}})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents" {
			if !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "osmi-pi-") {
				http.Error(w, "missing idempotency key", http.StatusBadRequest)
				return
			}
			fakeIntentCreates.Add(1)
			_, _ = io.WriteString(w, `{"id":"pi_a5_isolated","client_secret":"pi_a5_isolated_secret_test","amount":1000,"currency":"mxn","status":"requires_payment_method"}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/payment_intents/pi_a5_isolated" {
			_, _ = io.WriteString(w, `{"id":"pi_a5_isolated","client_secret":"pi_a5_isolated_secret_test","amount":1000,"currency":"mxn","status":"requires_payment_method"}`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/refunds" {
			if err := r.ParseForm(); err != nil || r.Header.Get("Idempotency-Key") == "" ||
				r.PostForm.Get("payment_intent") != "pi_a5_isolated" ||
				r.PostForm.Get("amount") != "1000" ||
				r.PostForm.Get("metadata[osmi_refund_request]") == "" {
				http.Error(w, "invalid isolated refund request", http.StatusBadRequest)
				return
			}
			fakeRefundCreates.Add(1)
			fakeRefundFolio.Store(r.PostForm.Get("metadata[osmi_refund_request]"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "re_a5_isolated", "payment_intent": "pi_a5_isolated",
				"amount": 1000, "currency": "mxn", "status": fakeRefundStatus.Load().(string),
				"metadata": map[string]string{"osmi_refund_request": r.PostForm.Get("metadata[osmi_refund_request]")},
			})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/refunds" && r.URL.Query().Get("payment_intent") == "pi_a5_isolated" {
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{
				"id": "re_a5_isolated", "payment_intent": "pi_a5_isolated", "amount": 1000,
				"currency": "mxn", "status": fakeRefundStatus.Load().(string),
				"metadata": map[string]string{"osmi_refund_request": fakeRefundFolio.Load().(string)},
			}}})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/refunds/re_a5_isolated" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "re_a5_isolated", "payment_intent": "pi_a5_isolated", "amount": 1000,
				"currency": "mxn", "status": fakeRefundStatus.Load().(string),
				"metadata": map[string]string{"osmi_refund_request": fakeRefundFolio.Load().(string)},
			})
			return
		}
		http.Error(w, "unexpected fake Stripe operation", http.StatusBadRequest)
	}))
	fakeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fakeStripe.Listener = fakeListener
	fakeStripe.Start()
	t.Cleanup(fakeStripe.Close)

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
		"REDIS_URL=" + redisURL,
		"STRIPE_SECRET_KEY=sk_test_a5_isolated_never_used",
		"STRIPE_WEBHOOK_SECRET=whsec_a5_isolated_never_used",
		"OSMI_TICKET_REFUNDS_ENABLED=true",
		"OSMI_GUEST_PURCHASE_RECOVERY_ENABLED=" + strconv.FormatBool((buyerSupport || guestRecovery || combined) && os.Getenv("OSMI_A54_SERVER_DISABLED") != "1"),
		"OSMI_BUYER_SUPPORT_ENABLED=" + strconv.FormatBool((buyerSupport || combined) && os.Getenv("OSMI_A55_SERVER_DISABLED") != "1"),
		"OSMI_SUPPORT_MEETING_ORIGIN=https://meeting.example.invalid",
		"OSMI_A5_FAKE_STRIPE_URL=" + fakeStripe.URL,
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"NO_PROXY=127.0.0.1,localhost",
	}
	var backendLog bytes.Buffer
	var shownCredential string
	cmd.Stdout, cmd.Stderr = &backendLog, &backendLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if shownCredential != "" && bytes.Contains(backendLog.Bytes(), []byte(shownCredential)) {
			t.Error("Server logged a private ticket credential")
		}
	})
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

	if (buyerSupport || combined) && os.Getenv("OSMI_A55_FRONT_ROOT") != "" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal("allocate synthetic Front port")
		}
		port := listener.Addr().(*net.TCPAddr).Port
		_ = listener.Close()
		t.Setenv("CORS_ORIGINS", fmt.Sprintf("http://127.0.0.1:%d", port))
		t.Setenv("OSMI_A55_BROWSER_PORT", fmt.Sprint(port))
	}
	cfg := &config.Config{
		GRPCServerAddr: fmt.Sprintf("127.0.0.1:%d", port),
		JWTSecret:      secret,
		RedisURL:       redisURL,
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
	if combined {
		if os.Getenv("OSMI_A54_FRONT_ROOT") == "" || os.Getenv("OSMI_A55_FRONT_ROOT") == "" {
			t.Fatal("A5.6 requires full browser coverage for both recovery flows")
		}
		if !t.Run("guest mailbox recovery/schema32", func(t *testing.T) {
			runA54Live(t, query, httpServer.URL, workerBinary, databaseURL)
		}) {
			return
		}
		if !t.Run("exceptional support and scanner/schema32", func(t *testing.T) {
			runA55Live(t, query, httpServer.URL, workerBinary, databaseURL, secret, supportOrderID, &supportPaymentInvalid)
		}) {
			return
		}
		if fakeIntentCreates.Load() != 0 || fakeRefundCreates.Load() != 0 {
			t.Fatal("the two recovery flows issued financial operations")
		}
		t.Log("A56_RECOVERY_AND_SUPPORT_ON_COMMON_STACK=PASS")
	}
	if buyerSupport {
		runA55Live(t, query, httpServer.URL, workerBinary, databaseURL, secret, supportOrderID, &supportPaymentInvalid)
		if fakeIntentCreates.Load() != 0 || fakeRefundCreates.Load() != 0 {
			t.Fatal("support issued a financial write")
		}
		return
	}
	if guestRecovery {
		runA54Live(t, query, httpServer.URL, workerBinary, databaseURL)
		return
	}
	request := func(method, path, token, body string) (int, map[string]any) {
		t.Helper()
		// Keep the real 10 rps / 20 burst limiter enabled. The large role matrix
		// shares one loopback IP, so pace only the synthetic test client.
		time.Sleep(110 * time.Millisecond)
		if method == http.MethodPost && (path == "/v1/users" || path == "/v1/users/confirm") {
			time.Sleep(time.Second) // keep the real registration budget enabled
		}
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
		if method == http.MethodGet && (req.URL.Path == "/v1/tickets" || strings.HasPrefix(req.URL.Path, "/v1/tickets/")) &&
			resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal("ticket read did not enforce private no-store")
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		_ = json.Unmarshal(data, &parsed)
		return resp.StatusCode, parsed
	}
	unique := uuid.NewString()
	providerCode := "a5" + strings.ReplaceAll(unique, "-", "")[:12]
	password := "a5-isolated-test-password"
	// The fixture contains only synthetic records. Remove it from the guarded
	// database even when a later assertion fails.
	t.Cleanup(func() {
		// Ticket codes can be normalized by the database. The unique synthetic
		// ticket type is the stable fixture owner; remove its tickets first.
		query(fmt.Sprintf(`BEGIN;
DELETE FROM billing.refund_review_assignments WHERE case_id IN
  (SELECT c.id FROM billing.refund_review_cases c JOIN billing.refunds r ON r.id=c.refund_id
   JOIN billing.orders o ON o.id=r.order_id WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_review_cases WHERE request_id IN
  (SELECT r.id FROM billing.refund_requests r JOIN billing.orders o ON o.id=r.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_review_cases WHERE refund_id IN
  (SELECT r.id FROM billing.refunds r JOIN billing.payments p ON p.id=r.payment_id
   JOIN billing.orders o ON o.id=p.order_id WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_request_audit WHERE request_id IN
  (SELECT r.id FROM billing.refund_requests r JOIN billing.orders o ON o.id=r.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_ticket_holds WHERE request_id IN
  (SELECT r.id FROM billing.refund_requests r JOIN billing.orders o ON o.id=r.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_ticket_claims WHERE request_id IN
  (SELECT r.id FROM billing.refund_requests r JOIN billing.orders o ON o.id=r.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_request_tickets WHERE request_id IN
  (SELECT r.id FROM billing.refund_requests r JOIN billing.orders o ON o.id=r.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_ticket_allocations WHERE refund_id IN
  (SELECT r.id FROM billing.refunds r JOIN billing.payments p ON p.id=r.payment_id
   JOIN billing.orders o ON o.id=p.order_id WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refunds WHERE payment_id IN
  (SELECT p.id FROM billing.payments p JOIN billing.orders o ON o.id=p.order_id
   WHERE o.customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.refund_requests WHERE order_id IN
  (SELECT id FROM billing.orders WHERE customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.ticket_price_snapshots WHERE order_id IN
  (SELECT id FROM billing.orders WHERE customer_email IN
    ('a5-guest-%[1]s@example.invalid','a5-historical-%[1]s@example.invalid',
     'a5-checkout-%[1]s@example.invalid','a5-0-%[1]s@example.invalid'));
DELETE FROM billing.payments WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-guest-%[1]s@example.invalid');
DELETE FROM billing.payments WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-historical-%[1]s@example.invalid');
DELETE FROM billing.payments WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.payments WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-0-%[1]s@example.invalid');
DELETE FROM billing.order_items WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-guest-%[1]s@example.invalid');
DELETE FROM billing.order_items WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-historical-%[1]s@example.invalid');
DELETE FROM billing.order_items WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-checkout-%[1]s@example.invalid');
DELETE FROM billing.order_items WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-0-%[1]s@example.invalid');
DELETE FROM billing.orders WHERE customer_email='a5-guest-%[1]s@example.invalid';
DELETE FROM billing.orders WHERE customer_email='a5-historical-%[1]s@example.invalid';
DELETE FROM billing.orders WHERE customer_email='a5-checkout-%[1]s@example.invalid';
DELETE FROM ticketing.tickets WHERE order_id IN (SELECT id FROM billing.orders WHERE customer_email='a5-0-%[1]s@example.invalid');
DELETE FROM billing.orders WHERE customer_email='a5-0-%[1]s@example.invalid';
DELETE FROM audit.stripe_events WHERE event_id='evt_a5_%[1]s';
DELETE FROM audit.stripe_events WHERE event_id='evt_a5_failed_%[1]s';
DELETE FROM audit.stripe_events WHERE event_id='evt_a5_late_failed_%[1]s';
DELETE FROM billing.payment_providers WHERE code='%[2]s';
DELETE FROM billing.payment_providers WHERE code='stripe' AND name='A5 Isolated Stripe Fake';
DELETE FROM ticketing.event_staff WHERE event_id IN (SELECT id FROM ticketing.events WHERE slug IN ('a5-%[1]s','a5-b-%[1]s'));
DELETE FROM ticketing.tickets WHERE ticket_type_id IN (SELECT id FROM ticketing.ticket_types WHERE name IN ('A5-%[1]s','A5-transfer-%[1]s','A5-checkout-%[1]s'));
DELETE FROM ticketing.ticket_types WHERE name IN ('A5-%[1]s','A5-transfer-%[1]s','A5-checkout-%[1]s','A5-managed-type-%[1]s','A5-admin-type-%[1]s');
DELETE FROM ticketing.categories WHERE event_id IN (SELECT public_uuid FROM ticketing.events WHERE slug IN ('a5-%[1]s','a5-b-%[1]s','a5-managed-%[1]s','a5-admin-%[1]s'));
DELETE FROM ticketing.events WHERE slug IN ('a5-%[1]s','a5-b-%[1]s','a5-managed-%[1]s','a5-admin-%[1]s','a5-denied-%[1]s');
DELETE FROM ticketing.organizers WHERE slug IN ('a5-%[1]s','a5-b-%[1]s');
DELETE FROM crm.customers WHERE email='a5-admin-created-%[1]s@example.invalid';
DELETE FROM crm.customers WHERE user_id IS NULL AND email IN ('a5-0-%[1]s@example.invalid','a5-checkout-%[1]s@example.invalid');
DELETE FROM crm.customers WHERE user_id IN (SELECT id FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid');
DELETE FROM auth.customer_registration_challenges WHERE email::text LIKE 'a5-%%-%[1]s@example.invalid';
DELETE FROM auth.users WHERE email LIKE 'a5-%%-%[1]s@example.invalid';
COMMIT;`, unique, providerCode))
	})
	type buyer struct{ id, email, token string }
	// Two buyers, event-A/B staff, event-A organizer and an administrator all
	// enter through the same public registration flow. Their privileged DB
	// assignments below exist only inside this guarded synthetic database.
	buyers := make([]buyer, 6)
	guestProfileID := query(fmt.Sprintf("INSERT INTO crm.customers(full_name,email) VALUES ('Synthetic Buyer','a5-0-%s@example.invalid') RETURNING id", unique))
	for i := range buyers {
		buyers[i].email = fmt.Sprintf("a5-%d-%s@example.invalid", i, unique)
		emailHash := sha256.Sum256([]byte(buyers[i].email))
		t.Cleanup(func() {
			query(fmt.Sprintf("DELETE FROM auth.customer_registration_send_attempts WHERE recipient_sha256='%s'", hex.EncodeToString(emailHash[:])))
		})
		payload, _ := json.Marshal(map[string]string{"name": "Synthetic Buyer", "email": buyers[i].email, "password": password, "role": "admin"})
		code, started := request(http.MethodPost, "/v1/users", "", string(payload))
		if code != 200 || started["status"] != "verification_required" || started["userId"] != "" {
			t.Fatalf("public registration response mismatch: HTTP=%d state=%v has_user_id=%t", code, started["status"], started["userId"] != "")
		}
		if got := query(fmt.Sprintf("SELECT count(*) FROM auth.users WHERE email='%s'", buyers[i].email)); got != "0" {
			t.Fatal("unverified registration created an account")
		}
		var rawCode [32]byte
		if _, err := rand.Read(rawCode[:]); err != nil {
			t.Fatal(err)
		}
		challenge := base64.RawURLEncoding.EncodeToString(rawCode[:])
		digest := sha256.Sum256([]byte(challenge))
		if got := query(fmt.Sprintf("UPDATE auth.customer_registration_challenges SET challenge_hash=decode('%s','hex'),delivery_status='accepted' WHERE email='%s' AND delivery_status='pending' RETURNING email::text", hex.EncodeToString(digest[:]), buyers[i].email)); got != buyers[i].email {
			t.Fatal("synthetic registration delivery fixture failed")
		}
		confirm, _ := json.Marshal(map[string]string{"email": buyers[i].email, "code": challenge})
		code, created := request(http.MethodPost, "/v1/users/confirm", "", string(confirm))
		if code != 200 || created["role"] != "customer" {
			t.Fatalf("verified registration failed: status=%d", code)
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
	if got := query(fmt.Sprintf("SELECT user_id IS NULL FROM crm.customers WHERE id=%s", guestProfileID)); got != "t" {
		t.Fatal("creating and signing into an account reassigned the pre-existing guest profile")
	}
	staffInternalID := query(fmt.Sprintf("UPDATE auth.users SET is_staff=true WHERE email='%s' RETURNING id", buyers[2].email))
	otherStaffInternalID := query(fmt.Sprintf("UPDATE auth.users SET is_staff=true WHERE email='%s' RETURNING id", buyers[5].email))
	organizerInternalID := query(fmt.Sprintf("SELECT id FROM auth.users WHERE email='%s'", buyers[3].email))
	adminInternalID := query(fmt.Sprintf("UPDATE auth.users SET is_staff=true,is_superuser=true WHERE email='%s' RETURNING id", buyers[4].email))
	organizerID := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email,user_id,approval_status,is_verified,verification_status) VALUES ('A5 Synthetic','a5-%s','a5@example.invalid',%s,'approved',true,'verified') RETURNING id", unique, organizerInternalID))
	organizerPublicID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.organizers WHERE id=%s", organizerID))
	if code, _ := request(http.MethodGet, "/v1/organizers/me", "", ""); code != 401 {
		t.Fatalf("anonymous organizer profile: %d", code)
	}
	if code, data := request(http.MethodGet, "/v1/organizers/me", buyers[0].token, ""); code != 200 || len(data["organizers"].([]any)) != 0 {
		t.Fatalf("buyer saw organizer profile: status=%d", code)
	}
	if code, data := request(http.MethodGet, "/v1/organizers/me", buyers[3].token, ""); code != 200 || len(data["organizers"].([]any)) != 1 || data["organizers"].([]any)[0].(map[string]any)["publicUuid"] != organizerPublicID {
		t.Fatalf("approved owner cannot read own organizer profile: status=%d", code)
	}
	eventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility,venue_name,timezone) VALUES (%s,'a5-%s','A5 Synthetic',date_trunc('second',NOW())-INTERVAL '30 minutes',NOW()+INTERVAL '2 hours','published','public','A5 Synthetic Venue','America/Mexico_City') RETURNING id", organizerID, unique))
	eventPublicID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.events WHERE id=%s", eventID))
	query(fmt.Sprintf("INSERT INTO ticketing.event_staff(event_id,user_id,role,is_active) VALUES (%s,%s,'checkin_staff',true) RETURNING id", eventID, staffInternalID))
	otherOrganizerID := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email,user_id,approval_status,is_verified,verification_status) VALUES ('A5 Other','a5-b-%s','a5-b@example.invalid',%s,'approved',true,'verified') RETURNING id", unique, adminInternalID))
	otherOrganizerPublicID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.organizers WHERE id=%s", otherOrganizerID))
	otherEventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility) VALUES (%s,'a5-b-%s','A5 Other',NOW()-INTERVAL '30 minutes',NOW()+INTERVAL '2 hours','published','public') RETURNING public_uuid", otherOrganizerID, unique))
	otherEventInternalID := query(fmt.Sprintf("SELECT id FROM ticketing.events WHERE public_uuid='%s'", otherEventID))
	query(fmt.Sprintf("INSERT INTO ticketing.event_staff(event_id,user_id,role,is_active) VALUES (%s,%s,'checkin_staff',true) RETURNING id", otherEventInternalID, otherStaffInternalID))
	typeID := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity,reserved_quantity,sold_quantity) VALUES (%s,'A5-%s',10,'MXN',2,0,1) RETURNING id", eventID, unique))
	ownerCustomer := query(fmt.Sprintf("SELECT c.id FROM crm.customers c JOIN auth.users u ON u.id=c.user_id WHERE u.email='%s'", buyers[0].email))
	ownerCustomerPublicID := query(fmt.Sprintf("SELECT public_uuid FROM crm.customers WHERE id=%s", ownerCustomer))
	paidTicketOrderID := query(fmt.Sprintf("INSERT INTO billing.orders(customer_id,customer_email,subtotal,total_amount,currency,status,payment_status,paid_at) VALUES (%s,'%s',10,10,'MXN','completed','paid',NOW()) RETURNING id", ownerCustomer, buyers[0].email))
	ticketID := uuid.NewString()
	oldQR := a5SyntheticCredential(ticketID, false)
	shownCredential = oldQR
	query(fmt.Sprintf("INSERT INTO ticketing.tickets(public_uuid,ticket_type_id,event_id,customer_id,order_id,code,secret_hash,qr_code_data,status,final_price,currency,sold_at,created_at,updated_at) VALUES ('%s',%s,%s,%s,%s,'A5-%s','synthetic-hash','%s','sold',10,'MXN',NOW(),NOW(),NOW())", ticketID, typeID, eventID, ownerCustomer, paidTicketOrderID, unique, oldQR))
	// Multiple categories on a single event must not duplicate a ticket row.
	query(fmt.Sprintf("INSERT INTO ticketing.categories(event_id,name,slug) VALUES ('%[1]s','A5 history one','a5-history-one-%[2]s'),('%[1]s','A5 history two','a5-history-two-%[2]s') RETURNING id", eventPublicID, unique))
	snapshot := func() string {
		return query(fmt.Sprintf("SELECT (SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'),(SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE id=%s),(SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s)", ticketID, typeID, paidTicketOrderID))
	}
	originalSnapshot := snapshot()
	for i := 0; i < 2; i++ {
		code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[0].token, "")
		imageData, _ := detail["qrPngBase64"].(string)
		imageConfig, imageErr := png.DecodeConfig(base64.NewDecoder(base64.StdEncoding, strings.NewReader(imageData)))
		eventDate, _ := detail["eventDate"].(string)
		eventStart, dateErr := time.Parse(time.RFC3339Nano, eventDate)
		expectedStart := query(fmt.Sprintf("SELECT extract(epoch FROM starts_at)::bigint FROM ticketing.events WHERE id=%s", eventID))
		if code != 200 || detail["qrCredential"] != oldQR || imageErr != nil || imageConfig.Width != 256 || imageConfig.Height != 256 ||
			dateErr != nil || strconv.FormatInt(eventStart.Unix(), 10) != expectedStart ||
			detail["ticketTypeName"] != "A5-"+unique || detail["eventName"] != "A5 Synthetic" ||
			detail["location"] != "A5 Synthetic Venue" || detail["eventTimezone"] != "America/Mexico_City" ||
			detail["customerName"] != "Synthetic Buyer" || detail["customerEmail"] != nil && detail["customerEmail"] != "" {
			t.Fatalf("owner ticket detail fields or private image were invalid: status=%d", code)
		}
	}
	if snapshot() != originalSnapshot {
		t.Fatal("opening a paid ticket changed admission, order or inventory")
	}
	if code, event := request(http.MethodGet, "/v1/events/"+eventPublicID, "", ""); code != 200 {
		t.Fatalf("public event response unavailable: %d", code)
	} else if body, _ := json.Marshal(event); bytes.Contains(body, []byte(oldQR)) || event["qrCredential"] != nil || event["qrPngBase64"] != nil {
		t.Fatal("public event contained a private ticket credential")
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+ticketID, buyers[1].token, ""); code != 404 || detail["qrCredential"] != nil {
		t.Fatalf("other buyer accessed ticket/QR: status=%d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/tickets/"+ticketID, "", ""); code != 401 {
		t.Fatalf("anonymous ticket read: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT status, checked_in_at IS NULL, qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)); got != "sold|t|"+oldQR {
		t.Fatalf("ticket read changed check-in state: %q", got)
	}
	for _, tc := range []struct {
		name, token  string
		wantA, wantB bool
	}{
		{"buyer", buyers[0].token, false, false},
		{"staff A", buyers[2].token, true, false},
		{"staff B", buyers[5].token, false, true},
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
		{"buyer undeclared ticket code read", "GET", "/v1/tickets/by-code/a5-synthetic", buyers[0].token, 404},
		{"admin undeclared ticket code read", "GET", "/v1/tickets/by-code/a5-synthetic", buyers[4].token, 404},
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
		{"buyer customer stats", "GET", "/v1/customers/stats", buyers[0].token, 403},
		{"staff customer stats", "GET", "/v1/customers/stats", buyers[2].token, 403},
		{"organizer customer stats", "GET", "/v1/customers/stats", buyers[3].token, 403},
		{"admin customer stats", "GET", "/v1/customers/stats", buyers[4].token, 200},
		{"buyer user list", "GET", "/v1/users", buyers[0].token, 403},
		{"admin user list", "GET", "/v1/users", buyers[4].token, 200},
		{"buyer ticket stats", "GET", "/v1/tickets/stats/" + eventPublicID, buyers[0].token, 403},
		{"staff ticket stats", "GET", "/v1/tickets/stats/" + eventPublicID, buyers[2].token, 403},
		{"organizer ticket stats", "GET", "/v1/tickets/stats/" + eventPublicID, buyers[3].token, 403},
		{"admin ticket stats", "GET", "/v1/tickets/stats/" + eventPublicID, buyers[4].token, 200},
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
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"buyer", buyers[0].token, 403},
		{"other buyer", buyers[1].token, 403},
		{"event staff", buyers[2].token, 403},
		{"organizer", buyers[3].token, 403},
		{"administrator", buyers[4].token, 200},
	} {
		time.Sleep(125 * time.Millisecond)
		code, result := request(http.MethodGet, "/v1/customers?filter.email="+buyers[0].email, tc.token, "")
		if code != tc.want {
			t.Fatalf("profile email search %s: status=%d want=%d", tc.name, code, tc.want)
		}
		if code == 200 {
			customers, _ := result["customers"].([]any)
			if len(customers) != 2 {
				t.Fatalf("admin email search returned %d profiles", len(customers))
			}
			guestPublicID := query(fmt.Sprintf("SELECT public_uuid FROM crm.customers WHERE id=%s", guestProfileID))
			seen := map[string]bool{}
			for _, customer := range customers {
				profile, _ := customer.(map[string]any)
				publicID, _ := profile["publicId"].(string)
				seen[publicID] = true
				if profile["passwordHash"] != nil || profile["qrCredential"] != nil || profile["token"] != nil {
					t.Fatal("admin profile search returned a sensitive credential")
				}
			}
			if !seen[ownerCustomerPublicID] || !seen[guestPublicID] {
				t.Fatal("admin profile search did not distinguish the registered and guest profiles")
			}
		}
	}
	for _, tc := range []struct{ path, token string }{
		{"/v1/customers/" + ownerCustomerPublicID, buyers[0].token},
		{"/v1/customers/" + ownerCustomerPublicID, buyers[4].token},
		{"/v1/users/" + buyers[0].id, buyers[0].token},
	} {
		time.Sleep(125 * time.Millisecond)
		code, result := request(http.MethodGet, tc.path, tc.token, "")
		if code != 200 || result["passwordHash"] != nil || result["qrCredential"] != nil || result["token"] != nil {
			t.Fatalf("private profile field minimization failed: %s status=%d", tc.path, code)
		}
	}
	if code, result := request(http.MethodGet, "/v1/customers?filter.public_id="+ownerCustomerPublicID, buyers[4].token, ""); code != 200 {
		t.Fatalf("admin customer public-ID filter: %d", code)
	} else if customers, _ := result["customers"].([]any); len(customers) != 1 || customers[0].(map[string]any)["publicId"] != ownerCustomerPublicID {
		t.Fatal("admin customer public-ID filter returned unrelated profiles")
	}
	// The public catalogue is readable without a session, while an
	// unscoped type list and a private-status event list stay privileged.
	typePublicID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.ticket_types WHERE id=%s", typeID))
	catalogBefore := query(fmt.Sprintf("SELECT (SELECT e.organizer_id||'|'||e.name||'|'||e.status||'|'||e.visibility FROM ticketing.events e WHERE public_uuid='%s'),(SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE public_uuid='%s'),(SELECT count(*) FROM billing.orders)", eventPublicID, typePublicID))
	viewsBefore, err := strconv.Atoi(query(fmt.Sprintf("SELECT view_count FROM ticketing.events WHERE public_uuid='%s'", eventPublicID)))
	if err != nil {
		t.Fatal("invalid synthetic event view count")
	}
	for _, tc := range []struct {
		name, path, token string
		want              int
	}{
		{"published event", "/v1/events/" + eventPublicID, "", 200},
		{"published event list", "/v1/events", "", 200},
		{"published categories", "/v1/events/" + eventPublicID + "/categories", "", 200},
		{"public ticket type", "/v1/ticket-types/" + typePublicID, "", 200},
		{"event ticket types", "/v1/ticket-types?event_id=" + eventPublicID, "", 200},
		{"unscoped ticket types guest", "/v1/ticket-types", "", 401},
		{"unscoped ticket types admin", "/v1/ticket-types", buyers[4].token, 200},
		{"private-status event list guest", "/v1/events?status=draft", "", 403},
	} {
		t.Run("catalogue authority/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			if code, _ := request(http.MethodGet, tc.path, tc.token, ""); code != tc.want {
				t.Fatalf("GET %s: status=%d want=%d", tc.path, code, tc.want)
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT (SELECT e.organizer_id||'|'||e.name||'|'||e.status||'|'||e.visibility FROM ticketing.events e WHERE public_uuid='%s'),(SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE public_uuid='%s'),(SELECT count(*) FROM billing.orders)", eventPublicID, typePublicID)); got != catalogBefore {
		t.Fatal("catalogue reads changed event ownership/state, type or financial state")
	}
	viewsAfter, err := strconv.Atoi(query(fmt.Sprintf("SELECT view_count FROM ticketing.events WHERE public_uuid='%s'", eventPublicID)))
	if err != nil || viewsAfter != viewsBefore+1 {
		t.Fatal("event detail read did not record exactly one view")
	}
	privateEventID := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,visibility) VALUES (%s,'a5-denied-%s','A5 Private',NOW(),NOW()+INTERVAL '2 hours','draft','private') RETURNING public_uuid", organizerID, unique))
	privateViewsBefore := query(fmt.Sprintf("SELECT view_count FROM ticketing.events WHERE public_uuid='%s'", privateEventID))
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"guest", "", 404},
		{"buyer", buyers[0].token, 404},
		{"other staff", buyers[5].token, 404},
	} {
		// Rejected reads must leave the counter alone.
		time.Sleep(125 * time.Millisecond)
		if code, _ := request(http.MethodGet, "/v1/events/"+privateEventID, tc.token, ""); code != tc.want {
			t.Fatalf("private event read %s: status=%d want=%d", tc.name, code, tc.want)
		}
	}
	if got := query(fmt.Sprintf("SELECT view_count FROM ticketing.events WHERE public_uuid='%s'", privateEventID)); got != privateViewsBefore {
		t.Fatal("denied private-event read changed view count")
	}
	if code, _ := request(http.MethodGet, "/v1/events/"+privateEventID, buyers[3].token, ""); code != 200 {
		t.Fatalf("approved organizer could not read own private event: %d", code)
	}
	if code, _ := request(http.MethodGet, "/v1/events/"+privateEventID, buyers[4].token, ""); code != 200 {
		t.Fatalf("administrator could not read private event: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT view_count FROM ticketing.events WHERE public_uuid='%s'", privateEventID)); got != "2" {
		t.Fatalf("authorized private-event reads recorded %s views", got)
	}
	for _, tc := range []struct {
		name, path, token string
		want              int
		seePrivate        bool
	}{
		{"public listing", "/v1/events", "", 200, false},
		{"buyer organizer filter", "/v1/events?organizer_id=" + organizerPublicID, buyers[0].token, 403, false},
		{"owner organizer filter", "/v1/events?organizer_id=" + organizerPublicID, buyers[3].token, 200, true},
	} {
		time.Sleep(125 * time.Millisecond)
		code, body := request(http.MethodGet, tc.path, tc.token, "")
		if code != tc.want {
			t.Fatalf("private event listing %s: status=%d want=%d", tc.name, code, tc.want)
		}
		if code == 200 {
			found := false
			for _, raw := range body["events"].([]any) {
				event, _ := raw.(map[string]any)
				found = found || event["publicId"] == privateEventID
			}
			if found != tc.seePrivate {
				t.Fatalf("private event visibility %s: %t", tc.name, found)
			}
		}
	}
	beforeTicket := query(fmt.Sprintf("SELECT status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID))
	beforeEvent := query(fmt.Sprintf("SELECT name,status FROM ticketing.events WHERE public_uuid='%s'", otherEventID))
	beforeStock := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID))
	beforeFinancial := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)")
	beforeProfiles := query(fmt.Sprintf("SELECT (SELECT row_to_json(u)::text FROM auth.users u WHERE public_uuid='%s'), (SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s')", buyers[0].id, ownerCustomerPublicID))
	beforeManagement := query("SELECT (SELECT count(*) FROM ticketing.events), (SELECT count(*) FROM ticketing.categories), (SELECT count(*) FROM ticketing.ticket_types), (SELECT count(*) FROM crm.customers)")
	// Wrong HTTP verbs on private and financial paths must not select a
	// neighboring static or variable route and must leave every table intact.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/payments", ""},
		{http.MethodPatch, "/v1/payments/intent", `{}`},
		{http.MethodGet, "/v1/orders", ""},
		{http.MethodGet, "/v1/orders/" + uuid.NewString() + "/confirmation", ""},
		{http.MethodPost, "/v1/tickets", `{}`},
		{http.MethodGet, "/v1/tickets/validate", ""},
		{http.MethodGet, "/v1/tickets/check-in", ""},
		{http.MethodPost, "/v1/tickets/stats/" + eventPublicID, `{}`},
		{http.MethodPost, "/v1/customers/stats", `{}`},
		{http.MethodPost, "/v1/users/" + buyers[0].id, `{}`},
		{http.MethodPost, "/v1/events/" + otherEventID, `{}`},
		{http.MethodPatch, "/v1/ticket-types/" + uuid.NewString(), `{}`},
	} {
		time.Sleep(125 * time.Millisecond)
		if code, _ := request(tc.method, tc.path, buyers[4].token, tc.body); code != 404 && code != 405 && code != 501 {
			t.Fatalf("wrong method %s %s selected a handler: %d", tc.method, tc.path, code)
		}
	}
	if query(fmt.Sprintf("SELECT status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)) != beforeTicket || query(fmt.Sprintf("SELECT name,status FROM ticketing.events WHERE public_uuid='%s'", otherEventID)) != beforeEvent || query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)) != beforeStock || query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)") != beforeFinancial || query("SELECT (SELECT count(*) FROM ticketing.events), (SELECT count(*) FROM ticketing.categories), (SELECT count(*) FROM ticketing.ticket_types), (SELECT count(*) FROM crm.customers)") != beforeManagement {
		t.Fatal("wrong HTTP methods changed persisted state")
	}
	// Finish the declared authentication/health and disabled-write route
	// matrix without revoking a live test token or invoking an external service.
	for _, tc := range []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"guest grpc health", http.MethodGet, "/v1/health", "", "", 401},
		{"admin grpc health", http.MethodGet, "/v1/health", buyers[4].token, "", 200},
		{"guest logout", http.MethodPost, "/v1/auth/logout", "", `{}`, 401},
		{"authenticated logout missing token", http.MethodPost, "/v1/auth/logout", buyers[4].token, `{}`, 400},
		{"refresh missing credential", http.MethodPost, "/v1/auth/refresh", "", `{}`, 400},
		{"refresh invalid credential", http.MethodPost, "/v1/auth/refresh", "", `{"refreshToken":"a5-invalid"}`, 401},
		{"buyer delete user unavailable", http.MethodDelete, "/v1/users/" + buyers[0].id, buyers[0].token, "", 501},
		{"admin delete user unavailable", http.MethodDelete, "/v1/users/" + buyers[0].id, buyers[4].token, "", 501},
		{"buyer type patch unavailable", http.MethodPatch, "/v1/ticket-types/" + typePublicID, buyers[0].token, `{"name":"tamper"}`, 501},
		{"admin type patch unavailable", http.MethodPatch, "/v1/ticket-types/" + typePublicID, buyers[4].token, `{"name":"tamper"}`, 501},
	} {
		t.Run("residual declared route/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			if code, _ := request(tc.method, tc.path, tc.token, tc.body); code != tc.want {
				t.Fatalf("%s %s: status=%d want=%d", tc.method, tc.path, code, tc.want)
			}
		})
	}
	accessAsRefresh, _ := json.Marshal(map[string]string{"refreshToken": buyers[0].token})
	if code, _ := request(http.MethodPost, "/v1/auth/refresh", "", string(accessAsRefresh)); code != 401 {
		t.Fatalf("access credential reached refresh route: %d", code)
	}
	syntheticRefresh, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": buyers[0].id, "token_type": "refresh", "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	validRefreshBody, _ := json.Marshal(map[string]string{"refreshToken": syntheticRefresh})
	if code, refreshed := request(http.MethodPost, "/v1/auth/refresh", "", string(validRefreshBody)); code != 200 || refreshed["token"] == nil {
		t.Fatalf("synthetic refresh credential was not accepted: %d", code)
	} else if token, ok := refreshed["token"].(string); !ok || token == "" {
		t.Fatal("refresh did not return an access credential")
	} else if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, token, ""); code != 200 {
		t.Fatalf("refreshed access credential could not read own profile: %d", code)
	}
	{
		logoutToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": buyers[0].id, "token_type": "access", "exp": time.Now().Add(time.Minute).Unix(),
		}).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		logoutBody, _ := json.Marshal(map[string]string{"token": logoutToken})
		if code, _ := request(http.MethodPost, "/v1/auth/logout", buyers[0].token, string(logoutBody)); code != 403 {
			t.Fatalf("logout accepted a credential other than the current session: %d", code)
		}
		if code, _ := request(http.MethodPost, "/v1/auth/logout", logoutToken, string(logoutBody)); code != 200 {
			t.Fatalf("valid isolated logout: status=%d", code)
		}
		if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, logoutToken, ""); code != 401 {
			t.Fatalf("revoked token remained usable: status=%d", code)
		}
		if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, buyers[0].token, ""); code != 200 {
			t.Fatalf("independent buyer session was revoked: status=%d", code)
		}
	}
	if query(fmt.Sprintf("SELECT status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)) != beforeTicket || query(fmt.Sprintf("SELECT name,status FROM ticketing.events WHERE public_uuid='%s'", otherEventID)) != beforeEvent || query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)) != beforeStock || query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)") != beforeFinancial || query("SELECT (SELECT count(*) FROM ticketing.events), (SELECT count(*) FROM ticketing.categories), (SELECT count(*) FROM ticketing.ticket_types), (SELECT count(*) FROM crm.customers)") != beforeManagement {
		t.Fatal("residual auth, health or unavailable write changed persisted state")
	}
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
		{"guest direct payment", "POST", "/v1/payments", "", `{}`, 401},
		{"buyer direct payment", "POST", "/v1/payments", buyers[0].token, `{}`, 403},
		{"other buyer direct payment", "POST", "/v1/payments", buyers[1].token, `{}`, 403},
		{"staff direct payment", "POST", "/v1/payments", buyers[2].token, `{}`, 403},
		{"organizer direct payment", "POST", "/v1/payments", buyers[3].token, `{}`, 403},
		{"admin invalid direct payment", "POST", "/v1/payments", buyers[4].token, `{}`, 400},
		{"buyer create customer", "POST", "/v1/customers", buyers[0].token, `{}`, 403},
		{"guest create customer", "POST", "/v1/customers", "", `{}`, 401},
		{"staff create customer", "POST", "/v1/customers", buyers[2].token, `{}`, 403},
		{"organizer create customer", "POST", "/v1/customers", buyers[3].token, `{}`, 403},
		{"buyer edit other user", "PATCH", "/v1/users/" + buyers[1].id, buyers[0].token, `{"name":"tamper"}`, 404},
		{"staff edit buyer user", "PATCH", "/v1/users/" + buyers[0].id, buyers[2].token, `{"name":"tamper"}`, 404},
		{"organizer edit buyer user", "PATCH", "/v1/users/" + buyers[0].id, buyers[3].token, `{"name":"tamper"}`, 404},
		{"buyer create event", "POST", "/v1/events", buyers[0].token, `{}`, 403},
		{"staff create event", "POST", "/v1/events", buyers[2].token, `{}`, 403},
		{"buyer create category", "POST", "/v1/categories", buyers[0].token, `{"eventId":"` + eventPublicID + `","name":"tamper"}`, 403},
		{"staff create category", "POST", "/v1/categories", buyers[2].token, `{"eventId":"` + eventPublicID + `","name":"tamper"}`, 403},
		{"organizer create other category", "POST", "/v1/categories", buyers[3].token, `{"eventId":"` + otherEventID + `","name":"tamper"}`, 403},
		{"buyer create type", "POST", "/v1/ticket-types", buyers[0].token, `{"eventId":"` + eventPublicID + `","name":"tamper"}`, 403},
		{"staff create type", "POST", "/v1/ticket-types", buyers[2].token, `{"eventId":"` + eventPublicID + `","name":"tamper"}`, 403},
		{"organizer create other type", "POST", "/v1/ticket-types", buyers[3].token, `{"eventId":"` + otherEventID + `","name":"tamper"}`, 403},
		{"buyer ticket status alias", "PATCH", "/v1/tickets/" + ticketID + "/status", buyers[0].token, `{"status":"refunded"}`, 501},
		{"admin ticket status alias", "PATCH", "/v1/tickets/" + ticketID + "/status", buyers[4].token, `{"status":"refunded"}`, 501},
		{"buyer delete type alias", "DELETE", "/v1/ticket-types/" + uuid.NewString(), buyers[0].token, `{}`, 501},
		{"admin delete type alias", "DELETE", "/v1/ticket-types/" + uuid.NewString(), buyers[4].token, `{}`, 501},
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
	if got := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)"); got != beforeFinancial {
		t.Fatal("rejected writes changed financial rows")
	}
	if got := query(fmt.Sprintf("SELECT (SELECT row_to_json(u)::text FROM auth.users u WHERE public_uuid='%s'), (SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s')", buyers[0].id, ownerCustomerPublicID)); got != beforeProfiles {
		t.Fatal("rejected writes changed buyer/profile rows")
	}
	if got := query("SELECT (SELECT count(*) FROM ticketing.events), (SELECT count(*) FROM ticketing.categories), (SELECT count(*) FROM ticketing.ticket_types), (SELECT count(*) FROM crm.customers)"); got != beforeManagement {
		t.Fatal("rejected writes created management rows")
	}
	// Permitted profile and attendee writes must reach the database without
	// granting financial, staff or ticket-state permissions to the actor.
	for _, tc := range []struct {
		name, path, token, body string
	}{
		{"buyer own profile", "/v1/users/" + buyers[0].id, buyers[0].token, `{"name":"A5 Owner Managed","email":"forged@example.invalid","role":"admin"}`},
		{"administrator other profile", "/v1/users/" + buyers[1].id, buyers[4].token, `{"name":"A5 Admin Managed"}`},
		{"administrator customer", "/v1/customers/" + ownerCustomerPublicID, buyers[4].token, `{"name":"A5 Customer Managed"}`},
		{"administrator attendee", "/v1/tickets/" + ticketID, buyers[4].token, `{"attendeeName":"A5 Attendee Managed"}`},
	} {
		t.Run("permitted write/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			if code, _ := request(http.MethodPatch, tc.path, tc.token, tc.body); code != 200 {
				t.Fatalf("permitted PATCH %s returned %d", tc.path, code)
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT username,email,is_staff,is_superuser FROM auth.users WHERE public_uuid='%s'", buyers[0].id)); got != "A5 Owner Managed|"+buyers[0].email+"|f|f" {
		t.Fatalf("buyer profile write changed identity or privilege: %q", got)
	}
	if got := query(fmt.Sprintf("SELECT username,email,is_staff,is_superuser FROM auth.users WHERE public_uuid='%s'", buyers[1].id)); got != "A5 Admin Managed|"+buyers[1].email+"|f|f" {
		t.Fatalf("administrator profile write changed identity or privilege: %q", got)
	}
	if got := query(fmt.Sprintf("SELECT full_name,user_id=%s FROM crm.customers WHERE public_uuid='%s'", query(fmt.Sprintf("SELECT id FROM auth.users WHERE public_uuid='%s'", buyers[0].id)), ownerCustomerPublicID)); got != "A5 Customer Managed|t" {
		t.Fatalf("administrator customer write changed ownership: %q", got)
	}
	if got := query(fmt.Sprintf("SELECT attendee_name,status,checked_in_at IS NULL,qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", ticketID)); got != "A5 Attendee Managed|sold|t|"+oldQR {
		t.Fatalf("administrator attendee write changed ticket state/QR: %q", got)
	}
	if got := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)"); got != beforeFinancial {
		t.Fatal("permitted profile writes changed financial rows")
	}
	if got := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)); got != beforeStock {
		t.Fatal("permitted profile writes changed inventory")
	}
	// Positive management writes: the approved organizer owns A, while the
	// administrator may create for B. Every insert is checked against the
	// guarded database, and the fixture cleanup names only these records.
	managementCounts := func() string {
		t.Helper()
		return query("SELECT (SELECT count(*) FROM ticketing.events), (SELECT count(*) FROM ticketing.categories), (SELECT count(*) FROM ticketing.ticket_types)")
	}
	managementBefore := managementCounts()
	start := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	end := time.Now().UTC().Add(26 * time.Hour).Format(time.RFC3339)
	createEvent := func(name, organizer, token string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"name": name, "organizerId": organizer, "startDate": start, "endDate": end, "timezone": "UTC", "visibility": "private"})
		time.Sleep(125 * time.Millisecond)
		code, _ := request(http.MethodPost, "/v1/events", token, string(body))
		if code != 200 {
			t.Fatalf("authorized event creation returned %d", code)
		}
		return query(fmt.Sprintf("SELECT public_uuid FROM ticketing.events WHERE slug='%s'", name))
	}
	managedEvent := createEvent("a5-managed-"+unique, organizerPublicID, buyers[3].token)
	adminEvent := createEvent("a5-admin-"+unique, otherOrganizerPublicID, buyers[4].token)
	if managedEvent == "" || adminEvent == "" || managedEvent == adminEvent {
		t.Fatal("authorized event creation did not persist distinct events")
	}
	if got := query(fmt.Sprintf("SELECT (SELECT count(*) FROM ticketing.events WHERE public_uuid='%s' AND organizer_id=%s AND status='draft'),(SELECT count(*) FROM ticketing.events WHERE public_uuid='%s' AND organizer_id=%s AND status='draft')", managedEvent, organizerID, adminEvent, otherOrganizerID)); got != "1|1" {
		t.Fatalf("created events have wrong owner or state: %s", got)
	}
	categoryName := "A5-managed-category-" + unique
	categoryBody, _ := json.Marshal(map[string]string{"eventId": eventPublicID, "name": categoryName})
	if code, _ := request(http.MethodPost, "/v1/categories", buyers[3].token, string(categoryBody)); code != 200 {
		t.Fatalf("authorized category creation returned %d", code)
	}
	if got := query(fmt.Sprintf("SELECT count(*) FROM ticketing.categories WHERE name='%s' AND event_id='%s'", categoryName, eventPublicID)); got != "1" {
		t.Fatalf("authorized category owner/count: %s", got)
	}
	typeName := "A5-managed-type-" + unique
	typeBody, _ := json.Marshal(map[string]any{"eventId": eventPublicID, "name": typeName, "ticketClass": "general", "basePrice": 10, "currency": "MXN", "totalQuantity": 3, "minPerOrder": 1, "maxPerOrder": 2, "saleStartsAt": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), "isActive": true})
	if code, _ := request(http.MethodPost, "/v1/ticket-types", buyers[3].token, string(typeBody)); code != 200 {
		t.Fatalf("authorized ticket type creation returned %d", code)
	}
	if got := query(fmt.Sprintf("SELECT count(*),min(total_quantity),min(reserved_quantity),min(sold_quantity) FROM ticketing.ticket_types WHERE name='%s' AND event_id=%s", typeName, eventID)); got != "1|3|0|0" {
		t.Fatalf("authorized type changed unexpected stock or scope: %s", got)
	}
	adminCategoryName := "A5-admin-category-" + unique
	adminCategoryBody, _ := json.Marshal(map[string]string{"eventId": otherEventID, "name": adminCategoryName})
	if code, _ := request(http.MethodPost, "/v1/categories", buyers[4].token, string(adminCategoryBody)); code != 200 {
		t.Fatalf("administrator category creation returned %d", code)
	}
	if got := query(fmt.Sprintf("SELECT count(*) FROM ticketing.categories WHERE name='%s' AND event_id='%s'", adminCategoryName, otherEventID)); got != "1" {
		t.Fatalf("administrator category owner/count: %s", got)
	}
	adminTypeName := "A5-admin-type-" + unique
	adminTypeBody, _ := json.Marshal(map[string]any{"eventId": otherEventID, "name": adminTypeName, "ticketClass": "general", "basePrice": 10, "currency": "MXN", "totalQuantity": 3, "minPerOrder": 1, "maxPerOrder": 2, "saleStartsAt": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), "isActive": true})
	if code, _ := request(http.MethodPost, "/v1/ticket-types", buyers[4].token, string(adminTypeBody)); code != 200 {
		t.Fatalf("administrator ticket type creation returned %d", code)
	}
	if got := query(fmt.Sprintf("SELECT count(*),min(total_quantity),min(reserved_quantity),min(sold_quantity) FROM ticketing.ticket_types WHERE name='%s' AND event_id=%s", adminTypeName, otherEventInternalID)); got != "1|3|0|0" {
		t.Fatalf("administrator type changed unexpected stock or scope: %s", got)
	}
	beforeParts, afterParts := strings.Split(managementBefore, "|"), strings.Split(managementCounts(), "|")
	if len(beforeParts) != 3 || len(afterParts) != 3 {
		t.Fatal("invalid management count snapshot")
	}
	for i, increment := range []int{2, 2, 2} {
		before, errBefore := strconv.Atoi(beforeParts[i])
		after, errAfter := strconv.Atoi(afterParts[i])
		if errBefore != nil || errAfter != nil || after != before+increment {
			t.Fatalf("management count %d changed unexpectedly", i)
		}
	}
	if got := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)"); got != beforeFinancial {
		t.Fatal("management writes changed financial rows")
	}
	if got := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)); got != beforeStock {
		t.Fatal("management writes changed existing inventory")
	}
	// An administrator may create a synthetic unlinked customer without
	// changing users, orders, tickets or inventory. The email uniquely owns
	// this fixture row and is removed in the guarded teardown.
	adminCustomerEmail := "a5-admin-created-" + unique + "@example.invalid"
	customersBefore := query("SELECT count(*) FROM crm.customers")
	adminCustomerBody, _ := json.Marshal(map[string]string{"name": "A5 Admin Customer", "email": adminCustomerEmail})
	if code, _ := request(http.MethodPost, "/v1/customers", buyers[4].token, string(adminCustomerBody)); code != 200 {
		t.Fatalf("administrator customer creation returned %d", code)
	}
	if got := query(fmt.Sprintf("SELECT count(*),bool_and(user_id IS NULL) FROM crm.customers WHERE email='%s'", adminCustomerEmail)); got != "1|t" {
		t.Fatalf("administrator customer ownership/count: %s", got)
	}
	if beforeCount, err := strconv.Atoi(customersBefore); err != nil || query("SELECT count(*) FROM crm.customers") != strconv.Itoa(beforeCount+1) {
		t.Fatal("administrator customer write changed unexpected customer count")
	}
	if query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)") != beforeFinancial || query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)) != beforeStock {
		t.Fatal("administrator customer write changed financial or inventory state")
	}
	// Revoking organizer approval must invalidate the still-valid JWT on
	// every equivalent management write, including its own event.
	blockedEventBody, _ := json.Marshal(map[string]any{"name": "a5-denied-" + unique, "organizerId": organizerPublicID, "startDate": start, "endDate": end, "timezone": "UTC", "visibility": "private"})
	for _, approval := range []string{"pending", "rejected"} {
		query(fmt.Sprintf("UPDATE ticketing.organizers SET approval_status='%s' WHERE id=%s RETURNING id", approval, organizerID))
		if code, data := request(http.MethodGet, "/v1/organizers/me", buyers[3].token, ""); code != 200 || len(data["organizers"].([]any)) != 0 {
			t.Fatalf("%s organizer retained profile access: status=%d", approval, code)
		}
		deniedManagement := managementCounts()
		deniedEvent := query(fmt.Sprintf("SELECT row_to_json(e)::text FROM ticketing.events e WHERE public_uuid='%s'", eventPublicID))
		deniedFinancial := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)")
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodPost, "/v1/events", string(blockedEventBody)},
			{http.MethodPatch, "/v1/events/" + eventPublicID, `{"name":"tamper"}`},
			{http.MethodPost, "/v1/categories", string(categoryBody)},
			{http.MethodPost, "/v1/ticket-types", string(typeBody)},
		} {
			time.Sleep(125 * time.Millisecond)
			if code, _ := request(tc.method, tc.path, buyers[3].token, tc.body); code != 403 {
				t.Fatalf("%s organizer reached %s %s: %d", approval, tc.method, tc.path, code)
			}
		}
		if managementCounts() != deniedManagement || query(fmt.Sprintf("SELECT row_to_json(e)::text FROM ticketing.events e WHERE public_uuid='%s'", eventPublicID)) != deniedEvent || query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)") != deniedFinancial {
			t.Fatalf("%s organizer changed persisted management or financial state", approval)
		}
	}
	query(fmt.Sprintf("UPDATE ticketing.organizers SET approval_status='approved' WHERE id=%s RETURNING id", organizerID))
	validationBody, _ := json.Marshal(map[string]string{"credential": oldQR, "eventId": eventPublicID})
	checkInBody, _ := json.Marshal(map[string]string{"credential": oldQR, "eventId": eventPublicID, "method": "qr_code", "location": "main_gate"})
	rowSnapshot := func() string {
		t.Helper()
		return query(fmt.Sprintf("SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'", ticketID))
	}
	preValidation := rowSnapshot()
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"guest", "", 401},
		{"buyer", buyers[0].token, 403},
		{"other event staff", buyers[5].token, 403},
		{"event staff", buyers[2].token, 200},
		{"approved organizer", buyers[3].token, 200},
		{"administrator", buyers[4].token, 200},
	} {
		t.Run("HTTP validate/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, result := request(http.MethodPost, "/v1/tickets/validate", tc.token, string(validationBody))
			if code != tc.want {
				t.Fatalf("status=%d want=%d", code, tc.want)
			}
			if code == 200 && (result["authentic"] != true || result["canCheckIn"] != true || result["result"] != "VALID") {
				t.Fatal("authorized validation did not recognize the synthetic ticket")
			}
		})
	}
	if rowSnapshot() != preValidation {
		t.Fatal("HTTP Validate changed ticket state")
	}
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"guest", "", 401},
		{"buyer", buyers[0].token, 403},
		{"other event staff", buyers[5].token, 403},
	} {
		t.Run("HTTP check-in denied/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, _ := request(http.MethodPost, "/v1/tickets/check-in", tc.token, string(checkInBody))
			if code != tc.want {
				t.Fatalf("status=%d want=%d", code, tc.want)
			}
		})
	}
	if rowSnapshot() != preValidation {
		t.Fatal("denied HTTP Check-in changed ticket state")
	}
	time.Sleep(125 * time.Millisecond)
	if code, result := request(http.MethodPost, "/v1/tickets/check-in", buyers[2].token, string(checkInBody)); code != 200 || result["accepted"] != true || result["result"] != "CHECKED_IN" {
		t.Fatalf("first authorized check-in: status=%d", code)
	}
	if got := query(fmt.Sprintf("SELECT status,validation_count,checked_in_at IS NOT NULL,checked_in_by=%s,checkin_method,checkin_location FROM ticketing.tickets WHERE public_uuid='%s'", staffInternalID, ticketID)); got != "checked_in|1|t|t|qr_code|main_gate" {
		t.Fatalf("check-in audit fields mismatch: %q", got)
	}
	postCheckIn := rowSnapshot()
	time.Sleep(125 * time.Millisecond)
	if code, result := request(http.MethodPost, "/v1/tickets/check-in", buyers[2].token, string(checkInBody)); code != 200 || result["accepted"] != false || result["result"] != "ALREADY_CHECKED_IN" {
		t.Fatalf("repeated check-in: status=%d", code)
	}
	time.Sleep(125 * time.Millisecond)
	if code, result := request(http.MethodPost, "/v1/tickets/validate", buyers[2].token, string(validationBody)); code != 200 || result["canCheckIn"] != false || result["result"] != "ALREADY_CHECKED_IN" {
		t.Fatalf("validation after check-in: status=%d", code)
	}
	if rowSnapshot() != postCheckIn {
		t.Fatal("repeat Check-in or Validate changed persisted ticket/audit fields")
	}
	if got := query(fmt.Sprintf("SELECT reserved_quantity,sold_quantity FROM ticketing.ticket_types WHERE id=%s", typeID)); got != beforeStock {
		t.Fatal("HTTP Validate/Check-in changed inventory")
	}
	// Approved organizer A can manage only A; the administrator can manage B.
	// Prior denials already established that buyer/staff/organizer A cannot
	// mutate B. Check exact persisted fields, not merely HTTP success.
	time.Sleep(125 * time.Millisecond)
	if code, _ := request(http.MethodPatch, "/v1/events/"+eventPublicID, buyers[3].token, `{"name":"A5 Organizer Managed"}`); code != 200 {
		t.Fatalf("approved organizer could not update own event: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT name,status,visibility FROM ticketing.events WHERE public_uuid='%s'", eventPublicID)); got != "A5 Organizer Managed|published|public" {
		t.Fatalf("organizer update changed unexpected fields: %q", got)
	}
	time.Sleep(125 * time.Millisecond)
	if code, _ := request(http.MethodPatch, "/v1/events/"+otherEventID, buyers[4].token, `{"name":"A5 Admin Managed"}`); code != 200 {
		t.Fatalf("administrator could not update other event: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT name,status,visibility FROM ticketing.events WHERE public_uuid='%s'", otherEventID)); got != "A5 Admin Managed|published|public" {
		t.Fatalf("administrator update changed unexpected fields: %q", got)
	}
	if got := query(fmt.Sprintf("SELECT status,validation_count,checked_in_by=%s FROM ticketing.tickets WHERE public_uuid='%s'", staffInternalID, ticketID)); got != "checked_in|1|t" {
		t.Fatal("event management changed ticket check-in")
	}
	// The combined run performs real concurrent HTTP transfers on a locally
	// enabled Gateway. The older standalone fixture retains its seeded state.
	transferTypeID := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity,reserved_quantity,sold_quantity) VALUES (%s,'A5-transfer-%s',10,'MXN',2,0,1) RETURNING id", eventID, unique))
	transferTicketID := uuid.NewString()
	priorQR := a5SyntheticCredential(transferTicketID, false)
	currentQR := a5SyntheticCredential(transferTicketID, true)
	recipientCustomer := query(fmt.Sprintf("SELECT c.id FROM crm.customers c JOIN auth.users u ON u.id=c.user_id WHERE u.email='%s'", buyers[1].email))
	query(fmt.Sprintf("INSERT INTO ticketing.tickets(public_uuid,ticket_type_id,event_id,customer_id,order_id,code,secret_hash,qr_code_data,status,final_price,currency,sold_at,created_at,updated_at) VALUES ('%s',%s,%s,%s,%s,'A5-transfer-%s','synthetic-hash','%s','sold',10,'MXN',NOW(),NOW(),NOW())", transferTicketID, transferTypeID, eventID, ownerCustomer, paidTicketOrderID, unique, priorQR))
	if combined {
		recipientPublicID := query("SELECT public_uuid FROM crm.customers WHERE id=" + recipientCustomer)
		a56ExerciseHTTPTransfer(t, cfg, httpClient, transferTicketID, recipientPublicID, buyers[0].token, buyers[1].token)
		currentQR = query(fmt.Sprintf("SELECT qr_code_data FROM ticketing.tickets WHERE public_uuid='%s'", transferTicketID))
		if currentQR == "" || currentQR == priorQR ||
			query(fmt.Sprintf("SELECT customer_id=%s AND transferred_from=%s AND transferred_at IS NOT NULL FROM ticketing.tickets WHERE public_uuid='%s'",
				recipientCustomer, ownerCustomer, transferTicketID)) != "t" {
			t.Fatal("transfer did not preserve the replacement QR and owner")
		}
	} else {
		query(fmt.Sprintf("UPDATE ticketing.tickets SET customer_id=%s,qr_code_data='%s',transferred_from=%s,transferred_at=NOW() WHERE public_uuid='%s' RETURNING id", recipientCustomer, currentQR, ownerCustomer, transferTicketID))
	}
	transferSnapshot := query(fmt.Sprintf("SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'", transferTicketID))
	// The organizer panel consumes the actual protobuf JSON contract. A checked-in
	// and a transferred sold ticket are both valid; no financial estimate is sent.
	if code, body := request(http.MethodGet, "/v1/events?organizer_id="+organizerPublicID, buyers[3].token, ""); code != 200 {
		t.Fatalf("organizer event panel list: %d", code)
	} else {
		found := false
		for _, raw := range body["events"].([]any) {
			event, _ := raw.(map[string]any)
			if event["publicId"] == eventPublicID {
				found = true
				if event["status"] != "published" || event["ticketsSold"] != float64(2) || event["revenue"] != nil {
					t.Fatalf("organizer event panel contract: status=%v tickets=%v", event["status"], event["ticketsSold"])
				}
			}
		}
		if !found {
			t.Fatal("organizer event missing from own panel")
		}
	}
	for _, tc := range []struct {
		name, method, path, token, credential string
		want                                  int
	}{
		{"old QR validate", "POST", "/v1/tickets/validate", buyers[2].token, priorQR, 403},
		{"old QR check-in", "POST", "/v1/tickets/check-in", buyers[2].token, priorQR, 403},
		{"new QR validate", "POST", "/v1/tickets/validate", buyers[2].token, currentQR, 200},
	} {
		t.Run("rotated QR/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			body, _ := json.Marshal(map[string]string{"credential": tc.credential, "eventId": eventPublicID})
			code, result := request(tc.method, tc.path, tc.token, string(body))
			if code != tc.want || (code == 200 && result["canCheckIn"] != true) {
				t.Fatalf("rotated credential status=%d want=%d", code, tc.want)
			}
		})
	}
	if code, _ := request(http.MethodGet, "/v1/tickets/"+transferTicketID, buyers[0].token, ""); code != 404 {
		t.Fatalf("former owner retained transferred ticket: %d", code)
	}
	if code, detail := request(http.MethodGet, "/v1/tickets/"+transferTicketID, buyers[1].token, ""); code != 200 || detail["qrCredential"] != currentQR || detail["qrPngBase64"] == nil || detail["qrPngBase64"] == "" {
		t.Fatalf("recipient could not read current QR: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'", transferTicketID)); got != transferSnapshot {
		t.Fatal("rotated QR reads or rejected old QR changed transferred ticket")
	}
	ownedListBefore := query(fmt.Sprintf("SELECT (SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'),(SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'),(SELECT count(*) FROM billing.orders)", ticketID, transferTicketID))
	for _, tc := range []struct {
		name, path, token, ticket string
		want                      int
	}{
		{"former owner excludes transfer", "/v1/tickets?page=1&page_size=1", buyers[0].token, ticketID, 1},
		{"recipient sees transfer", "/v1/tickets?page=1&page_size=1", buyers[1].token, transferTicketID, 1},
		{"recipient next page empty", "/v1/tickets?page=2&page_size=1", buyers[1].token, "", 0},
		{"recipient status sold", "/v1/tickets?status=sold", buyers[1].token, transferTicketID, 1},
		{"former owner status sold empty", "/v1/tickets?status=sold", buyers[0].token, "", 0},
		{"recipient wrong event filter", "/v1/tickets?event_id=" + otherEventID, buyers[1].token, "", 0},
		{"recipient own event filter", "/v1/tickets?event_id=" + eventPublicID, buyers[1].token, transferTicketID, 1},
		{"recipient cannot select former customer", "/v1/tickets?customer_id=" + ownerCustomerPublicID, buyers[1].token, transferTicketID, 1},
	} {
		t.Run("owned ticket collection/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, body := request(http.MethodGet, tc.path, tc.token, "")
			tickets, _ := body["tickets"].([]any)
			if code != 200 || len(tickets) != tc.want {
				t.Fatalf("status=%d tickets=%d want=%d", code, len(tickets), tc.want)
			}
			for _, raw := range tickets {
				ticket, _ := raw.(map[string]any)
				if ticket["ticketId"] != tc.ticket || (ticket["qrCredential"] != nil && ticket["qrCredential"] != "") || (ticket["qrPngBase64"] != nil && ticket["qrPngBase64"] != "") {
					t.Fatal("owned list returned another ticket or a private QR")
				}
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT (SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'),(SELECT row_to_json(t)::text FROM ticketing.tickets t WHERE public_uuid='%s'),(SELECT count(*) FROM billing.orders)", ticketID, transferTicketID)); got != ownedListBefore {
		t.Fatal("ticket collection reads changed tickets or orders")
	}
	// A published event stays visible after one ticket type closes sales, but
	// the closed type must not remain in the public purchase catalogue.
	closedTypePublicID := query(fmt.Sprintf("UPDATE ticketing.ticket_types SET sale_starts_at=NOW()-INTERVAL '2 hours',sale_ends_at=NOW()-INTERVAL '1 hour' WHERE id=%s RETURNING public_uuid", transferTypeID))
	closedSaleBefore := query(fmt.Sprintf("SELECT (SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE id=%s),(SELECT count(*) FROM billing.orders)", transferTypeID))
	for _, tc := range []struct {
		name, path, token string
		want              int
	}{
		{"published event remains visible", "/v1/events/" + eventPublicID, "", 200},
		{"closed type hidden by ID", "/v1/ticket-types/" + closedTypePublicID, "", 404},
		{"closed type hidden from buyer", "/v1/ticket-types/" + closedTypePublicID, buyers[0].token, 404},
		{"manager can inspect closed type", "/v1/ticket-types/" + closedTypePublicID, buyers[3].token, 200},
	} {
		time.Sleep(125 * time.Millisecond)
		if code, _ := request(http.MethodGet, tc.path, tc.token, ""); code != tc.want {
			t.Fatalf("closed sale %s: status=%d want=%d", tc.name, code, tc.want)
		}
	}
	for _, tc := range []struct {
		name, token string
		wantClosed  bool
	}{
		{"guest", "", false},
		{"organizer", buyers[3].token, true},
		{"admin", buyers[4].token, true},
	} {
		time.Sleep(125 * time.Millisecond)
		code, body := request(http.MethodGet, "/v1/ticket-types?event_id="+eventPublicID, tc.token, "")
		if code != 200 {
			t.Fatalf("ticket type list %s: %d", tc.name, code)
		}
		foundClosed := false
		for _, raw := range body["ticketTypes"].([]any) {
			tt, _ := raw.(map[string]any)
			foundClosed = foundClosed || tt["id"] == closedTypePublicID
		}
		if foundClosed != tc.wantClosed {
			t.Fatalf("closed type visibility %s: %t", tc.name, foundClosed)
		}
	}
	if got := query(fmt.Sprintf("SELECT (SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE id=%s),(SELECT count(*) FROM billing.orders)", transferTypeID)); got != closedSaleBefore {
		t.Fatal("closed-sale catalogue reads changed type or orders")
	}
	// A synthetic guest order has no linked account. A private 256-bit proof,
	// rather than the order or payment ID, permits its read-only confirmation.
	proofBytes := make([]byte, 32)
	if _, err := rand.Read(proofBytes); err != nil {
		t.Fatal("could not create synthetic guest proof")
	}
	guestProof := base64.RawURLEncoding.EncodeToString(proofBytes)
	proofHash := sha256.Sum256([]byte(guestProof))
	metadata, _ := json.Marshal(map[string]string{
		"checkout_proof_sha256":     hex.EncodeToString(proofHash[:]),
		"checkout_proof_expires_at": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	})
	guestOrderID := query(fmt.Sprintf("INSERT INTO billing.orders(customer_email,customer_name,subtotal,total_amount,currency,status,payment_status,metadata) VALUES ('%s','Synthetic Buyer',10,10,'MXN','pending','paid','%s'::jsonb) RETURNING id", buyers[0].email, metadata))
	guestOrderPublicID := query(fmt.Sprintf("SELECT public_uuid FROM billing.orders WHERE id=%s", guestOrderID))
	query(fmt.Sprintf("INSERT INTO billing.order_items(order_id,ticket_type_id,quantity,unit_price,total_price,base_price) VALUES (%s,%s,1,10,10,10) RETURNING id", guestOrderID, typeID))
	providerID := query(fmt.Sprintf("INSERT INTO billing.payment_providers(code,name) VALUES ('%s','A5 Isolated Provider') RETURNING id", providerCode))
	intentID := "pi_a5_" + strings.ReplaceAll(unique, "-", "")
	query(fmt.Sprintf("INSERT INTO billing.payments(order_id,provider_id,provider_transaction_id,amount,currency,status,payment_method) VALUES (%s,%s,'%s',10,'MXN','completed','card') RETURNING id", guestOrderID, providerID, intentID))
	guestSnapshot := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", guestOrderID))
	confirmedBody, _ := json.Marshal(map[string]string{"paymentIntentId": intentID, "checkoutProof": guestProof})
	missingBody, _ := json.Marshal(map[string]string{"paymentIntentId": intentID})
	wrongBody, _ := json.Marshal(map[string]string{"paymentIntentId": intentID, "checkoutProof": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"missing proof", string(missingBody), 404},
		{"wrong proof", string(wrongBody), 404},
		{"valid guest proof", string(confirmedBody), 200},
	} {
		t.Run("guest confirmation/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, response := request(http.MethodPost, "/v1/orders/"+guestOrderPublicID+"/confirmation", "", tc.body)
			if code != tc.want {
				t.Fatalf("guest confirmation status=%d want=%d", code, tc.want)
			}
			if code == 200 && (response["orderId"] != guestOrderPublicID || response["paymentStatus"] != "paid") {
				t.Fatal("verified guest did not receive the intended order")
			}
			if code != 200 && (response["customerEmail"] != nil || response["items"] != nil || response["paymentStatus"] != nil) {
				t.Fatal("denied guest confirmation disclosed purchase details")
			}
		})
	}
	if code, result := request(http.MethodPost, "/v1/orders/"+guestOrderPublicID+"/confirmation", buyers[0].token, string(missingBody)); code != 404 || result["items"] != nil {
		t.Fatal("an authenticated buyer recovered a guest order using a matching email")
	}
	if got := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", guestOrderID)); got != guestSnapshot {
		t.Fatal("guest confirmation modified the order")
	}
	if got := query(fmt.Sprintf("SELECT count(*) FROM billing.payments WHERE order_id=%s", guestOrderID)); got != "1" {
		t.Fatal("guest confirmation created or removed a payment")
	}
	// A linked historical order predates private checkout proofs. Its current
	// active owner may still read it without a new proof; an ID/email match
	// cannot grant the same access to a guest or a different buyer.
	historicalOrderID := query(fmt.Sprintf("INSERT INTO billing.orders(customer_id,customer_email,customer_name,subtotal,total_amount,currency,status,payment_status) VALUES (%s,'a5-historical-%s@example.invalid','A5 Historical',10,10,'MXN','completed','paid') RETURNING id", ownerCustomer, unique))
	historicalPublicID := query(fmt.Sprintf("SELECT public_uuid FROM billing.orders WHERE id=%s", historicalOrderID))
	query(fmt.Sprintf("INSERT INTO billing.order_items(order_id,ticket_type_id,quantity,unit_price,total_price,base_price) VALUES (%s,%s,1,10,10,10) RETURNING id", historicalOrderID, typeID))
	historicalIntentID := "pi_a5_historical_" + strings.ReplaceAll(unique, "-", "")
	query(fmt.Sprintf("INSERT INTO billing.payments(order_id,provider_id,provider_transaction_id,amount,currency,status,payment_method) VALUES (%s,%s,'%s',10,'MXN','completed','card') RETURNING id", historicalOrderID, providerID, historicalIntentID))
	historicalSnapshot := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", historicalOrderID))
	historicalBody, _ := json.Marshal(map[string]string{"paymentIntentId": historicalIntentID})
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"owner without new proof", buyers[0].token, 200},
		{"different buyer", buyers[1].token, 404},
		{"guest", "", 401},
	} {
		t.Run("historical linked confirmation/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, response := request(http.MethodPost, "/v1/orders/"+historicalPublicID+"/confirmation", tc.token, string(historicalBody))
			if code != tc.want || (code == 200 && (response["orderId"] != historicalPublicID || response["paymentStatus"] != "paid")) {
				t.Fatalf("historical confirmation status=%d want=%d", code, tc.want)
			}
			if code != 200 && (response["customerEmail"] != nil || response["items"] != nil) {
				t.Fatal("historical confirmation disclosed private data")
			}
		})
	}
	wrongPair, _ := json.Marshal(map[string]string{"paymentIntentId": historicalIntentID, "checkoutProof": guestProof})
	if code, response := request(http.MethodPost, "/v1/orders/"+guestOrderPublicID+"/confirmation", "", string(wrongPair)); code == 200 || response["customerEmail"] != nil || response["items"] != nil {
		t.Fatalf("cross-order intent disclosed purchase: status=%d", code)
	}
	for _, tc := range []struct {
		name, token, proof string
	}{
		{"guest without proof", "", ""},
		{"buyer B with wrong proof", buyers[1].token, base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
	} {
		t.Run("payment intent denied before Stripe/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			body, _ := json.Marshal(map[string]string{"orderId": guestOrderPublicID, "currency": "MXN", "checkoutProof": tc.proof})
			code, response := request(http.MethodPost, "/v1/payments/intent", tc.token, string(body))
			if code == 200 || response["clientSecret"] != nil || response["paymentIntentId"] != nil {
				t.Fatalf("unverified intent reached provider: status=%d", code)
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", historicalOrderID)); got != historicalSnapshot {
		t.Fatal("historical confirmation changed order")
	}
	// A pending pre-proof order remains visible to its linked owner during
	// cutover, but IDs alone cannot grant it to a guest or another buyer.
	historicalPendingID := query(fmt.Sprintf("INSERT INTO billing.orders(customer_id,customer_email,customer_name,subtotal,total_amount,currency,status,payment_status) VALUES (%s,'a5-historical-%s@example.invalid','A5 Historical Pending',10,10,'MXN','pending','pending') RETURNING id", ownerCustomer, unique))
	historicalPendingPublicID := query(fmt.Sprintf("SELECT public_uuid FROM billing.orders WHERE id=%s", historicalPendingID))
	query(fmt.Sprintf("INSERT INTO billing.order_items(order_id,ticket_type_id,quantity,unit_price,total_price,base_price) VALUES (%s,%s,1,10,10,10) RETURNING id", historicalPendingID, typeID))
	historicalPendingIntentID := "pi_a5_historical_pending_" + strings.ReplaceAll(unique, "-", "")
	query(fmt.Sprintf("INSERT INTO billing.payments(order_id,provider_id,provider_transaction_id,amount,currency,status,payment_method) VALUES (%s,%s,'%s',10,'MXN','processing','card') RETURNING id", historicalPendingID, providerID, historicalPendingIntentID))
	pendingSnapshot := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", historicalPendingID))
	pendingBody, _ := json.Marshal(map[string]string{"paymentIntentId": historicalPendingIntentID})
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"linked owner", buyers[0].token, 200},
		{"different buyer", buyers[1].token, 404},
		{"guest with IDs only", "", 401},
	} {
		t.Run("historical pending confirmation/"+tc.name, func(t *testing.T) {
			time.Sleep(125 * time.Millisecond)
			code, response := request(http.MethodPost, "/v1/orders/"+historicalPendingPublicID+"/confirmation", tc.token, string(pendingBody))
			if code != tc.want || (code == 200 && (response["orderStatus"] != "pending" || response["paymentStatus"] != "pending")) {
				t.Fatalf("historical pending confirmation status=%d want=%d", code, tc.want)
			}
			if code != 200 && (response["customerEmail"] != nil || response["items"] != nil) {
				t.Fatal("historical pending confirmation disclosed private data")
			}
		})
	}
	if got := query(fmt.Sprintf("SELECT row_to_json(o)::text FROM billing.orders o WHERE id=%s", historicalPendingID)); got != pendingSnapshot {
		t.Fatal("historical pending confirmation changed order")
	}
	if got := query(fmt.Sprintf("SELECT count(*) FROM billing.payments WHERE order_id IN (%s,%s,%s)", guestOrderID, historicalOrderID, historicalPendingID)); got != "3" {
		t.Fatal("denied intent or confirmation changed payments")
	}
	// Revoking a local event assignment must take effect even when its JWT is
	// still valid. Neither a validator nor scanner event discovery may use a
	// stale token role to retain event access.
	query(fmt.Sprintf("UPDATE ticketing.event_staff SET is_active=false WHERE event_id=%s AND user_id=%s", eventID, staffInternalID))
	if code, _ := request(http.MethodPost, "/v1/tickets/validate", buyers[2].token, string(validationBody)); code != 403 {
		t.Fatalf("revoked staff retained validation access: %d", code)
	}
	if code, _ := request(http.MethodPost, "/v1/tickets/check-in", buyers[2].token, string(checkInBody)); code != 403 {
		t.Fatalf("revoked staff retained check-in access: %d", code)
	}
	if code, result := request(http.MethodGet, "/v1/check-in/events", buyers[2].token, ""); code != 200 || result["events"] == nil {
		t.Fatalf("revoked staff event discovery failed: %d", code)
	} else if events, ok := result["events"].([]any); !ok || len(events) != 0 {
		t.Fatal("revoked staff still saw an event")
	}
	// Move only this synthetic event into a future sale window after scanner
	// assertions, then exercise the new public order contract over the full
	// HTTP/mTLS/Server/DB path. A build-tagged loopback Stripe fake supplies
	// the positive intent without contacting the real provider.
	query(fmt.Sprintf("UPDATE ticketing.events SET starts_at=NOW()+INTERVAL '1 day',ends_at=NOW()+INTERVAL '1 day 2 hours' WHERE id=%s", eventID))
	checkoutTypeID := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity,reserved_quantity,sold_quantity) VALUES (%s,'A5-checkout-%s',10,'MXN',2,0,0) RETURNING public_uuid", eventID, unique))
	checkoutEmail := "a5-checkout-" + unique + "@example.invalid"
	query(fmt.Sprintf("INSERT INTO crm.customers(full_name,email) VALUES ('A5 Synthetic Checkout','%s') RETURNING id", checkoutEmail))
	attemptID := uuid.NewString()
	checkoutProofBytes := make([]byte, 32)
	if _, err := rand.Read(checkoutProofBytes); err != nil {
		t.Fatal(err)
	}
	checkoutProof := base64.RawURLEncoding.EncodeToString(checkoutProofBytes)
	recoveryBytes := make([]byte, 32)
	if _, err := rand.Read(recoveryBytes); err != nil {
		t.Fatal(err)
	}
	recoveryKey := base64.RawURLEncoding.EncodeToString(recoveryBytes)
	checkoutRequest := map[string]any{
		"customerEmail": checkoutEmail, "customerName": "A5 Synthetic Checkout",
		"customerId":        ownerCustomerPublicID,
		"items":             []map[string]any{{"ticketTypeId": checkoutTypeID, "quantity": 1}},
		"checkoutAttemptId": attemptID, "checkoutProof": checkoutProof,
		"checkoutRecoveryKey": recoveryKey,
	}
	checkoutBody, _ := json.Marshal(checkoutRequest)
	time.Sleep(125 * time.Millisecond)
	firstCode, firstOrder := request(http.MethodPost, "/v1/orders", "", string(checkoutBody))
	if firstCode != 200 || firstOrder["publicId"] == nil || firstOrder["checkoutProof"] != checkoutProof {
		t.Fatalf("synthetic checkout creation failed: status=%d", firstCode)
	}
	firstOrderID := firstOrder["publicId"].(string)
	releaseBody, _ := json.Marshal(map[string]string{"checkoutAttemptId": attemptID, "checkoutRecoveryKey": recoveryKey})
	wrongReleaseBody, _ := json.Marshal(map[string]string{"checkoutAttemptId": attemptID, "checkoutRecoveryKey": checkoutProof})
	if code, state := request(http.MethodPost, "/v1/checkout-attempts/release-check", "", string(releaseBody)); code != 200 || len(state) > 1 || (len(state) == 1 && state["safeToStartNew"] != false) {
		t.Fatalf("active checkout release disclosed state: status=%d fields=%d", code, len(state))
	}
	if code, state := request(http.MethodPost, "/v1/checkout-attempts/release-check", "", string(wrongReleaseBody)); code != 200 || len(state) > 1 || (len(state) == 1 && state["safeToStartNew"] != false) {
		t.Fatalf("wrong recovery key disclosed state: status=%d fields=%d", code, len(state))
	}
	time.Sleep(125 * time.Millisecond)
	secondCode, secondOrder := request(http.MethodPost, "/v1/orders", "", string(checkoutBody))
	if secondCode != 200 || secondOrder["publicId"] != firstOrderID || secondOrder["checkoutProof"] != checkoutProof {
		t.Fatalf("HTTP retry created another order: status=%d", secondCode)
	}
	if got := query(fmt.Sprintf("SELECT count(*),(SELECT count(*) FROM ticketing.tickets WHERE order_id=o.id),(SELECT reserved_quantity FROM ticketing.ticket_types WHERE public_uuid='%s'),o.customer_id IS NULL FROM billing.orders o WHERE public_uuid='%s' GROUP BY o.id", checkoutTypeID, firstOrderID)); got != "1|1|1|t" {
		t.Fatalf("HTTP replay changed order/ticket/reservation counts: %q", got)
	}
	checkoutRequest["checkoutProof"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	wrongCheckoutBody, _ := json.Marshal(checkoutRequest)
	if code, response := request(http.MethodPost, "/v1/orders", "", string(wrongCheckoutBody)); code == 200 || response["checkoutProof"] != nil {
		t.Fatalf("same attempt with different proof was accepted: status=%d", code)
	}
	if query("SELECT count(*) FROM billing.payment_providers WHERE code='stripe'") == "0" {
		query("INSERT INTO billing.payment_providers(code,name) VALUES ('stripe','A5 Isolated Stripe Fake') RETURNING id")
	}
	// The privileged legacy payment route must use the same locked order and
	// loopback provider. A subsequent guest intent request with its private
	// checkout proof must reuse this one intent, not reserve or charge again.
	adminPaymentBody, _ := json.Marshal(map[string]any{"orderId": firstOrderID, "amount": 10, "currency": "MXN", "paymentMethod": "card", "paymentProvider": "stripe"})
	beforeAdminPayment := query(fmt.Sprintf("SELECT (SELECT count(*) FROM billing.orders WHERE public_uuid='%s'),(SELECT count(*) FROM billing.payments WHERE order_id=(SELECT id FROM billing.orders WHERE public_uuid='%s')),(SELECT reserved_quantity FROM ticketing.ticket_types WHERE public_uuid='%s')", firstOrderID, firstOrderID, checkoutTypeID))
	if beforeAdminPayment != "1|0|1" {
		t.Fatalf("admin payment fixture was not pending and reserved: %s", beforeAdminPayment)
	}
	time.Sleep(125 * time.Millisecond)
	code, adminPayment := request(http.MethodPost, "/v1/payments", buyers[4].token, string(adminPaymentBody))
	if code != 200 || adminPayment["paymentId"] == nil || adminPayment["status"] != "processing" || fakeIntentCreates.Load() != 1 {
		t.Fatalf("authorized isolated direct payment failed: status=%d creates=%d", code, fakeIntentCreates.Load())
	}
	if got := query(fmt.Sprintf("SELECT (SELECT count(*) FROM billing.orders WHERE public_uuid='%s'),(SELECT count(*) FROM billing.payments WHERE order_id=(SELECT id FROM billing.orders WHERE public_uuid='%s')),(SELECT reserved_quantity FROM ticketing.ticket_types WHERE public_uuid='%s')", firstOrderID, firstOrderID, checkoutTypeID)); got != "1|1|1" {
		t.Fatalf("direct payment changed order/payment/reservation counts: %s", got)
	}
	time.Sleep(125 * time.Millisecond)
	code, adminPaymentRetry := request(http.MethodPost, "/v1/payments", buyers[4].token, string(adminPaymentBody))
	if code != 200 || adminPaymentRetry["paymentId"] != adminPayment["paymentId"] || fakeIntentCreates.Load() != 1 {
		t.Fatalf("admin payment retry created another intent: status=%d creates=%d", code, fakeIntentCreates.Load())
	}
	intentBody, _ := json.Marshal(map[string]string{"orderId": firstOrderID, "currency": "MXN", "checkoutProof": checkoutProof})
	time.Sleep(125 * time.Millisecond)
	intentCode, intent := request(http.MethodPost, "/v1/payments/intent", "", string(intentBody))
	if intentCode != 200 || intent["paymentIntentId"] != "pi_a5_isolated" || intent["clientSecret"] != "pi_a5_isolated_secret_test" {
		t.Fatalf("isolated positive payment intent failed: status=%d", intentCode)
	}
	time.Sleep(125 * time.Millisecond)
	retryCode, retryIntent := request(http.MethodPost, "/v1/payments/intent", "", string(intentBody))
	if retryCode != 200 || retryIntent["paymentIntentId"] != intent["paymentIntentId"] || fakeIntentCreates.Load() != 1 {
		t.Fatalf("payment retry created a second intent: status=%d creates=%d", retryCode, fakeIntentCreates.Load())
	}
	if got := query(fmt.Sprintf("SELECT count(*) FROM billing.payments WHERE order_id=(SELECT id FROM billing.orders WHERE public_uuid='%s')", firstOrderID)); got != "1" {
		t.Fatalf("payment retry changed payment count: %s", got)
	}
	confirmationBody, _ := json.Marshal(map[string]string{"paymentIntentId": "pi_a5_isolated", "checkoutProof": checkoutProof})
	if code, confirmation := request(http.MethodPost, "/v1/orders/"+firstOrderID+"/confirmation", "", string(confirmationBody)); code != 200 || confirmation["orderStatus"] != "pending" || confirmation["paymentStatus"] != "pending" {
		t.Fatalf("pending checkout was not preserved: %d", code)
	}
	// A signed synthetic callback is delivered twice through the public
	// Gateway route. The second delivery must not issue a second ticket or job.
	eventPayload, _ := json.Marshal(map[string]any{
		"id": "evt_a5_" + unique, "object": "event", "type": "payment_intent.succeeded",
		"data": map[string]any{"object": map[string]any{
			"id": "pi_a5_isolated", "object": "payment_intent", "status": "succeeded",
			"metadata": map[string]string{"order_id": firstOrderID},
		}},
	})
	failedPayload, _ := json.Marshal(map[string]any{
		"id": "evt_a5_failed_" + unique, "object": "event", "type": "payment_intent.payment_failed",
		"data": map[string]any{"object": map[string]any{
			"id": "pi_a5_isolated", "object": "payment_intent", "status": "requires_payment_method",
			"metadata": map[string]string{"order_id": firstOrderID},
		}},
	})
	postSignedWebhook := func(payload []byte) int {
		t.Helper()
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte("whsec_a5_isolated_never_used"))
		_, _ = mac.Write([]byte(timestamp + "." + string(payload)))
		req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/webhooks/stripe", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Stripe-Signature", "t="+timestamp+",v1="+hex.EncodeToString(mac.Sum(nil)))
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
		return resp.StatusCode
	}
	for i := 0; i < 2; i++ {
		if status := postSignedWebhook(failedPayload); status != 200 {
			t.Fatalf("synthetic failed-attempt webhook #%d failed: %d", i+1, status)
		}
	}
	if got := query(fmt.Sprintf(`SELECT o.status,o.payment_status,
		(SELECT count(*) FROM billing.payments p WHERE p.order_id=o.id),
		(SELECT count(*) FROM ticketing.tickets t WHERE t.order_id=o.id AND t.status='reserved'),
		(SELECT count(*) FROM notifications.ticket_email_jobs j WHERE j.order_id=o.id)
		FROM billing.orders o WHERE o.public_uuid='%s'`, firstOrderID)); got != "pending|pending|1|1|0" {
		t.Fatalf("failed attempt changed pending checkout: %s", got)
	}
	if code, state := request(http.MethodPost, "/v1/checkout-attempts/release-check", "", string(releaseBody)); code != 200 || len(state) > 1 || (len(state) == 1 && state["safeToStartNew"] != false) {
		t.Fatalf("failed callback released still-active intent: status=%d fields=%d", code, len(state))
	}
	// Distinct success and late failure callbacks can arrive at the same
	// instant. Neither order of arrival may create a second payment or ticket.
	lateFailedPayload, _ := json.Marshal(map[string]any{
		"id": "evt_a5_late_failed_" + unique, "object": "event", "type": "payment_intent.payment_failed",
		"data": map[string]any{"object": map[string]any{
			"id": "pi_a5_isolated", "object": "payment_intent", "status": "requires_payment_method",
			"metadata": map[string]string{"order_id": firstOrderID},
		}},
	})
	callbackStart := make(chan struct{})
	callbackResults := make(chan int, 2)
	for _, payload := range [][]byte{eventPayload, lateFailedPayload} {
		payload := payload
		go func() {
			<-callbackStart
			callbackResults <- postSignedWebhook(payload)
		}()
	}
	close(callbackStart)
	for i := 0; i < 2; i++ {
		if status := <-callbackResults; status != 200 {
			lastLog := backendLog.String()
			if len(lastLog) > 1200 {
				lastLog = lastLog[len(lastLog)-1200:]
			}
			t.Fatalf("concurrent distinct synthetic callback #%d failed: %d; isolated Server tail: %s", i+1, status, lastLog)
		}
	}
	if status := postSignedWebhook(eventPayload); status != 200 {
		t.Fatalf("duplicate success webhook failed: %d", status)
	}
	if got := query(fmt.Sprintf(`SELECT o.status,o.payment_status,
		(SELECT count(*) FROM billing.payments p WHERE p.order_id=o.id),
		(SELECT count(*) FROM ticketing.tickets t WHERE t.order_id=o.id AND t.status='sold'),
		(SELECT count(*) FROM notifications.ticket_email_jobs j WHERE j.order_id=o.id),
		(SELECT count(*) FROM audit.stripe_events WHERE event_id IN ('evt_a5_%[1]s','evt_a5_failed_%[1]s','evt_a5_late_failed_%[1]s'))
		FROM billing.orders o WHERE o.public_uuid='%[2]s'`, unique, firstOrderID)); got != "completed|paid|1|1|1|3" {
		t.Fatalf("synthetic paid purchase created unexpected rows: %s", got)
	}
	if code, confirmation := request(http.MethodPost, "/v1/orders/"+firstOrderID+"/confirmation", "", string(confirmationBody)); code != 200 || confirmation["orderStatus"] != "completed" || confirmation["paymentStatus"] != "paid" {
		t.Fatalf("synthetic paid confirmation failed: %d", code)
	}
	if code, state := request(http.MethodPost, "/v1/checkout-attempts/release-check", "", string(releaseBody)); code != 200 || state["safeToStartNew"] != true || len(state) != 1 {
		t.Fatalf("paid checkout did not release limited browser marker: status=%d fields=%d", code, len(state))
	}
	// Assignment is an administrative operation on an external exception, not
	// a ticket allocation or a provider refund. Keep it separate from the paid
	// guest's linked request below so the fixture cannot alter that workflow.
	claimProviderID := "re_a5_claim_" + strings.ReplaceAll(unique, "-", "")
	claimRefundID := query(fmt.Sprintf(`INSERT INTO billing.refunds
		(payment_id,order_id,refund_amount,currency,status,provider_refund_id,reconciliation_status)
		SELECT p.id,p.order_id,0.01,'MXN','pending','%s','review_required'
		FROM billing.payments p JOIN billing.orders o ON o.id=p.order_id
		WHERE o.public_uuid='%s' RETURNING id`, claimProviderID, firstOrderID))
	if claimRefundID == "" {
		t.Fatal("synthetic external review case was not created")
	}
	claimBody, _ := json.Marshal(map[string]string{"providerRefundId": claimProviderID, "reason": "Synthetic administrator took responsibility"})
	for _, denied := range []string{"", buyers[2].token, buyers[3].token} {
		if code, _ := request(http.MethodPost, "/v1/refund-requests/external/claim", denied, string(claimBody)); code == 200 {
			t.Fatalf("unauthorized actor claimed external review: %d", code)
		}
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/external/claim", buyers[4].token, string(claimBody)); code != 200 {
		t.Fatalf("active administrator could not claim external review: %d", code)
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/external/claim", buyers[4].token, string(claimBody)); code != 200 {
		t.Fatalf("idempotent individual claim failed: %d", code)
	}
	if got := query(fmt.Sprintf(`SELECT count(*),count(DISTINCT c.owner_user_id)
		FROM billing.refund_review_assignments a JOIN billing.refund_review_cases c ON c.id=a.case_id
		WHERE c.refund_id=%s`, claimRefundID)); got != "1|1" {
		t.Fatalf("individual claim was not unique and audited: %s", got)
	}
	query(fmt.Sprintf(`BEGIN;
		DELETE FROM billing.refund_review_assignments WHERE case_id IN (SELECT id FROM billing.refund_review_cases WHERE refund_id=%[1]s);
		DELETE FROM billing.refund_review_cases WHERE refund_id=%[1]s;
		DELETE FROM billing.refunds WHERE id=%[1]s;
		COMMIT;`, claimRefundID))
	// The refund routes exercise the same synthetic paid guest purchase through
	// HTTP, Gateway, mTLS, Server and PostgreSQL. No real provider is reachable.
	refundTicketID := query(fmt.Sprintf("SELECT public_uuid FROM ticketing.tickets WHERE order_id=(SELECT id FROM billing.orders WHERE public_uuid='%s')", firstOrderID))
	privateList, _ := json.Marshal(map[string]any{"orderId": firstOrderID, "checkoutProof": checkoutProof, "page": 1, "pageSize": 20})
	listWithoutProof, _ := json.Marshal(map[string]any{"orderId": firstOrderID, "page": 1, "pageSize": 20})
	if code, data := request(http.MethodPost, "/v1/refund-eligible-tickets", "", string(listWithoutProof)); code == 200 || data["tickets"] != nil {
		t.Fatalf("guest refund list accepted an order ID without private proof: %d", code)
	}
	if code, data := request(http.MethodPost, "/v1/refund-eligible-tickets", "", string(privateList)); code != 200 {
		t.Fatalf("verified guest cannot list refundable ticket: %d", code)
	} else if items, ok := data["tickets"].([]any); !ok || len(items) != 1 || items[0].(map[string]any)["ticketId"] != refundTicketID || items[0].(map[string]any)["paidMinor"] != "1000" {
		t.Fatal("refund list leaked or misstated the synthetic ticket")
	}
	if code, data := request(http.MethodPost, "/v1/refund-eligible-tickets", buyers[0].token, `{"page":1,"pageSize":20}`); code != 200 {
		t.Fatalf("authenticated buyer list was not scoped to its own purchases: %d", code)
	} else if items, _ := data["tickets"].([]any); len(items) != 0 {
		t.Fatal("authenticated buyer list contained another guest's ticket")
	}
	refundBody, _ := json.Marshal(map[string]any{"orderId": firstOrderID, "checkoutProof": checkoutProof,
		"ticketIds": []string{refundTicketID}, "reasonCode": "voluntary"})
	if code, _ := request(http.MethodPost, "/v1/refund-requests", buyers[1].token,
		fmt.Sprintf(`{"orderId":%q,"ticketIds":[%q],"reasonCode":"voluntary"}`, firstOrderID, refundTicketID)); code == 200 {
		t.Fatal("other buyer submitted a refund using public IDs alone")
	}
	code, submitted := request(http.MethodPost, "/v1/refund-requests", "", string(refundBody))
	folio, _ := submitted["folio"].(string)
	if code != 200 || folio == "" || submitted["status"] != "requested" || submitted["requestedMinor"] != "1000" {
		t.Fatalf("verified guest refund request failed: status=%d", code)
	}
	if code, data := request(http.MethodPost, "/v1/refund-requests/queue", "", `{"page":1,"pageSize":20}`); code == 200 || data["requests"] != nil {
		t.Fatal("anonymous caller reached the refund administration queue")
	}
	if code, data := request(http.MethodPost, "/v1/refund-requests/queue", buyers[2].token, `{"page":1,"pageSize":20}`); code == 200 || data["requests"] != nil {
		t.Fatal("event staff reached the refund administration queue")
	}
	if code, data := request(http.MethodPost, "/v1/refund-requests/queue", buyers[4].token, `{"page":1,"pageSize":20}`); code != 200 {
		t.Fatalf("active administrator cannot inspect refund queue: %d", code)
	} else if items, ok := data["requests"].([]any); !ok || len(items) < 1 || items[0].(map[string]any)["folio"] != folio {
		t.Fatal("refund queue omitted the synthetic request")
	}
	privateStatus, _ := json.Marshal(map[string]string{"checkoutProof": checkoutProof})
	if code, data := request(http.MethodPost, "/v1/refund-requests/"+folio+"/status", "", "{}"); code == 200 || data["tickets"] != nil {
		t.Fatal("public refund folio revealed a private request")
	}
	if code, data := request(http.MethodPost, "/v1/refund-requests/"+folio+"/status", "", string(privateStatus)); code != 200 || data["status"] != "requested" {
		t.Fatalf("verified guest cannot inspect refund status: %d", code)
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/reject", buyers[2].token, `{"explanation":"Synthetic denial"}`); code == 200 {
		t.Fatal("event staff rejected a financial request")
	}
	if code, rejected := request(http.MethodPost, "/v1/refund-requests/"+folio+"/reject", buyers[4].token, `{"explanation":"Synthetic denial"}`); code != 200 || rejected["status"] != "rejected" {
		t.Fatalf("administrator could not reject a synthetic request: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT status,(SELECT count(*) FROM billing.refund_ticket_holds h JOIN ticketing.tickets t ON t.id=h.ticket_id WHERE t.public_uuid='%s') FROM ticketing.tickets WHERE public_uuid='%s'", refundTicketID, refundTicketID)); got != "sold|0" {
		t.Fatalf("rejected request changed QR or created hold: %s", got)
	}
	code, submitted = request(http.MethodPost, "/v1/refund-requests", "", string(refundBody))
	newFolio, _ := submitted["folio"].(string)
	if code != 200 || newFolio == "" || newFolio == folio || submitted["status"] != "requested" {
		t.Fatalf("guest could not submit a new request after rejection: %d", code)
	}
	folio = newFolio
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/approve", buyers[2].token, `{"economicResponsibility":"osmi"}`); code == 200 {
		t.Fatal("event staff approved a financial refund")
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/approve", buyers[3].token, `{"economicResponsibility":"osmi"}`); code == 200 {
		t.Fatal("organizer approved a financial refund")
	}
	if code, approved := request(http.MethodPost, "/v1/refund-requests/"+folio+"/approve", buyers[4].token, `{"economicResponsibility":"osmi"}`); code != 200 || approved["status"] != "approved" {
		t.Fatalf("active administrator could not approve synthetic refund: %d", code)
	}
	if got := query(fmt.Sprintf("SELECT status,(SELECT count(*) FROM billing.refund_ticket_holds h JOIN ticketing.tickets t ON t.id=h.ticket_id WHERE t.public_uuid='%s') FROM ticketing.tickets WHERE public_uuid='%s'", refundTicketID, refundTicketID)); got != "sold|0" {
		t.Fatalf("approval blocked QR prematurely: %s", got)
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/process", buyers[0].token, "{}"); code == 200 || fakeRefundCreates.Load() != 0 {
		t.Fatal("buyer reached the refund provider")
	}
	if code, processed := request(http.MethodPost, "/v1/refund-requests/"+folio+"/process", buyers[4].token, "{}"); code != 200 || processed["status"] != "processing" || fakeRefundCreates.Load() != 1 {
		t.Fatalf("admin refund through fake provider failed: status=%d providerCalls=%d", code, fakeRefundCreates.Load())
	}
	if got := query(fmt.Sprintf(`SELECT t.status,(SELECT count(*) FROM billing.refund_ticket_holds h WHERE h.ticket_id=t.id)
		FROM ticketing.tickets t WHERE t.public_uuid='%s'`, refundTicketID)); got != "sold|1" {
		t.Fatalf("pending provider result released selected QR: %s", got)
	}
	resolutionBody := `{"explanation":"Synthetic provider read and confirmed settlement"}`
	for _, denied := range []string{"", buyers[2].token, buyers[3].token} {
		if code, data := request(http.MethodPost, "/v1/refund-requests/"+folio+"/resolve", denied, resolutionBody); code == 200 || data["tickets"] != nil {
			t.Fatalf("unauthorized actor resolved linked refund: %d", code)
		}
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/resolve", buyers[4].token, resolutionBody); code == 200 {
		t.Fatal("pending provider refund was falsely reconciled")
	}
	if got := query(fmt.Sprintf(`SELECT t.status,(SELECT count(*) FROM billing.refund_ticket_holds h WHERE h.ticket_id=t.id)
		FROM ticketing.tickets t WHERE t.public_uuid='%s'`, refundTicketID)); got != "sold|1" || fakeRefundCreates.Load() != 1 {
		t.Fatalf("pending provider review changed a ticket or retried refund: %s", got)
	}
	fakeRefundStatus.Store("succeeded")
	if code, resolved := request(http.MethodPost, "/v1/refund-requests/"+folio+"/resolve", buyers[4].token, resolutionBody); code != 200 || resolved["status"] != "succeeded" || fakeRefundCreates.Load() != 1 {
		t.Fatalf("verified administrative resolution failed: %d providerCreates=%d", code, fakeRefundCreates.Load())
	}
	if got := query(fmt.Sprintf(`SELECT t.status,(SELECT count(*) FROM billing.refunds r JOIN billing.payments p ON p.id=r.payment_id WHERE p.order_id=t.order_id AND r.status='succeeded'),
		(SELECT count(*) FROM billing.refund_request_audit a JOIN billing.refund_requests rr ON rr.id=a.request_id WHERE rr.public_uuid='%s' AND a.to_status='succeeded')
		FROM ticketing.tickets t WHERE t.public_uuid='%s'`, folio, refundTicketID)); got != "refunded|1|1" {
		t.Fatalf("provider success was not reconciled selectively: %s", got)
	}
	query(fmt.Sprintf(`UPDATE billing.orders SET metadata=jsonb_set(metadata,'{checkout_proof_expires_at}','"2020-01-01T00:00:00Z"'::jsonb) WHERE public_uuid='%s' RETURNING id`, firstOrderID))
	if code, private := request(http.MethodPost, "/v1/orders/"+firstOrderID+"/confirmation", "", string(confirmationBody)); code != 404 || private["customerEmail"] != nil || private["items"] != nil {
		t.Fatalf("expired guest proof exposed checkout: %d", code)
	}
	guestStartWrong, _ := json.Marshal(map[string]string{"folio": folio, "email": "other@example.invalid"})
	if code, _ := request(http.MethodPost, "/v1/refund-requests/guest-access/start", "", string(guestStartWrong)); code != 200 {
		t.Fatalf("unknown guest address revealed an account state: %d", code)
	}
	guestStateSQL := fmt.Sprintf(`SELECT a.challenge_delivery_status,a.challenge_hash IS NULL,
		a.challenge_attempt_id IS NULL FROM billing.refund_guest_access a
		JOIN billing.refund_requests r ON r.id=a.request_id WHERE r.public_uuid='%s'`, folio)
	if got := query(guestStateSQL); got != "" {
		t.Fatal("wrong guest address queued a challenge")
	}
	guestStart, _ := json.Marshal(map[string]string{"folio": folio, "email": checkoutEmail})
	if code, _ := request(http.MethodPost, "/v1/refund-requests/guest-access/start", "", string(guestStart)); code != 200 {
		t.Fatalf("original guest channel could not start recovery: %d", code)
	}
	if got := query(guestStateSQL); got != "pending|t|t" {
		t.Fatalf("Server did not queue recovery with the Worker offline: %s", got)
	}
	recoveryCode := make(chan string, 2)
	fakeSES := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Destination struct{ ToAddresses []string }
			Content     struct {
				Simple struct {
					Body struct{ Text struct{ Data string } }
				}
			}
			EmailTags []struct{ Name, Value string }
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v2/email/outbound-emails" ||
			json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&input) != nil ||
			len(input.Destination.ToAddresses) != 1 || input.Destination.ToAddresses[0] != checkoutEmail ||
			len(input.EmailTags) != 1 || input.EmailTags[0].Name != "osmi_attempt_id" {
			http.Error(w, "invalid synthetic SES send", http.StatusBadRequest)
			return
		}
		const prefix = "Tu código de acceso temporal es: "
		line, _, _ := strings.Cut(input.Content.Simple.Body.Text.Data, "\n")
		code, ok := strings.CutPrefix(line, prefix)
		if !ok || len(code) != 43 {
			http.Error(w, "invalid synthetic code shape", http.StatusBadRequest)
			return
		}
		select {
		case recoveryCode <- code:
		default:
			http.Error(w, "too many sends", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"MessageId":"a5-refund-guest-synthetic"}`)
	}))
	defer fakeSES.Close()
	runWorker := func(flag string) error {
		workerCtx, stopWorker := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopWorker()
		worker := exec.CommandContext(workerCtx, workerBinary, "-test.run=^TestA5RefundGuestWorkerProcess$")
		worker.Dir = isolatedHome
		worker.Env = []string{
			"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"),
			"OSMI_TEST_DATABASE_URL=" + databaseURL,
			"OSMI_A5_WORKER_SES_ENDPOINT=" + fakeSES.URL,
			"OSMI_TICKET_REFUNDS_ENABLED=" + flag,
			"SMTP_FROM=boletos@myosmi.com", "SMTP_REPLY_TO=refund-fixture@example.invalid",
			"SES_CONFIGURATION_SET=osmi-transactional-prod",
		}
		output, err := worker.CombinedOutput()
		if err != nil {
			return fmt.Errorf("isolated Worker exited: %w: %s", err, output)
		}
		return nil
	}
	if err := runWorker("false"); err != nil || len(recoveryCode) != 0 || query(guestStateSQL) != "pending|t|t" {
		t.Fatalf("disabled Worker processed guest recovery: %v", err)
	}
	workResults := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { workResults <- runWorker("true") }()
	}
	for i := 0; i < 2; i++ {
		if err := <-workResults; err != nil {
			t.Fatal(err)
		}
	}
	if len(recoveryCode) != 1 || query(guestStateSQL) != "accepted|f|f" {
		t.Fatal("concurrent Worker cycles failed to dispatch one code")
	}
	challenge := <-recoveryCode
	if err := runWorker("true"); err != nil || len(recoveryCode) != 0 || query(guestStateSQL) != "accepted|f|f" {
		t.Fatalf("restarted Worker resent a code: %v", err)
	}
	wrongCode, _ := json.Marshal(map[string]string{"folio": folio, "code": "invalid-synthetic-code"})
	if code, data := request(http.MethodPost, "/v1/refund-requests/guest-access/verify", "", string(wrongCode)); code == 200 || data["accessToken"] != nil {
		t.Fatal("wrong guest code produced private access")
	}
	validCode, _ := json.Marshal(map[string]string{"folio": folio, "code": challenge})
	code, access := request(http.MethodPost, "/v1/refund-requests/guest-access/verify", "", string(validCode))
	accessToken, _ := access["accessToken"].(string)
	if code != 200 || accessToken == "" {
		t.Fatalf("valid synthetic guest code failed: %d", code)
	}
	if code, data := request(http.MethodPost, "/v1/refund-requests/guest-access/verify", "", string(validCode)); code == 200 || data["accessToken"] != nil {
		t.Fatal("used guest code granted a second token")
	}
	scopedStatus, _ := json.Marshal(map[string]string{"guestAccessToken": accessToken})
	if code, data := request(http.MethodPost, "/v1/refund-requests/"+folio+"/status", "", string(scopedStatus)); code != 200 || data["status"] != "succeeded" {
		t.Fatalf("expired-proof guest could not recover only their refund: %d", code)
	}
	registeredProofBytes := make([]byte, 32)
	if _, err := rand.Read(registeredProofBytes); err != nil {
		t.Fatal(err)
	}
	registeredProof := base64.RawURLEncoding.EncodeToString(registeredProofBytes)
	query(fmt.Sprintf("UPDATE auth.users SET email_verified=false WHERE email='%s'", buyers[0].email))
	incorrectCheckoutEmail, _ := json.Marshal(map[string]any{
		"customerEmail": buyers[1].email, "customerName": "Synthetic Buyer",
		"items":             []map[string]any{{"ticketTypeId": checkoutTypeID, "quantity": 1}},
		"checkoutAttemptId": uuid.NewString(), "checkoutProof": registeredProof,
	})
	if code, _ := request(http.MethodPost, "/v1/orders", buyers[0].token, string(incorrectCheckoutEmail)); code != 400 && code != 403 {
		t.Fatalf("checkout accepted an email outside the current account: %d", code)
	}
	registeredBody, _ := json.Marshal(map[string]any{
		"customerEmail": buyers[0].email, "customerName": "Synthetic Buyer",
		"customerId":        query(fmt.Sprintf("SELECT public_uuid FROM crm.customers WHERE id=%s", recipientCustomer)),
		"items":             []map[string]any{{"ticketTypeId": checkoutTypeID, "quantity": 1}},
		"checkoutAttemptId": uuid.NewString(), "checkoutProof": registeredProof,
	})
	code, registered := request(http.MethodPost, "/v1/orders", buyers[0].token, string(registeredBody))
	if code != 200 || registered["publicId"] == nil || registered["checkoutProof"] != registeredProof {
		t.Fatalf("authenticated checkout failed: %d", code)
	}
	code, registeredReplay := request(http.MethodPost, "/v1/orders", buyers[0].token, string(registeredBody))
	if code != 200 || registeredReplay["publicId"] != registered["publicId"] {
		t.Fatalf("authenticated checkout replay changed order: %d", code)
	}
	if got := query(fmt.Sprintf(`SELECT count(*),(SELECT count(*) FROM ticketing.tickets WHERE order_id=o.id),
		(o.customer_id=%s)::text FROM billing.orders o WHERE public_uuid='%s' GROUP BY o.id`, ownerCustomer, registered["publicId"])); got != "1|1|true" {
		t.Fatalf("authenticated checkout ownership/count mismatch: %s", got)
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
	lateFinancial := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)")
	lateCustomer := query(fmt.Sprintf("SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s'", ownerCustomerPublicID))
	if code, _ := request(http.MethodPost, "/v1/payments", forged, `{}`); code != 403 {
		t.Fatalf("forged admin claims reached direct payment: %d", code)
	}
	if code, _ := request(http.MethodPatch, "/v1/customers/"+ownerCustomerPublicID, forged, `{"name":"tamper"}`); code != 403 {
		t.Fatalf("forged admin claims changed customer: %d", code)
	}
	if got := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)"); got != lateFinancial {
		t.Fatal("forged claims changed financial rows")
	}
	if got := query(fmt.Sprintf("SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s'", ownerCustomerPublicID)); got != lateCustomer {
		t.Fatal("forged claims changed customer row")
	}

	t.Run("buyer paid history and private detail", func(t *testing.T) {
		makeOrder := func(paymentState string) string {
			return query(fmt.Sprintf("INSERT INTO billing.orders(customer_id,customer_email,subtotal,total_amount,currency,status,payment_status) VALUES (%s,'%s',10,10,'MXN','completed','%s') RETURNING id", ownerCustomer, buyers[0].email, paymentState))
		}
		makeTicket := func(orderID, state string) string {
			id := uuid.NewString()
			credential := a5SyntheticCredential(id, false)
			query(fmt.Sprintf("INSERT INTO ticketing.tickets(public_uuid,ticket_type_id,event_id,customer_id,order_id,code,secret_hash,qr_code_data,status,final_price,currency,created_at) VALUES ('%s',%s,%s,%s,%s,'A53-%s','synthetic-hash','%s','%s',10,'MXN','2026-01-01 00:00:00+00') RETURNING id", id, typeID, eventID, ownerCustomer, orderID, id, credential, state))
			return id
		}
		extraPaidOrder := makeOrder("paid")
		cancelled := makeTicket(extraPaidOrder, "cancelled")
		refunded := makeTicket(makeOrder("refunded"), "refunded")
		held := makeTicket(extraPaidOrder, "sold")
		unpaid := makeTicket(makeOrder("pending"), "sold")

		testPayment := query(fmt.Sprintf("INSERT INTO billing.payments(order_id,provider_id,amount,currency,status,payment_method) VALUES (%s,%s,10,'MXN','completed','card') RETURNING id", extraPaidOrder, providerID))
		refundRequest := query(fmt.Sprintf("INSERT INTO billing.refund_requests(order_id,payment_id,reason_code,status,requested_minor,policy_version) VALUES (%s,%s,'voluntary','processing',1000,'a53-local') RETURNING id", extraPaidOrder, testPayment))
		t.Cleanup(func() {
			query(fmt.Sprintf("DELETE FROM billing.refund_ticket_holds WHERE request_id=%s; DELETE FROM billing.refund_requests WHERE id=%s", refundRequest, refundRequest))
		})
		query(fmt.Sprintf("INSERT INTO billing.refund_ticket_holds(ticket_id,request_id) SELECT id,%s FROM ticketing.tickets WHERE public_uuid='%s' RETURNING ticket_id", refundRequest, held))

		wantStates := map[string]string{ticketID: "checked_in", held: "sold", refunded: "refunded", cancelled: "cancelled"}
		seen := make(map[string]bool)
		for page := 1; page <= 2; page++ {
			code, pageBody := request(http.MethodGet, fmt.Sprintf("/v1/tickets?page=%d&page_size=2", page), buyers[0].token, "")
			rows, _ := pageBody["tickets"].([]any)
			if code != 200 || len(rows) != 2 || pageBody["totalCount"] != float64(4) || pageBody["totalPages"] != float64(2) {
				t.Fatalf("paid history pagination: status=%d rows=%d", code, len(rows))
			}
			for _, value := range rows {
				row := value.(map[string]any)
				id, _ := row["ticketId"].(string)
				if seen[id] || wantStates[id] == "" || row["status"] != wantStates[id] ||
					row["qrCredential"] != nil && row["qrCredential"] != "" || row["qrPngBase64"] != nil && row["qrPngBase64"] != "" {
					t.Fatal("history page leaked a QR or returned a duplicated/ineligible ticket")
				}
				seen[id] = true
			}
		}
		for id, state := range wantStates {
			code, detail := request(http.MethodGet, "/v1/tickets/"+id, buyers[0].token, "")
			if code != 200 || detail["status"] != state || detail["qrCredential"] != nil && detail["qrCredential"] != "" ||
				detail["qrPngBase64"] != nil && detail["qrPngBase64"] != "" || (id == held && detail["accessOnHold"] != true) {
				t.Fatalf("unusable ticket advertised an entry code or wrong state: status=%d", code)
			}
		}
		if code, _ := request(http.MethodGet, "/v1/tickets/"+unpaid, buyers[0].token, ""); code != 404 {
			t.Fatalf("unpaid ticket visible to buyer: %d", code)
		}
		if code, body := request(http.MethodGet, "/v1/tickets?status=refunded", buyers[0].token, ""); code != 200 || body["totalCount"] != float64(1) {
			t.Fatalf("refunded history filter: %d", code)
		}
	})
	query(fmt.Sprintf("UPDATE auth.users SET is_active=false WHERE email='%s'", buyers[0].email))
	if code, _ := request(http.MethodGet, "/v1/users/"+buyers[0].id, buyers[0].token, ""); code == 200 {
		t.Fatal("inactive buyer retained profile access")
	}
	if code, _ := request(http.MethodPatch, "/v1/users/"+buyers[0].id, buyers[0].token, `{"name":"tamper"}`); code == 200 {
		t.Fatal("inactive buyer retained profile write access")
	}
	// A valid JWT does not keep an inactive staff member, organizer or admin
	// authorized on equivalent management, payment and scanner paths.
	for _, actor := range []struct {
		index  int
		routes []struct{ method, path, body string }
	}{
		{2, []struct{ method, path, body string }{
			{http.MethodPost, "/v1/tickets/validate", string(validationBody)},
			{http.MethodPost, "/v1/categories", string(categoryBody)},
			{http.MethodPost, "/v1/payments", string(adminPaymentBody)},
		}},
		{3, []struct{ method, path, body string }{
			{http.MethodPost, "/v1/events", string(blockedEventBody)},
			{http.MethodPatch, "/v1/events/" + eventPublicID, `{"name":"tamper"}`},
			{http.MethodPost, "/v1/categories", string(categoryBody)},
			{http.MethodPost, "/v1/ticket-types", string(typeBody)},
		}},
		{4, []struct{ method, path, body string }{
			{http.MethodPost, "/v1/payments", string(adminPaymentBody)},
			{http.MethodPatch, "/v1/customers/" + ownerCustomerPublicID, `{"name":"tamper"}`},
			{http.MethodPatch, "/v1/events/" + otherEventID, `{"name":"tamper"}`},
			{http.MethodPost, "/v1/categories", string(categoryBody)},
			{http.MethodPost, "/v1/ticket-types", string(typeBody)},
		}},
	} {
		query(fmt.Sprintf("UPDATE auth.users SET is_active=false WHERE email='%s' RETURNING id", buyers[actor.index].email))
		beforeManagement := managementCounts()
		beforeFinancial := query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)")
		beforeEvent := query(fmt.Sprintf("SELECT row_to_json(e)::text FROM ticketing.events e WHERE public_uuid='%s'", eventPublicID))
		beforeCustomer := query(fmt.Sprintf("SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s'", ownerCustomerPublicID))
		for _, route := range actor.routes {
			time.Sleep(125 * time.Millisecond)
			if code, _ := request(route.method, route.path, buyers[actor.index].token, route.body); code != 401 {
				t.Fatalf("inactive actor %d reached %s %s: %d", actor.index, route.method, route.path, code)
			}
		}
		if managementCounts() != beforeManagement || query("SELECT (SELECT count(*) FROM billing.orders), (SELECT count(*) FROM billing.payments), (SELECT count(*) FROM billing.order_items)") != beforeFinancial || query(fmt.Sprintf("SELECT row_to_json(e)::text FROM ticketing.events e WHERE public_uuid='%s'", eventPublicID)) != beforeEvent || query(fmt.Sprintf("SELECT row_to_json(c)::text FROM crm.customers c WHERE public_uuid='%s'", ownerCustomerPublicID)) != beforeCustomer {
			t.Fatalf("inactive actor %d changed persisted state", actor.index)
		}
	}
	for _, path := range []string{"/v1/refund-eligible-tickets", "/v1/refund-requests", "/v1/refund-requests/" + folio + "/process"} {
		if code, _ := request(http.MethodGet, path, buyers[4].token, ""); code == 200 {
			t.Fatalf("undeclared GET refund method was exposed: %s", path)
		}
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/status", buyers[4].token, "{}"); code != 404 {
		t.Fatalf("inactive administrator could inspect a refund: %d", code)
	}
	if code, _ := request(http.MethodPost, "/v1/refund-requests/"+folio+"/process", buyers[4].token, "{}"); code == 200 || fakeRefundCreates.Load() != 1 {
		t.Fatalf("inactive administrator reached the refund provider: status=%d", code)
	}
	// Start a second isolated Server with the feature flag absent. A public
	// route must remain unavailable even if Gateway knows the protobuf path.
	disabledListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	disabledPort := disabledListener.Addr().(*net.TCPAddr).Port
	disabledListener.Close()
	disabledCtx, cancelDisabled := context.WithCancel(context.Background())
	disabledCmd := exec.CommandContext(disabledCtx, serverBinary)
	disabledCmd.Dir = isolatedHome
	for _, item := range cmd.Env {
		if !strings.HasPrefix(item, "GRPC_PORT=") && !strings.HasPrefix(item, "OSMI_TICKET_REFUNDS_ENABLED=") {
			disabledCmd.Env = append(disabledCmd.Env, item)
		}
	}
	disabledCmd.Env = append(disabledCmd.Env, "GRPC_PORT="+strconv.Itoa(disabledPort))
	var disabledLog bytes.Buffer
	disabledCmd.Stdout, disabledCmd.Stderr = &disabledLog, &disabledLog
	if err := disabledCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancelDisabled(); _ = disabledCmd.Wait() })
	ready := false
	for until := time.Now().Add(15 * time.Second); time.Now().Before(until); {
		conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", disabledPort), 200*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("feature-disabled isolated Server did not start")
	}
	disabledConfig := *cfg
	disabledConfig.GRPCServerAddr = fmt.Sprintf("127.0.0.1:%d", disabledPort)
	disabledGateway, err := NewServer(&disabledConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disabledGateway.Stop(context.Background()) })
	disabledHTTP := httptest.NewServer(disabledGateway.httpServer.Handler)
	t.Cleanup(disabledHTTP.Close)
	disabledRequest, err := http.NewRequest(http.MethodPost, disabledHTTP.URL+"/v1/refund-eligible-tickets", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	disabledRequest.Header.Set("Content-Type", "application/json")
	disabledResponse, err := httpClient.Do(disabledRequest)
	if err != nil {
		t.Fatal(err)
	}
	disabledResponse.Body.Close()
	if disabledResponse.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("refund route with feature flag absent: status=%d, want 503", disabledResponse.StatusCode)
	}
	t.Log("A5 live-stack registration, ticket QR, read-only access, A/B, forged claims and inactive user: PASS")
	if combined {
		t.Log("A56_CORE_PAYMENTS_REFUNDS_ROLES_TRANSFER_CHECKIN_SCHEMA32=PASS")
	}
}

// Fixture-only issuer: the key exists solely in this isolated child process.
// It supplies a syntactically valid credential to exercise the real Server
// verifier over HTTP/mTLS without using a purchase, Stripe or a production QR.
func a5SyntheticCredential(ticketID string, rotated bool) string {
	payload := "OSMI1.a5." + ticketID
	if rotated {
		nonce := uuid.New()
		payload = "OSMI2.a5." + ticketID + "." + base64.RawURLEncoding.EncodeToString(nonce[:])
	}
	mac := hmac.New(sha256.New, []byte("a5-isolated-only-0123456789abcdef0123456789abcdef"))
	_, _ = mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
