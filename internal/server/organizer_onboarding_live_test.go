package server

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crypto/rand"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/osmitickets-stack/osmi-gateway/internal/config"
	"github.com/osmitickets-stack/osmi-gateway/internal/testutil/grpcpki"
	"github.com/osmitickets-stack/osmi-gateway/internal/transportsecurity"
)

// Runs against the dedicated synthetic PostgreSQL 33 container and a Server
// binary built with a5_isolated_stripe. The only payment provider is loopback.
func TestOrganizerOnboardingLiveStack(t *testing.T) {
	binary := os.Getenv("OSMI_ORGANIZER_LAB_BINARY")
	if binary == "" {
		t.Skip("set OSMI_ORGANIZER_LAB_BINARY to run the isolated stack")
	}
	const db = "postgres://osmi@127.0.0.1:55446/osmidb_a56?sslmode=disable"
	const appDB = "postgres://osmi_server_app@127.0.0.1:55446/osmidb_a56?sslmode=disable"
	const secret = "a5-organizer-lab-only-0123456789abcdef0123456789abcdef"
	const password = "Synthetic-Only-Password-940!"
	const redisURL = "127.0.0.1:56384"
	ctx, stop := context.WithTimeout(context.Background(), 120*time.Second)
	defer stop()
	query := func(sql string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "psql", "-XwqAt", "-F", "|", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql)
		cmd.Env = append(os.Environ(), "PGPASSWORD=osmi_lab_only_55446")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated SQL: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := query("SELECT current_database(), current_user, marker, version, dirty FROM public.osmi_checkin_test_guard CROSS JOIN public.schema_migrations"); got != "osmidb_a56|osmi|osmi-a5-organizer-lab-v1|33|f" {
		t.Fatal("refusing DB without the exact synthetic guard")
	}
	if got := query("SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname='osmi_server_app'"); got != "t" {
		t.Fatal("test runtime must have minimum privileges")
	}
	var intents atomic.Int32
	fakeIntentID := "pi_a5_organizer_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && req.URL.Path == "/v1/payment_intents" {
			intents.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": fakeIntentID, "client_secret": "synthetic_only", "amount": 1000,
				"currency": "mxn", "status": "requires_payment_method",
			})
			return
		}
		http.Error(w, "unexpected synthetic provider route", http.StatusBadRequest)
	}))
	defer fake.Close()

	ca := grpcpki.New(t)
	serverID := ca.Issue(t, "osmi-server", x509.ExtKeyUsageServerAuth, false)
	gatewayID := ca.Issue(t, "osmi-gateway", x509.ExtKeyUsageClientAuth, false)
	addr, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := addr.Addr().(*net.TCPAddr).Port
	_ = addr.Close()
	dir := t.TempDir()
	serverCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(serverCtx, binary)
	cmd.Dir = dir
	cmd.Env = []string{
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"), "PATH=" + os.Getenv("PATH"),
		"TEMP=" + dir, "TMP=" + dir, "USERPROFILE=" + dir, "HOME=" + dir,
		"AWS_EC2_METADATA_DISABLED=true", "AWS_REGION=us-east-1",
		"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1,localhost",
		"DATABASE_URL=" + appDB, "PGPASSWORD=org_role_synthetic_local_55446",
		"GRPC_PORT=" + fmt.Sprint(port), "OSMI_GRPC_BIND_HOST=127.0.0.1", "OSMI_HEALTH_BIND_HOST=127.0.0.1",
		"GRPC_TLS_CA_FILE=" + ca.File, "GRPC_TLS_CERT_FILE=" + serverID.CertFile, "GRPC_TLS_KEY_FILE=" + serverID.KeyFile,
		"GRPC_TLS_GATEWAY_DNS_NAME=osmi-gateway", "REDIS_URL=" + redisURL,
		"JWT_SECRET_KEY=" + secret, "TICKET_QR_ACTIVE_KEY_ID=a5", "TICKET_QR_SIGNING_KEY=" + secret,
		"STRIPE_SECRET_KEY=sk_test_synthetic_only", "STRIPE_WEBHOOK_SECRET=whsec_synthetic_only",
		"OSMI_A5_FAKE_STRIPE_URL=" + fake.URL,
	}
	log, err := os.CreateTemp(dir, "server-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(15 * time.Second); ; {
		conn, err := net.DialTimeout("tcp", endpoint, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			contents, _ := os.ReadFile(log.Name())
			t.Fatalf("isolated server startup failed: %s", contents)
		}
		time.Sleep(100 * time.Millisecond)
	}
	gw, err := NewServer(&config.Config{
		GRPCServerAddr: endpoint, JWTSecret: secret, RedisURL: redisURL,
		GRPCTLS: transportsecurity.Config{CAFile: ca.File, CertFile: gatewayID.CertFile, KeyFile: gatewayID.KeyFile, ServerName: "osmi-server"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop(context.Background())
	web := httptest.NewServer(gw.httpServer.Handler)
	defer web.Close()
	request := func(method, path, token string, data any) (int, map[string]any) {
		t.Helper()
		time.Sleep(110 * time.Millisecond)
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, method, web.URL+path, strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Grpc-Metadata-Is-Superuser", "true")
		resp, err := web.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if strings.HasPrefix(path, "/v1/organizers") && resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%s %s must not be cacheable", method, path)
		}
		var out map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&out)
		return resp.StatusCode, out
	}
	expect := func(want int, method, path, token string, body any) map[string]any {
		t.Helper()
		code, data := request(method, path, token, body)
		if code != want {
			t.Fatalf("%s %s: got %d want %d: %v", method, path, code, want, data)
		}
		return data
	}

	suffix := uuid.NewString()
	seed := func(name string, admin, verified bool) (string, string) {
		email := name + "-" + suffix + "@example.invalid"
		id := query(fmt.Sprintf("INSERT INTO auth.users(email,password_hash,is_active,email_verified,is_superuser,is_staff,full_name) VALUES ('%s',crypt('%s',gen_salt('bf')),true,%t,%t,%t,'Synthetic') RETURNING id", email, password, verified, admin, admin))
		query(fmt.Sprintf("INSERT INTO crm.customers(user_id,full_name,email) VALUES (%s,'Synthetic','%s')", id, email))
		return id, email
	}
	signIn := func(email string) string {
		data := expect(200, "POST", "/v1/auth/login", "", map[string]string{"email": email, "password": password})
		token, _ := data["token"].(string)
		if token == "" {
			t.Fatal("login returned no token")
		}
		return token
	}
	ownerID, ownerEmail := seed("owner", false, true)
	_, otherEmail := seed("other", false, true)
	adminID, adminEmail := seed("administrator", true, true)
	_, unverifiedEmail := seed("unverified", false, false)
	owner, other, admin := signIn(ownerEmail), signIn(otherEmail), signIn(adminEmail)
	// Use a valid authenticated identity for an unverified email even if login
	// policy refuses to issue a token. This exercises Server's own database check.
	unverifiedID := query(fmt.Sprintf("SELECT public_uuid FROM auth.users WHERE email='%s'", unverifiedEmail))
	unverified, err := organizerLabToken(secret, unverifiedID)
	if err != nil {
		t.Fatal(err)
	}
	base := "/v1/organizers"
	expect(401, "POST", base, "", map[string]string{"name": "Synthetic"})
	expect(403, "POST", base, unverified, map[string]string{"name": "Synthetic"})
	expect(403, "GET", base, owner, nil)
	// Untrusted ownership/status fields in a request either fail parsing or are ignored.
	wanted := map[string]any{"name": "Organizer " + suffix, "userId": adminID, "approvalStatus": "approved", "isVerified": true}
	code, app := request("POST", base, owner, wanted)
	if code == 400 {
		app = expect(200, "POST", base, owner, map[string]string{"name": "Organizer " + suffix})
	} else if code != 200 {
		t.Fatalf("apply returned %d: %v", code, app)
	}
	id, _ := app["publicUuid"].(string)
	if _, err := uuid.Parse(id); err != nil || app["approvalStatus"] != "pending" || app["isActive"] == true || app["isVerified"] == true {
		t.Fatalf("application is not pending: %v", app)
	}
	if got := query(fmt.Sprintf("SELECT user_id,approval_status,verification_status,is_active,is_verified FROM ticketing.organizers WHERE public_uuid='%s'", id)); got != ownerID+"|pending|pending|f|f" {
		t.Fatalf("incorrect ownership or approval: %s", got)
	}
	expect(409, "POST", base, owner, map[string]string{"name": "Duplicate"})
	if data := expect(200, "GET", base+"/application", other, nil); data["application"] != nil {
		t.Fatal("another account can see applicant's record")
	}
	if data := expect(200, "GET", base+"/application", owner, nil); data["application"] == nil {
		t.Fatal("owner cannot see pending state")
	}
	saleDecision := map[string]any{"approvalStatus": "approved", "identityVerified": true}
	expect(403, "PATCH", base+"/"+id, owner, saleDecision)
	expect(403, "PATCH", base+"/"+id, other, saleDecision)
	expect(400, "PATCH", base+"/"+id, admin, map[string]string{"approvalStatus": "approved"})
	expect(200, "GET", base, admin, nil)

	eventBody := map[string]any{"name": "Synthetic " + suffix, "organizerId": id,
		"startDate": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		"endDate":   time.Now().UTC().Add(26 * time.Hour).Format(time.RFC3339), "timezone": "UTC", "visibility": "private"}
	expect(403, "POST", "/v1/events", owner, eventBody)
	expect(403, "POST", "/v1/events", admin, eventBody)
	app = expect(200, "PATCH", base+"/"+id, admin, saleDecision)
	if app["approvalStatus"] != "approved" || app["isActive"] != true || app["isVerified"] != true || app["verificationStatus"] != "verified" {
		t.Fatalf("approval flags incorrect: %v", app)
	}
	expect(400, "PATCH", base+"/"+id, admin, map[string]string{"approvalStatus": "approved"})
	replayCode, _ := request("PATCH", base+"/"+id, admin, saleDecision)
	if replayCode == 200 {
		t.Fatal("approval replay was accepted")
	}
	if got := query(fmt.Sprintf("SELECT count(*), min(user_id) FROM audit.data_changes WHERE table_name='ticketing.organizers' AND record_id=(SELECT id FROM ticketing.organizers WHERE public_uuid='%s')", id)); got != "1|"+adminID {
		t.Fatalf("incorrect audit: %s", got)
	}
	otherApp := expect(200, "POST", base, other, map[string]string{"name": "Rejected " + suffix})
	otherID, _ := otherApp["publicUuid"].(string)
	rejected := expect(200, "PATCH", base+"/"+otherID, admin, map[string]string{"approvalStatus": "rejected"})
	if rejected["approvalStatus"] != "rejected" || rejected["isActive"] == true || rejected["isVerified"] == true {
		t.Fatalf("rejection changed sales eligibility: %v", rejected)
	}
	rejectedBody := make(map[string]any)
	for key, value := range eventBody {
		rejectedBody[key] = value
	}
	rejectedBody["organizerId"] = otherID
	expect(403, "POST", "/v1/events", other, rejectedBody)
	expect(403, "POST", "/v1/events", other, eventBody)
	event := expect(200, "POST", "/v1/events", owner, eventBody)
	eid, _ := event["publicId"].(string)
	if _, err := uuid.Parse(eid); err != nil || event["status"] != "draft" {
		t.Fatalf("draft creation: %v", event)
	}
	expect(403, "PATCH", "/v1/events/"+eid, other, map[string]string{"status": "published", "visibility": "public"})
	expect(200, "PATCH", "/v1/events/"+eid, owner, map[string]string{"status": "published", "visibility": "public"})
	tid := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,total_quantity,max_per_order,sale_starts_at) SELECT id,'Synthetic ticket',10,9,1,NOW()-INTERVAL '1 minute' FROM ticketing.events WHERE public_uuid='%s' RETURNING public_uuid", eid))

	makeOrder := func() map[string]any {
		proofBytes, recoveryBytes := make([]byte, 32), make([]byte, 32)
		if _, err := rand.Read(proofBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(recoveryBytes); err != nil {
			t.Fatal(err)
		}
		proof := base64.RawURLEncoding.EncodeToString(proofBytes)
		recovery := base64.RawURLEncoding.EncodeToString(recoveryBytes)
		return map[string]any{"customerName": "Synthetic buyer", "customerEmail": "guest@example.invalid",
			"items": []map[string]any{{"ticketTypeId": tid, "quantity": 1}}, "checkoutAttemptId": uuid.NewString(),
			"checkoutProof": proof, "checkoutRecoveryKey": recovery}
	}
	where := fmt.Sprintf(" WHERE public_uuid='%s'", id)
	original := query("SELECT count(*) FROM billing.orders")
	for _, field := range []string{"is_active=false", "approval_status='pending'", "is_verified=false", "verification_status='pending'", "user_id=NULL"} {
		query("UPDATE ticketing.organizers SET " + field + where)
		code, _ := request("POST", "/v1/orders", "", makeOrder())
		if code < 400 || code >= 500 || query("SELECT count(*) FROM billing.orders") != original || intents.Load() != 0 {
			t.Fatalf("new checkout was not safely rejected for %s, status=%d", field, code)
		}
		query("UPDATE ticketing.organizers SET is_active=true, approval_status='approved', is_verified=true, verification_status='verified', user_id=" + ownerID + where)
	}
	body := makeOrder()
	order := expect(200, "POST", "/v1/orders", "", body)
	oid, _ := order["publicId"].(string)
	if _, err := uuid.Parse(oid); err != nil {
		t.Fatal("positive order missing ID")
	}
	pay := map[string]any{"orderId": oid, "checkoutProof": body["checkoutProof"], "currency": "MXN"}
	query("UPDATE ticketing.organizers SET verification_status='pending'" + where)
	closedCode, _ := request("POST", "/v1/payments/intent", "", pay)
	if closedCode < 400 || closedCode >= 500 || intents.Load() != 0 {
		t.Fatalf("ineligible payment was not blocked, status=%d", closedCode)
	}
	replay, _ := request("POST", "/v1/orders", "", body)
	if replay < 400 || replay >= 500 {
		t.Fatalf("ineligible order replay status=%d", replay)
	}
	expect(403, "PATCH", "/v1/events/"+eid, owner, map[string]string{"name": "Blocked synthetic edit"})
	query("UPDATE ticketing.organizers SET verification_status='verified'" + where)
	expect(200, "POST", "/v1/payments/intent", "", pay)
	if intents.Load() != 1 {
		t.Fatal("expected exactly one loopback payment intent")
	}
	expect(200, "GET", base+"/me", owner, nil)
	t.Log("ORG_LIVE_STACK=PASS|MTLS|ACTOR_DB|REVISION_AUDITADA|EVENTOS_PROPIOS|GUARDAS_COMPRA|STRIPE_SIMULADO|ROL_MINIMO")
}

func organizerLabToken(secret, userID string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": userID, "role": "customer", "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(secret))
}
