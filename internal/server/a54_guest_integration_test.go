package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func runA54Live(t *testing.T, query func(string) string, address, workerBinary, db string) {
	t.Helper()
	client := &http.Client{Timeout: 8 * time.Second}
	post := func(path string, values map[string]string) (int, map[string]any) {
		if values == nil {
			values = map[string]string{}
		}
		body, _ := json.Marshal(values)
		resp, err := client.Post(address+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Error("synthetic Gateway request failed")
			return 0, nil
		}
		defer resp.Body.Close()
		if strings.HasPrefix(path, "/v1/guest-recovery/") && resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Error("guest purchase response can be cached")
		}
		var result map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result)
		return resp.StatusCode, result
	}
	recover := func(action string, data map[string]string) (int, map[string]any) {
		return post("/v1/guest-recovery/"+action, data)
	}
	if os.Getenv("OSMI_A54_SERVER_DISABLED") == "1" {
		if status, _ := recover("start", map[string]string{"email": "a54-disabled@example.invalid"}); status != 503 {
			t.Fatalf("guest recovery exposed when disabled: %d", status)
		}
		return
	}
	suffix := uuid.NewString()
	email := func(name string) string { return "a54-" + name + "-" + suffix + "@example.invalid" }
	a, b, browserEmail := email("a"), email("b"), email("browser")
	unknown, suppressed, uncertain := email("unknown"), email("suppressed"), email("uncertain")
	organizer := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email) VALUES('A54 Fixture','a54-%s','fixture@example.invalid') RETURNING id", suffix))
	event := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,venue_name,timezone) VALUES(%s,'a54-%s','Evento invitado A54',NOW(),NOW()+interval '1 hour','published','Sala A54','America/Mexico_City') RETURNING id", organizer, suffix))
	ticketType := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity) VALUES (%s,'General A54',10,'MXN',100) RETURNING id", event))
	mailPattern := "a54-%-" + suffix + "@example.invalid"
	t.Cleanup(func() {
		keys := []string{}
		for _, recipient := range []string{a, b, browserEmail, unknown, suppressed, uncertain} {
			digest := sha256.Sum256([]byte(recipient))
			keys = append(keys, "'"+hex.EncodeToString(digest[:])+"'")
		}
		query(fmt.Sprintf(`BEGIN;
		  DELETE FROM billing.guest_purchase_sessions WHERE mailbox_key IN (SELECT mailbox_key FROM billing.guest_purchase_challenges WHERE mailbox_key IN
		  (%s));
		  DELETE FROM billing.guest_purchase_challenges WHERE mailbox_key IN (%s);
		  DELETE FROM billing.guest_purchase_send_attempts WHERE recipient_sha256 IN (%s);
		  DELETE FROM notifications.email_suppressions WHERE recipient_sha256 IN (%s);
		  DELETE FROM auth.customer_registration_send_attempts WHERE recipient_sha256 IN (%s);
		  DELETE FROM auth.customer_registration_challenges WHERE email::text LIKE '%s';
		  DELETE FROM ticketing.tickets WHERE ticket_type_id=%s;
		  DELETE FROM billing.orders WHERE customer_email::text LIKE '%s';
		  DELETE FROM crm.customers WHERE email::text LIKE '%s';
		  DELETE FROM auth.users WHERE email::text LIKE '%s';
		  DELETE FROM ticketing.ticket_types WHERE id=%s;
		  DELETE FROM ticketing.events WHERE id=%s;
		  DELETE FROM ticketing.organizers WHERE id=%s;
		  COMMIT;`,
			recoveryTestKeys(a, b, browserEmail, unknown, suppressed, uncertain),
			recoveryTestKeys(a, b, browserEmail, unknown, suppressed, uncertain),
			strings.Join(keys, ","), strings.Join(keys, ","), strings.Join(keys, ","), mailPattern, ticketType,
			mailPattern, mailPattern, mailPattern, ticketType, event, organizer))
	})
	legacy := query(fmt.Sprintf("INSERT INTO crm.customers(full_name,email) VALUES ('Invitado anterior','%s') RETURNING id", a))
	build := func(recipient, customer, payment string) string {
		order := query(fmt.Sprintf("INSERT INTO billing.orders(customer_id,customer_email,subtotal,total_amount,currency,status,payment_status) VALUES (%s,'%s',10,10,'MXN','completed','%s') RETURNING id", customer, recipient, payment))
		id := uuid.NewString()
		query(fmt.Sprintf("INSERT INTO ticketing.tickets(public_uuid,event_id,ticket_type_id,order_id,customer_id,code,secret_hash,qr_code_data,final_price,currency,status) VALUES ('%s',%s,%s,%s,%s,'A54-%s','synthetic','%s',10,'MXN','sold') RETURNING id", id, event, ticketType, order, customer, id, a5SyntheticCredential(id, false)))
		return id
	}
	first := build(a, "NULL", "paid")
	second := build(a, legacy, "paid")
	unpaid := build(a, "NULL", "pending")
	other := build(b, "NULL", "paid")
	browserTicket := build(browserEmail, "NULL", "paid")
	build(suppressed, "NULL", "paid")
	build(uncertain, "NULL", "paid")
	hideDigest := sha256.Sum256([]byte(suppressed))
	query(fmt.Sprintf("INSERT INTO notifications.email_suppressions(recipient_sha256,reason) VALUES ('%x','bounce') RETURNING reason", hideDigest))

	start := func(recipient string) {
		t.Helper()
		time.Sleep(time.Second)
		status, body := recover("start", map[string]string{"email": recipient})
		if status != 200 || len(body) != 0 {
			t.Fatalf("non-neutral recovery start: %d", status)
		}
	}
	for _, recipient := range []string{a, b, unknown, suppressed, uncertain, a} {
		start(recipient)
	}
	afterChallenge := build(a, "NULL", "paid")
	if code, _ := recover("tickets", nil); code != 401 {
		t.Fatal("unverified list exposed guest data")
	}
	businessSnapshot := func() string {
		return query(fmt.Sprintf(`SELECT
		  (SELECT json_agg(o ORDER BY o.id)::text FROM billing.orders o WHERE customer_email::text LIKE '%s'),
		  (SELECT json_agg(t ORDER BY t.id)::text FROM ticketing.tickets t WHERE ticket_type_id=%s),
		  (SELECT count(*) FROM billing.payments),
		  (SELECT row_to_json(tt)::text FROM ticketing.ticket_types tt WHERE id=%s)`, mailPattern, ticketType, ticketType))
	}
	before := businessSnapshot()

	var mu sync.Mutex
	deliveries := map[string][]string{}
	transport := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/browser-code" {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			if len(deliveries[browserEmail]) != 1 {
				w.WriteHeader(404)
				return
			}
			_, _ = io.WriteString(w, deliveries[browserEmail][0])
			return
		}
		var input struct {
			Destination struct{ ToAddresses []string }
			Content     struct {
				Simple struct {
					Body struct{ Text struct{ Data string } }
				}
			}
		}
		if r.Method != "POST" || r.URL.Path != "/v2/email/outbound-emails" ||
			json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&input) != nil || len(input.Destination.ToAddresses) != 1 {
			http.Error(w, "synthetic request rejected", 400)
			return
		}
		lines := strings.Split(input.Content.Simple.Body.Text.Data, "\n")
		if len(lines) < 2 || len(lines[1]) != 43 {
			http.Error(w, "synthetic code unavailable", 400)
			return
		}
		recipient := input.Destination.ToAddresses[0]
		mu.Lock()
		deliveries[recipient] = append(deliveries[recipient], lines[1])
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if recipient == uncertain {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"message":"synthetic ambiguous outcome"}`)
			return
		}
		_, _ = io.WriteString(w, `{"MessageId":"`+uuid.NewString()+`"}`)
	}))
	defer transport.Close()
	workerDir := t.TempDir()
	worker := func(ctx context.Context, flag string) error {
		cmd := exec.CommandContext(ctx, workerBinary, "-test.run", "^TestA5GuestPurchaseWorkerProcess$", "-test.count=1")
		cmd.Dir = workerDir
		cmd.Env = []string{
			"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"),
			"OSMI_TEST_DATABASE_URL=" + db, "OSMI_A5_WORKER_SES_ENDPOINT=" + transport.URL,
			"SMTP_FROM=boletos@myosmi.com", "SMTP_REPLY_TO=fixture@example.invalid",
			"SES_CONFIGURATION_SET=osmi-transactional-prod", "AWS_EC2_METADATA_DISABLED=true",
			"OSMI_GUEST_PURCHASE_RECOVERY_ENABLED=" + flag,
		}
		return cmd.Run()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := worker(ctx, "false"); err != nil || len(deliveries) != 0 {
		t.Fatal("disabled Worker selected a job")
	}
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- worker(ctx, "true") }()
	}
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			t.Fatalf("synthetic guest Worker failed: %v", err)
		}
	}
	if err := worker(ctx, "true"); err != nil {
		t.Fatal("synthetic Worker restart failed")
	}
	mu.Lock()
	if len(deliveries[a]) != 1 || len(deliveries[b]) != 1 || len(deliveries[browserEmail]) != 0 ||
		len(deliveries[uncertain]) != 1 || len(deliveries[unknown]) != 0 || len(deliveries[suppressed]) != 0 {
		mu.Unlock()
		t.Fatal("concurrent Worker sent duplicates or targeted unavailable mail")
	}
	codeA, codeB, ambiguousCode := deliveries[a][0], deliveries[b][0], deliveries[uncertain][0]
	mu.Unlock()
	if got := query(fmt.Sprintf("SELECT delivery_status FROM billing.guest_purchase_challenges WHERE mailbox_key=billing.guest_recovery_mailbox_key('%s')", uncertain)); got != "acceptance_unknown" {
		t.Fatal("unknown SES outcome did not remain on hold")
	}
	type result struct {
		code     int
		response map[string]any
	}
	verify := func(recipient, code string) result {
		status, body := recover("verify", map[string]string{"email": recipient, "code": code})
		return result{status, body}
	}
	if got := verify(a, codeB); got.code != 400 {
		t.Fatal("code was accepted for a different mailbox")
	}
	started := time.Now()
	missingProof := verify(unknown, codeB)
	if missingProof.code != 400 || missingProof.response["message"] != "code unavailable" || time.Since(started) < 80*time.Millisecond {
		t.Fatal("unknown mailbox verification differed from the neutral, bounded response")
	}
	time.Sleep(time.Second)
	attempts := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() { attempts <- verify(a, codeA) }()
	}
	token := ""
	for i := 0; i < 2; i++ {
		got := <-attempts
		if got.code == 200 && token == "" {
			token, _ = got.response["accessToken"].(string)
		} else if got.code != 400 {
			t.Fatalf("concurrent consumption returned %d", got.code)
		}
	}
	if len(token) != 43 {
		t.Fatal("no single-use recovery session issued")
	}
	if got := verify(a, codeA); got.code != 400 {
		t.Fatal("used code was accepted")
	}
	code, list := recover("tickets", map[string]string{"accessToken": token})
	rows, _ := list["tickets"].([]any)
	if code != 200 || len(rows) != 2 {
		t.Fatalf("scoped history count mismatch: %d/%d", code, len(rows))
	}
	seen := map[string]bool{}
	for _, row := range rows {
		item := row.(map[string]any)["ticket"].(map[string]any)
		id, _ := item["ticketId"].(string)
		seen[id] = true
		if item["qrPngBase64"] != nil && item["qrPngBase64"] != "" {
			t.Fatal("list exposed QR")
		}
	}
	if !seen[first] || !seen[second] {
		t.Fatal("guest history lost an eligible purchase")
	}
	for _, id := range []string{other, unpaid, afterChallenge} {
		if status, _ := recover("ticket", map[string]string{"accessToken": token, "ticketId": id}); status != 404 {
			t.Fatalf("out-of-scope detail returned %d", status)
		}
	}
	for i := 0; i < 2; i++ {
		status, detail := recover("ticket", map[string]string{"accessToken": token, "ticketId": first})
		if status != 200 || detail["ticketId"] != first || detail["qrPngBase64"] == "" || detail["qrPngBase64"] == nil ||
			(detail["qrCredential"] != nil && detail["qrCredential"] != "") || detail["eventName"] != "Evento invitado A54" {
			t.Fatalf("guest private detail contract mismatch: %d", status)
		}
	}
	if code, _ := recover("end", map[string]string{"accessToken": token}); code != 200 {
		t.Fatal("recovery session did not close")
	}
	if code, _ := recover("tickets", map[string]string{"accessToken": token}); code != 401 {
		t.Fatal("closed session still worked")
	}

	for i := 0; i < 5; i++ {
		time.Sleep(time.Second)
		if got := verify(b, strings.Repeat("x", 43)); got.code != 400 {
			t.Fatal("incorrect code handled inconsistently")
		}
	}
	time.Sleep(time.Second)
	if got := verify(b, codeB); got.code != 400 {
		t.Fatal("fifth wrong guess did not lock the challenge")
	}
	query(fmt.Sprintf("UPDATE billing.guest_purchase_challenges SET expires_at=now()-interval '1 second' WHERE mailbox_key=billing.guest_recovery_mailbox_key('%s')", uncertain))
	time.Sleep(time.Second)
	if got := verify(uncertain, ambiguousCode); got.code != 400 {
		t.Fatal("expired challenge issued a session")
	}
	query(fmt.Sprintf("UPDATE billing.guest_purchase_challenges SET window_count=3,created_at=now()-interval '20 minutes',expires_at=now()-interval '1 second' WHERE mailbox_key=billing.guest_recovery_mailbox_key('%s')", unknown))
	start(unknown)
	if state := query(fmt.Sprintf("SELECT window_count,delivery_status FROM billing.guest_purchase_challenges WHERE mailbox_key=billing.guest_recovery_mailbox_key('%s')", unknown)); state != "3|unavailable" {
		t.Fatal("hourly limit did not preserve the neutral response and block another request")
	}
	expiredToken := strings.Repeat("Y", 43)
	expiredHash := sha256.Sum256([]byte(expiredToken))
	query(fmt.Sprintf("INSERT INTO billing.guest_purchase_sessions(token_hash,mailbox_key,expires_at) VALUES (decode('%x','hex'),billing.guest_recovery_mailbox_key('%s'),now()-interval '1 second')", expiredHash, a))
	if code, _ := recover("tickets", map[string]string{"accessToken": expiredToken}); code != 401 {
		t.Fatal("expired session still worked")
	}
	if status, _ := post("/v1/users", map[string]string{"email": a, "name": "Synthetic A54 account", "password": "a54-isolated-test-password"}); status != 200 {
		t.Fatalf("registration with historic guest mailbox failed: %d", status)
	}
	registrationCode := strings.Repeat("g", 43)
	registrationHash := sha256.Sum256([]byte(registrationCode))
	query(fmt.Sprintf("UPDATE auth.customer_registration_challenges SET challenge_hash=decode('%x','hex'),delivery_status='accepted' WHERE email='%s'", registrationHash, a))
	if status, body := post("/v1/users/confirm", map[string]string{"email": a, "code": registrationCode}); status != 200 || body["role"] != "customer" {
		t.Fatalf("verified registration failed: %d", status)
	}
	if state := query(fmt.Sprintf("SELECT user_id IS NULL FROM crm.customers WHERE id=%s", legacy)); state != "t" {
		t.Fatal("account registration linked a historic guest profile")
	}
	browserContext, stopWorker := context.WithCancel(context.Background())
	defer stopWorker()
	browserWorker := make(chan error, 1)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if err := worker(browserContext, "true"); err != nil {
				browserWorker <- err
				return
			}
			mu.Lock()
			delivered := len(deliveries[browserEmail]) == 1
			mu.Unlock()
			if delivered {
				browserWorker <- nil
				return
			}
			select {
			case <-browserContext.Done():
				browserWorker <- browserContext.Err()
				return
			case <-tick.C:
			}
		}
	}()
	runA54Browser(t, address, browserEmail, transport.URL)
	if err := <-browserWorker; err != nil {
		t.Fatal("browser-originated recovery job did not pass through the Worker")
	}
	if record := query(fmt.Sprintf("SELECT count(*) FROM ticketing.tickets WHERE public_uuid='%s' AND status='sold' AND checked_in_at IS NULL", browserTicket)); record != "1" {
		t.Fatal("browser consumed the recovered ticket")
	}
	if before != businessSnapshot() {
		t.Fatal("recovery changed a purchase, payment, admission or inventory")
	}
	t.Log("A54_HTTP_MTLS_DB_WORKER=PASS")
}

func recoveryTestKeys(addresses ...string) string {
	terms := make([]string, len(addresses))
	for i, recipient := range addresses {
		terms[i] = "billing.guest_recovery_mailbox_key('" + recipient + "')"
	}
	return strings.Join(terms, ",")
}

func runA54Browser(t *testing.T, api, recipient, mailboxURL string) {
	t.Helper()
	front := os.Getenv("OSMI_A54_FRONT_ROOT")
	if front == "" {
		t.Fatal("A5.4 requires its full-stack browser fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("Node is required for the A5.4 browser fixture")
	}
	cmd := exec.CommandContext(ctx, node, "--test", filepath.Join(front, "tests", "guest-purchase-recovery-browser.test.mjs"))
	cmd.Dir = front
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"),
		"TEMP=" + os.Getenv("TEMP"), "TMP=" + os.Getenv("TMP"), "APPDATA=" + os.Getenv("APPDATA"),
		"LOCALAPPDATA=" + os.Getenv("LOCALAPPDATA"),
		"OSMI_A54_LIVE_API=" + api, "OSMI_A54_BROWSER_ADDRESS=" + recipient,
		"OSMI_A54_BROWSER_OUTBOX=" + mailboxURL,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("A5.4 browser integration failed: %v\n%s", err, out)
	}
	t.Log("A54_BROWSER_REAL_GATEWAY=PASS")
}
