package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func runA55Live(t *testing.T, query func(string) string, gateway, workerBinary, db, jwtSecret, orderPublic string, mismatch *atomic.Bool) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	post := func(path, token string, input any) (int, map[string]any) {
		payload, err := json.Marshal(input)
		if err != nil {
			t.Error("marshal synthetic input")
			return 0, nil
		}
		request, err := http.NewRequest(http.MethodPost, gateway+"/v1/"+path, bytes.NewReader(payload))
		if err != nil {
			t.Error("build synthetic request")
			return 0, nil
		}
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(request)
		if err != nil {
			t.Errorf("local HTTP request failed: %v", err)
			return 0, nil
		}
		defer resp.Body.Close()
		if resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Error("support response can be cached")
		}
		var out map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
		return resp.StatusCode, out
	}
	start := func(reason string, body map[string]any) (int, map[string]any) {
		body["reason"] = reason
		return post("buyer-support/start", "", body)
	}
	if os.Getenv("OSMI_A55_SERVER_DISABLED") == "1" {
		if code, _ := start("wrong_email", map[string]any{}); code != 503 {
			t.Fatalf("support exposed with flag off: %d", code)
		}
		return
	}
	if code, _ := start("wrong_email", map[string]any{"orderHint": "not-an-order"}); code != 400 {
		t.Fatalf("unstructured request status %d", code)
	}
	if query("SELECT count(*) FROM billing.buyer_support_cases") != "0" {
		t.Fatal("fixture database is not empty")
	}
	suffix := uuid.NewString()
	email := func(person string) string { return "a55-" + person + "-" + suffix + "@example.invalid" }
	original, newMailbox, suppressed := email("purchase"), email("verified"), email("suppressed")
	provider := query("SELECT id FROM billing.payment_providers WHERE code='stripe'")
	addedProvider := provider == ""
	if addedProvider {
		provider = query("INSERT INTO billing.payment_providers(code,name) VALUES('stripe','Fixture Stripe') RETURNING id")
	}
	organizer := query(fmt.Sprintf("INSERT INTO ticketing.organizers(name,slug,contact_email) VALUES('A55 Fixture','a55-%s','fixture@example.invalid') RETURNING id", suffix))
	event := query(fmt.Sprintf("INSERT INTO ticketing.events(organizer_id,slug,name,starts_at,ends_at,status,venue_name,timezone) VALUES(%s,'a55-%s','Evento A55',now()+interval '30 minutes',now()+interval '5 hours','published','Sala A55','America/Mexico_City') RETURNING id", organizer, suffix))
	ticketType := query(fmt.Sprintf("INSERT INTO ticketing.ticket_types(event_id,name,base_price,currency,total_quantity) VALUES(%s,'General A55',10,'MXN',20) RETURNING id", event))
	var caseIDs []string
	t.Cleanup(func() {
		cases := "NULL::uuid"
		if len(caseIDs) > 0 {
			cases = "'" + strings.Join(caseIDs, "','") + "'"
		}
		cleanup := fmt.Sprintf(`BEGIN;
		DELETE FROM billing.guest_purchase_sessions s USING billing.buyer_support_sessions z WHERE z.token_hash=s.token_hash AND z.case_id IN (%[1]s);
		DELETE FROM billing.guest_purchase_challenges WHERE purpose='buyer_support' AND mailbox_key IN
		  (SELECT public.digest('osmi:buyer-support:contact:'||id::text,'sha256') FROM billing.buyer_support_cases WHERE id IN (%[1]s));
		DELETE FROM billing.buyer_support_meetings WHERE case_id IN (%[1]s);
		DELETE FROM billing.buyer_support_audit WHERE case_id IN (%[1]s);
		DELETE FROM billing.buyer_support_tickets WHERE case_id IN (%[1]s);
		DELETE FROM billing.buyer_support_cases WHERE id IN (%[1]s);
		DELETE FROM billing.guest_purchase_send_attempts WHERE recipient_sha256 IN ('%[2]x','%[3]x');
		DELETE FROM notifications.email_suppressions WHERE recipient_sha256='%[3]x';
		DELETE FROM auth.buyer_support_staff WHERE user_id IN (SELECT id FROM auth.users WHERE email::text LIKE 'a55-%%-%[4]s@example.invalid');
		DELETE FROM ticketing.tickets WHERE ticket_type_id=%[5]s;
		DELETE FROM billing.payments WHERE provider_transaction_id='pi_a55_isolated';
		DELETE FROM billing.orders WHERE customer_email::text='%[6]s';
		DELETE FROM crm.customers WHERE email::text='%[6]s';
		DELETE FROM auth.users WHERE email::text LIKE 'a55-%%-%[4]s@example.invalid';
		DELETE FROM ticketing.ticket_types WHERE id=%[5]s;
		DELETE FROM ticketing.events WHERE id=%[7]s;
		DELETE FROM ticketing.organizers WHERE id=%[8]s;
		COMMIT;`,
			cases, sha256.Sum256([]byte(newMailbox)), sha256.Sum256([]byte(suppressed)),
			suffix, ticketType, original, event, organizer)
		query(cleanup)
		if addedProvider {
			query("DELETE FROM billing.payment_providers WHERE id=" + provider + " AND code='stripe' AND name='Fixture Stripe'")
		}
	})
	legacy := query(fmt.Sprintf("INSERT INTO crm.customers(full_name,email) VALUES('Invitado legacy','%s') RETURNING id", original))
	order := query(fmt.Sprintf(`INSERT INTO billing.orders(public_uuid,customer_id,customer_email,subtotal,total_amount,currency,status,payment_status)
	 VALUES('%s',%s,'%s',20,20,'MXN','completed','paid') RETURNING id`, orderPublic, legacy, original))
	query(fmt.Sprintf(`INSERT INTO billing.payments(order_id,provider_id,provider_transaction_id,amount,currency,status,processed_at)
	 VALUES(%s,%s,'pi_a55_isolated',20,'MXN','completed',now()) RETURNING id`, order, provider))
	holdJob := query("INSERT INTO notifications.ticket_email_jobs(order_id,status,attempts) VALUES(" + order + ",'acceptance_unknown',5) RETURNING id")
	insertTicket := func(status string) string {
		id := uuid.NewString()
		query(fmt.Sprintf(`INSERT INTO ticketing.tickets(public_uuid,event_id,ticket_type_id,order_id,customer_id,code,secret_hash,
		 qr_code_data,final_price,currency,status) VALUES('%s',%s,%s,%s,%s,'A55-%s','synthetic','%s',10,'MXN','%s')`,
			id, event, ticketType, order, legacy, id, a5SyntheticCredential(id, false), status))
		return id
	}
	selected, other, invalidated := insertTicket("sold"), insertTicket("sold"), insertTicket("cancelled")
	type agent struct{ id, token string }
	addAgent := func(name string, admin, permitted bool) agent {
		id := uuid.NewString()
		numeric := query(fmt.Sprintf(`INSERT INTO auth.users(public_uuid,email,password_hash,email_verified,is_active,is_staff,is_superuser)
		 VALUES('%s','%s','unused',true,true,true,%t) RETURNING id`, id, email(name), admin))
		if permitted {
			query(fmt.Sprintf("INSERT INTO auth.buyer_support_staff(user_id,can_approve) VALUES(%s,%t)", numeric, admin))
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": id, "token_type": "access", "exp": time.Now().Add(10 * time.Minute).Unix(),
		}).SignedString([]byte(jwtSecret))
		if err != nil {
			t.Fatal("create isolated actor token")
		}
		return agent{id, token}
	}
	a, b, c, staff, outsider := addAgent("review-a", true, true), addAgent("review-b", true, true), addAgent("review-c", true, true), addAgent("agent", false, true), addAgent("other", true, false)
	business := func() string {
		return query(fmt.Sprintf(`SELECT (SELECT row_to_json(o) FROM billing.orders o WHERE id=%s),
		 (SELECT json_agg(p ORDER BY p.id) FROM billing.payments p WHERE p.order_id=%s),
		 (SELECT json_agg(t ORDER BY t.id) FROM ticketing.tickets t WHERE t.order_id=%s),
		 (SELECT row_to_json(j) FROM notifications.ticket_email_jobs j WHERE j.id=%s),
		 (SELECT row_to_json(i) FROM ticketing.ticket_types i WHERE i.id=%s)`, order, order, order, holdJob, ticketType))
	}
	before := business()
	purchaseDay := query("SELECT (created_at AT TIME ZONE 'America/Mexico_City')::date FROM billing.orders WHERE id=" + order)
	code, caseBody := start("wrong_email", map[string]any{"purchaseDay": purchaseDay, "amountHintMinor": "2000", "eventSoon": true})
	if code != 200 || caseBody["state"] != "received" {
		t.Fatalf("valid intake status %d", code)
	}
	receipt, folio := caseBody["receipt"].(string), caseBody["folio"].(string)
	caseIDs = append(caseIDs, uuid.MustParse(folio).String())
	if code, otherCase := start("mailbox_lost", map[string]any{"orderHint": orderPublic}); code != 200 || otherCase["state"] != "received" || len(otherCase) != len(caseBody) {
		t.Fatal("intake leaked purchase match")
	} else {
		caseIDs = append(caseIDs, uuid.MustParse(otherCase["folio"].(string)).String())
	}
	do := func(actor agent, caseID, action string, fields map[string]any) int {
		if fields == nil {
			fields = map[string]any{}
		}
		fields["folio"], fields["action"] = caseID, action
		code, _ := post("buyer-support/staff/decision", actor.token, fields)
		return code
	}
	check := func(got, want int, operation string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s returned %d, expected %d", operation, got, want)
		}
	}
	code, _ = post("buyer-support/status", "", map[string]string{"receipt": folio})
	check(code, 403, "folio only")
	code, _ = post("buyer-support/contact", "", map[string]string{"receipt": receipt, "email": newMailbox})
	check(code, 403, "contact before approval")
	code, _ = post("buyer-support/staff/queue", outsider.token, map[string]int{"page": 1})
	check(code, 403, "superuser without explicit support grant")
	check(do(staff, folio, "claim", nil), 200, "staff reception")
	impostor := caseIDs[1]
	check(do(a, impostor, "claim", nil), 200, "unverified claimant receives a case")
	check(do(a, impostor, "reject", map[string]any{"outcome": "insufficient"}), 200, "unverified claimant is rejected")
	check(do(a, folio, "claim", nil), 403, "second assignment while active")
	check(do(staff, folio, "escalate", nil), 200, "urgent escalation")
	check(do(staff, folio, "wait", nil), 200, "request manual verification")
	check(do(staff, folio, "handoff", map[string]any{"assigneeId": outsider.id}), 403, "handoff to unauthorized")
	check(do(staff, folio, "handoff", map[string]any{"assigneeId": a.id}), 200, "documented handoff")
	code, queue := post("buyer-support/staff/queue", a.token, map[string]int{"page": 1})
	check(code, 200, "assigned reviewer queue")
	first := queue["cases"].([]any)[0].(map[string]any)
	if first["folio"] != folio || first["escalated"] != true || first["candidateOrderIds"].([]any)[0] != orderPublic {
		t.Fatal("urgent case or approved lookup is missing")
	}

	schedule := func(actor agent, id, host string) int {
		return do(actor, id, "schedule", map[string]any{
			"meetingStartsAt": time.Now().UTC().Add(-5 * time.Second).Format(time.RFC3339), "meetingUrl": "https://" + host + "/isolated-room"})
	}
	check(schedule(a, folio, "meeting.example.invalid.attacker.invalid"), 400, "untrusted meeting origin")
	check(schedule(a, folio, "meeting.example.invalid"), 200, "institutional first review")
	code, view := post("buyer-support/status", "", map[string]string{"receipt": receipt})
	check(code, 200, "private appointment")
	if view["meetingUrl"] != "https://meeting.example.invalid/isolated-room" || view["orderId"] != nil || view["ticketIds"] != nil {
		t.Fatal("case exposed too much or private appointment missing")
	}
	meeting := func(id, stage string) string {
		return query(fmt.Sprintf("SELECT id FROM billing.buyer_support_meetings WHERE case_id='%s' AND stage=%s", uuid.MustParse(id), stage))
	}
	evidence := []string{"institutional_record", "masked_payment_record"}
	recommend := func(tickets []string) map[string]any {
		return map[string]any{"orderId": orderPublic, "ticketIds": tickets,
			"evidenceRef": meeting(folio, "1"), "relation": "payer", "evidenceCategories": evidence}
	}
	badEvidence := recommend([]string{selected})
	badEvidence["evidenceCategories"] = []string{"masked_payment_record"}
	check(do(a, folio, "recommend", badEvidence), 400, "receipt alone")
	check(do(a, folio, "recommend", recommend([]string{invalidated})), 400, "invalidated QR selection")
	mismatch.Store(true)
	check(do(a, folio, "recommend", recommend([]string{selected})), 400, "Stripe amount mismatch")
	mismatch.Store(false)
	check(do(a, folio, "recommend", recommend([]string{selected})), 200, "verified first review")
	check(schedule(a, folio, "meeting.example.invalid"), 403, "same reviewer cannot schedule second")
	check(schedule(b, folio, "meeting.example.invalid"), 200, "independent reviewer assigned")
	check(schedule(c, folio, "meeting.example.invalid"), 403, "contradictory reviewer assignment")
	query("UPDATE auth.buyer_support_staff SET active=false WHERE user_id=(SELECT id FROM auth.users WHERE public_uuid='" + b.id + "')")
	secondMeeting := meeting(folio, "2")
	approve := func(actor agent) int {
		return do(actor, folio, "approve", map[string]any{"evidenceRef": secondMeeting, "evidenceCategories": evidence})
	}
	check(approve(b), 403, "revoked permission")
	query("UPDATE auth.buyer_support_staff SET active=true WHERE user_id=(SELECT id FROM auth.users WHERE public_uuid='" + b.id + "')")
	var results [2]int
	var group sync.WaitGroup
	for index := range results {
		group.Add(1)
		go func(i int) { defer group.Done(); results[i] = approve(b) }(index)
	}
	group.Wait()
	if (results[0] != 200 || results[1] != 403) && (results[1] != 200 || results[0] != 403) {
		t.Fatalf("concurrent approvals %v", results)
	}

	var mu sync.Mutex
	var codeSent string
	sends := 0
	var unknownDelivery atomic.Bool
	transport := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Destination struct{ ToAddresses []string }
			Content     struct {
				Simple struct {
					Body struct{ Text struct{ Data string } }
				}
			}
		}
		if r.Method != "POST" || r.URL.Path != "/v2/email/outbound-emails" ||
			json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&input) != nil ||
			len(input.Destination.ToAddresses) != 1 || input.Destination.ToAddresses[0] != newMailbox {
			t.Error("unexpected synthetic Worker destination")
			w.WriteHeader(400)
			return
		}
		lines := strings.Split(input.Content.Simple.Body.Text.Data, "\n")
		if len(lines) < 2 || len(lines[1]) != 43 || strings.Contains(input.Content.Simple.Body.Text.Data, folio) {
			t.Error("unexpected synthetic contact message")
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		sends++
		codeSent = lines[1]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if unknownDelivery.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"synthetic ambiguous outcome"}`)
			return
		}
		_, _ = io.WriteString(w, `{"MessageId":"a55-synthetic-email"}`)
	}))
	defer transport.Close()
	workerDir := t.TempDir()
	runWorker := func(active bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, workerBinary, "-test.run", "^TestA5BuyerSupportWorkerProcess$", "-test.count=1")
		cmd.Dir = workerDir
		cmd.Env = []string{"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"),
			"OSMI_TEST_DATABASE_URL=" + db, "OSMI_A5_WORKER_SES_ENDPOINT=" + transport.URL,
			"SMTP_FROM=boletos@myosmi.com", "SMTP_REPLY_TO=fixture@example.invalid",
			"SES_CONFIGURATION_SET=osmi-transactional-prod", "AWS_EC2_METADATA_DISABLED=true",
			fmt.Sprintf("OSMI_BUYER_SUPPORT_ENABLED=%t", active)}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("isolated Worker: %w: %s", err, out)
		}
		return nil
	}
	requestContact := func(target string) int {
		code, _ := post("buyer-support/contact", "", map[string]string{"receipt": receipt, "email": target})
		return code
	}
	verifyContact := func(challenge string) (int, map[string]any) {
		return post("buyer-support/verify", "", map[string]string{"receipt": receipt, "code": challenge})
	}
	query(fmt.Sprintf("INSERT INTO notifications.email_suppressions(recipient_sha256,reason) VALUES('%x','bounce')", sha256.Sum256([]byte(suppressed))))
	time.Sleep(5 * time.Second)
	check(requestContact(suppressed), 200, "suppressed request neutral")
	if err := runWorker(false); err != nil {
		t.Fatal(err)
	}
	if err := runWorker(true); err != nil {
		t.Fatal(err)
	}
	if query("SELECT delivery_status FROM billing.guest_purchase_challenges WHERE purpose='buyer_support'") != "unavailable" {
		t.Fatal("suppression missed")
	}
	challengeWhere := fmt.Sprintf(" WHERE purpose='buyer_support' AND mailbox_key=public.digest('osmi:buyer-support:contact:%s','sha256')", folio)
	expire := func() {
		query("UPDATE billing.guest_purchase_challenges SET expires_at=now()-interval '1 minute'" + challengeWhere)
	}
	expire()
	unknownDelivery.Store(true)
	check(requestContact(newMailbox), 200, "ambiguous mailbox challenge")
	if err := runWorker(true); err != nil {
		t.Fatal(err)
	}
	if err := runWorker(true); err != nil {
		t.Fatal(err)
	}
	if query("SELECT delivery_status FROM billing.guest_purchase_challenges"+challengeWhere) != "acceptance_unknown" {
		t.Fatal("ambiguous delivery was not held")
	}
	mu.Lock()
	unknownCount, oldCode := sends, codeSent
	mu.Unlock()
	if unknownCount != 1 {
		t.Fatal("uncertain SES attempt was automatically retried")
	}
	expire()
	time.Sleep(10 * time.Second)
	code, _ = verifyContact(oldCode)
	check(code, 400, "expired code denied")
	unknownDelivery.Store(false)
	check(requestContact(newMailbox), 200, "verified mailbox challenge")
	workerErr := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { workerErr <- runWorker(true) }()
	}
	for i := 0; i < 2; i++ {
		if err := <-workerErr; err != nil {
			t.Fatal(err)
		}
	}
	if err := runWorker(true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	actualCount, proof := sends, codeSent
	mu.Unlock()
	if actualCount != 2 {
		t.Fatalf("support Worker delivery count %d", actualCount)
	}
	time.Sleep(10 * time.Second)
	code, _ = verifyContact(strings.Repeat("a", 43))
	check(code, 400, "wrong code denied")
	code, grant := verifyContact(proof)
	check(code, 200, "valid mailbox code")
	token := grant["accessToken"].(string)
	code, _ = verifyContact(proof)
	check(code, 403, "used code denied")
	code, list := post("guest-recovery/tickets", "", map[string]string{"accessToken": token})
	check(code, 200, "limited list")
	tickets := list["tickets"].([]any)
	if len(tickets) != 1 || tickets[0].(map[string]any)["ticket"].(map[string]any)["ticketId"] != selected {
		t.Fatal("wrong support ticket scope")
	}
	code, _ = post("guest-recovery/ticket", "", map[string]string{"accessToken": token, "ticketId": other})
	check(code, 404, "unselected ticket denied")
	code, detail := post("guest-recovery/ticket", "", map[string]string{"accessToken": token, "ticketId": selected})
	check(code, 200, "private QR")
	if detail["qrPngBase64"] == nil || detail["qrPngBase64"] == "" || (detail["qrCredential"] != nil && detail["qrCredential"] != "") {
		t.Fatal("verified scope did not produce a private QR image")
	}
	alias := query(fmt.Sprintf(`SELECT b.qr_alias FROM billing.buyer_support_tickets b
	  JOIN ticketing.tickets t ON b.ticket_id=t.id WHERE b.case_id='%s' AND t.public_uuid='%s'`, folio, selected))
	scoped := a56SyntheticSupportCredential(alias)
	a56AssertSupportScanner(t, post, b.token, staff.token, event, scoped, selected, query, false)
	a56AssertScopeIsReadOnly(t, query, selected)
	code, _ = post("guest-recovery/end", "", map[string]string{"accessToken": token})
	check(code, 200, "close browser access")
	code, _ = post("guest-recovery/tickets", "", map[string]string{"accessToken": token})
	check(code, 401, "closed browser access")
	a56AssertSupportScanner(t, post, b.token, staff.token, event, scoped, selected, query, false)
	check(do(a, folio, "revoke", nil), 200, "administrative revocation")
	a56AssertSupportScanner(t, post, b.token, staff.token, event, scoped, selected, query, true)
	a56AssertOriginalStillValid(t, post, b.token, event, selected, query)
	a56AssertScopeIsReadOnly(t, query, selected)
	t.Log("A56_EXCEPTIONAL_QR_REVOCATION_PRESERVES_ORIGINAL=PASS")
	code, _ = post("guest-recovery/tickets", "", map[string]string{"accessToken": token})
	check(code, 401, "revoked session")
	var displayed, browserCaseID string
	runA55Browser(t, gateway, staff.token, newMailbox, func(browserFolio string) {
		browserCaseID = browserFolio
		caseIDs = append(caseIDs, browserFolio)
		check(do(a, browserFolio, "claim", nil), 200, "browser case intake")
		check(schedule(a, browserFolio, "meeting.example.invalid"), 200, "browser first review appointment")
		check(do(a, browserFolio, "recommend", map[string]any{"orderId": orderPublic, "ticketIds": []string{selected},
			"evidenceRef": meeting(browserFolio, "1"), "relation": "authorized_recipient",
			"evidenceCategories": []string{"institutional_record", "authorization_record"}}), 200, "browser case first review")
		check(schedule(b, browserFolio, "meeting.example.invalid"), 200, "browser second review appointment")
		check(do(b, browserFolio, "approve", map[string]any{"evidenceRef": meeting(browserFolio, "2"),
			"evidenceCategories": []string{"institutional_record", "authorization_record"}}), 200, "browser case approved")
	}, func() string {
		if err := runWorker(true); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if sends != 3 {
			t.Fatalf("browser flow delivery count %d", sends)
		}
		return codeSent
	}, func(scanned string) {
		browserAlias := query(fmt.Sprintf(`SELECT qr_alias FROM billing.buyer_support_tickets WHERE case_id='%s'`,
			uuid.MustParse(browserCaseID)))
		if scanned != a56SyntheticSupportCredential(browserAlias) {
			t.Fatal("displayed QR escaped the scope of its support case")
		}
		displayed = scanned
		a56AssertSupportScanner(t, post, b.token, staff.token, event, displayed, selected, query, false)
	})
	if business() != before {
		t.Fatal("support effects changed existing financial or ticket data")
	}
	if displayed != "" {
		a56RaceOriginalAndSupportCheckIn(t, post, query, b.token, event, selected, displayed)
		check(do(a, browserCaseID, "revoke", nil), 200, "revoke actual displayed case")
		a56AssertSupportScanner(t, post, b.token, staff.token, event, displayed, selected, query, true)
		originalStatus, original := post("tickets/validate", b.token,
			a56ScannerInput(a56EventPublicID(query, event), a5SyntheticCredential(selected, false)))
		if originalStatus != 200 || original["result"] != "ALREADY_CHECKED_IN" {
			t.Fatal("support revocation rewrote the recorded admission")
		}
	}
	t.Log("A55_HTTP_MTLS_DB_WORKER=PASS")
}
