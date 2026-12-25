package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
)

type a56HTTPPost func(path, token string, input any) (int, map[string]any)

func a56SyntheticSupportCredential(alias string) string {
	payload := "OSMI-SUPPORT1.a5." + uuid.MustParse(alias).String()
	mac := hmac.New(sha256.New, []byte("a5-isolated-only-0123456789abcdef0123456789abcdef"))
	_, _ = mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func a56ScannerInput(event, credential string) map[string]string {
	return map[string]string{"eventId": event, "credential": credential}
}

func a56EventPublicID(query func(string) string, event string) string {
	return query("SELECT public_uuid FROM ticketing.events WHERE id=" + event)
}

func a56AssertSupportScanner(t *testing.T, post a56HTTPPost, authorized, unrelated, event, credential, ticket string, query func(string) string, revoked bool) {
	t.Helper()
	input := a56ScannerInput(a56EventPublicID(query, event), credential)
	if code, _ := post("tickets/validate", unrelated, input); code != 403 {
		t.Fatalf("event check on scoped QR returned %d", code)
	}
	code, out := post("tickets/validate", authorized, input)
	if revoked {
		if code != 403 {
			t.Fatalf("copied scoped QR validation after revocation returned %d", code)
		}
		if code, _ := post("tickets/check-in", authorized, input); code != 403 {
			t.Fatalf("copied scoped QR check-in after revocation returned %d", code)
		}
		return
	}
	if code != 200 || out["authentic"] != true || out["canCheckIn"] != true || out["ticketId"] != ticket {
		t.Fatalf("eligible scoped QR failed to validate: status=%d can_check_in=%v", code, out["canCheckIn"])
	}
}

func a56AssertScopeIsReadOnly(t *testing.T, query func(string) string, ticket string) {
	t.Helper()
	got := query(fmt.Sprintf(`SELECT status,validation_count,checked_in_at IS NULL
	  FROM ticketing.tickets WHERE public_uuid='%s'`, uuid.MustParse(ticket)))
	if got != "sold|0|t" {
		t.Fatal("scoped display or validation modified the ticket")
	}
}

func a56AssertOriginalStillValid(t *testing.T, post a56HTTPPost, authorized, event, ticket string, query func(string) string) {
	t.Helper()
	code, out := post("tickets/validate", authorized,
		a56ScannerInput(a56EventPublicID(query, event), a5SyntheticCredential(ticket, false)))
	if code != 200 || out["authentic"] != true || out["canCheckIn"] != true {
		t.Fatalf("support revocation affected the original QR: %d", code)
	}
}

func a56RaceOriginalAndSupportCheckIn(t *testing.T, post a56HTTPPost, query func(string) string, authorized, event, ticket, displayed string) {
	t.Helper()
	eventID := a56EventPublicID(query, event)
	type result struct {
		code int
		out  map[string]any
	}
	outputs := make(chan result, 2)
	var start sync.WaitGroup
	start.Add(1)
	for _, credential := range []string{a5SyntheticCredential(ticket, false), displayed} {
		go func(value string) {
			start.Wait()
			code, out := post("tickets/check-in", authorized, a56ScannerInput(eventID, value))
			outputs <- result{code, out}
		}(credential)
	}
	start.Done()
	var checked, repeated int
	for i := 0; i < 2; i++ {
		res := <-outputs
		if res.code == 200 && res.out["accepted"] == true && res.out["result"] == "CHECKED_IN" {
			checked++
		}
		if res.code == 200 && res.out["accepted"] == false && res.out["result"] == "ALREADY_CHECKED_IN" {
			repeated++
		}
	}
	if checked != 1 || repeated != 1 {
		t.Fatalf("two authorized formats did not serialize to one admission: accepted=%d repeated=%d", checked, repeated)
	}
	got := query(fmt.Sprintf(`SELECT status,validation_count,checked_in_at IS NOT NULL
	  FROM ticketing.tickets WHERE public_uuid='%s'`, uuid.MustParse(ticket)))
	if got != "checked_in|1|t" {
		t.Fatal("scoped and original QR produced an inconsistent check-in")
	}
	t.Log("A56_ORIGINAL_AND_SUPPORT_QR_ONE_ATOMIC_CHECKIN=PASS")
}
