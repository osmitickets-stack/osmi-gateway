package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func runA55Browser(t *testing.T, gateway, staffToken, mailbox string, prepare func(string), dispatch func() string, scan func(string)) {
	t.Helper()
	front := os.Getenv("OSMI_A55_FRONT_ROOT")
	if front == "" {
		t.Log("A55_BROWSER not configured")
		return
	}
	absolute, err := filepath.Abs(front)
	if err != nil {
		t.Fatal("invalid Front fixture root")
	}
	if _, err = os.Stat(filepath.Join(absolute, "tests", "buyer-support-browser.test.mjs")); err != nil {
		t.Fatal("missing A5.5 browser fixture")
	}
	type event struct {
		operation, folio, credential string
		done                         chan string
	}
	events := make(chan event)
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		var in struct{ Folio, Credential string }
		if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		if r.URL.Path != "/prepare" && r.URL.Path != "/dispatch" && r.URL.Path != "/scan" {
			w.WriteHeader(404)
			return
		}
		result := make(chan string, 1)
		select {
		case events <- event{r.URL.Path, in.Folio, in.Credential, result}:
		case <-r.Context().Done():
			return
		}
		select {
		case out := <-result:
			_, _ = io.WriteString(w, out)
		case <-r.Context().Done():
			return
		}
	}))
	defer bridge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 145*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--test", "tests/buyer-support-browser.test.mjs")
	cmd.Dir = absolute
	cmd.Env = []string{
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"), "PATH=" + os.Getenv("PATH"),
		"TEMP=" + os.Getenv("TEMP"), "TMP=" + os.Getenv("TMP"), "LOCALAPPDATA=" + os.Getenv("LOCALAPPDATA"),
		"OSMI_A55_LIVE_API=" + gateway, "OSMI_A55_BROWSER_BRIDGE=" + bridge.URL,
		"OSMI_A55_BROWSER_MAILBOX=" + mailbox, "OSMI_A55_BROWSER_STAFF=" + staffToken,
		"OSMI_A55_BROWSER_PORT=" + os.Getenv("OSMI_A55_BROWSER_PORT"),
	}
	type execution struct {
		output []byte
		err    error
	}
	exit := make(chan execution, 1)
	go func() { output, err := cmd.CombinedOutput(); exit <- execution{output, err} }()
	for {
		select {
		case result := <-exit:
			if result.err != nil {
				t.Fatalf("isolated support browser: %v\n%s", result.err, result.output)
			}
			t.Log("A55_BROWSER_REAL_GATEWAY=PASS")
			return
		case req := <-events:
			if req.operation == "/prepare" {
				parsed, err := uuid.Parse(req.folio)
				if err != nil || parsed == uuid.Nil {
					t.Fatal("invalid synthetic browser case")
				}
				prepare(parsed.String())
				req.done <- "ready"
			} else if req.operation == "/scan" {
				scan(req.credential)
				req.done <- "validated"
			} else {
				req.done <- dispatch()
			}
		case <-ctx.Done():
			result := <-exit
			t.Fatalf("browser deadline: %s", fmt.Sprint(result.output))
		}
	}
}
