package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityClientChecksThreatHostsAndScansMaskedContent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-test-token" {
			t.Errorf("security request was not authenticated")
		}
		switch r.URL.Path {
		case "/threat/check":
			if r.URL.Query().Get("host") != "blocked.example.test" {
				t.Errorf("unexpected host checked: %q", r.URL.Query().Get("host"))
			}
			_, _ = io.WriteString(w, `{"blocked":true}`)
		case "/scan":
			var request struct {
				ContentBase64 string `json:"content_base64"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode scan request: %v", err)
			}
			if request.ContentBase64 == "" {
				t.Fatal("scan request omitted its content")
			}
			_, _ = io.WriteString(
				w,
				`{"dlp":[{"type":"api_key","masked":"********1234"}],"yara_matches":[],"clamav":"clean","blocked":true}`,
			)
		default:
			t.Errorf("unexpected security endpoint %q", r.URL.Path)
		}
	}))
	defer server.Close()

	client := NewSecurityClient(server.URL, server.URL, "local-test-token")
	blocked, err := client.CheckHost(context.Background(), "blocked.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !blocked {
		t.Fatal("expected the threat feed match to be blocked")
	}
	raw := "secret API token"
	result, err := client.Scan(context.Background(), []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Blocked || len(result.DLP) != 1 {
		t.Fatalf("unexpected DLP result: %+v", result)
	}
	if strings.Contains(string(mustJSON(t, result)), raw) {
		t.Fatal("security scan response retained the unmasked source content")
	}
}

func TestEventLoggerPublishesStructuredEvents(t *testing.T) {
	var received Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode published event: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"accepted":true}`)
	}))
	defer server.Close()

	client := NewSecurityClient("", server.URL, "local-test-token")
	logger := NewEventLogger(io.Discard)
	logger.SetSink(client.PublishEvent)
	logger.Write(Event{Decision: "deny", Reason: "policy_denied", Host: "blocked.example.test"})
	logger.Close()
	if received.Decision != "deny" || received.Host != "blocked.example.test" {
		t.Fatalf("event was not published: %+v", received)
	}
}

func TestEventLoggerIsNonBlockingAndCountsDrops(t *testing.T) {
	release := make(chan struct{})
	logger := NewEventLogger(io.Discard)
	logger.queueSize = 1
	logger.SetSink(func(Event) error {
		<-release
		return nil
	})
	for i := 0; i < 20; i++ {
		logger.Write(Event{Decision: "allow", Reason: "policy_allowed", Host: "example.com"})
	}
	close(release)
	logger.Close()
	if logger.dropped.Load() == 0 {
		t.Fatal("expected dropped event counter to increment when sink queue is full")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
