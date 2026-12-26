package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type authorizerFunc func(context.Context, DecisionInput) (Decision, error)

func (f authorizerFunc) Authorize(ctx context.Context, input DecisionInput) (Decision, error) {
	return f(ctx, input)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHTTPProxyForwardsAllowedRequestAndLogsNoURLContent(t *testing.T) {
	var logs bytes.Buffer
	var gotInput DecisionInput
	h := NewHandler(authorizerFunc(func(_ context.Context, input DecisionInput) (Decision, error) {
		gotInput = input
		return Decision{Allow: true}, nil
	}), NewEventLogger(&logs))
	h.transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "http://example.com/private?token=secret" {
			t.Fatalf("unexpected upstream URL %q", r.URL)
		}
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Fatal("proxy authorization header reached upstream")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("upstream response")),
		}, nil
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/private?token=secret", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK || recorder.Body.String() != "upstream response" {
		t.Fatalf("unexpected response: %d %q", recorder.Code, recorder.Body.String())
	}
	if gotInput != (DecisionInput{Host: "example.com", Method: http.MethodGet, Port: "80", Scheme: "http"}) {
		t.Fatalf("unexpected policy input: %+v", gotInput)
	}
	if strings.Contains(logs.String(), "/private") || strings.Contains(logs.String(), "secret") {
		t.Fatalf("logs contain URL content: %s", logs.String())
	}
	if !strings.Contains(logs.String(), `"decision":"allow"`) {
		t.Fatalf("allow decision missing from logs: %s", logs.String())
	}
}

func TestHTTPProxyDeniesBeforeUpstream(t *testing.T) {
	var logs bytes.Buffer
	h := NewHandler(authorizerFunc(func(context.Context, DecisionInput) (Decision, error) {
		return Decision{}, nil
	}), NewEventLogger(&logs))
	h.transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("denied request reached upstream")
		return nil, nil
	})

	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://blocked.example/", nil))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("got status %d, want %d", recorder.Code, http.StatusForbidden)
	}
	if !strings.Contains(logs.String(), `"reason":"policy_denied"`) {
		t.Fatalf("deny event missing: %s", logs.String())
	}
}

func TestHTTPProxyFailsClosedWhenPolicyErrors(t *testing.T) {
	var logs bytes.Buffer
	h := NewHandler(authorizerFunc(func(context.Context, DecisionInput) (Decision, error) {
		return Decision{}, errors.New("OPA unavailable")
	}), NewEventLogger(&logs))
	h.transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("policy error reached upstream")
		return nil, nil
	})

	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(logs.String(), `"reason":"policy_error"`) {
		t.Fatalf("policy error event missing: %s", logs.String())
	}
}

func TestConnectDenyDoesNotDialUpstream(t *testing.T) {
	var logs bytes.Buffer
	h := NewHandler(authorizerFunc(func(_ context.Context, input DecisionInput) (Decision, error) {
		if input.Scheme != "https" || input.Method != http.MethodConnect || input.Port != "443" {
			t.Fatalf("unexpected CONNECT policy input: %+v", input)
		}
		return Decision{}, nil
	}), NewEventLogger(&logs))
	h.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("denied CONNECT reached upstream")
		return nil, nil
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	req.Host = "example.com:443"
	h.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("got status %d, want %d", recorder.Code, http.StatusForbidden)
	}
	if !strings.Contains(logs.String(), `"action":"connect"`) {
		t.Fatalf("CONNECT event missing: %s", logs.String())
	}
}

func TestConnectAllowedRelaysTraffic(t *testing.T) {
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()

	go func() {
		conn, err := upstreamListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		payload, err := io.ReadAll(conn)
		if err == nil && string(payload) == "ping" {
			_, _ = io.WriteString(conn, "pong")
		}
	}()

	var logs bytes.Buffer
	h := NewHandler(authorizerFunc(func(context.Context, DecisionInput) (Decision, error) {
		return Decision{Allow: true}, nil
	}), NewEventLogger(&logs))
	h.dial = func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", upstreamListener.Addr().String())
	}
	proxyServer := httptest.NewServer(h)
	defer proxyServer.Close()

	client, err := net.Dial("tcp", proxyServer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := fmt.Fprint(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(client)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "200 Connection Established") {
		t.Fatalf("unexpected CONNECT response: %q", statusLine)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(client, "ping"); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len("pong"))
	if _, err := io.ReadFull(reader, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "pong" {
		t.Fatalf("got tunnel response %q, want pong", response)
	}
	if !strings.Contains(logs.String(), `"reason":"policy_allowed"`) {
		t.Fatalf("CONNECT allow event missing: %s", logs.String())
	}
}

func TestOPAClientUsesPolicyEndpointAndAllowsTrueResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/data/glyph/authz/allow" {
			t.Errorf("unexpected OPA path %q", r.URL.Path)
		}
		var request struct {
			Input DecisionInput `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode OPA input: %v", err)
		}
		if request.Input.Host != "example.com" || request.Input.Port != "80" {
			t.Errorf("unexpected OPA input: %+v", request.Input)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"result":true}`)
	}))
	defer server.Close()

	decision, err := NewOPAClient(server.URL, 0).Authorize(context.Background(), DecisionInput{
		Host: "example.com", Method: http.MethodGet, Port: "80", Scheme: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allow {
		t.Fatal("expected OPA allow result")
	}
}

func TestOPAClientRejectsMissingDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"result":null}`)
	}))
	defer server.Close()

	client := NewOPAClient(server.URL, 0)
	decision, err := client.Authorize(context.Background(), DecisionInput{
		Host: "example.com", Method: http.MethodGet, Port: "80", Scheme: "http",
	})
	if err == nil {
		t.Fatal("expected missing decision to fail")
	}
	if decision.Allow {
		t.Fatal("missing decision must not allow the request")
	}
}

func TestHTTPProxyScansResponseBodiesAndBlocksSensitiveData(t *testing.T) {
	var logs bytes.Buffer
	h := NewHandler(authorizerFunc(func(context.Context, DecisionInput) (Decision, error) {
		return Decision{Allow: true}, nil
	}), NewEventLogger(&logs))
	h.SetSecurityClient(securityServiceFunc{
		scan: func(payload []byte) (ScanResult, error) {
			if strings.Contains(string(payload), "secret-resp-key") {
				return ScanResult{
					Blocked: true,
					DLP:     []MaskedDetection{{Type: "api_key", Masked: "***********-key"}},
				}, nil
			}
			return ScanResult{}, nil
		},
	})
	h.transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Glyph-User") != "" || r.Header.Get("X-Glyph-Device") != "" {
			t.Fatal("internal identity headers leaked upstream")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("leaked secret-resp-key")),
		}, nil
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Glyph-User", "alice@example.test")
	req.Header.Set("X-Glyph-Device", "laptop-1")
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("got status %d, want 403 for blocked response", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "secret-resp-key") {
		t.Fatal("blocked response leaked sensitive body")
	}
	if !strings.Contains(logs.String(), `"reason":"response_content_detection"`) {
		t.Fatalf("missing response_content_detection event: %s", logs.String())
	}
}

func TestOriginFormWithoutTLSDefaultsToHTTP(t *testing.T) {
	var got DecisionInput
	h := NewHandler(authorizerFunc(func(_ context.Context, input DecisionInput) (Decision, error) {
		got = input
		return Decision{Allow: false}, nil
	}), NewEventLogger(io.Discard))
	req := httptest.NewRequest(http.MethodGet, "/direct", nil)
	req.Host = "example.com"
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, req)
	if got.Scheme != "http" || got.Port != "80" {
		t.Fatalf("expected http:80 for non-TLS origin-form request, got %+v", got)
	}
}
