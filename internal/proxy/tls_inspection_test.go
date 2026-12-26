package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type securityServiceFunc struct {
	scan func([]byte) (ScanResult, error)
}

func (s securityServiceFunc) CheckHost(context.Context, string) (bool, error) {
	return false, nil
}

func (s securityServiceFunc) Scan(_ context.Context, payload []byte) (ScanResult, error) {
	return s.scan(payload)
}

func TestTLSInspectorCreatesPrivateCAAndHostCertificate(t *testing.T) {
	directory := t.TempDir()
	certPath := filepath.Join(directory, "ca.crt")
	keyPath := filepath.Join(directory, "ca.key")
	inspector, err := NewTLSInspector(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := inspector.certificate("Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.Leaf.VerifyHostname("example.com"); err != nil {
		t.Fatalf("leaf does not cover expected host: %v", err)
	}
	root, err := x509.ParseCertificate(inspector.caCert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := certificate.Leaf.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "example.com",
	}); err != nil {
		t.Fatalf("leaf certificate does not verify against local CA: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("CA private key permissions are too broad: %o", info.Mode().Perm())
		}
	}
	reloaded, err := NewTLSInspector(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.caCert.SerialNumber.Cmp(inspector.caCert.SerialNumber) != 0 {
		t.Fatal("reloading CA unexpectedly generated a different certificate")
	}
}

func TestTLSInspectionBypassesBankingAndHealthSites(t *testing.T) {
	for _, testCase := range []struct {
		host string
		want bool
	}{
		{host: "chase.com", want: true},
		{host: "accounts.chase.com", want: true},
		{host: "health.gov", want: true},
		{host: "portal.nhs.uk", want: true},
		{host: "notchase.com", want: false},
		{host: "nothealth.gov.example", want: false},
		{host: "example.com", want: false},
	} {
		if got := isInspectionBypassed(testCase.host); got != testCase.want {
			t.Errorf("isInspectionBypassed(%q) = %v, want %v", testCase.host, got, testCase.want)
		}
	}
}

func TestTLSInspectionScansDecryptedRequestBeforeForwarding(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		_, _ = io.WriteString(w, "upstream ok")
	}))
	defer upstream.Close()

	directory := t.TempDir()
	inspector, err := NewTLSInspector(
		filepath.Join(directory, "ca.crt"),
		filepath.Join(directory, "ca.key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	handler := NewHandler(authorizerFunc(func(context.Context, DecisionInput) (Decision, error) {
		return Decision{Allow: true}, nil
	}), NewEventLogger(&logs))
	handler.SetTLSInspector(inspector)
	handler.SetSecurityClient(securityServiceFunc{
		scan: func(body []byte) (ScanResult, error) {
			if strings.Contains(string(body), "sensitive-marker") {
				return ScanResult{
					Blocked: true,
					DLP:     []MaskedDetection{{Type: "api_key", Masked: "********marker"}},
				}, nil
			}
			return ScanResult{}, nil
		},
	})
	handler.transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		outbound := request.Clone(request.Context())
		outbound.URL.Host = upstream.Listener.Addr().String()
		outbound.Host = outbound.URL.Host
		return upstream.Client().Transport.RoundTrip(outbound)
	})
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	connection, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := fmt.Fprint(
		connection,
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}

	reader := bufio.NewReader(connection)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("unexpected CONNECT response %q", status)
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

	caPEM, err := os.ReadFile(filepath.Join(directory, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		t.Fatal("generated CA certificate is invalid PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tlsConnection := tls.Client(connection, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	if err := tlsConnection.Handshake(); err != nil {
		t.Fatal(err)
	}

	tlsReader := bufio.NewReader(tlsConnection)
	sensitive := "sensitive-marker-leaves-proxy-now"
	if _, err := io.WriteString(
		tlsConnection,
		fmt.Sprintf(
			"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s",
			len(sensitive),
			sensitive,
		),
	); err != nil {
		t.Fatal(err)
	}
	blocked, err := http.ReadResponse(tlsReader, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	blockedBody, err := io.ReadAll(blocked.Body)
	_ = blocked.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if blocked.StatusCode != http.StatusForbidden || !strings.Contains(string(blockedBody), "blocked") {
		t.Fatalf("sensitive HTTPS request was not blocked: %d %q", blocked.StatusCode, blockedBody)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatal("sensitive request reached the upstream")
	}

	if _, err := io.WriteString(
		tlsConnection,
		"GET /safe HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
	); err != nil {
		t.Fatal(err)
	}
	allowed, err := http.ReadResponse(tlsReader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	allowedBody, err := io.ReadAll(allowed.Body)
	_ = allowed.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if allowed.StatusCode != http.StatusOK || string(allowedBody) != "upstream ok" {
		t.Fatalf("safe HTTPS request failed: %d %q", allowed.StatusCode, allowedBody)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream received %d requests, want 1", upstreamCalls.Load())
	}
	if strings.Contains(logs.String(), "sensitive-marker") {
		t.Fatal("proxy logs contain the unmasked sensitive content")
	}
	if !strings.Contains(logs.String(), `"masked":"********marker"`) {
		t.Fatal("proxy logs omitted the masked DLP detection")
	}
}

func TestTLSInspectorRenewsExpiringLeafCertificate(t *testing.T) {
	directory := t.TempDir()
	inspector, err := NewTLSInspector(
		filepath.Join(directory, "ca.crt"),
		filepath.Join(directory, "ca.key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := inspector.now()
	inspector.now = func() time.Time { return now }
	first, err := inspector.certificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	cached, err := inspector.certificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf.SerialNumber.Cmp(cached.Leaf.SerialNumber) != 0 {
		t.Fatal("expected valid leaf certificate to be reused from cache")
	}
	// Advance clock to within 30 minutes of expiry; should regenerate.
	inspector.now = func() time.Time { return first.Leaf.NotAfter.Add(-30 * time.Minute) }
	renewed, err := inspector.certificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf.SerialNumber.Cmp(renewed.Leaf.SerialNumber) == 0 {
		t.Fatal("expected near-expiry leaf certificate to be renewed")
	}
}

func TestTLSInspectionAuthorizesDecryptedHTTPSWithRealOPAContract(t *testing.T) {
	policyBytes, err := os.ReadFile(filepath.Join("..", "..", "opa", "policy.rego"))
	if err != nil {
		t.Fatalf("read opa/policy.rego: %v", err)
	}
	policy := string(policyBytes)
	if !strings.Contains(policy, `input.scheme in {"http", "https"}`) {
		t.Fatal("opa/policy.rego does not permit decrypted HTTPS HTTP methods")
	}
	if testOPA := os.Getenv("GLYPH_TEST_OPA_URL"); testOPA != "" {
		client := NewOPAClient(testOPA, 3*time.Second)
		for _, method := range []string{http.MethodConnect, http.MethodGet, http.MethodPost} {
			decision, err := client.Authorize(context.Background(), DecisionInput{
				Host: "example.com", Method: method, Port: "443", Scheme: "https",
			})
			if err != nil {
				t.Fatalf("OPA authorize %s failed: %v", method, err)
			}
			if !decision.Allow {
				t.Fatalf("real OPA denied allowed host example.com for https %s", method)
			}
		}
		denied, err := client.Authorize(context.Background(), DecisionInput{
			Host: "phishing.example.test", Method: http.MethodGet, Port: "443", Scheme: "https",
		})
		if err != nil {
			t.Fatalf("OPA authorize blocked host failed: %v", err)
		}
		if denied.Allow {
			t.Fatal("real OPA allowed blocked host phishing.example.test for decrypted https GET")
		}
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	directory := t.TempDir()
	inspector, err := NewTLSInspector(
		filepath.Join(directory, "ca.crt"),
		filepath.Join(directory, "ca.key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	var seen []DecisionInput
	handler := NewHandler(authorizerFunc(func(_ context.Context, input DecisionInput) (Decision, error) {
		seen = append(seen, input)
		return Decision{Allow: input.Host == "example.com"}, nil
	}), NewEventLogger(io.Discard))
	handler.SetTLSInspector(inspector)
	handler.transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		outbound := request.Clone(request.Context())
		outbound.URL.Host = upstream.Listener.Addr().String()
		outbound.Host = outbound.URL.Host
		return upstream.Client().Transport.RoundTrip(outbound)
	})
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprint(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	reader := bufio.NewReader(conn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	caPEM, _ := os.ReadFile(filepath.Join(directory, "ca.crt"))
	caBlock, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tlsConn := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(tlsConn, "GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got status %d, want 200", resp.StatusCode)
	}
	if len(seen) < 2 || seen[1].Scheme != "https" || seen[1].Method != http.MethodGet {
		t.Fatalf("expected decrypted https GET authorization input, got %+v", seen)
	}
}
