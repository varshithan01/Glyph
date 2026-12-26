package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Handler struct {
	authorizer Authorizer
	events     *EventLogger
	transport  http.RoundTripper
	dial       func(context.Context, string, string) (net.Conn, error)
	security   SecurityService
	inspector  *TLSInspector
	maxBody    int64
}

func NewHandler(authorizer Authorizer, events *EventLogger) *Handler {
	return &Handler{
		authorizer: authorizer,
		events:     events,
		transport:  http.DefaultTransport,
		dial:       (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		maxBody:    4 << 20,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.serveConnect(w, r)
		return
	}
	if r.URL.Scheme == "" && r.Host != "" {
		originFormURL := cloneURL(r.URL)
		if r.TLS != nil {
			originFormURL.Scheme = "https"
		} else {
			originFormURL.Scheme = "http"
		}
		originFormURL.Host = r.Host
		r = r.Clone(r.Context())
		r.URL = originFormURL
	}
	h.serveHTTP(w, r)
}

func (h *Handler) SetSecurityClient(client SecurityService) {
	h.security = client
}

func (h *Handler) SetTLSInspector(inspector *TLSInspector) {
	h.inspector = inspector
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestID, err := newRequestID()
	if err != nil {
		http.Error(w, "proxy could not create request identifier", http.StatusInternalServerError)
		return
	}

	defaultPort := "80"
	if r.URL.Scheme == "https" {
		defaultPort = "443"
	}
	host, port, err := destination(r.URL, defaultPort)
	if err != nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.User != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "http", Host: host, Method: r.Method, Decision: "deny",
			Reason: "invalid_destination", StatusCode: http.StatusBadRequest,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusBadRequest, "invalid proxy destination")
		return
	}

	user := strings.TrimSpace(r.Header.Get("X-Glyph-User"))
	device := strings.TrimSpace(r.Header.Get("X-Glyph-Device"))

	decision, err := h.authorizer.Authorize(r.Context(), DecisionInput{
		Host: host, Method: r.Method, Port: port, Scheme: r.URL.Scheme,
		User: user, Device: device,
	})
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "http", Host: host, Method: r.Method, Decision: "deny",
			Reason: "policy_error", StatusCode: http.StatusServiceUnavailable,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusServiceUnavailable, "policy service unavailable")
		return
	}
	if !decision.Allow {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "http", Host: host, Method: r.Method, Decision: "deny",
			Reason: "policy_denied", StatusCode: http.StatusForbidden,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusForbidden, "request denied by policy")
		return
	}

	if h.security != nil {
		blocked, err := h.security.CheckHost(r.Context(), host)
		if err != nil {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "threat_service_error", StatusCode: http.StatusServiceUnavailable,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusServiceUnavailable, "security service unavailable")
			return
		}
		if blocked {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "threat_feed_match", StatusCode: http.StatusForbidden,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusForbidden, "request denied by threat intelligence")
			return
		}
	}

	var detections []MaskedDetection
	var yaraMatches []string
	var clamavStatus string
	var malwareName string
	if h.security != nil && r.Body != nil &&
		(r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBody+1))
		_ = r.Body.Close()
		if err != nil {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "body_read_error", StatusCode: http.StatusBadRequest,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusBadRequest, "request body could not be inspected")
			return
		}
		if int64(len(body)) > h.maxBody {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "inspection_body_too_large", StatusCode: http.StatusRequestEntityTooLarge,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusRequestEntityTooLarge, "request body exceeds the inspection limit")
			return
		}
		scan, err := h.security.Scan(r.Context(), body)
		if err != nil {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "content_scan_error", StatusCode: http.StatusServiceUnavailable,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusServiceUnavailable, "content scanning service unavailable")
			return
		}
		if scan.Blocked {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "content_detection", StatusCode: http.StatusForbidden,
				DurationMS: time.Since(started).Milliseconds(), DLP: scan.DLP,
				YARA: scan.YARAMatches, ClamAV: scan.ClamAV, Malware: scan.Malware,
			}, http.StatusForbidden, "request blocked by content security policy")
			return
		}
		detections = scan.DLP
		yaraMatches = scan.YARAMatches
		clamavStatus = scan.ClamAV
		malwareName = scan.Malware
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}

	upstreamReq := r.Clone(r.Context())
	upstreamReq.RequestURI = ""
	upstreamReq.URL = cloneURL(r.URL)
	upstreamReq.Header = r.Header.Clone()
	upstreamReq.Header.Del("Proxy-Authorization")
	upstreamReq.Header.Del("Proxy-Connection")
	upstreamReq.Header.Del("X-Glyph-User")
	upstreamReq.Header.Del("X-Glyph-Device")
	removeHopByHopHeaders(upstreamReq.Header)
	upstreamReq.Host = r.URL.Host

	resp, err := h.transport.RoundTrip(upstreamReq)
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "http", Host: host, Method: r.Method, Decision: "allow",
			Reason: "upstream_error", StatusCode: http.StatusBadGateway,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	var respReader io.Reader = resp.Body
	var scannedRespLen int = -1
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if h.security != nil &&
		r.Method != http.MethodHead &&
		resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified &&
		!strings.HasPrefix(contentType, "text/event-stream") {
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, h.maxBody+1))
		if readErr != nil {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "http", Host: host, Method: r.Method, Decision: "deny",
				Reason: "response_read_error", StatusCode: http.StatusBadGateway,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusBadGateway, "response body could not be inspected")
			return
		}
		if int64(len(respBody)) <= h.maxBody && len(respBody) > 0 {
			h.events.RecordResponseScan()
			respScan, scanErr := h.security.Scan(r.Context(), respBody)
			if scanErr != nil {
				h.finish(w, Event{
					Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
					User: user, Device: device,
					Action: "http", Host: host, Method: r.Method, Decision: "deny",
					Reason: "response_scan_error", StatusCode: http.StatusServiceUnavailable,
					DurationMS: time.Since(started).Milliseconds(),
				}, http.StatusServiceUnavailable, "content scanning service unavailable")
				return
			}
			if respScan.Blocked {
				h.finish(w, Event{
					Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
					User: user, Device: device,
					Action: "http", Host: host, Method: r.Method, Decision: "deny",
					Reason: "response_content_detection", StatusCode: http.StatusForbidden,
					DurationMS: time.Since(started).Milliseconds(),
					DLP:        respScan.DLP, YARA: respScan.YARAMatches,
					ClamAV: respScan.ClamAV, Malware: respScan.Malware,
				}, http.StatusForbidden, "response blocked by content security policy")
				return
			}
			detections = append(detections, respScan.DLP...)
			yaraMatches = append(yaraMatches, respScan.YARAMatches...)
			if respScan.ClamAV != "" {
				clamavStatus = respScan.ClamAV
			}
			if respScan.Malware != "" {
				malwareName = respScan.Malware
			}
			respReader = bytes.NewReader(respBody)
			scannedRespLen = len(respBody)
		} else {
			respReader = io.MultiReader(bytes.NewReader(respBody), resp.Body)
		}
	}

	responseHeaders := resp.Header.Clone()
	removeHopByHopHeaders(responseHeaders)
	if scannedRespLen >= 0 {
		responseHeaders.Set("Content-Length", strconv.Itoa(scannedRespLen))
	}
	copyHeaders(w.Header(), responseHeaders)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, respReader); err != nil {
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "http", Host: host, Method: r.Method, Decision: "allow",
			Reason: "response_copy_error", StatusCode: resp.StatusCode,
			DurationMS: time.Since(started).Milliseconds(),
			DLP:        detections, YARA: yaraMatches, ClamAV: clamavStatus, Malware: malwareName,
		})
		return
	}
	h.writeEvent(Event{
		Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
		User: user, Device: device,
		Action: "http", Host: host, Method: r.Method, Decision: "allow",
		Reason: "policy_allowed", StatusCode: resp.StatusCode,
		DurationMS: time.Since(started).Milliseconds(),
		DLP:        detections, YARA: yaraMatches, ClamAV: clamavStatus, Malware: malwareName,
	})
}

func (h *Handler) serveConnect(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestID, err := newRequestID()
	if err != nil {
		http.Error(w, "proxy could not create request identifier", http.StatusInternalServerError)
		return
	}

	host, port, err := destination(&url.URL{Host: r.Host}, "443")
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "invalid_destination", StatusCode: http.StatusBadRequest,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusBadRequest, "invalid CONNECT destination")
		return
	}

	user := strings.TrimSpace(r.Header.Get("X-Glyph-User"))
	device := strings.TrimSpace(r.Header.Get("X-Glyph-Device"))

	decision, err := h.authorizer.Authorize(r.Context(), DecisionInput{
		Host: host, Method: http.MethodConnect, Port: port, Scheme: "https",
		User: user, Device: device,
	})
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "policy_error", StatusCode: http.StatusServiceUnavailable,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusServiceUnavailable, "policy service unavailable")
		return
	}
	if !decision.Allow {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			User: user, Device: device,
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "policy_denied", StatusCode: http.StatusForbidden,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusForbidden, "request denied by policy")
		return
	}

	if h.security != nil {
		blocked, err := h.security.CheckHost(r.Context(), host)
		if err != nil {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "connect", Host: host, Method: r.Method, Decision: "deny",
				Reason: "threat_service_error", StatusCode: http.StatusServiceUnavailable,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusServiceUnavailable, "security service unavailable")
			return
		}
		if blocked {
			h.finish(w, Event{
				Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				User: user, Device: device,
				Action: "connect", Host: host, Method: r.Method, Decision: "deny",
				Reason: "threat_feed_match", StatusCode: http.StatusForbidden,
				DurationMS: time.Since(started).Milliseconds(),
			}, http.StatusForbidden, "request denied by threat intelligence")
			return
		}
	}

	if h.inspector != nil && !isInspectionBypassed(host) {
		h.serveInspectedConnect(w, r, host, started, requestID)
		return
	}

	upstream, err := h.dial(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "allow",
			Reason: "upstream_error", StatusCode: http.StatusBadGateway,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusBadGateway, "upstream connection failed")
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "allow",
			Reason: "hijacking_unsupported", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusInternalServerError, "CONNECT is not supported by this server")
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "allow",
			Reason: "hijack_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	if _, err := fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "allow",
			Reason: "connect_response_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	if err := buffered.Flush(); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "allow",
			Reason: "connect_response_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}

	connectReason := "policy_allowed"
	if h.inspector != nil && isInspectionBypassed(host) {
		connectReason = "inspection_bypassed"
	}
	h.writeEvent(Event{
		Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
		Action: "connect", Host: host, Method: r.Method, Decision: "allow",
		Reason: connectReason, StatusCode: http.StatusOK,
		DurationMS: time.Since(started).Milliseconds(),
	})
	relay(client, buffered.Reader, upstream)
}

func (h *Handler) serveInspectedConnect(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	started time.Time,
	requestID string,
) {
	certificate, err := h.inspector.certificate(host)
	if err != nil {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "certificate_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusInternalServerError, "TLS inspection certificate unavailable")
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		h.finish(w, Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "hijacking_unsupported", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		}, http.StatusInternalServerError, "CONNECT is not supported by this server")
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "hijack_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	if _, err := fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = buffered.Flush()
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "connect_response_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	if err := buffered.Flush(); err != nil {
		_ = client.Close()
		h.writeEvent(Event{
			Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "connect_response_error", StatusCode: http.StatusInternalServerError,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	h.writeEvent(Event{
		Timestamp: started.UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
		Action: "connect", Host: host, Method: r.Method, Decision: "allow",
		Reason: "tls_inspection_enabled", StatusCode: http.StatusOK,
		DurationMS: time.Since(started).Milliseconds(),
	})

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			serverName := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
			if serverName != "" && serverName != host {
				return nil, fmt.Errorf("TLS server name does not match the CONNECT authority")
			}
			cert := certificate
			return &cert, nil
		},
	}
	connection := &bufferedConn{Conn: client, reader: buffered.Reader}
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	tlsConnection := tls.Server(connection, tlsConfig)
	if err := tlsConnection.HandshakeContext(r.Context()); err != nil {
		_ = tlsConnection.Close()
		h.writeEvent(Event{
			Timestamp: time.Now().UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
			Action: "connect", Host: host, Method: r.Method, Decision: "deny",
			Reason: "tls_handshake_error", StatusCode: http.StatusBadGateway,
			DurationMS: time.Since(started).Milliseconds(),
		})
		return
	}
	_ = tlsConnection.SetDeadline(time.Time{})

	tlsServer := &http.Server{
		Handler: http.HandlerFunc(func(tw http.ResponseWriter, tr *http.Request) {
			originFormURL := cloneURL(tr.URL)
			if originFormURL.Scheme == "" {
				originFormURL.Scheme = "https"
			}
			if originFormURL.Host == "" {
				originFormURL.Host = tr.Host
			}
			cloned := tr.Clone(tr.Context())
			cloned.URL = originFormURL
			h.serveHTTP(tw, cloned)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	listener := newSingleConnListener(tlsConnection)
	go func() {
		if err := tlsServer.Serve(listener); err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
			h.writeEvent(Event{
				Timestamp: time.Now().UTC(), RequestID: requestID, ClientIP: clientIP(r.RemoteAddr),
				Action: "connect", Host: host, Method: r.Method, Decision: "allow",
				Reason: "tls_inspection_error", StatusCode: http.StatusBadGateway,
			})
		}
	}()
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

type singleConnListener struct {
	conn   net.Conn
	once   sync.Once
	closed chan struct{}
}

type trackedConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	closed := make(chan struct{})
	return &singleConnListener{
		conn:   &trackedConn{Conn: conn, closed: closed},
		closed: closed,
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	accepted := false
	l.once.Do(func() { accepted = true })
	if accepted {
		return l.conn, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	return l.conn.Close()
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func relay(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstream, clientReader)
		if conn, ok := upstream.(*net.TCPConn); ok {
			if closeErr := conn.CloseWrite(); err == nil {
				err = closeErr
			}
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(client, upstream)
		if conn, ok := client.(*net.TCPConn); ok {
			if closeErr := conn.CloseWrite(); err == nil {
				err = closeErr
			}
		}
		done <- err
	}()

	if err := <-done; err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	if err := <-done; err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	_ = client.Close()
	_ = upstream.Close()
}

func destination(u *url.URL, defaultPort string) (string, string, error) {
	if u == nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("destination host is required")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return host, "", fmt.Errorf("destination port is invalid")
	}
	return host, strconv.Itoa(n), nil
}

func cloneURL(u *url.URL) *url.URL {
	copied := *u
	return &copied
}

func copyHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func removeHopByHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, field := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(field))
		}
	}
	for _, field := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(field)
	}
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return ""
	}
	return host
}

func (h *Handler) finish(w http.ResponseWriter, event Event, status int, message string) {
	http.Error(w, message, status)
	h.writeEvent(event)
}

func (h *Handler) writeEvent(event Event) {
	h.events.Write(event)
}
