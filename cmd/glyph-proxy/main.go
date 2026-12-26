package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"glyph/internal/proxy"
)

func main() {
	listenAddr := envOrDefault("GLYPH_LISTEN_ADDR", "127.0.0.1:8080")
	opaURL := envOrDefault("GLYPH_OPA_URL", "http://127.0.0.1:8181")

	events := proxy.NewEventLogger(os.Stdout)
	handler := proxy.NewHandler(proxy.NewOPAClient(opaURL, 3*time.Second), events)
	securityURL := os.Getenv("GLYPH_SECURITY_URL")
	if securityURL != "" {
		token := os.Getenv("GLYPH_INTERNAL_TOKEN")
		if token == "" {
			log.Fatal("GLYPH_INTERNAL_TOKEN is required when GLYPH_SECURITY_URL is configured")
		}
		security := proxy.NewSecurityClient(
			securityURL,
			envOrDefault("GLYPH_CONTROL_PLANE_URL", "http://127.0.0.1:3000"),
			token,
		)
		handler.SetSecurityClient(security)
		events.SetSink(security.PublishEvent)
	}
	if strings.EqualFold(os.Getenv("GLYPH_TLS_INSPECTION_ENABLED"), "true") {
		inspector, err := proxy.NewTLSInspector(
			envOrDefault("GLYPH_TLS_CA_CERT", "certs/ca.crt"),
			envOrDefault("GLYPH_TLS_CA_KEY", "certs/ca.key"),
		)
		if err != nil {
			log.Fatalf("initialize TLS inspection: %v", err)
		}
		handler.SetTLSInspector(inspector)
		log.Printf("TLS inspection enabled; banking and health destinations bypass inspection")
	} else if value := os.Getenv("GLYPH_TLS_INSPECTION_ENABLED"); value != "" &&
		!strings.EqualFold(value, "false") {
		log.Fatal("GLYPH_TLS_INSPECTION_ENABLED must be true or false")
	}
	server := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	metricsAddr := envOrDefault("GLYPH_METRICS_ADDR", "127.0.0.1:9091")
	metricsMux := http.NewServeMux()
	metricsMux.HandleFunc("/metrics", events.ServeMetrics)
	metricsServer := &http.Server{
		Addr:              metricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErr := make(chan error, 2)
	go func() {
		log.Printf("Glyph proxy listening on %s", listenAddr)
		serverErr <- server.ListenAndServe()
	}()
	go func() {
		log.Printf("Glyph metrics listening on %s", metricsAddr)
		serverErr <- metricsServer.ListenAndServe()
	}()

	var serveErr error
	select {
	case serveErr = <-serverErr:
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdown := func(name string, server *http.Server) {
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("%s shutdown failed: %v", name, err)
			if closeErr := server.Close(); closeErr != nil {
				log.Printf("%s close failed: %v", name, closeErr)
			}
		}
	}
	shutdown("proxy", server)
	shutdown("metrics", metricsServer)
	events.Close()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatalf("server stopped: %v", serveErr)
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
