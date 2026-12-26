package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const defaultEventQueueSize = 1024

type Event struct {
	Timestamp  time.Time         `json:"timestamp"`
	RequestID  string            `json:"request_id"`
	ClientIP   string            `json:"client_ip"`
	User       string            `json:"user,omitempty"`
	Device     string            `json:"device,omitempty"`
	Action     string            `json:"action"`
	Host       string            `json:"host"`
	Method     string            `json:"method"`
	Decision   string            `json:"decision"`
	Reason     string            `json:"reason"`
	StatusCode int               `json:"status_code"`
	DurationMS int64             `json:"duration_ms"`
	DLP        []MaskedDetection `json:"dlp_detections,omitempty"`
	YARA       []string          `json:"yara_matches,omitempty"`
	ClamAV     string            `json:"clamav,omitempty"`
	Malware    string            `json:"malware,omitempty"`
}

type EventLogger struct {
	mu            sync.Mutex
	encoder       *json.Encoder
	sink          func(Event) error
	queue         chan Event
	workerDone    chan struct{}
	queueSize     int
	allowed       atomic.Uint64
	denied        atomic.Uint64
	dropped       atomic.Uint64
	sinkErrors    atomic.Uint64
	responseScans atomic.Uint64
	durationSumMS atomic.Uint64
	durationCount atomic.Uint64
	reasonsMu     sync.Mutex
	reasons       map[string]uint64
}

func NewEventLogger(dst io.Writer) *EventLogger {
	return &EventLogger{
		encoder:   json.NewEncoder(dst),
		queueSize: defaultEventQueueSize,
		reasons:   make(map[string]uint64),
	}
}

func (l *EventLogger) SetSink(sink func(Event) error) {
	l.mu.Lock()
	oldQueue := l.queue
	oldDone := l.workerDone
	if oldQueue != nil {
		close(oldQueue)
		l.queue = nil
		l.workerDone = nil
	}
	l.sink = sink
	l.mu.Unlock()
	if oldDone != nil {
		<-oldDone
	}
	if sink == nil {
		return
	}
	l.mu.Lock()
	size := l.queueSize
	if size <= 0 {
		size = defaultEventQueueSize
	}
	queue := make(chan Event, size)
	done := make(chan struct{})
	l.queue = queue
	l.workerDone = done
	l.mu.Unlock()
	go func() {
		defer close(done)
		for event := range queue {
			if err := sink(event); err != nil {
				l.sinkErrors.Add(1)
				log.Printf("publish proxy event: %v", err)
			}
		}
	}()
}

func (l *EventLogger) Close() {
	l.mu.Lock()
	queue := l.queue
	done := l.workerDone
	l.queue = nil
	l.workerDone = nil
	l.mu.Unlock()
	if queue != nil {
		close(queue)
	}
	if done != nil {
		<-done
	}
}

func (l *EventLogger) RecordResponseScan() {
	l.responseScans.Add(1)
}

func (l *EventLogger) Write(event Event) {
	if event.Decision == "allow" {
		l.allowed.Add(1)
	} else if event.Decision == "deny" {
		l.denied.Add(1)
	}
	if event.DurationMS >= 0 {
		l.durationSumMS.Add(uint64(event.DurationMS))
		l.durationCount.Add(1)
	}
	if event.Reason != "" {
		l.reasonsMu.Lock()
		l.reasons[event.Reason]++
		l.reasonsMu.Unlock()
	}

	l.mu.Lock()
	err := l.encoder.Encode(event)
	queue := l.queue
	l.mu.Unlock()
	if err != nil {
		log.Printf("write proxy event: %v", err)
	}
	if queue != nil {
		select {
		case queue <- event:
		default:
			l.dropped.Add(1)
		}
	}
}

func (l *EventLogger) ServeMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	durationSeconds := float64(l.durationSumMS.Load()) / 1000.0
	_, _ = fmt.Fprintf(
		w,
		"glyph_proxy_decisions_total{decision=\"allow\"} %d\n"+
			"glyph_proxy_decisions_total{decision=\"deny\"} %d\n"+
			"glyph_proxy_events_dropped_total %d\n"+
			"glyph_proxy_event_sink_errors_total %d\n"+
			"glyph_proxy_response_scans_total %d\n"+
			"glyph_proxy_request_duration_seconds_sum %.6f\n"+
			"glyph_proxy_request_duration_seconds_count %d\n",
		l.allowed.Load(),
		l.denied.Load(),
		l.dropped.Load(),
		l.sinkErrors.Load(),
		l.responseScans.Load(),
		durationSeconds,
		l.durationCount.Load(),
	)
	l.reasonsMu.Lock()
	defer l.reasonsMu.Unlock()
	for reason, count := range l.reasons {
		_, _ = fmt.Fprintf(w, "glyph_proxy_events_by_reason_total{reason=%q} %d\n", reason, count)
	}
}

func newRequestID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate request ID: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}
