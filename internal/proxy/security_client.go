package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type SecurityClient struct {
	baseURL   string
	eventsURL string
	token     string
	client    *http.Client
}

type SecurityService interface {
	CheckHost(context.Context, string) (bool, error)
	Scan(context.Context, []byte) (ScanResult, error)
}

type MaskedDetection struct {
	Type   string `json:"type"`
	Masked string `json:"masked"`
}

type ScanResult struct {
	DLP         []MaskedDetection `json:"dlp"`
	YARAMatches []string          `json:"yara_matches"`
	ClamAV      string            `json:"clamav"`
	Malware     string            `json:"malware,omitempty"`
	Blocked     bool              `json:"blocked"`
}

func NewSecurityClient(baseURL, eventsURL, token string) *SecurityClient {
	return &SecurityClient{
		baseURL:   strings.TrimRight(baseURL, "/"),
		eventsURL: strings.TrimRight(eventsURL, "/"),
		token:     token,
		client:    &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *SecurityClient) PublishEvent(event Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode proxy event: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.eventsURL+"/internal/events", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create event-publish request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.authorize(req)
	var result struct {
		Accepted bool `json:"accepted"`
	}
	if err := c.doJSON(req, http.StatusAccepted, &result); err != nil {
		return err
	}
	if !result.Accepted {
		return fmt.Errorf("event pipeline did not accept proxy event")
	}
	return nil
}

func (c *SecurityClient) CheckHost(ctx context.Context, host string) (bool, error) {
	endpoint := c.baseURL + "/threat/check?host=" + url.QueryEscape(host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, fmt.Errorf("create threat-check request: %w", err)
	}
	c.authorize(req)
	var result struct {
		Blocked *bool `json:"blocked"`
	}
	if err := c.doJSON(req, http.StatusOK, &result); err != nil {
		return false, err
	}
	if result.Blocked == nil {
		return false, fmt.Errorf("security service omitted the threat decision")
	}
	return *result.Blocked, nil
}

func (c *SecurityClient) Scan(ctx context.Context, payload []byte) (ScanResult, error) {
	body, err := json.Marshal(struct {
		ContentBase64 string `json:"content_base64"`
	}{ContentBase64: base64.StdEncoding.EncodeToString(payload)})
	if err != nil {
		return ScanResult{}, fmt.Errorf("encode security scan request: %w", err)
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/scan",
		bytes.NewReader(body),
	)
	if err != nil {
		return ScanResult{}, fmt.Errorf("create security scan request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.authorize(req)
	var result ScanResult
	if err := c.doJSON(req, http.StatusOK, &result); err != nil {
		return ScanResult{}, err
	}
	return result, nil
}

func (c *SecurityClient) authorize(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.token)
}

func (c *SecurityClient) doJSON(req *http.Request, acceptedStatus int, result any) error {
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("request security service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != acceptedStatus {
		return fmt.Errorf("security service returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		return fmt.Errorf("decode security service response: %w", err)
	}
	return nil
}
