package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type DecisionInput struct {
	Host   string `json:"host"`
	Method string `json:"method"`
	Port   string `json:"port"`
	Scheme string `json:"scheme"`
	User   string `json:"user,omitempty"`
	Device string `json:"device,omitempty"`
}

type Decision struct {
	Allow bool
}

type Authorizer interface {
	Authorize(context.Context, DecisionInput) (Decision, error)
}

type OPAClient struct {
	url    string
	client *http.Client
}

func NewOPAClient(url string, timeout time.Duration) *OPAClient {
	return &OPAClient{
		url: strings.TrimRight(url, "/") + "/v1/data/glyph/authz/allow",
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *OPAClient) Authorize(ctx context.Context, input DecisionInput) (Decision, error) {
	body, err := json.Marshal(struct {
		Input DecisionInput `json:"input"`
	}{Input: input})
	if err != nil {
		return Decision{}, fmt.Errorf("encode OPA input: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Decision{}, fmt.Errorf("create OPA request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("request OPA decision: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("OPA returned HTTP %d", resp.StatusCode)
	}

	var result struct {
		Result *bool `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return Decision{}, fmt.Errorf("decode OPA decision: %w", err)
	}
	if result.Result == nil {
		return Decision{}, fmt.Errorf("OPA response did not contain a boolean result")
	}

	return Decision{Allow: *result.Result}, nil
}
