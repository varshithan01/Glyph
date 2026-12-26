# Glyph Architecture

Glyph is a modular, deny-by-default SASE platform. This document describes
the current local implementation and its trust boundaries. The local Compose
stack is for development and validation, not internet-facing production use.

## System context

```text
User/device
  |                         +--> Keycloak (OIDC, TOTP MFA)
  +--> Go forward proxy <-->| OPA (default deny)
  |        |                +--> Python security service
  |        |                      |-- threat feeds, YARA, optional ClamAV
  |        |                      |-- DLP and explainable ML signals
  |        |                      +-- filtering DNS resolver
  |        +--> sanitized events --> Node/TypeScript control plane --> Kafka
  |                                                                  |
  +--> OAuth2 Proxy --> control plane / React SOC dashboard          +--> ClickHouse
                                                                        |
Prometheus <--- proxy, security, control plane -------------------------+
     +--> Grafana
```

## Components

- **Go data plane (`cmd/glyph-proxy`, `internal/proxy`):** HTTP forward proxy
  and HTTPS CONNECT gateway. It obtains an OPA decision before forwarding,
  checks the security service for threats and sensitive content, and emits
  metadata-only JSON events. Proxy requests are capped and upstream
  connections time out. Host-side access is published on `127.0.0.1:8888`.
- **OPA (`opa/`):** versioned Rego policy and data. Its default decision is
  deny; only explicit allow rules permit traffic. The proxy fails closed on
  timeouts, non-success responses, and invalid decisions.
- **TLS inspection:** off by default. When opted in, the proxy generates a
  local CA and leaf certificates at runtime. Banking and health domains are
  excluded from inspection. The CA key lives in the ignored local `certs/`
  directory and is not copied into the proxy image.
- **Control plane (`control-plane/`):** Node.js/TypeScript API for policy,
  user, device-posture, event, and scanning operations. Policy updates are
  persisted and propagated to OPA. Event fields are validated before
  publishing to Kafka.
- **Identity-aware dashboard:** OAuth2 Proxy fronts the control plane and
  React SOC dashboard, delegating OIDC to Keycloak. The seeded local operator
  must enroll TOTP. The control plane validates the bearer access token using
  Keycloak userinfo; it does not rely on an identity header alone.
- **Security service (`security/`):** Python API for threat-feed checks,
  YARA/optional ClamAV scanning, masked DLP detections, explainable phishing
  URL scoring, and user behavior anomaly signals. Raw DLP matches are not
  returned or written to event records.
- **DNS resolver:** local UDP filtering resolver rejects feed-listed hosts and
  high-entropy or oversized labels that may indicate tunnelling. Safe queries
  are forwarded to the configured upstream.
- **Event store:** the control plane publishes sanitized traffic and detection
  events to Kafka. ClickHouse consumes the topic through a Kafka Engine table
  and materialized view.
- **SOC and observability:** the React UI displays traffic, alerts, incidents,
  policies, users/devices, and security actions. The proxy, control plane, and
  security service expose Prometheus metrics; Grafana is an optional profile.

## Request and event flows

1. The proxy extracts the destination and asks OPA for authorization. A deny,
   timeout, or invalid OPA response prevents forwarding.
2. On allowed traffic, it checks threat intelligence; HTTP bodies are scanned
   under the configured size cap before they are sent upstream. An opt-in TLS
   inspection session decrypts and handles HTTPS requests through the same
   policy and scanning path, except for explicit bypass domains.
3. Proxy events include the request ID, destination host, action, policy
   outcome, status, duration, and masked detection results. They exclude
   credentials, URL paths/query strings, headers, and raw request content.
4. The control plane sends events to Kafka; ClickHouse materializes the event
   table for SOC queries. Security detections use the same internal event API.
5. OIDC login and MFA occur at Keycloak via OAuth2 Proxy before the dashboard
   and administrative API are served.

## Local deployment and secrets

Host-published ports are bound to loopback. OPA, Kafka, the security API, and
the control plane have no host port mapping. Optional Compose profiles are
`threat-scanning`, `observability`, `dev-mail`, and `e2e`. Local random
credentials are generated in `.env`; private keys/certificates are ignored by
Git and excluded from Docker build contexts. Do not reuse development
credentials in production.

Production requires a separate design review for user/device authentication
to the forward proxy, egress/IP protections, durable and authenticated event
transport, secret management, retention controls, high availability, and
Kubernetes network policies. See [threat-model.md](./threat-model.md) and
[phased-plan.md](./phased-plan.md).
