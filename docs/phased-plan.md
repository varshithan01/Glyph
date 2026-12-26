# Glyph Delivery Plan

The original phase-by-phase approval gate was superseded by the request to
complete the platform continuously. This document records the implementation
sequence and current evidence; it does not imply features passed tests that
have not been run.

## Phase 1 — Forward proxy, policy, and logs

**Delivered:** Go HTTP/HTTPS proxy, fail-closed OPA client, deny-by-default
policy, request metadata events, localhost-only host mapping on port 8888.

**Validation:** Go unit tests and vet; Compose parsing. (Re-run current Go
checks before release.)

## Phase 2 — Control plane and identity

**Delivered:** TypeScript API for policies/users/device posture, persisted
state, OPA policy synchronization, OAuth2 Proxy, Keycloak realm and TOTP MFA
configuration, role-protected dashboard/API.

**Validation:** Control-plane unit tests and TypeScript builds. Full
password-plus-TOTP browser login and Docker integration depend on Docker
Engine.

## Phase 3 — DNS and threat protection

**Delivered:** local DNS filtering, feed-based host matching, DNS tunnelling
heuristics, URLHaus feed refresh, YARA scanning, optional ClamAV profile.

**Validation:** Python unit/integration tests for DNS, feed matching, YARA,
and ClamAV protocol. Compose runtime testing requires Docker Engine.

## Phase 4 — DLP and TLS inspection

**Delivered:** masked card, Aadhaar-like number, and API-key detections;
runtime-generated opt-in local CA; banking and health bypasses.

**Validation:** DLP masking tests and Go TLS-inspector unit tests. Inspect-off
default and bypass behavior must be confirmed by the current Go test suite.

## Phase 5 — Explainable ML signals

**Delivered:** phishing URL scoring with feature reasons and per-user behavior
anomaly scoring in the Python service.

**Validation:** Python reason, label, and anomaly tests. Models are advisory,
deterministic policy remains authoritative.

## Phase 6 — Event pipeline and SOC

**Delivered:** sanitized event API, Kafka publication, ClickHouse Kafka Engine
and materialized view, React dashboard for traffic, alerts, incidents,
policies, users/devices, URL scoring and scans, Prometheus metrics, Grafana
profile.

**Validation:** dashboard bundle and Node API tests. End-to-end Kafka to
ClickHouse and dashboard identity flows are defined in `tests/e2e.mjs` and
require Docker Engine to execute.

## Phase 7 — Packaging and supply chain

**Delivered:** multi-service Compose with local-only host ports and optional
profiles, Helm chart, GitHub Actions workflow for tests/SAST/image scanning,
local random-secret bootstrap, and this documentation.

**Validation:** Compose configuration and local unit/build checks. Helm
rendering, CI execution, image scanning, and runtime E2E are pending available
tooling/registry access.

## Current completion gate

The implementation is not complete until final Go, Python, Node, OPA, Helm,
Compose, and E2E checks have been run and their results recorded. Docker
Engine, Go, OPA, Helm, and GitHub CLI availability may constrain local
validation. No GitHub repository, commit, or push is created without the
user's separate explicit confirmation.
