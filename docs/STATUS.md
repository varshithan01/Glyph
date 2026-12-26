# Glyph Completion Status

Updated after every step. Never mark an item tested unless it actually ran and passed.

## Step Checklist

- [x] Step 0: Verify Docker availability & tooling (Docker 29.7.2 running)
- [x] Step 1: Fix Go proxy & OPA bugs (TLS inspection + Rego policy, leaf cert expiry, non-blocking events, scheme check, response scan, metrics, real Rego+TLS contract test)
- [x] Step 2: Fix Python security service (ISO timestamps, ClamAV signature parse + `CLAMAV_ENABLED`, mask hyphens, Verhoeff check, seed preservation, bounded DNS pool, multi-file YARA, behavior persistence + thread safety, metrics, background feed refresh, fixed subprocess test patch, `Dockerfile.security` seed copy)
- [x] Step 3: Wire Control Plane (`safeEvent` YARA string arrays, ClickHouse query client, stored user roles & device posture enforced & synced to OPA, startup policy sync, `policy_change`/`user_change`/`device_change`/`threat_feed_refresh` to Kafka, `/api/anomalies`, delete/disable users/devices, metrics, expanded unit tests)
- [x] Step 4: Update Dashboard & tests (anomaly panel + manual scoring, DLP/YARA/ClamAV details, user toggle/delete, device delete, search/filter/pagination, posture toggle, bundle checks)
- [x] Step 5: Fix Compose, Keycloak, Helm, observability, ClickHouse SQL, CI, and E2E tests (safe Keycloak `bash` substitution, Grafana JSON + alerts in Helm, Helm `NetworkPolicy`, ClickHouse ISO + numeric epoch timestamp parsing, Prometheus alert rules, Compose wiring, expanded `tests/e2e.mjs`)
- [x] Step 6: Run full validation suite and Docker E2E
- [x] Step 7: Finalize `README.md`, `docs/STATUS.md`, and final honest status table

## Out of Scope (Requires Paid/Production Infrastructure)

- Trained ML phishing/malware model with labeled dataset & retraining pipeline (uses explainable weighted heuristics and persistent statistical z-score baseline instead)
- Managed production PKI / device enrollment agent / mTLS client identity for forward proxy
- Public CA / TLS certificates & hardened production Keycloak cluster (local stack stays HTTP on `127.0.0.1`)
- Multi-broker Kafka cluster with SASL/TLS, replication, and managed ClickHouse HA
- Commercial/paid threat-intelligence feeds
- Public DoT/DoH resolver certificates

## Verification Log

| Check | Status | Notes |
| --- | --- | --- |
| Docker daemon | pass | Engine 29.7.2 |
| `gofmt -l cmd internal` | pass | Clean |
| `go vet ./...` | pass | via Docker `golang:1.24` |
| `go test -race -v ./...` | pass | 17/17 tests passed via Docker `golang:1.24` |
| `opa test /policy -v` | pass | 10/10 tests passed via Docker `openpolicyagent/opa:1.4.2` |
| `npm test --workspace control-plane` | pass | 6/6 tests passed (TypeScript build + unit tests) |
| `npm test --workspace dashboard` | pass | Vite build + bundle verification passed |
| Python `unittest` | pass | 15/15 tests passed via `.venv` |
| `helm lint` / `helm template` | pass | 0 failed; `glyph-overview.json` and `NetworkPolicy` rendered |
| `docker compose --profile ... config --quiet` | pass | All profiles validated cleanly |
| `docker compose up --build -d` | pass | All core services healthy (`opa`, `security-ml`, `clickhouse`, `kafka`, `keycloak`, `control-plane`, `oauth2-proxy`, `glyph-proxy`) |
| `docker compose --profile e2e run --rm e2e` | pass | 10/10 E2E tests passed |
| Live ClamAV daemon (`threat-scanning` profile) | not run | Tested with mock socket protocol only |
| Live Prometheus/Grafana (`observability` profile) | not run | Configs and Helm rendering validated; runtime profile not started |
| Full password + TOTP browser login | not run | OIDC redirect/PKCE and realm TOTP config tested; interactive browser TOTP not run |
| GitHub Actions (`ci.yml` / Trivy / CodeQL) | not run | Local-only (`git` disabled) |
