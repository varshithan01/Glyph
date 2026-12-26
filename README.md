# Glyph

Glyph is a localhost-first SASE security platform combining a deny-by-default
Go forward proxy and OPA policy engine, an identity-aware SOC dashboard, DNS
filtering, threat scanning, DLP, explainable URL and behavior signals, and a
Kafka-to-ClickHouse event pipeline. The architecture and security boundaries
are described in [docs/architecture.md](docs/architecture.md) and
[docs/threat-model.md](docs/threat-model.md).
<p align="center">
  <img src="glyph_01.png" width="500">
</p>
## Run locally

Requirements: Docker Desktop with Compose, Node.js 22+ and npm for local
dashboard/control-plane development, Go 1.25+ for local proxy development,
and Python 3.12+ for the security service and tests.

Generate random development-only credentials once:

```powershell
.\scripts\bootstrap-local.ps1
```
<p align="center">
  <img src="glyph_05.png" width="500">
</p>

This creates `.env`; it does not overwrite an existing file. `.env`, TLS
private keys, and certificates are excluded from source control and container
build contexts. Do not share `.env` or the generated certificate key.

Build and start the stack:
<p align="center">
  <img src="glyph_03.png" width="700">
</p>

```powershell
docker compose up --build
```

Open the dashboard at <http://localhost:4180>. Sign in through the local
Keycloak realm at <http://localhost:8889>; the local operator is
`glyph-operator`. Its initial password is in the local `.env`. Keycloak requires
TOTP enrollment for the account. The proxy is available only on host loopback:

```powershell
curl.exe --proxy http://127.0.0.1:8888 http://example.com/
curl.exe --proxy http://127.0.0.1:8888 http://example.org/
curl.exe --proxy http://127.0.0.1:8888 https://example.com/
```
<p align="center">
  <img src="glyp_04.png" width="400">
</p>

The initial OPA policy allows only its configured sample destination; the
other requests are denied. HTTPS CONNECT is an opaque tunnel unless TLS
inspection is explicitly enabled. Proxy events are JSON Lines on stdout.

Services published to the host bind to `127.0.0.1`: dashboard `4180`,
Keycloak `8889`, proxy `8888`, DNS `${GLYPH_DNS_PORT:-15353}/udp` (forwarding
to container UDP `5353`), and ClickHouse HTTP `8123`. Prometheus `9090` and
Grafana `3001` are available with the `observability` profile. OPA, Kafka, the
security API, and control plane are internal to the Compose network.

## Kubernetes (Helm)
<p align="center">
  <img src="glyph_06.png" width="700">
</p>
The chart is in `helm/glyph`; all services are `ClusterIP` by default. Build
the custom images for your registry and configure their image references in a
values file. Create the Kubernetes Secret `glyph-secrets` out of band with
keys `internal-token`, `oidc-client-secret`, `oauth2-cookie-secret`,
`keycloak-admin-password`, `glyph-admin-password`, and `clickhouse-password`.
When enabling Helm observability, add `grafana-admin-password`.

Configure `external.dashboardURL` and `external.keycloakURL` to the TLS URLs
your users will use before enabling an Ingress; also configure the Keycloak
redirect URL/allowed origins in the realm client template for that hostname.
Ingress is disabled by default. For a local cluster, keep services internal
and use `kubectl port-forward` for the dashboard and Keycloak. This does not
make the chart production-hardened; review storage, TLS, secrets, network
policies, and scaling before deployment.

Optional Helm features are set in values:

```yaml
threatScanning:
  enabled: true
observability:
  enabled: true
```

## Optional services and TLS inspection

```powershell
docker compose --profile threat-scanning up --build
docker compose --profile observability up --build
docker compose --profile dev-mail up --build
```

ClamAV runs under `threat-scanning` (set `CLAMAV_ENABLED=true` in `.env` when
enabling it); the other profiles add Prometheus/Grafana and Mailpit. YARA
scanning and threat feed checks are part of the security service. The local
filtering resolver is available at `127.0.0.1:15353/udp` (configurable via
`GLYPH_DNS_PORT`).

TLS inspection is disabled by default. To opt in, set
`GLYPH_TLS_INSPECTION_ENABLED=true` in `.env`, then recreate the proxy. The Go
proxy creates a local CA under `certs/`; trust `certs/ca.crt` only on devices
you control, and protect and rotate `certs/ca.key`. Banking and health
destinations bypass inspection. Never commit, publish, or distribute the
private key.

## Tests

From the repository root:

```powershell
npm test --workspaces --if-present
.\.venv\Scripts\python.exe -m unittest discover -s security -p "test_*.py" -v
go test -race ./...
go vet ./...
opa test opa
docker compose config --quiet
```

The Python virtual environment and dependencies can be set up with:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r security\requirements.txt
```

With Docker available, run the end-to-end checks against the local stack:

```powershell
docker compose --profile e2e run --build --rm e2e
```

See [docs/phased-plan.md](docs/phased-plan.md) for delivered scope,
[docs/STATUS.md](docs/STATUS.md) for verification status and out-of-scope
production items, and [docs/threat-model.md](docs/threat-model.md) for trust
boundaries. The Compose deployment is for local development, not a
production-ready internet-facing proxy.
