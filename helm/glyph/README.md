# Glyph Helm chart

All app services use `ClusterIP` by default; no node ports or public
load-balancers are created. Ingress is disabled by default. For local
validation, expose the UI with `kubectl port-forward` rather than an external
service.

## Prerequisites

- A Kubernetes cluster with a default StorageClass (or an explicit
  `storage.storageClassName`).
- The custom Glyph images built from the repository and made available to the
  cluster. Override `images.*` in a values file for your registry.
- A Kubernetes Secret (default name `glyph-secrets`) created out of band with
  `internal-token`, `oidc-client-secret`, `oauth2-cookie-secret`,
  `keycloak-admin-password`, `glyph-admin-password`, and
  `clickhouse-password` keys. With Helm observability enabled, include
  `grafana-admin-password`. Helm does not create or store credential values.

Configure `external.dashboardURL`, `external.keycloakURL`, and
`admin.email` to match the user-facing URLs and operator identity. The local
Keycloak realm client has localhost-only redirect URIs and origins; edit the
realm template and rebuild the Keycloak image for a different hostname. Use
TLS and secure cookies before exposing any endpoint.

## Install

```sh
helm lint helm/glyph
helm template glyph helm/glyph
helm upgrade --install glyph helm/glyph --namespace glyph --create-namespace -f glyph-values.yaml
kubectl -n glyph port-forward service/glyph-glyph-oauth2-proxy 4180:4180
kubectl -n glyph port-forward service/glyph-glyph-keycloak 8889:8080
```

The chart deploys OPA, Kafka, ClickHouse, Keycloak, OAuth2 Proxy, the Go proxy,
the control plane, and the security/DNS service. `threatScanning.enabled`
adds ClamAV; `observability.enabled` adds Prometheus and Grafana. Persistent
volumes are enabled by default. A single replica for each stateful dependency
is a local/small deployment baseline, not a high-availability architecture.
