# Glyph Threat Model

## Scope and assumptions

This model covers the localhost-first Docker Compose implementation. It
assumes untrusted upstream networks and potentially compromised client
devices, but does not claim that the local development stack is production
ready.

## Assets and trust boundaries

Assets include user identities and tokens, device posture, policy, traffic
metadata, TLS inspection keys and decrypted traffic, DLP findings, threat
events, and dashboard/event-store data. Trust boundaries are device-to-proxy,
proxy-to-OPA/security/upstream, browser-to-OAuth2 Proxy/control plane, control
plane-to-Keycloak/Kafka, Kafka-to-ClickHouse, resolver-to-upstream DNS, and
host-to-Compose network.

## Threats and mitigations

| Threat | Mitigation and residual risk |
| --- | --- |
| Unauthenticated open proxy | Host mapping binds proxy to `127.0.0.1:8888`. The proxy does not authenticate arbitrary device users; do not expose it to a network. |
| Missing, malformed, or unreachable policy service | OPA defaults to deny and the proxy fails closed on request errors or invalid decisions. |
| Overly broad/tampered policy | Policies are versioned in source, and edits require dashboard administrator identity. Review changes; signed policy distribution is not provided. |
| SSRF, rebinding, or access to private destinations | The sample policy is narrow, but hostname authorization is not a complete IP-range or DNS-rebinding defense. Do not treat the proxy as production-safe. |
| TLS CA theft or inspection abuse | Inspection is disabled by default, CA is generated locally, private cert directory is excluded from source and build contexts, and banking/health sites bypass interception. Operators must protect CA key and decrypted traffic. |
| DLP leakage through logs/events | Card, national-ID-like, and API-key results are masked before return/persistence. Raw content is not put in event records. Validate future fields before adding them to schemas. |
| Malicious files | YARA is included; ClamAV runs only in the `threat-scanning` profile. The service applies request-size limits. Signature freshness and scan unavailability remain operational concerns. |
| Threat feed unavailable or stale | Threat feed is seeded locally and can be refreshed; refresh failures are surfaced. Staleness monitoring/automatic feed scheduling needs production operations. |
| DNS tunnelling/DGA evasion | Resolver rejects suspicious long/high-entropy labels and threat-listed domains. Heuristic false positives and domain-based bypasses remain possible. |
| OIDC, MFA, or session compromise | OAuth2 Proxy uses Keycloak OIDC/PKCE; local operator is required to enroll TOTP. Local Compose uses HTTP and non-secure cookies on loopback; production needs TLS, hardened cookies, recovery controls, and session review. |
| Forged identity headers | The control plane validates the forwarded bearer token through Keycloak userinfo rather than trusting an email header alone. Keep the control-plane port private to the Compose network. |
| Kafka/event pipeline tampering or loss | Only the internal control plane accepts proxy events; ClickHouse ingests from Kafka. Local broker transport is plaintext and single-node; production needs authenticated/encrypted brokers, retention, replication, and alerting. |
| Dashboard or telemetry disclosure | Host ports are loopback-only; dashboard is identity-gated. Local service credentials and HTTP are for development only; production needs TLS, authorization scoping, retention, and audits. |
| ML evasion or false positives | URL scoring provides explainable signals and behavior scoring is advisory. Deterministic OPA policy remains authoritative. |
| Supply-chain compromise | Compose images use explicit tags and CI includes tests, static analysis, and image scanning. Tags are not all immutable digests; production should pin digests and review advisories. |
| Resource exhaustion | Proxy and API impose timeouts/size limits, but local single-node service has no production-grade quota, circuit breaker, HA, or capacity controls. |

## Security invariants

- Host-published services bind to localhost; internal-only services have no
  host-published port.
- OPA and the proxy default to deny/no-forward on policy uncertainty.
- TLS inspection is opt-in and never applies to banking or health bypasses.
- Persistent DLP/event data contains masked values, never raw matched secrets.
- Secrets and generated TLS material are local runtime artifacts, not source
  files or container build inputs.
- ML scores are explainable advisory signals, not a standalone access grant.

## Residual risks

The proxy is not device-authenticated, hostname allowlisting is not a complete
egress boundary, DNS heuristics do not detect every tunnel, and local Kafka,
HTTP OIDC, ClickHouse, and generated credentials are not production hardened.
Do not expose the stack beyond loopback or use it as a production gateway
without a security review and the mitigations above.
