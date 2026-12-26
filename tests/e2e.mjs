import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { once } from "node:events";
import { createSocket } from "node:dgram";
import { request } from "node:http";
import test from "node:test";

const proxyURL = new URL(process.env.GLYPH_PROXY_URL ?? "http://glyph-proxy:8080");
const dashboardURL = process.env.GLYPH_DASHBOARD_URL ?? "http://oauth2-proxy:4180";
const keycloakURL = process.env.GLYPH_KEYCLOAK_URL ?? "http://keycloak:8080";
const securityURL = process.env.GLYPH_SECURITY_URL ?? "http://security-ml:8090";
const controlPlaneURL = process.env.GLYPH_CONTROL_PLANE_URL ?? "http://control-plane:3000";
const opaURL = process.env.GLYPH_OPA_URL ?? "http://opa:8181";
const token = process.env.GLYPH_INTERNAL_TOKEN ?? "";

function chAuthHeader() {
  const clickhouseUser = process.env.CLICKHOUSE_USER ?? "glyph";
  const clickhousePassword = process.env.CLICKHOUSE_PASSWORD ?? "";
  return `Basic ${Buffer.from(`${clickhouseUser}:${clickhousePassword}`).toString("base64")}`;
}

async function queryClickHouse(sql) {
  const response = await fetch(`http://clickhouse:8123/?query=${encodeURIComponent(sql)}`, {
    headers: { Authorization: chAuthHeader() },
  });
  if (!response.ok) throw new Error(`ClickHouse returned HTTP ${response.status}`);
  return (await response.text()).trim();
}

function proxyRequest(method, target, body) {
  return new Promise((resolve, reject) => {
    const outgoing = request({
      hostname: proxyURL.hostname,
      port: Number(proxyURL.port),
      method,
      path: target,
      headers: body === undefined
        ? {}
        : { "Content-Length": Buffer.byteLength(body), "Content-Type": "text/plain" },
      timeout: 10000,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () =>
        resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf8") }),
      );
    });
    outgoing.on("error", reject);
    outgoing.on("timeout", () => outgoing.destroy(new Error("proxy request timed out")));
    if (body !== undefined) outgoing.write(body);
    outgoing.end();
  });
}

function dnsQuery(name) {
  const labels = name.split(".");
  const question = Buffer.concat([
    ...labels.map((label) => Buffer.concat([Buffer.from([Buffer.byteLength(label)]), Buffer.from(label)])),
    Buffer.from([0, 0, 1, 0, 1]),
  ]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x4711, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  return Buffer.concat([header, question]);
}

async function queryDNS(name) {
  const socket = createSocket("udp4");
  try {
    socket.bind();
    await once(socket, "listening");
    const responsePromise = once(socket, "message");
    socket.send(dnsQuery(name), 5353, "security-ml");
    const [response] = await Promise.race([
      responsePromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error("DNS query timed out")), 5000)),
    ]);
    return response.readUInt16BE(2) & 0x000f;
  } finally {
    socket.close();
  }
}

test("forward proxy allows its configured HTTP destination", async () => {
  const response = await proxyRequest("GET", "http://example.com/");
  assert.equal(response.status, 200);
  assert.match(response.body, /Welcome to nginx/);
});

test("OPA allows decrypted HTTPS HTTP methods and blocks threat hosts", async () => {
  for (const method of ["CONNECT", "GET", "POST"]) {
    const res = await fetch(`${opaURL}/v1/data/glyph/authz/allow`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input: { host: "example.com", method, port: "443", scheme: "https" } }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.result, true, `OPA denied https ${method} for example.com`);
  }
  const blocked = await fetch(`${opaURL}/v1/data/glyph/authz/allow`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input: { host: "phishing.example.test", method: "GET", port: "443", scheme: "https" } }),
  });
  assert.equal((await blocked.json()).result, false);
});

test("forward proxy blocks unlisted and threat-feed destinations", async () => {
  const blocked = await proxyRequest("GET", "http://unlisted.example.test/");
  assert.equal(blocked.status, 403);
  const policy = await fetch(`${opaURL}/v1/data/glyph`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      allowed_hosts: ["example.com", "phishing.example.test"],
      blocked_hosts: ["malware.example.test"],
    }),
  });
  assert.equal(policy.status, 204);
  const threat = await proxyRequest("GET", "http://phishing.example.test/");
  assert.equal(threat.status, 403);
  assert.match(threat.body, /threat intelligence/);
  // Restore baseline policy
  await fetch(`${opaURL}/v1/data/glyph`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      allowed_hosts: ["example.com"],
      blocked_hosts: ["malware.example.test", "phishing.example.test"],
    }),
  });
});

test("proxy DLP and YARA block sensitive uploads and preserve rule names in ClickHouse", async () => {
  const card = await proxyRequest("POST", "http://example.com/card", "4111111111111111");
  assert.equal(card.status, 403);
  assert.doesNotMatch(card.body, /4111111111111111/);
  const malware = await proxyRequest(
    "POST",
    "http://example.com/file",
    "powershell -WindowStyle Hidden DownloadString(url); IEX(script)",
  );
  assert.equal(malware.status, 403);

  for (let attempt = 0; attempt < 30; attempt += 1) {
    const count = await queryClickHouse(
      "SELECT count() FROM glyph.events WHERE position(payload, 'Suspicious_PowerShell_Downloader') > 0",
    );
    if (Number(count) > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  assert.fail("YARA rule name Suspicious_PowerShell_Downloader was not preserved in ClickHouse");
});

test("DNS filter rejects threat-feed and high-entropy tunnel labels", async () => {
  assert.equal(await queryDNS("phishing.example.test"), 5);
  assert.equal(
    await queryDNS("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.example"),
    5,
  );
});

test("dashboard login redirects to the Keycloak OIDC login form", async () => {
  const dashboard = await fetch(`${dashboardURL}/`, { redirect: "manual" });
  assert.equal(dashboard.status, 302);
  const start = await fetch(`${dashboardURL}/oauth2/start`, { redirect: "manual" });
  assert.equal(start.status, 302);
  const authorization = new URL(start.headers.get("location"));
  assert.equal(authorization.hostname, "localhost");
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  const internalAuthorization = new URL(authorization);
  internalAuthorization.host = new URL(keycloakURL).host;
  const login = await fetch(internalAuthorization);
  assert.equal(login.status, 200);
  const html = await login.text();
  assert.match(html, /username/);
  assert.match(html, /Glyph/);
});

test("event pipeline handles ISO and numeric epoch timestamps in ClickHouse", async () => {
  assert.ok(token, "GLYPH_INTERNAL_TOKEN must be configured");
  const epochSeconds = 1766750400.5;
  const accepted = await fetch(`${controlPlaneURL}/internal/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      type: "glyph_e2e_numeric_ts",
      request_id: `e2e-num-${Date.now()}`,
      timestamp: epochSeconds,
    }),
  });
  assert.equal(accepted.status, 202);
  const isoAccepted = await fetch(`${controlPlaneURL}/internal/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      type: "glyph_e2e_pipeline",
      request_id: `e2e-${Date.now()}`,
      timestamp: new Date().toISOString(),
    }),
  });
  assert.equal(isoAccepted.status, 202);

  for (let attempt = 0; attempt < 30; attempt += 1) {
    const isoCount = await queryClickHouse(
      "SELECT count() FROM glyph.events WHERE event_type='glyph_e2e_pipeline'",
    );
    const numYear = await queryClickHouse(
      "SELECT toYear(event_time) FROM glyph.events WHERE event_type='glyph_e2e_numeric_ts' LIMIT 1",
    );
    if (Number(isoCount) > 0 && Number(numYear) === 2025) return;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  assert.fail("Kafka events with ISO and numeric timestamps did not arrive accurately in ClickHouse");
});

test("security anomaly endpoint accepts baseline and detects outlier", async () => {
  const user = `e2e-user-${Date.now()}`;
  for (let i = 0; i < 6; i += 1) {
    const res = await fetch(`${securityURL}/anomalies`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        user,
        features: { requests_per_minute: 2, unique_domains: 2, denied_rate: 0, alerts_per_hour: 0 },
      }),
    });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).anomaly, false);
  }
  const spike = await fetch(`${securityURL}/anomalies`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      user,
      features: { requests_per_minute: 120, unique_domains: 80, denied_rate: 1, alerts_per_hour: 10 },
    }),
  });
  assert.equal(spike.status, 200);
  const body = await spike.json();
  assert.equal(body.anomaly, true);
});

test("OIDC identity provider and protected API are reachable", async () => {
  const metadata = await fetch(`${keycloakURL}/realms/glyph/.well-known/openid-configuration`);
  assert.equal(metadata.status, 200);
  const configuration = await metadata.json();
  assert.equal(configuration.issuer, "http://localhost:8889/realms/glyph");
  const unauthorized = await fetch(`${controlPlaneURL}/api/me`);
  assert.equal(unauthorized.status, 401);
});

test("initial operator must enroll a TOTP factor before accessing the SOC", async () => {
  const realm = await readFile(join("/app", "glyph-realm.template.json"), "utf8");
  const configuration = JSON.parse(realm);
  const operator = configuration.users.find((user) => user.username === "glyph-operator");
  assert.ok(operator);
  assert.ok(operator.requiredActions.includes("CONFIGURE_TOTP"));
  assert.equal(configuration.otpPolicyType, "totp");
});
