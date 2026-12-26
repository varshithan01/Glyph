import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { Producer } from "kafkajs";
import { createAppServer, safeEvent, type AppOptions } from "./server.js";
import type { EventReader } from "./clickhouse.js";
import { StateStore } from "./state.js";

function createFakeProducer() {
  const sent: { topic: string; messages: { key: string; value: string }[] }[] = [];
  const producer = {
    send: async (record: { topic: string; messages: { key: string; value: string }[] }) => {
      sent.push(record);
      return [];
    },
  } as unknown as Producer;
  return { producer, sent };
}

async function setup(options: AppOptions = {}) {
  process.env.GLYPH_INTERNAL_TOKEN = "test-internal-token";
  const dir = await mkdtemp(path.join(os.tmpdir(), "glyph-control-"));
  const store = new StateStore(path.join(dir, "state.json"));
  await store.initialize();
  const fake = createFakeProducer();
  const server = createAppServer(fake.producer, store, {
    resolveIdentity: async (req) => {
      const email = req.headers["x-auth-request-email"];
      return typeof email === "string" ? email : null;
    },
    autoScoreBehavior: false,
    ...options,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("server did not bind");
  const base = `http://127.0.0.1:${address.port}`;
  return {
    base,
    store,
    sent: fake.sent,
    close: async () => {
      server.close();
      await once(server, "close");
      await rm(dir, { recursive: true, force: true });
    },
  };
}

test("requires an identity for control-plane API access", async () => {
  const app = await setup();
  try {
    const response = await fetch(`${app.base}/api/policies`);
    assert.equal(response.status, 401);
  } finally {
    await app.close();
  }
});

test("safeEvent preserves YARA rule names and masked DLP detections", () => {
  const result = safeEvent({
    type: "security_detection",
    yara_matches: ["Suspicious_PowerShell_Downloader"],
    yara_rules: ["Credential_Dumping_Indicators"],
    dlp_detections: [{ type: "api_key", masked: "****1234" }],
    reasons: [{ feature: "requests_per_minute", value: 120, baseline_mean: 5 }],
  });
  assert.deepEqual(result.yara_matches, ["Suspicious_PowerShell_Downloader"]);
  assert.deepEqual(result.yara_rules, ["Credential_Dumping_Indicators"]);
  assert.deepEqual(result.dlp_detections, [{ type: "api_key", masked: "****1234" }]);
  assert.equal((result.reasons as { feature: string }[])[0]?.feature, "requests_per_minute");
});

test("serves a persisted deny-by-default policy to authenticated users", async () => {
  const app = await setup();
  try {
    const response = await fetch(`${app.base}/api/policies`, {
      headers: { "X-Auth-Request-Email": "admin@localhost" },
    });
    assert.equal(response.status, 200);
    const body = (await response.json()) as { policy: { allowedHosts: string[] } };
    assert.deepEqual(body.policy.allowedHosts, ["example.com"]);
  } finally {
    await app.close();
  }
});

test("restricts policy changes to administrators and enforces stored user roles/disabled state", async () => {
  const opaUpdates: unknown[] = [];
  const opaServer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    opaUpdates.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    res.writeHead(204);
    res.end();
  });
  opaServer.listen(0, "127.0.0.1");
  await once(opaServer, "listening");
  const opaAddr = opaServer.address();
  if (!opaAddr || typeof opaAddr === "string") throw new Error("opa mock failed");

  const app = await setup({ opaURL: `http://127.0.0.1:${opaAddr.port}` });
  try {
    await app.store.saveUser({ id: "u-admin", email: "boss@example.test", role: "admin", enabled: true });
    await app.store.saveUser({ id: "u-viewer", email: "view@example.test", role: "viewer", enabled: true });
    await app.store.saveUser({ id: "u-off", email: "off@example.test", role: "admin", enabled: false });

    const forbidden = await fetch(`${app.base}/api/policies`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Auth-Request-Email": "view@example.test" },
      body: JSON.stringify({ allowedHosts: ["allowed.example"], blockedHosts: [] }),
    });
    assert.equal(forbidden.status, 403);

    const disabled = await fetch(`${app.base}/api/policies`, {
      headers: { "X-Auth-Request-Email": "off@example.test" },
    });
    assert.equal(disabled.status, 403);

    const updated = await fetch(`${app.base}/api/policies`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Auth-Request-Email": "boss@example.test" },
      body: JSON.stringify({
        allowedHosts: ["allowed.example"],
        blockedHosts: ["bad.example"],
        requireDevicePosture: true,
      }),
    });
    assert.equal(updated.status, 200);
    assert.equal(opaUpdates.length, 1);
    const opaBody = opaUpdates[0] as {
      allowed_hosts: string[];
      disabled_users: string[];
      require_device_posture: boolean;
    };
    assert.deepEqual(opaBody.allowed_hosts, ["allowed.example"]);
    assert.deepEqual(opaBody.disabled_users, ["off@example.test"]);
    assert.equal(opaBody.require_device_posture, true);
    assert.equal(app.sent.some((m) => m.messages.some((msg) => msg.key === "policy_change")), true);

    const deviceRes = await fetch(`${app.base}/api/devices`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Auth-Request-Email": "boss@example.test" },
      body: JSON.stringify({ user: "boss@example.test", hostname: "bad-laptop", posture: "noncompliant" }),
    });
    assert.equal(deviceRes.status, 200);
    assert.deepEqual((opaUpdates[1] as { noncompliant_devices: string[] }).noncompliant_devices, ["bad-laptop"]);
  } finally {
    await app.close();
    opaServer.close();
    await once(opaServer, "close");
  }
});

test("reads events, incidents, and anomalies from configured ClickHouse reader", async () => {
  const reader: EventReader = {
    queryEvents: async () => [{ type: "http", host: "example.com", decision: "allow" }],
    queryIncidents: async () => [{ type: "security_detection", yara_rules: ["Suspicious_PowerShell_Downloader"] }],
    queryAnomalies: async () => [{ type: "behavior_anomaly", user: "alice", anomaly: true }],
  };
  const app = await setup({ eventReader: reader });
  try {
    const eventsRes = await fetch(`${app.base}/api/events?limit=10`, {
      headers: { "X-Auth-Request-Email": "admin@localhost" },
    });
    const eventsBody = (await eventsRes.json()) as { source: string; events: unknown[] };
    assert.equal(eventsBody.source, "clickhouse");
    assert.equal(eventsBody.events.length, 1);

    const incidentsRes = await fetch(`${app.base}/api/incidents`, {
      headers: { "X-Auth-Request-Email": "admin@localhost" },
    });
    const incidentsBody = (await incidentsRes.json()) as { source: string; incidents: unknown[] };
    assert.equal(incidentsBody.source, "clickhouse");
    assert.equal(incidentsBody.incidents.length, 1);

    const anomaliesRes = await fetch(`${app.base}/api/anomalies`, {
      headers: { "X-Auth-Request-Email": "admin@localhost" },
    });
    const anomaliesBody = (await anomaliesRes.json()) as { source: string; anomalies: unknown[] };
    assert.equal(anomaliesBody.source, "clickhouse");
    assert.equal(anomaliesBody.anomalies.length, 1);
  } finally {
    await app.close();
  }
});

test("forwards anomaly scoring requests and protects internal events endpoint", async () => {
  const secServer = createServer(async (req, res) => {
    if (req.url === "/anomalies") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ user: "alice", anomaly: true, reasons: [{ feature: "requests_per_minute", value: 99, baseline_mean: 2 }], baseline_samples: 5 }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  secServer.listen(0, "127.0.0.1");
  await once(secServer, "listening");
  const secAddr = secServer.address();
  if (!secAddr || typeof secAddr === "string") throw new Error("security mock failed");

  const app = await setup({ securityURL: `http://127.0.0.1:${secAddr.port}` });
  try {
    await app.store.saveUser({ id: "u-analyst", email: "analyst@example.test", role: "analyst", enabled: true });
    const unauth = await fetch(`${app.base}/internal/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "http" }),
    });
    assert.equal(unauth.status, 401);

    const accepted = await fetch(`${app.base}/internal/events`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-internal-token",
      },
      body: JSON.stringify({ type: "security_detection", yara_matches: ["Suspicious_Reverse_Shell"] }),
    });
    assert.equal(accepted.status, 202);
    const published = JSON.parse(app.sent[0]!.messages[0]!.value) as { yara_matches: string[] };
    assert.deepEqual(published.yara_matches, ["Suspicious_Reverse_Shell"]);

    const scoreRes = await fetch(`${app.base}/api/anomalies`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Auth-Request-Email": "analyst@example.test" },
      body: JSON.stringify({ user: "alice", features: { requests_per_minute: 99 } }),
    });
    assert.equal(scoreRes.status, 200);
    const scoreBody = (await scoreRes.json()) as { anomaly: boolean };
    assert.equal(scoreBody.anomaly, true);
  } finally {
    await app.close();
    secServer.close();
    await once(secServer, "close");
  }
});
