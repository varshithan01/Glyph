import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { access } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Kafka, logLevel, type Producer } from "kafkajs";
import { ClickHouseClient, type EventReader } from "./clickhouse.js";
import { StateStore, type Device, type Policy, type User } from "./state.js";

const port = Number(process.env.CONTROL_PLANE_PORT ?? 3000);
const stateFile = process.env.STATE_FILE ?? "/data/state.json";
const kafkaBrokers = (process.env.KAFKA_BROKERS ?? "kafka:9092").split(",");
const eventsToken = process.env.GLYPH_INTERNAL_TOKEN ?? "";
const adminEmails = new Set(
  (process.env.ADMIN_EMAILS ?? "")
    .split(",")
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean),
);
const defaultOpaURL = process.env.OPA_URL ?? "http://opa:8181";
const defaultSecurityURL = process.env.SECURITY_SERVICE_URL ?? "http://security-ml:8090";
const keycloakUserinfoURL =
  process.env.KEYCLOAK_USERINFO_URL ??
  "http://127.0.0.1:8889/realms/glyph/protocol/openid-connect/userinfo";
const clickhouseURL = process.env.CLICKHOUSE_URL ?? "";
const clickhouseUser = process.env.CLICKHOUSE_USER ?? "glyph";
const clickhousePassword = process.env.CLICKHOUSE_PASSWORD ?? "";
const dashboardDir = path.resolve(process.env.DASHBOARD_DIR ?? "../dashboard/dist");
const maxBodyBytes = 1024 * 1024;

let requestsTotal = 0;
let eventsPublishedTotal = 0;
let eventsErrorsTotal = 0;
let clickhouseErrorsTotal = 0;
let opaSyncErrorsTotal = 0;
const requestsByStatus = new Map<number, number>();

export interface AppOptions {
  opaURL?: string;
  securityURL?: string;
  internalToken?: string;
  eventReader?: EventReader | null;
  resolveIdentity?: IdentityResolver;
  autoScoreBehavior?: boolean;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

type IdentityResolver = (req: IncomingMessage) => Promise<string | null>;

interface TrafficSample {
  timestamp: number;
  host: string;
  denied: boolean;
  alert: boolean;
}

class BehaviorTracker {
  private readonly buckets = new Map<string, TrafficSample[]>();

  record(actor: string, event: Record<string, unknown>): {
    requests_per_minute: number;
    unique_domains: number;
    denied_rate: number;
    alerts_per_hour: number;
  } | null {
    if (!actor) return null;
    const now = Date.now();
    const hourAgo = now - 60 * 60 * 1000;
    const minuteAgo = now - 60 * 1000;
    const existing = (this.buckets.get(actor) ?? []).filter((entry) => entry.timestamp >= hourAgo);
    const eventType = String(event.type ?? "");
    existing.push({
      timestamp: now,
      host: String(event.host ?? ""),
      denied: String(event.decision ?? "") === "deny",
      alert: ["security_detection", "dns_detection"].includes(eventType) ||
        (Array.isArray(event.dlp_detections) && event.dlp_detections.length > 0) ||
        (Array.isArray(event.yara_matches) && event.yara_matches.length > 0),
    });
    if (existing.length > 500) existing.splice(0, existing.length - 500);
    this.buckets.set(actor, existing);

    const recentMinute = existing.filter((entry) => entry.timestamp >= minuteAgo);
    const uniqueDomains = new Set(recentMinute.map((entry) => entry.host).filter(Boolean)).size;
    const deniedCount = recentMinute.filter((entry) => entry.denied).length;
    const alertsHour = existing.filter((entry) => entry.alert).length;
    return {
      requests_per_minute: recentMinute.length,
      unique_domains: uniqueDomains,
      denied_rate: recentMinute.length ? Number((deniedCount / recentMinute.length).toFixed(3)) : 0,
      alerts_per_hour: alertsHour,
    };
  }
}

function json(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(payload);
}

async function readJSON(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > maxBodyBytes) throw new Error("request body exceeds the size limit");
    chunks.push(buffer);
  }
  const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("request body must be a JSON object");
  }
  return value as Record<string, unknown>;
}

function resolveUserAccess(
  email: string,
  stateStore: StateStore,
): { allowed: boolean; role: User["role"]; admin: boolean; analyst: boolean } {
  const normalized = email.trim().toLowerCase();
  const stored = stateStore.users().find((entry) => entry.email.toLowerCase() === normalized);
  if (stored) {
    if (!stored.enabled) {
      return { allowed: false, role: stored.role, admin: false, analyst: false };
    }
    const isAdmin = stored.role === "admin";
    return {
      allowed: true,
      role: stored.role,
      admin: isAdmin,
      analyst: isAdmin || stored.role === "analyst",
    };
  }
  const isBootstrapAdmin = adminEmails.has(normalized);
  return {
    allowed: true,
    role: isBootstrapAdmin ? "admin" : "viewer",
    admin: isBootstrapAdmin,
    analyst: isBootstrapAdmin,
  };
}

async function verifyIdentity(req: IncomingMessage): Promise<string | null> {
  const token = req.headers["x-auth-request-access-token"];
  if (typeof token !== "string" || !token) return null;
  let response: Response;
  try {
    response = await fetch(keycloakUserinfoURL, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(3000),
    });
  } catch (error) {
    throw new HttpError(
      503,
      `Keycloak identity verification failed: ${
        error instanceof Error ? error.message : "upstream unavailable"
      }`,
    );
  }
  if (response.status === 401 || response.status === 403) return null;
  if (!response.ok) throw new HttpError(503, `Keycloak returned HTTP ${response.status}`);
  const profile: unknown = await response.json();
  if (typeof profile !== "object" || profile === null || !("email" in profile)) return null;
  const email = profile.email;
  if (typeof email !== "string" || !email.trim()) return null;
  return email.trim().toLowerCase();
}

function hostList(value: unknown, name: string): string[] {
  if (!Array.isArray(value) || value.length > 5000) {
    throw new Error(`${name} must be an array of at most 5000 host names`);
  }
  return [...new Set(
    value.map((host) => {
      if (typeof host !== "string") throw new Error(`${name} values must be strings`);
      const normalized = host.trim().toLowerCase().replace(/\.$/, "");
      if (
        normalized.length > 253 ||
        !normalized.includes(".") ||
        normalized.split(".").some(
          (label) => !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
        )
      ) {
        throw new Error(`invalid host name in ${name}`);
      }
      return normalized;
    }),
  )];
}

export function safeEvent(event: Record<string, unknown>): Record<string, unknown> {
  const fields = [
    "type", "timestamp", "ingestedAt", "request_id", "client_ip", "action",
    "host", "hostname", "method", "decision", "reason", "status_code", "duration_ms",
    "dlp_detections", "dlp", "yara_matches", "yara_rules", "clamav", "malware",
    "detections", "user", "device", "anomaly", "reasons", "baseline_samples",
    "allowedHosts", "blockedHosts", "loaded_hosts", "role", "enabled", "posture",
  ];
  const stringArrayFields = new Set(["yara_matches", "yara_rules", "allowedHosts", "blockedHosts"]);
  const dlpArrayFields = new Set(["dlp", "dlp_detections", "detections"]);

  const safe: Record<string, unknown> = {};
  for (const field of fields) {
    const value = event[field];
    if (
      value === null ||
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      safe[field] = value;
    } else if (Array.isArray(value)) {
      if (stringArrayFields.has(field)) {
        safe[field] = value.filter((entry): entry is string => typeof entry === "string");
      } else if (dlpArrayFields.has(field)) {
        safe[field] = value
          .filter((entry): entry is Record<string, unknown> =>
            typeof entry === "object" && entry !== null && !Array.isArray(entry),
          )
          .map((item) => ({
            type: typeof item.type === "string" ? item.type : "unknown",
            masked: typeof item.masked === "string" ? item.masked : "",
          }));
      } else if (field === "reasons") {
        safe[field] = value.map((entry) => {
          if (typeof entry === "string") return entry;
          if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return null;
          const item = entry as Record<string, unknown>;
          return {
            feature: typeof item.feature === "string" ? item.feature : "unknown",
            value: typeof item.value === "number" ? item.value : null,
            baseline_mean: typeof item.baseline_mean === "number" ? item.baseline_mean : null,
            weight: typeof item.weight === "number" ? item.weight : null,
          };
        }).filter((entry) => entry !== null);
      }
    }
  }
  return safe;
}

export function buildOPAData(stateStore: StateStore, policyOverride?: Policy) {
  const policy = policyOverride ?? stateStore.policy();
  const disabledUsers = stateStore
    .users()
    .filter((entry) => !entry.enabled)
    .map((entry) => entry.email.toLowerCase());
  const noncompliantDevices = stateStore
    .devices()
    .filter((entry) => entry.posture === "noncompliant")
    .map((entry) => entry.hostname.toLowerCase());
  const compliantDevices = stateStore
    .devices()
    .filter((entry) => entry.posture === "compliant")
    .map((entry) => entry.hostname.toLowerCase());
  return {
    allowed_hosts: policy.allowedHosts,
    blocked_hosts: policy.blockedHosts,
    disabled_users: [...new Set(disabledUsers)],
    noncompliant_devices: [...new Set(noncompliantDevices)],
    compliant_devices: [...new Set(compliantDevices)],
    require_device_posture: Boolean(policy.requireDevicePosture),
  };
}

async function syncOPA(opaURL: string, stateStore: StateStore, policyOverride?: Policy): Promise<void> {
  const payload = buildOPAData(stateStore, policyOverride);
  try {
    const response = await fetch(`${opaURL.replace(/\/+$/, "")}/v1/data/glyph`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) {
      opaSyncErrorsTotal += 1;
      throw new HttpError(503, `OPA rejected policy with HTTP ${response.status}`);
    }
  } catch (error) {
    if (!(error instanceof HttpError)) opaSyncErrorsTotal += 1;
    throw error;
  }
}

async function publishEvent(
  eventProducer: Producer,
  stateStore: StateStore,
  event: Record<string, unknown>,
): Promise<void> {
  const normalized = safeEvent(event);
  if (!normalized.timestamp) normalized.timestamp = new Date().toISOString();
  normalized.ingestedAt = new Date().toISOString();
  const value = JSON.stringify(normalized);
  try {
    await eventProducer.send({
      topic: "glyph.events",
      messages: [{ key: String(normalized.type ?? normalized.action ?? "event"), value }],
    });
    eventsPublishedTotal += 1;
  } catch (error) {
    eventsErrorsTotal += 1;
    throw error;
  }
  await stateStore.saveEvent(normalized);
}

async function staticFile(res: ServerResponse, pathname: string): Promise<void> {
  const requested = pathname === "/" ? "index.html" : pathname.slice(1);
  const resolved = path.resolve(dashboardDir, requested);
  if (!resolved.startsWith(`${dashboardDir}${path.sep}`) && resolved !== path.join(dashboardDir, "index.html")) {
    json(res, 404, { error: "not_found" });
    return;
  }
  const contentTypes: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
  };
  try {
    await access(resolved);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    if (pathname !== "/") {
      json(res, 404, { error: "not_found" });
      return;
    }
    json(res, 503, { error: "dashboard bundle is not built" });
    return;
  }
  res.writeHead(200, {
    "Content-Type": contentTypes[path.extname(resolved)] ?? "application/octet-stream",
    "Cache-Control": pathname === "/" ? "no-store" : "public, max-age=300",
    "X-Content-Type-Options": "nosniff",
  });
  createReadStream(resolved).pipe(res);
}

function renderMetrics(hasClickHouse: boolean): string {
  const lines = [
    `glyph_control_plane_requests_total ${requestsTotal}`,
    `glyph_control_plane_events_published_total ${eventsPublishedTotal}`,
    `glyph_control_plane_events_errors_total ${eventsErrorsTotal}`,
    `glyph_control_plane_clickhouse_errors_total ${clickhouseErrorsTotal}`,
    `glyph_control_plane_opa_sync_errors_total ${opaSyncErrorsTotal}`,
    `glyph_control_plane_clickhouse_configured ${hasClickHouse ? 1 : 0}`,
  ];
  for (const [status, count] of requestsByStatus.entries()) {
    lines.push(`glyph_control_plane_http_requests_total{status="${status}"} ${count}`);
  }
  return `${lines.join("\n")}\n`;
}

async function handle(
  req: IncomingMessage,
  res: ServerResponse,
  eventProducer: Producer,
  stateStore: StateStore,
  resolveIdentity: IdentityResolver,
  opaURL: string,
  securityURL: string,
  internalToken: string,
  eventReader: EventReader | null,
  behaviorTracker: BehaviorTracker,
  autoScoreBehavior: boolean,
): Promise<void> {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  if (url.pathname === "/health") {
    json(res, 200, { status: "ok", clickhouse: Boolean(eventReader) });
    return;
  }
  if (url.pathname === "/metrics") {
    res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4" });
    res.end(renderMetrics(Boolean(eventReader)));
    return;
  }
  if (url.pathname === "/internal/events" && req.method === "POST") {
    if (!internalToken || req.headers.authorization !== `Bearer ${internalToken}`) {
      json(res, 401, { error: "unauthorized" });
      return;
    }
    const rawEvent = await readJSON(req);
    await publishEvent(eventProducer, stateStore, rawEvent);
    if (autoScoreBehavior && rawEvent.type !== "behavior_anomaly") {
      const actor = String(rawEvent.user || rawEvent.client_ip || "").trim();
      const features = behaviorTracker.record(actor, rawEvent);
      if (features && internalToken) {
        void fetch(`${securityURL.replace(/\/+$/, "")}/anomalies`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${internalToken}`,
          },
          body: JSON.stringify({ user: actor, features }),
          signal: AbortSignal.timeout(3000),
        }).catch((error: unknown) => {
          console.error("Background anomaly scoring failed:", error);
        });
      }
    }
    json(res, 202, { accepted: true });
    return;
  }
  if (url.pathname.startsWith("/api/")) {
    const email = await resolveIdentity(req);
    if (!email) {
      json(res, 401, { error: "authentication_required" });
      return;
    }
    const accessInfo = resolveUserAccess(email, stateStore);
    if (!accessInfo.allowed) {
      json(res, 403, { error: "account_disabled" });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/me") {
      json(res, 200, {
        email,
        role: accessInfo.role,
        admin: accessInfo.admin,
        analyst: accessInfo.analyst,
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/events") {
      const limit = Number(url.searchParams.get("limit") ?? 100);
      const offset = Number(url.searchParams.get("offset") ?? 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
        throw new Error("event limit must be an integer between 1 and 500");
      }
      if (!Number.isInteger(offset) || offset < 0) {
        throw new Error("event offset must be a non-negative integer");
      }
      const eventType = url.searchParams.get("type")?.trim() || undefined;
      const decision = url.searchParams.get("decision")?.trim() || undefined;
      const search = url.searchParams.get("q")?.trim() || undefined;
      if (eventReader) {
        try {
          const events = await eventReader.queryEvents({ limit, offset, eventType, decision, search });
          json(res, 200, { events, source: "clickhouse" });
        } catch (error) {
          clickhouseErrorsTotal += 1;
          throw new HttpError(
            503,
            `ClickHouse event query failed: ${error instanceof Error ? error.message : "unavailable"}`,
          );
        }
        return;
      }
      let events = stateStore.events(500);
      if (eventType) events = events.filter((e) => String(e.type ?? e.action ?? "") === eventType);
      if (decision) events = events.filter((e) => String(e.decision ?? "") === decision);
      if (search) {
        const needle = search.toLowerCase();
        events = events.filter((e) => JSON.stringify(e).toLowerCase().includes(needle));
      }
      json(res, 200, { events: events.slice(offset, offset + limit), source: "local_state" });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/incidents") {
      const limit = Number(url.searchParams.get("limit") ?? 200);
      if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
        throw new Error("incident limit must be an integer between 1 and 500");
      }
      const search = url.searchParams.get("q")?.trim() || undefined;
      if (eventReader) {
        try {
          const incidents = await eventReader.queryIncidents(limit, search);
          json(res, 200, { incidents, source: "clickhouse" });
        } catch (error) {
          clickhouseErrorsTotal += 1;
          throw new HttpError(
            503,
            `ClickHouse incident query failed: ${error instanceof Error ? error.message : "unavailable"}`,
          );
        }
        return;
      }
      let incidents = stateStore.events(500).filter((event) =>
        ["security_detection", "behavior_anomaly", "dns_detection"].includes(String(event.type)),
      );
      if (search) {
        const needle = search.toLowerCase();
        incidents = incidents.filter((e) => JSON.stringify(e).toLowerCase().includes(needle));
      }
      json(res, 200, { incidents: incidents.slice(0, limit), source: "local_state" });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/anomalies") {
      const limit = Number(url.searchParams.get("limit") ?? 50);
      if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
        throw new Error("anomaly limit must be an integer between 1 and 200");
      }
      if (eventReader) {
        try {
          const anomalies = await eventReader.queryAnomalies(limit);
          json(res, 200, { anomalies, source: "clickhouse" });
        } catch (error) {
          clickhouseErrorsTotal += 1;
          throw new HttpError(
            503,
            `ClickHouse anomaly query failed: ${error instanceof Error ? error.message : "unavailable"}`,
          );
        }
        return;
      }
      const anomalies = stateStore
        .events(500)
        .filter((event) => String(event.type) === "behavior_anomaly")
        .slice(0, limit);
      json(res, 200, { anomalies, source: "local_state" });
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/anomalies") {
      if (!accessInfo.analyst) {
        json(res, 403, { error: "analyst_or_admin_required" });
        return;
      }
      const body = await readJSON(req);
      const response = await fetch(`${securityURL.replace(/\/+$/, "")}/anomalies`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${internalToken}`,
        },
        body: JSON.stringify({
          user: String(body.user ?? ""),
          features: body.features,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) {
        const errBody = await response.text().catch(() => "");
        throw new HttpError(
          response.status === 400 ? 400 : 503,
          errBody || `Anomaly scoring service returned HTTP ${response.status}`,
        );
      }
      json(res, 200, await response.json());
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/policies") {
      json(res, 200, { policy: stateStore.policy() });
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/dlp/scan") {
      if (!accessInfo.analyst) {
        json(res, 403, { error: "analyst_or_admin_required" });
        return;
      }
      const body = await readJSON(req);
      const response = await fetch(`${securityURL.replace(/\/+$/, "")}/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${internalToken}`,
        },
        body: JSON.stringify({ text: String(body.text ?? "") }),
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw new HttpError(503, `DLP scanner returned HTTP ${response.status}`);
      json(res, 200, await response.json());
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/threat/score") {
      if (!accessInfo.analyst) {
        json(res, 403, { error: "analyst_or_admin_required" });
        return;
      }
      const body = await readJSON(req);
      const response = await fetch(`${securityURL.replace(/\/+$/, "")}/score`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${internalToken}`,
        },
        body: JSON.stringify({ url: String(body.url ?? "") }),
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw new HttpError(503, `URL scoring service returned HTTP ${response.status}`);
      json(res, 200, await response.json());
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/threat/refresh") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const response = await fetch(`${securityURL.replace(/\/+$/, "")}/feeds/refresh`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${internalToken}`,
        },
        body: "{}",
        signal: AbortSignal.timeout(15000),
      });
      if (!response.ok) throw new HttpError(503, `Threat-feed refresh returned HTTP ${response.status}`);
      const result = await response.json();
      await publishEvent(eventProducer, stateStore, {
        type: "threat_feed_refresh",
        user: email,
        timestamp: new Date().toISOString(),
        loaded_hosts:
          typeof result === "object" && result !== null && "loaded_hosts" in result
            ? result.loaded_hosts
            : 0,
      });
      json(res, 200, result);
      return;
    }
    if (req.method === "PUT" && url.pathname === "/api/policies") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const body = await readJSON(req);
      const policy: Policy = {
        allowedHosts: hostList(body.allowedHosts, "allowedHosts"),
        blockedHosts: hostList(body.blockedHosts, "blockedHosts"),
        requireDevicePosture: Boolean(body.requireDevicePosture),
      };
      await syncOPA(opaURL, stateStore, policy);
      await stateStore.savePolicy(policy);
      await publishEvent(eventProducer, stateStore, {
        type: "policy_change",
        user: email,
        allowedHosts: policy.allowedHosts,
        blockedHosts: policy.blockedHosts,
        decision: "allow",
        timestamp: new Date().toISOString(),
      });
      json(res, 200, { policy });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/users") {
      json(res, 200, { users: stateStore.users() });
      return;
    }
    if (req.method === "PUT" && url.pathname === "/api/users") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const body = await readJSON(req);
      if (
        typeof body.email !== "string" ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email) ||
        !["admin", "analyst", "viewer"].includes(String(body.role)) ||
        typeof body.enabled !== "boolean"
      ) {
        throw new Error("user email, role, or enabled state is invalid");
      }
      const user: User = {
        id: typeof body.id === "string" && body.id ? body.id : randomUUID(),
        email: body.email.trim().toLowerCase(),
        role: body.role as User["role"],
        enabled: body.enabled,
      };
      const users = await stateStore.saveUser(user);
      await syncOPA(opaURL, stateStore);
      await publishEvent(eventProducer, stateStore, {
        type: "user_change",
        user: email,
        reason: user.enabled ? "user_updated" : "user_disabled",
        role: user.role,
        enabled: user.enabled,
        timestamp: new Date().toISOString(),
      });
      json(res, 200, { users });
      return;
    }
    if (req.method === "DELETE" && url.pathname === "/api/users") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const id = url.searchParams.get("id")?.trim();
      if (!id) throw new Error("user id must be provided");
      const users = await stateStore.deleteUser(id);
      await syncOPA(opaURL, stateStore);
      await publishEvent(eventProducer, stateStore, {
        type: "user_change",
        user: email,
        reason: "user_deleted",
        timestamp: new Date().toISOString(),
      });
      json(res, 200, { users });
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/devices") {
      json(res, 200, { devices: stateStore.devices() });
      return;
    }
    if (req.method === "PUT" && url.pathname === "/api/devices") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const body = await readJSON(req);
      if (
        typeof body.user !== "string" ||
        typeof body.hostname !== "string" ||
        !["compliant", "noncompliant", "unknown"].includes(String(body.posture))
      ) {
        throw new Error("device user, hostname, or posture is invalid");
      }
      const device: Device = {
        id: typeof body.id === "string" && body.id ? body.id : randomUUID(),
        user: body.user,
        hostname: body.hostname.trim(),
        posture: body.posture as Device["posture"],
        updatedAt: new Date().toISOString(),
      };
      const devices = await stateStore.saveDevice(device);
      await syncOPA(opaURL, stateStore);
      await publishEvent(eventProducer, stateStore, {
        type: "device_change",
        user: email,
        hostname: device.hostname,
        posture: device.posture,
        timestamp: new Date().toISOString(),
      });
      json(res, 200, { devices });
      return;
    }
    if (req.method === "DELETE" && url.pathname === "/api/devices") {
      if (!accessInfo.admin) {
        json(res, 403, { error: "administrator_required" });
        return;
      }
      const id = url.searchParams.get("id")?.trim();
      if (!id) throw new Error("device id must be provided");
      const devices = await stateStore.deleteDevice(id);
      await syncOPA(opaURL, stateStore);
      await publishEvent(eventProducer, stateStore, {
        type: "device_change",
        user: email,
        reason: "device_deleted",
        timestamp: new Date().toISOString(),
      });
      json(res, 200, { devices });
      return;
    }
    json(res, 404, { error: "not_found" });
    return;
  }
  if (req.method === "GET") {
    await staticFile(res, url.pathname);
    return;
  }
  json(res, 405, { error: "method_not_allowed" });
}

export function createAppServer(
  eventProducer: Producer,
  stateStore: StateStore,
  resolveIdentityOrOptions: IdentityResolver | AppOptions = verifyIdentity,
) {
  const options: AppOptions =
    typeof resolveIdentityOrOptions === "function"
      ? { resolveIdentity: resolveIdentityOrOptions }
      : resolveIdentityOrOptions;
  const resolveIdentity = options.resolveIdentity ?? verifyIdentity;
  const opaURL = options.opaURL ?? defaultOpaURL;
  const securityURL = options.securityURL ?? defaultSecurityURL;
  const internalToken = options.internalToken ?? process.env.GLYPH_INTERNAL_TOKEN ?? eventsToken;
  const eventReader = options.eventReader === undefined
    ? clickhouseURL
      ? new ClickHouseClient({
          url: clickhouseURL,
          user: clickhouseUser,
          password: clickhousePassword,
        })
      : null
    : options.eventReader;
  const behaviorTracker = new BehaviorTracker();
  const autoScoreBehavior = options.autoScoreBehavior ?? Boolean(internalToken);

  return createServer(async (req, res) => {
    requestsTotal += 1;
    res.on("finish", () => {
      requestsByStatus.set(res.statusCode, (requestsByStatus.get(res.statusCode) ?? 0) + 1);
    });
    try {
      await handle(
        req,
        res,
        eventProducer,
        stateStore,
        resolveIdentity,
        opaURL,
        securityURL,
        internalToken,
        eventReader,
        behaviorTracker,
        autoScoreBehavior,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : "request_failed";
      const status = error instanceof HttpError
        ? error.status
        : error instanceof SyntaxError || message.includes("must ") || message.includes("exceeds ")
          ? 400
          : 500;
      if (status >= 500) console.error("Control-plane request failed:", error);
      json(res, status, { error: message });
    }
  });
}

async function syncOPAWithRetry(opaURL: string, stateStore: StateStore, attempts = 10): Promise<void> {
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      await syncOPA(opaURL, stateStore);
      console.log("Synchronized policy, users, and device posture to OPA");
      return;
    } catch (error) {
      console.warn(`OPA startup sync attempt ${attempt}/${attempts} failed:`, error);
      if (attempt < attempts) await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
  throw new Error("Failed to synchronize initial state to OPA");
}

async function main(): Promise<void> {
  const kafka = new Kafka({
    clientId: "glyph-control-plane",
    brokers: kafkaBrokers,
    logLevel: logLevel.ERROR,
  });
  const producer = kafka.producer();
  const store = new StateStore(stateFile);
  await store.initialize();
  await syncOPAWithRetry(defaultOpaURL, store);
  await producer.connect();
  const server = createAppServer(producer, store);
  server.listen(port, process.env.CONTROL_PLANE_LISTEN_ADDR ?? "0.0.0.0", () => {
    console.log(`Glyph control plane listening on ${port}`);
  });
  const shutdown = async () => {
    server.close();
    await producer.disconnect();
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  void main().catch((error: unknown) => {
    console.error("Control plane failed to start:", error);
    process.exitCode = 1;
  });
}
