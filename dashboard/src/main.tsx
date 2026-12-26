import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type User = { id: string; email: string; role: string; enabled: boolean };
type Device = {
  id: string;
  user: string;
  hostname: string;
  posture: string;
  updatedAt: string;
};
type Policy = {
  allowedHosts: string[];
  blockedHosts: string[];
  requireDevicePosture?: boolean;
};
type EventItem = Record<string, unknown>;

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...options?.headers },
  });
  if (response.status === 401) {
    window.location.assign(`/oauth2/start?rd=${encodeURIComponent(window.location.href)}`);
    throw new Error("Your session has expired; redirecting to sign in.");
  }
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => ({}));
    const message =
      typeof body === "object" && body !== null && "error" in body
        ? String(body.error)
        : `Request failed with HTTP ${response.status}`;
    throw new Error(message);
  }
  return (await response.json()) as T;
}

function summarizeDetections(item: EventItem): string {
  const parts: string[] = [];
  if (typeof item.reason === "string" && item.reason) parts.push(item.reason);
  const dlp = Array.isArray(item.dlp_detections)
    ? item.dlp_detections
    : Array.isArray(item.detections)
      ? item.detections
      : [];
  if (dlp.length) {
    parts.push(
      `DLP: ${dlp.map((d) => {
        if (typeof d === "object" && d !== null) {
          const rec = d as Record<string, unknown>;
          return `${String(rec.type ?? "match")}=${String(rec.masked ?? "")}`;
        }
        return "match";
      }).join(", ")}`,
    );
  }
  const yara = Array.isArray(item.yara_matches)
    ? item.yara_matches
    : Array.isArray(item.yara_rules)
      ? item.yara_rules
      : [];
  if (yara.length) parts.push(`YARA: ${yara.map(String).join(", ")}`);
  if (typeof item.clamav === "string" && item.clamav !== "disabled" && item.clamav !== "clean") {
    parts.push(`ClamAV: ${item.clamav}${item.malware ? ` (${String(item.malware)})` : ""}`);
  }
  if (Array.isArray(item.reasons) && item.reasons.length) {
    parts.push(
      `Reasons: ${item.reasons.map((r) => {
        if (typeof r === "string") return r;
        if (typeof r === "object" && r !== null) {
          const rec = r as Record<string, unknown>;
          return String(rec.feature ?? "signal");
        }
        return "signal";
      }).join(", ")}`,
    );
  }
  return parts.join(" · ");
}

function App() {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("viewer");
  const [isAdmin, setIsAdmin] = useState(false);
  const [isAnalyst, setIsAnalyst] = useState(false);
  const [policy, setPolicy] = useState<Policy>({
    allowedHosts: [],
    blockedHosts: [],
    requireDevicePosture: false,
  });
  const [events, setEvents] = useState<EventItem[]>([]);
  const [incidents, setIncidents] = useState<EventItem[]>([]);
  const [anomalies, setAnomalies] = useState<EventItem[]>([]);
  const [eventSource, setEventSource] = useState("local_state");
  const [users, setUsers] = useState<User[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [notice, setNotice] = useState("");
  const [scanText, setScanText] = useState("");
  const [scanResult, setScanResult] = useState("");
  const [scoreURL, setScoreURL] = useState("");
  const [scoreResult, setScoreResult] = useState("");
  const [anomalyUser, setAnomalyUser] = useState("glyph-operator");
  const [anomalyRPM, setAnomalyRPM] = useState("10");
  const [anomalyDomains, setAnomalyDomains] = useState("5");
  const [anomalyDenied, setAnomalyDenied] = useState("0");
  const [anomalyAlerts, setAnomalyAlerts] = useState("0");
  const [anomalyResult, setAnomalyResult] = useState("");
  const [lastRefresh, setLastRefresh] = useState("");
  const [allowedText, setAllowedText] = useState("");
  const [blockedText, setBlockedText] = useState("");
  const [requirePosture, setRequirePosture] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [pageOffset, setPageOffset] = useState(0);
  const pageSize = 15;

  const refresh = useCallback(async () => {
    const query = new URLSearchParams({
      limit: String(pageSize),
      offset: String(pageOffset),
    });
    if (searchQuery.trim()) query.set("q", searchQuery.trim());
    if (decisionFilter) query.set("decision", decisionFilter);

    const [me, policyResult, eventsResult, incidentsResult, anomaliesResult, userResult, deviceResult] =
      await Promise.all([
        api<{ email: string; role: string; admin: boolean; analyst: boolean }>("/api/me"),
        api<{ policy: Policy }>("/api/policies"),
        api<{ events: EventItem[]; source?: string }>(`/api/events?${query.toString()}`),
        api<{ incidents: EventItem[] }>("/api/incidents?limit=25"),
        api<{ anomalies: EventItem[] }>("/api/anomalies?limit=20"),
        api<{ users: User[] }>("/api/users"),
        api<{ devices: Device[] }>("/api/devices"),
      ]);
    setEmail(me.email);
    setRole(me.role ?? (me.admin ? "admin" : "viewer"));
    setIsAdmin(me.admin);
    setIsAnalyst(Boolean(me.analyst || me.admin));
    setPolicy(policyResult.policy);
    setAllowedText(policyResult.policy.allowedHosts.join("\n"));
    setBlockedText(policyResult.policy.blockedHosts.join("\n"));
    setRequirePosture(Boolean(policyResult.policy.requireDevicePosture));
    setEvents(eventsResult.events);
    setEventSource(eventsResult.source ?? "local_state");
    setIncidents(incidentsResult.incidents);
    setAnomalies(anomaliesResult.anomalies);
    setUsers(userResult.users);
    setDevices(deviceResult.devices);
    setLastRefresh(new Date().toLocaleTimeString());
  }, [decisionFilter, pageOffset, searchQuery]);

  useEffect(() => {
    let active = true;
    const update = async () => {
      try {
        await refresh();
        if (active) setNotice("");
      } catch (error) {
        if (active) setNotice(error instanceof Error ? error.message : "Dashboard refresh failed");
      }
    };
    void update();
    const timer = window.setInterval(() => void update(), 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [refresh]);

  async function savePolicy(event: React.FormEvent) {
    event.preventDefault();
    try {
      const result = await api<{ policy: Policy }>("/api/policies", {
        method: "PUT",
        body: JSON.stringify({
          allowedHosts: allowedText.split(/\s+/).filter(Boolean),
          blockedHosts: blockedText.split(/\s+/).filter(Boolean),
          requireDevicePosture: requirePosture,
        }),
      });
      setPolicy(result.policy);
      setNotice("Policy saved, synced to OPA, and published to Kafka.");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Policy update failed");
    }
  }

  async function saveUser(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await api("/api/users", {
        method: "PUT",
        body: JSON.stringify({
          email: form.get("email"),
          role: form.get("role"),
          enabled: true,
        }),
      });
      event.currentTarget.reset();
      await refresh();
      setNotice("User access record saved and synced to OPA.");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "User update failed");
    }
  }

  async function toggleUser(user: User) {
    try {
      await api("/api/users", {
        method: "PUT",
        body: JSON.stringify({ ...user, enabled: !user.enabled }),
      });
      await refresh();
      setNotice(`User ${user.email} ${user.enabled ? "disabled" : "enabled"}.`);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "User update failed");
    }
  }

  async function deleteUser(user: User) {
    try {
      await api(`/api/users?id=${encodeURIComponent(user.id)}`, { method: "DELETE" });
      await refresh();
      setNotice(`User ${user.email} removed.`);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "User delete failed");
    }
  }

  async function saveDevice(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await api("/api/devices", {
        method: "PUT",
        body: JSON.stringify({
          user: form.get("user"),
          hostname: form.get("hostname"),
          posture: form.get("posture"),
        }),
      });
      event.currentTarget.reset();
      await refresh();
      setNotice("Device posture updated and synced to OPA.");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Device update failed");
    }
  }

  async function deleteDevice(device: Device) {
    try {
      await api(`/api/devices?id=${encodeURIComponent(device.id)}`, { method: "DELETE" });
      await refresh();
      setNotice(`Device ${device.hostname} removed.`);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Device delete failed");
    }
  }

  async function scanContent(event: React.FormEvent) {
    event.preventDefault();
    try {
      const result = await api<{
        dlp: { type: string; masked: string }[];
        yara_matches: string[];
        clamav: string;
        malware?: string;
        blocked: boolean;
      }>("/api/dlp/scan", { method: "POST", body: JSON.stringify({ text: scanText }) });
      const details: string[] = [];
      if (result.dlp.length) {
        details.push(result.dlp.map((entry) => `${entry.type}: ${entry.masked}`).join(", "));
      }
      if (result.yara_matches.length) {
        details.push(`YARA: ${result.yara_matches.join(", ")}`);
      }
      if (result.clamav === "infected") {
        details.push(`ClamAV: ${result.malware ?? "infected"}`);
      }
      setScanResult(
        result.blocked
          ? `Blocked · ${details.join(" | ")}`
          : `No sensitive data detected. (ClamAV: ${result.clamav})`,
      );
      setNotice("");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Content scan failed");
    }
  }

  async function scoreURLHandler(event: React.FormEvent) {
    event.preventDefault();
    try {
      const result = await api<{ label: string; score: number; reasons: { feature: string }[] }>(
        "/api/threat/score",
        { method: "POST", body: JSON.stringify({ url: scoreURL }) },
      );
      setScoreResult(
        `${result.label} · ${result.score} · ${result.reasons.map((reason) => reason.feature).join(", ") || "no risk signals"}`,
      );
      setNotice("");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "URL analysis failed");
    }
  }

  async function checkAnomaly(event: React.FormEvent) {
    event.preventDefault();
    try {
      const result = await api<{
        user: string;
        anomaly: boolean;
        baseline_samples: number;
        reasons: { feature: string; value: number; baseline_mean: number }[];
      }>("/api/anomalies", {
        method: "POST",
        body: JSON.stringify({
          user: anomalyUser,
          features: {
            requests_per_minute: Number(anomalyRPM),
            unique_domains: Number(anomalyDomains),
            denied_rate: Number(anomalyDenied),
            alerts_per_hour: Number(anomalyAlerts),
          },
        }),
      });
      setAnomalyResult(
        result.anomaly
          ? `Anomaly detected for ${result.user}: ${result.reasons.map((r) => `${r.feature}=${r.value} (avg ${r.baseline_mean})`).join(", ")}`
          : `Normal baseline for ${result.user} (${result.baseline_samples} samples)`,
      );
      await refresh();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Anomaly check failed");
    }
  }

  async function refreshThreatFeed() {
    try {
      const result = await api<{ loaded_hosts: number }>("/api/threat/refresh", {
        method: "POST",
        body: "{}",
      });
      setNotice(`Threat intelligence refreshed: ${result.loaded_hosts} hosts loaded.`);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Threat-feed refresh failed");
    }
  }

  return (
    <main className="shell">
      <aside className="rail">
        <div className="brand-mark">G</div>
        <div className="rail-label">GLYPH / SASE</div>
        <a href="#overview" className="rail-link active">◈ <span>Overview</span></a>
        <a href="#traffic" className="rail-link">↗ <span>Traffic</span></a>
        <a href="#incidents" className="rail-link">⚑ <span>Incidents</span></a>
        <a href="#policy" className="rail-link">⌘ <span>Policy</span></a>
        <a href="#users" className="rail-link">◎ <span>Identity</span></a>
        <a href="#anomalies" className="rail-link">△ <span>Anomalies</span></a>
        <div className="rail-bottom">
          <span className="live-dot" />
          <span>LOCAL SECURE</span>
        </div>
      </aside>

      <section className="workspace">
        <header className="topbar">
          <div>
            <div className="eyebrow">SECURITY OPERATIONS CENTER</div>
            <h1>Good afternoon, <span>{email || "Operator"}</span></h1>
          </div>
          <div className="identity">
            <span className="pill">{role.toUpperCase()}</span>
            <span className="live-dot" /> LIVE · Updated {lastRefresh || "—"}
            <button className="avatar" title={email}>{email.slice(0, 1).toUpperCase() || "G"}</button>
            <a className="signout" href="/oauth2/sign_out">Sign out</a>
          </div>
        </header>

        {notice && <div className="notice" role="status">{notice}</div>}

        <section id="overview" className="metric-grid" aria-label="Security overview">
          <article className="metric-card"><span className="metric-label">POLICY ALLOWLIST</span><strong>{policy.allowedHosts.length}</strong><small>approved destinations</small></article>
          <article className="metric-card"><span className="metric-label">LIVE TRAFFIC</span><strong>{events.length}</strong><small>source: {eventSource}</small></article>
          <article className="metric-card"><span className="metric-label">OPEN INCIDENTS</span><strong className={incidents.length ? "warning" : ""}>{incidents.length}</strong><small>detections requiring review</small></article>
          <article className="metric-card"><span className="metric-label">DEVICE POSTURE</span><strong>{devices.filter((device) => device.posture === "compliant").length}<span className="muted">/{devices.length}</span></strong><small>compliant enrolled devices</small></article>
        </section>

        <div className="content-grid">
          <section id="traffic" className="panel">
            <div className="panel-heading">
              <div><span className="eyebrow">TELEMETRY · {eventSource.toUpperCase()}</span><h2>Live traffic</h2></div>
              <div className="filter-bar">
                <input
                  aria-label="Search events"
                  placeholder="Search host or rule..."
                  value={searchQuery}
                  onChange={(e) => { setPageOffset(0); setSearchQuery(e.target.value); }}
                />
                <select
                  aria-label="Filter decision"
                  value={decisionFilter}
                  onChange={(e) => { setPageOffset(0); setDecisionFilter(e.target.value); }}
                >
                  <option value="">All</option>
                  <option value="allow">Allow</option>
                  <option value="deny">Deny</option>
                </select>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>EVENT</th><th>DESTINATION</th><th>DECISION</th><th>DETAILS</th><th>TIME</th></tr></thead>
                <tbody>
                  {events.map((item, index) => (
                    <tr key={String(item.request_id ?? item.timestamp ?? index)}>
                      <td><span className="event-icon">↗</span>{String(item.type ?? item.action ?? "event")}</td>
                      <td className="mono">{String(item.host ?? item.hostname ?? "—")}</td>
                      <td><span className={`decision ${String(item.decision ?? (item.type ? "alert" : "allow"))}`}>{String(item.decision ?? (item.type ? "alert" : "allow"))}</span></td>
                      <td className="muted detail-cell">{summarizeDetections(item) || "—"}</td>
                      <td className="muted">{String(item.timestamp ?? item.ingestedAt ?? "—")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!events.length && <p className="empty">No events matched the current filter.</p>}
            </div>
            <div className="pager">
              <button type="button" disabled={pageOffset === 0} onClick={() => setPageOffset(Math.max(0, pageOffset - pageSize))}>← Prev</button>
              <span className="muted">Offset {pageOffset}</span>
              <button type="button" disabled={events.length < pageSize} onClick={() => setPageOffset(pageOffset + pageSize)}>Next →</button>
            </div>
          </section>

          <section id="incidents" className="panel">
            <div className="panel-heading"><div><span className="eyebrow">THREAT RESPONSE</span><h2>Recent incidents</h2></div><span className="count">{incidents.length}</span></div>
            <div className="incident-list">
              {incidents.map((item, index) => (
                <article className="incident" key={String(item.request_id ?? item.timestamp ?? index)}>
                  <span className="incident-dot" />
                  <div>
                    <strong>{String(item.type)}</strong>
                    <p>{String(item.host ?? item.user ?? item.reason ?? "Security signal detected")}</p>
                    <small>{summarizeDetections(item) || "Review signal details"}</small>
                  </div>
                </article>
              ))}
              {!incidents.length && <p className="empty">No active detections.</p>}
            </div>
          </section>
        </div>

        <div className="content-grid lower-grid">
          <section id="policy" className="panel">
            <div className="panel-heading"><div><span className="eyebrow">OPA · DENY BY DEFAULT</span><h2>Destination policy</h2></div><span className="pill">{isAdmin ? "ADMIN" : "READ ONLY"}</span></div>
            <form className="policy-form" onSubmit={savePolicy}>
              <label>Allowed hosts<textarea aria-label="Allowed hosts" disabled={!isAdmin} value={allowedText} onChange={(event) => setAllowedText(event.target.value)} /></label>
              <label>Blocked threat hosts<textarea aria-label="Blocked hosts" disabled={!isAdmin} value={blockedText} onChange={(event) => setBlockedText(event.target.value)} /></label>
              <label className="checkbox-row">
                <input type="checkbox" disabled={!isAdmin} checked={requirePosture} onChange={(e) => setRequirePosture(e.target.checked)} />
                Require compliant device posture
              </label>
              {isAdmin && <button className="primary-button" type="submit">Apply policy <span>→</span></button>}
            </form>
          </section>

          <section id="users" className="panel">
            <div className="panel-heading"><div><span className="eyebrow">ZERO TRUST</span><h2>Users & devices</h2></div><span className="pill">KEYCLOAK SSO + MFA</span></div>
            {isAdmin && <div className="admin-forms">
              <form className="inline-form" onSubmit={saveUser}><input aria-label="User email" name="email" type="email" placeholder="user@example.com" required /><select aria-label="User role" name="role"><option>viewer</option><option>analyst</option><option>admin</option></select><button type="submit">Add user</button></form>
              <form className="inline-form" onSubmit={saveDevice}><input aria-label="Device user" name="user" placeholder="user@example.com" required /><input aria-label="Device hostname" name="hostname" placeholder="device-name" required /><select aria-label="Device posture" name="posture"><option>compliant</option><option>noncompliant</option><option>unknown</option></select><button type="submit">Save device</button></form>
            </div>}
            <div className="directory">
              {users.map((user) => (
                <div className="directory-row" key={user.id}>
                  <span className="avatar small">{user.email.slice(0, 1).toUpperCase()}</span>
                  <span>{user.email}<small>{user.enabled ? "enabled" : "disabled"}</small></span>
                  <span className="pill">{user.role}</span>
                  {isAdmin && <button className="ghost-button" type="button" onClick={() => void toggleUser(user)}>{user.enabled ? "Disable" : "Enable"}</button>}
                  {isAdmin && <button className="ghost-button danger" type="button" onClick={() => void deleteUser(user)}>Remove</button>}
                </div>
              ))}
              {devices.map((device) => (
                <div className="directory-row" key={device.id}>
                  <span className="device-icon">▣</span>
                  <span>{device.hostname}<small>{device.user}</small></span>
                  <span className={`posture ${device.posture}`}>{device.posture}</span>
                  {isAdmin && <button className="ghost-button danger" type="button" onClick={() => void deleteDevice(device)}>Remove</button>}
                </div>
              ))}
              {!users.length && !devices.length && <p className="empty">No user or device records yet.</p>}
            </div>
          </section>
        </div>

        <div className="content-grid lower-grid">
          <section className="panel">
            <div className="panel-heading"><div><span className="eyebrow">DLP · YARA · CLAMAV</span><h2>Inspect content</h2></div><span className="pill">MASKED VALUES ONLY</span></div>
            <form className="security-form" onSubmit={scanContent}>
              <textarea aria-label="Text to scan" disabled={!isAnalyst} value={scanText} onChange={(event) => setScanText(event.target.value)} placeholder="Paste content to scan. Detected values are returned masked." required />
              <button className="primary-button" disabled={!isAnalyst} type="submit">Scan content →</button>
            </form>
            {scanResult && <p className="tool-result" role="status">{scanResult}</p>}
          </section>
          <section className="panel">
            <div className="panel-heading"><div><span className="eyebrow">THREAT INTELLIGENCE · EXPLAINABLE</span><h2>Phishing URL analysis</h2></div>{isAdmin && <button className="feed-button" type="button" onClick={() => void refreshThreatFeed()}>Refresh free feed</button>}</div>
            <form className="url-form" onSubmit={scoreURLHandler}>
              <input aria-label="URL to analyze" disabled={!isAnalyst} type="url" value={scoreURL} onChange={(event) => setScoreURL(event.target.value)} placeholder="https://example.com" required />
              <button className="primary-button" disabled={!isAnalyst} type="submit">Analyze →</button>
            </form>
            {scoreResult && <p className="tool-result" role="status">{scoreResult}</p>}
          </section>
        </div>

        <section id="anomalies" className="panel">
          <div className="panel-heading">
            <div><span className="eyebrow">EXPLAINABLE BEHAVIOR SIGNALS</span><h2>Behavior anomalies</h2></div>
            <span className="count">{anomalies.length}</span>
          </div>
          {isAnalyst && (
            <form className="inline-form anomaly-form" onSubmit={checkAnomaly}>
              <input aria-label="Anomaly user" value={anomalyUser} onChange={(e) => setAnomalyUser(e.target.value)} placeholder="user or IP" required />
              <input aria-label="Requests per minute" type="number" min="0" step="1" value={anomalyRPM} onChange={(e) => setAnomalyRPM(e.target.value)} title="Requests/min" />
              <input aria-label="Unique domains" type="number" min="0" step="1" value={anomalyDomains} onChange={(e) => setAnomalyDomains(e.target.value)} title="Unique domains" />
              <input aria-label="Denied rate" type="number" min="0" max="1" step="0.01" value={anomalyDenied} onChange={(e) => setAnomalyDenied(e.target.value)} title="Denied rate (0-1)" />
              <input aria-label="Alerts per hour" type="number" min="0" step="1" value={anomalyAlerts} onChange={(e) => setAnomalyAlerts(e.target.value)} title="Alerts/hour" />
              <button type="submit">Evaluate</button>
            </form>
          )}
          {anomalyResult && <p className="tool-result" role="status">{anomalyResult}</p>}
          <div className="incident-list">
            {anomalies.map((item, index) => (
              <article className="incident" key={String(item.timestamp ?? index)}>
                <span className="incident-dot" />
                <div>
                  <strong>{String(item.user ?? "unknown")}</strong>
                  <p>{summarizeDetections(item) || "Anomalous traffic spike detected"}</p>
                  <small>{String(item.timestamp ?? "")}</small>
                </div>
              </article>
            ))}
            {!anomalies.length && <p className="empty">No behavior anomalies recorded yet.</p>}
          </div>
        </section>

        <footer>GLYPH SECURITY PLATFORM <span>DENY-BY-DEFAULT · LOCAL CONTROL PLANE</span></footer>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<React.StrictMode><App /></React.StrictMode>);
