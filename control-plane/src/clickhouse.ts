export interface EventQueryOptions {
  limit: number;
  offset?: number;
  eventType?: string;
  decision?: string;
  search?: string;
}

export interface ClickHouseConfig {
  url: string;
  user: string;
  password: string;
  database?: string;
}

export interface EventReader {
  queryEvents(options: EventQueryOptions): Promise<Record<string, unknown>[]>;
  queryIncidents(limit: number, search?: string): Promise<Record<string, unknown>[]>;
  queryAnomalies(limit: number): Promise<Record<string, unknown>[]>;
}

interface ClickHouseRow {
  event_time: string;
  event_type: string;
  request_id: string;
  host: string;
  decision: string;
  payload: string;
}

export class ClickHouseClient implements EventReader {
  private readonly baseURL: string;
  private readonly authHeader: string;
  private readonly database: string;

  constructor(config: ClickHouseConfig) {
    this.baseURL = config.url.replace(/\/+$/, "");
    this.authHeader = `Basic ${Buffer.from(`${config.user}:${config.password}`).toString("base64")}`;
    this.database = config.database ?? "glyph";
  }

  async queryEvents(options: EventQueryOptions): Promise<Record<string, unknown>[]> {
    const clauses: string[] = [];
    const params = new URLSearchParams({
      database: this.database,
      default_format: "JSONEachRow",
      param_limit: String(options.limit),
      param_offset: String(options.offset ?? 0),
    });
    if (options.eventType) {
      clauses.push("event_type = {event_type:String}");
      params.set("param_event_type", options.eventType);
    }
    if (options.decision) {
      clauses.push("decision = {decision:String}");
      params.set("param_decision", options.decision);
    }
    if (options.search) {
      clauses.push(
        "(positionCaseInsensitive(host, {search:String}) > 0 OR " +
          "positionCaseInsensitive(event_type, {search:String}) > 0 OR " +
          "positionCaseInsensitive(payload, {search:String}) > 0)",
      );
      params.set("param_search", options.search);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const sql =
      "SELECT event_time, event_type, request_id, host, decision, payload " +
      `FROM ${this.database}.events ${where} ` +
      "ORDER BY event_time DESC " +
      "LIMIT {limit:UInt32} OFFSET {offset:UInt32}";
    return this.execute(sql, params);
  }

  async queryIncidents(limit: number, search?: string): Promise<Record<string, unknown>[]> {
    const params = new URLSearchParams({
      database: this.database,
      default_format: "JSONEachRow",
      param_limit: String(limit),
    });
    const clauses = [
      "event_type IN ('security_detection', 'behavior_anomaly', 'dns_detection')",
    ];
    if (search) {
      clauses.push(
        "(positionCaseInsensitive(host, {search:String}) > 0 OR " +
          "positionCaseInsensitive(payload, {search:String}) > 0)",
      );
      params.set("param_search", search);
    }
    const sql =
      "SELECT event_time, event_type, request_id, host, decision, payload " +
      `FROM ${this.database}.events WHERE ${clauses.join(" AND ")} ` +
      "ORDER BY event_time DESC " +
      "LIMIT {limit:UInt32}";
    return this.execute(sql, params);
  }

  async queryAnomalies(limit: number): Promise<Record<string, unknown>[]> {
    const params = new URLSearchParams({
      database: this.database,
      default_format: "JSONEachRow",
      param_limit: String(limit),
    });
    const sql =
      "SELECT event_time, event_type, request_id, host, decision, payload " +
      `FROM ${this.database}.events WHERE event_type = 'behavior_anomaly' ` +
      "ORDER BY event_time DESC " +
      "LIMIT {limit:UInt32}";
    return this.execute(sql, params);
  }

  private async execute(
    sql: string,
    params: URLSearchParams,
  ): Promise<Record<string, unknown>[]> {
    params.set("query", sql);
    const response = await fetch(`${this.baseURL}/?${params.toString()}`, {
      method: "GET",
      headers: { Authorization: this.authHeader },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new Error(`ClickHouse returned HTTP ${response.status}`);
    }
    const text = (await response.text()).trim();
    if (!text) return [];
    const results: Record<string, unknown>[] = [];
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as ClickHouseRow;
      let parsed: Record<string, unknown> = {};
      if (row.payload) {
        try {
          const decoded: unknown = JSON.parse(row.payload);
          if (typeof decoded === "object" && decoded !== null && !Array.isArray(decoded)) {
            parsed = decoded as Record<string, unknown>;
          }
        } catch {
          parsed = { raw_payload: row.payload };
        }
      }
      results.push({
        ...parsed,
        timestamp: parsed.timestamp ?? row.event_time,
        type: parsed.type ?? row.event_type,
        request_id: parsed.request_id ?? row.request_id,
        host: parsed.host ?? row.host,
        decision: parsed.decision ?? row.decision,
      });
    }
    return results;
  }
}
