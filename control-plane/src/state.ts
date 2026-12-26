import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";

export interface User {
  id: string;
  email: string;
  role: "admin" | "analyst" | "viewer";
  enabled: boolean;
}

export interface Device {
  id: string;
  user: string;
  hostname: string;
  posture: "compliant" | "noncompliant" | "unknown";
  updatedAt: string;
}

export interface Policy {
  allowedHosts: string[];
  blockedHosts: string[];
  requireDevicePosture?: boolean;
}

interface State {
  users: User[];
  devices: Device[];
  policy: Policy;
  events: Record<string, unknown>[];
}

const initialState: State = {
  users: [],
  devices: [],
  policy: {
    allowedHosts: ["example.com"],
    blockedHosts: ["malware.example.test", "phishing.example.test"],
    requireDevicePosture: false,
  },
  events: [],
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isUser(value: unknown): value is User {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.email === "string" &&
    ["admin", "analyst", "viewer"].includes(String(value.role)) &&
    typeof value.enabled === "boolean"
  );
}

function isDevice(value: unknown): value is Device {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.user === "string" &&
    typeof value.hostname === "string" &&
    ["compliant", "noncompliant", "unknown"].includes(String(value.posture)) &&
    typeof value.updatedAt === "string"
  );
}

function isPolicy(value: unknown): value is Policy {
  return (
    isRecord(value) &&
    Array.isArray(value.allowedHosts) &&
    value.allowedHosts.every((host) => typeof host === "string") &&
    Array.isArray(value.blockedHosts) &&
    value.blockedHosts.every((host) => typeof host === "string") &&
    (value.requireDevicePosture === undefined || typeof value.requireDevicePosture === "boolean")
  );
}

function isState(value: unknown): value is State {
  return (
    isRecord(value) &&
    Array.isArray(value.users) &&
    value.users.every(isUser) &&
    Array.isArray(value.devices) &&
    value.devices.every(isDevice) &&
    isPolicy(value.policy) &&
    Array.isArray(value.events) &&
    value.events.every(isRecord)
  );
}

export class StateStore {
  private state: State = structuredClone(initialState);
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(private readonly file: string) {}

  async initialize(): Promise<void> {
    await mkdir(path.dirname(this.file), { recursive: true });
    try {
      const parsed: unknown = JSON.parse(await readFile(this.file, "utf8"));
      if (!isState(parsed)) {
        throw new Error("Stored control-plane state has an invalid schema");
      }
      this.state = {
        ...parsed,
        policy: {
          ...parsed.policy,
          requireDevicePosture: Boolean(parsed.policy.requireDevicePosture),
        },
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await this.persist();
    }
  }

  users(): User[] {
    return structuredClone(this.state.users);
  }

  async saveUser(user: User): Promise<User[]> {
    const normalizedEmail = user.email.trim().toLowerCase();
    this.state.users = [
      ...this.state.users.filter(
        (entry) => entry.id !== user.id && entry.email.toLowerCase() !== normalizedEmail,
      ),
      { ...user, email: normalizedEmail },
    ];
    await this.persist();
    return this.users();
  }

  async deleteUser(id: string): Promise<User[]> {
    this.state.users = this.state.users.filter((entry) => entry.id !== id);
    await this.persist();
    return this.users();
  }

  devices(): Device[] {
    return structuredClone(this.state.devices);
  }

  async saveDevice(device: Device): Promise<Device[]> {
    this.state.devices = [
      ...this.state.devices.filter((entry) => entry.id !== device.id),
      device,
    ];
    await this.persist();
    return this.devices();
  }

  async deleteDevice(id: string): Promise<Device[]> {
    this.state.devices = this.state.devices.filter((entry) => entry.id !== id);
    await this.persist();
    return this.devices();
  }

  policy(): Policy {
    return structuredClone(this.state.policy);
  }

  async savePolicy(policy: Policy): Promise<void> {
    this.state.policy = {
      allowedHosts: [...policy.allowedHosts],
      blockedHosts: [...policy.blockedHosts],
      requireDevicePosture: Boolean(policy.requireDevicePosture),
    };
    await this.persist();
  }

  events(limit = 100): Record<string, unknown>[] {
    return structuredClone(this.state.events.slice(-limit).reverse());
  }

  async saveEvent(event: Record<string, unknown>): Promise<void> {
    this.state.events.push(event);
    if (this.state.events.length > 2000) this.state.events.shift();
    await this.persist();
  }

  private async persist(): Promise<void> {
    const snapshot = JSON.stringify(this.state);
    const write = this.writeQueue.then(async () => {
      const temporary = `${this.file}.tmp`;
      await writeFile(temporary, snapshot, { encoding: "utf8", mode: 0o600 });
      await rename(temporary, this.file);
    });
    this.writeQueue = write;
    await write;
  }
}
