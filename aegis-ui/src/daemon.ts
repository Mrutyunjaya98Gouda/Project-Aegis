// The messages of aegis-common/src/protocol.rs and device.rs.
import { invoke } from "@tauri-apps/api/core";

export type Access = "read_only" | "read_write" | "full";

export interface Device {
  id: string;
  port: string;
  vendor_id: number;
  product_id: number;
  manufacturer: string;
  product: string;
  serial: string;
  kind: "hub" | "storage" | "other" | "disguised" | "malformed";
  functions: string[];
  status: "trusted" | "busy" | "waiting" | "quarantined" | "approved" | "blocked" | "ejected";
  access: Access | null;
  reason: string;
  scan: Scan | null;
}

export interface Scan {
  outcome: "clean" | "partial" | "findings" | "failed";
  bytes_total: number;
  bytes_read: number;
  findings: { rule: string; description: string; offset: number }[];
  error: string;
}

export interface Status {
  version: string;
  enforcing: boolean;
  rules: number;
  audit_entries: number;
  warnings: string[];
}

export interface AuditEntry {
  seq: number;
  time: number;
  event: string;
  actor: string;
  description: string;
  metadata: Record<string, unknown>;
}

export type Action =
  | { request: "approve"; access: Access; accept_risk: boolean }
  | { request: "block" }
  | { request: "eject" }
  | { request: "rescan" };

export const getDevices = () => invoke<Device[]>("devices");
export const getStatus = () => invoke<Status>("ask", { request: { request: "status" } });
export const getLog = () =>
  invoke<{ entries: AuditEntry[] }>("ask", { request: { request: "audit_log", limit: 200 } }).then(
    (answer) => answer.entries,
  );
export const act = (id: string, action: Action) =>
  invoke("ask", { request: { ...action, id } });
