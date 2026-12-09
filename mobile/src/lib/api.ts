import { signHeader, publicKeyB64 } from "./keys";

export type Session = { url: string; token: string; deviceId: number; username: string; role: string; node: string };

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export const normUrl = (u: string) => {
  let x = u.trim().replace(/\/+$/, "");
  if (x && !/^https?:\/\//i.test(x)) x = "http://" + x;
  return x;
};

async function req(url: string, init: RequestInit, timeoutMs = 12000): Promise<Response> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: ctl.signal, cache: "no-store" });
  } catch (e) {
    throw new ApiError(0, (e as Error).name === "AbortError" ? "timeout" : "network");
  } finally {
    clearTimeout(t);
  }
}

async function parse<T>(r: Response): Promise<T> {
  const txt = await r.text();
  let data: unknown = null;
  try {
    data = txt ? JSON.parse(txt) : null;
  } catch {
    /* non-JSON */
  }
  if (!r.ok) {
    const d = (data as { detail?: unknown })?.detail;
    throw new ApiError(r.status, typeof d === "string" ? d : `HTTP ${r.status}`);
  }
  return data as T;
}

/** Authenticated call. Writes carry a fresh ECDSA signature bound to method, path, time and body. */
export async function call<T>(s: Session, method: string, path: string, data?: unknown): Promise<T> {
  const body = data === undefined ? "" : JSON.stringify(data);
  const headers: Record<string, string> = { authorization: `Bearer ${s.token}` };
  if (method !== "GET") {
    headers["x-aegis-device-sig"] = await signHeader(method, path.split("?")[0], body);
    if (body) headers["content-type"] = "application/json";
  }
  return parse<T>(await req(s.url + path, { method, headers, body: body || undefined }));
}

export function parsePairing(text: string): { url: string; code: string } | null {
  const t = text.trim();
  const m = t.match(/^aegis:\/\/pair\?(.+)$/i);
  if (!m) return null;
  const q = new URLSearchParams(m[1]);
  const url = q.get("u"), code = q.get("c");
  return url && code ? { url: normUrl(url), code } : null;
}

export async function pairDevice(url: string, code: string, name: string, platform: string): Promise<Session> {
  const base = normUrl(url);
  const r = await req(base + "/api/mobile/pair/complete", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code: code.trim().toUpperCase(), name, platform, public_key: await publicKeyB64() }),
  });
  const d = await parse<{ token: string; device_id: number; username: string; role: string; node: string }>(r);
  return { url: base, token: d.token, deviceId: d.device_id, username: d.username, role: d.role, node: d.node };
}

// ---- response types
export type Incident = { id: number; title: string; severity: string; status: string; updated_at: number; attack?: string };
export type Alert = { id: number; ts: number; kind: string; severity: string; message: string; source_ip?: string | null; attack?: string; gateway?: string };
export type Action = { id: number; ts: number; tool: string; args: Record<string, unknown>; risk: string; status: string; reason?: string };
export type GwNode = { name: string; zone: string; status: string; role: string; serving: boolean; leader: boolean; heartbeat_age_s: number; drill: boolean; version: string };
export type Cluster = { nodes: GwNode[]; healthy: number; total: number; leader: string | null; serving: string | null; served_by: string; redundancy: number };
export type Summary = {
  node: string; time: number; user: string; role: string; score: number | null;
  kpis: Record<string, number>; cluster: Cluster; incidents: Incident[]; pending: Action[];
  autonomy: string; alerts: Alert[]; lockdown: { on: boolean; orgs: string[] };
};
export type Device = { id: number; name: string; platform: string; created_at: number; last_seen: number | null; last_ip: string | null; revoked: boolean; current: boolean };
