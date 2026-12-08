// Tiny API client: cookie session, tenant scope header, 401 -> /login.
let scope = localStorage.getItem("aegis.scope") || "all";

export function getScope() {
  return scope;
}
export function setScope(s: string) {
  scope = s;
  localStorage.setItem("aegis.scope", s);
  window.dispatchEvent(new CustomEvent("aegis:scope", { detail: s }));
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T = any>(path: string, opts: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { accept: "application/json", ...(opts.headers as any) };
  if (scope && scope !== "all") headers["x-aegis-org"] = scope;
  let body = opts.body;
  if (opts.json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  const r = await fetch(path, { ...opts, headers, body, credentials: "same-origin" });
  if (r.status === 401 && !path.startsWith("/api/auth/")) {
    if (!location.pathname.startsWith("/login") && !location.pathname.startsWith("/welcome")) location.href = "/login";
    throw new ApiError(401, "unauthorized");
  }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    const msg = typeof data === "object" && data && "detail" in data ? String((data as any).detail) : String(data);
    throw new ApiError(r.status, msg);
  }
  return data as T;
}

export const post = <T = any>(path: string, json?: unknown) => api<T>(path, { method: "POST", json: json ?? {} });
export const patch = <T = any>(path: string, json?: unknown) => api<T>(path, { method: "PATCH", json: json ?? {} });
export const del = <T = any>(path: string) => api<T>(path, { method: "DELETE" });

export function fmtTime(ts?: number | null, withDate = false) {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  return withDate ? d.toLocaleString() : d.toLocaleTimeString();
}
export function ago(ts?: number | null) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  if (s < 86400) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
}
export const num = (n: number | undefined | null) => (n ?? 0).toLocaleString("en-US");
