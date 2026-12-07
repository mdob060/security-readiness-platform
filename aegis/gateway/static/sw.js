/* AEGIS Service Worker: browser self-healing.
 *
 * - Pins the trust store at install time (first visit = trust-on-first-use; this
 *   is the documented limitation: the SW cannot protect the very first load).
 * - Verifies every intercepted response itself (digest + Ed25519 + path binding).
 * - On failure retries the other providers, then falls back to the last copy it
 *   verified itself (never to anything unverified), and refuses downgrades.
 */
importScripts("/static/aegis-verify.js");
const V = self.AegisVerify;
const TRUST_CACHE = "aegis-trust-v1";
const VERIFIED_CACHE = "aegis-verified-v1";
const EDGES = ["edge-a", "edge-b"];
const highest = new Map();

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const r = await fetch("/aegis/keys", { cache: "no-store" });
    if (!r.ok) throw new Error("cannot pin trust store");
    await (await caches.open(TRUST_CACHE)).put("/aegis/keys", r);
    await self.skipWaiting();
  })());
});
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

async function notify(msg) {
  for (const c of await self.clients.matchAll({ includeUncontrolled: true })) c.postMessage({ msg });
}
async function pinnedTrust() {
  const r = await (await caches.open(TRUST_CACHE)).match("/aegis/keys");
  return r ? r.json() : { keys: [] };
}
function signedPath(url) {
  if (url.pathname === "/fetch") return "/content/index.html";
  if (url.pathname.startsWith("/c/")) return "/content/" + (url.pathname.slice(3) || "index.html");
  const m = /^\/raw\/[^/]+(\/.*)$/.exec(url.pathname);
  return m ? m[1] : url.pathname;
}
function candidates(url) {
  const m = /^\/raw\/([^/]+)(\/.*)$/.exec(url.pathname);
  if (!m) return [url.pathname + url.search];
  return [m[1], ...EDGES.filter((e) => e !== m[1])].map((e) => `/raw/${e}${m[2]}`);
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  if (!(url.pathname === "/fetch" || url.pathname.startsWith("/c/") || url.pathname.startsWith("/raw/"))) return;
  event.respondWith(handle(url));
});

async function handle(url) {
  const trust = await pinnedTrust();
  const sp = signedPath(url);
  for (const cand of candidates(url)) {
    try {
      const r = await fetch(cand, { cache: "no-store" });
      if (r.status >= 500) { notify(`✕ ${cand}: HTTP ${r.status}`); continue; }
      const buf = await r.arrayBuffer();
      const res = await V.verifyResponse({ status: r.status, headers: r.headers, body: buf, method: "GET", path: sp, trust });
      if (res.version < (highest.get(sp) || 0)) throw new V.VerifyError("rollback");
      highest.set(sp, res.version);
      const headers = new Headers(r.headers);
      headers.set("x-aegis-sw", "verified");
      headers.set("x-aegis-sw-source", cand);
      const resp = new Response(buf, { status: r.status, headers });
      if (r.status === 200) await (await caches.open(VERIFIED_CACHE)).put(sp, resp.clone());
      notify(`✓ ${cand} verified in browser (kid ${res.kid}, v${res.version}, ${res.ms.toFixed(2)} ms)`);
      return resp;
    } catch (err) {
      notify(`✕ ${cand} rejected by SW: ${err.code || err.message}`);
    }
  }
  const cached = await (await caches.open(VERIFIED_CACHE)).match(sp);
  if (cached) {
    const headers = new Headers(cached.headers);
    headers.set("x-aegis-sw", "stale-verified");
    notify(`↺ all providers failed; serving last copy verified by this browser for ${sp}`);
    return new Response(await cached.arrayBuffer(), { status: 200, headers });
  }
  notify(`✕ no verifiable copy of ${sp}; blocked`);
  return new Response("AEGIS: no verifiable copy available", { status: 502, headers: { "content-type": "text/plain", "x-aegis-sw": "blocked" } });
}
