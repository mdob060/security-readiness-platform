/* AEGIS dashboard. All data rendered with textContent (no innerHTML from data). */
const V = self.AegisVerify;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) el.append(k.nodeType ? k : String(k));
  return el;
}
export const badge = (cls, text, icon) => h("span", { class: `badge ${cls}` }, icon ? `${icon} ` : "", text);
export const ok = (t = "verified") => badge("good", t, "✓");
export const bad = (t) => badge("crit", t, "✕");
export const fmt = (n, d = 1) => (n === null || n === undefined || Number.isNaN(n) ? "–" : Number(n).toFixed(d));
export const time = (ts) => new Date(ts * 1000).toLocaleTimeString();

export async function api(path, opts = {}) {
  const r = await fetch(path, { credentials: "same-origin", ...opts });
  if (r.status === 401 && !path.startsWith("/auth/login")) { location.replace("/login"); throw new Error("session expired"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok && r.status !== 502 && r.status !== 404) throw new Error(`${r.status} ${JSON.stringify(data).slice(0, 200)}`);
  return data;
}
export const post = (p, body, raw = false) => api(p, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
});
export function toast(text, kind = "info", ms = 6000) {
  const box = document.getElementById("toasts");
  if (!box) return;
  const el = h("div", { class: `toast ${kind}` }, text);
  box.prepend(el);
  setTimeout(() => el.classList.add("out"), ms);
  setTimeout(() => el.remove(), ms + 400);
  while (box.children.length > 5) box.lastChild.remove();
}
export async function busy(btn, fn) {
  btn.disabled = true;
  try { return await fn(); } catch (e) { toast(e.message, "crit"); } finally { btn.disabled = false; }
}

let TRUST = null;
async function trust() { if (!TRUST) TRUST = await api("/aegis/keys"); return TRUST; }

/* ------------------------------------------------------------------ navigation */
export function show(v) {
  const b = $(`#tabs button[data-view="${v}"]`) || $('#tabs button[data-view="overview"]');
  v = b.dataset.view;
  $$("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
  $$("section.view").forEach((s) => s.classList.toggle("active", s.id === `view-${v}`));
  $("#view-title").textContent = b.querySelector("span").textContent;
  if (location.hash !== `#${v}`) history.replaceState(null, "", `#${v}`);
  if (v === "log") loadLog();
  if (v === "bft") loadBft();
  if (v === "console") $("#preview").src = "/c/index.html";
  document.dispatchEvent(new CustomEvent("aegis:view", { detail: v }));
}
$$("#tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
window.addEventListener("hashchange", () => show(location.hash.slice(1)));

/* ------------------------------------------------------------------ overview */
const TAMPER = ["none", "body", "inject_script", "header", "strip_signature", "swap_path", "replay", "forged_key", "unknown_key"];
const edgeCards = {};

function buildEdgeCard(name) {
  const sel = h("select", { onchange: (e) => post(`/aegis/lab/edge/${name}`, { tamper: e.target.value }).then(refresh) },
    ...TAMPER.map((m) => h("option", { value: m }, m)));
  const off = h("input", { type: "checkbox", onchange: (e) => post(`/aegis/lab/edge/${name}`, { offline: e.target.checked }).then(refresh) });
  const bh = h("input", { type: "checkbox", onchange: (e) => post(`/aegis/lab/edge/${name}`, { blackhole: e.target.checked }).then(refresh) });
  const lat = h("input", { type: "number", min: 0, max: 20000, step: 50, value: 0, style: "width:90px",
    onchange: (e) => post(`/aegis/lab/edge/${name}`, { latency_ms: +e.target.value || 0 }).then(refresh) });
  const state = h("div", { class: "row", style: "margin:6px 0 10px" });
  const stats = h("dl", { class: "kv" });
  const card = h("div", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between" }, h("h2", {}, name), state),
    h("div", { class: "row" }, h("label", {}, "Tamper mode ", sel),
      h("label", { class: "switch" }, off, "offline (503)"),
      h("label", { class: "switch" }, bh, "black-hole"),
      h("label", {}, "latency ms ", lat)),
    h("div", { style: "margin-top:10px" }, stats));
  $("#edge-cards").append(card);
  edgeCards[name] = { sel, off, bh, lat, state, stats };
}

function setIfIdle(el, prop, v) { if (document.activeElement !== el) el[prop] = v; }

function renderEdges(status, edges) {
  for (const e of status.edges) {
    if (!edgeCards[e.name]) buildEdgeCard(e.name);
    const c = edgeCards[e.name], st = edges[e.name] || {};
    const m = st.modes || {};
    setIfIdle(c.sel, "value", m.tamper || "none");
    setIfIdle(c.off, "checked", !!m.offline);
    setIfIdle(c.bh, "checked", !!m.blackhole);
    setIfIdle(c.lat, "value", m.latency_ms || 0);
    const br = e.breaker.state;
    c.state.replaceChildren(
      m.tamper && m.tamper !== "none" ? bad(`malicious: ${m.tamper}`) : m.offline || m.blackhole ? badge("warn", "unavailable", "!") : st.error ? badge("warn", "unreachable", "!") : ok("honest"),
      br === "open" ? bad(`circuit open ${e.breaker.reopens_in_s}s`) : br === "half_open" ? badge("warn", "half-open", "!") : badge("muted", "circuit closed"),
      e.monitor_verdict ? badge(e.monitor_verdict === "healthy" ? "good" : e.monitor_verdict === "tampered" ? "crit" : "warn", `BFT: ${e.monitor_verdict}`) : null,
    );
    const s = st.stats || {};
    c.stats.replaceChildren(
      h("dt", {}, "URL"), h("dd", {}, e.url),
      h("dt", {}, "edge stats"), h("dd", {}, `requests ${s.requests ?? "–"} · hits ${s.hits ?? "–"} · tampered ${s.tampered ?? "–"}`),
      h("dt", {}, "breaker totals"), h("dd", {}, `ok ${e.breaker.totals.success} · fail ${e.breaker.totals.failure} · security ${e.breaker.totals.security}`),
      h("dt", {}, "config version"), h("dd", {}, st.config ? String(st.config.version) : "–"),
    );
  }
}

function pct(arr, p) { if (!arr.length) return null; const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.round(p * (s.length - 1)))]; }

function renderTiles(events, status) {
  const okE = events.filter((e) => e.ok), fo = events.filter((e) => e.failover), fc = events.filter((e) => !e.ok);
  const lat = events.map((e) => e.total_ms), ver = okE.map((e) => e.verify_ms);
  const ar = document.documentElement.lang === "ar";
  const tiles = ar ? [
    ["الطلبات", events.length, "آخر 300 طلب"],
    ["موثّقة", okE.length, "قُدّمت بعد التحقق"],
    ["تحويل لمزوّد آخر", fo.length, "خدمها مزوّد بديل"],
    ["رفض آمن", fc.length, "502 - لم يُعرض شيء غير موثّق"],
    ["وسيط الزمن", `${fmt(pct(lat, .5), 2)} ms`, `P95 ${fmt(pct(lat, .95), 2)} ms`],
    ["وسيط التحقق", `${fmt(pct(ver, .5), 3)} ms`, "تجزئة + Ed25519"],
    ["مدخلات السجل", status.log.size, status.log.integrity_ok ? "السلامة سليمة" : "خلل في السلامة!"],
  ] : [
    ["Requests", events.length, "last 300 window"],
    ["Verified", okE.length, "served after verification"],
    ["Failovers", fo.length, "served by another edge"],
    ["Fail-closed", fc.length, "502, nothing unverified shown"],
    ["Median latency", `${fmt(pct(lat, .5), 2)} ms`, `P95 ${fmt(pct(lat, .95), 2)} ms`],
    ["Median verify", `${fmt(pct(ver, .5), 3)} ms`, "digest + Ed25519"],
    ["Log entries", status.log.size, status.log.integrity_ok ? "integrity OK" : "INTEGRITY FAILURE"],
  ];
  $("#tiles").replaceChildren(...tiles.map(([k, v, d]) => h("div", { class: "tile" }, h("div", { class: "k" }, k), h("div", { class: "v" }, v), h("div", { class: "d" }, d))));
  $("#p-req").textContent = events.length; $("#p-ok").textContent = okE.length;
  $("#p-fo").textContent = fo.length; $("#p-fc").textContent = fc.length; $("#p-log").textContent = status.log.size;
}

function renderEvents(events) {
  $("#events").replaceChildren(...events.slice(0, 15).map((e) => h("tr", {},
    h("td", {}, time(e.ts)), h("td", { class: "mono" }, e.path),
    h("td", {}, e.ok ? (e.failover ? badge("warn", "verified after failover", "✓") : ok()) : bad("fail-closed 502")),
    h("td", {}, e.edge || "–"),
    h("td", {}, ...e.attempts.map((a) => h("div", { class: "mono" }, `${a.edge}: ${a.outcome}${a.reason ? " · " + a.reason : ""}`))),
    h("td", { class: "num" }, fmt(e.total_ms, 2)), h("td", {}, e.log_index ?? "–"))));
}

function renderTopo(status, edges, events) {
  const svg = $("#topo");
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs, text) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v); if (text !== undefined) el.textContent = text; return el; };
  const last = events[0];
  const lastAttempt = (edge) => last && [...last.attempts].reverse().find((a) => a.edge === edge);
  const names = status.edges.map((e) => e.name);
  const pos = { browser: [70, 150], gateway: [240, 150], origin: [680, 150] };
  names.forEach((n, i) => { pos[n] = [460, names.length === 1 ? 150 : 60 + i * (180 / Math.max(1, names.length - 1))]; });
  svg.replaceChildren();
  const link = (a, b, cls) => { const [x1, y1] = pos[a], [x2, y2] = pos[b]; svg.append(s("path", { class: `link ${cls}`, d: `M${x1} ${y1} C ${(x1 + x2) / 2} ${y1}, ${(x1 + x2) / 2} ${y2}, ${x2} ${y2}` })); };
  link("browser", "gateway", last ? (last.ok ? "ok active" : "bad active") : "");
  for (const n of names) {
    const a = lastAttempt(n), m = (edges[n] || {}).modes || {};
    const cls = a ? (a.outcome === "accepted" ? "ok active" : a.outcome === "rejected" ? "bad active" : a.outcome === "unavailable" ? "down" : "") : "";
    link("gateway", n, cls);
    link(n, "origin", m.offline || m.blackhole ? "down" : "");
  }
  const node = (key, title, sub, cls = "") => {
    const [x, y] = pos[key];
    const g = s("g", { class: `node ${cls}` });
    g.append(s("rect", { x: x - 62, y: y - 28, width: 124, height: 56, rx: 10 }), s("text", { x, y: y - 3 }, title), s("text", { class: "s", x, y: y + 15 }, sub));
    svg.append(g);
  };
  node("browser", "Browser", "WebCrypto verify");
  node("gateway", "Gateway", "verify · failover", "good");
  for (const n of names) {
    const m = (edges[n] || {}).modes || {}, br = status.edges.find((e) => e.name === n).breaker.state;
    const cls = m.tamper && m.tamper !== "none" ? "bad" : m.offline || m.blackhole || br !== "closed" ? "warn" : "good";
    node(n, n, m.tamper && m.tamper !== "none" ? `tamper: ${m.tamper}` : m.offline ? "offline" : m.blackhole ? "black-hole" : `circuit ${br}`, cls);
  }
  node("origin", "Origin", "Ed25519 signer", "good");
}

function renderChart(events) {
  const svg = $("#chart"), tip = $("#tip"), wrap = $("#chart-wrap");
  const data = events.slice(0, 60).reverse();
  const W = svg.clientWidth || 600, H = 180, pad = { l: 40, r: 8, t: 10, b: 18 };
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs, text) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v); if (text !== undefined) el.textContent = text; return el; };
  svg.replaceChildren();
  if (!data.length) { svg.append(s("text", { x: W / 2, y: H / 2, "text-anchor": "middle" }, "No requests yet")); return; }
  const max = Math.max(1, ...data.map((d) => d.total_ms)) * 1.1;
  const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / max);
  const grid = s("g", { class: "grid" });
  for (let i = 0; i <= 3; i++) {
    const v = (max / 3) * i;
    grid.append(s("line", { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }));
    svg.append(s("text", { x: pad.l - 6, y: y(v) + 3, "text-anchor": "end" }, fmt(v, v < 10 ? 1 : 0)));
  }
  svg.prepend(grid);
  const slot = (W - pad.l - pad.r) / 60, bw = Math.max(2, slot - 2);
  data.forEach((d, i) => {
    const x = pad.l + i * slot + 1;
    const color = !d.ok ? "var(--critical)" : d.failover ? "var(--series-2)" : "var(--series-1)";
    const top = y(d.total_ms), base = y(0);
    const hgt = Math.max(2, base - top);
    const r = Math.min(4, bw / 2, hgt);
    // rounded data-end, square at baseline
    svg.append(s("path", { d: `M${x} ${base} V${base - hgt + r} Q${x} ${base - hgt} ${x + r} ${base - hgt} H${x + bw - r} Q${x + bw} ${base - hgt} ${x + bw} ${base - hgt + r} V${base} Z`, fill: color }));
    const hit = s("rect", { x: x - 1, y: pad.t, width: slot, height: H - pad.t - pad.b, fill: "transparent" });
    hit.addEventListener("mousemove", (ev) => {
      tip.style.display = "block";
      const b = wrap.getBoundingClientRect();
      tip.style.left = `${Math.min(ev.clientX - b.left + 12, b.width - 200)}px`; tip.style.top = `${ev.clientY - b.top - 10}px`;
      tip.textContent = `${d.path} · ${fmt(d.total_ms, 2)} ms · ${d.ok ? (d.failover ? "failover → " : "") + d.edge : "502 fail-closed"}`;
    });
    hit.addEventListener("mouseleave", () => { tip.style.display = "none"; });
    svg.append(hit);
  });
  svg.append(s("text", { x: pad.l, y: H - 4 }, "older"), s("text", { x: W - pad.r, y: H - 4, "text-anchor": "end" }, "latest"));
}

async function refresh() {
  try {
    const [status, events, edges] = await Promise.all([api("/aegis/status"), api("/aegis/events?limit=300"), api("/aegis/lab/edges").catch(() => ({}))]);
    renderEdges(status, edges); renderTiles(events, status); renderEvents(events); renderTopo(status, edges, events); renderChart(events);
  } catch (e) { console.warn(e); }
}
setInterval(refresh, 2000);
refresh();
document.addEventListener("aegis:lang", refresh);

$("#btn-traffic").addEventListener("click", (ev) => busy(ev.target, async () => {
  for (let i = 0; i < 20; i++) await fetch(i % 4 === 3 ? "/api/time" : "/fetch");
  refresh();
}));
$("#btn-reset").addEventListener("click", (ev) => busy(ev.target, async () => { await post("/aegis/lab/reset"); refresh(); }));
$("#btn-publish").addEventListener("click", (ev) => busy(ev.target, async () => { const r = await post("/aegis/lab/origin/publish-next"); toast(`Published index.html version ${r.version} (edge caches purged)`, "good"); refresh(); }));

/* ------------------------------------------------------------------ console */
function mapSignedPath(p) {
  const u = new URL(p, location.origin);
  if (u.pathname === "/fetch") return "/content/index.html";
  if (u.pathname.startsWith("/c/")) return "/content/" + (u.pathname.slice(3) || "index.html");
  const raw = /^\/raw\/[^/]+(\/.*)$/.exec(u.pathname);
  if (raw) return raw[1];
  return u.pathname;
}

async function browserVerify(r, buf, path, reqHeaders, expectedNonce) {
  try {
    const res = await V.verifyResponse({ status: r.status, headers: r.headers, body: buf, method: "GET", path: mapSignedPath(path), trust: await trust(), reqHeaders, expectedNonce });
    return { ok: true, res };
  } catch (e) { return { ok: false, code: e.code || e.message }; }
}

async function doRequest(path, extraHeaders = {}, expectedNonce) {
  const r = await fetch(path, { headers: extraHeaders, cache: "no-store" });
  const buf = await r.arrayBuffer();
  const hdrs = [...r.headers.entries()].filter(([k]) => k.startsWith("x-aegis") || ["signature", "signature-input", "content-digest", "content-type"].includes(k));
  const bv = r.headers.get("signature") ? await browserVerify(r, buf, path, Object.fromEntries(Object.entries(extraHeaders).map(([k, v]) => [k.toLowerCase(), v])), expectedNonce) : null;
  return { r, buf, hdrs, bv };
}

function renderResult(path, { r, buf, hdrs, bv }, extra) {
  const text = new TextDecoder().decode(buf);
  let attempts = [];
  if (r.status === 502) { try { attempts = JSON.parse(text).attempts || []; } catch { /* ignore */ } }
  $("#req-result").replaceChildren(
    h("div", { class: "row" }, h("b", { class: "mono" }, `GET ${path} → ${r.status}`),
      r.headers.get("x-aegis-verified") === "true" ? ok("gateway verified") : bad("gateway refused (fail-closed)"),
      bv ? (bv.ok ? ok(`browser verified (${fmt(bv.res.ms, 2)} ms)`) : bad(`browser: ${bv.code}`)) : null),
    extra || "",
    h("dl", { class: "kv", style: "margin-top:10px" }, ...hdrs.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
    attempts.length ? h("ul", { class: "timeline" }, ...attempts.map((a) => h("li", {}, a.outcome === "accepted" ? ok(a.edge) : bad(a.edge), h("span", { class: "mono" }, `${a.outcome} · ${a.reason}`)))) : "",
    bv && bv.ok ? h("details", {}, h("summary", { class: "muted" }, "Signature base (what was signed)"), h("pre", { class: "out" }, bv.res.base)) : "",
    h("details", {}, h("summary", { class: "muted" }, "Body"), h("pre", { class: "out" }, text.slice(0, 4000))),
  );
}

$$("[data-req]").forEach((b) => b.addEventListener("click", () => busy(b, async () => {
  const p = b.dataset.req;
  let headers = {}, nonce;
  if (p.startsWith("/api/")) { nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, "0")).join(""); headers = { "x-aegis-challenge": nonce }; }
  renderResult(p, await doRequest(p, headers, nonce));
  refresh();
})));

$("#btn-e2e").addEventListener("click", (ev) => busy(ev.target, async () => {
  let kp;
  try { kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]); } catch {
    $("#req-result").replaceChildren(bad("This browser lacks WebCrypto X25519; the Python test-suite covers E2E.")); return;
  }
  const pub = V.b64e(await crypto.subtle.exportKey("raw", kp.publicKey));
  const out = await doRequest("/api/secure-note", { "x-aegis-client-key": pub });
  let extra;
  try {
    const env = JSON.parse(new TextDecoder().decode(out.buf)).sensitive;
    const epk = await crypto.subtle.importKey("raw", V.b64d(env.epk), { name: "X25519" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "X25519", public: epk }, kp.privateKey, 256);
    const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: V.enc.encode("aegis-e2e-v1") }, hk, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: V.b64d(env.iv), additionalData: V.enc.encode("/api/secure-note") }, key, V.b64d(env.ct));
    extra = h("div", { style: "margin-top:10px" }, ok("decrypted in browser"), h("p", { class: "muted" }, "Edges and gateway only relayed ciphertext. Plaintext:"), h("pre", { class: "out" }, new TextDecoder().decode(plain)));
  } catch (e) { extra = bad(`decrypt failed: ${e.message}`); }
  renderResult("/api/secure-note", out, extra);
}));
$("#btn-preview").addEventListener("click", () => { $("#preview").src = `/c/index.html?t=${Date.now()}`; });

/* ------------------------------------------------------------------ scenarios */
$("#btn-scen").addEventListener("click", (ev) => busy(ev.target, async () => {
  $("#scen-body").replaceChildren(h("tr", {}, h("td", { colspan: 6, class: "muted" }, "Running… (black-hole scenario waits for the edge timeout)")));
  const rep = await post("/aegis/lab/scenarios");
  $("#scen-summary").replaceChildren(h("p", {}, rep.passed === rep.total ? ok(`${rep.passed}/${rep.total} passed`) : bad(`${rep.passed}/${rep.total} passed`), h("span", { class: "muted" }, `  ${rep.environment.platform} · Python ${rep.environment.python} · ${rep.environment.timestamp}`)));
  $("#scen-body").replaceChildren(...rep.scenarios.map((s, i) => {
    const exp = s.expected.ok ? `served by ${s.expected.edge}${s.expected.reason ? `, reject ${s.expected.reason}` : ""}` : "502 fail-closed";
    const o = s.observed;
    return h("tr", {}, h("td", {}, i + 1), h("td", {}, s.title, h("div", { class: "ar" }, s.title_ar)), h("td", { class: "mono" }, exp),
      h("td", { class: "mono" }, `${o.ok ? `${o.status} via ${o.edge}` : "502"}${o.reasons.length ? " · " + o.reasons.join(", ") : ""}`),
      h("td", { class: "num" }, fmt(o.total_ms, 2)), h("td", {}, s.passed ? ok("PASS") : bad("FAIL")));
  }));
  refresh();
}));

/* ------------------------------------------------------------------ benchmark */
$("#btn-bench").addEventListener("click", (ev) => busy(ev.target, async () => {
  $("#bench-out").textContent = "Measuring…";
  const rep = await post(`/aegis/lab/benchmark?n=${+$("#bench-n").value || 100}`);
  const rows = Object.entries(rep.scenarios).map(([k, v]) => h("tr", {}, h("td", { class: "mono" }, k),
    h("td", { class: "num" }, v.latency_ms.n), h("td", { class: "num" }, fmt(v.latency_ms.mean, 3)), h("td", { class: "num" }, fmt(v.latency_ms.median, 3)),
    h("td", { class: "num" }, fmt(v.latency_ms.p95, 3)), h("td", { class: "num" }, fmt(v.verify_ms.median, 3)),
    h("td", { class: "num" }, `${(v.availability * 100).toFixed(1)}%`),
    h("td", {}, v.detected ? `${v.detected} (${(v.detection_rate * 100).toFixed(1)}%)` : v.false_positives ? `FPR ${v.false_positives}` : "–"),
    h("td", { class: "num" }, v.failover_ms ? fmt(v.failover_ms.median, 3) : "–")));
  const b = rep.baseline_unverified_latency_ms;
  $("#bench-out").replaceChildren(
    h("table", {}, h("thead", {}, h("tr", {}, ...["Scenario", "n", "mean ms", "median ms", "P95 ms", "verify median ms", "availability", "detection / FPR", "failover median ms"].map((t) => h("th", {}, t)))), h("tbody", {}, ...rows)),
    h("p", { class: "muted" }, `Baseline without verification (edge A direct): median ${fmt(b.median, 3)} ms, P95 ${fmt(b.p95, 3)} ms. Median overhead ${fmt(rep.verification_overhead_ms_median, 3)} ms. Environment: ${rep.environment.platform}, Python ${rep.environment.python}, ${rep.environment.timestamp}.`),
    h("details", {}, h("summary", { class: "muted" }, "Raw JSON"), h("pre", { class: "out" }, JSON.stringify(rep, null, 2))));
}));

/* ------------------------------------------------------------------ transparency log */
let STH = null;
async function loadLog() {
  STH = await api("/aegis/log/sth");
  $("#sth").replaceChildren(...["tree_size", "root_hash", "timestamp", "log_id", "signature", "public_key"].flatMap((k) => [h("dt", {}, k), h("dd", {}, k === "timestamp" ? `${STH[k]} (${new Date(STH[k] * 1000).toLocaleString()})` : String(STH[k]))]));
  const log = await api("/aegis/log?limit=30");
  $("#log-body").replaceChildren(...log.entries.reverse().map((e) => {
    const x = e.entry, audit = x.type === "audit";
    const what = audit ? [x.event, x.tool, x.action, x.incident].filter(Boolean).join(" · ") : x.reason;
    return h("tr", {}, h("td", {}, e.index), h("td", {}, time(x.ts)),
      h("td", {}, audit ? badge("info", `audit: ${x.user}`) : x.decision === "accepted" ? ok("accepted") : bad("rejected")),
      h("td", { class: "mono" }, what || "–"), h("td", {}, audit ? (x.edge || (x.args && x.args.edge) || "–") : x.edge),
      h("td", { class: "mono" }, audit ? (x.ip || "–") : x.path), h("td", { class: "mono" }, e.leaf_hash.slice(0, 16) + "…"));
  }));
  if (STH.tree_size) $("#proof-i").max = STH.tree_size - 1;
}
$("#btn-sth").addEventListener("click", loadLog);
$("#btn-sth-verify").addEventListener("click", async () => {
  if (!STH) await loadLog();
  const { signature, public_key, ...head } = STH;
  const valid = await V.verifyEd25519(public_key, signature, V.enc.encode(V.canonicalJSON(head)));
  $("#sth-verify").replaceChildren(valid ? ok("STH signature valid") : bad("STH signature INVALID"));
});
$("#btn-proof").addEventListener("click", (ev) => busy(ev.target, async () => {
  const i = +$("#proof-i").value || 0;
  const p = await api(`/aegis/log/proof/${i}`);
  const leaf = await V.leafHash(V.canonicalJSON(p.entry));
  const leafOk = leaf === p.leaf_hash;
  const incl = await V.verifyInclusion(p.index, p.tree_size, leaf, p.audit_path, p.root_hash);
  $("#proof-out").replaceChildren(
    h("div", { class: "row" }, leafOk ? ok("leaf hash recomputed") : bad("leaf hash mismatch"), incl ? ok(`included in tree of size ${p.tree_size}`) : bad("inclusion proof FAILED")),
    h("dl", { class: "kv", style: "margin-top:8px" }, h("dt", {}, "entry"), h("dd", {}, JSON.stringify(p.entry)), h("dt", {}, "audit path"), h("dd", {}, `${p.audit_path.length} hashes`), h("dt", {}, "root"), h("dd", {}, p.root_hash)));
}));

/* ------------------------------------------------------------------ BFT */
async function loadBft() {
  const m = await api("/aegis/monitor");
  if (!m.enabled) { $("#bft-out").textContent = "Monitor service not configured (MONITOR_URL)."; return; }
  if (m.error) { $("#bft-out").textContent = m.error; return; }
  $("#bft-model").textContent = `N=${m.n}, f=${m.f}, quorum=${m.quorum} · ${m.model} · ${m.byzantine_simulated} Byzantine node(s) simulated (dashed).`;
  const obs = m.observations || [];
  const blocks = Object.entries(m.edges || {}).map(([edge, r]) => {
    const votes = Object.fromEntries(obs.filter((o) => o.edge === edge).map((o) => [o.node_id, o]));
    const cls = r.verdict === "healthy" ? "good" : r.verdict === "tampered" ? "crit" : "warn";
    return h("div", { class: "card", style: "margin-top:12px" },
      h("div", { class: "row", style: "justify-content:space-between" }, h("h2", {}, edge), badge(cls, `certified: ${r.verdict}`), h("span", { class: "muted mono" }, `votes ${JSON.stringify(r.votes)}`)),
      h("div", { class: "nodes", style: "margin-top:10px" }, ...m.nodes.map((n) => {
        const v = votes[n.node_id];
        const col = !v ? "var(--text-muted)" : v.verdict === "healthy" ? "var(--good)" : v.verdict === "tampered" ? "var(--critical)" : "var(--warning)";
        return h("div", { class: n.byzantine ? "byz" : "", style: `border-color:${col}` }, h("b", {}, n.node_id), h("div", { style: `color:${col}` }, v ? v.verdict : "–"), h("div", { class: "muted mono" }, v ? (v.evidence || "").slice(0, 18) : ""));
      })),
      h("p", { class: "muted" }, `Certificate: ${r.certificate.length} signatures${r.equivocators.length ? ` · equivocating (discarded): ${r.equivocators.join(", ")}` : ""}${r.rejected.length ? ` · rejected votes: ${r.rejected.length}` : ""}`));
  });
  $("#bft-out").replaceChildren(h("p", {}, `Round ${m.round} · ${new Date(m.ts * 1000).toLocaleTimeString()}`), ...blocks);
}
setInterval(() => { if ($("#view-bft").classList.contains("active")) loadBft(); }, 3000);

/* ------------------------------------------------------------------ vaccine */
let PRESETS = {};
(async () => {
  PRESETS = await api("/aegis/config/presets");
  $("#preset").replaceChildren(...Object.keys(PRESETS).map((k) => h("option", { value: k }, k)));
  $("#cfg").value = JSON.stringify(PRESETS.valid, null, 2);
})();
$("#preset").addEventListener("change", (e) => { $("#cfg").value = JSON.stringify(PRESETS[e.target.value], null, 2); });
function renderStages(stages, head) {
  $("#vaccine-out").replaceChildren(head, h("ul", { class: "timeline" }, ...stages.map((s) => h("li", {}, s.ok ? ok(s.stage) : bad(s.stage), h("span", { class: "mono" }, s.detail)))));
}
$("#btn-validate").addEventListener("click", (ev) => busy(ev.target, async () => {
  const r = await post("/aegis/config/validate", $("#cfg").value, true);
  renderStages(r.stages, h("p", {}, r.ok ? ok("candidate accepted") : bad("candidate rejected before reaching any edge")));
}));
$("#btn-deploy").addEventListener("click", (ev) => busy(ev.target, async () => {
  const r = await post("/aegis/config/deploy", $("#cfg").value, true);
  renderStages(r.timeline, h("p", {}, r.deployed ? ok("deployed to all edges") : r.rolled_back ? badge("warn", "canary failed: rolled back automatically", "↺") : bad("rejected before deployment")));
  refresh();
}));

/* ------------------------------------------------------------------ AI */
$("#btn-ai").addEventListener("click", (ev) => busy(ev.target, async () => {
  const r = await api("/aegis/anomaly");
  $("#ai-out").replaceChildren(
    h("p", {}, badge("info", `model: ${r.model || "n/a"}`), " ", badge("muted", "advisory only"), " ", h("span", { class: "muted" }, `${r.samples} samples`)),
    h("p", {}, r.summary),
    ...r.findings.map((f) => h("div", { class: `finding ${f.severity}` }, h("b", {}, `${f.severity === "critical" ? "✕" : "!"} ${f.title}`), h("div", { class: "muted" }, f.evidence), h("div", {}, `Suggestion: ${f.suggestion}`))),
    r.anomalies.length ? h("table", {}, h("thead", {}, h("tr", {}, ...["Time", "Edge", "Path", "Score", "Latency ms", "Attempts", "Rejected", "Upstream err"].map((t) => h("th", {}, t)))),
      h("tbody", {}, ...r.anomalies.map((a) => h("tr", {}, h("td", {}, time(a.ts)), h("td", {}, a.edge), h("td", { class: "mono" }, a.path), h("td", { class: "num" }, a.score), h("td", { class: "num" }, a.latency_ms), h("td", { class: "num" }, a.attempts), h("td", { class: "num" }, a.rejected), h("td", { class: "num" }, a.upstream_error))))) : "",
    r.per_edge ? h("p", { class: "muted mono" }, `per edge: ${JSON.stringify(r.per_edge)}`) : "");
}));

/* ------------------------------------------------------------------ service worker */
const swLog = [];
function logSw(msg) { swLog.unshift(`${new Date().toLocaleTimeString()}  ${msg}`); $("#sw-log").textContent = swLog.slice(0, 40).join("\n"); }
async function swState() {
  const reg = "serviceWorker" in navigator ? await navigator.serviceWorker.getRegistration("/") : null;
  $("#p-sw").textContent = reg && reg.active ? "SW: active" : "SW: off";
  return reg;
}
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.addEventListener("message", (e) => logSw(e.data && e.data.msg ? e.data.msg : JSON.stringify(e.data)));
  swState();
}
$("#btn-sw-on").addEventListener("click", async () => {
  if (!("serviceWorker" in navigator)) { logSw("Service Workers unavailable (needs https or localhost)"); return; }
  await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  await navigator.serviceWorker.ready;
  logSw("registered; trust store pinned at install"); swState();
});
$("#btn-sw-off").addEventListener("click", async () => { const r = await swState(); if (r) await r.unregister(); logSw("unregistered"); swState(); });
$$("[data-raw]").forEach((b) => b.addEventListener("click", () => busy(b, async () => {
  const reg = await swState();
  const path = `/raw/${b.dataset.raw}/content/index.html`;
  const r = await fetch(path, { cache: "no-store" });
  const sw = r.headers.get("x-aegis-sw");
  $("#sw-out").replaceChildren(h("div", { class: "row" }, h("b", { class: "mono" }, `GET ${path} → ${r.status}`),
    !reg || !reg.active ? badge("warn", "SW not active: response NOT verified by browser", "!") :
      sw === "verified" ? ok(`SW verified (served by ${r.headers.get("x-aegis-sw-source")})`) :
        sw === "stale-verified" ? badge("warn", "SW served last verified copy from cache", "↺") : bad(`SW: ${sw || "blocked"}`)));
})));
