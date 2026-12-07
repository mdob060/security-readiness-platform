/* AEGIS browser-side verifier (shared by the dashboard and the Service Worker).
 * Mirrors aegis/core/signatures.py: Content-Digest (SHA-256) + Ed25519 over an
 * RFC 9421-style signature base. Requires WebCrypto Ed25519 (Chrome 137+,
 * Firefox 129+, Safari 17+).
 */
(function (g) {
  "use strict";
  const enc = new TextEncoder();
  const REQUIRED = ['"@status"', '"content-digest"', '"content-type"', '"x-aegis-version"', '"@method";req', '"@path";req'];

  class VerifyError extends Error {
    constructor(code, detail) { super(code + (detail ? ": " + detail : "")); this.code = code; }
  }
  const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const b64e = (buf) => { let s = ""; new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };
  const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
  };
  const ctEqual = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
  const norm = (v) => String(v).trim().split(/\s+/).join(" ");

  function parseSignatureInput(value) {
    const v = value.trim();
    const m = /^aegis=\(([^)]*)\)((?:;[a-z]+=(?:"[^"\\]*"|-?\d+))*)$/.exec(v);
    if (!m) throw new VerifyError("malformed_signature");
    const comps = m[1].trim() ? m[1].trim().split(/\s+/) : [];
    const params = {};
    const re = /;([a-z]+)=(?:"([^"]*)"|(-?\d+))/g;
    let x;
    while ((x = re.exec(m[2]))) params[x[1]] = x[2] !== undefined ? x[2] : parseInt(x[3], 10);
    if (params.created === undefined || params.keyid === undefined) throw new VerifyError("malformed_signature");
    return { comps, params, serialized: v.slice("aegis=".length) };
  }

  const keyCache = new Map();
  async function importKey(b64) {
    if (!keyCache.has(b64)) {
      keyCache.set(b64, crypto.subtle.importKey("raw", b64d(b64), { name: "Ed25519" }, false, ["verify"]));
    }
    return keyCache.get(b64);
  }

  /**
   * @param {object} o
   *   status, headers (Headers), body (ArrayBuffer), method, path,
   *   trust: {keys:[{kid, public_key, status}]}, expectedNonce?, reqHeaders?
   */
  async function verifyResponse(o) {
    const t0 = performance.now();
    const h = (n) => o.headers.get(n);
    const sigInput = h("signature-input"), sig = h("signature"), digest = h("content-digest");
    if (!sigInput || !sig) throw new VerifyError("missing_signature");
    if (!digest) throw new VerifyError("missing_digest");
    const dm = /sha-256=:([A-Za-z0-9+/=]+):/.exec(digest);
    if (!dm) throw new VerifyError("digest_mismatch", "no sha-256");
    if (!ctEqual(b64d(dm[1]), await sha256(o.body))) throw new VerifyError("digest_mismatch");

    const p = parseSignatureInput(sigInput);
    if (p.params.alg !== "ed25519") throw new VerifyError("bad_algorithm");
    if (p.params.tag !== "aegis-v1") throw new VerifyError("bad_tag");
    for (const c of REQUIRED) if (!p.comps.includes(c)) throw new VerifyError("insufficient_coverage", c);
    const key = (o.trust.keys || []).find((k) => k.kid === p.params.keyid);
    if (!key) throw new VerifyError("unknown_key", p.params.keyid);
    if (key.status === "revoked") throw new VerifyError("revoked_key", p.params.keyid);

    const now = Math.floor(Date.now() / 1000), skew = 30;
    if (p.params.created > now + skew) throw new VerifyError("not_yet_valid");
    if (p.params.expires === undefined) throw new VerifyError("missing_expiry");
    if (now > p.params.expires + skew) throw new VerifyError("expired");
    if (o.expectedNonce && p.params.nonce !== o.expectedNonce) throw new VerifyError("nonce_mismatch");

    const lines = [];
    for (const comp of p.comps) {
      const m = /^"([a-z0-9@\-_.]+)"((?:;[a-z]+)*)$/.exec(comp);
      if (!m) throw new VerifyError("malformed_signature");
      const name = m[1], isReq = (m[2] || "").includes(";req");
      let val;
      if (name === "@status") val = String(o.status);
      else if (name === "@method") val = (o.method || "GET").toUpperCase();
      else if (name === "@path") val = o.path;
      else {
        val = isReq ? (o.reqHeaders || {})[name] : h(name);
        if (val === undefined || val === null) throw new VerifyError("missing_component", comp);
      }
      lines.push(`${comp}: ${norm(val)}`);
    }
    lines.push(`"@signature-params": ${p.serialized}`);
    const base = enc.encode(lines.join("\n"));
    const sm = /^aegis=:([A-Za-z0-9+/=]+):$/.exec(sig.trim());
    if (!sm) throw new VerifyError("malformed_signature");
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, await importKey(key.public_key), b64d(sm[1]), base);
    if (!ok) throw new VerifyError("bad_signature");
    return { kid: p.params.keyid, version: parseInt(h("x-aegis-version") || "0", 10), nonce: p.params.nonce,
             expires: p.params.expires, ms: performance.now() - t0, base: lines.join("\n") };
  }

  // RFC 9162 inclusion proof verification
  async function verifyInclusion(index, size, leafB64, pathB64, rootB64) {
    let fn = index, sn = size - 1, r = b64d(leafB64);
    if (index >= size) return false;
    for (const pb of pathB64) {
      const p = b64d(pb);
      if (sn === 0) return false;
      if ((fn & 1) || fn === sn) {
        r = await sha256(concat(new Uint8Array([1]), p, r));
        if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
      } else {
        r = await sha256(concat(new Uint8Array([1]), r, p));
      }
      fn >>= 1; sn >>= 1;
    }
    return sn === 0 && b64e(r) === rootB64;
  }

  async function leafHash(entryJson) { return b64e(await sha256(concat(new Uint8Array([0]), enc.encode(entryJson)))); }

  function canonicalJSON(obj) {
    if (Array.isArray(obj)) return "[" + obj.map(canonicalJSON).join(",") + "]";
    if (obj && typeof obj === "object") {
      return "{" + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ":" + canonicalJSON(obj[k])).join(",") + "}";
    }
    return JSON.stringify(obj);
  }

  async function verifyEd25519(pubB64, sigB64, bytes) {
    return crypto.subtle.verify({ name: "Ed25519" }, await importKey(pubB64), b64d(sigB64), bytes);
  }

  g.AegisVerify = { verifyResponse, verifyInclusion, leafHash, canonicalJSON, verifyEd25519, VerifyError, b64d, b64e, enc };
})(typeof self !== "undefined" ? self : window);
