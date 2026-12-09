// Device identity: a P-256 key pair generated on the phone. The private key is created
// NON-EXTRACTABLE by WebCrypto and kept as an opaque CryptoKey in IndexedDB, so not even this
// app's own JavaScript can read it out. Every write to the gateway is signed with it; a stolen
// bearer token alone is useless.
const DB = "aegis-responder";
const STORE = "keys";
const ID = "device";

function idb(): Promise<IDBDatabase> {
  return new Promise((ok, fail) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => ok(r.result);
    r.onerror = () => fail(r.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  const db = await idb();
  return new Promise((ok, fail) => {
    const req = fn(db.transaction(STORE, mode).objectStore(STORE));
    req.onsuccess = () => ok(req.result as T);
    req.onerror = () => fail(req.error);
  });
}

export async function deviceKey(create = true): Promise<CryptoKeyPair | null> {
  const cur = await tx<CryptoKeyPair | undefined>("readonly", (s) => s.get(ID));
  if (cur || !create) return cur ?? null;
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  await tx("readwrite", (s) => s.put(pair, ID));
  return pair;
}

export async function resetKey(): Promise<void> {
  await tx("readwrite", (s) => s.delete(ID));
}

const b64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)));

export async function publicKeyB64(): Promise<string> {
  const k = (await deviceKey())!;
  return b64(await crypto.subtle.exportKey("spki", k.publicKey));
}

export async function fingerprint(): Promise<string> {
  const k = await deviceKey(false);
  if (!k) return "-";
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", await crypto.subtle.exportKey("spki", k.publicKey)));
  return Array.from(h.slice(0, 8), (x) => x.toString(16).padStart(2, "0")).join(":").toUpperCase();
}

const hex = (buf: ArrayBuffer) => Array.from(new Uint8Array(buf), (x) => x.toString(16).padStart(2, "0")).join("");

/** x-aegis-device-sig = t=<unix>;sig=<b64 r||s> over METHOD\npath\nts\nsha256hex(body). */
export async function signHeader(method: string, path: string, body: string): Promise<string> {
  const k = (await deviceKey(false))!;
  const ts = Math.floor(Date.now() / 1000).toString();
  const enc = new TextEncoder();
  const digest = hex(await crypto.subtle.digest("SHA-256", enc.encode(body)));
  const msg = enc.encode(`${method.toUpperCase()}\n${path}\n${ts}\n${digest}`);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, msg); // IEEE P1363 r||s
  return `t=${ts};sig=${b64(sig)}`;
}
