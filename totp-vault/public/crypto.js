// Shared browser-side crypto + API helpers (design doc ch. 4).
// PBKDF2-SHA256, 600,000 iterations. The master password never leaves the
// browser; only the derived login_hash is sent to the server. login_hash and
// vault_key use DIFFERENT salts and are never mixed.
export const PBKDF2_ITERATIONS = 600000;

export function b64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}
export function unb64(s) {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}
export async function deriveBits(password, salt, bits = 256) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, key, bits));
}
export async function deriveVaultKey(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    key,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
export async function encryptItem(vaultKey, obj) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, vaultKey, new TextEncoder().encode(JSON.stringify(obj)));
  return { encrypted_blob: b64(new Uint8Array(ct)), iv: b64(iv) };
}
export async function decryptItem(vaultKey, item) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(item.iv) }, vaultKey, unb64(item.encrypted_blob));
  return JSON.parse(new TextDecoder().decode(pt));
}

// Throws an Error whose .message is the server's error code (or http_<status>)
// and whose .status is the HTTP status code.
export async function api(path, method, body) {
  const res = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `http_${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}
