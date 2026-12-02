// RFC 4226 / RFC 6238 TOTP, pure client-side. No dependency, no network.
// Default: HMAC-SHA1, 6 digits, 30s window. Display uses the current window;
// verification-style use may allow +/-1 window for clock drift (see app.js).
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function normalizeBase32(input) {
  return input.toUpperCase().replace(/[\s\-]/g, "").replace(/=+$/, "");
}

export function base32Decode(input) {
  const clean = normalizeBase32(input);
  let bits = 0, value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("invalid_base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export function validatePeriod(value = 30) {
  const period = typeof value === "number" ? value : Number(value);
  if (!Number.isInteger(period) || period < 10 || period > 300) {
    throw new Error("时间步长必须是 10–300 秒之间的整数");
  }
  return period;
}

export function parseOtpauth(url) {
  const u = new URL(url);
  if (u.protocol !== "otpauth:" || u.hostname !== "totp") throw new Error("not_totp_otpauth");
  const secret = u.searchParams.get("secret");
  if (!secret) throw new Error("missing_secret");
  const label = decodeURIComponent(u.pathname.replace(/^\//, ""));
  const [issuerFromLabel, account] = label.includes(":") ? label.split(/:(.*)/s).filter(Boolean) : [null, label];
  return {
    issuer: u.searchParams.get("issuer") || issuerFromLabel || "",
    account: account || "",
    secret: normalizeBase32(secret),
    period: validatePeriod(u.searchParams.get("period") ?? 30),
  };
}

async function hmacSha1(keyBytes, counter) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  // counter fits in low 32 bits for any realistic time value
  view.setUint32(4, counter >>> 0);
  const sig = await crypto.subtle.sign("HMAC", key, msg);
  return new Uint8Array(sig);
}

export async function hotp(secretBase32, counter, digits = 6) {
  const keyBytes = base32Decode(secretBase32);
  const sig = await hmacSha1(keyBytes, counter);
  const offset = sig[sig.length - 1] & 0x0f;
  const code =
    ((sig[offset] & 0x7f) << 24) | ((sig[offset + 1] & 0xff) << 16) | ((sig[offset + 2] & 0xff) << 8) | (sig[offset + 3] & 0xff);
  return String(code % 10 ** digits).padStart(digits, "0");
}

export async function totp(secretBase32, timeMs = Date.now(), digits = 6, period = 30) {
  const counter = Math.floor(timeMs / 1000 / period);
  return hotp(secretBase32, counter, digits);
}

export function secondsLeft(timeMs = Date.now(), period = 30) {
  return period - (Math.floor(timeMs / 1000) % period);
}
