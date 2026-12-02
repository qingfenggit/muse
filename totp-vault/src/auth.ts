// Auth (design doc ch. 5): the server never sees the master password.
// The browser derives, with PBKDF2-SHA256 600k:
//   login_hash = PBKDF2(password, login_salt)   -> sent, stored, compared
//   vault_key  = PBKDF2(password, vault_salt)   -> AES-GCM, never sent
// Sessions: only the SHA-256 of the token is stored; the token itself only
// ever appears in an HttpOnly/Secure/SameSite=Strict cookie.
import { audit } from "./audit";
import { limiterCheck, limiterClear, limiterRecordFailure, recoveryAccountLimit, recoveryIpLimit } from "./ratelimit";

export interface Env {
  DB: D1Database;
  BLOCKLIST: KVNamespace;
  LOGIN_LIMITER: DurableObjectNamespace;
  RECOVERY_EDGE_LIMITER: RateLimit;
  ASSETS: Fetcher;
}

const SESSION_DAYS = 7;

export function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export function bytesToB64(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b));
}
export function bytesToHex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(digest));
}
export function randomTokenHex(bytes = 32): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(bytes)));
}
export function generateRecoveryCode(): string {
  return randomTokenHex(16).toUpperCase().match(/.{8}/g)!.join("-");
}
export function sessionCookie(token: string, maxAgeSec: number): string {
  return `session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}`;
}
export const clearedSessionCookie = "session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";

export function getSessionToken(request: Request): string | null {
  const cookie = request.headers.get("Cookie") ?? "";
  const m = /(?:^|;\s*)session=([^;]+)/.exec(cookie);
  return m ? decodeURIComponent(m[1]!) : null;
}

export interface SessionUser {
  id: string;
  email: string;
  email_verified: boolean;
  is_admin: boolean;
  vault_salt_b64: string;
}

export async function requireSession(env: Env, request: Request): Promise<SessionUser | null> {
  const token = getSessionToken(request);
  if (!token) return null;
  const hash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT s.user_id, s.expires_at, u.email, u.email_verified, u.is_admin, u.vault_salt FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
  )
    .bind(hash)
    .first<{ user_id: string; expires_at: number; email: string; email_verified: number; is_admin: number; vault_salt: ArrayBuffer }>();
  if (!row || row.expires_at <= Date.now()) return null;
  return {
    id: row.user_id,
    email: row.email,
    email_verified: row.email_verified === 1,
    is_admin: row.is_admin === 1,
    vault_salt_b64: bytesToB64(new Uint8Array(row.vault_salt)),
  };
}

export function json(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

export function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

function rateLimited(retryAfterSec: number): Response {
  return json({ error: "too_many_requests" }, 429, { "Retry-After": String(retryAfterSec) });
}

function limiterUnavailable(scope: string): Response {
  audit("limiter_unavailable", { scope });
  return json({ error: "temporarily_unavailable" }, 503, { "Retry-After": "60" });
}

async function recoveryEdgeLimit(env: Env, ip: string) {
  return env.RECOVERY_EDGE_LIMITER.limit({ key: ip });
}

// Decisions for the design doc's three open items (see README.md):
//  1. Account system: email only.
//  2. Recovery model (MVP): a recovery code resets the password AND clears
//     the vault. There is no server-side backdoor key. A backup-key model
//     needs a separate security review before it replaces this.
//  3. PBKDF2: 600,000 iterations, SHA-256, client-side (see public/app.js).
export async function handleAuth(env: Env, request: Request, path: string): Promise<Response> {
  const url = new URL(request.url);
  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const ua = request.headers.get("User-Agent") ?? "";

  if (path === "/api/auth/salt" && request.method === "GET") {
    // Pre-login salt endpoint. The login hash cannot be derived without
    // login_salt, so the client must fetch it before POST /login.
    // For unknown emails a deterministic dummy salt is returned, so the
    // response shape alone does not reveal whether the account exists;
    // a password guess is still rate-limited by the login limiter.
    const email = url.searchParams.get("email") ?? "";
    if (!isValidEmail(email)) return json({ error: "invalid_request" }, 400);
    const user = await env.DB.prepare("SELECT login_salt FROM users WHERE email = ?")
      .bind(email)
      .first<{ login_salt: ArrayBuffer }>();
    if (user) return json({ login_salt: bytesToB64(new Uint8Array(user.login_salt)) });
    const dummyDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`totp-vault-dummy-salt:${email}`));
    return json({ login_salt: bytesToB64(new Uint8Array(dummyDigest).slice(0, 16)) });
  }

  if (path === "/api/auth/register" && request.method === "POST") {
    const body = (await request.json().catch(() => null)) as {
      email?: string; login_salt?: string; login_hash?: string; vault_salt?: string;
    } | null;
    if (!body || !isValidEmail(body.email ?? "") || !body.login_salt || !body.login_hash || !body.vault_salt) {
      return json({ error: "invalid_request" }, 400);
    }
    let loginSalt: Uint8Array, loginHash: Uint8Array, vaultSalt: Uint8Array;
    try {
      loginSalt = b64ToBytes(body.login_salt);
      loginHash = b64ToBytes(body.login_hash);
      vaultSalt = b64ToBytes(body.vault_salt);
    } catch {
      return json({ error: "invalid_request" }, 400);
    }
    if (loginSalt.length < 16 || vaultSalt.length < 16 || loginHash.length !== 32) {
      return json({ error: "invalid_request" }, 400);
    }
    const userId = crypto.randomUUID();
    const now = Date.now();
    try {
      await env.DB.prepare(
        "INSERT INTO users (id, email, login_salt, login_hash, vault_salt, email_verified, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
      )
        .bind(userId, body.email, loginSalt, loginHash, vaultSalt, now, now)
        .run();
    } catch {
      return json({ error: "email_exists" }, 409);
    }
    // 10 one-time recovery codes; only hashes are stored, plaintext is
    // shown exactly once in this response.
    const codes: string[] = [];
    const stmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 10; i++) {
      const code = generateRecoveryCode();
      codes.push(code);
      stmts.push(
        env.DB.prepare("INSERT INTO recovery_codes (id, user_id, code_hash, used_at) VALUES (?, ?, ?, NULL)").bind(
          crypto.randomUUID(), userId, await sha256Hex(code),
        ),
      );
    }
    await env.DB.batch(stmts);
    audit("register", { email: body.email ?? "" });
    return json({ user_id: userId, recovery_codes: codes }, 201);
  }

  if (path === "/api/auth/login" && request.method === "POST") {
    const body = (await request.json().catch(() => null)) as { email?: string; login_hash?: string } | null;
    if (!body || !isValidEmail(body.email ?? "") || !body.login_hash) {
      return json({ error: "invalid_request" }, 400);
    }
    const email = body.email!;
    // NOTE: Turnstile server-side verification belongs here before issuing
    // a session in production (dashboard WAF + Turnstile are not code).
    // This scaffold accepts the token field if present and does not trust
    // it until a TURNSTILE_SECRET is configured; see README.md.
    const check = await limiterCheck(env, email).catch(() => null);
    if (!check) return limiterUnavailable("login_check");
    if (check.locked) return rateLimited(check.retryAfterSec);
    const user = await env.DB.prepare("SELECT id, login_hash, vault_salt FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string; login_hash: ArrayBuffer; vault_salt: ArrayBuffer }>();
    let ok = false;
    if (user) {
      try {
        ok = constantTimeEqual(new Uint8Array(user.login_hash), b64ToBytes(body.login_hash));
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      // Unified message + normalised path: never reveal whether the
      // account exists, and record the failure for the limiter.
      const recorded = await limiterRecordFailure(env, email).catch(() => null);
      if (!recorded) return limiterUnavailable("login_failure");
      audit("login_failed", { ip });
      return json({ error: "invalid_credentials" }, 401);
    }
    const cleared = await limiterClear(env, email).catch(() => null);
    if (!cleared) return limiterUnavailable("login_clear");
    if (cleared.locked) return rateLimited(cleared.retryAfterSec);
    if (!user) return json({ error: "invalid_credentials" }, 401);
    const token = randomTokenHex(32);
    const tokenHash = await sha256Hex(token);
    const expiresAt = Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
    await env.DB.prepare(
      "INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(tokenHash, user.id, expiresAt, ip, ua, Date.now())
      .run();
    audit("login_ok", { ip });
    return json(
      { user_id: user.id, vault_salt: bytesToB64(new Uint8Array(user.vault_salt)) },
      200,
      { "Set-Cookie": sessionCookie(token, SESSION_DAYS * 24 * 3600) },
    );
  }

  if (path === "/api/auth/logout" && request.method === "POST") {
    const token = getSessionToken(request);
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
    }
    return json({ ok: true }, 200, { "Set-Cookie": clearedSessionCookie });
  }

  if (path === "/api/auth/me" && request.method === "GET") {
    const user = await requireSession(env, request);
    if (!user) return json({ error: "unauthorized" }, 401);
    return json({ user_id: user.id, email: user.email, email_verified: user.email_verified, is_admin: user.is_admin, vault_salt: user.vault_salt_b64 });
  }

  if (path === "/api/auth/change-password" && request.method === "POST") {
    const user = await requireSession(env, request);
    if (!user) return json({ error: "unauthorized" }, 401);
    if (!user.email_verified) return json({ error: "email_not_verified" }, 403);
    const body = (await request.json().catch(() => null)) as {
      login_salt?: string; login_hash?: string; vault_salt?: string;
      items?: { encrypted_blob: string; iv: string }[];
    } | null;
    if (!body || !body.login_salt || !body.login_hash || !body.vault_salt || !Array.isArray(body.items)) {
      return json({ error: "invalid_request" }, 400);
    }
    const now = Date.now();
    const stmts: D1PreparedStatement[] = [
      env.DB.prepare("UPDATE users SET login_salt = ?, login_hash = ?, vault_salt = ?, updated_at = ? WHERE id = ?").bind(
        b64ToBytes(body.login_salt), b64ToBytes(body.login_hash), b64ToBytes(body.vault_salt), now, user.id,
      ),
      env.DB.prepare("DELETE FROM vault_items WHERE user_id = ?").bind(user.id),
    ];
    for (const item of body.items) {
      stmts.push(
        env.DB.prepare("INSERT INTO vault_items (id, user_id, encrypted_blob, iv, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(
          crypto.randomUUID(), user.id, b64ToBytes(item.encrypted_blob), b64ToBytes(item.iv), now, now,
        ),
      );
    }
    // All sessions are invalidated on password change (design doc ch. 5).
    stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id));
    await env.DB.batch(stmts);
    audit("change_password", {});
    return json({ ok: true }, 200, { "Set-Cookie": clearedSessionCookie });
  }

  if (path === "/api/auth/recover" && request.method === "POST") {
    const edge = await recoveryEdgeLimit(env, ip).catch(() => null);
    if (typeof edge?.success !== "boolean") return limiterUnavailable("recovery_edge");
    if (!edge.success) return rateLimited(60);
    const body = (await request.json().catch(() => null)) as {
      email?: string; recovery_code?: string; login_salt?: string; login_hash?: string; vault_salt?: string;
    } | null;
    if (typeof body?.email !== "string" || !isValidEmail(body.email) || typeof body.recovery_code !== "string" ||
        typeof body.login_salt !== "string" || typeof body.login_hash !== "string" || typeof body.vault_salt !== "string") {
      return json({ error: "invalid_request" }, 400);
    }
    const ipLimit = await recoveryIpLimit(env, ip).catch(() => null);
    if (!ipLimit) return limiterUnavailable("recovery_ip");
    if (ipLimit.locked) return rateLimited(ipLimit.retryAfterSec);
    const accountLimit = await recoveryAccountLimit(env, body.email).catch(() => null);
    if (!accountLimit) return limiterUnavailable("recovery_account");
    if (accountLimit.locked) return rateLimited(accountLimit.retryAfterSec);
    let loginSalt: Uint8Array, loginHash: Uint8Array, vaultSalt: Uint8Array;
    try {
      loginSalt = b64ToBytes(body.login_salt);
      loginHash = b64ToBytes(body.login_hash);
      vaultSalt = b64ToBytes(body.vault_salt);
    } catch {
      return json({ error: "invalid_request" }, 400);
    }
    if (loginSalt.length < 16 || vaultSalt.length < 16 || loginHash.length !== 32) {
      return json({ error: "invalid_request" }, 400);
    }
    const user = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(body.email).first<{ id: string }>();
    if (!user) return json({ error: "invalid_recovery_code" }, 401);
    const codeHash = await sha256Hex(body.recovery_code);
    const codeRow = await env.DB.prepare(
      "SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
      .bind(user.id, codeHash)
      .first<{ id: string }>();
    if (!codeRow) return json({ error: "invalid_recovery_code" }, 401);
    const now = Date.now();
    const claim = crypto.randomUUID();
    const claimed = "EXISTS (SELECT 1 FROM recovery_codes WHERE id = ? AND recovery_claim = ?)";
    const [consumed, reset, clearedVault, clearedSessions] = await env.DB.batch([
      env.DB.prepare("UPDATE recovery_codes SET used_at = ?, recovery_claim = ? WHERE id = ? AND used_at IS NULL")
        .bind(now, claim, codeRow.id),
      env.DB.prepare(`UPDATE users SET login_salt = ?, login_hash = ?, vault_salt = ?, updated_at = ? WHERE id = ? AND ${claimed}`)
        .bind(loginSalt, loginHash, vaultSalt, now, user.id, codeRow.id, claim),
      env.DB.prepare(`DELETE FROM vault_items WHERE user_id = ? AND ${claimed}`).bind(user.id, codeRow.id, claim),
      env.DB.prepare(`DELETE FROM sessions WHERE user_id = ? AND ${claimed}`).bind(user.id, codeRow.id, claim),
    ]);
    if (!consumed?.success || !reset?.success || !clearedVault?.success || !clearedSessions?.success) {
      throw new Error("Recovery batch failed");
    }
    if (consumed.meta.changes === 0 && reset.meta.changes === 0 &&
        clearedVault.meta.changes === 0 && clearedSessions.meta.changes === 0) {
      return json({ error: "invalid_recovery_code" }, 401);
    }
    if (consumed.meta.changes !== 1 || reset.meta.changes !== 1) throw new Error("Unexpected recovery batch result");
    audit("recover", {});
    return json({ ok: true, vault_cleared: true });
  }

  if (path === "/api/me/sessions" && request.method === "GET") {
    const user = await requireSession(env, request);
    if (!user) return json({ error: "unauthorized" }, 401);
    const token = getSessionToken(request);
    const currentHash = token ? await sha256Hex(token) : "";
    const rows = await env.DB.prepare(
      "SELECT token_hash, expires_at, ip, user_agent, created_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC",
    )
      .bind(user.id)
      .all<{ token_hash: string; expires_at: number; ip: string | null; user_agent: string | null; created_at: number }>();
    return json({
      sessions: (rows.results ?? []).map((r) => ({
        id: r.token_hash.slice(0, 12),
        token_hash: r.token_hash,
        current: r.token_hash === currentHash,
        expires_at: r.expires_at,
        ip: r.ip,
        user_agent: r.user_agent,
        created_at: r.created_at,
      })),
    });
  }

  if (path === "/api/me/sessions" && request.method === "DELETE") {
    const user = await requireSession(env, request);
    if (!user) return json({ error: "unauthorized" }, 401);
    const body = (await request.json().catch(() => null)) as { token_hash?: string } | null;
    if (!body?.token_hash) return json({ error: "invalid_request" }, 400);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ? AND user_id = ?").bind(body.token_hash, user.id).run();
    return json({ ok: true });
  }

  return json({ error: "not_found" }, 404);
}
