// Admin API. Every route requires a valid session whose user has is_admin=1:
//   no session  -> 401 unauthorized
//   not admin   -> 403 forbidden
// The user objects returned here only ever expose id, email, email_verified,
// is_admin and created_at. Salts, hashes and session/recovery tokens are
// never included (see the SELECT column lists and userRow()).
//
// There is deliberately NO self-service elevation endpoint. The first admin
// is set by operations directly in D1 (see README.md).
import { audit } from "./audit";
import {
  b64ToBytes,
  generateRecoveryCode,
  isValidEmail,
  json,
  requireSession,
  sha256Hex,
  type Env,
} from "./auth";

const EMAIL_VERIFIED = 1;
const RECOVERY_CODE_COUNT = 10;

interface AdminUserRow {
  id: string;
  email: string;
  email_verified: number;
  is_admin: number;
  created_at: number;
}

function userRow(r: AdminUserRow) {
  return {
    id: r.id,
    email: r.email,
    email_verified: r.email_verified === 1,
    is_admin: r.is_admin === 1,
    created_at: r.created_at,
  };
}

export async function handleAdmin(env: Env, request: Request, path: string): Promise<Response> {
  const user = await requireSession(env, request);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!user.is_admin) return json({ error: "forbidden" }, 403);

  if (path === "/api/admin/users" && request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT id, email, email_verified, is_admin, created_at FROM users ORDER BY created_at ASC",
    ).all<AdminUserRow>();
    return json({ users: (rows.results ?? []).map(userRow) });
  }

  if (path === "/api/admin/users" && request.method === "POST") {
    // Same body as /api/auth/register. Admin-created accounts are marked
    // verified immediately, and get the same 10 one-time recovery codes
    // (only their SHA-256 is stored; plaintext is returned exactly once).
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
        "INSERT INTO users (id, email, login_salt, login_hash, vault_salt, email_verified, is_admin, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
      )
        .bind(userId, body.email, loginSalt, loginHash, vaultSalt, EMAIL_VERIFIED, now, now)
        .run();
    } catch {
      return json({ error: "email_exists" }, 409);
    }
    const codes: string[] = [];
    const stmts: D1PreparedStatement[] = [];
    for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
      const code = generateRecoveryCode();
      codes.push(code);
      stmts.push(
        env.DB.prepare("INSERT INTO recovery_codes (id, user_id, code_hash, used_at) VALUES (?, ?, ?, NULL)").bind(
          crypto.randomUUID(), userId, await sha256Hex(code),
        ),
      );
    }
    await env.DB.batch(stmts);
    audit("admin_create_user", { actor: user.id });
    return json({ user_id: userId, recovery_codes: codes }, 201);
  }

  const verifyMatch = /^\/api\/admin\/users\/([^/]+)\/verify$/.exec(path);
  if (verifyMatch && request.method === "POST") {
    const targetId = decodeURIComponent(verifyMatch[1]!);
    const target = await env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(targetId).first<{ id: string }>();
    if (!target) return json({ error: "not_found" }, 404);
    await env.DB.prepare("UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?").bind(Date.now(), targetId).run();
    audit("admin_verify_user", { actor: user.id, target: targetId });
    return json({ ok: true });
  }

  const adminMatch = /^\/api\/admin\/users\/([^/]+)\/admin$/.exec(path);
  if (adminMatch && request.method === "POST") {
    const targetId = decodeURIComponent(adminMatch[1]!);
    const body = (await request.json().catch(() => null)) as { is_admin?: unknown } | null;
    if (!body || typeof body.is_admin !== "boolean") return json({ error: "invalid_request" }, 400);
    // An admin can never remove their own admin flag, so a lone admin
    // cannot lock themselves out of the admin API.
    if (targetId === user.id && body.is_admin === false) {
      return json({ error: "cannot_demote_self" }, 400);
    }
    const target = await env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(targetId).first<{ id: string }>();
    if (!target) return json({ error: "not_found" }, 404);
    await env.DB.prepare("UPDATE users SET is_admin = ?, updated_at = ? WHERE id = ?")
      .bind(body.is_admin ? 1 : 0, Date.now(), targetId)
      .run();
    audit("admin_set_admin", { actor: user.id, target: targetId, is_admin: body.is_admin });
    return json({ ok: true, is_admin: body.is_admin });
  }

  return json({ error: "not_found" }, 404);
}

