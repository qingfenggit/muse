// Vault (design doc ch. 7-8): the server only ever stores and returns
// ciphertext. There is deliberately NO decryption code on the server.
// Items are opaque blobs: {issuer, account, secret} encrypted client-side
// with AES-GCM under the vault key (see public/app.js).
import { b64ToBytes, bytesToB64, requireSession, type Env } from "./auth";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function rowToItem(r: { id: string; encrypted_blob: ArrayBuffer; iv: ArrayBuffer; created_at: number; updated_at: number }) {
  return {
    id: r.id,
    encrypted_blob: bytesToB64(new Uint8Array(r.encrypted_blob)),
    iv: bytesToB64(new Uint8Array(r.iv)),
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

export async function handleVault(env: Env, request: Request, path: string): Promise<Response> {
  const user = await requireSession(env, request);
  if (!user) return json({ error: "unauthorized" }, 401);
  // Write gate only: reads (GET /items) stay open so an unverified user is
  // never locked out of ciphertext they already own. POST/PUT/DELETE/export
  // all create or replace vault content, so they require verification.
  // This gate needs no email-provider choice: the verification-link sender
  // can be added later without touching this check.
  const isWrite = request.method !== "GET";
  if (isWrite && !user.email_verified) return json({ error: "email_not_verified" }, 403);

  if (path === "/api/vault/items" && request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT id, encrypted_blob, iv, created_at, updated_at FROM vault_items WHERE user_id = ? ORDER BY created_at ASC",
    )
      .bind(user.id)
      .all<{ id: string; encrypted_blob: ArrayBuffer; iv: ArrayBuffer; created_at: number; updated_at: number }>();
    return json({ items: (rows.results ?? []).map(rowToItem) });
  }

  if (path === "/api/vault/items" && request.method === "POST") {
    const body = (await request.json().catch(() => null)) as {
      encrypted_blob?: string; iv?: string; idempotency_key?: string;
    } | null;
    if (!body?.encrypted_blob || !body?.iv) return json({ error: "invalid_request" }, 400);
    if (body.idempotency_key) {
      const existing = await env.DB.prepare("SELECT id, encrypted_blob, iv, created_at, updated_at FROM vault_items WHERE user_id = ? AND idempotency_key = ?")
        .bind(user.id, body.idempotency_key)
        .first<{ id: string; encrypted_blob: ArrayBuffer; iv: ArrayBuffer; created_at: number; updated_at: number }>();
      if (existing) return json(rowToItem(existing), 200);
    }
    const now = Date.now();
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO vault_items (id, user_id, encrypted_blob, iv, idempotency_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(id, user.id, b64ToBytes(body.encrypted_blob), b64ToBytes(body.iv), body.idempotency_key ?? null, now, now)
      .run();
    return json({ id, encrypted_blob: body.encrypted_blob, iv: body.iv, created_at: now, updated_at: now }, 201);
  }

  const itemMatch = /^\/api\/vault\/items\/([^/]+)$/.exec(path);
  if (itemMatch) {
    const itemId = decodeURIComponent(itemMatch[1]!);
    if (request.method === "PUT") {
      const body = (await request.json().catch(() => null)) as {
        encrypted_blob?: string; iv?: string; updated_at?: number;
      } | null;
      if (!body?.encrypted_blob || !body?.iv || typeof body.updated_at !== "number") {
        return json({ error: "invalid_request" }, 400);
      }
      const result = await env.DB.prepare(
        "UPDATE vault_items SET encrypted_blob = ?, iv = ?, updated_at = ? WHERE id = ? AND user_id = ? AND updated_at = ?",
      )
        .bind(b64ToBytes(body.encrypted_blob), b64ToBytes(body.iv), Date.now(), itemId, user.id, body.updated_at)
        .run();
      if ((result.meta?.changes ?? 0) === 0) {
        // Ownership failure is deliberately reported as 404 (design doc 8.1).
        const exists = await env.DB.prepare("SELECT id FROM vault_items WHERE id = ? AND user_id = ?")
          .bind(itemId, user.id)
          .first();
        return json({ error: exists ? "conflict" : "not_found" }, exists ? 409 : 404);
      }
      return json({ ok: true });
    }
    if (request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM vault_items WHERE id = ? AND user_id = ?").bind(itemId, user.id).run();
      return json({ ok: true });
    }
  }

  if (path === "/api/vault/export" && request.method === "POST") {
    // Export returns the same ciphertext the client already holds. The
    // client must re-enter the master password locally before it will
    // decrypt or re-encrypt an export; the server cannot verify the vault
    // password, only the session. Sensitive operations should be gated
    // by a recent re-verification in the UI (see README.md).
    const rows = await env.DB.prepare(
      "SELECT id, encrypted_blob, iv, created_at, updated_at FROM vault_items WHERE user_id = ? ORDER BY created_at ASC",
    )
      .bind(user.id)
      .all<{ id: string; encrypted_blob: ArrayBuffer; iv: ArrayBuffer; created_at: number; updated_at: number }>();
    return json({ exported_at: Date.now(), items: (rows.results ?? []).map(rowToItem) });
  }

  return json({ error: "not_found" }, 404);
}
