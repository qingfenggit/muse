import { handleAuth, type Env } from "./auth";
import { handleAdmin } from "./admin";
import { handleVault } from "./vault";
import { LoginLimiter } from "./ratelimit";

export { LoginLimiter };

const SECURITY_HEADERS: Record<string, string> = {
  // Strict CSP, no inline scripts: the frontend lives in external files.
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(self)",
};

function withHeaders(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, headers });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === "/api/health") {
        return withHeaders(new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json" } }));
      }
      if (path.startsWith("/api/auth/") || path.startsWith("/api/me/")) {
        return withHeaders(await handleAuth(env, request, path));
      }
      if (path.startsWith("/api/admin/")) {
        return withHeaders(await handleAdmin(env, request, path));
      }
      if (path.startsWith("/api/vault/")) {
        return withHeaders(await handleVault(env, request, path));
      }
      if (path.startsWith("/api/")) {
        return withHeaders(new Response(JSON.stringify({ error: "not_found" }), { status: 404, headers: { "Content-Type": "application/json" } }));
      }
      // Static frontend via Workers Static Assets.
      return withHeaders(await env.ASSETS.fetch(request));
    } catch (err) {
      console.error("unhandled", err instanceof Error ? err.message : String(err));
      return withHeaders(new Response(JSON.stringify({ error: "internal" }), { status: 500, headers: { "Content-Type": "application/json" } }));
    }
  },
} satisfies ExportedHandler<Env>;
