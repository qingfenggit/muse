import { describe, expect, it, vi } from "vitest";
import { bytesToB64, generateRecoveryCode, handleAuth } from "../src/auth";
import { LoginLimiter } from "../src/ratelimit";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {
    constructor(ctx) { this.ctx = ctx; }
  },
}));

const credentials = bytesToB64(new Uint8Array(32));
const email = "security-test@example.invalid";

function request(path, body) {
  return new Request(`https://vault.example${path}`, { method: "POST", body: JSON.stringify(body) });
}

function loginWithLimiter(fetch) {
  const prepare = vi.fn(() => ({
    bind: () => ({ first: async () => ({ id: "temporary", login_hash: new Uint8Array(32) }) }),
  }));
  const path = "/api/auth/login";
  const env = { DB: { prepare }, LOGIN_LIMITER: { idFromName: (key) => key, get: () => ({ fetch }) } };
  return { response: handleAuth(env, request(path, { email, login_hash: credentials }), path), prepare };
}

describe("auth security controls", () => {
  it("generates 128-bit hexadecimal recovery codes", () => {
    const codes = Array.from({ length: 10 }, generateRecoveryCode);
    expect(new Set(codes).size).toBe(10);
    expect(codes.every((code) => /^(?:[0-9A-F]{8}-){3}[0-9A-F]{8}$/.test(code))).toBe(true);
  });

  it.each([
    () => { throw new Error("binding unavailable"); },
    () => new Response(null, { status: 500 }),
    () => Response.json({}),
  ])("fails closed before looking up credentials when the login check fails", async (fetch) => {
    const { response, prepare } = loginWithLimiter(fetch);
    expect((await response).status).toBe(503);
    expect(prepare).not.toHaveBeenCalled();
  });

  it("does not issue a session when the limiter write fails after correct credentials", async () => {
    const { response, prepare } = loginWithLimiter((url) => url.endsWith("/check")
      ? Response.json({ locked: false, retryAfterSec: 0, protocol: 1 }) : new Response(null, { status: 500 }));
    const result = await response;
    expect(result.status).toBe(503);
    expect(result.headers.has("Set-Cookie")).toBe(false);
    expect(prepare).toHaveBeenCalledTimes(1);
  });

  it("applies recovery account backoff without extending it on a rejected request", async () => {
    vi.useFakeTimers();
    try {
      const values = new Map();
      const limiter = new LoginLimiter({ storage: { transaction: (callback) => callback({
        get: (key) => values.get(key), put: (key, value) => values.set(key, value),
      }) } });
      const attempt = async () => (await limiter.fetch(request("/recover-account", {}))).json();
      expect(await attempt()).toMatchObject({ locked: false, retryAfterSec: 0 });
      expect(await attempt()).toMatchObject({ locked: true, retryAfterSec: 2 });
      vi.advanceTimersByTime(2000);
      expect(await attempt()).toMatchObject({ locked: false, retryAfterSec: 0 });
      expect(await attempt()).toMatchObject({ locked: true, retryAfterSec: 30 });
    } finally {
      vi.useRealTimers();
    }
  });
});
