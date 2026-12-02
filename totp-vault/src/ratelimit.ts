// Durable Object: per-account atomic failure counting (design doc ch. 6).
// KV is deliberately NOT used here: it is eventually consistent and an
// attacker could exploit the merge window. A Durable Object serialises
// reads/writes for one account id, so failure count + lock deadline are exact.
//
// Policy (initial values from the design doc):
//   5 failures in 15 minutes -> lock 30 minutes.
//   On lock, even a correct password must not pass (checked in auth.ts).
//   A successful login clears the counter.
import { DurableObject } from "cloudflare:workers";
import type { Env } from "./auth";

export interface LimiterState {
  failures: number;
  windowStart: number;
  lockedUntil: number;
}

const WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES = 5;
const LOCK_MS = 30 * 60 * 1000;
const RECOVERY_IDLE_MS = 24 * 60 * 60 * 1000;
const RECOVERY_ACCOUNT_DELAYS = [2, 30, 120, 600, 1800, 3600];
const RECOVERY_IP_DELAYS = [0, 0, 0, 0, 30, 60, 120, 300, 900];

function freshState(now: number): LimiterState {
  return { failures: 0, windowStart: now, lockedUntil: 0 };
}

function decision(state: LimiterState, now: number) {
  return { locked: state.lockedUntil > now, retryAfterSec: Math.max(0, Math.ceil((state.lockedUntil - now) / 1000)) };
}

export class LoginLimiter extends DurableObject {
  async fetch(request: Request): Promise<Response> {
    const action = new URL(request.url).pathname;
    const recovery = action === "/recover-account" || action === "/recover-ip";
    if (!recovery && !["/check", "/failure", "/clear"].includes(action)) {
      return new Response(null, { status: 400 });
    }
    const result = await this.ctx.storage.transaction(async (txn) => {
      const now = Date.now();
      let state = (await txn.get<LimiterState>("state")) ?? freshState(now);
      const current = decision(state, now);
      if (current.locked) return current;
      if (now - state.windowStart >= (recovery ? RECOVERY_IDLE_MS : WINDOW_MS)) state = freshState(now);

      if (recovery) {
        const delays = action === "/recover-account" ? RECOVERY_ACCOUNT_DELAYS : RECOVERY_IP_DELAYS;
        const delay = delays[Math.min(state.failures, delays.length - 1)]!;
        await txn.put("state", {
          failures: Math.min(state.failures + 1, delays.length), windowStart: now, lockedUntil: now + delay * 1000,
        });
      } else if (action === "/clear") {
        await txn.delete("state");
      } else if (action === "/failure") {
        state.failures += 1;
        if (state.failures >= MAX_FAILURES) state.lockedUntil = now + LOCK_MS;
        await txn.put("state", state);
      }
      return { locked: false, retryAfterSec: 0 };
    });
    return Response.json({ ...result, protocol: 1 });
  }
}

async function limiterRequest(env: Env, key: string, action: string) {
  const id = env.LOGIN_LIMITER.idFromName(key);
  const res = await env.LOGIN_LIMITER.get(id).fetch(`https://limiter/${action}`, { method: "POST" });
  if (!res.ok) throw new Error("Limiter request failed");
  const result = (await res.json()) as { locked: boolean; retryAfterSec: number; protocol: number };
  if (result?.protocol !== 1 || typeof result.locked !== "boolean" || !Number.isSafeInteger(result.retryAfterSec) ||
      (result.locked ? result.retryAfterSec < 1 : result.retryAfterSec !== 0)) {
    throw new Error("Invalid limiter decision");
  }
  return result;
}

export function limiterCheck(env: Env, accountKey: string) {
  return limiterRequest(env, `login:${accountKey}`, "check");
}

export function limiterRecordFailure(env: Env, accountKey: string) {
  return limiterRequest(env, `login:${accountKey}`, "failure");
}

export function limiterClear(env: Env, accountKey: string) {
  return limiterRequest(env, `login:${accountKey}`, "clear");
}

export function recoveryIpLimit(env: Env, ip: string) {
  return limiterRequest(env, `recover:ip:${ip}`, "recover-ip");
}

export function recoveryAccountLimit(env: Env, email: string) {
  return limiterRequest(env, `recover:account:${email.toLowerCase()}`, "recover-account");
}
