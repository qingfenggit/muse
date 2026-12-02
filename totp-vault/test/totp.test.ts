import { describe, expect, it } from "vitest";
import { base32Decode, hotp, normalizeBase32, parseOtpauth, secondsLeft, totp, validatePeriod } from "../public/totp.js";

// RFC 6238 test vectors, SHA-1, secret = ASCII "12345678901234567890"
// Base32 of that secret is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
describe("TOTP (RFC 6238, SHA-1)", () => {
  it("matches the official vectors", async () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    // hotp counter = floor(t / 30)
    expect(await hotp(secret, 1)).toBe("287082"); // t = 59
    expect(await hotp(secret, 37037036)).toBe("081804"); // t = 1111111109
    expect(await hotp(secret, 66666666)).toBe("279037"); // t = 2000000000
  });
  it("normalizes base32 and parses otpauth URLs", () => {
    expect(normalizeBase32("jbsw y3dp ehp k3pxp")).toBe("JBSWY3DPEHPK3PXP");
    const p = parseOtpauth("otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub");
    expect(p.issuer).toBe("GitHub");
    expect(p.account).toBe("user@example.com");
    expect(p.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(p.period).toBe(30);
    expect(base32Decode("JBSWY3DPEHPK3PXP").length).toBeGreaterThan(0);
  });
  it("uses the 60-second counter at a fixed timestamp", async () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const timeMs = 59000;
    const manualCounter = Math.floor(59 / 60);
    expect(manualCounter).toBe(0);
    expect(await hotp(secret, manualCounter)).toBe("755224");
    expect(await totp(secret, timeMs, 6, 60)).toBe("755224");
    expect(await totp(secret, timeMs, 6, 30)).toBe("287082");
    expect(await totp(secret, timeMs)).toBe("287082");
  });
  it("counts down and rolls over with each account's period", () => {
    expect(secondsLeft(0, 60)).toBe(60);
    expect(secondsLeft(30000, 60)).toBe(30);
    expect(secondsLeft(59000, 60)).toBe(1);
    expect(secondsLeft(59999, 60)).toBe(1);
    expect(secondsLeft(60000, 60)).toBe(60);
    expect(secondsLeft(61000, 60)).toBe(59);
    expect(secondsLeft(61000)).toBe(29);
  });
  it.each([10, 30, 60, 90, 300])("accepts a %i-second period", (period) => {
    expect(validatePeriod(period)).toBe(period);
    expect(validatePeriod(String(period))).toBe(period);
  });
  it("defaults missing legacy periods to 30 seconds", () => {
    expect(validatePeriod()).toBe(30);
    expect(validatePeriod(undefined)).toBe(30);
  });
  it.each([0, 9, 301, -30, 30.5, NaN, Infinity, "", " ", "abc", "60s"])("rejects invalid period %s", (period) => {
    expect(() => validatePeriod(period)).toThrow("时间步长必须是 10–300 秒之间的整数");
  });
  it("imports the URL period", () => {
    expect(parseOtpauth("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=60").period).toBe(60);
  });
  it.each(["", "9", "301", "30.5", "abc"])("rejects invalid URL period %s", (period) => {
    expect(() => parseOtpauth(`otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=${period}`)).toThrow();
  });
});
