import { expect, it } from "vitest";
import { decryptItem, encryptItem } from "../public/crypto.js";
import { validatePeriod } from "../public/totp.js";

it("preserves period inside encrypted account data and leaves legacy data unchanged", async () => {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const legacy = { issuer: "Test", account: "user", secret: "JBSWY3DPEHPK3PXP" };
  for (const plain of [legacy, { ...legacy, period: 60 }]) {
    const encrypted = await encryptItem(key, plain);
    expect(Object.keys(encrypted).sort()).toEqual(["encrypted_blob", "iv"]);
    const decrypted = await decryptItem(key, encrypted);
    expect(decrypted).toEqual(plain);
    expect(validatePeriod(decrypted.period)).toBe(plain.period ?? 30);
  }
});
