import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, decryptItem, deriveVaultKey, encryptItem } from "../public/crypto.js";
import { secondsLeft, totp } from "../public/totp.js";

vi.mock("../public/crypto.js", () => ({
  b64: vi.fn(), unb64: vi.fn(), randomBytes: vi.fn(), deriveBits: vi.fn(),
  deriveVaultKey: vi.fn(), encryptItem: vi.fn(), decryptItem: vi.fn(), api: vi.fn(),
}));

vi.mock("../public/totp.js", async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, totp: vi.fn(actual.totp), secondsLeft: vi.fn(actual.secondsLeft) };
});

function element() {
  return {
    value: "", checked: false, hidden: false, textContent: "", children: [],
    set innerHTML(value) { this.children = []; },
    append(...children) { this.children.push(...children); },
    appendChild(child) { this.children.push(child); },
  };
}

describe("vault account periods", () => {
  let elements;
  let storedItems;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    vi.useFakeTimers();
    vi.setSystemTime(61000);
    elements = new Map();
    storedItems = [];
    vi.stubGlobal("document", {
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, element());
        return elements.get(id);
      },
      createElement: element,
      addEventListener: vi.fn(),
    });
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } });
    api.mockImplementation(async (path, method, body) => {
      if (path === "/api/auth/me") return { vault_salt: "salt" };
      if (path === "/api/vault/items" && method === "GET") return { items: storedItems };
      if (path === "/api/vault/items" && method === "POST") {
        storedItems.push({ id: "new", ...body });
        return { id: "new" };
      }
      throw new Error(`Unexpected API call: ${method} ${path}`);
    });
    deriveVaultKey.mockResolvedValue({});
    encryptItem.mockImplementation(async (key, plain) => ({ encrypted_blob: JSON.stringify(plain), iv: "iv" }));
    decryptItem.mockImplementation(async (key, item) => JSON.parse(item.encrypted_blob));
    await import("../public/app.js");
    document.getElementById("new-secret").value = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    document.getElementById("new-period").value = "30";
    await elements.get("btn-unlock").onclick();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("stores and reloads a 60-second account, including display and copy", async () => {
    elements.get("btn-period-60").onclick();
    expect(elements.get("new-period").value).toBe("60");
    await elements.get("btn-add").onclick();
    expect(encryptItem).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ period: 60 }));
    expect(totp).toHaveBeenCalledWith("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 61000, 6, 60);
    expect(secondsLeft).toHaveBeenCalledWith(61000, 60);
    const row = elements.get("items").children[0];
    expect(row.children[2].textContent).toBe("剩余 59 秒（60 秒步长）");
    await row.children[3].onclick();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("287082");
    elements.get("btn-period-30").onclick();
    expect(elements.get("new-period").value).toBe("30");
  });

  it("renders legacy and custom accounts with independent countdowns", async () => {
    storedItems.push(
      { id: "legacy", encrypted_blob: JSON.stringify({ issuer: "Old", account: "old", secret: "JBSWY3DPEHPK3PXP" }) },
      { id: "custom", encrypted_blob: JSON.stringify({ issuer: "New", account: "new", secret: "JBSWY3DPEHPK3PXP", period: 60 }) },
    );
    await elements.get("btn-unlock").onclick();
    expect(elements.get("items").children.map((row) => row.children[2].textContent)).toEqual([
      "剩余 29 秒（30 秒步长）", "剩余 59 秒（60 秒步长）",
    ]);
    expect(totp).toHaveBeenCalledWith("JBSWY3DPEHPK3PXP", 61000, 6, 30);
    expect(totp).toHaveBeenCalledWith("JBSWY3DPEHPK3PXP", 61000, 6, 60);
    expect(api).not.toHaveBeenCalledWith("/api/vault/items", "POST", expect.anything());
    elements.get("hide-codes").checked = true;
    await elements.get("hide-codes").onchange();
    expect(elements.get("items").children[1].children[1].textContent).toBe("••••••");
    expect(elements.get("items").children[1].children[2].textContent).toContain("剩余 59 秒");
    await vi.advanceTimersByTimeAsync(29000);
    expect(elements.get("items").children.map((row) => row.children[2].textContent)).toEqual([
      "剩余 30 秒（30 秒步长）", "剩余 30 秒（60 秒步长）",
    ]);
    await vi.advanceTimersByTimeAsync(30000);
    expect(elements.get("items").children[1].children[2].textContent).toBe("剩余 60 秒（60 秒步长）");
  });

  it.each(["10", "75", "300"])("saves custom period %s", async (period) => {
    elements.get("new-period").value = period;
    await elements.get("btn-add").onclick();
    expect(encryptItem).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ period: Number(period) }));
  });

  it.each(["", "9", "301", "30.5", "abc"])("rejects invalid form period %s before saving", async (period) => {
    elements.get("new-period").value = period;
    await elements.get("btn-add").onclick();
    expect(encryptItem).not.toHaveBeenCalled();
    expect(storedItems).toHaveLength(0);
    expect(elements.get("vault-msg").textContent).toContain("时间步长必须是 10–300 秒之间的整数");
  });

  it.each([["&period=60", 60], ["", 30]])("adopts imported URL period %s", async (query, expected) => {
    elements.get("new-period").value = "75";
    elements.get("new-secret").value = `otpauth://totp/Test:user?secret=JBSWY3DPEHPK3PXP${query}`;
    await elements.get("btn-add").onclick();
    expect(encryptItem).toHaveBeenCalledWith(expect.anything(), {
      issuer: "Test", account: "user", secret: "JBSWY3DPEHPK3PXP", period: expected,
    });
  });

  it("shows an error and saves nothing for an invalid imported period", async () => {
    elements.get("new-secret").value = "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=301";
    await elements.get("btn-add").onclick();
    expect(encryptItem).not.toHaveBeenCalled();
    expect(elements.get("vault-msg").textContent).toContain("时间步长必须是 10–300 秒之间的整数");
  });
});
