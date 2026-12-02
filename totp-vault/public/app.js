import { normalizeBase32, parseOtpauth, validatePeriod, totp, secondsLeft } from "./totp.js";
import { b64, unb64, randomBytes, deriveBits, deriveVaultKey, encryptItem, decryptItem, api } from "./crypto.js";

let vaultKey = null;
let vaultSaltB64 = null;
let decryptedItems = []; // [{id, updated_at, issuer, account, secret, period}]
let lockTimer = null;

function $(id) { return document.getElementById(id); }
function show(el, on) { el.hidden = !on; }

function resetLockTimer() {
  if (lockTimer) clearTimeout(lockTimer);
  lockTimer = setTimeout(() => {
    // Auto-lock after 5 minutes idle: wipe keys and plaintext from memory.
    vaultKey = null;
    decryptedItems = [];
    show($("vault-section"), false);
    show($("unlock-section"), true);
  }, 5 * 60 * 1000);
}
["click", "keydown"].forEach((ev) => document.addEventListener(ev, () => { if (vaultKey) resetLockTimer(); }));

async function loadVault() {
  const { items } = await api("/api/vault/items", "GET");
  decryptedItems = [];
  for (const item of items) {
    try {
      const plain = await decryptItem(vaultKey, item);
      decryptedItems.push({ id: item.id, updated_at: item.updated_at, ...plain, period: validatePeriod(plain.period) });
    } catch {
      // A corrupted / foreign item must not break the whole list.
      console.warn("decrypt failed for item", item.id);
    }
  }
  renderItems();
}

async function renderItems() {
  const q = ($("search").value || "").toLowerCase();
  const hide = $("hide-codes").checked;
  const container = $("items");
  const now = Date.now();
  container.innerHTML = "";
  for (const item of decryptedItems) {
    if (q && !`${item.issuer} ${item.account}`.toLowerCase().includes(q)) continue;
    const div = document.createElement("div");
    div.className = "item";
    const codeEl = document.createElement("span");
    codeEl.className = "code";
    codeEl.textContent = hide ? "••••••" : "------";
    if (!hide) totp(item.secret, now, 6, item.period).then((c) => { codeEl.textContent = c; }).catch(() => { codeEl.textContent = "密钥无效"; });
    const info = document.createElement("span");
    info.textContent = `${item.issuer} — ${item.account}`;
    const countdown = document.createElement("span");
    countdown.className = "muted";
    countdown.textContent = `剩余 ${secondsLeft(now, item.period)} 秒（${item.period} 秒步长）`;
    const copyBtn = document.createElement("button");
    copyBtn.textContent = "复制";
    copyBtn.onclick = async () => {
      const c = await totp(item.secret, Date.now(), 6, item.period);
      await navigator.clipboard.writeText(c).catch(() => {});
      // Best-effort clipboard clear after 30s, where the browser allows it.
      setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30 * 1000);
    };
    const delBtn = document.createElement("button");
    delBtn.textContent = "删除";
    delBtn.onclick = async () => { await api(`/api/vault/items/${item.id}`, "DELETE"); await loadVault(); };
    div.append(info, codeEl, countdown, copyBtn, delBtn);
    container.appendChild(div);
  }
}

setInterval(() => { if (vaultKey) renderItems(); }, 1000);

$("btn-register").onclick = async () => {
  const email = $("email").value.trim();
  const password = $("password").value;
  if (password.length < 12) { $("auth-msg").textContent = "主密码至少 12 位"; return; }
  const loginSalt = randomBytes(16);
  const vaultSalt = randomBytes(16);
  const loginHash = await deriveBits(password, loginSalt);
  try {
    const data = await api("/api/auth/register", "POST", {
      email,
      login_salt: b64(loginSalt),
      login_hash: b64(loginHash),
      vault_salt: b64(vaultSalt),
    });
    $("recovery-codes").textContent = data.recovery_codes.join("\n");
    show($("recovery-box"), true);
    $("auth-msg").textContent = "注册成功，请抄写恢复码后登录。";
  } catch (e) { $("auth-msg").textContent = `注册失败：${e.message}`; }
};

async function loginFlow() {
  const email = $("email").value.trim();
  const password = $("password").value;
  if (password.length < 12) { $("auth-msg").textContent = "主密码至少 12 位"; return; }
  const saltRes = await fetch(`/api/auth/salt?email=${encodeURIComponent(email)}`);
  const saltData = await saltRes.json().catch(() => ({}));
  if (!saltRes.ok || !saltData.login_salt) { $("auth-msg").textContent = "无法获取登录盐"; return; }
  const loginHash = await deriveBits(password, unb64(saltData.login_salt));
  try {
    const data = await api("/api/auth/login", "POST", { email, login_hash: b64(loginHash) });
    vaultSaltB64 = data.vault_salt;
    vaultKey = await deriveVaultKey(password, unb64(vaultSaltB64));
    show($("auth-section"), false);
    show($("nav"), true);
    show($("vault-section"), true);
    resetLockTimer();
    await loadVault();
  } catch (e) { $("auth-msg").textContent = `登录失败：${e.message}（账号不存在与密码错误提示一致）`; }
}

$("btn-login").onclick = loginFlow;


$("btn-unlock").onclick = async () => {
  const password = $("unlock-password").value;
  try {
    const me = await api("/api/auth/me", "GET");
    vaultKey = await deriveVaultKey(password, unb64(me.vault_salt));
    show($("unlock-section"), false);
    show($("vault-section"), true);
    resetLockTimer();
    await loadVault();
  } catch (e) { $("unlock-msg").textContent = `解锁失败：${e.message}`; }
};

$("btn-period-30").onclick = () => { $("new-period").value = "30"; };
$("btn-period-60").onclick = () => { $("new-period").value = "60"; };

$("btn-add").onclick = async () => {
  if (!vaultKey) return;
  const issuer = $("new-issuer").value.trim();
  const account = $("new-account").value.trim();
  const raw = $("new-secret").value.trim();
  let secret = raw;
  let parsedIssuer = issuer;
  let parsedAccount = account;
  try {
    let period;
    if (raw.startsWith("otpauth://")) {
      const p = parseOtpauth(raw);
      secret = p.secret;
      parsedIssuer = parsedIssuer || p.issuer;
      parsedAccount = parsedAccount || p.account;
      period = p.period;
    } else {
      secret = normalizeBase32(raw);
      period = validatePeriod($("new-period").value);
    }
    const enc = await encryptItem(vaultKey, { issuer: parsedIssuer, account: parsedAccount, secret, period });
    await api("/api/vault/items", "POST", { ...enc, idempotency_key: crypto.randomUUID() });
    await loadVault();
    $("vault-msg").textContent = "已添加";
  } catch (e) {
    $("vault-msg").textContent = `添加失败：${e.message}`;
  }
};

$("search").oninput = renderItems;
$("hide-codes").onchange = renderItems;

$("btn-export").onclick = async () => {
  const data = await api("/api/vault/export", "POST", {});
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "totp-vault-export.json";
  a.click();
};

$("btn-logout").onclick = async () => {
  await api("/api/auth/logout", "POST", {}).catch(() => {});
  vaultKey = null;
  decryptedItems = [];
  show($("nav"), false);
  location.reload();
};

$("btn-recover").onclick = async () => {
  const email = $("email").value.trim();
  const code = prompt("输入恢复码（保留连字符）：");
  const password = prompt("输入新主密码（至少 12 位）：");
  if (!code || !password || password.length < 12) return;
  if (!confirm("恢复会清空保管箱，旧条目无法恢复。确认继续吗？")) return;
  const loginSalt = randomBytes(16);
  const vaultSalt = randomBytes(16);
  const loginHash = await deriveBits(password, loginSalt);
  try {
    await api("/api/auth/recover", "POST", {
      email, recovery_code: code,
      login_salt: b64(loginSalt), login_hash: b64(loginHash), vault_salt: b64(vaultSalt),
    });
    alert("恢复成功，保管箱已清空，请重新登录。");
  } catch (e) { alert(`恢复失败：${e.message}`); }
};

// On load: if a session exists, show the unlock screen (vault key is
// never persisted, so a password is always required after reload/lock).
api("/api/auth/me", "GET").then(() => {
  show($("auth-section"), false);
  show($("nav"), true);
  show($("unlock-section"), true);
}).catch(() => {});
