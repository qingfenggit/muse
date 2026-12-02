// Admin page. Talks only to the existing /api/admin/* endpoints; it never
// builds or guesses salt / hash / token fields the server does not return.
import { b64, randomBytes, deriveBits, api } from "./crypto.js";

function $(id) { return document.getElementById(id); }
function show(el, on) { el.hidden = !on; }

function fmtTime(ms) {
  if (typeof ms !== "number" || !isFinite(ms)) return "-";
  return new Date(ms).toLocaleString();
}

// The backend returns stable error codes (e.g. cannot_demote_self,
// email_exists, unauthorized, forbidden). Show them verbatim.
async function call(path, method, body) {
  try {
    const data = await api(path, method, body);
    return { ok: true, data };
  } catch (e) {
    return { ok: false, status: e.status, error: e.message };
  }
}

function setStatus(msg, hint) {
  $("status-msg").textContent = msg;
  if (hint) { $("status-hint").textContent = hint; show($("status-hint"), true); }
}

function renderRow(u) {
  const tr = document.createElement("tr");

  const idTd = document.createElement("td");
  const idCode = document.createElement("code");
  idCode.textContent = u.id;
  idTd.appendChild(idCode);

  const emailTd = document.createElement("td");
  emailTd.className = "user-email";
  emailTd.textContent = u.email;

  const verifiedTd = document.createElement("td");
  const verifiedBadge = document.createElement("span");
  verifiedBadge.className = `badge ${u.email_verified ? "badge-success" : "badge-warning"}`;
  verifiedBadge.textContent = u.email_verified ? "已验证" : "待验证";
  verifiedTd.appendChild(verifiedBadge);

  const adminTd = document.createElement("td");
  const adminBadge = document.createElement("span");
  adminBadge.className = `badge ${u.is_admin ? "badge-admin" : "badge-neutral"}`;
  adminBadge.textContent = u.is_admin ? "管理员" : "普通用户";
  adminTd.appendChild(adminBadge);

  const createdTd = document.createElement("td");
  createdTd.className = "user-created";
  createdTd.textContent = fmtTime(u.created_at);

  const actionsTd = document.createElement("td");
  actionsTd.className = "actions";

  if (!u.email_verified) {
    const verifyBtn = document.createElement("button");
    verifyBtn.textContent = "标记已验证";
    verifyBtn.onclick = async () => {
      verifyBtn.disabled = true;
      const r = await call(`/api/admin/users/${encodeURIComponent(u.id)}/verify`, "POST");
      if (!r.ok) $("list-msg").textContent = `操作失败：${r.error}`;
      await loadUsers();
    };
    actionsTd.appendChild(verifyBtn);
  }

  const adminBtn = document.createElement("button");
  adminBtn.textContent = u.is_admin ? "取消管理员" : "设为管理员";
  adminBtn.onclick = async () => {
    adminBtn.disabled = true;
    const r = await call(`/api/admin/users/${encodeURIComponent(u.id)}/admin`, "POST", { is_admin: !u.is_admin });
    if (!r.ok) $("list-msg").textContent = `操作失败：${r.error}`;
    await loadUsers();
  };
  actionsTd.appendChild(adminBtn);

  tr.append(idTd, emailTd, verifiedTd, adminTd, createdTd, actionsTd);
  return tr;
}

async function loadUsers() {
  const r = await call("/api/admin/users", "GET");
  if (!r.ok) {
    if (r.status === 401) {
      setStatus("未登录：请先登录并获得管理员权限。", "登录后如仍无权限，请联系运维把你的账号设为管理员。");
    } else if (r.status === 403) {
      setStatus("无权限：当前账号不是管理员。", "请联系运维把你的账号设为管理员。");
    } else {
      setStatus(`加载失败：${r.error}`);
    }
    show($("admin-section"), false);
    return false;
  }
  setStatus("已登录。");
  show($("admin-section"), true);
  const body = $("users-body");
  body.innerHTML = "";
  for (const u of r.data.users) body.appendChild(renderRow(u));
  $("user-count").textContent = String(r.data.users.length);
  show($("empty-state"), r.data.users.length === 0);
  return true;
}

$("btn-refresh").onclick = () => { $("list-msg").textContent = ""; loadUsers(); };

$("btn-create").onclick = async () => {
  const email = $("new-email").value.trim();
  const password = $("new-password").value;
  $("codes-box").hidden = true;
  if (!email) { $("create-msg").textContent = "请填写邮箱"; return; }
  if (password.length < 12) { $("create-msg").textContent = "主密码至少 12 位"; return; }
  $("create-msg").textContent = "正在本地派生密钥…";
  // Derive locally exactly like register: PBKDF2 600k, distinct salts.
  const loginSalt = randomBytes(16);
  const vaultSalt = randomBytes(16);
  const loginHash = await deriveBits(password, loginSalt);
  const r = await call("/api/admin/users", "POST", {
    email,
    login_salt: b64(loginSalt),
    login_hash: b64(loginHash),
    vault_salt: b64(vaultSalt),
  });
  if (!r.ok) { $("create-msg").textContent = `创建失败：${r.error}`; return; }
  $("create-msg").textContent = "创建成功，请立即抄写下面的恢复码。";
  $("codes").textContent = r.data.recovery_codes.join("\n");
  show($("codes-box"), true);
  $("new-email").value = "";
  $("new-password").value = "";
  await loadUsers();
};

loadUsers();
