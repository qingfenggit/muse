// Audit logging: never log passwords, hashes in a comparable form, TOTP
// secrets, codes, session tokens, or decrypted vault content.
export function audit(event: string, fields: Record<string, string | number | boolean> = {}): void {
  const safe: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (/password|secret|token|hash|code|blob/i.test(k)) continue;
    safe[k] = v;
  }
  console.log(JSON.stringify({ ts: Date.now(), event, ...safe }));
}
