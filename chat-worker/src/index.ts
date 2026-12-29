interface Env {
  DB: D1Database;
  CHAT_BRIDGE_SECRET: string;
  CORS_ORIGIN?: string;
}
const enc = new TextEncoder();
const cors = (env: Env) => ({
  "access-control-allow-origin": env.CORS_ORIGIN || "*",
  "access-control-allow-headers": "authorization, content-type",
  "access-control-allow-methods": "GET, POST, OPTIONS",
});
function json(data: unknown, status = 200, env: Env) {
  return new Response(JSON.stringify(data), { status, headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store", ...cors(env)
  }});
}
function fail(message: string, status: number, env: Env) {
  return json({ ok: false, error: message }, status, env);
}
function b64url(bytes: Uint8Array) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromB64url(s: string) {
  const x = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = x + "=".repeat((4 - x.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}
async function sha256(v: string) {
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(v));
  return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function verifyAssertion(token: string, secret: string): Promise<any | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const key = await crypto.subtle.importKey("raw", enc.encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("HMAC", key, fromB64url(parts[1]), enc.encode(parts[0]));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    const now = Math.floor(Date.now() / 1000);
    if (payload.iss !== "ef-persian-main" || payload.aud !== "ef-persian-chat" ||
        typeof payload.sub !== "string" || !payload.sub ||
        typeof payload.jti !== "string" || !payload.jti ||
        !Number.isInteger(payload.exp) || payload.exp <= now ||
        !Number.isInteger(payload.iat) || payload.iat > now + 30 ||
        payload.exp - payload.iat > 180) return null;
    return payload;
  } catch { return null; }
}
async function handle(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url), path = url.pathname.replace(/\/+$/, "") || "/";
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(env) });
  if (req.method === "GET" && path === "/") return json({ service: "EF Persian Chat", status: "ok" }, 200, env);
  if (req.method === "GET" && path === "/api/health") {
    await env.DB.prepare("SELECT 1").first();
    return json({ ok: true, database: "connected" }, 200, env);
  }
  if (req.method === "POST" && path === "/api/auth/exchange") {
    if (!env.CHAT_BRIDGE_SECRET || env.CHAT_BRIDGE_SECRET.length < 32)
      return fail("تنظیمات اتصال امن چت کامل نیست.", 503, env);
    let body: any;
    try { body = await req.json(); } catch { return fail("بدنه درخواست معتبر نیست.", 400, env); }
    const assertion = typeof body?.assertion === "string" ? body.assertion : "";
    if (!assertion || assertion.length > 5000) return fail("توکن ورود معتبر نیست.", 400, env);
    const p = await verifyAssertion(assertion, env.CHAT_BRIDGE_SECRET);
    if (!p) return fail("اعتبار ورود منقضی یا نامعتبر است؛ دوباره تلاش کنید.", 401, env);
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare("DELETE FROM chat_bridge_nonces WHERE expires_at < ?").bind(now).run();
    try {
      await env.DB.prepare("INSERT INTO chat_bridge_nonces(jti, expires_at) VALUES(?, ?)")
        .bind(p.jti, p.exp).run();
    } catch { return fail("این درخواست ورود قبلاً استفاده شده است.", 409, env); }
    const username = String(p.username || "").slice(0, 24);
    const displayName = String(p.displayName || username).slice(0, 40);
    if (!username || !displayName) return fail("اطلاعات حساب اصلی ناقص است.", 400, env);
    await env.DB.prepare(`INSERT INTO chat_users(user_id, username, display_name, avatar_url, is_verified, updated_at)
      VALUES(?,?,?,?,?,datetime('now'))
      ON CONFLICT(user_id) DO UPDATE SET username=excluded.username,
      display_name=excluded.display_name, avatar_url=excluded.avatar_url,
      is_verified=excluded.is_verified, updated_at=datetime('now')`)
      .bind(p.sub, username, displayName,
        typeof p.avatarUrl === "string" ? p.avatarUrl.slice(0, 1500) : null,
        p.isVerified ? 1 : 0).run();
    const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const expiresAt = now + 12 * 60 * 60;
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO chat_sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)")
      .bind(id, p.sub, await sha256(token), expiresAt).run();
    return json({ ok: true, token, expiresAt }, 200, env);
  }
  if (req.method === "GET" && path === "/api/auth/me") {
    const token = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
    if (!token) return fail("ابتدا وارد چت شوید.", 401, env);
    const row = await env.DB.prepare(`SELECT u.user_id,u.username,u.display_name,u.avatar_url,u.is_verified,s.expires_at
      FROM chat_sessions s JOIN chat_users u ON u.user_id=s.user_id
      WHERE s.token_hash=? AND s.expires_at>?`).bind(await sha256(token), Math.floor(Date.now()/1000)).first<any>();
    if (!row) return fail("نشست چت منقضی شده است.", 401, env);
    return json({ ok: true, user: row }, 200, env);
  }
  if (req.method === "POST" && path === "/api/auth/logout") {
    const token = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
    if (token) await env.DB.prepare("DELETE FROM chat_sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, env);
  }
  return fail("مسیر پیدا نشد.", 404, env);
}
export default { async fetch(req: Request, env: Env): Promise<Response> {
  try { return await handle(req, env); }
  catch { return json({ ok: false, error: "خطای داخلی سرویس چت." }, 500, env); }
}};
