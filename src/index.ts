interface Env {
  DB: D1Database;
  APP_ENV: string;
  IMAGEKIT_PUBLIC_KEY?: string;
  IMAGEKIT_PRIVATE_KEY?: string;
  IMAGEKIT_URL_ENDPOINT?: string;
  CORS_ORIGIN?: string;
  SESSION_DAYS?: string;
  ADMIN_USERNAME?: string;
  ADMIN_PASSWORD_HASH?: string;
  ADMIN_USER_ID?: string;
}

type User = {
  id: string; username: string; display_name: string; role: string;
  avatar_url: string | null; bio: string; is_verified: number; status: string;
};
type Ctx = { user: User; token: string };

const MAX_VIDEO_BYTES = 32 * 1024 * 1024;
const MAX_VIDEO_SECONDS = 8 * 60;
const encoder = new TextEncoder();

function json(data: unknown, status = 200, env?: Env): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "access-control-allow-origin": env?.CORS_ORIGIN || "*",
      "access-control-allow-headers": "authorization, content-type",
      "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS"
    }
  });
}
function fail(message: string, status = 400, env?: Env) { return json({ ok: false, error: message }, status, env); }
function id() { return crypto.randomUUID(); }
function b64(bytes: ArrayBuffer) { return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
function hex(bytes: ArrayBuffer) { return [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join(""); }
async function sha256(value: string) { return hex(await crypto.subtle.digest("SHA-256", encoder.encode(value))); }
const PASSWORD_ITERATIONS = 100000;

async function passwordHash(password: string, salt?: Uint8Array, iterations = PASSWORD_ITERATIONS) {
  const actualSalt = salt || crypto.getRandomValues(new Uint8Array(16));
  const saltBuffer = new ArrayBuffer(actualSalt.byteLength);
  new Uint8Array(saltBuffer).set(actualSalt);

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBuffer,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${iterations}$${b64(saltBuffer)}$${b64(bits)}`;
}

async function verifyPassword(password: string, stored: string) {
  const [kind, roundsText, salt64, expected] = stored.split("$");
  const rounds = Number(roundsText);
  if (
    kind !== "pbkdf2" ||
    !Number.isInteger(rounds) ||
    rounds < 1 ||
    !salt64 ||
    !expected
  ) return false;

  const salt = Uint8Array.from(atob(salt64), c => c.charCodeAt(0));
  const calculated = await passwordHash(password, salt, rounds);
  return calculated.split("$")[3] === expected;
}
async function hmacSha1(secret: string, value: string) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}
async function body(req: Request) {
  try { return await req.json() as Record<string, unknown>; }
  catch { throw new Error("بدنه درخواست معتبر نیست."); }
}
function str(v: unknown, max = 500) { return typeof v === "string" ? v.trim().slice(0, max) : ""; }
function bearer(req: Request) { return req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || ""; }

async function auth(req: Request, env: Env): Promise<Ctx | null> {
  const token = bearer(req);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT u.id,u.username,u.display_name,u.role,u.avatar_url,u.bio,u.is_verified,u.status
     FROM sessions s JOIN users u ON u.id=s.user_id
     WHERE s.token_hash=? AND s.expires_at > datetime('now') AND u.status='active'`
  ).bind(tokenHash).first<User>();
  return row ? { user: row, token } : null;
}
async function requireAuth(req: Request, env: Env) {
  const ctx = await auth(req, env);
  if (!ctx) throw Object.assign(new Error("ابتدا وارد حساب شوید."), { status: 401 });
  return ctx;
}
function admin(ctx: Ctx) {
  if (ctx.user.role !== "admin") throw Object.assign(new Error("دسترسی مدیر لازم است."), { status: 403 });
}
async function audit(env: Env, adminId: string, action: string, targetType: string, targetId: string, details = "") {
  await env.DB.prepare("INSERT INTO admin_audit_log(id,admin_id,action,target_type,target_id,details) VALUES(?,?,?,?,?,?)")
    .bind(id(), adminId, action, targetType, targetId, details.slice(0, 1000)).run();
}
async function rateLimit(env: Env, key: string, limit: number, windowSeconds: number) {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare("SELECT window_start,hits FROM rate_limits WHERE key=?").bind(key).first<{window_start:number;hits:number}>();
  if (!row || now - row.window_start >= windowSeconds) {
    await env.DB.prepare("INSERT INTO rate_limits(key,window_start,hits) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET window_start=excluded.window_start,hits=1")
      .bind(key, now).run();
    return true;
  }
  if (row.hits >= limit) return false;
  await env.DB.prepare("UPDATE rate_limits SET hits=hits+1 WHERE key=?").bind(key).run();
  return true;
}
async function handle(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = req.method.toUpperCase();

  if (method === "OPTIONS") return new Response(null, { status: 204, headers: {
    "access-control-allow-origin": env.CORS_ORIGIN || "*",
    "access-control-allow-headers": "authorization, content-type",
    "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS"
  }});
  if (method === "GET" && path === "/") return json({ service: "EF Persian", status: "ok", environment: env.APP_ENV || "unknown" }, 200, env);
  if (method === "GET" && path === "/api/v1/health") {
    await env.DB.prepare("SELECT 1").first();
    return json({ ok: true, database: "connected" }, 200, env);
  }

  // Registration and login share one entry point. Admin is a server-provisioned account,
  // not a role that can be selected by a client.
  if (method === "POST" && path === "/api/v1/auth/register") {
    const b = await body(req);
    const username = str(b.username, 24);
    const displayName = str(b.displayName, 40);
    const password = str(b.password, 200);
    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return fail("نام کاربری باید ۳ تا ۲۴ نویسه انگلیسی، عدد یا زیرخط باشد.", 400, env);
    if (username.toLowerCase() === "efootball" || (env.ADMIN_USERNAME && username.toLowerCase() === env.ADMIN_USERNAME.toLowerCase())) return fail("این نام کاربری رزرو شده است.", 409, env);
    if (displayName.length < 2) return fail("نام نمایشی باید حداقل ۲ نویسه باشد.", 400, env);
    if (password.length < 10) return fail("رمز عبور باید حداقل ۱۰ نویسه باشد.", 400, env);
    if (!(await rateLimit(env, `register-v2:${req.headers.get("cf-connecting-ip") || "unknown"}`, 5, 3600))) return fail("تعداد درخواست‌ها زیاد است؛ بعداً تلاش کنید.", 429, env);
    const exists = await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE").bind(username).first();
    if (exists) return fail("این نام کاربری قبلاً ثبت شده است.", 409, env);
    const userId = id();
    const hash = await passwordHash(password);
    await env.DB.prepare("INSERT INTO users(id,username,display_name,password_hash) VALUES(?,?,?,?)")
      .bind(userId, username, displayName, hash).run();
    return json({ ok: true, message: "حساب ساخته شد؛ اکنون وارد شوید." }, 201, env);
  }

  if (method === "POST" && path === "/api/v1/auth/login") {
    const b = await body(req);
    const username = str(b.username, 24);
    const password = str(b.password, 200);
    if (!username || !password) return fail("نام کاربری و رمز عبور الزامی است.", 400, env);
    if (!(await rateLimit(env, `login:${req.headers.get("cf-connecting-ip") || "unknown"}:${username.toLowerCase()}`, 10, 900))) return fail("تلاش‌های ورود بیش از حد است.", 429, env);

    let user = await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND status='active'").bind(username).first<any>();

    // Reports is pre-seeded by migration. Only the password hash is held in a Cloudflare Secret.
    if (username.toLowerCase() === "reports") {
      if (!env.ADMIN_PASSWORD_HASH || !(await verifyPassword(password, env.ADMIN_PASSWORD_HASH))) {
        return fail("نام کاربری یا رمز عبور اشتباه است.", 401, env);
      }
      user = await env.DB.prepare("SELECT * FROM users WHERE username='Reports' AND role='admin' AND status='active'").first<any>();
      if (!user) return fail("حساب مدیر در دیتابیس آماده نیست؛ migrationها را اجرا کنید.", 503, env);
    } else if (!user || !(await verifyPassword(password, user.password_hash))) {
      return fail("نام کاربری یا رمز عبور اشتباه است.", 401, env);
    }
    const token = b64(crypto.getRandomValues(new Uint8Array(32)).buffer).replace(/[+/=]/g, c => c === "+" ? "-" : c === "/" ? "_" : "");
    const days = Math.min(90, Math.max(1, Number(env.SESSION_DAYS || 30)));
    const expires = new Date(Date.now() + days * 86400000).toISOString().replace("T", " ").slice(0, 19);
    await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)")
      .bind(id(), user.id, await sha256(token), expires).run();
    return json({ ok: true, token, expiresAt: expires, user: {
      id: user.id, username: user.username, displayName: user.display_name, role: user.role,
      avatarUrl: user.avatar_url, bio: user.bio, isVerified: !!user.is_verified
    }}, 200, env);
  }

  if (method === "POST" && path === "/api/v1/auth/logout") {
    const ctx = await requireAuth(req, env);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(ctx.token)).run();
    return json({ ok: true }, 200, env);
  }
  if (method === "GET" && path === "/api/v1/auth/me") {
    const ctx = await requireAuth(req, env);
    return json({ ok: true, user: { id:ctx.user.id, username:ctx.user.username, displayName:ctx.user.display_name,
      role:ctx.user.role, avatarUrl:ctx.user.avatar_url, bio:ctx.user.bio, isVerified:!!ctx.user.is_verified }}, 200, env);
  }

  const ctx = await requireAuth(req, env);

  if (method === "PATCH" && path === "/api/v1/profile") {
    const b = await body(req);
    const displayName = str(b.displayName, 40);
    const bio = str(b.bio, 300);
    const avatarUrl = str(b.avatarUrl, 1000);
    if (displayName.length < 2) return fail("نام نمایشی باید حداقل ۲ نویسه باشد.", 400, env);
    await env.DB.prepare("UPDATE users SET display_name=?,bio=?,avatar_url=?,updated_at=datetime('now') WHERE id=?")
      .bind(displayName, bio, avatarUrl || null, ctx.user.id).run();
    return json({ ok:true }, 200, env);
  }

  if (method === "GET" && path.startsWith("/api/v1/profiles/")) {
    const username = decodeURIComponent(path.split("/").pop() || "");
    const profile = await env.DB.prepare(
      `SELECT id,username,display_name,avatar_url,bio,is_verified,created_at,
       (SELECT COUNT(*) FROM follows WHERE followed_id=users.id) followers_count,
       (SELECT COUNT(*) FROM follows WHERE follower_id=users.id) following_count
       FROM users WHERE username=? COLLATE NOCASE AND status='active'`
    ).bind(username).first<any>();
    if (!profile) return fail("کاربر پیدا نشد.", 404, env);
    return json({ ok:true, profile:{...profile,isVerified:!!profile.is_verified} }, 200, env);
  }

  if (method === "POST" && path.startsWith("/api/v1/follows/")) {
    const targetId = path.split("/").pop() || "";
    if (targetId === ctx.user.id) return fail("نمی‌توانید خودتان را دنبال کنید.", 400, env);
    const target = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
    if (!target) return fail("کاربر پیدا نشد.", 404, env);
    await env.DB.prepare("INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)").bind(ctx.user.id,targetId).run();
    return json({ ok:true, following:true }, 200, env);
  }
  if (method === "DELETE" && path.startsWith("/api/v1/follows/")) {
    const targetId = path.split("/").pop() || "";
    await env.DB.prepare("DELETE FROM follows WHERE follower_id=? AND followed_id=?").bind(ctx.user.id,targetId).run();
    return json({ ok:true, following:false }, 200, env);
  }

  if (method === "GET" && path === "/api/v1/feed") {
    const followingOnly = url.searchParams.get("following") === "1";
    const limit = Math.min(30, Math.max(1, Number(url.searchParams.get("limit") || 20)));
    const cursor = url.searchParams.get("before") || "9999-12-31 23:59:59";
    const query = followingOnly
      ? `SELECT v.*,u.username,u.display_name,u.avatar_url,u.is_verified,
          EXISTS(SELECT 1 FROM video_likes l WHERE l.video_id=v.id AND l.user_id=?) liked_by_me
         FROM videos v JOIN users u ON u.id=v.user_id
         JOIN follows f ON f.followed_id=v.user_id AND f.follower_id=?
         WHERE v.status='published' AND u.status='active' AND v.created_at<?
         ORDER BY v.created_at DESC LIMIT ?`
      : `SELECT v.*,u.username,u.display_name,u.avatar_url,u.is_verified,
          EXISTS(SELECT 1 FROM video_likes l WHERE l.video_id=v.id AND l.user_id=?) liked_by_me
         FROM videos v JOIN users u ON u.id=v.user_id
         WHERE v.status='published' AND u.status='active' AND v.created_at<?
         ORDER BY v.created_at DESC LIMIT ?`;
    const stmt = followingOnly ? env.DB.prepare(query).bind(ctx.user.id,ctx.user.id,cursor,limit)
      : env.DB.prepare(query).bind(ctx.user.id,cursor,limit);
    const { results } = await stmt.all();
    return json({ ok:true, videos:results }, 200, env);
  }

  if (method === "POST" && path === "/api/v1/videos/upload-auth") {
    if (!env.IMAGEKIT_PRIVATE_KEY || !env.IMAGEKIT_PUBLIC_KEY) return fail("تنظیمات ImageKit روی سرور کامل نیست.", 503, env);
    if (!(await rateLimit(env, `upload-auth:${ctx.user.id}`, 5, 3600))) return fail("سهمیه درخواست آپلود فعلاً تمام شده است.", 429, env);
    const token = id();
    const expire = Math.floor(Date.now()/1000) + 1800;
    const signature = await hmacSha1(env.IMAGEKIT_PRIVATE_KEY, token + expire);
    return json({ ok:true, token, expire, signature, publicKey:env.IMAGEKIT_PUBLIC_KEY,
      constraints:{ maxBytes:MAX_VIDEO_BYTES, maxDurationSeconds:MAX_VIDEO_SECONDS, mimeTypes:["video/mp4","video/webm","video/quicktime"] } }, 200, env);
  }

  if (method === "POST" && path === "/api/v1/videos") {
    const b = await body(req);
    const fileId = str(b.fileId, 200), videoUrl = str(b.videoUrl, 1500);
    const mime = str(b.mimeType, 100), size = Number(b.sizeBytes), duration = Number(b.durationSeconds);
    const title = str(b.title, 100), description = str(b.description, 1000);
    const thumbnail = str(b.thumbnailUrl, 1500);
    if (!fileId || !videoUrl || !videoUrl.startsWith(env.IMAGEKIT_URL_ENDPOINT || "https://ik.imagekit.io/")) return fail("اطلاعات فایل معتبر نیست.", 400, env);
    if (!["video/mp4","video/webm","video/quicktime"].includes(mime)) return fail("فرمت ویدیو پشتیبانی نمی‌شود.", 415, env);
    if (!Number.isFinite(size) || size <= 0 || size >= MAX_VIDEO_BYTES) return fail("حجم ویدیو باید کمتر از ۳۲ مگابایت باشد.", 413, env);
    if (!Number.isFinite(duration) || duration <= 0 || duration >= MAX_VIDEO_SECONDS) return fail("مدت ویدیو باید کمتر از ۸ دقیقه باشد.", 400, env);
    if (!(await rateLimit(env, `publish:${ctx.user.id}`, 10, 86400))) return fail("تعداد انتشار روزانه به سقف مجاز رسیده است.", 429, env);
    const videoId = id();
    await env.DB.prepare(
      `INSERT INTO videos(id,user_id,title,description,file_id,video_url,thumbnail_url,mime_type,size_bytes,duration_seconds)
       VALUES(?,?,?,?,?,?,?,?,?,?)`
    ).bind(videoId,ctx.user.id,title,description,fileId,videoUrl,thumbnail || null,mime,size,duration).run();
    return json({ ok:true, videoId }, 201, env);
  }

  if (method === "DELETE" && path.startsWith("/api/v1/videos/")) {
    const videoId = path.split("/").pop() || "";
    const video = await env.DB.prepare("SELECT id,user_id FROM videos WHERE id=?").bind(videoId).first<any>();
    if (!video) return fail("ویدیو پیدا نشد.",404,env);
    if (video.user_id !== ctx.user.id && ctx.user.role !== "admin") return fail("اجازه حذف این ویدیو را ندارید.",403,env);
    await env.DB.prepare("UPDATE videos SET status='removed' WHERE id=?").bind(videoId).run();
    return json({ ok:true },200,env);
  }

  if (method === "POST" && path.match(/^\/api\/v1\/videos\/[^/]+\/like$/)) {
    const videoId = path.split("/")[4];
    const exists = await env.DB.prepare("SELECT id FROM videos WHERE id=? AND status='published'").bind(videoId).first();
    if (!exists) return fail("ویدیو پیدا نشد.",404,env);
    const liked = await env.DB.prepare("SELECT 1 FROM video_likes WHERE user_id=? AND video_id=?").bind(ctx.user.id,videoId).first();
    if (liked) {
      await env.DB.prepare("DELETE FROM video_likes WHERE user_id=? AND video_id=?").bind(ctx.user.id,videoId).run();
      await env.DB.prepare("UPDATE videos SET likes_count=MAX(0,likes_count-1) WHERE id=?").bind(videoId).run();
      return json({ok:true,liked:false},200,env);
    }
    await env.DB.prepare("INSERT OR IGNORE INTO video_likes(user_id,video_id) VALUES(?,?)").bind(ctx.user.id,videoId).run();
    await env.DB.prepare("UPDATE videos SET likes_count=likes_count+1 WHERE id=?").bind(videoId).run();
    return json({ok:true,liked:true},200,env);
  }

  if (method === "POST" && path.match(/^\/api\/v1\/videos\/[^/]+\/view$/)) {
    const videoId = path.split("/")[4];
    const exists = await env.DB.prepare("SELECT id FROM videos WHERE id=? AND status='published'").bind(videoId).first();
    if (!exists) return fail("ویدیو پیدا نشد.",404,env);
    // A viewer is counted at most once per video per rolling 24-hour window.
    const viewerKey = await sha256(`${ctx.user.id}:${videoId}`);
    const recent = await env.DB.prepare("SELECT id FROM video_views WHERE video_id=? AND viewer_key_hash=? AND viewed_at >= datetime('now','-1 day')").bind(videoId,viewerKey).first();
    if (!recent) {
      await env.DB.prepare("INSERT INTO video_views(id,user_id,video_id,viewer_key_hash) VALUES(?,?,?,?)").bind(id(),ctx.user.id,videoId,viewerKey).run();
      await env.DB.prepare("UPDATE videos SET views_count=views_count+1 WHERE id=?").bind(videoId).run();
    }
    return json({ok:true,counted:!recent},200,env);
  }

  if (method === "POST" && path === "/api/v1/reports") {
    const b = await body(req);
    const targetType = str(b.targetType,10), targetId = str(b.targetId,100), reason = str(b.reason,100), details = str(b.details,1000);
    if (!["user","video"].includes(targetType) || !targetId || reason.length < 3) return fail("نوع گزارش، شناسه و دلیل معتبر الزامی است.",400,env);
    if (targetType === "user") {
      const found = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
      if (!found) return fail("حساب موردنظر پیدا نشد.",404,env);
    } else {
      const found = await env.DB.prepare("SELECT id FROM videos WHERE id=? AND status='published'").bind(targetId).first();
      if (!found) return fail("ویدیو پیدا نشد.",404,env);
    }
    if (!(await rateLimit(env,`report:${ctx.user.id}`,10,86400))) return fail("تعداد گزارش‌های شما برای امروز زیاد است.",429,env);
    const reportId = id();
    await env.DB.prepare("INSERT INTO reports(id,reporter_id,target_type,target_id,reason,details) VALUES(?,?,?,?,?,?)")
      .bind(reportId,ctx.user.id,targetType,targetId,reason,details).run();
    return json({ok:true,reportId},201,env);
  }

  // Admin routes: same login/session as users, role checked on every request.
  if (path.startsWith("/api/v1/admin/")) {
    admin(ctx);
    if (method === "GET" && path === "/api/v1/admin/reports") {
      const status = url.searchParams.get("status") || "open";
      const {results} = await env.DB.prepare(
        `SELECT r.*, reporter.username reporter_username, reporter.display_name reporter_display_name,
          target_user.username target_username,target_user.display_name target_display_name,
          v.title video_title,v.video_url,v.thumbnail_url,v.user_id video_owner_id,
          owner.username video_owner_username
         FROM reports r JOIN users reporter ON reporter.id=r.reporter_id
         LEFT JOIN users target_user ON r.target_type='user' AND target_user.id=r.target_id
         LEFT JOIN videos v ON r.target_type='video' AND v.id=r.target_id
         LEFT JOIN users owner ON owner.id=v.user_id
         WHERE r.status=? ORDER BY r.created_at DESC LIMIT 100`
      ).bind(status).all();
      return json({ok:true,reports:results},200,env);
    }
    if (method === "POST" && path.match(/^\/api\/v1\/admin\/reports\/[^/]+\/resolve$/)) {
      const reportId = path.split("/")[5];
      const b = await body(req);
      const status = ["reviewed","dismissed","actioned"].includes(str(b.status,20)) ? str(b.status,20) : "reviewed";
      await env.DB.prepare("UPDATE reports SET status=?,reviewed_by=?,reviewed_at=datetime('now') WHERE id=?")
        .bind(status,ctx.user.id,reportId).run();
      await audit(env,ctx.user.id,"resolve_report","report",reportId,status);
      return json({ok:true},200,env);
    }
    if (method === "DELETE" && path.match(/^\/api\/v1\/admin\/videos\/[^/]+$/)) {
      const videoId = path.split("/").pop() || "";
      await env.DB.prepare("UPDATE videos SET status='removed' WHERE id=?").bind(videoId).run();
      await env.DB.prepare("UPDATE reports SET status='actioned',reviewed_by=?,reviewed_at=datetime('now') WHERE target_type='video' AND target_id=? AND status='open'")
        .bind(ctx.user.id,videoId).run();
      await audit(env,ctx.user.id,"remove_video","video",videoId);
      return json({ok:true},200,env);
    }
    if (method === "DELETE" && path.match(/^\/api\/v1\/admin\/users\/[^/]+$/)) {
      const userId = path.split("/").pop() || "";
      if (userId === ctx.user.id) return fail("مدیر نمی‌تواند حساب خودش را از این بخش حذف کند.",400,env);
      await env.DB.prepare("UPDATE users SET status='deleted',updated_at=datetime('now') WHERE id=? AND role<>'admin'").bind(userId).run();
      await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(userId).run();
      await audit(env,ctx.user.id,"delete_user","user",userId);
      return json({ok:true},200,env);
    }
    if (method === "GET" && path === "/api/v1/admin/verified") {
      const {results} = await env.DB.prepare("SELECT id,username,display_name,avatar_url,created_at FROM users WHERE is_verified=1 AND status='active' ORDER BY username").all();
      return json({ok:true,users:results},200,env);
    }
    if (method === "POST" && path === "/api/v1/admin/verified") {
      const b = await body(req);
      const userId = str(b.userId,100);
      const target = await env.DB.prepare("SELECT id,role FROM users WHERE id=? AND status='active'").bind(userId).first<any>();
      if (!target) return fail("کاربر پیدا نشد.",404,env);
      await env.DB.prepare("UPDATE users SET is_verified=1 WHERE id=?").bind(userId).run();
      await audit(env,ctx.user.id,"grant_verified","user",userId);
      return json({ok:true},200,env);
    }
    if (method === "DELETE" && path.startsWith("/api/v1/admin/verified/")) {
      const userId = path.split("/").pop() || "";
      await env.DB.prepare("UPDATE users SET is_verified=0 WHERE id=?").bind(userId).run();
      await audit(env,ctx.user.id,"revoke_verified","user",userId);
      return json({ok:true},200,env);
    }
    if (method === "GET" && path === "/api/v1/admin/user-stats") {
      const totals = await env.DB.prepare(
        `SELECT
          COUNT(*) AS total_users,
          SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active_users,
          SUM(CASE WHEN status='suspended' THEN 1 ELSE 0 END) AS suspended_users,
          SUM(CASE WHEN status='deleted' THEN 1 ELSE 0 END) AS deleted_users,
          SUM(CASE WHEN is_verified=1 AND status='active' THEN 1 ELSE 0 END) AS verified_users,
          (SELECT COUNT(*) FROM videos WHERE status='published') AS published_videos,
          (SELECT COUNT(*) FROM reports) AS total_reports,
          (SELECT COUNT(*) FROM reports WHERE status='open') AS open_reports
         FROM users WHERE role='user'`
      ).first<any>();

      const {results:topPages} = await env.DB.prepare(
        `SELECT u.id,u.username,u.display_name,u.avatar_url,u.is_verified,
          COUNT(f.follower_id) AS followers_count,
          (SELECT COUNT(*) FROM videos v WHERE v.user_id=u.id AND v.status='published') AS videos_count
         FROM users u
         LEFT JOIN follows f ON f.followed_id=u.id
         WHERE u.status='active' AND u.role='user'
         GROUP BY u.id,u.username,u.display_name,u.avatar_url,u.is_verified
         ORDER BY followers_count DESC,u.created_at ASC
         LIMIT 10`
      ).all();

      return json({
        ok:true,
        totals: totals || {
          total_users:0,active_users:0,suspended_users:0,deleted_users:0,
          verified_users:0,published_videos:0,total_reports:0,open_reports:0
        },
        topPages: topPages.map((u:any) => ({...u,isVerified:!!u.is_verified}))
      },200,env);
    }
    if (method === "GET" && path === "/api/v1/admin/audit") {
      const {results} = await env.DB.prepare("SELECT * FROM admin_audit_log ORDER BY created_at DESC LIMIT 100").all();
      return json({ok:true,logs:results},200,env);
    }
    return fail("مسیر مدیریتی پیدا نشد.",404,env);
  }

  return fail("مسیر پیدا نشد.",404,env);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try { return await handle(req, env); }
    catch (error) {
      const status = Number((error as any)?.status || 500);
      const message = status < 500 ? (error as Error).message : "خطای داخلی سرور.";
      return json({ok:false,error:message},status,env);
    }
  }
};
