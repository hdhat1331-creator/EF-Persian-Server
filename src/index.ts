interface Env {
  DB: D1Database;
  APP_ENV?: string;
  IMAGEKIT_PUBLIC_KEY?: string;
  IMAGEKIT_PRIVATE_KEY?: string;
  IMAGEKIT_URL_ENDPOINT?: string;
  CORS_ORIGIN?: string;
  CHAT_BRIDGE_SECRET?: string;
  SESSION_DAYS?: string;
  ADMIN_USERNAME?: string;
  ADMIN_PASSWORD_HASH?: string;
}
type User = { id:string; username:string; display_name:string; role:string; avatar_url:string|null; bio:string; is_verified:number; status:string; password_hash?:string };
type Ctx = { user:User; token:string };
const MAX_VIDEO_BYTES=15*1024*1024, MAX_VIDEO_SECONDS=480, encoder=new TextEncoder(), PASSWORD_ITERATIONS=100000;
const cors=(env?:Pick<Env,"CORS_ORIGIN">)=>({"access-control-allow-origin":env?.CORS_ORIGIN||"*","access-control-allow-headers":"authorization, content-type","access-control-allow-methods":"GET, POST, PATCH, DELETE, OPTIONS"});
function json(data:unknown,status=200,env?:Env){return new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...cors(env)}})}
function fail(message:string,status=400,env?:Env){return json({ok:false,error:message},status,env)}
function id(){return crypto.randomUUID()}
function b64(bytes:ArrayBuffer){return btoa(String.fromCharCode(...new Uint8Array(bytes)))}
function hex(bytes:ArrayBuffer){return [...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function sha256(v:string){return hex(await crypto.subtle.digest("SHA-256",encoder.encode(v)))}
async function passwordHash(password:string,salt?:Uint8Array,iterations=PASSWORD_ITERATIONS){const s=salt||crypto.getRandomValues(new Uint8Array(16));const sb=new ArrayBuffer(s.byteLength);new Uint8Array(sb).set(s);const key=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:sb,iterations,hash:"SHA-256"},key,256);return `pbkdf2$${iterations}$${b64(sb)}$${b64(bits)}`}
async function verifyPassword(password:string,stored:string){try{const [kind,r,salt64,expected]=stored.split("$");const rounds=Number(r);if(kind!=="pbkdf2"||!Number.isInteger(rounds)||rounds<1||rounds>1000000||!salt64||!expected)return false;const salt=Uint8Array.from(atob(salt64),c=>c.charCodeAt(0));return (await passwordHash(password,salt,rounds)).split("$")[3]===expected}catch{return false}}
function str(v:unknown,max=500){return typeof v==="string"?v.trim().slice(0,max):""}
async function body(req:Request){try{return await req.json() as Record<string,unknown>}catch{throw Object.assign(new Error("بدنه درخواست معتبر نیست."),{status:400})}}
function bearer(req:Request){return req.headers.get("authorization")?.replace(/^Bearer\s+/i,"")||""}
async function auth(req:Request,env:Env):Promise<Ctx|null>{const token=bearer(req);if(!token)return null;const row=await env.DB.prepare(`SELECT u.id,u.username,u.display_name,u.role,u.avatar_url,u.bio,u.is_verified,u.status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>datetime('now') AND u.status='active'`).bind(await sha256(token)).first<User>();return row?{user:row,token}:null}
async function requireAuth(req:Request,env:Env){const c=await auth(req,env);if(!c)throw Object.assign(new Error("ابتدا وارد حساب شوید."),{status:401});return c}
function requireAdmin(c:Ctx){if(c.user.role!=="admin")throw Object.assign(new Error("دسترسی مدیر لازم است."),{status:403})}
function requireRootAdmin(c:Ctx){requireAdmin(c);if(c.user.username.toLowerCase()!=="reports")throw Object.assign(new Error("این عملیات فقط در اختیار مدیر اصلی Reports است."),{status:403})}
async function rateLimit(env:Env,key:string,limit:number,seconds:number){const now=Math.floor(Date.now()/1000),r=await env.DB.prepare("SELECT window_start,hits FROM rate_limits WHERE key=?").bind(key).first<{window_start:number;hits:number}>();if(!r||now-r.window_start>=seconds){await env.DB.prepare("INSERT INTO rate_limits(key,window_start,hits) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET window_start=excluded.window_start,hits=1").bind(key,now).run();return true}if(r.hits>=limit)return false;await env.DB.prepare("UPDATE rate_limits SET hits=hits+1 WHERE key=?").bind(key).run();return true}
async function audit(env:Env,adminId:string,action:string,targetType:string,targetId:string,details=""){await env.DB.prepare("INSERT INTO admin_audit_log(id,admin_id,action,target_type,target_id,details) VALUES(?,?,?,?,?,?)").bind(id(),adminId,action,targetType,targetId,details.slice(0,1000)).run()}
async function notify(env:Env,recipient:string,actor:string,type:string,videoId:string|null=null){if(!recipient||recipient===actor)return;await env.DB.prepare("INSERT INTO notifications(id,recipient_id,actor_id,type,video_id) VALUES(?,?,?,?,?)").bind(id(),recipient,actor,type,videoId).run();await env.DB.prepare(`DELETE FROM notifications WHERE recipient_id=? AND id NOT IN (SELECT id FROM notifications WHERE recipient_id=? ORDER BY created_at DESC,id DESC LIMIT 15)`).bind(recipient,recipient).run()}

function efhubCookieFrom(response:Response){
 const raw=response.headers.get("set-cookie")||"";
 const parts=raw.match(/(?:^|,\s*)[^=;,\s]+=[^;]*/g)||[];
 return parts.map(x=>x.replace(/^,\s*/,"").trim()).join("; ");
}
async function efhubToken(){
 const r=await fetch("https://efhub.com/api/auth/token",{headers:{"accept":"application/json, text/plain, */*","referer":"https://efhub.com/players","user-agent":"EF-Persian/1.0"}});
 if(!r.ok)throw new Error(`eFHUB token request failed (${r.status})`);
 return efhubCookieFrom(r);
}
async function efhubSearchPlayers(query:string,limit:number){
 let cookie=await efhubToken();
 for(let attempt=0;attempt<2;attempt++){
  const params=new URLSearchParams({playerType:"0",page:"1",limit:String(limit),search:query});
  const headers:Record<string,string>={"accept":"application/json, text/plain, */*","referer":"https://efhub.com/players","user-agent":"EF-Persian/1.0"};
  if(cookie)headers.cookie=cookie;
  const r=await fetch(`https://efhub.com/api/public/players?${params.toString()}`,{headers});
  if(r.status===403&&attempt===0){cookie=await efhubToken();continue}
  if(!r.ok)throw new Error(`eFHUB player search failed (${r.status})`);
  const payload=await r.json() as any;
  const rows=Array.isArray(payload?.players)?payload.players:[];
  const players=rows.map((p:any)=>{
   const pick=(...keys:string[])=>{for(const k of keys){const v=p?.[k];if(typeof v==="string"&&v.trim())return v;if(typeof v==="number")return String(v)}return null};
   const rating=pick("overallRating","overall_rating","ovr","rating"),image=pick("cardImageUrl","card_image_url","imageUrl","image_url","playerImageUrl","image","cardImage");
   return {...p,id:pick("id","playerId","efhubId"),name:pick("name","playerName","fullName"),position:pick("position","mainPosition"),country:pick("country","nationality","nation"),club:pick("club","team","clubName"),overallRating:rating===null?null:Number(rating),imageUrl:image,image_url:image,cardImageUrl:image};
  });
  return {players,total:Number(payload?.total||players.length),page:Number(payload?.page||1),totalPages:Number(payload?.totalPages||1),source:"efhub"};
 }
 throw new Error("eFHUB did not accept the player search request.");
}
function efhubBalancedObject(text:string,start:number):string|null{
 if(start<0||start>=text.length||text[start]!=="{")return null;
 let depth=0,inString=false,escape=false;
 for(let i=start;i<text.length;i++){
  const c=text[i];
  if(inString){if(escape)escape=false;else if(c==="\\")escape=true;else if(c==='"')inString=false;continue}
  if(c==='"')inString=true;else if(c==="{")depth++;else if(c==="}"){depth--;if(depth===0)return text.slice(start,i+1)}
 }
 return null;
}
function efhubFlightText(html:string){
 const scripts=html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi)||[],chunks:string[]=[];
 const re=/self\.__next_f\.push\(\[1,"((?:\\.|[^"\\])*)"\]\)/g;
 for(const script of scripts){if(!script.includes("self.__next_f.push"))continue;let m:RegExpExecArray|null;while((m=re.exec(script))!==null){try{chunks.push(JSON.parse('"'+m[1]+'"'))}catch{chunks.push(m[1])}}}
 return chunks.join("\n")||html;
}
function efhubNamedObject(text:string,name:string){
 const marker=`"${name}":{`,i=text.indexOf(marker);if(i<0)return null;
 const raw=efhubBalancedObject(text,text.indexOf("{",i));if(!raw)return null;
 try{return JSON.parse(raw)}catch{return null}
}
function baseStatsAvailable(text:string){return text.includes('"baseStats":{')}
function efhubExtractPlayer(text:string,playerId:string){
 const markers=[`"player":{"id":"${playerId}"`,`"id":"${playerId}"`,`"playerId":"${playerId}"`];
 for(const marker of markers){let at=-1;while((at=text.indexOf(marker,at+1))!==-1){
  const start=marker.startsWith('"player"')?text.indexOf("{",at):text.lastIndexOf("{",at+marker.length);
  const raw=efhubBalancedObject(text,start);if(!raw)continue;
  try{const obj=JSON.parse(raw);if(String(obj?.id??obj?.playerId)===playerId&&(obj.stats!==undefined||obj.playerModel!==undefined||baseStatsAvailable(text)))return obj}catch{}
 }}
 return null;
}
function efhubMetaImage(html:string){
 const tags=html.match(/<meta\b[^>]*>/gi)||[];
 for(const tag of tags){if(/property=["']og:image["']/i.test(tag)||/name=["']twitter:image["']/i.test(tag)){const m=tag.match(/content=["']([^"']+)["']/i);if(m)return m[1]}}
 return null;
}
async function efhubPlayerDetails(playerId:string){
 const r=await fetch(`https://efhub.com/players/${encodeURIComponent(playerId)}`,{headers:{"accept":"text/html,application/xhtml+xml","referer":"https://efhub.com/players","user-agent":"EF-Persian/1.0"}});
 if(!r.ok)throw new Error(`eFHUB player page failed (${r.status})`);
 const html=await r.text(),flight=efhubFlightText(html),player=efhubExtractPlayer(flight,playerId);
 if(!player)throw new Error("Could not read the player data from the eFHUB page.");
 const baseStats=efhubNamedObject(flight,"baseStats");
 let stats=player.stats;if(typeof stats==="string"&&stats.startsWith("$f:"))stats=baseStats||{};
 if(!stats||typeof stats!=="object")stats=baseStats||{};
 const imageUrl=efhubMetaImage(html);
 const playerName=player.name||player.playerName||player.fullName||"";
 const position=player.position||player.mainPosition||"";
 const normalizedPlayer={...player,id:playerId,name:playerName,position,country:player.country||player.nationality||null,club:player.club||player.team||null};
 const statRows=Object.entries(stats as Record<string,unknown>).map(([key,value])=>({stat_key:key,stat_value:value}));
 const cards=[{id:playerId,player_id:playerId,card_name:playerName,overall_rating:player.overallRating||player.ovr||null,card_type:player.cardType||player.playerType||null,image_url:imageUrl}];
 return {player:normalizedPlayer,cards,stats:statRows,rawStats:stats,source:"efhub",pageUrl:`https://efhub.com/players/${playerId}`,imageUrl};
}

async function handle(req:Request,env:Env):Promise<Response>{const url=new URL(req.url),path=url.pathname.replace(/\/+$/ ,"")||"/",method=req.method.toUpperCase();
 if(method==="OPTIONS")return new Response(null,{status:204,headers:cors(env)});
 if(method==="GET"&&path==="/")return json({service:"EF Persian",status:"ok",environment:env.APP_ENV||"production"},200,env);
 if(method==="GET"&&path==="/api/v1/announcements/latest"){const build=Math.max(0,Number(url.searchParams.get("build")||0));const item=await env.DB.prepare("SELECT id,title,body,kind,min_build,max_build,created_at FROM announcements WHERE is_active=1 AND (kind='notice' OR min_build>?) ORDER BY created_at DESC LIMIT 1").bind(build).first<any>();return json({ok:true,announcement:item||null},200,env)}
 if(method==="GET"&&path==="/api/v1/health"){await env.DB.prepare("SELECT 1").first();return json({ok:true,database:"connected"},200,env)}
 if(method==="POST"&&path==="/api/v1/auth/register"){const b=await body(req),username=str(b.username,24),displayName=str(b.displayName,40),password=str(b.password,200);if(!/^[a-zA-Z0-9_]{3,24}$/.test(username))return fail("نام کاربری باید ۳ تا ۲۴ نویسه انگلیسی، عدد یا زیرخط باشد.",400,env);if(["efootball",(env.ADMIN_USERNAME||"Reports").toLowerCase(),"reports","ef_persian","konami","easports","ea_sports","messi","leomessi","ronaldo","cristiano","cr7","neymar","neymarjr","mbappe","kylianmbappe","haaland","erlinghaaland","real madrid","realmadrid","fcbarcelona","barcelona","manchesterunited","mancity","liverpoolfc","chelsea","arsenal","psg","adidas","nike","puma","playstation","xbox","google","apple","microsoft","instagram","youtube","tiktok"].includes(username.toLowerCase()))return fail("این نام کاربری رزرو شده است.",409,env);if(displayName.length<2)return fail("نام نمایشی باید حداقل ۲ نویسه باشد.",400,env);if(password.length<10)return fail("رمز عبور باید حداقل ۱۰ نویسه باشد.",400,env);if(!await rateLimit(env,`register:${req.headers.get("cf-connecting-ip")||"unknown"}`,5,3600))return fail("تعداد درخواست‌ها زیاد است؛ بعداً تلاش کنید.",429,env);if(await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE").bind(username).first())return fail("این نام کاربری قبلاً ثبت شده است.",409,env);const newUserId=id();await env.DB.prepare("INSERT INTO users(id,username,display_name,password_hash) VALUES(?,?,?,?)").bind(newUserId,username,displayName,await passwordHash(password)).run();await env.DB.prepare("CREATE TABLE IF NOT EXISTS auto_follow_setup(user_id TEXT PRIMARY KEY,created_at TEXT DEFAULT(datetime('now')))").run();await env.DB.prepare("INSERT OR IGNORE INTO auto_follow_setup(user_id) VALUES(?)").bind(newUserId).run();const autoAccounts=await env.DB.prepare("SELECT id FROM users WHERE username COLLATE NOCASE IN ('Reports','EF_Persian') AND status='active'").all<any>();for(const account of autoAccounts.results){if(account.id!==newUserId){const followed=await env.DB.prepare("INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)").bind(newUserId,account.id).run();if(followed.meta.changes>0)await notify(env,account.id,newUserId,"follow")}}return json({ok:true,message:"حساب ساخته شد؛ اکنون وارد شوید."},201,env)}
 if(method==="POST"&&path==="/api/v1/auth/login"){const b=await body(req),username=str(b.username,24),password=str(b.password,200);if(!username||!password)return fail("نام کاربری و رمز عبور الزامی است.",400,env);if(!await rateLimit(env,`login:${req.headers.get("cf-connecting-ip")||"unknown"}:${username.toLowerCase()}`,10,900))return fail("تلاش‌های ورود بیش از حد است.",429,env);let user=await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND status='active'").bind(username).first<any>();if(username.toLowerCase()==="reports"){if(!env.ADMIN_PASSWORD_HASH||!await verifyPassword(password,env.ADMIN_PASSWORD_HASH))return fail("نام کاربری یا رمز عبور اشتباه است.",401,env);user=await env.DB.prepare("SELECT * FROM users WHERE username='Reports' AND role='admin' AND status='active'").first<any>();if(!user)return fail("حساب مدیر در دیتابیس آماده نیست؛ migrationهای قبلی را بررسی کنید.",503,env);await env.DB.prepare("UPDATE users SET is_verified=1 WHERE id=?").bind(user.id).run();user.is_verified=1}else if(!user||!await verifyPassword(password,user.password_hash))return fail("نام کاربری یا رمز عبور اشتباه است.",401,env);const token=b64(crypto.getRandomValues(new Uint8Array(32)).buffer).replace(/[+/=]/g,c=>c==="+"?"-":c==="/"?"_":"");const days=Math.min(90,Math.max(1,Number(env.SESSION_DAYS||30))),expires=new Date(Date.now()+days*86400000).toISOString().replace("T"," ").slice(0,19);await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(id(),user.id,await sha256(token),expires).run();await env.DB.prepare("CREATE TABLE IF NOT EXISTS auto_follow_setup(user_id TEXT PRIMARY KEY,created_at TEXT DEFAULT(datetime('now')))").run();const setup=await env.DB.prepare("SELECT user_id FROM auto_follow_setup WHERE user_id=?").bind(user.id).first<any>();if(!setup){await env.DB.prepare("INSERT OR IGNORE INTO auto_follow_setup(user_id) VALUES(?)").bind(user.id).run();const autoAccounts=await env.DB.prepare("SELECT id FROM users WHERE username COLLATE NOCASE IN ('Reports','EF_Persian') AND status='active'").all<any>();for(const account of autoAccounts.results){if(account.id!==user.id){const followed=await env.DB.prepare("INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)").bind(user.id,account.id).run();if(followed.meta.changes>0)await notify(env,account.id,user.id,"follow")}}}return json({ok:true,token,expiresAt:expires,user:{id:user.id,username:user.username,displayName:user.display_name,role:user.role,avatarUrl:user.avatar_url,bio:user.bio,isVerified:!!user.is_verified}},200,env)}
 if(method==="POST"&&path==="/api/v1/auth/logout"){const c=await requireAuth(req,env);await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(c.token)).run();return json({ok:true},200,env)}

 if(method==="POST"&&path==="/api/v1/chat/exchange"){
  const c=await requireAuth(req,env);
  if(!env.CHAT_BRIDGE_SECRET||env.CHAT_BRIDGE_SECRET.length<32)return fail("تنظیمات اتصال امن چت روی سرور کامل نیست.",503,env);
  if(!await rateLimit(env,`chat-exchange:${c.user.id}`,20,60))return fail("تعداد درخواست‌های ورود به چت زیاد است؛ کمی بعد تلاش کنید.",429,env);
  const now=Math.floor(Date.now()/1000),payload={iss:"ef-persian-main",aud:"ef-persian-chat",sub:c.user.id,username:c.user.username,displayName:c.user.display_name,avatarUrl:c.user.avatar_url||null,isVerified:!!c.user.is_verified,role:c.user.role,iat:now,exp:now+180,jti:id()};
  const enc=(v:Uint8Array)=>btoa(String.fromCharCode(...v)).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
  const part=enc(encoder.encode(JSON.stringify(payload)));
  const key=await crypto.subtle.importKey("raw",encoder.encode(env.CHAT_BRIDGE_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("HMAC",key,encoder.encode(part));
  return json({ok:true,assertion:part+"."+enc(new Uint8Array(sig)),expiresIn:180},200,env);
 }
 if(method==="POST"&&path==="/api/v1/chat/sync-user"){
  const c=await requireAuth(req,env);
  if(!env.CHAT_BRIDGE_SECRET||env.CHAT_BRIDGE_SECRET.length<32)return fail("تنظیمات اتصال امن چت روی سرور کامل نیست.",503,env);
  const b=await body(req),targetId=str(b.userId,100);
  if(!targetId)return fail("شناسه کاربر معتبر نیست.",400,env);
  const target=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified,role FROM users WHERE id=? AND status='active'").bind(targetId).first<any>();
  if(!target)return fail("کاربر پیدا نشد.",404,env);
  if(!await rateLimit(env,`chat-sync:${c.user.id}`,30,60))return fail("تعداد درخواست‌ها زیاد است؛ کمی بعد تلاش کنید.",429,env);
  const now=Math.floor(Date.now()/1000),payload={iss:"ef-persian-main",aud:"ef-persian-chat-sync",sub:target.id,username:target.username,displayName:target.display_name,avatarUrl:target.avatar_url||null,isVerified:!!target.is_verified,role:target.role,iat:now,exp:now+180,jti:id()};
  const enc=(v:Uint8Array)=>btoa(String.fromCharCode(...v)).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
  const part=enc(encoder.encode(JSON.stringify(payload)));
  const key=await crypto.subtle.importKey("raw",encoder.encode(env.CHAT_BRIDGE_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("HMAC",key,encoder.encode(part));
  return json({ok:true,assertion:part+"."+enc(new Uint8Array(sig)),expiresIn:180},200,env);
 }
 if(method==="GET"&&path==="/api/v1/auth/me"){const c=await requireAuth(req,env);return json({ok:true,user:{id:c.user.id,username:c.user.username,displayName:c.user.display_name,role:c.user.role,avatarUrl:c.user.avatar_url,bio:c.user.bio,isVerified:!!c.user.is_verified}},200,env)}
 const ctx=await requireAuth(req,env);
 if(method==="GET"&&path==="/api/v1/games/active-counts"){
  const counts:any={};
  for(const game of ['dotsline','tictactoe','ludo']){try{const q=await env.DB.prepare(`SELECT user_id FROM ${game}_queue`).all<any>();const matches=await env.DB.prepare(`SELECT * FROM ${game}_matches WHERE status='playing'`).all<any>();const ids=new Set<string>(q.results.map((x:any)=>x.user_id));for(const m of matches.results){if(game==='ludo'){try{for(const uid of JSON.parse(m.players_json))ids.add(uid)}catch{}}else{if(m.player_x)ids.add(m.player_x);if(m.player_o)ids.add(m.player_o)}}counts[game]=ids.size;}catch{counts[game]=0}}
  return json({ok:true,counts},200,env);
 }
 if(method==="POST"&&path==="/api/v1/admin/users/reset-password"){
  requireRootAdmin(ctx);const b=await body(req),uid=str(b.userId,100),newPassword=str(b.newPassword,200);
  if(!uid||newPassword.length<10)return fail("شناسه کاربر و رمز جدید حداقل ۱۰ نویسه‌ای لازم است.",400,env);
  const target=await env.DB.prepare("SELECT id,username,role FROM users WHERE id=? AND status<>'deleted'").bind(uid).first<any>();
  if(!target||target.role==='admin')return fail("کاربر پیدا نشد یا امکان تغییر رمز این حساب وجود ندارد.",404,env);
  await env.DB.prepare("UPDATE users SET password_hash=?,updated_at=datetime('now') WHERE id=?").bind(await passwordHash(newPassword),uid).run();
  await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(uid).run();
  await audit(env,ctx.user.id,"reset_user_password","user",uid,"All previous sessions revoked");
  return json({ok:true,message:"رمز عبور تغییر کرد و نشست‌های قبلی بسته شدند."},200,env);
 }

  // Online Dots & Boxes (نقطه خط): 6x6 dots, 5x5 boxes, 30-second turns.
  if(path.startsWith("/api/v1/games/dotsline")){
   await env.DB.prepare(`CREATE TABLE IF NOT EXISTS dotsline_matches(
    id TEXT PRIMARY KEY, player_x TEXT NOT NULL, player_o TEXT NOT NULL,
    horizontal_edges TEXT NOT NULL, vertical_edges TEXT NOT NULL, boxes TEXT NOT NULL,
    score_x INTEGER NOT NULL DEFAULT 0, score_o INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'playing', turn TEXT NOT NULL,
    turn_deadline INTEGER NOT NULL, result TEXT,
    created_at TEXT DEFAULT(datetime('now')), updated_at TEXT DEFAULT(datetime('now'))
   )`).run();
   await env.DB.prepare(`CREATE TABLE IF NOT EXISTS dotsline_queue(
    user_id TEXT PRIMARY KEY, created_at TEXT DEFAULT(datetime('now'))
   )`).run();
   try{await env.DB.prepare("ALTER TABLE dotsline_matches ADD COLUMN last_seen_x_ms INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
   try{await env.DB.prepare("ALTER TABLE dotsline_matches ADD COLUMN last_seen_o_ms INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
   try{await env.DB.prepare("ALTER TABLE dotsline_matches ADD COLUMN missed_turns_x INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
   try{await env.DB.prepare("ALTER TABLE dotsline_matches ADD COLUMN missed_turns_o INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
   await env.DB.prepare("UPDATE dotsline_matches SET last_seen_x_ms=?,last_seen_o_ms=? WHERE last_seen_x_ms=0 OR last_seen_o_ms=0").bind(Date.now(),Date.now()).run();
   await env.DB.prepare(`CREATE TABLE IF NOT EXISTS dotsline_stats(user_id TEXT PRIMARY KEY,wins INTEGER NOT NULL DEFAULT 0,win_streak INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT(datetime('now')))`).run();
   // Temporary match and queue state expires after 20 hours. Lifetime player accounts and stats are untouched.
   await env.DB.prepare("DELETE FROM dotsline_queue WHERE created_at<=datetime('now','-20 hours')").run();
   await env.DB.prepare("DELETE FROM dotsline_matches WHERE created_at<=datetime('now','-20 hours')").run();

   const playerInfo=async(x:string,o:string)=>{
    const {results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified FROM users WHERE id IN (?,?)").bind(x,o).all<any>();
    const byId=new Map(results.map((u:any)=>[u.id,u]));
    return {X:byId.get(x)||null,O:byId.get(o)||null};
   };
   const payload=async(m:any,uid:string)=>{
    const players=await playerInfo(m.player_x,m.player_o);
    return {ok:true,status:m.status,matchId:m.id,mark:m.player_x===uid?'X':'O',
     horizontalEdges:JSON.parse(m.horizontal_edges),verticalEdges:JSON.parse(m.vertical_edges),
     boxes:JSON.parse(m.boxes),scoreX:m.score_x,scoreO:m.score_o,turn:m.turn,
     turnDeadline:m.turn_deadline,turnRemainingMs:Math.max(0,Number(m.turn_deadline)-Date.now()),players,
     result:typeof m.result==='string'&&m.result.startsWith('forfeit_')?`حریف خارج شد؛ برنده: ${m.result.slice(8)}`:m.result==='X'||m.result==='O'?`برنده: ${m.result}`:m.result==='draw'?'مسابقه مساوی شد.':m.result||null};
   };
   const recordDotsWin=async(winnerId:string,loserId:string)=>{
    await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winnerId).run();
    await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(loserId).run();
   };
   const expireDotsTurn=async(current:any)=>{
    if(current.status!=='playing'||Date.now()<Number(current.turn_deadline))return current;
    const mark=current.turn as string,horizontal=JSON.parse(current.horizontal_edges) as string[],vertical=JSON.parse(current.vertical_edges) as string[],boxes=JSON.parse(current.boxes) as string[];
    const legal:{orientation:string;index:number}[]=[];for(let i=0;i<horizontal.length;i++)if(!horizontal[i])legal.push({orientation:'h',index:i});for(let i=0;i<vertical.length;i++)if(!vertical[i])legal.push({orientation:'v',index:i});if(!legal.length)return current;
    const choice=legal[crypto.getRandomValues(new Uint32Array(1))[0]%legal.length];if(choice.orientation==='h')horizontal[choice.index]=mark;else vertical[choice.index]=mark;
    let gained=0;for(let r=0;r<5;r++)for(let c=0;c<5;c++){const bi=r*5+c;if(!boxes[bi]&&horizontal[r*5+c]&&horizontal[(r+1)*5+c]&&vertical[r*6+c]&&vertical[r*6+c+1]){boxes[bi]=mark;gained++;}}
    let sx=Number(current.score_x),so=Number(current.score_o);if(mark==='X')sx+=gained;else so+=gained;const finished=boxes.every((x:string)=>!!x),result=finished?(sx>so?'X':so>sx?'O':'draw'):null,nextTurn=gained>0?mark:(mark==='X'?'O':'X');
    const updated=await env.DB.prepare("UPDATE dotsline_matches SET horizontal_edges=?,vertical_edges=?,boxes=?,score_x=?,score_o=?,status=?,turn=?,turn_deadline=?,result=?,missed_turns_x=0,missed_turns_o=0,updated_at=datetime('now') WHERE id=? AND status='playing' AND turn_deadline=? AND turn=?").bind(JSON.stringify(horizontal),JSON.stringify(vertical),JSON.stringify(boxes),sx,so,finished?'finished':'playing',nextTurn,Date.now()+30000,result,current.id,current.turn_deadline,mark).run();
    if(updated.meta.changes>0&&finished){if(result==='X'||result==='O'){await recordDotsWin(result==='X'?current.player_x:current.player_o,result==='X'?current.player_o:current.player_x);}else{for(const uid of [current.player_x,current.player_o])await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(uid).run();}}
    return await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(current.id).first<any>();
   };
   const activeMatch=()=>env.DB.prepare("SELECT * FROM dotsline_matches WHERE status='playing' AND (player_x=? OR player_o=?) ORDER BY created_at DESC LIMIT 1").bind(ctx.user.id,ctx.user.id).first<any>();
   if(method==='GET'&&path==='/api/v1/games/dotsline/stats'){const st=await env.DB.prepare("SELECT wins,win_streak FROM dotsline_stats WHERE user_id=?").bind(ctx.user.id).first<any>();return json({ok:true,wins:st?.wins||0,winStreak:st?.win_streak||0},200,env)}
   if(method==='POST'&&path==='/api/v1/games/dotsline/queue'){
    const active=await activeMatch();
    if(active)return json(await payload(active,ctx.user.id),200,env);
    const opponent=await env.DB.prepare("SELECT user_id FROM dotsline_queue WHERE user_id<>? ORDER BY created_at LIMIT 1").bind(ctx.user.id).first<any>();
    if(!opponent){
     await env.DB.prepare("INSERT OR IGNORE INTO dotsline_queue(user_id) VALUES(?)").bind(ctx.user.id).run();
     return json({ok:true,status:'searching'},200,env);
    }
    await env.DB.prepare("DELETE FROM dotsline_queue WHERE user_id IN (?,?)").bind(opponent.user_id,ctx.user.id).run();
    const toss=crypto.getRandomValues(new Uint8Array(1))[0]%2;
    const px=toss?ctx.user.id:opponent.user_id,po=toss?opponent.user_id:ctx.user.id,mid=id();
    const h=JSON.stringify(Array(30).fill('')),v=JSON.stringify(Array(30).fill('')),b=JSON.stringify(Array(25).fill(''));
    await env.DB.prepare("INSERT INTO dotsline_matches(id,player_x,player_o,horizontal_edges,vertical_edges,boxes,score_x,score_o,status,turn,turn_deadline,last_seen_x_ms,last_seen_o_ms) VALUES(?,?,?,?,?,?,0,0,'playing','X',?,?,?)")
      .bind(mid,px,po,h,v,b,Date.now()+30000,Date.now(),Date.now()).run();
    const created=await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(mid).first<any>();
    return json(await payload(created,ctx.user.id),200,env);
   }
   if(method==='GET'&&path==='/api/v1/games/dotsline/queue'){
    const m=await activeMatch();
    if(m)return json(await payload(m,ctx.user.id),200,env);
    const q=await env.DB.prepare("SELECT user_id FROM dotsline_queue WHERE user_id=?").bind(ctx.user.id).first();
    return json({ok:true,status:q?'searching':'idle'},200,env);
   }
   if(method==='DELETE'&&path==='/api/v1/games/dotsline/queue'){
    await env.DB.prepare("DELETE FROM dotsline_queue WHERE user_id=?").bind(ctx.user.id).run();
    // If pairing won the race with cancellation, close that just-created match as a forfeit.
    const paired=await activeMatch();
    if(paired){const winnerMark=paired.player_x===ctx.user.id?'O':'X',winnerId=winnerMark==='X'?paired.player_x:paired.player_o;
     const ended=await env.DB.prepare("UPDATE dotsline_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(`forfeit_${winnerMark}`,paired.id).run();
     if(ended.meta.changes>0)await recordDotsWin(winnerId,ctx.user.id);
    }
    return json({ok:true},200,env);
   }
   const dm=path.match(/^\/api\/v1\/games\/dotsline\/([^/]+)(?:\/(move|leave))?$/);
   if(dm){
    const mid=decodeURIComponent(dm[1]),action=dm[2]||'';
    let m=await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(mid).first<any>();
    if(!m||![m.player_x,m.player_o].includes(ctx.user.id))return fail('بازی پیدا نشد یا اطلاعات موقت آن منقضی شده است.',404,env);
    if(action==='leave'&&method==='POST'){
     if(m.status==='playing'){
      const winnerMark=m.player_x===ctx.user.id?'O':'X';const winnerId=winnerMark==='X'?m.player_x:m.player_o;
      const ended=await env.DB.prepare("UPDATE dotsline_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(`forfeit_${winnerMark}`,mid).run();
      if(ended.meta.changes>0){await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winnerId).run();await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(ctx.user.id).run();}
     }
     m=await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(mid).first<any>();
     return json(await payload(m,ctx.user.id),200,env);
    }
    if(action==='move'&&method==='POST'){
     if(m.status!=='playing')return fail('این مسابقه تمام شده است.',409,env);
     const now=Date.now();
     if(now>=Number(m.turn_deadline)){
      m=await expireDotsTurn(m);
      if(m.status!=='playing')return json(await payload(m,ctx.user.id),200,env);
      if(m.turn!==(m.player_x===ctx.user.id?'X':'O'))return fail('زمان نوبت تمام شد؛ نوبت به حریف رسید.',409,env);
     }
     const mark=m.player_x===ctx.user.id?'X':'O';
     if(m.turn!==mark)return fail('هنوز نوبت شما نیست.',409,env);
     const b=await body(req),orientation=str(b.orientation,1),row=Number(b.row),col=Number(b.col);
     const horizontal=JSON.parse(m.horizontal_edges) as string[],vertical=JSON.parse(m.vertical_edges) as string[],boxes=JSON.parse(m.boxes) as string[];
     if(orientation==='h'){
      if(!Number.isInteger(row)||!Number.isInteger(col)||row<0||row>5||col<0||col>4)return fail('خط انتخاب‌شده معتبر نیست.',400,env);
      const ix=row*5+col;if(horizontal[ix])return fail('این خط قبلاً رسم شده است.',409,env);horizontal[ix]=mark;
     }else if(orientation==='v'){
      if(!Number.isInteger(row)||!Number.isInteger(col)||row<0||row>4||col<0||col>5)return fail('خط انتخاب‌شده معتبر نیست.',400,env);
      const ix=row*6+col;if(vertical[ix])return fail('این خط قبلاً رسم شده است.',409,env);vertical[ix]=mark;
     }else return fail('جهت خط معتبر نیست.',400,env);
     let gained=0;
     for(let r=0;r<5;r++)for(let c=0;c<5;c++){
      const bi=r*5+c;
      if(!boxes[bi]&&horizontal[r*5+c]&&horizontal[(r+1)*5+c]&&vertical[r*6+c]&&vertical[r*6+c+1]){
       boxes[bi]=mark;gained++;
      }
     }
     let sx=Number(m.score_x),so=Number(m.score_o);
     if(mark==='X')sx+=gained;else so+=gained;
     const finished=boxes.every((x:string)=>!!x);
     const nextTurn=gained>0?mark:(mark==='X'?'O':'X');
     const result=finished?(sx>so?'X':so>sx?'O':'draw'):null;
     const resetMissed=mark==='X'?'missed_turns_x':'missed_turns_o';
     await env.DB.prepare(`UPDATE dotsline_matches SET horizontal_edges=?,vertical_edges=?,boxes=?,score_x=?,score_o=?,status=?,turn=?,turn_deadline=?,result=?,${resetMissed}=0,updated_at=datetime('now') WHERE id=? AND status='playing' AND turn=?`)
      .bind(JSON.stringify(horizontal),JSON.stringify(vertical),JSON.stringify(boxes),sx,so,finished?'finished':'playing',nextTurn,now+30000,result,mid,mark).run();
     m=await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(mid).first<any>();
     if(finished){if(result==='X'||result==='O'){const winnerId=result==='X'?m.player_x:m.player_o,loserId=result==='X'?m.player_o:m.player_x;await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winnerId).run();await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(loserId).run();}else{await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(m.player_x).run();await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(m.player_o).run();}}
     return json(await payload(m,ctx.user.id),200,env);
    }
    if(method==='GET'){
     if(m.status==='playing'){
      const nowSeen=Date.now(),mine=m.player_x===ctx.user.id?'last_seen_x_ms':'last_seen_o_ms',opponentSeen=m.player_x===ctx.user.id?Number(m.last_seen_o_ms||0):Number(m.last_seen_x_ms||0);
      await env.DB.prepare(`UPDATE dotsline_matches SET ${mine}=? WHERE id=? AND status='playing'`).bind(nowSeen,mid).run();
      if(opponentSeen>0&&nowSeen-opponentSeen>20000){const winnerMark=m.player_x===ctx.user.id?'X':'O',winnerId=winnerMark==='X'?m.player_x:m.player_o,loserId=winnerMark==='X'?m.player_o:m.player_x;const ended=await env.DB.prepare("UPDATE dotsline_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(`forfeit_${winnerMark}`,mid).run();if(ended.meta.changes>0){await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winnerId).run();await env.DB.prepare("INSERT INTO dotsline_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(loserId).run();}}
      m=await env.DB.prepare("SELECT * FROM dotsline_matches WHERE id=?").bind(mid).first<any>();
     }
     if(m.status==='playing'&&Date.now()>=Number(m.turn_deadline))m=await expireDotsTurn(m);
     return json(await payload(m,ctx.user.id),200,env);
    }
   }
   return fail('مسیر بازی نقطه خط پیدا نشد.',404,env);
  }

 // Ludo: four-player rooms only. Existing Dots & Boxes / Tic-tac-toe matchmaking routes are untouched.
 if(path.startsWith("/api/v1/games/ludo")){
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS ludo_queue(user_id TEXT PRIMARY KEY,created_at TEXT DEFAULT(datetime('now')))`).run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS ludo_matchmaking_lock(lock_id INTEGER PRIMARY KEY CHECK(lock_id=1),expires_at INTEGER NOT NULL)").run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS ludo_matches(id TEXT PRIMARY KEY,players_json TEXT NOT NULL,tokens_json TEXT NOT NULL,turn_index INTEGER NOT NULL,phase TEXT NOT NULL,dice INTEGER,turn_deadline INTEGER NOT NULL,status TEXT NOT NULL,result TEXT,finish_order TEXT NOT NULL DEFAULT '[]',created_at TEXT DEFAULT(datetime('now')),updated_at TEXT DEFAULT(datetime('now')))`).run();
  try{await env.DB.prepare("ALTER TABLE ludo_matches ADD COLUMN finish_order TEXT NOT NULL DEFAULT '[]'").run()}catch(_){}
  await env.DB.prepare("DELETE FROM ludo_queue WHERE created_at<=datetime('now','-20 hours')").run();
  await env.DB.prepare("DELETE FROM ludo_matches WHERE created_at<=datetime('now','-20 hours')").run();
  const colors=['red','yellow','blue','green'];
  const active=()=>env.DB.prepare("SELECT * FROM ludo_matches WHERE status='playing' AND players_json LIKE ? ORDER BY created_at DESC LIMIT 1").bind(`%${ctx.user.id}%`).first<any>();
  const playerDetails=async(ids:string[])=>{const out=[];for(let i=0;i<ids.length;i++){const u=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified FROM users WHERE id=?").bind(ids[i]).first<any>();out.push({...u,color:colors[i]});}return out;};
  const legalMoves=(tokens:number[][],seat:number,dice:number)=>tokens[seat].map((pos,token)=>({token,pos})).filter(x=>x.pos===-1?dice===6:x.pos<56&&x.pos+dice<=56);
  const nextSeat=(n:number)=>((n+1)%4);
  const makeRanks=(ids:string[],tokens:number[][],winner:number)=>[ids[winner],...ids.map((id,i)=>({id,score:tokens[i].reduce((a,b)=>a+(b<0?0:b),0)})).filter(x=>x.id!==ids[winner]).sort((a,b)=>b.score-a.score).map(x=>x.id)];
  const persist=async(m:any,players:string[],tokens:number[][],seat:number,phase:string,dice:number|null,deadline:number,status='playing',result:string|null=null,finishOrder:string[]=[] )=>{
   await env.DB.prepare("UPDATE ludo_matches SET tokens_json=?,turn_index=?,phase=?,dice=?,turn_deadline=?,status=?,result=?,finish_order=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(JSON.stringify(tokens),seat,phase,dice,deadline,status,result,JSON.stringify(finishOrder),m.id).run();
   return await env.DB.prepare("SELECT * FROM ludo_matches WHERE id=?").bind(m.id).first<any>();
  };
  const advance=async(m:any)=>{
   if(!m||m.status!=='playing'||Date.now()<Number(m.turn_deadline))return m;
   const ids=JSON.parse(m.players_json) as string[],tokens=JSON.parse(m.tokens_json) as number[][],seat=Number(m.turn_index),phase=m.phase;
   if(phase==='roll'){
    const dice=crypto.getRandomValues(new Uint32Array(1))[0]%6+1,legal=legalMoves(tokens,seat,dice);
    if(!legal.length)return persist(m,ids,tokens,nextSeat(seat),'roll',null,Date.now()+10000);
    const choice=legal[crypto.getRandomValues(new Uint32Array(1))[0]%legal.length];
    const old=choice.pos,newPos=old===-1?0:old+dice;tokens[seat][choice.token]=newPos;
    if(newPos<52){const global=(seat*13+newPos)%52;if(global%13!==0){for(let other=0;other<4;other++)if(other!==seat)for(let t=0;t<4;t++){const op=tokens[other][t];if(op>=0&&op<52&&(other*13+op)%52===global)tokens[other][t]=-1;}}}
    if(tokens[seat].every(x=>x===56))return persist(m,ids,tokens,seat,'finished',dice,Date.now(),'finished',ids[seat],makeRanks(ids,tokens,seat));
    return persist(m,ids,tokens,dice===6?seat:nextSeat(seat),'roll',null,Date.now()+10000);
   }
   if(phase==='move'){
    const dice=Number(m.dice||1),legal=legalMoves(tokens,seat,dice);
    if(legal.length){const choice=legal[crypto.getRandomValues(new Uint32Array(1))[0]%legal.length],newPos=choice.pos===-1?0:choice.pos+dice;tokens[seat][choice.token]=newPos;
     if(newPos<52){const global=(seat*13+newPos)%52;if(global%13!==0)for(let other=0;other<4;other++)if(other!==seat)for(let t=0;t<4;t++){const op=tokens[other][t];if(op>=0&&op<52&&(other*13+op)%52===global)tokens[other][t]=-1;}}
     if(tokens[seat].every(x=>x===56))return persist(m,ids,tokens,seat,'finished',dice,Date.now(),'finished',ids[seat],makeRanks(ids,tokens,seat));
    }
    return persist(m,ids,tokens,dice===6?seat:nextSeat(seat),'roll',null,Date.now()+10000);
   }
   return m;
  };
  const payload=async(m:any)=>{const ids=JSON.parse(m.players_json) as string[];return {ok:true,status:m.status,matchId:m.id,players:await playerDetails(ids),tokens:JSON.parse(m.tokens_json),turnIndex:Number(m.turn_index),phase:m.phase,dice:m.dice,turnRemainingMs:Math.max(0,Number(m.turn_deadline)-Date.now()),result:m.result?`برنده: ${(await env.DB.prepare("SELECT username FROM users WHERE id=?").bind(m.result).first<any>())?.username||'بازیکن'}`:null,rankings:await Promise.all((JSON.parse(m.finish_order||'[]') as string[]).map(async(uid,i)=>({rank:i+1,user:await env.DB.prepare("SELECT id,username,display_name,avatar_url FROM users WHERE id=?").bind(uid).first<any>()}))) };};
  if(method==='GET'&&path==='/api/v1/games/ludo/queue'){
   let m=await active();if(m){m=await advance(m);return json(await payload(m),200,env);}
   const q=await env.DB.prepare("SELECT COUNT(*) n FROM ludo_queue").first<any>();return json({ok:true,status:(await env.DB.prepare("SELECT user_id FROM ludo_queue WHERE user_id=?").bind(ctx.user.id).first())?'searching':'idle',ready:Number(q?.n||0),required:4},200,env);
  }
  if(method==='POST'&&path==='/api/v1/games/ludo/queue'){
   let m=await active();if(m)return json(await payload(await advance(m)),200,env);
   await env.DB.prepare("INSERT OR IGNORE INTO ludo_queue(user_id) VALUES(?)").bind(ctx.user.id).run();
   let lockUntil=Date.now()+5000;
   let lock=await env.DB.prepare("INSERT INTO ludo_matchmaking_lock(lock_id,expires_at) VALUES(1,?) ON CONFLICT(lock_id) DO UPDATE SET expires_at=excluded.expires_at WHERE ludo_matchmaking_lock.expires_at<?").bind(lockUntil,Date.now()).run();
   if(lock.meta.changes===0){await new Promise(resolve=>setTimeout(resolve,40));lockUntil=Date.now()+5000;lock=await env.DB.prepare("INSERT INTO ludo_matchmaking_lock(lock_id,expires_at) VALUES(1,?) ON CONFLICT(lock_id) DO UPDATE SET expires_at=excluded.expires_at WHERE ludo_matchmaking_lock.expires_at<?").bind(lockUntil,Date.now()).run();}
   if(lock.meta.changes===0){const q=await env.DB.prepare("SELECT COUNT(*) n FROM ludo_queue").first<any>();return json({ok:true,status:'searching',ready:Number(q?.n||0),required:4},200,env);}
   try{
    const {results}=await env.DB.prepare("SELECT user_id FROM ludo_queue ORDER BY created_at,user_id LIMIT 4").all<any>();
    if(results.length<4)return json({ok:true,status:'searching',ready:results.length,required:4},200,env);
    const ids=results.map((x:any)=>x.user_id as string);await env.DB.prepare(`DELETE FROM ludo_queue WHERE user_id IN (${ids.map(()=>'?').join(',')})`).bind(...ids).run();
    const mid=id(),tokens=Array.from({length:4},()=>[-1,-1,-1,-1]);
    await env.DB.prepare("INSERT INTO ludo_matches(id,players_json,tokens_json,turn_index,phase,dice,turn_deadline,status) VALUES(?,?,?,?, 'roll',NULL,?,'playing')").bind(mid,JSON.stringify(ids),JSON.stringify(tokens),crypto.getRandomValues(new Uint32Array(1))[0]%4,Date.now()+10000).run();
    m=await env.DB.prepare("SELECT * FROM ludo_matches WHERE id=?").bind(mid).first<any>();return json(await payload(m),200,env);
   }finally{await env.DB.prepare("UPDATE ludo_matchmaking_lock SET expires_at=0 WHERE lock_id=1 AND expires_at=?").bind(lockUntil).run();}
  }
  if(method==='DELETE'&&path==='/api/v1/games/ludo/queue'){await env.DB.prepare("DELETE FROM ludo_queue WHERE user_id=?").bind(ctx.user.id).run();return json({ok:true},200,env)}
  const lm=path.match(/^\/api\/v1\/games\/ludo\/([^/]+)(?:\/(roll|move|leave))?$/);
  if(lm){const mid=decodeURIComponent(lm[1]),action=lm[2]||'';let m=await env.DB.prepare("SELECT * FROM ludo_matches WHERE id=?").bind(mid).first<any>();if(!m)return fail('اتاق منچ پیدا نشد.',404,env);const ids=JSON.parse(m.players_json) as string[],seat=ids.indexOf(ctx.user.id);if(seat<0)return fail('شما عضو این اتاق نیستید.',403,env);
   if(action==='leave'&&method==='POST'){if(m.status==='playing'){const finalTokens=JSON.parse(m.tokens_json) as number[][],winnerSeat=(seat+1)%4;m=await persist(m,ids,finalTokens,seat,'finished',m.dice,Date.now(),'finished',ids[winnerSeat],makeRanks(ids,finalTokens,winnerSeat));}return json(await payload(m),200,env)}
   if(method==='GET'){m=await advance(m);return json(await payload(m),200,env)}
   if(action==='roll'&&method==='POST'){
    m=await advance(m);if(m.status!=='playing')return json(await payload(m),200,env);if(Number(m.turn_index)!==seat||m.phase!=='roll')return fail('الان نوبت تاس شما نیست.',409,env);
    const dice=crypto.getRandomValues(new Uint32Array(1))[0]%6+1,tokens=JSON.parse(m.tokens_json) as number[][],legal=legalMoves(tokens,seat,dice);
    if(!legal.length){m=await persist(m,ids,tokens,nextSeat(seat),'roll',null,Date.now()+10000);return json({...await payload(m),message:'حرکت مجاز نداری؛ نوبت به نفر بعد رسید.'},200,env)}
    m=await persist(m,ids,tokens,seat,'move',dice,Date.now()+19000);return json(await payload(m),200,env);
   }
   if(action==='move'&&method==='POST'){
    m=await advance(m);if(m.status!=='playing')return json(await payload(m),200,env);if(Number(m.turn_index)!==seat||m.phase!=='move')return fail('الان نوبت حرکت مهره شما نیست.',409,env);
    const b=await body(req),token=Number(b.token),dice=Number(m.dice),tokens=JSON.parse(m.tokens_json) as number[][],legal=legalMoves(tokens,seat,dice);if(!Number.isInteger(token)||!legal.some(x=>x.token===token))return fail('این مهره حرکت مجاز ندارد.',400,env);
    const old=tokens[seat][token],pos=old===-1?0:old+dice;tokens[seat][token]=pos;
    if(pos<52){const global=(seat*13+pos)%52;if(global%13!==0)for(let other=0;other<4;other++)if(other!==seat)for(let t=0;t<4;t++){const op=tokens[other][t];if(op>=0&&op<52&&(other*13+op)%52===global)tokens[other][t]=-1;}}
    if(tokens[seat].every(x=>x===56)){m=await persist(m,ids,tokens,seat,'finished',dice,Date.now(),'finished',ctx.user.id,makeRanks(ids,tokens,seat));return json(await payload(m),200,env)}
    m=await persist(m,ids,tokens,dice===6?seat:nextSeat(seat),'roll',null,Date.now()+10000);return json(await payload(m),200,env);
   }
   return fail('درخواست منچ معتبر نیست.',400,env);
  }
  return fail('مسیر منچ پیدا نشد.',404,env);
 }

 // Online tic-tac-toe: matchmaking and authoritative turn/state handling.
 if(path.startsWith("/api/v1/games/tictactoe")){
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS tictactoe_matches(id TEXT PRIMARY KEY,player_x TEXT,player_o TEXT,board TEXT NOT NULL,status TEXT NOT NULL,turn TEXT NOT NULL,result TEXT,created_at TEXT DEFAULT(datetime('now')),updated_at TEXT DEFAULT(datetime('now')),last_seen_x TEXT DEFAULT(datetime('now')),last_seen_o TEXT DEFAULT(datetime('now')),turn_deadline INTEGER,round_no INTEGER NOT NULL DEFAULT 1,starter_mark TEXT NOT NULL DEFAULT 'X')`).run();
  try{await env.DB.prepare("ALTER TABLE tictactoe_matches ADD COLUMN turn_deadline INTEGER").run()}catch(_){}
  try{await env.DB.prepare("ALTER TABLE tictactoe_matches ADD COLUMN round_no INTEGER NOT NULL DEFAULT 1").run()}catch(_){}
  try{await env.DB.prepare("ALTER TABLE tictactoe_matches ADD COLUMN starter_mark TEXT NOT NULL DEFAULT 'X'").run()}catch(_){}
  try{await env.DB.prepare("ALTER TABLE tictactoe_matches ADD COLUMN last_seen_x_ms INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
  try{await env.DB.prepare("ALTER TABLE tictactoe_matches ADD COLUMN last_seen_o_ms INTEGER NOT NULL DEFAULT 0").run()}catch(_){}
  await env.DB.prepare("UPDATE tictactoe_matches SET last_seen_x_ms=?,last_seen_o_ms=? WHERE last_seen_x_ms=0 OR last_seen_o_ms=0").bind(Date.now(),Date.now()).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS tictactoe_queue(user_id TEXT PRIMARY KEY,created_at TEXT DEFAULT(datetime('now')))`).run();
  await env.DB.prepare("UPDATE tictactoe_matches SET turn_deadline=? WHERE turn_deadline IS NULL AND status='playing'").bind(Date.now()+18000).run();
  await env.DB.prepare("DELETE FROM tictactoe_queue WHERE created_at<=datetime('now','-20 hours')").run();
  await env.DB.prepare("DELETE FROM tictactoe_matches WHERE created_at<=datetime('now','-20 hours')").run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS tictactoe_stats(user_id TEXT PRIMARY KEY,wins INTEGER NOT NULL DEFAULT 0,win_streak INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT(datetime('now')))`).run();
  const tttPlayers=async(x:string,o:string)=>{const {results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified FROM users WHERE id IN (?,?)").bind(x,o).all<any>();const byId=new Map(results.map((u:any)=>[u.id,u]));return {X:byId.get(x)||null,O:byId.get(o)||null}};
  const tttPayload=async(m:any,uid:string)=>({ok:true,status:m.status,matchId:m.id,mark:m.player_x===uid?'X':'O',board:JSON.parse(m.board),boardSize:Math.round(Math.sqrt(JSON.parse(m.board).length)),roundNo:Number(m.round_no||1),turn:m.turn,turnDeadline:m.turn_deadline,turnRemainingMs:Math.max(0,Number(m.turn_deadline||Date.now()+18000)-Date.now()),players:await tttPlayers(m.player_x,m.player_o),result:typeof m.result==='string'&&m.result.startsWith('forfeit_')?(m.result.slice(8)===(m.player_x===uid?'X':'O')?'حریف با خروج از بازی بازنده شد.':'شما با خروج از بازی بازنده شدید.'):m.result?('برنده: '+m.result):null});
  if(method==="GET"&&path==="/api/v1/games/tictactoe/stats"){const st=await env.DB.prepare("SELECT wins,win_streak FROM tictactoe_stats WHERE user_id=?").bind(ctx.user.id).first<any>();return json({ok:true,wins:st?.wins||0,winStreak:st?.win_streak||0},200,env)}
  if(method==="POST"&&path==="/api/v1/games/tictactoe/queue"){
   const active=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE status='playing' AND (player_x=? OR player_o=?) ORDER BY created_at DESC LIMIT 1").bind(ctx.user.id,ctx.user.id).first<any>();
   if(active)return json(await tttPayload(active,ctx.user.id),200,env);
   const opponent=await env.DB.prepare("SELECT user_id FROM tictactoe_queue WHERE user_id<>? ORDER BY created_at LIMIT 1").bind(ctx.user.id).first<any>();
   if(!opponent){await env.DB.prepare("INSERT OR IGNORE INTO tictactoe_queue(user_id) VALUES(?)").bind(ctx.user.id).run();return json({ok:true,status:'searching'},200,env)}
   await env.DB.prepare("DELETE FROM tictactoe_queue WHERE user_id IN (?,?)").bind(opponent.user_id,ctx.user.id).run();
   const toss=crypto.getRandomValues(new Uint8Array(1))[0]%2,px=toss?ctx.user.id:opponent.user_id,po=toss?opponent.user_id:ctx.user.id,mid=id();
   await env.DB.prepare("INSERT INTO tictactoe_matches(id,player_x,player_o,board,status,turn,last_seen_x,last_seen_o,turn_deadline,last_seen_x_ms,last_seen_o_ms) VALUES(?,?,?,'[\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"]','playing','X',datetime('now'),datetime('now'),?,?,?)").bind(mid,px,po,Date.now()+18000,Date.now(),Date.now()).run();
   const created=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();return json(await tttPayload(created,ctx.user.id),200,env);
  }
  if(method==="GET"&&path==="/api/v1/games/tictactoe/queue"){
   const m=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE status='playing' AND (player_x=? OR player_o=?) ORDER BY created_at DESC LIMIT 1").bind(ctx.user.id,ctx.user.id).first<any>();
   if(m)return json(await tttPayload(m,ctx.user.id),200,env);
   const q=await env.DB.prepare("SELECT user_id FROM tictactoe_queue WHERE user_id=?").bind(ctx.user.id).first();return json({ok:true,status:q?'searching':'idle'},200,env);
  }
  if(method==="DELETE"&&path==="/api/v1/games/tictactoe/queue"){
   await env.DB.prepare("DELETE FROM tictactoe_queue WHERE user_id=?").bind(ctx.user.id).run();
   const paired=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE status='playing' AND (player_x=? OR player_o=?) ORDER BY created_at DESC LIMIT 1").bind(ctx.user.id,ctx.user.id).first<any>();
   if(paired){const winner=paired.player_x===ctx.user.id?paired.player_o:paired.player_x,winnerMark=paired.player_x===winner?'X':'O';
    const ended=await env.DB.prepare("UPDATE tictactoe_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(`forfeit_${winnerMark}`,paired.id).run();
    if(ended.meta.changes>0){await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winner).run();await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(ctx.user.id).run();}
   }
   return json({ok:true},200,env);
  }
  const gm=path.match(/^\/api\/v1\/games\/tictactoe\/([^/]+)(?:\/(move|leave))?$/);
  if(gm){const mid=decodeURIComponent(gm[1]),action=gm[2]||'';let m=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();if(!m||![m.player_x,m.player_o].includes(ctx.user.id))return fail('بازی پیدا نشد.',404,env);
   if(action==='leave'&&method==='POST'){if(m.status!=='playing')return json({ok:true,status:m.status},200,env);const winner=m.player_x===ctx.user.id?m.player_o:m.player_x,winnerMark=m.player_x===winner?'X':'O';await env.DB.prepare("UPDATE tictactoe_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=?").bind(`forfeit_${winnerMark}`,mid).run();await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winner).run();await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(ctx.user.id).run();return json({ok:true,status:'finished',result:'حریف به دلیل خروج بازنده شد.'},200,env)}
   if(action==='move'&&method==='POST'){
    if(m.status!=='playing')return fail('این بازی تمام شده است.',409,env);
    if(Date.now()>=Number(m.turn_deadline||0)){const next=m.turn==='X'?'O':'X';await env.DB.prepare("UPDATE tictactoe_matches SET turn=?,turn_deadline=?,updated_at=datetime('now') WHERE id=? AND status='playing' AND turn_deadline=?").bind(next,Date.now()+18000,mid,m.turn_deadline).run();m=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();if(m.turn!==(m.player_x===ctx.user.id?'X':'O'))return fail('زمان نوبت تمام شد؛ نوبت به حریف رسید.',409,env);}
    const mark=m.player_x===ctx.user.id?'X':'O';if(m.turn!==mark)return fail('هنوز نوبت شما نیست.',409,env);
    const b=await body(req),cell=Number(b.cell),board=JSON.parse(m.board) as string[],size=Math.round(Math.sqrt(board.length));if(!Number.isInteger(cell)||cell<0||cell>=board.length||board[cell])return fail('خانه انتخاب‌شده معتبر نیست.',400,env);board[cell]=mark;
    const wins:any[]=[];for(let r=0;r<size;r++)for(let c=0;c<size;c++){if(c+2<size)wins.push([r*size+c,r*size+c+1,r*size+c+2]);if(r+2<size)wins.push([r*size+c,(r+1)*size+c,(r+2)*size+c]);if(r+2<size&&c+2<size)wins.push([r*size+c,(r+1)*size+c+1,(r+2)*size+c+2]);if(r+2<size&&c-2>=0)wins.push([r*size+c,(r+1)*size+c-1,(r+2)*size+c-2]);}
    const winner=wins.some((line: number[])=>line.every((i: number)=>board[i]===mark)),draw=!winner&&board.every((x: string)=>!!x);
    if(draw){const nextRound=Math.min(3,Number(m.round_no||1)+1),nextSize=Math.min(5,2+nextRound),nextStarter=m.starter_mark==='X'?'O':'X';await env.DB.prepare("UPDATE tictactoe_matches SET board=?,round_no=?,starter_mark=?,turn=?,turn_deadline=?,result=NULL,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(JSON.stringify(Array(nextSize*nextSize).fill('')),nextRound,nextStarter,nextStarter,Date.now()+18000,mid).run();const updated=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();return json({...await tttPayload(updated,ctx.user.id),result:`مساوی! دور ${nextRound} با صفحه ${nextSize}×${nextSize} آغاز شد.`},200,env);}
    await env.DB.prepare("UPDATE tictactoe_matches SET board=?,status=?,turn=?,turn_deadline=?,result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(JSON.stringify(board),winner?'finished':'playing',mark==='X'?'O':'X',Date.now()+18000,winner?mark:null,mid).run();
    if(winner){const winId=mark==='X'?m.player_x:m.player_o,loseId=mark==='X'?m.player_o:m.player_x;await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winId).run();await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(loseId).run();}
    const updated=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();return json({...await tttPayload(updated,ctx.user.id),result:winner?'برنده: '+mark:'حرکت ثبت شد.'},200,env);
   }
   if(method==='GET'){
    if(m.status==='playing'){
     const nowSeen=Date.now(),mine=m.player_x===ctx.user.id?'last_seen_x_ms':'last_seen_o_ms',opponentSeen=m.player_x===ctx.user.id?Number(m.last_seen_o_ms||0):Number(m.last_seen_x_ms||0);
     await env.DB.prepare(`UPDATE tictactoe_matches SET ${mine}=? WHERE id=? AND status='playing'`).bind(nowSeen,mid).run();
     if(opponentSeen>0&&nowSeen-opponentSeen>20000){const winnerId=m.player_x===ctx.user.id?m.player_x:m.player_o,loserId=m.player_x===ctx.user.id?m.player_o:m.player_x;const winnerMark=m.player_x===ctx.user.id?'X':'O';const ended=await env.DB.prepare("UPDATE tictactoe_matches SET status='finished',result=?,updated_at=datetime('now') WHERE id=? AND status='playing'").bind(`forfeit_${winnerMark}`,mid).run();if(ended.meta.changes>0){await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,1,1) ON CONFLICT(user_id) DO UPDATE SET wins=wins+1,win_streak=win_streak+1,updated_at=datetime('now')").bind(winnerId).run();await env.DB.prepare("INSERT INTO tictactoe_stats(user_id,wins,win_streak) VALUES(?,0,0) ON CONFLICT(user_id) DO UPDATE SET win_streak=0,updated_at=datetime('now')").bind(loserId).run();}}
     m=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();
    }
    if(m.status==='playing'&&Date.now()>=Number(m.turn_deadline||0)){const next=m.turn==='X'?'O':'X';await env.DB.prepare("UPDATE tictactoe_matches SET turn=?,turn_deadline=?,updated_at=datetime('now') WHERE id=? AND status='playing' AND turn_deadline=?").bind(next,Date.now()+18000,mid,m.turn_deadline).run();}
    const refreshed=await env.DB.prepare("SELECT * FROM tictactoe_matches WHERE id=?").bind(mid).first<any>();
    return json(await tttPayload(refreshed,ctx.user.id),200,env);
   }
  }
  return fail('مسیر بازی پیدا نشد.',404,env);
 }
 if(method==="PATCH"&&path==="/api/v1/profile"){const b=await body(req),name=str(b.displayName,40),bio=str(b.bio,1000),avatar=str(b.avatarUrl,1500);if(ctx.user.role==="admin"&&ctx.user.username.toLowerCase()!=="reports"&&(name!==ctx.user.display_name||bio!==ctx.user.bio))return fail("ادمین‌های فرعی اجازه تغییر نام و توضیحات را ندارند.",403,env);const bioLimit=150;if(name.length<2)return fail("نام نمایشی باید حداقل ۲ نویسه باشد.",400,env);if(bio.length>bioLimit)return fail(`توضیحات حساب حداکثر ${bioLimit} نویسه است.`,400,env);await env.DB.prepare("UPDATE users SET display_name=?,bio=?,avatar_url=?,updated_at=datetime('now') WHERE id=?").bind(name,bio,avatar||null,ctx.user.id).run();return json({ok:true},200,env)}
 if(method==="PATCH"&&path==="/api/v1/account/credentials"){if(ctx.user.role==="admin"&&ctx.user.username.toLowerCase()!=="reports")return fail("ادمین‌های فرعی اجازه تغییر آیدی و رمز عبور را ندارند.",403,env);const b=await body(req),username=str(b.username,24),current=str(b.currentPassword,200),next=str(b.newPassword,200);if(!username||!current||(!next&&username.toLowerCase()===ctx.user.username.toLowerCase()))return fail("رمز فعلی و دست‌کم یک تغییر لازم است.",400,env);if(!/^[a-zA-Z0-9_]{3,24}$/.test(username)||["reports","efootball"].includes(username.toLowerCase()))return fail("آیدی کاربری معتبر نیست یا رزرو شده است.",400,env);if(next&&next.length<10)return fail("رمز جدید باید حداقل ۱۰ نویسه باشد.",400,env);const row=await env.DB.prepare("SELECT password_hash FROM users WHERE id=?").bind(ctx.user.id).first<any>();if(!row||!await verifyPassword(current,row.password_hash))return fail("رمز فعلی اشتباه است.",401,env);const exists=await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE AND id<>?").bind(username,ctx.user.id).first();if(exists)return fail("این آیدی قبلاً استفاده شده است.",409,env);if(next)await env.DB.prepare("UPDATE users SET username=?,password_hash=?,updated_at=datetime('now') WHERE id=?").bind(username,await passwordHash(next),ctx.user.id).run();else await env.DB.prepare("UPDATE users SET username=?,updated_at=datetime('now') WHERE id=?").bind(username,ctx.user.id).run();return json({ok:true,username},200,env)}
 if(method==="GET"&&path.match(/^\/api\/v1\/profiles\/[^/]+\/(followers|following)$/)){const parts=path.split("/"),username=decodeURIComponent(parts[4]||""),kind=parts[5];const target=await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE AND status='active'").bind(username).first<any>();if(!target)return fail("کاربر پیدا نشد.",404,env);const sql=kind==="followers"?"SELECT u.id,u.username,u.display_name,u.avatar_url,u.is_verified,EXISTS(SELECT 1 FROM follows mine WHERE mine.follower_id=? AND mine.followed_id=u.id) is_following FROM follows f JOIN users u ON u.id=f.follower_id WHERE f.followed_id=? AND u.status='active' ORDER BY u.username COLLATE NOCASE LIMIT 500":"SELECT u.id,u.username,u.display_name,u.avatar_url,u.is_verified,EXISTS(SELECT 1 FROM follows mine WHERE mine.follower_id=? AND mine.followed_id=u.id) is_following FROM follows f JOIN users u ON u.id=f.followed_id WHERE f.follower_id=? AND u.status='active' ORDER BY u.username COLLATE NOCASE LIMIT 500";const {results}=await env.DB.prepare(sql).bind(ctx.user.id,target.id).all<any>();return json({ok:true,users:results},200,env)}
 if(method==="GET"&&path.startsWith("/api/v1/profiles/")){const username=decodeURIComponent(path.split("/").pop()||"");const p=await env.DB.prepare(`SELECT id,username,display_name,avatar_url,bio,is_verified,role,created_at,(SELECT COUNT(*) FROM follows WHERE followed_id=users.id) followers_count,(SELECT COUNT(*) FROM follows WHERE follower_id=users.id) following_count,EXISTS(SELECT 1 FROM follows WHERE follower_id=? AND followed_id=users.id) is_following FROM users WHERE username=? COLLATE NOCASE AND status='active'`).bind(ctx.user.id,username).first<any>();if(!p)return fail("کاربر پیدا نشد.",404,env);return json({ok:true,profile:{...p,isVerified:!!p.is_verified,isFollowing:!!p.is_following}},200,env)}
 if(method==="POST"&&path.startsWith("/api/v1/follows/")){const target=path.split("/").pop()||"";if(target===ctx.user.id)return fail("نمی‌توانید خودتان را دنبال کنید.",400,env);const found=await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(target).first();if(!found)return fail("کاربر پیدا نشد.",404,env);const r=await env.DB.prepare("INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)").bind(ctx.user.id,target).run();if(r.meta.changes>0)await notify(env,target,ctx.user.id,"follow");return json({ok:true,following:true},200,env)}
 if(method==="DELETE"&&path.startsWith("/api/v1/follows/")){const target=path.split("/").pop()||"";await env.DB.prepare("DELETE FROM follows WHERE follower_id=? AND followed_id=?").bind(ctx.user.id,target).run();return json({ok:true,following:false},200,env)}
 if(method==="GET"&&path==="/api/v1/feed"){const following=url.searchParams.get("following")==="1",limit=Math.min(30,Math.max(1,Number(url.searchParams.get("limit")||20))),before=url.searchParams.get("before")||"9999-12-31 23:59:59";const sql=following?`SELECT v.*,u.username,u.display_name,u.avatar_url,u.is_verified,EXISTS(SELECT 1 FROM video_likes l WHERE l.video_id=v.id AND l.user_id=?) liked_by_me FROM videos v JOIN users u ON u.id=v.user_id JOIN follows f ON f.followed_id=v.user_id AND f.follower_id=? WHERE v.status='published' AND u.status='active' AND v.created_at<? ORDER BY v.created_at DESC LIMIT ?`:`SELECT v.*,u.username,u.display_name,u.avatar_url,u.is_verified,EXISTS(SELECT 1 FROM video_likes l WHERE l.video_id=v.id AND l.user_id=?) liked_by_me FROM videos v JOIN users u ON u.id=v.user_id WHERE v.status='published' AND u.status='active' AND v.created_at<? ORDER BY v.created_at DESC LIMIT ?`;const st=following?env.DB.prepare(sql).bind(ctx.user.id,ctx.user.id,before,limit):env.DB.prepare(sql).bind(ctx.user.id,before,limit);const {results}=await st.all();return json({ok:true,videos:results},200,env)}
 if(method==="GET"&&path==="/api/v1/search"){const q=str(url.searchParams.get("q"),80);if(q.length<2)return json({ok:true,users:[],videos:[]},200,env);const pat=`%${q}%`;const {results:users}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified FROM users WHERE status='active' AND (username LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE OR id LIKE ? COLLATE NOCASE) ORDER BY username LIMIT 20").bind(pat,pat,pat).all();const {results:videos}=await env.DB.prepare("SELECT v.id,v.user_id,v.title,v.description,v.video_url,v.thumbnail_url,v.likes_count,v.views_count,v.created_at,u.username,u.display_name,u.avatar_url,u.is_verified FROM videos v JOIN users u ON u.id=v.user_id WHERE v.status='published' AND u.status='active' AND (v.title LIKE ? COLLATE NOCASE OR v.description LIKE ? COLLATE NOCASE OR u.username LIKE ? COLLATE NOCASE) ORDER BY v.created_at DESC LIMIT 20").bind(pat,pat,pat).all();return json({ok:true,users,videos},200,env)}
 if(method==="GET"&&path==="/api/v1/notifications"){const limit=Math.min(15,Math.max(1,Number(url.searchParams.get("limit")||15)));const {results}=await env.DB.prepare("SELECT n.id,n.type,n.video_id,n.created_at,n.read_at,u.username actor_username,u.display_name actor_display_name,u.avatar_url actor_avatar_url,v.title video_title FROM notifications n JOIN users u ON u.id=n.actor_id LEFT JOIN videos v ON v.id=n.video_id WHERE n.recipient_id=? ORDER BY n.created_at DESC LIMIT ?").bind(ctx.user.id,limit).all<any>();const unread=await env.DB.prepare("SELECT COUNT(*) count FROM notifications WHERE recipient_id=? AND read_at IS NULL").bind(ctx.user.id).first<any>();return json({ok:true,notifications:results.map((n:any)=>({...n,message:n.type==="follow"?`@${n.actor_username} شما را دنبال کرد.`:n.type==="verified"?`حساب @${n.actor_username} تیک رسمی دریافت کرد.`:`@${n.actor_username} ویدیوی شما را پسندید.`})),unread_count:unread?.count||0},200,env)}
 if(method==="POST"&&path==="/api/v1/notifications/read"){await env.DB.prepare("UPDATE notifications SET read_at=datetime('now') WHERE recipient_id=? AND read_at IS NULL").bind(ctx.user.id).run();return json({ok:true},200,env)}
 if(method==="POST"&&path==="/api/v1/videos/upload-auth"){if(!env.IMAGEKIT_PRIVATE_KEY||!env.IMAGEKIT_PUBLIC_KEY)return fail("تنظیمات ImageKit روی سرور کامل نیست.",503,env);if(!await rateLimit(env,`upload:${ctx.user.id}`,5,3600))return fail("سهمیه درخواست آپلود فعلاً تمام شده است.",429,env);const token=id(),expire=Math.floor(Date.now()/1000)+1800,key=await crypto.subtle.importKey("raw",encoder.encode(env.IMAGEKIT_PRIVATE_KEY),{name:"HMAC",hash:"SHA-1"},false,["sign"]),signature=hex(await crypto.subtle.sign("HMAC",key,encoder.encode(token+expire)));return json({ok:true,token,expire,signature,publicKey:env.IMAGEKIT_PUBLIC_KEY,constraints:{maxBytes:MAX_VIDEO_BYTES,maxDurationSeconds:MAX_VIDEO_SECONDS,mimeTypes:["video/mp4","video/webm","video/quicktime"]}},200,env)}
 if(method==="POST"&&path==="/api/v1/videos"){const b=await body(req),fileId=str(b.fileId,200),videoUrl=str(b.videoUrl,1500),mime=str(b.mimeType,100),size=Number(b.sizeBytes),duration=Number(b.durationSeconds),titleRaw=str(b.title,1000),descriptionRaw=str(b.description,2000);if(titleRaw.length>40||descriptionRaw.length>100)return fail("عنوان حداکثر ۴۰ و توضیحات حداکثر ۱۰۰ نویسه است.",400,env);const title=titleRaw,description=descriptionRaw;if(!fileId||!videoUrl||!videoUrl.startsWith(env.IMAGEKIT_URL_ENDPOINT||"https://ik.imagekit.io/"))return fail("اطلاعات فایل معتبر نیست.",400,env);if(!["video/mp4","video/webm","video/quicktime"].includes(mime))return fail("فرمت ویدیو پشتیبانی نمی‌شود.",415,env);if(!Number.isFinite(size)||size<=0||size>=MAX_VIDEO_BYTES)return fail("حجم ویدیو باید کمتر از ۱۵ مگابایت باشد.",413,env);if(!Number.isFinite(duration)||duration<=0||duration>=MAX_VIDEO_SECONDS)return fail("مدت ویدیو باید کمتر از ۸ دقیقه باشد.",400,env);if(!await rateLimit(env,`publish:${ctx.user.id}`,10,86400))return fail("تعداد انتشار روزانه به سقف مجاز رسیده است.",429,env);const vid=id();await env.DB.prepare("INSERT INTO videos(id,user_id,title,description,file_id,video_url,thumbnail_url,mime_type,size_bytes,duration_seconds) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(vid,ctx.user.id,title,description,fileId,videoUrl,str(b.thumbnailUrl,1500)||null,mime,size,duration).run();return json({ok:true,videoId:vid},201,env)}
 if(method==="DELETE"&&path.startsWith("/api/v1/videos/")){const vid=path.split("/").pop()||"",v=await env.DB.prepare("SELECT id,user_id FROM videos WHERE id=?").bind(vid).first<any>();if(!v)return fail("ویدیو پیدا نشد.",404,env);if(v.user_id!==ctx.user.id&&ctx.user.role!=="admin")return fail("اجازه حذف این ویدیو را ندارید.",403,env);await env.DB.prepare("UPDATE videos SET status='removed' WHERE id=?").bind(vid).run();return json({ok:true},200,env)}
 if(method==="POST"&&path.match(/^\/api\/v1\/videos\/[^/]+\/like$/)){const vid=path.split("/")[4],v=await env.DB.prepare("SELECT user_id FROM videos WHERE id=? AND status='published'").bind(vid).first<any>();if(!v)return fail("ویدیو پیدا نشد.",404,env);const liked=await env.DB.prepare("SELECT 1 FROM video_likes WHERE user_id=? AND video_id=?").bind(ctx.user.id,vid).first();if(liked){await env.DB.prepare("DELETE FROM video_likes WHERE user_id=? AND video_id=?").bind(ctx.user.id,vid).run();await env.DB.prepare("UPDATE videos SET likes_count=MAX(0,likes_count-1) WHERE id=?").bind(vid).run();return json({ok:true,liked:false},200,env)}const r=await env.DB.prepare("INSERT OR IGNORE INTO video_likes(user_id,video_id) VALUES(?,?)").bind(ctx.user.id,vid).run();if(r.meta.changes>0){await env.DB.prepare("UPDATE videos SET likes_count=likes_count+1 WHERE id=?").bind(vid).run();await notify(env,v.user_id,ctx.user.id,"like",vid)}return json({ok:true,liked:true},200,env)}
 if(method==="POST"&&path.match(/^\/api\/v1\/videos\/[^/]+\/view$/)){const vid=path.split("/")[4],v=await env.DB.prepare("SELECT id FROM videos WHERE id=? AND status='published'").bind(vid).first();if(!v)return fail("ویدیو پیدا نشد.",404,env);const key=await sha256(`${ctx.user.id}:${vid}`),recent=await env.DB.prepare("SELECT id FROM video_views WHERE video_id=? AND viewer_key_hash=? AND viewed_at>=datetime('now','-1 day')").bind(vid,key).first();if(!recent){await env.DB.prepare("INSERT INTO video_views(id,user_id,video_id,viewer_key_hash) VALUES(?,?,?,?)").bind(id(),ctx.user.id,vid,key).run();await env.DB.prepare("UPDATE videos SET views_count=views_count+1 WHERE id=?").bind(vid).run()}return json({ok:true,counted:!recent},200,env)}
 if(method==="POST"&&path==="/api/v1/reports"){const b=await body(req),type=str(b.targetType,10),target=str(b.targetId,100),reason=str(b.reason,100),details=str(b.details,1000);if(!["user","video"].includes(type)||!target||reason.length<3)return fail("نوع گزارش، شناسه و دلیل معتبر الزامی است.",400,env);const table=type==="user"?"users":"videos",found=await env.DB.prepare(`SELECT id FROM ${table} WHERE id=? AND status=?`).bind(target,type==="user"?"active":"published").first();if(!found)return fail("مورد گزارش‌شده پیدا نشد.",404,env);if(!await rateLimit(env,`report:${ctx.user.id}`,10,86400))return fail("تعداد گزارش‌های امروز زیاد است.",429,env);const rid=id();await env.DB.prepare("INSERT INTO reports(id,reporter_id,target_type,target_id,reason,details) VALUES(?,?,?,?,?,?)").bind(rid,ctx.user.id,type,target,reason,details).run();return json({ok:true,reportId:rid},201,env)}
 if(method==="POST"&&path==="/api/v1/account-reports"){const b=await body(req),targetInput=str(b.username,24),reason=str(b.reason,60);if(!targetInput||!["fake_account","fraud","sexual_content"].includes(reason))return fail("شناسه حساب و نوع گزارش معتبر الزامی است.",400,env);const target=await env.DB.prepare("SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='active'").bind(targetInput).first<any>();if(!target)return fail("حساب موردنظر پیدا نشد.",404,env);if(target.id===ctx.user.id)return fail("نمی‌توانید حساب خودتان را گزارش کنید.",400,env);if(!await rateLimit(env,`account-report:${ctx.user.id}`,10,86400))return fail("تعداد گزارش‌های امروز زیاد است.",429,env);const rid=id();await env.DB.prepare("INSERT INTO account_reports(id,reporter_id,target_id,reason) VALUES(?,?,?,?)").bind(rid,ctx.user.id,target.id,reason).run();return json({ok:true,reportId:rid,targetUsername:target.username},201,env)}
 // Player search and details are read live from eFHUB; D1 remains untouched for legacy data.
 if(method==="GET"&&path==="/api/v1/players"){const q=str(url.searchParams.get("q"),80),limit=Math.min(24,Math.max(1,Number(url.searchParams.get("limit")||24)));if(q.length<2)return json({ok:true,players:[],source:"efhub"},200,env);if(!await rateLimit(env,`efhub-search:${ctx.user.id}`,20,60))return fail("تعداد جست‌وجوها زیاد است؛ کمی بعد دوباره تلاش کنید.",429,env);try{const result=await efhubSearchPlayers(q,limit);return json({ok:true,...result},200,env)}catch(e){return fail("ارتباط با eFHUB برقرار نشد. کمی بعد دوباره تلاش کنید.",502,env)}}
 if(method==="GET"&&path.match(/^\/api\/v1\/players\/[^/]+$/)){const pid=path.split("/").pop()||"";if(/^\d+$/.test(pid)){if(!await rateLimit(env,`efhub-detail:${ctx.user.id}`,30,60))return fail("تعداد درخواست‌ها زیاد است؛ کمی بعد دوباره تلاش کنید.",429,env);try{const result=await efhubPlayerDetails(pid);return json({ok:true,...result},200,env)}catch(e){return fail("اطلاعات این بازیکن از eFHUB دریافت نشد. کمی بعد دوباره تلاش کنید.",502,env)}}const player=await env.DB.prepare("SELECT id,name,position,country,club,created_at,updated_at FROM players WHERE id=?").bind(pid).first<any>();if(!player)return fail("بازیکن پیدا نشد.",404,env);const {results:cards}=await env.DB.prepare("SELECT id,player_id,card_name,overall_rating,card_type,image_url,created_at FROM player_cards WHERE player_id=? ORDER BY overall_rating DESC").bind(pid).all(),{results:stats}=await env.DB.prepare("SELECT stat_key,stat_value FROM player_stats WHERE player_id=? ORDER BY stat_key").bind(pid).all();return json({ok:true,player,cards,stats,source:"database-legacy"},200,env)}
if(method==="GET"&&path==="/api/v1/packs"){const {results}=await env.DB.prepare("SELECT id,name,image_url,created_at FROM packs ORDER BY created_at DESC LIMIT 100").all();return json({ok:true,packs:results},200,env)}
 if(path.startsWith("/api/v1/admin/")){requireAdmin(ctx);
  if(method==="GET"&&path==="/api/v1/admin/admins"){requireRootAdmin(ctx);const q=str(url.searchParams.get("q"),100),pat=`%${q}%`;const {results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,is_verified,status,created_at FROM users WHERE role='admin' AND (username LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE OR id LIKE ? COLLATE NOCASE) ORDER BY username").bind(pat,pat,pat).all();return json({ok:true,admins:results},200,env)}
  if(method==="POST"&&path==="/api/v1/admin/admins"){requireRootAdmin(ctx);const b=await body(req),username=str(b.username,24),name=str(b.displayName,40),password=str(b.password,200);if(!/^[a-zA-Z0-9_]{3,24}$/.test(username)||username.toLowerCase()==="reports")return fail("شناسه مدیر معتبر نیست.",400,env);if(name.length<2||password.length<10)return fail("نام نمایشی یا رمز عبور معتبر نیست.",400,env);if(await env.DB.prepare("SELECT id FROM users WHERE username=? COLLATE NOCASE").bind(username).first())return fail("این شناسه قبلاً ثبت شده است.",409,env);const aid=id();await env.DB.prepare("INSERT INTO users(id,username,display_name,password_hash,role,is_verified) VALUES(?,?,?, ?,'admin',0)").bind(aid,username,name,await passwordHash(password)).run();const root=await env.DB.prepare("SELECT id FROM users WHERE username='Reports' COLLATE NOCASE").first<any>();if(root)await env.DB.prepare("INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)").bind(aid,root.id).run();await audit(env,ctx.user.id,"create_admin","user",aid);return json({ok:true,adminId:aid},201,env)}
  const adminDelete=path.match(/^\/api\/v1\/admin\/admins\/([^/]+)$/);if(method==="DELETE"&&adminDelete){requireRootAdmin(ctx);const aid=decodeURIComponent(adminDelete[1]);if(aid===ctx.user.id)return fail("حساب مدیر اصلی قابل حذف نیست.",400,env);const target=await env.DB.prepare("SELECT id,username FROM users WHERE id=? AND role='admin'").bind(aid).first<any>();if(!target||target.username.toLowerCase()==="reports")return fail("مدیر موردنظر پیدا نشد یا قابل حذف نیست.",404,env);await env.DB.prepare("UPDATE users SET status='deleted',updated_at=datetime('now') WHERE id=?").bind(aid).run();await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(aid).run();await audit(env,ctx.user.id,"delete_admin","user",aid);return json({ok:true},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/banned-users"){const q=str(url.searchParams.get("q"),100),pat=`%${q}%`;const {results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,role,is_verified,updated_at FROM users WHERE status='suspended' AND (username LIKE ? COLLATE NOCASE OR id LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE) ORDER BY updated_at DESC LIMIT 100").bind(pat,pat,pat).all();return json({ok:true,users:results},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/account-reports"){const status=url.searchParams.get("status")||"open",q=str(url.searchParams.get("q"),100);const pat=`%${q}%`;const {results}=await env.DB.prepare("SELECT ar.*,ar.reporter_id reporter_id,ar.target_id reported_id,reporter.username reporter_username,reporter.display_name reporter_display_name,target.username target_username,target.display_name target_display_name,target.status target_status FROM account_reports ar JOIN users reporter ON reporter.id=ar.reporter_id JOIN users target ON target.id=ar.target_id WHERE ar.status=? AND (target.username LIKE ? COLLATE NOCASE OR target.id LIKE ? COLLATE NOCASE OR reporter.username LIKE ? COLLATE NOCASE) ORDER BY ar.created_at DESC LIMIT 100").bind(status,pat,pat,pat).all();return json({ok:true,reports:results},200,env)}
  const accountResolve=path.match(/^\/api\/v1\/admin\/account-reports\/([^/]+)\/resolve$/);if(method==="POST"&&accountResolve){const rid=decodeURIComponent(accountResolve[1]),b=await body(req),status=["reviewed","dismissed","actioned"].includes(str(b.status,20))?str(b.status,20):"reviewed";await env.DB.prepare("UPDATE account_reports SET status=?,reviewed_by=?,reviewed_at=datetime('now') WHERE id=?").bind(status,ctx.user.id,rid).run();await audit(env,ctx.user.id,"resolve_account_report","account_report",rid,status);return json({ok:true},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/announcements"){requireRootAdmin(ctx);const {results}=await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 50").all();return json({ok:true,announcements:results},200,env)}
  if(method==="POST"&&path==="/api/v1/admin/announcements"){requireRootAdmin(ctx);const b=await body(req),title=str(b.title,100),description=str(b.description,2000),kind=str(b.kind,20),minBuild=Math.max(0,Number(b.minBuild||0));if(!title||!description||!["notice","update"].includes(kind))return fail("عنوان، توضیحات و نوع اطلاعیه الزامی است.",400,env);if(kind==="update"&&minBuild<=0)return fail("برای بروزرسانی شماره ساخت نسخه جدید الزامی است.",400,env);const aid=id();await env.DB.prepare("INSERT INTO announcements(id,title,body,kind,min_build,is_active,created_by) VALUES(?,?,?,?,?,1,?)").bind(aid,title,description,kind,minBuild,ctx.user.id).run();await audit(env,ctx.user.id,"publish_announcement","announcement",aid,kind);return json({ok:true,announcementId:aid},201,env)}
  const announcementDelete=path.match(/^\/api\/v1\/admin\/announcements\/([^/]+)$/);if(method==="DELETE"&&announcementDelete){requireRootAdmin(ctx);const aid=decodeURIComponent(announcementDelete[1]);await env.DB.prepare("UPDATE announcements SET is_active=0 WHERE id=?").bind(aid).run();await audit(env,ctx.user.id,"disable_announcement","announcement",aid);return json({ok:true},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/user-stats"){const totals=await env.DB.prepare(`SELECT COUNT(*) total_users,SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) active_users,SUM(CASE WHEN status='suspended' THEN 1 ELSE 0 END) suspended_users,SUM(CASE WHEN status='deleted' THEN 1 ELSE 0 END) deleted_users,SUM(CASE WHEN is_verified=1 AND status='active' THEN 1 ELSE 0 END) verified_users,(SELECT COUNT(*) FROM videos WHERE status='published') published_videos,(SELECT COUNT(*) FROM reports) total_reports,(SELECT COUNT(*) FROM reports WHERE status='open') open_reports FROM users WHERE role='user'`).first<any>();const {results:topPages}=await env.DB.prepare("SELECT u.id,u.username,u.display_name,u.avatar_url,u.is_verified,COUNT(f.follower_id) followers_count,(SELECT COUNT(*) FROM videos v WHERE v.user_id=u.id AND v.status='published') videos_count FROM users u LEFT JOIN follows f ON f.followed_id=u.id WHERE u.status='active' AND u.role='user' GROUP BY u.id ORDER BY followers_count DESC LIMIT 10").all();return json({ok:true,totals:totals||{},topPages},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/users"){const q=str(url.searchParams.get("q"),100);if(q.length<2)return json({ok:true,users:[]},200,env);const pat=`%${q}%`,{results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,role,status,is_verified,created_at,(SELECT COUNT(*) FROM videos v WHERE v.user_id=users.id AND v.status='published') videos_count,(SELECT COUNT(*) FROM follows f WHERE f.followed_id=users.id) followers_count FROM users WHERE (username LIKE ? COLLATE NOCASE OR id LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE) ORDER BY created_at DESC LIMIT 50").bind(pat,pat,pat).all();return json({ok:true,users:results},200,env)}
  const ban=path.match(/^\/api\/v1\/admin\/users\/([^/]+)\/(ban|unban)$/);if(method==="POST"&&ban){const uid=decodeURIComponent(ban[1]),action=ban[2];if(uid===ctx.user.id)return fail("نمی‌توانید حساب خودتان را مسدود کنید.",400,env);const target=await env.DB.prepare("SELECT id,role,username FROM users WHERE id=?").bind(uid).first<any>();if(!target||target.role==="admin"&&(ctx.user.username.toLowerCase()!=="reports"||target.username?.toLowerCase()==="reports"))return fail("حساب کاربر پیدا نشد یا قابل تغییر نیست.",404,env);const status=action==="ban"?"suspended":"active";await env.DB.prepare("UPDATE users SET status=?,updated_at=datetime('now') WHERE id=?").bind(status,uid).run();if(action==="ban")await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(uid).run();await audit(env,ctx.user.id,action+"_user","user",uid);return json({ok:true,status},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/reports"){const status=url.searchParams.get("status")||"open",{results}=await env.DB.prepare(`SELECT r.*,r.reporter_id reporter_id,r.target_id reported_id,reporter.username reporter_username,reporter.display_name reporter_display_name,target_user.username target_username,target_user.display_name target_display_name,v.title video_title,v.video_url,v.thumbnail_url,v.user_id video_owner_id,owner.username video_owner_username FROM reports r JOIN users reporter ON reporter.id=r.reporter_id LEFT JOIN users target_user ON r.target_type='user' AND target_user.id=r.target_id LEFT JOIN videos v ON r.target_type='video' AND v.id=r.target_id LEFT JOIN users owner ON owner.id=v.user_id WHERE r.status=? AND r.target_type='video' ORDER BY r.created_at DESC LIMIT 100`).bind(status).all();return json({ok:true,reports:results},200,env)}
  const resolve=path.match(/^\/api\/v1\/admin\/reports\/([^/]+)\/resolve$/);if(method==="POST"&&resolve){const rid=resolve[1],b=await body(req),status=["reviewed","dismissed","actioned"].includes(str(b.status,20))?str(b.status,20):"reviewed";await env.DB.prepare("UPDATE reports SET status=?,reviewed_by=?,reviewed_at=datetime('now') WHERE id=?").bind(status,ctx.user.id,rid).run();await audit(env,ctx.user.id,"resolve_report","report",rid,status);return json({ok:true},200,env)}
  if(method==="DELETE"&&path.match(/^\/api\/v1\/admin\/videos\/[^/]+$/)){const vid=path.split("/").pop()||"";await env.DB.prepare("UPDATE videos SET status='removed' WHERE id=?").bind(vid).run();await env.DB.prepare("UPDATE reports SET status='actioned',reviewed_by=?,reviewed_at=datetime('now') WHERE target_type='video' AND target_id=? AND status='open'").bind(ctx.user.id,vid).run();await audit(env,ctx.user.id,"remove_video","video",vid);return json({ok:true},200,env)}
  if(method==="DELETE"&&path.match(/^\/api\/v1\/admin\/users\/[^/]+$/)){const uid=path.split("/").pop()||"";if(uid===ctx.user.id)return fail("مدیر نمی‌تواند حساب خودش را حذف کند.",400,env);await env.DB.prepare("UPDATE users SET status='deleted',updated_at=datetime('now') WHERE id=? AND role<>'admin'").bind(uid).run();await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(uid).run();await audit(env,ctx.user.id,"delete_user","user",uid);return json({ok:true},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/verified"){requireRootAdmin(ctx);const {results}=await env.DB.prepare("SELECT id,username,display_name,avatar_url,created_at FROM users WHERE is_verified=1 AND status='active' ORDER BY username").all();return json({ok:true,users:results},200,env)}
  if(method==="POST"&&path==="/api/v1/admin/verified"){requireRootAdmin(ctx);const b=await body(req),uid=str(b.userId,100),username=str(b.username,24),target=uid?await env.DB.prepare("SELECT id,role FROM users WHERE id=? AND status='active'").bind(uid).first<any>():await env.DB.prepare("SELECT id,role FROM users WHERE username=? COLLATE NOCASE AND status='active'").bind(username).first<any>();if(!target)return fail("کاربر پیدا نشد.",404,env);await env.DB.prepare("UPDATE users SET is_verified=1 WHERE id=?").bind(target.id).run();await env.DB.prepare("INSERT INTO notifications(id,recipient_id,actor_id,type) VALUES(?,?,?,?)").bind(id(),target.id,target.id,"verified").run();await env.DB.prepare("DELETE FROM notifications WHERE recipient_id=? AND id NOT IN (SELECT id FROM notifications WHERE recipient_id=? ORDER BY created_at DESC,id DESC LIMIT 15)").bind(target.id,target.id).run();await audit(env,ctx.user.id,"grant_verified","user",target.id);return json({ok:true},200,env)}
  if(method==="DELETE"&&path.startsWith("/api/v1/admin/verified/")){requireRootAdmin(ctx);const uid=path.split("/").pop()||"";await env.DB.prepare("UPDATE users SET is_verified=0 WHERE id=?").bind(uid).run();await audit(env,ctx.user.id,"revoke_verified","user",uid);return json({ok:true},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/audit"){const {results}=await env.DB.prepare("SELECT * FROM admin_audit_log ORDER BY created_at DESC LIMIT 100").all();return json({ok:true,logs:results},200,env)}
  if(method==="GET"&&path==="/api/v1/admin/player-stats"){const totals=await env.DB.prepare("SELECT (SELECT COUNT(*) FROM players) players_count,(SELECT COUNT(*) FROM player_cards) cards_count,(SELECT COUNT(*) FROM player_stats) stat_records_count").first<any>(),{results:players}=await env.DB.prepare("SELECT id,name,position,club,(SELECT COUNT(*) FROM player_cards c WHERE c.player_id=players.id) cards_count FROM players ORDER BY updated_at DESC LIMIT 20").all();return json({ok:true,totals:totals||{},players},200,env)}
  return fail("مسیر مدیریتی پیدا نشد.",404,env)}
 return fail("مسیر پیدا نشد.",404,env)}
export default {async fetch(req:Request,env:Env):Promise<Response>{try{return await handle(req,env)}catch(e){const status=Number((e as any)?.status||500),message=status<500?(e as Error).message:"خطای داخلی سرور.";return json({ok:false,error:message},status,env)}}};
