const MAX_FILE = 8 * 1024 * 1024;
const ALLOWED = new Set(["application/pdf", "image/jpeg", "image/png"]);
const REQUIRED = ["birth_certificate", "residence_certificate", "social_security", "salary_slip", "bank_statement"];

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extraHeaders } });
}
function clean(v, max = 160) { return String(v || "").trim().slice(0, max); }
function safeFileName(v) { return String(v || "document").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 80); }
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  return origin === new URL(request.url).origin;
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64url(value) {
  const base = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base + "=".repeat((4 - base.length % 4) % 4)), c => c.charCodeAt(0));
}
async function sessionKey(env) {
  if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) throw new Error("Session secret is not configured");
  return crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function makeSession(env) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 28800 })));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await sessionKey(env), new TextEncoder().encode(payload)));
  return payload + "." + b64url(sig);
}
async function verifySession(request, env) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const token = (cookie.match(/(?:^|; )FA_ADMIN_SESSION=([^;]+)/) || [])[1];
    if (!token) return false;
    const [payload, signature] = token.split(".");
    if (!payload || !signature) return false;
    const key = await sessionKey(env);
    if (!await crypto.subtle.verify("HMAC", key, fromB64url(signature), new TextEncoder().encode(payload))) return false;
    const data = JSON.parse(new TextDecoder().decode(fromB64url(payload)));
    return Number(data.exp) > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
async function passwordMatches(input, expected, salt) {
  const left = await sha256(input + salt);
  const right = await sha256(expected + salt);
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return diff === 0;
}
function magicOk(type, bytes) {
  if (type === "application/pdf") return bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46;
  if (type === "image/jpeg") return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  if (type === "image/png") return bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
  return false;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return new Response("Not found", { status: 404 });
    if (!sameOrigin(request)) return json({ error: "Origin not allowed" }, 403);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "allow": "GET,POST,PATCH,OPTIONS" } });

    if (url.pathname === "/api/register" && request.method === "POST") {
      try {
        const form = await request.formData();
        const name = clean(form.get("name"), 120);
        const phone = clean(form.get("phone"), 30);
        const city = clean(form.get("city"), 120);
        const model = clean(form.get("model"), 80);
        const months = Number(form.get("months"));
        const consent = form.get("consent") === "yes";
        const agent = clean(form.get("agent"), 100);
        const tradeName = clean(form.get("trade-name"), 100);
        const commercialRegister = clean(form.get("commercial-register"), 100);
        if (!name || !/^\+?[0-9\s-]{8,20}$/.test(phone) || !city || !model || ![24,36,48,60,72,84,96,108,120].includes(months) || !consent) return json({ error: "يرجى التأكد من المعلومات والموافقة على معالجة الملف." }, 400);

        const ip = request.headers.get("CF-Connecting-IP") || "unknown";
        if (!env.RATE_SALT) return json({ error: "الخدمة غير مهيأة بعد." }, 503);
        const ipHash = await sha256(ip + env.RATE_SALT);
        const today = new Date().toISOString().slice(0, 10);
        const count = await env.DB.prepare("SELECT count FROM rate_limits WHERE ip_hash=? AND day=?").bind(ipHash, today).first();
        if (count && count.count >= 5) return json({ error: "تم بلوغ عدد الطلبات المسموح به اليوم. حاول غدًا." }, 429);

        const files = {};
        for (const field of REQUIRED) {
          const file = form.get(field);
          if (!(file instanceof File) || !file.size || file.size > MAX_FILE || !ALLOWED.has(file.type)) return json({ error: "كل الوثائق الخمسة مطلوبة بصيغة PDF أو JPG أو PNG وبحجم لا يتجاوز 8MB للوثيقة." }, 400);
          const bytes = new Uint8Array(await file.arrayBuffer());
          if (!magicOk(file.type, bytes)) return json({ error: "أحد الملفات لا يطابق نوعه المعلن." }, 400);
          files[field] = { file, bytes };
        }

        const id = crypto.randomUUID();
        const created = new Date().toISOString();
        const keys = { _meta: { agent, tradeName, commercialRegister } };
        for (const field of REQUIRED) {
          const item = files[field];
          const key = `applications/${id}/${field}-${safeFileName(item.file.name)}`;
          await env.DOCS.put(key, item.bytes, { httpMetadata: { contentType: item.file.type, cacheControl: "private, no-store" }, customMetadata: { applicationId: id, documentType: field } });
          keys[field] = key;
        }
        await env.DB.prepare("INSERT INTO applications (id,name,phone,city,model,months,status,created_at,documents_json) VALUES (?,?,?,?,?,?,'جديد',?,?)")
          .bind(id, name, phone, city, model, months, created, JSON.stringify(keys)).run();
        await env.DB.prepare("INSERT INTO rate_limits (ip_hash,day,count) VALUES (?,?,1) ON CONFLICT(ip_hash,day) DO UPDATE SET count=count+1")
          .bind(ipHash, today).run();
        return json({ ok: true, reference: id, message: "تم استلام طلبك وملفاتك بنجاح." }, 201);
      } catch (e) {
        return json({ error: "تعذر استلام الطلب حاليًا. حاول لاحقًا." }, 500);
      }
    }

    if (url.pathname.startsWith("/api/admin/")) {
      if (url.pathname === "/api/admin/login" && request.method === "POST") {
        try {
          if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 20 || !env.SESSION_SECRET || !env.RATE_SALT) return json({ error: "إعدادات لوحة الإدارة غير مكتملة." }, 503);
          const body = await request.json();
          const password = String(body.password || "");
          const ip = request.headers.get("CF-Connecting-IP") || "unknown";
          const ipHash = await sha256(ip + env.RATE_SALT);
          const today = new Date().toISOString().slice(0, 10);
          const attempts = await env.DB.prepare("SELECT attempts FROM admin_login_limits WHERE ip_hash=? AND day=?").bind(ipHash, today).first();
          if (attempts && attempts.attempts >= 5) return json({ error: "تم إيقاف محاولات الدخول لهذا اليوم. حاول غدًا." }, 429);
          const ok = await passwordMatches(password, env.ADMIN_PASSWORD, env.SESSION_SECRET);
          if (!ok) {
            await env.DB.prepare("INSERT INTO admin_login_limits (ip_hash,day,attempts) VALUES (?,?,1) ON CONFLICT(ip_hash,day) DO UPDATE SET attempts=attempts+1").bind(ipHash, today).run();
            return json({ error: "كلمة المرور غير صحيحة." }, 401);
          }
          await env.DB.prepare("DELETE FROM admin_login_limits WHERE ip_hash=? AND day=?").bind(ipHash, today).run();
          const token = await makeSession(env);
          return json({ ok: true }, 200, { "Set-Cookie": "FA_ADMIN_SESSION=" + token + "; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=28800" });
        } catch { return json({ error: "تعذر تسجيل الدخول حاليًا." }, 500); }
      }
      if (!await verifySession(request, env)) return json({ error: "يرجى تسجيل الدخول إلى لوحة الإدارة." }, 401);
      if (url.pathname === "/api/admin/leads" && request.method === "GET") {
        const rows = await env.DB.prepare("SELECT id,name,phone,city,model,months,status,created_at,documents_json FROM applications ORDER BY created_at DESC LIMIT 300").all();
        const applications = (rows.results || []).map(row => { let extras = {}; try { extras = JSON.parse(row.documents_json || "{}")._meta || {}; } catch {} const { documents_json, ...safe } = row; return { ...safe, extras }; });
        return json({ applications });
      }
      if (url.pathname === "/api/admin/status" && request.method === "PATCH") {
        const body = await request.json();
        const allowed = ["جديد", "قيد المراجعة", "ناقص", "مكتمل", "مرفوض"];
        if (!body.id || !allowed.includes(body.status)) return json({ error: "بيانات غير صالحة" }, 400);
        await env.DB.prepare("UPDATE applications SET status=? WHERE id=?").bind(body.status, body.id).run();
        return json({ ok: true });
      }
      if (url.pathname === "/api/admin/file" && request.method === "GET") {
        const id = clean(url.searchParams.get("id"), 50);
        const doc = clean(url.searchParams.get("doc"), 40);
        if (!REQUIRED.includes(doc)) return json({ error: "وثيقة غير صالحة" }, 400);
        const row = await env.DB.prepare("SELECT documents_json FROM applications WHERE id=?").bind(id).first();
        if (!row) return json({ error: "الطلب غير موجود" }, 404);
        const key = JSON.parse(row.documents_json)[doc];
        const object = await env.DOCS.get(key);
        if (!object) return json({ error: "الوثيقة غير موجودة" }, 404);
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set("Content-Disposition", "attachment; filename=\"" + doc + "\"");
        headers.set("Cache-Control", "private, no-store");
        headers.set("X-Content-Type-Options", "nosniff");
        return new Response(object.body, { headers });
      }
      return json({ error: "Not found" }, 404);
    }
    return json({ error: "Not found" }, 404);
  }
};
