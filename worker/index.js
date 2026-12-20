const MAX_FILE = 8 * 1024 * 1024;
const ALLOWED = new Set(["application/pdf", "image/jpeg", "image/png"]);
const REQUIRED = ["birth_certificate", "residence_certificate", "social_security", "salary_slip", "bank_statement"];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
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
async function verifyAccess(request, env) {
  const domain = String(env.ACCESS_TEAM_DOMAIN || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
  const aud = String(env.ACCESS_AUD || "");
  if (!domain || !aud) throw new Error("Access is not configured");
  const cookie = request.headers.get("Cookie") || "";
  const token = (cookie.match(/(?:^|; )CF_Authorization=([^;]+)/) || [])[1] || (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) throw new Error("Authentication required");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid access token");
  const decode = s => JSON.parse(atob(s.replace(/-/g, "+").replace(/_/g, "/")));
  const header = decode(parts[0]), payload = decode(parts[1]);
  if (header.alg !== "RS256" || payload.iss !== `https://${domain}` || !Array.isArray(payload.aud) || !payload.aud.includes(aud) || payload.exp * 1000 < Date.now()) throw new Error("Access token rejected");
  const certs = await fetch(`https://${domain}/cdn-cgi/access/certs`, { cf: { cacheTtl: 300 } }).then(r => r.json());
  const jwk = certs.keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error("Signing key not found");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const input = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const signature = Uint8Array.from(atob(parts[2].replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, input)) throw new Error("Invalid access signature");
  return payload;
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
        const keys = {};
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
      try { await verifyAccess(request, env); } catch (e) { return json({ error: "يجب تسجيل الدخول عبر بوابة الإدارة." }, 401); }
      if (url.pathname === "/api/admin/leads" && request.method === "GET") {
        const rows = await env.DB.prepare("SELECT id,name,phone,city,model,months,status,created_at FROM applications ORDER BY created_at DESC LIMIT 300").all();
        return json({ applications: rows.results || [] });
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
