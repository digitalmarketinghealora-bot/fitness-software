import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api/*" };

const SECRET = () => process.env.JWT_SECRET || "";
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });

const b64 = (s) => Buffer.from(s).toString("base64url");
function sign(payload) {
  const body = b64(JSON.stringify(payload));
  const sig = crypto.createHmac("sha256", SECRET()).update(body).digest("base64url");
  return body + "." + sig;
}
function verify(token) {
  if (!token || !SECRET()) return null;
  const [body, sig] = token.split(".");
  const good = crypto.createHmac("sha256", SECRET()).update(body || "").digest("base64url");
  if (!sig || sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  const p = JSON.parse(Buffer.from(body, "base64url").toString());
  return p.exp > Date.now() ? p : null;
}
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

const PROMPT = `You read UAE identity documents (Emirates ID front/back, or a passport data page).
Return ONLY a JSON object with these keys (empty string if not clearly readable, never guess):
name: full name in English exactly as printed
idNumber: Emirates ID number (784-XXXX-XXXXXXX-X) or the passport number
dob: date of birth as DD-MM-YYYY
sex: "male" or "female"
nationality: country name in English (e.g. India)
company: the Employer / company name (usually printed on the BACK of the Emirates ID)
occupation: occupation if printed`;

async function extract(images) {
  const content = images.slice(0, 3).map((d) => {
    const m = /^data:(image\/[a-z+]+);base64,(.+)$/.exec(d);
    return { type: "image", source: { type: "base64", media_type: m[1], data: m[2] } };
  });
  content.push({ type: "text", text: PROMPT });
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": process.env.ANTHROPIC_API_KEY,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({ model: process.env.ANTHROPIC_MODEL || "claude-sonnet-4-6", max_tokens: 600, messages: [{ role: "user", content }] }),
  });
  if (!r.ok) throw new Error("Reader service error " + r.status);
  const data = await r.json();
  const text = (data.content || []).map((c) => c.text || "").join("");
  const m = /\{[\s\S]*\}/.exec(text);
  return m ? JSON.parse(m[0]) : {};
}

export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/?/, "");
  const method = req.method;
  const store = getStore("certificates");

  if (path === "login" && method === "POST") {
    const { role, password } = await req.json();
    const expected = role === "manager" ? process.env.MANAGER_PASSWORD : role === "staff" ? process.env.STAFF_PASSWORD : null;
    if (!expected || !SECRET() || !same(password || "", expected)) return json({ error: "Wrong password" }, 401);
    return json({ token: sign({ role, exp: Date.now() + 12 * 3600e3 }), role });
  }

  const auth = verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""));
  if (!auth) return json({ error: "Not signed in" }, 401);

  if (path === "extract" && method === "POST") {
    try {
      const { images } = await req.json();
      if (!Array.isArray(images) || !images.length) return json({ error: "No images" }, 400);
      return json(await extract(images));
    } catch (e) {
      return json({ error: e.message }, 500);
    }
  }

  if (path === "certs" && method === "GET") {
    const { blobs } = await store.list();
    const all = (await Promise.all(blobs.map((b) => store.get(b.key, { type: "json" })))).filter(Boolean);
    all.sort((a, b) => (b.updatedAt || "").localeCompare(a.updatedAt || ""));
    return json(all);
  }

  if (path === "certs" && method === "POST") {
    const body = await req.json();
    const now = new Date().toISOString();
    const id = body.id || crypto.randomUUID();
    const old = body.id ? await store.get(id, { type: "json" }) : null;
    const rec = {
      id,
      data: body.data,
      createdAt: old?.createdAt || now,
      createdBy: old?.createdBy || auth.role,
      updatedAt: now,
      updatedBy: auth.role,
      approved: false, // any edit needs the doctor's approval again
      approvedAt: null,
    };
    await store.setJSON(id, rec);
    return json(rec);
  }

  const m = /^certs\/([\w-]+)(\/approve)?$/.exec(path);
  if (m) {
    const id = m[1];
    const rec = await store.get(id, { type: "json" });
    if (!rec) return json({ error: "Not found" }, 404);
    if (m[2] && method === "POST") {
      if (auth.role !== "manager") return json({ error: "Manager only" }, 403);
      rec.approved = true;
      rec.approvedAt = new Date().toISOString();
      await store.setJSON(id, rec);
      return json(rec);
    }
    if (!m[2] && method === "DELETE") {
      if (auth.role !== "manager") return json({ error: "Manager only" }, 403);
      await store.delete(id);
      return json({ ok: true });
    }
    if (!m[2] && method === "GET") return json(rec);
  }
  return json({ error: "Not found" }, 404);
};
