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

const PROMPT = `You are reading UAE identity documents: Emirates ID (front and/or back) or a passport data page. The images may be rotated, blurred or at an angle. Read carefully.
Return ONLY one JSON object, no other text, with exactly these keys. Use "" if not clearly readable. Never guess or invent.
name: full name in English exactly as printed (front of Emirates ID: line after "Name"). Do not include Arabic.
idNumber: Emirates ID number as 784-YYYY-NNNNNNN-C (15 digits), or the passport number.
dob: date of birth as DD-MM-YYYY
sex: "male" or "female"
nationality: country name in English (e.g. Pakistan)
company: the EMPLOYER name. On the BACK of an Emirates ID it is printed next to the label "Employer" (sometimes "Employer:" then the company name, possibly on 2 lines; join them). Copy it exactly as printed. It is NOT the "Issuing Place" and NOT the "Occupation".
occupation: the text next to "Occupation" if printed
notes: one short sentence saying what you could not read, or ""`;

async function extract(images) {
  if (!process.env.ANTHROPIC_API_KEY) throw new Error("AI reader not configured (ANTHROPIC_API_KEY missing in Netlify)");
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
    body: JSON.stringify({ model: process.env.ANTHROPIC_MODEL || "claude-sonnet-4-6", max_tokens: 800, temperature: 0, messages: [{ role: "user", content }] }),
  });
  if (!r.ok) throw new Error("Reader service error " + r.status);
  const data = await r.json();
  const text = (data.content || []).map((c) => c.text || "").join("");
  const m = /\{[\s\S]*\}/.exec(text);
  let o = {};
  try { o = m ? JSON.parse(m[0]) : {}; } catch { o = {}; }
  return normalise(o);
}

const luhn = (digits) => {
  const d = digits.split("").reverse().map(Number);
  return d.reduce((t, x, i) => t + (i % 2 ? (x * 2 > 9 ? x * 2 - 9 : x * 2) : x), 0) % 10 === 0;
};
const title = (s) => String(s || "").replace(/[^A-Za-z .'\-]/g, " ").replace(/\s+/g, " ").trim()
  .replace(/\w\S*/g, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase());
function normalise(o) {
  const out = {};
  for (const k of ["name", "idNumber", "dob", "sex", "nationality", "company", "occupation", "notes"]) out[k] = String(o[k] ?? "").trim();
  out.name = title(out.name);
  out.nationality = title(out.nationality);
  out.company = out.company.replace(/\s+/g, " ").replace(/^[:\-\s]+/, "").trim();
  const digits = out.idNumber.replace(/\D/g, "");
  if (/^784\d{12}$/.test(digits)) {
    out.idNumber = `${digits.slice(0, 3)}-${digits.slice(3, 7)}-${digits.slice(7, 14)}-${digits.slice(14)}`;
    out.idValid = luhn(digits);
  } else out.idValid = false;
  const d = /(\d{1,2})[\/\-. ](\d{1,2})[\/\-. ](\d{4})/.exec(out.dob);
  out.dob = d ? `${d[1].padStart(2, "0")}-${d[2].padStart(2, "0")}-${d[3]}` : "";
  out.sex = /^f/i.test(out.sex) ? "female" : /^m/i.test(out.sex) ? "male" : "";
  return out;
}

// Sequential certificate numbers: HEA001, HEA002, ...
async function assignNumber(id) {
  // strong consistency: reads see the latest write immediately (default is eventual)
  const seq = getStore({ name: "cert-sequence", consistency: "strong" });
  let n = parseInt(await seq.get("counter")) || 0;
  for (let tries = 0; tries < 300; tries++) {
    n++;
    const key = "n" + n;
    const taken = await seq.get(key);
    if (taken && taken !== id) continue; // used by another certificate
    if (!taken) {
      const r = await seq.set(key, id, { onlyIfNew: true });
      if (r && r.modified === false) continue; // someone else claimed it first
    }
    if ((await seq.get(key)) === id) {
      await seq.set("counter", String(n));
      return "HEA" + String(n).padStart(3, "0");
    }
  }
  throw new Error("Could not allocate a certificate number, please try again");
}

async function handle(req) {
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
    const ids = getStore("idscans");
    for (const side of ["front", "back"]) {
      const v = body.scans && body.scans[side];
      if (typeof v === "string" && /^data:image\/(jpeg|png|webp);base64,/.test(v) && v.length < 3_000_000) await ids.set(`${id}-${side}`, v);
    }
    const rec = {
      id,
      data: body.data,
      createdAt: old?.createdAt || now,
      createdBy: old?.createdBy || auth.role,
      updatedAt: now,
      updatedBy: auth.role,
      number: old?.number || (await assignNumber(id)),
      approved: false, // any edit needs the doctor's approval again
      approvedAt: null,
      hasScans: !!(body.scans && (body.scans.front || body.scans.back)) || !!old?.hasScans,
    };
    await store.setJSON(id, rec);
    return json(rec);
  }

  const sc = /^certs\/([\w-]+)\/scans$/.exec(path);
  if (sc && method === "GET") {
    if (auth.role !== "manager") return json({ error: "Manager only" }, 403);
    const ids = getStore("idscans");
    return json({ front: (await ids.get(`${sc[1]}-front`)) || null, back: (await ids.get(`${sc[1]}-back`)) || null });
  }

  const nmm = /^certs\/([\w-]+)\/number$/.exec(path);
  if (nmm && method === "POST") {
    const r0 = await store.get(nmm[1], { type: "json" });
    if (!r0) return json({ error: "Not found" }, 404);
    if (!r0.number) { r0.number = await assignNumber(r0.id); await store.setJSON(r0.id, r0); }
    return json({ number: r0.number });
  }

  const m = /^certs\/([\w-]+)(\/approve)?$/.exec(path);
  if (m) {
    const id = m[1];
    const rec = await store.get(id, { type: "json" });
    if (!rec) return json({ error: "Not found" }, 404);
    if (m[2] && method === "POST") {
      if (auth.role !== "manager") return json({ error: "Manager only" }, 403);
      rec.number = rec.number || (await assignNumber(id));
      rec.approved = true;
      rec.approvedAt = new Date().toISOString();
      await store.setJSON(id, rec);
      return json(rec);
    }
    if (!m[2] && method === "DELETE") {
      if (auth.role !== "manager") return json({ error: "Manager only" }, 403);
      await store.delete(id);
      const ids = getStore("idscans");
      await ids.delete(`${id}-front`); await ids.delete(`${id}-back`);
      return json({ ok: true });
    }
    if (!m[2] && method === "GET") return json(rec);
  }
  return json({ error: "Not found" }, 404);
}

export default async (req) => {
  try {
    return await handle(req);
  } catch (e) {
    return json({ error: "Server error: " + (e && e.message ? e.message : e) }, 500);
  }
};
