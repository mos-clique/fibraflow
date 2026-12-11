"use strict";
// FibraFlow server - data is stored in PostgreSQL (browse it in pgAdmin). Start with:  node server.js
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");

// tiny .env loader (no extra package): KEY=VALUE lines, real environment variables win
try {
  for (const l of fs.readFileSync(path.join(__dirname, ".env"), "utf8").split(/\r?\n/)) {
    const m = /^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$/i.exec(l);
    if (m && !l.trim().startsWith("#") && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
} catch (e) {}

const { Pool } = require("pg");
const PORT = +process.env.PORT || 3000, HOST = process.env.HOST || "0.0.0.0", SECURE = process.env.HTTPS === "1";
const DBURL = process.env.DATABASE_URL || "postgres://postgres:postgres@localhost:5432/fibraflow";
const mk = url => new Pool({ connectionString: url, ssl: process.env.PGSSL === "1" ? { rejectUnauthorized: false } : undefined });
const pool = mk(DBURL);
pool.on("error", e => console.error("Database error:", e.message));
const q = (sql, p) => pool.query(sql, p);
const PUB = path.join(__dirname, "public");
const OWNER_KEY = process.env.OWNER_KEY || "";
const clientIp = req => (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress;
let svcCache = null, svcAt = 0;
const getSvc = async () => {
  if (svcCache && Date.now() - svcAt < 5000) return svcCache;
  const r = await q("SELECT value FROM settings WHERE key = 'service'");
  svcCache = r.rows[0] ? r.rows[0].value : {}; svcAt = Date.now(); return svcCache;
};
const keyOk = k => OWNER_KEY.length >= 12 && typeof k === "string" && crypto.timingSafeEqual(Buffer.from(sha(k), "hex"), Buffer.from(sha(OWNER_KEY), "hex"));

const rnd = n => crypto.randomBytes(n).toString("hex"), sha = s => crypto.createHash("sha256").update(s).digest("hex");
const hash = (pw, salt = rnd(16)) => salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
const verify = (pw, h) => { const [s, x] = h.split(":"); return crypto.timingSafeEqual(Buffer.from(x, "hex"), crypto.scryptSync(pw, s, 64)); };
const DUMMY = hash("dummy");

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY, username text UNIQUE NOT NULL, name text NOT NULL,
  role text NOT NULL CHECK (role IN ('admin','production','packaging')),
  pass_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS production_entries (
  id text PRIMARY KEY, entry_date date NOT NULL,
  type text NOT NULL CHECK (type IN ('harvest','decort','drying','brush','grade')),
  qty numeric(14,3) NOT NULL CHECK (qty > 0), grade text, ref text, note text,
  created_by text, created_at bigint NOT NULL);
CREATE TABLE IF NOT EXISTS delivery_notes (
  id text PRIMARY KEY, note_no text NOT NULL, note_date date NOT NULL, lorry text NOT NULL, driver text,
  items jsonb NOT NULL, total numeric(14,3) NOT NULL,
  status text NOT NULL DEFAULT 'sent' CHECK (status IN ('sent','verified','discrepancy')),
  receipt jsonb, discrepancy jsonb, created_by text, created_at bigint NOT NULL);
CREATE TABLE IF NOT EXISTS packaging_entries (
  id text PRIMARY KEY, entry_date date NOT NULL, grade text NOT NULL, kg numeric(14,3) NOT NULL CHECK (kg > 0),
  created_by text, created_at bigint NOT NULL);
CREATE TABLE IF NOT EXISTS sales (
  id text PRIMARY KEY, sale_date date NOT NULL, grade text NOT NULL,
  kg numeric(14,3) NOT NULL CHECK (kg > 0), price numeric(14,2) NOT NULL CHECK (price > 0),
  total numeric(18,2) NOT NULL, buyer text, created_by text, created_at bigint NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value jsonb NOT NULL);`;

// these give the browser the same field names the workspace already uses
const SEL = {
  prod: "SELECT id, to_char(entry_date,'YYYY-MM-DD') AS date, type, qty::float8 AS qty, grade, ref, note, created_by AS by, created_at::float8 AS at FROM production_entries ORDER BY created_at",
  notes: "SELECT id, note_no AS no, to_char(note_date,'YYYY-MM-DD') AS date, lorry, driver, items, total::float8 AS total, status, receipt, discrepancy AS disc, created_by AS by, created_at::float8 AS at FROM delivery_notes ORDER BY created_at",
  pack: "SELECT id, to_char(entry_date,'YYYY-MM-DD') AS date, grade, kg::float8 AS qty, created_by AS by, created_at::float8 AS at FROM packaging_entries ORDER BY created_at"
};
const TABLE = { prod: "production_entries", notes: "delivery_notes", pack: "packaging_entries", sales: "sales" };
SEL.sales = "SELECT id, to_char(sale_date,'YYYY-MM-DD') AS date, grade, kg::float8 AS qty, price::float8 AS price, total::float8 AS total, buyer, created_by AS by, created_at::float8 AS at FROM sales ORDER BY created_at";

const ROLES = ["admin", "production", "packaging"], TYPES = ["harvest", "decort", "drying", "brush", "grade"], GR = ["UG", "SSUG", "UF", "TOW"];
const W = { prod: ["production", "admin"], pack: ["packaging", "admin"], notes: ["production", "admin"], settings: ["production", "admin"], sales: ["packaging", "admin"] };
const fails = {}, isObj = o => o && typeof o === "object" && !Array.isArray(o), isDate = s => /^\d{4}-\d{2}-\d{2}$/.test(String(s));
const cookie = req => { const m = /(?:^|; )ff=([a-f0-9]+)/.exec(req.headers.cookie || ""); return m && m[1]; };
const who = async req => {
  const t = cookie(req); if (!t) return null;
  const r = await q("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > now()", [sha(t)]);
  return r.rows[0] || null;
};
const body = req => new Promise((ok, no) => {
  let b = ""; req.on("data", c => { b += c; if (b.length > 1e6) { no(new Error("Too large")); req.destroy(); } });
  req.on("end", () => { try { ok(b ? JSON.parse(b) : {}); } catch (e) { no(new Error("Bad JSON")); } });
});
const pub = u => ({ id: u.id, username: u.username, name: u.name, role: u.role });

async function init() {
  try { await q("SELECT 1"); } catch (e) {
    if (e.code !== "3D000") throw e; // database does not exist yet: create it
    const u = new URL(DBURL), name = decodeURIComponent(u.pathname.slice(1)); u.pathname = "/postgres";
    const a = mk(u.toString()); await a.query(`CREATE DATABASE "${name.replace(/"/g, '""')}"`); await a.end();
    console.log(`Created database "${name}".`);
  }
  await q(SCHEMA);
  await q("DELETE FROM sessions WHERE expires_at < now()");
  if (!(await q("SELECT 1 FROM users LIMIT 1")).rowCount) {
    await q("INSERT INTO users (id, username, name, role, pass_hash) VALUES ($1,'admin','Super Admin','admin',$2)", [rnd(8), hash("ChangeMe123")]);
    console.log("\nFirst run: super admin created.\n  username: admin\n  password: ChangeMe123\nSign in and change this password straight away.\n");
  }
}

async function handle(req, res) {
  const send = (c, o, h = {}) => { res.writeHead(c, { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", ...h }); res.end(JSON.stringify(o)); };
  const err = (c, m) => send(c, { error: m });
  const p = new URL(req.url, "http://x").pathname, m = req.method;
  const page = f => { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY" }); return res.end(fs.readFileSync(path.join(PUB, f))); };

  // ---- owner control: only the holder of OWNER_KEY can suspend or reactivate service. No data is ever deleted. ----
  if (m === "GET" && p === "/owner") return page("owner.html");
  if (p === "/api/owner/public" && m === "GET") { const v = await getSvc(); return send(200, { suspended: !!v.suspended, message: v.suspended ? v.message || "" : "" }); }
  if ((p === "/api/owner/state" || p === "/api/owner/set") && m === "POST") {
    if (!OWNER_KEY) return err(404, "Owner control is not enabled. Set OWNER_KEY on the server.");
    const ip = "owner:" + clientIp(req), f = fails[ip] || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 6e5) { f.n = 0; f.t = Date.now(); }
    if (f.n >= 8) return err(429, "Too many attempts. Please try again later.");
    const b = await body(req);
    if (!keyOk(b.key)) { f.n++; fails[ip] = f; return err(401, "Incorrect owner key"); }
    delete fails[ip];
    if (p === "/api/owner/set") {
      const v = { suspended: !!b.suspended, message: String(b.message || "").slice(0, 300), at: Date.now() };
      await q("INSERT INTO settings (key, value) VALUES ('service', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify(v)]);
      svcCache = v; svcAt = Date.now();
    }
    const v = await getSvc(); return send(200, { suspended: !!v.suspended, message: v.message || "" });
  }
  const svc = await getSvc();
  if (svc.suspended) {
    if (m === "GET" && (p === "/" || p === "/login.html")) return page("suspended.html");
    return send(402, { error: "suspended", message: svc.message || "" });
  }
  const me = await who(req);
  if (m === "GET" && (p === "/" || p === "/login.html")) {
    if (p === "/" && !me) { res.writeHead(302, { Location: "/login.html" }); return res.end(); }
    if (p === "/login.html" && me) { res.writeHead(302, { Location: "/" }); return res.end(); }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY" });
    return res.end(fs.readFileSync(path.join(PUB, p === "/" ? "index.html" : "login.html")));
  }
  if (!p.startsWith("/api/")) return err(404, "Not found");
  if (m !== "GET" && !(req.headers["content-type"] || "").includes("application/json")) return err(415, "JSON required");

  if (p === "/api/login" && m === "POST") {
    const ip = clientIp(req), f = fails[ip] || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 6e5) { f.n = 0; f.t = Date.now(); }
    if (f.n >= 8) return err(429, "Too many attempts. Please try again in a few minutes.");
    const b = await body(req), u = (await q("SELECT * FROM users WHERE username = $1", [String(b.username || "").trim().toLowerCase()])).rows[0];
    let ok = false; try { ok = verify(String(b.password || ""), u ? u.pass_hash : DUMMY) && !!u; } catch (e) {}
    if (!ok) { f.n++; fails[ip] = f; return err(401, "Incorrect username or password"); }
    delete fails[ip];
    const t = rnd(32);
    await q("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2, now() + interval '7 days')", [sha(t), u.id]);
    return send(200, pub(u), { "Set-Cookie": `ff=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${SECURE ? "; Secure" : ""}` });
  }
  if (!me) return err(401, "Sign in required");

  if (p === "/api/logout" && m === "POST") { await q("DELETE FROM sessions WHERE token_hash = $1", [sha(cookie(req))]); return send(200, { ok: 1 }, { "Set-Cookie": "ff=; Max-Age=0; Path=/" }); }
  if (p === "/api/me") return send(200, pub(me));
  if (p === "/api/password" && m === "POST") {
    const b = await body(req);
    if (!verify(String(b.old || ""), me.pass_hash)) return err(400, "Current password is incorrect");
    if (String(b.new || "").length < 8) return err(400, "New password must be at least 8 characters");
    await q("UPDATE users SET pass_hash = $1 WHERE id = $2", [hash(String(b.new)), me.id]); return send(200, { ok: 1 });
  }
  if (p === "/api/sync") {
    const [a, b, c, s, u, sl] = await Promise.all([q(SEL.prod), q(SEL.notes), q(SEL.pack), q("SELECT key, value FROM settings WHERE key IN ('opening', 'pack_opening')"),
      me.role === "admin" ? q("SELECT id, username, name, role FROM users ORDER BY created_at") : { rows: [] },
      me.role === "production" ? { rows: [] } : q(SEL.sales)]);
    return send(200, { prod: a.rows, notes: b.rows, pack: c.rows, open: (s.rows.find(r => r.key === "opening") || {}).value || {}, packOpen: (s.rows.find(r => r.key === "pack_opening") || {}).value || {}, users: u.rows, sales: sl.rows });
  }

  const parts = p.split("/").slice(2);
  if (parts[0] === "users") {
    if (me.role !== "admin") return err(403, "Super admin only");
    if (m === "POST" && !parts[1]) {
      const b = await body(req), un = String(b.username || "").trim().toLowerCase();
      if (!/^[a-z0-9._-]{3,30}$/.test(un)) return err(400, "Username: 3-30 letters, numbers, dot, dash or underscore");
      if (String(b.password || "").length < 8) return err(400, "Password must be at least 8 characters");
      if (!ROLES.includes(b.role)) return err(400, "Choose a team");
      try { await q("INSERT INTO users (id, username, name, role, pass_hash) VALUES ($1,$2,$3,$4,$5)", [rnd(8), un, String(b.name || un).trim().slice(0, 60), b.role, hash(String(b.password))]); }
      catch (e) { if (e.code === "23505") return err(400, "That username is already taken"); throw e; }
      return send(200, { ok: 1 });
    }
    const t = (await q("SELECT * FROM users WHERE id = $1", [parts[1] || ""])).rows[0]; if (!t) return err(404, "User not found");
    if (m === "PUT") {
      const b = await body(req);
      if (b.role) {
        if (!ROLES.includes(b.role)) return err(400, "Invalid team");
        if (t.role === "admin" && b.role !== "admin" && +(await q("SELECT count(*) FROM users WHERE role = 'admin'")).rows[0].count < 2) return err(400, "There must be at least one super admin");
        await q("UPDATE users SET role = $1 WHERE id = $2", [b.role, t.id]);
      }
      if (b.password) {
        if (String(b.password).length < 8) return err(400, "Password must be at least 8 characters");
        await q("UPDATE users SET pass_hash = $1 WHERE id = $2", [hash(String(b.password)), t.id]); await q("DELETE FROM sessions WHERE user_id = $1", [t.id]);
      }
      return send(200, { ok: 1 });
    }
    if (m === "DELETE") {
      if (t.id === me.id) return err(400, "You cannot delete your own account");
      await q("DELETE FROM users WHERE id = $1", [t.id]); return send(200, { ok: 1 });
    }
  }

  const c = parts[1], id = parts[2], at = Date.now(), nid = rnd(6);
  if (parts[0] === "col" && m === "POST" && TABLE[c]) {
    if (!W[c].includes(me.role)) return err(403, "Not allowed for your team");
    const b = await body(req); if (!isObj(b)) return err(400, "Bad data");
    if (c === "prod") {
      if (!TYPES.includes(b.type) || !isDate(b.date) || !(Number.isFinite(b.qty) && b.qty > 0)) return err(400, "Invalid entry");
      if (b.type === "grade" && !GR.includes(b.grade)) return err(400, "Invalid grade");
      await q("INSERT INTO production_entries (id, entry_date, type, qty, grade, ref, note, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        [nid, b.date, b.type, b.qty, b.type === "grade" ? b.grade : null, b.type === "decort" ? String(b.ref || "").slice(0, 40) : null, b.note ? String(b.note).slice(0, 60) : null, me.id, at]);
    } else if (c === "sales") {
      const qty = +b.qty, price = +b.price;
      if (!isDate(b.date) || !GR.includes(b.grade) || !(Number.isFinite(qty) && qty > 0) || !(Number.isFinite(price) && price > 0)) return err(400, "Enter a date, grade, quantity and price above zero");
      const po = await q("SELECT value FROM settings WHERE key = 'pack_opening'"), op = po.rows[0] ? +po.rows[0].value[b.grade] || 0 : 0;
      const pk = +(await q("SELECT COALESCE(SUM(kg),0) AS s FROM packaging_entries WHERE grade = $1", [b.grade])).rows[0].s;
      const sd = +(await q("SELECT COALESCE(SUM(kg),0) AS s FROM sales WHERE grade = $1", [b.grade])).rows[0].s;
      const avail = Math.round((op + pk - sd) * 1000) / 1000;
      if (qty > avail + 1e-9) return err(400, `Only ${avail} kg of ${b.grade} is available for sale`);
      await q("INSERT INTO sales (id, sale_date, grade, kg, price, total, buyer, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        [nid, b.date, b.grade, qty, price, Math.round(qty * price * 100) / 100, b.buyer ? String(b.buyer).slice(0, 60) : null, me.id, at]);
    } else if (c === "pack") {
      if (!isDate(b.date) || !GR.includes(b.grade) || !(Number.isFinite(b.qty) && b.qty > 0)) return err(400, "Invalid entry");
      await q("INSERT INTO packaging_entries (id, entry_date, grade, kg, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6)", [nid, b.date, b.grade, b.qty, me.id, at]);
    } else {
      if (!isDate(b.date) || !isObj(b.items) || !String(b.lorry || "").trim() || !String(b.no || "").trim()) return err(400, "Invalid delivery note");
      const items = {}; let total = 0;
      for (const g of GR) { const v = +b.items[g] || 0; if (v < 0 || !Number.isFinite(v)) return err(400, "Invalid quantity"); items[g] = v; total += v; }
      if (!total) return err(400, "Add at least one grade quantity");
      await q("INSERT INTO delivery_notes (id, note_no, note_date, lorry, driver, items, total, status, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'sent',$8,$9)",
        [nid, String(b.no).slice(0, 20), b.date, String(b.lorry).slice(0, 20), String(b.driver || "").slice(0, 40), JSON.stringify(items), total, me.id, at]);
    }
    return send(200, { id: nid });
  }
  if (parts[0] === "doc" && c === "settings" && (id === "opening" || id === "pack_opening") && m === "PUT") {
    if (!(id === "opening" ? W.settings : W.pack).includes(me.role)) return err(403, "Not allowed for your team");
    const b = await body(req), o = {};
    for (const g of GR) { const v = +b[g]; if (!(v >= 0) || !Number.isFinite(v)) return err(400, "Invalid quantity"); o[g] = v; }
    await q("INSERT INTO settings (key, value) VALUES ($2, $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify(o), id]);
    return send(200, { ok: 1 });
  }
  if (parts[0] === "doc" && TABLE[c] && id) {
    if (m === "DELETE") {
      if (c === "notes" || !W[c].includes(me.role)) return err(403, "Not allowed for your team");
      await q(`DELETE FROM ${TABLE[c]} WHERE id = $1`, [id]); return send(200, { ok: 1 });
    }
    if (m === "PATCH" && c === "notes") {
      const b = await body(req), allow = me.role === "production" ? ["disc"] : ["status", "receipt", "disc"], keys = isObj(b) ? Object.keys(b) : [];
      if (!keys.length || !keys.every(k => allow.includes(k))) return err(403, "Not allowed for your team");
      const n = (await q("SELECT status FROM delivery_notes WHERE id = $1", [id])).rows[0]; if (!n) return err(404, "Not found");
      if (("status" in b || "receipt" in b) && n.status !== "sent") return err(409, "This delivery note has already been checked");
      if ("status" in b && !["verified", "discrepancy"].includes(b.status)) return err(400, "Invalid status");
      if (("receipt" in b && !isObj(b.receipt)) || ("disc" in b && !isObj(b.disc))) return err(400, "Bad data");
      const col = { status: "status", receipt: "receipt", disc: "discrepancy" }, sets = [], vals = [id];
      for (const k of keys) { vals.push(k === "status" ? b[k] : JSON.stringify(b[k])); sets.push(`${col[k]} = $${vals.length}${k === "status" ? "" : "::jsonb"}`); }
      await q(`UPDATE delivery_notes SET ${sets.join(", ")} WHERE id = $1`, vals); return send(200, { ok: 1 });
    }
  }
  return err(404, "Not found");
}

const onRequest = (req, res) => handle(req, res).catch(e => {
  console.error(e);
  if (!res.headersSent) { res.writeHead(500, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "Server error. Check the database connection." })); }
});
init().then(() => http.createServer(onRequest).listen(PORT, HOST, () => console.log(`FibraFlow running at http://localhost:${PORT}`)))
  .catch(e => { console.error("\nCould not start FibraFlow: " + e.message + "\nCheck DATABASE_URL in the .env file (user, password, host) and that PostgreSQL is running.\n"); process.exit(1); });
