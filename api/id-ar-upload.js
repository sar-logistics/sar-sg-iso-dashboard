// POST /api/id-ar-upload — Indonesia Accounts Receivable rows from the Google Sheet
// "Accounts Receivable_Indonesia_Destination sheet" (13h5hdA4R-UAQGOVhNMHnlulnWDUukcgfFrFDTZp-TLI, tab
// "Transactions by Receivable Acco": a CargoWise Transactions by Receivable Account export, Jakarta). Sent by the
// sheet's Apps Script (apps-script/indonesia-ar-push.gs) in parts; not SARFD (user, 10 Dec 2026).
//
// Sign-in: the script sends "Authorization: Bearer <Google ID token>" of the person running it
// (ScriptApp.getIdentityToken()); no shared key and no Vercel variable (user, 10 Dec 2026). The token must be
// Google-issued, unexpired, for a verified email whose dashboard role is "admin", and issued to an approved Google
// client: the dashboard's own, or one listed in MongoDB idArMeta {_id: "uploadClients", clients: [...]}. A token from
// an unknown client is refused and noted in idArMeta {_id: "pendingClient"} so it can be checked and approved.
//
// Body: { uploadId, part, parts, startRow, header, rows }  (rows = the sheet's display values, row arrays;
// startRow = the sheet row number of rows[0]; part 1..parts).
// Rows go to idArRows tagged with uploadId; when the last part arrives, idArMeta.current points at the new upload and
// older uploads are deleted, so the dashboard never reads half an upload.

import { getDb, roleFor, HttpError, sendError } from "./mongo.js";

const ROWS = "idArRows", META = "idArMeta";
const MAX_ROWS = 5000;
const NEEDED = ["Customer", "Posted", "Type", "Transaction #", "Invoiced", "Cur", "Exchange", "Local Total", "Due Date", "Paid Date"];
const DASHBOARD_CLIENT = process.env.GOOGLE_CLIENT_ID || "416635306158-uekjjb4k7barhpr7k8s774r9hskmt9an.apps.googleusercontent.com";

const g = globalThis;
g._idArTokens = g._idArTokens || new Map();   // token -> { user, exp }

async function signedInAdmin(req, db) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) throw new HttpError(401, "Not signed in: the script must send its Google sign-in");
  const token = h.slice(7);
  const hit = g._idArTokens.get(token);
  if (hit && hit.exp > Date.now()) return hit.user;

  const r = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(token)}`);
  if (!r.ok) throw new HttpError(401, "Google sign-in not accepted (expired or invalid)");
  const t = await r.json();
  const expMs = Number(t.exp) * 1000;
  if (!["accounts.google.com", "https://accounts.google.com"].includes(t.iss) || String(t.email_verified) !== "true"
      || !t.email || !(expMs > Date.now())) {
    throw new HttpError(401, "Google sign-in not accepted (expired, unverified email, or not from Google)");
  }
  const email = String(t.email).toLowerCase();
  const approved = await db.collection(META).findOne({ _id: "uploadClients" });
  const clients = new Set([DASHBOARD_CLIENT, ...((approved && approved.clients) || [])]);
  if (!clients.has(t.aud)) {
    await db.collection(META).replaceOne({ _id: "pendingClient" }, { _id: "pendingClient", client: t.aud, email, at: new Date() }, { upsert: true });
    throw new HttpError(403, `This script's Google client (${t.aud}) is not approved for uploads yet. Ask the dashboard team to approve it, then run again.`);
  }
  const role = await roleFor(email);
  if (role !== "admin") throw new HttpError(403, `${email} is not a dashboard admin, so it can't upload`);
  const user = { email };
  if (g._idArTokens.size > 50) g._idArTokens.clear();
  g._idArTokens.set(token, { user, exp: expMs });
  return user;
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method !== "POST") throw new HttpError(405, "Use POST");
    const db = await getDb();
    const user = await signedInAdmin(req, db);

    const b = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const uploadId = String(b.uploadId || "");
    const part = Number(b.part), parts = Number(b.parts), startRow = Number(b.startRow);
    const rows = Array.isArray(b.rows) ? b.rows : null;
    if (!/^[A-Za-z0-9_-]{6,64}$/.test(uploadId)) throw new HttpError(400, "Bad uploadId");
    if (!(part >= 1 && parts >= part && parts <= 200 && startRow >= 2)) throw new HttpError(400, "Bad part / parts / startRow");
    if (!rows || rows.length > MAX_ROWS || !rows.every((r) => Array.isArray(r))) throw new HttpError(400, `rows must be up to ${MAX_ROWS} row arrays`);
    const header = Array.isArray(b.header) ? b.header.map((h) => String(h).trim()) : [];
    const missing = NEEDED.filter((h) => !header.includes(h));
    if (missing.length) throw new HttpError(400, "Sheet header is missing: " + missing.join(", "));

    const coll = db.collection(ROWS);
    if (part === 1) {
      await coll.createIndex({ u: 1, i: 1 });
      await coll.deleteMany({ u: uploadId });   // a re-run of the same upload starts clean
    }
    const docs = [];
    rows.forEach((r, k) => {
      const cells = r.map((v) => (v == null ? "" : String(v)));
      if (cells.some((v) => v.trim())) docs.push({ u: uploadId, i: startRow + k, r: cells });
    });
    await coll.deleteMany({ u: uploadId, i: { $gte: startRow, $lt: startRow + rows.length } });   // a resent part replaces itself
    if (docs.length) await coll.insertMany(docs, { ordered: false });

    if (part < parts) return res.status(200).json({ ok: true, part, parts, saved: docs.length });

    // last part: switch the dashboard to this upload, then drop older ones
    const total = await coll.countDocuments({ u: uploadId });
    await db.collection(META).replaceOne({ _id: "current" },
      { _id: "current", uploadId, rows: total, header, loadedAt: new Date(), loadedBy: user.email,
        source: "13h5hdA4R-UAQGOVhNMHnlulnWDUukcgfFrFDTZp-TLI" }, { upsert: true });
    const old = await coll.deleteMany({ u: { $ne: uploadId } });
    return res.status(200).json({ ok: true, part, parts, saved: docs.length, total, removedOld: old.deletedCount });
  } catch (e) {
    sendError(res, e);
  }
}
