// POST /api/id-ar-upload — Indonesia Accounts Receivable rows from the Google Sheet
// "Accounts Receivable_Indonesia_Destination sheet" (13h5hdA4R-UAQGOVhNMHnlulnWDUukcgfFrFDTZp-TLI, tab
// "Transactions by Receivable Acco": a CargoWise Transactions by Receivable Account export, Jakarta). Sent by the
// sheet's Apps Script (apps-script/indonesia-ar-push.gs) in parts; not SARFD (user, 10 Dec 2026).
//
// No Google sign-in here: the script sends the header "x-upload-key", which must equal the Vercel environment variable
// ID_AR_UPLOAD_KEY. Body: { uploadId, part, parts, startRow, header, rows }  (rows = the sheet's display values, row arrays;
// startRow = the sheet row number of rows[0]; part 1..parts).
// Rows go to idArRows tagged with uploadId; when the last part arrives, idArMeta.current points at the new upload and
// older uploads are deleted, so the dashboard never reads half an upload.

import { MongoClient } from "mongodb";
import { createHash, timingSafeEqual } from "node:crypto";

const DB_NAME = process.env.MONGODB_DB || "sar_iso_dashboard";
const ROWS = "idArRows", META = "idArMeta";
const MAX_ROWS = 5000;
const NEEDED = ["Customer", "Posted", "Type", "Transaction #", "Invoiced", "Cur", "Exchange", "Local Total", "Due Date", "Paid Date"];

const g = globalThis;
async function getDb() {
  if (!process.env.MONGODB_URI) throw new Error("MONGODB_URI is not set");
  if (!g._sarMongo) {
    g._sarMongo = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 8000, maxPoolSize: 2 }).connect();
    g._sarMongo.catch(() => { g._sarMongo = undefined; });
  }
  return (await g._sarMongo).db(DB_NAME);
}

const digest = (v) => createHash("sha256").update(String(v || "")).digest();
function keyOk(sent) {
  const want = process.env.ID_AR_UPLOAD_KEY;
  return !!want && !!sent && timingSafeEqual(digest(sent), digest(want));
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });
  if (!process.env.ID_AR_UPLOAD_KEY) return res.status(503).json({ error: "ID_AR_UPLOAD_KEY is not set on this deployment" });
  if (!keyOk(req.headers["x-upload-key"])) return res.status(401).json({ error: "Wrong or missing upload key" });
  try {
    const b = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const uploadId = String(b.uploadId || "");
    const part = Number(b.part), parts = Number(b.parts), startRow = Number(b.startRow);
    const rows = Array.isArray(b.rows) ? b.rows : null;
    if (!/^[A-Za-z0-9_-]{6,64}$/.test(uploadId)) return res.status(400).json({ error: "Bad uploadId" });
    if (!(part >= 1 && parts >= part && parts <= 200 && startRow >= 2)) return res.status(400).json({ error: "Bad part / parts / startRow" });
    if (!rows || rows.length > MAX_ROWS || !rows.every((r) => Array.isArray(r))) return res.status(400).json({ error: `rows must be up to ${MAX_ROWS} row arrays` });
    const header = Array.isArray(b.header) ? b.header.map((h) => String(h).trim()) : [];
    const missing = NEEDED.filter((h) => !header.includes(h));
    if (missing.length) return res.status(400).json({ error: "Sheet header is missing: " + missing.join(", ") });

    const db = await getDb();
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
      { _id: "current", uploadId, rows: total, header, loadedAt: new Date(), source: "13h5hdA4R-UAQGOVhNMHnlulnWDUukcgfFrFDTZp-TLI" }, { upsert: true });
    const old = await coll.deleteMany({ u: { $ne: uploadId } });
    return res.status(200).json({ ok: true, part, parts, saved: docs.length, total, removedOld: old.deletedCount });
  } catch (e) {
    console.error("id-ar-upload:", e.message);
    return res.status(500).json({ error: e.message });
  }
}
