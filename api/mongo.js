// SAR ISO Tank SG dashboard — MongoDB API (Vercel serverless function).
//
//   GET  /api/mongo?config=1              -> { googleClientId }            (public)
//   POST /api/mongo  { dataset: "sales" } -> sales lines for the dashboard (signed in)
//   POST /api/mongo  { dataset: "mr" }    -> current tank inventory for M&R Operations (signed in)
//   POST /api/mongo  { dataset: "deploy" } -> export BLs with their tanks for Tank Deployment (signed in)
//   POST /api/mongo  { dataset: "invTrend" } -> Current Tank Inventory per day (counts by country and column)  (signed in)
//   POST /api/mongo  { dataset: "invTrendDay", date: "YYYY-MM-DD" } -> that day's tanks per depot and column  (signed in)
//   POST /api/mongo  { dataset: "finance" } -> open receivable / payable invoices with due dates (signed in)
//   Role "finance" may only ask for me, finance and financeRemarks; role "mr" only me and mr; role "ops" only me, sales (Detention &
//   Demurrage lines only), deploy, tanks, mr, invTrend and invTrendDay; everything else is refused (403 report_only).
//   POST /api/mongo  { dataset: "financeRemarks" } -> remarks per party (signed in)
//   POST /api/mongo  { dataset: "depotTariff" } -> the depot tariff in USD, or null (signed in; M&R users too)
//   POST /api/mongo  { action: "saveDepotTariff", depots, source, rateNote } -> replaces the depot tariff  (admins)
//   POST /api/mongo  { action: "saveFinanceRemark", side: "ar"|"ap", party, remark?, onAccount? } -> remarks  (admins;
//                    onAccount: number = amount received / paid on account, null = clear and use SARFD's figure)
//   POST /api/mongo  { dataset: "me" }    -> { email, name, role }        (signed in; login: true also records a sign-in)
//   POST /api/mongo  { dataset: "usage" } -> sign-in stats per user + logins per day  (admins)
//   POST /api/mongo  { dataset: "syncLog" } -> recent SARFD sync runs with their per-table results  (admins)
//   POST /api/mongo  { collection, pipeline } -> read-only aggregate      (signed in)
//   POST /api/mongo  { dataset: "users" }                 -> users with access     (admins)
//   POST /api/mongo  { action: "saveUser", email, name, role, disabled, create } -> users  (admins)
//   POST /api/mongo  { action: "bulkSaveUsers", users: [{ email, name, role }] } -> { users, added, updated, unchanged, skipped }  (admins)
//   POST /api/mongo  { action: "deleteUser", email }       -> users                 (admins)
//
// Every POST needs "Authorization: Bearer <Google ID token>" from Google sign-in.
// Environment: MONGODB_URI, MONGODB_DB, ADMIN_EMAILS, ALLOWED_DOMAINS (GOOGLE_CLIENT_ID optional).

import { MongoClient, Binary } from "mongodb";
import { createHash } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { looksLikeSsoSession, verifySsoSession } from "./_sso.js";

const DB_NAME = process.env.MONGODB_DB || "sar_iso_dashboard";
// Google OAuth Web client (project "sar-iso-dashboard"). Not a secret; GOOGLE_CLIENT_ID overrides it.
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "416635306158-uekjjb4k7barhpr7k8s774r9hskmt9an.apps.googleusercontent.com";

// ---------------------------------------------------------------- database

const g = globalThis;
export async function getDb() {
  if (!process.env.MONGODB_URI) throw new HttpError(500, "MONGODB_URI is not set");
  if (!g._sarMongo) {
    g._sarMongo = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 8000, maxPoolSize: 5 }).connect();
    g._sarMongo.catch(() => { g._sarMongo = undefined; });
  }
  return (await g._sarMongo).db(DB_NAME);
}

export class HttpError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

// ---------------------------------------------------------------- sign-in

// Roles limited to one report: they may only ask for these data sets (plus "me").
// Current Tank Inventory Status is open to every role (user, 16 Dec 2026): it needs mr + invTrend + invTrendDay.
const INV_SETS = ["mr", "invTrend", "invTrendDay"];
const SINGLE_REPORT = { finance: ["finance", "financeRemarks", ...INV_SETS], mr: ["cleaning", "depotTariff", ...INV_SETS], ops: ["sales", "deploy", "tanks", "mr", "invTrend", "invTrendDay"] };
// Role "ops" (Admin Panel → Operations, user 15 Dec 2026): Current Tank Inventory Status, Tank Insights (Tank Deployment, Tank
// Utilisation), M&R Operations → Inventory Details, and Performance → Billing Details with only the Detention & Demurrage, Tank Rent, Lease Rent and Agency & Other Charges baskets
// (user, 16 Dec 2026; no other sales line leaves the server).
const OPS_BASKET = /detention\s*&\s*demurrage|tank\s*rent|lease\s*rent|agency\s*&\s*other/i;
const REPORT_NAME = { finance: "Finance report", mr: "M&R Operations report", ops: "Operations reports" };
const normRole = (r) => (r === "admin" || SINGLE_REPORT[r] ? r : "viewer");
const list = (v) => (v || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

/** admin: ADMIN_EMAILS or dashboardUsers role "admin"; finance / mr: dashboardUsers role "finance" (Finance report only)
 *  or "mr" (M&R Operations only);
 *  viewer: dashboardUsers or ALLOWED_DOMAINS. */
export async function roleFor(email) {
  const e = email.toLowerCase();
  if (list(process.env.ADMIN_EMAILS).includes(e)) return "admin";
  const db = await getDb();
  const user = await db.collection("dashboardUsers").findOne({ email: e, disabled: { $ne: true } }, { projection: { role: 1 } });
  if (user) return normRole(user.role);
  if (list(process.env.ALLOWED_DOMAINS).includes(e.split("@")[1])) return "viewer";
  return null;
}

const tokenCache = new Map(); // idToken -> { user, exp }

async function verifyGoogleToken(idToken) {
  const hit = tokenCache.get(idToken);
  if (hit && hit.exp > Date.now()) return hit.user;

  const clientId = GOOGLE_CLIENT_ID;
  const r = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
  if (!r.ok) throw new HttpError(401, "Sign-in expired. Please sign in again.");
  const t = await r.json();
  const expMs = Number(t.exp) * 1000;
  if (t.aud !== clientId || !["accounts.google.com", "https://accounts.google.com"].includes(t.iss)
      || String(t.email_verified) !== "true" || !(expMs > Date.now())) {
    throw new HttpError(401, "Sign-in expired. Please sign in again.");
  }
  const user = { email: t.email.toLowerCase(), name: t.name || t.email };
  if (tokenCache.size > 500) tokenCache.clear();
  tokenCache.set(idToken, { user, exp: expMs });
  return user;
}

/**
 * Returns { email, name, role } or throws 401/403. Accepts a Google ID token or a
 * Hub SSO session token (see _sso.js); the role is looked up live for either.
 */
export async function authenticate(req) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) throw new HttpError(401, "Not signed in");
  const token = h.slice(7);
  let user;
  if (looksLikeSsoSession(token)) {
    try { user = await verifySsoSession(token); }
    catch (e) { throw new HttpError(401, "Sign-in expired. Please sign in again."); }
  } else {
    user = await verifyGoogleToken(token);
  }
  const role = await roleFor(user.email);
  if (!role) throw new HttpError(403, `${user.email} does not have access to this dashboard`, "no_access");
  return { ...user, role };
}

// ---------------------------------------------------------------- read-only queries

const READABLE = new Set([
  "tblBL", "tblCompany", "tblContainerMovement", "tblContainerRepair", "tblContainerTransaction",
  "tblInvoice", "tblJob", "tblRateRequest", "tblVoucher", "chargeMappings", "sarfdSyncHistory",
]);
const FORBIDDEN = new Set(["$out", "$merge", "$function", "$accumulator", "$where", "$currentOp",
  "$listSessions", "$listLocalSessions", "$planCacheStats", "$collStats", "$indexStats"]);
const MAX_DOCS = 20000;

function checkPipeline(node) {
  if (Array.isArray(node)) return node.forEach(checkPipeline);
  if (!node || typeof node !== "object") return;
  for (const [k, v] of Object.entries(node)) {
    if (FORBIDDEN.has(k)) throw new HttpError(400, `${k} is not allowed`);
    if (k === "$lookup" || k === "$graphLookup") {
      if (!READABLE.has(v?.from)) throw new HttpError(400, `Cannot read collection ${v?.from}`);
    }
    if (k === "$unionWith") {
      const coll = typeof v === "string" ? v : v?.coll;
      if (!READABLE.has(coll)) throw new HttpError(400, `Cannot read collection ${coll}`);
    }
    checkPipeline(v);
  }
}

async function aggregate(collection, pipeline = []) {
  if (!READABLE.has(collection)) throw new HttpError(400, `Unknown collection ${collection}`);
  if (!Array.isArray(pipeline)) throw new HttpError(400, "pipeline must be an array");
  checkPipeline(pipeline);
  const db = await getDb();
  const docs = await db.collection(collection)
    .aggregate([...pipeline, { $limit: MAX_DOCS + 1 }], { maxTimeMS: 20000 }).toArray();
  return { docs: docs.slice(0, MAX_DOCS), truncated: docs.length > MAX_DOCS };
}

// ---------------------------------------------------------------- sales dataset

// Same rules as the ERP "Invoice Register Chargewise Rowwise" report behind the weekly-call
// "1. Billing details" sheet (checked line by line, Feb–Aug 2026 match to the cent):
//   - sales vouchers only: Principal Sales, Sub Lease, Sundry, M&R Sales invoices and Principal Credit Notes
//     (Debit Note Agency, purchase vouchers and proformas are not revenue)
//   - company SAR Global PTE Ltd, plus the old company's (SAR LOGISOLUTIONS PTE. LTD.) January 2026 invoices
//   - proforma invoices (invoice number starting "PRO") left out even when filed under a sales voucher
//   - invoices carrying a deletedNo are kept: they are still posted in the ledger and in the report
const SALES_VOUCHERS = { PSI: "Invoice", SLI: "Invoice", SDI: "Invoice", MRI: "Invoice", CN: "Credit Note" };
const SALES_COMPANIES = ["SAR Global PTE Ltd"];
// Credit notes against invoices dated before 2026 are left out (e.g. the Principle Credit Notes entered in Oct-26,
// dated Jan-26, that credit DEM-IMP invoices of Apr–Sep 2025): the Performance report only covers 2026 billing.
const CN_PARENT_FROM = new Date("2026-01-01T00:00:00Z");
// SAR Global was SAR LOGISOLUTIONS PTE. LTD. until the rename in Feb 2026; its January 2026 invoices and BLs
// are shown too, so Jan-26 has figures. Earlier months of the old company stay out.
const OLD_COMPANY = "SAR LOGISOLUTIONS PTE. LTD.";
const OLD_COMPANY_MONTHS = ["2026-01"];
const keepCompany = (company, date) => SALES_COMPANIES.includes(company) || (company === OLD_COMPANY && OLD_COMPANY_MONTHS.includes(String(date).slice(0, 7)));
const SUNDRY = new Set(["SDI"]);
const COUNTRY_FIX = { "SOUTH ,KOREA": "South Korea" };   // SARFD spelling slips
const tidyCountry = (v) => { const c = s(v).replace(/\s+/g, " "); return COUNTRY_FIX[c.toUpperCase()] || c; };
// Country → trade lane (region) from the "Tradelane Mappings" sheet, column C, loaded into tradelaneMappings by
// sarfd_sync.py. Documents are keyed by countryKey (keep in step with country_key() in sarfd_sync.py).
const countryKey = (v) => String(v ?? "").replace(/,/g, " ").replace(/\s+/g, " ").trim().toUpperCase();
const CATEGORIES = ["Lease", "Detention", "EXIM", "M&R", "Other"];
const s = (v) => (typeof v === "string" ? v.trim() : "");
const normCharge = (v) => s(v).toUpperCase();
// Shipper / customer names typed in all capitals → proper case; names typed in mixed case are left as they are
const UPPER_WORDS = new Set(["LLC", "LLP", "PLC", "PT", "CV", "USA", "UK", "UAE", "SAR", "RTW", "KPX", "TCI", "ICD", "FZC", "FZE", "FZCO",
  "DMCC", "AG", "SA", "BV", "NV", "JSC", "II", "III", "IV", "NA", "FCP", "LCT", "SRF", "HP", "KC", "KLB", "SG", "BASF", "COFCO"]);
const MIXED_WORDS = { GMBH: "GmbH", LTD: "Ltd", PVT: "Pvt", SDN: "Sdn", BHD: "Bhd" };
const LOWER_WORDS = new Set(["AND", "OF", "THE", "FOR", "DE", "DO", "DA", "DI"]);
const properName = (v) => {
  if (!/[A-Z]/.test(v) || /[a-z]/.test(v)) return v;
  let first = true;
  return v.replace(/[A-Z0-9]+(?:['’][A-Z]+)*/g, (w) => {
    const was = first; first = false;
    if (UPPER_WORDS.has(w) || /\d/.test(w)) return w;
    if (MIXED_WORDS[w]) return MIXED_WORDS[w];
    if (!was && LOWER_WORDS.has(w)) return w.toLowerCase();
    if (w.length <= 3 && !/[AEIOUY]/.test(w)) return w;   // initials such as M/S, KCC
    return w[0] + w.slice(1).toLowerCase();
  });
};

async function buildSales(db, mappings, lastSync, tradelanes = [], parties) {
  const catOf = new Map(mappings.map((m) => [normCharge(m.chargeName), CATEGORIES.includes(m.revenueCategory) ? m.revenueCategory : "Other"]));
  // Basket (Billing Details grouping) from the "Syscon Charges" sheet, loaded into chargeMappings.basket
  const basketOf = new Map(mappings.filter((m) => s(m.basket)).map((m) => [normCharge(m.chargeName), s(m.basket)]));
  const rows = await db.collection("tblInvoice").find(
    { recordType: "C", voucherCode: { $in: Object.keys(SALES_VOUCHERS) }, companyName: { $in: [...SALES_COMPANIES, OLD_COMPANY] }, invoiceNo: { $not: /^PRO/i } },
    { projection: { _id: 0, companyName: 1, invoiceId: 1, invoiceNo: 1, invoiceDate: 1, voucherCode: 1, lineNo: 1, chargeName: 1,
        chargeTotalAmountHc: 1, billingPartyName: 1, shipperName: 1, polName: 1, podName: 1, blNo: 1, jobNo: 1, parentInvoiceDate: 1 } },
  ).toArray();
  // Trade lane by country: the invoice's job (tblJob.jobNo) carries origin and destination country.
  // Checked 2026-10-22: every line with a POL → POD lane has a job with both countries, and they match the BL's POL / POD countries.
  // Trade lane = origin trade lane → destination trade lane (each country's region from the mapping sheet;
  // a country missing from the sheet shows under its own name).
  const regionOf = new Map(tradelanes.map((t) => [t._id, s(t.tradelane)]));
  const region = (c) => regionOf.get(countryKey(c)) || c;
  const jobCountries = new Map();
  for (const j of await db.collection("tblJob").find({ jobNo: { $nin: [null, ""] } }, { projection: { _id: 0, jobNo: 1, originCountryName: 1, destinationCountryName: 1 } }).toArray()) {
    const o = tidyCountry(j.originCountryName), d = tidyCountry(j.destinationCountryName), k = s(j.jobNo).toUpperCase();
    if (o && d && !jobCountries.has(k)) jobCountries.set(k, { country: `${o} → ${d}`, trade: `${region(o)} → ${region(d)}` });
  }

  const lines = [];
  for (const r of rows) {
    if (!r.invoiceDate || !keepCompany(r.companyName, new Date(r.invoiceDate).toISOString())) continue;
    const docType = SALES_VOUCHERS[r.voucherCode];
    if (docType === "Credit Note" && r.parentInvoiceDate && new Date(r.parentInvoiceDate) < CN_PARENT_FROM) continue;   // credits a pre-2026 invoice
    const pol = s(r.polName), pod = s(r.podName), blNo = s(r.blNo);
    const charge = normCharge(r.chargeName) || "(NO CHARGE NAME)";
    lines.push({
      id: `${r.invoiceId}-${r.lineNo ?? lines.length}`,
      invoiceId: r.invoiceId,
      invoiceNo: s(r.invoiceNo),
      date: new Date(r.invoiceDate).toISOString().slice(0, 10),
      docType,
      charge,
      category: catOf.get(charge) ?? "Other",
      basket: basketOf.get(charge) || "(Not mapped)",
      amount: (docType === "Credit Note" ? -1 : 1) * (r.chargeTotalAmountHc ?? 0),  // USD, credit notes negative
      agent: parties.name("agent", r.billingPartyName) || "(Unknown)",
      shipper: parties.name("shipper", r.shipperName),
      pol, pod,
      lane: blNo && pol && pod && !SUNDRY.has(r.voucherCode) ? `${pol} → ${pod}` : null,
      ...(() => {   // countryLane = origin → destination country, tradeLane = their trade lanes (regions)
        const jc = blNo && pol && pod && !SUNDRY.has(r.voucherCode) ? jobCountries.get(s(r.jobNo).toUpperCase()) : null;
        return { countryLane: jc?.country || null, tradeLane: jc?.trade || null };
      })(),
      blNo,
      jobNo: s(r.jobNo),
    });
  }
  lines.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
  // Tank numbers per BL (tblBL container rows) for the BLs on a POL → POD lane: Trade Lane Detail shows tanks moved per port pair and per BL
  const laneBls = [...new Set(lines.filter((l) => l.lane).map((l) => l.blNo.toUpperCase()))];
  const blTanks = {};
  for (const b of await db.collection("tblBL").aggregate([
    { $match: { recordType: "D", blNo: { $in: laneBls }, container_containerNo: { $nin: [null, ""] } } },
    { $group: { _id: { $toUpper: { $trim: { input: "$blNo" } } }, t: { $addToSet: { $toUpper: { $trim: { input: "$container_containerNo" } } } } } },
  ]).toArray()) blTanks[b._id] = b.t.sort();
  // Loading date per BL (first LOADED FULL movement on the export BL, else tblBL.blDate): Tanks / Shipments rows count by loading month
  const blLoaded = {};
  const [loads, blDates] = await Promise.all([
    db.collection("tblContainerMovement").aggregate([
      { $match: { exportBlNo: { $in: laneBls }, activityName: "LOADED FULL", deletedNo: { $exists: false }, activityDate: { $ne: null } } },
      { $group: { _id: { $toUpper: { $trim: { input: "$exportBlNo" } } }, d: { $min: "$activityDate" } } },
    ]).toArray(),
    db.collection("tblBL").find({ recordType: "H", blNo: { $in: laneBls }, blDate: { $ne: null } }, { projection: { _id: 0, blNo: 1, blDate: 1 } }).toArray(),
  ]);
  for (const b of blDates) blLoaded[s(b.blNo).toUpperCase()] = new Date(b.blDate).toISOString().slice(0, 10);
  for (const l of loads) blLoaded[l._id] = new Date(l.d).toISOString().slice(0, 10);
  return { lines, blTanks, blLoaded, lastSync, generatedAt: new Date().toISOString() };
}

// The Atlas cluster downloads slowly (~100 KB/s), so the built dataset is kept gzipped in
// `dashboardCache` and rebuilt only after a new tblInvoice sync or a charge-mapping change.
const TTL_MS = 2 * 60 * 1000;
const SNAPSHOT_ID = "sales-html-v12";

async function salesDataset() {
  if (g._sarSales && Date.now() - g._sarSales.at < TTL_MS) return g._sarSales.data;
  const data = (async () => {
    const db = await getDb();
    const [mappings, last, tradelanes, parties] = await Promise.all([
      db.collection("chargeMappings").find({}, { projection: { _id: 0, chargeName: 1, revenueCategory: 1, basket: 1 } }).toArray(),
      db.collection("sarfdSyncHistory").findOne(
        { table: { $in: ["tblInvoice", "tblBL"] }, status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } },
        { sort: { startedAt: -1 }, projection: { startedAt: 1 } }),
      db.collection("tradelaneMappings").find({}, { projection: { tradelane: 1 } }).toArray(),
      loadParties(db),
    ]);
    const lastSync = last?.startedAt ? new Date(last.startedAt).toISOString() : null;
    const mapKey = mappings.map((m) => `${normCharge(m.chargeName)}=${m.revenueCategory}/${m.basket || ""}`).sort().join("|");
    const laneKey = tradelanes.map((t) => `${t._id}=${t.tradelane}`).sort().join("|");   // a trade-lane sheet change rebuilds the data
    const key = createHash("sha1").update(`${lastSync}|${mapKey}|${laneKey}|${parties.key}`).digest("hex");

    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: SNAPSHOT_ID });
    if (snap?.key === key) return JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));

    const payload = await buildSales(db, mappings, lastSync, tradelanes, parties);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    return payload;
  })();
  g._sarSales = { at: Date.now(), data };
  data.catch(() => { g._sarSales = undefined; });
  return data;
}

// ---------------------------------------------------------------- M&R Operations dataset
//
// One row per tank in the fleet. The fleet is every tank in tblContainerMovement whose latest movement
// (activityDate desc, then containerMovementId desc, rows with a deletedNo left out) is not OFF HIRE —
// the same list as Syscon's "Current Inventory" report (checked tank by tank: 1,022 = 1,022, 21 Oct 2026).
// Tanks with a movement but no container transaction (77 on that date) are part of the fleet. Principal is the company on the tank's latest On Hire
// transaction; older transactions have no company and belong to SAR LOGISOLUTIONS PTE. LTD.
// (tblContainerRepair.principalName and tblInvoice.principalName are blank for most tanks).

const DEFAULT_PRINCIPAL = "SAR LOGISOLUTIONS PTE. LTD.";
const MR_SNAPSHOT_ID = "mr-inventory-v20";   // v20: no On Hire → SAR LOGISOLUTIONS USA INC (as SARFD's Current Inventory report); v18: owners list
// Dummy depots in SARFD (test entries, not real depots): left out of M&R Operations / Current Tank Inventory (user, 25 Nov 2026)
const DUMMY_DEPOTS = new Set(["TACOMA DEPOT"]);
const isDummyDepot = (v) => DUMMY_DEPOTS.has(s(v).toUpperCase());
const OFF_HIRE_ACTIVITY = "OFF HIRE";
const MR_SYNC_TABLES = ["tblContainerMovement", "tblContainerTransaction", "tblJob", "tblInvoice", "tblContainerRepair"];

/** Status bucket from the activity name (keyword rules from the requirements document). */
function mrBucket(activity) {
  const a = activity.toUpperCase();
  if (a.includes("EMPTY")) return "Empty";
  if (a.includes("LOADED")) return "Loaded Full";
  if (a.includes("SENT TO CONSIGNEE")) return "Sent to Consignee";
  if (a.includes("ON HIRE")) return "On Lease";              // SUB LEASE ON HIRE, ON HIRE (not SUB LEASE OFF HIRE)
  if (a.includes("CLEAN") || a.includes("WASH")) return "Under Cleaning";
  if (a.includes("REPAIR")) return "Under Repair";
  if (a.includes("SURVEY")) return "Under Survey";
  return "Other";
}

const NO_ON_HIRE_OWNER = "SAR LOGISOLUTIONS USA INC";
async function buildMr(db, lastSync) {
  const [txns, latest] = await Promise.all([
    db.collection("tblContainerTransaction").find({}, { projection: { _id: 0, containerTransactionNo: 1, containerTransactionId: 1,
      containerTransactionDate: 1, pageTypeName: 1, companyName: 1, partyName: 1, detailContainerNo: 1 } }).toArray(),
    db.collection("tblContainerMovement").aggregate([
      { $match: { deletedNo: { $exists: false } } },
      { $sort: { activityDate: -1, containerMovementId: -1 } },
      { $group: { _id: "$containerNo", m: { $first: "$$ROOT" } } },
      { $project: { _id: 0, c: "$_id", size: "$m.sizeName", type: "$m.typeName", activity: "$m.activityName", date: "$m.activityDate",
                    agent: "$m.agentName", agentBranch: "$m.agentBranchName", from: "$m.fromLocationName", to: "$m.toLocationName",
                    vessel: "$m.vesselName", voyage: "$m.voyageNo", jobNo: "$m.jobNo", importBl: "$m.importBlNo", exportBl: "$m.exportBlNo" } },
    ], { allowDiskUse: true }).toArray(),
  ]);

  // company per transaction (it is only on some rows of a transaction), then the latest On Hire per tank
  const company = new Map();
  for (const t of txns) if (s(t.companyName) && !company.has(t.containerTransactionNo)) company.set(t.containerTransactionNo, s(t.companyName));
  const byTank = new Map();
  for (const t of txns) {
    const c = s(t.detailContainerNo); if (!c) continue;
    const key = [t.containerTransactionDate ? +new Date(t.containerTransactionDate) : 0, t.containerTransactionId || 0];
    const cur = byTank.get(c) || { on: null, any: null };
    const newer = (x) => !x || key[0] > x.key[0] || (key[0] === x.key[0] && key[1] > x.key[1]);
    const entry = { key, company: company.get(t.containerTransactionNo) || "", party: s(t.partyName), page: s(t.pageTypeName) };
    if (t.pageTypeName === "On Hire" && newer(cur.on)) cur.on = entry;
    if (/^SubLease (On|Off) Hire$/.test(s(t.pageTypeName)) && newer(cur.sub)) cur.sub = entry;
    if (newer(cur.any)) cur.any = entry;
    byTank.set(c, cur);
  }

  const move = new Map(latest.map((m) => [s(m.c), m]));
  const depots = await buildDepots(db);
  const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
  const tanks = [];
  let offHire = 0;
  for (const [c, m] of move) {
    if (!c) continue;
    const activity = s(m.activity) || "(NO MOVEMENT)";
    if (activity.toUpperCase() === OFF_HIRE_ACTIVITY) { offHire++; continue; }   // back with the lessor: not in the fleet
    const t = byTank.get(c) || {};
    tanks.push({
      c, size: s(m.size), type: s(m.type), activity, bucket: mrBucket(activity), date: day(m.date),
      principal: t.on?.company || t.any?.company || DEFAULT_PRINCIPAL,
      lessor: t.on?.party || "",
      // Tank Owner = partyName of the latest On Hire; a tank with no On Hire is SAR LOGISOLUTIONS USA INC, as in SARFD's own
      // Current Inventory report (sheet 1R4FdvrA…, user, 10 Dec 2026; replaces the SubLease-party fallback)
      owner: t.on?.party || NO_ON_HIRE_OWNER, ownerFrom: t.on?.party ? "On Hire" : "No On Hire",
      agent: s(m.agent) || "(Unknown)", agentBranch: s(m.agentBranch),
      from: s(m.from), to: s(m.to), vessel: s(m.vessel), voyage: s(m.voyage),
      jobNo: m.jobNo == null ? "" : String(m.jobNo).trim(), importBl: s(m.importBl), exportBl: s(m.exportBl),
    });
  }
  tanks.sort((a, b) => a.c.localeCompare(b.c));
  const pending = await buildBillingPendency(db, tanks);
  const shown = tanks.filter((t) => !isDummyDepot(t.to));   // a tank sitting at a dummy depot is not shown
  for (const k of Object.keys(depots)) if (isDummyDepot(k)) delete depots[k];
  const dataTo = latest.reduce((mx, m) => (m.date && +new Date(m.date) > mx ? +new Date(m.date) : mx), 0);
  // Tank owners = every party SARFD has on an On Hire (not SubLease), most tanks first; the page lists them all,
  // with the tanks still in inventory under each (user, 10 Dec 2026)
  const ownerTanks = new Map();
  for (const x of txns) {
    const c = s(x.detailContainerNo), p = s(x.partyName);
    if (x.pageTypeName !== "On Hire" || !c || !p) continue;
    if (!ownerTanks.has(p)) ownerTanks.set(p, new Set());
    ownerTanks.get(p).add(c);
  }
  const owners = [...ownerTanks].sort((a, b) => b[1].size - a[1].size || a[0].localeCompare(b[0])).map(([p]) => p);
  return { tanks: shown, offHire, owners, depots, pending, lastSync, dataTo: dataTo ? day(dataTo) : null, generatedAt: new Date().toISOString() };
}

// Billing pendency (M&R Operations): is the depot cost booked for every time a tank came into a depot (from PEND_FROM)?
// Depot stay = a tblContainerMovement row with a PEND_ENTRY activity up to the tank's next one. It carries the import BL it
// arrived on, plus the export BL(s) it was next loaded on (the BL goes blank from EMPTY ALLOCATED TO SHIPPER until LOADED FULL).
// Each work order (tblContainerRepair) joins one stay of its tank: the stay whose import / export BL equals the work order's
// blNo (the latest such stay that started by the work-order date), else, with no BL match, the stay the tank was in on the
// work-order date. Work orders are often dated after the tank moved on, so BL first, date second.
// Booked = a joined work order has Syscon's Principal Approved filled (detailApprovedRate > 0), or the depot charges for that tank
// were uploaded on a purchase invoice (PICI, not lease rent) during the stay and the stay has no work order.
// Rows: [tank, depot, agent, entry date, import BL, entry activity, status, references, current activity]
// status 0 = no work order, 1 = Principal Approved Amount blank, 2 = booked on work order, 3 = booked on purchase invoice.
const PEND_ENTRY = ["EMPTY RECEIVED FROM CONSIGNEE", "PORT TO DEPOT EMPTY", "DEPOT EMPTY IN", "EMPTY RETURN BY SHIPPER"];
const PEND_FROM = new Date("2026-01-01T00:00:00Z");
const PEND_GRACE = 3 * 86400000;   // work orders / invoices are sometimes dated a little before the entry movement
async function buildBillingPendency(db, tanks) {
  const U = (v) => s(v).toUpperCase();
  const [moves, heads, lines, invs] = await Promise.all([
    db.collection("tblContainerMovement").find({ deletedNo: { $exists: false } },
      { projection: { _id: 0, containerNo: 1, activityName: 1, activityDate: 1, toLocationName: 1, agentName: 1, importBlNo: 1, exportBlNo: 1 } }).toArray(),
    db.collection("tblContainerRepair").find({ recordType: "H" }, { projection: { _id: 0, containerRepairNo: 1, deletedNo: 1, blNo: 1 } }).toArray(),
    db.collection("tblContainerRepair").find({ recordType: "D" },
      { projection: { _id: 0, containerRepairNo: 1, containerRepairDate: 1, containerNo: 1, detailApprovedRate: 1, detailDeletedNo: 1, blNo: 1 } }).toArray(),
    db.collection("tblInvoice").find({ voucherCode: "PICI", recordType: "D", detailContainerNo: { $nin: [null, ""] }, chargeName: { $not: /LEASE RENT/i } },
      { projection: { _id: 0, invoiceNo: 1, invoiceDate: 1, detailContainerNo: 1 } }).toArray(),
  ]);
  // depot stays per tank
  const byTank = new Map();
  for (const m of moves) { const c = U(m.containerNo); if (!c || !m.activityDate) continue; if (!byTank.has(c)) byTank.set(c, []); byTank.get(c).push(m); }
  const stays = new Map();
  for (const [c, ms] of byTank) {
    ms.sort((a, b) => new Date(a.activityDate) - new Date(b.activityDate));
    const list = [];
    for (const m of ms) {
      if (PEND_ENTRY.includes(s(m.activityName).toUpperCase())) {
        const imp = U(m.importBlNo), date = +new Date(m.activityDate), last = list[list.length - 1];
        // SARFD sometimes has the same entry twice (e.g. SLZU2907217, 22 May 26): an entry with the same import BL as the
        // tank's previous entry, or on the same day, is the same depot visit
        if (last && ((imp && imp === last.imp) || new Date(date).toISOString().slice(0, 10) === new Date(last.date).toISOString().slice(0, 10))) continue;
        list.push({ m, date, imp, bls: new Set(imp ? [imp] : []), wos: new Map(), invs: new Set() });
      } else if (list.length && U(m.exportBlNo)) list[list.length - 1].bls.add(U(m.exportBlNo));
    }
    if (list.length) stays.set(c, list);
  }
  const stayAt = (list, t) => { let x = null; for (const st of list) if (st.date <= t + PEND_GRACE) x = st; return x; };
  // work orders -> one stay each
  const head = new Map(heads.map((h) => [s(h.containerRepairNo), h]));
  const wos = new Map();
  for (const l of lines) {
    const c = U(l.containerNo), wo = s(l.containerRepairNo), h = head.get(wo);
    if (!c || !wo || !l.containerRepairDate || l.detailDeletedNo || h?.deletedNo) continue;
    const k = c + "|" + wo, w = wos.get(k) || { c, wo, date: +new Date(l.containerRepairDate), bls: new Set(), booked: false };
    for (const b of [l.blNo, h?.blNo]) if (U(b)) w.bls.add(U(b));
    if (l.detailApprovedRate > 0) w.booked = true;   // Syscon "Principal Approved" column (detailAmount is "Total Amount")
    wos.set(k, w);
  }
  for (const w of wos.values()) {
    const list = stays.get(w.c); if (!list) continue;
    const byBl = list.filter((st) => [...w.bls].some((b) => st.bls.has(b)));
    const st = byBl.length ? stayAt(byBl, w.date) || byBl[0] : stayAt(list, w.date);
    if (st) st.wos.set(w.wo, w);
  }
  // depot charges uploaded on a purchase invoice: the stay the tank was in on the invoice date
  for (const v of invs) {
    if (!v.invoiceDate) continue;
    for (const c of String(v.detailContainerNo).split(/[,;]/).map(U).filter(Boolean)) {
      const st = stayAt(stays.get(c) || [], +new Date(v.invoiceDate)); if (st && v.invoiceNo) st.invs.add(s(String(v.invoiceNo)));
    }
  }
  const current = new Map(tanks.map((t) => [t.c.toUpperCase(), t.activity]));
  const out = [];
  for (const [c, list] of stays) for (const st of list) {
    if (st.date < +PEND_FROM || !current.has(c) || isDummyDepot(st.m.toLocationName)) continue;   // dummy depots (Tacoma) left out   // tanks now OFF HIRE (back with the lessor) are left out (user, 24 Nov)
    const ws = [...st.wos.values()].sort((a, b) => a.date - b.date);
    const status = ws.some((w) => w.booked) ? 2 : ws.length ? 1 : st.invs.size ? 3 : 0;   // a work order with the amount blank stays unbooked
    const refs = status === 3 ? [...st.invs].join(", ") : ws.map((w) => w.wo).join(", ");
    out.push([c, s(st.m.toLocationName) || "(No depot)", s(st.m.agentName), new Date(st.date).toISOString().slice(0, 10), st.imp,
      s(st.m.activityName), status, refs, current.get(c)]);
  }
  return out.sort((a, b) => (a[3] < b[3] ? 1 : a[3] > b[3] ? -1 : 0));
}

// Depot details for the Tank Inventory report, all from SARFD (key = upper-cased depot / location name):
//   country       tblJob.originCountryName of jobs whose containerDepotName is the depot,
//                 else tblBL.podCountryName of the import BLs of tanks moved into the depot (tblContainerMovement.importBlNo),
//                 else the country of the depot's port (tblJob POL/POD -> origin/destination country)
//   port          tblJob.polName of the depot's jobs, else where its empty tanks come in from (tblContainerMovement)
//   agent         tblContainerMovement.agentName of movements into the depot
//   billingParty  tblInvoice.billingPartyName of invoices with that depotName
// Each value is the most common one. Blanks get the most common value of similar depots:
//   country       -> most common country of depots with the same agent, then overall
//   billingParty  -> most common of depots in the same country, then the depot's agent
//   port / agent  -> most common of depots in the same country, then overall
const locKey = (v) => s(v).replace(/\s+/g, " ").toUpperCase();
const cleanParty = (v) => s(v).replace(/\s*-\s*cr\.?(?=\s|$)/gi, "").replace(/\s+/g, " ").trim();
const cleanCountry = (v) => s(v).replace(/\s*,\s*/g, " ").replace(/\s+/g, " ").trim();
const INBOUND = ["PORT TO DEPOT EMPTY", "EMPTY RECEIVED FROM CONSIGNEE", "DEPOT EMPTY IN", "IMPORT DISCHARGE EMPTY", "EMPTY RETURN BY SHIPPER"];

async function buildDepots(db) {
  const group = (k, v) => ({ $group: { _id: { k: k, v: v }, n: { $sum: 1 } } });
  const [jobDepot, portCountryPol, portCountryPod, inbound, agents, billing, importBls, blCountry] = await Promise.all([
    db.collection("tblJob").aggregate([{ $match: { containerDepotName: { $nin: [null, ""] } } },
      { $group: { _id: { k: "$containerDepotName", c: "$originCountryName", p: "$polName" }, n: { $sum: 1 } } }]).toArray(),
    db.collection("tblJob").aggregate([group("$polName", "$originCountryName")]).toArray(),
    db.collection("tblJob").aggregate([group("$podName", "$destinationCountryName")]).toArray(),
    db.collection("tblContainerMovement").aggregate([{ $match: { activityName: { $in: INBOUND }, deletedNo: { $exists: false } } },
      group("$toLocationName", "$fromLocationName")]).toArray(),
    db.collection("tblContainerMovement").aggregate([{ $match: { deletedNo: { $exists: false } } }, group("$toLocationName", "$agentName")]).toArray(),
    db.collection("tblInvoice").aggregate([{ $match: { depotName: { $nin: [null, ""] } } }, group("$depotName", "$billingPartyName")]).toArray(),
    db.collection("tblContainerMovement").aggregate([{ $match: { importBlNo: { $nin: [null, ""] }, deletedNo: { $exists: false } } },
      group("$toLocationName", "$importBlNo")]).toArray(),
    db.collection("tblBL").aggregate([{ $match: { blNo: { $nin: [null, ""] }, podCountryName: { $nin: [null, ""] } } },
      { $group: { _id: "$blNo", c: { $first: "$podCountryName" } } }]).toArray(),
  ]);

  // tallies: key -> value -> count
  const tally = () => new Map();
  const add = (t, k, v, n) => { k = locKey(k); v = s(v); if (!k || !v) return; const m = t.get(k) || new Map(); m.set(v, (m.get(v) || 0) + n); t.set(k, m); };
  const top = (t, k) => { const m = t.get(k); if (!m) return ""; let best = "", bn = 0; for (const [v, n] of m) if (n > bn) { best = v; bn = n; } return best; };
  const topTie = (t, k, by) => {
    const m = t.get(k); if (!m) return ""; const mx = Math.max(...m.values()), b = by.get(k) || new Map();
    const tied = [...m].filter(([, n]) => n === mx).map(([v]) => v);
    if (tied.length < 2) return tied[0];
    const from = (v) => [...b].reduce((a, [x, n]) => a + (locKey(x) === locKey(v) ? n : 0), 0);
    return tied.reduce((best, v) => (from(v) > from(best) ? v : best));
  };
  const country = tally(), blCtry = tally(), jobPort = tally(), portCountry = tally(), fromPort = tally(), agent = tally(), bill = tally();
  for (const r of jobDepot) { add(country, r._id.k, cleanCountry(r._id.c), r.n); add(jobPort, r._id.k, r._id.p, r.n); }
  for (const r of [...portCountryPol, ...portCountryPod]) add(portCountry, r._id.k, cleanCountry(r._id.v), r.n);
  const podOf = new Map(blCountry.map((b) => [locKey(b._id), cleanCountry(b.c)]));
  for (const r of importBls) add(blCtry, r._id.k, podOf.get(locKey(r._id.v)), r.n);
  for (const r of inbound) if (locKey(r._id.v) !== locKey(r._id.k) && !/^SUB LEASE/i.test(s(r._id.v))) add(fromPort, r._id.k, r._id.v, r.n);
  for (const r of agents) add(agent, r._id.k, r._id.v, r.n);
  for (const r of billing) add(bill, r._id.k, cleanParty(r._id.v), r.n);

  const keys = new Set([...country.keys(), ...blCtry.keys(), ...jobPort.keys(), ...fromPort.keys(), ...agent.keys(), ...bill.keys()]);
  const out = {};
  for (const k of keys) {
    // job POL; a tie goes to the port the depot's empty returns come from (QUANTIX - SAVVANNAH: 1 Charleston, 1 Savannah job → Savannah; user, 8 Dec 2026)
    const port = topTie(jobPort, k, fromPort) || top(fromPort, k);
    out[k] = { country: top(country, k) || top(blCtry, k) || top(portCountry, locKey(port)), port, agent: top(agent, k), billingParty: top(bill, k) };
  }
  // blanks: most common value among similar depots (see above)
  const commonBy = (field, by) => {
    const t = tally();
    for (const d of Object.values(out)) if (d[field]) add(t, by ? d[by] || "-" : "ALL", d[field], 1);
    return (d) => top(t, by ? locKey(d[by] || "-") : "ALL");
  };
  const fill = (d, f, v) => { if (!d[f] && v) { d[f] = v; d.filled = [...(d.filled || []), f]; } };
  const ctryByAgent = commonBy("country", "agent"), ctryAll = commonBy("country");
  for (const d of Object.values(out)) fill(d, "country", ctryByAgent(d) || ctryAll(d));
  for (const f of ["port", "agent"]) {
    const sameCountry = commonBy(f, "country"), overall = commonBy(f);
    for (const d of Object.values(out)) fill(d, f, sameCountry(d) || overall(d));
  }
  const billByCountry = commonBy("billingParty", "country"), billAll = commonBy("billingParty");
  for (const d of Object.values(out)) fill(d, "billingParty", billByCountry(d) || d.agent || billAll(d));
  return out;
}

async function mrDataset() {
  if (g._sarMr && Date.now() - g._sarMr.at < TTL_MS) return g._sarMr.data;
  const data = (async () => {
    const db = await getDb();
    const syncs = await Promise.all(MR_SYNC_TABLES.map((table) =>
      db.collection("sarfdSyncHistory").findOne(
        { table, status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } },
        { sort: { startedAt: -1 }, projection: { startedAt: 1 } })));
    const times = syncs.map((x) => (x?.startedAt ? new Date(x.startedAt).toISOString() : null));
    const lastSync = times.filter(Boolean).sort().pop() || null;
    const key = createHash("sha1").update(`${MR_SNAPSHOT_ID}|${times.join("|")}`).digest("hex");

    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: MR_SNAPSHOT_ID });
    if (snap?.key === key) {
      const payload = JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));
      await saveInventorySnapshot(db, payload).catch((e) => console.error(e));
      return payload;
    }

    const payload = await buildMr(db, lastSync);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: MR_SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    await saveInventorySnapshot(db, payload).catch((e) => console.error(e));
    return payload;
  })();
  g._sarMr = { at: Date.now(), data };
  data.catch(() => { g._sarMr = undefined; });
  return data;
}

// ---------------------------------------------------------------- Current Tank Inventory trend
//
// One document per day (IST) in inventorySnapshots, saved from the M&R data the first time it is loaded that day and
// again whenever newer data arrives, so the day keeps its latest picture (user, 26 Nov 2026: "start building trend from today").
// Same columns as the Current Tank Inventory page (invCol / invDepots in index.html — keep in step):
//   al = Empty allocated to shipper, av30 / av60 / av90 / av91 / av121 / av366 = Empty available by days since the last movement
//   (≤30, 31–60, 61–90, 91–120, 121–365, >365; the last two from 7 Dec 2026 — earlier days hold every >90 tank in av91),
//   uc = under cleaning, ur = under repair, us = under survey. Country = the depot's country found in SARFD (else blank).
// rows: [country, depot, column, [tank numbers]]
const INV_SNAP = "inventorySnapshots";
const istDay = (d = new Date()) => new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kolkata" }).format(d);
function invColumn(t, today) {
  if (t.bucket === "Under Cleaning") return "uc";
  if (t.bucket === "Under Repair") return "ur";
  if (t.bucket === "Under Survey") return "us";
  if (t.bucket !== "Empty") return null;
  if (t.activity.includes("ALLOCATED")) return "al";
  const d = t.date ? Math.max(0, Math.round((Date.parse(today) - Date.parse(t.date)) / 86400000)) : 0;
  return d <= 30 ? "av30" : d <= 60 ? "av60" : d <= 90 ? "av90" : d <= 120 ? "av91" : d <= 365 ? "av121" : "av366";
}
async function saveInventorySnapshot(db, payload) {
  const date = istDay(), coll = db.collection(INV_SNAP);
  const have = await coll.findOne({ _id: date }, { projection: { dataAt: 1 } });
  const dataAt = payload.generatedAt || null;
  if (have && have.dataAt && dataAt && have.dataAt >= dataAt) return;   // already saved from this (or newer) data
  const loc = (v) => s(v).replace(/\s+/g, " ").toUpperCase();
  const m = new Map();
  for (const t of payload.tanks || []) {
    const col = invColumn(t, date); if (!col) continue;
    const key = loc(t.to) || "(NO LOCATION)", D = payload.depots?.[key] || {};
    const country = (D.filled || []).includes("country") ? "" : D.country || "";
    const k = `${key}|${col}`;
    let r = m.get(k); if (!r) m.set(k, r = [country, s(t.to) || "(No location)", col, []]);
    r[3].push(t.c);
  }
  await coll.replaceOne({ _id: date }, { date, dataAt, savedAt: new Date(), lastSync: payload.lastSync || null, rows: [...m.values()] }, { upsert: true });
}
async function invTrendDataset() {
  const db = await getDb();
  const docs = await db.collection(INV_SNAP).find({}, { projection: { rows: 1, lastSync: 1 } }).sort({ _id: 1 }).toArray();
  // per day: [date, [[country, column, tanks], …]] (counts only; invTrendDay has the tank numbers)
  return { days: docs.map((d) => {
    const n = new Map();
    for (const [country, , col, tanks] of d.rows) { const k = `${country}|${col}`; n.set(k, (n.get(k) || 0) + tanks.length); }
    return [d._id, [...n].map(([k, v]) => [...k.split("|"), v])];
  }) };
}
async function invTrendDay(body) {
  const date = String(body.date || "");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new HttpError(400, "date must be YYYY-MM-DD");
  const d = await (await getDb()).collection(INV_SNAP).findOne({ _id: date }, { projection: { rows: 1 } });
  return { date, rows: d?.rows || [] };
}

// ---------------------------------------------------------------- Tank Utilisation dataset
//
// Per tank: its movement history (idle / working days) and the revenue and cost billed to it, only from SARFD:
//   movements     tblContainerMovement (rows with a deletedNo left out), each activity given the Tank Status from the
//                 user's activity list (TANK_STATUS): Idle (the user's Depot In), every other status = utilised by the customer,
//                 OFF HIRE = back with the lessor (not counted). Activities not on the list count as utilised, with no status.
//   lease         tblContainerTransaction On Hire / Off Hire rows: lessor, daily rate, pick-up date
//   revenue       tblInvoice Principal Sales, Sub Lease, Sundry, M&R Sales invoices; Principal Credit Notes negative
//   cost          tblInvoice Purchase Invoice Container Wise (lease rent, storage, cleaning, repair, lift on/off …)
//                 and Purchase Invoices (freight, transport, handling). M&R work orders (tblContainerRepair) are
//                 billed through the container-wise purchase invoices, so they are not added again.
// Each charge of an invoice is put on tanks this way:
//   1. the invoice's container rows (recordType D) carry amounts that add up to the charge → each tank its own amount
//   2. else the tanks come from those container rows, else the invoice's own tank list (containerNos), else the BL
//      (tblBL container list): one tank, or a quantity
//      equal to the number of tanks (per-tank rate), is exact; anything else is split equally and marked "split"
//   3. no container rows and no BL tanks → unassigned (counted in the totals, not on any tank)
// Amounts are chargeTotalAmountHc / detailAmountHc (USD). Both SAR companies, every date (from Mar 2025).
const TANK_SNAPSHOT_ID = "tank-utilisation-v7";
const TANK_SYNC_TABLES = ["tblContainerMovement", "tblContainerTransaction", "tblInvoice", "tblBL", "tblJob"];
const TANK_VOUCHERS = { PSI: "rev", SLI: "rev", SDI: "rev", MRI: "rev", CN: "rev", PICI: "cost", PI: "cost" };
// From Jan 2026 revenue follows the Performance (Billing Details) rules, so the Grand Total matches it (user, 25 Nov 2026):
// sundry invoices (SDI) count, credit notes against pre-2026 invoices and the old company after Jan-26 don't.
// Revenue / cost that can't go on any tank (no tank in SARFD) is kept in noTank; tanks now OFF HIRE are sent with off: 1.
const TANK_RULES_FROM = "2026-01-01";
// Activity -> Tank Status, as given by the user (30 Oct 2026). Idle (the user's Depot In) is the only idle status.
const TANK_STATUS = {
  "EMPTY AVAILABLE": "Idle", "SURVEY": "Idle", "WASHING/ UNDER CLEANING": "Idle",
  "EMPTY ALLOCATED TO SHIPPER": "Idle", "UNDER REPAIR": "Idle",
  "SENT TO CONSIGNEE": "With Consignee", "EMPTY DIRTY PICKED UP BY CONSIGNEE": "With Consignee",
  "SUB LEASE ON HIRE": "Sub Lease on Hire", "LOADED FULL": "In Transit", "LOADED EMPTY": "In Transit",
  "OUT TO SHIPPER": "With Shipper", "GATE IN PORT LADEN": "Gate in Port Laden",
  "INTERNAL TERMINAL/ICD/DEPOT TRANSFER": "Depot Transfer", "DEPOT TO PORT EMPTY": "Depot to Port Empty",
};
const tankStatus = (activity) => TANK_STATUS[s(activity).toUpperCase()] || "";
const tankState = (activity) => {
  const a = s(activity).toUpperCase();
  if (a === OFF_HIRE_ACTIVITY) return "off";
  return TANK_STATUS[a] === "Idle" ? "idle" : "working";
};
const TANK_RE = /[A-Z]{4}\d{7}/g;

async function buildTankStatus(db, lastSync) {
  const [moves, txns, inv, bls, blHeads, jobs] = await Promise.all([
    db.collection("tblContainerMovement").find({ deletedNo: { $exists: false } }, { projection: { _id: 0, containerNo: 1, containerMovementId: 1,
      activityDate: 1, activityName: 1, toLocationName: 1, agentName: 1, sizeName: 1, typeName: 1, importBlNo: 1, exportBlNo: 1, jobNo: 1 } }).toArray(),
    db.collection("tblContainerTransaction").find({ pageTypeName: { $in: ["On Hire", "Off Hire"] } }, { projection: { _id: 0,
      detailContainerNo: 1, pageTypeName: 1, partyName: 1, detailRate: 1, detailPickUpDate: 1, containerTransactionDate: 1 } }).toArray(),
    db.collection("tblInvoice").find({ recordType: { $in: ["H", "C", "D"] }, voucherCode: { $in: Object.keys(TANK_VOUCHERS) }, invoiceNo: { $not: /^PRO/i } },
      { projection: { _id: 0, invoiceId: 1, invoiceNo: 1, invoiceDate: 1, voucherCode: 1, recordType: 1, chargeName: 1, chargeQuantity: 1,
        chargeTotalAmountHc: 1, detailContainerNo: 1, detailAmountHc: 1, containerNos: 1, blNo: 1, jobNo: 1, companyName: 1, parentInvoiceDate: 1 } }).toArray(),
    db.collection("tblBL").find({ recordType: "D", container_containerNo: { $nin: [null, ""] } }, { projection: { _id: 0, blNo: 1, container_containerNo: 1 } }).toArray(),
    db.collection("tblBL").find({ recordType: "H", deletedNo: { $exists: false } }, { projection: { _id: 0, blNo: 1, hblNo: 1, polName: 1, podName: 1 } }).toArray(),
    db.collection("tblJob").find({}, { projection: { _id: 0, jobNo: 1, polName: 1, podName: 1 } }).toArray(),
  ]);
  // POL / POD of a movement (tblContainerMovement has none): its import / export BL in tblBL, else its job in tblJob.
  // A BL or job number that SARFD has more than once with different ports gives no POL / POD (no guessing).
  const portsBy = (rows, keys) => {
    const m = new Map();
    for (const r of rows) for (const k of keys(r)) {
      const v = `${s(r.polName)}|${s(r.podName)}`; if (v === "|") continue;
      m.set(k, m.has(k) && m.get(k) !== v ? null : v);
    }
    return m;
  };
  const blPorts = portsBy(blHeads, (b) => [...new Set([s(b.blNo).toUpperCase(), s(b.hblNo).toUpperCase()].filter(Boolean))]);
  const jobPorts = portsBy(jobs, (j) => (s(j.jobNo) ? [s(j.jobNo)] : []));
  const movePorts = (m) => (blPorts.get(s(m.importBlNo).toUpperCase()) || blPorts.get(s(m.exportBlNo).toUpperCase()) || jobPorts.get(s(m.jobNo)) || "|").split("|");
  const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
  const r2 = (v) => Math.round(v * 100) / 100;
  const tanks = new Map();   // tank no -> { c, size, type, moves: [[date, activity, state, location, agent, tank status, pol, pod]], lease, lines: [] }
  const tank = (c) => { let t = tanks.get(c); if (!t) tanks.set(c, t = { c, size: "", type: "", moves: [], lease: null, lines: [] }); return t; };

  // movement history, oldest first
  moves.sort((a, b) => (+new Date(a.activityDate || 0) - +new Date(b.activityDate || 0)) || ((a.containerMovementId || 0) - (b.containerMovementId || 0)));
  for (const m of moves) {
    const c = s(m.containerNo).toUpperCase(), d = day(m.activityDate); if (!c || !d) continue;
    const t = tank(c);
    t.size = s(m.sizeName) || t.size; t.type = s(m.typeName) || t.type;
    t.moves.push([d, s(m.activityName), tankState(m.activityName), s(m.toLocationName), s(m.agentName), tankStatus(m.activityName), ...movePorts(m)]);
  }
  // lease: the latest On Hire (lessor, daily rate, pick-up) and any Off Hire after it
  for (const x of txns) {
    const c = s(x.detailContainerNo).toUpperCase(); if (!c || !tanks.has(c)) continue;
    const t = tanks.get(c), d = day(x.detailPickUpDate || x.containerTransactionDate);
    if (x.pageTypeName === "On Hire" && (!t.lease || (d || "") >= (t.lease.on || ""))) t.lease = { lessor: s(x.partyName), rate: x.detailRate ?? null, on: d, off: null };
  }
  for (const x of txns) {
    const c = s(x.detailContainerNo).toUpperCase(), t = tanks.get(c), d = day(x.detailPickUpDate || x.containerTransactionDate);
    if (x.pageTypeName === "Off Hire" && t?.lease && d && d >= (t.lease.on || "")) t.lease.off = d;
  }

  // tanks on each BL
  const blTanks = new Map();
  for (const b of bls) {
    const k = s(b.blNo).toUpperCase(); if (!k) continue;
    const set = blTanks.get(k) || new Set();
    for (const c of String(b.container_containerNo).toUpperCase().match(TANK_RE) || []) set.add(c);
    blTanks.set(k, set);
  }

  // invoices: charge rows (C) and container rows (D), grouped by invoice and charge
  const byInv = new Map();
  for (const r of inv) {
    const k = r.invoiceId ?? r.invoiceNo; let e = byInv.get(k);
    if (!e) byInv.set(k, e = { no: s(r.invoiceNo), date: day(r.invoiceDate), v: r.voucherCode, bl: "", job: "", cn: new Set(), c: new Map(), d: [], co: "", parent: null });
    if (!e.date) e.date = day(r.invoiceDate);
    if (!e.co && s(r.companyName)) e.co = s(r.companyName); if (!e.parent && r.parentInvoiceDate) e.parent = day(r.parentInvoiceDate);
    if (s(r.blNo)) e.bl = s(r.blNo); if (r.jobNo != null && String(r.jobNo).trim()) e.job = String(r.jobNo).trim();
    for (const c of String(r.containerNos ?? "").toUpperCase().match(TANK_RE) || []) e.cn.add(c);   // the invoice's tank list
    if (r.recordType === "H") continue;
    const ch = normCharge(r.chargeName) || "(NO CHARGE NAME)";
    if (r.recordType === "C") { const x = e.c.get(ch) || { amt: 0, qty: 0 }; x.amt += r.chargeTotalAmountHc ?? 0; x.qty += r.chargeQuantity ?? 0; e.c.set(ch, x); }
    else { const c = s(r.detailContainerNo).toUpperCase(); if (c) e.d.push({ ch, c, amt: r.detailAmountHc }); }
  }
  const unassigned = { rev: 0, cost: 0, lines: 0 }, unBy = new Map();   // unBy: "voucher|charge" -> amount
  const noTank = [];   // [date, kind, voucher, invoice no, charge, amount, how, BL / job, "n" (no tank in SARFD)]
  let exact = 0, split = 0;
  for (const e of byInv.values()) {
    if (!e.date) continue;
    const kind = TANK_VOUCHERS[e.v], sign = e.v === "CN" ? -1 : 1, ref = e.bl || e.job;
    if (kind === "rev" && e.date >= TANK_RULES_FROM) {   // same revenue as Performance from 2026
      if (e.co && !keepCompany(e.co, e.date)) continue;
      if (e.v === "CN" && e.parent && e.parent < TANK_RULES_FROM) continue;
    }
    const put = (c, ch, amt, how) => { tank(c).lines.push([e.date, kind, e.v, e.no, ch, r2(sign * amt), how, ref]); how === "e" ? exact++ : split++; };
    // charges with container rows but no charge row (container-wise invoices) count from the container rows
    const charges = new Map(e.c);
    for (const d of e.d) if (!charges.has(d.ch)) charges.set(d.ch, { amt: null, qty: 0 });
    for (const [ch, x] of charges) {
      const dRows = e.d.filter((d) => d.ch === ch);
      const dSum = dRows.reduce((a, d) => a + (d.amt ?? 0), 0);
      if (dRows.length && dRows.every((d) => d.amt != null) && (x.amt == null || Math.abs(dSum - x.amt) < 0.05)) {
        for (const d of dRows) put(d.c, ch, d.amt, "e");
        continue;
      }
      const amt = x.amt ?? dSum; if (!amt) continue;
      const list = [...new Set((dRows.length ? dRows : e.d).map((d) => d.c))];
      const ts = list.length ? list : e.cn.size ? [...e.cn] : [...(blTanks.get(e.bl.toUpperCase()) || [])];
      if (!ts.length) {
        unassigned[kind] += sign * amt; unassigned.lines++; unBy.set(`${e.v}|${ch}`, (unBy.get(`${e.v}|${ch}`) || 0) + sign * amt);
        noTank.push([e.date, kind, e.v, e.no, ch, r2(sign * amt), "e", ref, "n"]);
        continue;
      }
      const how = ts.length === 1 || x.qty === ts.length ? "e" : "s";
      for (const c of ts) put(c, ch, amt / ts.length, how);
    }
  }
  // tanks whose latest movement is OFF HIRE are back with the lessor: shown in their own section at the bottom
  // (user, 25 Nov 2026; before that they were left out), their revenue / cost counted in the Grand Total
  const isOff = (t) => t.moves.length && t.moves[t.moves.length - 1][2] === "off";
  const offHire = [...tanks.values()].filter(isOff).length;
  const out = [...tanks.values()].filter((t) => t.moves.length || t.lines.length);
  for (const t of out) if (isOff(t)) t.off = 1;
  noTank.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  for (const t of out) t.lines.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  // Repeated text (activity, location, agent, charge, BL / job) goes into one word list and rows carry its index,
  // so the response stays under Vercel's 4.5 MB limit; the page expands it back (tuExpand in index.html).
  const words = [], wordIx = new Map();
  const w = (v) => { let i = wordIx.get(v); if (i === undefined) { i = words.length; words.push(v); wordIx.set(v, i); } return i; };
  for (const t of out) {
    t.moves = t.moves.map(([d, a, st, loc, ag, ts, pol, pod]) => [d, w(a), st[0], w(loc), w(ag), w(ts), w(pol), w(pod)]);   // state: i(dle) w(orking: utilised) o(ff)
    t.lines = t.lines.map(([d, k, v, no, ch, amt, how, ref]) => [d, k === "rev" ? 1 : 0, v, no, w(ch), amt, how === "e" ? 1 : 0, w(ref)]);
  }
  const noTankOut = noTank.map(([d, k, v, no, ch, amt, how, ref, why]) => [d, k === "rev" ? 1 : 0, v, no, w(ch), amt, how === "e" ? 1 : 0, w(ref), why]);
  const top = [...unBy].sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, 15).map(([k, v]) => [...k.split("|"), r2(v)]);
  return { words, tanks: out, noTank: noTankOut, unassigned: { rev: r2(unassigned.rev), cost: r2(unassigned.cost), lines: unassigned.lines, top },
           assigned: { exact, split }, offHire, lastSync, generatedAt: new Date().toISOString() };
}

async function tankStatusDataset() {
  if (g._sarTanks && Date.now() - g._sarTanks.at < TTL_MS) return g._sarTanks.data;
  const data = (async () => {
    const db = await getDb();
    const syncs = await Promise.all(TANK_SYNC_TABLES.map((table) =>
      db.collection("sarfdSyncHistory").findOne(
        { table, status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } },
        { sort: { startedAt: -1 }, projection: { startedAt: 1 } })));
    const times = syncs.map((x) => (x?.startedAt ? new Date(x.startedAt).toISOString() : null));
    const lastSync = times.filter(Boolean).sort().pop() || null;
    const key = createHash("sha1").update(`${TANK_SNAPSHOT_ID}|${times.join("|")}`).digest("hex");

    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: TANK_SNAPSHOT_ID });
    if (snap?.key === key) return JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));

    const payload = await buildTankStatus(db, lastSync);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: TANK_SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    return payload;
  })();
  g._sarTanks = { at: Date.now(), data };
  data.catch(() => { g._sarTanks = undefined; });
  return data;
}

// ---------------------------------------------------------------- Tank Deployment dataset
// One row per export BL (tblBL, header rows "H") with its tanks (detail rows "D", container_containerNo).
// Same rules as the Syscon "BL Register - Dump" pivot it replaces: SAR Global PTE Ltd BLs (plus the old company's
// January 2026 BLs), month from the
// HBL date, tanks = the BL's live container list. Checked BL by BL against the dump (Feb–Sep 2026).

const DEPLOY_COMPANIES = ["SAR Global PTE Ltd"];
const DEPLOY_SNAPSHOT_ID = "deploy-v4";
const unEntity = (v) => s(v).replace(/&amp;/gi, "&").replace(/\s+/g, " ").trim();

async function buildDeploy(db, lastSync, parties) {
  const bl = db.collection("tblBL");
  const [heads, tanks] = await Promise.all([
    bl.find({ recordType: "H", companyName: { $in: [...DEPLOY_COMPANIES, OLD_COMPANY] }, deletedNo: { $exists: false } },
      { projection: { _id: 0, companyName: 1, blId: 1, hblNo: 1, blNo: 1, hblDate: 1, blDate: 1, shipperName: 1, consigneeName: 1, plrAgentName: 1, polAgentName: 1,
                      podAgentName: 1, plrName: 1, polName: 1, podName: 1, fpdName: 1, exportJobNo: 1, cargoTypeName: 1, commodity: 1 } }).toArray(),
    bl.aggregate([
      { $match: { recordType: "D", companyName: { $in: [...DEPLOY_COMPANIES, OLD_COMPANY] }, container_containerNo: { $nin: [null, ""] }, container_deletedNo: { $exists: false } } },
      { $group: { _id: "$blId", tanks: { $addToSet: "$container_containerNo" } } },
    ]).toArray(),
  ]);
  const byBl = new Map(tanks.map((t) => [t._id, [...new Set(t.tanks.map((c) => s(c).toUpperCase()))].sort()]));
  const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
  const bls = [];
  for (const h of heads) {
    const date = day(h.hblDate || h.blDate); if (!date) continue;
    if (!DEPLOY_COMPANIES.includes(h.companyName) && !(h.companyName === OLD_COMPANY && OLD_COMPANY_MONTHS.includes(date.slice(0, 7)))) continue;
    const list = byBl.get(h.blId) || [];
    bls.push({ bl: s(h.hblNo || h.blNo), date, shipper: parties.name("shipper", h.shipperName) || "(No shipper)", consignee: unEntity(h.consigneeName),
               plrAgent: unEntity(h.plrAgentName) || "(No PLR agent)", polAgent: unEntity(h.polAgentName), podAgent: unEntity(h.podAgentName),
               plr: s(h.plrName), pol: s(h.polName), pod: s(h.podName), fpd: s(h.fpdName), job: s(h.exportJobNo), cargo: s(h.cargoTypeName),
               commodity: s(h.commodity).slice(0, 120), tanks: list });
  }
  bls.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.bl.localeCompare(b.bl)));
  return { bls, lastSync, dataTo: bls[0]?.date || null, generatedAt: new Date().toISOString() };
}

async function deployDataset() {
  if (g._sarDeploy && Date.now() - g._sarDeploy.at < TTL_MS) return g._sarDeploy.data;
  const data = (async () => {
    const db = await getDb();
    const last = await db.collection("sarfdSyncHistory").findOne(
      { table: "tblBL", status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } },
      { sort: { startedAt: -1 }, projection: { startedAt: 1 } });
    const lastSync = last?.startedAt ? new Date(last.startedAt).toISOString() : null;
    const parties = await loadParties(db);
    const key = createHash("sha1").update(`${DEPLOY_SNAPSHOT_ID}|${lastSync}|${parties.key}`).digest("hex");
    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: DEPLOY_SNAPSHOT_ID });
    if (snap?.key === key) return JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));
    const payload = await buildDeploy(db, lastSync, parties);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: DEPLOY_SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    return payload;
  })();
  g._sarDeploy = { at: Date.now(), data };
  data.catch(() => { g._sarDeploy = undefined; });
  return data;
}

// ---------------------------------------------------------------- Quotation Register
// Same columns as the Syscon "Quotation Register" report, built only from SARFD tables synced to MongoDB
// (checked against that report: every SAR Global quotation matches field for field).
//   tblRateRequest  H rows = one per quotation (dates, parties, ports, free days / detention rates, cargo, created by)
//                   C rows = charge lines  -> Buy Amount = Σ charge_buyTotalAmount, Sell Amount = Σ charge_sellTotalAmount
//                   Q rows = tank lines    -> Container Quantity = Σ qty_quantity
//   tblJob          Job No = every job whose rateRequestNo is the quotation (comma separated)

const QUOT_COMPANIES = ["SAR Global PTE Ltd"];   // plus the old company's quotations in OLD_COMPANY_MONTHS (Jan-26), as in Sales / Tank Deployment
const QUOT_SNAPSHOT_ID = "quotations-v6";
// Shipper / customer spellings → one name, from the "Shipper/Customer Mapping" sheet, loaded into partyMappings by
// sarfd_sync.py. Documents are keyed "shipper|KEY" / "customer|KEY" (keep partyKey in step with party_key() there).
const partyKey = (v) => unEntity(v).toUpperCase();
// name(kind, v): the sheet's Actual Name for that spelling (kind = shipper | customer | agent), in proper case;
// key: changes whenever the sheet does, so each page's snapshot is rebuilt
async function loadParties(db) {
  const list = await db.collection("partyMappings").find({}, { projection: { name: 1 } }).toArray();
  const nameOf = new Map(list.map((p) => [p._id, s(p.name)]));
  return {
    key: createHash("sha1").update(list.map((p) => `${p._id}=${p.name}`).sort().join("|")).digest("hex"),
    name: (kind, v) => { const n = unEntity(v); return properName(nameOf.get(`${kind}|${partyKey(n)}`) || n); },
  };
}
const CARGO_SHORT = { HAZARDOUS: "HAZ", GENERAL: "GEN" };

async function buildQuotations(db, lastSync, parties) {
  const party = parties.name;
  const rr = db.collection("tblRateRequest");
  const match = { companyName: { $in: [...QUOT_COMPANIES, OLD_COMPANY] } };
  const [heads, money, qty] = await Promise.all([
    rr.find({ ...match, recordType: "H" }, { projection: { _id: 0, companyName: 1, rateRequestNo: 1, rateRequestDate: 1, validityTo: 1,
      originFreeDays: 1, originDemurrageFreeDays: 1, originDemurrageRate: 1, destinationFreeDays: 1, destinationDemurrageFreeDays: 1,
      destinationDemurrageRate: 1, customerName: 1, salesExecutiveName: 1, shipperName: 1, consigneeName: 1, expectedSailDate: 1,
      plrName: 1, polName: 1, podName: 1, fpdName: 1, cargoTypeName: 1, commodity: 1, noOfPackages: 1, packageName: 1, cargoWt: 1,
      createdByName: 1 } }).toArray(),
    rr.aggregate([{ $match: { ...match, recordType: "C" } },
      { $group: { _id: "$rateRequestNo", buy: { $sum: { $ifNull: ["$charge_buyTotalAmount", 0] } }, sell: { $sum: { $ifNull: ["$charge_sellTotalAmount", 0] } } } }]).toArray(),
    rr.aggregate([{ $match: { ...match, recordType: "Q" } },
      { $group: { _id: "$rateRequestNo", n: { $sum: { $ifNull: ["$qty_quantity", 0] } },
        sizes: { $addToSet: "$qty_sizeName" }, types: { $addToSet: "$qty_typeName" }, tankTypes: { $addToSet: "$qty_tankTypeName" } } }]).toArray(),
  ]);
  const nos = heads.map((h) => h.rateRequestNo);
  const jobs = await db.collection("tblJob").aggregate([
    { $match: { rateRequestNo: { $in: nos }, jobNo: { $nin: [null, ""] } } },
    { $group: { _id: "$rateRequestNo", jobs: { $addToSet: "$jobNo" } } }]).toArray();
  const byMoney = new Map(money.map((m) => [m._id, m])), byQty = new Map(qty.map((q) => [q._id, q])), byJob = new Map(jobs.map((j) => [j._id, j.jobs.sort()]));
  const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
  const num = (v) => (v == null || v === "" ? null : Number(v));
  const round2 = (v) => Math.round(v * 100) / 100;
  const list = (vs) => [...new Set((vs || []).map(s).filter(Boolean))].sort().join(", ");   // container line values, e.g. "20, 40"
  const quotes = [];
  for (const h of heads) {
    const date = day(h.rateRequestDate); if (!date) continue;
    if (h.companyName === OLD_COMPANY && !OLD_COMPANY_MONTHS.includes(date.slice(0, 7))) continue;
    const m = byMoney.get(h.rateRequestNo) || { buy: 0, sell: 0 }, q = byQty.get(h.rateRequestNo) || {}, cargo = s(h.cargoTypeName);
    quotes.push({ no: s(h.rateRequestNo), date, validity: day(h.validityTo), jobs: byJob.get(h.rateRequestNo) || [],
      oFree: num(h.originFreeDays ?? h.originDemurrageFreeDays), oRate: num(h.originDemurrageRate),
      dFree: num(h.destinationFreeDays ?? h.destinationDemurrageFreeDays), dRate: num(h.destinationDemurrageRate),
      customer: party("customer", h.customerName), salesExec: unEntity(h.salesExecutiveName), shipper: party("shipper", h.shipperName), consignee: unEntity(h.consigneeName),
      sailing: day(h.expectedSailDate), plr: s(h.plrName), pol: s(h.polName), pod: s(h.podName), fpd: s(h.fpdName),
      cargo: CARGO_SHORT[cargo.toUpperCase()] || cargo, commodity: s(h.commodity), packages: num(h.noOfPackages) || 0, packageType: s(h.packageName),
      grossWt: num(h.cargoWt) || 0, tanks: q.n || 0,
      tankSize: list(q.sizes), tankKind: list(q.types), tankType: list(q.tankTypes), buy: round2(m.buy), sell: round2(m.sell), profit: round2(m.sell - m.buy),
      createdBy: s(h.createdByName) });
  }
  quotes.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : b.no.localeCompare(a.no)));
  return { quotes, lastSync, dataTo: quotes[0]?.date || null, generatedAt: new Date().toISOString() };
}

async function quotationsDataset() {
  if (g._sarQuot && Date.now() - g._sarQuot.at < TTL_MS) return g._sarQuot.data;
  const data = (async () => {
    const db = await getDb();
    const lastOf = (table) => db.collection("sarfdSyncHistory").findOne(
      { table, status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } }, { sort: { startedAt: -1 }, projection: { startedAt: 1 } });
    const [rq, job, parties] = await Promise.all([lastOf("tblRateRequest"), lastOf("tblJob"), loadParties(db)]);
    const iso = (x) => (x?.startedAt ? new Date(x.startedAt).toISOString() : null);
    const lastSync = iso(rq);
    const key = createHash("sha1").update(`${QUOT_SNAPSHOT_ID}|${lastSync}|${iso(job)}|${parties.key}`).digest("hex");
    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: QUOT_SNAPSHOT_ID });
    if (snap?.key === key) return JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));
    const payload = await buildQuotations(db, lastSync, parties);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: QUOT_SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    return payload;
  })();
  g._sarQuot = { at: Date.now(), data };
  data.catch(() => { g._sarQuot = undefined; });
  return data;
}

// ---------------------------------------------------------------- Finance Recovery (AR / AP outstanding)
// Same structure as the Syscon "Invoice Outstanding" report, built from SARFD (checked invoice by invoice:
// invoice and adjusted amounts match for every open invoice SARFD holds):
//   receivable  = SAR Global sales invoices (PSI, SLI, SDI, MRI) minus receipts, credit notes and journals
//                 allocated to the invoice number (tblVoucher detail rows)
//   payable     = SAR Global purchase invoices (PI, PICI, GP, SDPI) minus payments and journals allocated to
//                 the vendor invoice number; one vendor invoice can cover several purchase invoices
//   due date    = tblInvoice.dueDate, else invoice date + credit period
//   on account  = receipts (AR) / payments (AP) and credit notes not allocated to any invoice, per party;
//                 admins can enter the figure per party until SARFD carries all receipts and payments
// Receipts and payments in SARFD lag the invoices, so recent settlements may be missing.

const FIN_COMPANIES = ["SAR Global PTE Ltd", OLD_COMPANY];   // each item is tagged co: "global" | "old"; the page filters by company
const finCo = (name) => (name === OLD_COMPANY ? "old" : "global");
const AR_VOUCHERS = ["PSI", "SLI", "SDI", "MRI"];
const AP_VOUCHERS = ["PI", "PICI", "GP", "SDPI"];
const SETTLEMENTS = ["BANK RECEIPT", "BANK PAYMENT", "JOURNAL VOUCHER", "CONTRA VOUCHER", "Principle Credit Note"];
const FIN_SNAPSHOT_ID = "finance-v7";
// SAR Global invoices whose payment was received in SAR LOGISOLUTIONS PTE. LTD. (not in SARFD): shown as settled (user, 2 Dec 2026)
const PAID_IN_OLD_COMPANY = new Set([
  "SISARSN2600015", "SISARSN2600080", "SISARSN2600094", "SISARSN2600149",   // Worldwide Logistics Co., Ltd
  "SLSARSN2600013",                                                         // Katoen Natie Tank Operations Pte Ltd
]);

async function buildFinance(db, lastSync, parties) {
  const [heads, allocs, onAcc] = await Promise.all([
    db.collection("tblInvoice").find(
      { recordType: "H", companyName: { $in: FIN_COMPANIES }, voucherCode: { $in: [...AR_VOUCHERS, ...AP_VOUCHERS] }, invoiceNo: { $not: /^PRO/i } },
      { projection: { _id: 0, companyName: 1, invoiceNo: 1, invoiceDate: 1, dueDate: 1, creditPeriod: 1, voucherCode: 1, billingPartyName: 1, vendorInvoiceNo: 1,
                      vendorInvoiceDate: 1, totalInvoiceAmount: 1, invoiceAmount: 1, currencyCode: 1, blNo: 1, jobNo: 1 } }).toArray(),
    db.collection("tblVoucher").find(
      { recordType: "D", voucherTypeName: { $in: SETTLEMENTS }, $or: [{ deletedNo: { $exists: false } }, { deletedNo: 0 }],
        $and: [{ $or: [{ detailInvoiceNo: { $nin: [null, ""] } }, { detailVendorInvoiceNo: { $nin: [null, ""] } }] }] },
      { projection: { _id: 0, detailInvoiceNo: 1, detailVendorInvoiceNo: 1, detailCreditAmount: 1, detailDebitAmount: 1 } }).toArray(),
    // money not allocated to an invoice: voucher amount less what its detail lines allocate
    db.collection("tblVoucher").aggregate([
      { $match: { companyName: { $in: FIN_COMPANIES }, voucherTypeName: { $in: ["BANK RECEIPT", "BANK PAYMENT", "Principle Credit Note"] },
                  recordType: { $in: ["H", "D"] }, $or: [{ deletedNo: { $exists: false } }, { deletedNo: 0 }, { voucherTypeName: "Principle Credit Note" }] } },
      { $group: { _id: "$voucherNo", company: { $first: "$companyName" }, type: { $first: "$voucherTypeName" }, party: { $first: "$partyName" }, date: { $first: "$voucherDate" },
                  ref: { $first: "$referenceNo" }, narration: { $first: "$narration" },
                  amount: { $max: { $cond: [{ $eq: ["$recordType", "H"] }, "$voucherAmount", 0] } },
                  allocated: { $sum: { $cond: [{ $and: [{ $eq: ["$recordType", "D"] }, { $gt: [{ $strLenCP: { $ifNull: ["$detailInvoiceNo", ""] } }, 0] }] },
                                               { $add: [{ $ifNull: ["$detailCreditAmount", 0] }, { $ifNull: ["$detailDebitAmount", 0] }] }, 0] } } } },
    ]).toArray(),
  ]);
  const key = (v) => s(v).toUpperCase();
  const settled = new Map();       // invoice / vendor invoice number -> amount settled
  for (const a of allocs) {
    const amt = (a.detailCreditAmount || 0) + (a.detailDebitAmount || 0);
    for (const k of new Set([key(a.detailInvoiceNo), key(a.detailVendorInvoiceNo)])) if (k) settled.set(k, (settled.get(k) || 0) + amt);
  }
  const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
  const addDaysIso = (d, n) => { const x = new Date(d + "T00:00:00Z"); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
  const docs = [];
  // payables: settle purchase invoices sharing one vendor invoice number in date order
  const apGroups = new Map();
  for (const h of heads) {
    const date = day(h.invoiceDate); if (!date) continue;
    const ar = AR_VOUCHERS.includes(h.voucherCode);
    const amount = Math.round((h.totalInvoiceAmount ?? h.invoiceAmount ?? 0) * 100) / 100;
    const due = day(h.dueDate) || addDaysIso(date, Number(h.creditPeriod) || 0);
    const doc = { co: finCo(h.companyName), side: ar ? "ar" : "ap", party: parties.name("agent", h.billingPartyName) || "(No party)", invoiceNo: s(h.invoiceNo), ref: ar ? s(h.invoiceNo) : s(h.vendorInvoiceNo) || s(h.invoiceNo),
                  date, due, creditPeriod: Number(h.creditPeriod) || 0, voucher: h.voucherCode, currency: s(h.currencyCode) || "USD", amount, adjusted: 0,
                  bl: s(h.blNo), job: s(h.jobNo) };
    if (ar) { doc.adjusted = PAID_IN_OLD_COMPANY.has(key(h.invoiceNo)) ? amount : Math.min(amount, settled.get(key(h.invoiceNo)) || 0); docs.push(doc); }
    else { const k = key(h.vendorInvoiceNo) || key(h.invoiceNo); if (!apGroups.has(k)) apGroups.set(k, []); apGroups.get(k).push(doc); }
  }
  for (const [k, group] of apGroups) {
    let left = settled.get(k) || 0;
    for (const d of group.sort((a, b) => a.date.localeCompare(b.date) || a.invoiceNo.localeCompare(b.invoiceNo))) {
      d.adjusted = Math.min(d.amount, Math.max(0, left)); left -= d.adjusted; docs.push(d);
    }
  }
  const open = [];
  for (const d of docs) {
    const out = Math.round((d.amount - d.adjusted) * 100) / 100;
    if (Math.abs(out) < 0.01) continue;
    d.adjusted = Math.round(d.adjusted * 100) / 100;
    d.outstanding = d.side === "ap" ? -out : out;     // payables negative, as in the Syscon report
    open.push(d);
  }
  open.sort((a, b) => a.party.localeCompare(b.party) || a.date.localeCompare(b.date));
  // on account per party: receipts and credit notes reduce receivables; payments reduce payables
  const onAccount = { ar: {}, ap: {} }, onAccountOld = { ar: {}, ap: {} }, onAccountDocs = [];   // SAR Global / old company
  for (const v of onAcc) {
    const left = Math.round(((v.amount || 0) - (v.allocated || 0)) * 100) / 100;
    const party = parties.name("agent", v.party);
    if (left < 0.01 || !party) continue;
    const side = v.type === "BANK PAYMENT" ? "ap" : "ar", co = finCo(v.company), bucket = co === "old" ? onAccountOld : onAccount;
    bucket[side][party] = Math.round(((bucket[side][party] || 0) + left) * 100) / 100;
    onAccountDocs.push({ co, side, party, voucherNo: s(v._id), type: s(v.type), date: day(v.date), ref: s(v.ref), narration: s(v.narration).slice(0, 160),
                         amount: Math.round((v.amount || 0) * 100) / 100, allocated: Math.round((v.allocated || 0) * 100) / 100, onAccount: left });
  }
  const dataTo = heads.reduce((mx, h) => { const d = day(h.invoiceDate); return d && d > mx ? d : mx; }, "");
  return { docs: open, onAccount, onAccountOld, onAccountDocs, lastSync, dataTo: dataTo || null, generatedAt: new Date().toISOString() };
}

async function financeDataset() {
  if (g._sarFin && Date.now() - g._sarFin.at < TTL_MS) return g._sarFin.data;
  const data = (async () => {
    const db = await getDb();
    const syncs = await Promise.all(["tblInvoice", "tblVoucher"].map((table) => db.collection("sarfdSyncHistory").findOne(
      { table, status: { $in: ["success", "warning"] }, rowsInserted: { $gt: 0 } }, { sort: { startedAt: -1 }, projection: { startedAt: 1 } })));
    const times = syncs.map((x) => (x?.startedAt ? new Date(x.startedAt).toISOString() : null));
    const lastSync = times.filter(Boolean).sort().pop() || null;
    const parties = await loadParties(db);
    const key = createHash("sha1").update(`${FIN_SNAPSHOT_ID}|${times.join("|")}|${parties.key}`).digest("hex");
    const cache = db.collection("dashboardCache");
    const snap = await cache.findOne({ _id: FIN_SNAPSHOT_ID });
    if (snap?.key === key) return JSON.parse(gunzipSync(snap.gz.buffer).toString("utf8"));
    const payload = await buildFinance(db, lastSync, parties);
    const gz = new Binary(gzipSync(Buffer.from(JSON.stringify(payload))));
    await cache.replaceOne({ _id: FIN_SNAPSHOT_ID }, { key, gz, builtAt: new Date() }, { upsert: true });
    return payload;
  })();
  g._sarFin = { at: Date.now(), data };
  data.catch(() => { g._sarFin = undefined; });
  return data;
}

// Remarks per party ("Will settle in SOA" ...), typed by admins; one per side + party.
async function financeRemarks() {
  const db = await getDb();
  return db.collection("financeRemarks").find({}, { projection: { _id: 0 } }).toArray();
}
async function saveFinanceRemark(body, user) {
  requireAdmin(user);
  const side = body.side === "ap" ? "ap" : body.side === "ar" ? "ar" : null;
  const party = s(body.party);
  if (!side || !party) throw new HttpError(400, "side and party are required");
  const db = await getDb(), col = db.collection("financeRemarks");
  const id = `${side}|${party.toUpperCase()}`;
  const set = { side, party, updatedAt: new Date(), updatedBy: user.email }, unset = {};
  if ("remark" in body) { const r = s(body.remark).slice(0, 500); if (r) set.remark = r; else unset.remark = ""; }
  if ("onAccount" in body) {
    if (body.onAccount === null || body.onAccount === "") { unset.onAccount = ""; unset.onAccountAt = ""; unset.onAccountBy = ""; }
    else {
      const n = Number(body.onAccount);
      if (!Number.isFinite(n) || Math.abs(n) > 1e9) throw new HttpError(400, "onAccount must be a number");
      Object.assign(set, { onAccount: Math.round(Math.abs(n) * 100) / 100, onAccountAt: new Date(), onAccountBy: user.email });
    }
  }
  const update = { $set: set, ...(Object.keys(unset).length ? { $unset: unset } : {}) };
  if ("onAccount" in body) {   // keep the last 50 changes for the On Account detail view
    const before = await col.findOne({ _id: id }, { projection: { onAccount: 1, onAccountAt: 1, onAccountBy: 1, onAccountLog: 1 } });
    const entries = [];
    if (before?.onAccount != null && !before.onAccountLog?.length)   // figure entered before history was kept
      entries.push({ amount: before.onAccount, at: before.onAccountAt || null, by: before.onAccountBy || "" });
    entries.push({ amount: set.onAccount ?? null, at: new Date(), by: user.email });
    update.$push = { onAccountLog: { $each: entries, $slice: -50 } };
  }
  await col.updateOne({ _id: id }, update, { upsert: true });
  const doc = await col.findOne({ _id: id });
  if (!doc.remark && doc.onAccount == null) await col.deleteOne({ _id: id });   // nothing left to keep
  return financeRemarks();
}

// ---------------------------------------------------------------- user management (admins)

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ROLES = ["admin", "finance", "mr", "ops", "viewer"];

function requireAdmin(user) {
  if (user.role !== "admin") throw new HttpError(403, "Only admins can do this", "admin_only");
}

async function listUsers() {
  const db = await getDb();
  const docs = await db.collection("dashboardUsers")
    .find({}, { projection: { _id: 0, email: 1, name: 1, role: 1, disabled: 1, addedAt: 1, addedBy: 1, updatedAt: 1, updatedBy: 1 } })
    .sort({ email: 1 }).toArray();
  const users = docs.map((d) => ({ ...d, role: normRole(d.role), disabled: !!d.disabled }));
  for (const e of list(process.env.ADMIN_EMAILS)) {   // env admins can't be edited here
    const u = users.find((x) => x.email === e);
    if (u) Object.assign(u, { role: "admin", locked: true }); else users.push({ email: e, role: "admin", disabled: false, locked: true });
  }
  return users;
}

async function saveUser(body, user) {
  requireAdmin(user);
  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) throw new HttpError(400, "Enter a valid email address");
  const role = body.role ?? "viewer";
  if (!ROLES.includes(role)) throw new HttpError(400, "Role must be admin, finance, mr, ops or viewer");
  const disabled = !!body.disabled;
  const name = body.name === undefined ? undefined : String(body.name).trim().slice(0, 100);
  if (email === user.email && (role !== "admin" || disabled)) throw new HttpError(400, "You can't remove your own admin access");
  if (list(process.env.ADMIN_EMAILS).includes(email)) throw new HttpError(400, `${email} is set in ADMIN_EMAILS and can only be changed in Vercel`);

  const db = await getDb();
  const users = db.collection("dashboardUsers");
  if (body.create && await users.findOne({ email }, { projection: { _id: 1 } })) {
    throw new HttpError(409, `${email} already has access`);
  }
  const now = new Date();
  await users.updateOne(
    { email },
    { $set: { role, disabled, ...(name !== undefined && { name }), updatedAt: now, updatedBy: user.email },
      $setOnInsert: { email, addedAt: now, addedBy: user.email } },
    { upsert: true },
  );
  return listUsers();
}

/** Import: add new users and update name/role of existing ones. Rows that would lock you out are skipped. */
async function bulkSaveUsers(body, user) {
  requireAdmin(user);
  const rows = Array.isArray(body.users) ? body.users : [];
  if (!rows.length) throw new HttpError(400, "No users to import");
  if (rows.length > 1000) throw new HttpError(400, "At most 1000 users per import");
  const db = await getDb();
  const users = db.collection("dashboardUsers");
  const envAdmins = list(process.env.ADMIN_EMAILS);
  const existing = new Map((await users.find({}, { projection: { _id: 0, email: 1, name: 1, role: 1 } }).toArray()).map((u) => [u.email, u]));
  const result = { added: 0, updated: 0, unchanged: 0, skipped: [] };
  const now = new Date(), seen = new Set();
  for (const r of rows) {
    const email = String(r?.email || "").trim().toLowerCase();
    const name = String(r?.name || "").trim().slice(0, 100);
    const role = String(r?.role || "").trim().toLowerCase();
    const skip = (reason) => result.skipped.push({ email: email || String(r?.email || ""), reason });
    if (!EMAIL_RE.test(email)) { skip("Invalid email"); continue; }
    if (!ROLES.includes(role)) { skip(`Unknown role "${r?.role ?? ""}"`); continue; }
    if (seen.has(email)) { skip("Duplicate in file"); continue; }
    seen.add(email);
    if (envAdmins.includes(email)) { skip("Set in ADMIN_EMAILS"); continue; }
    if (email === user.email && role !== "admin") { skip("Can't remove your own admin access"); continue; }
    const cur = existing.get(email);
    if (cur && normRole(cur.role) === role && (!name || cur.name === name)) { result.unchanged++; continue; }
    await users.updateOne(
      { email },
      { $set: { role, ...(name && { name }), updatedAt: now, updatedBy: user.email },
        $setOnInsert: { email, disabled: false, addedAt: now, addedBy: user.email } },
      { upsert: true },
    );
    cur ? result.updated++ : result.added++;
  }
  return { ...result, users: await listUsers() };
}

async function deleteUser(body, user) {
  requireAdmin(user);
  const email = String(body.email || "").trim().toLowerCase();
  if (email === user.email) throw new HttpError(400, "You can't remove yourself");
  if (list(process.env.ADMIN_EMAILS).includes(email)) throw new HttpError(400, `${email} is set in ADMIN_EMAILS and can only be changed in Vercel`);
  const db = await getDb();
  const { deletedCount } = await db.collection("dashboardUsers").deleteOne({ email });
  if (!deletedCount) throw new HttpError(404, `${email} was not found`);
  return listUsers();
}

// ---------------------------------------------------------------- usage analytics
// One document per sign-in in dashboardLogins: { email, name, at }.

const USAGE_TZ = "Asia/Kolkata";
const USAGE_DAYS = 30;
let loginIndexReady = false;

async function recordLogin(user) {
  const db = await getDb();
  const logins = db.collection("dashboardLogins");
  if (!loginIndexReady) { await logins.createIndex({ at: -1 }).catch(() => {}); loginIndexReady = true; }
  await logins.insertOne({ email: user.email, name: user.name, at: new Date() });
}

async function usageAnalytics(user) {
  requireAdmin(user);
  const db = await getDb();
  const logins = db.collection("dashboardLogins");
  const now = Date.now(), day = 86400000;
  const since = new Date(now - USAGE_DAYS * day);
  const [listed, perUser, perDay] = await Promise.all([
    listUsers(),
    logins.aggregate([
      { $group: { _id: "$email", name: { $last: "$name" }, totalLogins: { $sum: 1 }, lastLogin: { $max: "$at" },
                  logins30: { $sum: { $cond: [{ $gte: ["$at", since] }, 1, 0] } } } },
    ]).toArray(),
    logins.aggregate([
      { $match: { at: { $gte: since } } },
      { $group: { _id: { $dateToString: { format: "%Y-%m-%d", date: "$at", timezone: USAGE_TZ } },
                  logins: { $sum: 1 }, users: { $addToSet: "$email" } } },
    ]).toArray(),
  ]);

  const stats = new Map(perUser.map((d) => [d._id, d]));
  const users = listed.map((u) => {
    const st = stats.get(u.email); stats.delete(u.email);
    return { email: u.email, name: u.name || st?.name || "", role: u.role, disabled: u.disabled,
             totalLogins: st?.totalLogins || 0, logins30: st?.logins30 || 0, lastLogin: st?.lastLogin || null };
  });
  // people who signed in through ALLOWED_DOMAINS or were removed since
  for (const st of stats.values()) {
    users.push({ email: st._id, name: st.name || "", role: "viewer", disabled: false, notListed: true,
                 totalLogins: st.totalLogins, logins30: st.logins30, lastLogin: st.lastLogin });
  }
  users.sort((a, b) => (b.lastLogin ? +new Date(b.lastLogin) : 0) - (a.lastLogin ? +new Date(a.lastLogin) : 0) || a.email.localeCompare(b.email));

  const fmt = new Intl.DateTimeFormat("en-CA", { timeZone: USAGE_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
  const byDay = new Map(perDay.map((d) => [d._id, d]));
  const daily = [];
  for (let i = USAGE_DAYS - 1; i >= 0; i--) {
    const key = fmt.format(new Date(now - i * day));
    daily.push({ date: key, logins: byDay.get(key)?.logins || 0, users: byDay.get(key)?.users.length || 0 });
  }

  const week = now - 7 * day;
  return {
    totalUsers: users.filter((u) => !u.notListed).length,
    activeUsers: users.filter((u) => !u.notListed && !u.disabled).length,
    loggedInLast7Days: users.filter((u) => u.lastLogin && +new Date(u.lastLogin) >= week).length,
    logins30: daily.reduce((n, d) => n + d.logins, 0),
    days: USAGE_DAYS, timezone: USAGE_TZ, daily, users,
  };
}

// ---------------------------------------------------------------- dashboard log
// sarfd_sync.py writes one sarfdSyncHistory row per table per run (and one "(connection check)"
// row when a run stops before loading anything). Admins see the latest runs, newest first.

const SYNC_LOG_RUNS = 40;

async function syncLog(user) {
  requireAdmin(user);
  const db = await getDb();
  const runs = await db.collection("sarfdSyncHistory").aggregate([
    { $sort: { startedAt: 1 } },
    { $group: {
        _id: "$runId", startedAt: { $min: "$startedAt" },
        tables: { $push: { table: "$table", startedAt: "$startedAt", status: "$status", rowsRead: "$rowsRead",
                           rowsInserted: "$rowsInserted", sheetStatus: "$sheetStatus", sheetRows: "$sheetRows",
                           durationMs: "$durationMs", error: "$error", sheetError: "$sheetError" } } } },
    { $sort: { startedAt: -1 } },
    { $limit: SYNC_LOG_RUNS },
  ]).toArray();
  return {
    runs: runs.map((r) => {
      const statuses = r.tables.map((x) => x.status);
      const status = statuses.includes("failed") ? "failed" : statuses.includes("warning") ? "warning" : "success";
      const last = r.tables[r.tables.length - 1];
      const endedAt = last?.startedAt ? new Date(+new Date(last.startedAt) + (last.durationMs || 0)) : null;
      return { runId: r._id, startedAt: r.startedAt, endedAt, status, tables: r.tables,
               rowsRead: r.tables.reduce((n, x) => n + (x.rowsRead || 0), 0) };
    }),
    generatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------- Cleaning Costs (M&R Operations)
// From the "Cleaning Cost Demo" Google Sheet 1WcshgXqvgj8GPBdTGj9dmcYPZYcAoKChSr6HRiyW2Nw, not SARFD (user, 9 Dec 2026).
// sarfd_sync.py copies the sheet into cleaningRates (one document per sheet row); the page builds Country → Location →
// Depot → Product from it. Rows: { row, product, category, casNo, un, class, packingGroup, depot, location, country, cost } (cost as written in the sheet).
const CLEAN_COLL = "cleaningRates";
// Euro costs in the sheet (e.g. "171.30€") are shown in USD at the European Central Bank's latest EUR → USD reference rate
// (user, 9 Dec 2026); the rate is read at most every 12 hours. If it can't be read, the euro amount is shown as written.
const ECB_URL = "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml";
async function eurUsd() {
  if (g._sarEur && Date.now() - g._sarEur.at < 12 * 3600 * 1000) return g._sarEur.v;
  try {
    const r = await fetch(ECB_URL, { signal: AbortSignal.timeout(5000) });
    const xml = await r.text();
    const rate = Number((xml.match(/currency=['"]USD['"]\s+rate=['"]([\d.]+)['"]/) || [])[1]);
    const date = (xml.match(/time=['"](\d{4}-\d{2}-\d{2})['"]/) || [])[1] || null;
    if (!(rate > 0)) throw new Error("no USD rate in the ECB file");
    g._sarEur = { at: Date.now(), v: { rate, date } };
    return g._sarEur.v;
  } catch (e) {
    console.error("ECB rate", e.message);
    return null;
  }
}
// A cost still written in another currency in COST (USD) (e.g. "171.30€") is converted at the rate the sheet itself uses for that
// currency: its RATE USED (per 1 USD) column on the rows already converted (e.g. EUR 0.9206, INR 92.54, AED 3.6725), user 15 Dec 2026.
// Only if the sheet has no rate for euros is the ECB rate used; any other currency with no rate is shown as written.
const CUR_SYM = { "€": "EUR", "₹": "INR", "£": "GBP", "¥": "CNY", RS: "INR", "RS.": "INR", EURO: "EUR", EUROS: "EUR" };
const CUR_RE = /^(€|₹|£|¥|[A-Za-z]{2,5}\.?)?\s*([\d][\d,]*(?:\.\d+)?)\s*(€|₹|£|¥|[A-Za-z]{2,5}\.?)?$/;
function costCurrency(c) {
  const m = String(c || "").trim().match(CUR_RE); if (!m || (m[1] && m[3])) return null;
  const t = (m[1] || m[3] || "").toUpperCase(); if (!t || t === "$" || t === "USD" || t === "US$") return null;
  const cur = CUR_SYM[t] || (/^[A-Z]{3}$/.test(t) ? t : null);
  return cur && cur !== "USD" ? { cur, amount: Number(m[2].replace(/,/g, "")) } : null;
}
async function cleaningDataset() {
  const db = await getDb();
  const docs = await db.collection(CLEAN_COLL).find({}, { projection: { _id: 0, row: 1, product: 1, category: 1, casNo: 1, un: 1, class: 1, packingGroup: 1, depot: 1, location: 1, country: 1, cost: 1, origCurrency: 1, rateUsed: 1, loadedAt: 1 } })
    .sort({ row: 1 }).toArray();
  const loadedAt = docs.reduce((mx, d) => (d.loadedAt && +new Date(d.loadedAt) > mx ? +new Date(d.loadedAt) : mx), 0);
  // the sheet's rate per currency: the one used most often on its converted rows
  const seen = {};
  for (const d of docs) {
    const cur = s(d.origCurrency).toUpperCase(), rate = Number(s(d.rateUsed).replace(/,/g, ""));
    if (/^[A-Z]{3}$/.test(cur) && cur !== "USD" && rate > 0) ((seen[cur] ||= {})[rate] = (seen[cur][rate] || 0) + 1);
  }
  const rates = Object.fromEntries(Object.entries(seen).map(([cur, m]) => [cur, { perUsd: Number(Object.entries(m).sort((a, b) => b[1] - a[1])[0][0]), src: "sheet" }]));
  const need = docs.map((d) => costCurrency(d.cost));
  if (need.some((x) => x?.cur === "EUR") && !rates.EUR) {
    const ecb = await eurUsd();
    if (ecb) rates.EUR = { perUsd: Math.round(1e6 / ecb.rate) / 1e6, src: "ECB", date: ecb.date };
  }
  const rows = docs.map(({ loadedAt: _, origCurrency: __, rateUsed: ___, ...r }, i) => {
    const x = need[i], fx = x && rates[x.cur]; if (!fx) return r;
    return { ...r, cost: (Math.round((x.amount / fx.perUsd) * 100) / 100).toFixed(2), costOrig: r.cost, fx: { cur: x.cur, ...fx } };
  });
  return { rows, loadedAt: loadedAt ? new Date(loadedAt).toISOString() : null, rates };
}

// ---------------------------------------------------------------- Depot tariff (Cleaning Costs → Depot tariff)
// The "DEPOT WISE COSTING" sheet with every cost in USD (user, 23 Dec 2026), uploaded by an admin from the dashboard and kept in
// MongoDB depotTariff, not in this repository (it is public). One document { _id: "current", depots, source, rateNote, uploadedAt, uploadedBy };
// depots: [{ country, city, depot, cur, v: { <charge>: { n } | { text }, with orig = the sheet's own value when it was converted } }].
const TARIFF_KEYS = ["nonhaz", "haz", "sticky", "survey", "lolo", "leak", "gasket", "storage", "free", "t25", "t5", "manhour"];
async function depotTariffDataset() {
  return (await getDb()).collection("depotTariff").findOne({ _id: "current" }, { projection: { _id: 0 } });
}
async function saveDepotTariff(body, user) {
  requireAdmin(user);
  if (!Array.isArray(body.depots) || !body.depots.length || body.depots.length > 500) throw new HttpError(400, "depots must be a list of 1 to 500 depots");
  const t = (v, n) => s(v).slice(0, n);
  const depots = body.depots.map((d) => {
    const v = {};
    for (const k of TARIFF_KEYS) {
      const x = d?.v?.[k]; if (!x || typeof x !== "object") continue;
      const n = Number(x.n), orig = t(x.orig, 200);
      if (x.n !== null && x.n !== "" && Number.isFinite(n) && Math.abs(n) < 1e7) v[k] = { n: Math.round(n * 100) / 100 };
      else if (t(x.text, 300)) v[k] = { text: t(x.text, 300) };
      else continue;
      if (orig) v[k].orig = orig;
    }
    return { country: t(d?.country, 60), city: t(d?.city, 60), depot: t(d?.depot, 100), cur: t(d?.cur, 8), v };
  }).filter((d) => d.depot);
  if (!depots.length) throw new HttpError(400, "No depots found");
  const doc = { depots, source: t(body.source, 200), rateNote: t(body.rateNote, 300), uploadedAt: new Date(), uploadedBy: user.email };
  await (await getDb()).collection("depotTariff").replaceOne({ _id: "current" }, doc, { upsert: true });
  return doc;
}

// ---------------------------------------------------------------- BL movements (Trade Lane Detail)
// Tank movements on one BL, from SARFD tblContainerMovement (export or import BL = the BL), oldest first per tank.
// Rows: [tank, activity, date-time, from, to, vessel, voyage]
async function blMoves(body) {
  const bl = s(body.bl).toUpperCase();
  if (!bl || bl.length > 40) throw new HttpError(400, "bl is required");
  const db = await getDb();
  const rows = await db.collection("tblContainerMovement").find(
    { deletedNo: { $exists: false }, $or: [{ exportBlNo: bl }, { importBlNo: bl }] },
    { projection: { _id: 0, containerNo: 1, activityName: 1, activityDate: 1, fromLocationName: 1, toLocationName: 1, vesselName: 1, voyageNo: 1, containerMovementId: 1 } })
    .sort({ containerNo: 1, activityDate: 1, containerMovementId: 1 }).toArray();
  return rows.map((m) => [s(m.containerNo).toUpperCase(), s(m.activityName), m.activityDate ? new Date(m.activityDate).toISOString().slice(0, 16) : "",
    s(m.fromLocationName), s(m.toLocationName), s(m.vesselName), m.voyageNo == null ? "" : String(m.voyageNo).trim()]);
}

// ---------------------------------------------------------------- request handling

/** Runs one request ({ dataset } or { collection, pipeline }) for a signed-in user. */
export async function runRequest(body, user) {
  if (!body || typeof body !== "object") throw new HttpError(400, "Request body must be JSON");
  // Finance users see only the Finance report, M&R users only M&R Operations (user, 25 Nov 2026)
  const only = SINGLE_REPORT[user.role];
  if (only && !((body.dataset === "me" || only.includes(body.dataset)) && !body.action)) {
    throw new HttpError(403, `Your access is limited to the ${REPORT_NAME[user.role] || "Finance report"}`, "report_only");
  }
  if (body.dataset === "sales" && user.role === "ops") {
    const data = await salesDataset();
    // Total Revenue card (user, 15 Dec 2026): every charge's revenue as one total per day ([amount, credit-note amount]),
    // with no charge, customer or invoice detail
    const revByDay = {};
    for (const l of data.lines) {
      const t = (revByDay[l.date] ||= [0, 0]);
      t[0] += l.amount; if (l.docType === "Credit Note") t[1] += l.amount;
    }
    for (const t of Object.values(revByDay)) { t[0] = Math.round(t[0] * 100) / 100; t[1] = Math.round(t[1] * 100) / 100; }
    return { ...data, lines: data.lines.filter((l) => OPS_BASKET.test(l.basket || "")), revByDay };
  }
  if (body.dataset === "sales") return salesDataset();
  if (body.dataset === "blMoves") return blMoves(body);
  if (body.dataset === "mr") return mrDataset();
  if (body.dataset === "cleaning") return cleaningDataset();
  if (body.dataset === "depotTariff") return depotTariffDataset();
  if (body.action === "saveDepotTariff") return saveDepotTariff(body, user);
  if (body.dataset === "deploy") return deployDataset();
  if (body.dataset === "quotations") return quotationsDataset();
  if (body.dataset === "tanks") return tankStatusDataset();
  if (body.dataset === "invTrend") return invTrendDataset();
  if (body.dataset === "invTrendDay") return invTrendDay(body);
  if (body.dataset === "finance") return financeDataset();
  if (body.dataset === "financeRemarks") return financeRemarks();
  if (body.action === "saveFinanceRemark") return saveFinanceRemark(body, user);
  if (body.dataset === "me") { if (body.login === true) await recordLogin(user).catch((e) => console.error(e)); return user; }
  if (body.dataset === "users") { requireAdmin(user); return listUsers(); }
  if (body.dataset === "usage") return usageAnalytics(user);
  if (body.dataset === "syncLog") return syncLog(user);
  if (body.action === "saveUser") return saveUser(body, user);
  if (body.action === "deleteUser") return deleteUser(body, user);
  if (body.action === "bulkSaveUsers") return bulkSaveUsers(body, user);
  if (body.action) throw new HttpError(400, `Unknown action ${body.action}`);
  if (body.dataset) throw new HttpError(400, `Unknown dataset ${body.dataset}`);
  return aggregate(body.collection, body.pipeline);
}

export function parseBody(req) {
  if (typeof req.body === "string") { try { return JSON.parse(req.body); } catch { throw new HttpError(400, "Invalid JSON"); } }
  return req.body;
}

export function sendError(res, e) {
  const status = e instanceof HttpError ? e.status : 500;
  if (status === 500) console.error(e);
  res.status(status).json({ error: status === 500 && !(e instanceof HttpError) ? "Server error" : e.message, code: e.code });
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method === "GET" && req.query?.config !== undefined) {
      return res.status(200).json({ googleClientId: GOOGLE_CLIENT_ID });
    }
    if (req.method !== "POST") throw new HttpError(405, "Use POST");
    const user = await authenticate(req);
    res.status(200).json(await runRequest(parseBody(req), user));
  } catch (e) {
    sendError(res, e);
  }
}
