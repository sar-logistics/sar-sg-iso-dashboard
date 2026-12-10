/**
 * Indonesia Accounts Receivable → SAR ISO Tank SG dashboard (MongoDB), STAGING.
 *
 * Paste into the Apps Script of the sheet "Accounts Receivable_Indonesia_Destination sheet"
 * (13h5hdA4R-UAQGOVhNMHnlulnWDUukcgfFrFDTZp-TLI): Extensions → Apps Script.
 * It sends every row of the tab "Transactions by Receivable Acco" to /api/id-ar-upload, in parts of 2,000 rows.
 *
 * One-time setup (Project Settings → Script Properties; the values are secrets, never put them in this code):
 *   ID_AR_UPLOAD_KEY  – run makeUploadKey() once; it stores a new key here. Copy the same value into Vercel →
 *                       project → Settings → Environment Variables as ID_AR_UPLOAD_KEY (Preview), then redeploy staging.
 *   VERCEL_BYPASS     – staging is behind Vercel Authentication. In Vercel → project → Settings → Deployment Protection →
 *                       "Protection Bypass for Automation", create a secret and paste it here.
 * Then run pushIndonesiaAR(), or use the "SAR Dashboard" menu that appears when the sheet is opened.
 */

const AR_PUSH = {
  url: 'https://sar-iso-dashboard-wh6b-git-staging-sar-strategy.vercel.app/api/id-ar-upload',
  tab: 'Transactions by Receivable Acco',
  chunk: 2000,
};

function onOpen() {
  SpreadsheetApp.getUi().createMenu('SAR Dashboard')
    .addItem('Push AR to dashboard (staging)', 'pushIndonesiaAR')
    .addToUi();
}

/** Creates the upload key once and stores it in Script Properties (copy it from there into Vercel). */
function makeUploadKey() {
  const props = PropertiesService.getScriptProperties();
  if (props.getProperty('ID_AR_UPLOAD_KEY')) {
    Logger.log('ID_AR_UPLOAD_KEY already exists in Script Properties; delete it there first to make a new one.');
    return;
  }
  const key = Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, '');
  props.setProperty('ID_AR_UPLOAD_KEY', key);
  Logger.log('Created ID_AR_UPLOAD_KEY in Script Properties. Copy it from Project Settings → Script Properties into Vercel.');
}

function pushIndonesiaAR() {
  const props = PropertiesService.getScriptProperties();
  const key = props.getProperty('ID_AR_UPLOAD_KEY');
  const bypass = props.getProperty('VERCEL_BYPASS');
  if (!key) throw new Error('Script Property ID_AR_UPLOAD_KEY is missing: run makeUploadKey() first.');
  if (!bypass) throw new Error('Script Property VERCEL_BYPASS is missing (Vercel → Deployment Protection → Protection Bypass for Automation).');

  const sheet = SpreadsheetApp.getActive().getSheetByName(AR_PUSH.tab);
  if (!sheet) throw new Error('Tab not found: ' + AR_PUSH.tab);
  const lastRow = sheet.getLastRow(), lastCol = sheet.getLastColumn();
  if (lastRow < 2) throw new Error('The tab has no data rows.');
  const header = sheet.getRange(1, 1, 1, lastCol).getDisplayValues()[0];

  const uploadId = Utilities.formatDate(new Date(), 'GMT', "yyyyMMdd'T'HHmmss") + '_' + Utilities.getUuid().slice(0, 8);
  const parts = Math.ceil((lastRow - 1) / AR_PUSH.chunk);
  let result = null;
  for (let p = 1; p <= parts; p++) {
    const startRow = 2 + (p - 1) * AR_PUSH.chunk;
    const n = Math.min(AR_PUSH.chunk, lastRow - startRow + 1);
    const rows = sheet.getRange(startRow, 1, n, lastCol).getDisplayValues();   // as shown in the sheet (dates, 1,700.00)
    result = send_({ uploadId, part: p, parts, startRow, header, rows }, key, bypass);
    Logger.log('Part ' + p + ' of ' + parts + ': ' + result.saved + ' rows saved');
  }
  const msg = 'Indonesia AR pushed to staging: ' + result.total + ' rows (' + parts + ' parts).';
  Logger.log(msg);
  try { SpreadsheetApp.getActive().toast(msg, 'SAR Dashboard', 8); } catch (e) { /* run from the editor */ }
  return result;
}

function send_(payload, key, bypass) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const r = UrlFetchApp.fetch(AR_PUSH.url, {
      method: 'post',
      contentType: 'application/json',
      payload: JSON.stringify(payload),
      headers: { 'x-upload-key': key, 'x-vercel-protection-bypass': bypass },
      muteHttpExceptions: true,
    });
    const code = r.getResponseCode(), text = r.getContentText();
    if (code === 200) return JSON.parse(text);
    if (code >= 500 && attempt < 3) { Utilities.sleep(3000 * attempt); continue; }   // the same part is safe to resend
    throw new Error('Part ' + payload.part + ' failed (HTTP ' + code + '): ' + text.slice(0, 300));
  }
}
