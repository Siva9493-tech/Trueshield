const path = require("path");
const { analyzeText } = require("./riskEngine");
const { inspectUrl } = require("./urlScanner");

// Heavy parsers are loaded lazily so one missing/broken package cannot stop the whole server,
// and so the pure logic below can be unit-tested without them.
const lazy = (name) => { let m; return () => (m ??= require(name)); };
const getPdfParse = lazy("pdf-parse/lib/pdf-parse.js"); // avoids pdf-parse's index.js debug-mode bug
const getMammoth = lazy("mammoth");
const getAdmZip = lazy("adm-zip");
const getTesseract = lazy("tesseract.js");

const allowed = new Set([".txt", ".pdf", ".docx", ".jpg", ".jpeg", ".png", ".webp", ".apk"]);
const MAX_TEXT = 500000;
const MAX_MANIFEST_BYTES = 5 * 1024 * 1024;

function magicType(buf) {
  if (buf.length >= 5 && buf.slice(0, 5).toString("latin1") === "%PDF-") return "pdf";
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) return "zip";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "jpeg";
  if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) return "png";
  if (buf.length >= 12 && buf.slice(0, 4).toString("latin1") === "RIFF" && buf.slice(8, 12).toString("latin1") === "WEBP") return "webp";
  return "unknown";
}

function verdictFor(score) { return score >= 50 ? "UNSAFE" : score >= 20 ? "SUSPICIOUS" : "SAFE"; }

function combine(parts, category) {
  const score = Math.min(100, Math.max(0, ...parts.map((p) => p.riskScore || 0)));
  const reasons = [...new Set(parts.flatMap((p) => p.reasons || []))];
  return {
    category, verdict: verdictFor(score), riskScore: score,
    reasons: reasons.length ? reasons : ["No configured risk indicators found; this is not proof of safety."]
  };
}

const bad = (category, riskScore, reason) => ({ category, verdict: verdictFor(riskScore), riskScore, reasons: [reason] });

async function inspectFile(file) {
  const name = file.originalname || "";
  const ext = path.extname(name).toLowerCase();
  if (!allowed.has(ext)) return bad("file", 30, "Unsupported file type. Only TXT, PDF, DOCX, JPG, JPEG, PNG, WEBP and APK are accepted.");
  const buf = file.buffer;
  if (!buf || !buf.length) return bad("file", 30, "The file is empty.");
  const type = magicType(buf);

  if (ext === ".apk") return inspectApk(buf);

  if ([".jpg", ".jpeg", ".png", ".webp"].includes(ext)) {
    const expected = ext === ".png" ? "png" : ext === ".webp" ? "webp" : "jpeg";
    if (type !== expected) return bad("image", 35, "File extension and detected content do not match.");
    try {
      const Tesseract = getTesseract();
      const out = await Tesseract.recognize(buf, "eng");
      const text = out.data.text || "";
      const result = analyzeText(text, "image");
      return { ...result, category: "image", extractedTextPreview: text.slice(0, 500) };
    } catch {
      return bad("image", 25, "OCR could not read this image (the OCR engine needs internet on first use to download English language data). Manual review is needed.");
    }
  }

  let text = "";
  try {
    if (ext === ".txt") {
      text = buf.toString("utf8").slice(0, MAX_TEXT);
    } else if (ext === ".pdf") {
      if (type !== "pdf") return bad("pdf", 40, "PDF signature not detected; file may be mislabeled.");
      const data = await getPdfParse()(buf);
      text = (data.text || "").slice(0, MAX_TEXT);
      const raw = buf.toString("latin1");
      const active = [];
      if (/\/JavaScript\b|\/JS\b/.test(raw)) active.push("PDF contains JavaScript.");
      if (/\/Launch\b/.test(raw)) active.push("PDF contains a Launch action (can start programs).");
      if (/\/OpenAction\b|\/AA\b/.test(raw)) active.push("PDF contains an automatic action that runs when opened.");
      if (active.length) {
        const base = analyzeText(text, "pdf");
        const combined = combine([base, { riskScore: Math.min(60, 25 * active.length), reasons: active }], "pdf");
        const urls = extractUrls(text);
        return { ...combined, extractedCharacters: text.length, urlsFound: urls, urlFindings: urls.map(inspectUrl) };
      }
    } else if (ext === ".docx") {
      if (type !== "zip") return bad("document", 40, "DOCX archive signature not detected.");
      const data = await getMammoth().extractRawText({ buffer: buf });
      text = (data.value || "").slice(0, MAX_TEXT);
    }
  } catch {
    return bad(ext.slice(1), 40, "The file could not be parsed (it may be corrupt, encrypted or malformed). Manual review is needed.");
  }

  const base = analyzeText(text, ext.slice(1));
  const urls = extractUrls(text);
  const urlResults = urls.map(inspectUrl);
  const combined = combine([base, ...urlResults], ext.slice(1));
  return { ...combined, extractedCharacters: text.length, urlsFound: urls, urlFindings: urlResults,
    disclaimer: base.disclaimer };
}

function extractUrls(text) {
  return [...new Set(text.match(/https?:\/\/[^\s<>"')]+/gi) || [])].slice(0, 10);
}

const APK_INDICATORS = [
  ["android.permission.SEND_SMS", "Requests SMS sending permission.", 20],
  ["android.permission.READ_SMS", "Requests SMS reading permission.", 20],
  ["android.permission.RECEIVE_SMS", "Requests SMS receiving permission.", 20],
  ["android.permission.BIND_ACCESSIBILITY_SERVICE", "Accessibility service capability found; review why it is needed.", 20],
  ["android.permission.READ_CONTACTS", "Requests contacts access.", 8],
  ["android.permission.RECORD_AUDIO", "Requests microphone access.", 8],
  ["android.permission.REQUEST_INSTALL_PACKAGES", "Can request installation of other apps.", 8],
  ["android.permission.SYSTEM_ALERT_WINDOW", "Can draw over other apps (used in overlay attacks).", 8]
];

// Pure function (no dependencies) so it can be tested directly.
// Android's compiled manifest stores strings as UTF-8 or UTF-16LE, so both encodings are searched.
function analyzeApkContents(entries, manifestBuf) {
  const hay8 = manifestBuf.toString("latin1");
  const hay16 = manifestBuf.toString("utf16le");
  const hay16b = manifestBuf.slice(1).toString("utf16le");
  const found = (s) => hay8.includes(s) || hay16.includes(s) || hay16b.includes(s);
  let score = 0;
  const reasons = [];
  for (const [perm, reason, pts] of APK_INDICATORS) if (found(perm)) { score += pts; reasons.push(reason); }
  if (entries.some((e) => /(^|\/)classes\d*\.dex$/i.test(e))) reasons.push("DEX executable code is present (normal for many Android apps; not proof of malware).");
  score = Math.min(100, score);
  return {
    category: "apk", verdict: verdictFor(score), riskScore: score,
    reasons: reasons.length ? reasons : ["No configured permission indicators found. Full binary manifest parsing and reputation checks are not included."],
    filesInsideArchive: entries.length,
    disclaimer: "Static preliminary checks only. APK was not installed or executed. A SAFE result is not a guarantee."
  };
}

function inspectApk(buf) {
  try {
    if (magicType(buf) !== "zip") return bad("apk", 40, "File does not look like a valid APK (ZIP) archive.");
    const AdmZip = getAdmZip();
    const zip = new AdmZip(buf);
    const entries = zip.getEntries().map((e) => e.entryName);
    const manifestEntry = zip.getEntry("AndroidManifest.xml");
    if (!manifestEntry) return bad("apk", 35, "APK archive has no AndroidManifest.xml.");
    if (manifestEntry.header.size > MAX_MANIFEST_BYTES) return bad("apk", 40, "AndroidManifest.xml is unusually large.");
    return analyzeApkContents(entries, manifestEntry.getData());
  } catch {
    return bad("apk", 40, "Could not safely inspect APK archive structure.");
  }
}

module.exports = { inspectFile, analyzeApkContents, magicType };
