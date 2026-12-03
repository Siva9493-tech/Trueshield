const { analyzeText } = require("./riskEngine");

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at"]);
const RISKY_TLDS = new Set(["zip", "mov", "top", "xyz", "click", "tk", "gq", "ml", "cf", "ga", "work", "support"]);

function invalid(reason) {
  return { category: "url", verdict: "SUSPICIOUS", riskScore: 35, reasons: [reason], disclaimer: "Do not open unknown links." };
}

function inspectUrl(input) {
  let raw = String(input || "").trim();
  if (!raw) return invalid("URL is empty.");
  // Allow "example.com/path" (no scheme) by assuming https; keep real schemes such as javascript: or ftp: intact.
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw) && !/^[^/]+:\d+(\/|$)/.test(raw);
  if (!hasScheme) raw = "https://" + raw.replace(/^\/\//, "");

  let parsed;
  try { parsed = new URL(raw); } catch { return invalid("URL format is invalid or incomplete."); }

  let score = 0;
  const reasons = [];
  const host = parsed.hostname.toLowerCase();

  if (!["http:", "https:"].includes(parsed.protocol)) { score += 50; reasons.push("Non-web URL scheme."); }
  else if (parsed.protocol !== "https:") { score += 15; reasons.push("URL does not use HTTPS."); }
  if (parsed.username || parsed.password) { score += 35; reasons.push("URL contains embedded credentials."); }
  if (host.startsWith("xn--") || host.includes(".xn--")) { score += 20; reasons.push("Internationalized/punycode hostname; check for lookalike domains."); }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) { score += 20; reasons.push("Uses an IP address instead of a familiar domain name."); }
  if (host.split(".").length > 4) { score += 10; reasons.push("Unusually deep subdomain structure."); }
  if (SHORTENERS.has(host)) { score += 15; reasons.push("Link shortener hides the real destination."); }
  const tld = host.split(".").pop();
  if (RISKY_TLDS.has(tld)) { score += 10; reasons.push(`Top-level domain ".${tld}" is frequently abused in scams.`); }
  if (parsed.protocol.startsWith("http") && (raw.match(/@/g) || []).length > 0 && !parsed.username) { score += 10; reasons.push("URL contains an '@' symbol, sometimes used to disguise the destination."); }

  const textSignals = analyzeText(decodeURIComponentSafe(raw).replace(/^https?:\/\//i, "").replace(/[-_./=?&]+/g, " "), "url");
  if (textSignals.riskScore >= 20) { score += 10; reasons.push("URL contains words commonly used in scam lures."); }

  score = Math.min(100, score);
  const verdict = score >= 50 ? "UNSAFE" : score >= 20 ? "SUSPICIOUS" : "SAFE";
  if (!reasons.length) reasons.push("No basic structural warning found. Domain reputation has not been checked.");
  return {
    category: "url", verdict, riskScore: score, hostname: parsed.hostname, reasons,
    disclaimer: "Structural checks only. This prototype does not query live threat-intelligence feeds; a clean result does not guarantee safety."
  };
}

function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

module.exports = { inspectUrl };
