const rules = [
  { re: /\b(share|send|tell|verify)\s+(your\s+)?(otp|one.?time password|pin)\b/i, score: 35, reason: "Message asks for an OTP or PIN." },
  { re: /\b(account|bank|wallet).{0,35}\b(blocked|suspended|closed|hold)\b/i, score: 20, reason: "Account-threat language may be used in phishing." },
  { re: /\b(prize|lottery|won|winner|claim reward|free gift)\b/i, score: 20, reason: "Unexpected prize or reward wording." },
  { re: /\b(urgent|immediately|within \d+ minutes|act now)\b/i, score: 15, reason: "Creates urgency or pressure." },
  { re: /\b(password|upi pin|cvv)\b/i, score: 25, reason: "Requests sensitive credentials." },
  { re: /\b(click|open|visit)\s+(this\s+)?(link|url)\b/i, score: 10, reason: "Encourages opening a link." },
  { re: /\b(kyc|customer care|refund)\b/i, score: 8, reason: "Common themes in impersonation scams; verify independently." }
];

function verdict(score) {
  if (score >= 50) return "UNSAFE";
  if (score >= 20) return "SUSPICIOUS";
  return "SAFE";
}
function analyzeText(text, type = "text") {
  let score = 0, reasons = [];
  for (const rule of rules) if (rule.re.test(text)) { score += rule.score; reasons.push(rule.reason); }
  const urls = text.match(/https?:\/\/[^\s<>"']+/gi) || [];
  if (urls.length) {
    score += 10;
    reasons.push(`${urls.length} URL(s) found; scan each URL separately before opening.`);
  }
  score = Math.min(100, score);
  if (!reasons.length) reasons.push("No configured high-risk wording was detected. This does not prove the content is safe.");
  return {
    category: type, verdict: verdict(score), riskScore: score, reasons,
    indicators: { urlsFound: urls, textLength: text.length },
    disclaimer: "Prototype heuristic result only. It is not a guarantee or a substitute for a trusted security scanner."
  };
}
module.exports = { analyzeText };