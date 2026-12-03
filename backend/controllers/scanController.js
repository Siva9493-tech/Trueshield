const { analyzeText } = require("../services/riskEngine");
const { inspectUrl } = require("../services/urlScanner");
const { inspectFile } = require("../services/fileScanner");

exports.scanText = (req, res) => {
  const { text, type = "sms" } = req.body || {};
  if (typeof text !== "string" || !text.trim()) return res.status(400).json({ error: "Please enter text to scan." });
  if (!["sms", "email"].includes(type)) return res.status(400).json({ error: "Type must be sms or email." });
  res.json(analyzeText(text, type));
};

exports.scanUrl = (req, res) => {
  const { url } = req.body || {};
  if (typeof url !== "string" || !url.trim()) return res.status(400).json({ error: "Please enter a URL." });
  res.json(inspectUrl(url.trim()));
};

exports.scanFile = async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: "Choose a file first." });
    const result = await inspectFile(req.file);
    res.json(result);
  } catch (e) { next(e); }
};