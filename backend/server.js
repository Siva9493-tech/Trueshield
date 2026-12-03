require("dotenv").config();
const path = require("path");
const fs = require("fs");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const scanRoutes = require("./routes/scanRoutes");

const app = express();

// FRONTEND_ORIGIN may be a comma-separated list. Local dev URLs are allowed by default.
const origins = (process.env.FRONTEND_ORIGIN || "http://localhost:5173,http://127.0.0.1:5173")
  .split(",").map((s) => s.trim()).filter(Boolean);

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: origins }));
app.use(express.json({ limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false }));

app.get("/api/health", (_req, res) => res.json({ status: "ok", service: "TrueShield Intelligence" }));
app.use("/api/scan", scanRoutes);
app.use("/api", (_req, res) => res.status(404).json({ error: "Unknown API endpoint." }));

// If the frontend has been built (frontend/dist), serve it from this same server -> one URL, no CORS needed.
const dist = path.join(__dirname, "..", "frontend", "dist");
if (fs.existsSync(path.join(dist, "index.html"))) {
  app.use(express.static(dist));
  app.get("*", (_req, res) => res.sendFile(path.join(dist, "index.html")));
}

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  let status = err.status || err.statusCode || 500;
  let message = status >= 500 ? "Internal server error" : err.message;
  if (err.code === "LIMIT_FILE_SIZE") { status = 413; message = `File is too large. Maximum is ${process.env.MAX_FILE_MB || 10} MB.`; }
  else if (err.name === "MulterError") { status = 400; message = "Upload error: " + err.message; }
  else if (err.type === "entity.parse.failed") { status = 400; message = "Request body is not valid JSON."; }
  if (status >= 500) console.error(err);
  res.status(status).json({ error: message });
});

const port = Number(process.env.PORT || 5000);
if (require.main === module) {
  const server = app.listen(port, () => console.log(`TrueShield backend running at http://localhost:${port}`));
  server.on("error", (e) => {
    console.error(e.code === "EADDRINUSE" ? `Port ${port} is already in use. Close the other program or set PORT in backend/.env.` : e.message);
    process.exit(1);
  });
}
module.exports = app;
