// One-command runner. No packages needed for this file itself.
//   npm run dev   -> installs anything missing, then starts backend (5000) + frontend (5173)
//   npm start     -> installs anything missing, builds the site, serves everything on http://localhost:5000
const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const root = __dirname;
const backend = path.join(root, "backend");
const frontend = path.join(root, "frontend");
const mode = process.argv[2] || "dev";
const dry = process.env.DRY_RUN === "1";
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

const major = Number(process.versions.node.split(".")[0]);
if (major < 18) { console.error(`Node.js 18 or newer is required (you have ${process.versions.node}). Get it from https://nodejs.org`); process.exit(1); }

function run(cwd, args) {
  console.log(`\n> [${path.basename(cwd)}] npm ${args.join(" ")}`);
  if (dry) return;
  const r = spawnSync(npm, args, { cwd, stdio: "inherit", shell: process.platform === "win32" });
  if (r.status !== 0) {
    console.error(`\nFAILED: npm ${args.join(" ")} in ${cwd}\nCheck your internet connection (needed for the first install) and try again.`);
    process.exit(r.status || 1);
  }
}
function ensureInstalled(dir, marker) {
  if (!fs.existsSync(path.join(dir, "node_modules", marker))) run(dir, ["install", "--no-audit", "--no-fund"]);
}
function ensureEnv() {
  const env = path.join(backend, ".env");
  if (!fs.existsSync(env) && !dry) fs.copyFileSync(path.join(backend, ".env.example"), env);
}
function start(cwd, args, label) {
  console.log(`\n> [${label}] npm ${args.join(" ")}`);
  if (dry) return null;
  const child = spawn(npm, args, { cwd, stdio: "inherit", shell: process.platform === "win32" });
  child.on("exit", (code) => { if (code) { console.error(`${label} stopped with code ${code}`); process.exit(code); } });
  return child;
}

ensureEnv();
ensureInstalled(backend, "express");
if (mode === "install") { ensureInstalled(frontend, "vite"); console.log("\nAll dependencies installed."); process.exit(0); }
if (mode === "test") { run(backend, ["test"]); process.exit(0); }
ensureInstalled(frontend, "vite");

if (mode === "start") {
  run(frontend, ["run", "build"]);
  console.log("\n===== Open http://localhost:5000 =====");
  start(backend, ["start"], "backend");
} else {
  const kids = [start(backend, ["run", "dev"], "backend"), start(frontend, ["run", "dev"], "frontend")].filter(Boolean);
  console.log("\n===== Open http://localhost:5173  (Ctrl+C stops both) =====");
  const stop = () => { kids.forEach((k) => { try { k.kill(); } catch {} }); process.exit(0); };
  process.on("SIGINT", stop); process.on("SIGTERM", stop);
}
