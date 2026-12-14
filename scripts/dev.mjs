import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

const serverProc = spawn(process.execPath, [path.join(root, "server/index.js")], {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env },
});

const viteProc = spawn(process.execPath, [path.join(root, "node_modules/vite/bin/vite.js")], {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env },
});

function shutdown(code = 0) {
  try { serverProc.kill(); } catch {}
  try { viteProc.kill(); } catch {}
  process.exit(code);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));
serverProc.on("exit", (code) => { if (code) shutdown(code); });
viteProc.on("exit", (code) => shutdown(code ?? 0));
