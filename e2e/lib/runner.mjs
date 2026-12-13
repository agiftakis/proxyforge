// The end-to-end runner. Started by e2e/run.mjs once the Node version is checked.
//
// It builds a test copy of the app with the WebView DevTools port enabled (through a
// go build overlay, so main.go is never changed), starts it and a local target server
// with app data redirected to a temp folder, drives the window through each suite,
// and stops everything it started.
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { host, ports, requiredFreePorts, suites } from "../config.mjs";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repo = path.dirname(e2eDir);
const frontend = path.join(repo, "frontend");

let tempDir = null;
const children = []; // { name, child }

function fail(message) {
  console.error(`\nE2E STOPPED: ${message}`);
  stopChildren();
  if (tempDir) console.error(`Logs and screenshots are kept in: ${tempDir}`);
  process.exit(1);
}

function step(message) {
  console.log(`\n== ${message}`);
}

// ---------------------------------------------------------------- checks

if (process.platform !== "win32") fail("The kit drives the Windows WebView2 window, so it runs on Windows only.");

/** Fails if the DevTools port is enabled anywhere in the real build's source. */
function checkNoDebugPortInRealBuild() {
  const skipDirs = new Set([".git", "e2e", "node_modules", "dist", "bin", ".task", ".wails"]);
  const exts = new Set([".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".html", ".yml", ".yaml", ".toml"]);
  const patterns = [/remote-debugging/i, /WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS/];
  const hits = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) walk(full);
      } else if (exts.has(path.extname(entry.name)) && fs.statSync(full).size < 4 << 20) {
        const content = fs.readFileSync(full, "utf8");
        if (patterns.some((p) => p.test(content))) hits.push(path.relative(repo, full));
      }
    }
  };
  walk(repo);
  if (hits.length > 0) {
    fail(`SAFETY CHECK FAILED: the WebView debug port is enabled in the real build. Remove it from: ${hits.join(", ")}`);
  }
  console.log("The real build does not enable the WebView debug port.");
}

/** Fails if the overlay copy of main.go no longer matches main.go apart from its E2E-ONLY lines. */
function checkOverlayMatchesMain() {
  const normalize = (s) => s.replace(/\r\n/g, "\n");
  const main = normalize(fs.readFileSync(path.join(repo, "main.go"), "utf8"));
  const overlay = normalize(fs.readFileSync(path.join(e2eDir, "overlay", "main_debug.go.txt"), "utf8"));
  const stripped = overlay
    .split("\n")
    .filter((line) => !line.includes("E2E-ONLY"))
    .join("\n");
  if (stripped !== main) {
    fail(
      "e2e/overlay/main_debug.go.txt no longer matches main.go. Copy main.go over it again and re-add the two E2E-ONLY lines.",
    );
  }
  const proxyGo = fs.readFileSync(path.join(repo, "proxy.go"), "utf8");
  if (!proxyGo.includes(`"127.0.0.1:${ports.proxy}"`)) {
    fail(`proxy.go no longer listens on 127.0.0.1:${ports.proxy}. Update ports.proxy in e2e/config.mjs.`);
  }
}

/** Reports whether something accepts connections on the port. */
function isListening(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    socket.setTimeout(500);
    socket.once("connect", () => (socket.destroy(), resolve(true)));
    socket.once("timeout", () => (socket.destroy(), resolve(false)));
    socket.once("error", () => resolve(false));
  });
}

/** Reports whether the port can be listened on. */
function canListen(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => resolve(false));
    server.listen(port, host, () => server.close(() => resolve(true)));
  });
}

async function checkPortsFree() {
  for (const port of requiredFreePorts) {
    if ((await isListening(port)) || !(await canListen(port))) {
      fail(
        `Port ${port} is already in use. Close whatever is using it first (the real ProxyForge uses ${ports.proxy}). Nothing was stopped.`,
      );
    }
  }
  console.log(`Ports free: ${requiredFreePorts.join(", ")}`);
}

function checkNodeModules() {
  if (!fs.existsSync(path.join(frontend, "node_modules"))) {
    fail('frontend/node_modules is missing. Run "npm install" in the frontend folder once, then try again.');
  }
}

/** The repo's untracked and ignored paths, to spot anything a run leaves behind. */
function repoLeftovers() {
  const out = execFileSync("git", ["status", "--porcelain", "--ignored", "--untracked-files=all"], { cwd: repo }).toString();
  return new Set(out.split("\n").filter((l) => l.startsWith("??") || l.startsWith("!!")).map((l) => l.slice(3).trim()));
}

// ---------------------------------------------------------------- build and start

function run(name, command, args, options = {}) {
  console.log(`> ${[command, ...args].join(" ")}`);
  const result = spawnSync(command, args, { stdio: "inherit", ...options });
  if (result.status !== 0) fail(`${name} failed (exit code ${result.status ?? result.error?.message}).`);
}

function buildAll() {
  step("Building the frontend (the app embeds frontend/dist)");
  // npm is a .cmd script on Windows, so it needs a shell. The arguments are fixed.
  run("npm run build", "npm", ["run", "build"], { cwd: frontend, shell: true });

  step("Building the test app and target server");
  const mainCopy = path.join(tempDir, "main_debug.go");
  const overlaySource = fs.readFileSync(path.join(e2eDir, "overlay", "main_debug.go.txt"), "utf8");
  fs.writeFileSync(mainCopy, overlaySource.replaceAll("{{DEBUG_PORT}}", String(ports.debug)));
  const overlayJson = path.join(tempDir, "overlay.json");
  fs.writeFileSync(overlayJson, JSON.stringify({ Replace: { [path.join(repo, "main.go")]: mainCopy } }));

  const env = { ...process.env, CGO_ENABLED: "0" };
  run("Building the test app", "go", ["build", "-overlay", overlayJson, "-ldflags", "-H windowsgui", "-o", path.join(tempDir, "proxyforge-e2e.exe"), "."], { cwd: repo, env });
  run("Building the target server", "go", ["build", "-o", path.join(tempDir, "targetsrv.exe"), "./e2e/targetsrv"], { cwd: repo, env });
}

function start(name, exe, args, env) {
  const logFile = fs.openSync(path.join(tempDir, `${name}.log`), "a");
  const child = spawn(exe, args, { env, stdio: ["ignore", logFile, logFile], windowsHide: false });
  children.push({ name, child });
  child.once("exit", (code) => {
    child.exited = true;
    child.exitCode_ = code;
  });
  return child;
}

/** Stops only the processes this run started, with their child processes. */
function stopChildren() {
  for (const { child } of children.splice(0)) {
    if (child.exited || child.pid === undefined) continue;
    try {
      execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } catch {
      // It may have exited in the meantime.
    }
  }
}

async function waitUntil(what, check, ms = 60000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    for (const { name, child } of children) {
      if (child.exited) fail(`${name} exited early (code ${child.exitCode_}). See ${path.join(tempDir, `${name}.log`)}`);
    }
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  fail(`Timed out waiting for ${what}.`);
}

async function appWindowReady() {
  try {
    const list = await (await fetch(`http://${host}:${ports.debug}/json`)).json();
    return list.some((t) => t.type === "page" && t.url.startsWith("http://wails.localhost"));
  } catch {
    return false;
  }
}

/** Fails if any of the kit's ports is listening on anything but 127.0.0.1. */
function checkLoopbackOnly() {
  const out = execFileSync("netstat", ["-ano"]).toString();
  for (const port of requiredFreePorts) {
    const listeners = out
      .split("\n")
      .map((l) => l.trim().split(/\s+/))
      .filter((cols) => cols[0] === "TCP" && cols[3] === "LISTENING" && cols[1].endsWith(`:${port}`))
      .map((cols) => cols[1]);
    if (listeners.length === 0) fail(`Nothing is listening on port ${port}.`);
    const exposed = listeners.filter((addr) => addr !== `127.0.0.1:${port}`);
    if (exposed.length > 0) fail(`Port ${port} is listening beyond 127.0.0.1: ${exposed.join(", ")}`);
  }
  console.log(`All kit ports listen on 127.0.0.1 only (including the debug port ${ports.debug}).`);
}

/** Restores and raises the test window. WebView2 stops painting while minimized. */
function showWindow(pid) {
  const script = `
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class ProxyForgeE2EWindow {
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
}
'@
$handle = (Get-Process -Id ${Number(pid)}).MainWindowHandle
if ($handle -eq 0) { exit 2 }
[ProxyForgeE2EWindow]::ShowWindow($handle, 9) | Out-Null
[ProxyForgeE2EWindow]::SetForegroundWindow($handle) | Out-Null`;
  for (let i = 0; i < 20; i++) {
    const r = spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], { stdio: "ignore" });
    if (r.status === 0) return;
    spawnSync("powershell", ["-NoProfile", "-Command", "Start-Sleep -Milliseconds 500"], { stdio: "ignore" });
  }
  fail("Could not find the test app's window to restore it.");
}

// ---------------------------------------------------------------- suites

function runSuite(name) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(e2eDir, "suites", name)], {
      cwd: repo,
      env: { ...process.env, E2E_DIR: tempDir },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push({ name, child });
    let passed = 0;
    let failed = 0;
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      process.stdout.write(chunk);
      buffer += chunk;
      let i;
      while ((i = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        if (line.startsWith("PASS ")) passed++;
        if (line.startsWith("FAIL ")) failed++;
      }
    });
    child.stderr.on("data", (chunk) => process.stderr.write(chunk));
    const timer = setTimeout(() => {
      console.log(`FAIL ${name} did not finish within 5 minutes`);
      failed++;
      child.kill();
    }, 5 * 60 * 1000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      if (code !== 0 && failed === 0) {
        console.log(`FAIL ${name} exited with code ${code} before finishing`);
        failed++;
      }
      resolve({ name, passed, failed });
    });
  });
}

// ---------------------------------------------------------------- main

process.on("SIGINT", () => {
  console.error("\nInterrupted.");
  fail("the run was interrupted");
});
process.on("exit", stopChildren);

step("Safety checks");
checkNoDebugPortInRealBuild();
checkOverlayMatchesMain();
await checkPortsFree();
checkNodeModules();
const leftoversBefore = repoLeftovers();

tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxyforge-e2e-"));
console.log(`Temp folder: ${tempDir}`);
buildAll();

step("Starting the target server and the test app");
const appData = path.join(tempDir, "appdata");
fs.mkdirSync(appData);
start("targetsrv", path.join(tempDir, "targetsrv.exe"), [
  "-log", path.join(tempDir, "received.jsonl"),
  "-http", `${host}:${ports.target}`,
  "-https", `${host}:${ports.targetTls}`,
], process.env);
// APPDATA points at the temp folder, so the real traffic.db and CA are never used.
const app = start("app", path.join(tempDir, "proxyforge-e2e.exe"), [], { ...process.env, APPDATA: appData });

await waitUntil("the target server", async () => (await isListening(ports.target)) && (await isListening(ports.targetTls)));
await waitUntil("the test app's proxy and window", async () => (await isListening(ports.proxy)) && (await appWindowReady()));
if (!fs.existsSync(path.join(appData, "ProxyForge", "traffic.db"))) {
  fail("The test app did not create its database in the temp folder, so it may be using real app data.");
}
console.log(`Test app data is isolated in ${path.join(appData, "ProxyForge")}`);
checkLoopbackOnly();

const results = [];
for (const suite of suites) {
  step(`Suite: ${suite}`);
  showWindow(app.pid);
  results.push(await runSuite(suite));
}

stopChildren();

step("Results");
for (const r of results) console.log(`${r.name}: ${r.passed} passed, ${r.failed} failed`);
const passed = results.reduce((n, r) => n + r.passed, 0);
const failed = results.reduce((n, r) => n + r.failed, 0);
console.log(`TOTAL: ${passed} passed, ${failed} failed`);

const leftovers = [...repoLeftovers()].filter((p) => !leftoversBefore.has(p) && !p.startsWith("frontend/dist"));
if (leftovers.length > 0) {
  console.log(`FAIL the run left files in the repo: ${leftovers.join(", ")}`);
}

if (failed > 0 || leftovers.length > 0) {
  console.error(`\nE2E FAILED. Logs and screenshots are kept in: ${tempDir}`);
  process.exit(1);
}

// The WebView's processes can hold files open for a moment after stopping.
fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
console.log("\nE2E PASSED. Temp folder removed.");
