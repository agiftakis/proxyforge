// Scanner (active) suite: the Phase 6 Nuclei scanner end to end. It
// provisions the engine through the app's own first-run download into the
// isolated app-data folder (falling back to placing the identical pinned
// binary the identical checksum way if the app's download cannot complete
// in this environment, and saying so in the output), swaps the installed
// template set for its own small test templates, and checks: findings land
// with origin=active at Nuclei's severities, repeats dedupe, the
// default-login templates stay off until opted in, scans never pass
// through Proxy History, Stop kills a run mid-flight and keeps its state
// honest, the 10,000-request gate refuses without confirmation, and the
// passive findings from the earlier suite are untouched. Run it with
// node e2e/run.mjs.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  S, clickText, ev, finish, goHistory, ok, ports, received, setChecked, setValue, setup, sleep,
  text, visible, waitFor,
} from "../lib/helpers.mjs";

const T = `http://127.0.0.1:${ports.target}`;
const HOST = `127.0.0.1:${ports.target}`;
const APPDATA = path.join(S, "appdata", "ProxyForge");
const TEMPLATES = path.join(APPDATA, "nuclei-templates");
const TOOLS = path.join(APPDATA, "tools", "nuclei");
const q = JSON.stringify;

const goScanner = () => clickText("nav button", "Scanner");
const rowExpr = (rule, host, origin) =>
  `[...document.querySelectorAll('[data-testid="scanner-finding"]')].find((r) => r.dataset.rule === ${q(rule)} && r.dataset.host === ${q(host)} && r.dataset.origin === ${q(origin)})`;
const rowsFor = (rule, host, origin) =>
  ev(`[...document.querySelectorAll('[data-testid="scanner-finding"]')].filter((r) => r.dataset.rule === ${q(rule)} && r.dataset.host === ${q(host)} && r.dataset.origin === ${q(origin)}).length`);
const rowText = (rule, host, origin) => ev(`(${rowExpr(rule, host, origin)}?.innerText ?? '')`);
const countIs = (rule, host, origin, n) =>
  waitFor(`(() => { const m = (${rowExpr(rule, host, origin)}?.innerText ?? '').match(/×(\\d+)/); return m && Number(m[1]) === ${n}; })()`, 30000);
const findingRows = () => ev(`document.querySelectorAll('[data-testid="scanner-finding"]').length`);
// Every rendered finding row's full text, for failure messages: when a
// finding check fails, this shows exactly what the list did render, so
// the failure locates itself instead of needing a screenshot.
const dumpFindings = () =>
  ev(`[...document.querySelectorAll('[data-testid="scanner-finding"]')].map((r) => r.textContent.replace(/\\s+/g, " ").trim()).join(" || ") || "(no finding rows rendered)"`);
const estimateIs = (fragment) =>
  waitFor(`(document.querySelector('[data-testid="active-estimate"]')?.innerText ?? '').includes(${q(fragment)})`, 30000);
const runStatusIs = (fragment, ms = 60000) =>
  waitFor(`(document.querySelector('[data-testid="active-run-status"]')?.innerText ?? '').includes(${q(fragment)})`, ms);

// ---- The suite's own templates, written over the installed set (the
// manifest stays, so the app does not re-extract the curated set over them).
const ADMIN_TEMPLATE = `id: test-exposed-admin-panel
info:
  name: Test Exposed Admin Panel
  author: proxyforge-e2e
  severity: high
  description: Test template - matches the target's exposed admin panel page.
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin-panel"
    matchers:
      - type: word
        part: body
        words:
          - "ProxyForge Test Admin Panel"
`;
const MISCONFIG_TEMPLATE = `id: test-misconfig-page
info:
  name: Test Misconfigured Page
  author: proxyforge-e2e
  severity: medium
  description: Test template - matches the target's scanner-bad page.
http:
  - method: GET
    path:
      - "{{BaseURL}}/scanner-bad"
    matchers:
      - type: word
        part: body
        words:
          - "Login"
`;
const LOGIN_TEMPLATE = `id: test-default-login
info:
  name: Test Default Login
  author: proxyforge-e2e
  severity: critical
  tags: default-login
  description: Test template - tries default credentials against the target's login.
http:
  - raw:
      - |
        POST /default-login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        username=§username§&password=§password§
    payloads:
      username:
        - admin
      password:
        - wrongpass
        - admin
    attack: clusterbomb
    matchers:
      - type: word
        part: body
        words:
          - "Welcome, admin"
`;
const SLOW_TEMPLATE = `id: test-slow-endpoint
info:
  name: Test Slow Endpoint
  author: proxyforge-e2e
  severity: info
  description: Test template - matches the target's slow endpoint.
http:
  - method: GET
    path:
      - "{{BaseURL}}/slow"
    matchers:
      - type: status
        status:
          - 200
`;

// Removes a directory tree the way Windows allows: files in a freshly
// extracted tree can be held for a moment — by the app reading them for a
// plan, or by antivirus scanning them — so one pass at rimraf can fail
// with EBUSY. Retry with backoff for up to a minute before giving up: a
// transient lock must never kill the suite mid-run.
async function removeTree(dir) {
  const deadline = Date.now() + 60000;
  let lastError;
  while (Date.now() < deadline) {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      return;
    } catch (e) {
      lastError = e;
      await sleep(1000);
    }
  }
  throw lastError;
}

async function swapTemplates(templates) {
  const httpDir = path.join(TEMPLATES, "http");
  await removeTree(httpDir);
  fs.mkdirSync(httpDir, { recursive: true });
  for (const [name, body] of Object.entries(templates)) {
    fs.writeFileSync(path.join(httpDir, name), body);
  }
}

await setup();
await goScanner();
ok("screen: the Scanner screen opens", await waitFor(visible('[data-testid="scanner-screen"]')));
ok("active: the Active scan section is present", await waitFor(visible('[data-testid="active-scan"]')));
ok("active: the authorisation and data-change warning is on screen",
  (await text('[data-testid="active-warning"]')).includes("authorised"));

// ---- Provisioning, through the app's own first-run path.
ok("provision: a first-run download is offered", await waitFor(visible('[data-testid="active-provision"]'), 30000));
await ev(`document.querySelector('[data-testid="active-provision"]').click()`);
let appPathWorked = await waitFor(visible('[data-testid="active-engine-info"]'), 200000);
if (!appPathWorked) {
  // The identical pinned binary, placed the identical checksum way: read
  // the pin out of the app's own source, download the same release,
  // verify the zip and the binary against it, and install openly.
  console.log("the app's own download did not complete; provisioning the identical pinned binary the identical checksum way");
  const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..", "..");
  const src = fs.readFileSync(path.join(repoRoot, "nuclei.go"), "utf8");
  const winBlock = src.slice(src.indexOf('"windows"'), src.indexOf('"linux"'));
  const hashes = [...winBlock.matchAll(/"([0-9a-f]{64})"/g)].map((m) => m[1]);
  const zipName = winBlock.match(/"(nuclei_[\d.]+_windows_amd64\.zip)"/)[1];
  const version = src.match(/nucleiVersion\s+=\s+"(v[\d.]+)"/)[1];
  const zipPath = path.join(S, zipName);
  const curlExe = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "curl.exe");
  execFileSync(curlExe, ["-sSL", "-o", zipPath, `https://github.com/projectdiscovery/nuclei/releases/download/${version}/${zipName}`], { stdio: "inherit" });
  const sha = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  if (sha(zipPath) !== hashes[0]) throw new Error("fallback: the release zip does not match the pinned checksum");
  const extractDir = path.join(S, "nuclei-fallback");
  execFileSync("powershell.exe", ["-NoProfile", "-Command", `Expand-Archive -Force -Path '${zipPath}' -DestinationPath '${extractDir}'`], { stdio: "inherit" });
  const exeSrc = path.join(extractDir, "nuclei.exe");
  if (sha(exeSrc) !== hashes[1]) throw new Error("fallback: the binary does not match the pinned checksum");
  fs.mkdirSync(TOOLS, { recursive: true });
  fs.copyFileSync(exeSrc, path.join(TOOLS, "nuclei.exe"));
  fs.copyFileSync(path.join(extractDir, "LICENSE.md"), path.join(TOOLS, "LICENSE.md"));
  appPathWorked = await waitFor(visible('[data-testid="active-engine-info"]'), 60000);
}
ok("provision: the engine is installed and checksum-verified", appPathWorked);
console.log(appPathWorked ? "provisioning path: the app's own first-run download" : "provisioning path: fallback (see above)");
ok("provision: the engine info names the pinned release and the frozen template set",
  (await text('[data-testid="active-engine-info"]')).includes("v3.11.1"));

// ---- The History preset (D3): "Active scan" on a captured exchange.
// The row is matched by exact cells, not a substring: History is newest
// first, and the target's TLS page (/scanner-bad-tls, the other port) was
// captured after the plain page, so a substring find would pick that row —
// its path merely contains "/scanner-bad" — and preset the wrong host.
const badRow = `[...document.querySelectorAll('tbody tr')].find((r) => { const cells = [...r.querySelectorAll('td')].map((td) => td.textContent.trim()); return cells.includes('/scanner-bad') && cells.includes(${q(HOST)}); })`;
ok("preset: the target's bad page is in History", await (async () => {
  await goHistory();
  const found = await waitFor(`!!(${badRow})`);
  if (!found) return false;
  await ev(`(${badRow}).click()`);
  // The detail panel keeps the previously shown exchange on screen until
  // the new one loads, and its "Active scan" button acts on the exchange
  // on display — so wait until the display is this row's exchange (its
  // full URL in the Request pane) before the button is trusted.
  return waitFor(
    `[...document.querySelectorAll('section[aria-label="Request"]')].some((s) => s.offsetParent !== null && s.innerText.includes(${q(`${T}/scanner-bad`)})) && [...document.querySelectorAll('[data-testid="history-active-scan"]')].some((b) => b.offsetParent !== null)`,
    30000,
  );
})());
await ev(`document.querySelector('[data-testid="history-active-scan"]').click()`);
await goScanner();
// The preset span names the exchange at once, and gains the resolved
// host ("captured exchange #N · host") once the plan lands — the plan
// must settle first (its estimate line, or its error line if the plan
// failed). Wait for that, then read the span — by textContent, which
// does not depend on layout. The host wait gets the run-length window:
// this is the first plan the app ever counts, over the full installed
// template set, and on a cold Windows disk that count is slow (later
// plans, over the swapped-in test set, are instant and cached). If this
// still fails, the check reports what the screen actually showed, so
// the failure locates itself.
await waitFor(`!!document.querySelector('[data-testid="active-estimate"]') || !!document.querySelector('[data-testid="active-plan-error"]')`, 30000);
const presetShown = await waitFor(`(document.querySelector('[data-testid="active-target-preset"]')?.textContent ?? '').includes(${q(HOST)})`, 120000);
ok("preset: the scan target comes from the captured exchange", presetShown,
  presetShown ? "" : `span=${JSON.stringify(await ev(`(document.querySelector('[data-testid="active-target-preset"]')?.textContent ?? '')`))} estimate=${JSON.stringify(await ev(`(document.querySelector('[data-testid="active-estimate"]')?.textContent ?? '')`))} planError=${JSON.stringify(await ev(`(document.querySelector('[data-testid="active-plan-error"]')?.textContent ?? '')`))}`);
await ev(`document.querySelector('[data-testid="active-clear-preset"]').click()`);
ok("preset: clearing returns to a typed target", await waitFor(visible('[data-testid="active-target"]')));

// ---- Scan 1: no credential templates.
for (let i = 0; i < 120 && !fs.existsSync(path.join(TEMPLATES, "proxyforge-manifest.json")); i++) await sleep(500);
await swapTemplates({ "test-admin.yaml": ADMIN_TEMPLATE, "test-misconfig.yaml": MISCONFIG_TEMPLATE, "test-login.yaml": LOGIN_TEMPLATE });
await setValue('[data-testid="active-target"]', T);
ok("plan: two templates and two requests without the credential opt-in", await estimateIs("2 requests across 2 templates"));
const historyRowsBefore = await (async () => {
  await goHistory();
  await sleep(300);
  const n = await ev(`document.querySelectorAll('tbody tr').length`);
  await goScanner();
  return n;
})();

await ev(`document.querySelector('[data-testid="active-start"]').click()`);
ok("warning: the first run of the session asks for the warning acknowledgement",
  await waitFor(`!!document.querySelector('dialog[open]')`));
await clickText("dialog[open] button", "I understand");
ok("scan 1: the run finishes", await runStatusIs("Finished", 120000));
// The findings list refreshes on a 3-second poll while the run status
// flips within a second of the engine exiting, so finding assertions
// must wait for the row, not sample it once — an instant sample races
// the poll and can miss findings the database already holds (scan 2's
// waiting dedupe check proved they land).
// The severity word is matched on textContent, never innerText: the
// severity chip renders its label ("High") under a CSS uppercase
// transform, so innerText reads "HIGH" and a mixed-case search can
// never match — the rows were landing all along (the run's database
// held them, origin and severity exact). Scan 2's dedupe check was
// immune only because it matches the ×N count, and digits have no case.
const scan1Admin = await waitFor(`(() => { const r = ${rowExpr("test-exposed-admin-panel", HOST, "active")}; return !!r && r.textContent.includes("High"); })()`, 30000);
ok("scan 1: the admin panel finding lands as active, at Nuclei's high severity",
  scan1Admin, scan1Admin ? "" : `findings rendered: ${await dumpFindings()}`);
const scan1Misconfig = await waitFor(`(() => { const r = ${rowExpr("test-misconfig-page", HOST, "active")}; return !!r && r.textContent.includes("Medium"); })()`, 30000);
ok("scan 1: the misconfiguration finding lands as active, at medium severity",
  scan1Misconfig, scan1Misconfig ? "" : `findings rendered: ${await dumpFindings()}`);
ok("scan 1: no default-login finding without the opt-in", (await rowsFor("test-default-login", HOST, "active")) === 0);
ok("scan 1: the target received exactly one admin-panel request", received("/admin-panel").length === 1,
  String(received("/admin-panel").length));
ok("scan 1: the target received no login attempts", received("/default-login").length === 0);
ok("scan 1: the scan added nothing to Proxy History", (await (async () => {
  await goHistory();
  await sleep(300);
  const n = await ev(`document.querySelectorAll('tbody tr').length`);
  await goScanner();
  return n;
})()) === historyRowsBefore);

// ---- Scan 2: the same scan again dedupes.
await ev(`document.querySelector('[data-testid="active-start"]').click()`);
ok("scan 2: a repeat scan dedupes into a count of two", await (async () => {
  await runStatusIs("Finished", 120000);
  return countIs("test-exposed-admin-panel", HOST, "active", 2);
})());
ok("scan 2: the target received the second admin-panel request", received("/admin-panel").length === 2);

// ---- Scan 3: the credential opt-in. The login template makes TWO
// requests, not four: clusterbomb multiplies its payload sets, one
// username × two passwords (the same count the target-side check below
// expects: two credential attempts). With it, the plan is 4 requests
// across 3 templates — an earlier version of this suite expected 6,
// which no correct count can produce.
await setChecked('[data-testid="active-include-logins"]', true);
ok("plan: opting in counts the login template's two requests", await estimateIs("4 requests across 3 templates"));
await ev(`document.querySelector('[data-testid="active-start"]').click()`);
const scan3Login = await (async () => {
  // This must be scan 3's own run, not scan 2's stale status: its
  // command line carries the credential opt-in (-itags with the
  // credential tags), and its finished status reports this run's
  // estimate — 4 requests, where scan 2's said 2. The severity word is
  // matched on textContent for the reason given at scan 1 (the chip's
  // CSS uppercase makes innerText read "CRITICAL").
  const cmdOk = await waitFor(`(document.querySelector('[data-testid="active-command"]')?.textContent ?? '').includes("-itags")`, 30000);
  if (!cmdOk) return false;
  const finished = await waitFor(`(document.querySelector('[data-testid="active-run-status"]')?.textContent ?? '').includes("estimated 4 requests")`, 120000);
  if (!finished) return false;
  return waitFor(`(() => { const r = ${rowExpr("test-default-login", HOST, "active")}; return !!r && r.textContent.includes("Critical"); })()`, 30000);
})();
ok("scan 3: the default-login finding lands as active, at critical severity",
  scan3Login, scan3Login ? "" : `findings rendered: ${await dumpFindings()}`);
ok("scan 3: the target received both credential attempts", received("/default-login").length === 2,
  String(received("/default-login").length));

// ---- Stop: kill a run while its request is on the wire.
await swapTemplates({ "test-slow.yaml": SLOW_TEMPLATE });
await setChecked('[data-testid="active-include-logins"]', false);
await estimateIs("1 requests across 1 templates");
const rowsBeforeStop = await findingRows();
await ev(`document.querySelector('[data-testid="active-start"]').click()`);
let slowSeen = false;
for (let i = 0; i < 120 && !slowSeen; i++) {
  slowSeen = received("/slow").length >= 1;
  if (!slowSeen) await sleep(500);
}
ok("stop: the slow request reaches the target", slowSeen);
await ev(`document.querySelector('[data-testid="active-stop"]').click()`);
ok("stop: the run reports itself stopped, not done", await runStatusIs("Stopped", 30000));
ok("stop: the stopped message is honest about partial results",
  (await text('[data-testid="active-run-message"]')).includes("Stopped by you"));
ok("stop: the killed scan recorded no findings", (await findingRows()) === rowsBeforeStop);

// ---- The 10,000-request gate.
const payloads = Array.from({ length: 10001 }, (_, i) => `        - v${i}`).join("\n");
const GATE_TEMPLATE = `id: test-gate
info:
  name: Test Gate Template
  author: proxyforge-e2e
  severity: info
  description: Test template - a payload set sized to trip the confirmation gate.
http:
  - raw:
      - |
        GET /gate?x=§v§ HTTP/1.1
        Host: {{Hostname}}
    payloads:
      v:
${payloads}
    attack: batteringram
    matchers:
      - type: status
        status:
          - 200
`;
await swapTemplates({ "test-gate.yaml": GATE_TEMPLATE });
ok("gate: the plan counts the oversized attack", await estimateIs("10,001 requests"));
await ev(`document.querySelector('[data-testid="active-start"]').click()`);
ok("gate: starting asks for confirmation", await waitFor(`!!document.querySelector('dialog[open]')`));
await clickText("dialog[open] button", "Cancel");
await sleep(500);
ok("gate: cancelling sends nothing", received("/gate").length === 0);

// ---- The passive side is untouched by all of it.
ok("passive: the earlier suite's passive findings are still there",
  (await rowsFor("missing-csp", HOST, "passive")) >= 1);

finish();
