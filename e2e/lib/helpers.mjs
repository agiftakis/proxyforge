// Shared helpers for the window suites: sending traffic through the proxy, reading
// what the target server received, and driving the app's UI.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { host, ports } from "../config.mjs";
import { ev, waitFor, key, logs, sleep, done } from "./cdp.mjs";

export { ev, waitFor, key, shot, sleep, logs, done } from "./cdp.mjs";
export { ports, targetUrl } from "../config.mjs";

/** The run's scratch folder, outside the repo. run.mjs passes it in. */
export const S = process.env.E2E_DIR;
if (!S) throw new Error("E2E_DIR is not set: start the suites with node e2e/run.mjs");

// ---- Results
let passed = 0;
let failed = 0;
export function ok(name, condition, extra = "") {
  condition ? passed++ : failed++;
  console.log(condition ? "PASS" : "FAIL", name, extra);
}
/** Prints the suite's total and sets the exit code. */
export function finish() {
  ok("no console errors", logs.length === 0, logs.join("\n"));
  console.log(`\n${passed} passed, ${failed} failed`);
  done();
  process.exitCode = failed === 0 ? 0 : 1;
}

// ---- Traffic and what the target received
const curlExe = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "curl.exe");

/** The test run's own ProxyForge CA certificate, in the scratch app-data folder. */
export const caCert = path.join(S, "appdata", "ProxyForge", "ca-cert.pem");

/** Sends a request through the proxy, as a browser would. */
export function curl(...args) {
  try {
    return execFileSync(curlExe, ["-x", `http://${host}:${ports.proxy}`, "-sS", "-m", "20", ...args], {
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 64 << 20, // Node's default 1 MiB is too small for some outputs
    }).toString();
  } catch (e) {
    return `ERR ${e.stderr}`;
  }
}

/** Every request the target server received whose path starts with prefix, as raw bytes. */
export function received(prefix) {
  const log = path.join(S, "received.jsonl");
  if (!fs.existsSync(log)) return [];
  return fs
    .readFileSync(log, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line))
    .filter((r) => r.path.startsWith(prefix))
    .map((r) => Buffer.from(r.raw, "base64"));
}
export const lastReceived = (prefix) => received(prefix).at(-1);

/** Splits raw request bytes into the head text and the body bytes. */
export function splitRaw(buf) {
  const i = buf.indexOf("\r\n\r\n");
  return [buf.subarray(0, i).toString(), buf.subarray(i + 4)];
}

/** Writes a file into the scratch folder and returns its path. */
export function file(name, data) {
  const p = path.join(S, name);
  fs.writeFileSync(p, data);
  return p;
}

// ---- UI. Values are set through React's own setters, as typing would.
export const HEAD = 'textarea[aria-label="Request line and headers"]';
export const BODY = 'textarea[aria-label="Body"]';
export const RESP = 'section[aria-label="Response"]';
export const REQ = 'section[aria-label="Request"]';
export const sendBtn = 'button[title="Send (Ctrl+Enter)"]';

const q = JSON.stringify;
export const visible = (sel) =>
  `(() => { const e = document.querySelector(${q(sel)}); return !!e && e.offsetParent !== null; })()`;
export const clickText = (sel, text) =>
  ev(`(() => { const e = [...document.querySelectorAll(${q(sel)})].find((x) => x.offsetParent !== null && x.innerText.includes(${q(text)})); if (!e) return false; e.click(); return true; })()`);
export const setValue = (sel, value) =>
  ev(`(() => { const e = document.querySelector(${q(sel)}); const proto = e instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, ${q(value)}); e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
export const setChecked = (sel, checked) =>
  ev(`(() => { const e = document.querySelector(${q(sel)}); if (e.checked !== ${checked}) e.click(); return e.checked; })()`);
export const setSelect = (sel, value) =>
  ev(`(() => { const e = document.querySelector(${q(sel)}); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(e, ${q(value)}); e.dispatchEvent(new Event('change', { bubbles: true })); return e.value; })()`);
export const value = (sel) => ev(`document.querySelector(${q(sel)}).value`);
/** The text of the first matching element that is showing. Both screens stay mounted. */
export const text = (sel) => ev(`(window.__vis(${q(sel)})?.innerText ?? '')`);

export const goHistory = () => clickText("nav button", "Proxy History");
export const goRepeater = () => clickText("nav button", "Repeater");

export async function selectRow(marker) {
  await goHistory();
  const found = await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes(${q(marker)}))`);
  if (!found) return false;
  await ev(`[...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes(${q(marker)})).click()`);
  return waitFor(
    `[...document.querySelectorAll('section[aria-label="Request"]')].some((s) => s.offsetParent !== null && s.innerText.includes(${q(marker)}))`,
  );
}

/** Opens a history row in Repeater, confirming the replace dialog if it appears. */
export async function sendToRepeater(marker) {
  if (!(await selectRow(marker))) return false;
  await clickText("button", "Send to Repeater");
  if (
    (await waitFor(`!!document.querySelector('dialog[open]') || ${visible(HEAD)}`)) &&
    (await ev(`!!document.querySelector('dialog[open]')`))
  ) {
    await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Replace').click()`);
  }
  return waitFor(visible(HEAD));
}

/** Sends from Repeater by clicking Send, or with Ctrl+Enter, and returns the response pane's text. */
export async function sendAndWait(how = "click") {
  if (how === "keys") {
    await ev(`document.querySelector(${q(HEAD)}).focus()`);
    await key("Enter", 2);
  } else {
    await ev(`document.querySelector(${q(sendBtn)}).click()`);
  }
  await waitFor(`!window.__vis(${q(RESP)}).innerText.includes('Sending')`, 15000);
  return text(RESP);
}

/** Reloads the page, so each suite starts with empty Repeater state. */
export async function setup() {
  await ev("location.reload()");
  await sleep(1500);
  await ev(`window.__vis = (sel) => [...document.querySelectorAll(sel)].find((e) => e.offsetParent !== null); true`);
}
