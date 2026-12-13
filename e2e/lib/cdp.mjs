// A minimal Chrome DevTools Protocol client for the app's WebView2 window. Uses
// Node 22's built-in fetch and WebSocket only.
import fs from "node:fs";
import { host, ports } from "../config.mjs";

const list = await (await fetch(`http://${host}:${ports.debug}/json`)).json();
const target = list.find((x) => x.type === "page");
if (!target) throw new Error("The test app's window was not found on the DevTools port");

const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  ws.onopen = resolve;
  ws.onerror = () => reject(new Error("Could not connect to the test app's window"));
});

let nextId = 0;
const waiting = new Map();
/** Console errors, warnings and uncaught exceptions from the page. */
export const logs = [];

ws.onmessage = (message) => {
  const data = JSON.parse(message.data);
  if (data.id) {
    waiting.get(data.id)?.(data);
    waiting.delete(data.id);
  } else if (
    data.method === "Runtime.exceptionThrown" ||
    (data.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(data.params.type))
  ) {
    logs.push(JSON.stringify(data.params).slice(0, 400));
  }
};

export function send(method, params = {}) {
  return new Promise((resolve) => {
    const id = ++nextId;
    waiting.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
}

await send("Runtime.enable");

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Evaluates an expression in the page and returns its value. */
export async function ev(expression) {
  const response = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (response.result?.exceptionDetails) {
    throw new Error(`eval failed: ${JSON.stringify(response.result.exceptionDetails).slice(0, 500)}\n${expression}`);
  }
  return response.result?.result?.value;
}

/** Waits until an expression is truthy, returning false on timeout. */
export async function waitFor(expression, ms = 8000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await ev(expression)) return true;
    await sleep(100);
  }
  return false;
}

/** Presses a key. modifiers: 2 is Ctrl. */
export async function key(name, modifiers = 0) {
  const codes = { Enter: 13, Escape: 27 };
  for (const type of ["rawKeyDown", "keyUp"]) {
    await send("Input.dispatchKeyEvent", { type, key: name, code: name, windowsVirtualKeyCode: codes[name], modifiers });
  }
}

/** Saves a PNG of the window. The window must not be minimized. */
export async function shot(path) {
  const response = await Promise.race([
    send("Page.captureScreenshot", { format: "png" }),
    sleep(10000).then(() => null),
  ]);
  if (!response?.result) throw new Error("Screenshot timed out: is the test window minimized?");
  fs.writeFileSync(path, Buffer.from(response.result.data, "base64"));
}

export const done = () => ws.close();
