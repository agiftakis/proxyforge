// Intercept (requests) suite: pausing requests on their way through the proxy, then
// forwarding one unchanged, forwarding an edited one with Ctrl+Enter, dropping one,
// Forward all, and Send to Repeater. A request that must stay paused is sent with a
// curl started in the background, because the shared curl helper waits for the reply.
// Run it with node e2e/run.mjs.
import path from "node:path";
import { spawn } from "node:child_process";
import {
  HEAD, S, clickText, curl, ev, finish, goHistory, key, lastReceived, ok, ports, received, selectRow, setup, setValue,
  shot, sleep, splitRaw, targetUrl, text, value, visible, waitFor,
} from "../lib/helpers.mjs";

const T = targetUrl;
const SWITCH = '[data-testid="intercept-switch"]';
const ROW = '[data-testid="intercept-row"]';
const COUNTDOWN = '[data-testid="intercept-countdown"]';
const IHEAD = 'textarea[aria-label="Paused request line and headers"]';
const IBODY = 'textarea[aria-label="Paused request body"]';
const FORWARD = '[data-testid="intercept-forward"]';
const DROP = '[data-testid="intercept-drop"]';
const TO_REPEATER = '[data-testid="intercept-to-repeater"]';
const FORWARD_ALL = '[data-testid="intercept-forward-all"]';
const RESULT = '[data-testid="intercept-result"]';
const COUNTS = '[data-testid="intercept-counts"]';
const BADGE = '[data-testid="intercept-badge"]';
const EDITED = '[data-testid="intercept-edited"]';
const DESTINATION = '[data-testid="intercept-destination"]';

const q = JSON.stringify;
const goIntercept = () => clickText("nav button", "Intercept");
const click = (sel) => ev(`document.querySelector(${q(sel)}).click()`);
const switchIs = (on) => waitFor(`document.querySelector(${q(SWITCH)})?.getAttribute('aria-checked') === ${q(String(on))}`);
const queueRows = (marker) =>
  `[...document.querySelectorAll(${q(ROW)})].filter((r) => r.offsetParent !== null${marker ? ` && r.innerText.includes(${q(marker)})` : ""})`;
const queueHas = (marker) => waitFor(`${queueRows(marker)}.length > 0`);
const queueCountIs = (n) => waitFor(`${queueRows()}.length === ${n}`);

/** The first visible countdown, as a number of seconds left. */
const countdownSeconds = async () => {
  const label = await ev(`[...document.querySelectorAll(${q(COUNTDOWN)})].find((e) => e.offsetParent !== null)?.innerText ?? ''`);
  const m = /(\d+):(\d{2})/.exec(label);
  return m ? Number(m[1]) * 60 + Number(m[2]) : null;
};

// Same curl as helpers.curl, but started without waiting: the request stays paused
// in Intercept until the suite forwards or drops it. -m 30 is only a backstop, so a
// request the suite forgets to release can't hold the run up for ever.
const curlExe = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "curl.exe");
function startCurl(...args) {
  let out = "";
  let settled = false;
  const done = new Promise((resolve) => {
    const child = spawn(curlExe, ["-x", `http://127.0.0.1:${ports.proxy}`, "-sS", "-m", "30", ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("error", (e) => {
      out += `ERR ${e.message}`;
      settled = true;
      resolve();
    });
    child.on("close", () => {
      settled = true;
      resolve();
    });
  });
  return { done, output: () => out, settled: () => settled };
}

await setup();

// ---- Control: Intercept off, a request passes straight through
ok("intercept: switch is off at the start", (await goIntercept()) && (await switchIs(false)));
ok("intercept off: request passes straight through", curl(`${T}/intercept-control`) === "ok GET /intercept-control");
ok("intercept off: target received it", received("/intercept-control").length === 1);

// ---- Turn Intercept on: the next request pauses in the queue
await waitFor(`!!document.querySelector(${q(SWITCH)}) && !document.querySelector(${q(SWITCH)}).disabled`);
await click(SWITCH);
ok("intercept on: switch shows on", await switchIs(true));
ok("intercept on: banner shows", await waitFor(visible('[data-testid="intercept-on-banner"]')));
ok("intercept on: waiting message shows", await waitFor(`document.body.innerText.includes('Waiting for matching requests')`));

let pending = startCurl(`${T}/intercept-forward`, "-H", "X-Test: intercept");
ok("paused: request appears in the queue", await queueHas("/intercept-forward"));
await sleep(300);
ok("paused: curl is still waiting", !pending.settled());
const firstCountdown = await countdownSeconds();
await sleep(1600);
const laterCountdown = await countdownSeconds();
ok("paused: countdown is ticking down", firstCountdown !== null && laterCountdown !== null && laterCountdown < firstCountdown, `${firstCountdown} -> ${laterCountdown}`);
ok("paused: counts show one paused", (await text(COUNTS)).includes("Paused now: 1"), await text(COUNTS));
ok("paused: editor shows the destination", (await text(DESTINATION)) === `http://127.0.0.1:${ports.target}`, await text(DESTINATION));
ok("paused: editor shows the request as sent", (await value(IHEAD)).startsWith("GET /intercept-forward HTTP/1.1") && (await value(IHEAD)).includes("X-Test: intercept"), JSON.stringify(await value(IHEAD)));
await shot(`${S}/shot-intercept.png`);

// While it is paused, History has no row for it yet: it is captured only once forwarded.
await goHistory();
// Prove the list has loaded (the control row is there) before trusting an absence.
await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intercept-control'))`);
ok("history: no row while the request is paused", await ev(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intercept-forward'))`));
ok("sidebar: badge counts the paused request", (await waitFor(visible(BADGE))) && (await text(BADGE)) === "1");
await goIntercept();

// ---- Forward: the request goes on unchanged
await click(FORWARD);
await pending.done;
ok("forward: curl completes with the target's reply", pending.output() === "ok GET /intercept-forward", JSON.stringify(pending.output()));
ok("forward: result says forwarded unchanged", await waitFor(`(window.__vis(${q(RESULT)})?.innerText ?? '').includes('Forwarded GET /intercept-forward unchanged.')`), await text(RESULT));
let [rh, rb] = splitRaw(lastReceived("/intercept-forward"));
ok("forward: target received it unmodified", rh.includes("X-Test: intercept") && rb.toString() === "", JSON.stringify(rh));
ok("forward: queue is empty", await queueCountIs(0));

// ---- Edit the path, a header and the body, then forward with Ctrl+Enter
pending = startCurl(`${T}/intercept-edit`, "-H", "X-Test: original", "-H", "Content-Type: text/plain", "--data-binary", "original intercept body");
ok("edit: request pauses", await queueHas("/intercept-edit"));
await setValue(IHEAD, (await value(IHEAD)).replace("/intercept-edit", "/intercept-changed").replace("X-Test: original", "X-Test: edited"));
await setValue(IBODY, "edited intercept body");
ok("edit: edited mark shows in the editor", await waitFor(visible(EDITED)));
ok("edit: edited mark shows on the queue row", await ev(`${queueRows("/intercept-edit")}[0]?.innerText.includes('edited')`));
await ev(`document.querySelector(${q(IHEAD)}).focus()`);
await key("Enter", 2);
await pending.done;
ok("Ctrl+Enter: curl completes at the edited path", pending.output() === "ok POST /intercept-changed", JSON.stringify(pending.output()));
ok("Ctrl+Enter: result says forwarded with edits", await waitFor(`(window.__vis(${q(RESULT)})?.innerText ?? '').includes('Forwarded POST /intercept-edit with your edits.')`), await text(RESULT));
[rh, rb] = splitRaw(lastReceived("/intercept-changed"));
ok("Ctrl+Enter: target got the edited header", rh.includes("X-Test: edited") && !rh.includes("X-Test: original"), JSON.stringify(rh));
ok("Ctrl+Enter: target got the edited body", rb.toString() === "edited intercept body", JSON.stringify(rb.toString()));
ok("Ctrl+Enter: nothing reached the original path", received("/intercept-edit").length === 0);
ok("edit: queue is empty", await queueCountIs(0));
await goHistory();
// Wait for the row (and its mark) instead of sampling once: the list loads async.
ok("history: edited row is marked edited", await waitFor(`[...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes('/intercept-changed'))?.querySelector('[data-testid="history-edited-mark"]')?.innerText === 'edited'`));
ok("history: edited row opens in the detail view", await selectRow("/intercept-changed"));
ok("history: detail says it was edited in Intercept", await waitFor(`(window.__vis('[data-testid="history-edited-detail"]')?.innerText ?? '').includes('This request was edited in Intercept before it was sent.')`));
await goIntercept();

// ---- Drop: the client gets ProxyForge's 502, the target never sees the request
pending = startCurl("-i", `${T}/intercept-drop`);
ok("drop: request pauses", await queueHas("/intercept-drop"));
await click(DROP);
await pending.done;
ok("drop: curl gets ProxyForge's 502", pending.output().startsWith("HTTP/1.1 502") && pending.output().includes("X-ProxyForge-Generated: intercept-dropped"), JSON.stringify(pending.output().slice(0, 200)));
ok("drop: reply says the request never reached the website", pending.output().includes("This request was dropped in ProxyForge's Intercept") && pending.output().includes("The request never reached the website."));
ok("drop: result says it never reached the website", await waitFor(`(window.__vis(${q(RESULT)})?.innerText ?? '').includes('Dropped GET /intercept-drop. It never reached the website.')`), await text(RESULT));
ok("drop: target never received it", received("/intercept-drop").length === 0);
ok("drop: queue is empty", await queueCountIs(0));
await goHistory();
// Prove the list has loaded (the edited row is there) before trusting an absence.
await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intercept-changed'))`);
ok("history: a dropped request is never recorded", await ev(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intercept-drop'))`));
await goIntercept();

// ---- Forward all: two paused requests, released by the confirmation
const allA = startCurl(`${T}/intercept-all-a`);
const allB = startCurl(`${T}/intercept-all-b`);
ok("forward all: both requests pause", await queueCountIs(2));
ok("forward all: counts show two paused", (await text(COUNTS)).includes("Paused now: 2"), await text(COUNTS));
await click(FORWARD_ALL);
ok("forward all: confirmation asks first", await waitFor(`!!document.querySelector('dialog[open]')`));
const dialogText = await ev(`document.querySelector('dialog[open]').innerText`);
ok("forward all: confirmation wording", dialogText.includes("Forward all 2 paused requests unchanged?") && dialogText.includes("You haven't seen all of them."), JSON.stringify(dialogText));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Forward all').click()`);
await Promise.all([allA.done, allB.done]);
ok("forward all: both curls complete", allA.output() === "ok GET /intercept-all-a" && allB.output() === "ok GET /intercept-all-b", JSON.stringify([allA.output(), allB.output()]));
ok("forward all: target received both", received("/intercept-all-a").length === 1 && received("/intercept-all-b").length === 1);
ok("forward all: queue is empty", await queueCountIs(0));

// ---- Send to Repeater: a copy opens there, the request stays paused
pending = startCurl("-i", `${T}/intercept-repeater`, "-H", "X-Test: from-intercept");
ok("repeater: request pauses", await queueHas("/intercept-repeater"));
await click(TO_REPEATER);
ok("repeater: the copy opens in Repeater", await waitFor(visible(HEAD)));
ok("repeater: copy is labelled from Intercept", await ev(`[...document.querySelectorAll('header span')].some((e) => e.offsetParent !== null && e.innerText === 'from Intercept')`));
ok("repeater: copy holds the paused request", (await value(HEAD)).includes("/intercept-repeater") && (await value(HEAD)).includes("X-Test: from-intercept"), JSON.stringify(await value(HEAD)));
await goIntercept();
ok("repeater: the original is still paused", await queueHas("/intercept-repeater"));
await click(DROP);
await pending.done;
ok("repeater: dropping the original ends its curl", pending.output().includes("X-ProxyForge-Generated: intercept-dropped"), JSON.stringify(pending.output().slice(0, 200)));
ok("repeater: queue is empty afterwards", await queueCountIs(0));

// ---- Turn Intercept off again and leave the app clean
ok("clean: counts show none paused", (await text(COUNTS)).includes("Paused now: 0"), await text(COUNTS));
await click(SWITCH);
ok("off again: switch shows off", await switchIs(false));
ok("off again: sidebar notice is gone", await ev(`!document.querySelector('[data-testid="intercept-on-sidebar"]')`));
ok("off again: requests pass straight through", curl(`${T}/intercept-after-off`) === "ok GET /intercept-after-off");

finish();
