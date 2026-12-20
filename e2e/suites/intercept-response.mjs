// Intercept (responses) suite: forwarding a request with "Forward, then pause
// response", then forwarding the held response unchanged, forwarding an edited one
// with Ctrl+Enter, and dropping one. Responses that can't be held (over the 1 MiB
// cap, event streams) pass straight through with a notice. A request whose response
// must stay paused is sent with a curl started in the background, because the
// shared curl helper waits for the reply.
// Run it with node e2e/run.mjs.
import path from "node:path";
import { spawn } from "node:child_process";
import {
  RESP, S, clickText, curl, ev, finish, goHistory, key, ok, ports, received, selectRow, setup, setValue,
  shot, sleep, targetUrl, text, value, visible, waitFor,
} from "../lib/helpers.mjs";

const T = targetUrl;
const SWITCH = '[data-testid="intercept-switch"]';
const ROW = '[data-testid="intercept-row"]';
const COUNTDOWN = '[data-testid="intercept-countdown"]';
const FORWARD = '[data-testid="intercept-forward"]';
const FORWARD_PAUSE = '[data-testid="intercept-forward-pause-response"]';
const RHEAD = 'textarea[aria-label="Paused response line and headers"]';
const RBODY = 'textarea[aria-label="Paused response body"]';
const RFORWARD = '[data-testid="intercept-response-forward"]';
const RDROP = '[data-testid="intercept-response-drop"]';
const RTAG = '[data-testid="intercept-response-tag"]';
const REDITED = '[data-testid="intercept-response-edited"]';
const RFROM = '[data-testid="intercept-response-from"]';
const NOTICE = '[data-testid="intercept-notice"]';
const RESULT = '[data-testid="intercept-result"]';
const COUNTS = '[data-testid="intercept-counts"]';

const q = JSON.stringify;
const goIntercept = () => clickText("nav button", "Intercept");
const click = (sel) => ev(`document.querySelector(${q(sel)}).click()`);
const switchIs = (on) => waitFor(`document.querySelector(${q(SWITCH)})?.getAttribute('aria-checked') === ${q(String(on))}`);
const queueRows = (marker) =>
  `[...document.querySelectorAll(${q(ROW)})].filter((r) => r.offsetParent !== null${marker ? ` && r.innerText.includes(${q(marker)})` : ""})`;
const queueHas = (marker) => waitFor(`${queueRows(marker)}.length > 0`);
const queueCountIs = (n) => waitFor(`${queueRows()}.length === ${n}`);
const resultHas = (substr) => waitFor(`(window.__vis(${q(RESULT)})?.innerText ?? '').includes(${q(substr)})`);
const noticeHas = (substr) =>
  waitFor(`[...document.querySelectorAll(${q(NOTICE)})].some((e) => e.offsetParent !== null && e.innerText.includes(${q(substr)}))`);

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
ok("intercept off: request passes straight through", curl(`${T}/resp-control-off`) === "ok GET /resp-control-off");

// ---- Turn Intercept on
await waitFor(`!!document.querySelector(${q(SWITCH)}) && !document.querySelector(${q(SWITCH)}).disabled`);
await click(SWITCH);
ok("intercept on: switch shows on", await switchIs(true));

// ---- Control: a request forwarded normally never pauses its response
let pending = startCurl(`${T}/resp-control`);
ok("control: request pauses", await queueHas("/resp-control"));
await click(FORWARD);
await pending.done;
ok("control: curl completes with the target's reply", pending.output() === "ok GET /resp-control", JSON.stringify(pending.output()));
ok("control: the response did not pause", await queueCountIs(0));
ok("control: counts show no responses yet", (await text(COUNTS)).includes("Responses since launch: forwarded 0, edited 0, dropped 0, timed out 0"), await text(COUNTS));

// ---- Forward, then pause response: the response is held on its way back
pending = startCurl(`${T}/resp-forward`);
ok("pause: request pauses", await queueHas("/resp-forward"));
await click(FORWARD_PAUSE);
ok("pause: result says the response will pause", await resultHas("Forwarded GET /resp-forward unchanged. Its response will pause here when it arrives."), await text(RESULT));
ok("pause: response appears in the queue", await waitFor(visible(RTAG)));
ok("pause: queue row shows the response tag and its status", await ev(`${queueRows("/resp-forward")}[0]?.innerText.includes('response') && ${queueRows("/resp-forward")}[0]?.innerText.includes('200')`));
await sleep(300);
ok("pause: curl is still waiting", !pending.settled());
const firstCountdown = await countdownSeconds();
await sleep(1600);
const laterCountdown = await countdownSeconds();
ok("pause: countdown is ticking down", firstCountdown !== null && laterCountdown !== null && laterCountdown < firstCountdown, `${firstCountdown} -> ${laterCountdown}`);
ok("pause: counts show one paused", (await text(COUNTS)).includes("Paused now: 1"), await text(COUNTS));
ok("pause: editor says which request this answers", await waitFor(`(window.__vis(${q(RFROM)})?.innerText ?? '') === ${q(`GET http://127.0.0.1:${ports.target}/resp-forward`)}`), await text(RFROM));
ok("pause: editor shows the response as sent", await waitFor(`document.querySelector(${q(RHEAD)})?.value.startsWith('HTTP/1.1 200 OK')`) && (await value(RHEAD)).includes("X-Target: yes"), JSON.stringify(await value(RHEAD)));
ok("pause: editor shows the response body", (await value(RBODY)) === "ok GET /resp-forward", JSON.stringify(await value(RBODY)));
await shot(`${S}/shot-intercept-response.png`);

// While it is paused, History has no row for the exchange yet: it is recorded only
// once the response is released.
await goHistory();
await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/resp-control'))`);
ok("history: no row while the response is paused", await ev(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/resp-forward'))`));
await goIntercept();

// ---- Forward the response unchanged: the browser gets exactly what the target sent
await click(RFORWARD);
await pending.done;
ok("forward: curl completes with the target's reply", pending.output() === "ok GET /resp-forward", JSON.stringify(pending.output()));
ok("forward: result says sent on unchanged", await resultHas("Sent the response to GET /resp-forward on to the browser unchanged."), await text(RESULT));
ok("forward: queue is empty", await queueCountIs(0));
ok("forward: counts show one response forwarded", (await text(COUNTS)).includes("Responses since launch: forwarded 1, edited 0, dropped 0, timed out 0"), await text(COUNTS));

// ---- Edit the status line, a header and the body, then forward with Ctrl+Enter
pending = startCurl("-i", `${T}/resp-edit`);
ok("edit: request pauses", await queueHas("/resp-edit"));
await click(FORWARD_PAUSE);
ok("edit: response pauses", await waitFor(visible(RTAG)));
await waitFor(`document.querySelector(${q(RHEAD)})?.value.startsWith('HTTP/1.1 200 OK')`);
await setValue(RHEAD, (await value(RHEAD)).replace("HTTP/1.1 200 OK", "HTTP/1.1 201 Created").replace("X-Target: yes", "X-Target: edited"));
await setValue(RBODY, "edited response body");
ok("edit: edited mark shows in the editor", await waitFor(visible(REDITED)));
ok("edit: edited mark shows on the queue row", await ev(`${queueRows("/resp-edit")}[0]?.innerText.includes('edited')`));
await ev(`document.querySelector(${q(RHEAD)}).focus()`);
await key("Enter", 2);
await pending.done;
ok(
  "Ctrl+Enter: curl completes with the edited status",
  pending.output().startsWith("HTTP/1.1 201") && pending.output().includes("edited response body"),
  JSON.stringify(pending.output().slice(0, 200)),
);
ok("Ctrl+Enter: curl got the edited header", pending.output().includes("X-Target: edited") && !pending.output().includes("X-Target: yes"), JSON.stringify(pending.output().slice(0, 200)));
ok("Ctrl+Enter: curl did not get the original body", !pending.output().includes("ok GET /resp-edit"));
ok("edit: result says sent on with edits", await resultHas("Sent the response to GET /resp-edit on to the browser with your edits."), await text(RESULT));
ok("edit: queue is empty", await queueCountIs(0));
ok("edit: counts show one response edited", (await text(COUNTS)).includes("Responses since launch: forwarded 1, edited 1, dropped 0, timed out 0"), await text(COUNTS));
await goHistory();
ok(
  "history: edited row is marked response edited",
  await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/resp-edit') && r.querySelector('[data-testid="history-response-edited-mark"]'))`),
);
ok("history: edited exchange opens in the detail view", await selectRow("/resp-edit"));
const respText = await text(RESP);
ok("history: detail shows the edited status", respText.includes("201"), respText.slice(0, 200));
ok("history: detail shows the edited header", respText.includes("X-Target:") && respText.includes("edited"), respText.slice(0, 300));
ok("history: detail shows the edited body", respText.includes("edited response body"), respText.slice(0, 300));
ok(
  "history: detail says the response was edited in Intercept",
  await waitFor(`(document.querySelector('[data-testid="history-response-edited-detail"]')?.innerText ?? '').includes('edited in Intercept')`),
);
await goIntercept();

// ---- Drop the response: the browser gets ProxyForge's 502, and History records it
pending = startCurl("-i", `${T}/resp-drop`);
ok("drop: request pauses", await queueHas("/resp-drop"));
await click(FORWARD_PAUSE);
ok("drop: response pauses", await waitFor(visible(RTAG)));
await click(RDROP);
await pending.done;
ok("drop: curl gets ProxyForge's 502", pending.output().startsWith("HTTP/1.1 502") && pending.output().includes("X-ProxyForge-Generated: intercept-response-dropped"), JSON.stringify(pending.output().slice(0, 200)));
ok("drop: reply says the response never reached the browser", pending.output().includes("ProxyForge dropped this response in Intercept before the browser received it") && pending.output().includes("The website's response never reached the browser."));
ok("drop: result says the browser got a ProxyForge message", await resultHas("Dropped the response to GET /resp-drop. The browser got a ProxyForge message instead."), await text(RESULT));
ok("drop: the request did reach the target", received("/resp-drop").length === 1);
ok("drop: queue is empty", await queueCountIs(0));
ok("drop: counts show one response dropped", (await text(COUNTS)).includes("Responses since launch: forwarded 1, edited 1, dropped 1, timed out 0"), await text(COUNTS));
await goHistory();
// A dropped response IS recorded — the deliberate contrast with a dropped request.
ok("history: the dropped response is recorded", await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/resp-drop'))`));
ok("history: dropped exchange opens in the detail view", await selectRow("/resp-drop"));
const dropText = await text(RESP);
ok("history: detail shows the generated 502", dropText.includes("502") && dropText.includes("intercept-response-dropped"), dropText.slice(0, 300));
await goIntercept();

// ---- Too large to hold: the response passes straight through, with a notice
pending = startCurl(`${T}/big`);
ok("big: request pauses", await queueHas("/big"));
await click(FORWARD_PAUSE);
await pending.done;
ok("big: the whole response reached the browser", pending.output().length === 1572864 && pending.output().startsWith("0123456789abcdef"), `length ${pending.output().length}`);
ok(
  "big: notice says it went without pausing",
  await noticeHas("The response to GET /big went to the browser without pausing: it was too large to hold."),
  JSON.stringify(await ev(`[...document.querySelectorAll(${q(NOTICE)})].map((e) => e.innerText)`)),
);
ok("big: nothing is paused", await queueCountIs(0));

// ---- An event stream: it passes straight through too, with its own notice
pending = startCurl(`${T}/stream`);
ok("stream: request pauses", await queueHas("/stream"));
await click(FORWARD_PAUSE);
await pending.done;
ok("stream: the events reached the browser", pending.output().includes("data: first event") && pending.output().includes("data: second event"), JSON.stringify(pending.output()));
ok(
  "stream: notice says it went without pausing",
  await noticeHas("The response to GET /stream went to the browser without pausing: it is an open-ended event stream."),
  JSON.stringify(await ev(`[...document.querySelectorAll(${q(NOTICE)})].map((e) => e.innerText)`)),
);
ok("stream: nothing is paused", await queueCountIs(0));

// ---- Turn Intercept off again and leave the app clean
ok("clean: counts show none paused", (await text(COUNTS)).includes("Paused now: 0"), await text(COUNTS));
await click(SWITCH);
ok("off again: switch shows off", await switchIs(false));
ok("off again: sidebar notice is gone", await ev(`!document.querySelector('[data-testid="intercept-on-sidebar"]')`));
ok("off again: requests pass straight through", curl(`${T}/resp-after-off`) === "ok GET /resp-after-off");

finish();
