// Intruder suite: the four attack types end to end against the target server,
// the live request count, the Host-header marker rule, the over-10,000
// confirmation gate, Stop cancelling sends in flight, and proof that results
// never reach Proxy History. Placement is always checked from what the target
// actually received. Run it with node e2e/run.mjs.
import {
  clickText, curl, ev, finish, goHistory, ok, received, setSelect, setValue, setup, sleep, splitRaw, targetUrl, text,
  value, visible, waitFor,
} from "../lib/helpers.mjs";

const T = targetUrl;
const HOSTPORT = `127.0.0.1:${new URL(T).port}`;
const HEAD_I = 'textarea[aria-label="Intruder request line and headers"]';
const HOST_I = '[data-testid="intruder-screen"] input[aria-label="Target host"]';
const PORT_I = '[data-testid="intruder-screen"] input[aria-label="Target port"]';
const TYPE = '[data-testid="intruder-attack-type"]';
const TOTAL = '[data-testid="intruder-total"]';
const COUNT_ERR = '[data-testid="intruder-count-error"]';
const START = '[data-testid="intruder-start"]';
const STOP = '[data-testid="intruder-stop"]';
const STATUS = '[data-testid="intruder-status"]';
const DETAIL = '[data-testid="intruder-detail"]';
const setValues = (i) => `[data-testid="intruder-set-${i}-values"]`;
const setKind = (i) => `select[aria-label="Payload set ${i + 1} kind"]`;
const rangeInput = (i, part) => `input[aria-label="Payload set ${i + 1} range ${part}"]`;

const q = JSON.stringify;
const goIntruder = () => clickText("nav button", "Intruder");
const click = (sel) => ev(`document.querySelector(${q(sel)}).click()`);
const statusIs = (word, extra = "") =>
  waitFor(`(window.__vis(${q(STATUS)})?.innerText ?? '').includes(${q(word)})${extra}`, 20000);
const totalIs = (label) => waitFor(`(window.__vis(${q(TOTAL)})?.innerText ?? '').startsWith(${q(label)})`);
const resultRows = () =>
  ev(`[...document.querySelectorAll('[data-testid^="intruder-result-"]')].filter((r) => r.offsetParent !== null).length`);

/** Starts each scenario from a blank Intruder draft aimed at the target server. */
async function newAttack(head) {
  await setup();
  await goIntruder();
  await click('[data-testid="intruder-new-blank"]');
  await waitFor(visible(HEAD_I));
  await setValue(HOST_I, "127.0.0.1");
  await setValue(PORT_I, new URL(T).port);
  await setValue(HEAD_I, head);
}

/** Starts the attack and waits for it to finish. */
async function runToDone() {
  await waitFor(`!document.querySelector(${q(START)}).disabled`);
  await click(START);
  return statusIs("done");
}

/** What the target received for a prefix, as "path + head" strings. */
function hits(prefix) {
  return received(prefix).map((raw) => {
    const [head] = splitRaw(raw);
    return head;
  });
}

// ---- Sniper: each position in turn, the other keeps its default. The count
// preview says 4 (2 positions x 2 payloads) before anything is sent.
await newAttack(`GET /intruder-sniper/§id§ HTTP/1.1\nHost: ${HOSTPORT}\nX-Tag: §tag§`);
await setValue(setValues(0), "1\n2");
ok("sniper: count preview is positions x payloads", await totalIs("4 requests"), await text(TOTAL));
ok("sniper: run finishes", await runToDone(), await text(STATUS));
ok("sniper: status reports 4 of 4", (await text(STATUS)).includes("4 of 4"), await text(STATUS));
let got = hits("/intruder-sniper/");
ok(
  "sniper: target received each position's payloads with the other default",
  got.length === 4 &&
    got.some((h) => h.includes("GET /intruder-sniper/1 ") && h.includes("X-Tag: tag")) &&
    got.some((h) => h.includes("GET /intruder-sniper/2 ") && h.includes("X-Tag: tag")) &&
    got.some((h) => h.includes("GET /intruder-sniper/id ") && h.includes("X-Tag: 1")) &&
    got.some((h) => h.includes("GET /intruder-sniper/id ") && h.includes("X-Tag: 2")),
  JSON.stringify(got),
);
ok("sniper: results table has 4 rows", (await resultRows()) === 4);
// Wait for the row before clicking it: if the results never arrive, the
// checks above and below fail on their own instead of the click throwing
// and taking the rest of the suite down with it.
const rowShown = await waitFor(visible('[data-testid="intruder-result-1"]'));
if (rowShown) await click('[data-testid="intruder-result-1"]');
ok("sniper: row detail shows the response", rowShown && (await waitFor(`(window.__vis(${q(DETAIL)})?.innerText ?? '').includes('200 OK')`)), await text(DETAIL));

// Results live in memory only: a control request proves History is loading,
// and no Intruder request appears there.
ok("history control: request through the proxy is captured", curl(`${T}/intruder-history-control`) === "ok GET /intruder-history-control");
await goHistory();
await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intruder-history-control'))`);
ok(
  "history: no Intruder request is recorded",
  await ev(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/intruder-sniper'))`),
);

// ---- Battering Ram: the same payload in every position, one request per payload.
await newAttack(`GET /intruder-br/§v§ HTTP/1.1\nHost: ${HOSTPORT}\nX-V: §v§`);
await setSelect(TYPE, "battering-ram");
await setValue(setValues(0), "a\nb\nc");
ok("battering ram: count preview is the payload count", await totalIs("3 requests"), await text(TOTAL));
ok("battering ram: run finishes", await runToDone(), await text(STATUS));
got = hits("/intruder-br/");
ok(
  "battering ram: each payload went in both positions at once",
  got.length === 3 &&
    ["a", "b", "c"].every((v) => got.some((h) => h.includes(`GET /intruder-br/${v} `) && h.includes(`X-V: ${v}`))),
  JSON.stringify(got),
);

// ---- Pitchfork: one set per position, zipped to the shortest.
await newAttack(`GET /intruder-pf/§a§/§b§ HTTP/1.1\nHost: ${HOSTPORT}`);
await setSelect(TYPE, "pitchfork");
await setValue(setValues(0), "x\ny\nz");
await setValue(setValues(1), "1\n2");
ok("pitchfork: count preview is the shortest set", await totalIs("2 requests"), await text(TOTAL));
ok("pitchfork: run finishes", await runToDone(), await text(STATUS));
got = hits("/intruder-pf/");
ok(
  "pitchfork: sets were zipped",
  got.length === 2 &&
    got.some((h) => h.includes("GET /intruder-pf/x/1 ")) &&
    got.some((h) => h.includes("GET /intruder-pf/y/2 ")),
  JSON.stringify(got),
);

// ---- Cluster Bomb: every combination of the two sets.
await newAttack(`GET /intruder-cb/§a§/§b§ HTTP/1.1\nHost: ${HOSTPORT}`);
await setSelect(TYPE, "cluster-bomb");
await setValue(setValues(0), "x\ny");
await setValue(setValues(1), "1\n2");
ok("cluster bomb: count preview is the product", await totalIs("4 requests"), await text(TOTAL));
ok("cluster bomb: run finishes", await runToDone(), await text(STATUS));
got = hits("/intruder-cb/");
ok(
  "cluster bomb: every combination arrived",
  got.length === 4 &&
    ["x/1", "x/2", "y/1", "y/2"].every((pair) => got.some((h) => h.includes(`GET /intruder-cb/${pair} `))),
  JSON.stringify(got),
);

// ---- Host rule: a marker in the Host header's value is refused in the count
// preview, with the reason on show, and nothing can be started.
// (The CRLF rule has no UI scenario: payloads are typed one per line, so a
// line break can never be part of a typed payload. It is covered by the Go
// engine tests, where inputs arrive as the backend receives them.)
await newAttack(`GET /intruder-host HTTP/1.1\nHost: §${HOSTPORT}§`);
await setValue(setValues(0), "a\nb");
ok(
  "host: count preview refuses a marker in the Host value",
  await waitFor(`(window.__vis(${q(COUNT_ERR)})?.innerText ?? '').includes('Host header')`),
  await text(COUNT_ERR),
);
ok("host: start is disabled", await ev(`document.querySelector(${q(START)}).disabled`));
ok("host: nothing was sent", received("/intruder-host").length === 0);

// ---- Over 10,000: the count preview shows the exact total, starting asks
// for confirmation with that count, and cancelling sends nothing.
await newAttack(`GET /intruder-big/§n§ HTTP/1.1\nHost: ${HOSTPORT}`);
await setSelect(setKind(0), "range");
await setValue(rangeInput(0, "from"), "0");
await setValue(rangeInput(0, "to"), "10000");
await setValue(rangeInput(0, "step"), "1");
ok("big: count preview shows the exact total", await totalIs("10,001 requests"), await text(TOTAL));
await click(START);
// Wait for the dialog before reading or dismissing it: if it never
// appears, the checks fail on their own instead of the read throwing
// and taking the rest of the suite down with it.
const dialogShown = await waitFor(`!!document.querySelector('dialog[open]')`);
ok("big: confirmation dialog appears", dialogShown);
const dialogText = dialogShown ? await ev(`document.querySelector('dialog[open]').innerText`) : "";
ok("big: dialog carries the exact count", dialogShown && dialogText.includes("10,001 requests"), JSON.stringify(dialogText));
if (dialogShown) await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
await sleep(500);
ok("big: cancelling sent nothing", received("/intruder-big").length === 0);
ok("big: no results appeared", (await resultRows()) === 0);

// ---- Stop: with two sends hanging at the target, Stop ends the run and no
// further sends start. (targetsrv hangs any path starting with /hang; the
// -intruder suffix keeps this suite's received log separate.)
await newAttack(`GET /hang-intruder/§n§ HTTP/1.1\nHost: ${HOSTPORT}`);
await setValue(setValues(0), "1\n2\n3\n4\n5\n6\n7\n8");
await setValue('[data-testid="intruder-concurrency"]', "2");
ok("stop: count preview is 8", await totalIs("8 requests"), await text(TOTAL));
await click(START);
for (let i = 0; i < 50 && received("/hang-intruder").length < 2; i++) await sleep(100);
ok("stop: two sends reach the hanging target", received("/hang-intruder").length === 2, String(received("/hang-intruder").length));
await click(STOP);
ok("stop: run reports stopped", await statusIs("stopped"), await text(STATUS));
const atStop = received("/hang-intruder").length;
await sleep(600);
ok("stop: no new sends after stopping", received("/hang-intruder").length === atStop && atStop >= 1 && atStop < 8, `at stop: ${atStop}, later: ${received("/hang-intruder").length}`);
ok("stop: fewer results than the total", (await resultRows()) < 8, String(await resultRows()));

finish();
