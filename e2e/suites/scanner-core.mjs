// Scanner suite: the passive scanner end to end. The target server serves
// deliberately misconfigured pages (plain HTTP and HTTPS); the suite checks
// that the expected findings appear on the Scanner screen, that repeats
// dedupe into a count, that a finding never carries a cookie value, that the
// scanner itself sends nothing, that the example link opens the exchange in
// History, that a history backfill recounts nothing, and that findings
// survive a page reload (they live in the database, not the page). Run it
// with node e2e/run.mjs.
import {
  caCert, clickText, curl, ev, finish, goHistory, ok, ports, received, setChecked, setValue, setup, sleep,
  text, visible, waitFor,
} from "../lib/helpers.mjs";

const T = `http://127.0.0.1:${ports.target}`;
const TLS = `https://127.0.0.1:${ports.targetTls}`;
const HTTP_HOST = `127.0.0.1:${ports.target}`;
const TLS_HOST = `127.0.0.1:${ports.targetTls}`;
const SCREEN = '[data-testid="scanner-screen"]';
const NOTE = '[data-testid="scanner-scan-note"]';
const SWITCH = 'input[role="switch"]';

const q = JSON.stringify;
const goScanner = () => clickText("nav button", "Scanner");
const rowExpr = (rule, host) =>
  `[...document.querySelectorAll('[data-testid="scanner-finding"]')].find((r) => r.dataset.rule === ${q(rule)} && r.dataset.host === ${q(host)})`;
const rowText = (rule, host) => ev(`(${rowExpr(rule, host)}?.innerText ?? '')`);
const rowsFor = (rule, host) =>
  ev(`[...document.querySelectorAll('[data-testid="scanner-finding"]')].filter((r) => r.dataset.rule === ${q(rule)} && r.dataset.host === ${q(host)}).length`);
const countOf = async (rule, host) => {
  const m = (await rowText(rule, host)).match(/×(\d+)/);
  return m ? Number(m[1]) : 0;
};
const countIs = (rule, host, n) =>
  waitFor(`(() => { const m = (${rowExpr(rule, host)}?.innerText ?? '').match(/×(\\d+)/); return m && Number(m[1]) === ${n}; })()`, 20000);

await setup();
await goScanner();
ok("screen: the Scanner screen opens", await waitFor(visible(SCREEN)));

// Baselines first: earlier suites have already pushed traffic through this
// app, and their exchanges may already have produced findings on these
// hosts. Every count below is relative to what was there before this suite
// added its own traffic.
const base = {
  csp: await countOf("missing-csp", HTTP_HOST),
  password: await countOf("password-field-over-http", HTTP_HOST),
  hsts: await countOf("missing-hsts", TLS_HOST),
};

// ---- Plain HTTP: the bad login page, fetched twice through the proxy.
curl(`${T}/scanner-bad`);
curl(`${T}/scanner-bad`);
ok("http: the target received exactly the two fetches (the scanner sent nothing itself)",
  received("/scanner-bad").length === 2, String(received("/scanner-bad").length));

ok("http: missing CSP appears, counted twice for two fetches", await countIs("missing-csp", HTTP_HOST, base.csp + 2),
  await rowText("missing-csp", HTTP_HOST));
ok("http: password field over HTTP appears, counted twice", await countIs("password-field-over-http", HTTP_HOST, base.password + 2),
  await rowText("password-field-over-http", HTTP_HOST));
for (const rule of ["missing-nosniff", "missing-clickjacking-protection", "cacheable-sensitive", "cookie-no-httponly", "cookie-no-samesite"]) {
  ok(`http: ${rule} appears`, (await rowsFor(rule, HTTP_HOST)) >= 1);
}
ok("http: version disclosure is split by header (Server and X-Powered-By)",
  (await rowsFor("version-disclosure", HTTP_HOST)) === 2, String(await rowsFor("version-disclosure", HTTP_HOST)));
const cookieRow = await rowText("cookie-no-httponly", HTTP_HOST);
ok("http: the cookie finding names the cookie but never its value",
  cookieRow.includes("sessionid") && !cookieRow.includes("abc123"), cookieRow);
ok("http: no Secure finding on a plain-HTTP page (that rule is HTTPS-only)",
  (await rowsFor("cookie-no-secure", HTTP_HOST)) === 0);

// ---- The example link opens the exchange in Proxy History, and History
// holds only the two real fetches: scanning added no traffic.
await ev(`${rowExpr("missing-csp", HTTP_HOST)}.querySelector('button').click()`);
ok("example: History detail opens on a scanner-bad exchange",
  await waitFor(`[...document.querySelectorAll('section[aria-label="Request"]')].some((s) => s.offsetParent !== null && s.innerText.includes('/scanner-bad'))`),
);
ok("example: History holds exactly the two fetches, no scanner traffic",
  await ev(`[...document.querySelectorAll('tbody tr')].filter((r) => r.innerText.includes('/scanner-bad')).length === 2`));

// ---- Host filter narrows the list.
await goScanner();
await waitFor(visible(SCREEN));
await setValue('[data-testid="scanner-host-filter"]', "18099");
ok("filter: only the plain-HTTP host's findings show",
  await waitFor(`[...document.querySelectorAll('[data-testid="scanner-finding"]')].every((r) => r.dataset.host === ${q(HTTP_HOST)}) && document.querySelectorAll('[data-testid="scanner-finding"]').length > 0`));
await setValue('[data-testid="scanner-host-filter"]', "");
await waitFor(`[...document.querySelectorAll('[data-testid="scanner-finding"]')].length > 0`);

// ---- Backfill: once live scanning has settled, scanning history again
// must recount nothing — every exchange is claimed exactly once.
let settled = -1;
for (let i = 0; i < 10; i++) {
  const now = await countOf("missing-csp", HTTP_HOST);
  if (now === settled && now > 0) break;
  settled = now;
  await sleep(1500);
}
await ev(`document.querySelector(${q('[data-testid="scanner-scan-history"]')}).click()`);
ok("backfill: the scan reports its result", await waitFor(`(window.__vis(${q(NOTE)})?.innerText ?? '').length > 0`), await text(NOTE));
await sleep(1000);
ok("backfill: counts are unchanged (no exchange counted twice)",
  (await countOf("missing-csp", HTTP_HOST)) === settled,
  `before ${settled}, after ${await countOf("missing-csp", HTTP_HOST)}`);

// ---- HTTPS: the misconfigured TLS page, with upstream certificate checks
// off (the target's certificate is self-signed).
await setChecked(SWITCH, true);
curl("-i", "--ssl-no-revoke", "--cacert", caCert, `${TLS}/scanner-bad-tls`);
ok("https: missing HSTS appears", await countIs("missing-hsts", TLS_HOST, base.hsts + 1),
  await rowText("missing-hsts", TLS_HOST));
for (const rule of ["cookie-no-secure", "cookie-no-httponly", "mixed-content", "missing-csp"]) {
  ok(`https: ${rule} appears`, (await rowsFor(rule, TLS_HOST)) >= 1);
}
const tlsCookieRow = await rowText("cookie-no-secure", TLS_HOST);
ok("https: the cookie finding names the cookie but never its value",
  tlsCookieRow.includes("tlsid") && !tlsCookieRow.includes("xyz789"), tlsCookieRow);
await setChecked(SWITCH, false);

// ---- Persistence: a full page reload loses nothing, because findings are
// read back from the database.
const cspBeforeReload = await countOf("missing-csp", HTTP_HOST);
await setup();
await goScanner();
await waitFor(visible(SCREEN));
ok("persistence: findings survive a page reload, counts intact",
  (await countOf("missing-csp", HTTP_HOST)) === cspBeforeReload && cspBeforeReload > 0,
  `before ${cspBeforeReload}, after ${await countOf("missing-csp", HTTP_HOST)}`);
ok("persistence: the HTTPS host's findings survive too", (await rowsFor("missing-hsts", TLS_HOST)) >= 1);

finish();
