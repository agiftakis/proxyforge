// Proxy upstream suite: the "Ignore upstream certificate errors" switch. HTTPS goes
// through the proxy to the test server's self-signed port, with curl trusting only
// this run's ProxyForge CA (never -k), so the only certificate that can fail is the
// website's own. Run it with node e2e/run.mjs.
import {
  RESP, caCert, curl, ev, finish, goHistory, goRepeater, ok, ports, selectRow, setChecked, setup, shot, S, text,
  visible, waitFor,
} from "../lib/helpers.mjs";

const secure = `https://127.0.0.1:${ports.targetTls}`;
const SWITCH = 'input[role="switch"]';
const SIDEBAR_WARNING = '[data-testid="cert-checks-off-sidebar"]';
const HISTORY_WARNING = '[data-testid="cert-checks-off-history"]';
const WARNING = "Upstream certificate checks are OFF - ProxyForge will connect to websites with invalid certificates.";

/**
 * HTTPS through the proxy, trusting only this run's CA. Returns curl's output with
 * headers. --ssl-no-revoke only skips Windows' revocation lookup, which can't succeed
 * for certificates from a local CA (they name no revocation server); curl still
 * checks the chain against --cacert and the host name.
 */
const fetchSecure = (path) => curl("-i", "--ssl-no-revoke", "--cacert", caCert, `${secure}${path}`);
/** The response inside the tunnel: everything after curl's CONNECT reply. */
const inner = (out) => out.slice(out.indexOf("\r\n\r\n") + 4);

await setup();

// ---- Fresh launch: checks on.
ok("switch is off on a fresh launch", (await ev(`document.querySelector(${JSON.stringify(SWITCH)}).checked`)) === false);
ok("no warning on a fresh launch", !(await ev(`!!document.querySelector(${JSON.stringify(SIDEBAR_WARNING)}) || !!document.querySelector(${JSON.stringify(HISTORY_WARNING)})`)));

// ---- Checks on: the self-signed website is refused with ProxyForge's own 502.
let out = fetchSecure("/upstream-checked");
let resp = inner(out);
ok("checks on: 502 from ProxyForge", resp.startsWith("HTTP/1.1 502"), JSON.stringify(out.slice(0, 200)));
ok("checks on: X-ProxyForge-Generated header", /\r\nX-ProxyForge-Generated: upstream-certificate-failed\r\n/.test(resp));
ok("checks on: plain text", /\r\nContent-Type: text\/plain; charset=utf-8\r\n/i.test(resp));
ok("checks on: names the host", resp.includes(`ProxyForge did not connect to 127.0.0.1:${ports.targetTls}: the website's certificate failed verification.`));
ok("checks on: reason is the untrusted CA (not name or expiry)", resp.includes("Reason: it is signed by an authority this computer doesn't trust (it may be self-signed)."), resp.split("\r\n\r\n")[1]?.split("\n")[2]);
ok("checks on: names the switch", resp.includes('"Ignore upstream certificate errors"'));
ok("curl trusted the ProxyForge CA (no TLS error)", !out.startsWith("ERR"), out.slice(0, 120));
const unverified = curl("-i", "--ssl-no-revoke", `${secure}/upstream-no-ca`);
ok("curl still verifies: without --cacert it rejects the proxy's certificate", unverified.startsWith("ERR curl: (60)"), JSON.stringify(unverified.slice(0, 100)));

// ---- History records ProxyForge's 502, with the header visible in the detail view.
ok("history: row recorded", await selectRow("/upstream-checked"));
ok("history: status 502", await ev(`[...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes('/upstream-checked'))?.innerText.includes('502')`));
ok("history: detail shows X-ProxyForge-Generated", await waitFor(`(window.__vis(${JSON.stringify(RESP)})?.innerText ?? '').includes('X-ProxyForge-Generated: upstream-certificate-failed')`), (await text(RESP)).slice(0, 300));

// ---- Switch on: connects, and the warning shows in both places.
await setChecked(SWITCH, true);
ok("switch on: sidebar warning", await waitFor(visible(SIDEBAR_WARNING)));
ok("switch on: history banner", await waitFor(visible(HISTORY_WARNING)));
ok("switch on: warning wording", (await ev(`document.querySelector(${JSON.stringify(SIDEBAR_WARNING)}).innerText`)) === WARNING && (await ev(`document.querySelector(${JSON.stringify(HISTORY_WARNING)}).innerText`)) === WARNING);
await shot(`${S}/shot-upstream-off.png`);
await goRepeater();
ok("switch on: sidebar warning visible from Repeater", await waitFor(visible(SIDEBAR_WARNING)));
await goHistory();
out = fetchSecure("/upstream-ignored");
resp = inner(out);
ok("switch on: request succeeds", resp.startsWith("HTTP/1.1 200") && resp.endsWith("secure ok"), JSON.stringify(resp.slice(0, 160)));
ok("switch on: no ProxyForge header", !/X-Proxyforge-Generated/i.test(resp));

// ---- Switch off again: refused again, warnings gone.
await setChecked(SWITCH, false);
ok("switch off: sidebar warning gone", await waitFor(`!document.querySelector(${JSON.stringify(SIDEBAR_WARNING)})`));
ok("switch off: history banner gone", await waitFor(`!document.querySelector(${JSON.stringify(HISTORY_WARNING)})`));
resp = inner(fetchSecure("/upstream-rechecked"));
ok("switch off: 502 again", resp.startsWith("HTTP/1.1 502") && /X-Proxyforge-Generated: upstream-certificate-failed/i.test(resp), JSON.stringify(resp.slice(0, 160)));

finish();
