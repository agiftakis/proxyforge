// Core suite: Proxy History regression and Repeater end to end (edit, send,
// byte-exact bodies, errors, cancel, warnings). Run it with node e2e/run.mjs.
import zlib from "node:zlib";
import {
  BODY, HEAD, REQ, RESP, S, clickText, curl, ev, file, finish, goHistory, goRepeater, key, lastReceived, ports,
  ok, received, selectRow, sendAndWait, sendBtn, sendToRepeater, setChecked, setSelect, setup, setValue, shot, splitRaw,
  sleep, targetUrl, text, value, visible, waitFor,
} from "../lib/helpers.mjs";

const T = targetUrl;
await setup();

// ---- Phase 1 regression: live capture and detail view
curl(`${T}/e2e?x=1`, '-H', 'X-Test: original', '-H', 'Content-Type: text/plain', '-H', 'Proxy-Connection: keep-alive', '--data-binary', 'original body');
ok('history: captured request appears live', await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/e2e?x=1'))`));
ok('history: detail view shows the request', (await selectRow('/e2e?x=1')) && (await text(REQ)).includes('X-Test: original'));

// ---- End-to-end: edit a header and the body, send
ok('send to repeater opens the editor', await sendToRepeater('/e2e?x=1'));
let head = await value(HEAD);
ok('rebuilt head drops Proxy-Connection', !head.includes('Proxy-Connection') && head.startsWith(`POST /e2e?x=1 HTTP/1.1\nHost: 127.0.0.1:${ports.target}`), JSON.stringify(head));
ok('proxy-only note lists Proxy-Connection', (await text(REQ)).includes('Proxy-only headers were removed from the rebuilt request: Proxy-Connection.'));
ok('header-order note shown', (await text(REQ)).includes('header names use standard capitalisation'));
ok('Host behaviour note shown', (await text(REQ)).includes('The Host header is sent exactly as written'));
ok('line-break note shown', (await text(REQ)).includes('Line-break restoration is approximate'));
ok('TLS toggle off by default', (await ev(`document.querySelector('header input[type=checkbox]').checked`)) === false);
await setValue(HEAD, head.replace('X-Test: original', 'X-Test: edited'));
await setValue(BODY, 'edited body\nline2');
ok('encoding statement shown', (await text('[data-testid=body-encoding]')).startsWith('Sent uncompressed. Edited'), await text('[data-testid=body-encoding]'));
let resp = await sendAndWait('keys');
let [rh, rb] = splitRaw(lastReceived('/e2e'));
ok('Ctrl+Enter sent; target got the edited header', rh.includes('X-Test: edited') && !rh.includes('X-Test: original'), JSON.stringify(rh));
ok('target got the edited body exactly', rb.toString() === 'edited body\nline2' && rh.includes('Content-Length: 17'), JSON.stringify(rb.toString()));
ok('target did not get Proxy-Connection', !rh.includes('Proxy-Connection'));
ok('response shows status and body', resp.includes('200') && resp.includes('ok POST /e2e?x=1') && resp.includes('X-Target'), JSON.stringify(resp.slice(0, 200)));
await shot(`${S}/shot-e2e.png`);
ok('stored history row unchanged', (await selectRow('/e2e?x=1')) && (await text(REQ)).includes('X-Test: original'));
ok('repeater kept its edits while away', (await goRepeater()) && (await value(HEAD)).includes('X-Test: edited'));

// ---- Header-only edit: body byte for byte
const crlfBody = Buffer.from('a=1\r\nb=2\r\nlone\rcr\r\nend');
curl(`${T}/hdronly`, '-H', 'Content-Type: text/plain', '--data-binary', '@' + file('crlf.txt', crlfBody));
ok('header-only: opened', await sendToRepeater('/hdronly'));
await setValue(HEAD, (await value(HEAD)) + '\nX-Only: header');
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/hdronly'));
ok('header-only: body byte-identical to stored', rb.equals(crlfBody) && rh.includes('X-Only: header'), JSON.stringify(rb.toString()));

// ---- Amendment B: edit the body, change it back, send
ok('revert: opened', await sendToRepeater('/hdronly'));
const original = await value(BODY);
await setValue(BODY, original + 'zzz');
ok('revert: edit is noticed', (await text(REQ)).includes('body edited'));
await setValue(BODY, original);
ok('revert: reverted body is not edited', !(await text(REQ)).includes('body edited'));
const before = received('/hdronly').length;
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/hdronly'));
ok('revert: body byte-identical to stored', rb.equals(crlfBody) && received('/hdronly').length === before + 1, JSON.stringify(rb.toString()));

// ---- Edited CRLF body gets CRLF back
await setValue(BODY, original.replace('end', 'END'));
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/hdronly'));
ok('edited mixed body: sent as typed', rb.toString() === 'a=1\nb=2\nlone\ncr\nEND', JSON.stringify(rb.toString()));
// The original had a lone CR, so its style is mixed: sent as typed, with a note.
ok('mixed line-break note shown', (await text(RESP)).includes('mixed line-break styles'), JSON.stringify(rb.toString()));

// ---- Edited pure-CRLF multipart body gets CRLF back, never doubled
const mp = Buffer.from('--b\r\nContent-Disposition: form-data; name="f"\r\n\r\nvalue\r\n--b--\r\n');
curl(`${T}/multipart`, '-H', 'Content-Type: multipart/form-data; boundary=b', '--data-binary', '@' + file('mp.txt', mp));
ok('multipart: opened', await sendToRepeater('/multipart'));
await setValue(BODY, (await value(BODY)).replace('value', 'edited value'));
ok('multipart: statement says CRLF restored', (await text('[data-testid=body-encoding]')).includes('converted back to CRLF'));
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/multipart'));
const wantMp = mp.toString().replace('value', 'edited value');
ok('multipart: CRLF restored, no doubled CR, correct length', rb.toString() === wantMp && !rb.includes('\r\r') && rh.includes(`Content-Length: ${wantMp.length}`), JSON.stringify(rb.toString()));

// ---- Hostile HTML renders as text
curl(`${T}/hostile`);
ok('hostile: opened', await sendToRepeater('/hostile'));
resp = await sendAndWait();
ok('hostile: shown as text', resp.includes('<script>window.__pwned=2</script>') && resp.includes('onerror='));
ok('hostile: nothing ran or rendered', (await ev('window.__pwned === undefined')) && (await ev(`!document.querySelector('${RESP} img, ${RESP} script, #pwn')`)));
await shot(`${S}/shot-hostile.png`);

// ---- Errors, recovery, cancel
ok('errors: opened', await sendToRepeater('/e2e?x=1'));
await setValue('input[aria-label="Target port"]', '1');
resp = await sendAndWait();
ok('refused error shown with kind', resp.includes('Connection refused') && resp.includes('(refused)') && resp.includes('Nothing was sent'), JSON.stringify(resp));
await setValue('input[aria-label="Target host"]', 'no-such-host.invalid');
await setValue('input[aria-label="Target port"]', '80');
resp = await sendAndWait();
ok('DNS error shown with kind', resp.includes('DNS lookup failed') && resp.includes('(dns)'), JSON.stringify(resp));
await setValue('input[aria-label="Target host"]', '127.0.0.1');
await setValue('input[aria-label="Target port"]', String(ports.targetTls));
await setSelect('select[aria-label="Scheme"]', 'https');
resp = await sendAndWait();
ok('TLS error shown with kind', resp.includes('TLS error') && resp.includes('(tls)'), JSON.stringify(resp.slice(0, 200)));
await setChecked('header input[type=checkbox]', true);
resp = await sendAndWait();
ok('ignore TLS errors: succeeds', resp.includes('200') && resp.includes('secure ok'), JSON.stringify(resp.slice(0, 200)));
await setChecked('header input[type=checkbox]', false);
await setSelect('select[aria-label="Scheme"]', 'http');
await setValue('input[aria-label="Target port"]', '99999');
ok('invalid port: Send disabled with warning', (await ev(`document.querySelector('${sendBtn}').disabled`)) && (await text(REQ)).includes('The port must be a number'));
await setValue('input[aria-label="Target port"]', String(ports.target));
resp = await sendAndWait();
ok('recovers and sends again after errors', resp.includes('ok POST /e2e?x=1'), JSON.stringify(resp.slice(0, 120)));

await setValue(HEAD, (await value(HEAD)).replace('/e2e?x=1', '/hang'));
await ev(`document.querySelector(${JSON.stringify(sendBtn)}).click()`);
ok('sending indicator and Cancel shown', await waitFor(`window.__vis('${RESP}').innerText.includes('Sending') && [...document.querySelectorAll('button')].some((b) => b.innerText === 'Cancel')`));
ok('Send disabled while in flight', await ev(`!document.querySelector('${sendBtn}')`));
ok('UI stays responsive while sending', (await ev('1 + 1')) === 2 && (await goHistory()) && (await goRepeater()));
let t0 = Date.now();
await clickText('button', 'Cancel');
ok('Cancel button stops a hanging send', await waitFor(`window.__vis('${RESP}').innerText.includes('(cancelled)')`, 3000), `${Date.now() - t0} ms`);
await ev(`document.querySelector(${JSON.stringify(sendBtn)}).click()`);
await waitFor(`window.__vis('${RESP}').innerText.includes('Sending')`);
t0 = Date.now();
await ev(`document.querySelector(${JSON.stringify(HEAD)}).focus()`); await key('Escape');
ok('Esc cancels a running send', await waitFor(`window.__vis('${RESP}').innerText.includes('(cancelled)')`, 3000), `${Date.now() - t0} ms`);
await setValue(HEAD, (await value(HEAD)).replace('/hang', '/short'));
resp = await sendAndWait();
ok('ended-early note shown', resp.includes('The response ended early') && resp.includes('ended early after 10 bytes'), JSON.stringify(resp.slice(0, 300)));

// ---- Host mismatch
await setValue(HEAD, (await value(HEAD)).replace('/short', '/e2e?x=1').replace(`Host: 127.0.0.1:${ports.target}`, 'Host: evil.test'));
ok('host mismatch warned before sending', (await text(REQ)).includes('names a different host or port than the target'));
resp = await sendAndWait();
ok('host mismatch reported after sending', resp.includes("The Host header (evil.test) didn't match") && lastReceived('/e2e').toString().includes('Host: evil.test'));

// ---- Incomplete, binary, encoding mismatch, compressed text
const big = Buffer.alloc(1536 * 1024, 'a');
curl(`${T}/big`, '-H', 'Content-Type: text/plain', '--data-binary', '@' + file('big.txt', big));
ok('incomplete: opened', await sendToRepeater('/big'));
ok('incomplete warning shown', (await text(REQ)).includes('The captured body is incomplete (1.0 MB stored of 1.5 MB)'), (await text(REQ)).slice(0, 200));

const bin = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3, 0xff, 0x0d, 0x0a, 0]);
curl(`${T}/bin`, '-H', 'Content-Type: application/octet-stream', '--data-binary', '@' + file('bin.dat', bin));
ok('binary: opened', await sendToRepeater('/bin'));
ok('binary warning and read-only body', (await text(REQ)).includes('Binary body: it is read-only') && !(await ev(`!!document.querySelector('${BODY}')`)));
await setValue(HEAD, (await value(HEAD)) + '\nX-Bin: edited');
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/bin'));
ok('binary: headers edited, body byte-identical', rb.equals(bin) && rh.includes('X-Bin: edited'));

const gzBin = zlib.gzipSync(bin);
curl(`${T}/gzbin`, '-H', 'Content-Type: application/octet-stream', '-H', 'Content-Encoding: gzip', '--data-binary', '@' + file('gzbin.dat', gzBin));
ok('gzip binary: opened', await sendToRepeater('/gzbin'));
ok('gzip binary: statement says still compressed', (await text('[data-testid=body-encoding]')).includes('still gzip-compressed'));
await setValue(HEAD, (await value(HEAD)).replace('Content-Encoding: gzip\n', ''));
resp = await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/gzbin'));
ok('encoding mismatch warning shown', resp.includes("Content-Encoding header doesn't describe the body") && rb.equals(gzBin) && !rh.includes('Content-Encoding'));
await shot(`${S}/shot-mismatch.png`);

const json = '{"msg": "hello", "n": 1}';
curl(`${T}/gztext`, '-H', 'Content-Type: application/json', '-H', 'Content-Encoding: gzip', '--data-binary', '@' + file('gztext.dat', zlib.gzipSync(json)));
ok('gzip text: opened, decoded for editing', (await sendToRepeater('/gztext')) && (await value(BODY)) === json && !(await value(HEAD)).includes('Content-Encoding'));
ok('gzip text: statement says sent uncompressed', (await text('[data-testid=body-encoding]')).includes('decompressed for editing and its Content-Encoding header removed'));
await sendAndWait();
[rh, rb] = splitRaw(lastReceived('/gztext'));
ok('gzip text: sent decoded without Content-Encoding', rb.toString() === json && !rh.includes('Content-Encoding'));

// ---- WebSocket row can't be sent
curl(`${T}/ws`, '-H', 'Upgrade: websocket', '-H', 'Connection: Upgrade', '-H', 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', '-H', 'Sec-WebSocket-Version: 13', '-m', '3');
ok('WebSocket: row captured', await selectRow('/ws'));
await clickText('button', 'Send to Repeater');
ok('WebSocket: reason shown in history', await waitFor(`document.body.innerText.includes("Can't send to Repeater") && document.body.innerText.includes('WebSocket connection')`));

// ---- Phase 1 regression: clear all, then live capture again
await goHistory();
await clickText('header button', 'Clear all traffic');
await waitFor(`!!document.querySelector('dialog[open]')`);
await ev(`[...document.querySelectorAll('dialog button')].find((b) => b.innerText.includes('Clear all traffic')).click()`);
ok('clear all empties history', await waitFor(`document.body.innerText.includes('No traffic captured yet')`));
curl(`${T}/after-clear`);
ok('capture works after clear', await waitFor(`[...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes('/after-clear'))`));
await goRepeater();
ok('repeater still has its last request after clear', await ev(visible(HEAD)));

finish();
