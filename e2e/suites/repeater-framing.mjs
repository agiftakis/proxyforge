// Framing and replace suite: the live Content-Length / Transfer-Encoding notes and
// the confirmation before an edited Repeater request is replaced. Run it with node e2e/run.mjs.
import zlib from "node:zlib";
import {
  BODY, HEAD, REQ, RESP, S, clickText, curl, ev, file, finish, goHistory, goRepeater, key, lastReceived, ports,
  ok, received, selectRow, sendAndWait, sendBtn, sendToRepeater, setChecked, setSelect, setup, setValue, shot, splitRaw,
  sleep, targetUrl, text, value, visible, waitFor,
} from "../lib/helpers.mjs";

const T = targetUrl;
await setup();

const notes = () => ev(`[...document.querySelectorAll('[data-testid=framing-note]')].filter((e) => e.offsetParent !== null).map((e) => e.innerText)`);
const dialogOpen = () => ev(`!!document.querySelector('dialog[open]')`);
const repeaterId = () => ev(`[...document.querySelectorAll('header span')].find((e) => e.offsetParent !== null && e.innerText.startsWith('#'))?.innerText`);
const clickSendToRepeaterRaw = async (marker) => { await selectRow(marker); await clickText('button', 'Send to Repeater'); };

// ================= Fix 1: Content-Length notes =================
curl(`${T}/cl1`, '-H', 'Content-Type: text/plain', '--data-binary', 'original body');
ok('CL: opened', await sendToRepeater('/cl1'));
let n = await notes();
ok('CL: no note while it matches (13)', n.length === 0 && (await value(HEAD)).includes('Content-Length: 13'), JSON.stringify(n));
await setValue(BODY, 'edited body\nline2');
n = await notes();
ok('CL: note after body edit', n.length === 1 && n[0] === 'Content-Length says 13; 17 will be sent (recalculated on send).', JSON.stringify(n));
await setValue(BODY, 'original body');
ok('CL: note gone when body changed back', (await notes()).length === 0);
await setValue(BODY, 'edited body\nline2');
await setValue(HEAD, (await value(HEAD)).replace('Content-Length: 13', 'Content-Length: 17'));
ok('CL: note gone when typed length matches', (await notes()).length === 0);
await sendAndWait();
let [rh, rb] = splitRaw(lastReceived('/cl1'));
ok('CL: matching length sent as 17', rh.includes('Content-Length: 17') && rb.toString() === 'edited body\nline2');

await setValue(HEAD, (await value(HEAD)).replace('Content-Length: 17\n', ''));
n = await notes();
ok('CL: "will be added" when missing', n.length === 1 && n[0] === 'Content-Length: 17 will be added.', JSON.stringify(n));
await sendAndWait();
ok('CL: added as 17 on send', splitRaw(lastReceived('/cl1'))[0].includes('Content-Length: 17'));

await setValue(HEAD, (await value(HEAD)) + '\nContent-Length: 5\nContent-Length: 99');
n = await notes();
ok('CL: duplicate headers note', n.length === 1 && n[0] === 'There are 2 Content-Length headers (5, 99). They will be replaced by one: Content-Length: 17.', JSON.stringify(n));
await sendAndWait();
[rh] = splitRaw(lastReceived('/cl1'));
ok('CL: duplicates sent as one Content-Length: 17', (rh.match(/Content-Length/gi) || []).length === 1 && rh.includes('Content-Length: 17'), JSON.stringify(rh));

await setValue(HEAD, (await value(HEAD)).replace('\nContent-Length: 5\nContent-Length: 99', '\nContent-Length: 17\nTransfer-Encoding: chunked'));
n = await notes();
ok('TE: note shown when typed', n.length === 1 && n[0].startsWith('Transfer-Encoding will be removed on send'), JSON.stringify(n));
await sendAndWait();
[rh] = splitRaw(lastReceived('/cl1'));
ok('TE: removed on send, Content-Length kept', !/transfer-encoding/i.test(rh) && rh.includes('Content-Length: 17'));

await setValue(BODY, '');
await setValue(HEAD, (await value(HEAD)).replace('\nContent-Length: 17\nTransfer-Encoding: chunked', ''));
ok('CL: no note for an empty body without Content-Length', (await notes()).length === 0);
await setValue(HEAD, (await value(HEAD)) + '\nContent-Length: 4');
n = await notes();
ok('CL: typed length on an empty body becomes 0', n.length === 1 && n[0] === 'Content-Length says 4; 0 will be sent (recalculated on send).', JSON.stringify(n));

// Edited CRLF body: the note counts the restored CRs.
const mp = Buffer.from('--b\r\nContent-Disposition: form-data; name="f"\r\n\r\nvalue\r\n--b--\r\n');
curl(`${T}/clmp`, '-H', 'Content-Type: multipart/form-data; boundary=b', '--data-binary', '@' + file('clmp.txt', mp));
ok('CL crlf: opened', await sendToRepeater('/clmp'));
ok('CL crlf: no note while unedited', (await notes()).length === 0);
await setValue(BODY, (await value(BODY)).replace('value', 'edited value'));
n = await notes();
const mpLen = mp.length + 'edited '.length;
ok('CL crlf: note counts restored CRs', n[0] === `Content-Length says ${mp.length}; ${mpLen} will be sent (recalculated on send).`, JSON.stringify(n));
await sendAndWait();
ok('CL crlf: backend sent the same number', splitRaw(lastReceived('/clmp'))[0].includes(`Content-Length: ${mpLen}`));

// Multi-byte text: UTF-8 length, not characters.
await setValue(BODY, 'héllo 😀');
n = await notes();
ok('CL utf-8: counts bytes', n[0] === `Content-Length says ${mp.length}; 11 will be sent (recalculated on send).`, JSON.stringify(n));

// Binary body: the stored bytes.
const bin = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3, 0xff, 0x0d, 0x0a, 0]);
curl(`${T}/clbin`, '-H', 'Content-Type: application/octet-stream', '--data-binary', '@' + file('clbin.dat', bin));
ok('CL binary: opened', await sendToRepeater('/clbin'));
ok('CL binary: no note while it matches (12)', (await notes()).length === 0 && (await value(HEAD)).includes('Content-Length: 12'));
await setValue(HEAD, (await value(HEAD)).replace('Content-Length: 12', 'Content-Length: 5'));
n = await notes();
ok('CL binary: note shows stored length', n[0] === 'Content-Length says 5; 12 will be sent (recalculated on send).', JSON.stringify(n));
await sendAndWait();
ok('CL binary: backend sent 12', splitRaw(lastReceived('/clbin'))[0].includes('Content-Length: 12'));

// Compressed binary: the still-compressed stored bytes.
const gzBin = zlib.gzipSync(bin);
curl(`${T}/clgzbin`, '-H', 'Content-Type: application/octet-stream', '-H', 'Content-Encoding: gzip', '--data-binary', '@' + file('clgzbin.dat', gzBin));
ok('CL gzip binary: opened', await sendToRepeater('/clgzbin'));
await setValue(HEAD, (await value(HEAD)).replace(`Content-Length: ${gzBin.length}`, 'Content-Length: 12'));
n = await notes();
ok('CL gzip binary: note shows compressed length', n[0] === `Content-Length says 12; ${gzBin.length} will be sent (recalculated on send).`, JSON.stringify(n));

// Compressed text: the decoded bytes, not the stored compressed ones.
const json = '{"msg": "héllo", "n": 1}';
const gz = zlib.gzipSync(json);
curl(`${T}/cltext`, '-H', 'Content-Type: application/json', '-H', 'Content-Encoding: gzip', '--data-binary', '@' + file('clgz.dat', gz));
ok('CL gzip text: opened', await sendToRepeater('/cltext'));
const decodedLen = Buffer.byteLength(json);
ok('CL gzip text: rebuilt length is decoded length, no note', (await notes()).length === 0 && (await value(HEAD)).includes(`Content-Length: ${decodedLen}`), await value(HEAD));
await setValue(HEAD, (await value(HEAD)).replace(`Content-Length: ${decodedLen}`, `Content-Length: ${gz.length}`));
n = await notes();
ok('CL gzip text: note shows decoded length', n[0] === `Content-Length says ${gz.length}; ${decodedLen} will be sent (recalculated on send).`, JSON.stringify(n));
await sendAndWait();
ok('CL gzip text: backend sent decoded length', splitRaw(lastReceived('/cltext'))[0].includes(`Content-Length: ${decodedLen}`));
await shot(`${S}/shot-cl-note.png`);

// ================= Fix 2: confirm before replacing edits =================
// Start from an unedited request.
ok('replace: setup', await sendToRepeater('/cl1'));
const idA = await repeaterId();
await clickSendToRepeaterRaw('/clbin');
ok('replace: unedited is replaced without asking', (await waitFor(visible(HEAD))) && !(await dialogOpen()) && (await repeaterId()) !== idA);
const idB = await repeaterId();

// Target-field-only edit asks; cancel keeps everything.
await setValue('input[aria-label="Target port"]', '18100');
await clickSendToRepeaterRaw('/cl1');
ok('replace: port-only edit asks', await waitFor(`!!document.querySelector('dialog[open]')`));
const dialogText = await ev(`document.querySelector('dialog[open]').innerText`);
ok('replace: dialog wording', dialogText.includes('Replace the request in Repeater?') && dialogText.includes('Your edits will be lost.'), JSON.stringify(dialogText));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
ok('replace: cancel closes and stays on History', !(await dialogOpen()) && (await ev(visible('tbody tr'))) && !(await ev(visible(HEAD))));
await goRepeater();
ok('replace: cancel keeps the old request and its edit', (await repeaterId()) === idB && (await value('input[aria-label="Target port"]')) === '18100');

await setValue('input[aria-label="Target port"]', String(ports.target));
await setChecked('header input[type=checkbox]', true);
await clickSendToRepeaterRaw('/cl1');
ok('replace: TLS-toggle-only edit asks', await waitFor(`!!document.querySelector('dialog[open]')`));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
await goRepeater();
await setChecked('header input[type=checkbox]', false);
await setSelect('select[aria-label="Scheme"]', 'https');
await clickSendToRepeaterRaw('/cl1');
ok('replace: scheme-only edit asks', await waitFor(`!!document.querySelector('dialog[open]')`));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
await goRepeater();
await setSelect('select[aria-label="Scheme"]', 'http');
await setValue('input[aria-label="Target host"]', 'localhost');
await clickSendToRepeaterRaw('/cl1');
ok('replace: host-only edit asks', await waitFor(`!!document.querySelector('dialog[open]')`));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
await goRepeater();
await setValue('input[aria-label="Target host"]', '127.0.0.1');
await clickSendToRepeaterRaw('/cl1');
ok('replace: edits undone count as unedited', (await waitFor(visible(HEAD))) && !(await dialogOpen()) && (await repeaterId()) === idA);

// A send in flight survives a cancelled replace and stops on a confirmed one.
await setValue(HEAD, (await value(HEAD)).replace('/cl1', '/hang'));
await ev(`document.querySelector(${JSON.stringify(sendBtn)}).click()`);
ok('replace: send in flight', await waitFor(`window.__vis('${RESP}').innerText.includes('Sending')`));
await clickSendToRepeaterRaw('/clbin');
ok('replace: head edit asks', await waitFor(`!!document.querySelector('dialog[open]')`));
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Cancel').click()`);
await goRepeater();
ok('replace: cancel leaves the send running', (await repeaterId()) === idA && (await text(RESP)).includes('Sending') && (await value(HEAD)).includes('/hang'));
await clickSendToRepeaterRaw('/clbin');
await waitFor(`!!document.querySelector('dialog[open]')`);
await ev(`[...document.querySelectorAll('dialog[open] button')].find((b) => b.innerText === 'Replace').click()`);
ok('replace: confirm replaces and opens Repeater', (await waitFor(visible(HEAD))) && (await repeaterId()) === idB && !(await value(HEAD)).includes('/hang'));
ok('replace: confirmed replace stopped the send', !(await text(RESP)).includes('Sending') && (await ev(`!!document.querySelector('${sendBtn}') && !document.querySelector('${sendBtn}').disabled`)));

finish();
