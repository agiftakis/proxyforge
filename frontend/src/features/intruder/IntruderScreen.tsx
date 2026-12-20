import { useRef } from "react";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { StatusCode } from "../../components/HttpLabels";
import {
  ATTACK_TYPES,
  countPositions,
  emptySet,
  perPositionSets,
  type Intruder,
  type PayloadSetDraft,
} from "../../hooks/useIntruder";
import { parsePort } from "../../hooks/useRepeater";
import { countLines } from "../../lib/bytes";
import { formatSize } from "../../lib/format";
import { Warning } from "../repeater/RequestEditor";

interface Props {
  intruder: Intruder;
  onOpenHistory: () => void;
}

const field =
  "h-7 rounded border border-line-strong bg-surface px-2 font-mono text-sm text-fg outline-none select-text focus:border-accent/60 disabled:opacity-50";

const editor =
  "block w-full resize-y rounded border border-line bg-surface px-2.5 py-2 font-mono text-sm break-all text-fg outline-none select-text focus:border-accent/60 disabled:opacity-60";

/**
 * Intruder: one base request with §...§ payload positions, sent many times
 * with payloads substituted in. Results stay in memory and are never saved
 * to Proxy History.
 */
export function IntruderScreen({ intruder, onOpenHistory }: Props) {
  const { draft, count, status, results, detail, startError, needsConfirm, exportNote, live } = intruder;
  const headRef = useRef<HTMLTextAreaElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);

  if (!draft) {
    return (
      <div className="flex min-h-0 flex-1 flex-col" data-testid="intruder-screen">
        <header className="flex h-bar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
          <h1 className="text-lg font-semibold">Intruder</h1>
        </header>
        <div className="flex flex-1 flex-col items-center justify-center gap-1.5 text-center">
          <p className="text-lg font-semibold">No attack open</p>
          <p className="max-w-md text-muted">
            Select a request in Proxy History and choose <span className="text-fg">Send to Intruder</span>, or start
            with a blank request and type or paste one.
          </p>
          <div className="mt-2 flex gap-2">
            <Button variant="primary" data-testid="intruder-new-blank" onClick={intruder.openBlank}>
              New blank attack
            </Button>
            <Button onClick={onOpenHistory}>Open Proxy History</Button>
          </div>
        </div>
      </div>
    );
  }

  const port = parsePort(draft.port);
  const positions = countPositions(draft.head, draft.body);
  const running = status?.state === "running";
  const paused = status?.state === "paused";
  const setCount = perPositionSets(draft.attackType) ? Math.max(positions, 1) : 1;
  const target = `${draft.scheme}://${draft.host.trim() || "…"}${port !== null ? `:${port}` : ""}`;

  // Wraps the editor's selection in §...§, or inserts §§ at the cursor.
  const addMarkers = (which: "head" | "body") => {
    const ta = which === "head" ? headRef.current : bodyRef.current;
    if (!ta) return;
    const { selectionStart: from, selectionEnd: to, value } = ta;
    const next = `${value.slice(0, from)}§${value.slice(from, to)}§${value.slice(to)}`;
    intruder.update(which === "head" ? { head: next } : { body: next });
    requestAnimationFrame(() => {
      ta.focus();
      ta.setSelectionRange(from + 1, to + 1);
    });
  };

  const clearMarkers = () => {
    intruder.update({ head: draft.head.replace(/§/g, ""), body: draft.body.replace(/§/g, "") });
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="intruder-screen">
      <header className="flex h-bar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
        <h1 className="text-lg font-semibold">Intruder</h1>
        <span className="font-mono text-base font-semibold text-accent select-text" data-testid="intruder-target">
          {target}
        </span>
        <div className="ml-auto flex items-center gap-2">
          <select
            aria-label="Scheme"
            value={draft.scheme}
            disabled={live}
            onChange={(event) => intruder.update({ scheme: event.target.value })}
            className={field}
          >
            <option value="http">http</option>
            <option value="https">https</option>
          </select>
          <input
            aria-label="Target host"
            value={draft.host}
            disabled={live}
            spellCheck={false}
            onChange={(event) => intruder.update({ host: event.target.value })}
            className={`${field} w-44`}
          />
          <input
            aria-label="Target port"
            value={draft.port}
            disabled={live}
            inputMode="numeric"
            onChange={(event) => intruder.update({ port: event.target.value })}
            aria-invalid={port === null}
            className={`${field} w-20 ${port === null ? "border-danger/70" : ""}`}
          />
        </div>
      </header>
      <p className="shrink-0 border-b border-line bg-warn/10 px-4 py-1.5 text-xs text-warn">
        Only attack targets you are authorised to test
      </p>

      <div className="grid min-h-0 flex-1 grid-cols-2 divide-x divide-line bg-canvas">
        <section className="flex min-h-0 min-w-0 flex-col" aria-label="Attack setup">
          <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
            <div className="flex flex-col gap-3">
              {port === null && <Warning tone="danger">The port must be a number from 1 to 65535.</Warning>}
              {draft.source?.binary && (
                <Warning>
                  Binary body: it is sent unchanged and can't hold payload positions. Positions in the request line
                  and headers still work.
                </Warning>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <label className="flex items-center gap-1.5 text-sm text-muted">
                  Attack type
                  <select
                    aria-label="Attack type"
                    data-testid="intruder-attack-type"
                    value={draft.attackType}
                    disabled={live}
                    onChange={(event) => intruder.update({ attackType: event.target.value })}
                    className={field}
                  >
                    {ATTACK_TYPES.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </label>
                <Button data-testid="intruder-clear-markers" disabled={live} onClick={clearMarkers}>
                  Clear §
                </Button>
                <span className="text-xs text-faint" data-testid="intruder-positions">
                  {positions} payload position{positions === 1 ? "" : "s"}
                </span>
              </div>

              <label className="flex flex-col gap-1">
                <span className="flex items-center justify-between text-xs font-semibold text-muted">
                  Request line and headers
                  <Button
                    variant="ghost"
                    className="h-6 px-1.5"
                    data-testid="intruder-add-markers-head"
                    disabled={live}
                    onClick={() => addMarkers("head")}
                  >
                    Add §
                  </Button>
                </span>
                <textarea
                  ref={headRef}
                  aria-label="Intruder request line and headers"
                  data-testid="intruder-head"
                  value={draft.head}
                  disabled={live}
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  rows={Math.max(4, countLines(draft.head) + 1)}
                  onChange={(event) => intruder.update({ head: event.target.value })}
                  className={editor}
                />
              </label>

              {!draft.source?.binary && (
                <label className="flex flex-col gap-1">
                  <span className="flex items-center justify-between text-xs font-semibold text-muted">
                    Body
                    <Button
                      variant="ghost"
                      className="h-6 px-1.5"
                      data-testid="intruder-add-markers-body"
                      disabled={live}
                      onClick={() => addMarkers("body")}
                    >
                      Add §
                    </Button>
                  </span>
                  <textarea
                    ref={bodyRef}
                    aria-label="Intruder body"
                    data-testid="intruder-body"
                    value={draft.body}
                    disabled={live}
                    spellCheck={false}
                    autoCapitalize="off"
                    autoCorrect="off"
                    rows={Math.min(20, Math.max(3, countLines(draft.body) + 1))}
                    onChange={(event) => intruder.update({ body: event.target.value })}
                    className={editor}
                  />
                </label>
              )}

              {Array.from({ length: setCount }, (_, i) => (
                <PayloadSetEditor
                  key={i}
                  index={i}
                  set={draft.sets[i] ?? emptySet()}
                  shared={!perPositionSets(draft.attackType)}
                  disabled={live}
                  onChange={(changes) => intruder.updateSet(i, changes)}
                  onLoad={() => intruder.loadIntoSet(i)}
                />
              ))}

              <div className="flex flex-wrap items-end gap-3 border-t border-line pt-3">
                <label className="flex flex-col gap-1 text-xs text-muted">
                  Concurrency (1–50)
                  <input
                    aria-label="Concurrency"
                    data-testid="intruder-concurrency"
                    value={draft.concurrency}
                    disabled={live}
                    inputMode="numeric"
                    onChange={(event) => intruder.update({ concurrency: event.target.value })}
                    className={`${field} w-20`}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs text-muted">
                  Max requests / second (blank = no cap)
                  <input
                    aria-label="Max requests per second"
                    data-testid="intruder-rate"
                    value={draft.ratePerSecond}
                    disabled={live}
                    inputMode="numeric"
                    onChange={(event) => intruder.update({ ratePerSecond: event.target.value })}
                    className={`${field} w-24`}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs text-muted">
                  Delay between requests, ms (blank = none)
                  <input
                    aria-label="Delay between requests in milliseconds"
                    data-testid="intruder-delay"
                    value={draft.delayMs}
                    disabled={live}
                    inputMode="numeric"
                    onChange={(event) => intruder.update({ delayMs: event.target.value })}
                    className={`${field} w-24`}
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {count.status === "ok" && (
                  <span className="font-mono text-sm text-fg" data-testid="intruder-total">
                    {count.total.toLocaleString()} request{count.total === 1 ? "" : "s"}
                  </span>
                )}
                {count.status === "error" && (
                  <span className="text-sm text-danger" data-testid="intruder-count-error" role="alert">
                    {count.message}
                  </span>
                )}
                {!live && (
                  <Button
                    variant="primary"
                    data-testid="intruder-start"
                    disabled={count.status !== "ok"}
                    onClick={() => intruder.start(false)}
                  >
                    Start attack
                  </Button>
                )}
                {running && (
                  <Button data-testid="intruder-pause" onClick={intruder.pause}>
                    Pause
                  </Button>
                )}
                {paused && (
                  <Button variant="primary" data-testid="intruder-resume" onClick={intruder.resume}>
                    Resume
                  </Button>
                )}
                {live && (
                  <Button variant="danger" data-testid="intruder-stop" onClick={intruder.stop}>
                    Stop
                  </Button>
                )}
                {status && status.state !== "idle" && (
                  <span className="text-sm text-muted" data-testid="intruder-status" role="status">
                    {status.state}: {status.completed} of {status.total} done
                    {status.errored > 0 ? `, ${status.errored} error${status.errored === 1 ? "" : "s"}` : ""}
                  </span>
                )}
              </div>
              {startError && (
                <p role="alert" className="text-sm text-danger" data-testid="intruder-start-error">
                  {startError}
                </p>
              )}
            </div>
          </div>
        </section>

        <section className="flex min-h-0 min-w-0 flex-col" aria-label="Results">
          <header className="flex h-subbar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
            <h2 className="text-sm font-semibold">Results</h2>
            <span className="text-xs text-faint">kept in memory only — never saved to Proxy History</span>
            <Button
              variant="ghost"
              className="ml-auto h-6 px-1.5"
              data-testid="intruder-export"
              disabled={results.length === 0}
              onClick={intruder.exportResults}
            >
              Export CSV…
            </Button>
          </header>
          {exportNote && (
            <p className="shrink-0 border-b border-line px-4 py-1.5 text-xs text-muted" data-testid="intruder-export-note" role="status">
              {exportNote}
            </p>
          )}
          <div className="min-h-0 flex-1 overflow-y-auto">
            {results.length === 0 ? (
              <p className="px-4 py-3 text-sm text-faint">No results yet. Start an attack to see them here.</p>
            ) : (
              <table className="w-full text-left font-mono text-sm" data-testid="intruder-results">
                <thead className="sticky top-0 bg-surface text-xs text-muted">
                  <tr>
                    <th className="px-3 py-1.5 font-medium">#</th>
                    <th className="px-3 py-1.5 font-medium">Payload(s)</th>
                    <th className="px-3 py-1.5 font-medium">Status</th>
                    <th className="px-3 py-1.5 font-medium">Length</th>
                    <th className="px-3 py-1.5 font-medium" title="How long the response took, as observed here — it includes local overhead">
                      Observed time
                    </th>
                    <th className="px-3 py-1.5 font-medium">Error</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((r) => (
                    <tr
                      key={r.number}
                      data-testid={`intruder-result-${r.number}`}
                      onClick={() => intruder.select(r.number)}
                      className={`cursor-pointer border-t border-line/60 hover:bg-hover ${
                        detail?.number === r.number ? "bg-accent/10" : ""
                      }`}
                    >
                      <td className="px-3 py-1">{r.number}</td>
                      <td className="max-w-48 truncate px-3 py-1">{(r.payloads ?? []).join(", ")}</td>
                      <td className="px-3 py-1">{r.error ? "—" : <StatusCode code={r.statusCode} />}</td>
                      <td className="px-3 py-1">{r.error ? "—" : formatSize(r.length)}</td>
                      <td className="px-3 py-1">{r.error ? "—" : `${r.timeMs} ms`}</td>
                      <td className="max-w-48 truncate px-3 py-1 text-danger">{r.error?.message ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {detail && (
            <div className="max-h-64 shrink-0 overflow-y-auto border-t border-line px-4 py-3" data-testid="intruder-detail">
              <p className="font-mono text-sm">
                <span className="text-muted">Request #{detail.number}</span>{" "}
                {detail.error ? (
                  <span className="text-danger">{detail.error.message}</span>
                ) : (
                  <span>{detail.status}</span>
                )}
              </p>
              {!detail.error && (
                <>
                  <dl className="mt-2 font-mono text-sm">
                    {(detail.headers ?? []).map((h, i) => (
                      <div key={i} className="break-all">
                        <dt className="inline text-accent/80">{h.name}:</dt>{" "}
                        <dd className="inline">{h.value}</dd>
                      </div>
                    ))}
                  </dl>
                  {detail.bodyBinary ? (
                    <p className="mt-2 text-sm text-muted">Binary body ({formatSize(detail.length)}) — no preview.</p>
                  ) : (
                    <pre className="mt-2 font-mono text-sm break-all whitespace-pre-wrap select-text">{detail.body}</pre>
                  )}
                  {detail.bodyTruncated && (
                    <p className="mt-1 text-xs text-faint">
                      Preview only: the first 64 KB of the response body is kept.
                    </p>
                  )}
                </>
              )}
            </div>
          )}
        </section>
      </div>

      {needsConfirm > 0 && (
        <ConfirmDialog
          title="Start a large attack?"
          message={`This attack will send ${needsConfirm.toLocaleString()} requests to ${target}. Make sure you are authorised to test this target.`}
          confirmLabel="Start attack"
          onConfirm={async () => intruder.start(true)}
          onClose={intruder.clearConfirm}
        />
      )}
    </div>
  );
}

function PayloadSetEditor({
  index,
  set,
  shared,
  disabled,
  onChange,
  onLoad,
}: {
  index: number;
  set: PayloadSetDraft;
  shared: boolean;
  disabled: boolean;
  onChange: (changes: Partial<PayloadSetDraft>) => void;
  onLoad: () => void;
}) {
  const small = `${field} w-20`;
  return (
    <fieldset className="flex flex-col gap-2 rounded border border-line p-3" data-testid={`intruder-set-${index}`}>
      <legend className="px-1 text-xs font-semibold text-muted">
        {shared ? "Payload set (shared by all positions)" : `Payload set ${index + 1} (position ${index + 1})`}
      </legend>
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label={`Payload set ${index + 1} kind`}
          value={set.kind}
          disabled={disabled}
          onChange={(event) => onChange({ kind: event.target.value as PayloadSetDraft["kind"] })}
          className={field}
        >
          <option value="list">List</option>
          <option value="range">Number range</option>
        </select>
        <select
          aria-label={`Payload set ${index + 1} encoding`}
          value={set.encoding}
          disabled={disabled}
          onChange={(event) => onChange({ encoding: event.target.value })}
          className={field}
        >
          <option value="none">No encoding</option>
          <option value="url">URL-encode</option>
          <option value="form">Form-encode</option>
        </select>
        {set.kind === "list" && (
          <Button variant="ghost" className="h-6 px-1.5" disabled={disabled} onClick={onLoad}>
            Load from file…
          </Button>
        )}
      </div>
      {set.kind === "list" ? (
        <textarea
          aria-label={shared ? "Payloads, one per line" : `Payload set ${index + 1} payloads, one per line`}
          data-testid={`intruder-set-${index}-values`}
          value={set.valuesText}
          disabled={disabled}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          rows={Math.min(12, Math.max(3, countLines(set.valuesText) + 1))}
          onChange={(event) => onChange({ valuesText: event.target.value })}
          className={editor}
        />
      ) : (
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-xs text-muted">
            From
            <input aria-label={`Payload set ${index + 1} range from`} value={set.from} disabled={disabled} inputMode="numeric" onChange={(e) => onChange({ from: e.target.value })} className={small} />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted">
            To
            <input aria-label={`Payload set ${index + 1} range to`} value={set.to} disabled={disabled} inputMode="numeric" onChange={(e) => onChange({ to: e.target.value })} className={small} />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted">
            Step
            <input aria-label={`Payload set ${index + 1} range step`} value={set.step} disabled={disabled} inputMode="numeric" onChange={(e) => onChange({ step: e.target.value })} className={small} />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted">
            Zero-pad to digits (blank = none)
            <input aria-label={`Payload set ${index + 1} zero padding`} value={set.pad} disabled={disabled} inputMode="numeric" onChange={(e) => onChange({ pad: e.target.value })} className={small} />
          </label>
        </div>
      )}
    </fieldset>
  );
}
