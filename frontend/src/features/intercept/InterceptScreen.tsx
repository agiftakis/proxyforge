import { useEffect, useRef, useState } from "react";
import type { RawRequest } from "../../api/repeater";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Icon } from "../../components/Icon";
import { isInterceptDraftEdited, isResponseDraftEdited, plural, type Intercept } from "../../hooks/useIntercept";
import { errorMessage } from "../../lib/errors";
import { isInModalDialog } from "../../lib/modal";
import { describeFilters } from "./describe";
import { InterceptEditor } from "./InterceptEditor";
import { InterceptOptions } from "./InterceptOptions";
import { InterceptQueue } from "./InterceptQueue";
import { InterceptResponseEditor } from "./InterceptResponseEditor";

interface Props {
  intercept: Intercept;
  /** Whether this screen is showing, so that its keyboard shortcut and countdowns run. */
  active: boolean;
  /** Opens a copy of a paused request in Repeater. The request stays paused. */
  onSendToRepeater: (raw: RawRequest) => void;
}

type Confirming = "turn-off" | "forward-all" | "drop-all" | null;

/** Pause requests on their way to the website, then edit, forward or drop each one. */
export function InterceptScreen({ intercept, active, onSendToRepeater }: Props) {
  const {
    settings,
    items,
    counts,
    loadError,
    drafts,
    responseDrafts,
    selectedId,
    busyIds,
    detailErrors,
    result,
    notices,
  } = intercept;
  const enabled = settings?.enabled ?? false;
  const [confirming, setConfirming] = useState<Confirming>(null);
  const [switching, setSwitching] = useState(false);
  const [switchError, setSwitchError] = useState<string | null>(null);

  const selected = items.find((item) => item.id === selectedId);
  const anyEdited =
    [...drafts.values()].some(isInterceptDraftEdited) || [...responseDrafts.values()].some(isResponseDraftEdited);
  // The bulk dialogs and banners say "paused request" until a response is queued.
  const anyResponse = items.some((item) => item.stage === "response");
  const itemNoun = anyResponse ? "paused item" : "paused request";

  // Ctrl+Enter forwards the selected request while this screen is showing. Drop has
  // no shortcut on purpose.
  const shortcut = useRef({ intercept, selectedId, confirming });
  shortcut.current = { intercept, selectedId, confirming };
  useEffect(() => {
    if (!active) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey)) return;
      // A modal dialog owns the keyboard while it is open (this screen's own
      // confirmations are also covered by the confirming check below).
      if (isInModalDialog(event)) return;
      const { intercept, selectedId, confirming } = shortcut.current;
      if (confirming !== null || selectedId === null) return;
      event.preventDefault();
      if (intercept.busyIds.has(selectedId)) return;
      // Ctrl+Enter forwards whichever stage is selected.
      const item = intercept.items.find((i) => i.id === selectedId);
      if (item?.stage === "response") {
        if (intercept.responseDrafts.has(selectedId)) intercept.forwardResponse(selectedId);
      } else if (intercept.drafts.has(selectedId)) {
        intercept.forward(selectedId);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [active]);

  const switchTo = async (on: boolean) => {
    setSwitching(true);
    setSwitchError(null);
    try {
      await intercept.setEnabled(on);
    } catch (e) {
      setSwitchError(`Could not turn Intercept ${on ? "on" : "off"}: ${errorMessage(e)}`);
    } finally {
      setSwitching(false);
    }
  };

  const toggle = () => {
    if (!enabled) switchTo(true);
    else if (items.length > 0) setConfirming("turn-off");
    else switchTo(false);
  };

  const sendToRepeater = (id: number) => {
    const raw = intercept.repeaterCopy(id);
    if (raw) onSendToRepeater(raw);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <header className="flex h-bar shrink-0 items-center gap-3 border-b border-line bg-surface px-4">
        <h1 className="text-lg font-semibold">Intercept</h1>
        <button
          type="button"
          role="switch"
          aria-checked={enabled}
          data-testid="intercept-switch"
          disabled={switching || settings === null}
          onClick={toggle}
          className="flex h-7 items-center gap-2 rounded px-1.5 text-sm font-semibold transition-colors hover:bg-hover disabled:opacity-50"
        >
          <span
            aria-hidden="true"
            className={`relative h-4 w-7 rounded-full border transition-colors ${
              enabled ? "border-accent/60 bg-accent/25" : "border-line-strong bg-raised"
            }`}
          >
            <span
              className={`absolute top-0.5 left-0.5 size-2.5 rounded-full transition-transform ${
                enabled ? "translate-x-3 bg-accent" : "bg-muted"
              }`}
            />
          </span>
          <span className={enabled ? "text-accent" : "text-muted"}>
            {enabled ? "Intercept is ON" : "Intercept is OFF"}
          </span>
        </button>
        <div className="ml-auto flex items-center gap-1.5">
          <Button
            data-testid="intercept-forward-all"
            disabled={items.length === 0}
            onClick={() => setConfirming("forward-all")}
          >
            Forward all
          </Button>
          <Button
            variant="danger"
            data-testid="intercept-drop-all"
            disabled={items.length === 0}
            onClick={() => setConfirming("drop-all")}
          >
            Drop all
          </Button>
        </div>
      </header>

      {enabled && (
        <p role="status" data-testid="intercept-on-banner" className="shrink-0 border-b border-warn/30 bg-warn/10 px-4 py-2 text-warn">
          Intercept is ON. Requests that match the options below wait here until you forward or drop them. Until then,
          the browser will look stuck.
        </p>
      )}

      {(loadError || switchError) && (
        <p role="alert" className="shrink-0 border-b border-danger/30 bg-danger/10 px-4 py-2 text-danger">
          {switchError ?? `Could not load Intercept: ${loadError}`}
        </p>
      )}

      {notices.map((notice) => (
        <div
          key={notice.key}
          role="alert"
          data-testid="intercept-notice"
          className="flex shrink-0 items-center gap-2 border-b border-warn/30 bg-warn/10 px-4 py-1.5 text-warn"
        >
          <span className="flex-1">{notice.text}</span>
          <Button variant="ghost" className="h-6 px-1.5" aria-label="Dismiss" onClick={() => intercept.dismissNotice(notice.key)}>
            <Icon name="close" className="size-3.5" />
          </Button>
        </div>
      ))}

      {result && (
        <div
          role="status"
          data-testid="intercept-result"
          className={`flex shrink-0 items-start gap-2 border-b px-4 py-1.5 ${
            result.tone === "ok"
              ? "border-ok/30 bg-ok/10 text-ok"
              : result.tone === "warn"
                ? "border-warn/30 bg-warn/10 text-warn"
                : "border-danger/30 bg-danger/10 text-danger"
          }`}
        >
          <div className="flex-1">
            <p className="select-text">{result.text}</p>
            {result.details.length > 0 && (
              <ul className="mt-0.5 list-disc pl-4 text-sm text-warn">
                {result.details.map((detail, i) => (
                  <li key={i} className="select-text">
                    {detail}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <Button variant="ghost" className="h-6 px-1.5" aria-label="Dismiss" onClick={intercept.dismissResult}>
            <Icon name="close" className="size-3.5" />
          </Button>
        </div>
      )}

      {counts && (
        <p data-testid="intercept-counts" className="shrink-0 border-b border-line bg-surface px-4 py-1.5 text-sm text-muted">
          <span className="text-fg">Paused now: {counts.paused}</span>
          <span className="text-faint"> · Since launch: </span>
          forwarded {counts.forwarded}, edited {counts.edited}, dropped {counts.dropped}, timed out {counts.timedOut},
          turned away (queue full) {counts.queueFull}
          <span className="text-faint"> · Responses since launch: </span>
          forwarded {counts.responsesForwarded}, edited {counts.responsesEdited}, dropped {counts.responsesDropped},
          timed out {counts.responsesTimedOut}
        </p>
      )}

      {settings && <InterceptOptions settings={settings} onApply={intercept.setOptions} />}

      {items.length > 0 ? (
        <div className="flex min-h-0 flex-1 divide-x divide-line bg-canvas">
          <div className="flex w-80 shrink-0 flex-col">
            <div className="flex h-subbar shrink-0 items-center border-b border-line bg-surface px-3">
              <h2 className="text-sm font-semibold">Queue</h2>
              <span className="ml-2 font-mono text-xs text-faint">{items.length}</span>
            </div>
            <InterceptQueue
              items={items}
              drafts={drafts}
              responseDrafts={responseDrafts}
              selectedId={selectedId}
              onSelect={intercept.select}
              active={active}
            />
          </div>
          {selected &&
            (selected.stage === "response" ? (
              <InterceptResponseEditor
                // Keyed so that each response's editor starts at the top.
                key={selected.id}
                item={selected}
                draft={responseDrafts.get(selected.id)}
                loadError={detailErrors.get(selected.id)}
                busy={busyIds.has(selected.id)}
                onChange={(changes) => intercept.updateResponse(selected.id, changes)}
                onForward={() => intercept.forwardResponse(selected.id)}
                onDrop={() => intercept.dropResponse(selected.id)}
                onRevert={() => intercept.revertResponse(selected.id)}
                onRetry={() => intercept.retryDetail(selected.id)}
              />
            ) : (
              <InterceptEditor
                // Keyed so that each request's editor starts at the top.
                key={selected.id}
                item={selected}
                draft={drafts.get(selected.id)}
                loadError={detailErrors.get(selected.id)}
                busy={busyIds.has(selected.id)}
                onChange={(changes) => intercept.update(selected.id, changes)}
                onForward={() => intercept.forward(selected.id)}
                onForwardPauseResponse={() => intercept.forwardPauseResponse(selected.id)}
                onDrop={() => intercept.drop(selected.id)}
                onRevert={() => intercept.revert(selected.id)}
                onSendToRepeater={() => sendToRepeater(selected.id)}
                onRetry={() => intercept.retryDetail(selected.id)}
              />
            ))}
        </div>
      ) : enabled && settings ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-1.5 text-center">
          <p className="text-lg font-semibold">Waiting for matching requests…</p>
          <p className="max-w-lg text-muted">{describeFilters(settings)}</p>
        </div>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center gap-1.5 text-center">
          <p className="text-lg font-semibold">Intercept is off</p>
          <p className="max-w-lg text-muted">
            Intercept holds requests on their way through the proxy so you can read, edit, forward or drop each one
            before it reaches the website. Turn it on with the switch above; requests then wait here, and the browser
            waits with them.
          </p>
        </div>
      )}

      {confirming === "turn-off" && (
        <ConfirmDialog
          title="Turn Intercept off?"
          message={`${plural(items.length, itemNoun)} will be forwarded unchanged.${
            anyEdited ? " Your unsaved edits will be lost." : ""
          }`}
          confirmLabel="Turn off"
          onConfirm={() => intercept.setEnabled(false)}
          onClose={() => setConfirming(null)}
        />
      )}
      {confirming === "forward-all" && (
        <ConfirmDialog
          title={`Forward all ${plural(items.length, itemNoun)} unchanged?`}
          message="You haven't seen all of them."
          confirmLabel="Forward all"
          onConfirm={intercept.forwardAll}
          onClose={() => setConfirming(null)}
        />
      )}
      {confirming === "drop-all" && (
        <ConfirmDialog
          title={`Drop all ${plural(items.length, itemNoun)}?`}
          message={
            anyResponse
              ? "Requests won't reach the website, and responses won't reach the browser."
              : "None of them will reach the website."
          }
          confirmLabel="Drop all"
          onConfirm={intercept.dropAll}
          onClose={() => setConfirming(null)}
        />
      )}
    </div>
  );
}
