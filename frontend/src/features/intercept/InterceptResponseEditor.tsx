import type { ReactNode } from "react";
import type { InterceptSummary } from "../../api/intercept";
import { Button } from "../../components/Button";
import { Method } from "../../components/HttpLabels";
import { Icon } from "../../components/Icon";
import { isResponseDraftEdited, type InterceptResponseDraft } from "../../hooks/useIntercept";
import { countLines } from "../../lib/bytes";
import { responseReadOnlyReason } from "./describe";

interface Props {
  item: InterceptSummary;
  /** Undefined while the response's detail is loading. */
  draft: InterceptResponseDraft | undefined;
  /** Why the detail could not be loaded. */
  loadError: string | undefined;
  /** A Forward or Drop for this response is in flight. */
  busy: boolean;
  onChange: (changes: { head?: string; body?: string }) => void;
  onForward: () => void;
  onDrop: () => void;
  onRevert: () => void;
  onRetry: () => void;
}

const editor =
  "block w-full resize-y rounded border border-line bg-surface px-2.5 py-2 font-mono text-sm break-all text-fg outline-none select-text focus:border-accent/60 disabled:opacity-60 read-only:text-muted";

/**
 * One paused response, editable. The request it answers has already been sent;
 * there is no Send to Repeater here, because Repeater copies requests.
 * Everything from the response is plain text in text boxes or text nodes;
 * nothing is ever rendered as HTML.
 */
export function InterceptResponseEditor({ item, draft, loadError, busy, onChange, onForward, onDrop, onRevert, onRetry }: Props) {
  const edited = draft !== undefined && isResponseDraftEdited(draft);
  const reason = draft ? responseReadOnlyReason(draft.detail) : null;
  const response = draft?.detail.response;
  const notes = response?.notes ?? [];

  return (
    <section aria-label="Paused response" className="flex min-h-0 min-w-0 flex-1 flex-col">
      <div className="flex h-subbar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
        <h2 className="text-sm font-semibold">Paused response</h2>
        <span className="min-w-0 truncate font-mono text-xs text-muted" title={item.path}>
          <Method method={item.method} /> {item.path}
        </span>
        {edited && (
          <span data-testid="intercept-response-edited" className="shrink-0 rounded-sm bg-warn/15 px-1 text-2xs font-semibold text-warn">
            Edited
          </span>
        )}
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          <Button
            variant="primary"
            data-testid="intercept-response-forward"
            title="Forward (Ctrl+Enter)"
            disabled={!draft || busy}
            onClick={onForward}
          >
            <Icon name="send" className="size-3.5" />
            Forward
          </Button>
          <Button variant="danger" data-testid="intercept-response-drop" disabled={busy} onClick={onDrop}>
            Drop
          </Button>
          <Button variant="ghost" data-testid="intercept-response-revert" disabled={!edited || busy} onClick={onRevert}>
            Revert edits
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        {loadError && (
          <div role="alert" data-testid="intercept-response-error" className="flex items-center gap-2 rounded border border-danger/30 bg-danger/10 px-2.5 py-1.5 text-sm text-danger">
            <span className="flex-1">Could not load this response: {loadError}</span>
            <Button variant="ghost" onClick={onRetry}>
              Try again
            </Button>
          </div>
        )}
        {!draft && !loadError && <p className="text-muted">Loading the response…</p>}

        {draft && response && (
          <div className="flex flex-col gap-3">
            {draft.error && (
              <p role="alert" data-testid="intercept-response-error" className="rounded border border-danger/30 bg-danger/10 px-2.5 py-1.5 text-sm text-danger">
                Not forwarded: {draft.error} The response is still paused, with your edits.
              </p>
            )}

            <Field label="From">
              <p data-testid="intercept-response-from" className="font-mono text-sm text-fg select-text">
                {draft.detail.method} {draft.detail.url}
              </p>
              <p className="text-xs text-faint">The request this is the response to. It has already been sent.</p>
            </Field>

            <label className="flex flex-col gap-1">
              <span className="text-xs font-semibold text-muted">Status line and headers</span>
              <textarea
                aria-label="Paused response line and headers"
                data-testid="intercept-response-head"
                value={draft.head}
                disabled={busy}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                rows={Math.max(4, countLines(draft.head) + 1)}
                onChange={(event) => onChange({ head: event.target.value })}
                className={editor}
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="text-xs font-semibold text-muted">Body{reason && " (read-only)"}</span>
              {reason && <span className="text-xs text-warn">{reason}</span>}
              <textarea
                aria-label="Paused response body"
                data-testid="intercept-response-body"
                value={draft.body}
                readOnly={!draft.bodyEditable}
                disabled={busy}
                placeholder={response.binary ? "Binary data, not shown" : draft.bodyEditable ? "No body" : undefined}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                rows={Math.min(30, Math.max(6, countLines(draft.body) + 1))}
                onChange={(event) => draft.bodyEditable && onChange({ body: event.target.value })}
                className={editor}
              />
            </label>

            {notes.length > 0 && (
              <ul data-testid="intercept-response-notes" className="flex flex-col gap-1 text-xs text-warn" aria-label="Notes on this response">
                {notes.map((note, i) => (
                  <li key={i}>{note}</li>
                ))}
              </ul>
            )}

            <ul className="flex flex-col gap-1 border-t border-line pt-3 text-xs text-faint" aria-label="About this response">
              <li>
                Shown rebuilt: header names use standard capitalisation and are sorted by name. Forwarded unedited, the
                response goes to the browser exactly as the website sent it.
              </li>
              <li>An edited response is rebuilt from the text above and sent on to the browser as HTTP/1.1.</li>
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs font-semibold text-muted">{label}</span>
      {children}
    </div>
  );
}
