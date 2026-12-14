import type { ReactNode } from "react";
import { isBodyEdited, type RepeaterDraft, type RepeaterFields } from "../../hooks/useRepeater";
import { countLines } from "../../lib/bytes";
import { formatSize } from "../../lib/format";
import { describeBody, hostWarning } from "./describe";
import { framingNotes } from "./framing";

interface Props {
  draft: RepeaterDraft;
  port: number | null;
  disabled: boolean;
  onChange: (changes: Partial<RepeaterFields>) => void;
}

const editor =
  "block w-full resize-y rounded border border-line bg-surface px-2.5 py-2 font-mono text-sm break-all text-fg outline-none select-text focus:border-accent/60 disabled:opacity-60";

/**
 * The editable copy of a request. Everything is plain text in text boxes; nothing
 * from the request is ever rendered as HTML.
 */
export function RequestEditor({ draft, port, disabled, onChange }: Props) {
  const { source } = draft;
  const bodyEdited = isBodyEdited(draft);
  const hostNote = hostWarning(draft, port);
  const removed = source.removedProxyHeaders ?? [];
  const framing = framingNotes(draft);

  return (
    <div className="flex flex-col gap-3">
      {(port === null || source.incomplete || source.binary || hostNote) && (
        <div className="flex flex-col gap-1.5">
          {port === null && <Warning tone="danger">The port must be a number from 1 to 65535.</Warning>}
          {source.incomplete && (
            <Warning>
              The captured body is incomplete ({formatSize(source.storedBodySize)} stored of{" "}
              {formatSize(source.requestBodySize)}), so sending it may not reproduce the original request.
            </Warning>
          )}
          {source.binary && (
            <Warning>Binary body: it is read-only and sent unchanged. The headers can still be edited.</Warning>
          )}
          {hostNote && <Warning>{hostNote}</Warning>}
        </div>
      )}

      <label className="flex flex-col gap-1">
        <span className="text-xs font-semibold text-muted">Request line and headers</span>
        <textarea
          aria-label="Request line and headers"
          value={draft.head}
          disabled={disabled}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          rows={Math.max(4, countLines(draft.head) + 1)}
          onChange={(event) => onChange({ head: event.target.value })}
          className={editor}
        />
        {framing.map((note) => (
          <span key={note} className="text-xs text-info" data-testid="framing-note">
            {note}
          </span>
        ))}
      </label>

      <div className="flex flex-col gap-1">
        <span className="text-xs font-semibold text-muted">Body</span>
        <p className="text-xs text-faint" data-testid="body-encoding">
          {describeBody(draft, bodyEdited)}
        </p>
        {source.binary ? (
          <div className="rounded border border-line bg-surface px-2.5 py-2 font-mono text-sm text-muted">
            {formatSize(source.storedBodySize)} of binary data{source.bodyEncoding && ` (${source.bodyEncoding})`},
            read-only
          </div>
        ) : (
          <textarea
            aria-label="Body"
            value={draft.body}
            disabled={disabled}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            rows={Math.min(30, Math.max(6, countLines(draft.body) + 1))}
            onChange={(event) => onChange({ body: event.target.value })}
            className={editor}
          />
        )}
      </div>

      {(source.notes ?? []).length > 0 && (
        <ul className="flex flex-col gap-1 text-xs text-warn">
          {(source.notes ?? []).map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}

      <ul className="flex flex-col gap-1 border-t border-line pt-3 text-xs text-faint" aria-label="About this request">
        <li>
          {source.id === 0 ? "Copied from a request paused in Intercept, with its edits" : "Rebuilt from stored data"}:
          header names use standard capitalisation and are sorted by name, and the version is HTTP/1.1, so it may differ
          from what the browser sent.
        </li>
        <li>
          Proxy-only headers were removed from the rebuilt request
          {removed.length > 0 ? `: ${removed.join(", ")}.` : " (this request had none)."}
        </li>
        <li>The Host header is sent exactly as written. Scheme, host and port above decide where to connect.</li>
        <li>Line-break restoration is approximate: an edited body may not match the original bytes exactly.</li>
        <li>Sent directly to the target, not through the proxy. Nothing here is saved to history.</li>
      </ul>
    </div>
  );
}

export function Warning({ tone = "warn", children }: { tone?: "warn" | "danger"; children: ReactNode }) {
  const colors = tone === "danger" ? "border-danger/30 bg-danger/10 text-danger" : "border-warn/30 bg-warn/10 text-warn";
  return (
    <p role="status" className={`rounded border px-2.5 py-1.5 text-sm ${colors}`}>
      {children}
    </p>
  );
}
