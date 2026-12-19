import { useEffect, useRef, type ReactNode } from "react";
import { Button } from "../../components/Button";
import { Icon } from "../../components/Icon";
import { isBodyEdited, parsePort, type Repeater } from "../../hooks/useRepeater";
import { isInModalDialog } from "../../lib/modal";
import { RequestEditor } from "./RequestEditor";
import { ResponseView } from "./ResponseView";

interface Props {
  repeater: Repeater;
  /** Whether this screen is showing, so that its keyboard shortcuts apply. */
  active: boolean;
  onOpenHistory: () => void;
}

/** Edit a captured request, send it directly to its target and see the response. */
export function RepeaterScreen({ repeater, active, onOpenHistory }: Props) {
  const { draft, send, update, start, cancel } = repeater;
  const sending = send.status === "sending";
  const port = draft ? parsePort(draft.port) : null;
  const canSend = draft !== null && !sending && port !== null && draft.host.trim() !== "";

  // Listened for on the window: while sending, the editors are disabled and focus
  // can leave this screen, but Esc must still cancel.
  const shortcuts = useRef({ canSend, sending, start, cancel });
  shortcuts.current = { canSend, sending, start, cancel };
  useEffect(() => {
    if (!active) return;
    const onKeyDown = (event: KeyboardEvent) => {
      // A modal dialog (e.g. App's replace confirmation) owns the keyboard
      // while it is open: Ctrl+Enter must not send behind it.
      if (isInModalDialog(event)) return;
      const { canSend, sending, start, cancel } = shortcuts.current;
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        if (canSend) start();
      } else if (event.key === "Escape" && sending) {
        // As in history, Esc backs out of what is open: here, the running send.
        event.preventDefault();
        cancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [active]);

  const field =
    "h-7 rounded border border-line-strong bg-surface px-2 font-mono text-sm text-fg outline-none select-text focus:border-accent/60 disabled:opacity-50";

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <header className="flex h-bar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
        <h1 className="mr-2 text-lg font-semibold">Repeater</h1>
        {draft && (
          <>
            {draft.source.id === 0 ? (
              // A copy of a paused request: it has no history row.
              <span className="mr-2 text-sm text-faint" title="A copy of a request paused in Intercept">
                from Intercept
              </span>
            ) : (
              <span className="mr-2 font-mono text-sm text-faint" title="The history row this copy came from">
                #{draft.source.id}
              </span>
            )}
            <select
              aria-label="Scheme"
              value={draft.scheme}
              disabled={sending}
              onChange={(event) => update({ scheme: event.target.value })}
              className={field}
            >
              <option value="http">http</option>
              <option value="https">https</option>
            </select>
            <input
              aria-label="Target host"
              value={draft.host}
              disabled={sending}
              spellCheck={false}
              onChange={(event) => update({ host: event.target.value })}
              className={`${field} min-w-0 flex-1`}
            />
            <input
              aria-label="Target port"
              value={draft.port}
              disabled={sending}
              inputMode="numeric"
              onChange={(event) => update({ port: event.target.value })}
              aria-invalid={port === null}
              className={`${field} w-20 ${port === null ? "border-danger/70" : ""}`}
            />
            <label
              className="flex shrink-0 items-center gap-1.5 text-sm text-muted"
              title="Skip certificate checks for https targets"
            >
              <input
                type="checkbox"
                checked={draft.ignoreTls}
                disabled={sending}
                onChange={(event) => update({ ignoreTls: event.target.checked })}
                className="accent-warn"
              />
              Ignore TLS errors
            </label>
            {sending ? (
              <Button variant="danger" className="ml-1 w-20 justify-center" onClick={cancel}>
                Cancel
              </Button>
            ) : (
              <Button
                variant="primary"
                className="ml-1 w-20 justify-center"
                disabled={!canSend}
                title="Send (Ctrl+Enter)"
                onClick={start}
              >
                <Icon name="send" className="size-3.5" />
                Send
              </Button>
            )}
          </>
        )}
      </header>

      {draft ? (
        <div className="grid min-h-0 flex-1 grid-cols-2 divide-x divide-line bg-canvas">
          <Pane title="Request" aside={isBodyEdited(draft) && <span className="text-xs text-warn">body edited</span>}>
            <RequestEditor draft={draft} port={port} disabled={sending} onChange={update} />
          </Pane>
          <Pane title="Response">
            <ResponseView send={send} onCancel={cancel} />
          </Pane>
        </div>
      ) : (
        <EmptyState onOpenHistory={onOpenHistory} />
      )}
    </div>
  );
}

function Pane({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="flex min-h-0 min-w-0 flex-col" aria-label={title}>
      <header className="flex h-subbar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
        <h2 className="text-sm font-semibold">{title}</h2>
        {aside}
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">{children}</div>
    </section>
  );
}

function EmptyState({ onOpenHistory }: { onOpenHistory: () => void }) {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-1.5 text-center">
      <p className="text-lg font-semibold">No request open</p>
      <p className="max-w-md text-muted">
        Select a request in Proxy History and choose <span className="text-fg">Send to Repeater</span> to edit and
        resend a copy of it.
      </p>
      <Button className="mt-2" onClick={onOpenHistory}>
        Open Proxy History
      </Button>
    </div>
  );
}
