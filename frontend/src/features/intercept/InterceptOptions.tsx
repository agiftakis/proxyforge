import { useState } from "react";
import type { InterceptSettings } from "../../api/intercept";
import { Button } from "../../components/Button";
import { errorMessage } from "../../lib/errors";
import { autoDropOptions } from "./describe";

interface Form {
  skipStaticFiles: boolean;
  hostFilter: string;
  autoDropAfter: string;
}

interface Props {
  settings: InterceptSettings;
  /** Rejects with the reason if the options were not applied. */
  onApply: (skipStaticFiles: boolean, hostFilter: string, autoDropAfter: string) => Promise<unknown>;
}

const field =
  "h-7 rounded border border-line-strong bg-surface px-2 font-mono text-sm text-fg outline-none select-text focus:border-accent/60 disabled:opacity-50";

/** Which requests Intercept pauses, and for how long. Collapsed until opened. */
export function InterceptOptions({ settings, onApply }: Props) {
  const [open, setOpen] = useState(false);
  // The user's unapplied changes; null shows the settings as they are.
  const [form, setForm] = useState<Form | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const shown: Form = form ?? settings;
  const changed =
    shown.skipStaticFiles !== settings.skipStaticFiles ||
    shown.hostFilter !== settings.hostFilter ||
    shown.autoDropAfter !== settings.autoDropAfter;

  const edit = (changes: Partial<Form>) => setForm({ ...shown, ...changes });

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      await onApply(shown.skipStaticFiles, shown.hostFilter, shown.autoDropAfter);
      setForm(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="shrink-0 border-b border-line bg-surface">
      <button
        type="button"
        data-testid="intercept-options-toggle"
        aria-expanded={open}
        aria-controls="intercept-options"
        onClick={() => setOpen((current) => !current)}
        className="flex h-subbar w-full items-center gap-1.5 px-4 text-left text-sm font-medium text-muted hover:text-fg"
      >
        <span aria-hidden="true" className={`inline-block transition-transform ${open ? "rotate-90" : ""}`}>
          ›
        </span>
        Options
        {changed && <span className="text-xs font-normal text-warn">not applied</span>}
      </button>

      {open && (
        <div id="intercept-options" className="flex flex-col gap-2.5 px-4 pb-3">
          <label className="flex w-fit cursor-pointer items-center gap-2 text-sm text-fg">
            <input
              type="checkbox"
              data-testid="intercept-skip-static"
              checked={shown.skipStaticFiles}
              disabled={busy}
              onChange={(event) => edit({ skipStaticFiles: event.target.checked })}
              className="accent-accent"
            />
            Skip static files
            <span className="text-xs text-faint">images, stylesheets, scripts, fonts and media pass straight through</span>
          </label>

          <label className="flex items-center gap-2 text-sm text-fg">
            <span className="w-28 shrink-0">Only these hosts</span>
            <input
              type="text"
              data-testid="intercept-host-filter"
              value={shown.hostFilter}
              disabled={busy}
              spellCheck={false}
              placeholder="All hosts"
              onChange={(event) => edit({ hostFilter: event.target.value })}
              className={`${field} w-80`}
            />
            <span className="text-xs text-faint">comma-separated parts of host names; empty means all hosts</span>
          </label>

          <label className="flex items-center gap-2 text-sm text-fg">
            <span className="w-28 shrink-0">Auto-drop after</span>
            <select
              data-testid="intercept-autodrop"
              value={shown.autoDropAfter}
              disabled={busy}
              onChange={(event) => edit({ autoDropAfter: event.target.value })}
              className={field}
            >
              {autoDropOptions.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
            <span className="text-xs text-faint">a new time applies to requests paused after the change</span>
          </label>

          <div className="flex items-center gap-3">
            <Button data-testid="intercept-apply-options" disabled={!changed || busy} onClick={apply}>
              Apply
            </Button>
            {changed && (
              <Button variant="ghost" disabled={busy} onClick={() => setForm(null)}>
                Discard changes
              </Button>
            )}
            <span className="text-xs text-faint">These settings reset every time ProxyForge starts.</span>
          </div>
          {error && (
            <p role="alert" className="text-sm text-danger">
              Could not apply the options: {error}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
