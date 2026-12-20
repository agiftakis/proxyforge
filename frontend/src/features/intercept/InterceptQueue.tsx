import { useEffect, useState } from "react";
import type { InterceptSummary } from "../../api/intercept";
import { Method } from "../../components/HttpLabels";
import { isInterceptDraftEdited, isResponseDraftEdited, type InterceptDraft, type InterceptResponseDraft } from "../../hooks/useIntercept";
import { formatCountdown } from "./describe";

interface Props {
  items: InterceptSummary[];
  drafts: ReadonlyMap<number, InterceptDraft>;
  responseDrafts: ReadonlyMap<number, InterceptResponseDraft>;
  selectedId: number | null;
  onSelect: (id: number) => void;
  /** Whether the screen is showing. The countdowns tick only then. */
  active: boolean;
}

/** The paused requests and responses, oldest first. Every value is rendered as plain text. */
export function InterceptQueue({ items, drafts, responseDrafts, selectedId, onSelect, active }: Props) {
  const [now, setNow] = useState(() => Date.now());
  const ticking = active && items.length > 0;

  useEffect(() => {
    if (!ticking) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [ticking]);

  return (
    <ul
      data-testid="intercept-queue"
      aria-label="Paused requests, oldest first"
      className="min-h-0 flex-1 overflow-x-hidden overflow-y-auto"
    >
      {items.map((item) => {
        const selected = item.id === selectedId;
        const draft = drafts.get(item.id);
        const responseDraft = responseDrafts.get(item.id);
        const edited =
          item.stage === "response"
            ? responseDraft !== undefined && isResponseDraftEdited(responseDraft)
            : draft !== undefined && isInterceptDraftEdited(draft);
        return (
          <li key={item.id}>
            <button
              type="button"
              data-testid="intercept-row"
              data-item-id={item.id}
              aria-current={selected ? "true" : undefined}
              onClick={() => onSelect(item.id)}
              className={`flex w-full flex-col gap-0.5 border-b border-line/50 px-3 py-1.5 text-left font-mono text-sm ${
                selected ? "bg-accent/12 shadow-[inset_2px_0_0_var(--color-accent)]" : "hover:bg-hover"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2">
                <Method method={item.method} />
                <span className="min-w-0 flex-1 truncate text-fg" title={item.host}>
                  {item.host}
                </span>
                {item.stage === "response" && (
                  <span
                    data-testid="intercept-response-tag"
                    className="shrink-0 rounded-sm bg-accent/15 px-1 font-sans text-2xs font-semibold text-accent"
                  >
                    response
                  </span>
                )}
                {item.stage === "response" && (
                  <span className="shrink-0 font-sans text-xs text-muted">{item.statusCode}</span>
                )}
                {edited && (
                  <span className="rounded-sm bg-warn/15 px-1 font-sans text-2xs font-semibold text-warn">edited</span>
                )}
              </span>
              <span className="flex min-w-0 items-center gap-2">
                <span className="min-w-0 flex-1 truncate text-muted" title={item.path}>
                  {item.path}
                </span>
                <span data-testid="intercept-countdown" className="shrink-0 font-sans text-xs text-faint">
                  drops in {formatCountdown(item.deadline, now)}
                </span>
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
