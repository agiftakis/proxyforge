import { memo, useEffect, useRef, type KeyboardEvent } from "react";
import type { TrafficSummary } from "../../api/traffic";
import { Flags, Method, StatusCode } from "../../components/HttpLabels";
import { formatSize, formatTime } from "../../lib/format";

const columns = [
  { label: "#", className: "w-16 text-right" },
  { label: "Time", className: "w-28" },
  { label: "Method", className: "w-20" },
  { label: "Host", className: "w-[24%]" },
  { label: "Path", className: "" },
  { label: "Status", className: "w-16" },
  { label: "Size", className: "w-20 text-right" },
  { label: "", className: "w-16" },
];

interface Props {
  rows: TrafficSummary[];
  selectedId: number | null;
  onSelect: (id: number) => void;
  onClose: () => void;
}

export function TrafficTable({ rows, selectedId, onSelect, onClose }: Props) {
  const container = useRef<HTMLDivElement>(null);

  // Keep the selection visible when stepping with the keyboard or opening the detail.
  useEffect(() => {
    if (selectedId === null) return;
    container.current?.querySelector(`[data-id="${selectedId}"]`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId]);

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") return onClose();
    const step = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;
    if (step === 0) return;
    event.preventDefault();
    const index = rows.findIndex((row) => row.id === selectedId);
    const next = rows[index === -1 ? 0 : index + step];
    if (next) onSelect(next.id);
  };

  return (
    <div
      ref={container}
      tabIndex={0}
      aria-label="Captured traffic. Use the up and down arrow keys to select a request."
      onKeyDown={onKeyDown}
      // Padding keeps a row scrolled into view clear of the sticky header.
      className="h-full scroll-pt-subbar overflow-x-hidden overflow-y-auto focus-visible:outline-line-strong"
    >
      <table className="w-full table-fixed border-separate border-spacing-0 text-left">
        <thead>
          <tr>
            {columns.map(({ label, className }, i) => (
              <th
                key={i}
                className={`sticky top-0 z-10 h-subbar border-b border-line bg-surface px-2 text-xs font-medium text-faint ${className}`}
              >
                {label || <span className="sr-only">Flags</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="font-mono text-sm">
          {rows.map((row) => (
            <Row key={row.id} row={row} selected={row.id === selectedId} onSelect={onSelect} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface RowProps {
  row: TrafficSummary;
  selected: boolean;
  onSelect: (id: number) => void;
}

// Memoised so that a batch of new rows doesn't re-render the existing ones.
const Row = memo(function Row({ row, selected, onSelect }: RowProps) {
  const cell = "h-row truncate border-b border-line/50 px-2";
  return (
    <tr
      data-id={row.id}
      aria-selected={selected}
      onClick={() => onSelect(row.id)}
      className={selected ? "bg-accent/12 shadow-[inset_2px_0_0_var(--color-accent)]" : "hover:bg-hover"}
    >
      <td className={`${cell} text-right ${selected ? "text-accent" : "text-faint"}`}>{row.id}</td>
      <td className={`${cell} text-muted`}>{formatTime(row.timestamp)}</td>
      <td className={cell}>
        <Method method={row.method} />
      </td>
      <td className={cell} title={row.host}>
        {row.host}
      </td>
      <td className={`${cell} text-muted`} title={row.url}>
        {row.path}
      </td>
      <td className={cell}>
        <StatusCode code={row.statusCode} />
      </td>
      <td className={`${cell} text-right text-muted`}>{formatSize(row.responseBodySize)}</td>
      <td className={cell}>
        {row.requestEdited && (
          <span
            data-testid="history-edited-mark"
            className="mr-1 rounded-sm bg-special/15 px-1 font-sans text-2xs font-semibold text-special"
            title="This request was edited in Intercept before it was sent"
          >
            edited
          </span>
        )}
        {row.responseEdited && (
          <span
            data-testid="history-response-edited-mark"
            className="mr-1 rounded-sm bg-special/15 px-1 font-sans text-2xs font-semibold text-special"
            title="This response was edited in Intercept before the browser received it"
          >
            response edited
          </span>
        )}
        <Flags truncated={row.truncated} aborted={row.aborted} />
      </td>
    </tr>
  );
});
