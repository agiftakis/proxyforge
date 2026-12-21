import { useCallback, useEffect, useRef, useState, type PointerEvent } from "react";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Icon } from "../../components/Icon";
import { MAX_ROWS, useTraffic } from "../../hooks/useTraffic";
import { CERT_CHECKS_OFF_WARNING } from "../../hooks/useUpstreamCerts";
import { DetailPanel } from "./DetailPanel";
import { TrafficTable } from "./TrafficTable";

interface Props {
  onSendToRepeater: (id: number) => Promise<void>;
  onSendToIntruder: (id: number) => Promise<void>;
  /** Opens the Scanner with an exchange as the active-scan target. */
  onActiveScan: (id: number) => void;
  /** Whether the proxy is ignoring invalid website certificates. */
  ignoringCertErrors: boolean;
  /** An exchange another screen asked to open here (a Scanner finding's example). */
  focusId?: number | null;
}

export function HistoryScreen({ onSendToRepeater, onSendToIntruder, onActiveScan, ignoringCertErrors, focusId }: Props) {
  const { rows, loading, error, clear } = useTraffic();
  const [selectedId, setSelectedId] = useState<number | null>(null);

  // Another screen (the Scanner) asked to show one exchange: select it, which
  // opens its detail panel below.
  useEffect(() => {
    if (focusId != null) setSelectedId(focusId);
  }, [focusId]);
  const [confirming, setConfirming] = useState(false);
  const [detailHeight, setDetailHeight] = useState(50); // percent
  const split = useRef<HTMLDivElement>(null);

  const closeDetail = useCallback(() => setSelectedId(null), []);

  const resize = (event: PointerEvent) => {
    if (!event.currentTarget.hasPointerCapture(event.pointerId) || !split.current) return;
    const { bottom, height } = split.current.getBoundingClientRect();
    setDetailHeight(Math.min(80, Math.max(20, ((bottom - event.clientY) / height) * 100)));
  };

  return (
    <>
      <header className="flex h-bar shrink-0 items-center gap-3 border-b border-line bg-surface px-4">
        <h1 className="text-lg font-semibold">Proxy History</h1>
        <span className="font-mono text-sm text-faint">
          {rows.length >= MAX_ROWS ? `newest ${MAX_ROWS}` : rows.length}
        </span>
        <Button
          variant="ghost"
          className="ml-auto"
          disabled={rows.length === 0}
          onClick={() => setConfirming(true)}
        >
          <Icon name="trash" className="size-3.5" />
          Clear all traffic
        </Button>
      </header>

      {ignoringCertErrors && (
        <p role="alert" data-testid="cert-checks-off-history" className="shrink-0 border-b border-warn/30 bg-warn/10 px-4 py-2 text-warn">
          {CERT_CHECKS_OFF_WARNING}
        </p>
      )}

      {error && (
        <p role="alert" className="shrink-0 border-b border-danger/30 bg-danger/10 px-4 py-2 text-danger">
          Could not load traffic: {error}
        </p>
      )}

      <div ref={split} className="flex min-h-0 flex-1 flex-col">
        <div className="min-h-0 flex-1">
          {rows.length > 0 ? (
            <TrafficTable rows={rows} selectedId={selectedId} onSelect={setSelectedId} onClose={closeDetail} />
          ) : (
            !loading && !error && <EmptyState />
          )}
        </div>

        {selectedId !== null && (
          <>
            <div
              role="separator"
              aria-orientation="horizontal"
              onPointerDown={(event) => event.currentTarget.setPointerCapture(event.pointerId)}
              onPointerMove={resize}
              className="h-1 shrink-0 cursor-row-resize bg-line transition-colors hover:bg-accent/60 active:bg-accent"
            />
            <div className="min-h-0 shrink-0" style={{ height: `${detailHeight}%` }}>
              <DetailPanel id={selectedId} onClose={closeDetail} onSendToRepeater={onSendToRepeater} onSendToIntruder={onSendToIntruder} onActiveScan={onActiveScan} />
            </div>
          </>
        )}
      </div>

      {confirming && (
        <ConfirmDialog
          title="Clear all traffic?"
          message="This permanently deletes every captured request and response. It can't be undone."
          confirmLabel="Clear all traffic"
          onConfirm={async () => {
            await clear();
            setSelectedId(null);
          }}
          onClose={() => setConfirming(false)}
        />
      )}
    </>
  );
}

function EmptyState() {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-1.5 text-center">
      <p className="text-lg font-semibold">No traffic captured yet</p>
      <p className="max-w-md text-muted">
        Set your browser or tool to use the proxy at{" "}
        <span className="font-mono text-sm text-accent select-text">127.0.0.1:8080</span>. Requests appear here as they
        complete.
      </p>
    </div>
  );
}
