import { Button } from "../../components/Button";
import type { ScannerFinding } from "../../api/scanner";
import type { Scanner } from "../../hooks/useScanner";

interface Props {
  scanner: Scanner;
  /** Opens an exchange in Proxy History's detail panel. */
  onOpenExchange: (id: number) => void;
}

const SEVERITIES: { id: string; label: string; chip: string }[] = [
  { id: "medium", label: "Medium", chip: "border-warn/40 bg-warn/10 text-warn" },
  { id: "low", label: "Low", chip: "border-line-strong bg-surface text-muted" },
  { id: "info", label: "Informational", chip: "border-line bg-surface text-faint" },
];

const field =
  "h-7 rounded border border-line-strong bg-surface px-2 font-mono text-sm text-fg outline-none select-text focus:border-accent/60 disabled:opacity-50";

/** Formats a stored UTC timestamp for display. */
function when(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

/**
 * Scanner: what the passive rules found in traffic already captured. The
 * scanner only reads stored exchanges — nothing on this screen can send a
 * request.
 */
export function ScannerScreen({ scanner, onOpenExchange }: Props) {
  const { findings, hostFilter, setHostFilter, loading, error, scanning, scanNote, scanHistoryNow } = scanner;

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="scanner-screen">
      <header className="flex h-bar shrink-0 items-center gap-3 border-b border-line bg-surface px-4">
        <h1 className="text-lg font-semibold">Scanner</h1>
        <span className="font-mono text-sm text-faint">{findings.length}</span>
        <div className="ml-auto flex items-center gap-2">
          <input
            aria-label="Host filter"
            data-testid="scanner-host-filter"
            value={hostFilter}
            spellCheck={false}
            placeholder="Filter by host"
            onChange={(event) => setHostFilter(event.target.value)}
            className={`${field} w-52`}
          />
          <Button variant="primary" data-testid="scanner-scan-history" disabled={scanning} onClick={() => void scanHistoryNow()}>
            {scanning ? "Scanning…" : "Scan existing history"}
          </Button>
        </div>
      </header>
      <p className="shrink-0 border-b border-line bg-surface px-4 py-1.5 text-xs text-muted">
        Passive checks over traffic ProxyForge has already captured. The scanner never sends a request.
      </p>

      {scanNote && (
        <p role="status" data-testid="scanner-scan-note" className="shrink-0 border-b border-line bg-surface px-4 py-2 text-sm text-muted">
          {scanNote}
        </p>
      )}
      {error && (
        <p role="alert" className="shrink-0 border-b border-danger/30 bg-danger/10 px-4 py-2 text-danger">
          Could not load findings: {error}
        </p>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto bg-canvas px-4 py-3">
        {findings.length === 0 ? (
          !loading &&
          !error && (
            <div className="flex h-full flex-col items-center justify-center gap-1.5 text-center">
              <p className="text-lg font-semibold">No findings yet</p>
              <p className="max-w-md text-muted">
                Findings appear here as captured traffic is checked. To check everything already in Proxy History,
                use <span className="text-fg">Scan existing history</span>.
              </p>
            </div>
          )
        ) : (
          <div className="flex flex-col gap-5">
            {SEVERITIES.map(({ id, label, chip }) => {
              const group = findings.filter((f) => f.severity === id);
              if (group.length === 0) return null;
              return (
                <section key={id} aria-label={`${label} findings`}>
                  <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold tracking-wide text-muted uppercase">
                    {label}
                    <span className="font-mono text-xs text-faint">{group.length}</span>
                  </h2>
                  <div className="flex flex-col gap-2">
                    {group.map((f) => (
                      <FindingRow key={f.id} finding={f} chip={chip} severityLabel={label} onOpenExchange={onOpenExchange} />
                    ))}
                  </div>
                </section>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

function FindingRow({
  finding: f,
  chip,
  severityLabel,
  onOpenExchange,
}: {
  finding: ScannerFinding;
  chip: string;
  severityLabel: string;
  onOpenExchange: (id: number) => void;
}) {
  return (
    <article
      data-testid="scanner-finding"
      data-rule={f.ruleId}
      data-host={f.host}
      className="rounded border border-line bg-surface px-3 py-2.5"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded-sm border px-1.5 py-0.5 text-2xs font-semibold tracking-wide uppercase ${chip}`}>
          {severityLabel}
        </span>
        <h3 className="font-medium text-fg">{f.title}</h3>
        <span className="font-mono text-sm text-accent select-text">{f.host}</span>
        <span className="font-mono text-xs text-faint" data-testid="scanner-finding-count">
          ×{f.count}
        </span>
        {f.partial && (
          <span className="rounded-sm border border-warn/40 bg-warn/10 px-1.5 py-0.5 text-2xs text-warn">
            Based on a partial body
          </span>
        )}
        <Button className="ml-auto" data-testid={`scanner-example-${f.id}`} onClick={() => onOpenExchange(f.exampleId)}>
          View example
        </Button>
      </div>
      <p className="mt-1.5 text-sm text-muted select-text">{f.detail}</p>
      <p className="mt-1 text-sm text-faint">{f.explanation}</p>
      <p className="mt-1.5 font-mono text-xs text-faint">
        First seen {when(f.firstSeen)} · Last seen {when(f.lastSeen)}
      </p>
    </article>
  );
}
