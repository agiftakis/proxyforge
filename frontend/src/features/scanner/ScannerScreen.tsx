import { useState } from "react";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import type { ScannerFinding } from "../../api/scanner";
import type { Scanner } from "../../hooks/useScanner";
import type { ActiveScan } from "../../hooks/useActiveScan";

interface Props {
  scanner: Scanner;
  active: ActiveScan;
  /** Opens an exchange in Proxy History's detail panel. */
  onOpenExchange: (id: number) => void;
}

const SEVERITIES: { id: string; label: string; chip: string }[] = [
  { id: "critical", label: "Critical", chip: "border-danger/50 bg-danger/15 text-danger" },
  { id: "high", label: "High", chip: "border-danger/40 bg-danger/10 text-danger" },
  { id: "medium", label: "Medium", chip: "border-warn/40 bg-warn/10 text-warn" },
  { id: "low", label: "Low", chip: "border-line-strong bg-surface text-muted" },
  { id: "info", label: "Informational", chip: "border-line bg-surface text-faint" },
  { id: "unknown", label: "Unknown", chip: "border-line bg-surface text-faint" },
];

const field =
  "h-7 rounded border border-line-strong bg-surface px-2 font-mono text-sm text-fg outline-none select-text focus:border-accent/60 disabled:opacity-50";

/** Formats a stored UTC timestamp for display. */
function when(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

/**
 * Scanner: the passive rules' findings over captured traffic, and the
 * active scanner, which runs Nuclei templates at a target the user names.
 * Both write to the one findings list below.
 */
export function ScannerScreen({ scanner, active, onOpenExchange }: Props) {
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
        Passive checks read traffic ProxyForge has already captured; active scans send traffic at a target you
        choose. Both report into the findings list below.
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
        <ActiveScanSection active={active} />
        <p className="mb-3 text-xs text-muted">
          The passive checks run over traffic ProxyForge has already captured — they never send a request.
          Findings an active scan produced are marked <span className="text-fg">Active scan</span> in the list.
        </p>
        {findings.length === 0 ? (
          !loading &&
          !error && (
            <div className="flex flex-col items-center justify-center gap-1.5 py-10 text-center">
              <p className="text-lg font-semibold">No findings yet</p>
              <p className="max-w-md text-muted">
                Findings appear here as captured traffic is checked and as active scans report. To check
                everything already in Proxy History, use <span className="text-fg">Scan existing history</span>.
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

/**
 * Active Scan: the Nuclei-powered half of the Scanner. Unlike everything
 * above it, this sends real traffic — the warnings are part of the screen,
 * not a footnote.
 */
function ActiveScanSection({ active }: { active: ActiveScan }) {
  const { engine, run, running } = active;
  const [showWarning, setShowWarning] = useState(false);

  const startClicked = () => {
    if (!active.warned) {
      setShowWarning(true);
      return;
    }
    void active.start(false);
  };

  return (
    <section aria-label="Active scan" data-testid="active-scan" className="mb-5 rounded border border-line bg-surface px-3 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-semibold tracking-wide text-muted uppercase">Active scan</h2>
        {engine && engine.state === "ready" && (
          <span className="font-mono text-xs text-faint" data-testid="active-engine-info">
            Nuclei {engine.engineVersion} · templates {engine.templatesVersion} · {engine.templateCount} templates, frozen
            with this build
          </span>
        )}
      </div>
      <p className="mt-1.5 border-l-2 border-warn/60 pl-2 text-sm text-warn" data-testid="active-warning">
        Active scans send real attack traffic at the target, and can change or delete data on it. Only scan targets
        you are authorised to test.
      </p>

      {engine === null && <p className="mt-2 text-sm text-muted">Checking the scanner engine…</p>}

      {engine && engine.state !== "ready" && (
        <div className="mt-2 flex flex-col gap-2">
          <p className="text-sm text-muted" data-testid="active-engine-message">
            {engine.state === "missing" && (
              <>
                The scan engine (Nuclei {engine.engineVersion}, by ProjectDiscovery) is not bundled with ProxyForge.
                On first use the app downloads the pinned official release, checks its SHA-256 checksum, and
                installs it at <span className="font-mono text-xs select-text">{engine.path}</span>.
              </>
            )}
            {engine.state === "downloading" && <>Downloading and verifying Nuclei {engine.engineVersion}…</>}
            {engine.state === "failed" && <>{engine.message}</>}
          </p>
          {engine.state === "downloading" ? (
            <p className="text-sm text-faint">This only happens once. The rest of ProxyForge works as normal meanwhile.</p>
          ) : (
            <div>
              <Button variant="primary" data-testid="active-provision" onClick={() => void active.provision()}>
                {engine.state === "failed" ? "Retry download" : `Download Nuclei ${engine.engineVersion}`}
              </Button>
            </div>
          )}
        </div>
      )}

      {engine?.state === "ready" && (
        <div className="mt-3 flex flex-col gap-3">
          {active.preset ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-muted">Target</span>
              <span className="font-mono text-sm text-accent select-text" data-testid="active-target-preset">
                {active.plan
                  ? `captured exchange #${active.preset.exchangeId} · ${active.plan.host}`
                  : `captured exchange #${active.preset.exchangeId}`}
              </span>
              <span className="text-xs text-faint">from Proxy History, with its session headers</span>
              <Button variant="ghost" data-testid="active-clear-preset" onClick={active.clearPreset}>
                Use a typed target instead
              </Button>
            </div>
          ) : (
            <label className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-muted">Target</span>
              <input
                aria-label="Scan target"
                data-testid="active-target"
                value={active.targetUrl}
                spellCheck={false}
                placeholder="http://example.com"
                disabled={running}
                onChange={(event) => active.setTargetUrl(event.target.value)}
                className={`${field} w-80`}
              />
            </label>
          )}

          <div className="flex flex-wrap items-end gap-3">
            <NumberField label="Concurrency" testid="active-concurrency" value={active.concurrency} onChange={active.setConcurrency} disabled={running} />
            <NumberField label="Rate limit (req/s)" testid="active-rate" value={active.rateLimit} onChange={active.setRateLimit} disabled={running} placeholder="no cap" />
            <NumberField label="Delay (ms)" testid="active-delay" value={active.delayMs} onChange={active.setDelayMs} disabled={running} placeholder="0" />
            <NumberField label="Time limit (min)" testid="active-maxminutes" value={active.maxMinutes} onChange={active.setMaxMinutes} disabled={running} />
          </div>

          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              data-testid="active-include-logins"
              checked={active.includeCreds}
              disabled={running}
              onChange={(event) => active.setIncludeCreds(event.target.checked)}
              className="mt-0.5"
            />
            <span>
              <span className="text-fg">Include default-login templates</span>{" "}
              <span className="text-muted">
                ({engine.credentialTemplates} templates that try common username and password pairs against login
                forms — credential guessing, off unless you turn it on for this scan.)
              </span>
            </span>
          </label>

          {active.planError ? (
            <p role="alert" className="text-sm text-danger" data-testid="active-plan-error">
              {active.planError}
            </p>
          ) : active.plan ? (
            <p className="font-mono text-sm text-muted" data-testid="active-estimate">
              ≈ {active.plan.requests.toLocaleString()} requests across {active.plan.templates.toLocaleString()}{" "}
              templates (estimated{active.plan.approx ? "; some templates could not be counted exactly" : ""})
            </p>
          ) : (
            <p className="font-mono text-sm text-faint">Counting the scan…</p>
          )}

          {active.startError && (
            <p role="alert" className="text-sm text-danger">
              {active.startError}
            </p>
          )}

          <div className="flex items-center gap-2">
            {running ? (
              <Button variant="danger" data-testid="active-stop" onClick={() => void active.stop()}>
                Stop scan
              </Button>
            ) : (
              <Button
                variant="primary"
                data-testid="active-start"
                disabled={active.starting || !active.plan || !!active.planError}
                onClick={startClicked}
              >
                {active.starting ? "Starting…" : "Start scan"}
              </Button>
            )}
            {run.state !== "idle" && (
              <span className="text-sm text-muted" data-testid="active-run-status">
                {run.state === "running" && (
                  <>
                    Running against <span className="font-mono text-accent">{run.host}</span> — {run.found} findings
                    so far
                  </>
                )}
                {run.state === "done" && (
                  <>
                    Finished — {run.found} findings from an estimated {run.estimated.toLocaleString()} requests
                  </>
                )}
                {run.state === "stopped" && <>Stopped — {run.found} findings kept</>}
                {run.state === "failed" && <span className="text-danger">Failed</span>}
              </span>
            )}
          </div>
          {run.state !== "idle" && run.message && (
            <p className="text-sm text-muted" data-testid="active-run-message">
              {run.message}
            </p>
          )}
          {run.commandLine && (
            <p className="font-mono text-xs break-all text-faint select-text" data-testid="active-command">
              {run.commandLine}
            </p>
          )}
        </div>
      )}

      {showWarning && (
        <ConfirmDialog
          title="Before the first active scan"
          message="An active scan sends real attack traffic at the target — thousands of probes, and some templates try to log in, submit forms, or change data. A scan can change or delete data on the target system. Only ever scan systems you own or are authorised to test."
          confirmLabel="I understand — start the scan"
          onConfirm={async () => {
            active.acknowledgeWarning();
            setShowWarning(false);
            await active.start(false);
          }}
          onClose={() => setShowWarning(false)}
        />
      )}
      {active.confirm && (
        <ConfirmDialog
          title="Start a very large scan?"
          message={`This scan is estimated to send ${active.confirm.total.toLocaleString()} requests to ${active.confirm.host}. That is over the 10,000-request confirmation limit. It will take a while, and the target will feel every request.`}
          confirmLabel="Start the scan"
          onConfirm={async () => {
            await active.start(true);
          }}
          onClose={active.cancelConfirm}
        />
      )}
    </section>
  );
}

function NumberField({
  label,
  testid,
  value,
  onChange,
  disabled,
  placeholder,
}: {
  label: string;
  testid: string;
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  placeholder?: string;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs text-muted">{label}</span>
      <input
        aria-label={label}
        data-testid={testid}
        value={value}
        inputMode="numeric"
        spellCheck={false}
        placeholder={placeholder}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
        className={`${field} w-28`}
      />
    </label>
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
  const isActive = f.origin === "active";
  return (
    <article
      data-testid="scanner-finding"
      data-rule={f.ruleId}
      data-host={f.host}
      data-origin={f.origin}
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
        {isActive ? (
          <span
            className="rounded-sm border border-special/40 bg-special/10 px-1.5 py-0.5 text-2xs text-special"
            data-testid="scanner-finding-origin"
          >
            Active scan · <span className="font-mono">{f.ruleId}</span>
          </span>
        ) : (
          <span className="rounded-sm border border-line px-1.5 py-0.5 text-2xs text-faint" data-testid="scanner-finding-origin">
            Passive
          </span>
        )}
        {f.partial && (
          <span className="rounded-sm border border-warn/40 bg-warn/10 px-1.5 py-0.5 text-2xs text-warn">
            Based on a partial body
          </span>
        )}
        {f.exampleId > 0 && (
          <Button className="ml-auto" data-testid={`scanner-example-${f.id}`} onClick={() => onOpenExchange(f.exampleId)}>
            View example
          </Button>
        )}
      </div>
      <p className="mt-1.5 text-sm text-muted select-text">{f.detail}</p>
      <p className="mt-1 text-sm text-faint">{f.explanation}</p>
      <p className="mt-1.5 font-mono text-xs text-faint">
        First seen {when(f.firstSeen)} · Last seen {when(f.lastSeen)}
      </p>
    </article>
  );
}
