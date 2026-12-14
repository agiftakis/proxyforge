import { CERT_CHECKS_OFF_WARNING, type UpstreamCerts } from "../hooks/useUpstreamCerts";
import { Icon, type IconName } from "./Icon";

export type Section = "intercept" | "history" | "repeater" | "intruder" | "scanner";

const sections: { id: Section; label: string; icon: IconName; available: boolean }[] = [
  { id: "intercept", label: "Intercept", icon: "intercept", available: true },
  { id: "history", label: "Proxy History", icon: "history", available: true },
  { id: "repeater", label: "Repeater", icon: "repeater", available: true },
  { id: "intruder", label: "Intruder", icon: "intruder", available: false },
  { id: "scanner", label: "Scanner", icon: "scanner", available: false },
];

interface Props {
  active: Section;
  onSelect: (section: Section) => void;
  upstreamCerts: UpstreamCerts;
  /** Whether Intercept is on, and how many requests it is holding. */
  intercept: { enabled: boolean; paused: number };
}

export function Sidebar({ active, onSelect, upstreamCerts, intercept }: Props) {
  const { ignoring, busy, error, set } = upstreamCerts;
  return (
    <aside className="flex w-52 shrink-0 flex-col border-r border-line bg-surface">
      <div className="flex h-bar items-center gap-2 border-b border-line px-4 font-mono text-lg font-bold tracking-tight">
        <span className="text-accent" aria-hidden="true">
          &gt;_
        </span>
        <span>
          Proxy<span className="text-accent">Forge</span>
        </span>
      </div>

      <nav className="flex flex-1 flex-col gap-0.5 p-2" aria-label="Tools">
        {sections.map(({ id, label, icon, available }) => (
          <button
            key={id}
            type="button"
            disabled={!available}
            title={available ? undefined : "Coming soon"}
            aria-current={id === active ? "page" : undefined}
            onClick={() => onSelect(id)}
            className={`flex h-8 items-center gap-2.5 rounded px-2.5 font-medium transition-colors ${
              id === active
                ? "bg-accent/10 text-accent"
                : available
                  ? "text-muted hover:bg-hover hover:text-fg"
                  : "text-faint"
            }`}
          >
            <Icon name={icon} />
            {label}
            {id === "intercept" && intercept.enabled && intercept.paused > 0 && (
              <span
                data-testid="intercept-badge"
                aria-label={`${intercept.paused} paused`}
                className="ml-auto min-w-5 rounded-full bg-warn/20 px-1.5 text-center font-mono text-xs font-semibold text-warn"
              >
                {intercept.paused}
              </span>
            )}
            {!available && (
              <span className="ml-auto rounded-sm border border-line px-1 text-2xs text-faint">Soon</span>
            )}
          </button>
        ))}
      </nav>

      <div className="flex flex-col gap-2 border-t border-line px-4 py-3">
        {intercept.enabled && (
          <p role="status" data-testid="intercept-on-sidebar" className="rounded border border-warn/30 bg-warn/10 px-2 py-1.5 text-xs text-warn">
            Intercept is ON - matching requests wait until you forward or drop them.
          </p>
        )}

        <div>
          <div className="text-xs text-faint">Proxy address</div>
          <div className="font-mono text-sm text-muted select-text">127.0.0.1:8080</div>
        </div>

        <label className="flex cursor-pointer items-start gap-2 text-xs text-muted">
          <input
            type="checkbox"
            role="switch"
            aria-checked={ignoring}
            checked={ignoring}
            disabled={busy}
            onChange={(event) => set(event.target.checked)}
            className="mt-px accent-warn"
          />
          Ignore upstream certificate errors
        </label>

        {ignoring && (
          <p role="alert" data-testid="cert-checks-off-sidebar" className="rounded border border-warn/30 bg-warn/10 px-2 py-1.5 text-xs text-warn">
            {CERT_CHECKS_OFF_WARNING}
          </p>
        )}
        {error && <p className="text-xs text-danger">Could not change the setting: {error}</p>}
      </div>
    </aside>
  );
}
