import { Icon, type IconName } from "./Icon";

export type Section = "history" | "repeater" | "intruder" | "scanner";

const sections: { id: Section; label: string; icon: IconName; available: boolean }[] = [
  { id: "history", label: "Proxy History", icon: "history", available: true },
  { id: "repeater", label: "Repeater", icon: "repeater", available: false },
  { id: "intruder", label: "Intruder", icon: "intruder", available: false },
  { id: "scanner", label: "Scanner", icon: "scanner", available: false },
];

interface Props {
  active: Section;
  onSelect: (section: Section) => void;
}

export function Sidebar({ active, onSelect }: Props) {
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
            {!available && (
              <span className="ml-auto rounded-sm border border-line px-1 text-2xs text-faint">Soon</span>
            )}
          </button>
        ))}
      </nav>

      <div className="border-t border-line px-4 py-3">
        <div className="text-xs text-faint">Proxy address</div>
        <div className="font-mono text-sm text-muted select-text">127.0.0.1:8080</div>
      </div>
    </aside>
  );
}
