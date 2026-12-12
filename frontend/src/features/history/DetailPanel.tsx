import type { ReactNode } from "react";
import type { HTTPMessage } from "../../api/traffic";
import { Button } from "../../components/Button";
import { Flags, Method, StatusCode } from "../../components/HttpLabels";
import { Icon } from "../../components/Icon";
import { useTrafficDetail } from "../../hooks/useTrafficDetail";
import { BodyView } from "./BodyView";

interface Props {
  id: number;
  onClose: () => void;
}

/** The full request and response, side by side. */
export function DetailPanel({ id, onClose }: Props) {
  const { detail, error } = useTrafficDetail(id);

  if (error) return <p className="p-4 text-danger">{error}</p>;
  if (!detail) return null;

  const { summary, request, response } = detail;
  return (
    // Keyed so that both panes start at the top for each request.
    <div key={summary.id} className="grid h-full grid-cols-2 divide-x divide-line bg-canvas">
      <Pane title="Request" aside={<span className="font-mono text-xs text-faint">#{summary.id}</span>}>
        <p className="break-all">
          <Method method={summary.method} /> {summary.url}
        </p>
        <Message message={request} />
      </Pane>

      <Pane
        title="Response"
        aside={
          <>
            <Flags truncated={summary.truncated} aborted={summary.aborted} />
            <Button variant="ghost" className="-mr-2 ml-auto h-6 px-1.5" aria-label="Close detail" onClick={onClose}>
              <Icon name="close" className="size-3.5" />
            </Button>
          </>
        }
      >
        {response ? (
          <>
            <p>
              <span className="text-muted">Status</span> <StatusCode code={summary.statusCode} />
            </p>
            <Message message={response} />
          </>
        ) : (
          <p className="font-sans text-base text-muted">No response was received.</p>
        )}
      </Pane>
    </div>
  );
}

function Pane({ title, aside, children }: { title: string; aside: ReactNode; children: ReactNode }) {
  return (
    <section className="flex min-h-0 min-w-0 flex-col" aria-label={title}>
      <header className="flex h-subbar shrink-0 items-center gap-2 border-b border-line bg-surface px-4">
        <h2 className="text-sm font-semibold">{title}</h2>
        {aside}
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3 font-mono text-sm select-text">{children}</div>
    </section>
  );
}

function Message({ message }: { message: HTTPMessage }) {
  return (
    <>
      <dl className="mt-2">
        {(message.headers ?? []).map(({ name, value }, i) => (
          <div key={i} className="break-all">
            <dt className="inline text-accent/80">{name}:</dt> <dd className="inline">{value}</dd>
          </div>
        ))}
      </dl>
      <BodyView body={message.body} />
    </>
  );
}
