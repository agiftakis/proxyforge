import type { DecodedBody } from "../../api/traffic";
import { formatSize } from "../../lib/format";

/**
 * Shows a captured body. Its content is untrusted, so it must only ever be rendered
 * as plain text, never as HTML.
 */
export function BodyView({ body, keptWord = "stored" }: { body: DecodedBody; keptWord?: string }) {
  const partlyStored = body.trueSize !== null && body.storedSize < body.trueSize;
  const facts = [
    body.trueSize !== null && formatSize(body.trueSize),
    partlyStored && `first ${formatSize(body.storedSize)} ${keptWord}`,
    body.contentEncoding,
  ].filter(Boolean);

  return (
    <section className="mt-4 border-t border-line pt-3" aria-label="Body">
      <h3 className="flex gap-2 font-sans text-xs text-faint">
        <span className="font-semibold text-muted">Body</span>
        {body.storedSize > 0 && facts.join(" · ")}
      </h3>

      {(body.notes ?? []).map((note) => (
        <p key={note} className="mt-1.5 font-sans text-sm text-warn">
          {note}
        </p>
      ))}

      {body.text ? (
        <pre className="mt-2 font-mono break-all whitespace-pre-wrap">{body.text}</pre>
      ) : (
        <p className="mt-2 font-sans text-muted">{emptyMessage(body)}</p>
      )}
    </section>
  );
}

function emptyMessage(body: DecodedBody): string {
  if (body.binary) return `Binary data${body.contentType && ` (${body.contentType})`} can't be shown as text.`;
  if (body.trueSize === null) return "This is an open-ended stream, so its body isn't recorded.";
  return "Empty";
}
