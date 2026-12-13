import type { SendResult } from "../../api/repeater";
import { Button } from "../../components/Button";
import { StatusCode } from "../../components/HttpLabels";
import type { SendState } from "../../hooks/useRepeater";
import { formatSize } from "../../lib/format";
import { BodyView } from "../history/BodyView";
import { errorKindLabel } from "./describe";
import { Warning } from "./RequestEditor";

interface Props {
  send: SendState;
  onCancel: () => void;
}

/** The outcome of the last send. Response content is untrusted and shown as plain text only. */
export function ResponseView({ send, onCancel }: Props) {
  switch (send.status) {
    case "idle":
      return <p className="text-muted">Send the request to see the response here. Ctrl+Enter sends.</p>;
    case "sending":
      return (
        <div className="flex items-center gap-3" role="status">
          <span className="size-3.5 animate-spin rounded-full border-2 border-accent border-t-transparent" />
          <span className="text-muted">Sending…</span>
          <Button variant="danger" onClick={onCancel}>
            Cancel
          </Button>
        </div>
      );
    case "failed":
      return <Warning tone="danger">The send could not run: {send.message}</Warning>;
    case "done":
      return <Result result={send.result} />;
  }
}

function Result({ result }: { result: SendResult }) {
  const { error, response } = result;
  return (
    <div className="flex flex-col gap-3">
      {error && (
        <div role="alert" className="rounded border border-danger/30 bg-danger/10 px-2.5 py-2 text-danger">
          <p className="font-semibold">
            {errorKindLabel(error.kind)} <span className="font-mono text-xs font-normal opacity-80">({error.kind})</span>
          </p>
          <p className="mt-0.5 select-text">{error.message}</p>
          {!result.sentHead && <p className="mt-1 text-xs opacity-80">Nothing was sent.</p>}
        </div>
      )}

      <Flags result={result} />

      {response && (
        <div className="font-mono text-sm select-text">
          <p className="flex flex-wrap items-baseline gap-x-3">
            <span>
              <StatusCode code={response.statusCode} />{" "}
              <span className="text-fg">{response.status.replace(/^\d+\s*/, "")}</span>
            </span>
            <span className="text-faint">{response.proto}</span>
            <span className="text-muted">{response.timeMs} ms</span>
            <span className="text-muted">{formatSize(response.message.body.trueSize)}</span>
          </p>
          <dl className="mt-2">
            {(response.message.headers ?? []).map(({ name, value }, i) => (
              <div key={i} className="break-all">
                <dt className="inline text-accent/80">{name}:</dt> <dd className="inline">{value}</dd>
              </div>
            ))}
          </dl>
          <BodyView body={response.message.body} keptWord="kept" />
        </div>
      )}

      {result.sentHead && (
        <details className="border-t border-line pt-3 text-sm">
          <summary className="cursor-pointer text-xs font-semibold text-muted">
            Request as sent ({formatSize(result.sentBodySize)} body)
          </summary>
          <pre className="mt-2 font-mono break-all whitespace-pre-wrap text-muted select-text">{result.sentHead}</pre>
        </details>
      )}
    </div>
  );
}

/** Warnings about how the request went out. Each is shown only when it applies. */
function Flags({ result }: { result: SendResult }) {
  const { response } = result;
  const items = [
    result.hostMismatch &&
      `The Host header (${result.hostHeader}) didn't match the target host and port. It was sent as written.`,
    result.hostGenerated && `The request had no Host header, so "${result.hostHeader}" was added from the target.`,
    result.encodingMismatch &&
      "The Content-Encoding header doesn't describe the body as sent. It was sent as written, so the server may misread the body.",
    response &&
      !response.complete &&
      "The response ended early, so the body below is partial and its true size is unknown.",
    ...(result.notes ?? []),
  ].filter((item): item is string => Boolean(item));

  if (items.length === 0) return null;
  return (
    <div className="flex flex-col gap-1.5">
      {items.map((item) => (
        <Warning key={item}>{item}</Warning>
      ))}
    </div>
  );
}
