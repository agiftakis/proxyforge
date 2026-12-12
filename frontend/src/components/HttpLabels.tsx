// Colour-coded HTTP values, shared by every screen that shows requests.

const methodColors: Record<string, string> = {
  GET: "text-info",
  POST: "text-special",
  PUT: "text-warn",
  PATCH: "text-warn",
  DELETE: "text-danger",
};

export function Method({ method }: { method: string }) {
  return <span className={`font-semibold ${methodColors[method] ?? "text-muted"}`}>{method}</span>;
}

function statusColor(code: number): string {
  if (code >= 400) return "text-danger";
  if (code >= 300) return "text-warn";
  if (code >= 200) return "text-ok";
  return "text-info";
}

export function StatusCode({ code }: { code: number | null }) {
  if (code === null) {
    return (
      <span className="text-faint" title="No response">
        –
      </span>
    );
  }
  return <span className={`font-semibold ${statusColor(code)}`}>{code}</span>;
}

/** Marks exchanges whose stored data is incomplete. */
export function Flags({ truncated, aborted }: { truncated: boolean; aborted: boolean }) {
  const style = "rounded-sm px-1 font-sans text-2xs font-semibold uppercase tracking-wide";
  return (
    <>
      {truncated && (
        <span className={`${style} bg-warn/15 text-warn`} title="Only the first 1 MB of a body was stored">
          Trunc
        </span>
      )}
      {aborted && (
        <span className={`${style} bg-danger/15 text-danger`} title="The exchange ended before it completed">
          Abort
        </span>
      )}
    </>
  );
}
