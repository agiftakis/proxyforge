// Plain-language descriptions of what a Repeater send will do. No styling here.
import type { RepeaterDraft } from "../../hooks/useRepeater";
import { formatSize } from "../../lib/format";

const errorKindLabels: Record<string, string> = {
  invalid: "Invalid request",
  duplicate: "Already sending",
  dns: "DNS lookup failed",
  refused: "Connection refused",
  tls: "TLS error",
  timeout: "Timed out",
  cancelled: "Cancelled",
  network: "Network error",
  protocol: "Invalid response",
};

export function errorKindLabel(kind: string): string {
  return errorKindLabels[kind] ?? "Error";
}

/** What the body will be sent as, including its encoding. */
export function describeBody(draft: RepeaterDraft, bodyEdited: boolean): string {
  const { source } = draft;
  if (source.binary) {
    const encoding = source.bodyEncoding
      ? `, still ${source.bodyEncoding}-compressed as captured`
      : ", uncompressed as captured";
    return `${formatSize(source.storedBodySize)} of binary data, sent byte for byte${encoding}.`;
  }
  if (draft.body === "") {
    return bodyEdited
      ? "No body: it was cleared. Content-Length: 0 is sent only if the headers still include a Content-Length."
      : "No body.";
  }
  const encoding = source.contentEncodingRemoved
    ? "Sent uncompressed: the body was decompressed for editing and its Content-Encoding header removed."
    : "Sent uncompressed.";
  if (!bodyEdited) {
    return source.contentEncodingRemoved
      ? `${encoding} Unedited, so the decompressed bytes are sent exactly; they can't match the original compressed bytes.`
      : `${encoding} Unedited, so the captured bytes are sent exactly.`;
  }
  switch (source.lineBreaks) {
    case "crlf":
      return `${encoding} Edited, so its line breaks are converted back to CRLF.`;
    case "mixed":
      return `${encoding} Edited. The original mixed line-break styles, so it is sent with LF line breaks as typed.`;
    default:
      return `${encoding} Edited, so it is sent as typed.`;
  }
}

/** The Host header values in a request head, or an empty list if it has none. */
function hostHeaders(head: string): string[] {
  return head
    .split("\n")
    .slice(1)
    .map((line) => /^host[ \t]*:(.*)$/i.exec(line.replace(/\r$/, ""))?.[1].trim())
    .filter((value): value is string => value !== undefined);
}

function splitHostPort(value: string): [string, string | null] {
  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    if (end < 0) return [value, null];
    const rest = value.slice(end + 1);
    return [value.slice(1, end), rest.startsWith(":") ? rest.slice(1) : null];
  }
  const colon = value.lastIndexOf(":");
  // More than one colon without brackets is a bare IPv6 address.
  if (colon >= 0 && value.indexOf(":") === colon) return [value.slice(0, colon), value.slice(colon + 1)];
  return [value, null];
}

/**
 * Warns before sending if a Host header names a different host or port than the
 * target. The backend makes the same check and reports it with the result.
 */
export function hostWarning(draft: RepeaterDraft, port: number | null): string | null {
  const values = hostHeaders(draft.head);
  if (values.length === 0 || port === null) return null;
  const targetHost = draft.host.trim().replace(/^\[(.*)\]$/, "$1").toLowerCase();
  const defaultPort = draft.scheme === "https" ? "443" : "80";
  const differs = values.some((value) => {
    const [host, hostPort] = splitHostPort(value);
    return host.toLowerCase() !== targetHost || (hostPort ?? defaultPort) !== String(port);
  });
  if (!differs) return null;
  return `The Host header (${values.join(", ")}) names a different host or port than the target. It will be sent as written.`;
}
