// What the backend will do to a request's framing headers on send, so the editor can
// say so before sending. No styling here.
import { isBodyEdited, type RepeaterDraft } from "../../hooks/useRepeater";

/** Bytes a base64 string decodes to, worked out without decoding it. */
function base64Length(base64: string): number {
  const padding = base64.endsWith("==") ? 2 : base64.endsWith("=") ? 1 : 0;
  return (base64.length / 4) * 3 - padding;
}

/**
 * UTF-8 length of text, the same as TextEncoder gives (a lone surrogate becomes the
 * 3-byte U+FFFD), plus one CR for every LF without one if restoreCRLF is set.
 */
function editedBodyLength(text: string, restoreCRLF: boolean): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) {
      bytes += 1;
      if (c === 0x0a && restoreCRLF && (i === 0 || text.charCodeAt(i - 1) !== 0x0d)) bytes += 1;
    } else if (c < 0x800) bytes += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else bytes += 3;
    } else bytes += 3;
  }
  return bytes;
}

/**
 * The body bytes that will be sent. This must follow the backend exactly:
 * SendRepeaterRequest and prepareRequest in repeatersend.go, with restoreCRLF for
 * edited bodies whose original line breaks were CRLF.
 *
 * - Unedited: the exact bytes GetRawRequest returned. For a compressed text body
 *   those are the decoded bytes; for a binary body, the stored bytes, still
 *   compressed if they were.
 * - Edited text: the text as UTF-8, with a CR added before each LF that has none if
 *   the original style was crlf.
 */
export function sentBodyLength(draft: RepeaterDraft): number {
  if (!isBodyEdited(draft)) return base64Length(draft.source.body);
  return editedBodyLength(draft.body, draft.source.lineBreaks === "crlf");
}

/**
 * Notes on how Content-Length and Transfer-Encoding will change on send, or none if
 * they go out as typed. Mirrors prepareRequest in repeatersend.go: every
 * Content-Length and Transfer-Encoding header is removed, and a single
 * Content-Length with the true body length is put in place of the first one if
 * there is a body or the headers had either header.
 */
export function framingNotes(draft: RepeaterDraft): string[] {
  const lengths: string[] = [];
  let transferEncoding = false;
  for (const line of draft.head.split("\n").slice(1)) {
    const match = /^([^:]*):(.*)$/.exec(line.replace(/\r$/, ""));
    if (!match) continue;
    const name = match[1].toLowerCase();
    if (name === "content-length") lengths.push(match[2].replace(/^[ \t]+|[ \t]+$/g, ""));
    if (name === "transfer-encoding") transferEncoding = true;
  }

  const size = sentBodyLength(draft);
  const sent = size > 0 || lengths.length > 0 || transferEncoding;
  const notes: string[] = [];
  if (sent) {
    if (lengths.length === 0) {
      notes.push(`Content-Length: ${size} will be added.`);
    } else if (lengths.length > 1) {
      notes.push(
        `There are ${lengths.length} Content-Length headers (${lengths.join(", ")}). They will be replaced by one: Content-Length: ${size}.`,
      );
    } else if (lengths[0] !== String(size)) {
      notes.push(`Content-Length says ${lengths[0] || "nothing"}; ${size} will be sent (recalculated on send).`);
    }
  }
  if (transferEncoding) {
    notes.push(`Transfer-Encoding will be removed on send; the body is framed by Content-Length instead.`);
  }
  return notes;
}
