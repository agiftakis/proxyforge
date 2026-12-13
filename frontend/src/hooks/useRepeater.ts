import { useCallback, useRef, useState } from "react";
import {
  cancelRepeaterSend,
  sendRepeaterRequest,
  type RawRequest,
  type SendInput,
  type SendResult,
} from "../api/repeater";
import { base64ToBytes, bytesToBase64, decodeUtf8, encodeUtf8, normalizeLineBreaks } from "../lib/bytes";
import { errorMessage } from "../lib/errors";

/** The fields the user edits. */
export interface RepeaterFields {
  head: string;
  body: string; // empty for a binary body, which isn't editable
  scheme: string;
  host: string;
  port: string;
  ignoreTls: boolean;
}

/**
 * A request open in Repeater: a copy of the rebuilt request plus the user's edits.
 * Nothing here is written back to history.
 */
export interface RepeaterDraft extends RepeaterFields {
  source: RawRequest;
  /** The original text body with line breaks normalised as a text box does. */
  originalBody: string;
}

export type SendState =
  | { status: "idle" }
  | { status: "sending"; sendId: string }
  | { status: "done"; result: SendResult }
  /** The call itself failed, as opposed to the target being unreachable. */
  | { status: "failed"; message: string };

/** Parses the port field, or returns null if it isn't a valid port. */
export function parsePort(port: string): number | null {
  if (!/^\d{1,5}$/.test(port.trim())) return null;
  const n = Number(port);
  return n >= 1 && n <= 65535 ? n : null;
}

/**
 * Whether the body differs from the original. Compared against the original after
 * normalising its line breaks, so an untouched CRLF body doesn't count as edited,
 * and a body changed and then changed back doesn't either.
 */
export function isBodyEdited(draft: RepeaterDraft): boolean {
  return !draft.source.binary && draft.body !== draft.originalBody;
}

/** Whether the user has changed anything since the request was loaded. */
export function isDraftEdited(draft: RepeaterDraft): boolean {
  const { source } = draft;
  return (
    draft.head !== source.head ||
    isBodyEdited(draft) ||
    draft.scheme !== source.scheme ||
    draft.host !== source.host ||
    draft.port !== String(source.port) ||
    draft.ignoreTls
  );
}

/** Repeater's state. It lives in memory only and is lost when the app closes. */
export function useRepeater() {
  const [draft, setDraft] = useState<RepeaterDraft | null>(null);
  const [send, setSend] = useState<SendState>({ status: "idle" });
  // The send whose result should be shown. Results of any other send are dropped.
  const currentSend = useRef<string | null>(null);

  const stopCurrent = () => {
    if (currentSend.current) cancelRepeaterSend(currentSend.current).catch(() => {});
    currentSend.current = null;
  };

  /**
   * Opens a rebuilt request, replacing the current one and cancelling any send in
   * flight. Get it with getRawRequest first, which rejects if it can't be opened.
   */
  const open = useCallback((source: RawRequest) => {
    const text = source.binary ? "" : normalizeLineBreaks(decodeUtf8(base64ToBytes(source.body)));
    stopCurrent();
    setDraft({
      source,
      originalBody: text,
      head: source.head,
      body: text,
      scheme: source.scheme,
      host: source.host,
      port: String(source.port),
      ignoreTls: false,
    });
    setSend({ status: "idle" });
  }, []);

  const update = useCallback((changes: Partial<RepeaterFields>) => {
    setDraft((current) => current && { ...current, ...changes });
  }, []);

  const start = useCallback(async () => {
    if (!draft || currentSend.current) return;
    const port = parsePort(draft.port);
    if (port === null) return;

    const sendId = crypto.randomUUID();
    const bodyEdited = isBodyEdited(draft);
    const input: SendInput = {
      sendId,
      head: draft.head,
      // Unedited, the original bytes go back exactly, never the text box contents.
      body: bodyEdited ? bytesToBase64(encodeUtf8(draft.body)) : draft.source.body,
      bodyEdited,
      binary: draft.source.binary,
      bodyEncoding: draft.source.bodyEncoding,
      lineBreaks: draft.source.lineBreaks,
      scheme: draft.scheme,
      host: draft.host.trim(),
      port,
      ignoreTlsErrors: draft.ignoreTls,
    };

    currentSend.current = sendId;
    setSend({ status: "sending", sendId });
    try {
      const result = await sendRepeaterRequest(input);
      if (currentSend.current === sendId) setSend({ status: "done", result });
    } catch (e) {
      if (currentSend.current === sendId) setSend({ status: "failed", message: errorMessage(e) });
    } finally {
      if (currentSend.current === sendId) currentSend.current = null;
    }
  }, [draft]);

  /** Asks the backend to stop the running send. Its result then reports the cancel. */
  const cancel = useCallback(() => {
    if (send.status === "sending") cancelRepeaterSend(send.sendId).catch(() => {});
  }, [send]);

  return { draft, send, open, update, start, cancel };
}

export type Repeater = ReturnType<typeof useRepeater>;
