import { useCallback, useEffect, useRef, useState } from "react";
import {
  dropAllPaused,
  dropPaused,
  dropResponse as dropResponseApi,
  forwardAllPaused,
  forwardPaused,
  forwardPauseResponse as forwardPauseResponseApi,
  forwardResponse as forwardResponseApi,
  getPaused,
  getPausedResponse,
  listPaused,
  onInterceptChanged,
  setInterceptEnabled,
  setInterceptOptions,
  type ForwardResult,
  type InterceptChanged,
  type InterceptDetail,
  type InterceptResponseDetail,
  type InterceptSettings,
  type InterceptSummary,
  type ResponseForwardResult,
} from "../api/intercept";
import type { RawRequest } from "../api/repeater";
import { base64ToBytes, bytesToBase64, decodeUtf8, encodeUtf8, normalizeLineBreaks } from "../lib/bytes";
import { errorMessage } from "../lib/errors";

/** One paused request open for editing. It lives only while the request is paused. */
export interface InterceptDraft {
  /** The request as GetPaused returned it. It never changes while the request is paused. */
  detail: InterceptDetail;
  originalHead: string;
  /** The original text body with line breaks normalised as a text box does; empty for a binary body. */
  originalBody: string;
  head: string;
  body: string;
  /** False for a binary body and for one the backend marks read-only. */
  bodyEditable: boolean;
  /** Why the last Forward was refused (kind invalid), until the next edit. */
  error: string | null;
}

/** One paused response open for editing. InterceptDraft's shape, against a response detail. */
export interface InterceptResponseDraft {
  /** The response as GetPausedResponse returned it. It never changes while the response is paused. */
  detail: InterceptResponseDetail;
  originalHead: string;
  /** The original text body with line breaks normalised as a text box does; empty for a binary body. */
  originalBody: string;
  head: string;
  body: string;
  /** False for a binary body and for one the backend marks read-only. */
  bodyEditable: boolean;
  /** Why the last Forward was refused (kind invalid), until the next edit. */
  error: string | null;
}

/** The outcome of the last action on this screen. */
export interface InterceptResult {
  tone: "ok" | "warn" | "danger";
  text: string;
  details: string[];
}

export interface InterceptNotice {
  key: number;
  text: string;
}

/**
 * The backend's rule for an unchanged head (normalizeHead in intercept.go): CRLF and
 * lone CR become LF, and trailing blank lines are dropped.
 */
export function normalizeHead(head: string): string {
  const lines = normalizeLineBreaks(head).split("\n");
  while (lines.length > 0 && lines[lines.length - 1].trim() === "") lines.pop();
  return lines.join("\n");
}

export function isInterceptBodyEdited(draft: InterceptDraft): boolean {
  return draft.bodyEditable && normalizeLineBreaks(draft.body) !== draft.originalBody;
}

/** Whether the draft differs from the paused request, by the same rule the backend uses. */
export function isInterceptDraftEdited(draft: InterceptDraft): boolean {
  return normalizeHead(draft.head) !== normalizeHead(draft.originalHead) || isInterceptBodyEdited(draft);
}

export function isResponseBodyEdited(draft: InterceptResponseDraft): boolean {
  return draft.bodyEditable && normalizeLineBreaks(draft.body) !== draft.originalBody;
}

/** Whether the draft differs from the paused response, by the same rule the backend uses. */
export function isResponseDraftEdited(draft: InterceptResponseDraft): boolean {
  return normalizeHead(draft.head) !== normalizeHead(draft.originalHead) || isResponseBodyEdited(draft);
}

const outcomeWords: Record<string, string> = {
  forwarded: "forwarded unchanged",
  "forwarded-edited": "forwarded with edits",
  "forwarded-all": "forwarded unchanged by Forward all",
  "forwarded-turned-off": "forwarded unchanged because Intercept was turned off",
  dropped: "dropped",
  "dropped-all": "dropped by Drop all",
  "timed-out": "dropped automatically because its auto-drop time ran out",
  "queue-full": "turned away because the queue was full",
  shutdown: "dropped because ProxyForge was closing",
  "response-forwarded": "forwarded to the browser unchanged",
  "response-forwarded-edited": "forwarded to the browser with edits",
  "response-forwarded-all": "forwarded to the browser unchanged by Forward all",
  "response-forwarded-turned-off": "forwarded to the browser unchanged because Intercept was turned off",
  "response-dropped": "dropped before the browser received it",
  "response-dropped-all": "dropped by Drop all before the browser received it",
  "response-timed-out": "dropped automatically because its auto-drop time ran out",
  "response-shutdown": "dropped because ProxyForge was closing",
};

/** An outcome from the event's Resolved list, in plain words. */
export function describeOutcome(outcome: string | undefined): string {
  return (outcome && outcomeWords[outcome]) || "taken out of the queue";
}

/** Every warning flag and note of a ForwardResult, in plain words. */
export function forwardResultDetails(result: ForwardResult): string[] {
  return [
    result.hostMismatch &&
      `The Host header (${result.hostHeader}) names a different host than the destination. It was sent as written.`,
    result.hostGenerated && `The request had no Host header, so "${result.hostHeader}" was added.`,
    result.encodingMismatch &&
      "The Content-Encoding header doesn't describe the body as sent, so the website may misread the body.",
    result.contentLengthIgnored && "The Content-Length you typed was replaced by the real length of the body.",
    result.sentChunked && "The body was sent in chunks (Transfer-Encoding: chunked) rather than with a Content-Length.",
    ...(result.notes ?? []),
  ].filter((item): item is string => Boolean(item));
}

/** Every warning flag and note of a ResponseForwardResult, in plain words. */
export function responseForwardResultDetails(result: ResponseForwardResult): string[] {
  return [
    result.encodingMismatch &&
      "The Content-Encoding header doesn't describe the body as sent, so the browser may misread the body.",
    result.contentLengthIgnored && "The Content-Length you typed was replaced by the real length of the body.",
    ...(result.notes ?? []),
  ].filter((item): item is string => Boolean(item));
}

export function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function makeDraft(detail: InterceptDetail): InterceptDraft {
  const { request } = detail;
  // Decoded exactly as Repeater's open() decodes a RawRequest body.
  const text = request.binary ? "" : normalizeLineBreaks(decodeUtf8(base64ToBytes(request.body)));
  return {
    detail,
    originalHead: request.head,
    originalBody: text,
    head: request.head,
    body: text,
    bodyEditable: !request.binary && !detail.bodyReadOnly,
    error: null,
  };
}

/** The body to submit: the edited text as UTF-8, or for a read-only body the original bytes. */
function submittedBody(draft: InterceptDraft): string {
  return draft.bodyEditable ? bytesToBase64(encodeUtf8(draft.body)) : draft.detail.request.body;
}

function makeResponseDraft(detail: InterceptResponseDetail): InterceptResponseDraft {
  const { response } = detail;
  const text = response.binary ? "" : normalizeLineBreaks(decodeUtf8(base64ToBytes(response.body)));
  return {
    detail,
    originalHead: response.head,
    originalBody: text,
    head: response.head,
    body: text,
    bodyEditable: !response.binary && !detail.bodyReadOnly,
    error: null,
  };
}

/** The body to submit: the edited text as UTF-8, or for a read-only body the original bytes. */
function submittedResponseBody(draft: InterceptResponseDraft): string {
  return draft.bodyEditable ? bytesToBase64(encodeUtf8(draft.body)) : draft.detail.response.body;
}

/**
 * Intercept's state: the queue, settings and counts from the backend, plus a draft
 * per paused request. Held in App so that it survives switching screens. In memory only.
 */
export function useIntercept() {
  const [changed, setChanged] = useState<InterceptChanged | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [drafts, setDraftsState] = useState<ReadonlyMap<number, InterceptDraft>>(() => new Map());
  const [responseDrafts, setResponseDraftsState] = useState<ReadonlyMap<number, InterceptResponseDraft>>(
    () => new Map(),
  );
  const [selectedId, setSelectedIdState] = useState<number | null>(null);
  const [busyIds, setBusyIdsState] = useState<ReadonlySet<number>>(() => new Set());
  const [detailErrors, setDetailErrors] = useState<ReadonlyMap<number, string>>(() => new Map());
  const [reloadDetail, setReloadDetail] = useState(0);
  const [result, setResult] = useState<InterceptResult | null>(null);
  const [notices, setNotices] = useState<InterceptNotice[]>([]);

  // Mirrors of state that event handlers and actions read synchronously.
  const seq = useRef(-1);
  const items = useRef<InterceptSummary[]>([]);
  const draftsRef = useRef<ReadonlyMap<number, InterceptDraft>>(drafts);
  const responseDraftsRef = useRef<ReadonlyMap<number, InterceptResponseDraft>>(responseDrafts);
  const selectedRef = useRef<number | null>(null);
  const busyRef = useRef<ReadonlySet<number>>(busyIds);
  // Requests leaving the queue because of this screen's own actions: their edits
  // were dealt with on purpose, so no notice is shown for them.
  const ownIds = useRef(new Set<number>());
  // Requests whose detail is being fetched.
  const fetching = useRef(new Set<number>());
  // "GET /path" labels of requests forwarded with Forward, then pause response,
  // keyed by request ID, so a response-not-paused notice can still name the
  // exchange after the request itself has left the queue.
  const pendingResponseLabels = useRef(new Map<number, string>());
  const noticeKey = useRef(0);

  const setDrafts = (next: ReadonlyMap<number, InterceptDraft>) => {
    draftsRef.current = next;
    setDraftsState(next);
  };
  const setResponseDrafts = (next: ReadonlyMap<number, InterceptResponseDraft>) => {
    responseDraftsRef.current = next;
    setResponseDraftsState(next);
  };
  const setSelected = (id: number | null) => {
    selectedRef.current = id;
    setSelectedIdState(id);
  };
  const setBusy = (id: number, busy: boolean) => {
    const next = new Set(busyRef.current);
    if (busy) next.add(id);
    else next.delete(id);
    busyRef.current = next;
    setBusyIdsState(next);
  };

  const apply = useCallback((next: InterceptChanged) => {
    // Only newer state: a snapshot with an equal Seq may replace what is shown.
    if (next.seq < seq.current) return;
    seq.current = next.seq;
    const list = next.items ?? [];
    items.current = list;
    setChanged(next);
    setLoadError(null);

    const paused = new Set(list.map((item) => item.id));

    // Drafts of requests that left the queue are deleted, with a notice if their
    // edits were lost to something other than this screen's own action.
    let remaining: Map<number, InterceptDraft> | null = null;
    const discarded: InterceptNotice[] = [];
    for (const [id, draft] of draftsRef.current) {
      if (paused.has(id)) continue;
      remaining ??= new Map(draftsRef.current);
      remaining.delete(id);
      if (isInterceptDraftEdited(draft) && !ownIds.current.has(id)) {
        const outcome = next.resolved?.find((resolved) => resolved.id === id)?.outcome;
        discarded.push({
          key: ++noticeKey.current,
          text: `Request #${id} was ${describeOutcome(outcome)}, so your edits were discarded.`,
        });
      }
    }
    if (remaining) setDrafts(remaining);

    // The same pass for response drafts.
    let remainingResponses: Map<number, InterceptResponseDraft> | null = null;
    for (const [id, draft] of responseDraftsRef.current) {
      if (paused.has(id)) continue;
      remainingResponses ??= new Map(responseDraftsRef.current);
      remainingResponses.delete(id);
      if (isResponseDraftEdited(draft) && !ownIds.current.has(id)) {
        const outcome = next.resolved?.find((resolved) => resolved.id === id)?.outcome;
        discarded.push({
          key: ++noticeKey.current,
          text: `Response #${id} was ${describeOutcome(outcome)}, so your edits were discarded.`,
        });
      }
    }
    if (remainingResponses) setResponseDrafts(remainingResponses);

    // A response that could not be paused went straight to the browser. Its
    // request left the queue when it was forwarded, so this notice cannot ride
    // the discard pass above; it is raised for every such resolved entry.
    const notPaused: InterceptNotice[] = [];
    for (const resolved of next.resolved ?? []) {
      if (resolved.outcome !== "response-not-paused") continue;
      const what = pendingResponseLabels.current.get(resolved.id) ?? `request #${resolved.id}`;
      pendingResponseLabels.current.delete(resolved.id);
      notPaused.push({
        key: ++noticeKey.current,
        text: `The response to ${what} went to the browser without pausing: ${resolved.detail}.`,
      });
    }
    if (discarded.length > 0 || notPaused.length > 0) setNotices((current) => [...current, ...discarded, ...notPaused]);
    // A response that did pause needs its label no longer.
    for (const item of list) if (item.stage === "response") pendingResponseLabels.current.delete(item.requestId);
    for (const id of [...ownIds.current]) if (!paused.has(id)) ownIds.current.delete(id);
    for (const id of [...fetching.current]) if (!paused.has(id)) fetching.current.delete(id);
    setDetailErrors((current) => {
      if (![...current.keys()].some((id) => !paused.has(id))) return current;
      return new Map([...current].filter(([id]) => paused.has(id)));
    });

    // Never switch away from a request that is still paused.
    if (selectedRef.current === null || !paused.has(selectedRef.current)) setSelected(list[0]?.id ?? null);
  }, []);

  useEffect(() => {
    let active = true;
    // Subscribe before loading, so that no change in between is missed.
    const unsubscribe = onInterceptChanged((next) => active && apply(next));
    listPaused()
      .then((snapshot) => active && apply(snapshot))
      .catch((e) => active && setLoadError(errorMessage(e)));
    return () => {
      active = false;
      unsubscribe();
    };
  }, [apply]);

  // The detail is fetched once, when an item is first selected: the request
  // detail for a request-stage item, the response detail for a response-stage one.
  useEffect(() => {
    const id = selectedId;
    if (id === null || fetching.current.has(id)) return;
    const item = items.current.find((i) => i.id === id);
    if (!item) return;
    const isResponse = item.stage === "response";
    if (isResponse ? responseDraftsRef.current.has(id) : draftsRef.current.has(id)) return;
    fetching.current.add(id);
    const fail = (message: string) => setDetailErrors((current) => new Map(current).set(id, message));
    const load = isResponse ? getPausedResponse(id) : getPaused(id);
    load
      .then((reply) => {
        // Gone from the queue meanwhile: nothing to show.
        if (!fetching.current.delete(id) || !items.current.some((i) => i.id === id)) return;
        if (reply.error || !reply.detail)
          return fail(reply.error?.message ?? `The ${isResponse ? "response" : "request"} could not be loaded.`);
        if (isResponse) {
          const detail = reply.detail as InterceptResponseDetail;
          setResponseDrafts(new Map(responseDraftsRef.current).set(id, makeResponseDraft(detail)));
        } else {
          setDrafts(new Map(draftsRef.current).set(id, makeDraft(reply.detail as InterceptDetail)));
        }
      })
      .catch((e) => {
        if (fetching.current.delete(id)) fail(errorMessage(e));
      });
  }, [selectedId, reloadDetail]);

  const select = useCallback((id: number) => {
    if (items.current.some((item) => item.id === id)) setSelected(id);
  }, []);

  const retryDetail = useCallback((id: number) => {
    setDetailErrors((current) => {
      const next = new Map(current);
      next.delete(id);
      return next;
    });
    setReloadDetail((n) => n + 1);
  }, []);

  const update = useCallback((id: number, changes: { head?: string; body?: string }) => {
    const draft = draftsRef.current.get(id);
    if (!draft) return;
    setDrafts(new Map(draftsRef.current).set(id, { ...draft, ...changes, error: null }));
  }, []);

  const revert = useCallback((id: number) => {
    const draft = draftsRef.current.get(id);
    if (!draft) return;
    setDrafts(
      new Map(draftsRef.current).set(id, { ...draft, head: draft.originalHead, body: draft.originalBody, error: null }),
    );
  }, []);

  const updateResponse = useCallback((id: number, changes: { head?: string; body?: string }) => {
    const draft = responseDraftsRef.current.get(id);
    if (!draft) return;
    setResponseDrafts(new Map(responseDraftsRef.current).set(id, { ...draft, ...changes, error: null }));
  }, []);

  const revertResponse = useCallback((id: number) => {
    const draft = responseDraftsRef.current.get(id);
    if (!draft) return;
    setResponseDrafts(
      new Map(responseDraftsRef.current).set(id, {
        ...draft,
        head: draft.originalHead,
        body: draft.originalBody,
        error: null,
      }),
    );
  }, []);

  const label = (id: number, draft: InterceptDraft | undefined) => {
    const item = items.current.find((i) => i.id === id);
    const method = item?.method ?? draft?.detail.request.method ?? "";
    const path = item?.path ?? draft?.detail.request.url ?? `request #${id}`;
    return `${method} ${path}`.trim();
  };

  const forward = useCallback(async (id: number) => {
    const draft = draftsRef.current.get(id);
    if (!draft || busyRef.current.has(id)) return;
    const what = label(id, draft);
    ownIds.current.add(id);
    setBusy(id, true);
    setResult(null);
    try {
      const reply = await forwardPaused(id, draft.head, submittedBody(draft));
      if (reply.error?.kind === "invalid") {
        // Nothing was sent: the request stays paused and the draft stays.
        ownIds.current.delete(id);
        const current = draftsRef.current.get(id);
        if (current) setDrafts(new Map(draftsRef.current).set(id, { ...current, error: reply.error.message }));
      } else if (reply.error) {
        setResult({ tone: "warn", text: reply.error.message, details: [] });
      } else {
        setResult({
          tone: "ok",
          text: `Forwarded ${what} ${reply.edited ? "with your edits" : "unchanged"}.`,
          details: forwardResultDetails(reply),
        });
      }
    } catch (e) {
      ownIds.current.delete(id);
      setResult({ tone: "danger", text: `Could not forward request #${id}: ${errorMessage(e)}`, details: [] });
    } finally {
      setBusy(id, false);
    }
  }, []);

  const forwardPauseResponse = useCallback(async (id: number) => {
    const draft = draftsRef.current.get(id);
    if (!draft || busyRef.current.has(id)) return;
    const what = label(id, draft);
    ownIds.current.add(id);
    setBusy(id, true);
    setResult(null);
    // Remember the exchange BEFORE the call: a response that cannot be paused
    // can come back and be resolved before the awaited reply lands, and its
    // notice still has to name the exchange after the request has left the
    // queue. The error paths below delete the entry again (nothing was sent).
    pendingResponseLabels.current.set(id, what);
    try {
      const reply = await forwardPauseResponseApi(id, draft.head, submittedBody(draft));
      if (reply.error?.kind === "invalid") {
        // Nothing was sent: the request stays paused and the draft stays.
        ownIds.current.delete(id);
        pendingResponseLabels.current.delete(id);
        const current = draftsRef.current.get(id);
        if (current) setDrafts(new Map(draftsRef.current).set(id, { ...current, error: reply.error.message }));
      } else if (reply.error) {
        pendingResponseLabels.current.delete(id);
        setResult({ tone: "warn", text: reply.error.message, details: [] });
      } else {
        setResult({
          tone: "ok",
          text: `Forwarded ${what} ${reply.edited ? "with your edits" : "unchanged"}. Its response will pause here when it arrives.`,
          details: forwardResultDetails(reply),
        });
      }
    } catch (e) {
      ownIds.current.delete(id);
      pendingResponseLabels.current.delete(id);
      setResult({ tone: "danger", text: `Could not forward request #${id}: ${errorMessage(e)}`, details: [] });
    } finally {
      setBusy(id, false);
    }
  }, []);

  const responseLabel = (id: number, draft: InterceptResponseDraft | undefined) => {
    const item = items.current.find((i) => i.id === id);
    const method = item?.method ?? draft?.detail.method ?? "";
    const path = item?.path ?? draft?.detail.url ?? `request #${id}`;
    return `${method} ${path}`.trim();
  };

  const forwardResponse = useCallback(async (id: number) => {
    const draft = responseDraftsRef.current.get(id);
    if (!draft || busyRef.current.has(id)) return;
    const what = responseLabel(id, draft);
    ownIds.current.add(id);
    setBusy(id, true);
    setResult(null);
    try {
      const reply = await forwardResponseApi(id, draft.head, submittedResponseBody(draft));
      if (reply.error?.kind === "invalid") {
        // Nothing was sent: the response stays paused and the draft stays.
        ownIds.current.delete(id);
        const current = responseDraftsRef.current.get(id);
        if (current) setResponseDrafts(new Map(responseDraftsRef.current).set(id, { ...current, error: reply.error.message }));
      } else if (reply.error) {
        setResult({ tone: "warn", text: reply.error.message, details: [] });
      } else {
        setResult({
          tone: "ok",
          text: `Sent the response to ${what} on to the browser ${reply.edited ? "with your edits" : "unchanged"}.`,
          details: responseForwardResultDetails(reply),
        });
      }
    } catch (e) {
      ownIds.current.delete(id);
      setResult({ tone: "danger", text: `Could not forward response #${id}: ${errorMessage(e)}`, details: [] });
    } finally {
      setBusy(id, false);
    }
  }, []);

  const dropResponse = useCallback(async (id: number) => {
    if (busyRef.current.has(id)) return;
    const what = responseLabel(id, responseDraftsRef.current.get(id));
    ownIds.current.add(id);
    setBusy(id, true);
    setResult(null);
    try {
      const reply = await dropResponseApi(id);
      if (reply.error) setResult({ tone: "warn", text: reply.error.message, details: [] });
      else
        setResult({
          tone: "ok",
          text: `Dropped the response to ${what}. The browser got a ProxyForge message instead.`,
          details: [],
        });
    } catch (e) {
      ownIds.current.delete(id);
      setResult({ tone: "danger", text: `Could not drop response #${id}: ${errorMessage(e)}`, details: [] });
    } finally {
      setBusy(id, false);
    }
  }, []);

  const drop = useCallback(async (id: number) => {
    if (busyRef.current.has(id)) return;
    const what = label(id, draftsRef.current.get(id));
    ownIds.current.add(id);
    setBusy(id, true);
    setResult(null);
    try {
      const reply = await dropPaused(id);
      if (reply.error) setResult({ tone: "warn", text: reply.error.message, details: [] });
      else setResult({ tone: "ok", text: `Dropped ${what}. It never reached the website.`, details: [] });
    } catch (e) {
      ownIds.current.delete(id);
      setResult({ tone: "danger", text: `Could not drop request #${id}: ${errorMessage(e)}`, details: [] });
    } finally {
      setBusy(id, false);
    }
  }, []);

  /** Runs an action that releases every paused request, marking them as this screen's own. */
  const releaseAll = async (action: () => Promise<number>): Promise<number> => {
    const ids = items.current.map((item) => item.id);
    for (const id of ids) ownIds.current.add(id);
    try {
      return await action();
    } catch (e) {
      for (const id of ids) ownIds.current.delete(id);
      throw e;
    }
  };

  /** Rejects with the reason on failure, for ConfirmDialog to show. */
  const forwardAll = useCallback(async () => {
    setResult(null);
    const anyResponses = items.current.some((item) => item.stage === "response");
    const count = await releaseAll(forwardAllPaused);
    setResult({
      tone: "ok",
      text: `Forwarded ${plural(count, anyResponses ? "paused item" : "paused request")} unchanged.`,
      details: [],
    });
  }, []);

  /** Rejects with the reason on failure, for ConfirmDialog to show. */
  const dropAll = useCallback(async () => {
    setResult(null);
    const anyResponses = items.current.some((item) => item.stage === "response");
    const count = await releaseAll(dropAllPaused);
    setResult({
      tone: "ok",
      text: anyResponses
        ? `Dropped ${plural(count, "paused item")}. The requests never reached the website, and the responses never reached the browser.`
        : `Dropped ${plural(count, "paused request")}. None of them reached the website.`,
      details: [],
    });
  }, []);

  const patchSettings = (settings: Partial<InterceptSettings>) =>
    setChanged((current) => current && { ...current, settings: { ...current.settings, ...settings } });

  /** Rejects with the reason on failure. */
  const setEnabled = useCallback(async (enabled: boolean) => {
    setResult(null);
    const anyResponses = items.current.some((item) => item.stage === "response");
    const count = enabled ? await setInterceptEnabled(true) : await releaseAll(() => setInterceptEnabled(false));
    // Shown at once; the intercept:changed event that follows confirms it.
    patchSettings({ enabled });
    if (!enabled && count > 0) {
      setResult({
        tone: "ok",
        text: `Intercept is off. ${plural(count, anyResponses ? "paused item" : "paused request")} ${count === 1 ? "was" : "were"} forwarded unchanged.`,
        details: [],
      });
    }
  }, []);

  /** Rejects with the reason on failure. */
  const setOptions = useCallback(async (skipStaticFiles: boolean, hostFilter: string, autoDropAfter: string) => {
    const settings = await setInterceptOptions(skipStaticFiles, hostFilter, autoDropAfter);
    patchSettings(settings);
    return settings;
  }, []);

  /**
   * A copy of the request for Repeater, carrying the draft's current text. The
   * request itself stays paused. Its ID is 0: it is not from History.
   */
  const repeaterCopy = useCallback((id: number): RawRequest | null => {
    const draft = draftsRef.current.get(id);
    if (!draft) return null;
    const { request } = draft.detail;
    let body = request.body;
    if (isInterceptBodyEdited(draft)) {
      // As Intercept would send it: an edited CRLF body gets its CRLF line breaks back.
      const text = request.lineBreaks === "crlf" ? draft.body.replace(/\n/g, "\r\n") : draft.body;
      body = bytesToBase64(encodeUtf8(text));
    }
    return { ...request, id: 0, head: draft.head, body };
  }, []);

  const dismissNotice = useCallback((key: number) => {
    setNotices((current) => current.filter((notice) => notice.key !== key));
  }, []);

  const dismissResult = useCallback(() => setResult(null), []);

  return {
    /** Null until the first snapshot or event arrives. */
    settings: changed?.settings ?? null,
    items: changed?.items ?? [],
    counts: changed?.counts ?? null,
    loadError,
    drafts,
    responseDrafts,
    selectedId,
    busyIds,
    detailErrors,
    result,
    notices,
    select,
    retryDetail,
    update,
    revert,
    updateResponse,
    revertResponse,
    forward,
    forwardPauseResponse,
    forwardResponse,
    dropResponse,
    drop,
    forwardAll,
    dropAll,
    setEnabled,
    setOptions,
    repeaterCopy,
    dismissNotice,
    dismissResult,
  };
}

export type Intercept = ReturnType<typeof useIntercept>;
