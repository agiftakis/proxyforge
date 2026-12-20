import { useCallback, useEffect, useRef, useState } from "react";
import {
  exportIntruderResults,
  getIntruderResult,
  getIntruderResults,
  getIntruderStatus,
  loadPayloadFile,
  pauseIntruderAttack,
  previewIntruderCount,
  resumeIntruderAttack,
  startIntruderAttack,
  stopIntruderAttack,
  type IntruderAttackInput,
  type IntruderResult,
  type IntruderResultDetail,
  type IntruderStatus,
  type PayloadSetInput,
} from "../api/intruder";
import type { RawRequest } from "../api/repeater";
import { base64ToBytes, bytesToBase64, decodeUtf8, encodeUtf8, normalizeLineBreaks } from "../lib/bytes";
import { errorMessage } from "../lib/errors";
import { parsePort } from "./useRepeater";

export const ATTACK_TYPES = [
  { id: "sniper", label: "Sniper" },
  { id: "battering-ram", label: "Battering Ram" },
  { id: "pitchfork", label: "Pitchfork" },
  { id: "cluster-bomb", label: "Cluster Bomb" },
] as const;

/** Whether the attack type uses one payload set per position (vs one shared set). */
export function perPositionSets(attackType: string): boolean {
  return attackType === "pitchfork" || attackType === "cluster-bomb";
}

/** One payload set as the user edits it. */
export interface PayloadSetDraft {
  kind: "list" | "range";
  /** A list set's payloads, one per line. */
  valuesText: string;
  from: string;
  to: string;
  step: string;
  /** Zero-padding width for a range set, as typed; empty is no padding. */
  pad: string;
  encoding: string;
}

export function emptySet(): PayloadSetDraft {
  return { kind: "list", valuesText: "", from: "0", to: "10", step: "1", pad: "", encoding: "none" };
}

/** The attack as the user edits it. It lives in memory only. */
export interface IntruderDraft {
  source: RawRequest | null;
  head: string;
  /** The body as text; empty for a binary body, which isn't editable. */
  body: string;
  scheme: string;
  host: string;
  port: string;
  attackType: string;
  sets: PayloadSetDraft[];
  concurrency: string;
  ratePerSecond: string;
  delayMs: string;
}

/** Counts the §...§ payload positions in a request head and body. */
export function countPositions(head: string, body: string): number {
  const marks = (head.match(/§/g) ?? []).length + (body.match(/§/g) ?? []).length;
  return Math.floor(marks / 2);
}

/** A set draft as the backend input. Numbers that don't parse become 0 and fail there with a readable error. */
export function setInput(set: PayloadSetDraft): PayloadSetInput {
  return {
    kind: set.kind,
    values: set.valuesText === "" ? [] : set.valuesText.split("\n"),
    from: Number.parseInt(set.from, 10) || 0,
    to: Number.parseInt(set.to, 10) || 0,
    step: Number.parseInt(set.step, 10) || 0,
    pad: Number.parseInt(set.pad, 10) || 0,
    encoding: set.encoding,
  };
}

/** Builds the backend input for a draft, or null if the target can't be used at all. */
export function buildInput(draft: IntruderDraft, confirmed: boolean): IntruderAttackInput | null {
  const port = parsePort(draft.port);
  if (port === null || draft.host.trim() === "") return null;
  const positions = countPositions(draft.head, draft.body);
  const wanted = perPositionSets(draft.attackType) ? Math.max(positions, 1) : 1;
  const sets: PayloadSetInput[] = [];
  for (let i = 0; i < wanted; i++) sets.push(setInput(draft.sets[i] ?? emptySet()));
  const source = draft.source;
  return {
    attackType: draft.attackType,
    head: draft.head,
    body: source && !source.binary && draft.body === normalizeLineBreaks(decodeUtf8(base64ToBytes(source.body)))
      ? source.body
      : bytesToBase64(encodeUtf8(draft.body)),
    binary: source?.binary ?? false,
    bodyEncoding: source?.bodyEncoding ?? "",
    lineBreaks: source?.lineBreaks ?? "",
    scheme: draft.scheme,
    host: draft.host.trim(),
    port,
    sets,
    concurrency: Number.parseInt(draft.concurrency, 10) || 0,
    ratePerSecond: Number.parseInt(draft.ratePerSecond, 10) || 0,
    delayMs: Number.parseInt(draft.delayMs, 10) || 0,
    confirmed,
  };
}

export type CountState =
  | { status: "idle" }
  | { status: "ok"; total: number }
  | { status: "error"; message: string };

/** Intruder's state: the draft, the live count, the run and its results. Memory only. */
export function useIntruder() {
  const [draft, setDraft] = useState<IntruderDraft | null>(null);
  const [count, setCount] = useState<CountState>({ status: "idle" });
  const [status, setStatus] = useState<IntruderStatus | null>(null);
  const [results, setResults] = useState<IntruderResult[]>([]);
  const [detail, setDetail] = useState<IntruderResultDetail | null>(null);
  const [startError, setStartError] = useState<string | null>(null);
  const [needsConfirm, setNeedsConfirm] = useState(0); // the exact total awaiting confirmation, 0 = none
  const [exportNote, setExportNote] = useState<string | null>(null);
  const fetched = useRef(0); // results fetched so far, in finish order
  const live = status?.state === "running" || status?.state === "paused";

  /** Opens a rebuilt request as the base request, replacing the current draft. */
  const open = useCallback((source: RawRequest) => {
    const text = source.binary ? "" : normalizeLineBreaks(decodeUtf8(base64ToBytes(source.body)));
    setDraft({
      source,
      head: source.head,
      body: text,
      scheme: source.scheme,
      host: source.host,
      port: String(source.port),
      attackType: "sniper",
      sets: [emptySet()],
      concurrency: "10",
      ratePerSecond: "",
      delayMs: "",
    });
    setResults([]);
    setDetail(null);
    setStatus(null);
    setStartError(null);
    setExportNote(null);
    fetched.current = 0;
  }, []);

  /** Opens a blank draft to type or paste a base request into. */
  const openBlank = useCallback(() => {
    setDraft({
      source: null,
      head: "GET / HTTP/1.1\nHost: ",
      body: "",
      scheme: "http",
      host: "",
      port: "80",
      attackType: "sniper",
      sets: [emptySet()],
      concurrency: "10",
      ratePerSecond: "",
      delayMs: "",
    });
    setResults([]);
    setDetail(null);
    setStatus(null);
    setStartError(null);
    setExportNote(null);
    fetched.current = 0;
  }, []);

  const update = useCallback((changes: Partial<IntruderDraft>) => {
    setDraft((current) => current && { ...current, ...changes });
  }, []);

  const updateSet = useCallback((index: number, changes: Partial<PayloadSetDraft>) => {
    setDraft((current) => {
      if (!current) return current;
      const sets = current.sets.slice();
      sets[index] = { ...(sets[index] ?? emptySet()), ...changes };
      return { ...current, sets };
    });
  }, []);

  // The exact total, refreshed as the user edits: the backend works it out, so
  // what's on show is the number that would actually be sent.
  useEffect(() => {
    if (!draft || live) return;
    const input = buildInput(draft, false);
    if (!input) {
      setCount({ status: "error", message: "Enter a target host and a port from 1 to 65535." });
      return;
    }
    let stale = false;
    const timer = setTimeout(async () => {
      try {
        const result = await previewIntruderCount(input);
        if (stale) return;
        if (result.error) setCount({ status: "error", message: result.error.message });
        else setCount({ status: "ok", total: result.total });
      } catch (e) {
        if (!stale) setCount({ status: "error", message: errorMessage(e) });
      }
    }, 250);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [draft, live]);

  /** Merges freshly fetched results into the table, by request number. */
  const mergeResults = useCallback((fresh: IntruderResult[]) => {
    if (fresh.length === 0) return;
    setResults((current) => {
      const byNumber = new Map(current.map((r) => [r.number, r]));
      for (const r of fresh) byNumber.set(r.number, r);
      return [...byNumber.values()].sort((a, b) => a.number - b.number);
    });
  }, []);

  // While a run is live, poll its progress and merge new results by number.
  useEffect(() => {
    if (!live) return;
    let stale = false;
    const tick = async () => {
      try {
        const [nextStatus, fresh] = await Promise.all([
          getIntruderStatus(),
          getIntruderResults(fetched.current),
        ]);
        if (stale) return;
        fetched.current += fresh.length;
        mergeResults(fresh);
        setStatus(nextStatus);
      } catch {
        // A failed poll is retried on the next tick; the run itself is unaffected.
      }
    };
    tick();
    const timer = setInterval(tick, 300);
    return () => {
      stale = true;
      clearInterval(timer);
    };
  }, [live, mergeResults]);

  // A run can finish before the polling above ever switches on — a handful of
  // localhost requests is already done when start() reads the first status —
  // and stop() likewise lands on a finished status directly. Whenever the
  // status sits in a non-live state, drain any results not yet fetched, so
  // the table never sits empty under a "done" status. fetched.current makes
  // the drain idempotent, and it never sets the status, so it cannot loop.
  useEffect(() => {
    if (!status || live) return;
    let stale = false;
    (async () => {
      try {
        const fresh = await getIntruderResults(fetched.current);
        if (stale) return;
        fetched.current += fresh.length;
        mergeResults(fresh);
      } catch {
        // A failed drain leaves fetched.current untouched; the results are
        // still held by the service and a later status change retries.
      }
    })();
    return () => {
      stale = true;
    };
  }, [status, live, mergeResults]);

  const start = useCallback(
    async (confirmed: boolean) => {
      if (!draft) return;
      const input = buildInput(draft, confirmed);
      if (!input) return;
      setStartError(null);
      setExportNote(null);
      try {
        const result = await startIntruderAttack(input);
        if (result.error) {
          if (result.error.kind === "confirm") setNeedsConfirm(result.total);
          else setStartError(result.error.message);
          return;
        }
        setNeedsConfirm(0);
        setResults([]);
        setDetail(null);
        fetched.current = 0;
        setStatus(await getIntruderStatus());
      } catch (e) {
        setStartError(errorMessage(e));
      }
    },
    [draft],
  );

  const pause = useCallback(async () => {
    await pauseIntruderAttack().catch(() => {});
    setStatus(await getIntruderStatus().catch(() => null));
  }, []);

  const resume = useCallback(async () => {
    await resumeIntruderAttack().catch(() => {});
    setStatus(await getIntruderStatus().catch(() => null));
  }, []);

  const stop = useCallback(async () => {
    await stopIntruderAttack().catch(() => {});
    setStatus(await getIntruderStatus().catch(() => null));
  }, []);

  const select = useCallback(async (number: number) => {
    try {
      setDetail(await getIntruderResult(number));
    } catch {
      setDetail(null);
    }
  }, []);

  const exportResults = useCallback(async () => {
    try {
      const result = await exportIntruderResults();
      if (result.error) setExportNote(result.error.message);
      else if (result.path) setExportNote(`Saved ${result.count} result${result.count === 1 ? "" : "s"} to ${result.path}`);
    } catch (e) {
      setExportNote(errorMessage(e));
    }
  }, []);

  /** Loads a payload file into a set, replacing its list. */
  const loadIntoSet = useCallback(async (index: number) => {
    try {
      const loaded = await loadPayloadFile();
      if (loaded.error || !loaded.values) return;
      updateSet(index, { kind: "list", valuesText: loaded.values.join("\n") });
    } catch {
      // The dialog was cancelled or the file couldn't be read; the set is unchanged.
    }
  }, [updateSet]);

  return {
    draft, count, status, results, detail, startError, needsConfirm, exportNote, live,
    open, openBlank, update, updateSet, start, pause, resume, stop, select, exportResults, loadIntoSet,
    clearConfirm: () => setNeedsConfirm(0),
  };
}

export type Intruder = ReturnType<typeof useIntruder>;
