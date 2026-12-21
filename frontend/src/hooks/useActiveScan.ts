import { useCallback, useEffect, useRef, useState } from "react";
import {
  getActiveScanRun,
  getEngineStatus,
  planActiveScan,
  provisionNuclei,
  startActiveScan,
  stopActiveScan,
  type ActiveScanInput,
  type ActiveScanPlanResult,
  type ActiveScanRunStatus,
  type NucleiEngineStatus,
} from "../api/activescan";
import { errorMessage } from "../lib/errors";

/** A scan target taken from a captured History exchange. */
export interface ScanPreset {
  exchangeId: number;
}

export interface ActiveScan {
  /** The engine's provisioning state; null until first loaded. */
  engine: NucleiEngineStatus | null;
  /** Starts (or retries) the first-run engine download. */
  provision: () => Promise<void>;
  /** The target as typed; ignored while a History preset is set. */
  targetUrl: string;
  setTargetUrl: (value: string) => void;
  /** A scan target taken from History, or null for a typed target. */
  preset: ScanPreset | null;
  /** Points the scan at a captured exchange ("Active scan" in History). */
  applyPreset: (exchangeId: number) => void;
  clearPreset: () => void;
  includeCreds: boolean;
  setIncludeCreds: (value: boolean) => void;
  /** Pacing controls, as typed; parsed when a plan or a start is built. */
  concurrency: string;
  setConcurrency: (value: string) => void;
  rateLimit: string;
  setRateLimit: (value: string) => void;
  delayMs: string;
  setDelayMs: (value: string) => void;
  maxMinutes: string;
  setMaxMinutes: (value: string) => void;
  /** The live count preview for the current inputs; null until counted. */
  plan: ActiveScanPlanResult | null;
  planError: string | null;
  /** The current (or last) run. */
  run: ActiveScanRunStatus;
  running: boolean;
  starting: boolean;
  startError: string | null;
  /** Set when a start was refused for size: the exact estimated count. */
  confirm: { total: number; host: string } | null;
  cancelConfirm: () => void;
  /** Whether the session's first-run warning has been acknowledged. */
  warned: boolean;
  acknowledgeWarning: () => void;
  start: (confirmed: boolean) => Promise<void>;
  stop: () => Promise<void>;
}

const IDLE_RUN: ActiveScanRunStatus = {
  state: "idle",
  runId: "",
  target: "",
  host: "",
  estimated: 0,
  found: 0,
  startedAt: "",
  finishedAt: "",
  message: "",
  commandLine: "",
};

/** Parses a pacing field: blank or non-numeric means "use the default" (0). */
function parseField(value: string): number {
  const n = Number.parseInt(value, 10);
  return Number.isNaN(n) || n < 0 ? 0 : n;
}

/**
 * Active Scan state: engine provisioning, the scan draft, its live count
 * preview, and the running scan. The draft and the last run survive
 * switching screens, like Intruder's.
 */
export function useActiveScan(active: boolean): ActiveScan {
  const [engine, setEngine] = useState<NucleiEngineStatus | null>(null);
  const [targetUrl, setTargetUrl] = useState("");
  const [preset, setPreset] = useState<ScanPreset | null>(null);
  const [includeCreds, setIncludeCreds] = useState(false);
  const [concurrency, setConcurrency] = useState("10");
  const [rateLimit, setRateLimit] = useState("");
  const [delayMs, setDelayMs] = useState("");
  const [maxMinutes, setMaxMinutes] = useState("30");
  const [plan, setPlan] = useState<ActiveScanPlanResult | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [run, setRun] = useState<ActiveScanRunStatus>(IDLE_RUN);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ total: number; host: string } | null>(null);
  const [warned, setWarned] = useState(false);

  const running = run.state === "running";
  const engineState = engine?.state ?? "";

  const buildInput = useCallback(
    (confirmed: boolean): ActiveScanInput => ({
      targetUrl: preset ? "" : targetUrl,
      exchangeId: preset?.exchangeId ?? 0,
      includeDefaultLogins: includeCreds,
      concurrency: parseField(concurrency),
      rateLimit: parseField(rateLimit),
      delayMs: parseField(delayMs),
      maxMinutes: parseField(maxMinutes),
      confirmed,
    }),
    [preset, targetUrl, includeCreds, concurrency, rateLimit, delayMs, maxMinutes],
  );

  // Engine status: load on mount, then poll while the screen is open or a
  // download is in flight.
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const status = await getEngineStatus();
        if (!cancelled) setEngine(status);
      } catch {
        // The next poll retries; the section shows its last known state.
      }
    };
    void load();
    if (!active && engineState !== "downloading") return () => {
      cancelled = true;
    };
    const timer = setInterval(() => void load(), 1500);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [active, engineState]);

  // Run progress: load on mount, poll fast while a run is live.
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const status = await getActiveScanRun();
        if (!cancelled) setRun(status);
      } catch {
        // Keep the last known state; the next poll retries.
      }
    };
    void load();
    if (!running) return () => {
      cancelled = true;
    };
    const timer = setInterval(() => void load(), 700);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [running]);

  // The count preview: recounted (debounced) whenever an input changes.
  // While a run is live the preview is left as it was.
  const planTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (running || engineState !== "ready") {
      return;
    }
    if (planTimer.current) clearTimeout(planTimer.current);
    planTimer.current = setTimeout(() => {
      void (async () => {
        try {
          const result = await planActiveScan(buildInput(false));
          if (result.error) {
            setPlan(null);
            setPlanError(result.error.message);
          } else {
            setPlan(result);
            setPlanError(null);
          }
        } catch (e) {
          setPlan(null);
          setPlanError(errorMessage(e));
        }
      })();
    }, 500);
    return () => {
      if (planTimer.current) clearTimeout(planTimer.current);
    };
  }, [buildInput, running, engineState]);

  const provision = useCallback(async () => {
    try {
      setEngine(await provisionNuclei());
    } catch (e) {
      setEngine((prev) =>
        prev ? { ...prev, state: "failed", message: errorMessage(e) } : prev,
      );
    }
  }, []);

  const start = useCallback(
    async (confirmed: boolean) => {
      setStarting(true);
      setStartError(null);
      try {
        const result = await startActiveScan(buildInput(confirmed));
        if (result.error) {
          if (result.error.kind === "confirm") {
            setConfirm({ total: result.total, host: plan?.host ?? "" });
          } else {
            setStartError(result.error.message);
          }
          return;
        }
        setConfirm(null);
        setRun(await getActiveScanRun());
      } catch (e) {
        setStartError(errorMessage(e));
      } finally {
        setStarting(false);
      }
    },
    [buildInput, plan],
  );

  const stop = useCallback(async () => {
    try {
      setRun(await stopActiveScan());
    } catch (e) {
      setStartError(errorMessage(e));
    }
  }, []);

  const applyPreset = useCallback((exchangeId: number) => {
    setPreset({ exchangeId });
    setStartError(null);
  }, []);

  const clearPreset = useCallback(() => setPreset(null), []);
  const cancelConfirm = useCallback(() => setConfirm(null), []);
  const acknowledgeWarning = useCallback(() => setWarned(true), []);

  return {
    engine,
    provision,
    targetUrl,
    setTargetUrl,
    preset,
    applyPreset,
    clearPreset,
    includeCreds,
    setIncludeCreds,
    concurrency,
    setConcurrency,
    rateLimit,
    setRateLimit,
    delayMs,
    setDelayMs,
    maxMinutes,
    setMaxMinutes,
    plan,
    planError,
    run,
    running,
    starting,
    startError,
    confirm,
    cancelConfirm,
    warned,
    acknowledgeWarning,
    start,
    stop,
  };
}
