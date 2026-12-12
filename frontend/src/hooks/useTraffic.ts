import { useCallback, useEffect, useRef, useState } from "react";
import { clearTraffic, listTraffic, onTraffic, type TrafficSummary } from "../api/traffic";
import { errorMessage } from "../lib/errors";

/** Rows kept in the list. Matches defaultListLimit in trafficservice.go. */
export const MAX_ROWS = 500;

/** One page load can produce hundreds of events, so the list updates at most this often. */
const FLUSH_INTERVAL_MS = 250;

/** Merges rows by id, newest first, keeping existing objects so their table rows don't re-render. */
function merge(current: TrafficSummary[], incoming: TrafficSummary[], clearedThrough: number): TrafficSummary[] {
  const byId = new Map<number, TrafficSummary>();
  for (const row of incoming) byId.set(row.id, row);
  for (const row of current) byId.set(row.id, row);
  return [...byId.values()]
    .filter((row) => row.id > clearedThrough)
    .sort((a, b) => b.id - a.id)
    .slice(0, MAX_ROWS);
}

/** The live list of captured traffic. */
export function useTraffic() {
  const [rows, setRows] = useState<TrafficSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Rows up to this id were deleted, though events for them may still arrive.
  const clearedThrough = useRef(0);

  useEffect(() => {
    let active = true;
    let pending: TrafficSummary[] = [];
    let timer: ReturnType<typeof setTimeout> | undefined;

    const add = (incoming: TrafficSummary[]) =>
      setRows((current) => merge(current, incoming, clearedThrough.current));

    // Subscribe before loading, so that nothing saved in between is missed.
    const unsubscribe = onTraffic((row) => {
      pending.push(row);
      timer ??= setTimeout(() => {
        const batch = pending;
        pending = [];
        timer = undefined;
        add(batch);
      }, FLUSH_INTERVAL_MS);
    });

    listTraffic()
      .then((list) => active && add(list))
      .catch((e) => active && setError(errorMessage(e)))
      .finally(() => active && setLoading(false));

    return () => {
      active = false;
      unsubscribe();
      clearTimeout(timer);
    };
  }, []);

  const clear = useCallback(async () => {
    clearedThrough.current = await clearTraffic();
    setRows((current) => merge(current, [], clearedThrough.current));
    setError(null);
  }, []);

  return { rows, loading, error, clear };
}
