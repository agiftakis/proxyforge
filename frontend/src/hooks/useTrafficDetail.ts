import { useEffect, useState } from "react";
import { getTrafficDetail, type TrafficDetail } from "../api/traffic";
import { errorMessage } from "../lib/errors";

/**
 * Loads one request in full. While the next one loads, the previous detail is still
 * returned, so that stepping through the list doesn't flicker.
 */
export function useTrafficDetail(id: number) {
  const [detail, setDetail] = useState<TrafficDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    getTrafficDetail(id)
      .then((result) => {
        if (!active) return;
        setDetail(result);
        setError(null);
      })
      .catch((e) => active && setError(errorMessage(e)));
    return () => {
      active = false;
    };
  }, [id]);

  return { detail, error };
}
