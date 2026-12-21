import { useCallback, useEffect, useState } from "react";
import { listFindings, scanHistory, type ScannerFinding } from "../api/scanner";
import { errorMessage } from "../lib/errors";

/** How often the findings list refreshes while the Scanner screen is open. */
const POLL_INTERVAL_MS = 3000;

export interface Scanner {
  findings: ScannerFinding[];
  hostFilter: string;
  setHostFilter: (value: string) => void;
  loading: boolean;
  error: string | null;
  scanning: boolean;
  scanNote: string | null;
  scanHistoryNow: () => Promise<void>;
}

/**
 * The passive scanner's findings. They are read from the database, so they
 * survive restarts; while the screen is open the list polls, so findings from
 * traffic captured moments ago appear on their own.
 */
export function useScanner(active: boolean): Scanner {
  const [findings, setFindings] = useState<ScannerFinding[]>([]);
  const [hostFilter, setHostFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanNote, setScanNote] = useState<string | null>(null);

  const refresh = useCallback(async (filter: string) => {
    try {
      setFindings(await listFindings(filter));
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh(hostFilter);
  }, [hostFilter, refresh]);

  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => void refresh(hostFilter), POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [active, hostFilter, refresh]);

  const scanHistoryNow = useCallback(async () => {
    setScanning(true);
    try {
      const result = await scanHistory();
      if (result.error) {
        setScanNote(`Scan failed: ${result.error.message}`);
      } else if (result.scanned === 0) {
        setScanNote("History is fully scanned — nothing new to check.");
      } else {
        setScanNote(
          `Scanned ${result.scanned} stored ${result.scanned === 1 ? "exchange" : "exchanges"}: ${result.findings} new ${result.findings === 1 ? "finding" : "findings"} recorded.`,
        );
      }
    } catch (e) {
      setScanNote(`Scan failed: ${errorMessage(e)}`);
    } finally {
      setScanning(false);
      void refresh(hostFilter);
    }
  }, [hostFilter, refresh]);

  return { findings, hostFilter, setHostFilter, loading, error, scanning, scanNote, scanHistoryNow };
}
