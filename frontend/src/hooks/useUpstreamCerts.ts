import { useCallback, useEffect, useState } from "react";
import { getIgnoreUpstreamCertErrors, setIgnoreUpstreamCertErrors } from "../api/proxy";
import { errorMessage } from "../lib/errors";

/** Shown wherever the proxy's certificate checks are off. */
export const CERT_CHECKS_OFF_WARNING =
  "Upstream certificate checks are OFF - ProxyForge will connect to websites with invalid certificates.";

/** The proxy's "Ignore upstream certificate errors" setting. */
export function useUpstreamCerts() {
  // Checks are on until the backend says otherwise.
  const [ignoring, setIgnoring] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    getIgnoreUpstreamCertErrors()
      .then((value) => active && setIgnoring(value))
      .catch((e) => active && setError(errorMessage(e)));
    return () => {
      active = false;
    };
  }, []);

  const set = useCallback(async (ignore: boolean) => {
    setBusy(true);
    setError(null);
    try {
      setIgnoring(await setIgnoreUpstreamCertErrors(ignore));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }, []);

  return { ignoring, busy, error, set };
}

export type UpstreamCerts = ReturnType<typeof useUpstreamCerts>;
