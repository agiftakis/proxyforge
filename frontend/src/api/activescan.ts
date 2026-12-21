// The only place the frontend touches the Wails bindings for Active Scan.
import { ActiveScanService } from "../../bindings/github.com/agiftakis/proxyforge";
import type {
  ActiveScanInput,
  ActiveScanPlanResult,
  ActiveScanRunStatus,
  ActiveScanStartResult,
  NucleiEngineStatus,
} from "../../bindings/github.com/agiftakis/proxyforge";

export type {
  ActiveScanInput,
  ActiveScanPlanResult,
  ActiveScanRunStatus,
  ActiveScanStartResult,
  NucleiEngineStatus,
} from "../../bindings/github.com/agiftakis/proxyforge";

/** The engine's provisioning state and the template set's identity. */
export async function getEngineStatus(): Promise<NucleiEngineStatus> {
  const status = await ActiveScanService.GetEngineStatus();
  if (!status) throw new Error("The engine status returned nothing");
  return status;
}

/** Starts the first-run engine download; poll getEngineStatus for progress. */
export async function provisionNuclei(): Promise<NucleiEngineStatus> {
  const status = await ActiveScanService.ProvisionNuclei();
  if (!status) throw new Error("Provisioning returned nothing");
  return status;
}

/** Counts a scan before anything is sent: templates and estimated requests. */
export async function planActiveScan(input: ActiveScanInput): Promise<ActiveScanPlanResult> {
  const result = await ActiveScanService.PlanActiveScan(input);
  if (!result) throw new Error("The scan plan returned nothing");
  return result;
}

/** Starts a scan in the background. Refusals (including the size gate) come back in the result. */
export async function startActiveScan(input: ActiveScanInput): Promise<ActiveScanStartResult> {
  const result = await ActiveScanService.StartActiveScan(input);
  if (!result) throw new Error("Starting the scan returned nothing");
  return result;
}

/** Ends the running scan; the findings recorded so far stay. */
export async function stopActiveScan(): Promise<ActiveScanRunStatus> {
  const status = await ActiveScanService.StopActiveScan();
  if (!status) throw new Error("Stopping the scan returned nothing");
  return status;
}

/** The current (or last) run's progress. */
export async function getActiveScanRun(): Promise<ActiveScanRunStatus> {
  const status = await ActiveScanService.GetActiveScanRun();
  if (!status) throw new Error("The scan status returned nothing");
  return status;
}
