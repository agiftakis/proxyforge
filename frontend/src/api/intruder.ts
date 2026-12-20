// The only place the frontend touches the Wails bindings for Intruder.
import { IntruderService } from "../../bindings/github.com/agiftakis/proxyforge";
import type {
  IntruderAttackInput,
  IntruderCountResult,
  IntruderExportResult,
  IntruderResult,
  IntruderResultDetail,
  IntruderStartResult,
  IntruderStatus,
  PayloadFileResult,
} from "../../bindings/github.com/agiftakis/proxyforge";

export type {
  IntruderAttackInput,
  IntruderCountResult,
  IntruderExportResult,
  IntruderResult,
  IntruderResultDetail,
  IntruderStartResult,
  IntruderStatus,
  PayloadFileResult,
  PayloadSetInput,
  SendError,
} from "../../bindings/github.com/agiftakis/proxyforge";

/** The exact number of requests an attack would send, without sending anything. */
export async function previewIntruderCount(input: IntruderAttackInput): Promise<IntruderCountResult> {
  const result = await IntruderService.PreviewIntruderCount(input);
  if (!result) throw new Error("The count returned no result");
  return result;
}

/** Starts an attack. A refusal (including a missing confirmation) comes back in the result's error. */
export async function startIntruderAttack(input: IntruderAttackInput): Promise<IntruderStartResult> {
  const result = await IntruderService.StartIntruderAttack(input);
  if (!result) throw new Error("The start returned no result");
  return result;
}

export async function pauseIntruderAttack(): Promise<void> {
  await IntruderService.PauseIntruderAttack();
}

export async function resumeIntruderAttack(): Promise<void> {
  await IntruderService.ResumeIntruderAttack();
}

export async function stopIntruderAttack(): Promise<void> {
  await IntruderService.StopIntruderAttack();
}

export async function getIntruderStatus(): Promise<IntruderStatus> {
  const status = await IntruderService.GetIntruderStatus();
  if (!status) throw new Error("The status returned no result");
  return status;
}

/** Results that finished at index `from` or later, in the order they finished. */
export async function getIntruderResults(from: number): Promise<IntruderResult[]> {
  return (await IntruderService.GetIntruderResults(from)) ?? [];
}

/** One result in full, or null if there is no such request number. */
export async function getIntruderResult(number: number): Promise<IntruderResultDetail | null> {
  return IntruderService.GetIntruderResult(number);
}

/** Saves the current run's results as CSV through the save dialog. */
export async function exportIntruderResults(): Promise<IntruderExportResult> {
  const result = await IntruderService.ExportIntruderResults();
  if (!result) throw new Error("The export returned no result");
  return result;
}

/** Reads a payload list from a file the user picks: one payload per line. */
export async function loadPayloadFile(): Promise<PayloadFileResult> {
  const result = await IntruderService.LoadPayloadFile();
  if (!result) throw new Error("The file load returned no result");
  return result;
}
