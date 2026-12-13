// The only place the frontend touches the Wails bindings for Repeater.
import { RepeaterService } from "../../bindings/github.com/agiftakis/proxyforge";
import type { RawRequest, SendInput, SendResult } from "../../bindings/github.com/agiftakis/proxyforge";

export type { RawRequest, RepeaterResponse, SendError, SendInput, SendResult } from "../../bindings/github.com/agiftakis/proxyforge";

/** Rebuilds a captured request for editing. Rejects with the reason if it can't be sent. */
export async function getRawRequest(id: number): Promise<RawRequest> {
  const raw = await RepeaterService.GetRawRequest(id);
  if (!raw) throw new Error(`Request #${id} was not found`);
  return raw;
}

/** Sends an edited request. Failures to reach the target come back in the result's error. */
export async function sendRepeaterRequest(input: SendInput): Promise<SendResult> {
  const result = await RepeaterService.SendRepeaterRequest(input);
  if (!result) throw new Error("The send returned no result");
  return result;
}

/** Stops a running send. Unknown or finished IDs are ignored. */
export async function cancelRepeaterSend(sendId: string): Promise<void> {
  await RepeaterService.CancelRepeaterSend(sendId);
}
