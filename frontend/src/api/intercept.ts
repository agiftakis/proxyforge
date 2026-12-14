// The only place the frontend touches the Wails bindings for Intercept.
import { Events } from "@wailsio/runtime";
import { InterceptService } from "../../bindings/github.com/agiftakis/proxyforge";
import type {
  DropResult,
  ForwardResult,
  InterceptChanged,
  InterceptDetailResult,
  InterceptSettings,
} from "../../bindings/github.com/agiftakis/proxyforge";
import { InterceptChanged as InterceptChangedEvent } from "../../bindings/events";

export type {
  DropResult,
  ForwardResult,
  InterceptChanged,
  InterceptCounts,
  InterceptDetail,
  InterceptDetailResult,
  InterceptResolved,
  InterceptSettings,
  InterceptSummary,
} from "../../bindings/github.com/agiftakis/proxyforge";

/** The queue, settings and counts as they are now (Reason "snapshot"). */
export async function listPaused(): Promise<InterceptChanged> {
  return InterceptService.ListPaused();
}

/** One paused request in full. A request no longer paused comes back as an error of kind gone. */
export async function getPaused(id: number): Promise<InterceptDetailResult> {
  const result = await InterceptService.GetPaused(id);
  if (!result) throw new Error(`Request #${id} returned no result`);
  return result;
}

/**
 * Sends a paused request on with the head and body (base64) as submitted. An edit
 * that can't be sent comes back as an error of kind invalid, and the request stays paused.
 */
export async function forwardPaused(id: number, head: string, bodyB64: string): Promise<ForwardResult> {
  const result = await InterceptService.Forward(id, head, bodyB64);
  if (!result) throw new Error(`Forwarding request #${id} returned no result`);
  return result;
}

/** Drops a paused request: it never reaches the website. */
export async function dropPaused(id: number): Promise<DropResult> {
  const result = await InterceptService.Drop(id);
  if (!result) throw new Error(`Dropping request #${id} returned no result`);
  return result;
}

/** Forwards every paused request unchanged and returns how many. */
export async function forwardAllPaused(): Promise<number> {
  return InterceptService.ForwardAll();
}

/** Drops every paused request and returns how many. */
export async function dropAllPaused(): Promise<number> {
  return InterceptService.DropAll();
}

export async function getInterceptSettings(): Promise<InterceptSettings> {
  return InterceptService.GetInterceptSettings();
}

/**
 * Turns Intercept on or off. Turning it off forwards every paused request unchanged
 * and returns how many; turning it on returns 0.
 */
export async function setInterceptEnabled(enabled: boolean): Promise<number> {
  return InterceptService.SetEnabled(enabled);
}

/** Changes the other settings and returns them as they now are. */
export async function setInterceptOptions(
  skipStaticFiles: boolean,
  hostFilter: string,
  autoDropAfter: string,
): Promise<InterceptSettings> {
  return InterceptService.SetInterceptOptions(skipStaticFiles, hostFilter, autoDropAfter);
}

/** Calls back on every change to the queue, settings or counts. Returns a function that unsubscribes. */
export function onInterceptChanged(callback: (changed: InterceptChanged) => void): () => void {
  return Events.On(InterceptChangedEvent, (event) => callback(event.data));
}
