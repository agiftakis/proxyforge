// The only place the frontend touches the Wails bindings for captured traffic.
import { Events } from "@wailsio/runtime";
import { TrafficService } from "../../bindings/github.com/agiftakis/proxyforge";
import type { TrafficDetail, TrafficSummary } from "../../bindings/github.com/agiftakis/proxyforge";
import { TrafficNew } from "../../bindings/events";

export type { DecodedBody, HTTPHeader, HTTPMessage, TrafficDetail, TrafficSummary } from "../../bindings/github.com/agiftakis/proxyforge";

/** Returns the newest captured requests, newest first. */
export async function listTraffic(): Promise<TrafficSummary[]> {
  return (await TrafficService.ListTraffic()) ?? [];
}

export async function getTrafficDetail(id: number): Promise<TrafficDetail> {
  const detail = await TrafficService.GetTrafficDetail(id);
  if (!detail) throw new Error(`Request #${id} was not found`);
  return detail;
}

/** Deletes all traffic and returns the highest id deleted. */
export async function clearTraffic(): Promise<number> {
  return TrafficService.ClearTraffic();
}

/** Calls back for each newly saved request. Returns a function that unsubscribes. */
export function onTraffic(callback: (row: TrafficSummary) => void): () => void {
  return Events.On(TrafficNew, (event) => callback(event.data));
}
