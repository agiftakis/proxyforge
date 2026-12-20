// Plain-language descriptions for the Intercept screen. No styling here.
import type { InterceptDetail, InterceptResponseDetail, InterceptSettings } from "../../api/intercept";
import { formatSize } from "../../lib/format";

/** The accepted auto-drop values, in the order offered. Matches autoDropDurations in intercept.go. */
export const autoDropOptions = [
  { value: "30s", label: "30 seconds" },
  { value: "2m", label: "2 minutes" },
  { value: "5m", label: "5 minutes" },
  { value: "15m", label: "15 minutes" },
];

export function autoDropLabel(value: string): string {
  return autoDropOptions.find((option) => option.value === value)?.label ?? value;
}

/** The host filter as a list of fragments; empty means every host. */
export function hostFragments(hostFilter: string): string[] {
  return hostFilter
    .split(",")
    .map((fragment) => fragment.trim())
    .filter(Boolean);
}

/** One line on which requests are paused, for the "waiting" state. */
export function describeFilters(settings: InterceptSettings): string {
  const hosts = hostFragments(settings.hostFilter);
  const which = hosts.length > 0 ? `requests to hosts containing ${hosts.join(", ")}` : "requests to all hosts";
  const skip = settings.skipStaticFiles ? ", except static files (images, stylesheets, scripts, fonts and media)" : "";
  return `Pausing ${which}${skip}. Each is dropped automatically after ${autoDropLabel(settings.autoDropAfter)}.`;
}

/** scheme://host:port, with brackets around an IPv6 address. */
export function destination(detail: InterceptDetail): string {
  const { scheme, host, port } = detail.request;
  return `${scheme}://${host.includes(":") ? `[${host}]` : host}:${port}`;
}

/** Why the body can't be edited, or null if it can. */
export function readOnlyReason(detail: InterceptDetail): string | null {
  const { request } = detail;
  if (request.binary) {
    const encoding = request.bodyEncoding ? `, ${request.bodyEncoding}-compressed` : "";
    return `The body is binary (${formatSize(request.storedBodySize)}${encoding}), so it can't be edited here. The original body is sent unchanged.`;
  }
  if (detail.bodyIncomplete) {
    return "The body is over 1 MiB and only its first 1 MiB is shown, so it can't be edited here. The full original body is sent unchanged.";
  }
  if (detail.bodyReadOnly) {
    return "The body could only partly be decoded, so it can't be edited here. The original body is sent unchanged.";
  }
  return null;
}

/** Why a paused response's body can't be edited, or null if it can. */
export function responseReadOnlyReason(detail: InterceptResponseDetail): string | null {
  const { response } = detail;
  if (response.binary) {
    const encoding = response.bodyEncoding ? `, ${response.bodyEncoding}-compressed` : "";
    return `The body is binary (${formatSize(response.storedBodySize)}${encoding}), so it can't be edited here. The original body is sent to the browser unchanged.`;
  }
  if (detail.bodyReadOnly) {
    return "The body could only partly be decoded, so it can't be edited here. The original body is sent to the browser unchanged.";
  }
  return null;
}

/** "4:12": minutes and seconds left, never below zero. */
export function formatCountdown(deadline: string, now: number): string {
  const seconds = Math.max(0, Math.ceil((new Date(deadline).getTime() - now) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}
