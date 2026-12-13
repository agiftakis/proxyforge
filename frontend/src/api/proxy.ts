// The only place the frontend touches the Wails bindings for proxy settings.
import { ProxyService } from "../../bindings/github.com/agiftakis/proxyforge";

/** Whether the proxy is ignoring invalid website certificates. False at every launch. */
export async function getIgnoreUpstreamCertErrors(): Promise<boolean> {
  return ProxyService.IgnoringUpstreamCertErrors();
}

/** Turns the proxy's website certificate checks off (true) or on (false). Returns the new setting. */
export async function setIgnoreUpstreamCertErrors(ignore: boolean): Promise<boolean> {
  return ProxyService.SetIgnoreUpstreamCertErrors(ignore);
}
