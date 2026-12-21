// The only place the frontend touches the Wails bindings for the Scanner.
import { ScannerService } from "../../bindings/github.com/agiftakis/proxyforge";
import type { ScannerFinding, ScannerScanResult } from "../../bindings/github.com/agiftakis/proxyforge";

export type { ScannerFinding, ScannerScanResult } from "../../bindings/github.com/agiftakis/proxyforge";

/** The stored findings, highest severity first. A non-empty filter keeps only hosts containing it. */
export async function listFindings(hostFilter: string): Promise<ScannerFinding[]> {
  return (await ScannerService.ListFindings(hostFilter)) ?? [];
}

/** Scans every stored exchange the live scanner has not seen yet. */
export async function scanHistory(): Promise<ScannerScanResult> {
  const result = await ScannerService.ScanHistory();
  if (!result) throw new Error("The scan returned no result");
  return result;
}
