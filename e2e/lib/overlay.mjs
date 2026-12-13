// Generates the test build's copy of main.go from the CURRENT main.go, so the test
// build never drifts from the real one. The copy differs only by the E2E-ONLY lines
// below, which enable the WebView DevTools port. Chromium binds that port to
// 127.0.0.1 only, and the runner checks this once the app is up.
//
// The copy is written to the run's temp folder and swapped in for main.go with a
// go build overlay. main.go itself is never changed.

/** The existing main.go line the E2E-ONLY lines go directly after. */
export const anchor = "app := application.New(application.Options{";

/** The E2E-ONLY lines, indented as fields of application.Options. */
function e2eLines(debugPort) {
  return [
    "\t\t// E2E-ONLY: test build only. Enables the WebView DevTools port for e2e/run.mjs; Chromium binds it to 127.0.0.1.",
    `\t\tWindows: application.WindowsOptions{AdditionalBrowserArgs: []string{"--remote-debugging-port=${Number(debugPort)}"}}, // E2E-ONLY`,
  ];
}

/**
 * Returns main.go with the E2E-ONLY lines inserted after the anchor, or throws an
 * error that says what to fix.
 */
export function debugMainGo(mainGo, debugPort) {
  const eol = mainGo.includes("\r\n") ? "\r\n" : "\n";
  const lines = mainGo.split(eol);
  const at = lines.flatMap((line, i) => (line.trim() === anchor ? [i] : []));
  if (at.length !== 1) {
    throw new Error(
      `main.go must contain the line "${anchor}" exactly once (found ${at.length}). ` +
        "The e2e runner inserts the test build's WebView debug options after it. " +
        "If main.go was restructured, update the anchor in e2e/lib/overlay.mjs.",
    );
  }
  if (/\bWindows:\s*application\.WindowsOptions\b/.test(mainGo)) {
    throw new Error(
      "main.go now sets application.Options.Windows itself, so the e2e runner can't add its own. " +
        "Update e2e/lib/overlay.mjs to add AdditionalBrowserArgs to the existing WindowsOptions.",
    );
  }
  lines.splice(at[0] + 1, 0, ...e2eLines(debugPort));
  return lines.join(eol);
}
