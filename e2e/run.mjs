// Runs ProxyForge's end-to-end window tests: node e2e/run.mjs (from the repo root).
// See e2e/README.md.
//
// This file only checks the Node version, so an older Node gets a clear message
// rather than a syntax error from the code that needs Node 22.
const major = Number(process.versions.node.split(".")[0]);
if (major < 22) {
  console.error(`The end-to-end tests need Node 22 or newer; this is Node ${process.versions.node}.`);
  process.exit(1);
}

await import("./lib/runner.mjs");
