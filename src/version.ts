import { createRequire } from "node:module";

// Single source of truth: the published package.json (one level above both
// src/ and dist/), so the CLI, SARIF output and MCP client name can't drift
// out of sync with the real version again.
const require = createRequire(import.meta.url);
export const VERSION: string = (require("../package.json") as { version: string }).version;
