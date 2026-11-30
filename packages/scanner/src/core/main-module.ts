import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * True when this module is the process entry point, resolving symlinks on
 * both sides so `.bin/mcp-audit -> ../mcp-audit-scanner/dist/*.js` counts as
 * direct execution (I12). Any error (missing argv[1], bad URL) means "not
 * main": importing this module from tests never runs main.
 */
export function isMainModule(moduleUrl: string): boolean {
  try {
    const invoked = process.argv[1];
    if (!invoked) return false;
    return realpathSync(invoked) === realpathSync(fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}
