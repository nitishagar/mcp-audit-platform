import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** Writes an executable bash script `name` into `dir` and returns its path. */
export function writeStub(dir: string, name: string, body: string): string {
  const path = join(dir, name);
  writeFileSync(path, `#!/usr/bin/env bash\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}
