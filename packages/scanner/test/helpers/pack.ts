import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { assertFreshBuild } from "./fresh-build.js";

/**
 * Packs the built scanner into `dest` (never touching dist) and returns the
 * tarball path, the same file `npm publish` would upload.
 */
export function packScanner(pkgDir: string, dest: string): string {
  assertFreshBuild(pkgDir);
  const r = spawnSync("npm", ["pack", "--json", "--pack-destination", dest, "--ignore-scripts"], {
    cwd: pkgDir,
    encoding: "utf8",
  });
  if (r.status !== 0) throw new Error(`npm pack failed: ${r.stderr}`);
  const [info] = JSON.parse(r.stdout) as { filename: string }[];
  if (!info) throw new Error("npm pack reported no tarball");
  return join(dest, info.filename);
}
