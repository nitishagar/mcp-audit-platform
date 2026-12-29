import { type Dirent, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/** mtimes of every file under `dir`; empty when the directory is missing. */
function fileMtimes(dir: string): number[] {
  let entries: Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries.flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return fileMtimes(p);
    return e.isFile() ? [statSync(p).mtimeMs] : [];
  });
}

/**
 * Fresh-build guard: tests that spawn `node dist/…`, import `dist`, or
 * pack must fail on a stale build — naming the rebuild command — never pass
 * on yesterday's bytes and never rebuild in place (vitest workers + the
 * parallel `pnpm -r` packages only read the shared `dist`).
 *
 * @param pkgDir absolute path of the package directory (e.g. packages/scanner)
 */
export function assertFreshBuild(pkgDir: string): void {
  const pkgName = (
    JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as { name: string }
  ).name;
  const src = fileMtimes(join(pkgDir, "src"));
  const dist = fileMtimes(join(pkgDir, "dist"));
  // Stale when any source file is newer than the oldest built file.
  if (src.length === 0 || dist.length === 0 || Math.max(...src) > Math.min(...dist)) {
    throw new Error(`stale build: run pnpm --filter ${pkgName} build`);
  }
}
