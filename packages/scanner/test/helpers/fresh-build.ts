import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/**
 * Fresh-build guard (I17): tests that spawn `node dist/…`, import `dist`, or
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
  const hint = `stale build: run pnpm --filter ${pkgName} build`;

  const newest = (dir: string): number | null => {
    let max: number | null = null;
    let entries: ReturnType<typeof readdirSync>;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return null;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        const sub = newest(p);
        if (sub !== null && (max === null || sub > max)) max = sub;
      } else if (e.isFile()) {
        const m = statSync(p).mtimeMs;
        if (max === null || m > max) max = m;
      }
    }
    return max;
  };
  const oldest = (dir: string): number | null => {
    let min: number | null = null;
    let entries: ReturnType<typeof readdirSync>;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return null;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        const sub = oldest(p);
        if (sub !== null && (min === null || sub < min)) min = sub;
      } else if (e.isFile()) {
        const m = statSync(p).mtimeMs;
        if (min === null || m < min) min = m;
      }
    }
    return min;
  };

  const srcNewest = newest(join(pkgDir, "src"));
  const distOldest = oldest(join(pkgDir, "dist"));
  if (srcNewest === null || distOldest === null || srcNewest > distOldest) {
    throw new Error(hint);
  }
}
