import type { AuditResult } from "./audit.js";
import { redactString } from "./redact.js";

/** One parsed suppression entry (1-based `num` for user-facing messages). */
export interface SuppressionEntry {
  num: number;
  /** Match key: a finding id, or `checkId|pointer`. */
  selector: string;
  id?: string;
  checkId?: string;
  pointer?: string;
  reason: string;
  expires?: string;
}

export interface SuppressionSet {
  entries: SuppressionEntry[];
  byId: Map<string, SuppressionEntry>;
  byPointer: Map<string, SuppressionEntry>;
}

export type ParseSuppressions =
  | { ok: true; set: SuppressionSet; warnings: string[] }
  | { ok: false; error: string };

const ID_RE = /^[0-9a-f]{12}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** True for a real calendar date (rejects 2027-02-30 via round-trip). */
export function isValidDate(value: string): boolean {
  if (!DATE_RE.test(value)) return false;
  const [y, m, d] = value.split("-").map(Number) as [number, number, number];
  const t = Date.UTC(y, (m as number) - 1, d);
  const back = new Date(t);
  return (
    back.getUTCFullYear() === y &&
    back.getUTCMonth() === (m as number) - 1 &&
    back.getUTCDate() === d
  );
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Parse and validate a suppression file's JSON (pure; reading is the
 * caller's job, through the guarded reader). Unknown keys, missing
 * selectors, bad dates, non-object entries and version ≠ 1 are errors that
 * name the 1-based entry number. Prototype keys can only ever surface as
 * "unknown key" — matching uses Maps, so nothing is polluted.
 */
export function parseSuppressions(parsed: unknown): ParseSuppressions {
  if (!isRecord(parsed)) return { ok: false, error: "suppression file must be a JSON object" };
  for (const key of Object.keys(parsed)) {
    if (key !== "version" && key !== "suppressions") {
      return { ok: false, error: `suppression file: unknown key "${key}"` };
    }
  }
  if (parsed["version"] !== 1) {
    return { ok: false, error: "suppression file: version must be 1" };
  }
  const list = parsed["suppressions"];
  if (!Array.isArray(list)) {
    return { ok: false, error: "suppression file: suppressions must be an array" };
  }
  const entries: SuppressionEntry[] = [];
  const byId = new Map<string, SuppressionEntry>();
  const byPointer = new Map<string, SuppressionEntry>();
  const warnings: string[] = [];
  const seen = new Map<string, number>();
  for (let i = 0; i < list.length; i++) {
    const num = i + 1;
    const entry = list[i];
    if (!isRecord(entry)) {
      return { ok: false, error: `suppression entry ${num}: must be an object` };
    }
    for (const key of Object.keys(entry)) {
      if (!["id", "checkId", "pointer", "reason", "expires"].includes(key)) {
        return { ok: false, error: `suppression entry ${num}: unknown key "${key}"` };
      }
    }
    const { id, checkId, pointer, reason, expires } = entry as {
      id?: unknown;
      checkId?: unknown;
      pointer?: unknown;
      reason?: unknown;
      expires?: unknown;
    };
    let selector: string;
    let entryId: string | undefined;
    let entryCheckId: string | undefined;
    let entryPointer: string | undefined;
    if (typeof id === "string") {
      if (!ID_RE.test(id)) {
        return { ok: false, error: `suppression entry ${num}: id must be 12 hex chars` };
      }
      selector = id;
      entryId = id;
    } else if (typeof checkId === "string" && typeof pointer === "string") {
      selector = `${checkId}|${pointer}`;
      entryCheckId = checkId;
      entryPointer = pointer;
    } else {
      return {
        ok: false,
        error: `suppression entry ${num}: needs id or both checkId and pointer`,
      };
    }
    if (typeof reason !== "string" || reason.length === 0 || reason.length > 500) {
      return {
        ok: false,
        error: `suppression entry ${num}: reason must be a non-empty string of at most 500 chars`,
      };
    }
    let entryExpires: string | undefined;
    if (expires !== undefined) {
      if (typeof expires !== "string" || !isValidDate(expires)) {
        return {
          ok: false,
          error: `suppression entry ${num}: expires must be a real YYYY-MM-DD date`,
        };
      }
      entryExpires = expires;
    }
    const first = seen.get(selector);
    if (first !== undefined) {
      warnings.push(
        redactString(
          `suppression ${num} (${selector}) duplicates suppression ${first}; first wins`,
        ),
      );
      continue;
    }
    seen.set(selector, num);
    const parsedEntry: SuppressionEntry = {
      num,
      selector,
      reason,
      ...(entryId !== undefined ? { id: entryId } : {}),
      ...(entryCheckId !== undefined ? { checkId: entryCheckId } : {}),
      ...(entryPointer !== undefined ? { pointer: entryPointer } : {}),
      ...(entryExpires !== undefined ? { expires: entryExpires } : {}),
    };
    entries.push(parsedEntry);
    if (entryId !== undefined) byId.set(entryId, parsedEntry);
    else byPointer.set(selector, parsedEntry);
  }
  return { ok: true, set: { entries, byId, byPointer }, warnings };
}

/**
 * Apply suppressions to a result (pure: the input is not mutated). Each
 * `fail` finding is checked by id first, then by checkId|pointer. Expired
 * entries do not apply; unassessable findings are never suppressed. Every
 * entry state warns (redacted). Sets schemaVersion "2.1" and
 * suppressedCount whenever called — the one version rule (I15).
 */
export function applySuppressions(
  result: AuditResult,
  set: SuppressionSet,
  asOf: string,
): AuditResult {
  const out = structuredClone(result) as AuditResult;
  const applyWarnings: string[] = [];
  const matchedEntries = new Set<number>();

  // Index unassessable findings for the never-suppress guard.
  const unassKeys = new Set<string>();
  for (const c of out.checks) {
    for (const f of c.findings) {
      if (f.status === "unassessable") {
        unassKeys.add(f.id);
        unassKeys.add(`${f.checkId}|${f.pointer}`);
      }
    }
  }

  let suppressed = 0;
  for (const c of out.checks) {
    for (const f of c.findings) {
      if (f.status !== "fail") continue;
      const entry = set.byId.get(f.id) ?? set.byPointer.get(`${f.checkId}|${f.pointer}`);
      if (!entry) continue;
      matchedEntries.add(entry.num);
      if (entry.expires !== undefined && entry.expires < asOf) continue;
      f.suppressed = { reason: redactString(entry.reason), by: entry.selector };
      suppressed++;
    }
  }

  for (const entry of set.entries) {
    const expired = entry.expires !== undefined && entry.expires < asOf;
    if (expired) {
      applyWarnings.push(
        redactString(
          `suppression ${entry.num} (${entry.selector}) expired on ${entry.expires}; finding counts again`,
        ),
      );
      continue;
    }
    const hitsUnassessable =
      (entry.id !== undefined && unassKeys.has(entry.id)) ||
      (entry.id === undefined && unassKeys.has(entry.selector));
    if (hitsUnassessable) {
      applyWarnings.push(
        redactString(
          `suppression ${entry.num} (${entry.selector}) targets an unassessable result; not applied`,
        ),
      );
    }
    if (!matchedEntries.has(entry.num) && !hitsUnassessable) {
      applyWarnings.push(
        redactString(`suppression ${entry.num} (${entry.selector}) matched no finding`),
      );
    }
  }

  out.warnings.push(...applyWarnings);
  out.suppressedCount = suppressed;
  out.schemaVersion = "2.1";
  return out;
}
