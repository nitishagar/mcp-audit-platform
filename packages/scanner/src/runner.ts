import { FormatError, emptyConfigError, normalizeFile } from "./adapters/index.js";
import type { ClientFormat, NormalizedConfig } from "./adapters/types.js";
import { readJsonFile } from "./core/read-json.js";
import { redactString } from "./redact.js";
import { DEFAULT_MAX_BYTES, type AuditResult, type LoadError, validateShape } from "./audit.js";
import { type McpConfig, type McpServer } from "./schema.js";

export {
  auditConfig,
  gateFailureResult,
  notApplicableAll,
  dedupeTools,
  DEFAULT_MAX_BYTES,
} from "./audit.js";
export type { AuditResult, LoadError } from "./audit.js";
// Re-exported so the CLI, tests and discover share one guarded reader (I3);
// discover imports the core module directly to avoid a runner→adapters cycle.
export { readJsonFile } from "./core/read-json.js";

/** Native-shape loader (fixtures/back-compat): read + strict servers[] gate. */
export function loadConfig(
  path: string,
  maxBytes: number,
): { config: McpConfig } | { error: LoadError } {
  const loaded = readJsonFile(path, maxBytes);
  if ("error" in loaded) return loaded;
  if (!validateShape(loaded.parsed)) {
    return {
      error: {
        kind: "shape",
        message: `${path} must be a JSON object with a non-empty "servers" array`,
      },
    };
  }
  return { config: loaded.parsed as McpConfig };
}

export interface LoadedAudit {
  config: NormalizedConfig;
  pointerBases: string[];
  format: ClientFormat;
  /** Adapter-level warnings (e.g. skipped malformed Claude Code projects). */
  adapterWarnings: string[];
}

/**
 * A1 loader: read any supported client format (or native) and normalize it.
 * Unknown shapes are a clean exit-2 with the supported list — never a guess.
 */
export function loadConfigAny(
  path: string,
  maxBytes: number,
  client?: ClientFormat,
): { loaded: LoadedAudit } | { error: LoadError } {
  const file = readJsonFile(path, maxBytes);
  if ("error" in file) return file;
  try {
    const { config, format, warnings, empty, hadContainer } = normalizeFile(file.parsed, client);
    if (empty) {
      // A valid zero-server file on an explicit path keeps today's exact
      // gate text (golden bytes); only --discover treats it as zero-found.
      return {
        error: {
          kind: "shape",
          message: redactString(`${path}: ${emptyConfigError(format, hadContainer)}`),
        },
      };
    }
    return {
      loaded: {
        config,
        format,
        pointerBases: config.servers.map((s) => s._pointerBase),
        adapterWarnings: warnings,
      },
    };
  } catch (err) {
    if (err instanceof FormatError) {
      return { error: { kind: "shape", message: redactString(`${path}: ${err.message}`) } };
    }
    throw err;
  }
}
