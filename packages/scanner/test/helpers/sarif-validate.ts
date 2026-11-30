import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Ajv ships CJS-only dists; load the default (draft-07 compatible) class
// through require, following test/schema.test.ts.
interface AjvInstance {
  addFormat(name: string, format: { validate: (x: string) => boolean }): unknown;
  compile(schema: unknown): ((data: unknown) => boolean) & { errors?: unknown };
}
type AjvCtor = new (opts: Record<string, unknown>) => AjvInstance;
const nodeRequire = createRequire(import.meta.url);
// biome-ignore lint/suspicious/noExplicitAny: CJS interop for ajv
const Ajv = nodeRequire("ajv") as unknown as AjvCtor;

const here = dirname(fileURLToPath(import.meta.url));
const SARIF_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e";
// RFC 3986 §2 characters allowed in a URI reference, plus %XX escapes.
const URI_REFERENCE_RE = /^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?#]|%[0-9A-Fa-f]{2})*$/;

type ValidateFn = ((data: unknown) => boolean) & { errors?: unknown };

function compile(): ValidateFn {
  const raw = readFileSync(join(here, "..", "vendor", "sarif-schema-2.1.0.json"));
  if (createHash("sha256").update(raw).digest("hex") !== SARIF_SHA256) {
    throw new Error("vendored SARIF schema sha256 mismatch");
  }
  const schema = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
  delete schema["$schema"];
  schema["$id"] = schema["id"];
  delete schema["id"];
  const ajv = new Ajv({ allErrors: true, strict: false });
  ajv.addFormat("uri", {
    validate: (x: string) => {
      try {
        new URL(x);
        return true;
      } catch {
        return false;
      }
    },
  });
  ajv.addFormat("uri-reference", { validate: (x: string) => URI_REFERENCE_RE.test(x) });
  ajv.addFormat("date-time", { validate: (x: string) => !Number.isNaN(Date.parse(x)) });
  return ajv.compile(schema);
}

const validate = compile();

/**
 * Validate a SARIF document against the vendored OASIS schema with formats
 * on. Returns true; throws naming the failing instance paths otherwise.
 */
export function validateSarifDoc(data: unknown): true {
  const ok = validate(data);
  if (!ok) {
    const errors = (validate.errors ?? []) as { instancePath: string; message?: string }[];
    throw new Error(
      `SARIF violates the OASIS schema: ${errors.map((e) => `${e.instancePath} ${e.message}`).join("; ")}`,
    );
  }
  return true;
}
