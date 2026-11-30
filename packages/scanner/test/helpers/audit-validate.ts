import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Ajv ships CJS-only dists; load the draft 2020-12 class through require,
// following the original test/schema.test.ts setup.
type Ajv2020Ctor = typeof import("ajv/dist/2020.js")["default"];
const nodeRequire = createRequire(import.meta.url);
const Ajv2020 = nodeRequire("ajv/dist/2020.js") as unknown as Ajv2020Ctor;

const here = dirname(fileURLToPath(import.meta.url));
const schema = JSON.parse(readFileSync(join(here, "..", "..", "audit.schema.json"), "utf8"));
const validator = new Ajv2020({ allErrors: true }).compile(schema);

/** True when the document validates against audit.schema.json (2.0 and 2.1). */
export function isValidAuditDoc(data: unknown): boolean {
  return validator(data);
}

/** Validate, throwing with the failing instance paths otherwise. */
export function validateAuditDoc(data: unknown): true {
  if (!validator(data)) {
    const errors = (validator.errors ?? []) as { instancePath: string; message?: string }[];
    throw new Error(
      `violates audit.schema.json: ${errors.map((e) => `${e.instancePath} ${e.message}`).join("; ")}`,
    );
  }
  return true;
}
