# Vendored test schemas (I16)

`sarif-schema-2.1.0.json`: the official OASIS SARIF 2.1.0 errata01 JSON
schema, used only by `test/sarif-schema.test.ts` (devDependency-time
validation; the scanner ships zero runtime dependencies).

- Source: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
- Fetched: 2026-11-28
- Size: 112768 bytes
- sha256: c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e

The test asserts the sha256 before compiling the schema.
