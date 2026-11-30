/**
 * Shared redaction-boundary corpus (I1, test-only): the 7 benign mid-word
 * strings that must stay byte-identical, and the 10 token forms (including
 * percent-escaped ones) that must still redact and fire SEC-02. Used by both
 * the redaction tests and the SEC-02 derivation tests.
 */

/** Ordinary text containing token-shaped substrings mid-word: never redacted. */
export const BENIGN_STRINGS = [
  "/repos/task-runner-tool/.mcp.json",
  "/Users/a/flask-production-app/.mcp.json",
  "@acme/task-runner-tool@1.2.0",
  "brask-lunch-tray special",
  "releghp_abcdefgh station",
  "boxoxb-56781234 widget serial",
  "prefixAKIAIOSFODNN7CANARY01suffix",
];

/** Real token forms: always redacted, always SEC-02 failures. */
export const TOKEN_STRINGS = [
  "token sk-ant-api03-abcdefghijklmnop leaked",
  "ghp_abcdefghijklmnop1234567890",
  "key=xoxb-abcdefghij-abcdefghijklmnop",
  "AKIAIOSFODNN7EXAMPLE1 in text",
  "auth=Bearer%20sk-ant-api03-abcdefghijklmnop",
  "--header=Authorization%3Aghp_abcdefghijklmnop1234",
  "x%3DAKIAIOSFODNN7EXAMPLE1",
  "quoted %22ghp_abcdefghijklmnop1234%22 value",
  "suffix_sk-ant-api03-abcdefghijklmnop here",
  '"secret": "xoxb-abcdefghij-abcdefghij"',
];
