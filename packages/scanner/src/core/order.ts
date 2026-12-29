/**
 * Locale-pinned string ordering. All finding/server/source ordering
 * routes through `cmp` so output is byte-identical across LC_ALL/LANG, while
 * keeping today's C/en order (a code-unit sort would reorder mixed-case
 * names and break byte-identical output).
 */
const EN = new Intl.Collator("en");

export const cmp = (a: string, b: string): number => EN.compare(a, b);
