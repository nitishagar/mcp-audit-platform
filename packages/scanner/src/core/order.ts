/**
 * Locale-pinned string ordering (I14). All finding/server/source ordering
 * routes through `cmp` so output is byte-identical across LC_ALL/LANG, while
 * keeping today's C/en order (a code-unit sort would reorder mixed-case
 * names and break I5's byte rule).
 */
const EN = new Intl.Collator("en");

export const cmp = (a: string, b: string): number => EN.compare(a, b);
