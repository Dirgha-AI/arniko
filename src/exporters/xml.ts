/**
 * XML text escaping, shared by the two XML formats.
 *
 * XML 1.0 forbids most control characters outright, so they are dropped rather
 * than escaped: a document that carries a raw `\u0007` from a scanner's output
 * fails its own schema, and a pipeline that cannot parse the report reads as a
 * clean run. Everything else the five predefined entities cover, plus `\r`,
 * which XML parsers would otherwise normalise away.
 */

const INVALID = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g;

export function escapeXml(value: string): string {
  return value
    .replace(INVALID, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
    .replace(/\r/g, '&#13;')
    .replace(/\n/g, '&#10;')
    .replace(/\t/g, '&#9;');
}

/** `2026-11-24T10:00:00`: an ISO instant as the JUnit schema's timestamp pattern wants it. */
export function junitTimestamp(iso: string | null): string {
  return iso ? iso.slice(0, 19) : new Date(0).toISOString().slice(0, 19);
}
