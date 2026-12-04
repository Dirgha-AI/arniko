/** One readable line for a record, never a transcript or an unbounded agent reply. */
export function clipReason(text: string, maxChars: number): string {
  const line = text.replace(/\s+/g, ' ').trim();
  if (line.length <= maxChars) return line;
  return `${line.slice(0, Math.max(0, maxChars - 3))}...`;
}
