const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function render(name: string): string {
  const escaped = name.replace(/[&<>"']/g, (char) => ESCAPES[char] ?? char);
  return `<p>Hello ${escaped}</p>`; // ARNIKO-SINK
}
