const ALLOWED = new Set(['example.com']);

export async function fetchUrl(url: string): Promise<string> {
  const parsed = new URL(url);
  if (!ALLOWED.has(parsed.hostname)) throw new Error(`host ${parsed.hostname} is not allowed`);
  const response = await fetch(url); // ARNIKO-SINK
  return await response.text();
}
