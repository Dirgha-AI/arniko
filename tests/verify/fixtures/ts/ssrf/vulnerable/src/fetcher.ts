export async function fetchUrl(url: string): Promise<string> {
  const response = await fetch(url); // ARNIKO-SINK
  return await response.text();
}
