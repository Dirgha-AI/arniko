export function client() {
  const apiKey = process.env.ARNIKO_API_KEY;
  return { apiKey };
}
