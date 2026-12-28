export function logRequest(req: { query: { fmt: string } }, value: string): void {
  console.log(req.query.fmt, value);
}
