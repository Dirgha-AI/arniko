export function logRequest(req: { query: { value: string } }): void {
  console.log("%s", req.query.value);
}
