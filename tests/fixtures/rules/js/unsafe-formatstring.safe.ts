export function logRequest(req: { query: { value: string } }, value: string): void {
  console.log("%s", req.query.value);
  console.log(`literal ${value}`, value);
  console.log("literal", value);
}
