export function fromRequest(req: { query: { pattern: string } }): RegExp {
  return new RegExp(req.query.pattern, "g");
}
