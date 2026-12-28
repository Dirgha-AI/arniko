export function matcher(req: { query: { pattern: string } }): RegExp {
  return new RegExp(req.query.pattern, "g");
}
