export function matcher(req: { query: { pattern: string } }): RegExp {
  return new RegExp(escapeRegExp(req.query.pattern), "g");
}
