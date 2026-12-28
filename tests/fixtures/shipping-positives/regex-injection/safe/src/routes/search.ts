function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function matcher(req: { query: { pattern: string } }): RegExp {
  return new RegExp(escapeRegExp(req.query.pattern), "g");
}
