export function evaluate(req: { body: { expr: string } }): unknown {
  return JSON.parse(req.body.expr);
}
