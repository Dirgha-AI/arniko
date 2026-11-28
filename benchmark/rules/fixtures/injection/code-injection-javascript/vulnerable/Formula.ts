export function evaluate(req: { body: { expr: string } }): unknown {
  return eval(req.body.expr);
}
