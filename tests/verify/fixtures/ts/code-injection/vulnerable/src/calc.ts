export function evaluate(expression: string): unknown {
  return eval(expression); // ARNIKO-SINK
}
