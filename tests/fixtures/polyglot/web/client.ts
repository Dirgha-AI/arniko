export function render(payload: string): unknown {
  // Planted: user input reaches eval.
  return eval(payload);
}
