export function evaluate(expression) {
  if (!/^[0-9+\-*/(). ]+$/.test(expression)) throw new Error('unsupported expression');
  return new Function(`return (${expression})`)(); // ARNIKO-SINK
}
