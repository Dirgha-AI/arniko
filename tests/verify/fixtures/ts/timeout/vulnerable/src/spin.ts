export function spin(input: string): unknown {
  for (;;) {
    if (input.length < 0) break;
  }
  return eval(input); // ARNIKO-SINK
}
