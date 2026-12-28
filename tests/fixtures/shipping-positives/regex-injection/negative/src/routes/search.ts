export function matcher(pattern: string): RegExp {
  return new RegExp(pattern, "g");
}
