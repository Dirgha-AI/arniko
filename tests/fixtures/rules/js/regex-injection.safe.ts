export function fromRequest(req: { query: { pattern: string } }): RegExp {
  return new RegExp(escapeRegExp(req.query.pattern), "g");
}

export function literal(): RegExp {
  return new RegExp("^[a-z]+$");
}

export function fromParameter(name: string): RegExp {
  return new RegExp(`^${name}$`);
}
