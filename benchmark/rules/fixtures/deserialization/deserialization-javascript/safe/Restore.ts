export function restore(req: { body: { state: string } }): unknown {
  return JSON.parse(req.body.state);
}
