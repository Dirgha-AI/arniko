export function byId(db: { query: (sql: string, args?: unknown[]) => unknown }, req: { query: { id: string } }): unknown {
  return db.query("SELECT id FROM orders WHERE id = $1", [req.query.id]);
}
