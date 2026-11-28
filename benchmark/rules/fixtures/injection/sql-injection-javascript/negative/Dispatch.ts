const STATEMENTS = {
  open: "SELECT id FROM orders WHERE state = 'open'",
  closed: "SELECT id FROM orders WHERE state = 'closed'",
  all: "SELECT id FROM orders",
};

export function list(db: { query: (sql: string) => unknown }, req: { query: { state: string } }): unknown {
  const kind = req.query.state;
  return db.query(STATEMENTS[kind]);
}
