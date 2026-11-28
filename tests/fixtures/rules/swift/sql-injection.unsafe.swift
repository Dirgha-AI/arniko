import Vapor

// The request value is concatenated into the statement.
func lookup(req: Request, db: Database) throws {
    let term = req.parameters.get("term")!
    _ = try db.execute("SELECT * FROM items WHERE name = '" + term + "'")
}
