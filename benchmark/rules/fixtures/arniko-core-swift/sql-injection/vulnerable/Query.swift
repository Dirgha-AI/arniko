import Vapor

// The request value is concatenated into the statement.
func find(req: Request, db: Database) throws {
    let term = req.parameters.get("q")!
    _ = try db.execute("SELECT * FROM items WHERE name = '" + term + "'")
}
