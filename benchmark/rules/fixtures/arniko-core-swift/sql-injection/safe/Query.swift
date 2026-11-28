import Vapor

// The value is bound to a placeholder.
func find(req: Request, db: Database) throws {
    let term = req.parameters.get("q")!
    _ = try db.execute("SELECT * FROM items WHERE name = ?", [term])
}
