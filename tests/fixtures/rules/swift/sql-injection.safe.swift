import Vapor

// The value is bound to a placeholder, so the driver sends it as data.
func lookup(req: Request, db: Database) throws {
    let term = req.parameters.get("term")!
    _ = try db.execute("SELECT * FROM items WHERE name = ?", [term])
}
