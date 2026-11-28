import Vapor

// A statement runs and a request value is read; neither reaches the other.
func find(req: Request, db: Database) throws {
    let term = req.parameters.get("q")!
    print("searching for \(term)")
    _ = try db.execute("SELECT * FROM items ORDER BY name")
}
