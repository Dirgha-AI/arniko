import Vapor

func handle(req: Request, db: Database) throws {
    let term = req.parameters.get("q")!
    try search(term, db)
}

func search(_ term: String, _ db: Database) throws {
    _ = try db.execute("SELECT * FROM items WHERE name LIKE '%" + term + "%'")
}
