import Vapor

func handle(req: Request, db: Database) throws {
    let term = req.parameters.get("q")!
    print("searching for \(term)")
    try list(db)
}

func list(_ db: Database) throws {
    _ = try db.execute("SELECT * FROM items ORDER BY name")
}
