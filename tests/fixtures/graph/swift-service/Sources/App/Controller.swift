import Vapor

final class Exporter {
    func show(_ req: Request) throws -> String {
        return "exported"
    }
}

final class ItemController: RouteCollection {
    let db: Database

    init(db: Database) {
        self.db = db
    }

    func boot(routes: RoutesBuilder) throws {
        routes.get("items", ":id", use: show)
        routes.get("search", use: search)
        routes.get("files", use: fetchFile)
        routes.post("import", use: importArchive)
        routes.post("backup", use: backup)
        routes.get("listing", use: listing)
        routes.get("fixed", use: fixedReport)
        routes.get("via-parameter", use: viaParameter)
    }

    func show(req: Request) throws -> String {
        let id = req.parameters.get("id")!
        let store = ItemStore()
        return try store.load(id)
    }

    func search(req: Request) throws -> String {
        let term = req.query[String.self, at: "q"]!
        return try db.execute("SELECT * FROM items WHERE name LIKE '%" + term + "%'")
    }

    func fetchFile(req: Request) throws -> Data {
        let name = req.parameters.get("name")!
        return try readDocument(name)
    }

    func backup(req: Request) throws -> String {
        let name = req.parameters.get("name")!
        try runBackup(name)
        return "done"
    }

    func listing(req: Request) throws -> Data {
        let name = req.parameters.get("path")!
        return try readListing(name) ?? Data()
    }

    func importArchive(req: Request) throws -> String {
        let body = req.body.string ?? ""
        _ = restoreArchive(body)
        return "ok"
    }

    func viaParameter(req: Request) throws -> String {
        let id = req.parameters.get("id")!
        let store = ItemStore()
        return try lookup(store, id)
    }

    // A local happens to be called `req`. It carries nothing from the request.
    func fixedReport(_ request: Request) throws -> String {
        let req = "items"
        _ = req.count
        return try Database().execute("SELECT count(*) FROM " + req)
    }
}

/// The store arrives as a parameter, which is the ordinary service shape, and
/// the parameter's name is its own: nothing else in the file constructs it.
func lookup(_ registered: ItemStore, _ id: String) throws -> String {
    return try registered.load(id)
}

func constantReport(_ db: Database) throws -> String {
    return try db.execute("SELECT count(*) FROM items")
}
