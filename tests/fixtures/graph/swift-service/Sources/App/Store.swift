import Foundation

struct ItemStore {
    let db: Database

    func load(_ id: String) throws -> String {
        return try db.execute("SELECT * FROM items WHERE id = " + id)
    }
}

func readDocument(_ name: String) throws -> Data {
    return try Data(contentsOf: URL(fileURLWithPath: name))
}

func readListing(_ name: String) throws -> Data? {
    return FileManager.default.contents(atPath: name)
}

func restoreArchive(_ body: String) -> Any? {
    let data = body.data(using: .utf8)!
    return NSKeyedUnarchiver.unarchiveObject(with: data)
}
