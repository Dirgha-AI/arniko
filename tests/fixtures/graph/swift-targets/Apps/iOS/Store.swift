import Foundation

struct Store {
    static let shared = Store()

    func load(_ id: String) throws -> Data {
        return try Data(contentsOf: URL(fileURLWithPath: "/srv/items/" + id))
    }
}
