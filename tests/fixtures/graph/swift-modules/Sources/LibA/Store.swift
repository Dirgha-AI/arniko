import Foundation

public struct Store {
    public func load(_ id: String) throws -> Data {
        return try Data(contentsOf: URL(fileURLWithPath: "/srv/items/" + id))
    }
}
