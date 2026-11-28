import Foundation

func show(_ id: String) throws -> Data {
    return try Store.shared.load(id)
}
