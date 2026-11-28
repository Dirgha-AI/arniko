import Foundation

final class Settings {
    static let shared = Settings()

    func load() {
        let name = "defaults"
        _ = try? readDocument(name)
    }
}

func readDocument(_ name: String) throws -> String {
    return try String(contentsOfFile: name)
}
