import Foundation

public func readDocument(_ name: String) throws -> String {
    return try String(contentsOfFile: name)
}

func internalHelper() -> String {
    return "ok"
}
