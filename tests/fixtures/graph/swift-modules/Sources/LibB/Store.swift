import Foundation

/// A different module's `Store`. It has no `load`, and it is not LibA's type.
public struct Store {
    public let name: String

    public static let shared = Store(name: "shared")
}
