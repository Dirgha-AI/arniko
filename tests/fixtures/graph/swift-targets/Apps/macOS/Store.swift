import Foundation

// The macOS target declares a `Store` of its own. Its members are the ones the
// macOS code sees, and `load` is not among them.
struct Store {
    static let shared = Store()

    let name: String
}
