import Foundation

// A file compiled into the macOS target, naming the `Store` that target sees.
// The only `load` in the repository is the iOS target's, and it is not this
// `Store`'s member: binding the call to it invents an edge the program never
// made.
func show(_ id: String) throws -> Data {
    return try Store.shared.load(id)
}
