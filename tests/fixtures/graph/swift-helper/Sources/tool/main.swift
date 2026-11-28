import Foundation

// A helper that reads the command line to decide how loudly to talk, and takes
// the path it opens from its caller. Its arguments are the caller's.
func loadConfig(_ name: String) throws -> String {
    if CommandLine.arguments.contains("--verbose") { print("reading \(name)") }
    return try String(contentsOfFile: name)
}

func main() {
    let config = try? loadConfig("default.json")
    print(config ?? "")
}

main()
