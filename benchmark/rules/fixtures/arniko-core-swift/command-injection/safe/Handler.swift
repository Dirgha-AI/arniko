import Vapor
import Foundation

// The request value selects one of two fixed commands; it is never an argument.
func archive(req: Request) throws {
    switch req.parameters.get("name") {
    case "daily":
        try run("/usr/bin/tar", ["czf", "daily.tgz", "data"])
    default:
        try run("/usr/bin/tar", ["czf", "report.tgz", "data"])
    }
}

func run(_ program: String, _ arguments: [String]) throws {
    let task = Process()
    task.launchPath = program
    task.arguments = arguments
    try task.run()
}
