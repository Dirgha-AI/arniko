import Vapor
import Foundation

func handle(req: Request) throws {
    switch req.parameters.get("cmd") {
    case "uptime":
        try run("/usr/bin/uptime")
    default:
        try run("/bin/date")
    }
}

func run(_ program: String) throws {
    let task = Process()
    task.launchPath = program
    task.arguments = ["-p"]
    try task.run()
}
