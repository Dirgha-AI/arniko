import Vapor
import Foundation

func handle(req: Request) throws -> String {
    let command = req.parameters.get("cmd")!
    let task = Process()
    task.launchPath = "/usr/bin/uptime"
    task.arguments = ["-p"]
    try task.run()
    return "the request asked for \(command)"
}
