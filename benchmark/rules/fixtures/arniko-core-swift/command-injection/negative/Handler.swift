import Vapor
import Foundation

// A process runs and a request value is read, but the value never reaches it.
func archive(req: Request) throws -> String {
    let requested = req.parameters.get("name")!
    let task = Process()
    task.launchPath = "/usr/bin/tar"
    task.arguments = ["czf", "report.tgz", "data"]
    try task.run()
    return "archive for \(requested)"
}
