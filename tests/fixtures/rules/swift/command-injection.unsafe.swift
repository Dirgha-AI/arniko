import Vapor
import Foundation

// The request value is handed to a shell.
func runReport(req: Request) throws {
    let name = req.parameters.get("name")!
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf report.tgz " + name]
    try task.run()
}
