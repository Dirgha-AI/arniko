import Vapor
import Foundation

// The request value selects nothing: the command and its arguments are literals.
func runReport(req: Request) throws -> String {
    let requested = req.parameters.get("name") ?? "report"
    let task = Process()
    task.launchPath = "/usr/bin/tar"
    task.arguments = ["czf", "report.tgz", "data"]
    try task.run()
    return "archived \(requested.count) bytes"
}
