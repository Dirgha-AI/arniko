import Vapor
import Foundation

func handle(req: Request) throws {
    let command = req.parameters.get("cmd")!
    try archive(command)
}

func archive(_ command: String) throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", command]
    try task.run()
}
