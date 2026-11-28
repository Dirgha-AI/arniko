import Foundation

// A Swift command-line tool: top-level code in main.swift is the program.
let name = CommandLine.arguments[1]

func archive(_ target: String) throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf backup.tgz " + target]
    try task.run()
}

try archive(name)
