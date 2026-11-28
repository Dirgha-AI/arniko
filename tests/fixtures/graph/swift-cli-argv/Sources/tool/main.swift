import Foundation

// The first line of most Swift tools: the argument list is the input.
let args = CommandLine.arguments

func launch(_ target: String) throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "open -a Terminal " + target]
    try task.run()
}

if args.count > 1 {
    try launch(args[1])
}
