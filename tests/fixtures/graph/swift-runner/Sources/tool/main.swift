import Foundation

// A tool that keeps its `Process` as a property. The field the command is
// written to belongs to the class, and the write happens in a method.
final class ShellRunner {
    private let task = Process()

    func run(_ command: String) throws {
        task.launchPath = "/bin/sh"
        self.task.arguments = ["-c", "open " + command]
        try task.run()
    }
}

let target = CommandLine.arguments[1]
let runner = ShellRunner()
try runner.run(target)
