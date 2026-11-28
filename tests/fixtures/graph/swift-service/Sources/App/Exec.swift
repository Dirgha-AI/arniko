import Foundation

func runBackup(_ name: String) throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf backup.tgz " + name]
    try task.run()
}

func runFixedBackup() throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf backup.tgz ./data"]
    try task.run()
}
