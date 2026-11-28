import Vapor
import Foundation

func handle(req: Request) throws -> Data? {
    switch req.parameters.get("file") {
    case "report":
        return try read("report.csv")
    default:
        return nil
    }
}

func read(_ name: String) throws -> Data? {
    return FileManager.default.contents(atPath: "/srv/data/" + name)
}
