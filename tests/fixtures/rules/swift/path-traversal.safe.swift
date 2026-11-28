import Vapor
import Foundation

// The path is a constant; the request value is only counted.
func download(req: Request) throws -> Data? {
    let requested = req.parameters.get("file") ?? ""
    print("requested \(requested.count) bytes")
    return FileManager.default.contents(atPath: "/srv/data/report.csv")
}
