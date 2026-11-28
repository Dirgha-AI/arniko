import Vapor
import Foundation

// The path is a constant and the request value only names the output.
func download(req: Request) throws -> Data? {
    let requested = req.parameters.get("file") ?? "report.csv"
    print("requested \(requested)")
    return FileManager.default.contents(atPath: "/srv/data/report.csv")
}
