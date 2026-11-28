import Vapor
import Foundation

// A file is read through a join that is never given the request value.
func download(req: Request) throws -> Data? {
    let name = req.parameters.get("file")!
    print("requested \(name)")
    return FileManager.default.contents(atPath: "/srv/data/" + "report.csv")
}
