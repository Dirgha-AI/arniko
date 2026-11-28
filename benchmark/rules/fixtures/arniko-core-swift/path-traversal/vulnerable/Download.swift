import Vapor
import Foundation

// The request value is the path that is read.
func download(req: Request) throws -> Data {
    let name = req.parameters.get("file")!
    return try Data(contentsOf: URL(fileURLWithPath: "/srv/data/" + name))
}
