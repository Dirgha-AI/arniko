import Vapor
import Foundation

func handle(req: Request) throws -> Data? {
    let requested = req.parameters.get("file")!
    print("the request asked for \(requested)")
    return FileManager.default.contents(atPath: "/srv/data/report.csv")
}
