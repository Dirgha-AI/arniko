import Vapor
import Foundation

func handle(req: Request) throws -> Data {
    let name = req.parameters.get("file")!
    return try read(name)
}

func read(_ name: String) throws -> Data {
    return try Data(contentsOf: URL(fileURLWithPath: "/srv/data/" + name))
}
