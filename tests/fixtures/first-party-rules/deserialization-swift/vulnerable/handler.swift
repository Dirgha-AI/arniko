import Vapor
import Foundation

func handle(req: Request) throws -> Any? {
    let body = req.body.string ?? ""
    return try restore(body)
}

func restore(_ body: String) throws -> Any? {
    let data = body.data(using: .utf8)!
    return NSKeyedUnarchiver.unarchiveObject(with: data)
}
