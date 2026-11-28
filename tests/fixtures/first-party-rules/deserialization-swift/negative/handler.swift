import Vapor
import Foundation

func handle(req: Request) throws -> Any? {
    let body = req.body.string ?? ""
    print("received \(body.count) bytes")
    return try restore(Data())
}

func restore(_ data: Data) throws -> Any? {
    return NSKeyedUnarchiver.unarchiveObject(with: data)
}
