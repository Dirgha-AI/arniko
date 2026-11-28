import Vapor
import Foundation

// The request body reaches the keyed unarchiver.
func restore(req: Request) throws -> Any? {
    let data = req.body.data ?? Data()
    return NSKeyedUnarchiver.unarchiveObject(with: data)
}
