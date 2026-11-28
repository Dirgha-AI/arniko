import Vapor
import Foundation

// The request body is handed to the keyed unarchiver.
func restore(req: Request) throws -> Any? {
    let data = req.body.data ?? Data()
    return NSKeyedUnarchiver.unarchiveObject(with: data)
}
