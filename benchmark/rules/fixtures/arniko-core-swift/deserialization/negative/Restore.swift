import Vapor
import Foundation

// The unarchiver runs on data the program built, not on the request body.
func restore(req: Request) throws -> Any? {
    let _ = req.body.data
    return NSKeyedUnarchiver.unarchiveObject(with: Data())
}
