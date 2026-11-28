import Vapor
import Foundation

// Vapor's documented spelling: the handler is the trailing closure.
func routes(_ app: Application) throws {
    app.get("items", ":id") { req -> String in
        let id = req.parameters.get("id")!
        let body = try String(contentsOfFile: "/srv/items/" + id)
        return body
    }
}
