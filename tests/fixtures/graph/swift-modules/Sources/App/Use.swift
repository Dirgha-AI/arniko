import Vapor
import LibB

final class ItemRoutes: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        routes.get("items", ":id", use: handle)
    }

    // The receiver is LibB's Store, which declares no `load`. Binding the call
    // to LibA's Store.load would be an edge nothing in the program made, and
    // reading the missing edge as an absence would call a real sink unreachable.
    func handle(req: Request) throws -> String {
        let id = req.parameters.get("id")!
        return try Store.shared.load(id)
    }
}
