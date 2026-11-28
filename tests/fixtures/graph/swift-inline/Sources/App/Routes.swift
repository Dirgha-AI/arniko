import Vapor

// The way a Vapor handler is usually written: the request value is used in the
// expression that reaches the file, with no local in between.
func routes(_ app: Application) throws {
    app.get("files", ":name") { req in
        let body = try String(contentsOfFile: "/srv/files/" + req.parameters.get("name")!)
        return body
    }
}
