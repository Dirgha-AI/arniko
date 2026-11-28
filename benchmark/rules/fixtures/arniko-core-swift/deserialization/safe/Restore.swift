import Vapor
import Foundation

struct Settings: Decodable {
    let name: String
}

// A fixed type and a decoder that cannot construct arbitrary classes.
func restore(req: Request) throws -> Settings? {
    let data = req.body.data ?? Data()
    return try JSONDecoder().decode(Settings.self, from: data)
}
