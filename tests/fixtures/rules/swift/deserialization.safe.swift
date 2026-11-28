import Vapor
import Foundation

struct Config: Decodable {
    let name: String
}

// A fixed type and a decoder that cannot construct arbitrary classes.
func restore(req: Request) throws -> Config? {
    let data = req.body.data ?? Data()
    return try JSONDecoder().decode(Config.self, from: data)
}
