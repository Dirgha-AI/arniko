import Vapor
import Foundation

struct Config: Decodable {
    let name: String
}

func handle(req: Request) throws -> Config? {
    let body = req.body.string ?? ""
    return try restore(body)
}

func restore(_ body: String) throws -> Config? {
    let data = body.data(using: .utf8)!
    return try JSONDecoder().decode(Config.self, from: data)
}
