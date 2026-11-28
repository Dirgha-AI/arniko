import CryptoKit
import Foundation

// A type with a similar name that is not a hash.
struct MD5Box {
    let label: String
}

func fingerprint(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    let box = MD5Box(label: digest.description)
    return box.label
}
