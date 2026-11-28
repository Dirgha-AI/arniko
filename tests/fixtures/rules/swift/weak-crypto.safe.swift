import CryptoKit
import Foundation

// SHA-256 is the current default for integrity.
func fingerprint(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}
