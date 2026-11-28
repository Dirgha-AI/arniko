import CryptoKit
import Foundation

// SHA-1 is broken for integrity.
func fingerprint(_ data: Data) -> String {
    let digest = Insecure.SHA1.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}
