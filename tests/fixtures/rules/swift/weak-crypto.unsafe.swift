import CryptoKit
import Foundation

// MD5 is broken for collision resistance and for integrity.
func fingerprint(_ data: Data) -> String {
    let digest = Insecure.MD5.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}
