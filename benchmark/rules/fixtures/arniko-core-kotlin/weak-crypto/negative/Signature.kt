package crypto

import java.security.MessageDigest

// Maps the digest name an old client sends onto the only one this build accepts.
// The withdrawn names are refused rather than used.
fun digestFor(name: String): MessageDigest = when (name) {
    "MD5", "SHA1" -> throw IllegalArgumentException("withdrawn digest: use SHA-256")
    "SHA256" -> MessageDigest.getInstance("SHA-256")
    else -> throw IllegalArgumentException("unsupported digest")
}
