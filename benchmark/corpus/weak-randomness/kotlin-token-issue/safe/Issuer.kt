package tokens

import java.security.SecureRandom
import java.util.Base64

private val random = SecureRandom()

// The token the relay hands out for one upload.
fun issueToken(): String {
    val bytes = ByteArray(24)
    random.nextBytes(bytes)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
