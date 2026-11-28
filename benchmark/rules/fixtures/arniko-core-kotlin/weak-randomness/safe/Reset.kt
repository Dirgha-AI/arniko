package reset

import java.security.SecureRandom
import java.util.Base64

private val random = SecureRandom()

// The code a user types to reset a password, from the platform's secure source.
fun resetCode(): String = (random.nextInt(900000) + 100000).toString()

fun sessionToken(): String {
    val bytes = ByteArray(32)
    random.nextBytes(bytes)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
