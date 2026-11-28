package auth

import java.security.SecureRandom

private val random = SecureRandom()

fun resetToken(): String {
    val resetToken = random.nextInt(900000) + 100000
    return resetToken.toString()
}
