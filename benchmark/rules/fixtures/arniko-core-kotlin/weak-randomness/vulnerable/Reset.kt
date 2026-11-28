package reset

import kotlin.random.Random

// The code a user types to reset a password.
fun resetCode(): String {
    val resetCode = Random.nextInt(100000, 999999)
    return resetCode.toString()
}

fun sessionCsrf(): String {
    val csrfToken = Random().nextInt(0, Int.MAX_VALUE)
    return csrfToken.toString(16)
}
