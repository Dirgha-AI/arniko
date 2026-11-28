package auth

import kotlin.random.Random

fun resetToken(): String {
    val resetToken = Random.nextInt(100000, 999999)
    return resetToken.toString()
}
