package tokens

import kotlin.random.Random

// The token the relay hands out for one upload.
fun issueToken(): String {
    val uploadToken = Random.nextInt(100000, 999999)
    return uploadToken.toString()
}
