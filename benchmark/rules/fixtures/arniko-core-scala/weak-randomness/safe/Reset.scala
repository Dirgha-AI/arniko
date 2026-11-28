package reset

import java.security.SecureRandom
import java.util.Base64

object Reset {
  private val random = new SecureRandom()

  def resetCode: String = (random.nextInt(900000) + 100000).toString

  def csrfToken: String = {
    val bytes = new Array[Byte](32)
    random.nextBytes(bytes)
    Base64.getUrlEncoder.withoutPadding.encodeToString(bytes)
  }
}
