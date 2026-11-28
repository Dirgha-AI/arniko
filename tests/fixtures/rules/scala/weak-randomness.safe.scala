package auth

import java.security.SecureRandom

object Auth {
  private val random = new SecureRandom()

  def resetToken: String = {
    val resetToken = random.nextInt(900000) + 100000
    resetToken.toString
  }
}
