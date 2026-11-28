package auth

import scala.util.Random

object Auth {
  def resetToken: String = {
    val resetToken = Random.nextInt(900000)
    resetToken.toString
  }
}
