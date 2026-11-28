package reset

import scala.util.Random

object Reset {
  // The code a user types to reset a password.
  def resetCode: String = {
    val resetCode = Random.nextInt(900000)
    resetCode.toString
  }

  def csrfToken: String = {
    val csrfToken = Random.nextInt(Int.MaxValue)
    csrfToken.toString
  }
}
