package diagnostics

import play.api.mvc._
import scala.sys.process._

class Diagnostics(cc: ControllerComponents) extends AbstractController(cc) {
  // The diagnostics an operator may run. The request picks one by name.
  private val diagnostics = Map(
    "uptime" -> "uptime",
    "disk" -> "df -h",
    "memory" -> "free -m"
  )

  def diagnose = Action { request =>
    val kind = request.getQueryString("kind").getOrElse("")
    diagnostics.get(kind) match {
      case Some(command) => Ok(Process(command).!!)
      case None => NotFound("unknown diagnostic")
    }
  }
}
