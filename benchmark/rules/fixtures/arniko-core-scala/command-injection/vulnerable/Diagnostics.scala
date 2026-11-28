package diagnostics

import play.api.mvc._
import scala.sys.process._

class Diagnostics(cc: ControllerComponents) extends AbstractController(cc) {
  // Pings the host the caller named and returns what ping printed.
  def ping = Action { request =>
    val host = request.getQueryString("host").getOrElse("")
    val output = Process("ping -c 1 " + host).!!
    Ok(output)
  }
}
