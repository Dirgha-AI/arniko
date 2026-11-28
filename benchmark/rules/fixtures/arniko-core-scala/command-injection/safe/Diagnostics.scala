package diagnostics

import play.api.mvc._
import scala.sys.process._

class Diagnostics(cc: ControllerComponents) extends AbstractController(cc) {
  private val Host = "^[a-z0-9.-]{1,253}$".r

  // Pings the host from the query string, as one argument with no shell.
  def ping = Action { request =>
    request.getQueryString("host").getOrElse("") match {
      case Host() =>
        val output = Process(Seq("ping", "-c", "1", request.getQueryString("host").getOrElse(""))).!!
        Ok(output)
      case _ => BadRequest("invalid host")
    }
  }
}
