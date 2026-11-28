package download

import play.api.mvc._
import scala.io.Source

class Download(cc: ControllerComponents) extends AbstractController(cc) {
  // Sends the report the caller asked for.
  def download = Action { request =>
    val name = request.getQueryString("file").getOrElse("")
    val body = Source.fromFile("/srv/reports/" + name).mkString
    Ok(body)
  }
}
