package archive

import play.api.mvc._
import scala.sys.process._

class Archive(cc: ControllerComponents) extends AbstractController(cc) {
  def unpack = Action { request =>
    val archive = request.getQueryString("archive").getOrElse("")
    Process("tar xf " + archive + " -C /srv/inbox").!
    Ok("unpacked")
  }
}
