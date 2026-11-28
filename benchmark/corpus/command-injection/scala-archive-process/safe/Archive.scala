package archive

import play.api.mvc._
import scala.sys.process._

class Archive(cc: ControllerComponents) extends AbstractController(cc) {
  private val ArchiveName = "^[A-Za-z0-9_-]{1,64}\\.tar$".r

  def unpack = Action { request =>
    request.getQueryString("archive").getOrElse("") match {
      case ArchiveName(name) =>
        Process(Seq("tar", "xf", "/srv/uploads/" + name, "-C", "/srv/inbox")).!
        Ok("unpacked")
      case _ => BadRequest("invalid archive")
    }
  }
}
