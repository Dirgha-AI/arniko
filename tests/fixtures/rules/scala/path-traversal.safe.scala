package files

import play.api.mvc._
import java.nio.file.Paths
import scala.io.Source

class Files(cc: ControllerComponents) extends AbstractController(cc) {
  def attachment = Action { request =>
    val name = Paths.get(request.getQueryString("name").getOrElse("")).getFileName.toString
    Ok(Source.fromFile("/srv/attachments/" + name).mkString)
  }
}
