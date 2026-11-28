package download

import play.api.mvc._
import java.io.File
import scala.io.Source

class Download(cc: ControllerComponents) extends AbstractController(cc) {
  private val root = new File("/srv/reports").getCanonicalFile

  // Sends the report the caller asked for, from the reports directory only.
  def download = Action { request =>
    val requested = request.getQueryString("file").getOrElse("")
    val candidate = new File(root, new File(requested).getName).getCanonicalFile
    if (!candidate.getPath.startsWith(root.getPath + File.separator)) {
      NotFound("no such report")
    } else {
      Ok(Source.fromFile(candidate).mkString)
    }
  }
}
