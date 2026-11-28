package reports

import play.api.mvc._
import java.nio.file.Paths
import scala.io.Source

class Reports(cc: ControllerComponents) extends AbstractController(cc) {
  def show = Action { request =>
    val name = Paths.get(request.getQueryString("name").getOrElse("")).getFileName.toString
    Ok(Source.fromFile("/srv/reports/" + name).mkString)
  }
}
