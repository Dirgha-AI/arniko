package reports

import play.api.mvc._
import scala.io.Source

class Reports(cc: ControllerComponents) extends AbstractController(cc) {
  def show = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    Ok(Source.fromFile("/srv/reports/" + name).mkString)
  }
}
