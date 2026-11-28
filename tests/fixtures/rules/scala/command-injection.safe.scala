package convert

import play.api.mvc._
import scala.sys.process._

class Convert(cc: ControllerComponents) extends AbstractController(cc) {
  def run = Action { request =>
    val name = request.getQueryString("file").getOrElse("")
    Ok(Process(Seq("convert", name, "out.png")).!)
  }
}
