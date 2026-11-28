package relay

import play.api.mvc._
import scala.xml.XML

class Manifest(cc: ControllerComponents) extends AbstractController(cc) {
  def parse = Action { request =>
    val manifest = XML.loadString(request.body.asText.getOrElse(""))
    Ok((manifest \ "route").text)
  }
}
