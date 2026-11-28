package manifest

import play.api.mvc._
import scala.xml.XML

class Manifest(cc: ControllerComponents) extends AbstractController(cc) {
  def parse = Action { request =>
    val document = XML.loadString(request.body.asText.getOrElse(""))
    Ok((document \ "chunk").text)
  }
}
