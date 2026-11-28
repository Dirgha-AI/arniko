package manifest

import play.api.mvc._
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory
import scala.xml.XML

class Manifest(cc: ControllerComponents) extends AbstractController(cc) {
  private val factory = SAXParserFactory.newInstance()
  factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
  factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)

  def parse = Action { request =>
    val document = XML.withSAXParser(factory.newSAXParser()).loadString(request.body.asText.getOrElse(""))
    Ok((document \ "chunk").text)
  }
}
