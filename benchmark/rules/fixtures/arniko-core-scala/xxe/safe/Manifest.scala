package manifest

import play.api.mvc._
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory
import scala.xml.{Elem, XML}

class Manifest(cc: ControllerComponents) extends AbstractController(cc) {
  private val factory = SAXParserFactory.newInstance()
  factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
  factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)

  // Reads the document the caller uploaded, with external entities refused.
  def parse = Action { request =>
    val document: Elem = XML.withSAXParser(factory.newSAXParser()).loadString(request.body.asText.getOrElse(""))
    Ok((document \ "job").text)
  }
}
