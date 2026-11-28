package ingest

import play.api.mvc._
import java.io.{ByteArrayInputStream, ObjectInputStream}

class Ingest(cc: ControllerComponents) extends AbstractController(cc) {
  def submit = Action(parse.raw) { request =>
    val bytes = request.body.asBytes().get.toArray
    val event = new ObjectInputStream(new ByteArrayInputStream(bytes)).readObject()
    Ok(event.toString)
  }
}
