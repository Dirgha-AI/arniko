package importjobs

import play.api.mvc._
import java.io.ObjectInputStream

class Import(cc: ControllerComponents) extends AbstractController(cc) {
  def submit = Action(parse.raw) { request =>
    val stream = new ObjectInputStream(request.body.asBytes().map(bytes => new java.io.ByteArrayInputStream(bytes.toArray)).get)
    val manifest = stream.readObject()
    Ok(manifest.toString)
  }
}
