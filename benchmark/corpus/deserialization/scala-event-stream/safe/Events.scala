package events

import play.api.libs.json._
import play.api.mvc._

class Events(cc: ControllerComponents) extends AbstractController(cc) {
  case class Event(name: String)
  private implicit val reads: Reads[Event] = Json.reads[Event]

  def accept = Action(parse.raw) { request =>
    Json.parse(request.body.asBytes().map(_.utf8String).getOrElse("")).validate[Event] match {
      case JsSuccess(event, _) => Ok(event.name)
      case JsError(errors) => BadRequest(errors.toString)
    }
  }
}
