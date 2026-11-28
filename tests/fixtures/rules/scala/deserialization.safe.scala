package ingest

import play.api.libs.json._
import play.api.mvc._

class Ingest(cc: ControllerComponents) extends AbstractController(cc) {
  case class Event(kind: String)
  private implicit val reads: Reads[Event] = Json.reads[Event]

  def submit = Action(parse.raw) { request =>
    Json.parse(request.body.asBytes().map(_.utf8String).getOrElse("")).validate[Event] match {
      case JsSuccess(event, _) => Ok(event.kind)
      case JsError(errors) => BadRequest(errors.toString)
    }
  }
}
