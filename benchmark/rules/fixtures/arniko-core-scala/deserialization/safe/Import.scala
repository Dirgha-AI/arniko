package importjobs

import play.api.libs.json._
import play.api.mvc._

class Import(cc: ControllerComponents) extends AbstractController(cc) {
  case class Manifest(jobs: Seq[String])

  private implicit val reads: Reads[Manifest] = Json.reads[Manifest]

  def submit = Action(parse.raw) { request =>
    val body = request.body.asBytes().map(_.utf8String).getOrElse("")
    Json.parse(body).validate[Manifest] match {
      case JsSuccess(manifest, _) => Ok(manifest.jobs.mkString(","))
      case JsError(errors) => BadRequest(errors.toString)
    }
  }
}
