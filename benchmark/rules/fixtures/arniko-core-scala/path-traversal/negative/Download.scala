package download

import play.api.mvc._
import scala.io.Source

class Download(cc: ControllerComponents) extends AbstractController(cc) {
  // The reports this service publishes, by name. A name that is not in the map
  // is refused before any path is built.
  private val published = Map(
    "daily" -> "daily-summary.csv",
    "weekly" -> "weekly-summary.csv"
  )

  def download = Action { request =>
    val key = request.getQueryString("report").getOrElse("")
    published.get(key) match {
      case Some(file) => Ok(Source.fromFile("/srv/reports/" + file).mkString)
      case None => NotFound("no such report")
    }
  }
}
