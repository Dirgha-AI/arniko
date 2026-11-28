package search

import play.api.mvc._
import java.sql.Connection

class Search(cc: ControllerComponents) extends AbstractController(cc) {
  // The report filters the page offers. The request picks one, and none of them
  // takes a value from the request.
  private val filters = Map(
    "active" -> "active = true",
    "disabled" -> "active = false",
    "recent" -> "created_at > current_date - 30"
  )

  def count(connection: Connection): Action[AnyContent] = Action { request =>
    val kind = request.getQueryString("kind").getOrElse("")
    filters.get(kind) match {
      case Some(clause) =>
        val rows = connection.createStatement().executeQuery(s"SELECT count(*) FROM users WHERE $clause")
        rows.next()
        Ok(rows.getLong(1).toString)
      case None => NotFound("unknown filter")
    }
  }
}
