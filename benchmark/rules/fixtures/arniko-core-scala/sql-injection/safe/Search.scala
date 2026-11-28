package search

import play.api.mvc._
import java.sql.Connection

class Search(cc: ControllerComponents) extends AbstractController(cc) {
  def find(connection: Connection): Action[AnyContent] = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    val statement = connection.prepareStatement("SELECT email FROM users WHERE name = ?")
    statement.setString(1, name)
    val rows = statement.executeQuery()
    val emails = Iterator.continually(rows).takeWhile(_.next()).map(_.getString("email")).mkString("\n")
    Ok(emails)
  }
}
