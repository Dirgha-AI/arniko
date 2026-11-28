package items

import play.api.mvc._
import java.sql.Connection

class Items(cc: ControllerComponents) extends AbstractController(cc) {
  private def statementFor(name: String): String = s"SELECT id FROM items WHERE name = '$name'"

  def list(connection: Connection) = Action { request =>
    val rows = connection.createStatement().executeQuery(statementFor(request.getQueryString("name").getOrElse("")))
    rows.next()
    Ok(rows.getString(1))
  }
}
