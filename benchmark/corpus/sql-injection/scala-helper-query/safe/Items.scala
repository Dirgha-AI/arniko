package items

import play.api.mvc._
import java.sql.Connection

class Items(cc: ControllerComponents) extends AbstractController(cc) {
  def list(connection: Connection) = Action { request =>
    val statement = connection.prepareStatement("SELECT id FROM items WHERE name = ?")
    statement.setString(1, request.getQueryString("name").getOrElse(""))
    val rows = statement.executeQuery()
    rows.next()
    Ok(rows.getString(1))
  }
}
