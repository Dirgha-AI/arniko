package store

import play.api.mvc._
import java.sql.Connection

class Store(cc: ControllerComponents) extends AbstractController(cc) {
  def tenant(connection: Connection) = Action { request =>
    val id = request.getQueryString("id").getOrElse("")
    val statement = connection.prepareStatement("SELECT name FROM tenants WHERE id = ?")
    statement.setString(1, id)
    val rows = statement.executeQuery()
    rows.next()
    Ok(rows.getString(1))
  }
}
