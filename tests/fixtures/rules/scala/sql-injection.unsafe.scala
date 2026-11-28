package store

import play.api.mvc._
import java.sql.Connection

class Store(cc: ControllerComponents) extends AbstractController(cc) {
  def tenant(connection: Connection) = Action { request =>
    val id = request.getQueryString("id").getOrElse("")
    val rows = connection.createStatement().executeQuery(s"SELECT name FROM tenants WHERE id = $id")
    rows.next()
    Ok(rows.getString(1))
  }
}
