package billing

import play.api.mvc._
import java.sql.Connection

class Invoices(cc: ControllerComponents) extends AbstractController(cc) {
  def list(connection: Connection) = Action { request =>
    val tenant = request.getQueryString("tenant").getOrElse("")
    val rows = connection.createStatement().executeQuery(s"SELECT id FROM invoices WHERE tenant = '$tenant'")
    rows.next()
    Ok(rows.getString(1))
  }
}
