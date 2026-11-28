package billing

import play.api.mvc._
import java.sql.Connection

class Invoices(cc: ControllerComponents) extends AbstractController(cc) {
  def list(connection: Connection) = Action { request =>
    val tenant = request.getQueryString("tenant").getOrElse("")
    val statement = connection.prepareStatement("SELECT id FROM invoices WHERE tenant = ?")
    statement.setString(1, tenant)
    val rows = statement.executeQuery()
    rows.next()
    Ok(rows.getString(1))
  }
}
