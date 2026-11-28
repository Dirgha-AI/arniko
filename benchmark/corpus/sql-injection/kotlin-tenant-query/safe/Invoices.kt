package billing

import io.ktor.server.application.*
import java.sql.Connection

fun invoices(connection: Connection, call: ApplicationCall): String {
    val tenant = call.request.queryParameters["tenant"] ?: ""
    val statement = connection.prepareStatement("SELECT id FROM invoices WHERE tenant = ?")
    statement.setString(1, tenant)
    val rows = statement.executeQuery()
    val ids = mutableListOf<String>()
    while (rows.next()) ids += rows.getString(1)
    return ids.joinToString(",")
}
