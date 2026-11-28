package store

import io.ktor.server.application.*
import java.sql.Connection

fun tenant(connection: Connection, call: ApplicationCall): String {
    val id = call.request.queryParameters["id"]!!
    val statement = connection.prepareStatement("SELECT name FROM tenants WHERE id = $id")
    val rows = statement.executeQuery()
    rows.next()
    return rows.getString(1)
}
