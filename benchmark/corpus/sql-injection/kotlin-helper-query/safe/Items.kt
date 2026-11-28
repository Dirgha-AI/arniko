package items

import io.ktor.server.application.*
import java.sql.Connection

fun items(connection: Connection, call: ApplicationCall): String {
    val statement = connection.prepareStatement("SELECT id FROM items WHERE name = ?")
    statement.setString(1, call.request.queryParameters["name"] ?: "")
    val rows = statement.executeQuery()
    val ids = mutableListOf<String>()
    while (rows.next()) ids += rows.getString(1)
    return ids.joinToString(",")
}
