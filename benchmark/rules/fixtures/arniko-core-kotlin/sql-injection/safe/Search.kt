package search

import io.ktor.server.application.*
import java.sql.Connection

fun search(connection: Connection, call: ApplicationCall): String {
    val name = call.request.queryParameters["name"] ?: ""
    val statement = connection.prepareStatement("SELECT email FROM users WHERE name = ?")
    statement.setString(1, name)
    val rows = statement.executeQuery()
    val emails = mutableListOf<String>()
    while (rows.next()) emails += rows.getString("email")
    return emails.joinToString("\n")
}
