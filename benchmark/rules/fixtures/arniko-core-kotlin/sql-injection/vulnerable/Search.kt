package search

import io.ktor.server.application.*
import java.sql.Connection

fun search(connection: Connection, call: ApplicationCall): String {
    val name = call.request.queryParameters["name"]!!
    val rows = connection.createStatement().executeQuery("SELECT email FROM users WHERE name = '$name'")
    val emails = mutableListOf<String>()
    while (rows.next()) emails += rows.getString("email")
    return emails.joinToString("\n")
}
