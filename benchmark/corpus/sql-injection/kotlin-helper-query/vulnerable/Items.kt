package items

import io.ktor.server.application.*
import java.sql.Connection

// statementFor builds the statement for the name the caller supplied.
private fun statementFor(name: String): String = "SELECT id FROM items WHERE name = '$name'"

fun items(connection: Connection, call: ApplicationCall): String {
    val rows = connection.createStatement().executeQuery(statementFor(call.request.queryParameters["name"]!!))
    val ids = mutableListOf<String>()
    while (rows.next()) ids += rows.getString(1)
    return ids.joinToString(",")
}
