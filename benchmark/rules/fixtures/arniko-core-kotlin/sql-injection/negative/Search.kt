package search

import io.ktor.server.application.*
import java.sql.Connection

// The report filters the page offers. The request picks one, and none of them
// takes a value from the request.
private val filters = mapOf(
    "active" to "active = true",
    "disabled" to "active = false",
    "recent" to "created_at > current_date - 30",
)

fun count(connection: Connection, call: ApplicationCall): Long {
    val kind = call.request.queryParameters["kind"] ?: ""
    val clause = filters[kind] ?: throw IllegalArgumentException("unknown filter")
    val rows = connection.createStatement().executeQuery("SELECT count(*) FROM users WHERE $clause")
    rows.next()
    return rows.getLong(1)
}
