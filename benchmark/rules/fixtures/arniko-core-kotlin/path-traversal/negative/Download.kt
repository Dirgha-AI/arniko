package download

import io.ktor.server.application.*
import io.ktor.server.response.*
import java.io.File

// The reports this service publishes, by name. A name that is not in the map is
// refused before any path is built.
private val published = mapOf(
    "daily" to "daily-summary.csv",
    "weekly" to "weekly-summary.csv",
)

suspend fun Application.download(call: ApplicationCall) {
    val key = call.request.queryParameters["report"] ?: ""
    val file = published[key] ?: throw IllegalArgumentException("no such report")
    call.respondText(File("/srv/reports", file).readText())
}
