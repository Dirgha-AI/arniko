package reports

import io.ktor.server.application.*
import java.io.File

suspend fun Application.report(call: ApplicationCall) {
    val name = File(call.request.queryParameters["name"] ?: "").name
    call.respondText(File("/srv/reports", name).readText())
}
