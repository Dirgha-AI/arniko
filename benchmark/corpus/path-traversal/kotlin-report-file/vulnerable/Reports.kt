package reports

import io.ktor.server.application.*
import java.io.File

suspend fun Application.report(call: ApplicationCall) {
    val name = call.request.queryParameters["name"]!!
    call.respondText(File("/srv/reports/$name").readText())
}
