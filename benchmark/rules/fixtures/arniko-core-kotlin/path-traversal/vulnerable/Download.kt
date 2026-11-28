package download

import io.ktor.server.application.*
import io.ktor.server.response.*
import java.io.File

suspend fun Application.download(call: ApplicationCall) {
    val name = call.request.queryParameters["file"]!!
    val body = File("/srv/reports/$name").readText()
    call.respondText(body)
}
