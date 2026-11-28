package files

import io.ktor.server.application.*
import java.io.File

suspend fun Application.attachment(call: ApplicationCall) {
    val name = File(call.request.queryParameters["name"] ?: "").name
    call.respondText(File("/srv/attachments", name).readText())
}
