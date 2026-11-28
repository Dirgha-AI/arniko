package files

import io.ktor.server.application.*
import java.io.File

suspend fun Application.attachment(call: ApplicationCall) {
    val name = call.request.queryParameters["name"]!!
    call.respondText(File("/srv/attachments/$name").readText())
}
