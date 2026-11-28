package convert

import io.ktor.server.application.*
import java.io.File

suspend fun Application.convert(call: ApplicationCall) {
    val source = File(call.request.queryParameters["source"] ?: "").name
    ProcessBuilder("convert", "/srv/uploads/$source", "/srv/thumbs/out.png").start()
    call.respondText("converted")
}
