package convert

import io.ktor.server.application.*

suspend fun Application.convert(call: ApplicationCall) {
    val name = call.request.queryParameters["file"] ?: ""
    ProcessBuilder("convert", name, "out.png").start()
}
