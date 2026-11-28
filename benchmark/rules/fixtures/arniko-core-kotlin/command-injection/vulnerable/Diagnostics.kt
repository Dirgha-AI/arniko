package diagnostics

import io.ktor.server.application.*
import io.ktor.server.response.*

suspend fun Application.ping(call: ApplicationCall) {
    val host = call.request.queryParameters["host"]!!
    val process = ProcessBuilder("sh", "-c", "ping -c 1 $host").start()
    call.respondText(process.inputStream.bufferedReader().readText())
}
