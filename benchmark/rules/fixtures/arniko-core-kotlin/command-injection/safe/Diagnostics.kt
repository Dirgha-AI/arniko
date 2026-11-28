package diagnostics

import io.ktor.server.application.*
import io.ktor.server.response.*

private val HOST = Regex("^[a-z0-9.-]{1,253}$")

suspend fun Application.ping(call: ApplicationCall) {
    val host = call.request.queryParameters["host"] ?: ""
    if (!HOST.matches(host)) {
        call.respondText("invalid host", status = io.ktor.http.HttpStatusCode.BadRequest)
        return
    }
    val process = ProcessBuilder("ping", "-c", "1", host).start()
    call.respondText(process.inputStream.bufferedReader().readText())
}
