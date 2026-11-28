package diagnostics

import io.ktor.server.application.*
import io.ktor.server.response.*

// The diagnostics an operator may run. The request picks one by name.
private val diagnostics = mapOf(
    "uptime" to "uptime",
    "disk" to "df -h",
    "memory" to "free -m",
)

suspend fun Application.diagnose(call: ApplicationCall) {
    val kind = call.request.queryParameters["kind"] ?: ""
    val command = diagnostics[kind] ?: throw IllegalArgumentException("unknown diagnostic")
    val process = ProcessBuilder("sh", "-c", command).start()
    call.respondText(process.inputStream.bufferedReader().readText())
}
