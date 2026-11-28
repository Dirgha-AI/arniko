package importjobs

import io.ktor.server.application.*
import io.ktor.server.response.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class Manifest(val jobs: List<String> = emptyList())

suspend fun Application.importManifest(call: ApplicationCall) {
    val manifest = Json.decodeFromString<Manifest>(call.receive<String>())
    call.respondText(manifest.jobs.joinToString(","))
}
