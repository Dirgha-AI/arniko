package download

import io.ktor.server.application.*
import io.ktor.server.response.*
import java.io.File

private val root = File("/srv/reports").canonicalFile

suspend fun Application.download(call: ApplicationCall) {
    val requested = call.request.queryParameters["file"] ?: ""
    val candidate = File(root, File(requested).name).canonicalFile
    if (!candidate.path.startsWith(root.path + File.separator)) {
        call.respondText("not found", status = io.ktor.http.HttpStatusCode.NotFound)
        return
    }
    call.respondText(File(candidate.path).readText())
}
