package gateway

import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.HostnameVerifier

// Calls the internal gateway, which serves a certificate this build does not
// trust yet.
fun open(path: String): HttpURLConnection {
    val connection = URL("https://gateway.internal$path").openConnection() as HttpsURLConnection
    connection.hostnameVerifier = HostnameVerifier { _, _ -> true }
    return connection
}
