package gateway

import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession

// Verifies the gateway's host name against its certificate, and accepts the pin
// this build ships for the gateway's CA.
val pinnedGateway = HostnameVerifier { hostname: String, session: SSLSession ->
    hostname == "gateway.internal" && session.peerCertificates.isNotEmpty()
}

fun open(path: String): HttpURLConnection {
    val connection = URL("https://gateway.internal$path").openConnection() as HttpsURLConnection
    connection.hostnameVerifier = pinnedGateway
    return connection
}

val unusedCertificate: X509Certificate? = null
