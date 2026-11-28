package client

import javax.net.ssl.HostnameVerifier

val verifier = HostnameVerifier { _, _ -> true }
