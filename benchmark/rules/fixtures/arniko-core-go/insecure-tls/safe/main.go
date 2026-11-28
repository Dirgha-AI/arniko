package main

import (
	"crypto/tls"
	"net/http"
)

// Client talks to the internal gateway over TLS 1.3 and verifies the peer.
var Client = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	},
}
