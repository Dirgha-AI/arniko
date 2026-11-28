package client

import (
	"crypto/tls"
	"net/http"
)

var Client = &http.Client{
	Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}},
}
