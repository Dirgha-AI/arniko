package main

import (
	"crypto/tls"
	"net/http"
)

// Client talks to the internal gateway, which serves a self-signed certificate.
var Client = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}
