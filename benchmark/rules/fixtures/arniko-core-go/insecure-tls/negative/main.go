package main

import (
	"crypto/tls"
	"net/http"
)

// Client verifies the peer. The field is present because the operator can turn
// it off in the staging profile, and this file is the production one.
var Client = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12},
	},
}
