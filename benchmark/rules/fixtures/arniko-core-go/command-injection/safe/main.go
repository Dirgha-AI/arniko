package main

import (
	"net/http"
	"os/exec"
	"regexp"
)

var hostPattern = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)

// Lookup pings the host named in the form, as one argument to ping.
func Lookup(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if !hostPattern.MatchString(host) {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	out, err := exec.Command("ping", "-c", "1", host).CombinedOutput()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Write(out)
}
