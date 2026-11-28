package main

import (
	"net"
	"net/http"
	"os/exec"
)

// Ping reports whether the host in the query string answers.
func Ping(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("host")
	if net.ParseIP(target) == nil {
		http.Error(w, "invalid address", http.StatusBadRequest)
		return
	}
	out, err := exec.Command("ping", "-c", "1", target).Output()
	if err != nil {
		http.Error(w, "unreachable", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
