package main

import (
	"html/template"
	"net/http"
	"os"
)

// Render parses the template file this service ships and fills it with the
// request data.
func Render(w http.ResponseWriter, r *http.Request) {
	source, err := os.ReadFile("/etc/report/page.tmpl")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	t, err := template.New("page").Parse(string(source))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	t.Execute(w, r.FormValue("name"))
}
