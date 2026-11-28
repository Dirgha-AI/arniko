package main

import (
	"html/template"
	"net/http"
)

var page = template.New("page")

// Render parses the template the form supplies and runs it.
func Render(w http.ResponseWriter, r *http.Request) {
	t, err := page.Parse(r.FormValue("template"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	t.Execute(w, nil)
}
