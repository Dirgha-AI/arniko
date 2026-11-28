package main

import (
	"html/template"
	"net/http"
)

const pageTemplate = `<!doctype html><title>Hi</title><p>Hello {{.Name}}</p>`

var page = template.Must(template.New("page").Parse(pageTemplate))

// Render fills the fixed template with the name from the form.
func Render(w http.ResponseWriter, r *http.Request) {
	page.Execute(w, struct{ Name string }{Name: r.FormValue("name")})
}
