package pages

import (
	"html/template"
	"net/http"
)

var page = template.Must(template.New("page").Parse("<p>Hello {{.Name}}</p>"))

func Render(w http.ResponseWriter, r *http.Request) {
	page.Execute(w, struct{ Name string }{Name: r.FormValue("name")})
}
