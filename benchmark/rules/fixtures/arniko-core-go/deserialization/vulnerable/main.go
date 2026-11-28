package main

import (
	"encoding/gob"
	"net/http"

	"gopkg.in/yaml.v3"
)

type job struct {
	Name    string
	Command []string
}

// Submit decodes the job body and reports the name it carried.
func Submit(w http.ResponseWriter, r *http.Request) {
	var j job
	if err := gob.NewDecoder(r.Body).Decode(&j); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Write([]byte(j.Name))
}

// SubmitManifest decodes the manifest body the old clients post, as YAML.
func SubmitManifest(w http.ResponseWriter, r *http.Request) {
	var manifest struct {
		Tracks []string `yaml:"tracks"`
	}
	if err := yaml.Unmarshal([]byte(r.FormValue("body")), &manifest); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Write([]byte(manifest.Tracks[0]))
}
